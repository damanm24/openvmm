// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end tests driving guest Ethernet frames through [`Minestrone`] to
//! host loopback sockets and virtual-gateway services.

use crate::GuestLink;
use crate::Minestrone;
use crate::MinestroneParams;
use crate::RxMeta;
use crate::TxChecksum;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::timer::PolledTimer;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::ArpOperation;
use smoltcp::wire::ArpPacket;
use smoltcp::wire::ArpRepr;
use smoltcp::wire::DhcpMessageType;
use smoltcp::wire::DhcpPacket;
use smoltcp::wire::DhcpRepr;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::EthernetProtocol;
use smoltcp::wire::EthernetRepr;
use smoltcp::wire::Icmpv6Packet;
use smoltcp::wire::IpAddress;
use smoltcp::wire::IpProtocol;
use smoltcp::wire::Ipv4Address;
use smoltcp::wire::Ipv4Packet;
use smoltcp::wire::Ipv4Repr;
use smoltcp::wire::Ipv6Address;
use smoltcp::wire::Ipv6Packet;
use smoltcp::wire::Ipv6Repr;
use smoltcp::wire::NdiscRepr;
use smoltcp::wire::RawHardwareAddress;
use smoltcp::wire::TcpControl;
use smoltcp::wire::TcpPacket;
use smoltcp::wire::TcpRepr;
use smoltcp::wire::TcpSeqNumber;
use smoltcp::wire::UdpPacket;
use smoltcp::wire::UdpRepr;
use std::io::Read;
use std::io::Write;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddrV4;
use std::net::TcpListener;
use std::net::UdpSocket;
use std::task::Poll;
use std::time::Duration;

const GUEST_MAC: EthernetAddress = EthernetAddress([0, 0, 0, 0, 1, 0]);
const GATEWAY_MAC: EthernetAddress = EthernetAddress([0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55]);
const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(169, 254, 2, 1), 40000);

#[derive(Default)]
struct TestLink {
    frames: Vec<Vec<u8>>,
}

impl GuestLink for TestLink {
    fn send_frame_segments(&mut self, segments: &[&[u8]], meta: &RxMeta) {
        if let Some(l4) = meta.l4 {
            assert!(!l4.checksum_partial && l4.gso_mss.is_none());
        }
        self.frames.push(segments.concat());
    }

    fn max_frame_len(&mut self) -> usize {
        1514
    }
}

/// A TCP segment received by the guest.
struct Segment {
    mss: Option<u16>,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    window: u16,
    payload: Vec<u8>,
}

fn parse_tcp(frame: &[u8]) -> Segment {
    let eth = EthernetFrame::new_checked(frame).unwrap();
    assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    assert!(ip.verify_checksum());
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let (src, dst) = (
        IpAddress::from(ip.src_addr()),
        IpAddress::from(ip.dst_addr()),
    );
    assert!(tcp.verify_checksum(&src, &dst), "bad tcp checksum");
    let repr = TcpRepr::parse(&tcp, &src, &dst, &ChecksumCapabilities::default()).unwrap();
    Segment {
        mss: repr.max_seg_size,
        control: repr.control,
        seq: repr.seq_number.0 as u32,
        ack: repr.ack_number.map(|a| a.0 as u32),
        window: repr.window_len,
        payload: repr.payload.to_vec(),
    }
}

fn parse_udp4(frame: &[u8]) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
    let eth = EthernetFrame::new_checked(frame).unwrap();
    assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    let (src_ip, dst_ip) = (
        IpAddress::from(ip.src_addr()),
        IpAddress::from(ip.dst_addr()),
    );
    assert!(udp.verify_checksum(&src_ip, &dst_ip), "bad udp checksum");
    (
        SocketAddrV4::new(ip.src_addr(), udp.src_port()),
        SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
        udp.payload().to_vec(),
    )
}

fn guest_tcp_frame(
    remote: SocketAddrV4,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: GUEST.port(),
        dst_port: remote.port(),
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: window,
        window_scale: None,
        max_seg_size: (control == TcpControl::Syn).then_some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip = Ipv4Repr {
        src_addr: *GUEST.ip(),
        dst_addr: *remote.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: GATEWAY_MAC,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut buf = vec![0; eth.buffer_len() + ip.buffer_len() + tcp.buffer_len()];
    let mut frame = EthernetFrame::new_unchecked(&mut buf);
    eth.emit(&mut frame);
    let mut ipp = Ipv4Packet::new_unchecked(frame.payload_mut());
    let caps = ChecksumCapabilities::default();
    ip.emit(&mut ipp, &caps);
    tcp.emit(
        &mut TcpPacket::new_unchecked(ipp.payload_mut()),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        &caps,
    );
    buf
}

fn guest_udp_frame(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    let ip = Ipv4Repr {
        src_addr: *src.ip(),
        dst_addr: *dst.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: GATEWAY_MAC,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut buf = vec![0; eth.buffer_len() + ip.buffer_len() + ip.payload_len];
    let mut frame = EthernetFrame::new_unchecked(&mut buf);
    eth.emit(&mut frame);
    let mut ipp = Ipv4Packet::new_unchecked(frame.payload_mut());
    let caps = ChecksumCapabilities::default();
    ip.emit(&mut ipp, &caps);
    udp.emit(
        &mut UdpPacket::new_unchecked(ipp.payload_mut()),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &caps,
    );
    buf
}

struct Harness {
    minestrone: Minestrone,
    link: TestLink,
    timer: PolledTimer,
}

fn remote_of(listener: &TcpListener) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port())
}

impl Harness {
    fn new(driver: DefaultDriver) -> Self {
        let mut params = MinestroneParams::local();
        params.allow_host_local_access = true;
        params.link.nameservers = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))];
        params.link.assigned_ipv6 = Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        Self::with_params(driver, params)
    }

    fn with_params(driver: DefaultDriver, params: MinestroneParams) -> Self {
        let timer = PolledTimer::new(&driver);
        Self {
            minestrone: Minestrone::new(params, Box::new(driver)),
            link: TestLink::default(),
            timer,
        }
    }

    fn send(&mut self, frame: &[u8]) {
        self.minestrone
            .send(&mut self.link, frame, &TxChecksum::default())
            .unwrap();
    }

    fn send_batch(&mut self, frames: &[Vec<u8>]) {
        self.minestrone.send_batch(
            &mut self.link,
            frames.iter().map(|f| (f.as_slice(), TxChecksum::default())),
            |err| panic!("frame dropped: {err}"),
        );
    }

    async fn connect(
        &mut self,
        listener: &TcpListener,
        window: u16,
    ) -> (std::net::TcpStream, u32, u32) {
        let remote = remote_of(listener);
        self.send(&guest_tcp_frame(
            remote,
            TcpControl::Syn,
            0,
            None,
            window,
            &[],
        ));
        let syn_ack = self.recv_tcp().await.remove(0);
        assert_eq!(syn_ack.control, TcpControl::Syn);
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        (server, 1, syn_ack.seq.wrapping_add(1))
    }

    async fn poll_once(&mut self) {
        std::future::poll_fn(|cx| {
            self.minestrone.poll(cx, &mut self.link);
            Poll::Ready(())
        })
        .await;
    }

    /// Polls until at least one raw Ethernet frame is emitted to the guest.
    async fn recv_raw(&mut self) -> Vec<Vec<u8>> {
        for _ in 0..500 {
            self.poll_once().await;
            if !self.link.frames.is_empty() {
                return std::mem::take(&mut self.link.frames);
            }
            self.timer.sleep(Duration::from_millis(2)).await;
        }
        panic!("timed out waiting for guest frames");
    }

    async fn recv_tcp(&mut self) -> Vec<Segment> {
        self.recv_raw()
            .await
            .into_iter()
            .map(|f| parse_tcp(&f))
            .collect()
    }
}

#[async_test]
async fn tcp_round_trip_respects_guest_window(driver: DefaultDriver) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
    let mut h = Harness::new(driver);

    const GUEST_ISN: u32 = 1000;
    const GUEST_WINDOW: u16 = 4096;
    h.minestrone.set_mtu(9000);
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::Syn,
        GUEST_ISN,
        None,
        GUEST_WINDOW,
        &[],
    ));
    let syn_ack = h.recv_tcp().await.remove(0);
    assert_eq!(syn_ack.control, TcpControl::Syn);
    assert_eq!(syn_ack.mss, Some(8960));
    assert_eq!(syn_ack.ack, Some(GUEST_ISN + 1));
    let (mut server, _) = listener.accept().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let mut guest_seq = GUEST_ISN + 1;
    let mut guest_ack = syn_ack.seq.wrapping_add(1);
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::None,
        guest_seq,
        Some(guest_ack),
        GUEST_WINDOW,
        b"hello",
    ));
    guest_seq += 5;
    let mut buf = [0; 5];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    let ack = h.recv_tcp().await.pop().unwrap();
    assert_eq!(ack.ack, Some(guest_seq));
    assert!(ack.window > 0);

    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    server.write_all(&data).unwrap();
    server.shutdown(std::net::Shutdown::Write).unwrap();
    let mut received = Vec::new();
    let mut fin = false;
    while !fin {
        for seg in h.recv_tcp().await {
            if !seg.payload.is_empty() {
                assert_eq!(seg.seq, guest_ack, "out of order or retransmitted data");
                received.extend_from_slice(&seg.payload);
                guest_ack = guest_ack.wrapping_add(seg.payload.len() as u32);
            }
            if seg.control == TcpControl::Fin {
                assert_eq!(seg.seq, guest_ack);
                guest_ack = guest_ack.wrapping_add(1);
                fin = true;
            }
        }
        h.send(&guest_tcp_frame(
            remote,
            TcpControl::None,
            guest_seq,
            Some(guest_ack),
            GUEST_WINDOW,
            &[],
        ));
    }
    assert!(received == data, "received data differs");

    h.send(&guest_tcp_frame(
        remote,
        TcpControl::Fin,
        guest_seq,
        Some(guest_ack),
        GUEST_WINDOW,
        &[],
    ));
    assert_eq!(server.read(&mut buf).unwrap(), 0);
    assert_eq!(h.minestrone.flow_counts(), (0, 0));
}

#[async_test]
async fn tcp_window_bounds_in_flight_data(driver: DefaultDriver) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
    let mut h = Harness::new(driver);
    const WINDOW: u16 = 3000;
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::Syn,
        0,
        None,
        WINDOW,
        &[],
    ));
    let syn_ack = h.recv_tcp().await.remove(0);
    let (mut server, _) = listener.accept().unwrap();
    let ack = syn_ack.seq.wrapping_add(1);
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::None,
        1,
        Some(ack),
        WINDOW,
        &[],
    ));

    server.write_all(&[7; 20_000]).unwrap();
    let mut in_flight = 0;
    for _ in 0..3 {
        in_flight += h
            .recv_tcp()
            .await
            .iter()
            .map(|s| s.payload.len())
            .sum::<usize>();
        if in_flight >= WINDOW.into() {
            break;
        }
    }
    assert_eq!(in_flight, usize::from(WINDOW));
    for _ in 0..20 {
        h.poll_once().await;
        h.timer.sleep(Duration::from_millis(2)).await;
    }
    assert!(h.link.frames.is_empty(), "sent beyond the guest window");

    h.send(&guest_tcp_frame(
        remote,
        TcpControl::None,
        1,
        Some(ack.wrapping_add(1000)),
        WINDOW,
        &[],
    ));
    let more: usize = h.recv_tcp().await.iter().map(|s| s.payload.len()).sum();
    assert_eq!(more, 1000);
}

#[async_test]
async fn tcp_three_dup_acks_rewind_and_retransmit(driver: DefaultDriver) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port());
    let mut h = Harness::new(driver);
    const WINDOW: u16 = 4096;

    h.send(&guest_tcp_frame(
        remote,
        TcpControl::Syn,
        10,
        None,
        WINDOW,
        &[],
    ));
    let syn_ack = h.recv_tcp().await.remove(0);
    let (mut server, _) = listener.accept().unwrap();
    let base_seq = syn_ack.seq.wrapping_add(1);
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::None,
        11,
        Some(base_seq),
        WINDOW,
        &[],
    ));

    server.write_all(b"retransmit-me").unwrap();
    let first = h.recv_tcp().await.remove(0);
    assert_eq!(first.seq, base_seq);
    assert_eq!(first.payload, b"retransmit-me");

    // Three duplicate pure ACKs at `base_seq` rewind to `snd_una`.
    for _ in 0..3 {
        h.send(&guest_tcp_frame(
            remote,
            TcpControl::None,
            11,
            Some(base_seq),
            WINDOW,
            &[],
        ));
    }
    let resent = h.recv_tcp().await.remove(0);
    assert_eq!(resent.seq, base_seq);
    assert_eq!(resent.payload, b"retransmit-me");
}

#[async_test]
async fn tcp_connect_failure_resets_guest(driver: DefaultDriver) {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let remote = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut h = Harness::new(driver);
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::Syn,
        500,
        None,
        1000,
        &[],
    ));
    let rst = h.recv_tcp().await.remove(0);
    assert_eq!(rst.control, TcpControl::Rst);
    assert_eq!(rst.ack, Some(501));
    assert_eq!(h.minestrone.flow_counts(), (0, 0));
}

#[async_test]
async fn unknown_flow_segment_is_reset(driver: DefaultDriver) {
    let mut h = Harness::new(driver);
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80);
    h.send(&guest_tcp_frame(
        remote,
        TcpControl::None,
        10,
        Some(77),
        1000,
        b"x",
    ));
    let rst = parse_tcp(&h.link.frames.remove(0));
    assert_eq!(rst.control, TcpControl::Rst);
    assert_eq!(rst.seq, 77);
    assert_eq!(rst.ack, None);
}

#[async_test]
async fn udp_gateway_alias_and_direct_loopback_preserve_source(driver: DefaultDriver) {
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let echo_port = echo.local_addr().unwrap().port();

    let mut h = Harness::new(driver);
    let gw_ip = h.minestrone.params().link.gateway_ip;

    // Flow A addresses the virtual gateway alias (10.0.0.1:port -> 127.0.0.1:port).
    let guest_a = SocketAddrV4::new(*GUEST.ip(), 50001);
    let gw_dst = SocketAddrV4::new(gw_ip, echo_port);
    h.send(&guest_udp_frame(guest_a, gw_dst, b"via-gw"));

    let mut buf = [0u8; 64];
    let (n, peer_a) = echo.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"via-gw");
    echo.send_to(b"reply-gw", peer_a).unwrap();

    let (src_a, dst_a, payload_a) = parse_udp4(&h.recv_raw().await.remove(0));
    assert_eq!(src_a, gw_dst);
    assert_eq!(dst_a, guest_a);
    assert_eq!(payload_a, b"reply-gw");

    // Flow B addresses 127.0.0.1:port directly; reply must keep 127.0.0.1:port.
    let guest_b = SocketAddrV4::new(*GUEST.ip(), 50002);
    let lo_dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo_port);
    h.send(&guest_udp_frame(guest_b, lo_dst, b"direct-lo"));

    let (n, peer_b) = echo.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"direct-lo");
    echo.send_to(b"reply-lo", peer_b).unwrap();

    let (src_b, dst_b, payload_b) = parse_udp4(&h.recv_raw().await.remove(0));
    assert_eq!(src_b, lo_dst);
    assert_eq!(dst_b, guest_b);
    assert_eq!(payload_b, b"reply-lo");
}

#[async_test]
async fn gateway_arp_dhcp_and_ndp(driver: DefaultDriver) {
    let mut h = Harness::new(driver);
    let cfg = h.minestrone.params().link.clone();

    // ARP: answers gateway & other subnet IPs, ignores guest's own IP & off-subnet.
    let arp_req = |target: Ipv4Addr| {
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: GUEST_MAC,
            source_protocol_addr: cfg.client_ip,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: target,
        };
        let eth = EthernetRepr {
            src_addr: GUEST_MAC,
            dst_addr: EthernetAddress::BROADCAST,
            ethertype: EthernetProtocol::Arp,
        };
        let mut buf = vec![0; eth.buffer_len() + arp.buffer_len()];
        let mut frame = EthernetFrame::new_unchecked(&mut buf);
        eth.emit(&mut frame);
        arp.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
        buf
    };
    h.send(&arp_req(cfg.gateway_ip));
    assert_eq!(h.link.frames.len(), 1);
    let reply_bytes = h.link.frames.remove(0);
    let reply = EthernetFrame::new_checked(&reply_bytes).unwrap();
    let ArpRepr::EthernetIpv4 {
        operation,
        source_hardware_addr,
        source_protocol_addr,
        ..
    } = ArpRepr::parse(&ArpPacket::new_checked(reply.payload()).unwrap()).unwrap()
    else {
        panic!("expected ARP reply");
    };
    assert_eq!(operation, ArpOperation::Reply);
    assert_eq!(source_hardware_addr.0, cfg.gateway_mac.0);
    assert_eq!(source_protocol_addr, cfg.gateway_ip);

    h.send(&arp_req(cfg.client_ip));
    assert!(h.link.frames.is_empty());

    // Off-subnet ARP target is also answered with gateway MAC (passt behavior).
    h.send(&arp_req(Ipv4Addr::new(10, 0, 1, 1)));
    assert_eq!(h.link.frames.len(), 1);
    h.link.frames.clear();

    // DHCPv4: Discover produces Offer with configured client IP and router.
    let discover = DhcpRepr {
        message_type: DhcpMessageType::Discover,
        transaction_id: 0x1234_5678,
        secs: 0,
        client_hardware_address: GUEST_MAC,
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: Ipv4Address::UNSPECIFIED,
        server_ip: Ipv4Address::UNSPECIFIED,
        router: None,
        subnet_mask: None,
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: true,
        requested_ip: None,
        client_identifier: None,
        server_identifier: None,
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    let mut dhcp_buf = vec![0; discover.buffer_len().max(300)];
    discover
        .emit(&mut DhcpPacket::new_unchecked(&mut dhcp_buf))
        .unwrap();
    h.send(&guest_udp_frame(
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
        &dhcp_buf,
    ));
    let (_, _, offer_bytes) = parse_udp4(&h.link.frames.remove(0));
    let offer_pkt = DhcpPacket::new_checked(&offer_bytes).unwrap();
    let offer = DhcpRepr::parse(&offer_pkt).unwrap();
    assert_eq!(offer.message_type, DhcpMessageType::Offer);
    assert_eq!(offer.your_ip, cfg.client_ip);
    assert_eq!(offer.router, Some(cfg.gateway_ip));

    // NDP: DAD probe learns guest link-local address; Router Solicitation gets RA.
    let guest_ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let make_ndp = |src: Ipv6Addr, dst: Ipv6Addr, ndp: NdiscRepr<'_>| {
        let ipv6 = Ipv6Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Icmpv6,
            payload_len: ndp.buffer_len(),
            hop_limit: 255,
        };
        let eth = EthernetRepr {
            src_addr: GUEST_MAC,
            dst_addr: EthernetAddress([0x33, 0x33, 0, 0, 0, 2]),
            ethertype: EthernetProtocol::Ipv6,
        };
        let mut buf = vec![0; eth.buffer_len() + ipv6.buffer_len() + ndp.buffer_len()];
        let mut frame = EthernetFrame::new_unchecked(&mut buf);
        eth.emit(&mut frame);
        let mut ipp = Ipv6Packet::new_unchecked(frame.payload_mut());
        ipv6.emit(&mut ipp);
        let mut icmp = Icmpv6Packet::new_unchecked(ipp.payload_mut());
        ndp.emit(&mut icmp);
        icmp.fill_checksum(&src, &dst);
        buf
    };
    let all_routers = Ipv6Address::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
    h.send(&make_ndp(
        Ipv6Addr::UNSPECIFIED,
        all_routers,
        NdiscRepr::NeighborSolicit {
            target_addr: guest_ll,
            lladdr: None,
        },
    ));
    assert!(h.link.frames.is_empty());
    assert_eq!(h.minestrone.params().link.client_ip_ipv6, Some(guest_ll));

    h.send(&make_ndp(
        guest_ll,
        all_routers,
        NdiscRepr::RouterSolicit {
            lladdr: Some(RawHardwareAddress::from(GUEST_MAC)),
        },
    ));
    let ra_bytes = h.link.frames.remove(0);
    let ra_frame = EthernetFrame::new_checked(&ra_bytes).unwrap();
    let ra_ip = Ipv6Packet::new_checked(ra_frame.payload()).unwrap();
    let ra_icmp = Icmpv6Packet::new_checked(ra_ip.payload()).unwrap();
    assert!(matches!(
        NdiscRepr::parse(&ra_icmp).unwrap(),
        NdiscRepr::RouterAdvert {
            prefix_info: Some(_),
            ..
        }
    ));
}

#[async_test]
async fn tcp_batch_writes_data_before_fin(driver: DefaultDriver) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = remote_of(&listener);
    let mut h = Harness::new(driver);
    const WINDOW: u16 = 4096;
    let (mut server, seq, ack) = h.connect(&listener, WINDOW).await;

    let frame = |control: TcpControl, offset: u32, payload: &[u8]| {
        guest_tcp_frame(remote, control, seq + offset, Some(ack), WINDOW, payload)
    };
    h.send_batch(&[
        frame(TcpControl::None, 0, b"abc"),
        frame(TcpControl::None, 3, b"def"),
        frame(TcpControl::None, 3, b"def"),
        frame(TcpControl::Fin, 6, b"ghi"),
    ]);
    let mut received = Vec::new();
    server.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"abcdefghi");
    assert_eq!(h.recv_tcp().await.pop().unwrap().ack, Some(seq + 10));
}

#[async_test]
async fn tcp_partial_write_requests_fast_retransmit(driver: DefaultDriver) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    socket2::SockRef::from(&listener)
        .set_recv_buffer_size(64 * 1024)
        .unwrap();
    let remote = remote_of(&listener);
    let mut h = Harness::new(driver);
    const WINDOW: u16 = 4096;
    let (mut server, seq, ack) = h.connect(&listener, WINDOW).await;

    const FRAME: usize = 60_000;
    const FRAMES: usize = 150;
    let payload = vec![0x5a; FRAME];
    let frames: Vec<_> = (0..FRAMES)
        .map(|i| {
            let seq = seq.wrapping_add((i * FRAME) as u32);
            guest_tcp_frame(remote, TcpControl::None, seq, Some(ack), WINDOW, &payload)
        })
        .collect();
    h.send_batch(&frames);
    let blocked = h.recv_tcp().await.pop().unwrap();
    let accepted = blocked.ack.unwrap().wrapping_sub(seq) as usize;
    assert!(
        accepted > 0 && accepted < FRAME * FRAMES,
        "accepted {accepted}"
    );
    assert_eq!(blocked.window, 0);

    let reader = std::thread::spawn(move || {
        let mut buf = vec![0; 1 << 20];
        let mut total = 0;
        while total < accepted {
            total += server.read(&mut buf).unwrap();
        }
        (server, total)
    });
    let acks = h.recv_tcp().await;
    let (_server, total) = reader.join().unwrap();
    assert_eq!(total, accepted);
    assert_eq!(acks.len(), 4, "window update and three duplicates");
    assert!(acks[0].window > 0);
    for a in &acks {
        assert_eq!(a.ack, blocked.ack);
        assert_eq!(a.window, acks[0].window);
        assert!(a.payload.is_empty());
    }
}
