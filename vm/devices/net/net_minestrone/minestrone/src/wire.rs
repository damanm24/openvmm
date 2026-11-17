// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Single-pass Ethernet/IP/L4 frame decoding and zero-allocation frame
//! emission.
//!
//! All `smoltcp::wire` framing for routed traffic is confined here so the rest
//! of the crate operates on domain types.

use crate::DropReason;
use crate::FlowProtocol;
use crate::GuestLink;
use crate::addr::GuestAddr;
use crate::addr::LinkConfig;
use crate::addr::MacAddress;
use crate::addr::WirePeerAddr;
use crate::gateway::DHCP_SERVER_PORT;
use crate::gateway::DHCPV6_SERVER_PORT;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::ETHERNET_HEADER_LEN;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::EthernetProtocol;
use smoltcp::wire::EthernetRepr;
use smoltcp::wire::IPV4_HEADER_LEN;
use smoltcp::wire::IPV6_HEADER_LEN;
use smoltcp::wire::Icmpv6Message;
use smoltcp::wire::Icmpv6Packet;
use smoltcp::wire::IpAddress;
use smoltcp::wire::IpProtocol;
use smoltcp::wire::IpRepr;
use smoltcp::wire::Ipv4Packet;
use smoltcp::wire::Ipv6Packet;
use smoltcp::wire::TcpPacket;
use smoltcp::wire::TcpRepr;
use smoltcp::wire::UdpPacket;
use smoltcp::wire::checksum;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;

/// Largest TCP header (with options) emitted.
pub(crate) const MAX_TCP_HEADER_LEN: usize = 60;
/// Largest L2 + L3 header emitted.
const MAX_L3_HEADER_LEN: usize = ETHERNET_HEADER_LEN + IPV6_HEADER_LEN;

/// Transmit offload flags describing a frame received from the guest NIC.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct TxChecksum {
    /// Guest offloaded IPv4 header checksum computation; skip verification.
    pub ipv4: bool,
    /// Guest offloaded TCP checksum computation; skip verification.
    pub tcp: bool,
    /// Guest offloaded UDP checksum computation; skip verification.
    pub udp: bool,
    /// Guest sent a TCP segmentation offload superframe with this MSS.
    pub tso: Option<u16>,
    /// Guest sent a UDP segmentation offload superframe with this segment size.
    pub gso: Option<u16>,
}

/// Receive metadata describing a frame delivered to the guest NIC.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct RxMeta {
    /// True when the frame carries an IPv4 header with a valid checksum.
    pub ipv4_checksum_good: bool,
    /// Transport-layer metadata when the frame carries TCP or UDP.
    pub l4: Option<RxL4Meta>,
}

impl RxMeta {
    /// Plain L2/control frame with no IPv4/L4 offload metadata.
    pub const NONE: Self = Self {
        ipv4_checksum_good: false,
        l4: None,
    };
}

/// Transport-layer metadata for a frame delivered to the guest NIC.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RxL4Meta {
    /// Transport protocol.
    pub protocol: FlowProtocol,
    /// Byte offset of the L4 header from the start of the Ethernet frame.
    pub header_offset: u16,
    /// Byte length of the L4 header.
    pub header_len: u16,
    /// True when the L4 checksum field holds only the uncomplemented
    /// pseudo-header sum for the guest NIC to complete.
    pub checksum_partial: bool,
    /// For TCP GSO superframes, the per-segment MSS.
    pub gso_mss: Option<u16>,
}

/// Classified result of parsing one guest Ethernet frame in a single pass.
pub(crate) enum InboundPacket<'a> {
    Arp {
        src_mac: MacAddress,
        payload: &'a [u8],
    },
    Dhcpv4 {
        payload: &'a [u8],
    },
    Dhcpv6 {
        src_ip: Ipv6Addr,
        payload: &'a [u8],
    },
    Ndp {
        src_mac: MacAddress,
        src_ip: Ipv6Addr,
        payload: &'a [u8],
    },
    Tcp {
        guest: GuestAddr,
        peer: WirePeerAddr,
        segment: TcpRepr<'a>,
    },
    Udp {
        guest: GuestAddr,
        peer: WirePeerAddr,
        payload: &'a [u8],
    },
}

/// Decodes and classifies a guest Ethernet frame in one pass.
pub(crate) fn decode<'a>(
    frame: &'a [u8],
    checksum: &TxChecksum,
) -> Result<InboundPacket<'a>, DropReason> {
    let eth_frame = EthernetFrame::new_checked(frame)?;
    let eth = EthernetRepr::parse(&eth_frame)?;
    let src_mac = MacAddress(eth.src_addr.0);
    let payload = eth_frame.payload();

    match eth.ethertype {
        EthernetProtocol::Arp => Ok(InboundPacket::Arp { src_mac, payload }),
        EthernetProtocol::Ipv4 => decode_ipv4(payload, checksum),
        EthernetProtocol::Ipv6 => decode_ipv6(src_mac, payload, checksum),
        other => Err(DropReason::UnsupportedEthertype(other.into())),
    }
}

fn decode_ipv4<'a>(
    payload: &'a [u8],
    checksum: &TxChecksum,
) -> Result<InboundPacket<'a>, DropReason> {
    let ip = Ipv4Packet::new_unchecked(payload);
    if payload.len() < IPV4_HEADER_LEN || ip.version() != 4 {
        return Err(DropReason::Malformed);
    }
    let header_len = usize::from(ip.header_len());
    let total_len = if checksum.tso.is_some() || checksum.gso.is_some() {
        payload.len()
    } else {
        usize::from(ip.total_len())
    };
    if header_len < IPV4_HEADER_LEN || total_len < header_len || payload.len() < total_len {
        return Err(DropReason::Malformed);
    }
    if ip.more_frags() || ip.frag_offset() != 0 {
        return Err(DropReason::FragmentedPacket);
    }
    if !checksum.ipv4 && !ip.verify_checksum() {
        return Err(DropReason::Checksum);
    }
    let src = IpAddr::V4(ip.src_addr());
    let dst = IpAddr::V4(ip.dst_addr());
    let l4 = &payload[header_len..total_len];

    match ip.next_header() {
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(l4)?;
            // A zero UDP checksum over IPv4 means none was computed (RFC 768).
            if !checksum.udp
                && udp.checksum() != 0
                && !udp.verify_checksum(&IpAddress::from(src), &IpAddress::from(dst))
            {
                return Err(DropReason::Checksum);
            }
            if udp.dst_port() == DHCP_SERVER_PORT {
                return Ok(InboundPacket::Dhcpv4 {
                    payload: udp.payload(),
                });
            }
            Ok(InboundPacket::Udp {
                guest: GuestAddr(SocketAddr::new(src, udp.src_port())),
                peer: WirePeerAddr(SocketAddr::new(dst, udp.dst_port())),
                payload: udp.payload(),
            })
        }
        IpProtocol::Tcp => decode_tcp(src, dst, l4, checksum),
        other => Err(DropReason::UnsupportedIpProtocol(other.into())),
    }
}

fn decode_ipv6<'a>(
    src_mac: MacAddress,
    payload: &'a [u8],
    checksum: &TxChecksum,
) -> Result<InboundPacket<'a>, DropReason> {
    let ip = Ipv6Packet::new_unchecked(payload);
    if payload.len() < IPV6_HEADER_LEN || ip.version() != 6 {
        return Err(DropReason::Malformed);
    }
    let total_len = if checksum.tso.is_some() || checksum.gso.is_some() {
        payload.len()
    } else {
        IPV6_HEADER_LEN + usize::from(ip.payload_len())
    };
    if payload.len() < total_len {
        return Err(DropReason::Malformed);
    }
    let src_v6 = ip.src_addr();
    let src = IpAddr::V6(src_v6);
    let dst = IpAddr::V6(ip.dst_addr());
    let l4 = &payload[IPV6_HEADER_LEN..total_len];

    match ip.next_header() {
        IpProtocol::Ipv6Frag => Err(DropReason::FragmentedPacket),
        IpProtocol::Icmpv6 => {
            let icmp = Icmpv6Packet::new_checked(l4)?;
            let is_ndp = matches!(
                icmp.msg_type(),
                Icmpv6Message::RouterSolicit
                    | Icmpv6Message::RouterAdvert
                    | Icmpv6Message::NeighborSolicit
                    | Icmpv6Message::NeighborAdvert
                    | Icmpv6Message::Redirect
            );
            if !is_ndp {
                return Err(DropReason::UnsupportedIpProtocol(IpProtocol::Icmpv6.into()));
            }
            // RFC 4861: NDP messages must not have been forwarded.
            if ip.hop_limit() != 255 {
                return Err(DropReason::Malformed);
            }
            Ok(InboundPacket::Ndp {
                src_mac,
                src_ip: src_v6,
                payload: l4,
            })
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(l4)?;
            if !checksum.udp && !udp.verify_checksum(&IpAddress::from(src), &IpAddress::from(dst)) {
                return Err(DropReason::Checksum);
            }
            if udp.dst_port() == DHCPV6_SERVER_PORT {
                return Ok(InboundPacket::Dhcpv6 {
                    src_ip: src_v6,
                    payload: udp.payload(),
                });
            }
            Ok(InboundPacket::Udp {
                guest: GuestAddr(SocketAddr::new(src, udp.src_port())),
                peer: WirePeerAddr(SocketAddr::new(dst, udp.dst_port())),
                payload: udp.payload(),
            })
        }
        IpProtocol::Tcp => decode_tcp(src, dst, l4, checksum),
        other => Err(DropReason::UnsupportedIpProtocol(other.into())),
    }
}

fn decode_tcp<'a>(
    src: IpAddr,
    dst: IpAddr,
    l4: &'a [u8],
    checksum: &TxChecksum,
) -> Result<InboundPacket<'a>, DropReason> {
    let packet = TcpPacket::new_checked(l4)?;
    let (src_ip, dst_ip) = (IpAddress::from(src), IpAddress::from(dst));
    if !checksum.tcp && !packet.verify_checksum(&src_ip, &dst_ip) {
        return Err(DropReason::Checksum);
    }
    let segment = TcpRepr::parse(&packet, &src_ip, &dst_ip, &ChecksumCapabilities::ignored())?;
    Ok(InboundPacket::Tcp {
        guest: GuestAddr(SocketAddr::new(src, segment.src_port)),
        peer: WirePeerAddr(SocketAddr::new(dst, segment.dst_port)),
        segment,
    })
}

/// Returns the Ethernet + IP header length for a guest address family.
pub(crate) fn l3_header_len(addr: GuestAddr) -> usize {
    ETHERNET_HEADER_LEN
        + match addr.0 {
            SocketAddr::V4(_) => IPV4_HEADER_LEN,
            SocketAddr::V6(_) => IPV6_HEADER_LEN,
        }
}

/// Ephemeral bundle of guest link + link config for emitting frames without
/// threading parameters through every helper.
pub(crate) struct Emitter<'a, L: ?Sized> {
    pub cfg: &'a LinkConfig,
    pub link: &'a mut L,
}

impl<L: GuestLink + ?Sized> Emitter<'_, L> {
    pub fn max_frame_len(&mut self) -> usize {
        self.link.max_frame_len()
    }

    pub fn rx_gso_supported(&self, ipv6: bool) -> bool {
        let offloads = self.link.rx_offloads();
        offloads.checksum
            && if ipv6 {
                offloads.tcp_v6_gso
            } else {
                offloads.tcp_v4_gso
            }
    }

    /// Emits a TCP or UDP frame from `peer` (as the guest sees it) to `guest`.
    ///
    /// `l4_header` must have a zero checksum field. The checksum is computed
    /// here on the stack (or left as the pseudo-header partial sum when
    /// offloaded). `payload` may contain at most two slices (e.g. a wrapped
    /// ring slice pair).
    pub fn send_l4(
        &mut self,
        peer: WirePeerAddr,
        guest: GuestAddr,
        protocol: FlowProtocol,
        l4_header: &[u8],
        payload: &[&[u8]],
        gso_mss: Option<u16>,
    ) {
        let payload_len: usize = payload.iter().map(|p| p.len()).sum();
        let l4_len = l4_header.len() + payload_len;
        let (src_ip, dst_ip) = (IpAddress::from(peer.0.ip()), IpAddress::from(guest.0.ip()));
        let (ethertype, is_ipv4) = match guest.0 {
            SocketAddr::V4(_) => (EthernetProtocol::Ipv4, true),
            SocketAddr::V6(_) => (EthernetProtocol::Ipv6, false),
        };
        let (ip_proto, checksum_offset) = match protocol {
            FlowProtocol::Tcp => (IpProtocol::Tcp, 16),
            FlowProtocol::Udp => (IpProtocol::Udp, 6),
        };
        let ip = IpRepr::new(src_ip, dst_ip, ip_proto, l4_len, 64);

        let mut buf = [0u8; MAX_L3_HEADER_LEN + MAX_TCP_HEADER_LEN];
        let mut eth = EthernetFrame::new_unchecked(&mut buf[..]);
        eth.set_dst_addr(EthernetAddress(self.cfg.client_mac.0));
        eth.set_src_addr(EthernetAddress(self.cfg.gateway_mac.0));
        eth.set_ethertype(ethertype);
        let l3_len = ETHERNET_HEADER_LEN + ip.header_len();
        ip.emit(
            &mut buf[ETHERNET_HEADER_LEN..l3_len],
            &ChecksumCapabilities::default(),
        );
        let header_len = l3_len + l4_header.len();
        buf[l3_len..header_len].copy_from_slice(l4_header);

        let partial = gso_mss.is_some() || self.link.rx_offloads().checksum;
        let pseudo = checksum::pseudo_header(&src_ip, &dst_ip, ip_proto, l4_len as u32);
        let sum = if partial {
            pseudo
        } else {
            let mut acc = u32::from(pseudo) + u32::from(checksum::data(l4_header));
            // Transport headers have even length, so only payload segments can
            // shift the 16-bit alignment of subsequent segments.
            let mut odd = false;
            for p in payload {
                let s = checksum::data(p);
                acc += u32::from(if odd { s.swap_bytes() } else { s });
                odd ^= p.len() % 2 == 1;
            }
            while (acc >> 16) != 0 {
                acc = (acc & 0xffff) + (acc >> 16);
            }
            match !(acc as u16) {
                // RFC 768: a computed UDP checksum of zero is sent as all ones.
                0 if protocol == FlowProtocol::Udp => 0xffff,
                s => s,
            }
        };
        buf[l3_len + checksum_offset..l3_len + checksum_offset + 2]
            .copy_from_slice(&sum.to_be_bytes());

        let meta = RxMeta {
            ipv4_checksum_good: is_ipv4,
            l4: Some(RxL4Meta {
                protocol,
                header_offset: l3_len as u16,
                header_len: l4_header.len() as u16,
                checksum_partial: partial,
                gso_mss,
            }),
        };
        match payload {
            [] => self.link.send_frame_segments(&[&buf[..header_len]], &meta),
            [a] => self
                .link
                .send_frame_segments(&[&buf[..header_len], a], &meta),
            [a, b] => self
                .link
                .send_frame_segments(&[&buf[..header_len], a, b], &meta),
            _ => unreachable!("send_l4 takes at most two payload segments"),
        }
    }
}
