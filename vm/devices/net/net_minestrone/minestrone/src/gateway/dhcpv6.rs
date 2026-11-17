// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! DHCPv6 (RFC 8415) server for the single guest address.
//!
//! Leases `cfg.assigned_ipv6` with infinite lifetimes in an `IA_NA`, confirms
//! on-link addresses, and answers `Information-Request` messages with the
//! configured IPv6 DNS servers.

use super::MIN_MTU;
use super::ServiceError;
use crate::GuestLink;
use crate::addr::LinkConfig;
use crate::wire::RxMeta;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::EthernetProtocol;
use smoltcp::wire::EthernetRepr;
use smoltcp::wire::IpAddress;
use smoltcp::wire::IpProtocol;
use smoltcp::wire::Ipv6Address;
use smoltcp::wire::Ipv6Packet;
use smoltcp::wire::Ipv6Repr;
use smoltcp::wire::UdpPacket;
use smoltcp::wire::UdpRepr;
use std::net::Ipv6Addr;

pub(crate) const DHCPV6_SERVER_PORT: u16 = 547;
const DHCPV6_CLIENT_PORT: u16 = 546;
const ALL_AGENTS_MULTICAST: Ipv6Address =
    Ipv6Address::from_octets([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2]);

const MSG_SOLICIT: u8 = 1;
const MSG_ADVERTISE: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_CONFIRM: u8 = 4;
const MSG_RENEW: u8 = 5;
const MSG_REBIND: u8 = 6;
const MSG_REPLY: u8 = 7;
const MSG_INFORMATION_REQUEST: u8 = 11;
const OPTION_CLIENT_ID: u16 = 1;
const OPTION_SERVER_ID: u16 = 2;
const OPTION_IA_NA: u16 = 3;
const OPTION_IAADDR: u16 = 5;
const OPTION_STATUS_CODE: u16 = 13;
const OPTION_DNS_SERVERS: u16 = 23;
const STATUS_SUCCESS: u16 = 0;
const STATUS_NOT_ON_LINK: u16 = 4;
const IA_NA_HEADER_LEN: usize = 12;
const INFINITY: u32 = u32::MAX;

struct Request<'a> {
    msg_type: u8,
    transaction_id: [u8; 3],
    client_id: Option<&'a [u8]>,
    server_id: Option<&'a [u8]>,
    ia_na: Option<&'a [u8]>,
}

fn options(mut rest: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), ServiceError>> {
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let Some(([c0, c1, l0, l1], after)) = rest.split_first_chunk::<4>().map(|(h, a)| (*h, a))
        else {
            rest = &[];
            return Some(Err(ServiceError::Malformed));
        };
        let len = u16::from_be_bytes([l0, l1]) as usize;
        let Some(value) = after.get(..len) else {
            rest = &[];
            return Some(Err(ServiceError::Malformed));
        };
        rest = &after[len..];
        Some(Ok((u16::from_be_bytes([c0, c1]), value)))
    })
}

fn parse(msg: &[u8]) -> Result<Request<'_>, ServiceError> {
    let (header, rest) = msg
        .split_first_chunk::<4>()
        .ok_or(ServiceError::Malformed)?;
    let [msg_type, t0, t1, t2] = *header;
    let mut req = Request {
        msg_type,
        transaction_id: [t0, t1, t2],
        client_id: None,
        server_id: None,
        ia_na: None,
    };
    for option in options(rest) {
        let (code, value) = option?;
        match code {
            OPTION_CLIENT_ID => req.client_id = Some(value),
            OPTION_SERVER_ID => req.server_id = Some(value),
            OPTION_IA_NA if req.ia_na.is_none() => {
                if value.len() < IA_NA_HEADER_LEN {
                    return Err(ServiceError::Malformed);
                }
                req.ia_na = Some(value);
            }
            _ => {}
        }
    }
    Ok(req)
}

fn ia_na_matches(ia_na: &[u8], assigned: Ipv6Addr) -> Result<Option<bool>, ServiceError> {
    let mut any = false;
    for option in options(&ia_na[IA_NA_HEADER_LEN..]) {
        let (code, value) = option?;
        if code == OPTION_IAADDR {
            let addr = value.first_chunk::<16>().ok_or(ServiceError::Malformed)?;
            if Ipv6Addr::from(*addr) != assigned {
                return Ok(Some(false));
            }
            any = true;
        }
    }
    Ok(any.then_some(true))
}

fn push_option(buf: &mut Vec<u8>, code: u16, value: &[u8]) {
    buf.extend_from_slice(&code.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

enum Answer {
    Information,
    Lease { iaid: [u8; 4], assigned: Ipv6Addr },
    Status(u16),
}

pub(crate) fn handle_dhcpv6<L: GuestLink + ?Sized>(
    cfg: &LinkConfig,
    client_ip: Ipv6Addr,
    payload: &[u8],
    link: &mut L,
) -> Result<(), ServiceError> {
    let req = parse(payload)?;
    // DUID-LL: type 3, hardware type 1 (Ethernet), gateway MAC.
    let mut duid = [0u8; 10];
    duid[..4].copy_from_slice(&[0x00, 0x03, 0x00, 0x01]);
    duid[4..].copy_from_slice(&cfg.gateway_mac.0);
    let for_us = req.server_id.is_none_or(|id| id == duid.as_slice());
    let iaid = req.ia_na.map(|ia| {
        let mut id = [0u8; 4];
        id.copy_from_slice(&ia[..4]);
        id
    });

    let (msg_type, answer) = match req.msg_type {
        MSG_INFORMATION_REQUEST if for_us => (MSG_REPLY, Answer::Information),
        MSG_SOLICIT | MSG_REBIND | MSG_CONFIRM if req.server_id.is_some() => return Ok(()),
        MSG_REQUEST | MSG_RENEW if req.server_id.is_none() || !for_us => return Ok(()),
        MSG_SOLICIT | MSG_REQUEST | MSG_RENEW | MSG_REBIND => {
            let (Some(assigned), Some(iaid)) = (cfg.assigned_ipv6, iaid) else {
                return Ok(());
            };
            let msg_type = if req.msg_type == MSG_SOLICIT {
                MSG_ADVERTISE
            } else {
                MSG_REPLY
            };
            (msg_type, Answer::Lease { iaid, assigned })
        }
        MSG_CONFIRM => {
            let (Some(assigned), Some(ia_na)) = (cfg.assigned_ipv6, req.ia_na) else {
                return Ok(());
            };
            let status = match ia_na_matches(ia_na, assigned)? {
                None => return Ok(()),
                Some(true) => STATUS_SUCCESS,
                Some(false) => STATUS_NOT_ON_LINK,
            };
            (MSG_REPLY, Answer::Status(status))
        }
        MSG_INFORMATION_REQUEST => return Ok(()),
        ty => return Err(ServiceError::UnsupportedDhcpv6(ty)),
    };
    if !matches!(answer, Answer::Information) && req.client_id.is_none() {
        return Err(ServiceError::Malformed);
    }

    let mut reply = vec![msg_type];
    reply.extend_from_slice(&req.transaction_id);
    if let Some(client_id) = req.client_id {
        push_option(&mut reply, OPTION_CLIENT_ID, client_id);
    }
    push_option(&mut reply, OPTION_SERVER_ID, &duid);
    match answer {
        Answer::Information => {}
        Answer::Lease { iaid, assigned } => {
            let mut iaaddr = [0u8; 24];
            iaaddr[..16].copy_from_slice(&assigned.octets());
            iaaddr[16..20].copy_from_slice(&INFINITY.to_be_bytes());
            iaaddr[20..24].copy_from_slice(&INFINITY.to_be_bytes());
            let mut ia_na = Vec::with_capacity(IA_NA_HEADER_LEN + 4 + iaaddr.len());
            ia_na.extend_from_slice(&iaid);
            ia_na.extend_from_slice(&INFINITY.to_be_bytes());
            ia_na.extend_from_slice(&INFINITY.to_be_bytes());
            push_option(&mut ia_na, OPTION_IAADDR, &iaaddr);
            push_option(&mut reply, OPTION_IA_NA, &ia_na);
        }
        Answer::Status(code) => push_option(&mut reply, OPTION_STATUS_CODE, &code.to_be_bytes()),
    }
    let dns: Vec<u8> = cfg
        .filtered_ipv6_nameservers()
        .flat_map(|a| a.octets())
        .collect();
    if !dns.is_empty() {
        push_option(&mut reply, OPTION_DNS_SERVERS, &dns);
    }

    let udp = UdpRepr {
        src_port: DHCPV6_SERVER_PORT,
        dst_port: DHCPV6_CLIENT_PORT,
    };
    let dst_addr = if client_ip.is_unspecified() {
        ALL_AGENTS_MULTICAST
    } else {
        client_ip
    };
    let ipv6 = Ipv6Repr {
        src_addr: cfg.gateway_link_local_ipv6,
        dst_addr,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + reply.len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: EthernetAddress(cfg.gateway_mac.0),
        dst_addr: EthernetAddress(cfg.client_mac.0),
        ethertype: EthernetProtocol::Ipv6,
    };
    let len = eth.buffer_len() + ipv6.buffer_len() + udp.header_len() + reply.len();
    if len > MIN_MTU {
        return Err(ServiceError::Malformed);
    }

    let mut buffer = [0; MIN_MTU];
    let mut eth_frame = EthernetFrame::new_unchecked(&mut buffer[..]);
    eth.emit(&mut eth_frame);
    let mut ipv6_packet = Ipv6Packet::new_unchecked(eth_frame.payload_mut());
    ipv6.emit(&mut ipv6_packet);
    udp.emit(
        &mut UdpPacket::new_unchecked(ipv6_packet.payload_mut()),
        &IpAddress::Ipv6(ipv6.src_addr),
        &IpAddress::Ipv6(ipv6.dst_addr),
        reply.len(),
        |p| p[..reply.len()].copy_from_slice(&reply),
        &ChecksumCapabilities::default(),
    );
    link.send_frame(&buffer[..len], &RxMeta::NONE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::MacAddress;
    use std::net::Ipv4Addr;
    use test_with_tracing::test;

    const CLIENT_DUID: &[u8] = &[0, 3, 0, 1, 0, 0x15, 0x5d, 1, 2, 3];
    const IAID: [u8; 4] = [0, 0, 0, 7];

    fn assigned() -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x123)
    }

    fn config() -> LinkConfig {
        LinkConfig {
            mtu: 1500,
            gateway_mac: MacAddress([0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55]),
            gateway_ip: Ipv4Addr::new(10, 0, 0, 1),
            client_mac: MacAddress([0, 0x15, 0x5d, 1, 2, 3]),
            client_ip: Ipv4Addr::new(10, 0, 0, 2),
            net_mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway_link_local_ipv6: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            assigned_ipv6: Some(assigned()),
            client_ip_ipv6: None,
            client_ip_ipv6_routable: None,
            nameservers: Vec::new(),
        }
    }

    #[derive(Default)]
    struct Capture(Vec<Vec<u8>>);

    impl GuestLink for Capture {
        fn send_frame_segments(&mut self, segments: &[&[u8]], _: &RxMeta) {
            self.0.push(segments.concat());
        }

        fn max_frame_len(&mut self) -> usize {
            MIN_MTU
        }
    }

    fn message(msg_type: u8, opts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut msg = vec![msg_type, 1, 2, 3];
        for (code, value) in opts {
            push_option(&mut msg, *code, value);
        }
        msg
    }

    fn ia_na(addrs: &[Ipv6Addr]) -> Vec<u8> {
        let mut ia = IAID.to_vec();
        ia.extend_from_slice(&[0; 8]);
        for addr in addrs {
            let mut iaaddr = addr.octets().to_vec();
            iaaddr.extend_from_slice(&[0; 8]);
            push_option(&mut ia, OPTION_IAADDR, &iaaddr);
        }
        ia
    }

    fn exchange(cfg: &LinkConfig, msg: &[u8]) -> Option<(u8, Vec<(u16, Vec<u8>)>)> {
        let mut sink = Capture::default();
        let client = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        handle_dhcpv6(cfg, client, msg, &mut sink).unwrap();
        let frame = sink.0.pop()?;
        let eth = EthernetFrame::new_checked(&frame[..]).unwrap();
        let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        let (&[msg_type, ..], rest) = udp.payload().split_at(4) else {
            panic!("short reply");
        };
        assert_eq!(&udp.payload()[1..4], &msg[1..4]);
        let parsed = options(rest)
            .map(|o| o.map(|(c, v)| (c, v.to_vec())))
            .collect::<Result<_, _>>()
            .unwrap();
        Some((msg_type, parsed))
    }

    fn opt(opts: &[(u16, Vec<u8>)], code: u16) -> Option<&[u8]> {
        opts.iter().find(|(c, _)| *c == code).map(|(_, v)| &v[..])
    }

    #[test]
    fn parse_captured_information_request() {
        let hex = "0b1c57ca0008000200000001000e0001000130adec9800155d300e150010000e0000013700084d53465420352e30000600080011001700180020";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let req = parse(&bytes).unwrap();
        assert_eq!(req.msg_type, MSG_INFORMATION_REQUEST);
        assert_eq!(req.transaction_id, [0x1c, 0x57, 0xca]);
        assert_eq!(
            req.client_id.unwrap(),
            [
                0, 1, 0, 1, 0x30, 0xad, 0xec, 0x98, 0, 0x15, 0x5d, 0x30, 0x0e, 0x15
            ]
        );
    }

    #[test]
    fn solicit_and_request_lease_the_assigned_address() {
        let cfg = config();
        let solicit = message(
            MSG_SOLICIT,
            &[
                (OPTION_CLIENT_ID, CLIENT_DUID.to_vec()),
                (OPTION_IA_NA, ia_na(&[])),
            ],
        );
        let (msg_type, opts) = exchange(&cfg, &solicit).unwrap();
        assert_eq!(msg_type, MSG_ADVERTISE);
        assert_eq!(opt(&opts, OPTION_CLIENT_ID), Some(CLIENT_DUID));
        let ia = opt(&opts, OPTION_IA_NA).unwrap();
        assert_eq!(ia[..4], IAID);
        assert_eq!(ia[4..12], [0xff; 8]);
        let (code, iaaddr) = options(&ia[IA_NA_HEADER_LEN..]).next().unwrap().unwrap();
        assert_eq!(code, OPTION_IAADDR);
        assert_eq!(iaaddr[..16], assigned().octets());
        assert_eq!(iaaddr[16..24], [0xff; 8]);

        let server_id = opt(&opts, OPTION_SERVER_ID).unwrap().to_vec();
        let request = |sid: Vec<u8>| {
            message(
                MSG_REQUEST,
                &[
                    (OPTION_CLIENT_ID, CLIENT_DUID.to_vec()),
                    (OPTION_SERVER_ID, sid),
                    (OPTION_IA_NA, ia_na(&[assigned()])),
                ],
            )
        };
        let (msg_type, opts) = exchange(&cfg, &request(server_id)).unwrap();
        assert_eq!(msg_type, MSG_REPLY);
        assert!(opt(&opts, OPTION_IA_NA).is_some());
        assert!(exchange(&cfg, &request(vec![0, 3, 0, 1, 1, 2, 3, 4, 5, 6])).is_none());
    }

    #[test]
    fn confirm_reports_whether_addresses_are_on_link() {
        let cfg = config();
        let confirm = |addrs: &[Ipv6Addr]| {
            message(
                MSG_CONFIRM,
                &[
                    (OPTION_CLIENT_ID, CLIENT_DUID.to_vec()),
                    (OPTION_IA_NA, ia_na(addrs)),
                ],
            )
        };
        let status = |addrs: &[Ipv6Addr]| {
            let (msg_type, opts) = exchange(&cfg, &confirm(addrs))?;
            assert_eq!(msg_type, MSG_REPLY);
            Some(opt(&opts, OPTION_STATUS_CODE).unwrap().to_vec())
        };
        assert_eq!(
            status(&[assigned()]),
            Some(STATUS_SUCCESS.to_be_bytes().to_vec())
        );
        let other = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        assert_eq!(
            status(&[other]),
            Some(STATUS_NOT_ON_LINK.to_be_bytes().to_vec())
        );
        assert_eq!(status(&[]), None);
    }

    #[test]
    fn without_an_address_only_information_requests_are_answered() {
        let mut cfg = config();
        cfg.assigned_ipv6 = None;
        let solicit = message(
            MSG_SOLICIT,
            &[
                (OPTION_CLIENT_ID, CLIENT_DUID.to_vec()),
                (OPTION_IA_NA, ia_na(&[])),
            ],
        );
        assert!(exchange(&cfg, &solicit).is_none());
        let info = message(MSG_INFORMATION_REQUEST, &[]);
        assert_eq!(exchange(&cfg, &info).unwrap().0, MSG_REPLY);
    }

    #[test]
    fn truncated_options_are_rejected() {
        let msg = [MSG_INFORMATION_REQUEST, 0, 0, 1, 0, 1, 0, 8, 1, 2];
        for len in 0..msg.len() {
            let r = parse(&msg[..len]);
            assert_eq!(r.is_ok(), len == 4, "len {len}");
        }
    }
}
