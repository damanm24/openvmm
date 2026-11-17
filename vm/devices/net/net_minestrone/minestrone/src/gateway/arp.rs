// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ARP responder: answers requests for any address other than the guest's own
//! with the gateway's MAC address so all IPv4 traffic routes through the
//! translator.

use super::MIN_MTU;
use super::ServiceError;
use crate::GuestLink;
use crate::addr::LinkConfig;
use crate::addr::MacAddress;
use crate::wire::RxMeta;
use smoltcp::wire::ArpOperation;
use smoltcp::wire::ArpPacket;
use smoltcp::wire::ArpRepr;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::EthernetProtocol;
use smoltcp::wire::EthernetRepr;

pub(crate) fn handle_arp<L: GuestLink + ?Sized>(
    cfg: &LinkConfig,
    src_mac: MacAddress,
    payload: &[u8],
    link: &mut L,
) -> Result<(), ServiceError> {
    let arp = ArpRepr::parse(&ArpPacket::new_checked(payload)?)?;
    let ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr,
        source_protocol_addr,
        target_protocol_addr,
        ..
    } = arp
    else {
        return Err(ServiceError::UnsupportedArp);
    };

    if cfg.client_ip == target_protocol_addr
        // Ignore gratuitous announcements, but answer DAD probes from 0.0.0.0.
        || (source_protocol_addr == target_protocol_addr && !source_protocol_addr.is_unspecified())
    {
        return Ok(());
    }

    let gateway_mac = EthernetAddress(cfg.gateway_mac.0);
    let e_repr = EthernetRepr {
        src_addr: gateway_mac,
        dst_addr: EthernetAddress(src_mac.0),
        ethertype: EthernetProtocol::Arp,
    };
    let arp_repr = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr: gateway_mac,
        source_protocol_addr: target_protocol_addr,
        target_hardware_addr: source_hardware_addr,
        target_protocol_addr: source_protocol_addr,
    };
    let mut buffer = [0; MIN_MTU];
    let mut response = EthernetFrame::new_unchecked(&mut buffer[..]);
    e_repr.emit(&mut response);
    arp_repr.emit(&mut ArpPacket::new_unchecked(response.payload_mut()));
    let len = e_repr.buffer_len() + arp_repr.buffer_len();
    link.send_frame(&buffer[..len], &RxMeta::NONE);
    Ok(())
}
