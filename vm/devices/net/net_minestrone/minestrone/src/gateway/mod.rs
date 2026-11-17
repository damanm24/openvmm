// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtual-gateway link services: ARP, DHCPv4, DHCPv6, and NDP.
//!
//! Each handler is a stateless function operating on [`LinkConfig`] (except
//! NDP, which records the guest's SLAAC addresses observed during Duplicate
//! Address Detection) and writing replies directly to a [`GuestLink`].

mod arp;
mod dhcp;
mod dhcpv6;
mod ndp;

pub(crate) use arp::handle_arp;
pub(crate) use dhcp::DHCP_SERVER_PORT;
pub(crate) use dhcp::handle_dhcp;
pub(crate) use dhcpv6::DHCPV6_SERVER_PORT;
pub(crate) use dhcpv6::handle_dhcpv6;
pub(crate) use ndp::handle_ndp;

use thiserror::Error;

/// Largest standard Ethernet frame without FCS; all gateway replies fit.
pub(crate) const MIN_MTU: usize = 1514;

/// An error handling a frame addressed to a virtual-gateway service.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// The frame could not be parsed.
    #[error("malformed packet")]
    Packet(#[from] smoltcp::wire::Error),
    /// The frame parsed but is invalid for the service.
    #[error("invalid service message")]
    Malformed,
    /// The ARP operation is not supported.
    #[error("unsupported arp operation")]
    UnsupportedArp,
    /// The DHCPv4 message type is not supported.
    #[error("unsupported dhcp message type {0:?}")]
    UnsupportedDhcp(smoltcp::wire::DhcpMessageType),
    /// The DHCPv6 message type is not supported.
    #[error("unsupported dhcpv6 message type {0}")]
    UnsupportedDhcpv6(u8),
}
