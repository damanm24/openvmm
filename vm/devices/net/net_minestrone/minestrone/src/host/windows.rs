// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host network discovery on Windows, from the IP Helper API.
//!
//! The template interface is the one Windows routes a non-local destination
//! through. The guest is given the source address Windows would use for it,
//! and the route's next hop as its gateway.

// UNSAFETY: IP Helper calls with live, appropriately sized buffers.
#![expect(unsafe_code)]

use super::HostIpv4;
use super::HostIpv6;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::FreeMibTable;
use windows_sys::Win32::NetworkManagement::IpHelper::GetBestRoute2;
use windows_sys::Win32::NetworkManagement::IpHelper::GetUnicastIpAddressTable;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_TABLE;
use windows_sys::Win32::Networking::WinSock::ADDRESS_FAMILY;
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::Networking::WinSock::AF_INET6;
use windows_sys::Win32::Networking::WinSock::IN_ADDR;
use windows_sys::Win32::Networking::WinSock::IN_ADDR_0;
use windows_sys::Win32::Networking::WinSock::IN6_ADDR;
use windows_sys::Win32::Networking::WinSock::IN6_ADDR_0;
use windows_sys::Win32::Networking::WinSock::IpDadStateDeprecated;
use windows_sys::Win32::Networking::WinSock::IpDadStatePreferred;
use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;

/// Documentation addresses, which only a default route reaches.
const PROBE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PROBE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// A host interface address.
struct UnicastAddress {
    addr: IpAddr,
    interface_index: u32,
    prefix_len: u8,
    /// Usable as a source address: preferred and not skipped as a source.
    preferred: bool,
}

pub(super) fn ipv4() -> Option<HostIpv4> {
    let (route, source) = best_route(PROBE_V4.into())?;
    let (IpAddr::V4(addr), IpAddr::V4(gateway)) = (source, from_sockaddr(&route.NextHop)?) else {
        return None;
    };
    if addr.is_unspecified() || addr.is_loopback() {
        return None;
    }
    let prefix_len = unicast_addresses(AF_INET)?
        .into_iter()
        .find(|a| a.interface_index == route.InterfaceIndex && a.addr == IpAddr::V4(addr))?
        .prefix_len;
    Some(HostIpv4 {
        addr,
        prefix_len,
        gateway,
    })
}

pub(super) fn ipv6() -> Option<HostIpv6> {
    let (route, source) = best_route(PROBE_V6.into())?;
    let (IpAddr::V6(addr), IpAddr::V6(gateway)) = (source, from_sockaddr(&route.NextHop)?) else {
        return None;
    };
    if addr.is_unspecified() || addr.is_loopback() || addr.is_unicast_link_local() {
        return None;
    }
    let gateway_link_local = if gateway.is_unicast_link_local() {
        gateway
    } else {
        unicast_addresses(AF_INET6)?
            .into_iter()
            .filter(|a| a.interface_index == route.InterfaceIndex && a.preferred)
            .find_map(|a| match a.addr {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(v6),
                _ => None,
            })?
    };
    Some(HostIpv6 {
        addr,
        gateway,
        interface_index: route.InterfaceIndex,
        gateway_link_local,
    })
}

/// Returns the route Windows uses to reach `dst`, and the source address it
/// would choose.
fn best_route(dst: IpAddr) -> Option<(MIB_IPFORWARD_ROW2, IpAddr)> {
    let dst = to_sockaddr(dst);
    // SAFETY: these are plain-data structs and unions, valid when zeroed.
    let (mut route, mut source): (MIB_IPFORWARD_ROW2, SOCKADDR_INET) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    // SAFETY: all pointers are null or point to live values of the expected
    // types.
    let r = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dst,
            0,
            &mut route,
            &mut source,
        )
    };
    if r != NO_ERROR {
        tracing::debug!(
            error = &std::io::Error::from_raw_os_error(r as i32) as &dyn std::error::Error,
            "no host route for network mirroring"
        );
        return None;
    }
    Some((route, from_sockaddr(&source)?))
}

/// Returns the host's current unicast addresses of `family`.
fn unicast_addresses(family: ADDRESS_FAMILY) -> Option<Vec<UnicastAddress>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: `table` receives a pointer to a table allocated by the call.
    let r = unsafe { GetUnicastIpAddressTable(family, &mut table) };
    if r != NO_ERROR {
        tracing::warn!(
            error = &std::io::Error::from_raw_os_error(r as i32) as &dyn std::error::Error,
            "failed to discover host interface addresses"
        );
        return None;
    }
    // SAFETY: on success the table holds `NumEntries` rows, and remains
    // valid until freed below.
    let rows: &[MIB_UNICASTIPADDRESS_ROW] = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let addrs = rows
        .iter()
        .filter(|row| row.DadState != IpDadStateDeprecated)
        .filter_map(|row| {
            Some(UnicastAddress {
                addr: from_sockaddr(&row.Address)?,
                interface_index: row.InterfaceIndex,
                prefix_len: row.OnLinkPrefixLength,
                preferred: row.DadState == IpDadStatePreferred && !row.SkipAsSource,
            })
        })
        .collect();
    // SAFETY: the table was allocated by GetUnicastIpAddressTable and is no
    // longer referenced.
    unsafe { FreeMibTable(table.cast()) };
    Some(addrs)
}

fn to_sockaddr(addr: IpAddr) -> SOCKADDR_INET {
    // SAFETY: SOCKADDR_INET is a plain-data union, valid when zeroed.
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match addr {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr = IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(v4.octets()),
                },
            };
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr = IN6_ADDR {
                u: IN6_ADDR_0 { Byte: v6.octets() },
            };
        }
    }
    sa
}

fn from_sockaddr(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: every variant starts with the address family, and the variant
    // read matches it.
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}
