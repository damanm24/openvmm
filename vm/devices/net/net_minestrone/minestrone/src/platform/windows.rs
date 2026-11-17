// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows platform implementation.
//!
//! * **Host discovery:** IP Helper API (`GetBestRoute2`,
//!   `GetUnicastIpAddressTable`, `GetAdaptersAddresses`).
//! * **TCP RX:** [`RingRx`] (bounded userspace ring).
//! * **TCP TX:** Fixed 4 MiB send/receive buffers, `SIO_TCP_INFO`
//!   (`TCP_INFO_v1`) write/ack accounting, write capping to free space, and
//!   half-drained window reopening on the 1 ms timer.

// UNSAFETY: IP Helper API and Winsock WSAIoctl calls with live buffers.
#![expect(unsafe_code)]

use super::DEFAULT_SEND_SPACE;
use super::HostIpv4;
use super::HostIpv6;
use super::HostNetwork;
use super::HostTx;
use super::ReopenState;
use super::RingRx;
use super::TcpPlatform;
use super::window_for_space;
use pal_async::socket::PolledSocket;
use socket2::Socket;
use std::alloc::Layout;
use std::cell::Cell;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::os::windows::io::AsRawSocket;
use std::ptr::NonNull;
use std::ptr::null_mut;
use std::task::Context;
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::FreeMibTable;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_INCLUDE_ALL_INTERFACES;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_ANYCAST;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_FRIENDLY_NAME;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_MULTICAST;
use windows_sys::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_UNICAST;
use windows_sys::Win32::NetworkManagement::IpHelper::GetAdaptersAddresses;
use windows_sys::Win32::NetworkManagement::IpHelper::GetBestRoute2;
use windows_sys::Win32::NetworkManagement::IpHelper::GetUnicastIpAddressTable;
use windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW;
use windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_TABLE;
use windows_sys::Win32::Networking::WinSock::ADDRESS_FAMILY;
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::Networking::WinSock::AF_INET6;
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::Networking::WinSock::IN_ADDR;
use windows_sys::Win32::Networking::WinSock::IN_ADDR_0;
use windows_sys::Win32::Networking::WinSock::IN6_ADDR;
use windows_sys::Win32::Networking::WinSock::IN6_ADDR_0;
use windows_sys::Win32::Networking::WinSock::IpDadStateDeprecated;
use windows_sys::Win32::Networking::WinSock::IpDadStatePreferred;
use windows_sys::Win32::Networking::WinSock::SIO_TCP_INFO;
use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN;
use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6;
use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;
use windows_sys::Win32::Networking::WinSock::SOCKET;
use windows_sys::Win32::Networking::WinSock::TCP_INFO_v1;
use windows_sys::Win32::Networking::WinSock::WSAIoctl;

/// Fixed send/receive buffer size matching Linux's default maximum
/// (`net.ipv4.tcp_wmem`). Disables Windows dynamic send buffering and keeps
/// peers sending while data waits for the guest's window.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;
/// Usable portion of `SOCKET_BUFFER` advertised to the guest so writes are not
/// refused before the nominal buffer fills.
const SEND_BUDGET: usize = SOCKET_BUFFER / 4 * 3;
/// Documentation addresses reachable only through a default route.
const PROBE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PROBE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

pub(crate) struct Platform;

impl HostNetwork for Platform {
    fn ipv4() -> Option<HostIpv4> {
        let (route, source) = best_route(PROBE_V4.into())?;
        let (IpAddr::V4(addr), IpAddr::V4(gateway)) = (source, from_sockaddr(&route.NextHop)?)
        else {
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

    fn ipv6() -> Option<HostIpv6> {
        let (route, source) = best_route(PROBE_V6.into())?;
        let (IpAddr::V6(addr), IpAddr::V6(gateway)) = (source, from_sockaddr(&route.NextHop)?)
        else {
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

    fn nameservers() -> Vec<IpAddr> {
        query_nameservers().unwrap_or_else(|err| {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                "failed to read host nameservers"
            );
            Vec::new()
        })
    }
}

impl TcpPlatform for Platform {
    type Rx = RingRx;
    type Tx = WindowsTx;

    fn configure_socket(socket: &Socket) -> io::Result<()> {
        socket.set_send_buffer_size(SOCKET_BUFFER)?;
        socket.set_recv_buffer_size(SOCKET_BUFFER)?;
        Ok(())
    }
}

pub(crate) struct WindowsTx {
    blocked: bool,
    written: u64,
    /// Amount by which `SIO_TCP_INFO`'s acked byte count exceeded payload
    /// written (e.g. window probes).
    excess_acked: Cell<u64>,
}

impl WindowsTx {
    fn send_space(&self, socket: &Socket) -> io::Result<usize> {
        let acked = acked_bytes(socket)?;
        let excess = self
            .excess_acked
            .get()
            .max(acked.saturating_sub(self.written));
        self.excess_acked.set(excess);
        let queued = self.written - (acked - excess);
        Ok(SEND_BUDGET.saturating_sub(usize::try_from(queued).unwrap_or(usize::MAX)))
    }
}

impl HostTx for WindowsTx {
    fn new() -> Self {
        Self {
            blocked: false,
            written: 0,
            excess_acked: Cell::new(0),
        }
    }

    fn write_cap(&self, socket: &Socket) -> usize {
        self.send_space(socket).unwrap_or(DEFAULT_SEND_SPACE)
    }

    fn on_written(&mut self, n: usize) {
        self.written += n as u64;
    }

    fn mark_blocked(&mut self) {
        self.blocked = true;
    }

    fn is_blocked(&self) -> bool {
        self.blocked
    }

    fn advertised_window(&self, socket: &Socket, guest_fin: bool) -> usize {
        if guest_fin || self.blocked {
            return 0;
        }
        window_for_space(self.send_space(socket).unwrap_or(DEFAULT_SEND_SPACE))
    }

    fn poll_reopen(
        &mut self,
        socket: &mut PolledSocket<Socket>,
        _cx: &mut Context<'_>,
        min_space: usize,
    ) -> io::Result<ReopenState> {
        // Windows marks a socket writable whenever its buffer isn't full, so
        // instead apply Linux's half-drained threshold via accounted space.
        let reopened = self.send_space(socket.get()).is_ok_and(|space| {
            space >= (SEND_BUDGET - space) / 2 && window_for_space(space) >= min_space
        });
        if reopened {
            self.blocked = false;
            Ok(ReopenState::Reopened)
        } else {
            Ok(ReopenState::Pending { recheck: true })
        }
    }
}

fn acked_bytes(socket: &Socket) -> io::Result<u64> {
    let version: u32 = 1;
    // SAFETY: TCP_INFO_v1 is plain data valid when zeroed.
    let mut info: TCP_INFO_v1 = unsafe { std::mem::zeroed() };
    let mut returned = 0;
    // SAFETY: socket and buffers are live for the synchronous call.
    let r = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as SOCKET,
            SIO_TCP_INFO,
            std::ptr::from_ref(&version).cast(),
            size_of_val(&version) as u32,
            std::ptr::from_mut(&mut info).cast(),
            size_of::<TCP_INFO_v1>() as u32,
            &mut returned,
            null_mut(),
            None,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    let sent = info.SndLimBytesRwin + info.SndLimBytesCwnd + info.SndLimBytesSnd;
    Ok(sent.saturating_sub(info.BytesInFlight.into()))
}

struct UnicastAddress {
    addr: IpAddr,
    interface_index: u32,
    prefix_len: u8,
    preferred: bool,
}

fn query_nameservers() -> io::Result<Vec<IpAddr>> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME
        | GAA_FLAG_INCLUDE_ALL_INTERFACES;

    let mut dns_servers = Vec::new();
    // SAFETY: GetAdaptersAddresses writes a linked list of adapter records into
    // our properly aligned allocation; we walk it while the buffer is live.
    unsafe {
        let mut addrs = AdapterBuffer::new(0);
        loop {
            let mut size = addrs.size();
            let r = GetAdaptersAddresses(
                AF_UNSPEC.into(),
                flags,
                null_mut(),
                addrs.as_ptr(),
                &mut size,
            );
            match r {
                ERROR_SUCCESS => break,
                ERROR_BUFFER_OVERFLOW => {}
                err => return Err(io::Error::from_raw_os_error(err as i32)),
            }
            assert!(size > addrs.size());
            addrs = AdapterBuffer::new(size);
        }

        let mut addr_p = addrs.as_ptr();
        while !addr_p.is_null() {
            let addr = &*addr_p;
            let mut dns_p = addr.FirstDnsServerAddress;
            while !dns_p.is_null() {
                let dns = &*dns_p;
                let dns_addr = &*dns.Address.lpSockaddr;
                if dns_addr.sa_family == AF_INET {
                    let sin = &*dns.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                    dns_servers.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.S_un.S_addr,
                    ))));
                } else if dns_addr.sa_family == AF_INET6 {
                    let sin6 = &*dns.Address.lpSockaddr.cast::<SOCKADDR_IN6>();
                    dns_servers.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)));
                }
                dns_p = dns.Next;
            }
            addr_p = addr.Next;
        }
    }
    Ok(dns_servers)
}

fn best_route(dst: IpAddr) -> Option<(MIB_IPFORWARD_ROW2, IpAddr)> {
    let dst = to_sockaddr(dst);
    // SAFETY: plain-data structs valid when zeroed.
    let (mut route, mut source): (MIB_IPFORWARD_ROW2, SOCKADDR_INET) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    // SAFETY: all pointers are null or point to live values of expected types.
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
            error = &io::Error::from_raw_os_error(r as i32) as &dyn std::error::Error,
            "no host route for network mirroring"
        );
        return None;
    }
    Some((route, from_sockaddr(&source)?))
}

fn unicast_addresses(family: ADDRESS_FAMILY) -> Option<Vec<UnicastAddress>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    // SAFETY: `table` receives a table allocated by GetUnicastIpAddressTable.
    let r = unsafe { GetUnicastIpAddressTable(family, &mut table) };
    if r != NO_ERROR {
        tracing::warn!(
            error = &io::Error::from_raw_os_error(r as i32) as &dyn std::error::Error,
            "failed to discover host interface addresses"
        );
        return None;
    }
    // SAFETY: on success `table` holds `NumEntries` rows until freed below.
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
    // SAFETY: table was allocated by GetUnicastIpAddressTable and is no longer referenced.
    unsafe { FreeMibTable(table.cast()) };
    Some(addrs)
}

fn to_sockaddr(addr: IpAddr) -> SOCKADDR_INET {
    // SAFETY: SOCKADDR_INET is a plain-data union valid when zeroed.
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
    // SAFETY: every variant starts with `si_family`, and the read variant matches it.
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

struct AdapterBuffer {
    ptr: Option<NonNull<IP_ADAPTER_ADDRESSES_LH>>,
    layout: Layout,
}

impl AdapterBuffer {
    fn new(size: u32) -> Self {
        let layout =
            Layout::from_size_align(size as usize, align_of::<IP_ADAPTER_ADDRESSES_LH>()).unwrap();
        let ptr = if size != 0 {
            // SAFETY: size is non-zero.
            Some(unsafe { NonNull::new(std::alloc::alloc(layout).cast()).unwrap() })
        } else {
            None
        };
        Self { ptr, layout }
    }

    fn as_ptr(&self) -> *mut IP_ADAPTER_ADDRESSES_LH {
        self.ptr.map_or(null_mut(), |p| p.as_ptr())
    }

    fn size(&self) -> u32 {
        self.layout.size() as u32
    }
}

impl Drop for AdapterBuffer {
    fn drop(&mut self) {
        if let Some(ptr) = self.ptr {
            // SAFETY: ptr was allocated with self.layout.
            unsafe { std::alloc::dealloc(ptr.as_ptr().cast(), self.layout) }
        }
    }
}
