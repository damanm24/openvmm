// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux platform implementation.
//!
//! * **Host discovery:** `/proc/net/{route,ipv6_route,if_inet6}`, `getifaddrs`,
//!   and `/etc/resolv.conf`.
//! * **TCP RX:** `SO_PEEK_OFF` + `MSG_TRUNC` on Linux 6.9+, falling back to
//!   [`RingRx`] on older kernels.
//! * **TCP TX:** `SO_MEMINFO` (`SK_MEMINFO_SNDBUF - SK_MEMINFO_WMEM_QUEUED`)
//!   with `poll_io(OUT)` + `poll(POLLOUT)` window-reopen checks.

// UNSAFETY: Linux setsockopt(SO_PEEK_OFF), getsockopt(SO_MEMINFO), recv(MSG_TRUNC),
// and poll(POLLOUT) on a borrowed socket descriptor.
#![expect(unsafe_code)]

use super::DEFAULT_SEND_SPACE;
use super::HostIpv4;
use super::HostIpv6;
use super::HostNetwork;
use super::HostRx;
use super::HostTx;
use super::ReopenState;
use super::RingRx;
use super::TcpPlatform;
use super::linux_proc;
use super::resolv;
use super::window_for_space;
use crate::tcp::stream::Chunks;
use crate::tcp::stream::RecvData;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
use socket2::Socket;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::task::Context;
use std::task::Poll;

pub(crate) struct Platform;

impl HostNetwork for Platform {
    fn ipv4() -> Option<HostIpv4> {
        let routes = read_network_file("/proc/net/route")?;
        let (ifname, gateway) = linux_proc::default_route_v4(&routes)?;
        let interfaces = match nix::ifaddrs::getifaddrs() {
            Ok(interfaces) => interfaces,
            Err(err) => {
                tracing::warn!(
                    error = &err as &dyn std::error::Error,
                    "failed to discover host interface addresses"
                );
                return None;
            }
        };
        let addrs = interfaces.filter_map(|ifa| {
            if ifa.interface_name != ifname {
                return None;
            }
            let addr = ifa.address?.as_sockaddr_in()?.ip();
            let mask = ifa.netmask?.as_sockaddr_in()?.ip();
            Some((addr, mask.to_bits().count_ones() as u8))
        });
        let (addr, prefix_len) =
            linux_proc::most_specific(addrs.filter(|(a, _)| !a.is_unspecified()))?;
        Some(HostIpv4 {
            addr,
            prefix_len,
            gateway,
        })
    }

    fn ipv6() -> Option<HostIpv6> {
        let routes = read_network_file("/proc/net/ipv6_route")?;
        let addrs = read_network_file("/proc/net/if_inet6")?;
        let (ifname, gateway) = linux_proc::default_route_v6(&routes)?;
        let mut config = linux_proc::host_ipv6(&addrs, &ifname, gateway)?;
        config.interface_index = match nix::net::if_::if_nametoindex(ifname.as_str()) {
            Ok(index) => index,
            Err(err) => {
                tracing::warn!(
                    %ifname,
                    error = &err as &dyn std::error::Error,
                    "failed to discover IPv6 interface index"
                );
                return None;
            }
        };
        Some(config)
    }

    fn nameservers() -> Vec<IpAddr> {
        resolv::nameservers()
    }
}

impl TcpPlatform for Platform {
    type Rx = LinuxRx;
    type Tx = LinuxTx;

    fn is_connect_in_progress(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EINPROGRESS)
    }
}

pub(crate) enum LinuxRx {
    Peek { sent: usize, last_peek: usize },
    Ring(RingRx),
}

impl HostRx for LinuxRx {
    fn new(socket: &Socket) -> Self {
        if set_peek_offset(socket, 0).is_ok() {
            Self::Peek {
                sent: 0,
                last_peek: 0,
            }
        } else {
            Self::Ring(RingRx::empty())
        }
    }

    fn uses_kernel_peek(&self) -> bool {
        matches!(self, Self::Peek { .. })
    }

    fn poll_unsent<'a>(
        &'a mut self,
        socket: &mut PolledSocket<Socket>,
        cx: &mut Context<'_>,
        guest_window: usize,
        max_send: usize,
        scratch: &'a mut [u8],
    ) -> Poll<io::Result<RecvData<'a>>> {
        match self {
            Self::Peek { last_peek, .. } => {
                let chunk = max_send.min(scratch.len());
                match socket.poll_peek(cx, &mut scratch[..chunk]) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(0)) => Poll::Ready(Ok(RecvData::Eof)),
                    Poll::Ready(Ok(n)) => {
                        *last_peek = n;
                        Poll::Ready(Ok(RecvData::Data(Chunks::single(&scratch[..n]))))
                    }
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                }
            }
            Self::Ring(ring) => ring.poll_unsent(socket, cx, guest_window, max_send, scratch),
        }
    }

    fn commit_sent(&mut self, socket: &Socket, emitted: usize) -> io::Result<()> {
        match self {
            Self::Peek { sent, last_peek } => {
                *sent += emitted;
                let peeked = std::mem::take(last_peek);
                if emitted < peeked {
                    set_peek_offset(socket, *sent)?;
                }
                Ok(())
            }
            Self::Ring(ring) => ring.commit_sent(socket, emitted),
        }
    }

    fn ack(&mut self, socket: &Socket, n: usize) -> io::Result<()> {
        match self {
            Self::Peek { sent, .. } => {
                let mut remaining = n;
                while remaining > 0 {
                    match discard(socket, remaining)? {
                        0 => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "discarded 0 bytes while releasing acked data",
                            ));
                        }
                        discarded => remaining -= discarded,
                    }
                }
                *sent = sent.saturating_sub(n);
                Ok(())
            }
            Self::Ring(ring) => ring.ack(socket, n),
        }
    }

    fn rewind(&mut self, socket: &Socket) -> io::Result<()> {
        match self {
            Self::Peek { sent, last_peek } => {
                set_peek_offset(socket, 0)?;
                *sent = 0;
                *last_peek = 0;
                Ok(())
            }
            Self::Ring(ring) => ring.rewind(socket),
        }
    }
}

pub(crate) struct LinuxTx {
    blocked: bool,
    armed: bool,
}

impl HostTx for LinuxTx {
    fn new() -> Self {
        Self {
            blocked: false,
            armed: false,
        }
    }

    fn mark_blocked(&mut self) {
        self.blocked = true;
        self.armed = false;
    }

    fn is_blocked(&self) -> bool {
        self.blocked
    }

    fn advertised_window(&self, socket: &Socket, guest_fin: bool) -> usize {
        if guest_fin || self.blocked {
            return 0;
        }
        window_for_space(send_space(socket).unwrap_or(DEFAULT_SEND_SPACE))
    }

    fn poll_reopen(
        &mut self,
        socket: &mut PolledSocket<Socket>,
        cx: &mut Context<'_>,
        min_space: usize,
    ) -> io::Result<ReopenState> {
        let armed = &mut self.armed;
        let r = socket.poll_io(
            cx,
            InterestSlot::Write,
            PollEvents::OUT,
            |s| match send_space(s.get()) {
                Ok(space) if window_for_space(space) < min_space => {
                    Err(io::ErrorKind::WouldBlock.into())
                }
                Ok(_) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                    if std::mem::replace(armed, true) {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::WouldBlock.into())
                    }
                }
                Err(err) => Err(err),
            },
        );
        let reopened = match r {
            Poll::Ready(Ok(())) => true,
            Poll::Ready(Err(err)) => return Err(err),
            // A window closed proactively while some space remained may not
            // fire a writability event unless `poll(POLLOUT)` arms one.
            Poll::Pending => {
                let raw = socket.get();
                poll_writable(raw).is_ok_and(|w| w)
                    && send_space(raw).is_ok_and(|s| window_for_space(s) >= min_space)
            }
        };
        if reopened {
            self.blocked = false;
            self.armed = false;
            Ok(ReopenState::Reopened)
        } else {
            Ok(ReopenState::Pending { recheck: true })
        }
    }
}

fn read_network_file(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(contents) => Some(contents),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            tracing::debug!(
                path,
                error = &err as &dyn std::error::Error,
                "host network information unavailable"
            );
            None
        }
        Err(err) => {
            tracing::warn!(
                path,
                error = &err as &dyn std::error::Error,
                "failed to read host network configuration"
            );
            None
        }
    }
}

fn set_peek_offset(socket: &Socket, offset: usize) -> io::Result<()> {
    let offset = libc::c_int::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `socket` is open for this borrow and `offset` is a live `c_int`.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEEK_OFF,
            std::ptr::from_ref(&offset).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn discard(socket: &Socket, len: usize) -> io::Result<usize> {
    // SAFETY: with MSG_TRUNC on a TCP socket the kernel does not dereference
    // the buffer pointer, so null is permitted.
    let r = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            std::ptr::null_mut(),
            len,
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r as usize)
}

fn poll_writable(socket: &Socket) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `pfd` is live and a zero timeout does not block.
    let r = unsafe { libc::poll(&mut pfd, 1, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pfd.revents & libc::POLLOUT != 0)
}

fn send_space(socket: &Socket) -> io::Result<usize> {
    let mut info = [0u32; libc::SK_MEMINFO_DROPS as usize + 1];
    let mut len = size_of_val(&info) as libc::socklen_t;
    // SAFETY: kernel writes at most `len` bytes into `info`.
    let r = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) < (libc::SK_MEMINFO_WMEM_QUEUED as usize + 1) * size_of::<u32>() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let sndbuf = info[libc::SK_MEMINFO_SNDBUF as usize] as usize;
    let queued = info[libc::SK_MEMINFO_WMEM_QUEUED as usize] as usize;
    Ok(sndbuf.saturating_sub(queued))
}
