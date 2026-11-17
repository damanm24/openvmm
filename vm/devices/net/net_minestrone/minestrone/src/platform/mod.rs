// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Platform abstraction boundary.
//!
//! All OS selection happens once in this module so the rest of the crate
//! operates strictly against the [`HostNetwork`] and [`TcpPlatform`] traits
//! with zero inline `#[cfg]` blocks.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod linux_proc;
#[cfg(unix)]
mod resolv;
#[cfg(all(unix, not(target_os = "linux")))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::Platform;
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) use unix::Platform;
#[cfg(windows)]
pub(crate) use windows::Platform;

use crate::tcp::stream::Chunks;
use crate::tcp::stream::RecvData;
use crate::tcp::unacked_ring::UnackedRing;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
use socket2::Socket;
use std::io;
use std::io::Read;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::task::Context;
use std::task::Poll;

/// Ceiling for unacknowledged host data held in a [`RingRx`] userspace ring.
pub(crate) const RING_MAX: usize = 4 * 1024 * 1024;
/// Advertised window on platforms that cannot query socket send-buffer space.
pub(crate) const DEFAULT_SEND_SPACE: usize = 256 * 1024;
/// Withholds 1/N of free send-buffer space to cover kernel per-buffer overhead.
const SEND_SPACE_MARGIN_DIVISOR: usize = 16;

/// Returns the guest window to advertise for `space` bytes of free host
/// send-buffer space, less a margin for kernel per-buffer overhead.
pub(crate) fn window_for_space(space: usize) -> usize {
    space - space / SEND_SPACE_MARGIN_DIVISOR
}

/// The host's discovered IPv4 configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostIpv4 {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
}

/// The host's discovered IPv6 configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostIpv6 {
    pub addr: Ipv6Addr,
    pub gateway: Ipv6Addr,
    pub interface_index: u32,
    /// Link-local address the gateway uses on the guest's link: the host's
    /// default gateway if link-local, otherwise the host's own link-local
    /// address.
    pub gateway_link_local: Ipv6Addr,
}

/// Host network interface and resolver discovery (for passt-style mirroring).
pub(crate) trait HostNetwork {
    fn ipv4() -> Option<HostIpv4>;
    fn ipv6() -> Option<HostIpv6>;
    fn nameservers() -> Vec<IpAddr>;
}

/// Host-to-guest unacknowledged TCP data storage.
pub(crate) trait HostRx: Send {
    fn new(socket: &Socket) -> Self;

    fn uses_kernel_peek(&self) -> bool {
        false
    }

    fn poll_unsent<'a>(
        &'a mut self,
        socket: &mut PolledSocket<Socket>,
        cx: &mut Context<'_>,
        guest_window: usize,
        max_send: usize,
        scratch: &'a mut [u8],
    ) -> Poll<io::Result<RecvData<'a>>>;

    fn commit_sent(&mut self, socket: &Socket, emitted: usize) -> io::Result<()>;
    fn ack(&mut self, socket: &Socket, n: usize) -> io::Result<()>;
    fn rewind(&mut self, socket: &Socket) -> io::Result<()>;
}

/// Outcome of polling a blocked [`HostTx`] for send-buffer space.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ReopenState {
    /// Enough send-buffer space drained; the guest window is now open.
    Reopened,
    /// Still blocked. When `recheck` is true, the caller should re-poll after
    /// the reopen check interval in case no OS writability event fires.
    Pending { recheck: bool },
}

/// Guest-to-host TCP send-buffer accounting and backpressure policy.
pub(crate) trait HostTx: Send {
    fn new() -> Self;

    /// Maximum bytes to write in a single vectored send batch (`usize::MAX`
    /// when the OS enforces backpressure via partial write / `WouldBlock`).
    fn write_cap(&self, _socket: &Socket) -> usize {
        usize::MAX
    }

    /// Records bytes accepted by the host socket.
    fn on_written(&mut self, _n: usize) {}

    /// Marks the guest receive window closed after a partial or blocked write.
    fn mark_blocked(&mut self);

    /// True while the guest receive window is closed for backpressure.
    fn is_blocked(&self) -> bool;

    /// Receive window (in bytes) to advertise to the guest.
    fn advertised_window(&self, socket: &Socket, guest_fin: bool) -> usize;

    /// Polls a blocked socket to determine whether at least `min_space` bytes
    /// of advertised window have freed up so the window can reopen.
    fn poll_reopen(
        &mut self,
        socket: &mut PolledSocket<Socket>,
        cx: &mut Context<'_>,
        min_space: usize,
    ) -> io::Result<ReopenState>;
}

/// Platform TCP socket capabilities parameterized by role-specific RX and TX
/// policies.
pub(crate) trait TcpPlatform: 'static + Send {
    type Rx: HostRx;
    type Tx: HostTx;

    fn configure_socket(_socket: &Socket) -> io::Result<()> {
        Ok(())
    }

    fn is_connect_in_progress(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::WouldBlock
    }
}

/// Cross-platform [`HostRx`] backed by a bounded userspace [`UnackedRing`].
///
/// Used directly on Windows and macOS, and as a fallback on Linux kernels
/// older than 6.9 without TCP `SO_PEEK_OFF` support.
pub(crate) struct RingRx {
    ring: UnackedRing,
    eof: bool,
}

impl RingRx {
    pub fn empty() -> Self {
        Self {
            ring: UnackedRing::new(RING_MAX),
            eof: false,
        }
    }
}

impl HostRx for RingRx {
    fn new(_socket: &Socket) -> Self {
        Self::empty()
    }

    fn poll_unsent<'a>(
        &'a mut self,
        socket: &mut PolledSocket<Socket>,
        cx: &mut Context<'_>,
        guest_window: usize,
        max_send: usize,
        _scratch: &'a mut [u8],
    ) -> Poll<io::Result<RecvData<'a>>> {
        while !self.eof {
            let room = self.ring.room(guest_window);
            if room == 0 {
                break;
            }
            let spare = self.ring.spare_mut(room);
            match socket.poll_io(cx, InterestSlot::Read, PollEvents::IN, |s| {
                let mut sock: &Socket = s.get();
                sock.read(spare)
            }) {
                Poll::Ready(Ok(0)) => self.eof = true,
                Poll::Ready(Ok(n)) => self.ring.commit(n),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => break,
            }
        }
        let (a, b) = self.ring.next_unsent(max_send);
        if a.is_empty() {
            if self.eof {
                Poll::Ready(Ok(RecvData::Eof))
            } else {
                Poll::Pending
            }
        } else {
            Poll::Ready(Ok(RecvData::Data(Chunks::pair(a, b))))
        }
    }

    fn commit_sent(&mut self, _socket: &Socket, emitted: usize) -> io::Result<()> {
        self.ring.mark_sent(emitted);
        Ok(())
    }

    fn ack(&mut self, _socket: &Socket, n: usize) -> io::Result<()> {
        self.ring
            .ack(n)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    fn rewind(&mut self, _socket: &Socket) -> io::Result<()> {
        self.ring.rewind();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn discovered_addresses_are_local() {
        if let Some(v4) = Platform::ipv4() {
            assert!(v4.prefix_len <= 32);
            std::net::UdpSocket::bind((v4.addr, 0)).unwrap();
        }
        if let Some(v6) = Platform::ipv6() {
            assert!(v6.gateway_link_local.is_unicast_link_local());
            std::net::UdpSocket::bind((v6.addr, 0)).unwrap();
        }
    }
}
