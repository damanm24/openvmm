// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Non-Linux Unix platform implementation (macOS / BSD).
//!
//! * **Host discovery:** Falls back to local addressing for routes; reads
//!   nameservers from `/etc/resolv.conf`.
//! * **TCP RX:** [`RingRx`] (bounded userspace ring).
//! * **TCP TX:** Fixed default window while open; closes on `WouldBlock` and
//!   reopens on the OS writability notification (`EVFILT_WRITE` / `POLLOUT`).

use super::DEFAULT_SEND_SPACE;
use super::HostIpv4;
use super::HostIpv6;
use super::HostNetwork;
use super::HostTx;
use super::ReopenState;
use super::RingRx;
use super::TcpPlatform;
use super::resolv;
use super::window_for_space;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
use socket2::Socket;
use std::io;
use std::net::IpAddr;
use std::task::Context;
use std::task::Poll;

pub(crate) struct Platform;

impl HostNetwork for Platform {
    fn ipv4() -> Option<HostIpv4> {
        None
    }

    fn ipv6() -> Option<HostIpv6> {
        None
    }

    fn nameservers() -> Vec<IpAddr> {
        resolv::nameservers()
    }
}

impl TcpPlatform for Platform {
    type Rx = RingRx;
    type Tx = PollTx;

    fn is_connect_in_progress(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EINPROGRESS)
    }
}

/// Send-window policy for platforms without a kernel send-space query:
/// advertises a fixed window until `WouldBlock`, then arms one OS writability
/// wait before reopening.
pub(crate) struct PollTx {
    state: PollTxState,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum PollTxState {
    Open,
    Blocked { armed: bool },
}

impl HostTx for PollTx {
    fn new() -> Self {
        Self {
            state: PollTxState::Open,
        }
    }

    fn mark_blocked(&mut self) {
        self.state = PollTxState::Blocked { armed: false };
    }

    fn is_blocked(&self) -> bool {
        matches!(self.state, PollTxState::Blocked { .. })
    }

    fn advertised_window(&self, _socket: &Socket, guest_fin: bool) -> usize {
        if guest_fin || self.is_blocked() {
            return 0;
        }
        window_for_space(DEFAULT_SEND_SPACE)
    }

    fn poll_reopen(
        &mut self,
        socket: &mut PolledSocket<Socket>,
        cx: &mut Context<'_>,
        _min_space: usize,
    ) -> io::Result<ReopenState> {
        let PollTxState::Blocked { armed } = &mut self.state else {
            return Ok(ReopenState::Reopened);
        };
        let r = socket.poll_io(cx, InterestSlot::Write, PollEvents::OUT, |_| {
            if std::mem::replace(armed, true) {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        });
        match r {
            Poll::Ready(Ok(())) => {
                self.state = PollTxState::Open;
                Ok(ReopenState::Reopened)
            }
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Ok(ReopenState::Pending { recheck: false }),
        }
    }
}
