// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Generic host TCP stream parameterized by [`TcpPlatform`].
//!
//! All OS-specific socket mechanics (kernel peek vs. userspace ring, send-space
//! accounting, and reopen polling) live behind [`TcpPlatform`], [`HostRx`], and
//! [`HostTx`] in [`crate::platform`], keeping this module safe and free of
//! `#[cfg]`.

use crate::addr::HostPeerAddr;
use crate::platform::HostRx;
use crate::platform::HostTx;
use crate::platform::Platform;
use crate::platform::ReopenState;
use crate::platform::TcpPlatform;
use pal_async::driver::Driver;
use pal_async::interest::PollEvents;
use pal_async::socket::PollReady;
use pal_async::socket::PolledSocket;
use pal_async::timer::Instant;
use socket2::Domain;
use socket2::Protocol;
use socket2::SockAddr;
use socket2::Socket;
use socket2::Type;
use std::io;
use std::net::Shutdown;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;

/// Maximum buffers per vectored send syscall, within Linux's `IOV_MAX`.
const MAX_IOVECS: usize = 1024;
/// Minimum advertised send-buffer space before closing/reopening the guest's
/// receive window (silly-window avoidance).
const REOPEN_SPACE: usize = 16 * 1024;
/// Interval for re-checking a closed window when no writability event fires.
const REOPEN_CHECK_INTERVAL: Duration = Duration::from_millis(1);

/// Up to two contiguous slices of unsent host data (two when a ring wraps).
pub(crate) struct Chunks<'a> {
    parts: [&'a [u8]; 2],
    len: usize,
}

impl<'a> Chunks<'a> {
    pub fn single(a: &'a [u8]) -> Self {
        Self {
            parts: [a, &[]],
            len: 1,
        }
    }

    pub fn pair(a: &'a [u8], b: &'a [u8]) -> Self {
        if b.is_empty() {
            Self::single(a)
        } else {
            Self {
                parts: [a, b],
                len: 2,
            }
        }
    }

    pub fn as_slices(&self) -> &[&'a [u8]] {
        &self.parts[..self.len]
    }
}

/// Outcome of polling the host socket for unsent data.
pub(crate) enum RecvData<'a> {
    /// Unsent host bytes ready to emit to the guest. Caller must follow with
    /// [`HostStream::commit_sent`].
    Data(Chunks<'a>),
    /// Host closed its write half; no further bytes will arrive.
    Eof,
}

/// Outcome of writing a batch of in-order guest payload slices to the host.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    /// Every byte in the batch was accepted by the host socket.
    Accepted(usize),
    /// The socket accepted `n` bytes (possibly 0) and hit backpressure. The
    /// window is now closed until [`HostStream::poll_tx_window`] reports
    /// `reopened = true`.
    Blocked(usize),
}

/// Result of polling the guest-to-host receive window for this stream.
#[derive(Debug, Copy, Clone)]
pub(crate) struct WindowStatus {
    /// Receive window (in bytes) to advertise to the guest.
    pub window_bytes: usize,
    /// True when the window just transitioned from blocked to open.
    pub reopened: bool,
    /// Deadline to re-poll while the window remains closed.
    pub reopen_check: Option<Instant>,
}

/// A non-blocking host TCP socket pairing platform-chosen [`HostRx`] and
/// [`HostTx`] strategies.
pub(crate) struct HostStream<P: TcpPlatform = Platform> {
    socket: PolledSocket<Socket>,
    rx: P::Rx,
    tx: P::Tx,
}

fn truncate_slices<'a>(bufs: &'a [io::IoSlice<'_>], len: usize) -> Vec<io::IoSlice<'a>> {
    let mut left = len;
    let mut out = Vec::new();
    for buf in bufs {
        if left == 0 {
            break;
        }
        let take = buf.len().min(left);
        out.push(io::IoSlice::new(&buf[..take]));
        left -= take;
    }
    out
}

impl<P: TcpPlatform> HostStream<P> {
    /// Opens a non-blocking TCP socket and starts connecting to `peer`.
    pub fn connect(driver: &dyn Driver, peer: HostPeerAddr) -> io::Result<Self> {
        let socket = Socket::new(
            Domain::for_address(peer.0),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.set_tcp_nodelay(true)?;
        P::configure_socket(&socket)?;
        let rx = P::Rx::new(&socket);
        let socket = PolledSocket::new(driver, socket)?;
        match socket.get().connect(&SockAddr::from(peer.0)) {
            Ok(()) => {}
            Err(err) if P::is_connect_in_progress(&err) => {}
            Err(err) => return Err(err),
        }
        Ok(Self {
            socket,
            rx,
            tx: P::Tx::new(),
        })
    }

    /// Returns true if unacked host data stays in the kernel socket buffer.
    pub fn uses_kernel_peek(&self) -> bool {
        self.rx.uses_kernel_peek()
    }

    /// Polls until the non-blocking host `connect()` completes.
    pub fn poll_connected(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.socket.poll_ready(cx, PollEvents::OUT) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(events) => {
                if let Some(err) = self.socket.get().take_error()? {
                    return Poll::Ready(Err(err));
                }
                if events.has_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "socket error during connect",
                    )));
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    /// Writes a batch of in-order guest slices with vectored sends, respecting
    /// the platform TX write cap. Any unaccepted tail closes the window and is
    /// reported as [`WriteOutcome::Blocked`].
    pub fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<WriteOutcome> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Ok(WriteOutcome::Accepted(0));
        }
        let mut room = self.tx.write_cap(self.socket.get());
        let mut written = 0;
        for chunk in bufs.chunks(MAX_IOVECS) {
            if room == 0 {
                break;
            }
            let mut len: usize = chunk.iter().map(|b| b.len()).sum();
            let capped;
            let chunk = if len > room {
                capped = truncate_slices(chunk, room);
                len = room;
                &capped[..]
            } else {
                chunk
            };
            match self.socket.get().send_vectored(chunk) {
                Ok(n) => {
                    written += n;
                    room -= n;
                    self.tx.on_written(n);
                    if n < len {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        if written < total {
            self.tx.mark_blocked();
            Ok(WriteOutcome::Blocked(written))
        } else {
            Ok(WriteOutcome::Accepted(written))
        }
    }

    /// Returns true when the guest receive window is closed for backpressure.
    pub fn is_write_blocked(&self) -> bool {
        self.tx.is_blocked()
    }

    /// Returns the receive window (in bytes) to advertise to the guest.
    pub fn advertised_window(&self, guest_fin: bool) -> usize {
        self.tx.advertised_window(self.socket.get(), guest_fin)
    }

    /// Evaluates backpressure (proactively closing silly windows) and polls
    /// blocked sockets to reopen once space drains.
    pub fn poll_tx_window(
        &mut self,
        cx: &mut Context<'_>,
        guest_fin: bool,
        now: Instant,
    ) -> io::Result<WindowStatus> {
        let window = self.advertised_window(guest_fin);
        if window < REOPEN_SPACE && !self.tx.is_blocked() && !guest_fin {
            self.tx.mark_blocked();
        }
        if !self.tx.is_blocked() {
            return Ok(WindowStatus {
                window_bytes: window,
                reopened: false,
                reopen_check: None,
            });
        }
        match self.tx.poll_reopen(&mut self.socket, cx, REOPEN_SPACE)? {
            ReopenState::Reopened => Ok(WindowStatus {
                window_bytes: self.advertised_window(guest_fin),
                reopened: true,
                reopen_check: None,
            }),
            ReopenState::Pending { recheck } => Ok(WindowStatus {
                window_bytes: 0,
                reopened: false,
                reopen_check: recheck.then(|| now.saturating_add(REOPEN_CHECK_INTERVAL)),
            }),
        }
    }

    /// Polls for up to `max_send` unsent host bytes bounded by `guest_window`.
    pub fn poll_unsent<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        guest_window: usize,
        max_send: usize,
        scratch: &'a mut [u8],
    ) -> Poll<io::Result<RecvData<'a>>> {
        self.rx
            .poll_unsent(&mut self.socket, cx, guest_window, max_send, scratch)
    }

    /// Records how many bytes from the previous [`Self::poll_unsent`] call were
    /// actually emitted to the guest.
    pub fn commit_sent(&mut self, emitted: usize) -> io::Result<()> {
        self.rx.commit_sent(self.socket.get(), emitted)
    }

    /// Releases `n` oldest bytes acknowledged by the guest.
    pub fn ack(&mut self, n: usize) -> io::Result<()> {
        self.rx.ack(self.socket.get(), n)
    }

    /// Rewinds so all unacknowledged bytes are offered again.
    pub fn rewind(&mut self) -> io::Result<()> {
        self.rx.rewind(self.socket.get())
    }

    /// Half-closes the host socket's write direction (guest sent FIN).
    pub fn shutdown_write(&self) {
        let _ = self.socket.get().shutdown(Shutdown::Write);
    }

    /// Aborts the host connection immediately with RST (`SO_LINGER(0)`).
    pub fn abort(&self) {
        let _ = self.socket.get().set_linger(Some(Duration::ZERO));
    }
}
