// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host TCP socket operations that `socket2` does not expose.
//!
//! On Linux, unacknowledged host-to-guest data stays in the kernel socket and
//! is read with `MSG_PEEK` at the socket's peek offset (`SO_PEEK_OFF`, TCP
//! support since Linux 6.9). Acknowledged data is discarded with `MSG_TRUNC`,
//! which also moves the peek offset back. Elsewhere these return
//! [`std::io::ErrorKind::Unsupported`] and the translator keeps unacknowledged
//! data in a ring instead.
//!
//! The free send-buffer space is queried directly on Linux. Windows has no
//! such query, so it is computed from a fixed send-buffer size, the bytes
//! written, and the bytes the peer has acknowledged (`SIO_TCP_INFO`).

// UNSAFETY: socket option, ioctl, poll, and recv calls on a borrowed socket.
#![cfg_attr(any(target_os = "linux", windows), expect(unsafe_code))]

use socket2::Socket;
use std::io;

/// Whether the socket's writability notification can be used to wait for
/// the send buffer to drain. Otherwise a closed window is reopened only by
/// polling [`send_space`].
///
/// On Windows a socket is writable whenever its send buffer is not full, so
/// waiting for a useful amount of space by retrying `WouldBlock` in
/// `poll_io` would spin.
pub(crate) const WRITABLE_NOTIFICATION: bool = !cfg!(windows);

/// Whether a write larger than the free send-buffer space is accepted
/// whole. Writes are then capped to [`send_space`] so that guest data
/// outside the advertised window does not grow the socket's buffer.
pub(crate) const ACCEPTS_OVERSIZED_WRITES: bool = cfg!(windows);

/// Per-socket state needed by [`send_space`].
#[derive(Debug, Default)]
pub(crate) struct SendAccounting {
    /// Bytes written to the socket.
    #[cfg(windows)]
    written: u64,
    /// The amount by which the socket's count of acknowledged bytes is known
    /// to exceed the true count. It also counts bytes such as window probes.
    #[cfg(windows)]
    excess_acked: std::cell::Cell<u64>,
}

impl SendAccounting {
    /// Records that `n` bytes were written to the socket.
    pub fn wrote(&mut self, n: usize) {
        #[cfg(windows)]
        {
            self.written += n as u64;
        }
        #[cfg(not(windows))]
        let _ = n;
    }
}

/// Prepares a new TCP socket for use with the functions in this module.
pub(crate) fn configure(socket: &Socket) -> io::Result<()> {
    #[cfg(windows)]
    {
        socket.set_send_buffer_size(windows::SOCKET_BUFFER)?;
        socket.set_recv_buffer_size(windows::SOCKET_BUFFER)?;
    }
    #[cfg(not(windows))]
    let _ = socket;
    Ok(())
}

/// Sets the socket's peek offset. Subsequent `MSG_PEEK` reads start at this
/// offset and advance it.
pub(crate) fn set_peek_offset(socket: &Socket, offset: usize) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let offset = libc::c_int::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: the descriptor is valid for the borrow of `socket`, and the
        // option value points to a live c_int of the given size.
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
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, offset);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Discards up to `len` bytes from the front of the socket's receive queue
/// without copying them. Returns the number discarded.
pub(crate) fn discard(socket: &Socket, len: usize) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: with MSG_TRUNC on a TCP socket the kernel does not access
        // the buffer, so a null pointer is permitted.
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
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, len);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Returns whether the kernel considers the socket writable.
///
/// Linux signals that a TCP socket became writable only to a waiting writer.
/// When the socket is not writable, this marks one as waiting, so a
/// notification follows once enough send-buffer space frees up.
///
/// Windows considers a socket writable whenever its send buffer is not full,
/// so this instead applies the Linux condition, that the free space is at
/// least half of the queued data, to the accounted space.
pub(crate) fn poll_writable(socket: &Socket, accounting: &SendAccounting) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = accounting;
        let mut pfd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` is a live pollfd, and a zero timeout does not block.
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pfd.revents & libc::POLLOUT != 0)
    }
    #[cfg(windows)]
    {
        let space = send_space(socket, accounting)?;
        Ok(space >= (windows::SEND_BUDGET - space) / 2)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (socket, accounting);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Returns the free space in the socket's send buffer: how much more data
/// the guest may send before a write would block.
///
/// On Linux this is the send buffer size less the memory charged for queued
/// data, which is the comparison the kernel makes before accepting a write.
/// The charge includes per-buffer overhead, so the result does not overstate
/// how much payload the socket will accept, unlike subtracting the queued
/// byte count (`SIOCOUTQ`).
///
/// On Windows it is a budget within the fixed send buffer less the bytes
/// written but not yet acknowledged by the peer, which Windows keeps buffered.
pub(crate) fn send_space(socket: &Socket, accounting: &SendAccounting) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = accounting;
        let mut info = [0u32; libc::SK_MEMINFO_DROPS as usize + 1];
        let mut len = size_of_val(&info) as libc::socklen_t;
        // SAFETY: the kernel writes at most `len` bytes to `info`, which is
        // live and of that size.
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
    #[cfg(windows)]
    {
        let acked = windows::acked_bytes(socket)?;
        // The socket's count can only exceed the bytes written by counting
        // more than payload. Remember the excess so that it is not taken to
        // be acknowledged payload later.
        let excess = accounting
            .excess_acked
            .get()
            .max(acked.saturating_sub(accounting.written));
        accounting.excess_acked.set(excess);
        let queued = accounting.written - (acked - excess);
        Ok(windows::SEND_BUDGET.saturating_sub(usize::try_from(queued).unwrap_or(usize::MAX)))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (socket, accounting);
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(windows)]
mod windows {
    use socket2::Socket;
    use std::io;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::SIO_TCP_INFO;
    use windows_sys::Win32::Networking::WinSock::SOCKET;
    use windows_sys::Win32::Networking::WinSock::TCP_INFO_v1;
    use windows_sys::Win32::Networking::WinSock::WSAIoctl;

    /// The fixed send and receive buffer size, matching Linux's default
    /// maximum (`net.ipv4.tcp_wmem`). Setting it disables Windows' dynamic
    /// send buffering, so that the buffer limit is known. A large fixed
    /// receive buffer keeps the host peer sending while data waits for room
    /// in the guest's window, which Windows' receive autotuning does not.
    pub const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

    /// How much of the send buffer the guest may fill. Windows refuses
    /// writes somewhat before the buffer is full, and a refused write costs
    /// a retransmission by the guest.
    pub const SEND_BUDGET: usize = SOCKET_BUFFER / 4 * 3;

    /// Returns the number of payload bytes the peer has acknowledged, as
    /// counted by the socket: the bytes sent less those in flight.
    ///
    /// `BytesOut` includes headers, so the payload sent is the sum of the
    /// bytes sent in each send-limited state (version 1 of the query,
    /// Windows 10 1703 and later).
    pub fn acked_bytes(socket: &Socket) -> io::Result<u64> {
        let version: u32 = 1;
        // SAFETY: TCP_INFO_v1 is a plain-data struct, valid when zeroed.
        let mut info: TCP_INFO_v1 = unsafe { std::mem::zeroed() };
        let mut returned = 0;
        // SAFETY: the socket is valid for the borrow of `socket`, the input
        // and output buffers are live and of the given sizes, and the call is
        // synchronous since no overlapped structure is passed.
        let r = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as SOCKET,
                SIO_TCP_INFO,
                std::ptr::from_ref(&version).cast(),
                size_of_val(&version) as u32,
                std::ptr::from_mut(&mut info).cast(),
                size_of::<TCP_INFO_v1>() as u32,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        let sent = info.SndLimBytesRwin + info.SndLimBytesCwnd + info.SndLimBytesSnd;
        Ok(sent.saturating_sub(info.BytesInFlight.into()))
    }
}
