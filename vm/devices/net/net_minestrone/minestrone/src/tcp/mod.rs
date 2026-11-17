// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! OS-agnostic TCP translation between guest segments and [`HostStream`]s.
//!
//! Each flow mirrors rather than terminates the connection:
//!
//! * **Guest → Host:** In-order payload slices across a batch of guest frames
//!   are gathered per flow into [`PendingWrites`] without copying and flushed
//!   in one vectored send. Only bytes accepted by the host socket advance
//!   `rcv_nxt`; dropped tails trigger 3 duplicate ACKs once the window reopens
//!   so the guest fast-retransmits instead of waiting for RTO. Out-of-order
//!   segments are dropped with a duplicate ACK (no reassembly).
//! * **Host → Guest:** Data is emitted strictly within the guest's advertised
//!   window and retained by [`HostStream`] until acknowledged. Retransmission
//!   (on RTO or 3 duplicate ACKs) rewinds to `snd_una` (go-back-N).
//! * **Batching:** Guest-facing ACKs and data are emitted from [`Tcp::poll`]
//!   so bursts of guest frames produce one coalesced ACK.

mod seq;
pub(crate) mod stream;
pub(crate) mod unacked_ring;

use crate::DropReason;
use crate::FlowProtocol;
use crate::GuestLink;
use crate::addr::GuestAddr;
use crate::addr::HostPeerAddr;
use crate::addr::WirePeerAddr;
use crate::wire;
use crate::wire::Emitter;
use pal_async::driver::Driver;
use pal_async::timer::Instant;
use seq::Seq;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::IpAddress;
use smoltcp::wire::Ipv4Address;
use smoltcp::wire::TcpControl;
use smoltcp::wire::TcpPacket;
use smoltcp::wire::TcpRepr;
use smoltcp::wire::TcpSeqNumber;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::hash::RandomState;
use std::io;
use std::net::SocketAddr;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use stream::HostStream;
use stream::RecvData;
use stream::WriteOutcome;

/// Window scale advertised to guests that negotiate scaling (8 MiB window).
const OUR_WSCALE: u8 = 7;
/// RFC 6298 initial retransmission timeout.
const RTO_INIT: Duration = Duration::from_secs(1);
const RTO_MAX: Duration = Duration::from_secs(60);
const MAX_RETRIES: u8 = 8;
const TCP_HEADER_LEN: usize = 20;
/// Largest GSO payload whose IPv4 total length fits in 16 bits.
const MAX_GSO_PAYLOAD: usize = 65535 - 20 - TCP_HEADER_LEN;
/// Duplicate ACKs emitted on window reopen after a partial write to trigger
/// guest fast retransmit (RFC 5681).
const DUP_ACK_THRESHOLD: usize = 3;

/// Wire identity of a TCP flow as the guest sees it.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    pub guest: GuestAddr,
    pub peer: WirePeerAddr,
}

/// In-order guest payload slices gathered per flow during one batch of guest
/// frames, borrowed from the frames until [`Tcp::flush`] writes them.
#[derive(Default)]
pub(crate) struct PendingWrites<'a> {
    flows: Vec<(FlowKey, Vec<io::IoSlice<'a>>)>,
}

impl<'a> PendingWrites<'a> {
    fn push(&mut self, key: FlowKey, data: &'a [u8]) {
        if let Some((_, bufs)) = self.flows.iter_mut().find(|(k, _)| *k == key) {
            bufs.push(io::IoSlice::new(data));
        } else {
            self.flows.push((key, vec![io::IoSlice::new(data)]));
        }
    }

    fn take(&mut self, key: FlowKey) -> Vec<io::IoSlice<'a>> {
        match self.flows.iter().position(|(k, _)| *k == key) {
            Some(i) => self.flows.swap_remove(i).1,
            None => Vec::new(),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Verdict {
    Keep,
    /// Both halves closed cleanly; drop the flow silently.
    Remove,
    /// Abort the host socket and send RST to the guest.
    Reset,
}

/// Handshake parameters negotiated from the guest's initial SYN.
#[derive(Debug, Copy, Clone)]
struct HandshakeParams {
    isn: Seq,
    rcv_nxt: Seq,
    guest_wnd: u32,
    guest_wscale: u8,
    our_wscale: u8,
    mss: usize,
}

/// Exponential-backoff retransmission and persist timer state.
#[derive(Debug, Copy, Clone)]
struct Retransmit {
    rto: Duration,
    retries: u8,
    deadline: Option<Instant>,
}

impl Retransmit {
    fn new() -> Self {
        Self {
            rto: RTO_INIT,
            retries: 0,
            deadline: None,
        }
    }

    fn arm(&mut self, now: Instant) {
        self.deadline.get_or_insert(now.saturating_add(self.rto));
    }

    fn reset(&mut self) {
        self.rto = RTO_INIT;
        self.retries = 0;
        self.deadline = None;
    }

    fn on_progress(&mut self, now: Instant, still_pending: bool) {
        self.rto = RTO_INIT;
        self.retries = 0;
        self.deadline = still_pending.then(|| now.saturating_add(self.rto));
    }

    fn take_expired(&mut self, now: Instant) -> bool {
        if self.deadline.is_some_and(|d| d <= now) {
            self.deadline = None;
            true
        } else {
            false
        }
    }

    fn backoff_retry(&mut self) -> Result<(), ()> {
        self.retries += 1;
        if self.retries > MAX_RETRIES {
            return Err(());
        }
        self.rto = (self.rto * 2).min(RTO_MAX);
        Ok(())
    }

    fn backoff_persist(&mut self, now: Instant) {
        self.rto = (self.rto * 2).min(RTO_MAX);
        self.deadline = Some(now.saturating_add(self.rto));
    }
}

/// Host-to-guest FIN lifecycle.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SendFin {
    /// Host write half is still open.
    Open,
    /// Host EOF observed at `eof`; FIN must be emitted once `snd_nxt == eof`.
    Pending { eof: Seq },
    /// FIN emitted at `eof`; waiting for guest ACK of `eof + 1`.
    Sent { eof: Seq },
    /// Guest acknowledged our FIN.
    Acked,
}

struct RecvState {
    /// Next sequence number expected from the guest (already written to host).
    rcv_nxt: Seq,
    /// In-order guest bytes after `rcv_nxt` gathered in the current batch and
    /// not yet flushed to the host socket.
    rcv_pending: usize,
    our_wscale: u8,
    fin_rcvd: bool,
    ack_due: bool,
    /// Guest data was dropped after a partial write; send duplicate ACKs once
    /// the window reopens so the guest triggers fast retransmit.
    request_retransmit: bool,
}

impl RecvState {
    fn rcv_expected(&self) -> Seq {
        self.rcv_nxt.add(self.rcv_pending as u32)
    }

    fn window_field(&self, window_bytes: usize) -> u16 {
        (window_bytes >> self.our_wscale).min(u16::MAX.into()) as u16
    }

    fn flush(&mut self, stream: &mut HostStream, bufs: &[io::IoSlice<'_>]) -> Result<(), ()> {
        let total = std::mem::take(&mut self.rcv_pending);
        if total == 0 {
            return Ok(());
        }
        match stream.write_vectored(bufs) {
            Ok(WriteOutcome::Accepted(n)) => {
                self.rcv_nxt = self.rcv_nxt.add(n as u32);
                self.request_retransmit = false;
                Ok(())
            }
            Ok(WriteOutcome::Blocked(n)) => {
                self.rcv_nxt = self.rcv_nxt.add(n as u32);
                self.request_retransmit = true;
                Ok(())
            }
            Err(err) => {
                tracing::debug!(
                    error = &err as &dyn std::error::Error,
                    "tcp host write failed"
                );
                Err(())
            }
        }
    }
}

struct SendState {
    /// Oldest data sequence number not yet acknowledged by the guest.
    snd_una: Seq,
    /// Next data sequence number to send (excluding FIN).
    snd_nxt: Seq,
    /// Guest's advertised receive window, scaled.
    snd_wnd: u32,
    guest_wscale: u8,
    mss: usize,
    fin: SendFin,
    dup_acks: u8,
}

impl SendState {
    fn in_flight(&self) -> usize {
        self.snd_nxt.since(self.snd_una) as usize
    }

    fn fin_outstanding(&self) -> bool {
        matches!(self.fin, SendFin::Sent { .. })
    }

    /// Sequence number immediately after all transmitted bytes and FIN.
    fn sent_end(&self) -> Seq {
        match self.fin {
            SendFin::Sent { eof } => eof.add(1),
            SendFin::Open | SendFin::Pending { .. } | SendFin::Acked => self.snd_nxt,
        }
    }

    fn rewind(&mut self, stream: &mut HostStream) -> Result<(), ()> {
        self.snd_nxt = self.snd_una;
        self.dup_acks = 0;
        stream.rewind().map_err(drop)?;
        if let SendFin::Sent { eof } = self.fin {
            self.fin = SendFin::Pending { eof };
        }
        Ok(())
    }
}

struct Established {
    recv: RecvState,
    send: SendState,
    rtx: Retransmit,
    reopen_check: Option<Instant>,
}

impl Established {
    fn from_handshake(hs: HandshakeParams) -> Self {
        let first_data = hs.isn.add(1);
        Self {
            recv: RecvState {
                rcv_nxt: hs.rcv_nxt,
                rcv_pending: 0,
                our_wscale: hs.our_wscale,
                fin_rcvd: false,
                ack_due: false,
                request_retransmit: false,
            },
            send: SendState {
                snd_una: first_data,
                snd_nxt: first_data,
                snd_wnd: hs.guest_wnd,
                guest_wscale: hs.guest_wscale,
                mss: hs.mss,
                fin: SendFin::Open,
                dup_acks: 0,
            },
            rtx: Retransmit::new(),
            reopen_check: None,
        }
    }

    fn is_done(&self) -> bool {
        self.recv.fin_rcvd && self.send.fin == SendFin::Acked
    }
}

enum TcpState {
    /// Host `connect()` is in progress; SYN-ACK has not been sent yet.
    Connecting(HandshakeParams),
    /// Host connected; sending/retransmitting SYN-ACK while awaiting guest ACK.
    SynAck {
        hs: HandshakeParams,
        needs_send: bool,
        rtx: Retransmit,
    },
    /// Three-way handshake complete.
    Established(Established),
}

struct TcpFlow {
    stream: HostStream,
    state: TcpState,
}

pub(crate) struct Tcp {
    flows: HashMap<FlowKey, TcpFlow>,
    limit: Option<usize>,
    isn_key: RandomState,
}

impl Tcp {
    pub fn new(limit: Option<usize>) -> Self {
        Self {
            flows: HashMap::new(),
            limit,
            isn_key: RandomState::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Processes a TCP segment from the guest. In-order payload is appended to
    /// `pending` to be written by [`Self::flush`].
    pub fn handle<'a, L: GuestLink + ?Sized>(
        &mut self,
        driver: &dyn Driver,
        emitter: &mut Emitter<'_, L>,
        key: FlowKey,
        host_peer: HostPeerAddr,
        tcp: &TcpRepr<'a>,
        pending: &mut PendingWrites<'a>,
    ) -> Result<(), DropReason> {
        let Some(flow) = self.flows.get_mut(&key) else {
            if tcp.control == TcpControl::Syn && tcp.ack_number.is_none() {
                return self.connect(driver, emitter, key, host_peer, tcp);
            }
            if tcp.control != TcpControl::Rst {
                reset_unknown(emitter, key, tcp);
            }
            return Ok(());
        };
        match flow.on_segment(tcp, key, pending) {
            Verdict::Keep => {}
            Verdict::Remove => {
                pending.take(key);
                self.flows.remove(&key);
            }
            Verdict::Reset => {
                pending.take(key);
                if let Some(flow) = self.flows.remove(&key) {
                    flow.reset(emitter, key);
                }
            }
        }
        Ok(())
    }

    /// Writes all guest payload slices gathered during a batch to their host
    /// sockets.
    pub fn flush<L: GuestLink + ?Sized>(
        &mut self,
        emitter: &mut Emitter<'_, L>,
        pending: PendingWrites<'_>,
    ) {
        for (key, bufs) in pending.flows {
            let Some(flow) = self.flows.get_mut(&key) else {
                continue;
            };
            if let TcpState::Established(est) = &mut flow.state {
                if est.recv.flush(&mut flow.stream, &bufs).is_err() {
                    if let Some(flow) = self.flows.remove(&key) {
                        flow.reset(emitter, key);
                    }
                }
            }
        }
    }

    fn connect<L: GuestLink + ?Sized>(
        &mut self,
        driver: &dyn Driver,
        emitter: &mut Emitter<'_, L>,
        key: FlowKey,
        host_peer: HostPeerAddr,
        syn: &TcpRepr<'_>,
    ) -> Result<(), DropReason> {
        if self.limit.is_some_and(|max| self.flows.len() >= max) {
            tracelimit::warn_ratelimited!(
                guest = %key.guest.0,
                peer = %key.peer.0,
                "tcp active-flow limit reached"
            );
            reset_unknown(emitter, key, syn);
            return Err(DropReason::FlowLimit(FlowProtocol::Tcp));
        }
        let stream = match HostStream::connect(driver, host_peer) {
            Ok(s) => s,
            Err(err) => {
                tracing::debug!(
                    error = &err as &dyn std::error::Error,
                    host_peer = %host_peer.0,
                    "tcp connect failed"
                );
                reset_unknown(emitter, key, syn);
                return Err(DropReason::Io(err));
            }
        };

        let isn = Seq(self.isn_key.hash_one((key, Instant::now().as_nanos())) as u32);
        let (guest_wscale, our_wscale) = match syn.window_scale {
            Some(ws) => (ws.min(14), OUR_WSCALE),
            None => (0, 0),
        };
        let (default_mss, ip_tcp_hdr) = match key.guest.0 {
            SocketAddr::V4(_) => (536, 40),
            SocketAddr::V6(_) => (1220, 60),
        };
        let max_mss = usize::from(emitter.cfg.mtu)
            .saturating_sub(ip_tcp_hdr)
            .max(64);
        let hs = HandshakeParams {
            isn,
            rcv_nxt: Seq(syn.seq_number.0 as u32).add(1),
            guest_wnd: syn.window_len.into(),
            guest_wscale,
            our_wscale,
            mss: syn
                .max_seg_size
                .map_or(default_mss, usize::from)
                .clamp(64, max_mss),
        };
        tracing::debug!(
            guest = %key.guest.0,
            peer = %key.peer.0,
            kernel_peek = stream.uses_kernel_peek(),
            "tcp connecting"
        );
        self.flows.insert(
            key,
            TcpFlow {
                stream,
                state: TcpState::Connecting(hs),
            },
        );
        Ok(())
    }

    /// Drives all active TCP flows and returns the earliest timer deadline.
    pub fn poll<L: GuestLink + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        emitter: &mut Emitter<'_, L>,
        scratch: &mut [u8],
        now: Instant,
    ) -> Option<Instant> {
        let mut next = None::<Instant>;
        self.flows.retain(|&key, flow| {
            match flow.poll(cx, emitter, key, scratch, now) {
                Verdict::Keep => {}
                Verdict::Remove => {
                    tracing::debug!(guest = %key.guest.0, peer = %key.peer.0, "tcp closed");
                    return false;
                }
                Verdict::Reset => {
                    flow.reset(emitter, key);
                    return false;
                }
            }
            for d in flow.deadlines().into_iter().flatten() {
                next = Some(next.map_or(d, |n| n.min(d)));
            }
            true
        });
        next
    }
}

impl TcpFlow {
    fn deadlines(&self) -> [Option<Instant>; 2] {
        match &self.state {
            TcpState::Connecting(_) => [None, None],
            TcpState::SynAck { rtx, .. } => [rtx.deadline, None],
            TcpState::Established(est) => [est.rtx.deadline, est.reopen_check],
        }
    }

    fn expected_rcv_nxt(&self) -> Seq {
        match &self.state {
            TcpState::Connecting(hs) | TcpState::SynAck { hs, .. } => hs.rcv_nxt,
            TcpState::Established(est) => est.recv.rcv_expected(),
        }
    }

    fn reset<L: GuestLink + ?Sized>(&self, emitter: &mut Emitter<'_, L>, key: FlowKey) {
        self.stream.abort();
        if emitter.max_frame_len() == 0 {
            return;
        }
        let (seq, ack) = match &self.state {
            TcpState::Connecting(hs) => (Seq(0), hs.rcv_nxt),
            TcpState::SynAck { hs, .. } => (hs.isn.add(1), hs.rcv_nxt),
            TcpState::Established(est) => (est.send.snd_nxt, est.recv.rcv_nxt),
        };
        let repr = segment(key, TcpControl::Rst, seq, Some(ack), 0);
        emit(emitter, key, &repr, &[], None);
    }

    fn on_segment<'a>(
        &mut self,
        tcp: &TcpRepr<'a>,
        key: FlowKey,
        pending: &mut PendingWrites<'a>,
    ) -> Verdict {
        if tcp.control == TcpControl::Rst {
            // Accept a reset only at the expected sequence number (RFC 5961
            // section 3), so a blind reset cannot tear down the host side.
            if Seq(tcp.seq_number.0 as u32) == self.expected_rcv_nxt() {
                self.stream.abort();
                return Verdict::Remove;
            }
            return Verdict::Keep;
        }

        let est = match &mut self.state {
            TcpState::Connecting(_) => return Verdict::Keep,
            TcpState::SynAck { hs, needs_send, .. } => {
                if tcp.control == TcpControl::Syn {
                    *needs_send = true;
                    return Verdict::Keep;
                }
                let expected_ack = hs.isn.add(1);
                if tcp.ack_number.map(|a| Seq(a.0 as u32)) != Some(expected_ack) {
                    return Verdict::Keep;
                }
                let hs = *hs;
                self.state = TcpState::Established(Established::from_handshake(hs));
                match &mut self.state {
                    TcpState::Established(est) => est,
                    _ => unreachable!(),
                }
            }
            TcpState::Established(est) => {
                if tcp.control == TcpControl::Syn {
                    est.recv.ack_due = true;
                    return Verdict::Keep;
                }
                est
            }
        };

        if let Some(ack) = tcp.ack_number {
            let pure = tcp.payload.is_empty() && tcp.control == TcpControl::None;
            if on_ack(
                &mut self.stream,
                &mut est.send,
                &mut est.rtx,
                Seq(ack.0 as u32),
                tcp.window_len,
                pure,
            )
            .is_err()
            {
                return Verdict::Reset;
            }
        }
        if on_data(&mut self.stream, &mut est.recv, tcp, key, pending).is_err() {
            return Verdict::Reset;
        }
        if est.is_done() {
            return Verdict::Remove;
        }
        Verdict::Keep
    }

    fn poll<L: GuestLink + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        emitter: &mut Emitter<'_, L>,
        key: FlowKey,
        scratch: &mut [u8],
        now: Instant,
    ) -> Verdict {
        if let TcpState::Connecting(hs) = self.state {
            match self.stream.poll_connected(cx) {
                Poll::Pending => return Verdict::Keep,
                Poll::Ready(Err(err)) => {
                    tracing::debug!(
                        peer = %key.peer.0,
                        error = &err as &dyn std::error::Error,
                        "tcp connect failed"
                    );
                    return Verdict::Reset;
                }
                Poll::Ready(Ok(())) => {
                    self.state = TcpState::SynAck {
                        hs,
                        needs_send: true,
                        rtx: Retransmit::new(),
                    };
                }
            }
        }

        match &mut self.state {
            TcpState::Connecting(_) => unreachable!(),
            TcpState::SynAck {
                hs,
                needs_send,
                rtx,
            } => {
                if rtx.take_expired(now) {
                    if rtx.backoff_retry().is_err() {
                        return Verdict::Reset;
                    }
                    *needs_send = true;
                }
                if *needs_send && emitter.max_frame_len() != 0 {
                    let window = self.stream.advertised_window(false).min(u16::MAX.into()) as u16;
                    let mss = match key.guest.0 {
                        SocketAddr::V4(_) => emitter.cfg.mtu.saturating_sub(40),
                        SocketAddr::V6(_) => emitter.cfg.mtu.saturating_sub(60),
                    };
                    let mut repr = segment(key, TcpControl::Syn, hs.isn, Some(hs.rcv_nxt), window);
                    repr.max_seg_size = Some(mss);
                    if hs.our_wscale != 0 {
                        repr.window_scale = Some(hs.our_wscale);
                    }
                    emit(emitter, key, &repr, &[], None);
                    *needs_send = false;
                    rtx.arm(now);
                }
                Verdict::Keep
            }
            TcpState::Established(est) => {
                poll_established(&mut self.stream, est, cx, emitter, key, scratch, now)
            }
        }
    }
}

fn on_ack(
    stream: &mut HostStream,
    send: &mut SendState,
    rtx: &mut Retransmit,
    ack: Seq,
    window: u16,
    pure: bool,
) -> Result<(), ()> {
    let end = send.sent_end();
    if !ack.within(send.snd_una, end) {
        return Ok(());
    }
    let data_ack = if ack.before(send.snd_nxt) {
        ack
    } else {
        send.snd_nxt
    };
    let acked = data_ack.since(send.snd_una) as usize;
    let new_wnd = u32::from(window) << send.guest_wscale;
    if acked > 0 {
        stream.ack(acked).map_err(drop)?;
        send.snd_una = data_ack;
        send.dup_acks = 0;
        rtx.on_progress(
            Instant::now(),
            send.in_flight() > 0 || send.fin_outstanding(),
        );
    } else if pure && new_wnd == send.snd_wnd && send.in_flight() > 0 {
        send.dup_acks = send.dup_acks.saturating_add(1);
        if send.dup_acks == 3 {
            send.rewind(stream)?;
        }
    }
    if send.fin_outstanding() && ack == end {
        send.fin = SendFin::Acked;
        if send.in_flight() == 0 {
            rtx.reset();
        }
    }
    send.snd_wnd = new_wnd;
    Ok(())
}

fn on_data<'a>(
    stream: &mut HostStream,
    recv: &mut RecvState,
    tcp: &TcpRepr<'a>,
    key: FlowKey,
    pending: &mut PendingWrites<'a>,
) -> Result<(), ()> {
    let fin = tcp.control == TcpControl::Fin;
    let mut data = tcp.payload;
    if data.is_empty() && !fin {
        return Ok(());
    }
    let seq = Seq(tcp.seq_number.0 as u32);
    let expected = recv.rcv_expected();
    if seq.before(expected) {
        // Retransmitted data: re-ACK and keep any unseen tail.
        recv.ack_due = true;
        let skip = expected.since(seq) as usize;
        if skip > data.len() || (skip == data.len() && !fin) {
            return Ok(());
        }
        data = &data[skip..];
    } else if seq != expected {
        // Out of order: drop without reassembly and trigger duplicate ACK.
        recv.ack_due = true;
        return Ok(());
    }

    if !data.is_empty() {
        if recv.fin_rcvd {
            return Ok(());
        }
        recv.ack_due = true;
        pending.push(key, data);
        recv.rcv_pending += data.len();
    }

    if fin && !recv.fin_rcvd {
        // Flush gathered data before half-closing so FIN follows all payload.
        let bufs = pending.take(key);
        recv.flush(stream, &bufs)?;
        if recv.rcv_nxt != seq.add(tcp.payload.len() as u32) {
            // Partial write: guest will retransmit the dropped data and FIN.
            return Ok(());
        }
        recv.fin_rcvd = true;
        recv.rcv_nxt = recv.rcv_nxt.add(1);
        recv.ack_due = true;
        stream.shutdown_write();
    }
    Ok(())
}

fn poll_established<L: GuestLink + ?Sized>(
    stream: &mut HostStream,
    est: &mut Established,
    cx: &mut Context<'_>,
    emitter: &mut Emitter<'_, L>,
    key: FlowKey,
    scratch: &mut [u8],
    now: Instant,
) -> Verdict {
    // 1. Retransmission and zero-window persist timers.
    if est.rtx.take_expired(now) {
        if est.send.in_flight() > 0 || est.send.fin_outstanding() {
            if est.rtx.backoff_retry().is_err() || est.send.rewind(stream).is_err() {
                return Verdict::Reset;
            }
        } else if est.send.snd_wnd == 0 {
            if emitter.max_frame_len() != 0 {
                let wnd = est
                    .recv
                    .window_field(stream.advertised_window(est.recv.fin_rcvd));
                let repr = segment(
                    key,
                    TcpControl::None,
                    est.send.snd_nxt.add(u32::MAX),
                    Some(est.recv.rcv_nxt),
                    wnd,
                );
                emit(emitter, key, &repr, &[], None);
            }
            est.rtx.backoff_persist(now);
        }
    }

    // 2. Evaluate send-buffer backpressure and reopen closed windows.
    let tx_wnd = match stream.poll_tx_window(cx, est.recv.fin_rcvd, now) {
        Ok(status) => status,
        Err(_) => return Verdict::Reset,
    };
    est.reopen_check = tx_wnd.reopen_check;
    if tx_wnd.reopened {
        est.recv.ack_due = true;
    }
    let window = est.recv.window_field(tx_wnd.window_bytes);

    // 3. Emit host data (and FIN on EOF) within the guest's window.
    if send_data(stream, est, cx, emitter, key, scratch, window, now).is_err() {
        return Verdict::Reset;
    }

    // 4. Emit a coalesced pure ACK (plus 3 duplicate ACKs if reopening after
    //    dropped guest data so the guest fast-retransmits immediately).
    let need_fast_rtx = est.recv.request_retransmit && !stream.is_write_blocked();
    if (est.recv.ack_due || need_fast_rtx) && emitter.max_frame_len() != 0 {
        let repr = segment(
            key,
            TcpControl::None,
            est.send.sent_end(),
            Some(est.recv.rcv_nxt),
            window,
        );
        emit(emitter, key, &repr, &[], None);
        est.recv.ack_due = false;
        if need_fast_rtx {
            let mut sent = 0;
            while sent < DUP_ACK_THRESHOLD && emitter.max_frame_len() != 0 {
                emit(emitter, key, &repr, &[], None);
                sent += 1;
            }
            est.recv.request_retransmit = sent < DUP_ACK_THRESHOLD;
        }
    }

    if est.is_done() {
        Verdict::Remove
    } else {
        Verdict::Keep
    }
}

fn send_data<L: GuestLink + ?Sized>(
    stream: &mut HostStream,
    est: &mut Established,
    cx: &mut Context<'_>,
    emitter: &mut Emitter<'_, L>,
    key: FlowKey,
    scratch: &mut [u8],
    window: u16,
    now: Instant,
) -> Result<(), ()> {
    let l3 = wire::l3_header_len(key.guest) + TCP_HEADER_LEN;
    let gso = emitter.rx_gso_supported(key.guest.0.is_ipv6());

    while matches!(est.send.fin, SendFin::Open | SendFin::Pending { .. }) {
        if let SendFin::Pending { eof } = est.send.fin {
            if est.send.snd_nxt == eof {
                if emitter.max_frame_len() == 0 {
                    break;
                }
                let repr = segment(key, TcpControl::Fin, eof, Some(est.recv.rcv_nxt), window);
                emit(emitter, key, &repr, &[], None);
                est.send.fin = SendFin::Sent { eof };
                est.recv.ack_due = false;
                est.rtx.arm(now);
                break;
            }
        }

        let avail = (est.send.snd_wnd as usize).saturating_sub(est.send.in_flight());
        if avail == 0 {
            if est.send.snd_wnd == 0 {
                est.rtx.arm(now);
            }
            break;
        }
        if emitter.max_frame_len() <= l3 {
            break;
        }

        let max_send = match est.send.fin {
            SendFin::Pending { eof } => avail.min(eof.since(est.send.snd_nxt) as usize),
            _ => avail,
        };
        let sent = match stream.poll_unsent(cx, est.send.snd_wnd as usize, max_send, scratch) {
            Poll::Pending => break,
            Poll::Ready(Ok(RecvData::Eof)) => {
                est.send.fin = SendFin::Pending {
                    eof: est.send.snd_nxt,
                };
                continue;
            }
            Poll::Ready(Ok(RecvData::Data(chunks))) => {
                let emitted = emit_data(
                    emitter,
                    key,
                    est.send.snd_nxt,
                    est.recv.rcv_nxt,
                    window,
                    chunks.as_slices(),
                    est.send.mss,
                    gso,
                    l3,
                );
                stream.commit_sent(emitted).map_err(drop)?;
                emitted
            }
            Poll::Ready(Err(err)) => {
                tracing::debug!(
                    error = &err as &dyn std::error::Error,
                    "tcp host read failed"
                );
                return Err(());
            }
        };
        if sent == 0 {
            break;
        }
        est.send.snd_nxt = est.send.snd_nxt.add(sent as u32);
        est.recv.ack_due = false;
        est.rtx.arm(now);
    }
    Ok(())
}

fn to_tcp_seq(seq: Seq) -> TcpSeqNumber {
    TcpSeqNumber(seq.0 as i32)
}

fn segment(
    key: FlowKey,
    control: TcpControl,
    seq: Seq,
    ack: Option<Seq>,
    window: u16,
) -> TcpRepr<'static> {
    TcpRepr {
        src_port: key.peer.0.port(),
        dst_port: key.guest.0.port(),
        control,
        seq_number: to_tcp_seq(seq),
        ack_number: ack.map(to_tcp_seq),
        window_len: window,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    }
}

fn emit<L: GuestLink + ?Sized>(
    emitter: &mut Emitter<'_, L>,
    key: FlowKey,
    repr: &TcpRepr<'_>,
    payload: &[&[u8]],
    gso_mss: Option<u16>,
) {
    let mut header = [0u8; wire::MAX_TCP_HEADER_LEN];
    let len = repr.header_len();
    let unspecified = IpAddress::Ipv4(Ipv4Address::UNSPECIFIED);
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut header[..len]),
        &unspecified,
        &unspecified,
        &ChecksumCapabilities::ignored(),
    );
    emitter.send_l4(
        key.peer,
        key.guest,
        FlowProtocol::Tcp,
        &header[..len],
        payload,
        gso_mss,
    );
}

/// Resets a guest segment matching no flow (RFC 9293 section 3.10.7.1).
fn reset_unknown<L: GuestLink + ?Sized>(
    emitter: &mut Emitter<'_, L>,
    key: FlowKey,
    tcp: &TcpRepr<'_>,
) {
    if emitter.max_frame_len() == 0 {
        return;
    }
    let seg_seq = Seq(tcp.seq_number.0 as u32);
    let repr = match tcp.ack_number {
        Some(ack) => segment(key, TcpControl::Rst, Seq(ack.0 as u32), None, 0),
        None => segment(
            key,
            TcpControl::Rst,
            Seq(0),
            Some(seg_seq.add(tcp.segment_len() as u32)),
            0,
        ),
    };
    emit(emitter, key, &repr, &[], None);
}

fn emit_data<L: GuestLink + ?Sized>(
    emitter: &mut Emitter<'_, L>,
    key: FlowKey,
    seq: Seq,
    ack: Seq,
    window: u16,
    payload: &[&[u8]],
    mss: usize,
    gso: bool,
    l3: usize,
) -> usize {
    let total: usize = payload.iter().map(|p| p.len()).sum();
    let mut offset = 0;
    while offset < total {
        let max = emitter.max_frame_len();
        if max <= l3 {
            break;
        }
        let room = max - l3;
        let take = if gso {
            (total - offset).min(room).min(MAX_GSO_PAYLOAD)
        } else {
            (total - offset).min(room).min(mss)
        };
        let gso_mss = (take > mss).then_some(mss as u16);
        let (parts, n) = sub_slices(payload, offset, take);
        let repr = segment(
            key,
            TcpControl::None,
            seq.add(offset as u32),
            Some(ack),
            window,
        );
        emit(emitter, key, &repr, &parts[..n], gso_mss);
        offset += take;
    }
    offset
}

/// Returns `len` bytes starting at `offset` within the concatenation of
/// `parts` (at most two), as at most two slices.
fn sub_slices<'a>(parts: &[&'a [u8]], offset: usize, len: usize) -> ([&'a [u8]; 2], usize) {
    let mut out: [&[u8]; 2] = [&[], &[]];
    let mut count = 0;
    let mut skip = offset;
    let mut want = len;
    for part in parts {
        if want == 0 {
            break;
        }
        if skip >= part.len() {
            skip -= part.len();
            continue;
        }
        let take = (part.len() - skip).min(want);
        out[count] = &part[skip..skip + take];
        count += 1;
        want -= take;
        skip = 0;
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn sub_slices_spans_parts() {
        let a = [1u8, 2, 3];
        let b = [4u8, 5];
        let parts = [&a[..], &b[..]];
        let (s, n) = sub_slices(&parts, 1, 3);
        assert_eq!(s[..n].concat(), [2, 3, 4]);
        let (s, n) = sub_slices(&parts, 3, 2);
        assert_eq!(s[..n].concat(), [4, 5]);
        let (_, n) = sub_slices(&parts, 0, 0);
        assert_eq!(n, 0);
    }
}
