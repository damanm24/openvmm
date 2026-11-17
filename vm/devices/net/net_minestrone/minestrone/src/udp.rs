// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Endpoint-independent UDP NAT translation (RFC 4787).
//!
//! Each [`GuestAddr`] owns one bound host UDP socket that sends to any allowed
//! [`ResolvedPeer`] and forwards incoming datagrams back to the guest. When a
//! peer was rewritten ([`ResolvedPeer::Alias`], such as a gateway alias, DNS
//! stub alias, or guest-address alias), the flow records the `(host, wire)`
//! pair so replies map back accurately without rewriting direct conversations.

use crate::DropReason;
use crate::FlowProtocol;
use crate::GuestLink;
use crate::addr::GuestAddr;
use crate::addr::HostPeerAddr;
use crate::addr::ResolvedPeer;
use crate::addr::WirePeerAddr;
use crate::wire;
use crate::wire::Emitter;
use pal_async::driver::Driver;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
use pal_async::timer::Instant;
use smoltcp::wire::UDP_HEADER_LEN;
use socket2::Domain;
use socket2::Protocol;
use socket2::Socket;
use socket2::Type;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;

struct UdpFlow {
    socket: PolledSocket<UdpSocket>,
    idle_deadline: Instant,
    /// `(host, wire)` mappings recorded when this flow sends to an aliased
    /// peer. Empty (zero heap allocation) on the normal direct path.
    aliases: Vec<(HostPeerAddr, WirePeerAddr)>,
}

impl UdpFlow {
    fn record_peer(&mut self, peer: ResolvedPeer) {
        if let ResolvedPeer::Alias { host, wire } = peer {
            let entry = (strip_scope(host), wire);
            if !self.aliases.contains(&entry) {
                self.aliases.push(entry);
            }
        }
    }

    fn wire_source(&self, host_src: SocketAddr) -> WirePeerAddr {
        let unscoped = strip_scope(HostPeerAddr(host_src));
        self.aliases
            .iter()
            .find_map(|&(host, wire)| (host == unscoped).then_some(wire))
            .unwrap_or(WirePeerAddr(unscoped.0))
    }
}

fn strip_scope(addr: HostPeerAddr) -> HostPeerAddr {
    match addr.0 {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => {
            HostPeerAddr(SocketAddr::new((*v6.ip()).into(), v6.port()))
        }
        _ => addr,
    }
}

pub(crate) struct Udp {
    flows: HashMap<GuestAddr, UdpFlow>,
    limit: Option<usize>,
    timeout: Duration,
}

impl Udp {
    pub fn new(limit: Option<usize>, timeout: Duration) -> Self {
        Self {
            flows: HashMap::new(),
            limit,
            timeout,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Sends a guest datagram from `guest` to `peer`.
    pub fn handle(
        &mut self,
        driver: &dyn Driver,
        guest: GuestAddr,
        peer: ResolvedPeer,
        payload: &[u8],
    ) -> Result<(), DropReason> {
        let now = Instant::now();
        let active = self.flows.len();
        let flow = match self.flows.entry(guest) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                if self.limit.is_some_and(|max| active >= max) {
                    tracelimit::warn_ratelimited!(guest = %guest.0, "udp active-flow limit reached");
                    return Err(DropReason::FlowLimit(FlowProtocol::Udp));
                }
                let (domain, bind): (Domain, SocketAddr) = match guest.0 {
                    SocketAddr::V4(_) => (Domain::IPV4, (Ipv4Addr::UNSPECIFIED, 0).into()),
                    SocketAddr::V6(_) => (Domain::IPV6, (Ipv6Addr::UNSPECIFIED, 0).into()),
                };
                let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
                    .map_err(DropReason::Io)?;
                if domain == Domain::IPV6 {
                    socket.set_only_v6(true).map_err(DropReason::Io)?;
                }
                socket.bind(&bind.into()).map_err(DropReason::Io)?;
                let socket =
                    PolledSocket::new(driver, UdpSocket::from(socket)).map_err(DropReason::Io)?;
                e.insert(UdpFlow {
                    socket,
                    idle_deadline: now,
                    aliases: Vec::new(),
                })
            }
        };
        flow.idle_deadline = now.saturating_add(self.timeout);
        flow.record_peer(peer);
        match flow.socket.get().send_to(payload, peer.host_addr().0) {
            Ok(_) => Ok(()),
            // Host send buffer is full: drop, as a congested link would.
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(err) => Err(DropReason::Io(err)),
        }
    }

    /// Delivers received host datagrams to the guest and expires idle flows.
    /// Returns the earliest idle deadline.
    pub fn poll<L: GuestLink + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        emitter: &mut Emitter<'_, L>,
        scratch: &mut [u8],
        now: Instant,
    ) -> Option<Instant> {
        let mut next = None::<Instant>;
        self.flows.retain(|&guest, flow| {
            loop {
                let max = emitter.max_frame_len();
                let header = wire::l3_header_len(guest) + UDP_HEADER_LEN;
                if max <= header {
                    break;
                }
                let (n, host_src) =
                    match flow
                        .socket
                        .poll_io(cx, InterestSlot::Read, PollEvents::IN, |s| {
                            s.get().recv_from(scratch)
                        }) {
                        Poll::Ready(Ok(r)) => r,
                        Poll::Ready(Err(err)) => {
                            // Asynchronous ICMP errors for earlier sends surface here; ignore.
                            tracing::trace!(
                                error = &err as &dyn std::error::Error,
                                "udp recv error"
                            );
                            continue;
                        }
                        Poll::Pending => break,
                    };
                if header + n > max || n > u16::MAX as usize - UDP_HEADER_LEN {
                    tracelimit::warn_ratelimited!(len = n, "dropping oversized udp datagram");
                    continue;
                }
                flow.idle_deadline = now.saturating_add(self.timeout);
                let wire_src = flow.wire_source(host_src);
                let udp_len = (UDP_HEADER_LEN + n) as u16;
                let mut udp = [0u8; UDP_HEADER_LEN];
                udp[0..2].copy_from_slice(&wire_src.0.port().to_be_bytes());
                udp[2..4].copy_from_slice(&guest.0.port().to_be_bytes());
                udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
                emitter.send_l4(
                    wire_src,
                    guest,
                    FlowProtocol::Udp,
                    &udp,
                    &[&scratch[..n]],
                    None,
                );
            }
            if flow.idle_deadline <= now {
                return false;
            }
            next = Some(next.map_or(flow.idle_deadline, |n| n.min(flow.idle_deadline)));
            true
        });
        next
    }
}
