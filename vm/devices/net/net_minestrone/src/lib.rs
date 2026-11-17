// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A network backend endpoint that connects a guest NIC to the host network
//! through the [`minestrone`] passt-style translator.

#![forbid(unsafe_code)]

pub mod resolver;

use async_trait::async_trait;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use minestrone::DropReason;
use minestrone::FlowProtocol;
use minestrone::GuestLink;
use minestrone::Minestrone;
use minestrone::MinestroneParams;
use minestrone::RxMeta;
use minestrone::RxOffloads;
use minestrone::TxChecksum;
use net_backend::BufferAccess;
use net_backend::L4Protocol;
use net_backend::QueueConfig;
use net_backend::RssConfig;
use net_backend::RxChecksumState;
use net_backend::RxGsoProtocol;
use net_backend::RxId;
use net_backend::RxMetadata;
use net_backend::RxOffload;
use net_backend::RxOffloadSupport;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxOffloadSupport;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use std::collections::VecDeque;
use std::task::Context;
use std::task::Poll;

/// Largest frame accepted from the guest, bounded by the 64 KiB TSO limit.
const MAX_TX_FRAME: usize = 64 * 1024 + 256;
/// Bytes of guest frames processed as one batch so each TCP flow flushes with
/// a single vectored send.
const TX_BATCH_LEN: usize = 1024 * 1024;

/// A Minestrone network endpoint factory.
#[derive(InspectMut)]
pub struct MinestroneEndpoint {
    #[inspect(skip)]
    params: MinestroneParams,
}

impl MinestroneEndpoint {
    /// Creates an endpoint with the given configuration.
    pub fn new(params: MinestroneParams) -> Self {
        Self { params }
    }
}

#[async_trait]
impl net_backend::Endpoint for MinestroneEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "minestrone"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        let [config] = <[QueueConfig; 1]>::try_from(config)
            .map_err(|c| anyhow::anyhow!("minestrone supports one queue, got {}", c.len()))?;
        queues.push(Box::new(MinestroneQueue {
            minestrone: Minestrone::new(self.params.clone(), config.driver),
            state: QueueState::default(),
            stats: Stats::default(),
            enabled_rx_offloads: config.enabled_rx_offloads,
        }));
        Ok(())
    }

    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        true
    }

    fn tx_offload_support(&self) -> TxOffloadSupport {
        // The guest may skip checksums and send TSO superframes: TCP payload
        // is written directly to host stream sockets, which segment it.
        TxOffloadSupport {
            ipv4_header: true,
            tcp: true,
            udp: true,
            tso: true,
            uso: false,
        }
    }
}

/// The single queue of a [`MinestroneEndpoint`].
pub struct MinestroneQueue {
    minestrone: Minestrone,
    state: QueueState,
    stats: Stats,
    enabled_rx_offloads: RxOffloadSupport,
}

impl InspectMut for MinestroneQueue {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let (tcp_flows, udp_flows) = self.minestrone.flow_counts();
        req.respond()
            .field("rx_avail", self.state.rx_avail.len())
            .field("rx_ready", self.state.rx_ready.len())
            .field("tx_avail", self.state.tx_avail.len())
            .field("tx_ready", self.state.tx_ready.len())
            .field("tcp_flows", tcp_flows)
            .field("udp_flows", udp_flows)
            .field("stats", &self.stats);
    }
}

#[derive(Default)]
struct QueueState {
    rx_avail: VecDeque<RxId>,
    rx_ready: VecDeque<RxId>,
    tx_avail: VecDeque<TxSegment>,
    tx_ready: VecDeque<TxId>,
    /// Reusable arena holding guest frames copied for the current transmit batch.
    tx_arena: Vec<u8>,
    tx_frames: Vec<(std::ops::Range<usize>, TxChecksum)>,
}

#[derive(Inspect, Default)]
struct Stats {
    rx_dropped: Counter,
    tx_dropped: Counter,
    tx_errors: Counter,
    tx_unknown: Counter,
}

impl MinestroneQueue {
    fn process_tx(&mut self, pool: &mut dyn BufferAccess) {
        let mut arena = std::mem::take(&mut self.state.tx_arena);
        let mut frames = std::mem::take(&mut self.state.tx_frames);
        while !self.state.tx_avail.is_empty() {
            if arena.len() < TX_BATCH_LEN {
                arena.resize(TX_BATCH_LEN, 0);
            }
            frames.clear();
            let mut used = 0;
            while let Some(head) = self.state.tx_avail.front() {
                let TxSegmentType::Head(meta) = &head.ty else {
                    unreachable!("tx packets start with a head segment")
                };
                let tx_id = meta.id;
                let len = meta.len as usize;
                if len <= MAX_TX_FRAME && used + len > arena.len() {
                    break;
                }
                let segment_count = meta.segment_count as usize;
                let checksum = TxChecksum {
                    ipv4: meta.flags.offload_ip_header_checksum(),
                    tcp: meta.flags.offload_tcp_checksum(),
                    udp: meta.flags.offload_udp_checksum(),
                    tso: meta
                        .flags
                        .offload_tcp_segmentation()
                        .then_some(meta.max_segment_size),
                    gso: None,
                };

                let segments = self.state.tx_avail.drain(..segment_count);
                if len > MAX_TX_FRAME {
                    drop(segments);
                    tracelimit::warn_ratelimited!(len, "dropping oversized tx frame");
                    self.stats.tx_errors.increment();
                } else {
                    let frame = &mut arena[used..used + len];
                    let gm = pool.guest_memory();
                    let mut offset = 0;
                    let mut ok = true;
                    for segment in segments {
                        let end = offset + segment.len as usize;
                        let Some(dest) = frame.get_mut(offset..end) else {
                            break;
                        };
                        if let Err(err) = gm.read_at(segment.gpa, dest) {
                            tracelimit::error_ratelimited!(
                                error = &err as &dyn std::error::Error,
                                "failed to read tx frame from guest memory"
                            );
                            ok = false;
                        }
                        offset = end;
                    }
                    if ok {
                        // Zero any trailing gap so previous arena bytes are never exposed.
                        frame[offset..].fill(0);
                        frames.push((used..used + len, checksum));
                        used += len;
                    } else {
                        self.stats.tx_errors.increment();
                    }
                }
                self.state.tx_ready.push_back(tx_id);
            }

            let mut link = QueueLink {
                rx_avail: &mut self.state.rx_avail,
                rx_ready: &mut self.state.rx_ready,
                rx_dropped: &mut self.stats.rx_dropped,
                pool,
                offloads: self.enabled_rx_offloads,
            };
            let tx_dropped = &mut self.stats.tx_dropped;
            let tx_errors = &mut self.stats.tx_errors;
            let tx_unknown = &mut self.stats.tx_unknown;
            self.minestrone.send_batch(
                &mut link,
                frames
                    .iter()
                    .map(|(range, checksum)| (&arena[range.clone()], *checksum)),
                |err| {
                    tracing::debug!(error = &err as &dyn std::error::Error, "tx frame dropped");
                    match err {
                        DropReason::FlowLimit(_)
                        | DropReason::DestinationNotAllowed
                        | DropReason::Io(_) => tx_dropped.increment(),
                        DropReason::UnsupportedEthertype(_)
                        | DropReason::UnsupportedIpProtocol(_)
                        | DropReason::Service(_) => tx_unknown.increment(),
                        DropReason::Packet(_)
                        | DropReason::Malformed
                        | DropReason::Checksum
                        | DropReason::FragmentedPacket => tx_errors.increment(),
                    }
                },
            );
        }
        self.state.tx_arena = arena;
        self.state.tx_frames = frames;
    }
}

impl net_backend::Queue for MinestroneQueue {
    fn poll_ready(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) -> Poll<()> {
        self.process_tx(pool);
        let mut link = QueueLink {
            rx_avail: &mut self.state.rx_avail,
            rx_ready: &mut self.state.rx_ready,
            rx_dropped: &mut self.stats.rx_dropped,
            pool,
            offloads: self.enabled_rx_offloads,
        };
        self.minestrone.poll(cx, &mut link);
        if !self.state.tx_ready.is_empty() || !self.state.rx_ready.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn rx_avail(&mut self, _pool: &mut dyn BufferAccess, done: &[RxId]) {
        self.state.rx_avail.extend(done);
    }

    fn rx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let n = packets.len().min(self.state.rx_ready.len());
        for (x, y) in packets.iter_mut().zip(self.state.rx_ready.drain(..n)) {
            *x = y;
        }
        Ok(n)
    }

    fn tx_avail(
        &mut self,
        _pool: &mut dyn BufferAccess,
        segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        self.state.tx_avail.extend(segments.iter().cloned());
        Ok((false, segments.len()))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        done: &mut [TxId],
    ) -> Result<usize, TxError> {
        let n = done.len().min(self.state.tx_ready.len());
        for (x, y) in done.iter_mut().zip(self.state.tx_ready.drain(..n)) {
            *x = y;
        }
        Ok(n)
    }
}

struct QueueLink<'a> {
    rx_avail: &'a mut VecDeque<RxId>,
    rx_ready: &'a mut VecDeque<RxId>,
    rx_dropped: &'a mut Counter,
    pool: &'a mut dyn BufferAccess,
    offloads: RxOffloadSupport,
}

impl GuestLink for QueueLink<'_> {
    fn send_frame_segments(&mut self, segments: &[&[u8]], meta: &RxMeta) {
        let Some(rx_id) = self.rx_avail.pop_front() else {
            self.rx_dropped.increment();
            return;
        };
        let len: usize = segments.iter().map(|s| s.len()).sum();
        if len > self.pool.capacity(rx_id) as usize {
            tracelimit::warn_ratelimited!(len, "dropping rx frame: too large");
            self.rx_dropped.increment();
            self.rx_avail.push_front(rx_id);
            return;
        }

        let (l4_protocol, l4_checksum, offload) = match meta.l4 {
            None => (
                L4Protocol::Unknown,
                RxChecksumState::Unknown,
                RxOffload::default(),
            ),
            Some(l4) => {
                let protocol = match l4.protocol {
                    FlowProtocol::Tcp => L4Protocol::Tcp,
                    FlowProtocol::Udp => L4Protocol::Udp,
                };
                let checksum_state = if l4.checksum_partial {
                    RxChecksumState::Unknown
                } else {
                    RxChecksumState::Good
                };
                let offload = if let Some(mss) = l4.gso_mss {
                    let gso_proto = if meta.ipv4_checksum_good {
                        RxGsoProtocol::TcpV4
                    } else {
                        RxGsoProtocol::TcpV6
                    };
                    RxOffload::tcp_gso(
                        gso_proto,
                        l4.header_offset + l4.header_len,
                        mss,
                        Some(l4.header_offset),
                    )
                } else if l4.checksum_partial {
                    let csum_offset = match l4.protocol {
                        FlowProtocol::Tcp => 16,
                        FlowProtocol::Udp => 6,
                    };
                    RxOffload::checksum(l4.header_offset, csum_offset)
                } else {
                    RxOffload::default()
                };
                (protocol, checksum_state, offload)
            }
        };

        self.pool.write_packet_segments(
            rx_id,
            &RxMetadata {
                offset: 0,
                len,
                ip_checksum: if meta.ipv4_checksum_good {
                    RxChecksumState::Good
                } else {
                    RxChecksumState::Unknown
                },
                l4_checksum,
                l4_protocol,
                offload,
                vlan: None,
            },
            segments,
        );
        self.rx_ready.push_back(rx_id);
    }

    fn max_frame_len(&mut self) -> usize {
        self.rx_avail
            .front()
            .map_or(0, |&rx_id| self.pool.capacity(rx_id) as usize)
    }

    fn rx_offloads(&self) -> RxOffloads {
        RxOffloads {
            checksum: self.offloads.checksum,
            tcp_v4_gso: self.offloads.tcpv4_gso,
            tcp_v6_gso: self.offloads.tcpv6_gso,
        }
    }
}
