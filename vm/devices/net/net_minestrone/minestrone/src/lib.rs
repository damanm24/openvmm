// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Minestrone: a passt-style user-mode L2-to-L4 network translator.
//!
//! Minestrone connects a guest Ethernet link to standard host TCP and UDP
//! sockets without running a full userspace TCP stack:
//!
//! * **Platform boundary (`platform`):** Encapsulates OS-specific host network
//!   discovery and TCP socket strategies behind `HostNetwork` and `TcpPlatform`
//!   traits (Linux, Windows, and Unix/macOS implementations).
//! * **Link services (`gateway`):** Answers ARP, DHCPv4, stateful DHCPv6, and
//!   NDP for the virtual link.
//! * **Address policy (`addr`):** Separates guest-wire addresses from
//!   host-network addresses and enforces DNS stub aliasing, guest-address
//!   aliasing, and gateway-to-loopback rules at a single boundary.
//! * **TCP (`tcp`):** Mirrors sequence numbers, ACKs, and windows between the
//!   guest and host sockets with batched vectored writes, OS-specific
//!   send-buffer accounting (`SO_MEMINFO` on Linux, `SIO_TCP_INFO` on Windows),
//!   and kernel-buffered RX (`SO_PEEK_OFF` + `MSG_TRUNC` on Linux 6.9+,
//!   bounded per-flow ring elsewhere).
//! * **UDP (`udp`):** Endpoint-independent NAT per guest source socket address.

mod addr;
mod gateway;
mod platform;
mod tcp;
#[cfg(test)]
mod tests;
mod udp;
mod wire;

pub use addr::LinkConfig;
pub use addr::MacAddress;
pub use gateway::ServiceError;
pub use wire::RxL4Meta;
pub use wire::RxMeta;
pub use wire::TxChecksum;

use addr::prefix_mask;
use addr::resolve_peer;
use pal_async::driver::Driver;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use platform::HostNetwork;
use platform::Platform;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::task::Context;
use std::time::Duration;
use thiserror::Error;
use wire::Emitter;
use wire::InboundPacket;

/// Size of the reusable scratch buffer for host socket peek/recv operations.
const SCRATCH_LEN: usize = 256 * 1024;
/// Default gateway MAC address (matching passt).
const GATEWAY_MAC: MacAddress = MacAddress([0x9a, 0x55, 0x9a, 0x55, 0x9a, 0x55]);
/// Fallback guest IPv4 address when the host has no usable IPv4 route.
const LOCAL_CLIENT_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 2, 1);
/// Fallback gateway IPv4 address when the host has no usable IPv4 route.
const LOCAL_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 2, 2);
const LOCAL_PREFIX_LEN: u8 = 16;
/// Fallback gateway IPv6 address when the host has no usable IPv6 route.
const LOCAL_GATEWAY_IPV6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// Transport protocol of a translated flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Limits on simultaneously active guest flows. `None` means unbounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowLimits {
    /// Maximum active TCP flows, including connecting flows.
    pub tcp: Option<usize>,
    /// Maximum active UDP flows.
    pub udp: Option<usize>,
}

impl FlowLimits {
    /// No limits. Only appropriate for a trusted guest.
    pub const UNBOUNDED: Self = Self {
        tcp: None,
        udp: None,
    };
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            tcp: Some(128),
            udp: Some(256),
        }
    }
}

/// Receive offloads supported by a [`GuestLink`].
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct RxOffloads {
    /// Guest NIC can complete partial TCP and UDP checksums.
    pub checksum: bool,
    /// Guest NIC can accept IPv4 TCP GSO superframes (requires `checksum`).
    pub tcp_v4_gso: bool,
    /// Guest NIC can accept IPv6 TCP GSO superframes (requires `checksum`).
    pub tcp_v6_gso: bool,
}

/// Guest-facing Ethernet link receiving translated frames.
pub trait GuestLink {
    /// Delivers one Ethernet frame whose bytes are split across `segments` in
    /// order, avoiding linearization of headers and payload.
    fn send_frame_segments(&mut self, segments: &[&[u8]], meta: &RxMeta);

    /// Delivers a single contiguous Ethernet frame.
    fn send_frame(&mut self, frame: &[u8], meta: &RxMeta) {
        self.send_frame_segments(&[frame], meta);
    }

    /// Returns the largest frame the link can currently accept, or 0 if no
    /// guest receive buffers are available.
    fn max_frame_len(&mut self) -> usize;

    /// Receive offloads enabled on the guest NIC.
    fn rx_offloads(&self) -> RxOffloads {
        RxOffloads::default()
    }
}

/// Configuration for a [`Minestrone`] instance.
#[derive(Debug, Clone)]
pub struct MinestroneParams {
    /// Addressing of the virtual link.
    pub link: LinkConfig,
    /// Limits on simultaneously active guest flows.
    pub flow_limits: FlowLimits,
    /// If true, allow guest traffic to host-local addresses (loopback,
    /// unspecified, IPv4 link-local) and route traffic addressed to the
    /// gateway to host loopback.
    pub allow_host_local_access: bool,
    /// True when `link.gateway_ip` is mirrored from the host's default route
    /// rather than a synthetic virtual address, so traffic to it is routed
    /// directly when `allow_host_local_access` is false.
    pub host_ipv4_gateway: bool,
    /// IPv6 default gateway mirrored from the host, when available.
    pub host_ipv6_gateway: Option<Ipv6Addr>,
    /// Host interface index used as the IPv6 scope ID for link-local DNS
    /// resolvers.
    pub host_ipv6_interface_index: u32,
    /// Optional alias for reaching `link.client_ip` on the host (passt's
    /// `--map-guest-addr`).
    pub map_guest_addr4: Option<Ipv4Addr>,
    /// IPv6 counterpart of `map_guest_addr4`, for `link.assigned_ipv6`.
    pub map_guest_addr6: Option<Ipv6Addr>,
    /// Port-53 DNS translations: `(guest_advertised_alias, host_resolver)`.
    pub dns_mappings: Vec<(IpAddr, IpAddr)>,
    /// Idle timeout for UDP flows.
    pub udp_timeout: Duration,
}

impl Default for MinestroneParams {
    fn default() -> Self {
        Self::new()
    }
}

impl MinestroneParams {
    /// Returns a configuration mirroring the host's default-route interface
    /// (as passt does), falling back to [`Self::local`] per IP version when no
    /// usable host interface is discovered.
    pub fn new() -> Self {
        let mut params = Self::local();
        if let Some(v4) = Platform::ipv4() {
            params.link.client_ip = v4.addr;
            params.link.net_mask = prefix_mask(v4.prefix_len);
            params.link.gateway_ip = v4.gateway;
            params.host_ipv4_gateway = true;
        }
        if let Some(v6) = Platform::ipv6() {
            params.link.assigned_ipv6 = Some(v6.addr);
            params.link.gateway_link_local_ipv6 = v6.gateway_link_local;
            params.host_ipv6_gateway = (!v6.gateway.is_unspecified()).then_some(v6.gateway);
            params.host_ipv6_interface_index = v6.interface_index;
        }
        params.configure_dns(Platform::nameservers());
        params
    }

    /// Returns a link-local configuration for a host without discovered
    /// connectivity: guest `169.254.2.1/16`, gateway `169.254.2.2`, IPv6
    /// link-local router `fe80::1`, and the host's nameservers.
    pub fn local() -> Self {
        let mut params = Self {
            link: LinkConfig {
                mtu: 1500,
                gateway_mac: GATEWAY_MAC,
                gateway_ip: LOCAL_GATEWAY_IP,
                client_mac: MacAddress([0, 0, 0, 0, 1, 0]),
                client_ip: LOCAL_CLIENT_IP,
                net_mask: prefix_mask(LOCAL_PREFIX_LEN),
                gateway_link_local_ipv6: LOCAL_GATEWAY_IPV6,
                assigned_ipv6: None,
                client_ip_ipv6: None,
                client_ip_ipv6_routable: None,
                nameservers: Vec::new(),
            },
            flow_limits: FlowLimits::default(),
            allow_host_local_access: true,
            host_ipv4_gateway: false,
            host_ipv6_gateway: Some(LOCAL_GATEWAY_IPV6),
            host_ipv6_interface_index: 0,
            map_guest_addr4: None,
            map_guest_addr6: None,
            dns_mappings: Vec::new(),
            udp_timeout: Duration::from_secs(300),
        };
        params.configure_dns(Platform::nameservers());
        params
    }

    /// Places the guest on a private IPv4 subnet instead. For `192.168.0.0/24`,
    /// the gateway becomes `192.168.0.1` and the guest `192.168.0.2`. IPv6 is
    /// unchanged.
    pub fn set_cidr(&mut self, cidr: &str) -> Result<(), InvalidCidr> {
        let cidr: smoltcp::wire::Ipv4Cidr = cidr.parse().map_err(|()| InvalidCidr)?;
        if cidr.prefix_len() > 30 {
            return Err(InvalidCidr);
        }
        let base = cidr.network().address().to_bits();
        self.link.gateway_ip = Ipv4Addr::from_bits(base + 1);
        self.link.client_ip = Ipv4Addr::from_bits(base + 2);
        self.link.net_mask = cidr.netmask();
        self.host_ipv4_gateway = false;
        self.configure_dns(Platform::nameservers());
        Ok(())
    }

    /// Configures guest-advertised nameservers and port-53 DNS aliases for
    /// loopback or gateway-hosted resolvers.
    pub(crate) fn configure_dns(&mut self, nameservers: Vec<IpAddr>) {
        self.dns_mappings.clear();
        let first_v4 = nameservers.iter().copied().find(IpAddr::is_ipv4);
        let first_v6 = nameservers.iter().copied().find(IpAddr::is_ipv6);
        self.link.nameservers = nameservers
            .into_iter()
            .filter_map(|host| {
                let gateway: IpAddr = match host {
                    IpAddr::V4(_) => self.link.gateway_ip.into(),
                    IpAddr::V6(_) => self.host_ipv6_gateway?.into(),
                };
                if self.allow_host_local_access && (host.is_loopback() || host == gateway) {
                    if gateway.is_unspecified() {
                        return None;
                    }
                    let resolver = if host.is_ipv4() { first_v4 } else { first_v6 }?;
                    if !self.dns_mappings.iter().any(|(alias, _)| *alias == gateway) {
                        self.dns_mappings.push((gateway, resolver));
                    }
                    Some(gateway)
                } else {
                    (!host.is_loopback()).then_some(host)
                }
            })
            .collect();
    }
}

/// Error indicating that a CIDR is invalid or too small for a gateway and a
/// guest.
#[derive(Debug, Error)]
#[error("invalid CIDR")]
pub struct InvalidCidr;

/// Reason a guest frame was dropped.
#[derive(Debug, Error)]
pub enum DropReason {
    /// The frame could not be parsed.
    #[error("packet parsing error")]
    Packet(#[from] smoltcp::wire::Error),
    /// The frame is malformed.
    #[error("malformed packet")]
    Malformed,
    /// A virtual-gateway service rejected the frame.
    #[error("gateway service error")]
    Service(#[from] ServiceError),
    /// The EtherType is not supported.
    #[error("unsupported ethertype {0:#06x}")]
    UnsupportedEthertype(u16),
    /// The IP protocol / next header is not supported.
    #[error("unsupported ip protocol {0}")]
    UnsupportedIpProtocol(u8),
    /// A header checksum is invalid.
    #[error("checksum failure")]
    Checksum,
    /// IP fragments are not supported.
    #[error("fragmented packets are not supported")]
    FragmentedPacket,
    /// The destination may not be reached from the guest.
    #[error("destination address not allowed")]
    DestinationNotAllowed,
    /// The active-flow limit for the protocol was reached.
    #[error("{0:?} active-flow limit reached")]
    FlowLimit(FlowProtocol),
    /// A host socket operation failed.
    #[error("host socket error")]
    Io(#[source] std::io::Error),
}

/// A driver-bound Minestrone translator instance.
///
/// Owns the async [`Driver`], timer, and all active host sockets so dropping
/// the instance cleanly tears down every flow bound to that driver.
pub struct Minestrone {
    driver: Box<dyn Driver>,
    timer: PolledTimer,
    params: MinestroneParams,
    tcp: tcp::Tcp,
    udp: udp::Udp,
    scratch: Box<[u8]>,
}

impl Minestrone {
    /// Creates a new translator bound to `driver`.
    pub fn new(params: MinestroneParams, driver: Box<dyn Driver>) -> Self {
        let timer = PolledTimer::new(driver.as_ref());
        Self {
            tcp: tcp::Tcp::new(params.flow_limits.tcp),
            udp: udp::Udp::new(params.flow_limits.udp, params.udp_timeout),
            params,
            driver,
            timer,
            scratch: vec![0; SCRATCH_LEN].into_boxed_slice(),
        }
    }

    /// Sets the link IP MTU (advertised in DHCP/NDP and used to clamp TCP MSS).
    pub fn set_mtu(&mut self, mtu: u16) {
        self.params.link.mtu = mtu;
    }

    /// Returns the current configuration.
    pub fn params(&self) -> &MinestroneParams {
        &self.params
    }

    /// Returns the number of active `(tcp, udp)` flows.
    pub fn flow_counts(&self) -> (usize, usize) {
        (self.tcp.len(), self.udp.len())
    }

    /// Processes a single Ethernet frame transmitted by the guest.
    ///
    /// Prefer [`Self::send_batch`] when multiple guest frames are available so
    /// TCP payload for each flow is written with one vectored send.
    pub fn send<L: GuestLink + ?Sized>(
        &mut self,
        link: &mut L,
        frame: &[u8],
        checksum: &TxChecksum,
    ) -> Result<(), DropReason> {
        let mut pending = tcp::PendingWrites::default();
        let result = self.handle_frame(link, frame, checksum, &mut pending);
        let mut emitter = Emitter {
            cfg: &self.params.link,
            link,
        };
        self.tcp.flush(&mut emitter, pending);
        result
    }

    /// Processes a batch of Ethernet frames transmitted by the guest, invoking
    /// `on_drop` for each dropped frame. In-order TCP payload for each flow is
    /// gathered without copying and flushed with one vectored send per flow.
    pub fn send_batch<'f, L: GuestLink + ?Sized>(
        &mut self,
        link: &mut L,
        frames: impl IntoIterator<Item = (&'f [u8], TxChecksum)>,
        mut on_drop: impl FnMut(DropReason),
    ) {
        let mut pending = tcp::PendingWrites::default();
        for (frame, checksum) in frames {
            if let Err(err) = self.handle_frame(link, frame, &checksum, &mut pending) {
                on_drop(err);
            }
        }
        let mut emitter = Emitter {
            cfg: &self.params.link,
            link,
        };
        self.tcp.flush(&mut emitter, pending);
    }

    fn handle_frame<'f, L: GuestLink + ?Sized>(
        &mut self,
        link: &mut L,
        frame: &'f [u8],
        checksum: &TxChecksum,
        pending: &mut tcp::PendingWrites<'f>,
    ) -> Result<(), DropReason> {
        match wire::decode(frame, checksum)? {
            InboundPacket::Arp { src_mac, payload } => {
                gateway::handle_arp(&self.params.link, src_mac, payload, link)?;
                Ok(())
            }
            InboundPacket::Dhcpv4 { payload } => {
                gateway::handle_dhcp(&self.params.link, payload, link)?;
                Ok(())
            }
            InboundPacket::Dhcpv6 { src_ip, payload } => {
                gateway::handle_dhcpv6(&self.params.link, src_ip, payload, link)?;
                Ok(())
            }
            InboundPacket::Ndp {
                src_mac,
                src_ip,
                payload,
            } => {
                gateway::handle_ndp(&mut self.params.link, src_mac, src_ip, payload, link)?;
                Ok(())
            }
            InboundPacket::Tcp {
                guest,
                peer,
                segment,
            } => {
                let resolved = resolve_peer(&self.params, peer)?;
                let mut emitter = Emitter {
                    cfg: &self.params.link,
                    link,
                };
                self.tcp.handle(
                    self.driver.as_ref(),
                    &mut emitter,
                    tcp::FlowKey { guest, peer },
                    resolved.host_addr(),
                    &segment,
                    pending,
                )
            }
            InboundPacket::Udp {
                guest,
                peer,
                payload,
            } => {
                let resolved = resolve_peer(&self.params, peer)?;
                self.udp
                    .handle(self.driver.as_ref(), guest, resolved, payload)
            }
        }
    }

    /// Polls host sockets and flow timers, emitting resulting frames to `link`.
    pub fn poll<L: GuestLink + ?Sized>(&mut self, cx: &mut Context<'_>, link: &mut L) {
        let now = Instant::now();
        let mut emitter = Emitter {
            cfg: &self.params.link,
            link,
        };
        let tcp_next = self.tcp.poll(cx, &mut emitter, &mut self.scratch, now);
        let udp_next = self.udp.poll(cx, &mut emitter, &mut self.scratch, now);
        let next = match (tcp_next, udp_next) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(deadline) = next {
            if self.timer.poll_until(cx, deadline).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
    }
}
