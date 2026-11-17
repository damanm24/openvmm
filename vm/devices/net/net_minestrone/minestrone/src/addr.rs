// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Domain address types, virtual-link configuration, and outbound address
//! policy.
//!
//! Guest-wire addresses ([`GuestAddr`], [`WirePeerAddr`]) are distinct types
//! from host-network addresses ([`HostPeerAddr`]). All translation between the
//! two passes through [`resolve_peer`].
//!
//! ## Address policy precedence
//!
//! 1. **Port 53 DNS overrides:** configured `dns_mappings` rewrite the
//!    advertised alias to the host resolver (`Alias`), and advertised
//!    link-local IPv6 resolvers are routed with `host_ipv6_interface_index`
//!    (`Direct`).
//! 2. **Guest-address aliases (`map_guest_addr4/6`):** rewrite the alias to
//!    the guest's mirrored host address (`Alias`).
//! 3. **Gateway alias:** when `allow_host_local_access` is true, traffic to
//!    the gateway IPv4/IPv6 routes to host loopback (`Alias`). When false, a
//!    virtual gateway is denied while a mirrored real IPv4 gateway falls
//!    through as an ordinary destination.
//! 4. **Blocked addresses:** multicast, broadcast, non-gateway link-local
//!    IPv6, and (when `!allow_host_local_access`) host-local IPv4/IPv6 are
//!    denied.
//! 5. **All other unicast destinations:** pass through unchanged (`Direct`).

use crate::DropReason;
use crate::MinestroneParams;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;

/// Standard DNS port number.
pub(crate) const DNS_PORT: u16 = 53;

/// A 6-byte Ethernet MAC address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct MacAddress(pub [u8; 6]);

impl From<[u8; 6]> for MacAddress {
    fn from(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }
}

impl From<MacAddress> for [u8; 6] {
    fn from(mac: MacAddress) -> Self {
        mac.0
    }
}

/// Guest-side socket address as seen on the virtual link.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) struct GuestAddr(pub SocketAddr);

/// Remote peer socket address as seen by the guest on the virtual link.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) struct WirePeerAddr(pub SocketAddr);

/// Remote peer socket address on the host network (may include an IPv6 scope).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) struct HostPeerAddr(pub SocketAddr);

/// Result of translating a guest-chosen [`WirePeerAddr`] to a host target.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedPeer {
    /// Wire peer equals host peer (apart from any IPv6 interface scope).
    Direct(HostPeerAddr),
    /// Wire peer was rewritten to a different host target (gateway alias, DNS
    /// stub alias, or guest-address alias). UDP flows remember the mapping so
    /// replies translate back without guessing.
    Alias {
        host: HostPeerAddr,
        wire: WirePeerAddr,
    },
}

impl ResolvedPeer {
    /// Returns the host socket address to connect or send to.
    pub fn host_addr(self) -> HostPeerAddr {
        match self {
            Self::Direct(host) | Self::Alias { host, .. } => host,
        }
    }
}

/// Addressing of the virtual link between the guest and the gateway.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// IP MTU of the virtual link (advertised via DHCP/NDP and used to clamp
    /// TCP MSS).
    pub mtu: u16,
    /// Gateway MAC address for both IPv4 and IPv6 traffic.
    pub gateway_mac: MacAddress,
    /// Gateway IPv4 address.
    pub gateway_ip: Ipv4Addr,
    /// Guest MAC address.
    pub client_mac: MacAddress,
    /// IPv4 address leased to the guest via DHCPv4.
    pub client_ip: Ipv4Addr,
    /// IPv4 subnet mask.
    pub net_mask: Ipv4Addr,
    /// Gateway link-local IPv6 address (source of NDP RAs and DHCPv6 replies).
    pub gateway_link_local_ipv6: Ipv6Addr,
    /// Routable IPv6 address leased to the guest via DHCPv6 and advertised as
    /// a `/64` prefix in NDP Router Advertisements, when available.
    pub assigned_ipv6: Option<Ipv6Addr>,
    /// Guest link-local IPv6 address learned from DAD.
    pub client_ip_ipv6: Option<Ipv6Addr>,
    /// Guest routable IPv6 address learned from DAD.
    pub client_ip_ipv6_routable: Option<Ipv6Addr>,
    /// Upstream nameservers advertised via DHCPv4, DHCPv6, and RDNSS.
    pub nameservers: Vec<IpAddr>,
}

impl LinkConfig {
    /// Returns the IPv6 nameservers usable from the guest's link.
    pub(crate) fn filtered_ipv6_nameservers(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.nameservers.iter().filter_map(|ip| match ip {
            IpAddr::V6(addr)
                if !(addr.is_unspecified()
                    || addr.is_loopback()
                    || addr.is_multicast()
                    || matches!(addr.octets()[0], 0xfc | 0xfd)
                    || addr.octets().starts_with(&[0xfe, 0xc0])) =>
            {
                Some(*addr)
            }
            _ => None,
        })
    }
}

/// Returns the IPv4 netmask with `prefix_len` leading ones.
pub(crate) fn prefix_mask(prefix_len: u8) -> Ipv4Addr {
    let bits = (!0u32)
        .checked_shl(32 - u32::from(prefix_len.min(32)))
        .unwrap_or(0);
    Ipv4Addr::from(bits)
}

/// Returns true if `a` and `b` belong to the same IPv4 subnet.
pub(crate) fn is_same_ipv4_subnet(a: Ipv4Addr, b: Ipv4Addr, mask: Ipv4Addr) -> bool {
    let mask = mask.to_bits();
    a.to_bits() & mask == b.to_bits() & mask
}

fn is_host_local_ipv4(addr: Ipv4Addr) -> bool {
    addr.is_loopback() || addr.is_unspecified() || addr.is_link_local()
}

fn is_host_local_ipv6(addr: Ipv6Addr) -> bool {
    addr.is_loopback() || addr.is_unspecified()
}

/// Attaches the host IPv6 interface scope when `ip` is unicast link-local.
fn scoped_host_addr(
    params: &MinestroneParams,
    ip: IpAddr,
    port: u16,
) -> Result<HostPeerAddr, DropReason> {
    let mut addr = SocketAddr::new(ip, port);
    if let SocketAddr::V6(ref mut v6) = addr {
        if v6.ip().is_unicast_link_local() {
            if params.host_ipv6_interface_index == 0 {
                return Err(DropReason::DestinationNotAllowed);
            }
            v6.set_scope_id(params.host_ipv6_interface_index);
        }
    }
    Ok(HostPeerAddr(addr))
}

/// Translates a guest-wire destination address to a host target according to
/// the address policy.
pub(crate) fn resolve_peer(
    params: &MinestroneParams,
    peer: WirePeerAddr,
) -> Result<ResolvedPeer, DropReason> {
    let cfg = &params.link;
    let dst = peer.0.ip();
    let port = peer.0.port();

    // 1. Port 53 DNS overrides take precedence over gateway-to-loopback.
    if port == DNS_PORT {
        if let Some((_, resolver)) = params.dns_mappings.iter().find(|(alias, _)| *alias == dst) {
            let host = scoped_host_addr(params, *resolver, port)?;
            return if *resolver == dst {
                Ok(ResolvedPeer::Direct(host))
            } else {
                Ok(ResolvedPeer::Alias { host, wire: peer })
            };
        }
        if matches!(dst, IpAddr::V6(addr) if addr.is_unicast_link_local())
            && cfg.nameservers.contains(&dst)
        {
            return Ok(ResolvedPeer::Direct(scoped_host_addr(params, dst, port)?));
        }
    }

    // 2. Guest-address aliases (--map-guest-addr).
    match dst {
        IpAddr::V4(v4) if params.map_guest_addr4 == Some(v4) => {
            return Ok(ResolvedPeer::Alias {
                host: HostPeerAddr(SocketAddr::new(cfg.client_ip.into(), port)),
                wire: peer,
            });
        }
        IpAddr::V6(v6) if params.map_guest_addr6 == Some(v6) => {
            let assigned = cfg.assigned_ipv6.ok_or(DropReason::DestinationNotAllowed)?;
            return Ok(ResolvedPeer::Alias {
                host: HostPeerAddr(SocketAddr::new(assigned.into(), port)),
                wire: peer,
            });
        }
        _ => {}
    }

    // 3. Gateway-to-loopback alias & host-local policy.
    let allow = params.allow_host_local_access;
    match dst {
        IpAddr::V4(v4)
            if !v4.is_unspecified()
                && v4 == cfg.gateway_ip
                && (allow || !params.host_ipv4_gateway) =>
        {
            if allow {
                Ok(ResolvedPeer::Alias {
                    host: HostPeerAddr(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)),
                    wire: peer,
                })
            } else {
                Err(DropReason::DestinationNotAllowed)
            }
        }
        IpAddr::V6(v6)
            if v6 == cfg.gateway_link_local_ipv6 || Some(v6) == params.host_ipv6_gateway =>
        {
            if allow {
                Ok(ResolvedPeer::Alias {
                    host: HostPeerAddr(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port)),
                    wire: peer,
                })
            } else {
                Err(DropReason::DestinationNotAllowed)
            }
        }
        IpAddr::V4(v4)
            if v4.is_multicast() || v4.is_broadcast() || (!allow && is_host_local_ipv4(v4)) =>
        {
            Err(DropReason::DestinationNotAllowed)
        }
        IpAddr::V6(v6)
            if v6.is_multicast()
                || v6.is_unicast_link_local()
                || (!allow && is_host_local_ipv6(v6)) =>
        {
            Err(DropReason::DestinationNotAllowed)
        }
        other => Ok(ResolvedPeer::Direct(scoped_host_addr(params, other, port)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV6;
    use test_with_tracing::test;

    #[test]
    fn resolve_peer_matrix() {
        let mut params = MinestroneParams::local();
        params.link.gateway_ip = Ipv4Addr::new(10, 0, 0, 1);
        params.link.client_ip = Ipv4Addr::new(10, 0, 0, 2);
        params.link.net_mask = Ipv4Addr::new(255, 255, 255, 0);
        params.host_ipv4_gateway = false;
        params.dns_mappings.clear();

        let gw4 = WirePeerAddr((params.link.gateway_ip, 8080).into());
        let gw6 = WirePeerAddr((params.link.gateway_link_local_ipv6, 8080).into());
        let lo4 = WirePeerAddr((Ipv4Addr::LOCALHOST, 8080).into());
        let lo6 = WirePeerAddr((Ipv6Addr::LOCALHOST, 8080).into());
        let pub4 = WirePeerAddr((Ipv4Addr::new(93, 184, 216, 34), 443).into());
        let pub6 = WirePeerAddr(("2001:db8::1".parse::<Ipv6Addr>().unwrap(), 443).into());
        let mcast4 = WirePeerAddr((Ipv4Addr::new(224, 0, 0, 1), 5353).into());
        let bcast4 = WirePeerAddr((Ipv4Addr::BROADCAST, 9).into());
        let ll4 = WirePeerAddr((Ipv4Addr::new(169, 254, 1, 1), 80).into());
        let ll6 = WirePeerAddr(("fe80::99".parse::<Ipv6Addr>().unwrap(), 80).into());

        // Host-local disallowed.
        params.allow_host_local_access = false;
        assert_eq!(
            resolve_peer(&params, pub4).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr(pub4.0))
        );
        assert_eq!(
            resolve_peer(&params, pub6).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr(pub6.0))
        );
        for denied in [gw4, gw6, lo4, lo6, ll4, ll6, mcast4, bcast4] {
            assert!(
                matches!(
                    resolve_peer(&params, denied),
                    Err(DropReason::DestinationNotAllowed)
                ),
                "expected deny for {denied:?}"
            );
        }

        // Host-local allowed.
        params.allow_host_local_access = true;
        assert_eq!(
            resolve_peer(&params, gw4).unwrap(),
            ResolvedPeer::Alias {
                host: HostPeerAddr(lo4.0),
                wire: gw4,
            }
        );
        assert_eq!(
            resolve_peer(&params, gw6).unwrap(),
            ResolvedPeer::Alias {
                host: HostPeerAddr(lo6.0),
                wire: gw6,
            }
        );
        assert_eq!(
            resolve_peer(&params, lo4).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr(lo4.0))
        );
        assert_eq!(
            resolve_peer(&params, lo6).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr(lo6.0))
        );
        assert_eq!(
            resolve_peer(&params, ll4).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr(ll4.0))
        );
        for always_denied in [mcast4, bcast4, ll6] {
            assert!(
                matches!(
                    resolve_peer(&params, always_denied),
                    Err(DropReason::DestinationNotAllowed)
                ),
                "expected deny for {always_denied:?}"
            );
        }
    }

    #[test]
    fn mirrored_gateway_dns_and_guest_aliases() {
        let mut params = MinestroneParams::local();
        params.link.gateway_ip = Ipv4Addr::new(192, 0, 2, 1);
        params.link.client_ip = Ipv4Addr::new(192, 0, 2, 2);
        params.link.assigned_ipv6 = Some("2001:db8::2".parse().unwrap());
        let v4_gw: IpAddr = params.link.gateway_ip.into();
        let stub: IpAddr = Ipv4Addr::new(127, 0, 0, 53).into();
        let v6_gw: IpAddr = params.host_ipv6_gateway.unwrap().into();
        params.configure_dns(vec![stub, v6_gw]);
        assert_eq!(params.link.nameservers, vec![v4_gw, v6_gw]);

        let ll_dns: Ipv6Addr = "fe80::53".parse().unwrap();
        params.link.nameservers.push(ll_dns.into());
        params.host_ipv6_interface_index = 7;
        let alias4: Ipv4Addr = "192.0.2.254".parse().unwrap();
        let alias6: Ipv6Addr = "2001:db8::ff".parse().unwrap();
        params.map_guest_addr4 = Some(alias4);
        params.map_guest_addr6 = Some(alias6);

        // Link-local IPv6 DNS gets interface scope on port 53, denied on port 80.
        assert_eq!(
            resolve_peer(&params, WirePeerAddr((ll_dns, 53).into())).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr(SocketAddr::V6(SocketAddrV6::new(
                ll_dns, 53, 0, 7
            ))))
        );
        assert!(resolve_peer(&params, WirePeerAddr((ll_dns, 80).into())).is_err());

        // Port 53 to v4_gw routes to stub resolver; non-53 routes to loopback.
        assert_eq!(
            resolve_peer(&params, WirePeerAddr((v4_gw, 53).into())).unwrap(),
            ResolvedPeer::Alias {
                host: HostPeerAddr((stub, 53).into()),
                wire: WirePeerAddr((v4_gw, 53).into()),
            }
        );
        assert_eq!(
            resolve_peer(&params, WirePeerAddr((v4_gw, 80).into())).unwrap(),
            ResolvedPeer::Alias {
                host: HostPeerAddr((Ipv4Addr::LOCALHOST, 80).into()),
                wire: WirePeerAddr((v4_gw, 80).into()),
            }
        );

        // Guest-address aliases resolve to the guest's mirrored addresses.
        assert_eq!(
            resolve_peer(&params, WirePeerAddr((alias4, 8080).into())).unwrap(),
            ResolvedPeer::Alias {
                host: HostPeerAddr((params.link.client_ip, 8080).into()),
                wire: WirePeerAddr((alias4, 8080).into()),
            }
        );
        assert_eq!(
            resolve_peer(&params, WirePeerAddr((alias6, 8080).into())).unwrap(),
            ResolvedPeer::Alias {
                host: HostPeerAddr((params.link.assigned_ipv6.unwrap(), 8080).into()),
                wire: WirePeerAddr((alias6, 8080).into()),
            }
        );

        // Mirrored real gateway is reachable directly when host-local is disabled,
        // whereas a virtual gateway (set_cidr) is denied.
        params.allow_host_local_access = false;
        params.host_ipv4_gateway = true;
        assert_eq!(
            resolve_peer(&params, WirePeerAddr((v4_gw, 80).into())).unwrap(),
            ResolvedPeer::Direct(HostPeerAddr((v4_gw, 80).into()))
        );
        params.set_cidr("192.0.2.0/24").unwrap();
        assert!(!params.host_ipv4_gateway);
        assert!(resolve_peer(&params, WirePeerAddr((v4_gw, 80).into())).is_err());
    }

    #[test]
    fn subnet_helpers() {
        assert!(is_same_ipv4_subnet(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(255, 255, 255, 0),
        ));
        assert!(!is_same_ipv4_subnet(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 1, 2),
            Ipv4Addr::new(255, 255, 255, 0),
        ));
    }
}
