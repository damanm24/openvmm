// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Pure parsers for Linux `/proc/net/{route,ipv6_route,if_inet6}`.
//!
//! Kept free of OS calls so they can be unit-tested on any host.

use super::HostIpv6;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

const RTF_UP: u32 = 0x1;
const RTF_REJECT: u32 = 0x200;
const SCOPE_LINK: u32 = 0x20;
const SCOPE_HOST: u32 = 0x10;
const IFA_F_DEPRECATED: u32 = 0x20;

/// Returns the first of the addresses with the longest prefix.
pub(super) fn most_specific<A>(addrs: impl Iterator<Item = (A, u8)>) -> Option<(A, u8)> {
    addrs.fold(None, |best, (addr, len)| match best {
        Some((_, best_len)) if best_len >= len => best,
        _ => Some((addr, len)),
    })
}

/// Prefers the first default route, otherwise the first non-link-local route.
pub(super) fn default_route_v4(routes: &str) -> Option<(String, Ipv4Addr)> {
    let mut first_route = None;
    for (ifname, dst, gateway, mask) in routes.lines().skip(1).filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [ifname, dst, gateway, flags, _, _, _, mask, ..] = fields[..] else {
            return None;
        };
        let hex = |s| u32::from_str_radix(s, 16).ok();
        let (dst, gateway, flags, mask) = (hex(dst)?, hex(gateway)?, hex(flags)?, hex(mask)?);
        let gateway = Ipv4Addr::from(gateway.to_ne_bytes());
        (flags & RTF_UP != 0 && flags & RTF_REJECT == 0 && ifname != "lo").then_some((
            ifname.to_owned(),
            dst,
            gateway,
            mask,
        ))
    }) {
        if dst == 0 && mask == 0 {
            return Some((ifname, gateway));
        }
        let destination = Ipv4Addr::from(dst.to_ne_bytes());
        if !destination.is_link_local() {
            first_route.get_or_insert((ifname, Ipv4Addr::UNSPECIFIED));
        }
    }
    first_route
}

fn parse_ipv6(hex: &str) -> Option<Ipv6Addr> {
    u128::from_str_radix(hex, 16)
        .ok()
        .filter(|_| hex.len() == 32)
        .map(Ipv6Addr::from)
}

/// IPv6 counterpart of [`default_route_v4`].
pub(super) fn default_route_v6(routes: &str) -> Option<(String, Ipv6Addr)> {
    let mut first_route = None;
    for (ifname, dst, dst_len, gateway) in routes.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [dst, dst_len, _, _, gateway, _, _, _, flags, ifname] = fields[..] else {
            return None;
        };
        let flags = u32::from_str_radix(flags, 16).ok()?;
        let gateway = parse_ipv6(gateway)?;
        (flags & RTF_UP != 0 && flags & RTF_REJECT == 0 && ifname != "lo").then_some((
            ifname.to_owned(),
            parse_ipv6(dst)?,
            dst_len == "00",
            gateway,
        ))
    }) {
        if dst.is_unspecified() && dst_len {
            return Some((ifname, gateway));
        }
        if !dst.is_unicast_link_local() {
            first_route.get_or_insert((ifname, Ipv6Addr::UNSPECIFIED));
        }
    }
    first_route
}

/// Selects the IPv6 configuration for `ifname` from `/proc/net/if_inet6`.
pub(super) fn host_ipv6(addrs: &str, ifname: &str, gateway: Ipv6Addr) -> Option<HostIpv6> {
    let entries: Vec<_> = addrs
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [addr, _, prefix_len, scope, flags, name] = fields[..] else {
                return None;
            };
            let hex = |s| u32::from_str_radix(s, 16).ok();
            let (prefix_len, scope, flags) = (hex(prefix_len)?, hex(scope)?, hex(flags)?);
            (name == ifname && flags & IFA_F_DEPRECATED == 0).then_some((
                parse_ipv6(addr)?,
                u8::try_from(prefix_len).ok()?,
                scope,
            ))
        })
        .collect();
    let (addr, _) = most_specific(
        entries
            .iter()
            .filter(|&&(_, _, scope)| scope != SCOPE_LINK && scope != SCOPE_HOST)
            .map(|&(addr, len, _)| (addr, len)),
    )?;
    let gateway_link_local = if gateway.is_unicast_link_local() {
        gateway
    } else {
        most_specific(
            entries
                .iter()
                .filter(|&&(_, _, scope)| scope == SCOPE_LINK)
                .map(|&(addr, len, _)| (addr, len)),
        )?
        .0
    };
    Some(HostIpv6 {
        addr,
        gateway,
        interface_index: 0,
        gateway_link_local,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn route_v4_line(
        ifname: &str,
        dst: [u8; 4],
        gateway: [u8; 4],
        flags: u32,
        mask: [u8; 4],
    ) -> String {
        let hex = |a: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(a));
        format!(
            "{ifname}\t{}\t{}\t{flags:04X}\t0\t0\t100\t{}\t0\t0\t0",
            hex(dst),
            hex(gateway),
            hex(mask)
        )
    }

    #[test]
    fn ipv4_default_route_prefers_first_up_route_even_without_gateway() {
        let header =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT";
        let routes = [
            header.to_owned(),
            route_v4_line("eth0", [192, 168, 1, 0], [0; 4], 0x1, [255, 255, 255, 0]),
            route_v4_line("tun0", [0; 4], [0; 4], 0x1, [0; 4]),
            route_v4_line("eth0", [0; 4], [192, 168, 1, 1], 0x3, [0; 4]),
            route_v4_line("eth1", [0; 4], [10, 0, 0, 1], 0x3, [0; 4]),
        ]
        .join("\n");
        assert_eq!(
            default_route_v4(&routes),
            Some(("tun0".to_owned(), Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(default_route_v4(header), None);
        assert_eq!(
            default_route_v4(&format!("{header}\n{}", routes.lines().nth(1).unwrap())),
            Some(("eth0".to_owned(), Ipv4Addr::UNSPECIFIED))
        );
    }

    const IPV6_ROUTE: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003     eth0
";

    #[test]
    fn ipv6_default_route_skips_reject_and_loopback() {
        assert_eq!(
            default_route_v6(IPV6_ROUTE),
            Some(("eth0".to_owned(), "fe80::1".parse().unwrap()))
        );
        let routes_without_default = IPV6_ROUTE.lines().take(2).collect::<Vec<_>>().join("\n");
        assert_eq!(
            default_route_v6(&routes_without_default),
            Some(("eth0".to_owned(), Ipv6Addr::UNSPECIFIED))
        );
    }

    const IF_INET6: &str = "\
00000000000000000000000000000001 01 80 10 80       lo
20010db8000000000000000000000abc 02 40 00 00     eth0
20010db8000000000000000000000def 02 80 00 20     eth0
20010db8000000000000000000000123 02 80 00 00     eth0
fe8000000000000000000000000000aa 02 40 20 80     eth0
20010db8000000000000000000000999 03 80 00 00     eth1
";

    #[test]
    fn ipv6_prefers_most_specific_current_global_address() {
        let link_gateway: Ipv6Addr = "fe80::1".parse().unwrap();
        let cfg = host_ipv6(IF_INET6, "eth0", link_gateway).unwrap();
        assert_eq!(cfg.addr, "2001:db8::123".parse::<Ipv6Addr>().unwrap());
        assert_eq!(cfg.gateway_link_local, link_gateway);

        let cfg = host_ipv6(IF_INET6, "eth0", "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(
            cfg.gateway_link_local,
            "fe80::aa".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(host_ipv6(IF_INET6, "eth2", link_gateway), None);
    }
}
