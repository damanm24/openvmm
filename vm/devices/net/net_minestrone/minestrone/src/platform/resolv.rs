// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unix `/etc/resolv.conf` nameserver reader shared by Linux and BSD/macOS.

use std::net::IpAddr;

/// Reads configured nameservers from `/etc/resolv.conf`, stripping any IPv6
/// interface scope.
pub(super) fn nameservers() -> Vec<IpAddr> {
    let contents = match std::fs::read("/etc/resolv.conf") {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                "failed to read /etc/resolv.conf"
            );
            return Vec::new();
        }
    };
    let config = match resolv_conf::Config::parse(contents) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                "failed to parse /etc/resolv.conf"
            );
            return Vec::new();
        }
    };
    config
        .nameservers
        .iter()
        .map(|ns| match ns {
            resolv_conf::ScopedIp::V4(addr) => IpAddr::V4(*addr),
            resolv_conf::ScopedIp::V6(addr, _) => IpAddr::V6(*addr),
        })
        .collect()
}
