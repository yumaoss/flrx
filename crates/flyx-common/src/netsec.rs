use std::net::IpAddr;

/// Returns `true` for loopback, private, link-local, metadata, reserved, or translation-tunnel IPs
/// that must never be reached by panel-initiated fetches or non-admin agent forwards/probes.
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
            {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // Deprecated IPv4-compatible IPv6 ::/96 (excludes :: and ::1 already handled above)
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                return true;
            }
            // NAT64 (64:ff9b::/96), NAT64 local-use (64:ff9b:1::/48), 6to4 (2002::/16), Teredo (2001::/32)
            if (s[0] == 0x0064 && s[1] == 0xff9b && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 1))
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0x0000)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x2001 && s[1] == 0x0002)
                || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020)
                || s[0] == 0x5f00
            {
                return true;
            }
            false
        }
    }
}


/// Cloud metadata endpoints that must never be reachable, even when a
/// private-target policy is enabled (M5).
pub fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [169, 254, 169, 254]      // AWS/GCP/Azure/OpenStack IMDS
                | [169, 254, 170, 2]  // AWS ECS task metadata
                | [100, 100, 100, 200] // Alibaba Cloud metadata
        ),
        IpAddr::V6(v6) => {
            v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) // AWS IMDSv6
                || v6.to_ipv4_mapped().is_some_and(|v4| is_metadata_ip(IpAddr::V4(v4)))
        }
    }
}

/// RFC1918 / ULA private addresses: the only class a private-target
/// policy may ever allow (M5).
pub fn is_private_ip(ip: IpAddr) -> bool {
    if is_metadata_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private_ip(IpAddr::V4(v4)))
        }
    }
}

/// Addresses no policy may allow: metadata, loopback, link-local,
/// unspecified, broadcast/multicast, 0/8, CGNAT, benchmarking, reserved
/// >=240, and IPv6 translation/compat forms embedding another address.
pub fn is_always_forbidden_ip(ip: IpAddr) -> bool {
    if is_metadata_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
            {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_always_forbidden_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // IPv4-compatible ::/96, NAT64, 6to4, Teredo: embedded
            // addresses bypass plain prefix checks, never allow.
            (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 1))
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0x0000)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x2001 && s[1] == 0x0002)
                || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020)
                || s[0] == 0x5f00
        }
    }
}

/// Panel HTTP fetch authorization. Public addresses are always allowed.
/// When the admin explicitly enables local fetching (for example a
/// same-host Sub-Store), loopback and RFC1918/ULA addresses are allowed
/// per the settings copy, but cloud metadata and every other
/// always-forbidden class (link-local, CGNAT, benchmarking, reserved,
/// translation/compat forms) remain blocked.
pub fn fetch_target_ip_allowed(ip: IpAddr, allow_local: bool) -> bool {
    if is_metadata_ip(ip) {
        return false;
    }
    if !is_forbidden_ssrf_ip(ip) {
        return true;
    }
    if !allow_local {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| fetch_target_ip_allowed(IpAddr::V4(v4), true))
        }
    }
}

/// Unified agent-side target authorization (M5).
///
/// Public addresses are allowed. RFC1918/ULA private addresses require
/// BOTH the panel's per-request intent (`panel_intent`, the legacy
/// `allow_private_target`/`allowPrivate` field) AND the agent's local
/// policy (`local_policy`, configured on the node itself) — a request
/// field alone can no longer authorize reaching the node's LAN.
/// Always-forbidden addresses (metadata/loopback/link-local/...) are
/// rejected under every combination.
pub fn target_ip_allowed(ip: IpAddr, panel_intent: bool, local_policy: bool) -> bool {
    if is_always_forbidden_ip(ip) {
        return false;
    }
    if is_private_ip(ip) {
        return panel_intent && local_policy;
    }
    !is_forbidden_ssrf_ip(ip)
}

/// CIDR form of `is_always_forbidden_ip`, for kernel routing rules
/// (xray/sing-box) and nft egress guards. Includes IPv4-mapped IPv6
/// equivalents so a mapped destination cannot slip past an ip6 rule.
/// Keep in sync with the predicate; a unit test cross-checks samples.
pub const ALWAYS_FORBIDDEN_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.88.99.0/24",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "::/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:20::/28",
    "2002::/16",
    "5f00::/16",
    "fe80::/10",
    "ff00::/8",
    "fd00:ec2::254/128",
    "::ffff:0.0.0.0/104",
    "::ffff:127.0.0.0/104",
    "::ffff:100.64.0.0/106",
    "::ffff:169.254.0.0/112",
    "::ffff:192.0.0.0/120",
    "::ffff:192.88.99.0/120",
    "::ffff:198.18.0.0/111",
    "::ffff:224.0.0.0/100",
    "::ffff:240.0.0.0/100",
];

/// CIDR form of `is_private_ip` (RFC1918/ULA + mapped equivalents).
/// Egress to these requires explicit admin intent AND the agent-local
/// `allow_private_targets` policy.
pub const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "::ffff:10.0.0.0/104",
    "::ffff:172.16.0.0/108",
    "::ffff:192.168.0.0/112",
];

/// Whether `ip` falls in any of `cidrs` (same-family only; mapped
/// forms are listed explicitly in the constants above).
pub fn ip_in_cidrs(ip: IpAddr, cidrs: &[&str]) -> bool {
    cidrs.iter().any(|c| {
        let Some((net, prefix)) = c.split_once('/') else {
            return false;
        };
        let (Ok(net), Ok(prefix)) = (net.parse::<IpAddr>(), prefix.parse::<u32>()) else {
            return false;
        };
        match (ip, net) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_metadata_and_compat_ipv6() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2001:0::1",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_forbidden_ssrf_ip(ip), "expected {blocked} to be blocked");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_forbidden_ssrf_ip(ip), "expected {allowed} to be allowed");
        }
    }

    #[test]
    fn target_ip_allowed_matrix() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Always forbidden: every flag combination rejects.
        for blocked in [
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "::",
            "100.64.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "64:ff9b::10.0.0.1",
            "::10.0.0.1",
        ] {
            for intent in [false, true] {
                for policy in [false, true] {
                    assert!(
                        !target_ip_allowed(ip(blocked), intent, policy),
                        "{blocked} intent={intent} policy={policy} must be rejected"
                    );
                }
            }
        }
        // Private: only panel intent AND local policy together allow.
        for private in ["10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1", "::ffff:192.168.1.1"] {
            assert!(!target_ip_allowed(ip(private), false, false), "{private}");
            assert!(!target_ip_allowed(ip(private), true, false), "{private} intent alone");
            assert!(!target_ip_allowed(ip(private), false, true), "{private} policy alone");
            assert!(target_ip_allowed(ip(private), true, true), "{private} both");
        }
        // Public: always allowed.
        for public in ["1.1.1.1", "198.51.100.2", "2606:4700:4700::1111"] {
            assert!(target_ip_allowed(ip(public), false, false), "{public}");
            assert!(target_ip_allowed(ip(public), true, true), "{public}");
        }
    }

    #[test]
    fn cidr_constants_match_predicates() {
        for raw in [
            "0.0.0.1", "127.0.0.1", "100.64.0.1", "100.100.100.200", "169.254.169.254",
            "192.0.0.1", "192.88.99.1", "198.18.0.1", "224.0.0.1", "240.0.0.1",
            "255.255.255.255", "::", "::1", "::10.0.0.1", "64:ff9b::10.0.0.1",
            "64:ff9b:1::1", "100::1", "2001::1", "2001:2::1", "2001:20::1",
            "2002:7f00:1::1", "5f00::1", "fe80::1", "ff02::1", "fd00:ec2::254",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1",
            "10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1", "fc00::1",
            "::ffff:10.0.0.1", "::ffff:192.168.1.1",
            "1.1.1.1", "8.8.8.8", "203.0.113.5", "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert_eq!(
                ip_in_cidrs(ip, ALWAYS_FORBIDDEN_CIDRS),
                is_always_forbidden_ip(ip),
                "always {raw}"
            );
            // fd00:ec2::254 is ULA-shaped but metadata: always, not private.
            assert_eq!(
                ip_in_cidrs(ip, PRIVATE_CIDRS) && !ip_in_cidrs(ip, ALWAYS_FORBIDDEN_CIDRS),
                is_private_ip(ip),
                "private {raw}"
            );
        }
    }

    #[test]
    fn fetch_target_local_opt_in_keeps_metadata_blocked() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for local in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "::1", "fd00::1"] {
            assert!(!fetch_target_ip_allowed(ip(local), false), "{local}");
            assert!(fetch_target_ip_allowed(ip(local), true), "{local}");
        }
        for blocked in [
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "100.64.0.1",
            "198.18.0.1",
        ] {
            assert!(!fetch_target_ip_allowed(ip(blocked), true), "{blocked}");
        }
        assert!(fetch_target_ip_allowed(ip("1.1.1.1"), false));
    }
}
