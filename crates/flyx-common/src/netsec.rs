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
