//! Kernel version compatibility rules (kernel-prevention batch 2).
//!
//! One data table per kernel carries the whole policy:
//! - `min`: hard floor the rendered schema needs (install/import
//!   refuse below it; stock sync keeps the existing render/precheck
//!   wording for it).
//! - `verified_max_minor`: highest (major, minor) line the current
//!   code is adapted to / has been tested against. Installing above
//!   it is allowed only with explicit admin confirmation (UI + API);
//!   `latest` resolving above it prompts instead of silently
//!   installing. Stock rows already above it are never torn down —
//!   they only get a prompt (see the grandfather migration in db.rs).
//! - `block`: known-bad inclusive version ranges, hard-refused even
//!   with confirmation, on install, import and sync alike.
//!
//! Prerelease versions always need explicit confirmation too.
//! Version parsing/comparison is semver-shaped with the panel's
//! established prerelease ordering (numeric identifiers compare
//! numerically, `rc18 > rc10`, a release outranks its prereleases).

use std::cmp::Ordering;

/// Parsed kernel version: numeric core (missing parts read as 0)
/// plus prerelease identifiers (`1.14.0-beta.1` -> ["beta", "1"]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVersion {
    pub core: [u64; 3],
    pub prerelease: Vec<String>,
}

impl KernelVersion {
    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    /// (major, minor) line this version belongs to. A prerelease of
    /// the next minor (`1.15.0-alpha`) belongs to that next line, so
    /// it counts as above a 1.14 verified maximum.
    pub fn minor_line(&self) -> (u64, u64) {
        (self.core[0], self.core[1])
    }
}

/// Parse `v1.14.9`, `26.12.22`, `3.41`, `1.14.0-beta.1`,
/// `v3.39.0-rc.1`, build metadata (`+...`) ignored. `latest`, empty
/// and anything non-numeric in the core parse to `None` (unresolved
/// or unparsable — callers decide, never silently "current").
pub fn parse_kernel_version(raw: &str) -> Option<KernelVersion> {
    let v = raw.trim().trim_start_matches('v').trim_start_matches('V');
    if v.is_empty() || v.eq_ignore_ascii_case("latest") {
        return None;
    }
    let v = v.split('+').next().unwrap_or(v);
    let (core_raw, pre_raw) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut core = [0u64; 3];
    let parts: Vec<&str> = core_raw.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        core[i] = part.parse().ok()?;
    }
    let mut prerelease = Vec::new();
    if let Some(pre) = pre_raw {
        if pre.is_empty() {
            return None;
        }
        for id in pre.split('.') {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return None;
            }
            prerelease.push(id.to_ascii_lowercase());
        }
    }
    Some(KernelVersion { core, prerelease })
}

/// One prerelease identifier vs another: split into alternating
/// alpha/numeric chunks so `rc18 > rc10` and `beta2 > beta10` is
/// false; pure-numeric identifiers rank below alphanumeric ones
/// (semver), numeric chunks compare numerically.
fn compare_prerelease_id(a: &str, b: &str) -> Ordering {
    let a_num = a.bytes().all(|c| c.is_ascii_digit());
    let b_num = b.bytes().all(|c| c.is_ascii_digit());
    match (a_num, b_num) {
        (true, true) => a
            .parse::<u64>()
            .unwrap_or(0)
            .cmp(&b.parse::<u64>().unwrap_or(0)),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => {
            let chunks = |s: &str| -> Vec<(bool, String)> {
                let mut out: Vec<(bool, String)> = Vec::new();
                for c in s.chars() {
                    let digit = c.is_ascii_digit();
                    match out.last_mut() {
                        Some((d, text)) if *d == digit => text.push(c),
                        _ => out.push((digit, c.to_string())),
                    }
                }
                out
            };
            let (ca, cb) = (chunks(a), chunks(b));
            for ((da, ta), (db, tb)) in ca.iter().zip(cb.iter()) {
                let ord = if *da && *db {
                    ta.parse::<u64>()
                        .unwrap_or(0)
                        .cmp(&tb.parse::<u64>().unwrap_or(0))
                } else {
                    ta.cmp(tb)
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            ca.len().cmp(&cb.len())
        }
    }
}

impl Ord for KernelVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.core.cmp(&other.core) {
            Ordering::Equal => {}
            ord => return ord,
        }
        // A release outranks every prerelease of the same core.
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                    match compare_prerelease_id(a, b) {
                        Ordering::Equal => {}
                        ord => return ord,
                    }
                }
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}

impl PartialOrd for KernelVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Convenience: `version >= floor` for field gates. Empty/`latest`
/// is the current release line and passes (the install gate resolves
/// and checks it before anything is downloaded); an unparsable
/// version passes here too because the pinned-hash download spec
/// rejects it earlier with its own wording. A prerelease of the
/// floor itself (`1.14.0-alpha` vs floor 1.14) does NOT pass: the
/// field may not exist yet in that build.
pub fn version_at_least(version: &str, major: u64, minor: u64) -> bool {
    let v = version.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("latest") {
        return true;
    }
    match parse_kernel_version(v) {
        Some(parsed) => {
            parsed.minor_line() > (major, minor)
                || (parsed.minor_line() == (major, minor) && !parsed.is_prerelease())
        }
        None => true,
    }
}

/// One kernel's compatibility rule. `block` ranges are inclusive
/// (from, to, reason).
pub struct CompatRule {
    pub min: Option<&'static str>,
    pub verified_max_minor: (u64, u64),
    pub block: &'static [(&'static str, &'static str, &'static str)],
}

/// The verified-maximum table. Bump a line only after the code is
/// adapted to it and it has actually run on a test node:
/// - sing-box 1.14: render adapts to 1.14 (certificate_providers,
///   QUIC options, gecko/bbr_profile); 1.15-only extra fields exist
///   behind their own floor, so 1.15 installs go through the
///   explicit-confirmation path instead of silently.
/// - Xray 26.12: 26.12.22 ran on the test node and the rendered
///   schema was code-checked against its breaking changes (flat
///   outbounds, no dns block); the DNS regression there does not
///   affect rendered configs, so it is not a known-bad block.
/// - Mieru 3.41: render supports the 3.41 trafficPattern fields
///   (tcpFragment target/minLen/maxLen/maxFragments). Note 3.41
///   made the user hint mandatory server-side: mieru <= 3.30.1 /
///   mihomo <= 1.19.23 clients cannot connect to a 3.41 server —
///   a client-compat break, not a server defect, so no block.
/// - Snell 6.0: catalog-pinned 6.0.0 with the v6-only matrix; the
///   frontend still labels 6.x 测试版 (upstream beta).
///
/// `block` is empty today: no currently-known version is bad enough
/// to hard-refuse for the configs this panel renders. The structure
/// (and its tests) exist so a future bad release is a one-line data
/// change, enforced on install/import/sync/panel-cache alike.
pub fn compat_rule(kernel_type: &str) -> Option<CompatRule> {
    match kernel_type.trim().to_ascii_lowercase().as_str() {
        "singbox" => Some(CompatRule {
            min: None,
            verified_max_minor: (1, 14),
            block: &[],
        }),
        "xray" => Some(CompatRule {
            // Rendered schema floor (VLESS Encryption strings,
            // XHTTP settings, Reality MLKEM toggle).
            min: Some("26.5.9"),
            verified_max_minor: (26, 12),
            block: &[],
        }),
        "mieru" => Some(CompatRule {
            min: None,
            verified_max_minor: (3, 41),
            block: &[],
        }),
        "snell" => Some(CompatRule {
            min: None,
            verified_max_minor: (6, 0),
            block: &[],
        }),
        _ => None,
    }
}

pub fn kernel_display_name(kernel_type: &str) -> &'static str {
    match kernel_type.trim().to_ascii_lowercase().as_str() {
        "xray" => "Xray",
        "singbox" => "sing-box",
        "snell" => "Snell",
        "mieru" => "Mieru",
        _ => "内核",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionGate {
    /// Within the verified range, not a prerelease.
    Allow,
    /// Installable only after explicit admin confirmation; reasons
    /// are operator-facing (over verified maximum / prerelease).
    NeedsConfirm(Vec<String>),
    /// Hard refusal even with confirmation (below min / known-bad).
    Blocked(String),
    /// `latest`/empty/unparsable: not yet a concrete version. The
    /// install path resolves first and re-evaluates; sync lets the
    /// download spec produce its own error for these.
    Unknown,
}

/// Evaluate a concrete (or unresolved) version against the rule.
/// `upstream_prerelease` carries the GitHub release `prerelease`
/// flag when the version came from release resolution — a tag can
/// be a prerelease without a semver suffix. `None` means the flag
/// is unknown (the release document carried no bool flag):
/// unknown is never read as "not a prerelease", it needs explicit
/// confirmation like a known prerelease, with wording that says
/// so. The covered-pin install path is the one exception — see
/// `evaluate_version_covered_pin`.
pub fn evaluate_version(
    kernel_type: &str,
    version: &str,
    upstream_prerelease: Option<bool>,
) -> VersionGate {
    evaluate_with_rule(
        compat_rule(kernel_type),
        kernel_type,
        version,
        upstream_prerelease,
        true,
    )
}

/// Install gate for a concrete version whose hashes are already
/// covered by an admin pin (`kernel_sha256_overrides` covers every
/// arch). Writing that pin is itself an explicit trust decision
/// for exactly this version, so when the upstream prerelease flag
/// could not be learned (no persisted marker and the best-effort
/// release lookup failed / carried no flag — offline panel, GitHub
/// rate limit, custom/mirror pin), `None` does not add a
/// confirmation reason: a normal in-range manual-pin install must
/// keep working offline instead of being hard-refused by a lookup
/// it never needed. Everything locally knowable still gates
/// exactly as in `evaluate_version`: a *known* upstream prerelease
/// (`Some(true)`, persisted marker or freshly learned), a semver
/// prerelease suffix, and over-verified-maximum need explicit
/// confirmation; below-minimum and known-bad stay hard-blocked.
/// One caller-side exception: a pin proven to override the
/// official digests passes `None` here — the official prerelease
/// flag describes the asset the admin replaced (xray 26.5.9, the
/// panel minimum, is upstream-prerelease), so it must not gate
/// the admin's own pinned asset; suffix/over-max still do.
pub fn evaluate_version_covered_pin(
    kernel_type: &str,
    version: &str,
    upstream_prerelease: Option<bool>,
) -> VersionGate {
    evaluate_with_rule(
        compat_rule(kernel_type),
        kernel_type,
        version,
        upstream_prerelease,
        false,
    )
}

fn evaluate_with_rule(
    rule: Option<CompatRule>,
    kernel_type: &str,
    version: &str,
    upstream_prerelease: Option<bool>,
    unknown_flag_needs_confirm: bool,
) -> VersionGate {
    let Some(rule) = rule else {
        return VersionGate::Unknown;
    };
    let Some(parsed) = parse_kernel_version(version) else {
        return VersionGate::Unknown;
    };
    let name = kernel_display_name(kernel_type);
    let shown = version.trim().trim_start_matches('v');
    for (from, to, reason) in rule.block {
        let (Some(lo), Some(hi)) = (parse_kernel_version(from), parse_kernel_version(to))
        else {
            continue;
        };
        if parsed >= lo && parsed <= hi {
            return VersionGate::Blocked(format!(
                "{name} {shown} 是已知坏版本（{from}–{to}：{reason}），已硬拦截，请改选其他版本"
            ));
        }
    }
    if let Some(min) = rule.min {
        if let Some(min_v) = parse_kernel_version(min) {
            if parsed < min_v {
                return VersionGate::Blocked(format!(
                    "当前渲染配置需要 {name} >= {min}，{shown} 过低，已拦截，请改选不低于 {min} 的版本"
                ));
            }
        }
    }
    let mut reasons = Vec::new();
    if parsed.minor_line() > rule.verified_max_minor {
        reasons.push(format!(
            "{name} {shown} 超过已验证最高版本线 {}.{}（更高版本未经本面板适配验证，可能移除/改名字段导致内核起不来）",
            rule.verified_max_minor.0, rule.verified_max_minor.1
        ));
    }
    if parsed.is_prerelease() || upstream_prerelease == Some(true) {
        reasons.push(format!(
            "{name} {shown} 是预发布版（prerelease），未经正式版验证"
        ));
    } else if upstream_prerelease.is_none() && unknown_flag_needs_confirm {
        reasons.push(format!(
            "无法确认 {name} {shown} 是否为上游预发布版（prerelease 标志未知：官方 Release 未携带该标志），按预发布版口径需显式确认"
        ));
    }
    if reasons.is_empty() {
        VersionGate::Allow
    } else {
        VersionGate::NeedsConfirm(reasons)
    }
}

/// Sync-time gate for a stored desired version. Returns the refusal
/// reason when the sync must not dispatch:
/// - known-bad range: always refused (even a grandfathered or
///   previously confirmed row — a newly declared bad range must
///   stop reaching nodes);
/// - over-maximum / prerelease without a recorded confirmation for
///   exactly this version: refused with a prompt to confirm via
///   the kernel install UI (import/restore rows land here; rows
///   that predate the gate were grandfather-confirmed at migration
///   and keep syncing, prompt-only in the UI).
/// Below-min is deliberately not refused here: render/precheck
/// already name it per inbound, and a no-inbound kernel below the
/// floor syncing its stop/empty config is harmless.
/// `known_upstream_prerelease` is the persisted release flag
/// (kernel::kernel_prerelease_flag == Some(true)): a no-suffix
/// upstream prerelease the panel has resolved before blocks sync
/// like a semver prerelease. An unknown flag does not block sync
/// (every stock row would stop); at install time a known flag
/// gates, and an unknown flag gates too unless the version is
/// covered by an admin pin (explicit trust, works offline).
pub fn sync_gate_reason(
    kernel_type: &str,
    version: &str,
    confirmed_for: &str,
    known_upstream_prerelease: bool,
) -> Option<String> {
    match evaluate_version(kernel_type, version, Some(known_upstream_prerelease)) {
        VersionGate::Blocked(reason) => {
            // Below-min Blocked wording starts with 当前渲染配置需要;
            // only known-bad ranges hard-block sync.
            if reason.contains("已知坏版本") {
                Some(reason)
            } else {
                None
            }
        }
        VersionGate::NeedsConfirm(reasons) => {
            let shown = version.trim().trim_start_matches('v');
            if confirmed_for.trim().trim_start_matches('v') == shown {
                None
            } else {
                Some(format!(
                    "{}。该版本尚未显式确认，同步已拦截（运行中的内核不受影响）；请在内核页重新安装该版本并勾选确认，或改选已验证范围内的版本",
                    reasons.join("；")
                ))
            }
        }
        VersionGate::Allow | VersionGate::Unknown => None,
    }
}

/// Operator-facing risk summary for a stored/installed version, for
/// kernel-list display (prompt-only for stock rows). `None` when
/// the version is inside the verified range.
pub fn version_risk_note(
    kernel_type: &str,
    version: &str,
    known_upstream_prerelease: bool,
) -> Option<String> {
    match evaluate_version(kernel_type, version, Some(known_upstream_prerelease)) {
        VersionGate::NeedsConfirm(reasons) => Some(reasons.join("；")),
        VersionGate::Blocked(reason) => Some(reason),
        VersionGate::Allow | VersionGate::Unknown => None,
    }
}

/// Measured-vs-meta drift: both parse and differ in core or
/// prerelease. `unknown`/empty/unparsable measured values are not
/// drift (they are reported as unknown, not as a mismatch).
pub fn version_drift(meta_version: &str, measured: &str) -> bool {
    let (Some(meta), Some(real)) = (
        parse_kernel_version(meta_version),
        parse_kernel_version(measured),
    ) else {
        return false;
    };
    meta != real
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> KernelVersion {
        parse_kernel_version(s).unwrap()
    }

    #[test]
    fn parse_and_prerelease_ordering() {
        assert_eq!(v("v1.14.9").core, [1, 14, 9]);
        assert_eq!(v("3.41").core, [3, 41, 0]);
        assert!(v("1.14.0-beta.1").is_prerelease());
        assert!(!v("1.14.0").is_prerelease());
        assert!(parse_kernel_version("latest").is_none());
        assert!(parse_kernel_version("").is_none());
        assert!(parse_kernel_version("1.14.x").is_none());
        assert!(parse_kernel_version("1.14.0-").is_none());
        // Release outranks its prereleases; numeric chunks order.
        assert!(v("1.14.0") > v("1.14.0-rc.9"));
        assert!(v("1.14.0-rc.18") > v("1.14.0-rc.10"));
        assert!(v("1.14.0-rc18") > v("1.14.0-rc10"));
        assert!(v("1.14.0-alpha") < v("1.14.0-alpha.1"));
        assert!(v("1.14.0-alpha.1") < v("1.14.0-alpha.beta"));
        assert!(v("1.14.0-alpha.beta") < v("1.14.0-beta"));
        assert!(v("1.14.0-beta") < v("1.14.0-beta.2"));
        assert!(v("1.14.0-beta.2") < v("1.14.0-beta.11"));
        assert!(v("1.14.0-beta.11") < v("1.14.0-rc.1"));
        assert!(v("26.12.22") > v("26.5.9"));
        assert!(v("1.15.0-alpha") > v("1.14.99"));
    }

    #[test]
    fn version_at_least_floor_semantics() {
        assert!(version_at_least("", 1, 14));
        assert!(version_at_least("latest", 1, 14));
        assert!(version_at_least("1.14.0", 1, 14));
        assert!(version_at_least("1.15.0-alpha", 1, 14));
        assert!(!version_at_least("1.14.0-alpha", 1, 14));
        assert!(!version_at_least("1.13.9", 1, 14));
        assert!(version_at_least("garbage", 1, 14));
    }

    #[test]
    fn gate_verified_max_and_prerelease() {
        assert_eq!(evaluate_version("singbox", "1.14.9", Some(false)), VersionGate::Allow);
        assert!(matches!(
            evaluate_version("singbox", "1.15.0", Some(false)),
            VersionGate::NeedsConfirm(_)
        ));
        assert!(matches!(
            evaluate_version("singbox", "1.15.0-alpha", Some(false)),
            VersionGate::NeedsConfirm(_)
        ));
        assert!(matches!(
            evaluate_version("singbox", "1.14.0-beta.1", Some(false)),
            VersionGate::NeedsConfirm(_)
        ));
        // Upstream prerelease flag without a semver suffix.
        assert!(matches!(
            evaluate_version("xray", "26.12.22", Some(true)),
            VersionGate::NeedsConfirm(_)
        ));
        assert_eq!(evaluate_version("xray", "26.12.22", Some(false)), VersionGate::Allow);
        assert!(matches!(
            evaluate_version("xray", "26.13.0", Some(false)),
            VersionGate::NeedsConfirm(_)
        ));
        assert_eq!(evaluate_version("mieru", "3.41.0", Some(false)), VersionGate::Allow);
        assert!(matches!(
            evaluate_version("mieru", "3.42.0", Some(false)),
            VersionGate::NeedsConfirm(_)
        ));
        assert_eq!(evaluate_version("snell", "6.0.0", Some(false)), VersionGate::Allow);
        assert!(matches!(
            evaluate_version("snell", "6.1.0", Some(false)),
            VersionGate::NeedsConfirm(_)
        ));
        assert_eq!(evaluate_version("singbox", "latest", Some(false)), VersionGate::Unknown);
        // Unknown upstream flag on the non-covered path (release
        // document carried no bool flag) is never read as "not a
        // prerelease": it needs confirmation and says so.
        match evaluate_version("xray", "26.12.22", None) {
            VersionGate::NeedsConfirm(reasons) => {
                assert!(reasons.join("；").contains("prerelease 标志未知"), "{reasons:?}")
            }
            other => panic!("unknown flag must need confirm, got {other:?}"),
        }
        // Covered admin pin + unknown flag (offline / lookup
        // failed): the pin is explicit trust for this version, so
        // an in-range install is not refused for a flag it could
        // not learn. Regression: xray 26.5.9 manual-pin installs
        // (integration tests, offline panels) died NEEDS_CONFIRM.
        assert_eq!(
            evaluate_version_covered_pin("xray", "26.5.9", None),
            VersionGate::Allow
        );
        assert_eq!(
            evaluate_version_covered_pin("singbox", "1.14.9", None),
            VersionGate::Allow
        );
        // But a *known* prerelease is never waved through by the
        // pin, and locally knowable risks still gate/block.
        assert!(matches!(
            evaluate_version_covered_pin("xray", "26.12.22", Some(true)),
            VersionGate::NeedsConfirm(_)
        ));
        assert_eq!(
            evaluate_version_covered_pin("xray", "26.12.22", Some(false)),
            VersionGate::Allow
        );
        match evaluate_version_covered_pin("xray", "26.13.0", None) {
            VersionGate::NeedsConfirm(reasons) => {
                assert_eq!(reasons.len(), 1, "{reasons:?}");
                assert!(reasons[0].contains("超过已验证最高版本线"), "{reasons:?}")
            }
            other => panic!("over-max covered pin must need confirm, got {other:?}"),
        }
        assert!(matches!(
            evaluate_version_covered_pin("singbox", "1.14.0-beta.1", None),
            VersionGate::NeedsConfirm(_)
        ));
        assert!(matches!(
            evaluate_version_covered_pin("xray", "26.5.8", None),
            VersionGate::Blocked(_)
        ));
        // A semver prerelease stays a known prerelease even when
        // the upstream flag is unknown (no double wording).
        match evaluate_version("singbox", "1.14.0-beta.1", None) {
            VersionGate::NeedsConfirm(reasons) => {
                assert_eq!(reasons.len(), 1, "{reasons:?}");
                assert!(reasons[0].contains("是预发布版"), "{reasons:?}");
            }
            other => panic!("semver prerelease must need confirm, got {other:?}"),
        }
    }

    #[test]
    fn gate_min_and_block_ranges() {
        assert!(matches!(
            evaluate_version("xray", "26.5.8", Some(false)),
            VersionGate::Blocked(_)
        ));
        assert_eq!(evaluate_version("xray", "26.5.9", Some(false)), VersionGate::Allow);
        // Synthetic known-bad range exercises the block structure.
        let rule = CompatRule {
            min: None,
            verified_max_minor: (1, 14),
            block: &[("1.13.0", "1.13.5", "test bad range")],
        };
        assert!(matches!(
            evaluate_with_rule(Some(rule), "singbox", "1.13.3", Some(false), true),
            VersionGate::Blocked(_)
        ));
        let rule = CompatRule {
            min: None,
            verified_max_minor: (1, 14),
            block: &[("1.13.0", "1.13.5", "test bad range")],
        };
        assert_eq!(
            evaluate_with_rule(Some(rule), "singbox", "1.13.6", Some(false), true),
            VersionGate::Allow
        );
    }

    #[test]
    fn sync_gate_confirmation_and_grandfather() {
        // Unconfirmed over-max (import/restore shape) blocks sync.
        assert!(sync_gate_reason("singbox", "1.15.0", "", false).is_some());
        // Confirmed for exactly this version passes.
        assert!(sync_gate_reason("singbox", "1.15.0", "1.15.0", false).is_none());
        assert!(sync_gate_reason("singbox", "v1.15.0", "1.15.0", false).is_none());
        // Confirmation for another version does not carry over.
        assert!(sync_gate_reason("singbox", "1.16.0", "1.15.0", false).is_some());
        // In-range and unresolved pass; below-min is render's call.
        assert!(sync_gate_reason("singbox", "1.14.9", "", false).is_none());
        assert!(sync_gate_reason("singbox", "latest", "", false).is_none());
        assert!(sync_gate_reason("xray", "26.5.8", "", false).is_none());
        // Persisted upstream-prerelease marker: a no-suffix
        // prerelease within the verified line blocks sync until
        // confirmed for exactly that version.
        assert!(sync_gate_reason("xray", "26.12.22", "", true).is_some());
        assert!(sync_gate_reason("xray", "26.12.22", "26.12.22", true).is_none());
        assert!(version_risk_note("xray", "26.12.22", true)
            .is_some_and(|n| n.contains("预发布版")));
        assert!(version_risk_note("xray", "26.12.22", false).is_none());
    }

    #[test]
    fn drift_detection() {
        assert!(version_drift("1.14.9", "1.13.0"));
        assert!(!version_drift("v1.14.9", "1.14.9"));
        assert!(!version_drift("1.14.9", "unknown"));
        assert!(!version_drift("1.14.9", ""));
        assert!(!version_drift("latest", "1.14.9"));
    }
}
