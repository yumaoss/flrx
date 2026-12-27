use flyx_common::protocol::TuneApplyRequest;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use tokio::time::{timeout, Duration};

const SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/99-flyx-tune.conf";

const ALLOWED_TUNE_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.core.somaxconn",
    "net.ipv4.tcp_fastopen",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_tcp_be_liberal",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_fin_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_max_syn_backlog",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_notsent_lowat",
];

const INSPECT_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.core.somaxconn",
    "net.core.netdev_max_backlog",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.tcp_fastopen",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_mtu_probing",
    "net.ipv4.tcp_notsent_lowat",
    "net.ipv4.tcp_tw_reuse",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.netfilter.nf_conntrack_max",
    "net.netfilter.nf_conntrack_tcp_be_liberal",
    "net.netfilter.nf_conntrack_tcp_timeout_established",
    "net.netfilter.nf_conntrack_tcp_timeout_time_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_fin_wait",
    "net.netfilter.nf_conntrack_tcp_timeout_close_wait",
];

fn normalize_tune_profile(profile: &str) -> &'static str {
    if profile.trim() == "exit" {
        "exit"
    } else {
        "relay"
    }
}

fn read_saved_profile() -> String {
    let Ok(text) = fs::read_to_string(SYSCTL_CONF_PATH) else {
        return String::new();
    };
    let Some(first_line) = text.lines().next() else {
        return String::new();
    };
    if first_line.contains("profile=exit") {
        "exit".into()
    } else if first_line.contains("profile=relay") {
        "relay".into()
    } else {
        String::new()
    }
}

fn sysctl_conf_has_managed_key(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        let Some((key, _)) = trimmed.split_once('=') else {
            return false;
        };
        ALLOWED_TUNE_KEYS.contains(&key.trim())
    })
}

fn detect_tune_warnings(values: &HashMap<&str, String>) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(est) = values
        .get("net.netfilter.nf_conntrack_tcp_timeout_established")
        .and_then(|v| v.parse::<u64>().ok())
    {
        if est < 1800 {
            warnings.push(format!(
                "当前 nf_conntrack_tcp_timeout_established 过短（{est} 秒），空闲 TCP / SSH / 长连接极易断流，建议应用调优"
            ));
        }
    }
    if values
        .get("net.netfilter.nf_conntrack_tcp_be_liberal")
        .is_some_and(|v| v == "0")
    {
        warnings.push(
            "当前 nf_conntrack_tcp_be_liberal = 0，开启状态防火墙时可能误杀合法连接包，建议应用调优开启"
                .to_string(),
        );
    }
    if let Ok(text) = fs::read_to_string("/etc/sysctl.conf") {
        if sysctl_conf_has_managed_key(&text) {
            warnings.push(
                "检测到 /etc/sysctl.conf 中存在自定义网络参数；在 Debian/Ubuntu 上 99-sysctl.conf 重启加载顺序晚于 99-flyx-tune.conf，建议清空或清理 /etc/sysctl.conf 中的第三方优化项以免重启后被覆盖"
                    .to_string(),
            );
        }
    }
    warnings
}

pub fn get_tune_status() -> serde_json::Value {
    let mut values = HashMap::new();
    for key in INSPECT_KEYS {
        let path = format!("/proc/sys/{}", key.replace('.', "/"));
        if let Ok(v) = fs::read_to_string(&path) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                values.insert(*key, trimmed.to_string());
            }
        }
    }
    let avail_cc = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default()
        .trim()
        .to_string();
    let warnings = detect_tune_warnings(&values);
    let profile = read_saved_profile();

    json!({
        "supported": true,
        "availableCongestionControls": avail_cc.split_whitespace().collect::<Vec<_>>(),
        "sysctl": values,
        "profile": profile,
        "warnings": warnings,
        // The install scripts pre-create the (empty) tune file so
        // the unit's single-file ReadWritePaths works, and restore
        // truncates instead of deleting — existence alone does not
        // mean a tune is persisted.
        "confExists": std::fs::metadata(SYSCTL_CONF_PATH).is_ok_and(|m| m.len() > 0),
    })
}

fn detect_total_mem_mb() -> u64 {
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    return (kb / 1024).max(1);
                }
            }
        }
    }
    2048
}

fn read_proc_sys(key: &str) -> Option<String> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    let v = fs::read_to_string(&path).ok()?;
    let trimmed = v.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn at_least_u64(existing: &HashMap<String, String>, key: &str, floor: u64, cap: u64) -> String {
    let cur = existing
        .get(key)
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let chosen = if cur > floor && cur <= cap { cur } else { floor };
    chosen.to_string()
}

/// Build the default BBR + TCP + conntrack sysctl profile scaled to host RAM.
/// `existing` maps currently readable `/proc/sys/...` keys to their trimmed
/// host values: optional knobs (e.g. `nf_conntrack_max` when nf_conntrack is
/// not loaded yet) are only included when present in `existing`, and ceiling
/// knobs (`rmem_max`, `wmem_max`, `somaxconn`, `nf_conntrack_max`, backlogs)
/// are never downgraded below a higher valid host setting.
fn default_tune_params_for_mem(
    mem_mb: u64,
    profile: &str,
    existing: &HashMap<String, String>,
) -> HashMap<String, String> {
    let is_exit = profile.trim() == "exit";
    let (buf_max, rmem_def, conntrack_floor): (u64, u64, u64) = if mem_mb <= 1024 {
        (
            16 * 1024 * 1024,
            87380,
            if is_exit { 131_072 } else { 262_144 },
        )
    } else if mem_mb <= 4096 {
        (
            32 * 1024 * 1024,
            87380,
            if is_exit { 262_144 } else { 524_288 },
        )
    } else {
        (
            64 * 1024 * 1024,
            131_072,
            if is_exit { 524_288 } else { 1_048_576 },
        )
    };
    let rmem_max = at_least_u64(existing, "net.core.rmem_max", buf_max, 1 << 30);
    let wmem_max = at_least_u64(existing, "net.core.wmem_max", buf_max, 1 << 30);

    let mut params = HashMap::new();
    params.insert("net.core.default_qdisc".into(), "fq".into());
    params.insert("net.ipv4.tcp_congestion_control".into(), "bbr".into());
    params.insert(
        "net.ipv4.ip_forward".into(),
        if is_exit { "0" } else { "1" }.into(),
    );
    params.insert("net.core.rmem_max".into(), rmem_max.clone());
    params.insert("net.core.wmem_max".into(), wmem_max.clone());
    params.insert(
        "net.ipv4.tcp_rmem".into(),
        format!("4096 {rmem_def} {rmem_max}"),
    );
    params.insert(
        "net.ipv4.tcp_wmem".into(),
        format!("4096 65536 {wmem_max}"),
    );
    params.insert(
        "net.core.somaxconn".into(),
        at_least_u64(existing, "net.core.somaxconn", 65535, 1_048_576),
    );

    // Optional TCP/conntrack refinements: include only when the host kernel
    // exposes the knob so containers / nodes without nf_conntrack never fail.
    let mut optional: Vec<(&str, String)> = vec![
        ("net.ipv4.tcp_slow_start_after_idle", "0".into()),
        ("net.ipv4.tcp_mtu_probing", "1".into()),
        ("net.ipv4.tcp_notsent_lowat", "131072".into()),
        ("net.ipv4.tcp_tw_reuse", "1".into()),
        ("net.ipv4.tcp_fin_timeout", "15".into()),
        ("net.ipv4.tcp_fastopen", "3".into()),
        ("net.ipv4.tcp_keepalive_time", "300".into()),
        ("net.ipv4.tcp_keepalive_intvl", "30".into()),
        ("net.ipv4.tcp_keepalive_probes", "5".into()),
        (
            "net.ipv4.tcp_max_syn_backlog",
            at_least_u64(existing, "net.ipv4.tcp_max_syn_backlog", 8192, 1_048_576),
        ),
        (
            "net.core.netdev_max_backlog",
            at_least_u64(existing, "net.core.netdev_max_backlog", 16384, 1_048_576),
        ),
        (
            "net.netfilter.nf_conntrack_max",
            at_least_u64(
                existing,
                "net.netfilter.nf_conntrack_max",
                conntrack_floor,
                67_108_864,
            ),
        ),
        ("net.netfilter.nf_conntrack_tcp_be_liberal", "1".into()),
        (
            "net.netfilter.nf_conntrack_tcp_timeout_established",
            at_least_u64(
                existing,
                "net.netfilter.nf_conntrack_tcp_timeout_established",
                7200,
                432_000,
            ),
        ),
    ];
    if !is_exit {
        optional.push(("net.netfilter.nf_conntrack_tcp_timeout_time_wait", "30".into()));
        optional.push(("net.netfilter.nf_conntrack_tcp_timeout_fin_wait", "60".into()));
        optional.push(("net.netfilter.nf_conntrack_tcp_timeout_close_wait", "60".into()));
    }
    for (k, v) in optional {
        if existing.contains_key(k) {
            params.insert(k.to_string(), v);
        }
    }
    params
}

pub async fn apply_tune(req: TuneApplyRequest) -> Result<serde_json::Value, String> {
    if !matches!(
        req.profile.trim(),
        "" | "bbr" | "default" | "custom" | "auto" | "deep" | "relay" | "exit"
    ) {
        return Err(format!("未知 tune profile: {}", req.profile.trim()));
    }
    let normalized_profile = normalize_tune_profile(&req.profile);
    let mut params: HashMap<String, String> = HashMap::new();
    if matches!(
        req.profile.trim(),
        "" | "bbr" | "default" | "auto" | "deep" | "relay" | "exit"
    ) || req.sysctl.is_empty()
    {
        let mut existing = HashMap::new();
        for key in ALLOWED_TUNE_KEYS {
            if let Some(val) = read_proc_sys(key) {
                existing.insert((*key).to_string(), val);
            }
        }
        params.extend(default_tune_params_for_mem(
            detect_total_mem_mb(),
            normalized_profile,
            &existing,
        ));
    }
    // Every panel-supplied entry must validate for its specific key;
    // a malformed entry rejects the whole request instead of being
    // silently dropped (which would report success for a tune that
    // never applied) or persisted into the sysctl conf (which would
    // fail every future `sysctl -p`/boot apply).
    for (k, v) in &req.sysctl {
        let key = k.trim();
        validate_sysctl_entry(key, v.trim())?;
        params.insert(key.to_string(), v.trim().to_string());
    }

    let enable_v6_fwd = params
        .get("net.ipv6.conf.all.forwarding")
        .is_some_and(|v| v.trim() != "0");
    if enable_v6_fwd {
        for ra_path in [
            "/proc/sys/net/ipv6/conf/all/accept_ra",
            "/proc/sys/net/ipv6/conf/default/accept_ra",
        ] {
            let _ = fs::write(ra_path, b"2\n");
        }
        // Also set accept_ra=2 on every already-up non-loopback interface so
        // enabling IPv6 forwarding does not immediately drop SLAAC default routes.
        if let Ok(entries) = fs::read_dir("/proc/sys/net/ipv6/conf") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if matches!(name.to_str(), Some("all" | "default" | "lo")) {
                    continue;
                }
                let _ = fs::write(entry.path().join("accept_ra"), b"2\n");
            }
        }
        // Persist accept_ra=2 alongside IPv6 forwarding so SLAAC IPv6 VPSes
        // do not lose their default IPv6 route across reboots.
        params
            .entry("net.ipv6.conf.all.accept_ra".into())
            .or_insert_with(|| "2".into());
        params
            .entry("net.ipv6.conf.default.accept_ra".into())
            .or_insert_with(|| "2".into());
    }

    let mut content = format!("# Generated by flyx-agent (profile={normalized_profile})\n");
    let mut keys: Vec<_> = params.keys().cloned().collect();
    keys.sort();
    let mut applied_any = false;
    let mut write_errs = Vec::new();
    for k in &keys {
        if let Some(v) = params.get(k) {
            content.push_str(&format!("{k} = {v}\n"));
            let sys_path = format!("/proc/sys/{}", k.replace('.', "/"));
            match fs::write(&sys_path, format!("{v}\n").as_bytes()) {
                Ok(()) => applied_any = true,
                Err(e) => write_errs.push(format!("{k}: {e}")),
            }
        }
    }
    if !write_errs.is_empty() {
        // Do not persist a conf the kernel rejected: it would fail
        // `sysctl -p` now and at every boot, and partial application
        // must be reported, not hidden behind a success response.
        return Err(format!(
            "写入 sysctl 内核参数失败（未持久化{}）: {}",
            if applied_any { "，部分参数已生效" } else { "" },
            write_errs.join("; ")
        ));
    }
    write_tune_conf_in_place(std::path::Path::new(SYSCTL_CONF_PATH), content.as_bytes())
        .map_err(|e| format!("写入 {SYSCTL_CONF_PATH} 失败: {e}"))?;

    let mut sysctl_cmd = crate::privs::helper_tokio("sysctl", crate::privs::MASK_NET_ADMIN)
        .map_err(|e| format!("执行 sysctl -p 失败: {e}"))?;
    match timeout(
        Duration::from_secs(15),
        sysctl_cmd
            .args(["-p", SYSCTL_CONF_PATH])
            .kill_on_drop(true)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) if out.status.success() => {}
        Ok(Ok(out)) => {
            let err_str = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err_str.is_empty() {
                format!("sysctl -p 退出状态 {}", out.status)
            } else {
                format!("sysctl -p 失败: {err_str}")
            });
        }
        Ok(Err(e)) => return Err(format!("执行 sysctl -p 失败: {e}")),
        Err(_) => return Err("执行 sysctl -p 超时".to_string()),
    }
    Ok(get_tune_status())
}

/// Persist the tune conf by truncating the existing file in
/// place. The canonical unit narrows ReadWritePaths to this single
/// file under ProtectSystem=strict, so the parent directory is
/// read-only in the agent's mount namespace: an atomic
/// tmp-file+rename (write_file_atomic) or an unlink would fail
/// EROFS. The install scripts pre-create the file agent-owned
/// 0600; create is only a fallback for writable-parent installs.
/// A symlinked conf is refused — in-place write would follow it
/// outside /etc/sysctl.d.
fn write_tune_conf_in_place(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} 不是真实文件，拒绝写入", path.display()),
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(content)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Best effort: a root-owned conf from a legacy install may
        // be writable via group/other bits but not chmod-able.
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub async fn restore_tune() -> Result<serde_json::Value, String> {
    // Truncate in place instead of deleting: unlink needs a
    // writable parent dir, which the unit deliberately does not
    // grant (see write_tune_conf_in_place), and the empty file
    // must remain for the next apply. An empty conf is a no-op
    // for `sysctl --system`.
    if fs::symlink_metadata(SYSCTL_CONF_PATH).is_ok() {
        write_tune_conf_in_place(std::path::Path::new(SYSCTL_CONF_PATH), b"")
            .map_err(|e| format!("清空 {SYSCTL_CONF_PATH} 失败: {e}"))?;
    }
    if let Ok(mut sysctl_cmd) = crate::privs::helper_tokio("sysctl", crate::privs::MASK_NET_ADMIN) {
        let _ = timeout(
            Duration::from_secs(15),
            sysctl_cmd
                .args(["--system"])
                .kill_on_drop(true)
                .output(),
        )
        .await;
    }
    Ok(get_tune_status())
}

fn is_valid_sysctl_key(k: &str) -> bool {
    ALLOWED_TUNE_KEYS.contains(&k.trim())
}

fn is_valid_sysctl_value(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
}

fn parse_uint_in(v: &str, lo: u64, hi: u64) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<u64>().ok().filter(|n| (lo..=hi).contains(n))
}

/// Per-key typed validation. The generic charset check alone let
/// through values the kernel rejects (`ip_forward=999999`,
/// `tcp_congestion_control=xyz`, `tcp_rmem=1`) or that are dangerous
/// if accepted (`rmem_max` near u64 max). Ranges are generous
/// operational bounds, not tuning opinions.
fn validate_sysctl_entry(key: &str, value: &str) -> Result<(), String> {
    if !is_valid_sysctl_key(key) {
        return Err(format!("不允许的 sysctl 键: {key}"));
    }
    if !is_valid_sysctl_value(value) {
        return Err(format!("sysctl {key} 值格式无效: {value:?}"));
    }
    let ok = match key {
        // Boolean switches.
        "net.ipv4.ip_forward" | "net.ipv6.conf.all.forwarding"
        | "net.ipv4.tcp_slow_start_after_idle"
        | "net.netfilter.nf_conntrack_tcp_be_liberal" => parse_uint_in(value, 0, 1).is_some(),
        "net.ipv4.tcp_tw_reuse" => parse_uint_in(value, 0, 2).is_some(),
        // Small enums.
        "net.ipv4.tcp_fastopen" => parse_uint_in(value, 0, 0x7ff).is_some(),
        "net.ipv4.tcp_mtu_probing" => parse_uint_in(value, 0, 2).is_some(),
        // Byte/count ceilings: at most 1 GiB buffers, sane table sizes.
        "net.core.rmem_max" | "net.core.wmem_max" => {
            parse_uint_in(value, 1024, 1 << 30).is_some()
        }
        "net.core.somaxconn" | "net.ipv4.tcp_max_syn_backlog"
        | "net.core.netdev_max_backlog" => parse_uint_in(value, 128, 1_048_576).is_some(),
        "net.netfilter.nf_conntrack_max" => {
            parse_uint_in(value, 1024, 67_108_864).is_some()
        }
        "net.netfilter.nf_conntrack_tcp_timeout_established" => {
            parse_uint_in(value, 60, 432_000).is_some()
        }
        "net.netfilter.nf_conntrack_tcp_timeout_time_wait"
        | "net.netfilter.nf_conntrack_tcp_timeout_fin_wait"
        | "net.netfilter.nf_conntrack_tcp_timeout_close_wait" => {
            parse_uint_in(value, 1, 600).is_some()
        }
        "net.ipv4.tcp_fin_timeout" => parse_uint_in(value, 1, 3600).is_some(),
        "net.ipv4.tcp_keepalive_time" => parse_uint_in(value, 1, 86400).is_some(),
        "net.ipv4.tcp_keepalive_intvl" => parse_uint_in(value, 1, 3600).is_some(),
        "net.ipv4.tcp_keepalive_probes" => parse_uint_in(value, 1, 100).is_some(),
        "net.ipv4.tcp_notsent_lowat" => parse_uint_in(value, 0, 1 << 30).is_some(),
        // "min default max" triples, non-decreasing.
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            parts.len() == 3
                && parts
                    .iter()
                    .map(|p| parse_uint_in(p, 256, 1 << 30))
                    .collect::<Option<Vec<_>>>()
                    .is_some_and(|n| n[0] <= n[1] && n[1] <= n[2])
        }
        // Named algorithms: must be a single token; congestion
        // control must additionally be in the kernel's available
        // list when that list is readable.
        "net.core.default_qdisc" => {
            !value.contains(' ')
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        }
        "net.ipv4.tcp_congestion_control" => {
            !value.contains(' ')
                && fs::read_to_string(
                    "/proc/sys/net/ipv4/tcp_available_congestion_control",
                )
                .map(|avail| avail.split_whitespace().any(|a| a == value))
                .unwrap_or(true)
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("sysctl {key} 值超出允许范围: {value:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_allowlist_blocks_unsafe_keys_and_invalid_values() {
        assert!(is_valid_sysctl_key("net.core.default_qdisc"));
        assert!(is_valid_sysctl_key("net.ipv4.tcp_rmem"));
        assert!(!is_valid_sysctl_key("net.ipv4.conf.all.route_localnet"));
        assert!(!is_valid_sysctl_key("kernel.core_pattern"));

        assert!(is_valid_sysctl_value("bbr"));
        assert!(is_valid_sysctl_value("4096 87380 6291456"));
        assert!(!is_valid_sysctl_value(""));
        assert!(!is_valid_sysctl_value("1\nkernel.core_pattern=|/tmp/x"));
        assert!(!is_valid_sysctl_value("1;id"));
    }

    #[test]
    fn tune_conf_written_in_place() {
        // Same inode across writes (no tmp+rename): under the
        // unit's single-file ReadWritePaths the parent dir is
        // read-only, so only in-place truncate can persist.
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "flyx-tune-inplace-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("99-flyx-tune.conf");
        write_tune_conf_in_place(&path, b"net.ipv4.ip_forward = 1\n").unwrap();
        let ino = fs::metadata(&path).unwrap().ino();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        write_tune_conf_in_place(&path, b"").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        // No tmp litter in the parent dir.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        // Symlinked conf refused, target untouched.
        let target = dir.join("target");
        fs::write(&target, b"keep").unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(write_tune_conf_in_place(&path, b"x").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sysctl_entry_typed_validation() {
        // Valid operational values.
        for (k, v) in [
            ("net.ipv4.ip_forward", "1"),
            ("net.core.rmem_max", "33554432"),
            ("net.ipv4.tcp_rmem", "4096 87380 6291456"),
            ("net.core.default_qdisc", "fq"),
            ("net.ipv4.tcp_fastopen", "3"),
            ("net.netfilter.nf_conntrack_max", "1048576"),
        ] {
            assert!(validate_sysctl_entry(k, v).is_ok(), "{k}={v}");
        }
        // Malformed / out-of-range values the charset check allowed.
        for (k, v) in [
            ("net.ipv4.ip_forward", "999999"),
            ("net.ipv4.ip_forward", "-1"),
            ("net.core.rmem_max", "18446744073709551615"),
            ("net.core.rmem_max", "10"),
            ("net.ipv4.tcp_rmem", "1"),
            ("net.ipv4.tcp_rmem", "6291456 87380 4096"),
            ("net.ipv4.tcp_rmem", "a b c"),
            ("net.core.somaxconn", "0"),
            ("net.ipv4.tcp_mtu_probing", "99"),
            ("net.core.default_qdisc", "fq extra"),
            ("kernel.core_pattern", "|/tmp/x"),
        ] {
            assert!(validate_sysctl_entry(k, v).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn default_tune_scales_by_ram_preserves_higher_ceilings_and_has_no_empty_kv() {
        let mut host = HashMap::new();
        for k in ALLOWED_TUNE_KEYS {
            host.insert((*k).to_string(), "1".to_string());
        }
        host.insert("net.netfilter.nf_conntrack_max".into(), "10485760".into());
        host.insert("net.core.somaxconn".into(), "131072".into());

        // Small VPS (512 MiB) relay mode: 16 MiB TCP windows, ip_forward=1,
        // raises dangerous 30s conntrack timeout to 7200s, never downgrades higher ceilings.
        host.insert("net.netfilter.nf_conntrack_tcp_timeout_established".into(), "30".into());
        let small = default_tune_params_for_mem(512, "relay", &host);
        assert_eq!(small.get("net.ipv4.ip_forward").map(String::as_str), Some("1"));
        assert_eq!(small.get("net.core.rmem_max").map(String::as_str), Some("16777216"));
        assert_eq!(small.get("net.ipv4.tcp_wmem").map(String::as_str), Some("4096 65536 16777216"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_max").map(String::as_str), Some("10485760"));
        assert_eq!(small.get("net.core.somaxconn").map(String::as_str), Some("131072"));
        assert_eq!(small.get("net.ipv4.tcp_slow_start_after_idle").map(String::as_str), Some("0"));
        assert_eq!(small.get("net.ipv4.tcp_mtu_probing").map(String::as_str), Some("1"));
        assert_eq!(small.get("net.ipv4.tcp_notsent_lowat").map(String::as_str), Some("131072"));
        assert_eq!(small.get("net.ipv4.tcp_fastopen").map(String::as_str), Some("3"));
        assert_eq!(small.get("net.ipv4.tcp_keepalive_time").map(String::as_str), Some("300"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_established").map(String::as_str), Some("7200"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_time_wait").map(String::as_str), Some("30"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_fin_wait").map(String::as_str), Some("60"));
        assert_eq!(small.get("net.netfilter.nf_conntrack_tcp_timeout_close_wait").map(String::as_str), Some("60"));

        // Exit mode preserves higher conntrack timeout (21600s), disables ip_forward,
        // and omits relay short-state GC overrides.
        host.insert("net.netfilter.nf_conntrack_tcp_timeout_established".into(), "21600".into());
        let exit_p = default_tune_params_for_mem(2048, "exit", &host);
        assert_eq!(exit_p.get("net.ipv4.ip_forward").map(String::as_str), Some("0"));
        assert_eq!(exit_p.get("net.netfilter.nf_conntrack_tcp_timeout_established").map(String::as_str), Some("21600"));
        assert!(!exit_p.contains_key("net.netfilter.nf_conntrack_tcp_timeout_time_wait"));
        assert!(!exit_p.contains_key("net.netfilter.nf_conntrack_tcp_timeout_fin_wait"));
        assert!(!exit_p.contains_key("net.netfilter.nf_conntrack_tcp_timeout_close_wait"));

        // Large VPS (8192 MiB) without nf_conntrack loaded: 64 MiB windows, omits nf_conntrack_max.
        host.remove("net.netfilter.nf_conntrack_max");
        let large = default_tune_params_for_mem(8192, "relay", &host);
        assert_eq!(large.get("net.core.rmem_max").map(String::as_str), Some("67108864"));
        assert_eq!(large.get("net.ipv4.tcp_rmem").map(String::as_str), Some("4096 131072 67108864"));
        assert!(!large.contains_key("net.netfilter.nf_conntrack_max"));

        // Zero empty keys or empty values across every tier & profile, and every entry passes validation.
        for profile in ["relay", "exit"] {
            for mem in [512, 2048, 8192] {
                let p = default_tune_params_for_mem(mem, profile, &host);
                assert!(!p.is_empty());
                for (k, v) in &p {
                    assert!(!k.trim().is_empty(), "empty sysctl key");
                    assert!(!v.trim().is_empty(), "empty sysctl value for {k}");
                    if k != "net.ipv4.tcp_congestion_control" {
                        assert!(validate_sysctl_entry(k, v).is_ok(), "{profile}/{mem}: {k}={v}");
                    }
                }
            }
        }
    }

    #[test]
    fn sysctl_conf_override_check_matches_all_managed_keys_only() {
        assert!(sysctl_conf_has_managed_key("net.core.somaxconn = 4096\n"));
        assert!(sysctl_conf_has_managed_key("  net.netfilter.nf_conntrack_max = 262144\n"));
        assert!(!sysctl_conf_has_managed_key(
            "# net.core.somaxconn = 4096\n; net.ipv4.ip_forward = 1\nvm.swappiness = 10\n"
        ));
    }
}
