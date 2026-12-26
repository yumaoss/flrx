//! Tunnel entry DNS failover via Cloudflare.
//!
//! A tunnel has one primary entry node (first `chain_type=1` hop);
//! backups are any further entry hops plus an optional configured
//! `backup_node_id`. The panel periodically TCP-probes every entry's
//! `ip:port` (the same forward port on each entry, per the UI copy)
//! and requires the agent to be online. When the active entry fails
//! `fail_threshold` consecutive checks, the dedicated DNS-only record
//! is pointed at the first healthy backup; when the primary is
//! healthy for `recover_threshold` consecutive checks it switches
//! back. Switches are rate-limited by a 5-minute cooldown.
//!
//! The Cloudflare API token is stored AES-256-GCM encrypted under
//! the panel master key (see master_key.rs; legacy JWT-derived
//! ciphertexts still decrypt and are migrated at startup, AAD =
//! tunnel id) and is never
//! logged or returned; legacy plaintext rows are accepted on read
//! and re-encrypted on the next save.

use crate::db::record_audit;
use crate::routes::forward::pick_connect_ip;
use crate::routes::helpers::encode_url_path_segment;
use crate::state::AppState;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::{info, warn};

pub const DEFAULT_CHECK_INTERVAL_SEC: i64 = 30;
pub const DEFAULT_FAIL_THRESHOLD: i64 = 2;
pub const DEFAULT_RECOVER_THRESHOLD: i64 = 2;
pub const SWITCH_COOLDOWN_MS: i64 = 5 * 60 * 1000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const CF_TIMEOUT: Duration = Duration::from_secs(10);
const CF_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Ownership marker written into the Cloudflare record comment. Only
/// records carrying this marker (or the record id we previously
/// stored, for pre-marker legacy rows) are ever modified/deleted.
pub fn record_marker(tunnel_id: i64) -> String {
    format!("flyx-failover:tunnel={tunnel_id}")
}

fn is_own_record(comment: &str, record_id: &str, tunnel_id: i64, known_record_id: &str) -> bool {
    if !known_record_id.is_empty() && record_id == known_record_id {
        return true;
    }
    let marker = record_marker(tunnel_id);
    comment == marker
        || comment
            .strip_prefix(&marker)
            .is_some_and(|rest| rest.starts_with([' ', ';', '|']))
}

/// True when `domain` is the zone apex or a subdomain of it.
pub fn zone_covers_domain(zone_name: &str, domain: &str) -> bool {
    let zone = zone_name.trim().trim_end_matches('.').to_lowercase();
    let domain = domain.trim().trim_end_matches('.').to_lowercase();
    !zone.is_empty()
        && (domain == zone
            || domain
                .strip_suffix(&zone)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

/// Strip anything token-shaped / control chars from a Cloudflare
/// error message before it reaches logs, DB, audit, or the UI.
pub fn sanitize_cf_message(msg: &str, token: &str) -> String {
    let mut out = msg.to_string();
    if token.len() >= 8 {
        out = out.replace(token, "***");
    }
    // Bearer tokens / long opaque strings CF might echo back.
    out = out
        .split_whitespace()
        .map(|w| {
            if w.len() >= 32
                && w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                "***"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    out.chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Fingerprint of the operator-controlled config fields. Compared
/// before the DNS switch and before write-back so an evaluation
/// round never acts on, or overwrites, a config edited mid-round.
pub fn config_fingerprint(cfg: &FailoverConfig) -> String {
    use sha2::{Digest, Sha256};
    let material = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        cfg.domain,
        cfg.zone_id,
        cfg.record_id,
        cfg.api_token_enc,
        cfg.port,
        cfg.backup_node_id,
        cfg.check_interval_sec,
        cfg.fail_threshold,
        cfg.recover_threshold
    );
    Sha256::digest(material.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, PartialEq)]
pub struct RecordPlan {
    /// Own same-family record to PATCH (id, preserve proxied).
    pub patch: Option<(String, bool)>,
    /// Own stale records to DELETE (other family / duplicates).
    pub delete_ids: Vec<String>,
}

/// Decide what an upsert may touch. Foreign A/AAAA records for the
/// domain abort the switch: we never delete or shadow records we do
/// not own (round-robin / other services stay intact).
pub fn plan_record_ops(
    records: &[Value],
    want: &str,
    other: &str,
    tunnel_id: i64,
    known_record_id: &str,
) -> Result<RecordPlan, String> {
    let mut plan = RecordPlan {
        patch: None,
        delete_ids: Vec::new(),
    };
    for rec in records {
        let rtype = rec.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if rtype != want && rtype != other {
            continue;
        }
        let rid = rec.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let comment = rec.get("comment").and_then(|v| v.as_str()).unwrap_or("");
        if rid.is_empty() || !is_own_record(comment, rid, tunnel_id, known_record_id) {
            return Err(
                "域名已有非本系统管理的 A/AAAA 记录，拒绝接管（不会删除或覆盖他人记录）；请改用专用子域名，或先手动删除该记录"
                    .into(),
            );
        }
        if rtype == other {
            plan.delete_ids.push(rid.to_string());
        } else if plan.patch.is_none() {
            let proxied = rec
                .get("proxied")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            plan.patch = Some((rid.to_string(), proxied));
        } else {
            plan.delete_ids.push(rid.to_string());
        }
    }
    Ok(plan)
}

#[derive(Debug, PartialEq)]
pub enum Drift {
    /// DNS already matches the desired active entry exactly.
    InSync { record_id: String },
    /// Own record missing/changed externally; repair via upsert.
    Repair { reason: String },
}

/// Compare the live DNS records for `domain` against the desired
/// active entry IP. This is the per-round reconciliation check: an
/// active record deleted or edited outside the panel (content,
/// family, marker comment, TTL, duplicates) is detected next round
/// and repaired, instead of only being noticed at the next switch.
/// Foreign records are an explicit error, never touched.
pub fn assess_dns_drift(
    records: &[Value],
    domain: &str,
    expected_ip: &str,
    tunnel_id: i64,
    known_record_id: &str,
) -> Result<Drift, String> {
    let expected: IpAddr = expected_ip
        .parse()
        .map_err(|_| format!("入口 IP 无效：{expected_ip}"))?;
    let (want, other) = if expected.is_ipv4() {
        ("A", "AAAA")
    } else {
        ("AAAA", "A")
    };
    let plan = plan_record_ops(records, want, other, tunnel_id, known_record_id)?;
    let Some((record_id, _proxied)) = plan.patch else {
        return Ok(Drift::Repair {
            reason: "active DNS 记录缺失（可能被外部删除）".into(),
        });
    };
    let mut reasons: Vec<String> = Vec::new();
    if !plan.delete_ids.is_empty() {
        reasons.push("存在多余的自有 DNS 记录（重复或异族）".into());
    }
    if let Some(rec) = records
        .iter()
        .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(record_id.as_str()))
    {
        let content = rec.get("content").and_then(|v| v.as_str()).unwrap_or("");
        match content.parse::<IpAddr>() {
            Ok(actual) if actual == expected => {}
            _ => reasons.push(format!(
                "active DNS 记录内容漂移（现为 {content}，应为 {expected_ip}）"
            )),
        }
        let name = rec.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if !name.trim_end_matches('.').eq_ignore_ascii_case(domain) {
            reasons.push("active DNS 记录名称漂移".into());
        }
        let comment = rec.get("comment").and_then(|v| v.as_str()).unwrap_or("");
        if comment != record_marker(tunnel_id) {
            reasons.push("active DNS 记录归属标记漂移".into());
        }
        // Proxied records have CF-managed TTL (1 = auto); only
        // DNS-only records are expected to carry our 60s TTL.
        let proxied = rec.get("proxied").and_then(|v| v.as_bool()).unwrap_or(false);
        if !proxied && rec.get("ttl").and_then(|v| v.as_i64()).unwrap_or(0) != 60 {
            reasons.push("active DNS 记录 TTL 漂移".into());
        }
    }
    if reasons.is_empty() {
        Ok(Drift::InSync { record_id })
    } else {
        Ok(Drift::Repair {
            reason: reasons.join("；"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub node_id: i64,
    pub name: String,
    pub ip: String,
    pub online: bool,
    pub reachable: bool,
    /// Raw `node.notify_events` JSON for the per-node opt-out.
    pub notify_events: String,
}

/// Whether a failover switch notice may be sent for a switch from
/// `from_node_id` to `to_node_id`: suppressed when either involved
/// entry node opted out of `tunnel_failover` in its per-node
/// `notify_events`. The global switch/selection is still enforced
/// by `send_notify`, so global off silences everything.
fn failover_notify_allowed(entries: &[Entry], from_node_id: i64, to_node_id: i64) -> bool {
    entries
        .iter()
        .filter(|e| e.node_id == from_node_id || e.node_id == to_node_id)
        .all(|e| crate::notify::node_event_enabled(&e.notify_events, "tunnel_failover"))
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FailoverState {
    pub active_node_id: i64,
    pub fail_streak: i64,
    pub recover_streak: i64,
    pub last_switch_at: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    None,
    Switch { to_node_id: i64, reason: String },
}

/// Pure state machine. `entries[0]` is the primary. Returns the next
/// state plus an optional switch decision; the caller performs the
/// DNS update and only persists `active_node_id`/`last_switch_at`
/// from the returned state when the update succeeds (streaks are
/// always persisted).
pub fn advance(
    state: &FailoverState,
    entries: &[Entry],
    fail_threshold: i64,
    recover_threshold: i64,
    now_ms: i64,
) -> (FailoverState, Decision) {
    let mut next = state.clone();
    if entries.is_empty() {
        return (next, Decision::None);
    }
    let primary = &entries[0];
    if next.active_node_id == 0
        || !entries.iter().any(|e| e.node_id == next.active_node_id)
    {
        next.active_node_id = primary.node_id;
        next.fail_streak = 0;
        next.recover_streak = 0;
    }
    let active = entries
        .iter()
        .find(|e| e.node_id == next.active_node_id)
        .unwrap();
    let cooldown_ok = now_ms - next.last_switch_at >= SWITCH_COOLDOWN_MS
        || next.last_switch_at == 0;

    if active.reachable {
        next.fail_streak = 0;
        if active.node_id != primary.node_id {
            if primary.reachable {
                next.recover_streak += 1;
                if next.recover_streak >= recover_threshold.max(1) && cooldown_ok {
                    next.active_node_id = primary.node_id;
                    next.recover_streak = 0;
                    next.last_switch_at = now_ms;
                    return (
                        next,
                        Decision::Switch {
                            to_node_id: primary.node_id,
                            reason: "主入口已恢复".into(),
                        },
                    );
                }
            } else {
                next.recover_streak = 0;
            }
        } else {
            next.recover_streak = 0;
        }
        return (next, Decision::None);
    }

    // Active entry unreachable.
    next.recover_streak = 0;
    next.fail_streak += 1;
    if next.fail_streak >= fail_threshold.max(1) && cooldown_ok {
        if let Some(backup) = entries
            .iter()
            .find(|e| e.node_id != active.node_id && e.reachable)
        {
            let to = backup.node_id;
            next.active_node_id = to;
            next.fail_streak = 0;
            next.last_switch_at = now_ms;
            return (
                next,
                Decision::Switch {
                    to_node_id: to,
                    reason: format!(
                        "当前入口 {} 连续 {} 次探测失败",
                        active.name, fail_threshold.max(1)
                    ),
                },
            );
        }
    }
    (next, Decision::None)
}

pub fn encrypt_token(state: &AppState, tunnel_id: i64, token: &str) -> Option<String> {
    state
        .master_key
        .encrypt("cf-failover", format!("tunnel:{tunnel_id}").as_bytes(), token)
        .ok()
}

pub fn decrypt_token(state: &AppState, tunnel_id: i64, stored: &str) -> Option<String> {
    if stored.is_empty() {
        return None;
    }
    match state.master_key.decrypt(
        &state.jwt_secret,
        "cf-failover",
        format!("tunnel:{tunnel_id}").as_bytes(),
        stored,
    ) {
        Ok(Some(plain)) => Some(plain),
        // Plaintext rows are re-encrypted by the startup migration;
        // anything still plaintext here is rejected, not accepted.
        Ok(None) => {
            warn!(tunnel_id, "failover token stored as plaintext; rejected, re-save the Cloudflare token");
            None
        }
        Err(e) => {
            warn!(tunnel_id, "failover token undecryptable: {e}");
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct FailoverConfig {
    pub tunnel_id: i64,
    pub tunnel_name: String,
    pub domain: String,
    pub zone_id: String,
    pub record_id: String,
    pub api_token_enc: String,
    pub port: i64,
    pub backup_node_id: i64,
    pub check_interval_sec: i64,
    pub fail_threshold: i64,
    pub recover_threshold: i64,
    pub state: FailoverState,
    pub active_ip: String,
    pub last_check_at: i64,
    pub last_error: String,
    pub entries_json: String,
}

pub fn load_config(conn: &Connection, tunnel_id: i64) -> Option<FailoverConfig> {
    conn.query_row(
        "SELECT f.tunnel_id, COALESCE(t.name,''), f.domain, f.zone_id, f.record_id,
                f.api_token, f.port, COALESCE(f.backup_node_id,0),
                COALESCE(f.check_interval_sec,30), COALESCE(f.fail_threshold,2),
                COALESCE(f.recover_threshold,2), COALESCE(f.active_node_id,0),
                COALESCE(f.fail_streak,0), COALESCE(f.recover_streak,0),
                COALESCE(f.last_switch_at,0), COALESCE(f.active_ip,''),
                COALESCE(f.last_check_at,0), COALESCE(f.last_error,''),
                COALESCE(f.entries_json,'')
         FROM tunnel_entry_failover f LEFT JOIN tunnel t ON t.id = f.tunnel_id
         WHERE f.tunnel_id = ?1",
        params![tunnel_id],
        |r| {
            Ok(FailoverConfig {
                tunnel_id: r.get(0)?,
                tunnel_name: r.get(1)?,
                domain: r.get(2)?,
                zone_id: r.get(3)?,
                record_id: r.get(4)?,
                api_token_enc: r.get(5)?,
                port: r.get(6)?,
                backup_node_id: r.get(7)?,
                check_interval_sec: r.get(8)?,
                fail_threshold: r.get(9)?,
                recover_threshold: r.get(10)?,
                state: FailoverState {
                    active_node_id: r.get(11)?,
                    fail_streak: r.get(12)?,
                    recover_streak: r.get(13)?,
                    last_switch_at: r.get(14)?,
                },
                active_ip: r.get(15)?,
                last_check_at: r.get(16)?,
                last_error: r.get(17)?,
                entries_json: r.get(18)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

/// Entry candidates: chain_type=1 hops in order, then the configured
/// backup node if not already present. IP selection honors the
/// tunnel ip_preference (explicit connect_ip wins).
pub fn load_entries(
    conn: &Connection,
    tunnel_id: i64,
    backup_node_id: i64,
    online_ids: &[i64],
) -> Vec<Entry> {
    let ip_preference: String = conn
        .query_row(
            "SELECT COALESCE(ip_preference, '') FROM tunnel WHERE id = ?1",
            params![tunnel_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut entries: Vec<Entry> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ct.node_id, COALESCE(NULLIF(n.name,''), '节点#' || ct.node_id),
                COALESCE(ct.connect_ip,''), COALESCE(n.server_ip,''),
                COALESCE(n.server_ip_v4,''), COALESCE(n.server_ip_v6,''),
                COALESCE(n.notify_events,'')
         FROM chain_tunnel ct LEFT JOIN node n ON n.id = ct.node_id
         WHERE ct.tunnel_id = ?1 AND ct.chain_type = '1'
         ORDER BY COALESCE(ct.inx,0) ASC, ct.id ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![tunnel_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                pick_connect_ip(
                    &ip_preference,
                    &r.get::<_, String>(2)?,
                    &r.get::<_, String>(3)?,
                    &r.get::<_, String>(4)?,
                    &r.get::<_, String>(5)?,
                ),
                r.get::<_, String>(6)?,
            ))
        }) {
            for (node_id, name, ip, notify_events) in rows.flatten() {
                if !entries.iter().any(|e| e.node_id == node_id) {
                    entries.push(Entry {
                        node_id,
                        name,
                        ip: clean_ip(&ip),
                        online: online_ids.contains(&node_id),
                        reachable: false,
                        notify_events,
                    });
                }
            }
        }
    }
    if backup_node_id > 0 && !entries.iter().any(|e| e.node_id == backup_node_id) {
        if let Ok((name, ip, notify_events)) = conn.query_row(
            "SELECT COALESCE(NULLIF(name,''), '节点#' || id),
                    COALESCE(server_ip,''), COALESCE(server_ip_v4,''),
                    COALESCE(server_ip_v6,''), COALESCE(notify_events,'')
             FROM node WHERE id = ?1",
            params![backup_node_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    pick_connect_ip(
                        &ip_preference,
                        "",
                        &r.get::<_, String>(1)?,
                        &r.get::<_, String>(2)?,
                        &r.get::<_, String>(3)?,
                    ),
                    r.get::<_, String>(4)?,
                ))
            },
        ) {
            entries.push(Entry {
                node_id: backup_node_id,
                name,
                ip: clean_ip(&ip),
                online: online_ids.contains(&backup_node_id),
                reachable: false,
                notify_events,
            });
        }
    }
    entries
}

fn clean_ip(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip.to_string();
        }
    }
    // host:port form for IPv4.
    if s.matches(':').count() == 1 {
        if let Some((ip, _)) = s.split_once(':') {
            return ip.to_string();
        }
    }
    s.to_string()
}

async fn probe_entry(entry: &Entry, port: i64) -> bool {
    if !entry.online {
        return false;
    }
    let Ok(ip) = entry.ip.parse::<IpAddr>() else {
        return false;
    };
    let addr = std::net::SocketAddr::new(ip, port.clamp(1, 65535) as u16);
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

struct CfClient<'a> {
    http: &'a reqwest::Client,
    token: String,
}

impl CfClient<'_> {
    async fn call(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<Value>,
    ) -> Result<Value, String> {
        let mut req = self
            .http
            .request(method, url)
            .bearer_auth(&self.token)
            .timeout(CF_TIMEOUT);
        if let Some(body) = body {
            req = req.json(&body);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|_| "Cloudflare API 请求失败（网络错误）".to_string())?;
        let status = resp.status();
        if resp
            .content_length()
            .is_some_and(|len| len > CF_MAX_RESPONSE_BYTES as u64)
        {
            return Err("Cloudflare API 响应过大，已中止".into());
        }
        // Bounded streaming body read (1 MiB cap): never buffer an
        // unbounded CF response.
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if buf.len() + chunk.len() > CF_MAX_RESPONSE_BYTES {
                        return Err("Cloudflare API 响应过大，已中止".into());
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    return Err(format!(
                        "Cloudflare API 响应读取失败（HTTP {status}）"
                    ))
                }
            }
        }
        let value: Value = serde_json::from_slice(&buf)
            .map_err(|_| format!("Cloudflare API 响应解析失败（HTTP {status}）"))?;
        if value.get("success").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(value);
        }
        let msg = value
            .get("errors")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("未知错误");
        Err(format!(
            "Cloudflare API 错误（HTTP {status}）：{}",
            sanitize_cf_message(msg, &self.token)
        ))
    }

    async fn resolve_zone(&self, domain: &str) -> Result<String, String> {
        let labels: Vec<&str> = domain.split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            let zone_name = labels[i..].join(".");
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones?name={}&status=active",
                urlencoding::encode(&zone_name)
            );
            let value = self.call(reqwest::Method::GET, &url, None).await?;
            if let Some(zone) = value
                .get("result")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                let id = zone.get("id").and_then(|v| v.as_str()).unwrap_or("");
                let name = zone.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if !id.is_empty() && zone_covers_domain(name, domain) {
                    return Ok(id.to_string());
                }
            }
        }
        Err(format!("未找到域名 {domain} 对应的 Cloudflare Zone"))
    }

    /// A configured zone id must actually cover the domain; a stale
    /// zone (domain edited, zone kept) must never receive writes.
    /// The id is path-segment encoded regardless of validation, so a
    /// stored/CF-supplied id containing `../` cannot traverse.
    async fn verify_zone(&self, zone_id: &str, domain: &str) -> Result<(), String> {
        if zone_id.is_empty()
            || !zone_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Cloudflare Zone ID 无效".into());
        }
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}",
            encode_url_path_segment(zone_id)
        );
        let value = self.call(reqwest::Method::GET, &url, None).await?;
        let name = value
            .get("result")
            .and_then(|r| r.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if zone_covers_domain(name, domain) {
            Ok(())
        } else {
            Err(format!(
                "配置的 Cloudflare Zone（{name}）不覆盖域名 {domain}，拒绝写入；请清空 Zone ID 让系统重新解析"
            ))
        }
    }

    fn records_base(zone_id: &str) -> String {
        format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
            encode_url_path_segment(zone_id)
        )
    }

    /// All A/AAAA/TXT... records for `domain`, paginated (a foreign
    /// record hiding past page 1 must still abort a takeover).
    async fn list_records(&self, zone_id: &str, domain: &str) -> Result<Vec<Value>, String> {
        let base = Self::records_base(zone_id);
        let mut records: Vec<Value> = Vec::new();
        for page in 1..=10 {
            let list = self
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "{base}?name={}&per_page=100&page={page}",
                        urlencoding::encode(domain)
                    ),
                    None,
                )
                .await?;
            let batch = list
                .get("result")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let total_pages = list
                .get("result_info")
                .and_then(|v| v.get("total_pages"))
                .and_then(|v| v.as_u64())
                .unwrap_or(1);
            records.extend(batch);
            if page >= total_pages {
                return Ok(records);
            }
            if page == 10 {
                return Err("域名 DNS 记录过多（超过 1000 条），拒绝自动对账/切换".into());
            }
        }
        Ok(records)
    }

    /// Point `domain` at `ip` using only records we own (comment
    /// marker, or the previously stored record id for legacy rows).
    /// Foreign A/AAAA records abort the switch untouched; an own
    /// record's proxied flag is preserved, new records are DNS-only.
    /// Deleting an own stale record failing aborts the whole upsert
    /// with an explicit error (never swallowed: a stale family left
    /// answering alongside the new one is worse than no switch).
    /// Returns the record id.
    async fn upsert_record(
        &self,
        tunnel_id: i64,
        zone_id: &str,
        domain: &str,
        ip: &str,
        known_record_id: &str,
    ) -> Result<String, String> {
        let parsed: IpAddr = ip
            .parse()
            .map_err(|_| format!("入口 IP 无效：{ip}"))?;
        let (want, other) = if parsed.is_ipv4() {
            ("A", "AAAA")
        } else {
            ("AAAA", "A")
        };
        self.verify_zone(zone_id, domain).await?;
        let base = Self::records_base(zone_id);
        let records = self.list_records(zone_id, domain).await?;
        let plan = plan_record_ops(&records, want, other, tunnel_id, known_record_id)?;
        for rid in &plan.delete_ids {
            self.call(
                reqwest::Method::DELETE,
                &format!("{base}/{}", encode_url_path_segment(rid)),
                None,
            )
            .await
            .map_err(|e| {
                format!("删除自有旧 DNS 记录失败，已中止切换/修复（未写入新记录）：{e}")
            })?;
        }
        let marker = record_marker(tunnel_id);
        let (value, fallback_id) = match &plan.patch {
            Some((rid, proxied)) => {
                let body = json!({
                    "type": want, "name": domain, "content": ip,
                    "ttl": 60, "proxied": proxied, "comment": marker,
                });
                (
                    self.call(
                        reqwest::Method::PATCH,
                        &format!("{base}/{}", encode_url_path_segment(rid)),
                        Some(body),
                    )
                    .await
                    .map_err(|e| format!("更新自有 DNS 记录失败：{e}"))?,
                    rid.clone(),
                )
            }
            None => {
                let body = json!({
                    "type": want, "name": domain, "content": ip,
                    "ttl": 60, "proxied": false, "comment": marker,
                });
                (
                    self.call(reqwest::Method::POST, &base, Some(body))
                        .await
                        .map_err(|e| format!("创建 DNS 记录失败：{e}"))?,
                    String::new(),
                )
            }
        };
        Ok(value
            .get("result")
            .and_then(|r| r.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or(&fallback_id)
            .to_string())
    }

    /// Per-round drift reconciliation for the desired active entry:
    /// list live records, and repair (via the same guarded upsert)
    /// when the active record was deleted/edited externally or does
    /// not exist yet. Returns (zone_id, record_id, repair_reason);
    /// `repair_reason` is None when already in sync. Foreign records
    /// and CF failures are explicit errors for the status field.
    async fn reconcile_record(
        &self,
        tunnel_id: i64,
        zone_id: &str,
        domain: &str,
        expected_ip: &str,
        known_record_id: &str,
    ) -> Result<(String, String, Option<String>), String> {
        let zone_id = if zone_id.is_empty() {
            self.resolve_zone(domain).await?
        } else {
            zone_id.to_string()
        };
        let records = self.list_records(&zone_id, domain).await?;
        match assess_dns_drift(&records, domain, expected_ip, tunnel_id, known_record_id)? {
            Drift::InSync { record_id } => Ok((zone_id, record_id, None)),
            Drift::Repair { reason } => {
                let record_id = self
                    .upsert_record(tunnel_id, &zone_id, domain, expected_ip, known_record_id)
                    .await?;
                Ok((zone_id, record_id, Some(reason)))
            }
        }
    }
}

/// One evaluation round for every configured tunnel whose check
/// interval has elapsed. Spawned from the 10s job tick (single-
/// flight); each tunnel's own check interval is respected inside.
pub async fn evaluate_failovers(state: &AppState) {
    let tunnel_ids: Vec<i64> = {
        let conn = match state.db.get() {
            Ok(conn) => conn,
            Err(e) => {
                warn!(%e, "failover round skipped: db pool unavailable");
                return;
            }
        };
        let mut stmt = match conn.prepare("SELECT tunnel_id FROM tunnel_entry_failover") {
            Ok(stmt) => stmt,
            Err(e) => {
                warn!(%e, "failover round skipped: cannot list configs");
                return;
            }
        };
        let ids: Vec<i64> = match stmt.query_map([], |r| r.get::<_, i64>(0)) {
            Ok(rows) => rows.flatten().collect(),
            Err(e) => {
                warn!(%e, "failover round skipped: cannot list configs");
                return;
            }
        };
        ids
    };
    for tunnel_id in tunnel_ids {
        evaluate_one(state, tunnel_id).await;
    }
}

static TUNNEL_LOCKS: OnceLock<Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

/// Per-tunnel evaluation locks: overlapping rounds for the same
/// tunnel are skipped, never queued.
fn tunnel_lock(tunnel_id: i64) -> Arc<tokio::sync::Mutex<()>> {
    let map = TUNNEL_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(tunnel_id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Remove a deleted tunnel's lock entry so the map stays bounded over
/// long panel lifetimes.
pub fn remove_tunnel_lock(tunnel_id: i64) {
    if let Some(map) = TUNNEL_LOCKS.get() {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&tunnel_id);
    }
}

/// Reload and compare the config fingerprint; false when the row was
/// edited or deleted since this round started.
fn config_unchanged(state: &AppState, tunnel_id: i64, fingerprint: &str) -> bool {
    let Ok(conn) = state.db.get() else {
        return false;
    };
    match load_config(&conn, tunnel_id) {
        Some(cfg) => config_fingerprint(&cfg) == fingerprint,
        None => false,
    }
}

fn audit_failover(state: &AppState, action: &str, detail: String) {
    match state.db.get() {
        Ok(conn) => record_audit(&conn, 0, "system", action, "", &detail),
        Err(e) => warn!(%e, action, "failover audit write failed: db pool unavailable"),
    }
}

async fn evaluate_one(state: &AppState, tunnel_id: i64) {
    let lock = tunnel_lock(tunnel_id);
    let Ok(_guard) = lock.try_lock() else {
        return; // previous round still running for this tunnel
    };
    let now = Utc::now().timestamp_millis();
    let (cfg, mut entries) = {
        let cfg = {
            let conn = match state.db.get() {
                Ok(conn) => conn,
                Err(e) => {
                    warn!(tunnel_id, %e, "failover round skipped: db pool unavailable");
                    return;
                }
            };
            let Some(cfg) = load_config(&conn, tunnel_id) else {
                return;
            };
            if now - cfg.last_check_at < cfg.check_interval_sec.clamp(10, 3600) * 1000 {
                return;
            }
            // CAS claim: advance last_check_at at round start, only if it
            // still holds the value we read. A concurrent round or a
            // config edit (INSERT OR REPLACE resets it) loses the claim.
            let claimed = conn.execute(
                "UPDATE tunnel_entry_failover SET last_check_at=?1
                 WHERE tunnel_id=?2 AND last_check_at=?3",
                params![now, tunnel_id, cfg.last_check_at],
            );
            match claimed {
                Ok(1) => {}
                Ok(_) => return, // lost the CAS claim
                Err(e) => {
                    warn!(tunnel_id, %e, "failover round claim write failed");
                    return;
                }
            }
            cfg
        };
        let online = state.ws.online_node_ids().await;
        let conn = match state.db.get() {
            Ok(conn) => conn,
            Err(e) => {
                warn!(tunnel_id, %e, "failover round skipped: db pool unavailable");
                return;
            }
        };
        let entries = load_entries(&conn, tunnel_id, cfg.backup_node_id, &online);
        (cfg, entries)
    };
    let fingerprint = config_fingerprint(&cfg);

    for entry in entries.iter_mut() {
        entry.reachable = probe_entry(entry, cfg.port).await;
    }
    let entries_json = json!(entries
        .iter()
        .map(|e| json!({
            "nodeId": e.node_id, "name": e.name, "ip": e.ip,
            "reachable": e.reachable,
        }))
        .collect::<Vec<_>>())
    .to_string();

    let (next, decision) = advance(
        &cfg.state,
        &entries,
        cfg.fail_threshold,
        cfg.recover_threshold,
        now,
    );

    let mut active_node_id = cfg.state.active_node_id;
    let mut active_ip = cfg.active_ip.clone();
    let mut last_switch_at = cfg.state.last_switch_at;
    let mut fail_streak_out = next.fail_streak;
    let mut recover_streak_out = next.recover_streak;
    let mut last_error = String::new();
    let mut zone_id = cfg.zone_id.clone();
    let mut record_id = cfg.record_id.clone();

    if let Decision::Switch { to_node_id, reason } = &decision {
        // Config edited mid-round: do not switch DNS on stale config.
        if !config_unchanged(state, tunnel_id, &fingerprint) {
            warn!(tunnel_id, "failover config changed mid-round; switch abandoned");
            return;
        }
        let target = entries.iter().find(|e| e.node_id == *to_node_id);
        match (target, decrypt_token(state, tunnel_id, &cfg.api_token_enc)) {
            (Some(target), Some(token)) => {
                let cf = CfClient {
                    http: &state.http,
                    token,
                };
                let result = async {
                    if zone_id.is_empty() {
                        zone_id = cf.resolve_zone(&cfg.domain).await?;
                    }
                    cf.upsert_record(
                        tunnel_id,
                        &zone_id,
                        &cfg.domain,
                        &target.ip,
                        &cfg.record_id,
                    )
                    .await
                }
                .await;
                match result {
                    Ok(rid) => {
                        record_id = rid;
                        active_node_id = *to_node_id;
                        active_ip = target.ip.clone();
                        last_switch_at = now;
                        audit_failover(
                            state,
                            "tunnel.failover_switch",
                            format!(
                                "tunnel_id={tunnel_id} domain={} to_node_id={to_node_id} reason={reason}",
                                cfg.domain
                            ),
                        );
                        let text = format!(
                            "隧道「{}」入口已切换：{} → {}（{}），域名 {} 已指向新入口",
                            cfg.tunnel_name, reason, target.name, target.ip, cfg.domain
                        );
                        if failover_notify_allowed(&entries, cfg.state.active_node_id, *to_node_id) {
                            crate::notify::send_notify(state, "tunnel_failover", &text).await;
                        }
                    }
                    Err(e) => {
                        // Honest failure: keep old active and retain
                        // streak so a transient CF API error retries on
                        // the next round instead of waiting another full
                        // fail_threshold * check_interval_sec outage.
                        fail_streak_out = cfg.state.fail_streak;
                        recover_streak_out = cfg.state.recover_streak;
                        last_error = e;
                        warn!(tunnel_id, "failover DNS switch failed: {last_error}");
                        audit_failover(
                            state,
                            "tunnel.failover_failed",
                            format!(
                                "tunnel_id={tunnel_id} domain={} to_node_id={to_node_id} error={last_error}",
                                cfg.domain
                            ),
                        );
                    }
                }
            }
            _ => {
                last_error = "Cloudflare API Token 缺失或无法解密（主密钥不一致时请在隧道设置中重新填写 Token）".into();
                audit_failover(
                    state,
                    "tunnel.failover_failed",
                    format!(
                        "tunnel_id={tunnel_id} domain={} error=token_unavailable",
                        cfg.domain
                    ),
                );
            }
        }
    } else {
        // No switch this round: reconcile live DNS against the
        // desired active entry, so a record deleted/edited outside
        // the panel (or never created) is detected and repaired
        // now, not at the next failover. Repair is not a switch:
        // it does not consume the cooldown or move last_switch_at.
        let desired_id = if cfg.state.active_node_id == 0
            || !entries.iter().any(|e| e.node_id == cfg.state.active_node_id)
        {
            next.active_node_id
        } else {
            cfg.state.active_node_id
        };
        let desired = entries.iter().find(|e| e.node_id == desired_id);
        match desired {
            None if entries.is_empty() => {
                last_error =
                    "入口列表为空，无法对账 DNS 记录（请检查隧道入口配置）".into();
            }
            None => {
                // Active node left the entry list: state is stale.
                // Surface it and leave DNS untouched rather than
                // guessing a new target.
                last_error = format!(
                    "当前 active 入口节点 #{desired_id} 已不在入口列表中，DNS 记录未自动变更，请检查隧道入口配置"
                );
            }
            Some(target) => {
                active_node_id = desired_id;
                if !config_unchanged(state, tunnel_id, &fingerprint) {
                    warn!(tunnel_id, "failover config changed mid-round; reconcile abandoned");
                    return;
                }
                match decrypt_token(state, tunnel_id, &cfg.api_token_enc) {
                    Some(token) => {
                        let cf = CfClient {
                            http: &state.http,
                            token,
                        };
                        match cf
                            .reconcile_record(
                                tunnel_id,
                                &cfg.zone_id,
                                &cfg.domain,
                                &target.ip,
                                &cfg.record_id,
                            )
                            .await
                        {
                            Ok((zid, rid, repaired)) => {
                                zone_id = zid;
                                record_id = rid;
                                active_ip = target.ip.clone();
                                if let Some(reason) = repaired {
                                    info!(
                                        tunnel_id,
                                        domain = %cfg.domain,
                                        "failover DNS drift repaired: {reason}"
                                    );
                                    audit_failover(
                                        state,
                                        "tunnel.failover_drift_repaired",
                                        format!(
                                            "tunnel_id={tunnel_id} domain={} active_node_id={desired_id} reason={reason}",
                                            cfg.domain
                                        ),
                                    );
                                }
                            }
                            Err(e) => {
                                last_error = format!("DNS 记录对账失败：{e}");
                                warn!(tunnel_id, "failover DNS reconcile failed: {last_error}");
                            }
                        }
                    }
                    None => {
                        last_error = "Cloudflare API Token 缺失或无法解密（主密钥不一致时请在隧道设置中重新填写 Token）".into();
                    }
                }
            }
        }
        // Audit a reconcile/state error once per distinct error,
        // not every round while it persists.
        if !last_error.is_empty() && last_error != cfg.last_error {
            audit_failover(
                state,
                "tunnel.failover_failed",
                format!(
                    "tunnel_id={tunnel_id} domain={} error={last_error}",
                    cfg.domain
                ),
            );
        }
    }

    // Write-back is conditional on the claim and the config we read:
    // if the operator edited/deleted the config during probing or
    // the DNS call, this round's state is discarded, not merged.
    if !config_unchanged(state, tunnel_id, &fingerprint) {
        warn!(tunnel_id, "failover config changed mid-round; write-back abandoned");
        return;
    }
    let conn = match state.db.get() {
        Ok(conn) => conn,
        Err(e) => {
            // State (incl. any DNS change above) could not be
            // persisted; next round re-derives it via reconciliation,
            // but the failure itself must be visible in logs.
            warn!(tunnel_id, %e, "failover write-back failed: db pool unavailable; state not persisted");
            return;
        }
    };
    let updated = conn.execute(
        "UPDATE tunnel_entry_failover SET zone_id=?1, record_id=?2,
            active_node_id=?3, active_ip=?4, fail_streak=?5,
            recover_streak=?6, last_switch_at=?7,
            last_error=?8, entries_json=?9
         WHERE tunnel_id=?10 AND last_check_at=?11
           AND domain=?12 AND api_token=?13 AND port=?14
           AND COALESCE(backup_node_id,0)=?15
           AND COALESCE(fail_threshold,2)=?16
           AND COALESCE(recover_threshold,2)=?17",
        params![
            zone_id,
            record_id,
            active_node_id,
            active_ip,
            fail_streak_out,
            recover_streak_out,
            last_switch_at,
            last_error,
            entries_json,
            tunnel_id,
            now,
            cfg.domain,
            cfg.api_token_enc,
            cfg.port,
            cfg.backup_node_id,
            cfg.fail_threshold,
            cfg.recover_threshold
        ],
    );
    match updated {
        Ok(1) => {}
        Ok(_) => {
            warn!(tunnel_id, "failover write-back skipped (config changed)");
        }
        Err(e) => {
            warn!(tunnel_id, %e, "failover write-back failed; state not persisted");
            // Best effort: surface the persistence failure in the
            // status field itself. If this also fails, the log above
            // is the record and next round reconciles from live DNS.
            let status = format!("状态写库失败：{e}");
            if let Err(e2) = conn.execute(
                "UPDATE tunnel_entry_failover SET last_error=?1
                 WHERE tunnel_id=?2 AND last_check_at=?3",
                params![status, tunnel_id, now],
            ) {
                warn!(tunnel_id, %e2, "failover error-status write also failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: i64, reachable: bool) -> Entry {
        Entry {
            node_id: id,
            name: format!("n{id}"),
            ip: format!("1.2.3.{id}"),
            online: reachable,
            reachable,
            notify_events: String::new(),
        }
    }

    #[test]
    fn failover_notify_respects_per_node_opt_out() {
        let mut entries = vec![entry(1, false), entry(2, true), entry(3, true)];
        assert!(failover_notify_allowed(&entries, 1, 2));
        // Target node opted out: suppressed.
        entries[1].notify_events = r#"{"tunnel_failover":false}"#.to_string();
        assert!(!failover_notify_allowed(&entries, 1, 2));
        // Uninvolved node opted out: still sent.
        assert!(failover_notify_allowed(&entries, 1, 3));
        // Source node opted out: suppressed.
        entries[1].notify_events = String::new();
        entries[0].notify_events = r#"{"tunnel_failover":false}"#.to_string();
        assert!(!failover_notify_allowed(&entries, 1, 2));
        // Other events off / invalid JSON: still sent.
        entries[0].notify_events = r#"{"node_offline":false}"#.to_string();
        assert!(failover_notify_allowed(&entries, 1, 2));
    }

    #[test]
    fn switch_after_threshold_and_recover() {
        let entries = vec![entry(1, false), entry(2, true)];
        let s = FailoverState {
            active_node_id: 1,
            ..Default::default()
        };
        let (s, d) = advance(&s, &entries, 2, 2, 1_000);
        assert_eq!(d, Decision::None);
        assert_eq!(s.fail_streak, 1);
        let (s, d) = advance(&s, &entries, 2, 2, 31_000);
        assert!(matches!(d, Decision::Switch { to_node_id: 2, .. }));
        assert_eq!(s.active_node_id, 2);

        // Cooldown blocks immediate switch-back.
        let entries = vec![entry(1, true), entry(2, true)];
        let (s, d) = advance(&s, &entries, 2, 1, 61_000);
        assert_eq!(d, Decision::None);
        // After cooldown + recover streak, switch back to primary.
        let (s, d) = advance(&s, &entries, 2, 1, 31_000 + SWITCH_COOLDOWN_MS);
        assert!(matches!(d, Decision::Switch { to_node_id: 1, .. }));
        assert_eq!(s.active_node_id, 1);
    }

    #[test]
    fn no_healthy_backup_no_switch() {
        let entries = vec![entry(1, false), entry(2, false)];
        let s = FailoverState {
            active_node_id: 1,
            fail_streak: 5,
            ..Default::default()
        };
        let (s, d) = advance(&s, &entries, 2, 2, 1_000);
        assert_eq!(d, Decision::None);
        assert_eq!(s.active_node_id, 1);
        assert_eq!(s.fail_streak, 6);
    }

    #[test]
    fn unknown_active_defaults_to_primary() {
        let entries = vec![entry(1, true), entry(2, true)];
        let (s, d) = advance(&FailoverState::default(), &entries, 2, 2, 1_000);
        assert_eq!(d, Decision::None);
        assert_eq!(s.active_node_id, 1);
    }
    fn rec(id: &str, rtype: &str, comment: &str, proxied: bool) -> Value {
        json!({"id": id, "type": rtype, "comment": comment, "proxied": proxied})
    }

    #[test]
    fn plan_only_touches_own_records() {
        let marker = record_marker(7);
        // Own A patched (proxied preserved), own AAAA + dup A deleted.
        let records = vec![
            rec("a1", "A", &marker, true),
            rec("a2", "A", &marker, false),
            rec("a3", "AAAA", &marker, false),
            rec("t1", "TXT", "", false),
        ];
        let plan = plan_record_ops(&records, "A", "AAAA", 7, "").unwrap();
        assert_eq!(plan.patch, Some(("a1".into(), true)));
        assert_eq!(plan.delete_ids, vec!["a2".to_string(), "a3".to_string()]);
        // Legacy record adopted via stored record id.
        let records = vec![rec("old", "A", "", false)];
        let plan = plan_record_ops(&records, "A", "AAAA", 7, "old").unwrap();
        assert_eq!(plan.patch, Some(("old".into(), false)));
        // No records: create.
        let plan = plan_record_ops(&[], "A", "AAAA", 7, "").unwrap();
        assert_eq!(plan.patch, None);
    }

    #[test]
    fn plan_refuses_foreign_records() {
        // Foreign A (round-robin / other service) aborts untouched.
        let records = vec![rec("x", "A", "", false)];
        assert!(plan_record_ops(&records, "A", "AAAA", 7, "").is_err());
        // Another tunnel's marker is foreign too.
        let records = vec![rec("x", "AAAA", &record_marker(8), false)];
        assert!(plan_record_ops(&records, "A", "AAAA", 7, "").is_err());
        // Marker prefix trickery does not count as ownership.
        let records = vec![rec("x", "A", "flyx-failover:tunnel=77", false)];
        assert!(plan_record_ops(&records, "A", "AAAA", 7, "").is_err());
    }

    #[test]
    fn zone_suffix_validation() {
        assert!(zone_covers_domain("example.com", "example.com"));
        assert!(zone_covers_domain("example.com", "entry.example.com"));
        assert!(zone_covers_domain("Example.COM.", "ENTRY.example.com."));
        assert!(!zone_covers_domain("example.com", "badexample.com"));
        assert!(!zone_covers_domain("example.com", "example.com.evil.com"));
        assert!(!zone_covers_domain("", "example.com"));
    }

    #[test]
    fn cf_message_sanitized() {
        let token = "cf-token-secret-value-1234567890";
        let msg = format!("bad auth {token} Bearer abcdefghijklmnopqrstuvwxyz0123456789\nnext");
        let out = sanitize_cf_message(&msg, token);
        assert!(!out.contains(token));
        assert!(!out.contains("abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(!out.contains('\n'));
        assert!(out.len() <= 200);
    }

    fn full_rec(id: &str, rtype: &str, content: &str, comment: &str, ttl: i64) -> Value {
        json!({
            "id": id, "type": rtype, "name": "entry.example.com",
            "content": content, "comment": comment, "ttl": ttl,
            "proxied": false,
        })
    }

    #[test]
    fn drift_in_sync_and_stale_record_id() {
        let marker = record_marker(7);
        let records = vec![full_rec("r1", "A", "1.2.3.4", &marker, 60)];
        assert_eq!(
            assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "r1").unwrap(),
            Drift::InSync { record_id: "r1".into() }
        );
        // Stored record id stale (record recreated externally with
        // our marker): in sync, caller adopts the live id.
        assert_eq!(
            assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "stale").unwrap(),
            Drift::InSync { record_id: "r1".into() }
        );
        // IPv6 formatting differences are not drift.
        let records = vec![full_rec(
            "r6",
            "AAAA",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            &marker,
            60,
        )];
        assert!(matches!(
            assess_dns_drift(&records, "entry.example.com", "2001:db8::1", 7, "r6").unwrap(),
            Drift::InSync { .. }
        ));
    }

    #[test]
    fn drift_detects_external_changes() {
        let marker = record_marker(7);
        // Deleted externally.
        assert!(matches!(
            assess_dns_drift(&[], "entry.example.com", "1.2.3.4", 7, "r1").unwrap(),
            Drift::Repair { .. }
        ));
        // Content edited externally.
        let records = vec![full_rec("r1", "A", "9.9.9.9", &marker, 60)];
        match assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "r1").unwrap() {
            Drift::Repair { reason } => assert!(reason.contains("内容漂移"), "{reason}"),
            other => panic!("expected repair, got {other:?}"),
        }
        // Marker stripped (still ours via known id) / TTL changed.
        let records = vec![full_rec("r1", "A", "1.2.3.4", "", 60)];
        assert!(matches!(
            assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "r1").unwrap(),
            Drift::Repair { .. }
        ));
        let records = vec![full_rec("r1", "A", "1.2.3.4", &marker, 300)];
        assert!(matches!(
            assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "r1").unwrap(),
            Drift::Repair { .. }
        ));
        // Duplicate own record + stale other-family record.
        let records = vec![
            full_rec("r1", "A", "1.2.3.4", &marker, 60),
            full_rec("r2", "A", "1.2.3.4", &marker, 60),
            full_rec("r3", "AAAA", "2001:db8::1", &marker, 60),
        ];
        assert!(matches!(
            assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "r1").unwrap(),
            Drift::Repair { .. }
        ));
        // Proxied record with CF-auto TTL is not drift.
        let mut proxied_rec = full_rec("r1", "A", "1.2.3.4", &marker, 1);
        proxied_rec["proxied"] = json!(true);
        assert!(matches!(
            assess_dns_drift(&[proxied_rec], "entry.example.com", "1.2.3.4", 7, "r1").unwrap(),
            Drift::InSync { .. }
        ));
        // Node IP changed: DNS still points at the old active IP.
        let records = vec![full_rec("r1", "A", "1.2.3.4", &marker, 60)];
        assert!(matches!(
            assess_dns_drift(&records, "entry.example.com", "1.2.3.99", 7, "r1").unwrap(),
            Drift::Repair { .. }
        ));
    }

    #[test]
    fn drift_foreign_record_is_explicit_error() {
        let records = vec![full_rec("x", "A", "1.2.3.4", "", 60)];
        assert!(assess_dns_drift(&records, "entry.example.com", "1.2.3.4", 7, "").is_err());
        assert!(assess_dns_drift(&[], "entry.example.com", "not-an-ip", 7, "").is_err());
    }

    #[test]
    fn cf_ids_and_query_params_are_encoded() {
        // rid / zone_id path segments: traversal and delimiters are
        // percent-encoded, never raw.
        let enc = encode_url_path_segment("../zones/abc?x=1#y");
        assert!(!enc.contains('/'), "{enc}");
        assert!(!enc.contains('?'), "{enc}");
        assert!(!enc.contains('#'), "{enc}");
        assert!(enc.contains("%2F"), "{enc}");
        // name= query values cannot inject extra parameters.
        assert_eq!(urlencoding::encode("a.example.com&status=disabled"), "a.example.com%26status%3Ddisabled");
    }

}
