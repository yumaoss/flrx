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
use crate::state::AppState;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::warn;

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

#[derive(Debug, Clone)]
pub struct Entry {
    pub node_id: i64,
    pub name: String,
    pub ip: String,
    pub online: bool,
    pub reachable: bool,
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
        // Legacy plaintext row (pre-encryption); accepted on read and
        // re-encrypted by the startup migration / next save.
        Ok(None) => Some(stored.to_string()),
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
/// backup node if not already present. IP prefers connect_ip, then
/// server_ip_v4, then server_ip.
pub fn load_entries(
    conn: &Connection,
    tunnel_id: i64,
    backup_node_id: i64,
    online_ids: &[i64],
) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ct.node_id, COALESCE(NULLIF(n.name,''), '节点#' || ct.node_id),
                COALESCE(NULLIF(ct.connect_ip,''), NULLIF(n.server_ip_v4,''), n.server_ip, '')
         FROM chain_tunnel ct LEFT JOIN node n ON n.id = ct.node_id
         WHERE ct.tunnel_id = ?1 AND ct.chain_type = '1'
         ORDER BY COALESCE(ct.inx,0) ASC, ct.id ASC",
    ) {
        if let Ok(rows) = stmt.query_map(params![tunnel_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (node_id, name, ip) in rows.flatten() {
                if !entries.iter().any(|e| e.node_id == node_id) {
                    entries.push(Entry {
                        node_id,
                        name,
                        ip: clean_ip(&ip),
                        online: online_ids.contains(&node_id),
                        reachable: false,
                    });
                }
            }
        }
    }
    if backup_node_id > 0 && !entries.iter().any(|e| e.node_id == backup_node_id) {
        if let Ok((name, ip)) = conn.query_row(
            "SELECT COALESCE(NULLIF(name,''), '节点#' || id),
                    COALESCE(NULLIF(server_ip_v4,''), server_ip, '')
             FROM node WHERE id = ?1",
            params![backup_node_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        ) {
            entries.push(Entry {
                node_id: backup_node_id,
                name,
                ip: clean_ip(&ip),
                online: online_ids.contains(&backup_node_id),
                reachable: false,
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
        // Bounded body read: never buffer an unbounded CF response.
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
                "https://api.cloudflare.com/client/v4/zones?name={zone_name}&status=active"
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
    async fn verify_zone(&self, zone_id: &str, domain: &str) -> Result<(), String> {
        if zone_id.is_empty()
            || !zone_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Cloudflare Zone ID 无效".into());
        }
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}");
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

    /// Point `domain` at `ip` using only records we own (comment
    /// marker, or the previously stored record id for legacy rows).
    /// Foreign A/AAAA records abort the switch untouched; an own
    /// record's proxied flag is preserved, new records are DNS-only.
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
        let base = format!(
            "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
        );
        let list = self
            .call(
                reqwest::Method::GET,
                &format!("{base}?name={domain}&per_page=100"),
                None,
            )
            .await?;
        let records = list
            .get("result")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let plan = plan_record_ops(&records, want, other, tunnel_id, known_record_id)?;
        for rid in &plan.delete_ids {
            // Own stale records only; failure aborts rather than
            // leaving a stale family answering alongside the new one.
            self.call(reqwest::Method::DELETE, &format!("{base}/{rid}"), None)
                .await?;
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
                        &format!("{base}/{rid}"),
                        Some(body),
                    )
                    .await?,
                    rid.clone(),
                )
            }
            None => {
                let body = json!({
                    "type": want, "name": domain, "content": ip,
                    "ttl": 60, "proxied": false, "comment": marker,
                });
                (
                    self.call(reqwest::Method::POST, &base, Some(body)).await?,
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
}

/// One evaluation round for every configured tunnel whose check
/// interval has elapsed. Spawned from the 30s job tick.
pub async fn evaluate_failovers(state: &AppState) {
    let tunnel_ids: Vec<i64> = {
        let Ok(conn) = state.db.get() else { return };
        let Ok(mut stmt) = conn.prepare("SELECT tunnel_id FROM tunnel_entry_failover") else {
            return;
        };
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        ids
    };
    for tunnel_id in tunnel_ids {
        evaluate_one(state, tunnel_id).await;
    }
}

/// Per-tunnel evaluation locks: overlapping rounds for the same
/// tunnel are skipped, never queued.
fn tunnel_lock(tunnel_id: i64) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(tunnel_id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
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
    if let Ok(conn) = state.db.get() {
        record_audit(&conn, 0, "system", action, "", &detail);
    }
}

async fn evaluate_one(state: &AppState, tunnel_id: i64) {
    let lock = tunnel_lock(tunnel_id);
    let Ok(_guard) = lock.try_lock() else {
        return; // previous round still running for this tunnel
    };
    let now = Utc::now().timestamp_millis();
    let (cfg, mut entries) = {
        let Ok(conn) = state.db.get() else { return };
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
        if claimed != Ok(1) {
            return;
        }
        let online = state.ws.online_node_ids().await;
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
                        crate::notify::send_notify(state, "tunnel_failover", &text).await;
                    }
                    Err(e) => {
                        // Honest failure: keep old active, record error,
                        // do not consume the switch/cooldown.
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
    } else if active_node_id == 0 {
        active_node_id = next.active_node_id;
        if let Some(e) = entries.iter().find(|e| e.node_id == active_node_id) {
            if active_ip.is_empty() {
                active_ip = e.ip.clone();
            }
        }
    }

    // Write-back is conditional on the claim and the config we read:
    // if the operator edited/deleted the config during probing or
    // the DNS call, this round's state is discarded, not merged.
    if !config_unchanged(state, tunnel_id, &fingerprint) {
        warn!(tunnel_id, "failover config changed mid-round; write-back abandoned");
        return;
    }
    if let Ok(conn) = state.db.get() {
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
                next.fail_streak,
                next.recover_streak,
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
        if updated != Ok(1) {
            warn!(tunnel_id, "failover write-back skipped (config changed)");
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
        }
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
}
