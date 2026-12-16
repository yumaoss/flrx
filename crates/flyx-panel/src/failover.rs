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
//! The Cloudflare API token is stored AES-256-GCM encrypted (key
//! derived from the panel JWT secret, AAD = tunnel id) and is never
//! logged or returned; legacy plaintext rows are accepted on read
//! and re-encrypted on the next save.

use crate::state::AppState;
use chrono::Utc;
use flyx_common::crypto::AesCrypto;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::warn;

pub const DEFAULT_CHECK_INTERVAL_SEC: i64 = 30;
pub const DEFAULT_FAIL_THRESHOLD: i64 = 2;
pub const DEFAULT_RECOVER_THRESHOLD: i64 = 2;
pub const SWITCH_COOLDOWN_MS: i64 = 5 * 60 * 1000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const CF_TIMEOUT: Duration = Duration::from_secs(10);
const TOKEN_PREFIX: &str = "enc:v1:";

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

fn token_crypto(state: &AppState) -> Option<AesCrypto> {
    AesCrypto::new(&format!("{}|cf-failover", state.jwt_secret)).ok()
}

pub fn encrypt_token(state: &AppState, tunnel_id: i64, token: &str) -> Option<String> {
    let crypto = token_crypto(state)?;
    crypto
        .encrypt_with_aad(token.as_bytes(), format!("tunnel:{tunnel_id}").as_bytes())
        .ok()
        .map(|c| format!("{TOKEN_PREFIX}{c}"))
}

pub fn decrypt_token(state: &AppState, tunnel_id: i64, stored: &str) -> Option<String> {
    if let Some(cipher) = stored.strip_prefix(TOKEN_PREFIX) {
        let crypto = token_crypto(state)?;
        let (plain, _) = crypto
            .decrypt_with_aad(cipher, format!("tunnel:{tunnel_id}").as_bytes())
            .ok()?;
        String::from_utf8(plain).ok()
    } else if stored.is_empty() {
        None
    } else {
        // Legacy plaintext row (pre-encryption); accepted on read.
        Some(stored.to_string())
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
        let resp = req
            .send()
            .await
            .map_err(|_| "Cloudflare API 请求失败（网络错误）".to_string())?;
        let status = resp.status();
        let value: Value = resp
            .json()
            .await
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
            .unwrap_or("未知错误")
            .to_string();
        Err(format!("Cloudflare API 错误（HTTP {status}）：{msg}"))
    }

    async fn resolve_zone(&self, domain: &str) -> Result<String, String> {
        let labels: Vec<&str> = domain.split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            let zone_name = labels[i..].join(".");
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones?name={zone_name}&status=active"
            );
            let value = self.call(reqwest::Method::GET, &url, None).await?;
            if let Some(id) = value
                .get("result")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|z| z.get("id"))
                .and_then(|v| v.as_str())
            {
                return Ok(id.to_string());
            }
        }
        Err(format!("未找到域名 {domain} 对应的 Cloudflare Zone"))
    }

    /// Point `domain` at `ip` (A or AAAA by family, TTL 60, DNS-only),
    /// removing stale records of the other family. Returns record id.
    async fn upsert_record(
        &self,
        zone_id: &str,
        domain: &str,
        ip: &str,
    ) -> Result<String, String> {
        let parsed: IpAddr = ip
            .parse()
            .map_err(|_| format!("入口 IP 无效：{ip}"))?;
        let (want, other) = if parsed.is_ipv4() {
            ("A", "AAAA")
        } else {
            ("AAAA", "A")
        };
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
        let mut record_id = String::new();
        for rec in &records {
            let rtype = rec.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let rid = rec.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if rtype == other && !rid.is_empty() {
                let _ = self
                    .call(reqwest::Method::DELETE, &format!("{base}/{rid}"), None)
                    .await;
            } else if rtype == want && record_id.is_empty() {
                record_id = rid.to_string();
            } else if rtype == want && !rid.is_empty() {
                // Duplicate same-type records would split traffic.
                let _ = self
                    .call(reqwest::Method::DELETE, &format!("{base}/{rid}"), None)
                    .await;
            }
        }
        let body = json!({
            "type": want, "name": domain, "content": ip,
            "ttl": 60, "proxied": false,
        });
        let value = if record_id.is_empty() {
            self.call(reqwest::Method::POST, &base, Some(body)).await?
        } else {
            self.call(
                reqwest::Method::PATCH,
                &format!("{base}/{record_id}"),
                Some(body),
            )
            .await?
        };
        Ok(value
            .get("result")
            .and_then(|r| r.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or(&record_id)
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

async fn evaluate_one(state: &AppState, tunnel_id: i64) {
    let now = Utc::now().timestamp_millis();
    let (cfg, mut entries) = {
        let Ok(conn) = state.db.get() else { return };
        let Some(cfg) = load_config(&conn, tunnel_id) else {
            return;
        };
        if now - cfg.last_check_at < cfg.check_interval_sec.clamp(10, 3600) * 1000 {
            return;
        }
        let online = state.ws.online_node_ids().await;
        let entries = load_entries(&conn, tunnel_id, cfg.backup_node_id, &online);
        (cfg, entries)
    };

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
                    cf.upsert_record(&zone_id, &cfg.domain, &target.ip).await
                }
                .await;
                match result {
                    Ok(rid) => {
                        record_id = rid;
                        active_node_id = *to_node_id;
                        active_ip = target.ip.clone();
                        last_switch_at = now;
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
                    }
                }
            }
            _ => {
                last_error = "Cloudflare API Token 缺失或无法解密".into();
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

    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE tunnel_entry_failover SET zone_id=?1, record_id=?2,
                active_node_id=?3, active_ip=?4, fail_streak=?5,
                recover_streak=?6, last_check_at=?7, last_switch_at=?8,
                last_error=?9, entries_json=?10
             WHERE tunnel_id=?11",
            params![
                zone_id,
                record_id,
                active_node_id,
                active_ip,
                next.fail_streak,
                next.recover_streak,
                now,
                last_switch_at,
                last_error,
                entries_json,
                tunnel_id
            ],
        );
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
}
