//! Upgrade-all agent orchestration ("一键升级全部 agent").
//!
//! One batch upgrades every agent node sequentially to a single
//! target version (default: the panel's own version/channel).
//! Semantics that differ from the selected-nodes batch upgrade:
//!
//! - The panel-machine agent goes first when it can be identified
//!   unambiguously: a loopback node address is required (a
//!   loopback connection source may corroborate it, but alone it
//!   proves nothing — behind cloudflared / a reverse proxy every
//!   agent's source can appear loopback, and a unique such agent
//!   would be misidentified and given the pause gate). Multiple
//!   candidates are never guessed, and source-loopback-only nodes
//!   are reported as unidentified with a strong preview warning:
//!   the batch runs in plain order with no pause gate.
//! - If the identified panel agent fails or its restart
//!   confirmation times out, the batch pauses; an admin chooses
//!   to continue with the rest or abort. Other nodes' failures do
//!   not stop the batch.
//! - External (reference / fixed-entry / imported, no agent)
//!   nodes are listed as skipped and excluded from the progress
//!   denominator; offline and already-at-target agents are
//!   skipped with a reason. A target below any agent node's
//!   current version refuses the whole batch (no downgrade path).
//! - An item is only `done` when the agent reconnects reporting
//!   the target version (the ws_hub restart verdict); timeout is
//!   failure. Cancel stops not-yet-started items and lets an
//!   in-flight item reach its terminal state. Retry re-runs only
//!   failed items.
//! - Batch + item state persists in DB; a panel restart marks an
//!   unfinished batch `interrupted` (in-flight items failed with
//!   an unknown-result reason, waiting items cancelled) instead
//!   of silently losing it.
//! - Mutual exclusion: one batch at a time, and single /
//!   selected-batch upgrades are refused while a batch runs (and
//!   a batch refuses to start over an in-flight single upgrade).

use super::helpers::{err_code, err_msg, i64_field, ok, str_field, ApiResult};
use super::node::{
    audit_node_action, channel_for_version, is_version_downgrade, normalize_release_version,
    upgrade_one_node, validate_channel_version,
};
use crate::db::record_audit;
use crate::middleware::AuthUser;
use crate::state::AppState;
use axum::{
    extract::{Extension, State},
    Json,
};
use chrono::Utc;
use rusqlite::params;
use serde_json::{json, Value};
use std::net::IpAddr;
use tokio::time::Duration;

/// Batch statuses that mean "a runner should be driving this".
const ACTIVE_STATUSES: [&str; 3] = ["running", "paused_panel_failed", "cancelling"];
/// How long the runner waits for the restart verdict beyond the
/// ws_hub confirmation window (180s) before failing the item.
const RESTART_VERDICT_WAIT: Duration = Duration::from_secs(200);
const PAUSE_POLL_INTERVAL: Duration = Duration::from_millis(500);

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn is_loopback_str(raw: &str) -> bool {
    let value = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if value.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
        Err(_) => false,
    }
}

fn normalized_version(raw: Option<&str>) -> Option<String> {
    raw.and_then(normalize_release_version)
}

/// One node as seen by the planner (DB row + live session state).
#[derive(Debug, Clone)]
pub(crate) struct PlanNode {
    pub id: i64,
    pub name: String,
    pub version: Option<String>,
    pub external: bool,
    pub online: bool,
    pub source_ip: Option<String>,
    pub addresses: Vec<String>,
}

impl PlanNode {
    fn source_loopback(&self) -> bool {
        !self.external
            && self.online
            && self.source_ip.as_deref().is_some_and(is_loopback_str)
    }

    fn address_loopback(&self) -> bool {
        !self.external && self.addresses.iter().any(|a| is_loopback_str(a))
    }

    /// Strong panel-machine signal: a loopback configured node
    /// address (counts even offline — the panel agent may simply
    /// be down), optionally corroborated by a loopback connection
    /// source. Source loopback alone is NOT a signal: behind
    /// cloudflared / a reverse proxy without trusted-proxy config
    /// every agent can appear to connect from loopback.
    fn panel_signal(&self) -> Option<String> {
        if !self.address_loopback() {
            return None;
        }
        if self.source_loopback() {
            Some("节点地址回环 + 连接来源回环".to_string())
        } else {
            Some("节点地址回环".to_string())
        }
    }

    /// Weak signal only: loopback connection source without a
    /// loopback node address. Never identifies the panel machine;
    /// surfaced as a preview warning instead.
    fn source_loopback_only(&self) -> bool {
        self.source_loopback() && !self.address_loopback()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PlanItem {
    pub node_id: i64,
    pub name: String,
    pub from_version: String,
    /// waiting | skipped (execution moves waiting through
    /// downloading/restarting to done/failed/cancelled).
    pub status: &'static str,
    pub reason: String,
    pub is_panel: bool,
    pub counted: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub target_version: String,
    pub channel: String,
    pub panel_version: String,
    pub version_mismatch: bool,
    pub warning: String,
    pub panel_node_id: Option<i64>,
    pub panel_identification: String,
    pub items: Vec<PlanItem>,
    /// (node_id, name, current_version) above the target.
    pub downgrade_nodes: Vec<(i64, String, String)>,
}

impl Plan {
    pub fn waiting_count(&self) -> usize {
        self.items.iter().filter(|i| i.status == "waiting").count()
    }
    pub fn can_start(&self) -> bool {
        self.downgrade_nodes.is_empty() && self.waiting_count() > 0
    }
}

/// Pure planning: panel identification, exclusions, ordering.
/// `nodes` must already be in display order (inx, id).
pub(crate) fn build_plan(
    nodes: &[PlanNode],
    target_version: &str,
    channel: &str,
    panel_version: &str,
) -> Plan {
    let candidates: Vec<(&PlanNode, String)> = nodes
        .iter()
        .filter_map(|n| n.panel_signal().map(|basis| (n, basis)))
        .collect();
    let weak: Vec<&PlanNode> = nodes.iter().filter(|n| n.source_loopback_only()).collect();
    let (panel_node_id, panel_identification) = match candidates.as_slice() {
        [(node, basis)] => {
            // Wording must match what will actually happen: an
            // offline / already-at-target / downgrade panel
            // candidate is skipped (or refuses the batch), so
            // there is no panel-first step and no pause gate.
            let at_target =
                normalized_version(node.version.as_deref()).as_deref() == Some(target_version);
            let downgrade = normalized_version(node.version.as_deref())
                .is_some_and(|cur| is_version_downgrade(target_version, &cur));
            let mut text = if downgrade {
                format!(
                    "面板机 agent 识别为「{}」（{basis}），但其当前版本高于目标版本，整批将按降级拒绝",
                    node.name
                )
            } else if at_target {
                format!(
                    "面板机 agent 识别为「{}」（{basis}），已是目标版本 v{target_version}，无需升级；其余服务器顺序升级，失败不暂停",
                    node.name
                )
            } else if !node.online {
                format!(
                    "面板机 agent 识别为「{}」（{basis}），但当前离线，本批跳过它；其余服务器顺序升级，失败不暂停（面板机未参与，无面板优先与失败暂停）",
                    node.name
                )
            } else {
                format!(
                    "面板机 agent 识别为「{}」（{basis}），先升它，失败/超时整批暂停",
                    node.name
                )
            };
            if !weak.is_empty() {
                text.push_str(&format!(
                    "；另有 {} 台仅连接来源回环（无节点地址回环，未作为面板机候选）",
                    weak.len()
                ));
            }
            (Some(node.id), text)
        }
        [] if !weak.is_empty() => {
            let names: Vec<String> = weak
                .iter()
                .take(6)
                .map(|n| format!("「{}」", n.name))
                .collect();
            let suffix = if weak.len() > 6 {
                format!(" 等 {} 台", weak.len())
            } else {
                String::new()
            };
            (
                None,
                format!(
                    "未识别到面板机 agent：{}{suffix} 仅连接来源回环、节点地址非回环——经 cloudflared/反代接入或可信代理未配置时，远端 agent 的来源也会显示为回环，单凭来源回环不能认定面板机。本批不设面板优先与失败暂停：面板机 agent 若在其中，失败不会暂停整批。如需面板优先，请把面板机节点的地址登记为回环（如 127.0.0.1）后重新预览",
                    names.join("、")
                ),
            )
        }
        [] => (
            None,
            "未识别到面板机 agent（未装、离线，或节点地址非回环），跳过面板优先步骤，顺序升级其余服务器，失败不暂停"
                .to_string(),
        ),
        many => {
            let names: Vec<String> = many
                .iter()
                .take(6)
                .map(|(n, basis)| {
                    let state = if !n.online {
                        "，离线"
                    } else if normalized_version(n.version.as_deref()).as_deref()
                        == Some(target_version)
                    {
                        "，已是目标版本"
                    } else {
                        ""
                    };
                    format!("「{}」({basis}{state})", n.name)
                })
                .collect();
            let suffix = if many.len() > 6 {
                format!(" 等 {} 台", many.len())
            } else {
                String::new()
            };
            (
                None,
                format!(
                    "多个面板机候选（{}{suffix}），无法判定哪台是面板机，不猜测：按普通顺序升级且失败不暂停",
                    names.join("、")
                ),
            )
        }
    };

    let mut downgrade_nodes = Vec::new();
    let mut items: Vec<PlanItem> = Vec::new();
    for node in nodes {
        let current = normalized_version(node.version.as_deref());
        let from_version = current.clone().unwrap_or_default();
        let is_panel = panel_node_id == Some(node.id);
        let (status, reason, counted) = if node.external {
            (
                "skipped",
                "参考/固定入口或外部导入节点（无 agent），不计数".to_string(),
                false,
            )
        } else if let Some(cur) = current
            .as_deref()
            .filter(|cur| is_version_downgrade(target_version, cur))
        {
            downgrade_nodes.push((node.id, node.name.clone(), cur.to_string()));
            (
                "skipped",
                format!("当前版本 v{cur} 高于目标版本 v{target_version}（降级）"),
                true,
            )
        } else if current.as_deref() == Some(target_version) {
            (
                "skipped",
                format!("已是目标版本 v{target_version}"),
                true,
            )
        } else if !node.online {
            ("skipped", "离线，无法下发升级".to_string(), true)
        } else {
            ("waiting", String::new(), true)
        };
        items.push(PlanItem {
            node_id: node.id,
            name: node.name.clone(),
            from_version,
            status,
            reason,
            is_panel,
            counted,
        });
    }
    // Execution/display order: panel first, then waiting in node
    // order, then counted skips, then uncounted external nodes.
    items.sort_by_key(|item| {
        if item.is_panel {
            0
        } else if item.status == "waiting" {
            1
        } else if item.counted {
            2
        } else {
            3
        }
    });

    let version_mismatch = target_version != panel_version;
    let warning = if version_mismatch {
        format!(
            "目标版本 v{target_version} 与面板版本 v{panel_version} 不一致：agent 与面板版本不一致可能导致协议/功能不兼容，建议改选与面板同版，或先升级面板"
        )
    } else {
        String::new()
    };
    Plan {
        target_version: target_version.to_string(),
        channel: channel.to_string(),
        panel_version: panel_version.to_string(),
        version_mismatch,
        warning,
        panel_node_id,
        panel_identification,
        items,
        downgrade_nodes,
    }
}

fn plan_item_json(item: &PlanItem, seq: usize) -> Value {
    json!({
        "nodeId": item.node_id,
        "name": item.name,
        "fromVersion": item.from_version,
        "status": item.status,
        "reason": item.reason,
        "message": "",
        "isPanel": item.is_panel,
        "counted": item.counted,
        "attempts": 0,
        "seq": seq,
    })
}

fn plan_counts(items: &[PlanItem]) -> Value {
    let counted = items.iter().filter(|i| i.counted).count();
    let waiting = items.iter().filter(|i| i.status == "waiting").count();
    let skipped = items
        .iter()
        .filter(|i| i.counted && i.status == "skipped")
        .count();
    let excluded = items.iter().filter(|i| !i.counted).count();
    json!({
        "total": counted,
        "waiting": waiting,
        "downloading": 0,
        "restarting": 0,
        "done": 0,
        "failed": 0,
        "skipped": skipped,
        "cancelled": 0,
        "excluded": excluded,
    })
}

fn plan_json(plan: &Plan) -> Value {
    json!({
        "targetVersion": plan.target_version,
        "channel": plan.channel,
        "panelVersion": plan.panel_version,
        "versionMismatch": plan.version_mismatch,
        "warning": plan.warning,
        "panelNodeId": plan.panel_node_id,
        "panelIdentification": plan.panel_identification,
        "canStart": plan.can_start(),
        "downgradeNodes": plan.downgrade_nodes.iter().map(|(id, name, cur)| json!({
            "nodeId": id, "name": name, "currentVersion": cur,
        })).collect::<Vec<_>>(),
        "counts": plan_counts(&plan.items),
        "items": plan.items.iter().enumerate()
            .map(|(seq, item)| plan_item_json(item, seq))
            .collect::<Vec<_>>(),
    })
}

/// Resolve (target_version, channel, panel_version). Empty version
/// means the panel's own version; the channel then is the panel
/// version's channel (an explicitly toggled channel only selects
/// which release list to pick a version from — labelling a
/// panel-version target with the other channel would lie).
/// Explicit version + explicit channel must agree (prerelease =
/// dev, stable = stable); explicit version alone derives its
/// channel; an unknown channel is refused. Picking a version
/// other than the panel's is allowed but flagged as a mismatch.
fn resolve_target(state: &AppState, req: &Value) -> Result<(String, String, String), String> {
    let panel_version = normalize_release_version(&state.cfg.version)
        .unwrap_or_else(|| state.cfg.version.trim().trim_start_matches('v').to_string());
    let raw_version = str_field(req, &["version"]);
    let raw_channel = str_field(req, &["channel"]);
    let (target_version, channel) = if raw_version.trim().is_empty() {
        validate_channel_version(&raw_channel, None)?;
        let target = normalize_release_version(&panel_version).ok_or_else(|| {
            format!("面板版本 {panel_version} 无法解析为发布版本，请手动选择目标版本")
        })?;
        let channel = channel_for_version(&target).to_string();
        (target, channel)
    } else {
        let target = normalize_release_version(&raw_version)
            .ok_or_else(|| format!("版本号格式无效: {raw_version}"))?;
        let channel = validate_channel_version(&raw_channel, Some(&target))?
            .unwrap_or_else(|| channel_for_version(&target))
            .to_string();
        (target, channel)
    };
    Ok((target_version, channel, panel_version))
}

async fn load_plan_nodes(state: &AppState) -> Result<Vec<PlanNode>, String> {
    let sources = state.ws.online_node_sources().await;
    let conn = state.db.get().map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare(
            "SELECT id, name, version, COALESCE(forward_mode, 'agent') = 'external',
                    server_ip, server_ip_v4, server_ip_v6
             FROM node ORDER BY inx ASC, id ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut nodes = Vec::new();
    for row in rows.flatten() {
        let (id, name, version, external, server_ip, v4, v6) = row;
        let source_ip = sources.get(&id).cloned();
        nodes.push(PlanNode {
            id,
            name,
            version,
            external,
            online: source_ip.is_some(),
            source_ip,
            addresses: [server_ip, v4, v6].into_iter().flatten().collect(),
        });
    }
    Ok(nodes)
}

async fn make_plan(state: &AppState, req: &Value) -> Result<Plan, String> {
    let (target, channel, panel_version) = resolve_target(state, req)?;
    let nodes = load_plan_nodes(state).await?;
    Ok(build_plan(&nodes, &target, &channel, &panel_version))
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

fn insert_batch(state: &AppState, auth: &AuthUser, plan: &Plan) -> Result<i64, String> {
    let mut conn = state.db.get().map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let now = now_ms();
    tx.execute(
        "INSERT INTO agent_upgrade_batch
            (target_version, channel, panel_version, status, panel_node_id,
             panel_identification, note, created_by_id, created_by_name,
             created_time, updated_time)
         VALUES (?1, ?2, ?3, 'running', ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
        params![
            plan.target_version,
            plan.channel,
            plan.panel_version,
            plan.panel_node_id,
            plan.panel_identification,
            plan.warning,
            auth.user_id,
            auth.username,
            now
        ],
    )
    .map_err(|e| e.to_string())?;
    let batch_id = tx.last_insert_rowid();
    for (seq, item) in plan.items.iter().enumerate() {
        tx.execute(
            "INSERT INTO agent_upgrade_batch_item
                (batch_id, node_id, node_name, from_version, status, reason,
                 seq, is_panel, counted, finished_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                batch_id,
                item.node_id,
                item.name,
                item.from_version,
                item.status,
                item.reason,
                seq as i64,
                item.is_panel as i64,
                item.counted as i64,
                if item.status == "skipped" {
                    Some(now)
                } else {
                    None
                }
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(batch_id)
}

fn batch_status(state: &AppState, batch_id: i64) -> Option<String> {
    state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT status FROM agent_upgrade_batch WHERE id = ?1",
            params![batch_id],
            |r| r.get::<_, String>(0),
        )
        .ok()
    })
}

/// Atomic batch-status transition: conditional UPDATE from one
/// of `from` statuses, true only when exactly one row moved.
/// Every status flip (runner completion/pause/cancel handling,
/// cancel, continue, retry) goes through here so concurrent
/// cancel/continue/runner actions cannot overwrite each other —
/// the loser re-reads the status instead of clobbering it.
fn transition_batch_status(
    state: &AppState,
    batch_id: i64,
    from: &[&str],
    status: &str,
    finished: bool,
) -> bool {
    let Ok(conn) = state.db.get() else {
        return false;
    };
    let placeholders = from.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let sql = if finished {
        format!(
            "UPDATE agent_upgrade_batch SET status = ?, updated_time = ?, finished_time = ?
             WHERE id = ? AND status IN ({placeholders})"
        )
    } else {
        format!(
            "UPDATE agent_upgrade_batch SET status = ?, updated_time = ?, finished_time = NULL
             WHERE id = ? AND status IN ({placeholders})"
        )
    };
    let now = now_ms();
    let mut binds: Vec<&dyn rusqlite::ToSql> = vec![&status, &now];
    if finished {
        binds.push(&now);
    }
    binds.push(&batch_id);
    for f in from {
        binds.push(f);
    }
    conn.execute(&sql, binds.as_slice())
        .map(|n| n == 1)
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn update_item(
    state: &AppState,
    batch_id: i64,
    node_id: i64,
    status: &str,
    reason: &str,
    message: &str,
    from_version: Option<&str>,
    bump_attempt: bool,
) {
    if let Ok(conn) = state.db.get() {
        let now = now_ms();
        let terminal = matches!(status, "done" | "failed" | "skipped" | "cancelled");
        let _ = conn.execute(
            "UPDATE agent_upgrade_batch_item SET
                status = ?1, reason = ?2, message = ?3,
                from_version = COALESCE(?4, from_version),
                attempts = attempts + ?5,
                started_time = CASE WHEN ?1 IN ('downloading', 'restarting')
                                    THEN COALESCE(started_time, ?6) ELSE started_time END,
                finished_time = CASE WHEN ?7 THEN ?6 ELSE NULL END
             WHERE batch_id = ?8 AND node_id = ?9",
            params![
                status,
                reason,
                message,
                from_version,
                bump_attempt as i64,
                now,
                terminal as i64,
                batch_id,
                node_id
            ],
        );
        let _ = conn.execute(
            "UPDATE agent_upgrade_batch SET updated_time = ?1 WHERE id = ?2",
            params![now, batch_id],
        );
    }
}

fn load_batch_detail(state: &AppState, batch_id: i64) -> Option<Value> {
    let conn = state.db.get().ok()?;
    let batch = conn
        .query_row(
            "SELECT id, target_version, channel, panel_version, status, panel_node_id,
                    panel_identification, note, created_by_name, created_time,
                    updated_time, finished_time
             FROM agent_upgrade_batch WHERE id = ?1",
            params![batch_id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "targetVersion": r.get::<_, String>(1)?,
                    "channel": r.get::<_, String>(2)?,
                    "panelVersion": r.get::<_, String>(3)?,
                    "status": r.get::<_, String>(4)?,
                    "panelNodeId": r.get::<_, Option<i64>>(5)?,
                    "panelIdentification": r.get::<_, String>(6)?,
                    "note": r.get::<_, String>(7)?,
                    "createdByName": r.get::<_, String>(8)?,
                    "createdTime": r.get::<_, i64>(9)?,
                    "updatedTime": r.get::<_, i64>(10)?,
                    "finishedTime": r.get::<_, Option<i64>>(11)?,
                }))
            },
        )
        .ok()?;
    let mut stmt = conn
        .prepare(
            "SELECT node_id, node_name, from_version, status, reason, message,
                    seq, is_panel, counted, attempts, started_time, finished_time
             FROM agent_upgrade_batch_item WHERE batch_id = ?1 ORDER BY seq ASC",
        )
        .ok()?;
    let items: Vec<Value> = stmt
        .query_map(params![batch_id], |r| {
            Ok(json!({
                "nodeId": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "fromVersion": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?,
                "reason": r.get::<_, String>(4)?,
                "message": r.get::<_, String>(5)?,
                "seq": r.get::<_, i64>(6)?,
                "isPanel": r.get::<_, i64>(7)? != 0,
                "counted": r.get::<_, i64>(8)? != 0,
                "attempts": r.get::<_, i64>(9)?,
                "startedTime": r.get::<_, Option<i64>>(10)?,
                "finishedTime": r.get::<_, Option<i64>>(11)?,
            }))
        })
        .ok()?
        .flatten()
        .collect();
    let count = |status: &str| {
        items
            .iter()
            .filter(|i| {
                i["counted"].as_bool().unwrap_or(false)
                    && i["status"].as_str() == Some(status)
            })
            .count()
    };
    let total = items
        .iter()
        .filter(|i| i["counted"].as_bool().unwrap_or(false))
        .count();
    let terminal = count("done") + count("failed") + count("skipped") + count("cancelled");
    let mut detail = batch;
    let version_mismatch = detail["targetVersion"] != detail["panelVersion"];
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("versionMismatch".into(), json!(version_mismatch));
        obj.insert(
            "counts".into(),
            json!({
                "total": total,
                "waiting": count("waiting"),
                "downloading": count("downloading"),
                "restarting": count("restarting"),
                "done": count("done"),
                "failed": count("failed"),
                "skipped": count("skipped"),
                "cancelled": count("cancelled"),
                "excluded": items.iter().filter(|i| !i["counted"].as_bool().unwrap_or(false)).count(),
            }),
        );
        obj.insert(
            "progressPercent".into(),
            json!(if total == 0 {
                100
            } else {
                terminal * 100 / total
            }),
        );
        obj.insert("items".into(), json!(items));
    }
    Some(detail)
}

fn latest_batch_id(state: &AppState) -> Option<i64> {
    state.db.get().ok().and_then(|conn| {
        conn.query_row("SELECT MAX(id) FROM agent_upgrade_batch", [], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .ok()
        .flatten()
    })
}

async fn broadcast_batch(state: &AppState, batch_id: i64) {
    if let Some(detail) = load_batch_detail(state, batch_id) {
        state
            .ws
            .broadcast_to_admins(&flyx_common::protocol::BroadcastMessage {
                id: batch_id,
                r#type: "upgrade_batch".to_string(),
                data: detail,
            })
            .await;
    }
}

/// Mark persisted active batches that no runner in this process is
/// driving as interrupted (panel restarted mid-batch). In-flight
/// items fail with an unknown-result reason; waiting items are
/// cancelled. Returns the interrupted batch ids.
pub(crate) fn mark_interrupted_batches(state: &AppState, except: Option<i64>) -> Vec<i64> {
    // A creating/retry-claiming batch holds the runner slot as
    // -1 before its id is known: that is a live runner, and the
    // just-inserted row must not be marked interrupted under it.
    // A contended slot lock likewise means a claim is in flight.
    let except = match state.agent_upgrade_batch_runner.try_lock() {
        Ok(slot) => match *slot {
            Some(-1) => return Vec::new(),
            Some(id) => Some(id),
            None => except,
        },
        Err(_) => return Vec::new(),
    };
    let Ok(conn) = state.db.get() else {
        return Vec::new();
    };
    let active: Vec<i64> = conn
        .prepare(
            "SELECT id FROM agent_upgrade_batch
             WHERE status IN ('running', 'paused_panel_failed', 'cancelling')",
        )
        .and_then(|mut stmt| {
            stmt.query_map([], |r| r.get::<_, i64>(0))
                .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();
    let mut interrupted = Vec::new();
    for batch_id in active {
        if except == Some(batch_id) {
            continue;
        }
        let now = now_ms();
        // Conditional batch transition first: only the caller
        // that actually moves the batch out of an active status
        // touches its items / audits / reports it.
        let changed = conn
            .execute(
                "UPDATE agent_upgrade_batch
                 SET status = 'interrupted', updated_time = ?1, finished_time = ?1,
                     note = CASE WHEN note = '' THEN '面板重启，批次中断'
                                 ELSE note || '；面板重启，批次中断' END
                 WHERE id = ?2
                   AND status IN ('running', 'paused_panel_failed', 'cancelling')",
                params![now, batch_id],
            )
            .unwrap_or(0);
        if changed != 1 {
            continue;
        }
        let _ = conn.execute(
            "UPDATE agent_upgrade_batch_item
             SET status = 'failed',
                 reason = '面板重启，批次中断',
                 message = '升级结果未知，请核对该服务器 agent 版本后重试失败项',
                 finished_time = ?1
             WHERE batch_id = ?2 AND status IN ('downloading', 'restarting')",
            params![now, batch_id],
        );
        let _ = conn.execute(
            "UPDATE agent_upgrade_batch_item
             SET status = 'cancelled', reason = '面板重启，批次中断，未开始', finished_time = ?1
             WHERE batch_id = ?2 AND status = 'waiting'",
            params![now, batch_id],
        );
        record_audit(
            &conn,
            0,
            "system",
            "node.upgrade_batch_interrupted",
            "",
            &format!("batch_id={batch_id}"),
        );
        interrupted.push(batch_id);
    }
    interrupted
}

// ---------------------------------------------------------------------------
// Mutual exclusion with single / selected-batch upgrades
// ---------------------------------------------------------------------------

/// RAII claim on the batch runner slot. Dropping the guard —
/// handler future cancelled (client disconnect), panic, early
/// return, or runner completion — releases the slot, so a
/// dropped future can never leak the mutex and block every
/// later upgrade until panel restart. The guard is moved into
/// the spawned runner, which owns it for the batch's life.
pub(crate) struct BatchRunnerGuard {
    state: AppState,
    /// Slot value this guard owns: -1 while creating/retrying,
    /// then the batch id once known.
    batch_id: i64,
}

impl BatchRunnerGuard {
    /// Record the created batch id in the slot (and in the
    /// guard, so drop only releases its own claim).
    async fn set_batch_id(&mut self, batch_id: i64) {
        *self.state.agent_upgrade_batch_runner.lock().await = Some(batch_id);
        self.batch_id = batch_id;
    }
}

impl Drop for BatchRunnerGuard {
    fn drop(&mut self) {
        // Drop cannot await: release synchronously when the lock
        // is free (the common case), else hand the release to a
        // spawned task. Only the runner lock is taken here, so
        // no lock-order inversion with the claim critical
        // section (runner, then inflight).
        let batch_id = self.batch_id;
        let release = |slot: &mut Option<i64>| {
            if *slot == Some(batch_id) || *slot == Some(-1) {
                *slot = None;
            }
        };
        match self.state.agent_upgrade_batch_runner.try_lock() {
            Ok(mut slot) => release(&mut slot),
            Err(_) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let state = self.state.clone();
                    handle.spawn(async move {
                        let mut slot = state.agent_upgrade_batch_runner.lock().await;
                        if *slot == Some(batch_id) || *slot == Some(-1) {
                            *slot = None;
                        }
                    });
                }
            }
        }
    }
}

/// RAII claim on inflight node ids for a single / selected-batch
/// upgrade or rollback. Same drop-releases contract as
/// [`BatchRunnerGuard`]: a cancelled/panicking handler future
/// cannot leak node ids into the inflight set forever.
pub(crate) struct UpgradeInflightGuard {
    state: AppState,
    ids: Vec<i64>,
}

impl Drop for UpgradeInflightGuard {
    fn drop(&mut self) {
        let ids = std::mem::take(&mut self.ids);
        match self.state.agent_upgrade_inflight.try_lock() {
            Ok(mut inflight) => {
                for id in &ids {
                    inflight.remove(id);
                }
            }
            Err(_) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let state = self.state.clone();
                    handle.spawn(async move {
                        let mut inflight = state.agent_upgrade_inflight.lock().await;
                        for id in &ids {
                            inflight.remove(id);
                        }
                    });
                }
            }
        }
    }
}

/// Claim the batch runner slot (`-1` while creating/retrying)
/// AND verify no single/selected upgrade is in flight, in one
/// critical section (runner lock, then inflight lock — the only
/// lock order used anywhere). Checking one, releasing, then
/// claiming the other let a batch and a single upgrade both win.
async fn claim_batch_runner(state: &AppState) -> Result<BatchRunnerGuard, String> {
    let mut slot = state.agent_upgrade_batch_runner.lock().await;
    let inflight = state.agent_upgrade_inflight.lock().await;
    if let Some(id) = *slot {
        return Err(if id > 0 {
            format!("已有升级批次 #{id} 运行中，不能并发创建/重试")
        } else {
            "已有升级批次正在创建，不能并发创建/重试".to_string()
        });
    }
    if !inflight.is_empty() {
        return Err("有单节点/批量升级正在进行中，请等其结束再创建/重试一键升级批次".into());
    }
    *slot = Some(-1);
    Ok(BatchRunnerGuard {
        state: state.clone(),
        batch_id: -1,
    })
}

async fn runner_batch_id(state: &AppState) -> Option<i64> {
    (*state.agent_upgrade_batch_runner.lock().await).filter(|id| *id > 0)
}

/// Claim nodes for a single / selected-batch upgrade / rollback
/// dispatch. Runner slot and inflight set are checked and
/// claimed in one critical section (runner lock, then inflight
/// lock), so a batch create/retry cannot slip between the check
/// and the claim. Stale persisted batches (panel restart) are
/// reconciled after the claim so they stop blocking without
/// reopening the race.
pub(crate) async fn claim_upgrade_inflight(
    state: &AppState,
    ids: &[i64],
) -> Result<UpgradeInflightGuard, String> {
    {
        let slot = state.agent_upgrade_batch_runner.lock().await;
        let mut inflight = state.agent_upgrade_inflight.lock().await;
        if let Some(batch_id) = *slot {
            return Err(if batch_id > 0 {
                format!(
                    "一键升级批次 #{batch_id} 进行中，单节点/批量升级/回退已互斥，请等批次结束或先取消批次"
                )
            } else {
                "一键升级批次正在创建，单节点/批量升级/回退已互斥，请稍后再试".to_string()
            });
        }
        if let Some(id) = ids.iter().find(|id| inflight.contains(id)) {
            return Err(format!("服务器 #{id} 的升级/回退正在进行中，请等其结束"));
        }
        inflight.extend(ids.iter().copied());
    }
    mark_interrupted_batches(state, None);
    Ok(UpgradeInflightGuard {
        state: state.clone(),
        ids: ids.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

struct NextItem {
    node_id: i64,
    name: String,
    is_panel: bool,
}

fn next_waiting_item(state: &AppState, batch_id: i64) -> Option<NextItem> {
    state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT node_id, node_name, is_panel FROM agent_upgrade_batch_item
             WHERE batch_id = ?1 AND status = 'waiting' ORDER BY seq ASC LIMIT 1",
            params![batch_id],
            |r| {
                Ok(NextItem {
                    node_id: r.get(0)?,
                    name: r.get(1)?,
                    is_panel: r.get::<_, i64>(2)? != 0,
                })
            },
        )
        .ok()
    })
}

fn cancel_waiting_items(state: &AppState, batch_id: i64, reason: &str) {
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE agent_upgrade_batch_item
             SET status = 'cancelled', reason = ?1, finished_time = ?2
             WHERE batch_id = ?3 AND status = 'waiting'",
            params![reason, now_ms(), batch_id],
        );
    }
}

fn failed_count(state: &AppState, batch_id: i64) -> i64 {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM agent_upgrade_batch_item
                 WHERE batch_id = ?1 AND status = 'failed'",
                params![batch_id],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(0)
}

/// Process one waiting item to its terminal state. Returns true
/// when the batch may proceed (done or skipped on recheck), false
/// on failure.
async fn process_item(
    state: &AppState,
    auth: &AuthUser,
    batch_id: i64,
    target_version: &str,
    item: &NextItem,
) -> bool {
    let node_id = item.node_id;
    // Recheck against current reality: the plan may be stale by
    // the time this node's turn comes.
    let row: Option<(Option<String>, bool)> = state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT version, COALESCE(forward_mode, 'agent') = 'external'
             FROM node WHERE id = ?1",
            params![node_id],
            |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .ok()
    });
    let Some((current_raw, external)) = row else {
        update_item(state, batch_id, node_id, "failed", "服务器已删除", "", None, false);
        audit_item(state, auth, batch_id, item, "failed", "服务器已删除");
        broadcast_batch(state, batch_id).await;
        return false;
    };
    let current = normalized_version(current_raw.as_deref());
    if external {
        update_item(
            state,
            batch_id,
            node_id,
            "skipped",
            "已切换为外部入口（无 agent）",
            "",
            current.as_deref(),
            false,
        );
        audit_item(state, auth, batch_id, item, "skipped", "已切换为外部入口");
        broadcast_batch(state, batch_id).await;
        return true;
    }
    if current.as_deref() == Some(target_version) {
        update_item(
            state,
            batch_id,
            node_id,
            "skipped",
            &format!("下发前复核已是目标版本 v{target_version}"),
            "",
            current.as_deref(),
            false,
        );
        audit_item(state, auth, batch_id, item, "skipped", "已是目标版本");
        broadcast_batch(state, batch_id).await;
        return true;
    }
    if let Some(cur) = current
        .as_deref()
        .filter(|cur| is_version_downgrade(target_version, cur))
    {
        let reason = format!("当前版本 v{cur} 高于目标版本 v{target_version}，拒绝降级");
        update_item(
            state,
            batch_id,
            node_id,
            "failed",
            &reason,
            "",
            current.as_deref(),
            false,
        );
        audit_item(state, auth, batch_id, item, "failed", &reason);
        broadcast_batch(state, batch_id).await;
        return false;
    }
    if !state.ws.is_node_online(node_id).await {
        update_item(
            state,
            batch_id,
            node_id,
            "failed",
            "下发前离线",
            "",
            current.as_deref(),
            false,
        );
        audit_item(state, auth, batch_id, item, "failed", "下发前离线");
        broadcast_batch(state, batch_id).await;
        return false;
    }

    update_item(
        state,
        batch_id,
        node_id,
        "downloading",
        "",
        "",
        current.as_deref(),
        true,
    );
    broadcast_batch(state, batch_id).await;
    let (result, waiter) = upgrade_one_node(state, auth, node_id, target_version, false).await;
    let dispatched = result
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !dispatched {
        let message = result
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("升级下发失败")
            .to_string();
        update_item(state, batch_id, node_id, "failed", "", &message, None, false);
        audit_item(state, auth, batch_id, item, "failed", &message);
        broadcast_batch(state, batch_id).await;
        return false;
    }
    update_item(state, batch_id, node_id, "restarting", "", "", None, false);
    broadcast_batch(state, batch_id).await;
    let verdict = match waiter {
        Some(waiter) => match tokio::time::timeout(RESTART_VERDICT_WAIT, waiter).await {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(_)) => crate::ws_hub::AgentRestartVerdict {
                success: false,
                message: "重启确认通道中断，未确认新版".to_string(),
                reported_version: None,
            },
            Err(_) => crate::ws_hub::AgentRestartVerdict {
                success: false,
                message: format!(
                    "重启确认超时（{}s），未确认 agent 已升级到 v{target_version}",
                    RESTART_VERDICT_WAIT.as_secs()
                ),
                reported_version: None,
            },
        },
        None => crate::ws_hub::AgentRestartVerdict {
            success: false,
            message: "升级已下发但未注册重启确认，未确认新版".to_string(),
            reported_version: None,
        },
    };
    if verdict.success {
        update_item(
            state,
            batch_id,
            node_id,
            "done",
            "",
            &verdict.message,
            None,
            false,
        );
        audit_item(state, auth, batch_id, item, "done", &verdict.message);
        broadcast_batch(state, batch_id).await;
        true
    } else {
        update_item(
            state,
            batch_id,
            node_id,
            "failed",
            "",
            &verdict.message,
            None,
            false,
        );
        audit_item(state, auth, batch_id, item, "failed", &verdict.message);
        broadcast_batch(state, batch_id).await;
        false
    }
}

fn audit_item(
    state: &AppState,
    auth: &AuthUser,
    batch_id: i64,
    item: &NextItem,
    result: &str,
    detail: &str,
) {
    audit_node_action(
        state,
        auth,
        "node.upgrade_batch_item",
        format!(
            "batch_id={batch_id} node_id={} name={} panel={} result={result} detail={detail}",
            item.node_id, item.name, item.is_panel
        ),
    );
}

async fn run_batch(state: AppState, auth: AuthUser, batch_id: i64, runner_guard: BatchRunnerGuard) {
    let target_version: String = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT target_version FROM agent_upgrade_batch WHERE id = ?1",
                params![batch_id],
                |r| r.get::<_, String>(0),
            )
            .ok()
        })
        .unwrap_or_default();
    broadcast_batch(&state, batch_id).await;
    loop {
        match batch_status(&state, batch_id).as_deref() {
            Some("running") => {}
            Some("paused_panel_failed") => {
                // Wait for the admin's continue/abort decision,
                // which flips the persisted status.
                tokio::time::sleep(PAUSE_POLL_INTERVAL).await;
                continue;
            }
            Some("cancelling") => {
                cancel_waiting_items(&state, batch_id, "管理员取消批次，未开始");
                if transition_batch_status(&state, batch_id, &["cancelling"], "cancelled", true)
                {
                    audit_node_action(
                        &state,
                        &auth,
                        "node.upgrade_batch_cancelled",
                        format!("batch_id={batch_id}"),
                    );
                }
                break;
            }
            // cancelled (aborted while paused) / terminal / row gone.
            _ => break,
        }
        let Some(item) = next_waiting_item(&state, batch_id) else {
            let failed = failed_count(&state, batch_id);
            let status = if failed > 0 {
                "completed_with_failures"
            } else {
                "completed"
            };
            if transition_batch_status(&state, batch_id, &["running"], status, true) {
                audit_node_action(
                    &state,
                    &auth,
                    "node.upgrade_batch_completed",
                    format!("batch_id={batch_id} status={status} failed={failed}"),
                );
                break;
            }
            // A cancel raced the completion: loop around and let
            // the cancelling branch finish the batch instead of
            // overwriting it with completed.
            continue;
        };
        let proceed = process_item(&state, &auth, batch_id, &target_version, &item).await;
        if !proceed && item.is_panel {
            // Panel-machine agent failed/timed out: pause the whole
            // batch for an explicit continue/abort decision. The
            // conditional flip from running lets a concurrent
            // cancel win.
            if transition_batch_status(
                &state,
                batch_id,
                &["running"],
                "paused_panel_failed",
                false,
            ) {
                audit_node_action(
                    &state,
                    &auth,
                    "node.upgrade_batch_paused",
                    format!(
                        "batch_id={batch_id} panel_node_id={} reason=panel_agent_failed",
                        item.node_id
                    ),
                );
                broadcast_batch(&state, batch_id).await;
            }
        }
    }
    // Release the runner slot before the final broadcast so a
    // status read racing it already sees the batch as free.
    drop(runner_guard);
    broadcast_batch(&state, batch_id).await;
}

// ---------------------------------------------------------------------------
// API handlers (admin only)
// ---------------------------------------------------------------------------

fn require_admin(auth: &AuthUser) -> Result<(), ApiResult> {
    if auth.role_id != 0 {
        return Err(err_code(403, "仅管理员可一键升级全部 agent"));
    }
    Ok(())
}

fn structured_err(message: String, data: Value) -> ApiResult {
    Json(flyx_common::api::ApiResponse {
        code: -1,
        msg: message,
        ts: now_ms(),
        data: Some(data),
    })
}

/// POST /api/v1/node/upgrade-batch/preview {version?, channel?}
pub async fn upgrade_batch_preview(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    match make_plan(&state, &req).await {
        Ok(plan) => {
            let mut body = plan_json(&plan);
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "activeBatchId".into(),
                    json!(runner_batch_id(&state).await),
                );
                obj.insert(
                    "singleUpgradeInflight".into(),
                    json!(!state.agent_upgrade_inflight.lock().await.is_empty()),
                );
            }
            ok(body)
        }
        Err(e) => err_msg(e),
    }
}

/// POST /api/v1/node/upgrade-batch/create {version?, channel?}
pub async fn upgrade_batch_create(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let plan = match make_plan(&state, &req).await {
        Ok(plan) => plan,
        Err(e) => return err_msg(e),
    };
    if !plan.downgrade_nodes.is_empty() {
        let names: Vec<String> = plan
            .downgrade_nodes
            .iter()
            .map(|(_, name, cur)| format!("「{name}」v{cur}"))
            .collect();
        return structured_err(
            format!(
                "目标版本 v{} 低于 {} 台服务器的当前版本（{}），降级目标整批拒绝，请改选不低于现网最高版本的目标",
                plan.target_version,
                plan.downgrade_nodes.len(),
                names.join("、")
            ),
            plan_json(&plan),
        );
    }
    if plan.waiting_count() == 0 {
        return structured_err(
            "没有可升级的服务器（全部已是目标版本、离线或无 agent）".to_string(),
            plan_json(&plan),
        );
    }
    // Reconcile a stale persisted batch (panel restart) before
    // claiming, so it cannot block forever (a creating batch
    // holding slot -1 is left alone by mark_interrupted_batches).
    mark_interrupted_batches(&state, None);
    // The guard releases the slot on any early return / dropped
    // handler future; on success it moves into the runner.
    let mut runner_guard = match claim_batch_runner(&state).await {
        Ok(guard) => guard,
        Err(e) => return err_msg(e),
    };
    let batch_id = match insert_batch(&state, &auth, &plan) {
        Ok(id) => id,
        Err(e) => return err_msg(format!("创建升级批次失败: {e}")),
    };
    runner_guard.set_batch_id(batch_id).await;
    audit_node_action(
        &state,
        &auth,
        "node.upgrade_batch_created",
        format!(
            "batch_id={batch_id} target_version={} channel={} panel_version={} panel_node_id={:?} waiting={} identification={}",
            plan.target_version,
            plan.channel,
            plan.panel_version,
            plan.panel_node_id,
            plan.waiting_count(),
            plan.panel_identification
        ),
    );
    let runner_state = state.clone();
    let runner_auth = auth.clone();
    tokio::spawn(async move {
        run_batch(runner_state, runner_auth, batch_id, runner_guard).await;
    });
    match load_batch_detail(&state, batch_id) {
        Some(detail) => ok(detail),
        None => err_msg("升级批次已创建但状态读取失败"),
    }
}

/// POST /api/v1/node/upgrade-batch/status {id?} — latest batch when
/// no id is given.
pub async fn upgrade_batch_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let runner = runner_batch_id(&state).await;
    mark_interrupted_batches(&state, runner);
    let requested = i64_field(&req, &["id"], 0);
    let batch_id = if requested > 0 {
        Some(requested)
    } else {
        latest_batch_id(&state)
    };
    ok(json!({
        "activeBatchId": runner,
        "batch": batch_id.and_then(|id| load_batch_detail(&state, id)),
    }))
}

/// POST /api/v1/node/upgrade-batch/cancel {id} — running: cancel
/// not-yet-started items after the in-flight item reaches its
/// terminal state; paused: abort immediately.
pub async fn upgrade_batch_cancel(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let batch_id = i64_field(&req, &["id"], 0);
    if batch_id <= 0 {
        return err_msg("批次ID不能为空");
    }
    mark_interrupted_batches(&state, runner_batch_id(&state).await);
    match batch_status(&state, batch_id).as_deref() {
        Some("running") => {
            if transition_batch_status(&state, batch_id, &["running"], "cancelling", false) {
                audit_node_action(
                    &state,
                    &auth,
                    "node.upgrade_batch_cancel_requested",
                    format!("batch_id={batch_id}"),
                );
            } else {
                // Raced with runner completion/pause: report the
                // status that actually won.
                return match batch_status(&state, batch_id).as_deref() {
                    Some("cancelling") => match load_batch_detail(&state, batch_id) {
                        Some(detail) => ok(detail),
                        None => err_msg("升级批次不存在"),
                    },
                    Some(other) => {
                        err_msg(format!("批次状态已变为 {other}，取消未生效"))
                    }
                    None => err_msg("升级批次不存在"),
                };
            }
        }
        Some("paused_panel_failed") => {
            // Transition first; only cancel waiting items when
            // this call actually won the flip (a concurrent
            // continue must not lose its waiting items).
            if !transition_batch_status(
                &state,
                batch_id,
                &["paused_panel_failed"],
                "cancelled",
                true,
            ) {
                return match batch_status(&state, batch_id).as_deref() {
                    Some(other) => {
                        err_msg(format!("批次状态已变为 {other}，取消未生效"))
                    }
                    None => err_msg("升级批次不存在"),
                };
            }
            cancel_waiting_items(&state, batch_id, "管理员在面板机失败暂停时中止批次，未开始");
            audit_node_action(
                &state,
                &auth,
                "node.upgrade_batch_cancelled",
                format!("batch_id={batch_id} from=paused_panel_failed"),
            );
        }
        Some("cancelling") => {}
        Some(other) => return err_msg(format!("批次已处于终态（{other}），不能取消")),
        None => return err_msg("升级批次不存在"),
    }
    broadcast_batch(&state, batch_id).await;
    match load_batch_detail(&state, batch_id) {
        Some(detail) => ok(detail),
        None => err_msg("升级批次不存在"),
    }
}

/// POST /api/v1/node/upgrade-batch/continue {id} — resume a batch
/// paused on panel-agent failure, upgrading the remaining nodes.
pub async fn upgrade_batch_continue(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let batch_id = i64_field(&req, &["id"], 0);
    if batch_id <= 0 {
        return err_msg("批次ID不能为空");
    }
    mark_interrupted_batches(&state, runner_batch_id(&state).await);
    match batch_status(&state, batch_id).as_deref() {
        Some("paused_panel_failed") => {
            if runner_batch_id(&state).await != Some(batch_id) {
                return err_msg("批次执行器不在运行（面板可能已重启），不能继续");
            }
            if !transition_batch_status(
                &state,
                batch_id,
                &["paused_panel_failed"],
                "running",
                false,
            ) {
                return match batch_status(&state, batch_id).as_deref() {
                    Some(other) => {
                        err_msg(format!("批次状态已变为 {other}，继续未生效"))
                    }
                    None => err_msg("升级批次不存在"),
                };
            }
            audit_node_action(
                &state,
                &auth,
                "node.upgrade_batch_continued",
                format!("batch_id={batch_id}"),
            );
        }
        Some(other) => {
            return err_msg(format!(
                "批次当前状态为 {other}，只有面板机失败暂停时可继续"
            ))
        }
        None => return err_msg("升级批次不存在"),
    }
    broadcast_batch(&state, batch_id).await;
    match load_batch_detail(&state, batch_id) {
        Some(detail) => ok(detail),
        None => err_msg("升级批次不存在"),
    }
}

/// POST /api/v1/node/upgrade-batch/retry-failed {id} — re-run only
/// the failed items of a terminal batch, in the original order
/// (panel first, with the same pause gate).
pub async fn upgrade_batch_retry_failed(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Err(resp) = require_admin(&auth) {
        return resp;
    }
    let batch_id = i64_field(&req, &["id"], 0);
    if batch_id <= 0 {
        return err_msg("批次ID不能为空");
    }
    mark_interrupted_batches(&state, None);
    let status = batch_status(&state, batch_id);
    match status.as_deref() {
        Some("completed_with_failures" | "cancelled" | "interrupted") => {}
        Some("completed") => return err_msg("批次已全部成功，没有失败项可重试"),
        Some(other) if ACTIVE_STATUSES.contains(&other) => {
            return err_msg("批次仍在运行，不能重试失败项")
        }
        Some(other) => return err_msg(format!("批次状态 {other} 不能重试失败项")),
        None => return err_msg("升级批次不存在"),
    }
    if failed_count(&state, batch_id) == 0 {
        return err_msg("没有失败项可重试");
    }
    // A failed node may meanwhile have been upgraded past the
    // target by hand; retrying would be a downgrade.
    let target_version: String = state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT target_version FROM agent_upgrade_batch WHERE id = ?1",
                params![batch_id],
                |r| r.get::<_, String>(0),
            )
            .ok()
        })
        .unwrap_or_default();
    let downgrade: Vec<String> = {
        let nodes = match load_plan_nodes(&state).await {
            Ok(nodes) => nodes,
            Err(e) => return err_msg(e),
        };
        let failed_ids: std::collections::HashSet<i64> = state
            .db
            .get()
            .ok()
            .and_then(|conn| {
                conn.prepare(
                    "SELECT node_id FROM agent_upgrade_batch_item
                     WHERE batch_id = ?1 AND status = 'failed'",
                )
                .and_then(|mut stmt| {
                    stmt.query_map(params![batch_id], |r| r.get::<_, i64>(0))
                        .map(|rows| rows.flatten().collect())
                })
                .ok()
            })
            .unwrap_or_default();
        nodes
            .iter()
            .filter(|n| failed_ids.contains(&n.id) && !n.external)
            .filter_map(|n| {
                normalized_version(n.version.as_deref())
                    .filter(|cur| is_version_downgrade(&target_version, cur))
                    .map(|cur| format!("「{}」v{cur}", n.name))
            })
            .collect()
    };
    if !downgrade.is_empty() {
        return err_msg(format!(
            "失败项中 {} 的当前版本已高于目标版本 v{target_version}，重试即降级，整批拒绝",
            downgrade.join("、")
        ));
    }
    let mut runner_guard = match claim_batch_runner(&state).await {
        Ok(guard) => guard,
        Err(e) => return err_msg(e),
    };
    // Conditional terminal -> running flip before touching items:
    // a concurrent retry/cancel that already moved the batch
    // makes this call back out without resetting anything (the
    // guard drop releases the slot).
    if !transition_batch_status(
        &state,
        batch_id,
        &["completed_with_failures", "cancelled", "interrupted"],
        "running",
        false,
    ) {
        return match batch_status(&state, batch_id).as_deref() {
            Some(other) => err_msg(format!("批次状态已变为 {other}，重试未生效")),
            None => err_msg("升级批次不存在"),
        };
    }
    if let Ok(conn) = state.db.get() {
        let _ = conn.execute(
            "UPDATE agent_upgrade_batch_item
             SET status = 'waiting', reason = '', message = '',
                 started_time = NULL, finished_time = NULL
             WHERE batch_id = ?1 AND status = 'failed'",
            params![batch_id],
        );
    }
    runner_guard.set_batch_id(batch_id).await;
    audit_node_action(
        &state,
        &auth,
        "node.upgrade_batch_retry_failed",
        format!("batch_id={batch_id} target_version={target_version}"),
    );
    let runner_state = state.clone();
    let runner_auth = auth.clone();
    tokio::spawn(async move {
        run_batch(runner_state, runner_auth, batch_id, runner_guard).await;
    });
    match load_batch_detail(&state, batch_id) {
        Some(detail) => ok(detail),
        None => err_msg("升级批次不存在"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan_node(
        id: i64,
        name: &str,
        version: Option<&str>,
        external: bool,
        online: bool,
        source_ip: Option<&str>,
        addresses: &[&str],
    ) -> PlanNode {
        PlanNode {
            id,
            name: name.to_string(),
            version: version.map(str::to_string),
            external,
            online,
            source_ip: source_ip.map(str::to_string),
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
        }
    }

    #[test]
    fn plan_panel_first_exclusions_and_order() {
        let nodes = vec![
            plan_node(1, "overseas", Some("4.3.28"), false, true, Some("203.0.113.9"), &["203.0.113.9"]),
            plan_node(2, "panel-host", Some("4.3.28"), false, true, Some("127.0.0.1"), &["127.0.0.1"]),
            plan_node(3, "fixed-entry", None, true, false, None, &["192.0.2.1"]),
            plan_node(4, "offline", Some("4.3.28"), false, false, None, &["192.0.2.2"]),
            plan_node(5, "latest", Some("v4.3.29"), false, true, Some("203.0.113.10"), &["203.0.113.10"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, Some(2));
        assert!(plan.panel_identification.contains("节点地址回环"));
        assert!(!plan.version_mismatch);
        assert!(plan.can_start());
        let order: Vec<i64> = plan.items.iter().map(|i| i.node_id).collect();
        assert_eq!(order, vec![2, 1, 4, 5, 3]);
        assert!(plan.items[0].is_panel);
        let by_id = |id: i64| plan.items.iter().find(|i| i.node_id == id).unwrap();
        assert_eq!(by_id(3).status, "skipped");
        assert!(!by_id(3).counted, "external must not count");
        assert!(by_id(3).reason.contains("无 agent"));
        assert!(by_id(4).reason.contains("离线") && by_id(4).counted);
        assert!(by_id(5).reason.contains("已是目标版本"));
        let counts = plan_counts(&plan.items);
        assert_eq!(counts["total"], 4);
        assert_eq!(counts["excluded"], 1);
        assert_eq!(counts["waiting"], 2);
    }

    #[test]
    fn plan_ambiguous_loopback_never_guesses_panel() {
        // cloudflared without trusted-proxy config: every agent
        // appears to come from loopback. Source loopback alone
        // never identifies the panel machine.
        let nodes = vec![
            plan_node(1, "a", Some("4.3.28"), false, true, Some("127.0.0.1"), &["203.0.113.1"]),
            plan_node(2, "b", Some("4.3.28"), false, true, Some("::1"), &["203.0.113.2"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, None);
        assert!(plan.panel_identification.contains("未识别到面板机"));
        assert!(plan.panel_identification.contains("仅连接来源回环"));
        assert!(plan.panel_identification.contains("失败不会暂停"));
        assert!(plan.items.iter().all(|i| !i.is_panel));
        assert!(plan.can_start(), "ambiguity must not block the batch");

        // A UNIQUE source-loopback-only agent is still not the
        // panel machine (the old single-signal misidentification).
        let nodes = vec![
            plan_node(1, "only", Some("4.3.28"), false, true, Some("127.0.0.1"), &["203.0.113.1"]),
            plan_node(2, "overseas", Some("4.3.28"), false, true, Some("203.0.113.9"), &["203.0.113.9"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, None);
        assert!(plan.panel_identification.contains("未识别到面板机"));
        assert!(plan.items.iter().all(|i| !i.is_panel));

        // Two loopback-address candidates: still never guessed.
        let nodes = vec![
            plan_node(1, "a", Some("4.3.28"), false, true, Some("127.0.0.1"), &["127.0.0.1"]),
            plan_node(2, "b", Some("4.3.28"), false, false, None, &["::1"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, None);
        assert!(plan.panel_identification.contains("多个面板机候选"));
        assert!(plan.panel_identification.contains("不猜测"));
    }

    #[test]
    fn plan_no_panel_agent_and_address_loopback() {
        let nodes = vec![plan_node(
            1,
            "only",
            Some("4.3.28"),
            false,
            true,
            Some("203.0.113.9"),
            &["203.0.113.9"],
        )];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, None);
        assert!(plan.panel_identification.contains("未识别到面板机"));

        // Offline panel agent identified by loopback address: it is
        // skipped (offline) and the rest still proceed.
        let nodes = vec![
            plan_node(1, "panel-host", Some("4.3.28"), false, false, None, &["127.0.0.1"]),
            plan_node(2, "overseas", Some("4.3.28"), false, true, Some("203.0.113.9"), &["203.0.113.9"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, Some(1));
        assert!(plan.panel_identification.contains("节点地址回环"));
        // Wording must not promise panel-first/pause for an
        // offline candidate that will be skipped.
        assert!(plan.panel_identification.contains("当前离线"), "{}", plan.panel_identification);
        assert!(!plan.panel_identification.contains("先升它"), "{}", plan.panel_identification);
        assert_eq!(plan.items[0].node_id, 1);
        assert_eq!(plan.items[0].status, "skipped");
        assert!(plan.can_start());

        // Already-at-target panel candidate: no upgrade, no
        // pause gate, wording says so.
        let nodes = vec![
            plan_node(1, "panel-host", Some("4.3.29"), false, true, Some("127.0.0.1"), &["127.0.0.1"]),
            plan_node(2, "overseas", Some("4.3.28"), false, true, Some("203.0.113.9"), &["203.0.113.9"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.29");
        assert_eq!(plan.panel_node_id, Some(1));
        assert!(plan.panel_identification.contains("已是目标版本"), "{}", plan.panel_identification);
        assert!(!plan.panel_identification.contains("先升它"), "{}", plan.panel_identification);
        assert!(plan.can_start());
    }

    #[test]
    fn plan_downgrade_refuses_whole_batch_and_mismatch_warns() {
        let nodes = vec![
            plan_node(1, "newer", Some("4.4.0"), false, true, Some("203.0.113.1"), &["203.0.113.1"]),
            plan_node(2, "older", Some("4.3.28"), false, true, Some("203.0.113.2"), &["203.0.113.2"]),
            // External nodes never block: they have no agent.
            plan_node(3, "ext", Some("9.9.9"), true, false, None, &["192.0.2.1"]),
        ];
        let plan = build_plan(&nodes, "4.3.29", "stable", "4.3.30");
        assert_eq!(plan.downgrade_nodes.len(), 1);
        assert_eq!(plan.downgrade_nodes[0].0, 1);
        assert!(!plan.can_start());
        assert!(plan.version_mismatch);
        assert!(plan.warning.contains("不一致"));
    }

    fn test_state() -> AppState {
        let (pool, jwt) = crate::db::init_memory_pool("test-jwt-secret").unwrap();
        let cfg = crate::config::PanelConfig {
            addr: "127.0.0.1:0".into(),
            db_path: std::path::PathBuf::from(":memory:"),
            jwt_secret: "test-jwt-secret".into(),
            frontend_dir: std::path::PathBuf::from("/nonexistent-frontend"),
            builtin_status_theme_dir: std::path::PathBuf::from("/nonexistent-theme"),
            status_themes_dir: std::path::PathBuf::from("/nonexistent-themes"),
            version: "4.3.29".into(),
            agent_bin_dir: std::path::PathBuf::from("/nonexistent-bin"),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        AppState::new(cfg, pool, jwt)
    }

    fn admin() -> AuthUser {
        AuthUser {
            user_id: 1,
            username: "admin".into(),
            role_id: 0,
        }
    }

    fn insert_node(state: &AppState, id: i64, name: &str, version: &str, server_ip: &str) {
        let conn = state.db.get().unwrap();
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, version, created_time, forward_mode)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'agent')",
            params![id, name, format!("secret-{id}"), server_ip, version],
        )
        .unwrap();
    }

    async fn wait_for_status(state: &AppState, batch_id: i64, want: &str) {
        for _ in 0..200 {
            if batch_status(state, batch_id).as_deref() == Some(want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "batch {batch_id} never reached {want}, now {:?}",
            batch_status(state, batch_id)
        );
    }

    async fn complete_upgrade_command(state: &AppState, node_id: i64) {
        for _ in 0..200 {
            let resp = flyx_common::protocol::CommandResponse {
                r#type: "AgentUpgrade".into(),
                success: true,
                message: "已安装，正在重启".into(),
                data: None,
                request_id: None,
            };
            if state.ws.complete_test_command(node_id, resp).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no pending upgrade command for node {node_id}");
    }

    fn item_status(state: &AppState, batch_id: i64, node_id: i64) -> String {
        load_batch_detail(state, batch_id).unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["nodeId"].as_i64() == Some(node_id))
            .unwrap()["status"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn claims_are_mutually_exclusive_both_directions() {
        let state = test_state();
        // Batch claim blocks single/rollback claim.
        let guard = claim_batch_runner(&state).await.unwrap();
        assert!(claim_upgrade_inflight(&state, &[1]).await.is_err());
        assert!(claim_batch_runner(&state).await.is_err());
        drop(guard);
        // Single claim blocks batch claim; overlapping single too.
        let guard1 = claim_upgrade_inflight(&state, &[1]).await.unwrap();
        assert!(claim_batch_runner(&state).await.is_err());
        assert!(claim_upgrade_inflight(&state, &[1]).await.is_err());
        let guard2 = claim_upgrade_inflight(&state, &[2]).await.unwrap();
        drop(guard1);
        drop(guard2);
        let guard = claim_batch_runner(&state).await.unwrap();
        drop(guard);
    }

    #[tokio::test]
    async fn dropped_claim_future_releases_mutex() {
        // Simulate a handler future being dropped mid-dispatch
        // (client disconnect) and a panicking runner: the RAII
        // guards must release inflight ids and the runner slot
        // instead of leaking them until panel restart.
        let state = test_state();
        let handler_state = state.clone();
        let handler = tokio::spawn(async move {
            let _guard = claim_upgrade_inflight(&handler_state, &[1, 2])
                .await
                .unwrap();
            // Dispatch in flight when the future is dropped.
            std::future::pending::<()>().await;
        });
        // Wait until the claim lands, then abort (drop) it.
        for _ in 0..200 {
            if !state.agent_upgrade_inflight.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(claim_batch_runner(&state).await.is_err());
        handler.abort();
        let _ = handler.await;
        // Inflight released by guard drop: batch claim succeeds.
        let guard = claim_batch_runner(&state).await.unwrap();
        drop(guard);
        assert!(state.agent_upgrade_inflight.lock().await.is_empty());

        // Panic while holding the runner guard also releases.
        let panic_state = state.clone();
        let runner = tokio::spawn(async move {
            let mut guard = claim_batch_runner(&panic_state).await.unwrap();
            guard.set_batch_id(42).await;
            panic!("simulated runner panic");
        });
        assert!(runner.await.is_err());
        assert_eq!(runner_batch_id(&state).await, None);
        let guard = claim_upgrade_inflight(&state, &[1]).await.unwrap();
        drop(guard);
    }

    #[tokio::test]
    async fn transitions_are_conditional_and_creating_batch_is_not_interrupted() {
        let state = test_state();
        let batch_id = {
            let conn = state.db.get().unwrap();
            conn.execute(
                "INSERT INTO agent_upgrade_batch
                    (target_version, channel, panel_version, status, created_time, updated_time)
                 VALUES ('4.3.29', 'stable', '4.3.29', 'running', 0, 0)",
                [],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        // While creating (slot -1), mark_interrupted must not
        // touch the just-inserted running batch.
        let guard = claim_batch_runner(&state).await.unwrap();
        assert!(mark_interrupted_batches(&state, None).is_empty());
        assert_eq!(batch_status(&state, batch_id).as_deref(), Some("running"));
        drop(guard);
        // Conditional transitions: wrong from-status loses.
        assert!(!transition_batch_status(
            &state,
            batch_id,
            &["paused_panel_failed"],
            "cancelled",
            true
        ));
        assert_eq!(batch_status(&state, batch_id).as_deref(), Some("running"));
        assert!(transition_batch_status(
            &state,
            batch_id,
            &["running"],
            "cancelling",
            false
        ));
        // Second flip from running (the racing loser) fails.
        assert!(!transition_batch_status(
            &state,
            batch_id,
            &["running"],
            "completed",
            true
        ));
        assert_eq!(batch_status(&state, batch_id).as_deref(), Some("cancelling"));
        // No runner now: interrupted marking wins the conditional
        // flip exactly once.
        assert_eq!(mark_interrupted_batches(&state, None), vec![batch_id]);
        assert_eq!(batch_status(&state, batch_id).as_deref(), Some("interrupted"));
        assert!(mark_interrupted_batches(&state, None).is_empty());
    }

    #[test]
    fn resolve_target_channel_version_consistency() {
        let state = test_state(); // panel 4.3.29 (stable)
        // Empty version = panel version; channel is the panel
        // version's, even when the UI toggled dev to browse rc.
        let (v, ch, _) = resolve_target(&state, &json!({"channel": "dev"})).unwrap();
        assert_eq!((v.as_str(), ch.as_str()), ("4.3.29", "stable"));
        // Explicit prerelease derives dev; explicit stable ok.
        let (v, ch, _) = resolve_target(&state, &json!({"version": "4.4.0-rc.1"})).unwrap();
        assert_eq!((v.as_str(), ch.as_str()), ("4.4.0-rc.1", "dev"));
        let (_, ch, _) =
            resolve_target(&state, &json!({"version": "4.3.30", "channel": "stable"})).unwrap();
        assert_eq!(ch, "stable");
        // Mismatched explicit pair and unknown channel refused.
        assert!(resolve_target(
            &state,
            &json!({"version": "4.4.0-rc.1", "channel": "stable"})
        )
        .is_err());
        assert!(resolve_target(
            &state,
            &json!({"version": "4.3.30", "channel": "dev"})
        )
        .is_err());
        assert!(resolve_target(&state, &json!({"channel": "nightly"})).is_err());
    }

    #[tokio::test]
    async fn batch_panel_failure_pauses_then_continue_retry_and_cancel() {
        let state = test_state();
        insert_node(&state, 1, "panel-host", "4.3.28", "127.0.0.1");
        insert_node(&state, 2, "overseas", "4.3.28", "203.0.113.9");
        let _rx1 = state
            .ws
            .insert_test_session_with_source(1, "secret-1", "127.0.0.1")
            .await;
        let _rx2 = state
            .ws
            .insert_test_session_with_source(2, "secret-2", "203.0.113.9")
            .await;

        // Non-admin refused.
        let resp = upgrade_batch_create(
            State(state.clone()),
            Extension(AuthUser {
                user_id: 2,
                username: "user".into(),
                role_id: 1,
            }),
            Json(json!({})),
        )
        .await;
        assert_eq!(resp.0.code, 403);

        // Default target = panel version 4.3.29.
        let resp = upgrade_batch_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({})),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        let batch_id = resp.0.data.as_ref().unwrap()["id"].as_i64().unwrap();
        assert_eq!(
            resp.0.data.as_ref().unwrap()["targetVersion"],
            "4.3.29"
        );
        assert_eq!(resp.0.data.as_ref().unwrap()["panelNodeId"], 1);

        // Concurrent batch + single upgrade refused while running.
        let resp = upgrade_batch_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("运行中"), "{}", resp.0.msg);
        let resp = super::super::node::node_upgrade(
            State(state.clone()),
            Extension(admin()),
            Json(json!({ "id": 2, "version": "4.3.29" })),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("互斥"), "{}", resp.0.msg);

        // Panel agent dispatched first; its session then dies
        // (evict = restart confirmation failure) -> batch pauses,
        // overseas untouched.
        complete_upgrade_command(&state, 1).await;
        state.ws.evict_node(1).await;
        wait_for_status(&state, batch_id, "paused_panel_failed").await;
        assert_eq!(item_status(&state, batch_id, 1), "failed");
        assert_eq!(item_status(&state, batch_id, 2), "waiting");

        // Continue with the rest; overseas also fails terminally.
        let resp = upgrade_batch_continue(
            State(state.clone()),
            Extension(admin()),
            Json(json!({ "id": batch_id })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        complete_upgrade_command(&state, 2).await;
        state.ws.evict_node(2).await;
        wait_for_status(&state, batch_id, "completed_with_failures").await;
        assert_eq!(item_status(&state, batch_id, 2), "failed");

        // Retry only failed: both back to waiting, panel first;
        // cancel while panel in flight -> panel reaches terminal,
        // overseas cancelled unstarted.
        let _rx1 = state
            .ws
            .insert_test_session_with_source(1, "secret-1", "127.0.0.1")
            .await;
        let _rx2 = state
            .ws
            .insert_test_session_with_source(2, "secret-2", "203.0.113.9")
            .await;
        let resp = upgrade_batch_retry_failed(
            State(state.clone()),
            Extension(admin()),
            Json(json!({ "id": batch_id })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        complete_upgrade_command(&state, 1).await;
        let resp = upgrade_batch_cancel(
            State(state.clone()),
            Extension(admin()),
            Json(json!({ "id": batch_id })),
        )
        .await;
        assert_eq!(resp.0.code, 0, "{}", resp.0.msg);
        state.ws.evict_node(1).await;
        wait_for_status(&state, batch_id, "cancelled").await;
        assert_eq!(item_status(&state, batch_id, 1), "failed");
        assert_eq!(item_status(&state, batch_id, 2), "cancelled");

        // Audit trail covers creation, items, pause, continue,
        // retry and cancellation.
        let conn = state.db.get().unwrap();
        let actions: Vec<String> = conn
            .prepare("SELECT action FROM audit_log WHERE action LIKE 'node.upgrade_batch%'")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .flatten()
            .collect();
        for want in [
            "node.upgrade_batch_created",
            "node.upgrade_batch_item",
            "node.upgrade_batch_paused",
            "node.upgrade_batch_continued",
            "node.upgrade_batch_retry_failed",
            "node.upgrade_batch_cancelled",
        ] {
            assert!(actions.iter().any(|a| a == want), "missing {want}: {actions:?}");
        }
    }

    #[tokio::test]
    async fn batch_downgrade_target_refused_and_interrupted_marked() {
        let state = test_state();
        insert_node(&state, 1, "newer", "4.4.0", "203.0.113.1");
        insert_node(&state, 2, "older", "4.3.28", "203.0.113.2");
        let _rx1 = state
            .ws
            .insert_test_session_with_source(1, "secret-1", "203.0.113.1")
            .await;
        let _rx2 = state
            .ws
            .insert_test_session_with_source(2, "secret-2", "203.0.113.2")
            .await;
        // Default target (panel 4.3.29) is a downgrade for node 1:
        // whole batch refused, nothing persisted as running.
        let resp = upgrade_batch_create(
            State(state.clone()),
            Extension(admin()),
            Json(json!({})),
        )
        .await;
        assert_ne!(resp.0.code, 0);
        assert!(resp.0.msg.contains("整批拒绝"), "{}", resp.0.msg);
        assert_eq!(latest_batch_id(&state), None);

        // A persisted active batch with no runner (panel restart)
        // is marked interrupted by the status endpoint.
        let conn = state.db.get().unwrap();
        conn.execute(
            "INSERT INTO agent_upgrade_batch
                (target_version, channel, panel_version, status, created_time, updated_time)
             VALUES ('4.3.29', 'stable', '4.3.29', 'running', 0, 0)",
            [],
        )
        .unwrap();
        let batch_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO agent_upgrade_batch_item
                (batch_id, node_id, node_name, status, seq, counted)
             VALUES (?1, 1, 'newer', 'restarting', 0, 1), (?1, 2, 'older', 'waiting', 1, 1)",
            params![batch_id],
        )
        .unwrap();
        drop(conn);
        let resp = upgrade_batch_status(
            State(state.clone()),
            Extension(admin()),
            Json(json!({ "id": batch_id })),
        )
        .await;
        assert_eq!(resp.0.code, 0);
        let batch = &resp.0.data.as_ref().unwrap()["batch"];
        assert_eq!(batch["status"], "interrupted");
        assert_eq!(item_status(&state, batch_id, 1), "failed");
        assert_eq!(item_status(&state, batch_id, 2), "cancelled");
    }
}
