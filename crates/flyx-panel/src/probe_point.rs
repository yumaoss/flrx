//! Probe points (测点) as first-class entities.
//!
//! Historically a latency test point was just a name: the global
//! pool lived as JSON in `vite_config.latency_targets`
//! (`{name, host, port, enabled, pinned}`), each node optionally
//! stored a subset / inline custom points in `node.latency_targets`,
//! history rows were keyed by `point_name`, and the topology view
//! guessed region / provider / country from the name. This module
//! entity-izes the point:
//!
//! * `probe_point` — one row per point, identity is `id`, `name` is
//!   display-only. `region` / `provider` / `country_code` are real
//!   fields (pre-filled by the old name heuristics at migration).
//!   `kind` is `reference` (固定入口, e.g. carrier points) or
//!   `health` (ordinary points such as Cloudflare/Google DNS).
//!   `node_id` optionally links the point to an installed agent
//!   server. `enabled` gates probing; `is_default` is the old pool
//!   `enabled` flag ("默认": nodes without their own selection probe
//!   the default set). The two are separate so a point that is not
//!   in the default set but is selected by some node keeps being
//!   probed for that node, exactly as before.
//! * `node_probe_custom` + `node_probe_point` — a node's own
//!   selection. Presence in `node_probe_custom` means "custom"
//!   (possibly empty = probe nothing); absence means "follow the
//!   default set".
//! * `node_latency_history.point_id` — new samples dual-write
//!   `point_id` + `point_name`; legacy rows are backfilled by name
//!   when the name maps to exactly one point, otherwise left NULL
//!   and read by name (ambiguous same-name points cannot be told
//!   apart retroactively).
//!
//! Migration runs at startup inside the schema transaction and is
//! idempotent: a `probe_point_migrated` marker in `vite_config`
//! records that the legacy JSON has been imported, so deleting all
//! points later never resurrects them from the stale legacy key.
//! The legacy keys themselves are left untouched (read-only compat
//! for one release / rollback); new code never writes them — the
//! config endpoints synthesize / convert `latency_targets` instead
//! (see routes::config).

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const MIGRATED_MARKER_KEY: &str = "probe_point_migrated";
/// Independent marker for the one-time legacy history backfill.
/// Separate from the pool-migration marker so a panel that already
/// migrated (marker present, this one absent because it predates
/// the split) never backfills again: a point created later with a
/// deleted point's name must not claim that point's old history.
pub const HISTORY_BACKFILLED_MARKER_KEY: &str = "probe_point_history_backfilled";
pub const LEGACY_POOL_KEY: &str = "latency_targets";
/// Hard cap on points saved through the API; the config UI caps at
/// 30, this only bounds a hand-crafted request / imported backup.
pub const MAX_PROBE_POINTS: usize = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct ProbePoint {
    pub id: i64,
    pub name: String,
    pub region: String,
    pub provider: String,
    pub country_code: String,
    pub host: String,
    pub port: i64,
    /// `reference` | `health`
    pub kind: String,
    pub node_id: Option<i64>,
    pub enabled: bool,
    pub is_default: bool,
    pub inx: i64,
    pub created_time: i64,
    pub updated_time: i64,
}

impl ProbePoint {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "region": self.region,
            "provider": self.provider,
            "countryCode": self.country_code,
            "host": self.host,
            "port": self.port,
            "kind": self.kind,
            "nodeId": self.node_id,
            "enabled": self.enabled,
            "isDefault": self.is_default,
            "inx": self.inx,
            "createdTime": self.created_time,
            "updatedTime": self.updated_time,
        })
    }

    /// Legacy pool shape for the synthesized `latency_targets`
    /// config value (old frontends / old-panel backup restore):
    /// `enabled` carries the old meaning (in the default set), the
    /// new fields ride along for a new panel importing it back.
    pub fn to_legacy_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "enabled": self.is_default,
            "probeEnabled": self.enabled,
            "region": self.region,
            "provider": self.provider,
            "countryCode": self.country_code,
            "kind": self.kind,
            "nodeId": self.node_id,
        })
    }
}

/// The unconfigured fallback pool (manual probe only; background
/// jobs never probe these). `id = 0` = not a stored entity, so
/// history rows for them keep `point_id NULL`.
pub fn default_health_points() -> Vec<ProbePoint> {
    let mk = |name: &str, host: &str, port: i64| ProbePoint {
        id: 0,
        name: name.to_string(),
        region: String::new(),
        provider: String::new(),
        country_code: String::new(),
        host: host.to_string(),
        port,
        kind: "health".to_string(),
        node_id: None,
        enabled: true,
        is_default: true,
        inx: 0,
        created_time: 0,
        updated_time: 0,
    };
    vec![
        mk("Cloudflare", "1.1.1.1", 443),
        mk("Google DNS", "8.8.8.8", 53),
    ]
}

/// Split a test-point name into (region, provider): a trailing
/// carrier name is the provider, the rest is the region
/// ("广东电信" -> ("广东", "电信")). Names without a carrier keep
/// the whole name as region, provider "". This is the heuristic
/// the topology view used to guess from the name; it now only
/// pre-fills the real fields at migration / legacy import.
pub fn split_reference_name(name: &str) -> (String, String) {
    for carrier in ["电信", "联通", "移动", "广电"] {
        if let Some(region) = name.strip_suffix(carrier) {
            if !region.is_empty() {
                return (region.to_string(), carrier.to_string());
            }
        }
    }
    (name.to_string(), String::new())
}

/// Flag code guess for a point name: CN when the name mentions a
/// domestic region/carrier, else "" (unknown). Migration pre-fill
/// only; the stored `country_code` is authoritative afterwards.
pub fn reference_country_code(name: &str) -> &'static str {
    const CN_KEYWORDS: &[&str] = &[
        "广东", "上海", "北京", "浙江", "江苏", "四川", "湖北", "湖南", "河南",
        "河北", "山东", "山西", "陕西", "安徽", "福建", "江西", "辽宁", "吉林",
        "黑龙江", "云南", "贵州", "广西", "海南", "内蒙古", "新疆", "西藏",
        "宁夏", "青海", "甘肃", "重庆", "天津", "广州", "深圳", "杭州", "南京",
        "成都", "武汉", "西安", "电信", "联通", "移动", "广电", "中国", "国内",
    ];
    if CN_KEYWORDS.iter().any(|k| name.contains(k)) {
        "CN"
    } else {
        ""
    }
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// Create the probe-point tables and the `point_id` history column
/// if missing. Idempotent; safe inside the startup migration
/// transaction. `node` / `vite_config` / `node_latency_history` are
/// created by the main DDL batch before this runs in production;
/// the `IF NOT EXISTS` stubs keep direct unit-test fixtures small
/// without changing the production shape.
pub fn ensure_probe_point_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS probe_point (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 80,
    kind TEXT NOT NULL DEFAULT 'reference' CHECK (kind IN ('reference', 'health')),
    node_id INTEGER REFERENCES node(id) ON DELETE SET NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 0,
    inx INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL DEFAULT 0,
    updated_time INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS node_probe_custom (
    node_id INTEGER PRIMARY KEY REFERENCES node(id) ON DELETE CASCADE,
    created_time INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS node_probe_point (
    node_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    point_id INTEGER NOT NULL REFERENCES probe_point(id) ON DELETE CASCADE,
    inx INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, point_id)
);
CREATE INDEX IF NOT EXISTS idx_probe_point_inx ON probe_point(inx, id);
CREATE INDEX IF NOT EXISTS idx_node_probe_point_point ON node_probe_point(point_id);
        "#,
    )?;
    // History identity column. ALTER ... ADD COLUMN with a
    // REFERENCES clause requires a NULL default, which is exactly
    // the legacy-row marker.
    let history_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'node_latency_history')",
        [],
        |r| r.get::<_, i64>(0),
    )? != 0;
    if history_exists {
        let cols: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(node_latency_history)")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        if !cols.iter().any(|c| c == "point_id") {
            conn.execute_batch(
                "ALTER TABLE node_latency_history
                     ADD COLUMN point_id INTEGER REFERENCES probe_point(id) ON DELETE SET NULL;
                 CREATE INDEX IF NOT EXISTS idx_node_latency_hist_point_ts
                     ON node_latency_history(point_id, checked_at);",
            )?;
        }
    }
    Ok(())
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![name],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .unwrap_or(false)
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> bool {
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    let found = rows.flatten().any(|c| c == column);
    found
}

/// Run `f` in a transaction when the connection is in autocommit
/// mode; when the caller already owns a transaction (startup
/// migration, backup import), run inline so atomicity stays with
/// the caller.
fn with_tx<T>(conn: &Connection, f: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
    if !conn.is_autocommit() {
        return f(conn);
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| e.to_string())?;
    match f(conn) {
        Ok(v) => match conn.execute_batch("COMMIT;") {
            Ok(()) => Ok(v),
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e.to_string())
            }
        },
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy migration
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq)]
pub struct MigrationReport {
    /// Points inserted by this run.
    pub points_created: usize,
    /// Nodes given a custom selection by this run.
    pub custom_nodes: usize,
    /// Legacy history rows backfilled with a point_id by this run.
    pub history_backfilled: usize,
    /// True when the marker already existed (nothing imported).
    pub already_migrated: bool,
}

struct LegacyEntry {
    name: String,
    host: String,
    port: i64,
    /// Pool `enabled` flag (= default-set membership); `None` when
    /// the entry carries no flag.
    pool_enabled: Option<bool>,
    /// Explicit probe switch from a synthesized legacy value.
    probe_enabled: Option<bool>,
    region: String,
    provider: String,
    country_code: String,
    kind: String,
    node_id: Option<i64>,
}

fn parse_legacy_entry(v: &Value) -> Option<LegacyEntry> {
    let obj = v.as_object()?;
    let name = obj.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let host = obj.get("host").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() || host.is_empty() {
        // Unusable stock entry (the old probe skipped empty hosts;
        // an empty name has no display identity). Not imported.
        return None;
    }
    let port = obj
        .get("port")
        .and_then(|x| x.as_i64())
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(80);
    let kind = match obj.get("kind").and_then(|x| x.as_str()) {
        Some("health") => "health".to_string(),
        _ => "reference".to_string(),
    };
    Some(LegacyEntry {
        name,
        host,
        port,
        pool_enabled: obj.get("enabled").and_then(|x| x.as_bool()),
        probe_enabled: obj.get("probeEnabled").and_then(|x| x.as_bool()),
        region: obj.get("region").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
        provider: obj.get("provider").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
        country_code: obj
            .get("countryCode")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase(),
        kind,
        node_id: obj.get("nodeId").and_then(|x| x.as_i64()).filter(|id| *id > 0),
    })
}

/// Accumulates deduplicated points keyed by (name, host, port) —
/// the legacy identity triple — merging flags across sources.
#[derive(Default)]
struct PointBuilder {
    points: Vec<ProbePoint>,
    by_triple: HashMap<(String, String, i64), usize>,
}

impl PointBuilder {
    /// Insert or merge one entry. `enabled` / `is_default` are the
    /// caller's source-specific verdicts (see migrate_legacy).
    fn upsert(&mut self, e: &LegacyEntry, enabled: bool, is_default: bool) -> usize {
        let key = (e.name.clone(), e.host.clone(), e.port);
        if let Some(&idx) = self.by_triple.get(&key) {
            let p = &mut self.points[idx];
            p.enabled |= enabled;
            p.is_default |= is_default;
            if p.region.is_empty() {
                p.region = e.region.clone();
            }
            if p.provider.is_empty() {
                p.provider = e.provider.clone();
            }
            if p.country_code.is_empty() {
                p.country_code = e.country_code.clone();
            }
            if p.node_id.is_none() {
                p.node_id = e.node_id;
            }
            return idx;
        }
        let (region, provider) = if e.region.is_empty() && e.provider.is_empty() {
            split_reference_name(&e.name)
        } else {
            (e.region.clone(), e.provider.clone())
        };
        let country_code = if e.country_code.is_empty() {
            reference_country_code(&e.name).to_string()
        } else {
            e.country_code.clone()
        };
        let idx = self.points.len();
        self.points.push(ProbePoint {
            id: 0,
            name: e.name.clone(),
            region,
            provider,
            country_code,
            host: e.host.clone(),
            port: e.port,
            kind: e.kind.clone(),
            node_id: e.node_id,
            enabled,
            is_default,
            inx: idx as i64,
            created_time: 0,
            updated_time: 0,
        });
        self.by_triple.insert(key, idx);
        idx
    }
}

fn marker_present_key(conn: &Connection, key: &str) -> bool {
    table_exists(conn, "vite_config")
        && conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM vite_config WHERE name = ?1)",
                params![key],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v != 0)
            .unwrap_or(false)
}

fn marker_present(conn: &Connection) -> bool {
    marker_present_key(conn, MIGRATED_MARKER_KEY)
}

fn set_marker_key(conn: &Connection, key: &str, now_ms: i64) -> Result<()> {
    if table_exists(conn, "vite_config") {
        conn.execute(
            "INSERT OR REPLACE INTO vite_config (name, value, time) VALUES (?1, '1', ?2)",
            params![key, now_ms],
        )?;
    }
    Ok(())
}

fn set_marker(conn: &Connection, now_ms: i64) -> Result<()> {
    set_marker_key(conn, MIGRATED_MARKER_KEY, now_ms)
}

/// Clear tunnel reference bindings that no longer point at a
/// reference-kind point (point deleted or re-kinded). The
/// `tunnel.reference_point_id` column only exists on the rc
/// topology line; on main this is a no-op. Runs inside the
/// caller's transaction at every point write, so the binding can
/// never outlive the point it names (and silently resurrect if
/// the point is later re-kinded back to reference).
fn clear_stale_tunnel_bindings(conn: &Connection) -> Result<(), String> {
    if table_exists(conn, "tunnel") && column_exists(conn, "tunnel", "reference_point_id") {
        conn.execute(
            "UPDATE tunnel SET reference_point_id = NULL
             WHERE reference_point_id IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM probe_point
                   WHERE probe_point.id = tunnel.reference_point_id
                     AND probe_point.kind = 'reference'
               )",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Backfill `point_id` on legacy history rows whose `point_name`
/// maps to exactly one stored point. Same-name multi-point rows
/// stay NULL (read by name); rows for deleted/unknown names stay
/// NULL. Idempotent.
pub fn backfill_history_point_ids(conn: &Connection) -> Result<usize> {
    if !table_exists(conn, "node_latency_history")
        || !column_exists(conn, "node_latency_history", "point_id")
    {
        return Ok(0);
    }
    let changed = conn.execute(
        "UPDATE node_latency_history
         SET point_id = (SELECT p.id FROM probe_point p WHERE p.name = node_latency_history.point_name)
         WHERE point_id IS NULL
           AND (SELECT COUNT(*) FROM probe_point p WHERE p.name = node_latency_history.point_name) = 1",
        [],
    )?;
    Ok(changed)
}

/// Import the legacy JSON pool + per-node selections into
/// `probe_point` exactly once (marker-guarded), then backfill
/// history identity. Runs inside the caller's transaction at
/// startup; the read-path fallback wraps it in its own.
///
/// Semantics preserved from the legacy resolver:
/// * pool `enabled` = default set; a node without a custom
///   selection probes the default set;
/// * a node with a `points` array (even empty) is custom; string
///   entries resolve by name against the pool (disabled pool
///   points included), or against the Cloudflare/Google default
///   pool when no global pool was configured; unknown names drop;
///   object entries are inline custom points;
/// * garbage per-node JSON = follow the default set;
/// * `pinned` is dropped (unused since 3.5.1).
pub fn migrate_legacy(conn: &Connection, now_ms: i64) -> Result<MigrationReport> {
    ensure_probe_point_schema(conn)?;
    let mut report = MigrationReport::default();
    if marker_present(conn) {
        // Pool migration already ran in a previous life; the
        // history backfill was part of that run (or of a build
        // predating the split marker). Never backfill again — a
        // same-name point created since must not claim old rows.
        report.already_migrated = true;
        set_marker_key(conn, HISTORY_BACKFILLED_MARKER_KEY, now_ms)?;
        return Ok(report);
    }
    let existing: i64 = conn.query_row("SELECT COUNT(*) FROM probe_point", [], |r| r.get(0))?;
    if existing > 0 {
        // Points already exist without a marker (partial restore):
        // never re-import over them, just adopt. No history
        // backfill either: these points were not created by the
        // legacy migration, so name-matching old rows onto them
        // could hand one point another point's history.
        set_marker(conn, now_ms)?;
        set_marker_key(conn, HISTORY_BACKFILLED_MARKER_KEY, now_ms)?;
        report.already_migrated = true;
        return Ok(report);
    }

    // Global pool.
    let pool_raw: Option<String> = if table_exists(conn, "vite_config") {
        conn.query_row(
            "SELECT value FROM vite_config WHERE name = ?1",
            params![LEGACY_POOL_KEY],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let pool_entries: Vec<LegacyEntry> = pool_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok())
        .map(|arr| arr.iter().filter_map(parse_legacy_entry).collect())
        .unwrap_or_default();
    let has_pool = !pool_entries.is_empty();

    let mut builder = PointBuilder::default();
    // name -> builder indexes, for per-node name resolution. The
    // legacy resolver picked the first pool entry with the name.
    let mut pool_by_name: HashMap<String, usize> = HashMap::new();
    for e in &pool_entries {
        let is_default = e.pool_enabled.unwrap_or(true);
        // A pool point nobody selected and not in the default set
        // was never probed: enabled = is_default until a node
        // selection (below) turns it on.
        let enabled = e.probe_enabled.unwrap_or(is_default);
        let idx = builder.upsert(e, enabled, is_default);
        pool_by_name.entry(e.name.clone()).or_insert(idx);
    }

    // Per-node selections.
    let node_rows: Vec<(i64, String)> =
        if table_exists(conn, "node") && column_exists(conn, "node", "latency_targets") {
            let mut stmt = conn.prepare(
                "SELECT id, COALESCE(latency_targets, '') FROM node ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
    let defaults = default_health_points();
    let mut selections: Vec<(i64, Vec<usize>)> = Vec::new();
    for (node_id, raw) in &node_rows {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(raw) else {
            continue; // garbage = follow defaults, as before
        };
        let Some(arr) = v.get("points").and_then(|x| x.as_array()) else {
            continue;
        };
        let mut chosen: Vec<usize> = Vec::new();
        for entry in arr {
            let idx = if entry.is_object() {
                // Inline custom point: always probed for this node
                // (legacy resolver ignored its `enabled` flag).
                parse_legacy_entry(entry).map(|e| builder.upsert(&e, true, false))
            } else if let Some(name) = entry.as_str() {
                if let Some(&idx) = pool_by_name.get(name) {
                    builder.points[idx].enabled = true;
                    Some(idx)
                } else if !has_pool {
                    // No global pool: names resolved against the
                    // Cloudflare/Google default pool.
                    defaults.iter().find(|d| d.name == name).map(|d| {
                        let e = LegacyEntry {
                            name: d.name.clone(),
                            host: d.host.clone(),
                            port: d.port,
                            pool_enabled: None,
                            probe_enabled: None,
                            region: String::new(),
                            provider: String::new(),
                            country_code: String::new(),
                            kind: "health".to_string(),
                            node_id: None,
                        };
                        builder.upsert(&e, true, false)
                    })
                } else {
                    None // unknown name dropped, as before
                }
            } else {
                None
            };
            if let Some(idx) = idx {
                if !chosen.contains(&idx) {
                    chosen.push(idx);
                }
            }
        }
        selections.push((*node_id, chosen));
    }

    // Insert points (node_id links only when the node still exists;
    // a dangling legacy link must not fail the whole migration).
    let mut ids: Vec<i64> = Vec::with_capacity(builder.points.len());
    for p in &builder.points {
        let node_id = match p.node_id {
            Some(nid)
                if table_exists(conn, "node")
                    && conn
                        .query_row("SELECT EXISTS(SELECT 1 FROM node WHERE id = ?1)", params![nid], |r| {
                            r.get::<_, i64>(0)
                        })
                        .map(|v| v != 0)
                        .unwrap_or(false) =>
            {
                Some(nid)
            }
            _ => None,
        };
        conn.execute(
            "INSERT INTO probe_point
                 (name, region, provider, country_code, host, port, kind, node_id,
                  enabled, is_default, inx, created_time, updated_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
            params![
                p.name,
                p.region,
                p.provider,
                p.country_code,
                p.host,
                p.port,
                p.kind,
                node_id,
                p.enabled as i64,
                p.is_default as i64,
                p.inx,
                now_ms
            ],
        )?;
        ids.push(conn.last_insert_rowid());
    }
    report.points_created = ids.len();
    for (node_id, chosen) in &selections {
        conn.execute(
            "INSERT OR REPLACE INTO node_probe_custom (node_id, created_time) VALUES (?1, ?2)",
            params![node_id, now_ms],
        )?;
        for (inx, &idx) in chosen.iter().enumerate() {
            conn.execute(
                "INSERT OR IGNORE INTO node_probe_point (node_id, point_id, inx) VALUES (?1, ?2, ?3)",
                params![node_id, ids[idx], inx as i64],
            )?;
        }
        report.custom_nodes += 1;
    }
    set_marker(conn, now_ms)?;
    // The one and only history backfill: this genuine first
    // migration, guarded by its own marker.
    if !marker_present_key(conn, HISTORY_BACKFILLED_MARKER_KEY) {
        report.history_backfilled = backfill_history_point_ids(conn)?;
        set_marker_key(conn, HISTORY_BACKFILLED_MARKER_KEY, now_ms)?;
    }
    Ok(report)
}

/// Read-path fallback: if the table is empty, no marker exists and
/// a legacy pool key is present (e.g. a database file swapped in
/// under a running panel), import it now. Best-effort — a failure
/// is logged and reads proceed with whatever is stored.
pub fn ensure_migrated(conn: &Connection) {
    if marker_present(conn) {
        return;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    let res = with_tx(conn, |c| migrate_legacy(c, now_ms).map_err(|e| e.to_string()));
    if let Err(e) = res {
        tracing::warn!(error = %e, "probe_point legacy migration fallback failed");
    }
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

fn point_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProbePoint> {
    Ok(ProbePoint {
        id: r.get(0)?,
        name: r.get(1)?,
        region: r.get(2)?,
        provider: r.get(3)?,
        country_code: r.get(4)?,
        host: r.get(5)?,
        port: r.get(6)?,
        kind: r.get(7)?,
        node_id: r.get(8)?,
        enabled: r.get::<_, i64>(9)? != 0,
        is_default: r.get::<_, i64>(10)? != 0,
        inx: r.get(11)?,
        created_time: r.get(12)?,
        updated_time: r.get(13)?,
    })
}

const POINT_COLUMNS: &str =
    "id, name, region, provider, country_code, host, port, kind, node_id, \
     enabled, is_default, inx, created_time, updated_time";

pub fn list_points(conn: &Connection) -> Vec<ProbePoint> {
    ensure_migrated(conn);
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT {POINT_COLUMNS} FROM probe_point ORDER BY inx ASC, id ASC"
    )) else {
        return Vec::new();
    };
    stmt.query_map([], point_from_row)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

pub fn point_by_id(conn: &Connection, id: i64) -> Option<ProbePoint> {
    conn.query_row(
        &format!("SELECT {POINT_COLUMNS} FROM probe_point WHERE id = ?1"),
        params![id],
        point_from_row,
    )
    .optional()
    .ok()
    .flatten()
}

/// A node's custom selection (all selected ids, disabled included,
/// in selection order); `None` = follows the default set.
pub fn node_selection(conn: &Connection, node_id: i64) -> Option<Vec<i64>> {
    let custom: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM node_probe_custom WHERE node_id = ?1)",
            params![node_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .unwrap_or(false);
    if !custom {
        return None;
    }
    let ids = conn
        .prepare(
            "SELECT point_id FROM node_probe_point WHERE node_id = ?1 ORDER BY inx ASC, point_id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![node_id], |r| r.get::<_, i64>(0))
                .ok()
                .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();
    Some(ids)
}

/// Custom selections for every node that has one (node list page).
pub fn selections_by_node(conn: &Connection) -> HashMap<i64, Vec<i64>> {
    let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT node_id FROM node_probe_custom") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0)) {
            for nid in rows.flatten() {
                map.entry(nid).or_default();
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT node_id, point_id FROM node_probe_point ORDER BY node_id ASC, inx ASC, point_id ASC",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))) {
            for (nid, pid) in rows.flatten() {
                map.entry(nid).or_default().push(pid);
            }
        }
    }
    map
}

/// Points a node actually probes: its custom selection when it has
/// one, else the enabled default set. Only `enabled` points are
/// ever returned. `None` when nothing is configured at all (no
/// stored points and no custom selection) so background probing
/// and alerting stay silent instead of surfacing the
/// Cloudflare/Google fallback as admin-chosen points.
pub fn configured_points(conn: &Connection, node_id: i64) -> Option<Vec<ProbePoint>> {
    ensure_migrated(conn);
    if let Some(ids) = node_selection(conn, node_id) {
        let by_id: HashMap<i64, ProbePoint> =
            list_points(conn).into_iter().map(|p| (p.id, p)).collect();
        return Some(
            ids.iter()
                .filter_map(|id| by_id.get(id))
                .filter(|p| p.enabled)
                .cloned()
                .collect(),
        );
    }
    let all = list_points(conn);
    if all.is_empty() {
        return None;
    }
    Some(
        all.into_iter()
            .filter(|p| p.enabled && p.is_default)
            .collect(),
    )
}

/// Batch form: one point list + one selection pass resolves every
/// node. Nodes with nothing configured are absent from the map.
pub fn configured_points_batch(
    conn: &Connection,
    node_ids: &[i64],
) -> HashMap<i64, Vec<ProbePoint>> {
    ensure_migrated(conn);
    let all = list_points(conn);
    let by_id: HashMap<i64, &ProbePoint> = all.iter().map(|p| (p.id, p)).collect();
    let selections = selections_by_node(conn);
    let defaults: Vec<ProbePoint> = all
        .iter()
        .filter(|p| p.enabled && p.is_default)
        .cloned()
        .collect();
    let mut out = HashMap::new();
    for &node_id in node_ids {
        if let Some(ids) = selections.get(&node_id) {
            out.insert(
                node_id,
                ids.iter()
                    .filter_map(|id| by_id.get(id))
                    .filter(|p| p.enabled)
                    .map(|p| (*p).clone())
                    .collect(),
            );
        } else if !all.is_empty() {
            out.insert(node_id, defaults.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Validation (SSRF) + writes
// ---------------------------------------------------------------------------

/// Save-time host validation, following the netsec policy the agent
/// applies at probe time: always-forbidden addresses (metadata,
/// loopback, link-local, CGNAT, reserved, translation forms) can
/// never be probed, so they are rejected here with a clear error
/// instead of failing every round silently. RFC1918/ULA private
/// hosts stay saveable — probing them still requires the panel
/// intent plus the node's local `allow_private_targets` policy.
/// Domain names are syntax-checked only; resolution-time checks
/// stay with the agent (it resolves and re-checks every answer).
pub fn validate_probe_host(host: &str) -> Result<String, String> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').trim();
    if h.is_empty() {
        return Err("测试点地址不能为空".to_string());
    }
    if h.len() > 253 {
        return Err("测试点地址过长".to_string());
    }
    let lower = h.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err("测试点地址不允许指向本机（localhost）".to_string());
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        if flyx_common::netsec::is_always_forbidden_ip(ip) {
            return Err(format!(
                "测试点地址 {h} 属于禁止探测的地址段（元数据/回环/链路本地/保留地址）"
            ));
        }
        return Ok(h.to_string());
    }
    // Numeric/hex IP spellings that are not a valid literal
    // (2130706433, 0x7f.0.0.1, 0177.0.0.1, 10.0.0.1.999) must not
    // slip through as "hostnames" for a resolver that interprets
    // inet_aton forms.
    let numeric_form = h.split('.').all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || (label.len() > 2
                    && label[..2].eq_ignore_ascii_case("0x")
                    && label[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if numeric_form {
        return Err(format!("测试点地址格式非法: {h}"));
    }
    if h.starts_with('-') || h.starts_with('.') || h.ends_with('.') || h.contains("..") {
        return Err(format!("测试点地址格式非法: {h}"));
    }
    if !h.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return Err(format!("测试点地址格式非法: {h}"));
    }
    Ok(h.to_string())
}

fn clean_text(raw: &str, label: &str, max_chars: usize) -> Result<String, String> {
    let v = raw.trim().to_string();
    if v.chars().count() > max_chars {
        return Err(format!("{label}过长（上限 {max_chars} 字）"));
    }
    if v.chars().any(|c| c.is_control()) {
        return Err(format!("{label}包含非法字符"));
    }
    Ok(v)
}

/// One point as submitted by the config UI / API. `id = 0` creates.
#[derive(Debug, Clone)]
pub struct ProbePointInput {
    pub id: i64,
    pub name: String,
    pub region: String,
    pub provider: String,
    pub country_code: String,
    pub host: String,
    pub port: i64,
    pub kind: String,
    pub node_id: Option<i64>,
    pub enabled: bool,
    pub is_default: bool,
}

impl ProbePointInput {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let obj = v.as_object().ok_or("测试点格式非法")?;
        let s = |k: &str| obj.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        Ok(ProbePointInput {
            id: obj.get("id").and_then(|x| x.as_i64()).unwrap_or(0),
            name: s("name"),
            region: s("region"),
            provider: s("provider"),
            country_code: s("countryCode"),
            host: s("host"),
            port: obj.get("port").and_then(|x| x.as_i64()).unwrap_or(0),
            kind: {
                let k = s("kind");
                if k.is_empty() { "reference".to_string() } else { k }
            },
            node_id: obj.get("nodeId").and_then(|x| x.as_i64()).filter(|id| *id > 0),
            enabled: obj.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true),
            is_default: obj
                .get("isDefault")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        })
    }

    /// Validate + normalize in place. `existing_host` is the stored
    /// host for an update: a legacy point whose host predates the
    /// SSRF save check keeps saving (unrelated edits must not be
    /// blocked by a stock value), but changing the host to a
    /// forbidden address is rejected.
    fn validate(&mut self, conn: &Connection, existing_host: Option<&str>) -> Result<(), String> {
        self.name = clean_text(&self.name, "测试点名称", 64)?;
        if self.name.is_empty() {
            return Err("测试点名称不能为空".to_string());
        }
        self.region = clean_text(&self.region, "地区", 64)?;
        self.provider = clean_text(&self.provider, "运营商", 64)?;
        let cc = self.country_code.trim().to_ascii_uppercase();
        if !cc.is_empty() && !(cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic())) {
            return Err(format!("国旗代码须为两位字母（如 CN），收到: {}", self.country_code));
        }
        self.country_code = cc;
        if !(1..=65535).contains(&self.port) {
            return Err(format!("测试点「{}」端口非法: {}", self.name, self.port));
        }
        if self.kind != "reference" && self.kind != "health" {
            return Err(format!("测试点「{}」类型非法: {}", self.name, self.kind));
        }
        let host = self.host.trim().trim_start_matches('[').trim_end_matches(']').trim().to_string();
        if existing_host == Some(host.as_str()) {
            self.host = host;
        } else {
            self.host = validate_probe_host(&host)
                .map_err(|e| format!("测试点「{}」: {e}", self.name))?;
        }
        if let Some(nid) = self.node_id {
            let exists = table_exists(conn, "node")
                && conn
                    .query_row("SELECT EXISTS(SELECT 1 FROM node WHERE id = ?1)", params![nid], |r| {
                        r.get::<_, i64>(0)
                    })
                    .map(|v| v != 0)
                    .unwrap_or(false);
            if !exists {
                return Err(format!("测试点「{}」关联的服务器不存在（id={nid}）", self.name));
            }
        }
        Ok(())
    }
}

/// Replace the whole point list (config-page save model): ids are
/// preserved for kept points, missing ids are deleted (selections
/// cascade, history `point_id` nulls out), `id = 0` rows insert.
/// Order in the list becomes `inx`.
pub fn save_points(
    conn: &Connection,
    inputs: Vec<ProbePointInput>,
    now_ms: i64,
) -> Result<Vec<ProbePoint>, String> {
    ensure_migrated(conn);
    if inputs.len() > MAX_PROBE_POINTS {
        return Err(format!("测试点过多（上限 {MAX_PROBE_POINTS} 个）"));
    }
    with_tx(conn, |conn| {
        let existing: HashMap<i64, ProbePoint> =
            list_points(conn).into_iter().map(|p| (p.id, p)).collect();
        let mut inputs = inputs;
        let mut seen_ids = HashSet::new();
        let mut seen_triples = HashSet::new();
        for input in &mut inputs {
            if input.id > 0 {
                if !seen_ids.insert(input.id) {
                    return Err(format!("测试点 id 重复: {}", input.id));
                }
                if !existing.contains_key(&input.id) {
                    return Err(format!("测试点不存在（id={}），请刷新后重试", input.id));
                }
            }
            let existing_host = existing.get(&input.id).map(|p| p.host.as_str());
            input.validate(conn, existing_host)?;
            let triple = (input.name.clone(), input.host.clone(), input.port);
            if !seen_triples.insert(triple) {
                return Err(format!(
                    "测试点重复: {} {}:{}",
                    input.name, input.host, input.port
                ));
            }
        }
        let keep: HashSet<i64> = inputs.iter().map(|i| i.id).filter(|id| *id > 0).collect();
        for id in existing.keys() {
            if !keep.contains(id) {
                conn.execute("DELETE FROM probe_point WHERE id = ?1", params![id])
                    .map_err(|e| e.to_string())?;
            }
        }
        for (inx, input) in inputs.iter().enumerate() {
            if input.id > 0 {
                conn.execute(
                    "UPDATE probe_point SET name = ?1, region = ?2, provider = ?3,
                         country_code = ?4, host = ?5, port = ?6, kind = ?7, node_id = ?8,
                         enabled = ?9, is_default = ?10, inx = ?11, updated_time = ?12
                     WHERE id = ?13",
                    params![
                        input.name, input.region, input.provider, input.country_code,
                        input.host, input.port, input.kind, input.node_id,
                        input.enabled as i64, input.is_default as i64, inx as i64,
                        now_ms, input.id
                    ],
                )
                .map_err(|e| e.to_string())?;
            } else {
                conn.execute(
                    "INSERT INTO probe_point
                         (name, region, provider, country_code, host, port, kind, node_id,
                          enabled, is_default, inx, created_time, updated_time)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                    params![
                        input.name, input.region, input.provider, input.country_code,
                        input.host, input.port, input.kind, input.node_id,
                        input.enabled as i64, input.is_default as i64, inx as i64, now_ms
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        clear_stale_tunnel_bindings(conn)?;
        set_marker(conn, now_ms).map_err(|e| e.to_string())?;
        Ok(list_points(conn))
    })
}

/// Set (`Some(ids)`) or clear (`None` = follow defaults) a node's
/// custom selection. Unknown point ids are an error, never
/// silently dropped.
pub fn set_node_selection(
    conn: &Connection,
    node_id: i64,
    selection: Option<&[i64]>,
    now_ms: i64,
) -> Result<(), String> {
    ensure_migrated(conn);
    with_tx(conn, |conn| {
        match selection {
            None => {
                conn.execute("DELETE FROM node_probe_point WHERE node_id = ?1", params![node_id])
                    .map_err(|e| e.to_string())?;
                conn.execute("DELETE FROM node_probe_custom WHERE node_id = ?1", params![node_id])
                    .map_err(|e| e.to_string())?;
            }
            Some(ids) => {
                let mut deduped: Vec<i64> = Vec::new();
                for &id in ids {
                    if id <= 0 || point_by_id(conn, id).is_none() {
                        return Err(format!("测试点不存在（id={id}）"));
                    }
                    if !deduped.contains(&id) {
                        deduped.push(id);
                    }
                }
                conn.execute(
                    "INSERT OR REPLACE INTO node_probe_custom (node_id, created_time) VALUES (?1, ?2)",
                    params![node_id, now_ms],
                )
                .map_err(|e| e.to_string())?;
                conn.execute("DELETE FROM node_probe_point WHERE node_id = ?1", params![node_id])
                    .map_err(|e| e.to_string())?;
                for (inx, id) in deduped.iter().enumerate() {
                    conn.execute(
                        "INSERT INTO node_probe_point (node_id, point_id, inx) VALUES (?1, ?2, ?3)",
                        params![node_id, id, inx as i64],
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })
}

/// Find a point by legacy triple, creating it (enabled, not in the
/// default set) when missing. Used by the legacy per-node targets
/// endpoint for inline custom objects. Host is SSRF-validated for
/// newly created points.
pub fn find_or_create_point(
    conn: &Connection,
    entry: &Value,
    now_ms: i64,
) -> Result<i64, String> {
    ensure_migrated(conn);
    let e = parse_legacy_entry(entry).ok_or("测试点名称和地址不能为空")?;
    if let Some(p) = list_points(conn)
        .into_iter()
        .find(|p| p.name == e.name && p.host == e.host && p.port == e.port)
    {
        if !p.enabled {
            conn.execute(
                "UPDATE probe_point SET enabled = 1, updated_time = ?1 WHERE id = ?2",
                params![now_ms, p.id],
            )
            .map_err(|err| err.to_string())?;
        }
        return Ok(p.id);
    }
    let host = validate_probe_host(&e.host)?;
    let (region, provider) = if e.region.is_empty() && e.provider.is_empty() {
        split_reference_name(&e.name)
    } else {
        (e.region.clone(), e.provider.clone())
    };
    let country = if e.country_code.is_empty() {
        reference_country_code(&e.name).to_string()
    } else {
        e.country_code.clone()
    };
    let inx: i64 = conn
        .query_row("SELECT COALESCE(MAX(inx), -1) + 1 FROM probe_point", [], |r| r.get(0))
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO probe_point
             (name, region, provider, country_code, host, port, kind, node_id,
              enabled, is_default, inx, created_time, updated_time)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 1, 0, ?8, ?9, ?9)",
        params![e.name, region, provider, country, host, e.port, e.kind, inx, now_ms],
    )
    .map_err(|err| err.to_string())?;
    Ok(conn.last_insert_rowid())
}

/// Apply a legacy pool array (old frontend saving `latency_targets`,
/// or a backup carrying only the legacy key) onto `probe_point`
/// instead of writing the legacy key. Points match by triple so
/// identity and node selections survive; `enabled` in the array is
/// the default-set flag. Points missing from the array are deleted
/// unless a node selection still references them without them
/// being in the default set (inline custom points are
/// indistinguishable from pool points selected by a node — keeping
/// the selected ones is the no-stock-loss choice). New/changed
/// hosts go through the SSRF save check.
pub fn apply_legacy_pool(
    conn: &Connection,
    arr: &[Value],
    now_ms: i64,
) -> Result<Vec<ProbePoint>, String> {
    ensure_migrated(conn);
    if arr.len() > MAX_PROBE_POINTS {
        return Err(format!("测试点过多（上限 {MAX_PROBE_POINTS} 个）"));
    }
    with_tx(conn, |conn| {
        let existing = list_points(conn);
        let selected: HashSet<i64> = selections_by_node(conn)
            .into_values()
            .flatten()
            .collect();
        let mut inputs: Vec<ProbePointInput> = Vec::new();
        let mut seen_triples = HashSet::new();
        for v in arr {
            let Some(e) = parse_legacy_entry(v) else {
                continue;
            };
            if !seen_triples.insert((e.name.clone(), e.host.clone(), e.port)) {
                continue;
            }
            let matched = existing
                .iter()
                .find(|p| p.name == e.name && p.host == e.host && p.port == e.port);
            let is_default = e.pool_enabled.unwrap_or(true);
            let enabled = e.probe_enabled.unwrap_or_else(|| {
                is_default
                    || matched.map(|p| p.enabled).unwrap_or(false)
                    || matched.map(|p| selected.contains(&p.id)).unwrap_or(false)
            });
            inputs.push(ProbePointInput {
                id: matched.map(|p| p.id).unwrap_or(0),
                name: e.name,
                region: if e.region.is_empty() {
                    matched.map(|p| p.region.clone()).unwrap_or_default()
                } else {
                    e.region
                },
                provider: if e.provider.is_empty() {
                    matched.map(|p| p.provider.clone()).unwrap_or_default()
                } else {
                    e.provider
                },
                country_code: if e.country_code.is_empty() {
                    matched.map(|p| p.country_code.clone()).unwrap_or_default()
                } else {
                    e.country_code
                },
                host: e.host,
                port: e.port,
                kind: if v.get("kind").is_some() {
                    e.kind
                } else {
                    matched.map(|p| p.kind.clone()).unwrap_or(e.kind)
                },
                node_id: e.node_id.or_else(|| matched.and_then(|p| p.node_id)),
                enabled,
                is_default,
            });
        }
        let keep: HashSet<i64> = inputs.iter().map(|i| i.id).filter(|id| *id > 0).collect();
        // Validate everything before deleting anything.
        let existing_by_id: HashMap<i64, &ProbePoint> =
            existing.iter().map(|p| (p.id, p)).collect();
        for input in &mut inputs {
            let existing_host = existing_by_id.get(&input.id).map(|p| p.host.as_str());
            input.validate(conn, existing_host)?;
        }
        for p in &existing {
            if keep.contains(&p.id) {
                continue;
            }
            if selected.contains(&p.id) && !p.is_default {
                // Kept alive by a node selection; it leaves the
                // default set (it was not in it) and stays enabled
                // for the selecting nodes.
                continue;
            }
            conn.execute("DELETE FROM probe_point WHERE id = ?1", params![p.id])
                .map_err(|e| e.to_string())?;
        }
        for (inx, input) in inputs.iter().enumerate() {
            if input.id > 0 {
                conn.execute(
                    "UPDATE probe_point SET name = ?1, region = ?2, provider = ?3,
                         country_code = ?4, host = ?5, port = ?6, kind = ?7, node_id = ?8,
                         enabled = ?9, is_default = ?10, inx = ?11, updated_time = ?12
                     WHERE id = ?13",
                    params![
                        input.name, input.region, input.provider, input.country_code,
                        input.host, input.port, input.kind, input.node_id,
                        input.enabled as i64, input.is_default as i64, inx as i64,
                        now_ms, input.id
                    ],
                )
                .map_err(|e| e.to_string())?;
            } else {
                conn.execute(
                    "INSERT INTO probe_point
                         (name, region, provider, country_code, host, port, kind, node_id,
                          enabled, is_default, inx, created_time, updated_time)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                    params![
                        input.name, input.region, input.provider, input.country_code,
                        input.host, input.port, input.kind, input.node_id,
                        input.enabled as i64, input.is_default as i64, inx as i64, now_ms
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        clear_stale_tunnel_bindings(conn)?;
        set_marker(conn, now_ms).map_err(|e| e.to_string())?;
        Ok(list_points(conn))
    })
}

/// Result of a backup probe-point import: how many points were
/// upserted, a human-readable note per triple merge (see
/// [`import_points`]) for the import report, and the id remap
/// every merge produced.
#[derive(Debug, Default)]
pub struct ImportPointsOutcome {
    pub upserted: usize,
    pub merged: Vec<String>,
    /// Backup/stock id -> the id that point actually landed on:
    /// a backup entry merged onto a stock id, a stock twin merged
    /// into its keep id, a within-section duplicate triple dropped
    /// in favour of the kept entry. Callers MUST map backup
    /// references (node `latencyPointIds`, tunnel
    /// `referencePointId`) through this before validating them —
    /// the unmapped id either no longer exists (selection /
    /// binding silently lost) or is an unrelated stock point that
    /// happens to share the id (selection / binding silently
    /// inherited by the wrong point). Only merges that actually
    /// landed are present, and only while the target row still
    /// carries the merged triple.
    pub id_remap: HashMap<i64, i64>,
}

/// Backup import: upsert points by id (merge semantics like the
/// other backup entities; points absent from the backup are kept).
/// Every entry is validated like a save, including the SSRF host
/// check for new/changed hosts; one bad entry rejects the whole
/// section so a tampered backup cannot plant half a pool. A
/// `nodeId` link to a node that does not exist yet is stored as
/// NULL — the importer re-runs this after the nodes section to
/// land the links.
///
/// Triple identity: an entry whose (name, host, port) already
/// exists in stock under a DIFFERENT id merges onto the stock
/// id instead of planting a twin the save API would then reject
/// forever (`save_points` refuses duplicate triples, so one
/// twin blocks every later config-page save). Pre-existing
/// stock twins (planted by an older import) are likewise merged
/// into the lowest id — node selections, tunnel reference
/// bindings and history rows are repointed, never dropped — and
/// every merge is reported in the outcome. The outcome's
/// `id_remap` carries each merged-away id to its landed id so
/// backup references imported afterwards (node selections,
/// tunnel bindings) follow the merge instead of dangling or
/// landing on an unrelated point sharing the id.
pub fn import_points(
    conn: &Connection,
    arr: &[Value],
    now_ms: i64,
) -> Result<ImportPointsOutcome, String> {
    ensure_migrated(conn);
    if arr.len() > MAX_PROBE_POINTS {
        return Err(format!("测试点过多（上限 {MAX_PROBE_POINTS} 个）"));
    }
    with_tx(conn, |conn| {
        let mut existing: HashMap<i64, ProbePoint> =
            list_points(conn).into_iter().map(|p| (p.id, p)).collect();
        // Pre-existing stock twins: group by triple, keep the
        // lowest id, merge the rest into it (repoint + delete
        // after the upserts, guarded on the twin still carrying
        // the triple then — a backup entry may legitimately
        // re-purpose that id to a different triple).
        let mut merged: Vec<String> = Vec::new();
        let mut twin_merges: Vec<(i64, i64, String)> = Vec::new();
        {
            let mut by_triple: HashMap<(String, String, i64), Vec<i64>> = HashMap::new();
            for point in existing.values() {
                by_triple
                    .entry((point.name.clone(), point.host.clone(), point.port))
                    .or_default()
                    .push(point.id);
            }
            let mut triples: Vec<_> = by_triple.into_iter().collect();
            triples.sort_by_key(|(_, ids)| *ids.iter().min().unwrap_or(&0));
            for ((name, host, port), mut ids) in triples {
                if ids.len() < 2 {
                    continue;
                }
                ids.sort_unstable();
                let keep_id = ids[0];
                for twin_id in &ids[1..] {
                    // Note is only reported once the twin row is
                    // actually merged away below (a backup entry
                    // may re-purpose the twin id instead).
                    twin_merges.push((
                        *twin_id,
                        keep_id,
                        format!(
                            "存量测点「{name}」{host}:{port} 存在重复三元组（id={twin_id} 与 id={keep_id}），已合并到 id={keep_id}（节点选择/绑定/历史已迁移）"
                        ),
                    ));
                    existing.remove(twin_id);
                }
            }
        }
        let mut inputs = Vec::with_capacity(arr.len());
        // Id-remap candidates: backup id -> (landed id, triple).
        // Validated against the final table below (a later entry
        // may re-purpose the landed id to another triple, in
        // which case the remap must not follow). `backup_ids_seen`
        // marks ids the backup section itself speaks for, so a
        // stock-twin remap never overrides the backup entry's own
        // landing for the same id.
        let mut remap_candidates: HashMap<i64, (i64, (String, String, i64))> = HashMap::new();
        let mut backup_ids_seen: HashSet<i64> = HashSet::new();
        for v in arr {
            let mut input = ProbePointInput::from_json(v)?;
            // Link target may not be imported yet; validate()
            // would reject it, so defer: keep the id aside and
            // only store it when the node exists at write time.
            let link = input.node_id.take();
            let existing_host = existing.get(&input.id).map(|p| p.host.as_str());
            input.validate(conn, existing_host)?;
            input.node_id = link.filter(|nid| {
                table_exists(conn, "node")
                    && conn
                        .query_row("SELECT EXISTS(SELECT 1 FROM node WHERE id = ?1)", params![nid], |r| {
                            r.get::<_, i64>(0)
                        })
                        .map(|v| v != 0)
                        .unwrap_or(false)
            });
            let backup_id = input.id;
            // Triple already in stock under a different id:
            // merge onto the stock id (backup fields win) instead
            // of planting a twin. Reported, never silent.
            if let Some(stock) = existing.values().find(|p| {
                p.id != input.id
                    && p.name == input.name
                    && p.host == input.host
                    && p.port == input.port
            }) {
                // A backup entry carrying a stock twin's own id
                // and triple is the same merge the twin pass
                // below reports (with the selection/binding/
                // history migration note); don't report it twice.
                let twin_merge = twin_merges
                    .iter()
                    .any(|(twin_id, keep_id, _)| *twin_id == backup_id && *keep_id == stock.id);
                if !twin_merge {
                    merged.push(format!(
                        "备份测点「{}」{}:{}（备份 id={}）与存量测点 id={} 三元组相同，已合并到存量 id={}",
                        input.name, input.host, input.port, input.id, stock.id, stock.id
                    ));
                }
                input.id = stock.id;
            }
            // Record where this backup id landed (or that it
            // landed on itself, clearing any earlier remap for a
            // repeated backup id: the last entry wins).
            if backup_id > 0 {
                backup_ids_seen.insert(backup_id);
            }
            let triple = (input.name.clone(), input.host.clone(), input.port);
            let mut record_landing = |landed_id: i64,
                                      candidates: &mut HashMap<
                i64,
                (i64, (String, String, i64)),
            >| {
                if backup_id <= 0 {
                    return;
                }
                if landed_id == backup_id {
                    candidates.remove(&backup_id);
                } else {
                    candidates.insert(backup_id, (landed_id, triple.clone()));
                }
            };
            // Dedupe inside the section: a repeated id keeps the
            // last entry (at the first entry's position); a
            // repeated (name, host, port) triple under another id
            // (or id = 0) is dropped instead of planting a twin
            // point the save API would have rejected. A dropped
            // entry's backup id remaps to the kept entry so
            // selections / bindings referencing it follow.
            if input.id > 0 {
                if let Some(kept) = inputs.iter().find(|i: &&ProbePointInput| {
                    i.id != input.id
                        && i.name == input.name
                        && i.host == input.host
                        && i.port == input.port
                }) {
                    let kept_id = kept.id;
                    record_landing(kept_id, &mut remap_candidates);
                    continue;
                }
                if let Some(slot) = inputs.iter_mut().find(|i: &&mut ProbePointInput| i.id == input.id) {
                    record_landing(input.id, &mut remap_candidates);
                    *slot = input;
                    continue;
                }
            }
            if let Some(kept) = inputs.iter().find(|i: &&ProbePointInput| {
                i.name == input.name && i.host == input.host && i.port == input.port
            }) {
                // kept.id may be 0 (id-less kept entry): the
                // candidate then resolves by triple against the
                // final table.
                let kept_id = kept.id;
                record_landing(kept_id, &mut remap_candidates);
                continue;
            }
            record_landing(input.id, &mut remap_candidates);
            inputs.push(input);
        }
        for (inx, input) in inputs.iter().enumerate() {
            if input.id > 0 {
                conn.execute(
                    "INSERT INTO probe_point
                         (id, name, region, provider, country_code, host, port, kind, node_id,
                          enabled, is_default, inx, created_time, updated_time)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
                     ON CONFLICT(id) DO UPDATE SET
                         name = excluded.name, region = excluded.region,
                         provider = excluded.provider, country_code = excluded.country_code,
                         host = excluded.host, port = excluded.port, kind = excluded.kind,
                         node_id = excluded.node_id, enabled = excluded.enabled,
                         is_default = excluded.is_default, inx = excluded.inx,
                         updated_time = excluded.updated_time",
                    params![
                        input.id, input.name, input.region, input.provider, input.country_code,
                        input.host, input.port, input.kind, input.node_id,
                        input.enabled as i64, input.is_default as i64, inx as i64, now_ms
                    ],
                )
                .map_err(|e| e.to_string())?;
            } else {
                conn.execute(
                    "INSERT INTO probe_point
                         (name, region, provider, country_code, host, port, kind, node_id,
                          enabled, is_default, inx, created_time, updated_time)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                    params![
                        input.name, input.region, input.provider, input.country_code,
                        input.host, input.port, input.kind, input.node_id,
                        input.enabled as i64, input.is_default as i64, inx as i64, now_ms
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        // Merge pre-existing twins into their keep id: repoint
        // selections / tunnel bindings / history, then delete.
        // Guarded on the twin still carrying the keep point's
        // triple — a backup entry that re-purposed the twin id
        // to a different triple keeps its row.
        for (twin_id, keep_id, note) in &twin_merges {
            let still_twin = conn
                .query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM probe_point t JOIN probe_point k ON k.id = ?2
                         WHERE t.id = ?1 AND t.name = k.name AND t.host = k.host
                           AND t.port = k.port)",
                    params![twin_id, keep_id],
                    |r| r.get::<_, i64>(0),
                )
                .map(|v| v != 0)
                .unwrap_or(false);
            if !still_twin {
                continue;
            }
            conn.execute(
                "INSERT OR IGNORE INTO node_probe_point (node_id, point_id, inx)
                 SELECT node_id, ?2, inx FROM node_probe_point WHERE point_id = ?1",
                params![twin_id, keep_id],
            )
            .map_err(|e| e.to_string())?;
            conn.execute(
                "DELETE FROM node_probe_point WHERE point_id = ?1",
                params![twin_id],
            )
            .map_err(|e| e.to_string())?;
            if table_exists(conn, "tunnel")
                && column_exists(conn, "tunnel", "reference_point_id")
            {
                conn.execute(
                    "UPDATE tunnel SET reference_point_id = ?2
                     WHERE reference_point_id = ?1",
                    params![twin_id, keep_id],
                )
                .map_err(|e| e.to_string())?;
            }
            if table_exists(conn, "node_latency_history")
                && column_exists(conn, "node_latency_history", "point_id")
            {
                conn.execute(
                    "UPDATE node_latency_history SET point_id = ?2 WHERE point_id = ?1",
                    params![twin_id, keep_id],
                )
                .map_err(|e| e.to_string())?;
            }
            conn.execute("DELETE FROM probe_point WHERE id = ?1", params![twin_id])
                .map_err(|e| e.to_string())?;
            merged.push(note.clone());
            // Backup references to the twin id follow to the
            // keep id — unless the backup section itself has an
            // entry for that id, whose own landing (recorded
            // above) is what backup references mean.
            if !backup_ids_seen.contains(twin_id) {
                if let Some(keep) = point_by_id(conn, *keep_id) {
                    remap_candidates.insert(
                        *twin_id,
                        (*keep_id, (keep.name, keep.host, keep.port)),
                    );
                }
            }
        }
        clear_stale_tunnel_bindings(conn)?;
        set_marker(conn, now_ms).map_err(|e| e.to_string())?;
        // Keep only remaps whose target still carries the merged
        // triple in the final table: a later entry re-purposing
        // the landed id must not inherit references meant for
        // the merged point. A 0 target (dropped in favour of an
        // id-less kept entry) resolves by triple.
        let final_points = list_points(conn);
        let mut id_remap: HashMap<i64, i64> = HashMap::new();
        for (from_id, (to_id, (name, host, port))) in remap_candidates {
            let target = final_points.iter().find(|p| {
                (to_id <= 0 || p.id == to_id)
                    && p.name == name
                    && p.host == host
                    && p.port == port
            });
            if let Some(point) = target {
                if point.id != from_id {
                    id_remap.insert(from_id, point.id);
                }
            }
        }
        Ok(ImportPointsOutcome {
            upserted: inputs.len(),
            merged,
            id_remap,
        })
    })
}

/// Synthesized legacy pool value for config read / backup export.
pub fn legacy_pool_json(conn: &Connection) -> String {
    let arr: Vec<Value> = list_points(conn).iter().map(|p| p.to_legacy_json()).collect();
    Value::Array(arr).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Old-shape database: node + vite_config + history, no
    /// probe_point tables.
    fn legacy_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE node (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL,
                 latency_targets TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE vite_config (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL UNIQUE,
                 value TEXT NOT NULL,
                 time INTEGER NOT NULL
             );
             CREATE TABLE node_latency_history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 node_id INTEGER NOT NULL,
                 point_name TEXT NOT NULL,
                 latency_ms REAL NOT NULL DEFAULT 0,
                 loss_pct REAL NOT NULL DEFAULT 0,
                 ok INTEGER NOT NULL DEFAULT 1,
                 route TEXT NOT NULL DEFAULT '',
                 route_v6 TEXT NOT NULL DEFAULT '',
                 checked_at INTEGER NOT NULL
             );",
        )
        .unwrap();
        conn
    }

    fn seed_legacy(conn: &Connection) {
        // Pool: 广东电信 default, 上海联通 not-default, 北京移动
        // default; a duplicate triple and a broken entry.
        conn.execute(
            "INSERT INTO vite_config (name, value, time) VALUES ('latency_targets', ?1, 1)",
            params![json!([
                {"name": "广东电信", "host": "gd-ct.example.com", "port": 80, "enabled": true, "pinned": true},
                {"name": "上海联通", "host": "sh-cu.example.com", "port": 80, "enabled": false},
                {"name": "北京移动", "host": "bj-cm.example.com", "port": 80, "enabled": true},
                {"name": "广东电信", "host": "gd-ct.example.com", "port": 80, "enabled": false},
                {"name": "", "host": "broken.example.com", "port": 80},
                {"name": "同名", "host": "a.example.com", "port": 443, "enabled": true},
                {"name": "同名", "host": "b.example.com", "port": 443, "enabled": true},
            ]).to_string()],
        )
        .unwrap();
        // Node 1: custom subset incl. the not-default pool point +
        // inline custom + unknown name.
        conn.execute(
            "INSERT INTO node (id, name, latency_targets) VALUES (1, 'n1', ?1)",
            params![json!({"points": ["上海联通", {"name": "自建点", "host": "self.example.com", "port": 8443}, "不存在"], "pinned": []}).to_string()],
        )
        .unwrap();
        // Node 2: explicit empty custom. Node 3: follow defaults.
        // Node 4: garbage JSON = follow defaults.
        conn.execute_batch(
            "INSERT INTO node (id, name, latency_targets) VALUES
                 (2, 'n2', '{\"points\": [], \"pinned\": []}'),
                 (3, 'n3', ''),
                 (4, 'n4', 'not json');",
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO node_latency_history (node_id, point_name, latency_ms, checked_at) VALUES
                 (1, '广东电信', 30.0, 1000),
                 (1, '同名', 40.0, 1000),
                 (1, '已删除点', 50.0, 1000);",
        )
        .unwrap();
    }

    #[test]
    fn migration_imports_pool_and_custom_deduped_with_heuristics() {
        let conn = legacy_db();
        seed_legacy(&conn);
        let report = migrate_legacy(&conn, 10_000).unwrap();
        // 5 pool points (dup + broken dropped) + 1 inline custom.
        assert_eq!(report.points_created, 6);
        assert_eq!(report.custom_nodes, 2);
        let points = list_points(&conn);
        let by_name = |n: &str| points.iter().find(|p| p.name == n).unwrap().clone();
        let gd = by_name("广东电信");
        assert_eq!((gd.region.as_str(), gd.provider.as_str(), gd.country_code.as_str()), ("广东", "电信", "CN"));
        assert!(gd.enabled && gd.is_default, "duplicate disabled entry must not unset default");
        assert_eq!(gd.kind, "reference");
        let sh = by_name("上海联通");
        assert!(!sh.is_default, "pool enabled=false = not in default set");
        assert!(sh.enabled, "selected by node 1, so still probed there");
        let bj = by_name("北京移动");
        assert!(bj.enabled && bj.is_default);
        let self_pt = by_name("自建点");
        assert!(self_pt.enabled && !self_pt.is_default);
        assert_eq!(self_pt.port, 8443);
        // Same name, different host = two entities.
        assert_eq!(points.iter().filter(|p| p.name == "同名").count(), 2);
        // Selections.
        assert_eq!(node_selection(&conn, 1).unwrap().len(), 2);
        assert_eq!(node_selection(&conn, 2), Some(vec![]));
        assert_eq!(node_selection(&conn, 3), None);
        assert_eq!(node_selection(&conn, 4), None);
        // Configured semantics.
        let n1: Vec<String> = configured_points(&conn, 1).unwrap().iter().map(|p| p.name.clone()).collect();
        assert_eq!(n1, vec!["上海联通".to_string(), "自建点".to_string()]);
        assert!(configured_points(&conn, 2).unwrap().is_empty());
        let n3: Vec<String> = configured_points(&conn, 3).unwrap().iter().map(|p| p.name.clone()).collect();
        assert_eq!(n3, vec!["广东电信".to_string(), "北京移动".to_string(), "同名".to_string(), "同名".to_string()]);
        // History backfill: unique name filled, ambiguous + unknown NULL.
        let hist: Vec<(String, Option<i64>)> = conn
            .prepare("SELECT point_name, point_id FROM node_latency_history ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(hist[0].1, Some(gd.id));
        assert_eq!(hist[1].1, None, "same-name ambiguous stays legacy");
        assert_eq!(hist[2].1, None);
        assert_eq!(report.history_backfilled, 1);
    }

    #[test]
    fn migration_is_idempotent_and_never_resurrects_deleted_points() {
        let conn = legacy_db();
        seed_legacy(&conn);
        migrate_legacy(&conn, 10_000).unwrap();
        let again = migrate_legacy(&conn, 20_000).unwrap();
        assert!(again.already_migrated);
        assert_eq!(again.points_created, 0);
        assert_eq!(list_points(&conn).len(), 6);
        // Delete everything through the save API; the stale legacy
        // key must not bring points back on the next boot/read.
        save_points(&conn, vec![], 30_000).unwrap();
        assert!(list_points(&conn).is_empty());
        let third = migrate_legacy(&conn, 40_000).unwrap();
        assert!(third.already_migrated);
        assert!(list_points(&conn).is_empty());
        assert_eq!(configured_points(&conn, 3), None);
    }

    #[test]
    fn migration_without_pool_resolves_default_pool_names_as_health() {
        let conn = legacy_db();
        conn.execute_batch(
            "INSERT INTO node (id, name, latency_targets) VALUES
                 (1, 'n1', '{\"points\": [\"Cloudflare\", \"未知\"]}'),
                 (2, 'n2', '');",
        )
        .unwrap();
        let report = migrate_legacy(&conn, 10_000).unwrap();
        assert_eq!(report.points_created, 1);
        let points = list_points(&conn);
        assert_eq!(points[0].name, "Cloudflare");
        assert_eq!(points[0].kind, "health");
        assert!(points[0].enabled && !points[0].is_default);
        assert_eq!(configured_points(&conn, 1).unwrap().len(), 1);
        // Node 2 follows defaults: none in the default set.
        assert!(configured_points(&conn, 2).unwrap().is_empty());
    }

    #[test]
    fn migration_empty_legacy_sets_marker_only() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1');").unwrap();
        let report = migrate_legacy(&conn, 10_000).unwrap();
        assert_eq!(report.points_created, 0);
        assert!(marker_present(&conn));
        assert_eq!(configured_points(&conn, 1), None);
    }

    #[test]
    fn save_points_validates_ssrf_and_preserves_identity() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1'), (2, 'n2');").unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        let mk = |host: &str| ProbePointInput {
            id: 0,
            name: "点".into(),
            region: "广东".into(),
            provider: "电信".into(),
            country_code: "cn".into(),
            host: host.into(),
            port: 80,
            kind: "reference".into(),
            node_id: None,
            enabled: true,
            is_default: true,
        };
        for bad in ["127.0.0.1", "169.254.169.254", "100.100.100.200", "::1", "localhost", "x.localhost", "10.0.0.1.999", "2130706433", "0x7f.0.0.1", "0177.0.0.1", "bad host!", "-bad.example.com"] {
            assert!(save_points(&conn, vec![mk(bad)], 11_000).is_err(), "{bad} must be rejected");
        }
        // Private LAN host is saveable (agent policy still gates probing).
        let saved = save_points(&conn, vec![mk("192.168.1.10")], 12_000).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].country_code, "CN");
        let id = saved[0].id;
        set_node_selection(&conn, 1, Some(&[id]), 12_500).unwrap();
        // Update keeps id + selection; rename is display-only.
        let mut upd = mk("192.168.1.10");
        upd.id = id;
        upd.name = "改名点".into();
        let saved = save_points(&conn, vec![upd], 13_000).unwrap();
        assert_eq!(saved[0].id, id);
        assert_eq!(node_selection(&conn, 1), Some(vec![id]));
        // Changing host to a forbidden address is rejected even on update.
        let mut bad_upd = mk("127.0.0.1");
        bad_upd.id = id;
        assert!(save_points(&conn, vec![bad_upd], 14_000).is_err());
        // Deleting the point cascades the selection.
        save_points(&conn, vec![], 15_000).unwrap();
        assert_eq!(node_selection(&conn, 1), Some(vec![]));
        // Unknown id / duplicate triple / bad kind / bad country / dangling node.
        let mut unknown = mk("a.example.com");
        unknown.id = 999;
        assert!(save_points(&conn, vec![unknown], 16_000).is_err());
        assert!(save_points(&conn, vec![mk("a.example.com"), mk("a.example.com")], 16_000).is_err());
        let mut bad_kind = mk("a.example.com");
        bad_kind.kind = "bogus".into();
        assert!(save_points(&conn, vec![bad_kind], 16_000).is_err());
        let mut bad_cc = mk("a.example.com");
        bad_cc.country_code = "CHN".into();
        assert!(save_points(&conn, vec![bad_cc], 16_000).is_err());
        let mut dangling = mk("a.example.com");
        dangling.node_id = Some(42);
        assert!(save_points(&conn, vec![dangling], 16_000).is_err());
        let mut linked = mk("a.example.com");
        linked.node_id = Some(2);
        assert_eq!(save_points(&conn, vec![linked], 17_000).unwrap()[0].node_id, Some(2));
    }

    #[test]
    fn disabled_point_is_never_configured() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1');").unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        let input = ProbePointInput {
            id: 0, name: "停用点".into(), region: String::new(), provider: String::new(),
            country_code: String::new(), host: "off.example.com".into(), port: 80,
            kind: "health".into(), node_id: None, enabled: false, is_default: true,
        };
        let saved = save_points(&conn, vec![input], 11_000).unwrap();
        set_node_selection(&conn, 1, Some(&[saved[0].id]), 11_500).unwrap();
        assert!(configured_points(&conn, 1).unwrap().is_empty(), "custom but disabled");
        set_node_selection(&conn, 1, None, 12_000).unwrap();
        assert!(configured_points(&conn, 1).unwrap().is_empty(), "default set but disabled");
    }

    #[test]
    fn legacy_pool_apply_preserves_selected_custom_points() {
        let conn = legacy_db();
        seed_legacy(&conn);
        migrate_legacy(&conn, 10_000).unwrap();
        // Old frontend saves a pool without 上海联通/自建点 (custom
        // points were never in the pool) and with 广东电信 disabled.
        let arr = vec![
            json!({"name": "广东电信", "host": "gd-ct.example.com", "port": 80, "enabled": false}),
            json!({"name": "北京移动", "host": "bj-cm.example.com", "port": 80, "enabled": true}),
        ];
        let points = apply_legacy_pool(&conn, &arr, 20_000).unwrap();
        let names: Vec<&str> = points.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"上海联通"), "selected non-default point kept: {names:?}");
        assert!(names.contains(&"自建点"), "inline custom point kept: {names:?}");
        assert!(!names.contains(&"同名"), "unselected default points deleted: {names:?}");
        let gd = points.iter().find(|p| p.name == "广东电信").unwrap();
        assert!(!gd.is_default);
        // Node 1 selection still resolves.
        assert_eq!(configured_points(&conn, 1).unwrap().len(), 2);
        // SSRF: a legacy save planting a metadata host is rejected whole.
        let bad = vec![json!({"name": "x", "host": "169.254.169.254", "port": 80, "enabled": true})];
        assert!(apply_legacy_pool(&conn, &bad, 21_000).is_err());
        assert_eq!(list_points(&conn).len(), points.len(), "rejected save changed nothing");
    }

    #[test]
    fn import_points_upserts_by_id_and_defers_node_link() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1');").unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        let arr = vec![
            json!({"id": 5, "name": "广东电信", "region": "广东", "provider": "电信",
                   "countryCode": "CN", "host": "gd.example.com", "port": 80,
                   "kind": "reference", "nodeId": 99, "enabled": true, "isDefault": true}),
        ];
        assert_eq!(import_points(&conn, &arr, 11_000).unwrap().upserted, 1);
        let p = point_by_id(&conn, 5).unwrap();
        assert_eq!(p.node_id, None, "dangling link deferred, not fatal");
        // After the node lands, re-running lands the link.
        conn.execute_batch("INSERT INTO node (id, name) VALUES (99, 'n99');").unwrap();
        import_points(&conn, &arr, 12_000).unwrap();
        assert_eq!(point_by_id(&conn, 5).unwrap().node_id, Some(99));
        // SSRF host in a backup rejects the section.
        let bad = vec![json!({"id": 6, "name": "x", "host": "127.0.0.1", "port": 80})];
        assert!(import_points(&conn, &bad, 13_000).is_err());
        assert!(point_by_id(&conn, 6).is_none());
    }

    #[test]
    fn history_backfill_runs_only_on_first_migration() {
        let conn = legacy_db();
        seed_legacy(&conn);
        let report = migrate_legacy(&conn, 10_000).unwrap();
        assert_eq!(report.history_backfilled, 1);
        assert!(marker_present_key(&conn, HISTORY_BACKFILLED_MARKER_KEY));
        // A point created later reusing a deleted point's name
        // ("已删除点" has NULL-point_id history) must not claim
        // that history on the next startup migration.
        conn.execute(
            "INSERT INTO probe_point (name, host, port, kind, enabled, is_default, inx)
             VALUES ('已删除点', 'new.example.com', 80, 'reference', 1, 1, 99)",
            [],
        )
        .unwrap();
        let again = migrate_legacy(&conn, 20_000).unwrap();
        assert_eq!(again.history_backfilled, 0);
        let claimed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM node_latency_history
                 WHERE point_name = '已删除点' AND point_id IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(claimed, 0, "same-name new point claimed old history");
        // A panel that migrated before the split marker existed
        // (migrated marker present, history marker absent) also
        // never backfills again; the marker is simply adopted.
        conn.execute(
            "DELETE FROM vite_config WHERE name = ?1",
            params![HISTORY_BACKFILLED_MARKER_KEY],
        )
        .unwrap();
        let adopted = migrate_legacy(&conn, 30_000).unwrap();
        assert_eq!(adopted.history_backfilled, 0);
        assert!(marker_present_key(&conn, HISTORY_BACKFILLED_MARKER_KEY));
        let claimed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM node_latency_history
                 WHERE point_name = '已删除点' AND point_id IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(claimed, 0);
    }

    #[test]
    fn import_points_dedupes_within_section() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1');").unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        let arr = vec![
            json!({"id": 2, "name": "A", "host": "a.example.com", "port": 80, "kind": "reference"}),
            // Exact repeat of id 2: last wins, still one point.
            json!({"id": 2, "name": "A", "host": "a.example.com", "port": 80,
                   "kind": "reference", "region": "广东"}),
            // Same triple under another id: dropped, no twin.
            json!({"id": 5, "name": "A", "host": "a.example.com", "port": 80, "kind": "reference"}),
            json!({"id": 5, "name": "B", "host": "b.example.com", "port": 443, "kind": "health"}),
            // id = 0 repeat of B's triple: dropped.
            json!({"name": "B", "host": "b.example.com", "port": 443, "kind": "health"}),
        ];
        assert_eq!(import_points(&conn, &arr, 11_000).unwrap().upserted, 2);
        let points = list_points(&conn);
        assert_eq!(points.len(), 2);
        assert_eq!(point_by_id(&conn, 2).unwrap().region, "广东");
        assert_eq!(point_by_id(&conn, 5).unwrap().name, "B");
    }

    #[test]
    fn point_delete_or_rekind_clears_tunnel_binding() {
        // rc shape: tunnel carries reference_point_id. Main has no
        // such column and the clear is a no-op there; the fixture
        // creates it so both lines exercise the same code path.
        let conn = legacy_db();
        conn.execute_batch(
            "INSERT INTO node (id, name) VALUES (1, 'n1');
             CREATE TABLE tunnel (id INTEGER PRIMARY KEY, reference_point_id INTEGER);",
        )
        .unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        let mk = |id: i64, kind: &str| ProbePointInput {
            id,
            name: "广东电信".into(),
            region: "广东".into(),
            provider: "电信".into(),
            country_code: "CN".into(),
            host: "gd.example.com".into(),
            port: 80,
            kind: kind.into(),
            node_id: None,
            enabled: true,
            is_default: true,
        };
        let saved = save_points(&conn, vec![mk(0, "reference")], 11_000).unwrap();
        let pid = saved[0].id;
        conn.execute(
            "INSERT INTO tunnel (id, reference_point_id) VALUES (1, ?1), (2, ?1)",
            params![pid],
        )
        .unwrap();
        // Re-kind reference -> health clears both bindings in the
        // same save.
        save_points(&conn, vec![mk(pid, "health")], 12_000).unwrap();
        let bound: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM tunnel WHERE reference_point_id IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bound, 0, "re-kinded point left a stale binding");
        // Re-bind, then delete the point: binding clears too.
        save_points(&conn, vec![mk(pid, "reference")], 13_000).unwrap();
        conn.execute("UPDATE tunnel SET reference_point_id = ?1", params![pid])
            .unwrap();
        save_points(&conn, vec![], 14_000).unwrap();
        let bound: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM tunnel WHERE reference_point_id IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bound, 0, "deleted point left a stale binding");
    }

    #[test]
    fn heuristics_match_topology_guesses() {
        assert_eq!(split_reference_name("广东电信"), ("广东".into(), "电信".into()));
        assert_eq!(split_reference_name("上海联通"), ("上海".into(), "联通".into()));
        assert_eq!(split_reference_name("Cloudflare"), ("Cloudflare".into(), String::new()));
        assert_eq!(reference_country_code("广东电信"), "CN");
        assert_eq!(reference_country_code("Cloudflare"), "");
    }
    #[test]
    fn import_merges_triple_conflicts_onto_stock_ids() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1');")
            .unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        // Stock: id=5 triple T, id=6 triple T2, plus pre-existing
        // twins id=7/id=8 on T3 (planted by an older import) with
        // the node selecting the twin id=8.
        let seed = |id: i64, name: &str, host: &str| {
            conn.execute(
                "INSERT INTO probe_point (id, name, region, provider, country_code,
                    host, port, kind, node_id, enabled, is_default, inx,
                    created_time, updated_time)
                 VALUES (?1, ?2, '', '', '', ?3, 80, 'reference', NULL, 1, 1, ?1, 0, 0)",
                params![id, name, host],
            )
            .unwrap();
        };
        seed(5, "广东电信", "gd-ct.example.com");
        seed(6, "上海联通", "sh-cu.example.com");
        seed(7, "北京移动", "bj-cm.example.com");
        seed(8, "北京移动", "bj-cm.example.com");
        set_node_selection(&conn, 1, Some(&[8]), 11_000).unwrap();

        // Backup: id=9 carries stock id=5's triple, an id-less
        // entry carries stock id=6's triple, id=10 is new.
        let outcome = import_points(
            &conn,
            &[
                json!({"id": 9, "name": "广东电信", "region": "广东", "provider": "电信",
                       "host": "gd-ct.example.com", "port": 80, "kind": "reference",
                       "enabled": true, "isDefault": true}),
                json!({"name": "上海联通", "host": "sh-cu.example.com", "port": 80,
                       "kind": "reference", "enabled": true, "isDefault": false}),
                json!({"id": 10, "name": "新点", "host": "new.example.com", "port": 443,
                       "kind": "health", "enabled": true, "isDefault": false}),
            ],
            12_000,
        )
        .unwrap();
        assert_eq!(outcome.upserted, 3);
        // All three merges reported: stock twin + two backup
        // triple conflicts.
        assert_eq!(outcome.merged.len(), 3, "{:?}", outcome.merged);
        assert!(outcome.merged.iter().any(|m| m.contains("备份 id=9")), "{:?}", outcome.merged);
        // Remap: backup id 9 -> stock id 5, stock twin 8 -> keep
        // id 7. The id-less entry and the new point need none.
        assert_eq!(outcome.id_remap.get(&9), Some(&5), "{:?}", outcome.id_remap);
        assert_eq!(outcome.id_remap.get(&8), Some(&7), "{:?}", outcome.id_remap);
        assert_eq!(outcome.id_remap.len(), 2, "{:?}", outcome.id_remap);

        let points = list_points(&conn);
        let mut ids: Vec<i64> = points.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![5, 6, 7, 10], "{points:?}");
        // Backup fields landed on the stock id.
        let gd = points.iter().find(|p| p.id == 5).unwrap();
        assert_eq!(gd.region, "广东");
        // Twin selection repointed to the keep id, not dropped.
        assert_eq!(node_selection(&conn, 1), Some(vec![7]));
        // The whole list saves cleanly: no duplicate triple
        // blocks save_points after the import.
        let inputs: Vec<ProbePointInput> = points
            .iter()
            .map(|p| ProbePointInput {
                id: p.id,
                name: p.name.clone(),
                region: p.region.clone(),
                provider: p.provider.clone(),
                country_code: p.country_code.clone(),
                host: p.host.clone(),
                port: p.port,
                kind: p.kind.clone(),
                node_id: p.node_id,
                enabled: p.enabled,
                is_default: p.is_default,
            })
            .collect();
        save_points(&conn, inputs, 13_000).unwrap();
    }

    #[test]
    fn import_points_id_remap_follows_merges_only() {
        let conn = legacy_db();
        conn.execute_batch("INSERT INTO node (id, name) VALUES (1, 'n1');")
            .unwrap();
        migrate_legacy(&conn, 10_000).unwrap();
        let seed = |id: i64, name: &str, host: &str| {
            conn.execute(
                "INSERT INTO probe_point (id, name, region, provider, country_code,
                    host, port, kind, node_id, enabled, is_default, inx,
                    created_time, updated_time)
                 VALUES (?1, ?2, '', '', '', ?3, 80, 'reference', NULL, 1, 1, ?1, 0, 0)",
                params![id, name, host],
            )
            .unwrap();
        };
        // Stock: id=3 triple X, id=7 an UNRELATED point (the
        // backup id that will merge onto 3), twins id=11/id=12.
        seed(3, "广东电信", "gd.example.com");
        seed(7, "上海联通", "sh.example.com");
        seed(11, "北京移动", "bj.example.com");
        seed(12, "北京移动", "bj.example.com");

        // Backup id=7 carries stock id=3's triple: it merges onto
        // 3, and the remap must say 7 -> 3 so a backup selection
        // of 7 follows the merge instead of landing on the
        // unrelated stock point 7. The twin entry id=12 merges
        // onto keep id=11. A within-section duplicate triple
        // (id=21 after id=20) remaps to the kept entry.
        let outcome = import_points(
            &conn,
            &[
                json!({"id": 7, "name": "广东电信", "host": "gd.example.com",
                       "port": 80, "kind": "reference", "enabled": true,
                       "isDefault": true}),
                json!({"id": 12, "name": "北京移动", "host": "bj.example.com",
                       "port": 80, "kind": "reference", "enabled": true,
                       "isDefault": false}),
                json!({"id": 20, "name": "新点", "host": "new.example.com",
                       "port": 443, "kind": "health", "enabled": true,
                       "isDefault": false}),
                json!({"id": 21, "name": "新点", "host": "new.example.com",
                       "port": 443, "kind": "health", "enabled": true,
                       "isDefault": false}),
            ],
            12_000,
        )
        .unwrap();
        assert_eq!(outcome.id_remap.get(&7), Some(&3), "{:?}", outcome.id_remap);
        assert_eq!(outcome.id_remap.get(&12), Some(&11), "{:?}", outcome.id_remap);
        assert_eq!(outcome.id_remap.get(&21), Some(&20), "{:?}", outcome.id_remap);
        // The unrelated stock point 7 is untouched.
        assert_eq!(point_by_id(&conn, 7).unwrap().name, "上海联通");
        assert!(point_by_id(&conn, 12).is_none(), "twin merged away");

        // Re-purposing a twin id to a different triple keeps the
        // row and produces NO remap for it: references to that id
        // mean the re-purposed point, not the keep id.
        seed(31, "天津电信", "tj.example.com");
        seed(32, "天津电信", "tj.example.com");
        let outcome = import_points(
            &conn,
            &[json!({"id": 32, "name": "重庆联通", "host": "cq.example.com",
                     "port": 80, "kind": "reference", "enabled": true,
                     "isDefault": false})],
            13_000,
        )
        .unwrap();
        assert!(!outcome.id_remap.contains_key(&32), "{:?}", outcome.id_remap);
        assert_eq!(point_by_id(&conn, 32).unwrap().name, "重庆联通");
        assert_eq!(point_by_id(&conn, 31).unwrap().name, "天津电信");
    }

}
