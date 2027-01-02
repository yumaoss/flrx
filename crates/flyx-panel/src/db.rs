use anyhow::Result;
use chrono::Utc;
use flyx_common::crypto::hash_password;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rand::distributions::Alphanumeric;
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone)]
enum AdminSeed {
    File { db_dir: PathBuf },
    MemoryTest,
}

/// Pause reason stored on `forward.paused_reason` when `status = 0`.
/// Only `quota` pauses are auto-restored by an admin flow reset; manual
/// pauses (and legacy empty values) must stay paused and blocked.
pub const FORWARD_PAUSE_MANUAL: &str = "manual";
pub const FORWARD_PAUSE_QUOTA: &str = "quota";

pub type DbPool = Pool<SqliteConnectionManager>;
pub type DbConn = r2d2::PooledConnection<SqliteConnectionManager>;

fn init_sqlite_conn(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(())
}


/// Tighten data-directory / DB file permissions: the DB holds node
/// secrets, subscription credentials and inbound private keys, so
/// group/other must not read it even if the service umask or a
/// restore left it 0644. Best-effort with a warning (a read-only
/// mount must not prevent startup), except the files are re-checked
/// on every start. WAL/SHM sidecars carry the same data.
fn tighten_db_permissions(db_path: &Path, db_dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut targets: Vec<(std::path::PathBuf, u32)> = Vec::new();
        if db_dir != Path::new(".") && !db_dir.as_os_str().is_empty() {
            targets.push((db_dir.to_path_buf(), 0o700));
        }
        for suffix in ["", "-wal", "-shm"] {
            let mut p = db_path.as_os_str().to_owned();
            p.push(suffix);
            targets.push((std::path::PathBuf::from(p), 0o600));
        }
        for (path, want) in targets {
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                match std::fs::set_permissions(&path, std::fs::Permissions::from_mode(want)) {
                    Ok(()) => tracing::warn!(path = %path.display(), mode = format!("{mode:o}"), "tightened data file permissions"),
                    Err(e) => tracing::warn!(path = %path.display(), error = %e, "could not tighten data file permissions; chmod manually"),
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (db_path, db_dir);
    }
}

pub fn init_pool(db_path: &Path, configured_jwt_secret: &str) -> Result<(DbPool, String)> {
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if !db_dir.as_os_str().is_empty() && db_dir != Path::new(".") {
        std::fs::create_dir_all(&db_dir)?;
    }
    let manager = SqliteConnectionManager::file(db_path).with_init(init_sqlite_conn);
    let pool = Pool::builder()
        .max_size(16)
        // db.get() blocks the calling async worker; fail fast instead
        // of pinning workers for r2d2's 30s default under contention.
        .connection_timeout(std::time::Duration::from_secs(5))
        .build(manager)?;

    let conn = pool.get()?;
    conn.execute_batch("PRAGMA journal_mode = WAL;")?;
    tighten_db_permissions(db_path, &db_dir);
    migrate_schema(&conn)?;
    let jwt_secret = seed_defaults(&conn, configured_jwt_secret, AdminSeed::File { db_dir })?;
    Ok((pool, jwt_secret))
}

pub fn init_memory_pool(configured_jwt_secret: &str) -> Result<(DbPool, String)> {
    // Shared-cache in-memory DB so the test pool can hold several
    // connections like production (16). A size-1 pool self-deadlocks
    // whenever a handler/job legitimately needs a second connection
    // while holding one, which production never sees.
    let uri = format!(
        "file:flyx-test-{}?mode=memory&cache=shared",
        Uuid::new_v4().simple()
    );
    let manager = SqliteConnectionManager::file(uri)
        .with_flags(
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_URI
                | rusqlite::OpenFlags::SQLITE_OPEN_FULL_MUTEX,
        )
        .with_init(init_sqlite_conn);
    let pool = Pool::builder()
        .max_size(4)
        .connection_timeout(std::time::Duration::from_secs(5))
        .build(manager)?;
    let conn = pool.get()?;
    migrate_schema(&conn)?;
    let jwt_secret = seed_defaults(&conn, configured_jwt_secret, AdminSeed::MemoryTest)?;
    Ok((pool, jwt_secret))
}

/// Startup schema migration, all-or-nothing: the DDL batch,
/// the column ensures and the data repairs run in one
/// `BEGIN IMMEDIATE` transaction, so a failure halfway (a
/// conflicting legacy object, a unique index over duplicate
/// stock rows, a full disk) rolls back to the exact
/// pre-migration schema instead of leaving a half-migrated
/// database that the next boot then has to guess at. Every
/// step is also idempotent (`IF NOT EXISTS`, column-presence
/// checks), so retrying after the cause is fixed converges.
///
/// The one step outside this transaction is the
/// `node_inbound` AUTOINCREMENT rebuild: SQLite's recommended
/// table-rebuild procedure needs `PRAGMA foreign_keys = OFF`
/// set *outside* a transaction, and it runs its own
/// transaction with rollback (see
/// `ensure_inbound_autoincrement`), so it runs after the
/// main transaction commits. Its failure is non-fatal by
/// design (warn + legacy table intact) and never leaves the
/// main migration half-applied.
fn migrate_schema(conn: &Connection) -> Result<()> {
    if !conn.is_autocommit() {
        // Already inside a caller's transaction: that
        // transaction owns atomicity. The AUTOINCREMENT
        // rebuild cannot run here (it must toggle
        // foreign_keys outside a transaction) and skips
        // itself with a warning, as before.
        migrate_schema_steps(conn)?;
        ensure_inbound_autoincrement(conn)?;
        return Ok(());
    }
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let steps = migrate_schema_steps(conn);
    match steps {
        Ok(()) => {
            if let Err(e) = conn.execute_batch("COMMIT;") {
                // A failed COMMIT can leave the transaction
                // open; roll back so the pooled connection
                // never returns to the pool mid-transaction.
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e.into());
            }
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }
    ensure_inbound_autoincrement(conn)
}

fn migrate_schema_steps(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS "user" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL UNIQUE,
    pwd TEXT NOT NULL,
    role_id INTEGER NOT NULL DEFAULT 1,
    exp_time INTEGER NOT NULL DEFAULT 0,
    flow INTEGER NOT NULL DEFAULT 0,
    flow_mib INTEGER NOT NULL DEFAULT 0,
    in_flow INTEGER NOT NULL DEFAULT 0,
    out_flow INTEGER NOT NULL DEFAULT 0,
    flow_reset_time INTEGER NOT NULL DEFAULT 0,
    flow_reset_at INTEGER NOT NULL DEFAULT 0,
    num INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER,
    status INTEGER NOT NULL DEFAULT 1,
    password_changed_at INTEGER NOT NULL DEFAULT 0,
    token_version INTEGER NOT NULL DEFAULT 0,
    max_conn INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS node (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    remark TEXT,
    expiry_time INTEGER,
    renewal_cycle TEXT,
    secret TEXT NOT NULL UNIQUE,
    server_ip TEXT NOT NULL,
    server_ip_v4 TEXT,
    server_ip_v6 TEXT,
    extra_ips TEXT,
    port TEXT NOT NULL DEFAULT '1000-65535',
    interface_name TEXT,
    version TEXT,
    http INTEGER NOT NULL DEFAULT 0,
    tls INTEGER NOT NULL DEFAULT 0,
    socks INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER,
    status INTEGER NOT NULL DEFAULT 0,
    tcp_listen_addr TEXT NOT NULL DEFAULT '[::]',
    udp_listen_addr TEXT NOT NULL DEFAULT '[::]',
    inx INTEGER NOT NULL DEFAULT 0,
    is_remote INTEGER NOT NULL DEFAULT 0,
    forward_mode TEXT NOT NULL DEFAULT 'agent',
    remote_url TEXT,
    remote_token TEXT,
    remote_config TEXT,
    expiry_reminder_dismissed INTEGER NOT NULL DEFAULT 0,
    latency_targets TEXT NOT NULL DEFAULT '',
    notify_events TEXT NOT NULL DEFAULT '',
    nft_error TEXT NOT NULL DEFAULT '',
    nft_generation TEXT NOT NULL DEFAULT '',
    host_os TEXT NOT NULL DEFAULT '',
    host_kernel TEXT NOT NULL DEFAULT '',
    host_arch TEXT NOT NULL DEFAULT '',
    host_cpu_name TEXT NOT NULL DEFAULT '',
    host_virtualization TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    region_detected TEXT NOT NULL DEFAULT '',
    region_detected_from TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    public_note TEXT NOT NULL DEFAULT '',
    status_visible INTEGER NOT NULL DEFAULT 1,
    price REAL NOT NULL DEFAULT 0,
    currency TEXT NOT NULL DEFAULT 'CNY',
    traffic_quota_gb INTEGER NOT NULL DEFAULT 0,
    traffic_calc TEXT NOT NULL DEFAULT '',
    traffic_reset_day INTEGER NOT NULL DEFAULT 0,
    traffic_adjust_up INTEGER NOT NULL DEFAULT 0,
    traffic_adjust_down INTEGER NOT NULL DEFAULT 0,
    traffic_adjust_period INTEGER NOT NULL DEFAULT 0,
    key_id TEXT NOT NULL DEFAULT '',
    download_via_panel INTEGER NOT NULL DEFAULT 0,
    allow_private_targets INTEGER NOT NULL DEFAULT 0,
    probe_port INTEGER NOT NULL DEFAULT 0,
    listen_ports TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS tunnel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    traffic_ratio REAL NOT NULL DEFAULT 1.0,
    type INTEGER NOT NULL DEFAULT 1,
    protocol TEXT NOT NULL DEFAULT 'nft',
    flow INTEGER NOT NULL DEFAULT 1,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    status INTEGER NOT NULL DEFAULT 1,
    in_ip TEXT,
    inx INTEGER NOT NULL DEFAULT 0,
    ip_preference TEXT NOT NULL DEFAULT '',
    probe_target_host TEXT NOT NULL DEFAULT '',
    probe_target_port INTEGER NOT NULL DEFAULT 0,
    engine TEXT NOT NULL DEFAULT 'nft',
    hop_source_restrict INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS chain_tunnel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_id INTEGER NOT NULL,
    chain_type TEXT NOT NULL,
    node_id INTEGER NOT NULL,
    port INTEGER,
    strategy TEXT,
    inx INTEGER,
    protocol TEXT,
    connect_ip TEXT
);

CREATE TABLE IF NOT EXISTS forward (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    user_name TEXT NOT NULL,
    name TEXT NOT NULL,
    tunnel_id INTEGER NOT NULL,
    remote_addr TEXT NOT NULL,
    strategy TEXT NOT NULL DEFAULT 'fifo',
    in_flow INTEGER NOT NULL DEFAULT 0,
    out_flow INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    status INTEGER NOT NULL DEFAULT 1,
    paused_reason TEXT NOT NULL DEFAULT '',
    inx INTEGER NOT NULL DEFAULT 0,
    speed_id INTEGER,
    max_conn INTEGER NOT NULL DEFAULT 0,
    ip_max_conn INTEGER NOT NULL DEFAULT 0,
    ip_speed_id INTEGER,
    proxy_protocol INTEGER NOT NULL DEFAULT 0,
    proxy_protocol_receive INTEGER NOT NULL DEFAULT 0,
    proxy_protocol_send INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS forward_port (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    forward_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    port INTEGER NOT NULL,
    in_ip TEXT,
    hop_index INTEGER NOT NULL DEFAULT 0,
    target_addr TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS nft_rule_binding (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    forward_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    in_port INTEGER NOT NULL,
    protocols TEXT NOT NULL DEFAULT 'tcp,udp',
    target_addr TEXT NOT NULL,
    bind_ip TEXT NOT NULL DEFAULT '',
    rule_hash TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    last_error TEXT NOT NULL DEFAULT '',
    applied_time INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    UNIQUE(forward_id, node_id)
);

-- Durable unblock requests queued when a forward resume/reset cannot
-- reach its node (offline or transport failure). Replayed on reconnect
-- so the agent's quota-blocked port set converges with the DB status.
CREATE TABLE IF NOT EXISTS forward_unblock_pending (
    forward_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    port INTEGER NOT NULL,
    created_time INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (forward_id, node_id, port)
);

CREATE TABLE IF NOT EXISTS nft_counter_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    forward_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    rule_hash TEXT NOT NULL DEFAULT '',
    bytes INTEGER NOT NULL DEFAULT 0,
    packets INTEGER NOT NULL DEFAULT 0,
    collected_time INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    UNIQUE(node_id, forward_id, protocol, direction)
);

CREATE TABLE IF NOT EXISTS user_tunnel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    tunnel_id INTEGER NOT NULL,
    speed_id INTEGER,
    num INTEGER NOT NULL DEFAULT 0,
    flow INTEGER NOT NULL DEFAULT 0,
    flow_mib INTEGER NOT NULL DEFAULT 0,
    in_flow INTEGER NOT NULL DEFAULT 0,
    out_flow INTEGER NOT NULL DEFAULT 0,
    flow_reset_time INTEGER NOT NULL DEFAULT 0,
    flow_reset_at INTEGER NOT NULL DEFAULT 0,
    exp_time INTEGER NOT NULL DEFAULT 0,
    status INTEGER NOT NULL DEFAULT 1,
    UNIQUE(user_id, tunnel_id)
);

CREATE TABLE IF NOT EXISTS speed_limit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    speed INTEGER NOT NULL,
    tunnel_id INTEGER,
    tunnel_name TEXT,
    created_time INTEGER NOT NULL,
    updated_time INTEGER,
    status INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS statistics_flow (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    flow INTEGER NOT NULL,
    total_flow INTEGER NOT NULL,
    time TEXT NOT NULL,
    created_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnel_group (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    status INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS user_group (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    status INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS tunnel_group_tunnel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_group_id INTEGER NOT NULL,
    tunnel_id INTEGER NOT NULL,
    created_time INTEGER NOT NULL,
    UNIQUE(tunnel_group_id, tunnel_id)
);

CREATE TABLE IF NOT EXISTS user_group_user (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_group_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    created_time INTEGER NOT NULL,
    UNIQUE(user_group_id, user_id)
);

CREATE TABLE IF NOT EXISTS group_permission (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_group_id INTEGER NOT NULL,
    tunnel_group_id INTEGER NOT NULL,
    created_time INTEGER NOT NULL,
    UNIQUE(user_group_id, tunnel_group_id)
);

CREATE TABLE IF NOT EXISTS vite_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    value TEXT NOT NULL,
    time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS gist_backup_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_enc TEXT NOT NULL DEFAULT '',
    password_enc TEXT NOT NULL DEFAULT '',
    gist_id TEXT NOT NULL DEFAULT '',
    gist_url TEXT NOT NULL DEFAULT '',
    interval_hours INTEGER NOT NULL DEFAULT 0,
    secret_version INTEGER NOT NULL DEFAULT 0,
    last_at INTEGER NOT NULL DEFAULT 0,
    last_upload INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_content_hash TEXT NOT NULL DEFAULT '',
    updated_time INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS announcement (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_time INTEGER NOT NULL,
    updated_time INTEGER
);

CREATE TABLE IF NOT EXISTS node_kernel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    kernel_type TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT 'latest',
    installed_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    last_error TEXT NOT NULL DEFAULT '',
    config_hash TEXT NOT NULL DEFAULT '',
    applied_hash TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    binary_version TEXT NOT NULL DEFAULT '',
    deprecation_warnings TEXT NOT NULL DEFAULT '',
    deprecation_notified TEXT NOT NULL DEFAULT '',
    version_risk_confirmed_for TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    UNIQUE(node_id, kernel_type)
);

CREATE TABLE IF NOT EXISTS node_inbound (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kernel_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    listen TEXT NOT NULL DEFAULT '::',
    port INTEGER NOT NULL,
    transport TEXT NOT NULL DEFAULT '',
    security TEXT NOT NULL DEFAULT '',
    settings TEXT NOT NULL DEFAULT '',
    extra TEXT NOT NULL DEFAULT '',
    share_address_mode TEXT NOT NULL DEFAULT 'auto',
    share_host TEXT NOT NULL DEFAULT '',
    share_port INTEGER NOT NULL DEFAULT 0,
    mux_port INTEGER NOT NULL DEFAULT 0,
    remark TEXT NOT NULL DEFAULT '',
    relay_only INTEGER NOT NULL DEFAULT 0,
    accept_proxy_protocol INTEGER NOT NULL DEFAULT 0,
    relay_whitelist INTEGER NOT NULL DEFAULT 0,
    whitelist_extra TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    inx INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    source_id INTEGER NOT NULL DEFAULT 0,
    external INTEGER NOT NULL DEFAULT 0,
    source_order INTEGER NOT NULL DEFAULT 0,
    imported_name TEXT NOT NULL DEFAULT '',
    outbound_id INTEGER NOT NULL DEFAULT 0,
    split_rules TEXT NOT NULL DEFAULT '',
    default_block INTEGER NOT NULL DEFAULT 0,
    rate_up_mbps INTEGER NOT NULL DEFAULT 0,
    rate_down_mbps INTEGER NOT NULL DEFAULT 0,
    outbound_ip_strategy TEXT NOT NULL DEFAULT 'auto',
    tags TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS node_port_mux (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 0,
    listen TEXT NOT NULL DEFAULT '::',
    port INTEGER NOT NULL DEFAULT 443,
    rules TEXT NOT NULL DEFAULT '',
    fallback_target TEXT NOT NULL DEFAULT '',
    fallback_proxy INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'stopped',
    last_error TEXT NOT NULL DEFAULT '',
    config_hash TEXT NOT NULL DEFAULT '',
    applied_hash TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_firewall (
    node_id INTEGER PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    confirmed INTEGER NOT NULL DEFAULT 0,
    config_json TEXT NOT NULL DEFAULT '{}',
    pending_config_json TEXT NOT NULL DEFAULT '',
    pending_expires_at INTEGER NOT NULL DEFAULT 0,
    last_applied_hash TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    updated_time INTEGER NOT NULL DEFAULT 0,
    ssh_key_login_confirmed INTEGER NOT NULL DEFAULT 0,
    ssh_key_login_confirmed_ports TEXT NOT NULL DEFAULT '',
    ssh_key_login_confirmed_fingerprint TEXT NOT NULL DEFAULT '',
    ssh_key_login_confirmed_at INTEGER NOT NULL DEFAULT 0,
    warning_acks_json TEXT NOT NULL DEFAULT '',
    last_warnings_json TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS node_inbound_counter (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inbound_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    epoch TEXT NOT NULL DEFAULT '',
    bytes INTEGER NOT NULL DEFAULT 0,
    updated_time INTEGER NOT NULL,
    UNIQUE(inbound_id, protocol, direction)
);

CREATE TABLE IF NOT EXISTS inbound_probe_result (
    inbound_id INTEGER PRIMARY KEY,
    ok INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL,
    loss_pct REAL,
    error TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS node_inbound_relay (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inbound_id INTEGER NOT NULL,
    forward_id INTEGER NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    share_host TEXT NOT NULL DEFAULT '',
    managed INTEGER NOT NULL DEFAULT 1,
    direct_inbound INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS remote_source (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    interval_hours INTEGER NOT NULL DEFAULT 0,
    relay_only INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'url',
    role TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    last_fetch INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    node_count INTEGER NOT NULL DEFAULT 0,
    userinfo TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'share',
    token TEXT NOT NULL UNIQUE,
    uuid TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    source_all INTEGER NOT NULL DEFAULT 0,
    inbound_ids TEXT NOT NULL DEFAULT '',
    source_ids TEXT NOT NULL DEFAULT '',
    group_ids TEXT NOT NULL DEFAULT '',
    options TEXT NOT NULL DEFAULT '',
    expire_time INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    applied_active INTEGER NOT NULL DEFAULT 0,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    traffic_limit INTEGER NOT NULL DEFAULT 0,
    reset_day INTEGER NOT NULL DEFAULT 0,
    traffic_reset_time INTEGER NOT NULL DEFAULT 0,
    traffic_since INTEGER NOT NULL DEFAULT 0,
    max_online_ips INTEGER NOT NULL DEFAULT 0,
    ip_action TEXT NOT NULL DEFAULT '',
    ip_suspend_minutes INTEGER NOT NULL DEFAULT 0,
    ip_suspended_until INTEGER NOT NULL DEFAULT 0,
    max_pull_ips INTEGER NOT NULL DEFAULT 0,
    remark TEXT NOT NULL DEFAULT '',
    pinned INTEGER NOT NULL DEFAULT 0,
    group_name TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '',
    user_id INTEGER NOT NULL DEFAULT 0,
    inx INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription_pull_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT '',
    blocked INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_group (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    source_all INTEGER NOT NULL DEFAULT 0,
    inbound_ids TEXT NOT NULL DEFAULT '',
    source_ids TEXT NOT NULL DEFAULT '',
    options TEXT NOT NULL DEFAULT '',
    inx INTEGER NOT NULL DEFAULT 0,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription_counter (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    subscription_id INTEGER NOT NULL,
    direction TEXT NOT NULL,
    epoch TEXT NOT NULL DEFAULT '',
    bytes INTEGER NOT NULL DEFAULT 0,
    updated_time INTEGER NOT NULL DEFAULT 0,
    UNIQUE(node_id, subscription_id, direction)
);

CREATE TABLE IF NOT EXISTS subscription_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_minutes INTEGER NOT NULL DEFAULT 15,
    subscription_id INTEGER NOT NULL,
    hour INTEGER NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    UNIQUE(subscription_id, hour)
);

CREATE TABLE IF NOT EXISTS subscription_template (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    builder_config TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    last_fetch INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_uptime (
    node_id INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    samples INTEGER NOT NULL DEFAULT 0,
    up INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(node_id, bucket)
);

CREATE TABLE IF NOT EXISTS node_traffic_baseline (
    node_id INTEGER PRIMARY KEY,
    in_bytes INTEGER NOT NULL DEFAULT 0,
    out_bytes INTEGER NOT NULL DEFAULT 0,
    uptime INTEGER NOT NULL DEFAULT 0,
    timestamp INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS node_traffic_sample (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    in_bytes INTEGER NOT NULL DEFAULT 0,
    out_bytes INTEGER NOT NULL DEFAULT 0,
    UNIQUE(node_id, bucket)
);

CREATE TABLE IF NOT EXISTS node_metric (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    timestamp INTEGER NOT NULL,
    cpu_usage REAL NOT NULL DEFAULT 0,
    memory_usage REAL NOT NULL DEFAULT 0,
    disk_usage REAL NOT NULL DEFAULT 0,
    net_in_bytes INTEGER NOT NULL DEFAULT 0,
    net_out_bytes INTEGER NOT NULL DEFAULT 0,
    net_in_speed INTEGER NOT NULL DEFAULT 0,
    net_out_speed INTEGER NOT NULL DEFAULT 0,
    load1 REAL NOT NULL DEFAULT 0,
    load5 REAL NOT NULL DEFAULT 0,
    load15 REAL NOT NULL DEFAULT 0,
    tcp_conns INTEGER NOT NULL DEFAULT 0,
    udp_conns INTEGER NOT NULL DEFAULT 0,
    uptime INTEGER NOT NULL DEFAULT 0,
    swap_usage REAL NOT NULL DEFAULT 0,
    process_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS node_latency_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    point_name TEXT NOT NULL,
    latency_ms REAL NOT NULL DEFAULT 0,
    loss_pct REAL NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    route TEXT NOT NULL DEFAULT '',
    route_v6 TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS node_route (
    node_id INTEGER PRIMARY KEY,
    data TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS monitor_service (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    target TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 0,
    interval_sec INTEGER NOT NULL DEFAULT 60,
    timeout_sec INTEGER NOT NULL DEFAULT 5,
    node_id INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_result (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL DEFAULT 0,
    success INTEGER NOT NULL DEFAULT 1,
    latency_ms REAL NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnel_entry_failover (
    tunnel_id INTEGER PRIMARY KEY,
    domain TEXT NOT NULL,
    zone_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    api_token TEXT NOT NULL,
    port INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnel_quality (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_id INTEGER NOT NULL,
    entry_to_exit_latency REAL NOT NULL DEFAULT 0,
    exit_to_bing_latency REAL NOT NULL DEFAULT 0,
    entry_to_exit_loss REAL NOT NULL DEFAULT 0,
    exit_to_bing_loss REAL NOT NULL DEFAULT 0,
    probe_target_host TEXT NOT NULL DEFAULT '',
    probe_target_port INTEGER NOT NULL DEFAULT 443,
    success INTEGER NOT NULL DEFAULT 1,
    error_message TEXT NOT NULL DEFAULT '',
    timestamp INTEGER NOT NULL
);

-- Legacy topology segment samples: table kept so existing databases
-- upgrade in place; nothing reads or writes it anymore.
CREATE TABLE IF NOT EXISTS link_measurement (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    link_key TEXT NOT NULL,
    tunnel_id INTEGER NOT NULL DEFAULT 0,
    from_node_id INTEGER NOT NULL DEFAULT 0,
    to_label TEXT NOT NULL DEFAULT '',
    latency_ms REAL NOT NULL DEFAULT 0,
    loss_pct REAL NOT NULL DEFAULT 0,
    success INTEGER NOT NULL DEFAULT 1,
    timestamp INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnel_metric (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tunnel_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL DEFAULT 0,
    timestamp INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    connections INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_github (
    user_id INTEGER PRIMARY KEY,
    github_id INTEGER NOT NULL UNIQUE,
    login TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_passkey (
    credential_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_totp (
    user_id INTEGER PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    secret_enc TEXT NOT NULL DEFAULT '',
    pending_secret_enc TEXT NOT NULL DEFAULT '',
    pending_expires_at INTEGER NOT NULL DEFAULT 0,
    last_used_step INTEGER NOT NULL DEFAULT -1,
    recovery_hashes TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    actor_id INTEGER NOT NULL DEFAULT 0,
    actor_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS login_lockout (
    key_hash TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until_ms INTEGER NOT NULL DEFAULT 0,
    last_failure_ms INTEGER NOT NULL DEFAULT 0
);

-- Pending agent uninstalls for deleted nodes (see
-- pending_uninstall.rs): the node secret, master-key encrypted,
-- so a reconnecting agent can be authenticated and told to
-- uninstall itself instead of getting 403 forever.
CREATE TABLE IF NOT EXISTS pending_agent_uninstall (
    node_id INTEGER PRIMARY KEY,
    key_id TEXT NOT NULL,
    secret_enc TEXT NOT NULL,
    created_time INTEGER NOT NULL,
    last_attempt_time INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_agent_uninstall_key_id
    ON pending_agent_uninstall(key_id);

-- Pending old-agent teardown tombstones (delete without uninstall,
-- switch to external, secret rotation): authenticate the old secret
-- on reconnect just long enough to clear its managed rules/processes.
CREATE TABLE IF NOT EXISTS pending_agent_teardown (
    node_id INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    secret_enc TEXT NOT NULL,
    kernel_types TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    last_attempt_time INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_agent_teardown_key_id
    ON pending_agent_teardown(key_id);

-- Upgrade-all agent batches (see routes/upgrade_batch.rs): the
-- batch row plus one item per node, persisted so a panel restart
-- can honestly mark an unfinished batch interrupted instead of
-- losing it. External (no-agent) nodes are recorded for display
-- with counted = 0 and never enter the progress denominator.
CREATE TABLE IF NOT EXISTS agent_upgrade_batch (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_version TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'stable',
    panel_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    panel_node_id INTEGER,
    panel_identification TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_by_id INTEGER NOT NULL DEFAULT 0,
    created_by_name TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    updated_time INTEGER NOT NULL,
    finished_time INTEGER
);

CREATE TABLE IF NOT EXISTS agent_upgrade_batch_item (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    from_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'waiting',
    reason TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    seq INTEGER NOT NULL DEFAULT 0,
    is_panel INTEGER NOT NULL DEFAULT 0,
    counted INTEGER NOT NULL DEFAULT 1,
    attempts INTEGER NOT NULL DEFAULT 0,
    started_time INTEGER,
    finished_time INTEGER,
    UNIQUE(batch_id, node_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_upgrade_batch_item_batch
    ON agent_upgrade_batch_item(batch_id, seq);

-- Managed one-shot iperf3 bandwidth tests (see routes/iperf.rs):
-- one row per task, doubling as the history record. Active rows
-- (pending/server_ready/running) also drive the temporary
-- source-restricted firewall managed-port on the target node:
-- collect_managed_ports_for_node reads them, so reaching a
-- terminal status + one firewall sync reclaims the opening.
-- Results never count toward user/node traffic quotas.
CREATE TABLE IF NOT EXISTS iperf_task (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_node_id INTEGER NOT NULL,
    target_node_id INTEGER NOT NULL,
    source_name TEXT NOT NULL DEFAULT '',
    target_name TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT 'upload',
    protocol TEXT NOT NULL DEFAULT 'tcp',
    duration_secs INTEGER NOT NULL DEFAULT 10,
    parallel INTEGER NOT NULL DEFAULT 1,
    udp_bandwidth_mbps INTEGER NOT NULL DEFAULT 0,
    ip_version TEXT NOT NULL DEFAULT 'auto',
    target_host TEXT NOT NULL DEFAULT '',
    source_ips TEXT NOT NULL DEFAULT '[]',
    port INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    error TEXT NOT NULL DEFAULT '',
    warning TEXT NOT NULL DEFAULT '',
    sent_mbps REAL,
    received_mbps REAL,
    sent_bytes INTEGER,
    received_bytes INTEGER,
    retransmits INTEGER,
    jitter_ms REAL,
    lost_percent REAL,
    lost_packets INTEGER,
    packets INTEGER,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_by_id INTEGER NOT NULL DEFAULT 0,
    created_by_name TEXT NOT NULL DEFAULT '',
    created_time INTEGER NOT NULL,
    started_time INTEGER,
    finished_time INTEGER,
    -- Runner heartbeat (ms): stale回收 keys off this, not
    -- created_time, so a legitimate long prepare phase is never
    -- mistaken for a panel-restart leftover.
    updated_time INTEGER,
    -- Admin confirmed the unprotected-exposure warning at
    -- create. The runner re-gates firewall protection right
    -- before the server starts: becoming unprotected after
    -- create without this confirmation fails the task.
    confirm_unprotected INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_iperf_task_source_time
    ON iperf_task(source_node_id, created_time);
CREATE INDEX IF NOT EXISTS idx_iperf_task_target_time
    ON iperf_task(target_node_id, created_time);
CREATE INDEX IF NOT EXISTS idx_iperf_task_status
    ON iperf_task(status, created_time);
-- Latest-done-per-pair lookups (topology iperf edges on rc).
CREATE INDEX IF NOT EXISTS idx_iperf_task_status_finished
    ON iperf_task(status, finished_time DESC, id DESC);

CREATE TABLE IF NOT EXISTS ws_handshake_replay (
    node_id INTEGER NOT NULL,
    ts_ms INTEGER NOT NULL,
    mac TEXT NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, ts_ms, mac)
);

CREATE TABLE IF NOT EXISTS ws_message_replay (
    node_id INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_node_metric_node_ts ON node_metric(node_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_ws_handshake_seen ON ws_handshake_replay(seen_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_ws_message_seen ON ws_message_replay(seen_at);
CREATE INDEX IF NOT EXISTS idx_node_latency_hist_node_ts ON node_latency_history(node_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_monitor_result_srv_ts ON monitor_result(service_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_sub_pull_log_sub_ts ON subscription_pull_log(subscription_id, created_time);
CREATE INDEX IF NOT EXISTS idx_forward_user ON forward(user_id);
CREATE INDEX IF NOT EXISTS idx_forward_tunnel ON forward(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_tunnel_quality_tid_ts ON tunnel_quality(tunnel_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_link_measurement_key_ts ON link_measurement(link_key, timestamp);
CREATE INDEX IF NOT EXISTS idx_link_measurement_ts ON link_measurement(timestamp);
CREATE INDEX IF NOT EXISTS idx_tunnel_metric_tid_ts ON tunnel_metric(tunnel_id, timestamp);
CREATE UNIQUE INDEX IF NOT EXISTS idx_forward_port_node_port ON forward_port(node_id, port);
CREATE INDEX IF NOT EXISTS idx_node_metric_ts ON node_metric(timestamp);
CREATE INDEX IF NOT EXISTS idx_sub_pull_log_ts ON subscription_pull_log(created_time);
CREATE INDEX IF NOT EXISTS idx_monitor_result_ts ON monitor_result(checked_at);
CREATE INDEX IF NOT EXISTS idx_tunnel_quality_ts ON tunnel_quality(timestamp);
CREATE INDEX IF NOT EXISTS idx_tunnel_metric_ts ON tunnel_metric(timestamp);
CREATE INDEX IF NOT EXISTS idx_node_latency_hist_ts ON node_latency_history(checked_at);
CREATE INDEX IF NOT EXISTS idx_node_uptime_bucket ON node_uptime(bucket);
CREATE INDEX IF NOT EXISTS idx_node_traffic_sample_bucket ON node_traffic_sample(bucket);
CREATE INDEX IF NOT EXISTS idx_node_traffic_sample_node_bucket ON node_traffic_sample(node_id, bucket);
CREATE INDEX IF NOT EXISTS idx_node_latency_hist_node_point_ts ON node_latency_history(node_id, point_name, checked_at);
CREATE INDEX IF NOT EXISTS idx_sub_traffic_hour ON subscription_traffic(hour);
CREATE INDEX IF NOT EXISTS idx_stats_flow_created_ts ON statistics_flow(created_time);
CREATE INDEX IF NOT EXISTS idx_stats_flow_user_time ON statistics_flow(user_id, time);
CREATE INDEX IF NOT EXISTS idx_chain_tunnel_tid ON chain_tunnel(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_node_inbound_kid ON node_inbound(kernel_id);
CREATE INDEX IF NOT EXISTS idx_node_inbound_nid ON node_inbound(node_id);
CREATE INDEX IF NOT EXISTS idx_node_inbound_sid ON node_inbound(source_id);
CREATE INDEX IF NOT EXISTS idx_node_inbound_relay_ib ON node_inbound_relay(inbound_id);
CREATE INDEX IF NOT EXISTS idx_subscription_uid ON subscription(user_id);
CREATE INDEX IF NOT EXISTS idx_tunnel_quality_tid_id ON tunnel_quality(tunnel_id, id);
CREATE INDEX IF NOT EXISTS idx_monitor_result_sid_id ON monitor_result(service_id, id);
CREATE INDEX IF NOT EXISTS idx_nft_rule_binding_nid ON nft_rule_binding(node_id);
CREATE INDEX IF NOT EXISTS idx_nft_counter_state_fid ON nft_counter_state(forward_id);
CREATE INDEX IF NOT EXISTS idx_sub_counter_sid ON subscription_counter(subscription_id);
CREATE INDEX IF NOT EXISTS idx_user_tunnel_tid ON user_tunnel(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_chain_tunnel_nid ON chain_tunnel(node_id);
CREATE INDEX IF NOT EXISTS idx_sub_pull_log_sid_id ON subscription_pull_log(subscription_id, id);
CREATE INDEX IF NOT EXISTS idx_user_passkey_uid ON user_passkey(user_id);
        "#,
    )?;
    ensure_forward_port_columns(conn)?;
    ensure_forward_columns(conn)?;
    ensure_tunnel_columns(conn)?;
    ensure_relay_columns(conn)?;
    ensure_node_metric_columns(conn)?;
    ensure_failover_columns(conn)?;
    ensure_node_columns(conn)?;
    stamp_legacy_traffic_adjust(conn)?;
    ensure_user_columns(conn)?;
    ensure_inbound_external_column(conn)?;
    ensure_iperf_task_columns(conn)?;
    ensure_node_kernel_columns(conn)?;
    ensure_node_firewall_columns(conn)?;
    ensure_subscription_render_generation(conn)?;
    // ensure_inbound_autoincrement runs after this
    // transaction commits (see migrate_schema).
    repair_invalid_ss2022_inbounds(conn)?;
    // Probe-point entity migration: creates probe_point /
    // node_probe_custom / node_probe_point, imports the legacy
    // latency_targets JSON pool + per-node selections once
    // (marker-guarded, idempotent), and backfills
    // node_latency_history.point_id. Inside this transaction, so
    // a failure rolls the whole schema migration back.
    crate::probe_point::migrate_legacy(conn, Utc::now().timestamp_millis())?;
    Ok(())
}

/// Global generation counter bumped by SQLite triggers whenever any
/// table feeding subscription rendering changes. Used to invalidate the
/// in-process rendered-subscription cache without hooking every route.
fn ensure_subscription_render_generation(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cache_generation (
             name TEXT PRIMARY KEY,
             version INTEGER NOT NULL DEFAULT 0
         );
         INSERT OR IGNORE INTO cache_generation (name, version)
         VALUES ('subscription_render', 0);",
    )?;
    for (table, sql_name) in [
        ("node", "node"),
        ("node_inbound", "node_inbound"),
        ("node_inbound_relay", "node_inbound_relay"),
        ("forward", "forward"),
        ("forward_port", "forward_port"),
        ("tunnel", "tunnel"),
        ("chain_tunnel", "chain_tunnel"),
        ("node_group", "node_group"),
        ("subscription", "subscription"),
        ("subscription_template", "subscription_template"),
        ("remote_source", "remote_source"),
        ("vite_config", "vite_config"),
        ("user", "\"user\""),
    ] {
        for (suffix, event) in [("ai", "INSERT"), ("au", "UPDATE"), ("ad", "DELETE")] {
            let sql = format!(
                "CREATE TRIGGER IF NOT EXISTS trg_subrender_{suffix}_{table} AFTER {event} ON {sql_name} BEGIN UPDATE cache_generation SET version = version + 1 WHERE name = 'subscription_render'; END;"
            );
            conn.execute_batch(&sql)?;
        }
    }
    Ok(())
}

/// Swap/process columns for the status-page history; pre-existing
/// rows keep the 0 default and average in as 0.
/// Traffic corrections entered before period tracking have
/// traffic_adjust_period = 0. Stamp them with the current billing
/// cycle so they keep applying this period and expire at the next
/// rollover (see routes::helpers::effective_traffic_adjust).
/// Idempotent: only unstamped non-zero corrections are touched.
fn stamp_legacy_traffic_adjust(conn: &Connection) -> Result<()> {
    use chrono::Datelike;
    let rows: Vec<(i64, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT id, COALESCE(traffic_reset_day, 0) FROM node
             WHERE COALESCE(traffic_adjust_period, 0) = 0
               AND (COALESCE(traffic_adjust_up, 0) != 0
                    OR COALESCE(traffic_adjust_down, 0) != 0)",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
            .flatten()
            .collect();
        rows
    };
    if rows.is_empty() {
        return Ok(());
    }
    // Same cycle-start computation as routes::helpers::
    // billing_cycle_start_sec (kept local to avoid a db -> routes dep).
    let cycle_start = |reset_day: i64| -> i64 {
        let today = Utc::now().date_naive();
        let target_day = if reset_day <= 0 {
            1
        } else {
            reset_day.min(31) as u32
        };
        let days_in_month = |y: i32, m: u32| -> u32 {
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            chrono::NaiveDate::from_ymd_opt(ny, nm, 1)
                .and_then(|d| d.pred_opt())
                .map(|d| d.day())
                .unwrap_or(28)
        };
        let cur_eff = target_day.min(days_in_month(today.year(), today.month()));
        let start_date = if today.day() >= cur_eff {
            chrono::NaiveDate::from_ymd_opt(today.year(), today.month(), cur_eff)
                .unwrap_or(today)
        } else {
            let (py, pm) = if today.month() == 1 {
                (today.year() - 1, 12)
            } else {
                (today.year(), today.month() - 1)
            };
            let prev_eff = target_day.min(days_in_month(py, pm));
            chrono::NaiveDate::from_ymd_opt(py, pm, prev_eff).unwrap_or(today)
        };
        start_date
            .and_hms_opt(0, 0, 0)
            .map(|dt| dt.and_utc().timestamp())
            .unwrap_or(0)
    };
    for (id, reset_day) in rows {
        conn.execute(
            "UPDATE node SET traffic_adjust_period = ?1 WHERE id = ?2",
            params![cycle_start(reset_day), id],
        )?;
    }
    Ok(())
}

/// Kernel-prevention batch 2 columns on node_kernel:
/// - binary_version: agent-measured binary version ("unknown" when
///   the probe failed, "" when an old agent never reported).
/// - deprecation_warnings: JSON array of agent-parsed deprecation
///   warnings currently reported for this kernel.
/// - deprecation_notified: JSON array of "version|feature" keys
///   already notified, so panel/agent restarts never re-notify.
/// - version_risk_confirmed_for: the exact desired version an admin
///   explicitly confirmed despite exceeding the verified maximum /
///   being a prerelease. Rows that predate the gate are
///   grandfather-confirmed for their stored version at migration
///   time (stock over-maximum installs keep syncing, prompt-only in
///   the UI — never torn down); import/restore deliberately does
///   not carry confirmation, so a restored over-maximum version
///   needs a fresh explicit confirmation before it syncs.
/// Manual SSH key-login confirmation columns on node_firewall:
/// an admin assertion (only accepted while the agent cannot
/// detect sshd auth) that SSH is key-only, bound to the SSH
/// port set (JSON array) and source-rule fingerprint recorded
/// at confirmation time. A port-set or SSH source-rule change
/// invalidates it at read time; detecting password login
/// clears it. Backup export/import does not carry these
/// columns, so a restored node re-prompts.
fn ensure_node_firewall_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(node_firewall)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if cols.is_empty() {
        return Ok(());
    }
    for (name, ddl) in [
        ("ssh_key_login_confirmed", "INTEGER NOT NULL DEFAULT 0"),
        ("ssh_key_login_confirmed_ports", "TEXT NOT NULL DEFAULT ''"),
        (
            "ssh_key_login_confirmed_fingerprint",
            "TEXT NOT NULL DEFAULT ''",
        ),
        ("ssh_key_login_confirmed_at", "INTEGER NOT NULL DEFAULT 0"),
        // Warning acknowledgement + snapshot columns:
        // warning_acks_json is the operator's per-warning
        // "已知悉" list ([{kind, fingerprint, ackedAt}]);
        // last_warnings_json is the last computed structured
        // risk-warning set, so the node-list badge can tell
        // unacknowledged warnings from real errors without
        // probing every node. Backup export/import does not
        // carry either; a restored node re-prompts.
        ("warning_acks_json", "TEXT NOT NULL DEFAULT ''"),
        ("last_warnings_json", "TEXT NOT NULL DEFAULT ''"),
    ] {
        if !cols.iter().any(|c| c == name) {
            conn.execute(
                &format!("ALTER TABLE node_firewall ADD COLUMN {name} {ddl}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn ensure_node_kernel_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(node_kernel)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if cols.is_empty() {
        return Ok(());
    }
    let mut added_confirm = false;
    for name in [
        "binary_version",
        "deprecation_warnings",
        "deprecation_notified",
        "version_risk_confirmed_for",
    ] {
        if !cols.iter().any(|c| c == name) {
            conn.execute(
                &format!(
                    "ALTER TABLE node_kernel ADD COLUMN {name} TEXT NOT NULL DEFAULT ''"
                ),
                [],
            )?;
            if name == "version_risk_confirmed_for" {
                added_confirm = true;
            }
        }
    }
    if added_confirm {
        // Grandfather pre-gate rows exactly once (the column did not
        // exist before this migration): confirm each stored desired
        // version as-is. Later version changes go through the gate.
        conn.execute(
            "UPDATE node_kernel SET version_risk_confirmed_for = version
             WHERE version_risk_confirmed_for = ''",
            [],
        )?;
    }
    Ok(())
}

fn ensure_iperf_task_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(iperf_task)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.is_empty() && !cols.iter().any(|c| c == "updated_time") {
        conn.execute("ALTER TABLE iperf_task ADD COLUMN updated_time INTEGER", [])?;
    }
    if !cols.is_empty() && !cols.iter().any(|c| c == "confirm_unprotected") {
        conn.execute(
            "ALTER TABLE iperf_task ADD COLUMN confirm_unprotected INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

fn ensure_node_metric_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(node_metric)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    for (name, ddl) in [
        ("swap_usage", "REAL NOT NULL DEFAULT 0"),
        ("process_count", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        if !cols.iter().any(|c| c == name) {
            conn.execute(
                &format!("ALTER TABLE node_metric ADD COLUMN {name} {ddl}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn ensure_failover_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(tunnel_entry_failover)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    for (name, ddl) in [
        ("backup_node_id", "INTEGER NOT NULL DEFAULT 0"),
        ("check_interval_sec", "INTEGER NOT NULL DEFAULT 30"),
        ("fail_threshold", "INTEGER NOT NULL DEFAULT 2"),
        ("recover_threshold", "INTEGER NOT NULL DEFAULT 2"),
        ("active_node_id", "INTEGER NOT NULL DEFAULT 0"),
        ("active_ip", "TEXT NOT NULL DEFAULT ''"),
        ("fail_streak", "INTEGER NOT NULL DEFAULT 0"),
        ("recover_streak", "INTEGER NOT NULL DEFAULT 0"),
        ("last_check_at", "INTEGER NOT NULL DEFAULT 0"),
        ("last_switch_at", "INTEGER NOT NULL DEFAULT 0"),
        ("last_error", "TEXT NOT NULL DEFAULT ''"),
        ("entries_json", "TEXT NOT NULL DEFAULT ''"),
    ] {
        if !cols.iter().any(|c| c == name) {
            conn.execute(
                &format!("ALTER TABLE tunnel_entry_failover ADD COLUMN {name} {ddl}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn ensure_user_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(\"user\")")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "token_version") {
        conn.execute(
            "ALTER TABLE \"user\" ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

fn ensure_node_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(node)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "key_id") {
        conn.execute(
            "ALTER TABLE node ADD COLUMN key_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "download_via_panel") {
        conn.execute(
            "ALTER TABLE node ADD COLUMN download_via_panel INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "allow_private_targets") {
        conn.execute(
            "ALTER TABLE node ADD COLUMN allow_private_targets INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "probe_port") {
        conn.execute(
            "ALTER TABLE node ADD COLUMN probe_port INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "listen_ports") {
        conn.execute(
            "ALTER TABLE node ADD COLUMN listen_ports TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "nft_generation") {
        conn.execute(
            "ALTER TABLE node ADD COLUMN nft_generation TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_node_key_id ON node(key_id)",
        [],
    )?;
    let mut missing = conn.prepare("SELECT id, secret FROM node WHERE key_id = '' AND secret != ''")?;
    let rows: Vec<(i64, String)> = missing
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .flatten()
        .collect();
    for (id, sec) in rows {
        let kid = flyx_common::crypto::ws_auth_key_id(&sec);
        conn.execute("UPDATE node SET key_id = ?1 WHERE id = ?2", params![kid, id])?;
    }
    Ok(())
}

fn ensure_forward_port_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(forward_port)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "hop_index") {
        conn.execute(
            "ALTER TABLE forward_port ADD COLUMN hop_index INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "target_addr") {
        conn.execute(
            "ALTER TABLE forward_port ADD COLUMN target_addr TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_forward_port_fwd_hop ON forward_port(forward_id, hop_index)",
        [],
    )?;
    Ok(())
}

fn ensure_forward_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(forward)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.is_empty() && !cols.iter().any(|c| c == "paused_reason") {
        conn.execute(
            "ALTER TABLE forward ADD COLUMN paused_reason TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    Ok(())
}

fn ensure_tunnel_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(tunnel)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.is_empty() && !cols.iter().any(|c| c == "hop_source_restrict") {
        // Existing tunnels default to auto (1): intermediate hops
        // behind an agent previous hop get source-restricted on the
        // next sync; external-entry hops stay unrestricted.
        conn.execute(
            "ALTER TABLE tunnel ADD COLUMN hop_source_restrict INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    Ok(())
}

fn ensure_relay_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(node_inbound_relay)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "direct_inbound") {
        conn.execute(
            "ALTER TABLE node_inbound_relay ADD COLUMN direct_inbound INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

/// External (imported / remote-source) inbounds must never be treated
/// as panel-owned: per-subscription/admin credentials must not be
/// presented to their upstream operator, and revocation rotation must
/// not rewrite their stored credential. Historically manual imports
/// landed with source_id = 0 (indistinguishable from local inbounds);
/// they are exactly the kernel_id = 0 AND node_id = 0 rows. Remote
/// rows (source_id > 0) are external by definition, including after
/// a keepNodes source deletion zeroes source_id (the flag persists).
fn ensure_inbound_external_column(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(node_inbound)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "external") {
        conn.execute(
            "ALTER TABLE node_inbound ADD COLUMN external INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    conn.execute(
        "UPDATE node_inbound SET external = 1
         WHERE external = 0 AND (source_id > 0 OR (kernel_id = 0 AND node_id = 0))",
        [],
    )?;
    Ok(())
}

/// Rewrite a legacy `node_inbound` CREATE statement into the
/// same statement for the rebuild table, with AUTOINCREMENT on
/// the id primary key. Everything else — column definitions,
/// defaults, CHECK/UNIQUE/REFERENCES constraints, STRICT — is
/// carried over verbatim, so the rebuild cannot silently drop a
/// constraint the way a hand-written replacement schema could.
/// `None` when the shape is not one this can transform safely
/// (composite/table-level primary key, PRIMARY KEY DESC which
/// is not a rowid alias, no PRIMARY KEY at all).
fn autoincrement_table_sql(sql: &str) -> Option<String> {
    const TEMP: &str = "node_inbound__flyx_autoincrement_new";
    let upper = sql.to_ascii_uppercase();
    let create_end = upper.find("CREATE TABLE")? + "CREATE TABLE".len();
    let name_at = create_end + upper[create_end..].find("NODE_INBOUND")?;
    let mut out = String::with_capacity(sql.len() + TEMP.len() + 16);
    // Drop IF NOT EXISTS so a leftover rebuild table fails loud
    // instead of being silently reused (it is dropped first,
    // inside the same transaction).
    let head = &sql[..name_at];
    let head_upper = head.to_ascii_uppercase();
    match head_upper.find("IF NOT EXISTS") {
        Some(at) => {
            out.push_str(&head[..at]);
            out.push_str(&head[at + "IF NOT EXISTS".len()..]);
        }
        None => out.push_str(head),
    }
    out.push_str(TEMP);
    out.push_str(&sql[name_at + "NODE_INBOUND".len()..]);

    // Insert AUTOINCREMENT after PRIMARY KEY [ASC]
    // [ON CONFLICT <action>] — the only positions SQLite
    // accepts it in.
    let out_upper = out.to_ascii_uppercase();
    let pk_end = out_upper.find("PRIMARY KEY")? + "PRIMARY KEY".len();
    let bytes = out_upper.as_bytes();
    let mut at = pk_end;
    let skip_ws = |mut i: usize| {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let word_at = |i: usize, word: &str| {
        out_upper[i..].starts_with(word)
            && bytes
                .get(i + word.len())
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
    };
    at = skip_ws(at);
    if at < bytes.len() && bytes[at] == b'(' {
        return None; // table-level PRIMARY KEY (id): no AUTOINCREMENT form
    }
    if word_at(at, "DESC") {
        return None; // not a rowid alias; AUTOINCREMENT is rejected there
    }
    if word_at(at, "ASC") {
        at = skip_ws(at + "ASC".len());
    }
    if word_at(at, "ON") {
        let conflict = skip_ws(at + "ON".len());
        if word_at(conflict, "CONFLICT") {
            let action = skip_ws(conflict + "CONFLICT".len());
            let mut end = action;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
            {
                end += 1;
            }
            if end == action {
                return None;
            }
            at = end;
        }
    }
    out.insert_str(at, " AUTOINCREMENT");
    Some(out)
}

/// Inbound ids are referenced from subscriptions, node groups,
/// chain outbound/split rules, relays and counters, so a deleted
/// inbound's id must never be handed to a new inbound (the new
/// row would inherit those references). Fresh databases get
/// `id INTEGER PRIMARY KEY AUTOINCREMENT`, but a database whose
/// `node_inbound` predates that (inherited from a predecessor
/// panel) keeps the plain rowid form forever — CREATE TABLE IF
/// NOT EXISTS never upgrades it, and plain rowids reuse the
/// largest deleted id. Rebuild such a table once, in a single
/// transaction, preserving every column/constraint verbatim
/// (see autoincrement_table_sql), its indexes and triggers, and
/// seeding sqlite_sequence from the largest live id. Ids deleted
/// before the migration are unknowable; from the migration on,
/// ids are never reused. Any shape this cannot transform safely
/// is left untouched with a warning rather than risking the
/// table — startup must not fail over it.
fn ensure_inbound_autoincrement(conn: &Connection) -> Result<()> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'node_inbound'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let Some(sql) = sql else {
        return Ok(());
    };
    if sql.to_ascii_uppercase().contains("AUTOINCREMENT") {
        return Ok(());
    }
    // (name, type, pk, hidden); generated columns (hidden 2/3)
    // recompute on copy and must not be inserted into.
    let cols: Vec<(String, String, i64, i64)> = {
        let mut stmt = conn.prepare("PRAGMA table_xinfo(node_inbound)")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let pk: Vec<&(String, String, i64, i64)> =
        cols.iter().filter(|c| c.2 > 0).collect();
    let transformable = pk.len() == 1
        && pk[0].0 == "id"
        && pk[0].1.eq_ignore_ascii_case("INTEGER")
        && !sql.to_ascii_uppercase().contains("WITHOUT ROWID");
    let Some(new_sql) = transformable.then(|| autoincrement_table_sql(&sql)).flatten()
    else {
        tracing::warn!(
            "node_inbound has no AUTOINCREMENT and its schema cannot be rebuilt safely; inbound ids may be reused after deletion"
        );
        return Ok(());
    };
    if !conn.is_autocommit() {
        tracing::warn!(
            "node_inbound AUTOINCREMENT migration skipped inside a transaction"
        );
        return Ok(());
    }
    let aux_sql: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT sql FROM sqlite_master
             WHERE tbl_name = 'node_inbound' AND type IN ('index', 'trigger')
               AND sql IS NOT NULL
             ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let copy_cols = cols
        .iter()
        .filter(|c| c.3 == 0)
        .map(|c| format!("\"{}\"", c.0.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let fk_violations = |conn: &Connection| -> Result<i64> {
        let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let rows = stmt.query_map([], |_| Ok(()))?;
        Ok(rows.count() as i64)
    };
    let fk_before = fk_violations(conn)?;
    let fk_on: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;

    // SQLite's recommended table-rebuild procedure: foreign
    // keys off (outside the transaction), one transaction for
    // create/copy/drop/rename/recreate, foreign_key_check
    // before commit. References to node_inbound in other
    // tables/views resolve by name to the rebuilt table.
    let rebuild = (|| -> Result<()> {
        conn.execute_batch("PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;")?;
        let inner = (|| -> Result<()> {
            let (count_before, max_before): (i64, i64) = conn.query_row(
                "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM node_inbound",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            conn.execute_batch(
                "DROP TABLE IF EXISTS node_inbound__flyx_autoincrement_new;",
            )?;
            conn.execute_batch(&new_sql)?;
            conn.execute(
                &format!(
                    "INSERT INTO node_inbound__flyx_autoincrement_new ({copy_cols})
                     SELECT {copy_cols} FROM node_inbound"
                ),
                [],
            )?;
            conn.execute_batch(
                "DROP TABLE node_inbound;
                 ALTER TABLE node_inbound__flyx_autoincrement_new
                     RENAME TO node_inbound;",
            )?;
            for stmt in &aux_sql {
                conn.execute_batch(stmt)?;
            }
            // The rename carries the sequence over; seed it
            // explicitly anyway so an empty table still starts
            // from a known floor.
            conn.execute(
                "DELETE FROM sqlite_sequence WHERE name = 'node_inbound'",
                [],
            )?;
            conn.execute(
                "INSERT INTO sqlite_sequence (name, seq)
                 SELECT 'node_inbound', COALESCE(MAX(id), 0) FROM node_inbound",
                [],
            )?;
            let (count_after, max_after): (i64, i64) = conn.query_row(
                "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM node_inbound",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if count_after != count_before || max_after != max_before {
                return Err(anyhow::anyhow!(
                    "node_inbound rebuild row mismatch: {count_before}/{max_before} -> {count_after}/{max_after}"
                ));
            }
            if fk_violations(conn)? > fk_before {
                return Err(anyhow::anyhow!(
                    "node_inbound rebuild introduced foreign key violations"
                ));
            }
            Ok(())
        })();
        match inner {
            Ok(()) => {
                if let Err(e) = conn.execute_batch("COMMIT;") {
                    // A failed COMMIT can leave the
                    // transaction (and foreign_keys = OFF)
                    // in place on a pooled connection; roll
                    // back before reporting the failure.
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e.into());
                }
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
        Ok(())
    })();
    let _ = conn.execute_batch(if fk_on != 0 {
        "PRAGMA foreign_keys = ON;"
    } else {
        "PRAGMA foreign_keys = OFF;"
    });
    match rebuild {
        Ok(()) => {
            tracing::warn!(
                "node_inbound rebuilt with AUTOINCREMENT; deleted inbound ids will no longer be reused"
            );
            Ok(())
        }
        Err(e) => {
            // The transaction rolled back, so the legacy table
            // is intact; do not brick startup over id reuse.
            tracing::warn!(
                error = %e,
                "node_inbound AUTOINCREMENT migration failed and was rolled back; inbound ids may be reused after deletion"
            );
            Ok(())
        }
    }
}

fn repair_invalid_ss2022_inbounds(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT id, settings FROM node_inbound WHERE protocol = 'shadowsocks' AND source_id = 0 AND external = 0",
    )?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .flatten()
        .collect();
    let now = Utc::now().timestamp_millis();
    for (id, settings_s) in rows {
        let mut settings: serde_json::Value =
            serde_json::from_str(&settings_s).unwrap_or_else(|_| serde_json::json!({}));
        let method = settings
            .get("method")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("2022-blake3-aes-128-gcm")
            .to_string();
        let pwd = settings
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if crate::kernel::ss2022_key_len(&method).is_some()
            && !crate::kernel::is_valid_ss2022_password(&method, pwd)
        {
            settings["method"] = serde_json::json!(&method);
            settings["password"] = serde_json::json!(crate::kernel::generate_ss2022_password(&method));
            conn.execute(
                "UPDATE node_inbound SET settings = ?1, updated_time = ?2 WHERE id = ?3",
                params![settings.to_string(), now, id],
            )?;
        }
    }
    Ok(())
}

fn seed_defaults(conn: &Connection, configured_jwt_secret: &str, admin_seed: AdminSeed) -> Result<String> {
    let now = Utc::now().timestamp_millis();

    let user_count: i64 = conn.query_row("SELECT COUNT(*) FROM \"user\"", [], |r| r.get(0))?;
    if user_count == 0 {
        let (init_pwd, changed_at, maybe_db_dir) = match admin_seed {
            AdminSeed::File { db_dir } => {
                let env_pwd = std::env::var("FLYX_INIT_ADMIN_PASSWORD")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.len() >= 12);
                let pwd = env_pwd.unwrap_or_else(|| {
                    rand::thread_rng()
                        .sample_iter(&Alphanumeric)
                        .take(20)
                        .map(char::from)
                        .collect()
                });
                (pwd, 0_i64, Some(db_dir))
            }
            AdminSeed::MemoryTest => ("admin_user".to_string(), 1_i64, None),
        };
        let pwd_hash = hash_password(&init_pwd)?;
        conn.execute(
            "INSERT INTO \"user\" (user, pwd, role_id, exp_time, flow, flow_mib, flow_reset_time, num, created_time, updated_time, status, password_changed_at)
             VALUES (?1, ?2, 0, 0, 0, 0, 0, 0, ?3, ?3, 1, ?4)",
            params!["admin_user", pwd_hash, now, changed_at],
        )?;
        if let Some(db_dir) = maybe_db_dir {
            let pwd_file = db_dir.join("initial-admin-password");
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(&pwd_file) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
                let _ = writeln!(f, "username: admin_user\npassword: {init_pwd}");
                tracing::warn!(
                    path = %pwd_file.display(),
                    "seeded initial admin_user with generated password; read credentials from file and change immediately"
                );
            }
        }
    }

    let default_configs = [
        ("app_name", "FLYX"),
        ("captcha_enabled", "false"),
        ("status_page_enabled", "false"),
        ("status_page_title", ""),
        ("status_theme_selected", "default"),
    ];
    for (k, v) in default_configs {
        conn.execute(
            "INSERT OR IGNORE INTO vite_config (name, value, time) VALUES (?1, ?2, ?3)",
            params![k, v, now],
        )?;
    }

    // Resolve JWT secret: explicit env > saved in vite_config > new random UUID
    let jwt_secret = if !configured_jwt_secret.is_empty() {
        configured_jwt_secret.to_string()
    } else {
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM vite_config WHERE name = 'jwt_secret'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match existing.filter(|s| !s.trim().is_empty()) {
            Some(s) => s,
            None => {
                let gen = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
                conn.execute(
                    "INSERT OR REPLACE INTO vite_config (name, value, time) VALUES ('jwt_secret', ?1, ?2)",
                    params![gen, now],
                )?;
                gen
            }
        }
    };

    Ok(jwt_secret)
}

/// Appends a security-relevant event to the persistent audit log. Callers
/// must never pass passwords, node secrets or JWTs in `detail`.
pub fn record_audit(
    conn: &Connection,
    actor_id: i64,
    actor_name: &str,
    action: &str,
    ip: &str,
    detail: &str,
) {
    let now = Utc::now().timestamp_millis();
    let truncate = |value: &str, max: usize| -> String {
        value.chars().take(max).collect()
    };
    let _ = conn.execute(
        "INSERT INTO audit_log (timestamp, actor_id, actor_name, action, ip, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            now,
            actor_id,
            truncate(actor_name, 128),
            truncate(action, 64),
            truncate(ip, 64),
            truncate(detail, 512),
        ],
    );
    // Keep the log bounded to a 90-day retention window.
    let _ = conn.execute(
        "DELETE FROM audit_log WHERE timestamp < ?1",
        params![now - 90 * 86_400 * 1000],
    );
}

pub fn get_config_value(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM vite_config WHERE name = ?1",
        params![key],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn set_config_value(conn: &Connection, key: &str, value: &str) -> Result<()> {
    let now = Utc::now().timestamp_millis();
    conn.execute(
        "INSERT OR REPLACE INTO vite_config (name, value, time) VALUES (?1, ?2, ?3)",
        params![key, value, now],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_metric_columns_migrate_old_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_metric (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id INTEGER NOT NULL,
                timestamp INTEGER NOT NULL,
                cpu_usage REAL NOT NULL DEFAULT 0
            );
            INSERT INTO node_metric (node_id, timestamp, cpu_usage) VALUES (1, 1000, 42.0);",
        )
        .unwrap();
        ensure_node_metric_columns(&conn).unwrap();
        // Idempotent on an already-migrated table.
        ensure_node_metric_columns(&conn).unwrap();
        let (swap, procs): (f64, i64) = conn
            .query_row(
                "SELECT swap_usage, process_count FROM node_metric WHERE node_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((swap, procs), (0.0, 0));
        conn.execute(
            "INSERT INTO node_metric (node_id, timestamp, swap_usage, process_count)
             VALUES (1, 2000, 25.5, 123)",
            [],
        )
        .unwrap();
        let avg_swap: f64 = conn
            .query_row("SELECT AVG(swap_usage) FROM node_metric", [], |r| r.get(0))
            .unwrap();
        assert!((avg_swap - 12.75).abs() < 1e-9);
    }

    #[test]
    fn node_firewall_ssh_key_login_columns_migrate_old_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_firewall (
                node_id INTEGER PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                confirmed INTEGER NOT NULL DEFAULT 0,
                config_json TEXT NOT NULL DEFAULT '{}',
                last_error TEXT NOT NULL DEFAULT '',
                updated_time INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO node_firewall (node_id, enabled, confirmed) VALUES (7, 1, 1);",
        )
        .unwrap();
        ensure_node_firewall_columns(&conn).unwrap();
        // Idempotent on an already-migrated table.
        ensure_node_firewall_columns(&conn).unwrap();
        let (confirmed, ports, fingerprint, at, acks, warnings): (
            i64,
            String,
            String,
            i64,
            String,
            String,
        ) = conn
            .query_row(
                "SELECT ssh_key_login_confirmed, ssh_key_login_confirmed_ports,
                        ssh_key_login_confirmed_fingerprint, ssh_key_login_confirmed_at,
                        warning_acks_json, last_warnings_json
                 FROM node_firewall WHERE node_id = 7",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!(
            (confirmed, ports.as_str(), fingerprint.as_str(), at, acks.as_str(), warnings.as_str()),
            (0, "", "", 0, "", "")
        );
    }

    #[test]
    fn node_download_via_panel_column_migrates_old_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                secret TEXT NOT NULL UNIQUE,
                key_id TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO node (name, secret, key_id) VALUES ('n1', 's1', 'k1');",
        )
        .unwrap();
        ensure_node_columns(&conn).unwrap();
        // Idempotent on an already-migrated table.
        ensure_node_columns(&conn).unwrap();
        let via: i64 = conn
            .query_row("SELECT download_via_panel FROM node WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(via, 0);
    }

    #[test]
    fn forward_paused_reason_column_migrates_old_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE forward (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                status INTEGER NOT NULL DEFAULT 1
            );
            INSERT INTO forward (user_id, status) VALUES (1, 0);",
        )
        .unwrap();
        ensure_forward_columns(&conn).unwrap();
        ensure_forward_columns(&conn).unwrap();
        let reason: String = conn
            .query_row("SELECT paused_reason FROM forward WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        // Existing paused rows migrate as unknown/manual-safe (''), so an
        // admin flow reset cannot silently resume a pre-upgrade manual pause.
        assert_eq!(reason, "");
    }

    #[test]
    fn legacy_inbound_table_rebuilt_with_autoincrement() {
        let conn = Connection::open_in_memory().unwrap();
        // Predecessor-panel shape: no AUTOINCREMENT, an unknown
        // extra column, a UNIQUE constraint, an index, a
        // trigger, and a table referencing inbound ids.
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY,
                kernel_id INTEGER NOT NULL DEFAULT 0,
                name TEXT NOT NULL UNIQUE,
                legacy_note TEXT NOT NULL DEFAULT 'keep-me',
                doubled INTEGER GENERATED ALWAYS AS (kernel_id * 2) STORED
             );
             CREATE INDEX idx_legacy_kernel ON node_inbound(kernel_id);
             CREATE TABLE audit_seen (inbound_id INTEGER);
             CREATE TRIGGER trg_legacy AFTER INSERT ON node_inbound
             BEGIN INSERT INTO audit_seen VALUES (NEW.id); END;
             CREATE TABLE relay_ref (
                inbound_id INTEGER REFERENCES node_inbound(id));
             INSERT INTO node_inbound (id, kernel_id, name)
                VALUES (10, 1, 'a'), (99, 2, 'b');
             INSERT INTO relay_ref VALUES (99);",
        )
        .unwrap();
        ensure_inbound_autoincrement(&conn).unwrap();
        // Idempotent: second boot sees AUTOINCREMENT and skips.
        ensure_inbound_autoincrement(&conn).unwrap();

        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'node_inbound'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.to_ascii_uppercase().contains("AUTOINCREMENT"), "{sql}");
        // Data, unknown column, generated column, index and
        // trigger all survive the rebuild.
        let rows: Vec<(i64, String, String, i64)> = conn
            .prepare("SELECT id, name, legacy_note, doubled FROM node_inbound ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (10, "a".into(), "keep-me".into(), 2),
                (99, "b".into(), "keep-me".into(), 4),
            ]
        );
        let index: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_legacy_kernel'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(index, 1);
        // UNIQUE still enforced (constraint carried verbatim).
        assert!(conn
            .execute(
                "INSERT INTO node_inbound (kernel_id, name) VALUES (3, 'a')",
                [],
            )
            .is_err());
        // The point of the migration: deleting the largest id
        // does not hand it to the next inbound.
        conn.execute("DELETE FROM relay_ref", []).unwrap();
        conn.execute("DELETE FROM node_inbound WHERE id = 99", [])
            .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (kernel_id, name) VALUES (3, 'c')",
            [],
        )
        .unwrap();
        assert_eq!(conn.last_insert_rowid(), 100);
        // Trigger recreated: it saw the new insert.
        let seen: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_seen WHERE inbound_id = 100",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(seen, 1);
        // Foreign keys restored to their pre-migration setting.
        let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
        assert_eq!(fk, 1);
    }

    #[test]
    fn inbound_autoincrement_skips_untransformable_shapes() {
        // Table-level primary key: left untouched, no error.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (id INTEGER, name TEXT, PRIMARY KEY (id));
             INSERT INTO node_inbound VALUES (5, 'a');",
        )
        .unwrap();
        ensure_inbound_autoincrement(&conn).unwrap();
        let name: String = conn
            .query_row("SELECT name FROM node_inbound WHERE id = 5", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(name, "a");

        // Empty legacy table migrates and starts at 1.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, name TEXT);",
        )
        .unwrap();
        ensure_inbound_autoincrement(&conn).unwrap();
        conn.execute("INSERT INTO node_inbound (name) VALUES ('x')", [])
            .unwrap();
        assert_eq!(conn.last_insert_rowid(), 1);
        conn.execute("DELETE FROM node_inbound", []).unwrap();
        conn.execute("INSERT INTO node_inbound (name) VALUES ('y')", [])
            .unwrap();
        assert_eq!(conn.last_insert_rowid(), 2);

        // Transform spellings SQLite accepts.
        for sql in [
            "CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, name TEXT)",
            "CREATE TABLE IF NOT EXISTS \"node_inbound\" (id INTEGER PRIMARY KEY ASC, name TEXT)",
            "CREATE TABLE node_inbound (id INTEGER PRIMARY KEY ON CONFLICT REPLACE, name TEXT)",
        ] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(sql).unwrap();
            ensure_inbound_autoincrement(&conn).unwrap();
            let stored: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'node_inbound'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                stored.to_ascii_uppercase().contains("AUTOINCREMENT"),
                "{sql} -> {stored}"
            );
        }
    }

    #[test]
    fn migrate_schema_failure_rolls_back_and_retry_converges() {
        // A legacy object squatting on a table name: the DDL
        // batch's CREATE TABLE IF NOT EXISTS node is a no-op
        // over the view, then ensure_node_columns fails
        // ALTERing it — midway through the migration, after
        // earlier tables ("user", …) were already created.
        // The whole migration must roll back, not half-apply.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE VIEW node AS SELECT 1 AS id;")
            .unwrap();
        assert!(migrate_schema(&conn).is_err());
        // No half-migrated schema left behind: only the
        // pre-existing view remains, and the connection is
        // back in autocommit (not stuck in a transaction).
        assert!(conn.is_autocommit());
        let objects: Vec<(String, String)> = conn
            .prepare(
                "SELECT type, name FROM sqlite_master
                 WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(objects, vec![("view".into(), "node".into())]);
        // Fix the cause and retry: converges, and a further
        // boot is a no-op.
        conn.execute_batch("DROP VIEW node;").unwrap();
        migrate_schema(&conn).unwrap();
        migrate_schema(&conn).unwrap();
        assert!(conn.is_autocommit());
        let user_table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'user'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(user_table, 1);
    }

    #[test]
    fn migrate_schema_rebuilds_legacy_inbound_autoincrement() {
        // Full migrate_schema path (not just the rebuild
        // helper): a legacy node_inbound without
        // AUTOINCREMENT, carrying a row the SS2022 repair
        // rewrites inside the main transaction, must come
        // out rebuilt with data + repair intact and ids
        // never reused.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY,
                kernel_id INTEGER NOT NULL DEFAULT 0,
                node_id INTEGER NOT NULL DEFAULT 0,
                protocol TEXT NOT NULL DEFAULT '',
                settings TEXT NOT NULL DEFAULT '{}',
                source_id INTEGER NOT NULL DEFAULT 0,
                updated_time INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO node_inbound (id, kernel_id, node_id, protocol, settings)
                VALUES (7, 1, 1, 'shadowsocks', '{}');",
        )
        .unwrap();
        migrate_schema(&conn).unwrap();
        // Idempotent second boot.
        migrate_schema(&conn).unwrap();
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master
                 WHERE type = 'table' AND name = 'node_inbound'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.to_ascii_uppercase().contains("AUTOINCREMENT"), "{sql}");
        // The repair (inside the main transaction) survived
        // the rebuild: a generated SS2022 password is stored.
        let settings: String = conn
            .query_row(
                "SELECT settings FROM node_inbound WHERE id = 7",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let settings: serde_json::Value =
            serde_json::from_str(&settings).unwrap();
        assert!(
            settings["password"].as_str().is_some_and(|p| !p.is_empty()),
            "{settings}"
        );
        conn.execute("DELETE FROM node_inbound WHERE id = 7", [])
            .unwrap();
        conn.execute(
            "INSERT INTO node_inbound (protocol) VALUES ('vless')",
            [],
        )
        .unwrap();
        assert_eq!(conn.last_insert_rowid(), 8);
    }

    #[test]
    fn migrate_schema_creates_traffic_and_latency_indexes() {
        let conn = Connection::open_in_memory().unwrap();
        migrate_schema(&conn).unwrap();
        // Startup migration runs on every boot: must stay idempotent.
        migrate_schema(&conn).unwrap();
        for index in [
            "idx_node_traffic_sample_node_bucket",
            "idx_node_latency_hist_node_point_ts",
        ] {
            let found: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(found, 1, "{index}");
        }
    }
}
