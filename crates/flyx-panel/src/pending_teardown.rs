//! Pending agent teardown tombstones.
//!
//! When a node is deleted without uninstall, switched to external, or
//! has its secret rotated while the agent is offline (or the online
//! teardown command fails), the old agent can no longer authenticate:
//! its secret no longer matches a live agent-mode node. Without a
//! tombstone it would keep running with stale nft/firewall/kernel/mux
//! rules forever. A short-lived tombstone stored here authenticates the
//! old agent on reconnect and drives a teardown sequence
//! (NftForwardClear, FirewallClear, KernelMuxApply disabled, and
//! KernelControl stop for the kernels recorded at the time), then is
//! cleared. Unlike pending_agent_uninstall this does not disable the
//! agent service; it only withdraws the managed rules/processes.

use crate::master_key::MasterKey;
use chrono::Utc;
use flyx_common::crypto::ws_auth_key_id;
use rusqlite::{params, Connection, OptionalExtension};
use tracing::warn;

const PURPOSE: &str = "pending-teardown";
/// Mirrors pending_uninstall: old teardown tombstones expire after
/// 30 days and are pruned in the background.
pub const TOMBSTONE_TTL_MS: i64 = 30 * 86_400_000;

fn aad(node_id: i64) -> Vec<u8> {
    format!("pending-teardown:{node_id}").into_bytes()
}

pub struct PreparedTeardown {
    pub key_id: String,
    pub secret_enc: String,
    pub kernel_types: String,
    pub reason: String,
}

pub fn prepare(
    master: &MasterKey,
    node_id: i64,
    secret: &str,
    kernel_types: &[String],
    reason: &str,
) -> Result<PreparedTeardown, String> {
    if secret.trim().is_empty() {
        return Err("节点密钥为空，无法安排旧 agent 清理".to_string());
    }
    let secret_enc = master.encrypt(PURPOSE, &aad(node_id), secret)?;
    let kernel_types = kernel_types
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    Ok(PreparedTeardown {
        key_id: ws_auth_key_id(secret),
        secret_enc,
        kernel_types,
        reason: reason.chars().take(512).collect(),
    })
}

pub fn record_in_tx(
    tx: &rusqlite::Transaction<'_>,
    node_id: i64,
    teardown: &PreparedTeardown,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM pending_agent_teardown WHERE node_id = ?1 OR key_id = ?2",
        params![node_id, teardown.key_id],
    )?;
    tx.execute(
        "INSERT INTO pending_agent_teardown
            (node_id, key_id, secret_enc, kernel_types, created_time, last_attempt_time, last_error)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
        params![
            node_id,
            teardown.key_id,
            teardown.secret_enc,
            teardown.kernel_types,
            Utc::now().timestamp_millis(),
            teardown.reason,
        ],
    )?;
    Ok(())
}

pub fn clear_by_node_in_tx(tx: &rusqlite::Transaction<'_>, node_id: i64) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM pending_agent_teardown WHERE node_id = ?1",
        params![node_id],
    )?;
    Ok(())
}

pub fn clear_by_key_in_tx(tx: &rusqlite::Transaction<'_>, key_id: &str) -> rusqlite::Result<()> {
    if key_id.is_empty() {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM pending_agent_teardown WHERE key_id = ?1",
        params![key_id],
    )?;
    Ok(())
}

pub fn clear_by_key(conn: &Connection, key_id: &str) {
    if key_id.is_empty() {
        return;
    }
    let _ = conn.execute(
        "DELETE FROM pending_agent_teardown WHERE key_id = ?1",
        params![key_id],
    );
}

pub struct Tombstone {
    pub node_id: i64,
    pub secret: String,
    pub kernel_types: Vec<String>,
    pub last_attempt_time: i64,
}

pub fn lookup_by_key_id(
    conn: &Connection,
    master: &MasterKey,
    jwt_secret: &str,
    key_id: &str,
) -> Option<Tombstone> {
    let min_created = Utc::now().timestamp_millis() - TOMBSTONE_TTL_MS;
    let row: Option<(i64, String, String, i64)> = conn
        .query_row(
            "SELECT node_id, secret_enc, kernel_types, last_attempt_time
             FROM pending_agent_teardown WHERE key_id = ?1 AND created_time >= ?2",
            params![key_id, min_created],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    let (node_id, secret_enc, kernel_types, last_attempt_time) = row?;
    match master.decrypt(jwt_secret, PURPOSE, &aad(node_id), &secret_enc) {
        Ok(Some(secret)) if !secret.is_empty() => Some(Tombstone {
            node_id,
            secret,
            kernel_types: kernel_types
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            last_attempt_time,
        }),
        _ => None,
    }
}

/// Recheck immediately before dispatch: the tombstone must still exist,
/// and no live agent-mode node may match the old secret again (e.g. a
/// backup import resurrected the same secret). A live external row with
/// the same key does not supersede: switching to external is exactly
/// when teardown is needed.
pub fn should_dispatch(conn: &Connection, node_id: i64, key_id: &str) -> bool {
    if key_id.is_empty() {
        return false;
    }
    let min_created = Utc::now().timestamp_millis() - TOMBSTONE_TTL_MS;
    let exists: bool = match conn
        .query_row(
            "SELECT COUNT(*) FROM pending_agent_teardown WHERE node_id = ?1 AND key_id = ?2 AND created_time >= ?3",
            params![node_id, key_id, min_created],
            |r| r.get::<_, i64>(0),
        ) {
        Ok(n) => n > 0,
        Err(e) => {
            warn!(node_id, "pending-teardown recheck failed: {e}");
            return false;
        }
    };
    if !exists {
        return false;
    }
    let candidates: Vec<(String, String)> = match conn
        .prepare(
            "SELECT COALESCE(key_id, ''), secret FROM node
             WHERE COALESCE(forward_mode, 'agent') != 'external'
               AND (key_id = ?1 OR COALESCE(key_id, '') = '')",
        )
        .and_then(|mut stmt| {
            stmt.query_map(params![key_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
        }) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(node_id, "pending-teardown live-node recheck failed: {e}");
            return false;
        }
    };
    !candidates.iter().any(|(stored_key_id, secret)| {
        stored_key_id == key_id
            || (!secret.is_empty() && ws_auth_key_id(secret) == key_id)
    })
}

pub fn mark_attempt(conn: &Connection, node_id: i64) {
    let _ = conn.execute(
        "UPDATE pending_agent_teardown SET last_attempt_time = ?1 WHERE node_id = ?2",
        params![Utc::now().timestamp_millis(), node_id],
    );
}

pub fn note_failure(conn: &Connection, node_id: i64, error: &str) {
    let _ = conn.execute(
        "UPDATE pending_agent_teardown SET last_error = ?1 WHERE node_id = ?2",
        params![error.chars().take(512).collect::<String>(), node_id],
    );
}

pub fn clear(conn: &Connection, node_id: i64) {
    let _ = conn.execute(
        "DELETE FROM pending_agent_teardown WHERE node_id = ?1",
        params![node_id],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_memory_pool;

    fn master() -> MasterKey {
        MasterKey::from_bytes([7u8; 32], "test")
    }

    #[test]
    fn teardown_tombstone_roundtrip_and_recheck() {
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let mut conn = pool.get().unwrap();
        let secret = "node-secret-0123456789abcdef";
        let prepared = prepare(&master(), 42, secret, &["xray".into(), "snell".into()], "offline").unwrap();
        let tx = conn.transaction().unwrap();
        record_in_tx(&tx, 42, &prepared).unwrap();
        tx.commit().unwrap();
        let found = lookup_by_key_id(&conn, &master(), &jwt, &prepared.key_id).unwrap();
        assert_eq!(found.node_id, 42);
        assert_eq!(found.secret, secret);
        assert_eq!(found.kernel_types, vec!["xray".to_string(), "snell".to_string()]);
        assert!(should_dispatch(&conn, 42, &prepared.key_id));

        // External live row with the same key does not supersede;
        // an agent-mode row taking the secret back does.
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, created_time, forward_mode)
             VALUES (9, 'n', ?1, '192.0.2.1', 0, 'external')",
            params![secret],
        )
        .unwrap();
        assert!(should_dispatch(&conn, 42, &prepared.key_id));
        conn.execute("UPDATE node SET forward_mode = 'agent' WHERE id = 9", []).unwrap();
        assert!(!should_dispatch(&conn, 42, &prepared.key_id));
        conn.execute("DELETE FROM node WHERE id = 9", []).unwrap();

        clear(&conn, 42);
        assert!(lookup_by_key_id(&conn, &master(), &jwt, &prepared.key_id).is_none());
    }
}
