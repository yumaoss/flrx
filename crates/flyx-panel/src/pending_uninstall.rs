//! Pending agent-uninstall tombstones.
//!
//! Deleting a node with "also uninstall the agent" used to report
//! `pending` when the agent was offline or the uninstall RPC
//! failed, then delete the node row anyway — the secret needed to
//! authenticate the agent's next connection was gone, so the
//! reconnect got 403 and the promised uninstall never happened.
//!
//! Now the delete transaction records a tombstone here (node id,
//! WS key id, and the node secret encrypted under the panel
//! master key) whenever the uninstall could not be completed
//! synchronously. When the agent reconnects and no live node
//! matches its key id, `ws_hub` authenticates it against the
//! tombstone and runs a dedicated session that only dispatches
//! `UninstallAgent`; the tombstone is cleared on success and
//! kept (with `last_error`) on failure so a later reconnect
//! retries. A delete that does not ask for uninstall — or whose
//! uninstall already succeeded — clears any stale tombstone for
//! that node id in the same transaction, so a kept agent is
//! never uninstalled by an earlier, superseded decision. The
//! same applies when a live node takes over the secret again
//! (backup-import upsert), stops matching it (secret rotation),
//! or stops being agent-managed (switch to external): those
//! paths clear the tombstone by the old key id in their own
//! transaction, and the dedicated session rechecks tombstone
//! and live-node state immediately before dispatching. A
//! backup import that reuses a deleted node's id with a
//! different secret clears by node id as well — no live row
//! matches the old secret there, so key-id clearing alone
//! would leave the tombstone armed under the resurrected id.

use crate::master_key::MasterKey;
use chrono::Utc;
use flyx_common::crypto::ws_auth_key_id;
use rusqlite::{params, Connection, OptionalExtension};
use tracing::warn;

const PURPOSE: &str = "pending-uninstall";
/// Tombstones older than 30 days are expired: they are not used to
/// authenticate/uninstall a returning agent and are pruned in the
/// background, so stale encrypted secrets cannot linger forever.
pub const TOMBSTONE_TTL_MS: i64 = 30 * 86_400_000;

fn aad(node_id: i64) -> Vec<u8> {
    format!("pending-uninstall:{node_id}").into_bytes()
}

/// A tombstone prepared before the delete transaction opens:
/// `(key_id, secret_enc)`. Encryption happens up front so a
/// failure can abort the delete (keeping the node row and its
/// secret) instead of silently dropping the uninstall promise.
pub struct PreparedTombstone {
    pub key_id: String,
    pub secret_enc: String,
    pub reason: String,
}

pub fn prepare(
    master: &MasterKey,
    node_id: i64,
    secret: &str,
    reason: &str,
) -> Result<PreparedTombstone, String> {
    if secret.trim().is_empty() {
        return Err("节点密钥为空，无法安排下次连接时卸载".to_string());
    }
    let secret_enc = master.encrypt(PURPOSE, &aad(node_id), secret)?;
    Ok(PreparedTombstone {
        key_id: ws_auth_key_id(secret),
        secret_enc,
        reason: reason.chars().take(512).collect(),
    })
}

/// Insert/replace the tombstone inside the caller's transaction
/// (the node-row delete), so the promise and the row removal
/// commit or roll back together.
pub fn record_in_tx(
    tx: &rusqlite::Transaction<'_>,
    node_id: i64,
    tombstone: &PreparedTombstone,
) -> rusqlite::Result<()> {
    // A secret can be re-registered under a new node id (backup
    // import); the newest delete decision owns the key id.
    tx.execute(
        "DELETE FROM pending_agent_uninstall WHERE node_id = ?1 OR key_id = ?2",
        params![node_id, tombstone.key_id],
    )?;
    tx.execute(
        "INSERT INTO pending_agent_uninstall (node_id, key_id, secret_enc, created_time, last_attempt_time, last_error)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)",
        params![
            node_id,
            tombstone.key_id,
            tombstone.secret_enc,
            Utc::now().timestamp_millis(),
            tombstone.reason,
        ],
    )?;
    Ok(())
}

/// Drop any tombstone for `node_id` inside the caller's
/// transaction: the current delete either completed the
/// uninstall or explicitly kept the agent. `key_id` (when the
/// node's secret is known) also clears a tombstone recorded
/// under a previous node id with the same secret, so a kept
/// agent is never uninstalled by that older decision.
pub fn clear_in_tx(
    tx: &rusqlite::Transaction<'_>,
    node_id: i64,
    key_id: Option<&str>,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM pending_agent_uninstall WHERE node_id = ?1 OR (?2 IS NOT NULL AND key_id = ?2)",
        params![node_id, key_id],
    )?;
    Ok(())
}

/// Drop any tombstone for exactly `key_id` inside the caller's
/// transaction, without touching tombstones recorded for other
/// secrets under the same node id. Used when a live node takes
/// over (or stops matching) that secret — backup-import upsert,
/// secret rotation, switch to external — so the superseded
/// pending uninstall cannot later fire on an agent the operator
/// kept. An empty key id clears nothing.
pub fn clear_by_key_id_in_tx(
    tx: &rusqlite::Transaction<'_>,
    key_id: &str,
) -> rusqlite::Result<()> {
    if key_id.is_empty() {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM pending_agent_uninstall WHERE key_id = ?1",
        params![key_id],
    )?;
    Ok(())
}

/// Recheck immediately before dispatching `UninstallAgent` on the
/// dedicated session: the tombstone must still exist and no live
/// node row may match the secret. Between authentication and
/// dispatch the operator may have resurrected the node (backup
/// import), rotated its secret, or switched it to external —
/// each clears the tombstone, and a matching live row (external
/// included: re-registering the same secret as an external entry
/// is also a decision to keep that machine) means the uninstall
/// decision was superseded. Any DB error fails closed (`false`):
/// not uninstalling is recoverable on the next reconnect,
/// uninstalling a kept agent is not.
pub fn still_pending_without_live_node(conn: &Connection, node_id: i64, key_id: &str) -> bool {
    if key_id.is_empty() {
        return false;
    }
    let min_created = Utc::now().timestamp_millis() - TOMBSTONE_TTL_MS;
    let tombstone_exists: bool = match conn.query_row(
        "SELECT COUNT(*) FROM pending_agent_uninstall WHERE node_id = ?1 AND key_id = ?2 AND created_time >= ?3",
        params![node_id, key_id, min_created],
        |r| r.get::<_, i64>(0),
    ) {
        Ok(n) => n > 0,
        Err(e) => {
            warn!(node_id, "pending-uninstall recheck failed: {e}");
            return false;
        }
    };
    if !tombstone_exists {
        return false;
    }
    // Indexed rows match on the stored key id; legacy rows with an
    // empty key id match only when their secret hashes to it.
    let candidates: Vec<(String, String)> = match conn
        .prepare("SELECT COALESCE(key_id, ''), secret FROM node WHERE key_id = ?1 OR COALESCE(key_id, '') = ''")
        .and_then(|mut stmt| {
            stmt.query_map(params![key_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
        }) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(node_id, "pending-uninstall live-node recheck failed: {e}");
            return false;
        }
    };
    !candidates.iter().any(|(stored_key_id, secret)| {
        stored_key_id == key_id
            || (!secret.is_empty() && ws_auth_key_id(secret) == key_id)
    })
}

pub struct Tombstone {
    pub node_id: i64,
    pub secret: String,
    pub last_attempt_time: i64,
}

/// Authenticate a reconnecting agent against tombstones by its
/// WS key id. Returns the decrypted secret only when the stored
/// ciphertext decrypts under the current master key; an
/// undecryptable tombstone (e.g. DB restored without its
/// master.key) yields `None` and the connection is rejected as
/// before, with the row kept for diagnosis.
pub fn lookup_by_key_id(
    conn: &Connection,
    master: &MasterKey,
    jwt_secret: &str,
    key_id: &str,
) -> Option<Tombstone> {
    let min_created = Utc::now().timestamp_millis() - TOMBSTONE_TTL_MS;
    let row: Option<(i64, String, i64)> = conn
        .query_row(
            "SELECT node_id, secret_enc, last_attempt_time FROM pending_agent_uninstall WHERE key_id = ?1 AND created_time >= ?2",
            params![key_id, min_created],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten();
    let (node_id, secret_enc, last_attempt_time) = row?;
    match master.decrypt(jwt_secret, PURPOSE, &aad(node_id), &secret_enc) {
        Ok(Some(secret)) if !secret.is_empty() => Some(Tombstone {
            node_id,
            secret,
            last_attempt_time,
        }),
        Ok(_) => {
            warn!(node_id, "pending-uninstall tombstone has no usable secret");
            None
        }
        Err(e) => {
            warn!(node_id, "pending-uninstall tombstone undecryptable: {e}");
            None
        }
    }
}

pub fn mark_attempt(conn: &Connection, node_id: i64) {
    let _ = conn.execute(
        "UPDATE pending_agent_uninstall SET last_attempt_time = ?1 WHERE node_id = ?2",
        params![Utc::now().timestamp_millis(), node_id],
    );
}

pub fn note_failure(conn: &Connection, node_id: i64, error: &str) {
    let _ = conn.execute(
        "UPDATE pending_agent_uninstall SET last_error = ?1 WHERE node_id = ?2",
        params![error.chars().take(512).collect::<String>(), node_id],
    );
}

pub fn clear(conn: &Connection, node_id: i64) {
    let _ = conn.execute(
        "DELETE FROM pending_agent_uninstall WHERE node_id = ?1",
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
    fn tombstone_roundtrip_stores_no_plaintext_secret() {
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let mut conn = pool.get().unwrap();
        let secret = "node-secret-0123456789abcdef";
        let prepared = prepare(&master(), 42, secret, "agent 离线").unwrap();
        assert_eq!(prepared.key_id, ws_auth_key_id(secret));
        assert!(prepared.secret_enc.starts_with("enc2:"));
        assert!(!prepared.secret_enc.contains(secret));

        let tx = conn.transaction().unwrap();
        record_in_tx(&tx, 42, &prepared).unwrap();
        tx.commit().unwrap();

        let found = lookup_by_key_id(&conn, &master(), &jwt, &prepared.key_id).unwrap();
        assert_eq!(found.node_id, 42);
        assert_eq!(found.secret, secret);
        assert_eq!(found.last_attempt_time, 0);

        // Unknown key id and wrong master key both miss.
        assert!(lookup_by_key_id(&conn, &master(), &jwt, &"0".repeat(64)).is_none());
        let other = MasterKey::from_bytes([9u8; 32], "test");
        assert!(lookup_by_key_id(&conn, &other, &jwt, &prepared.key_id).is_none());

        mark_attempt(&conn, 42);
        note_failure(&conn, 42, "tune restore failed");
        let (attempt, err): (i64, String) = conn
            .query_row(
                "SELECT last_attempt_time, last_error FROM pending_agent_uninstall WHERE node_id = 42",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(attempt > 0);
        assert_eq!(err, "tune restore failed");

        clear(&conn, 42);
        assert!(lookup_by_key_id(&conn, &master(), &jwt, &prepared.key_id).is_none());
    }

    #[test]
    fn prepare_rejects_empty_secret_and_clear_in_tx_drops_stale() {
        assert!(prepare(&master(), 1, "  ", "x").is_err());
        let (pool, jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let mut conn = pool.get().unwrap();
        let prepared = prepare(&master(), 5, "secret-5", "offline").unwrap();
        let tx = conn.transaction().unwrap();
        record_in_tx(&tx, 5, &prepared).unwrap();
        tx.commit().unwrap();
        // A later delete without uninstall clears the stale promise.
        let tx = conn.transaction().unwrap();
        clear_in_tx(&tx, 5, None).unwrap();
        tx.commit().unwrap();
        assert!(lookup_by_key_id(&conn, &master(), &jwt, &prepared.key_id).is_none());
    }

    #[test]
    fn clear_by_key_id_and_dispatch_recheck() {
        let (pool, _jwt) = init_memory_pool("test-jwt-secret").unwrap();
        let mut conn = pool.get().unwrap();
        let secret = "secret-recheck-0123456789";
        let prepared = prepare(&master(), 7, secret, "offline").unwrap();
        let other = prepare(&master(), 8, "secret-other-0123456789", "offline").unwrap();
        let tx = conn.transaction().unwrap();
        record_in_tx(&tx, 7, &prepared).unwrap();
        record_in_tx(&tx, 8, &other).unwrap();
        tx.commit().unwrap();

        // Tombstone present, no live node: dispatch may proceed.
        assert!(still_pending_without_live_node(&conn, 7, &prepared.key_id));
        // Wrong node id for the key: not this tombstone.
        assert!(!still_pending_without_live_node(&conn, 8, &prepared.key_id));

        // A live node row matching the secret (legacy empty key_id,
        // external mode included) supersedes the uninstall.
        conn.execute(
            "INSERT INTO node (id, name, secret, server_ip, created_time, forward_mode)
             VALUES (9, 'n', ?1, '192.0.2.1', 0, 'external')",
            params![secret],
        )
        .unwrap();
        assert!(!still_pending_without_live_node(&conn, 7, &prepared.key_id));
        conn.execute("DELETE FROM node WHERE id = 9", []).unwrap();
        assert!(still_pending_without_live_node(&conn, 7, &prepared.key_id));

        // Clearing by key id drops only that tombstone.
        let tx = conn.transaction().unwrap();
        clear_by_key_id_in_tx(&tx, &prepared.key_id).unwrap();
        clear_by_key_id_in_tx(&tx, "").unwrap();
        tx.commit().unwrap();
        assert!(!still_pending_without_live_node(&conn, 7, &prepared.key_id));
        assert!(still_pending_without_live_node(&conn, 8, &other.key_id));
    }
}
