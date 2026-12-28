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
//! never uninstalled by an earlier, superseded decision.

use crate::master_key::MasterKey;
use chrono::Utc;
use flyx_common::crypto::ws_auth_key_id;
use rusqlite::{params, Connection, OptionalExtension};
use tracing::warn;

const PURPOSE: &str = "pending-uninstall";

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
    let row: Option<(i64, String, i64)> = conn
        .query_row(
            "SELECT node_id, secret_enc, last_attempt_time FROM pending_agent_uninstall WHERE key_id = ?1",
            params![key_id],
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
}
