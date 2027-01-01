//! At-rest encryption for subscription credentials (token/uuid/password).
//!
//! Stored values use the panel master key with distinct per-field
//! purposes/AAD (`subscription-token`, `subscription-uuid`,
//! `subscription-password`). The token must remain searchable by exact
//! match and keeps its UNIQUE constraint, so it uses deterministic AEAD
//! (nonce derived from the plaintext with an HMAC under a
//! domain-separated key); uuid/password use randomized AEAD.
//!
//! Legacy plaintext rows are accepted on read (for rolling/in-memory
//! tests) and encrypted by the startup migration in
//! [`migrate_plaintext_rows`]. API responses and backups always see the
//! decrypted plaintext; ciphertext is never returned to clients.

use crate::master_key::{MasterKey, UNDECRYPTABLE_MSG};
use rusqlite::{params, Connection};
use tracing::warn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Token,
    Uuid,
    Password,
}

impl CredentialKind {
    pub fn field(self) -> &'static str {
        match self {
            CredentialKind::Token => "token",
            CredentialKind::Uuid => "uuid",
            CredentialKind::Password => "password",
        }
    }

    fn purpose(self) -> &'static str {
        match self {
            CredentialKind::Token => "subscription-token",
            CredentialKind::Uuid => "subscription-uuid",
            CredentialKind::Password => "subscription-password",
        }
    }

    fn aad(self) -> &'static [u8] {
        match self {
            CredentialKind::Token => b"subscription:token",
            CredentialKind::Uuid => b"subscription:uuid",
            CredentialKind::Password => b"subscription:password",
        }
    }

    fn deterministic(self) -> bool {
        matches!(self, CredentialKind::Token)
    }
}

/// Encrypt one credential for storage. Empty values (allowed for
/// uuid/password) stay empty; the token is never empty in normal rows.
pub fn encrypt_credential(
    master: &MasterKey,
    kind: CredentialKind,
    plain: &str,
) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    if kind.deterministic() {
        master.encrypt_deterministic(kind.purpose(), kind.aad(), plain)
    } else {
        master.encrypt(kind.purpose(), kind.aad(), plain)
    }
}

/// Decrypt one stored credential. Legacy plaintext is returned as-is so
/// rows not yet touched by startup migration (and in-memory test rows)
/// keep working; malformed/wrong-key ciphertext is an explicit error,
/// never silently treated as plaintext.
pub fn decrypt_credential(
    master: Option<&MasterKey>,
    jwt: &str,
    kind: CredentialKind,
    stored: &str,
) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    if !MasterKey::is_encrypted(stored) {
        return Ok(stored.to_string());
    }
    let Some(master) = master else {
        return Err(UNDECRYPTABLE_MSG.to_string());
    };
    match master.decrypt(jwt, kind.purpose(), kind.aad(), stored)? {
        Some(plain) => Ok(plain),
        None => Err(UNDECRYPTABLE_MSG.to_string()),
    }
}

/// Decrypt using the process-wide master key installed by AppState
/// (for render/conn-only call sites). Falls back to legacy plaintext
/// when no master is installed (raw-connection unit tests).
pub fn decrypt_with_process(
    kind: CredentialKind,
    stored: &str,
) -> Result<String, String> {
    match crate::master_key::process_master() {
        Some((master, jwt)) => decrypt_credential(Some(master), jwt, kind, stored),
        None => decrypt_credential(None, "", kind, stored),
    }
}

/// Decrypt for display/list paths that cannot return a hard error:
/// undecryptable values log and render empty (never ciphertext).
pub fn decrypt_for_display(kind: CredentialKind, stored: &str) -> String {
    match decrypt_with_process(kind, stored) {
        Ok(plain) => plain,
        Err(e) => {
            warn!(field = kind.field(), "subscription credential undecryptable: {e}");
            String::new()
        }
    }
}

/// Normalize an already-stored value to current master-key ciphertext:
/// plaintext is encrypted, legacy ciphertext is decrypted/re-encrypted,
/// current ciphertext is kept as-is (without requiring a decrypt round
/// trip). Used by backup import when preserving an existing row's
/// credentials without re-entering them.
pub fn ensure_encrypted(
    master: &MasterKey,
    jwt: &str,
    kind: CredentialKind,
    stored: &str,
) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    if MasterKey::is_current(stored) {
        return Ok(stored.to_string());
    }
    if MasterKey::is_encrypted(stored) {
        let plain = decrypt_credential(Some(master), jwt, kind, stored)?;
        return encrypt_credential(master, kind, &plain);
    }
    encrypt_credential(master, kind, stored)
}

/// Encrypt legacy plaintext subscription credentials in place. Runs at
/// startup; idempotent. Undecryptable ciphertext is left untouched and
/// logged (never replaced by an empty/plaintext value).
pub fn migrate_plaintext_rows(conn: &Connection, master: &MasterKey, jwt: &str) {
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'subscription')",
            [],
            |r| r.get::<_, i64>(0).map(|v| v != 0),
        )
        .unwrap_or(false);
    if !has_table {
        return;
    }
    let rows: Vec<(i64, String, String, String)> = match conn
        .prepare("SELECT id, token, uuid, password FROM subscription")
        .and_then(|mut stmt| {
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            mapped.collect::<std::result::Result<Vec<_>, _>>()
        }) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(%e, "failed to read subscription credentials for at-rest encryption migration");
            return;
        }
    };
    for (id, token, uuid, password) in rows {
        for (kind, stored) in [
            (CredentialKind::Token, token),
            (CredentialKind::Uuid, uuid),
            (CredentialKind::Password, password),
        ] {
            if stored.is_empty() || MasterKey::is_current(&stored) {
                continue;
            }
            match ensure_encrypted(master, jwt, kind, &stored) {
                Ok(enc) if enc != stored => {
                    let sql = format!(
                        "UPDATE subscription SET {} = ?1 WHERE id = ?2",
                        kind.field()
                    );
                    if let Err(e) = conn.execute(&sql, params![enc, id]) {
                        warn!(subscription_id = id, field = kind.field(), %e,
                            "failed to encrypt subscription credential at rest");
                    }
                }
                Ok(_) => {}
                Err(e) => warn!(
                    subscription_id = id,
                    field = kind.field(),
                    "subscription credential undecryptable; left as-is (reset the subscription to re-issue): {e}"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master(byte: u8) -> MasterKey {
        MasterKey::from_bytes([byte; 32], "test")
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_wrong_key() {
        let m = master(3);
        let tok = encrypt_credential(&m, CredentialKind::Token, "abc123").unwrap();
        let uuid = encrypt_credential(&m, CredentialKind::Uuid, "11111111-2222-3333-4444-555555555555").unwrap();
        let pwd = encrypt_credential(&m, CredentialKind::Password, "pw-xyz").unwrap();
        for (kind, stored, plain) in [
            (CredentialKind::Token, &tok, "abc123"),
            (CredentialKind::Uuid, &uuid, "11111111-2222-3333-4444-555555555555"),
            (CredentialKind::Password, &pwd, "pw-xyz"),
        ] {
            assert!(stored.starts_with("enc2:"));
            assert!(!stored.contains(plain));
            assert_eq!(
                decrypt_credential(Some(&m), "jwt", kind, stored).unwrap(),
                plain
            );
            // Ciphertext is bound to its field kind.
            for other in [CredentialKind::Token, CredentialKind::Uuid, CredentialKind::Password] {
                if other != kind {
                    assert!(decrypt_credential(Some(&m), "jwt", other, stored).is_err());
                }
            }
            assert!(decrypt_credential(Some(&master(4)), "jwt", kind, stored).is_err());
        }
        // Empty credentials remain empty; legacy plaintext accepted.
        assert_eq!(encrypt_credential(&m, CredentialKind::Uuid, "").unwrap(), "");
        assert_eq!(decrypt_credential(Some(&m), "jwt", CredentialKind::Password, "").unwrap(), "");
        assert_eq!(decrypt_credential(Some(&m), "jwt", CredentialKind::Password, "legacy").unwrap(), "legacy");
        assert!(decrypt_credential(None, "jwt", CredentialKind::Token, &tok).is_err());
    }

    #[test]
    fn token_encryption_is_deterministic_for_lookup() {
        let m = master(5);
        let a = encrypt_credential(&m, CredentialKind::Token, "tok-a").unwrap();
        let a2 = encrypt_credential(&m, CredentialKind::Token, "tok-a").unwrap();
        let b = encrypt_credential(&m, CredentialKind::Token, "tok-b").unwrap();
        assert_eq!(a, a2);
        assert_ne!(a, b);
        // Non-token credentials are randomized.
        let p1 = encrypt_credential(&m, CredentialKind::Password, "same").unwrap();
        let p2 = encrypt_credential(&m, CredentialKind::Password, "same").unwrap();
        assert_ne!(p1, p2);
    }

    #[test]
    fn migration_encrypts_plaintext_and_is_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE subscription (
                id INTEGER PRIMARY KEY,
                token TEXT NOT NULL UNIQUE,
                uuid TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '');
             INSERT INTO subscription VALUES (1, 'tok-one', 'uuid-one', 'pwd-one');
             INSERT INTO subscription VALUES (2, 'tok-two', '', '');",
        )
        .unwrap();
        let m = master(6);
        migrate_plaintext_rows(&conn, &m, "jwt");
        let read = |id: i64| -> (String, String, String) {
            conn.query_row(
                "SELECT token, uuid, password FROM subscription WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        let (t1, u1, p1) = read(1);
        let (t2, u2, p2) = read(2);
        for raw in [&t1, &u1, &p1, &t2] {
            assert!(raw.starts_with("enc2:"), "{raw}");
        }
        assert_eq!(u2, "");
        assert_eq!(p2, "");
        assert_eq!(
            decrypt_credential(Some(&m), "jwt", CredentialKind::Token, &t1).unwrap(),
            "tok-one"
        );
        assert_eq!(
            decrypt_credential(Some(&m), "jwt", CredentialKind::Uuid, &u1).unwrap(),
            "uuid-one"
        );
        assert_eq!(
            encrypt_credential(&m, CredentialKind::Token, "tok-one").unwrap(),
            t1
        );
        // Second run changes nothing (including the randomized fields).
        migrate_plaintext_rows(&conn, &m, "jwt");
        assert_eq!(read(1), (t1, u1, p1));
        assert_eq!(read(2), (t2, u2, p2));
    }

    #[test]
    fn migration_leaves_undecryptable_ciphertext_untouched() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE subscription (
                id INTEGER PRIMARY KEY,
                token TEXT NOT NULL,
                uuid TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '');
             INSERT INTO subscription VALUES (1, 'enc2:not-valid', 'plain-uuid', 'plain-pwd');",
        )
        .unwrap();
        let m = master(7);
        migrate_plaintext_rows(&conn, &m, "jwt");
        let (t, u, p): (String, String, String) = conn
            .query_row("SELECT token, uuid, password FROM subscription WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(t, "enc2:not-valid");
        assert!(u.starts_with("enc2:"));
        assert!(p.starts_with("enc2:"));
    }
}
