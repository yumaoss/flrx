//! Master key for at-rest credential encryption (Gist token/password,
//! Cloudflare failover token, GitHub OAuth client secret, subscription
//! token/uuid/password, and the vite_config secrets in
//! ENCRYPTED_CONFIG_KEYS: Turnstile secret, Telegram bot token,
//! webhook URL, global subscription token).
//!
//! Previously each of those derived its AES-256-GCM key from the JWT
//! secret with a single SHA-256, and the JWT secret itself may live in
//! the same database — a DB leak therefore also decrypted the external
//! credentials, and rotating `JWT_SECRET` orphaned every stored token.
//!
//! Source priority:
//! 1. `FLYX_MASTER_KEY` env (64-hex, base64 of 32 bytes, or a >=32-byte
//!    passphrase run through HKDF). An invalid value is a hard startup
//!    error, never a silent downgrade.
//! 2. `<data_dir>/master.key` (data dir = DB file's directory), created
//!    on first start with mode 0600 holding 32 random bytes as hex.
//!    Existing files with group/other permissions are tightened to
//!    0600; failure to create/read/tighten is a hard startup error.
//! 3. In-memory DBs (`:memory:`) get an ephemeral random key: there is
//!    no persistent data dir and nothing survives a restart anyway.
//!
//! Per-purpose keys are HKDF-SHA256 with distinct info strings. New
//! ciphertexts carry an `enc2:` prefix; legacy `enc:v1:` / `enc:`
//! ciphertexts (JWT-derived key) still decrypt and are re-encrypted to
//! `enc2:` by the startup migration (and on next save). The master key
//! is never written to the DB and never included in backups: restoring
//! a backup onto a machine with a different master key leaves the
//! encrypted credentials undecryptable until they are re-entered.

use base64::{engine::general_purpose, Engine as _};
use flyx_common::crypto::AesCrypto;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::Path;
use tracing::{info, warn};

pub const CURRENT_PREFIX: &str = "enc2:";
const LEGACY_PREFIXES: [&str; 2] = ["enc:v1:", "enc:"];
pub const UNDECRYPTABLE_MSG: &str = "已保存的凭据无法解密：主密钥（FLYX_MASTER_KEY 或数据目录 master.key）与加密时不一致，或密文已损坏；请重新填写该凭据";

#[derive(Clone)]
pub struct MasterKey {
    key: [u8; 32],
    source: &'static str,
}

// Never derive Debug: the key bytes must not reach logs.
impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MasterKey(source={})", self.source)
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Sha256::digest(&outer).into()
}

/// HKDF-SHA256 (RFC 5869), 32-byte output.
fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let zeros = [0u8; 32];
    let salt = if salt.is_empty() { &zeros[..] } else { salt };
    let prk = hmac_sha256(salt, ikm);
    let mut t = Vec::with_capacity(info.len() + 1);
    t.extend_from_slice(info);
    t.push(1);
    hmac_sha256(&prk, &t)
}

fn parse_key_material(raw: &str, what: &str) -> Result<[u8; 32], String> {
    let raw = raw.trim();
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut key = [0u8; 32];
        for i in 0..32 {
            key[i] = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16)
                .map_err(|_| format!("{what} 不是有效的 64 位十六进制"))?;
        }
        return Ok(key);
    }
    if let Ok(decoded) = general_purpose::STANDARD.decode(raw) {
        if decoded.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
    }
    if raw.len() >= 32 {
        return Ok(hkdf_sha256(raw.as_bytes(), b"flyx-master-key", b"flyx-master-key-material-v1"));
    }
    Err(format!(
        "{what} 无效：需要 64 位十六进制、32 字节 base64，或至少 32 字节的口令（当前 {} 字节）；拒绝静默降级到弱密钥",
        raw.len()
    ))
}

impl MasterKey {
    pub fn from_bytes(key: [u8; 32], source: &'static str) -> Self {
        Self { key, source }
    }

    pub fn source(&self) -> &'static str {
        self.source
    }

    /// Load per the priority in the module docs. `db_path` decides the
    /// data directory for `master.key`.
    pub fn load(db_path: &Path) -> Result<Self, String> {
        if let Ok(raw) = std::env::var("FLYX_MASTER_KEY") {
            if !raw.trim().is_empty() {
                let key = parse_key_material(&raw, "FLYX_MASTER_KEY")?;
                info!("master key loaded from FLYX_MASTER_KEY env");
                return Ok(Self::from_bytes(key, "env"));
            }
        }
        let parent = db_path.parent().filter(|p| !p.as_os_str().is_empty());
        if db_path.as_os_str() == ":memory:" || parent.is_none() {
            // One process-wide ephemeral key so every in-memory AppState
            // handle (tests, temporary runs) agrees with the process
            // master installed by AppState::new; still never persisted.
            static MEMORY_KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
            let key = *MEMORY_KEY.get_or_init(|| {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                key
            });
            warn!("in-memory DB: using ephemeral master key (credentials will not survive restart)");
            return Ok(Self::from_bytes(key, "ephemeral"));
        }
        let path = parent.unwrap().join("master.key");
        Self::load_or_create_file(&path)
    }

    fn load_or_create_file(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(content) => {
                Self::tighten_permissions(path)?;
                let key = parse_key_material(&content, &format!("主密钥文件 {}", path.display()))
                    .map_err(|e| format!("{e}；文件损坏时请从备份恢复主密钥，不要删除后重建（旧凭据将无法解密）"))?;
                info!(path = %path.display(), "master key loaded from file");
                Ok(Self::from_bytes(key, "file"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::create_file(path),
            Err(e) => Err(format!("读取主密钥文件 {} 失败: {e}；拒绝降级启动", path.display())),
        }
    }

    fn create_file(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建数据目录 {} 失败: {e}", parent.display()))?;
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        match opts.open(path) {
            Ok(mut file) => {
                file.write_all(format!("{hex}\n").as_bytes())
                    .and_then(|_| file.sync_all())
                    .map_err(|e| format!("写入主密钥文件 {} 失败: {e}；拒绝降级启动", path.display()))?;
                Self::tighten_permissions(path)?;
                info!(path = %path.display(), "generated new master key file (0600); back it up with the database");
                Ok(Self::from_bytes(key, "file"))
            }
            // Lost a creation race: read the winner's key.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Self::load_or_create_file(path),
            Err(e) => Err(format!("创建主密钥文件 {} 失败: {e}；拒绝降级启动", path.display())),
        }
    }

    fn tighten_permissions(path: &Path) -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path)
                .map_err(|e| format!("读取主密钥文件 {} 元数据失败: {e}", path.display()))?;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                warn!(path = %path.display(), mode = format!("{mode:o}"), "master key file permissions too open; tightening to 0600");
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("收紧主密钥文件 {} 权限到 0600 失败: {e}；请手动 chmod 600 后重启", path.display()))?;
            }
        }
        Ok(())
    }

    /// HKDF domain-separated per-purpose key. `purpose` is one of
    /// "gist-backup" / "cf-failover" / "github-oauth" (also the legacy
    /// JWT-derivation suffix, so old ciphertexts stay readable).
    fn derive(&self, purpose: &str) -> [u8; 32] {
        hkdf_sha256(&self.key, b"flyx-master-key", format!("flyx-secret:{purpose}:v2").as_bytes())
    }

    pub fn encrypt(&self, purpose: &str, aad: &[u8], plain: &str) -> Result<String, String> {
        let crypto = AesCrypto::from_key(self.derive(purpose));
        crypto
            .encrypt_with_aad(plain.as_bytes(), aad)
            .map(|cipher| format!("{CURRENT_PREFIX}{cipher}"))
            .map_err(|_| "凭据加密失败".to_string())
    }

    /// Deterministic AEAD encryption for high-entropy values that are
    /// looked up by equality (the random subscription token). The
    /// GCM nonce is HMAC-SHA256 over AAD concatenated with the
    /// plaintext under a domain-separated nonce key, so the same
    /// token encrypts to the same ciphertext (preserving the UNIQUE
    /// index and `WHERE token = ?` lookup) while different tokens
    /// use independent nonces. Do not use for low-entropy secrets
    /// where equality leakage would help offline guessing.
    pub fn encrypt_deterministic(
        &self,
        purpose: &str,
        aad: &[u8],
        plain: &str,
    ) -> Result<String, String> {
        if plain.is_empty() {
            return Err("空凭据无需加密".to_string());
        }
        let mut mac_input = Vec::with_capacity(aad.len() + 1 + plain.len());
        mac_input.extend_from_slice(aad);
        mac_input.push(0);
        mac_input.extend_from_slice(plain.as_bytes());
        let nonce_mac = hmac_sha256(&self.derive(&format!("{purpose}:nonce")), &mac_input);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_mac[..12]);
        let crypto = AesCrypto::from_key(self.derive(purpose));
        crypto
            .encrypt_with_aad_and_nonce(plain.as_bytes(), aad, nonce)
            .map(|cipher| format!("{CURRENT_PREFIX}{cipher}"))
            .map_err(|_| "凭据加密失败".to_string())
    }

    pub fn is_current(stored: &str) -> bool {
        stored.starts_with(CURRENT_PREFIX)
    }

    pub fn is_encrypted(stored: &str) -> bool {
        Self::is_current(stored) || LEGACY_PREFIXES.iter().any(|p| stored.starts_with(p))
    }

    /// Decrypt a stored value.
    /// - `Ok(Some(plain))`: decrypted (current or legacy format).
    /// - `Ok(None)`: not an encrypted value (empty or legacy plaintext);
    ///   the caller decides whether plaintext is acceptable.
    /// - `Err(..)`: encrypted but undecryptable — master-key mismatch
    ///   or corruption; the message tells the admin to re-enter it.
    pub fn decrypt(
        &self,
        jwt_secret: &str,
        purpose: &str,
        aad: &[u8],
        stored: &str,
    ) -> Result<Option<String>, String> {
        let stored = stored.trim();
        if stored.is_empty() {
            return Ok(None);
        }
        if let Some(cipher) = stored.strip_prefix(CURRENT_PREFIX) {
            let crypto = AesCrypto::from_key(self.derive(purpose));
            let (plain, _) = crypto
                .decrypt_with_aad(cipher, aad)
                .map_err(|_| UNDECRYPTABLE_MSG.to_string())?;
            return String::from_utf8(plain).map(Some).map_err(|_| UNDECRYPTABLE_MSG.to_string());
        }
        for prefix in LEGACY_PREFIXES {
            if let Some(cipher) = stored.strip_prefix(prefix) {
                // Legacy: key was SHA256("{jwt}|{purpose}"). Only used to
                // read old rows; the startup migration re-encrypts them.
                let crypto = AesCrypto::new(&format!("{jwt_secret}|{purpose}"))
                    .map_err(|_| UNDECRYPTABLE_MSG.to_string())?;
                let (plain, _) = crypto
                    .decrypt_with_aad(cipher, aad)
                    .map_err(|_| UNDECRYPTABLE_MSG.to_string())?;
                return String::from_utf8(plain).map(Some).map_err(|_| UNDECRYPTABLE_MSG.to_string());
            }
        }
        Ok(None)
    }

    /// Encrypt a vite_config secret value (purpose "config-secret",
    /// AAD = key name, so ciphertexts cannot be swapped between keys).
    pub fn encrypt_config_value(&self, key: &str, plain: &str) -> Result<String, String> {
        self.encrypt("config-secret", key.as_bytes(), plain)
    }

    /// Decrypt a stored vite_config secret. `Ok(Some)` = usable value
    /// (decrypted, or legacy plaintext written before encryption /
    /// hand-edited — accepted so a missed write path cannot strand a
    /// working config, and re-encrypted by the startup migration);
    /// `Ok(None)` = empty; `Err` = ciphertext undecryptable.
    pub fn decrypt_config_value(
        &self,
        jwt_secret: &str,
        key: &str,
        stored: &str,
    ) -> Result<Option<String>, String> {
        match self.decrypt(jwt_secret, "config-secret", key.as_bytes(), stored)? {
            Some(plain) => Ok(Some(plain)),
            None if stored.trim().is_empty() => Ok(None),
            None => {
                warn!(key, "config secret stored as plaintext; it will be encrypted at next startup");
                Ok(Some(stored.trim().to_string()))
            }
        }
    }
}

/// vite_config keys stored encrypted under the master key. Read them
/// only through `get_secret_config`; write them only through
/// config::prepare_config_value (settings save / backup import) or
/// `encrypt_config_value` (programmatic rotation).
pub const ENCRYPTED_CONFIG_KEYS: &[&str] = &[
    "cloudflare_secret_key",
    "turnstile_secret_key",
    "notify_telegram_bot_token",
    "notify_telegram_token",
    "notify_tg_bot_token",
    "notify_webhook_url",
    "global_sub_token",
    "admin_client_uuid",
    "admin_client_password",
    "global_client_uuid",
    "global_client_password",
];

/// Process-wide master key + JWT secret, installed once by
/// AppState::new so render paths that only hold a DB connection
/// (admin/global client credential minting) can encrypt/decrypt
/// the client credentials at rest.
static PROCESS_MASTER: std::sync::OnceLock<(MasterKey, String)> =
    std::sync::OnceLock::new();

pub fn install_process_master(master: MasterKey, jwt_secret: String) {
    let _ = PROCESS_MASTER.set((master, jwt_secret));
}

pub fn process_master() -> Option<&'static (MasterKey, String)> {
    PROCESS_MASTER.get()
}

pub fn is_encrypted_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    ENCRYPTED_CONFIG_KEYS.contains(&k.as_str())
}

/// Read + decrypt a vite_config secret; None when unset/empty or
/// undecryptable (logged, never returns ciphertext to a caller that
/// would send it to an external service as if it were the secret).
pub fn get_secret_config(
    master: &MasterKey,
    jwt_secret: &str,
    conn: &rusqlite::Connection,
    key: &str,
) -> Option<String> {
    let stored = crate::db::get_config_value(conn, key)?;
    match master.decrypt_config_value(jwt_secret, key, &stored) {
        Ok(v) => v.filter(|s| !s.trim().is_empty()),
        Err(e) => {
            warn!(key, "config secret undecryptable: {e}");
            None
        }
    }
}

/// Re-encrypt stored credentials to the current master-key format.
/// Runs once at startup; rows that cannot be decrypted (e.g. a backup
/// restored onto a machine with a different master key) are left
/// untouched and logged — the admin re-enters them in the UI, where
/// the decrypt error says exactly that.
///
/// Coverage: Gist token/password, Cloudflare failover tokens, the
/// GitHub OAuth client secret and subscription token/uuid/password —
/// legacy `enc:`/`enc:v1:` ciphertexts
/// and legacy plaintext rows alike. After this migration the read
/// paths refuse plaintext (gist_backup and alt_auth already do;
/// failover::decrypt_token still accepts it and is the remaining
/// gap). The vite_config secrets in ENCRYPTED_CONFIG_KEYS are
/// migrated the same way; their read paths go through
/// get_secret_config.
pub fn migrate_stored_secrets(state: &crate::state::AppState) {
    let Ok(conn) = state.db.get() else { return };
    migrate_stored_secrets_conn(&state.master_key, &state.jwt_secret, &conn);
}


/// Canonicalize + re-encrypt one vite_config secret key,
/// including case-variant rows and legacy alias rows
/// (`turnstile_secret_key` -> `cloudflare_secret_key`).
///
/// The previous form read one row with `query_row` on
/// `lower(name) = ...`: with several variant rows it migrated
/// an arbitrary one and deleted the rest unread, a canonical
/// row stored under a case variant was treated as absent and
/// overwritten, and ciphertext encrypted under a variant
/// name's AAD failed to decrypt and was left stranded.
///
/// Winner order: exact canonical row, then a case variant of
/// it, then an alias row. A real exact-canonical row that
/// cannot be decrypted blocks the migration entirely (nothing
/// is deleted) so a recoverable alias is not destroyed.
/// Undecryptable rows are never deleted.
fn migrate_config_secret_rows(
    master: &MasterKey,
    jwt: &str,
    conn: &rusqlite::Connection,
    target: &str,
    aliases: &[&str],
    purpose: &str,
    fixed_aad: Option<&str>,
) {
    let names: Vec<String> = std::iter::once(target.to_string())
        .chain(aliases.iter().map(|a| a.to_string()))
        .collect();
    let placeholders = names.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT name, value FROM vite_config WHERE lower(name) IN ({placeholders})"
    )) else {
        return;
    };
    let rows: Vec<(String, String)> = stmt
        .query_map(rusqlite::params_from_iter(names.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default();
    if rows.is_empty() {
        return;
    }
    let decrypt_row = |name: &str, stored: &str| -> Option<String> {
        let stored = stored.trim();
        if stored.is_empty() || stored == "********" {
            return None;
        }
        // AAD candidates: the fixed AAD (github), else the
        // stored name as written at save time, its lowercase,
        // the target and each alias.
        let mut aads: Vec<String> = Vec::new();
        if let Some(aad) = fixed_aad {
            aads.push(aad.to_string());
        } else {
            for cand in [name.to_string(), name.to_ascii_lowercase(), target.to_string()] {
                if !aads.contains(&cand) {
                    aads.push(cand);
                }
            }
            for alias in aliases {
                if !aads.iter().any(|a| a == alias) {
                    aads.push(alias.to_string());
                }
            }
        }
        for aad in &aads {
            match master.decrypt(jwt, purpose, aad.as_bytes(), stored) {
                Ok(Some(plain)) => return Some(plain),
                // Not ciphertext at all: legacy plaintext.
                Ok(None) => return Some(stored.to_string()),
                Err(_) => continue,
            }
        }
        None
    };
    let rank = |name: &str| -> usize {
        if name == target {
            0
        } else if name.eq_ignore_ascii_case(target) {
            1
        } else {
            2
        }
    };
    let mut real: Vec<(&String, &String)> = rows
        .iter()
        .filter(|(_, v)| !v.trim().is_empty() && v.trim() != "********")
        .map(|(n, v)| (n, v))
        .collect();
    real.sort_by_key(|(n, _)| rank(n));
    if real.is_empty() {
        // Only empty/mask rows: drop alias/variant shadows,
        // keep an exact row if present.
        for (name, _) in &rows {
            if name != target {
                let _ = conn.execute(
                    "DELETE FROM vite_config WHERE name = ?1",
                    rusqlite::params![name],
                );
            }
        }
        return;
    }
    // A real exact-canonical row that cannot be decrypted
    // blocks everything: overwriting it with an alias value
    // or deleting the alias would destroy recoverable state.
    if let Some((name, value)) = real.first() {
        if name.as_str() == target && decrypt_row(name, value).is_none() {
            warn!(key = target, "config secret undecryptable under current master key; left as-is, re-enter it in settings");
            return;
        }
    }
    let winner = real
        .iter()
        .find_map(|(name, value)| decrypt_row(name, value).map(|plain| (*name, plain)));
    let Some((winner_name, plain)) = winner else {
        warn!(key = target, "config secret undecryptable under current master key; left as-is, re-enter it in settings");
        return;
    };
    let exact_current = winner_name == target
        && rows
            .iter()
            .find(|(n, _)| n == target)
            .is_some_and(|(_, v)| MasterKey::is_current(v.trim()));
    if !exact_current {
        let enc = match fixed_aad {
            Some(aad) => master.encrypt(purpose, aad.as_bytes(), &plain),
            None => master.encrypt_config_value(target, &plain),
        };
        let Ok(enc) = enc else { return };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if conn
            .execute(
                "INSERT OR REPLACE INTO vite_config (name, value, time) VALUES (?1, ?2, ?3)",
                rusqlite::params![target, enc, now],
            )
            .is_err()
        {
            return;
        }
        info!(key = target, "encrypted/migrated config secret under master key");
    }
    // Canonical row is in place and readable: variant/alias
    // shadows that are empty/masked or decryptable go away so
    // list/export cannot resurrect them (the canonical winner
    // has already been chosen by rank). A shadow that cannot
    // be decrypted is never deleted: it may be the only
    // recoverable copy (e.g. a case-variant row encrypted
    // under a previous master key next to a usable alias), and
    // deleting it would destroy that recovery material.
    for (name, value) in &rows {
        if name == target {
            continue;
        }
        let trimmed = value.trim();
        let disposable = trimmed.is_empty()
            || trimmed == "********"
            || decrypt_row(name, value).is_some();
        if disposable {
            let _ = conn.execute(
                "DELETE FROM vite_config WHERE name = ?1",
                rusqlite::params![name],
            );
        } else {
            warn!(key = target, shadow = %name, "config secret shadow row kept: undecryptable");
        }
    }
}

fn migrate_stored_secrets_conn(master: &MasterKey, jwt: &str, conn: &rusqlite::Connection) {
    // Gist token/password (legacy plaintext is encrypted too; the
    // read path refuses plaintext, so leaving it would strand it).
    if let Ok((token_enc, password_enc)) = conn.query_row(
        "SELECT token_enc, password_enc FROM gist_backup_config WHERE id = 1",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    ) {
        for (column, kind, stored) in [
            ("token_enc", "token", token_enc),
            ("password_enc", "password", password_enc),
        ] {
            let stored = stored.trim().to_string();
            if stored.is_empty() || stored == "********" || MasterKey::is_current(&stored) {
                continue;
            }
            let aad = format!("gist-backup:{kind}");
            let plain = match master.decrypt(jwt, "gist-backup", aad.as_bytes(), &stored) {
                Ok(Some(plain)) => Some(plain),
                // Legacy plaintext row: encrypt it now; after startup
                // the gist read path refuses plaintext outright.
                Ok(None) => {
                    warn!(column, "gist credential stored as plaintext; encrypting it under master key");
                    Some(stored.clone())
                }
                Err(_) => None,
            };
            match plain {
                Some(plain) => {
                    if let Ok(enc) = master.encrypt("gist-backup", aad.as_bytes(), &plain) {
                        let _ = conn.execute(
                            &format!("UPDATE gist_backup_config SET {column} = ?1 WHERE id = 1"),
                            rusqlite::params![enc],
                        );
                        info!(column, "re-encrypted gist credential under master key");
                    }
                }
                None => warn!(column, "gist credential undecryptable under current master key; left as-is, re-enter it in backup settings"),
            }
        }
    }

    // Cloudflare failover tokens (legacy plaintext is encrypted too).
    if let Ok(mut stmt) =
        conn.prepare("SELECT tunnel_id, api_token FROM tunnel_entry_failover")
    {
        let rows: Vec<(i64, String)> = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        for (tunnel_id, stored) in rows {
            let stored = stored.trim().to_string();
            if stored.is_empty() || stored == "********" || MasterKey::is_current(&stored) {
                continue;
            }
            let aad = format!("tunnel:{tunnel_id}");
            let plain = match master.decrypt(jwt, "cf-failover", aad.as_bytes(), &stored) {
                Ok(Some(plain)) => Some(plain),
                Ok(None) => Some(stored.clone()), // legacy plaintext
                Err(_) => None,
            };
            match plain {
                Some(plain) => {
                    if let Ok(enc) = master.encrypt("cf-failover", aad.as_bytes(), &plain) {
                        let _ = conn.execute(
                            "UPDATE tunnel_entry_failover SET api_token = ?1 WHERE tunnel_id = ?2",
                            rusqlite::params![enc, tunnel_id],
                        );
                        info!(tunnel_id, "re-encrypted failover token under master key");
                    }
                }
                None => warn!(tunnel_id, "failover token undecryptable under current master key; left as-is, re-enter it in tunnel settings"),
            }
        }
    }

    // GitHub OAuth client secret in vite_config (case-variant
    // rows canonicalized too).
    migrate_config_secret_rows(
        master,
        jwt,
        conn,
        "github_oauth_secret",
        &[],
        "github-oauth",
        Some("github_oauth_secret"),
    );

    // vite_config secrets (Turnstile / Telegram / webhook /
    // global subscription token): encrypt legacy plaintext
    // rows, canonicalize case variants, and fold the legacy
    // `turnstile_secret_key` alias onto `cloudflare_secret_key`
    // (captcha only reads the canonical name).
    for key in ENCRYPTED_CONFIG_KEYS {
        if *key == "turnstile_secret_key" {
            continue; // handled as cloudflare's alias below
        }
        let aliases: &[&str] = if *key == "cloudflare_secret_key" {
            &["turnstile_secret_key"]
        } else {
            &[]
        };
        migrate_config_secret_rows(master, jwt, conn, key, aliases, "config-secret", None);
    }

    // Subscription token/uuid/password: encrypt legacy plaintext rows
    // (tokens deterministically so the UNIQUE index and lookup keep
    // working). Idempotent; rows already under the current key are
    // left untouched.
    crate::subscription_crypto::migrate_plaintext_rows(conn, master, jwt);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master(byte: u8) -> MasterKey {
        MasterKey::from_bytes([byte; 32], "test")
    }

    #[test]
    fn hkdf_rfc5869_vector() {
        // RFC 5869 test case 1 (SHA-256), first 32 bytes of OKM.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha256(&ikm, &salt, &info);
        let hex: String = okm.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    }

    #[test]
    fn hkdf_domain_separation() {
        let m = master(7);
        assert_ne!(m.derive("gist-backup"), m.derive("cf-failover"));
        assert_ne!(m.derive("gist-backup"), m.derive("github-oauth"));
        // Ciphertext for one purpose does not decrypt under another.
        let enc = m.encrypt("gist-backup", b"aad", "s3cret-token").unwrap();
        assert!(enc.starts_with("enc2:"));
        assert_eq!(
            m.decrypt("jwt", "gist-backup", b"aad", &enc).unwrap().as_deref(),
            Some("s3cret-token")
        );
        assert!(m.decrypt("jwt", "cf-failover", b"aad", &enc).is_err());
        assert!(m.decrypt("jwt", "gist-backup", b"other", &enc).is_err());
    }

    #[test]
    fn deterministic_encryption_is_stable_and_aad_bound() {
        let m = master(7);
        let a = m.encrypt_deterministic("subscription-token", b"subscription:token", "tok-abc").unwrap();
        let b = m.encrypt_deterministic("subscription-token", b"subscription:token", "tok-abc").unwrap();
        let c = m.encrypt_deterministic("subscription-token", b"subscription:token", "tok-abd").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("enc2:"));
        assert!(!a.contains("tok-abc"));
        assert_eq!(
            m.decrypt("any-jwt", "subscription-token", b"subscription:token", &a)
                .unwrap()
                .as_deref(),
            Some("tok-abc")
        );
        assert!(m
            .decrypt("any-jwt", "subscription-token", b"subscription:uuid", &a)
            .is_err());
        assert!(master(8)
            .decrypt("any-jwt", "subscription-token", b"subscription:token", &a)
            .is_err());
        assert!(m.encrypt_deterministic("subscription-token", b"x", "").is_err());
    }

    #[test]
    fn legacy_ciphertext_still_decrypts_and_jwt_rotation_is_free() {
        // Legacy gist format: enc:v1: + SHA256("{jwt}|gist-backup").
        let legacy = AesCrypto::new("old-jwt|gist-backup").unwrap();
        let cipher = legacy.encrypt_with_aad(b"ghp_token", b"gist-backup:token").unwrap();
        let stored = format!("enc:v1:{cipher}");
        let m = master(9);
        assert_eq!(
            m.decrypt("old-jwt", "gist-backup", b"gist-backup:token", &stored).unwrap().as_deref(),
            Some("ghp_token")
        );
        // Legacy github format: enc: + SHA256("{jwt}|github-oauth").
        let legacy = AesCrypto::new("old-jwt|github-oauth").unwrap();
        let cipher = legacy.encrypt_with_aad(b"client-secret", b"github_oauth_secret").unwrap();
        assert_eq!(
            m.decrypt("old-jwt", "github-oauth", b"github_oauth_secret", &format!("enc:{cipher}"))
                .unwrap()
                .as_deref(),
            Some("client-secret")
        );
        // New ciphertext does not depend on the JWT secret at all.
        let enc = m.encrypt("github-oauth", b"github_oauth_secret", "client-secret").unwrap();
        assert_eq!(
            m.decrypt("rotated-jwt", "github-oauth", b"github_oauth_secret", &enc).unwrap().as_deref(),
            Some("client-secret")
        );
        // Wrong master key: explicit undecryptable error, not plaintext.
        let err = master(10).decrypt("jwt", "github-oauth", b"github_oauth_secret", &enc).unwrap_err();
        assert!(err.contains("主密钥"), "{err}");
        // Plaintext / empty are reported as not-encrypted.
        assert_eq!(m.decrypt("jwt", "gist-backup", b"aad", "").unwrap(), None);
        assert_eq!(m.decrypt("jwt", "gist-backup", b"aad", "plain-token").unwrap(), None);
    }

    #[test]
    fn key_material_parsing() {
        let hex = "ab".repeat(32);
        assert_eq!(parse_key_material(&hex, "x").unwrap(), [0xab; 32]);
        let b64 = general_purpose::STANDARD.encode([3u8; 32]);
        assert_eq!(parse_key_material(&b64, "x").unwrap(), [3u8; 32]);
        assert!(parse_key_material("short", "x").is_err());
        assert!(parse_key_material("", "x").is_err());
        // Passphrase path is deterministic.
        assert_eq!(
            parse_key_material("a long enough passphrase value!!", "x").unwrap(),
            parse_key_material("a long enough passphrase value!!", "x").unwrap()
        );
    }

    #[test]
    fn master_key_file_created_0600_and_reused() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-master-key-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("flyx.db");
        if std::env::var("FLYX_MASTER_KEY").is_ok_and(|v| !v.trim().is_empty()) {
            return; // env source takes priority; file path not exercised
        }
        let first = MasterKey::load(&db_path).unwrap();
        let key_file = dir.join("master.key");
        assert!(key_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
            // Loosen, reload: must be tightened back, same key.
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let second = MasterKey::load(&db_path).unwrap();
        assert_eq!(first.derive("gist-backup"), second.derive("gist-backup"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
        }
        // Corrupt file: hard error, no silent regeneration.
        std::fs::write(&key_file, "garbage").unwrap();
        assert!(MasterKey::load(&db_path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_encrypts_plaintext_and_legacy_secrets() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE gist_backup_config (id INTEGER PRIMARY KEY, token_enc TEXT, password_enc TEXT);
             CREATE TABLE tunnel_entry_failover (tunnel_id INTEGER PRIMARY KEY, api_token TEXT);
             CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);",
        )
        .unwrap();
        let m = master(11);
        // Gist: plaintext token + legacy enc:v1: password.
        let legacy = AesCrypto::new("old-jwt|gist-backup").unwrap();
        let legacy_pw = format!(
            "enc:v1:{}",
            legacy.encrypt_with_aad(b"backup-pw", b"gist-backup:password").unwrap()
        );
        conn.execute(
            "INSERT INTO gist_backup_config VALUES (1, 'ghp_plain_token', ?1)",
            rusqlite::params![legacy_pw],
        )
        .unwrap();
        // CF failover: plaintext token, undecryptable ciphertext, mask.
        conn.execute_batch(
            "INSERT INTO tunnel_entry_failover VALUES (1, 'cf-plain-token');
             INSERT INTO tunnel_entry_failover VALUES (2, 'enc2:not-valid');
             INSERT INTO tunnel_entry_failover VALUES (3, '********');
             INSERT INTO vite_config VALUES ('github_oauth_secret', 'plain-client-secret', 0);
             INSERT INTO vite_config VALUES ('notify_telegram_bot_token', '123:plain-bot', 0);
             INSERT INTO vite_config VALUES ('global_sub_token', 'plain-global-token', 0);
             INSERT INTO vite_config VALUES ('notify_webhook_url', 'https://h/hook?t=1', 0);
             INSERT INTO vite_config VALUES ('turnstile_secret_key', 'plain-turnstile-secret', 0);",
        )
        .unwrap();

        migrate_stored_secrets_conn(&m, "old-jwt", &conn);

        let (token_enc, password_enc): (String, String) = conn
            .query_row("SELECT token_enc, password_enc FROM gist_backup_config WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert!(token_enc.starts_with("enc2:"), "{token_enc}");
        assert!(password_enc.starts_with("enc2:"), "{password_enc}");
        assert_eq!(
            m.decrypt("any-jwt", "gist-backup", b"gist-backup:token", &token_enc).unwrap().as_deref(),
            Some("ghp_plain_token")
        );
        assert_eq!(
            m.decrypt("any-jwt", "gist-backup", b"gist-backup:password", &password_enc).unwrap().as_deref(),
            Some("backup-pw")
        );

        let cf: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT api_token FROM tunnel_entry_failover ORDER BY tunnel_id")
                .unwrap();
            stmt.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .flatten()
                .collect()
        };
        assert!(cf[0].starts_with("enc2:"), "{}", cf[0]);
        assert_eq!(
            m.decrypt("any-jwt", "cf-failover", b"tunnel:1", &cf[0]).unwrap().as_deref(),
            Some("cf-plain-token")
        );
        // Undecryptable and mask rows are left untouched, not encrypted.
        assert_eq!(cf[1], "enc2:not-valid");
        assert_eq!(cf[2], "********");

        let github: String = conn
            .query_row("SELECT value FROM vite_config WHERE name = 'github_oauth_secret'", [], |r| r.get(0))
            .unwrap();
        assert!(github.starts_with("enc2:"), "{github}");
        assert_eq!(
            m.decrypt("any-jwt", "github-oauth", b"github_oauth_secret", &github).unwrap().as_deref(),
            Some("plain-client-secret")
        );

        // Config secrets encrypted too, readable via get_secret_config,
        // and ciphertext is bound to its key name (AAD).
        for (key, plain) in [
            ("notify_telegram_bot_token", "123:plain-bot"),
            ("global_sub_token", "plain-global-token"),
            ("notify_webhook_url", "https://h/hook?t=1"),
        ] {
            let stored: String = conn
                .query_row("SELECT value FROM vite_config WHERE name = ?1", rusqlite::params![key], |r| r.get(0))
                .unwrap();
            assert!(stored.starts_with("enc2:"), "{key}: {stored}");
            assert_eq!(get_secret_config(&m, "any-jwt", &conn, key).as_deref(), Some(plain));
            assert!(m.decrypt_config_value("any-jwt", "other_key", &stored).is_err());
        }
        // Legacy alias migrated onto the canonical key, readable
        // by captcha's get_secret_config, alias row gone.
        assert_eq!(
            get_secret_config(&m, "any-jwt", &conn, "cloudflare_secret_key").as_deref(),
            Some("plain-turnstile-secret")
        );
        let legacy_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM vite_config WHERE name = 'turnstile_secret_key'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(legacy_left, 0);
        assert!(is_encrypted_config_key("cloudflare_secret_key"));
        assert!(!is_encrypted_config_key("app_name"));

        assert!(is_encrypted_config_key(" Cloudflare_Secret_Key "));

        // Idempotent: a second run changes nothing.
        migrate_stored_secrets_conn(&m, "old-jwt", &conn);
        let github2: String = conn
            .query_row("SELECT value FROM vite_config WHERE name = 'github_oauth_secret'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(github, github2);
    }

    #[test]
    fn migration_encrypts_subscription_credentials() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE gist_backup_config (id INTEGER PRIMARY KEY, token_enc TEXT, password_enc TEXT);
             CREATE TABLE tunnel_entry_failover (tunnel_id INTEGER PRIMARY KEY, api_token TEXT);
             CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);
             CREATE TABLE subscription (
                id INTEGER PRIMARY KEY, token TEXT NOT NULL UNIQUE,
                uuid TEXT NOT NULL, password TEXT NOT NULL);
             INSERT INTO subscription VALUES (1, 'sub-token-plain', 'sub-uuid-plain', 'sub-password-plain');",
        )
        .unwrap();
        let m = master(21);
        migrate_stored_secrets_conn(&m, "jwt", &conn);
        let (token, uuid, password): (String, String, String) = conn
            .query_row(
                "SELECT token, uuid, password FROM subscription WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        for raw in [&token, &uuid, &password] {
            assert!(raw.starts_with("enc2:"), "{raw}");
        }
        assert_eq!(
            m.decrypt("jwt", "subscription-token", b"subscription:token", &token)
                .unwrap()
                .as_deref(),
            Some("sub-token-plain")
        );
        assert_eq!(
            m.decrypt("jwt", "subscription-uuid", b"subscription:uuid", &uuid)
                .unwrap()
                .as_deref(),
            Some("sub-uuid-plain")
        );
        assert_eq!(
            m.decrypt("jwt", "subscription-password", b"subscription:password", &password)
                .unwrap()
                .as_deref(),
            Some("sub-password-plain")
        );
        // Idempotent second run.
        migrate_stored_secrets_conn(&m, "jwt", &conn);
        let token2: String = conn
            .query_row("SELECT token FROM subscription WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(token2, token);
    }

    #[test]
    fn migration_canonicalizes_variant_and_alias_secret_rows() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE gist_backup_config (id INTEGER PRIMARY KEY, token_enc TEXT, password_enc TEXT);
             CREATE TABLE tunnel_entry_failover (tunnel_id INTEGER PRIMARY KEY, api_token TEXT);
             CREATE TABLE vite_config (name TEXT PRIMARY KEY, value TEXT, time INTEGER);",
        )
        .unwrap();
        let m = master(12);
        // Canonical secret stored under a case variant, encrypted
        // under that variant name's AAD, plus a legacy alias row:
        // the variant (canonical) value wins, both shadows go.
        let variant_enc = m
            .encrypt("config-secret", b"Cloudflare_Secret_Key", "cf-real-secret")
            .unwrap();
        conn.execute(
            "INSERT INTO vite_config VALUES ('Cloudflare_Secret_Key', ?1, 0)",
            rusqlite::params![variant_enc],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO vite_config VALUES ('TURNSTILE_SECRET_KEY', 'legacy-alias-secret', 0);
             INSERT INTO vite_config VALUES ('GLOBAL_SUB_TOKEN', 'plain-global', 0);
             INSERT INTO vite_config VALUES ('Github_Oauth_Secret', 'plain-github', 0);",
        )
        .unwrap();
        migrate_stored_secrets_conn(&m, "jwt", &conn);
        assert_eq!(
            get_secret_config(&m, "jwt", &conn, "cloudflare_secret_key").as_deref(),
            Some("cf-real-secret")
        );
        assert_eq!(
            get_secret_config(&m, "jwt", &conn, "global_sub_token").as_deref(),
            Some("plain-global")
        );
        let names: Vec<String> = {
            let mut stmt = conn.prepare("SELECT name FROM vite_config ORDER BY name").unwrap();
            stmt.query_map([], |r| r.get::<_, String>(0)).unwrap().flatten().collect()
        };
        assert_eq!(
            names,
            vec!["cloudflare_secret_key", "github_oauth_secret", "global_sub_token"]
        );

        // Undecryptable exact canonical row blocks migration:
        // the recoverable alias is not deleted or overwritten.
        conn.execute_batch(
            "DELETE FROM vite_config;
             INSERT INTO vite_config VALUES ('cloudflare_secret_key', 'enc2:not-valid', 0);
             INSERT INTO vite_config VALUES ('turnstile_secret_key', 'recoverable-alias', 0);",
        )
        .unwrap();
        migrate_stored_secrets_conn(&m, "jwt", &conn);
        let left: i64 = conn
            .query_row("SELECT COUNT(*) FROM vite_config", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 2);

        // Undecryptable case-variant row + usable alias: the
        // alias migrates onto the canonical key, but the
        // undecryptable variant row is kept as recovery
        // material instead of being deleted unread.
        conn.execute_batch(
            "DELETE FROM vite_config;
             INSERT INTO vite_config VALUES ('Cloudflare_Secret_Key', 'enc2:not-valid', 0);
             INSERT INTO vite_config VALUES ('turnstile_secret_key', 'recoverable-alias', 0);",
        )
        .unwrap();
        migrate_stored_secrets_conn(&m, "jwt", &conn);
        assert_eq!(
            get_secret_config(&m, "jwt", &conn, "cloudflare_secret_key").as_deref(),
            Some("recoverable-alias")
        );
        let variant_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM vite_config WHERE name = 'Cloudflare_Secret_Key'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(variant_left, 1);
    }
}
