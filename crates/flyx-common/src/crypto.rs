use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashSet, VecDeque};

const JWT_ALGORITHM: &str = "HmacSHA256";
pub const JWT_EXPIRE_DAYS: i64 = 7;
pub const WS_DIR_PANEL_TO_AGENT: &str = "panel->agent";
pub const WS_DIR_AGENT_TO_PANEL: &str = "agent->panel";
pub const WS_REPLAY_WINDOW_MS: i64 = 5 * 60 * 1000;

pub fn ws_aad(direction: &str, timestamp_ms: i64) -> Vec<u8> {
    format!("{direction}:{timestamp_ms}").into_bytes()
}

pub fn ws_auth_key_id(secret: &str) -> String {
    sha256_hex(format!("flyx-ws-id-v2:{secret}").as_bytes())
}

pub fn ws_auth_mac(secret: &str, ts_ms: i64, challenge: &str) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut kdf = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("hmac key");
    kdf.update(b"flyx-ws-auth-v2");
    let auth_key = kdf.finalize().into_bytes();

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&auth_key).expect("hmac key");
    // The server-issued one-time challenge must be covered by the MAC;
    // otherwise a captured handshake could be replayed with a fresh challenge.
    mac.update(format!("{ts_ms}:{challenge}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_ws_auth_mac(secret: &str, ts_ms: i64, challenge: &str, mac_hex: &str) -> bool {
    let expected = ws_auth_mac(secret, ts_ms, challenge);
    constant_time_eq(
        expected.as_bytes(),
        mac_hex.trim().to_ascii_lowercase().as_bytes(),
    )
}

pub struct ReplayGuard {
    seen: HashSet<[u8; 12]>,
    order: VecDeque<[u8; 12]>,
    max_entries: usize,
}

impl ReplayGuard {
    pub fn new(max_entries: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub fn check_and_record(&mut self, timestamp_ms: i64, nonce: [u8; 12]) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        if (now - timestamp_ms).abs() > WS_REPLAY_WINDOW_MS {
            bail!("message timestamp outside replay window");
        }
        if self.seen.contains(&nonce) {
            bail!("duplicate nonce detected");
        }
        if self.order.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(nonce);
        self.order.push_back(nonce);
        Ok(())
    }

    /// Returns all remembered nonces in insertion order so they can be
    /// persisted across process restarts by callers that have durable storage.
    pub fn export_nonces(&self) -> Vec<[u8; 12]> {
        self.order.iter().copied().collect()
    }

    /// Replaces the remembered nonce set (used when loading a persisted set).
    pub fn restore_nonces<I: IntoIterator<Item = [u8; 12]>>(&mut self, nonces: I) {
        self.seen.clear();
        self.order.clear();
        for nonce in nonces {
            if !self.seen.insert(nonce) {
                continue;
            }
            if self.order.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.seen.remove(&oldest);
                }
            }
            self.order.push_back(nonce);
        }
    }
}

#[derive(Clone)]
pub struct AesCrypto {
    key: [u8; 32],
}

impl AesCrypto {
    pub fn new(secret: &str) -> Result<Self> {
        if secret.is_empty() {
            bail!("secret is empty");
        }
        let mut hasher = Sha256::new();
        hasher.update(secret.as_bytes());
        let key: [u8; 32] = hasher.finalize().into();
        Ok(Self { key })
    }

    /// Direct key constructor for callers that already derived a
    /// 32-byte key with a proper KDF (e.g. HKDF domain separation in
    /// the panel master-key module).
    pub fn from_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn new_ws_v2(secret: &str) -> Result<Self> {
        if secret.is_empty() {
            bail!("secret is empty");
        }
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
            .map_err(|e| anyhow!("kdf init: {e}"))?;
        mac.update(b"flyx-ws-aead-v2");
        let key: [u8; 32] = mac.finalize().into_bytes().into();
        Ok(Self { key })
    }

    pub fn encrypt(&self, plain: &[u8]) -> Result<String> {
        self.encrypt_with_aad(plain, &[])
    }

    pub fn encrypt_with_aad(&self, plain: &[u8], aad: &[u8]) -> Result<String> {
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        self.encrypt_with_aad_and_nonce(plain, aad, nonce_bytes)
    }

    /// Encrypt with a caller-supplied nonce. Only for deterministic
    /// at-rest fields that must be looked up by equality (e.g. a
    /// random subscription token): the caller must derive the nonce
    /// with a PRF over the plaintext so equal plaintext maps to the
    /// same nonce and distinct plaintexts never reuse (key, nonce).
    /// Never use this with a fixed/reused nonce for general data.
    pub fn encrypt_with_aad_and_nonce(
        &self,
        plain: &[u8],
        aad: &[u8],
        nonce_bytes: [u8; 12],
    ) -> Result<String> {
        if plain.is_empty() {
            bail!("empty plaintext");
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("cipher init: {e}"))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: plain, aad })
            .map_err(|e| anyhow!("encrypt: {e}"))?;
        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(general_purpose::STANDARD.encode(out))
    }

    pub fn decrypt(&self, cipher_text: &str) -> Result<Vec<u8>> {
        let (plain, _) = self.decrypt_with_aad(cipher_text, &[])?;
        Ok(plain)
    }

    pub fn decrypt_with_aad(&self, cipher_text: &str, aad: &[u8]) -> Result<(Vec<u8>, [u8; 12])> {
        let raw = general_purpose::STANDARD.decode(cipher_text.trim())?;
        if raw.len() < 12 {
            bail!("ciphertext too short");
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("cipher init: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&raw[..12]);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plain = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &raw[12..],
                    aad,
                },
            )
            .map_err(|e| anyhow!("decrypt: {e}"))?;
        Ok((plain, nonce_bytes))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iat: i64,
    pub iat_ms: i64,
    pub exp: i64,
    pub user: String,
    pub name: String,
    pub role_id: i32,
    #[serde(default)]
    pub token_version: i64,
}

pub fn generate_token(user_id: i64, username: &str, role_id: i32, secret: &str) -> Result<String> {
    generate_token_at(
        user_id,
        username,
        role_id,
        secret,
        Utc::now().timestamp_millis(),
        0,
    )
}

/// Like `generate_token`, but records an explicit issuance time. Login uses
/// the timestamp captured before reading the stored password so that a
/// password change concurrent with bcrypt verification still invalidates the
/// resulting token (`claims.iat_ms > password_changed_at` no longer holds).
pub fn generate_token_at(
    user_id: i64,
    username: &str,
    role_id: i32,
    secret: &str,
    issued_at_ms: i64,
    token_version: i64,
) -> Result<String> {
    let header = TokenHeader {
        alg: JWT_ALGORITHM.to_string(),
        typ: "JWT".to_string(),
    };
    let iat_sec = issued_at_ms.div_euclid(1000);
    let claims = JwtClaims {
        sub: user_id.to_string(),
        iat: iat_sec,
        iat_ms: issued_at_ms,
        exp: iat_sec + JWT_EXPIRE_DAYS * 86_400,
        user: username.to_string(),
        name: username.to_string(),
        role_id,
        token_version,
    };
    let header_part = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let payload_part = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
    let signing_input = format!("{header_part}.{payload_part}");
    let sig = sign_hmac(&signing_input, secret)?;
    Ok(format!("{signing_input}.{sig}"))
}

pub fn validate_token(token: &str, secret: &str) -> Option<JwtClaims> {
    parse_claims(token, secret).ok()
}

pub fn parse_claims(token: &str, secret: &str) -> Result<JwtClaims> {
    let token = token.trim();
    if token.len() > 4096 {
        bail!("invalid token");
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        bail!("invalid token");
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let expected = sign_hmac(&signing_input, secret)?;
    if !constant_time_eq(expected.as_bytes(), parts[2].as_bytes()) {
        bail!("invalid signature");
    }
    // Header is checked even though verification is always HMAC-SHA256
    // (no alg confusion is possible): a token claiming another alg or
    // type was not issued by this panel.
    let header_bytes = general_purpose::URL_SAFE_NO_PAD.decode(parts[0])?;
    let header: TokenHeader = serde_json::from_slice(&header_bytes)?;
    if header.alg != JWT_ALGORITHM || header.typ != "JWT" {
        bail!("invalid token header");
    }
    let payload_bytes = general_purpose::URL_SAFE_NO_PAD.decode(parts[1])?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)?;
    let now = Utc::now().timestamp();
    if claims.exp <= now {
        bail!("token expired");
    }
    // Issued-in-the-future (beyond clock skew) or a lifetime longer
    // than this panel ever issues: reject, so a leaked signing oracle
    // for short tokens cannot mint a permanent one.
    if claims.iat > now + 300 || claims.exp - claims.iat > JWT_EXPIRE_DAYS * 86_400 + 300 {
        bail!("invalid token lifetime");
    }
    Ok(claims)
}

fn sign_hmac(content: &str, secret: &str) -> Result<String> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .map_err(|e| anyhow!("hmac init: {e}"))?;
    mac.update(content.as_bytes());
    let result = mac.finalize().into_bytes();
    Ok(general_purpose::URL_SAFE_NO_PAD.encode(result))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn md5_hex(plain: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(plain.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn hash_password(plain: &str) -> Result<String> {
    Ok(bcrypt::hash(plain, bcrypt::DEFAULT_COST)?)
}

/// Returns `(valid, needs_upgrade_from_legacy_md5)`.
pub fn verify_password(stored_hash: &str, plain: &str) -> (bool, bool) {
    if stored_hash.starts_with("$2") {
        let ok = bcrypt::verify(plain, stored_hash).unwrap_or(false);
        return (ok, false);
    }
    if md5_hex(plain).eq_ignore_ascii_case(stored_hash.trim()) {
        return (true, true);
    }
    (false, false)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_file_hex(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

// ============================================================================
// Pure-Rust RFC 7748 X25519 & Reality / WireGuard Keypair Helpers
// ============================================================================

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const FE_121665: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn fe_car(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        let next = if i < 15 { i + 1 } else { 0 };
        let mul = if i == 15 { 38 } else { 1 };
        o[next] += (c - 1) * mul;
        o[i] -= c << 16;
    }
}

fn fe_sel(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_car(&mut t);
    fe_car(&mut t);
    fe_car(&mut t);
    let mut m = FE_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = FE_ZERO;
    o.copy_from_slice(&t[..16]);
    fe_car(&mut o);
    fe_car(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// RFC 7748 X25519 scalar multiplication.
pub fn x25519(scalar: [u8; 32], u_coord: [u8; 32]) -> [u8; 32] {
    let mut z = scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = fe_unpack(&u_coord);
    let mut a = FE_ONE;
    let mut b = x;
    let mut c = FE_ZERO;
    let mut d = FE_ONE;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);

        let mut e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &FE_121665);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e);

        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);
    }

    let inv_c = fe_inv(&c);
    let out = fe_mul(&a, &inv_c);
    fe_pack(&out)
}

/// Derives the X25519 public key from a 32-byte private key using basepoint u = 9.
pub fn x25519_public_key(private_key: [u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private_key, base)
}

/// Generates a clamped X25519 `(private_key, public_key)` pair.
pub fn generate_x25519_keypair_raw() -> ([u8; 32], [u8; 32]) {
    let mut sk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk);
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    let pk = x25519_public_key(sk);
    (sk, pk)
}

fn decode_x25519_key(encoded: &str) -> Result<[u8; 32]> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        bail!("empty X25519 key");
    }
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| general_purpose::STANDARD.decode(trimmed))
        .map_err(|e| anyhow!("invalid X25519 base64 key: {e}"))?;
    if bytes.len() != 32 {
        bail!("invalid X25519 key length: {} (expected 32)", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Generates a Reality X25519 `(privateKey, publicKey)` pair encoded in base64url without padding.
pub fn generate_reality_keypair() -> (String, String) {
    let (sk, pk) = generate_x25519_keypair_raw();
    (
        general_purpose::URL_SAFE_NO_PAD.encode(sk),
        general_purpose::URL_SAFE_NO_PAD.encode(pk),
    )
}

/// Derives the base64url (no padding) Reality public key from an encoded X25519 private key.
pub fn derive_reality_public_key(priv_encoded: &str) -> Result<String> {
    let sk = decode_x25519_key(priv_encoded)?;
    let pk = x25519_public_key(sk);
    Ok(general_purpose::URL_SAFE_NO_PAD.encode(pk))
}

/// Generates a 16-hex-character (8-byte) Reality shortId.
pub fn generate_reality_short_id() -> String {
    let mut buf = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Generates a WireGuard X25519 `(privateKey, publicKey)` pair encoded in standard Base64.
pub fn generate_wireguard_keypair() -> (String, String) {
    let (sk, pk) = generate_x25519_keypair_raw();
    (
        general_purpose::STANDARD.encode(sk),
        general_purpose::STANDARD.encode(pk),
    )
}

/// Derives the standard-Base64 WireGuard public key from an encoded X25519 private key.
pub fn derive_wireguard_public_key(priv_encoded: &str) -> Result<String> {
    let sk = decode_x25519_key(priv_encoded)?;
    let pk = x25519_public_key(sk);
    Ok(general_purpose::STANDARD.encode(pk))
}


// ---------------------------------------------------------------------------
// Password-encrypted backup envelope (H6/M23)
//
// PBKDF2-HMAC-SHA256 (310k iterations, OWASP 2023 guidance for
// PBKDF2-HMAC-SHA256) + AES-256-GCM. The envelope is self-describing so a
// future format bump can still decrypt old backups.
// ---------------------------------------------------------------------------

pub const BACKUP_ENVELOPE_FORMAT: &str = "flyx-backup-encrypted";
pub const BACKUP_PBKDF2_ITERATIONS: u32 = 310_000;
const BACKUP_PBKDF2_MIN_ITERATIONS: u32 = 100_000;
const BACKUP_PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub format: String,
    pub version: u32,
    pub kdf: String,
    pub iterations: u32,
    /// Base64, 16 random bytes.
    pub salt: String,
    /// Base64, 12 random bytes.
    pub nonce: String,
    /// Base64 AES-256-GCM ciphertext (tag appended by the AEAD).
    pub ciphertext: String,
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    // Single 32-byte block is all we need for an AES-256 key.
    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("hmac key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&u);
    for _ in 1..iterations {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("hmac key");
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

fn backup_aad(iterations: u32) -> Vec<u8> {
    format!("{BACKUP_ENVELOPE_FORMAT}:v1:pbkdf2-hmac-sha256:{iterations}").into_bytes()
}

pub fn encrypt_backup(plaintext: &[u8], password: &str) -> Result<BackupEnvelope> {
    if password.chars().count() < 8 {
        bail!("backup password must be at least 8 characters");
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, BACKUP_PBKDF2_ITERATIONS);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher init: {e}"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &backup_aad(BACKUP_PBKDF2_ITERATIONS),
            },
        )
        .map_err(|e| anyhow!("backup encryption failed: {e}"))?;
    Ok(BackupEnvelope {
        format: BACKUP_ENVELOPE_FORMAT.to_string(),
        version: 1,
        kdf: "pbkdf2-hmac-sha256".to_string(),
        iterations: BACKUP_PBKDF2_ITERATIONS,
        salt: general_purpose::STANDARD.encode(salt),
        nonce: general_purpose::STANDARD.encode(nonce),
        ciphertext: general_purpose::STANDARD.encode(ciphertext),
    })
}

pub fn decrypt_backup(envelope: &BackupEnvelope, password: &str) -> Result<Vec<u8>> {
    if envelope.format != BACKUP_ENVELOPE_FORMAT || envelope.version != 1 {
        bail!("unsupported backup envelope format/version");
    }
    if envelope.kdf != "pbkdf2-hmac-sha256" {
        bail!("unsupported backup kdf: {}", envelope.kdf);
    }
    // Bound attacker-controlled KDF cost and reject downgraded parameters.
    if !(BACKUP_PBKDF2_MIN_ITERATIONS..=BACKUP_PBKDF2_MAX_ITERATIONS)
        .contains(&envelope.iterations)
    {
        bail!("backup kdf iterations out of accepted range");
    }
    let salt = general_purpose::STANDARD
        .decode(&envelope.salt)
        .map_err(|_| anyhow!("invalid backup salt encoding"))?;
    let nonce = general_purpose::STANDARD
        .decode(&envelope.nonce)
        .map_err(|_| anyhow!("invalid backup nonce encoding"))?;
    if salt.len() != 16 || nonce.len() != 12 {
        bail!("invalid backup salt/nonce length");
    }
    let ciphertext = general_purpose::STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| anyhow!("invalid backup ciphertext encoding"))?;
    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, envelope.iterations);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher init: {e}"))?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &backup_aad(envelope.iterations),
            },
        )
        .map_err(|_| anyhow!("backup decryption failed: wrong password or corrupted backup"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_guard_export_restore_preserves_rejections() {
        let ts = Utc::now().timestamp_millis();
        let mut guard = ReplayGuard::new(2);
        assert!(guard.check_and_record(ts, [1u8; 12]).is_ok());
        assert!(guard.check_and_record(ts, [2u8; 12]).is_ok());
        let exported = guard.export_nonces();
        let mut restored = ReplayGuard::new(2);
        restored.restore_nonces(exported);
        assert!(restored.check_and_record(ts, [1u8; 12]).is_err());
        assert!(restored.check_and_record(ts, [2u8; 12]).is_err());
        assert!(restored.check_and_record(ts, [3u8; 12]).is_ok());
    }

    #[test]
    fn aes_roundtrip() {
        let c = AesCrypto::new("node-secret-123").unwrap();
        let msg = br#"{"cpu_usage":12.5,"uptime":42}"#;
        let enc = c.encrypt(msg).unwrap();
        let dec = c.decrypt(&enc).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn jwt_roundtrip() {
        let token = generate_token(1, "admin_user", 0, "super-secret").unwrap();
        let claims = validate_token(&token, "super-secret").unwrap();
        assert_eq!(claims.sub, "1");
        assert_eq!(claims.user, "admin_user");
        assert_eq!(claims.role_id, 0);
        assert!(validate_token(&token, "wrong-secret").is_none());
    }

    #[test]
    fn jwt_header_and_lifetime_are_enforced() {
        // Correctly signed but claiming alg=none: rejected.
        let header = general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&JwtClaims {
                sub: "1".into(),
                iat: Utc::now().timestamp(),
                iat_ms: Utc::now().timestamp_millis(),
                exp: Utc::now().timestamp() + 3600,
                user: "a".into(),
                name: "a".into(),
                role_id: 0,
                token_version: 0,
            })
            .unwrap(),
        );
        let input = format!("{header}.{payload}");
        let forged = format!("{input}.{}", sign_hmac(&input, "secret").unwrap());
        assert!(validate_token(&forged, "secret").is_none());
        // Over-long lifetime signed with the real secret: rejected.
        let issued = Utc::now().timestamp_millis();
        let token = generate_token_at(1, "a", 0, "secret", issued, 0).unwrap();
        assert!(validate_token(&token, "secret").is_some());
        let mut parts: Vec<&str> = token.split('.').collect();
        let claims: JwtClaims =
            serde_json::from_slice(&general_purpose::URL_SAFE_NO_PAD.decode(parts[1]).unwrap())
                .unwrap();
        let long = JwtClaims { exp: claims.iat + 365 * 86_400, ..claims };
        let payload = general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&long).unwrap());
        let input = format!("{}.{payload}", parts[0]);
        parts[1] = &payload;
        let forged = format!("{input}.{}", sign_hmac(&input, "secret").unwrap());
        assert!(validate_token(&forged, "secret").is_none());
        assert!(validate_token(&"x".repeat(5000), "secret").is_none());
    }

    #[test]
    fn jwt_issued_at_can_be_pinned_to_login_start() {
        let issued_at = Utc::now().timestamp_millis() - 5_000;
        let token = generate_token_at(7, "alice", 1, "secret", issued_at, 3).unwrap();
        let claims = validate_token(&token, "secret").unwrap();
        assert_eq!(claims.iat_ms, issued_at);
        assert_eq!(claims.token_version, 3);
        assert_eq!(claims.iat, issued_at.div_euclid(1000));
        assert_eq!(claims.exp, issued_at.div_euclid(1000) + JWT_EXPIRE_DAYS * 86_400);
    }

    #[test]
    fn password_bcrypt_and_md5() {
        let hashed = hash_password("admin_user").unwrap();
        assert_eq!(verify_password(&hashed, "admin_user"), (true, false));
        assert_eq!(verify_password(&hashed, "bad"), (false, false));
        let legacy = md5_hex("admin_user");
        assert_eq!(verify_password(&legacy, "admin_user"), (true, true));
    }

    #[test]
    fn aes_aad_and_replay_guard() {
        let c = AesCrypto::new("node-secret-123").unwrap();
        let ts = Utc::now().timestamp_millis();
        let aad = ws_aad(WS_DIR_PANEL_TO_AGENT, ts);
        let enc = c.encrypt_with_aad(br#"{"type":"ping"}"#, &aad).unwrap();
        let (dec, nonce) = c.decrypt_with_aad(&enc, &aad).unwrap();
        assert_eq!(dec, br#"{"type":"ping"}"#);
        let wrong_aad = ws_aad(WS_DIR_AGENT_TO_PANEL, ts);
        assert!(c.decrypt_with_aad(&enc, &wrong_aad).is_err());

        let mut guard = ReplayGuard::new(2);
        assert!(guard.check_and_record(ts, nonce).is_ok());
        assert!(guard.check_and_record(ts, nonce).is_err());
        assert!(guard.check_and_record(ts - WS_REPLAY_WINDOW_MS - 10_000, [1u8; 12]).is_err());
    }

    #[test]
    fn x25519_rfc7748_and_reality_helpers() {
        // RFC 7748 Section 6.1 test vectors
        let a_sk: [u8; 32] = hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap()
            .try_into()
            .unwrap();
        let a_pk_expected = hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").unwrap();
        let a_pk = x25519_public_key(a_sk);
        assert_eq!(a_pk.as_slice(), a_pk_expected.as_slice());

        let b_sk: [u8; 32] = hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
            .unwrap()
            .try_into()
            .unwrap();
        let b_pk_expected = hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").unwrap();
        let b_pk = x25519_public_key(b_sk);
        assert_eq!(b_pk.as_slice(), b_pk_expected.as_slice());

        let shared_expected = hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742").unwrap();
        assert_eq!(x25519(a_sk, b_pk).as_slice(), shared_expected.as_slice());
        assert_eq!(x25519(b_sk, a_pk).as_slice(), shared_expected.as_slice());

        let (r_sk, r_pk) = generate_reality_keypair();
        assert_eq!(r_sk.len(), 43);
        assert_eq!(r_pk.len(), 43);
        assert_eq!(derive_reality_public_key(&r_sk).unwrap(), r_pk);

        let sid = generate_reality_short_id();
        assert_eq!(sid.len(), 16);
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit()));

        let (wg_sk, wg_pk) = generate_wireguard_keypair();
        assert_eq!(derive_wireguard_public_key(&wg_sk).unwrap(), wg_pk);
    }

    #[test]
    fn ws_v2_hkdf_and_auth_mac() {
        let secret = "node-secret-abc";
        let legacy = AesCrypto::new(secret).unwrap();
        let v2 = AesCrypto::new_ws_v2(secret).unwrap();

        let enc = v2.encrypt(br#"{"ok":true}"#).unwrap();
        assert_eq!(v2.decrypt(&enc).unwrap(), br#"{"ok":true}"#);
        assert!(legacy.decrypt(&enc).is_err());

        let key_id = ws_auth_key_id(secret);
        assert_eq!(key_id.len(), 64);
        assert_ne!(key_id, secret);

        let ts = Utc::now().timestamp_millis();
        let challenge = "0".repeat(64);
        let mac = ws_auth_mac(secret, ts, &challenge);
        assert!(verify_ws_auth_mac(secret, ts, &challenge, &mac));
        assert!(!verify_ws_auth_mac(secret, ts + 1, &challenge, &mac));
        assert!(!verify_ws_auth_mac(secret, ts, "1".repeat(64).as_str(), &mac));
        assert!(!verify_ws_auth_mac("other-secret", ts, &challenge, &mac));
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
    #[test]
    fn backup_envelope_roundtrip_and_wrong_password() {
        let plain = br#"{"configs":{"global_sub_token":"s3cret"}}"#;
        let env = encrypt_backup(plain, "correct horse battery").unwrap();
        assert_eq!(env.format, BACKUP_ENVELOPE_FORMAT);
        assert!(env.iterations >= 200_000);
        assert!(!env.ciphertext.contains("s3cret"));
        assert_eq!(decrypt_backup(&env, "correct horse battery").unwrap(), plain);
        assert!(decrypt_backup(&env, "wrong password").is_err());
        // Tampered ciphertext and downgraded KDF params are rejected.
        let mut tampered = env.clone();
        tampered.ciphertext = general_purpose::STANDARD.encode([0u8; 32]);
        assert!(decrypt_backup(&tampered, "correct horse battery").is_err());
        let mut downgraded = env.clone();
        downgraded.iterations = 1;
        assert!(decrypt_backup(&downgraded, "correct horse battery").is_err());
        assert!(encrypt_backup(plain, "short").is_err());
    }

}
