//! Signed release manifest verification.
//!
//! Both the panel and the agent verify that a release's `checksums.txt`
//! carries a valid detached Ed25519 signature from the offline release
//! signing key compiled into the binaries (`release-public-key.hex`).
//! This replaces trusting a same-origin `checksums.txt` fetched over TLS
//! from GitHub (or a panel cache) as the sole integrity anchor.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Domain separation prefix signed together with the checksums bytes.
pub const RELEASE_SIG_DOMAIN: &[u8] = b"flyx-release-v1\0";
/// Detached signature file name next to `checksums.txt`.
pub const RELEASE_SIGNATURE_FILE: &str = "checksums.txt.sig";
/// Expected size of a raw Ed25519 signature.
pub const RELEASE_SIGNATURE_LEN: usize = 64;

/// Signed version marker embedded in checksums.txt. The marker is
/// inside the signed bytes, so a mirror/replay of an old signed
/// release manifest cannot be installed under a different version URL.
pub const RELEASE_VERSION_MARKER_PREFIX: &str = "# flyx-release-version:";

const PINNED_PUBLIC_KEY_HEX: &str = include_str!("../../../release-public-key.hex");

/// All pinned release public keys (one 64-hex key per non-comment line).
/// Multiple keys permit a staged rotation: add the new key alongside the
/// old one, publish a release signed by the old key to distribute the new
/// verifier, then switch signing to the new key and retire the old line.
pub fn pinned_public_keys_hex() -> Vec<&'static str> {
    PINNED_PUBLIC_KEY_HEX
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            (!t.is_empty() && !t.starts_with('#')).then_some(t)
        })
        .collect()
}

pub fn pinned_public_key_hex() -> &'static str {
    // Compatibility helper: first pinned key (legacy single-key callers).
    PINNED_PUBLIC_KEY_HEX
        .lines()
        .map(str::trim)
        .find(|t| !t.is_empty() && !t.starts_with('#'))
        .unwrap_or("")
}

/// Normalize/validate a semver-ish release version (`v` prefix stripped;
/// three numeric core components; optional `-pre` suffix).
pub fn normalize_release_version(raw: &str) -> Result<String, String> {
    let v = raw.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 6 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("版本号格式无效: {raw}"));
    }
    if let Some(pre) = pre {
        if pre.is_empty()
            || pre.len() > 32
            || !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || pre.starts_with('.')
            || pre.ends_with('.')
            || pre.contains("..")
        {
            return Err(format!("版本号格式无效: {raw}"));
        }
        return Ok(format!("{core}-{pre}"));
    }
    Ok(core.to_string())
}

/// Extract the signed release version marker from a checksums manifest.
/// Rejects missing, malformed, or conflicting markers.
pub fn release_manifest_version(checksums: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(checksums)
        .map_err(|_| "发布清单不是 UTF-8 文本".to_string())?;
    let mut found: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix(RELEASE_VERSION_MARKER_PREFIX) else {
            continue;
        };
        let v = normalize_release_version(rest)
            .map_err(|e| format!("发布清单版本标记无效: {e}"))?;
        if let Some(prev) = &found {
            if prev != &v {
                return Err(format!(
                    "发布清单包含冲突的版本标记: v{prev} / v{v}"
                ));
            }
        }
        found = Some(v);
    }
    found.ok_or_else(|| {
        "发布清单缺少已签名版本标记（# flyx-release-version: ...），拒绝未绑定版本的发布清单".to_string()
    })
}

fn signed_message(checksums: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(RELEASE_SIG_DOMAIN.len() + checksums.len());
    msg.extend_from_slice(RELEASE_SIG_DOMAIN);
    msg.extend_from_slice(checksums);
    msg
}

pub fn parse_public_key_hex(raw: &str) -> Result<[u8; 32], String> {
    let t = raw.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("发布签名公钥格式无效（需 64 位十六进制 Ed25519 公钥）".into());
    }
    let bytes = hex::decode(t).map_err(|e| format!("发布签名公钥解码失败: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verify a raw 64-byte Ed25519 signature over `domain || checksums`
/// with an explicit public key (used by tests/tooling).
pub fn verify_release_checksums_with_key(
    checksums: &[u8],
    signature: &[u8],
    public_key_hex: &str,
) -> Result<(), String> {
    if signature.len() != RELEASE_SIGNATURE_LEN {
        return Err(format!(
            "发布签名长度无效（期望 {RELEASE_SIGNATURE_LEN} 字节，实际 {}）",
            signature.len()
        ));
    }
    let key_bytes = parse_public_key_hex(public_key_hex)?;
    let verifying = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| format!("发布签名公钥无效: {e}"))?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature);
    let sig = Signature::from_bytes(&sig_bytes);
    verifying
        .verify_strict(&signed_message(checksums), &sig)
        .map_err(|_| "checksums.txt 发布签名校验失败，拒绝使用该发布清单".to_string())
}

/// Verify against any public key pinned at build time (multi-key rotation).
pub fn verify_release_checksums(checksums: &[u8], signature: &[u8]) -> Result<(), String> {
    let keys = pinned_public_keys_hex();
    if keys.is_empty() {
        return Err("未配置发布签名公钥".to_string());
    }
    let mut last_err = String::new();
    for key in keys {
        match verify_release_checksums_with_key(checksums, signature, key) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Verify the signature AND require the signed manifest version marker to
/// equal `expected_version` (blocks replaying an old signed release).
pub fn verify_release_checksums_for_version_with_key(
    checksums: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    expected_version: &str,
) -> Result<String, String> {
    verify_release_checksums_with_key(checksums, signature, public_key_hex)?;
    let expected = normalize_release_version(expected_version)?;
    let actual = release_manifest_version(checksums)?;
    if actual != expected {
        return Err(format!(
            "发布清单版本 v{actual} 与请求版本 v{expected} 不一致，拒绝使用（疑似重放旧发布）"
        ));
    }
    Ok(actual)
}

/// Verify signature against pinned key(s) and bind the manifest version.
pub fn verify_release_checksums_for_version(
    checksums: &[u8],
    signature: &[u8],
    expected_version: &str,
) -> Result<String, String> {
    let expected = normalize_release_version(expected_version)?;
    let keys = pinned_public_keys_hex();
    if keys.is_empty() {
        return Err("未配置发布签名公钥".to_string());
    }
    let mut last_err = String::new();
    for key in keys {
        match verify_release_checksums_for_version_with_key(
            checksums,
            signature,
            key,
            &expected,
        ) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Sign for release tooling/tests with a raw 32-byte Ed25519 seed.
pub fn sign_release_checksums_with_key(checksums: &[u8], seed: &[u8; 32]) -> [u8; 64] {
    let signing = SigningKey::from_bytes(seed);
    signing.sign(&signed_message(checksums)).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_checksums_verify_and_tamper_fails() {
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let pk_hex = hex::encode(signing.verifying_key().to_bytes());
        let checksums = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  flrx-linux-amd64.tar.gz\n";
        let sig = sign_release_checksums_with_key(checksums, &seed);
        verify_release_checksums_with_key(checksums, &sig, &pk_hex).unwrap();
        // Tampered manifest or signature fails.
        let mut tampered = checksums.to_vec();
        tampered[0] = b'b';
        assert!(verify_release_checksums_with_key(&tampered, &sig, &pk_hex).is_err());
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(verify_release_checksums_with_key(checksums, &bad_sig, &pk_hex).is_err());
        // Truncated / wrong key fails.
        assert!(verify_release_checksums_with_key(checksums, &sig[..63], &pk_hex).is_err());
        assert!(verify_release_checksums_with_key(checksums, &sig, "zz").is_err());
    }

    #[test]
    fn signed_manifest_version_binding_blocks_replay() {
        let seed = [9u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let pk_hex = hex::encode(signing.verifying_key().to_bytes());
        let sums = b"# flyx-release-version: 4.4.0\n0000000000000000000000000000000000000000000000000000000000000000  flrx-linux-amd64.tar.gz\n";
        let sig = sign_release_checksums_with_key(sums, &seed);
        assert_eq!(
            verify_release_checksums_for_version_with_key(sums, &sig, &pk_hex, "4.4.0").unwrap(),
            "4.4.0"
        );
        assert_eq!(
            verify_release_checksums_for_version_with_key(sums, &sig, &pk_hex, "v4.4.0").unwrap(),
            "4.4.0"
        );
        assert!(verify_release_checksums_for_version_with_key(sums, &sig, &pk_hex, "4.4.1").is_err());
        let no_marker = b"0000000000000000000000000000000000000000000000000000000000000000  flrx-linux-amd64.tar.gz\n";
        let sig2 = sign_release_checksums_with_key(no_marker, &seed);
        assert!(verify_release_checksums_with_key(no_marker, &sig2, &pk_hex).is_ok());
        assert!(verify_release_checksums_for_version_with_key(no_marker, &sig2, &pk_hex, "4.4.0").is_err());
        assert!(release_manifest_version(no_marker).is_err());
        let conflict = b"# flyx-release-version: 4.4.0\n# flyx-release-version: 4.4.1\n";
        assert!(release_manifest_version(conflict).is_err());
        let bad = b"# flyx-release-version: 4.4\n";
        assert!(release_manifest_version(bad).is_err());
        assert_eq!(normalize_release_version("v4.4.0-rc.2").unwrap(), "4.4.0-rc.2");
    }

    #[test]
    fn pinned_public_key_is_valid_ed25519() {
        let keys = pinned_public_keys_hex();
        assert!(!keys.is_empty());
        for key in keys {
            let bytes = parse_public_key_hex(key).unwrap();
            assert!(VerifyingKey::from_bytes(&bytes).is_ok());
        }
        let bytes = parse_public_key_hex(pinned_public_key_hex()).unwrap();
        assert!(VerifyingKey::from_bytes(&bytes).is_ok());
    }

    #[test]
    fn pinned_hex_and_embedded_script_pems_match() {
        use base64::Engine as _;

        const ED25519_SPKI_PREFIX: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];

        let mut expected: Vec<[u8; 32]> = pinned_public_keys_hex()
            .into_iter()
            .map(|k| {
                let raw = parse_public_key_hex(k).expect("pinned hex key must be valid");
                VerifyingKey::from_bytes(&raw).expect("pinned key must be valid Ed25519");
                raw
            })
            .collect();
        assert_eq!(expected.len(), 1, "expected exactly one active pinned release key");
        expected.sort();

        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for rel in [
            "../../scripts/install-agent.sh",
            "../../scripts/install-panel.sh",
            "../../crates/flyx-panel/src/routes/node.rs",
        ] {
            let path = manifest_dir.join(rel);
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let marker = "RELEASE_PUBKEYS_PEM='";
            let start = content
                .find(marker)
                .unwrap_or_else(|| panic!("missing RELEASE_PUBKEYS_PEM in {rel}"))
                + marker.len();
            let rest = &content[start..];
            let end = rest
                .find('\'')
                .unwrap_or_else(|| panic!("unterminated RELEASE_PUBKEYS_PEM in {rel}"));
            let pem_bundle = &rest[..end];

            let mut parsed: Vec<[u8; 32]> = Vec::new();
            let mut cursor = pem_bundle;
            const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
            const END: &str = "-----END PUBLIC KEY-----";
            while let Some(bpos) = cursor.find(BEGIN) {
                let after_begin = &cursor[bpos + BEGIN.len()..];
                let epos = after_begin
                    .find(END)
                    .unwrap_or_else(|| panic!("unterminated PEM block in {rel}"));
                let b64: String = after_begin[..epos]
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                let der = base64::engine::general_purpose::STANDARD
                    .decode(&b64)
                    .unwrap_or_else(|e| panic!("invalid base64 PEM in {rel}: {e}"));
                assert_eq!(
                    der.len(),
                    ED25519_SPKI_PREFIX.len() + 32,
                    "unexpected Ed25519 SPKI DER length in {rel}"
                );
                assert_eq!(
                    &der[..ED25519_SPKI_PREFIX.len()],
                    &ED25519_SPKI_PREFIX,
                    "unexpected Ed25519 SPKI prefix in {rel}"
                );
                let mut raw = [0u8; 32];
                raw.copy_from_slice(&der[ED25519_SPKI_PREFIX.len()..]);
                VerifyingKey::from_bytes(&raw)
                    .unwrap_or_else(|e| panic!("invalid Ed25519 key in {rel}: {e}"));
                parsed.push(raw);
                cursor = &after_begin[epos + END.len()..];
            }
            assert!(!parsed.is_empty(), "no PEM blocks parsed from {rel}");
            parsed.sort();
            assert_eq!(
                parsed, expected,
                "embedded RELEASE_PUBKEYS_PEM in {rel} does not match release-public-key.hex"
            );
        }
    }
}
