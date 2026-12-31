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

const PINNED_PUBLIC_KEY_HEX: &str = include_str!("../../../release-public-key.hex");

pub fn pinned_public_key_hex() -> &'static str {
    PINNED_PUBLIC_KEY_HEX.trim()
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

/// Verify against the public key pinned at build time.
pub fn verify_release_checksums(checksums: &[u8], signature: &[u8]) -> Result<(), String> {
    verify_release_checksums_with_key(checksums, signature, pinned_public_key_hex())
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
    fn pinned_public_key_is_valid_ed25519() {
        let bytes = parse_public_key_hex(pinned_public_key_hex()).unwrap();
        assert!(VerifyingKey::from_bytes(&bytes).is_ok());
    }
}
