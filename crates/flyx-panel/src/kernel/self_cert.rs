//! Pure-Rust X.509 v3 ECDSA P-256 self-signed TLS certificate generator.
//!
//! Used for `security.certMode == "self"` inbounds so sing-box and Xray
//! receive real PEM certificate/key pairs without external `openssl`
//! invocations, while the panel automatically computes and pins both
//! SHA-256 fingerprints clients distinguish: the whole certificate
//! (`security.certFingerprint` / `pinSHA256`, mihomo/Surge/Xray) and
//! the SubjectPublicKeyInfo (`security.certPublicKeyFingerprint`,
//! sing-box `certificate_public_key_sha256`). The two hashes cover
//! different bytes and are never interchangeable.

use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

/// Generated self-signed certificate bundle.
#[derive(Debug, Clone)]
pub struct SelfSignedCert {
    pub cert_pem: String,
    pub key_pem: String,
    /// Lowercase 64-hex SHA-256 of the DER-encoded X.509 certificate
    /// (matches `openssl x509 -noout -fingerprint -sha256`).
    pub sha256_hex: String,
    /// Lowercase 64-hex SHA-256 of the DER-encoded
    /// SubjectPublicKeyInfo (matches sing-box
    /// `certificate_public_key_sha256` once base64-encoded, and
    /// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform
    /// der | openssl dgst -sha256`).
    pub spki_sha256_hex: String,
}

// ASN.1 DER OID value encodings (without tag/length).
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x31, &body)
}

fn der_int_unsigned(raw: &[u8]) -> Vec<u8> {
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let slice = &raw[first_nz..];
    if slice.is_empty() {
        return der_tlv(0x02, &[0x00]);
    }
    if slice[0] & 0x80 != 0 {
        let mut body = Vec::with_capacity(slice.len() + 1);
        body.push(0x00);
        body.extend_from_slice(slice);
        der_tlv(0x02, &body)
    } else {
        der_tlv(0x02, slice)
    }
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_bool_true() -> Vec<u8> {
    der_tlv(0x01, &[0xff])
}

fn der_explicit(ctx_tag: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | ctx_tag, inner)
}

fn der_time(dt: DateTime<Utc>) -> Vec<u8> {
    // RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
    let year = dt.format("%Y").to_string().parse::<i32>().unwrap_or(2026);
    if year < 2050 {
        let s = dt.format("%y%m%d%H%M%SZ").to_string();
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = dt.format("%Y%m%d%H%M%SZ").to_string();
        der_tlv(0x18, s.as_bytes())
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64_STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Generate a 10-year ECDSA P-256 self-signed X.509 v3 certificate for `sni`
/// (domain name or IP literal).
pub fn generate_self_signed_tls_cert(sni: &str) -> SelfSignedCert {
    let host = sni.trim();
    let cn = if host.is_empty() { "localhost" } else { host };

    let signing_key = SigningKey::random(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let pub_point = verifying_key.to_encoded_point(false);
    let pub_bytes = pub_point.as_bytes(); // 65 bytes uncompressed SEC1

    // 1. PKCS#8 PrivateKeyInfo (RFC 5208 + RFC 5915 ECPrivateKey).
    let ec_ver = der_int_unsigned(&[1]);
    let ec_priv = der_octet_string(&signing_key.to_bytes());
    let ec_pub_ext = der_explicit(1, &der_bit_string(pub_bytes));
    let ec_priv_key_der = der_seq(&[&ec_ver, &ec_priv, &ec_pub_ext]);

    let pkcs8_ver = der_int_unsigned(&[0]);
    let ec_alg_id = der_seq(&[&der_oid(OID_EC_PUBLIC_KEY), &der_oid(OID_PRIME256V1)]);
    let pkcs8_key_octet = der_octet_string(&ec_priv_key_der);
    let pkcs8_der = der_seq(&[&pkcs8_ver, &ec_alg_id, &pkcs8_key_octet]);
    let key_pem = encode_pem("PRIVATE KEY", &pkcs8_der);

    // 2. X.509 v3 TBSCertificate.
    let version = der_explicit(0, &der_int_unsigned(&[2])); // v3 = 2
    let mut serial_raw = [0u8; 16];
    OsRng.fill_bytes(&mut serial_raw);
    serial_raw[0] &= 0x7f; // positive integer
    if serial_raw.iter().all(|&b| b == 0) {
        serial_raw[15] = 1;
    }
    let serial = der_int_unsigned(&serial_raw);
    let sig_alg = der_seq(&[&der_oid(OID_ECDSA_WITH_SHA256)]);

    // Name: SEQUENCE { SET { SEQUENCE { OID commonName, UTF8String cn } } }
    let cn_atv = der_seq(&[&der_oid(OID_COMMON_NAME), &der_tlv(0x0c, cn.as_bytes())]);
    let rdn = der_set(&[&cn_atv]);
    let name = der_seq(&[&rdn]);

    let now = Utc::now();
    let not_before = der_time(now - Duration::days(1));
    let not_after = der_time(now + Duration::days(3650));
    let validity = der_seq(&[&not_before, &not_after]);

    let spki = der_seq(&[&ec_alg_id, &der_bit_string(pub_bytes)]);

    // Extensions:
    // - BasicConstraints (critical): CA:FALSE -> empty SEQUENCE
    let ext_bc = der_seq(&[
        &der_oid(OID_BASIC_CONSTRAINTS),
        &der_bool_true(),
        &der_octet_string(&der_seq(&[])),
    ]);
    // - KeyUsage (critical): digitalSignature (bit 0 -> 0x80, 7 unused bits)
    let ku_bits = der_tlv(0x03, &[0x07, 0x80]);
    let ext_ku = der_seq(&[
        &der_oid(OID_KEY_USAGE),
        &der_bool_true(),
        &der_octet_string(&ku_bits),
    ]);
    // - ExtKeyUsage: id-kp-serverAuth
    let eku_seq = der_seq(&[&der_oid(OID_SERVER_AUTH)]);
    let ext_eku = der_seq(&[&der_oid(OID_EXT_KEY_USAGE), &der_octet_string(&eku_seq)]);
    // - SubjectAltName: IP address ([7]) or DNS name ([2])
    let clean_ip = cn.trim_start_matches('[').trim_end_matches(']');
    let san_entry = match clean_ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => der_tlv(0x87, &v4.octets()),
        Ok(IpAddr::V6(v6)) => der_tlv(0x87, &v6.octets()),
        Err(_) => der_tlv(0x82, cn.as_bytes()),
    };
    let san_seq = der_seq(&[&san_entry]);
    let ext_san = der_seq(&[&der_oid(OID_SUBJECT_ALT_NAME), &der_octet_string(&san_seq)]);

    let extensions_seq = der_seq(&[&ext_bc, &ext_ku, &ext_eku, &ext_san]);
    let extensions = der_explicit(3, &extensions_seq);

    let tbs_der = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        &name, // issuer
        &validity,
        &name, // subject
        &spki,
        &extensions,
    ]);

    // 3. Sign TBSCertificate with ECDSA-SHA256 (DER signature).
    let sig: Signature = signing_key.sign(&tbs_der);
    let sig_der = sig.to_der();
    let cert_der = der_seq(&[&tbs_der, &sig_alg, &der_bit_string(sig_der.as_bytes())]);

    let cert_pem = encode_pem("CERTIFICATE", &cert_der);
    let digest = Sha256::digest(&cert_der);
    let sha256_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let spki_digest = Sha256::digest(&spki);
    let spki_sha256_hex: String = spki_digest.iter().map(|b| format!("{b:02x}")).collect();

    SelfSignedCert {
        cert_pem,
        key_pem,
        sha256_hex,
        spki_sha256_hex,
    }
}

fn cert_pem_der(cert_pem: &str) -> Option<Vec<u8>> {
    let body: String = cert_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    if body.is_empty() {
        return None;
    }
    B64_STANDARD.decode(body).ok()
}

/// Compute lowercase 64-hex SHA-256 fingerprint of a PEM-encoded X.509 cert.
pub fn cert_pem_sha256_hex(cert_pem: &str) -> Option<String> {
    let der = cert_pem_der(cert_pem)?;
    let digest = Sha256::digest(&der);
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// One DER TLV at `input[0..]`: (tag, header length, total length).
fn der_tlv_header(input: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *input.first()?;
    let first_len = *input.get(1)?;
    let (len, header) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | input[2 + i] as usize;
        }
        (len, 2 + n)
    };
    let total = header.checked_add(len)?;
    (total <= input.len()).then_some((tag, header, total))
}

/// The SubjectPublicKeyInfo TLV inside a DER certificate:
/// Certificate ::= SEQUENCE { tbsCertificate SEQUENCE {
/// [0] version OPTIONAL, serialNumber, signature, issuer,
/// validity, subject, subjectPublicKeyInfo, ... }, ... }.
fn cert_der_spki(der: &[u8]) -> Option<&[u8]> {
    let (tag, header, total) = der_tlv_header(der)?;
    if tag != 0x30 || total != der.len() {
        return None;
    }
    let mut rest = &der[header..];
    let (tag, tbs_header, tbs_total) = der_tlv_header(rest)?;
    if tag != 0x30 {
        return None;
    }
    rest = &rest[tbs_header..tbs_total];
    // Optional [0] EXPLICIT version, then serial, signature,
    // issuer, validity, subject: five fields before the SPKI.
    if rest.first() == Some(&0xa0) {
        let (_, _, total) = der_tlv_header(rest)?;
        rest = &rest[total..];
    }
    for _ in 0..5 {
        let (_, _, total) = der_tlv_header(rest)?;
        rest = &rest[total..];
    }
    let (tag, _, total) = der_tlv_header(rest)?;
    (tag == 0x30).then_some(&rest[..total])
}

/// Lowercase 64-hex SHA-256 of the SubjectPublicKeyInfo of a
/// PEM-encoded X.509 cert (the sing-box
/// `certificate_public_key_sha256` pin, hex spelling). Lets a
/// stock self-signed inbound whose stored security predates the
/// SPKI field still pin correctly in sing-box formats without
/// re-issuing the certificate.
pub fn cert_pem_spki_sha256_hex(cert_pem: &str) -> Option<String> {
    let der = cert_pem_der(cert_pem)?;
    let spki = cert_der_spki(&der)?;
    let digest = Sha256::digest(spki);
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_self_signed_cert_and_stable_sha256() {
        let cert = generate_self_signed_tls_cert("hy2.example.com");
        assert!(cert.cert_pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(cert.cert_pem.ends_with("-----END CERTIFICATE-----\n"));
        assert!(cert.key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(cert.key_pem.ends_with("-----END PRIVATE KEY-----\n"));
        assert_eq!(cert.sha256_hex.len(), 64);
        assert_eq!(
            cert_pem_sha256_hex(&cert.cert_pem).as_deref(),
            Some(cert.sha256_hex.as_str())
        );
        // SPKI pin: a different hash over different bytes, and
        // re-derivable from the stored PEM alone (stock rows).
        assert_eq!(cert.spki_sha256_hex.len(), 64);
        assert_ne!(cert.spki_sha256_hex, cert.sha256_hex);
        assert_eq!(
            cert_pem_spki_sha256_hex(&cert.cert_pem).as_deref(),
            Some(cert.spki_sha256_hex.as_str())
        );
        assert_eq!(cert_pem_spki_sha256_hex("not a pem"), None);

        let ip_cert = generate_self_signed_tls_cert("203.0.113.10");
        assert_eq!(ip_cert.sha256_hex.len(), 64);
        assert_ne!(cert.sha256_hex, ip_cert.sha256_hex);

        // When OpenSSL is installed, verify real ASN.1/X.509 v3 parsing,
        // ECDSA-SHA256 self-signature, PKCS#8 private key validity, SAN,
        // and exact SHA-256 fingerprint match.
        if std::process::Command::new("openssl").arg("version").output().is_ok() {
            let dir = std::env::temp_dir().join(format!("flyx-self-cert-test-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            std::fs::write(&cert_path, &cert.cert_pem).unwrap();
            std::fs::write(&key_path, &cert.key_pem).unwrap();

            let x509 = std::process::Command::new("openssl")
                .args(["x509", "-in", cert_path.to_str().unwrap(), "-noout", "-text", "-fingerprint", "-sha256"])
                .output()
                .unwrap();
            assert!(x509.status.success(), "openssl x509 failed: {}", String::from_utf8_lossy(&x509.stderr));
            let text = String::from_utf8_lossy(&x509.stdout);
            assert!(text.contains("DNS:hy2.example.com"), "missing SAN DNS: {text}");
            assert!(text.contains("TLS Web Server Authentication"), "missing serverAuth EKU: {text}");
            let expected_colon: String = cert
                .sha256_hex
                .as_bytes()
                .chunks(2)
                .map(|c| std::str::from_utf8(c).unwrap().to_ascii_uppercase())
                .collect::<Vec<_>>()
                .join(":");
            assert!(
                text.contains(&expected_colon),
                "SHA-256 fingerprint mismatch: expected {expected_colon} in {text}"
            );

            // SPKI pin matches the documented openssl pipeline
            // sing-box clients use for certificate_public_key_sha256.
            let pubkey = std::process::Command::new("openssl")
                .args(["x509", "-in", cert_path.to_str().unwrap(), "-pubkey", "-noout"])
                .output()
                .unwrap();
            assert!(pubkey.status.success());
            let spki_der = {
                use std::io::Write as _;
                let mut child = std::process::Command::new("openssl")
                    .args(["pkey", "-pubin", "-outform", "der"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(&pubkey.stdout).unwrap();
                child.wait_with_output().unwrap()
            };
            assert!(spki_der.status.success());
            let spki_hex: String = Sha256::digest(&spki_der.stdout)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(spki_hex, cert.spki_sha256_hex);

            let pkey = std::process::Command::new("openssl")
                .args(["pkey", "-in", key_path.to_str().unwrap(), "-check", "-noout"])
                .output()
                .unwrap();
            assert!(pkey.status.success(), "openssl pkey -check failed: {}", String::from_utf8_lossy(&pkey.stderr));

            // Self-signed verification: cert verifies against itself as CA.
            let verify = std::process::Command::new("openssl")
                .args([
                    "verify",
                    "-CAfile",
                    cert_path.to_str().unwrap(),
                    cert_path.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                verify.status.success(),
                "openssl verify failed: {}{}",
                String::from_utf8_lossy(&verify.stdout),
                String::from_utf8_lossy(&verify.stderr)
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
