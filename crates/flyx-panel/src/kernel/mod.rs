pub mod render;
pub mod share;
pub mod subscription;

use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use flyx_common::protocol::{GeoFile, KernelDownload};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportCap {
    #[serde(rename = "type")]
    pub r#type: String,
    pub securities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolCap {
    pub protocol: String,
    pub transports: Vec<TransportCap>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelInfo {
    #[serde(rename = "type")]
    pub r#type: String,
    pub name: String,
    pub implemented: bool,
    pub protocols: Vec<ProtocolCap>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    #[serde(rename = "certModes")]
    pub cert_modes: Vec<String>,
}

pub fn catalog() -> Vec<KernelInfo> {
    vec![
        KernelInfo {
            r#type: "xray".into(),
            name: "Xray".into(),
            implemented: true,
            versions: vec![],
            cert_modes: vec!["self".into(), "file".into()],
            protocols: vec![
                ProtocolCap {
                    protocol: "vless".into(),
                    transports: vec![
                        TransportCap {
                            r#type: "tcp".into(),
                            securities: vec!["reality".into(), "tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "xhttp".into(),
                            securities: vec!["reality".into(), "tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "grpc".into(),
                            securities: vec!["reality".into(), "tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "ws".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                    ],
                },
                ProtocolCap {
                    protocol: "vmess".into(),
                    transports: vec![
                        TransportCap {
                            r#type: "tcp".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "ws".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "grpc".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                    ],
                },
                ProtocolCap {
                    protocol: "trojan".into(),
                    transports: vec![
                        TransportCap {
                            r#type: "tcp".into(),
                            securities: vec!["tls".into(), "reality".into()],
                        },
                        TransportCap {
                            r#type: "ws".into(),
                            securities: vec!["tls".into()],
                        },
                        TransportCap {
                            r#type: "grpc".into(),
                            securities: vec!["tls".into(), "reality".into()],
                        },
                    ],
                },
                ProtocolCap {
                    protocol: "shadowsocks".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "socks".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "http".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "wireguard".into(),
                    transports: vec![TransportCap {
                        r#type: "udp".into(),
                        securities: vec!["none".into()],
                    }],
                },
            ],
        },
        KernelInfo {
            r#type: "singbox".into(),
            name: "sing-box".into(),
            implemented: true,
            versions: vec![],
            cert_modes: vec!["self".into(), "file".into(), "acme".into()],
            protocols: vec![
                ProtocolCap {
                    protocol: "hysteria2".into(),
                    transports: vec![TransportCap {
                        r#type: "quic".into(),
                        securities: vec!["tls".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "tuic".into(),
                    transports: vec![TransportCap {
                        r#type: "quic".into(),
                        securities: vec!["tls".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "anytls".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["tls".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "naive".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["tls".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "vless".into(),
                    transports: vec![
                        TransportCap {
                            r#type: "tcp".into(),
                            securities: vec!["reality".into(), "tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "ws".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "grpc".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                    ],
                },
                ProtocolCap {
                    protocol: "vmess".into(),
                    transports: vec![
                        TransportCap {
                            r#type: "tcp".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "ws".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                        TransportCap {
                            r#type: "grpc".into(),
                            securities: vec!["tls".into(), "none".into()],
                        },
                    ],
                },
                ProtocolCap {
                    protocol: "trojan".into(),
                    transports: vec![
                        TransportCap {
                            r#type: "tcp".into(),
                            securities: vec!["tls".into(), "reality".into()],
                        },
                        TransportCap {
                            r#type: "ws".into(),
                            securities: vec!["tls".into()],
                        },
                        TransportCap {
                            r#type: "grpc".into(),
                            securities: vec!["tls".into()],
                        },
                    ],
                },
                ProtocolCap {
                    protocol: "shadowsocks".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into(), "shadowtls".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "snell".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into(), "shadowtls".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "socks".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "http".into(),
                    transports: vec![TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into()],
                    }],
                },
                ProtocolCap {
                    protocol: "wireguard".into(),
                    transports: vec![TransportCap {
                        r#type: "udp".into(),
                        securities: vec!["none".into()],
                    }],
                },
            ],
        },
        KernelInfo {
            r#type: "snell".into(),
            name: "Snell".into(),
            implemented: true,
            versions: vec!["5.0.1".into(), "6.0.0".into(), "4.1.1".into()],
            cert_modes: vec![],
            protocols: vec![ProtocolCap {
                protocol: "snell".into(),
                transports: vec![TransportCap {
                    r#type: "tcp".into(),
                    securities: vec!["none".into(), "shadowtls".into()],
                }],
            }],
        },
        KernelInfo {
            r#type: "mieru".into(),
            name: "Mieru".into(),
            implemented: true,
            versions: vec![],
            cert_modes: vec![],
            protocols: vec![ProtocolCap {
                protocol: "mieru".into(),
                transports: vec![
                    TransportCap {
                        r#type: "tcp".into(),
                        securities: vec!["none".into()],
                    },
                    TransportCap {
                        r#type: "udp".into(),
                        securities: vec!["none".into()],
                    },
                ],
            }],
        },
    ]
}

pub fn capabilities_json() -> Value {
    json!({
        "defaults": {
            "fingerprint": "chrome",
            "flow": "xtls-rprx-vision",
            "realitySni": "www.microsoft.com",
            "ssMethod": "2022-blake3-aes-128-gcm",
        },
        "kernels": catalog(),
        "splitCategories": crate::kernel::render::split_categories_json(),
        "ssMethods": [
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            "aes-256-gcm",
            "aes-128-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "none",
        ],
        "forwardMode": "agent",
    })
}

pub fn ss2022_key_len(method: &str) -> Option<usize> {
    match method.trim() {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
}

pub fn is_valid_ss2022_password(method: &str, password: &str) -> bool {
    if let Some(req_len) = ss2022_key_len(method) {
        if password.is_empty() {
            return false;
        }
        return password.split(':').all(|seg| {
            !seg.is_empty()
                && B64_STANDARD
                    .decode(seg)
                    .map(|bytes| bytes.len() == req_len)
                    .unwrap_or(false)
        });
    }
    !password.trim().is_empty()
}

pub fn generate_ss2022_password(method: &str) -> String {
    if let Some(req_len) = ss2022_key_len(method) {
        let mut buf = vec![0u8; req_len];
        rand::thread_rng().fill_bytes(&mut buf);
        return B64_STANDARD.encode(&buf);
    }
    uuid::Uuid::new_v4().simple().to_string()
}

/// Built-in pinned SHA-256 manifest: (kernel_type, version, mapped_arch,
/// sha256 of the release archive). Mapped arch is the value in
/// `KernelDownload.arch_map` (what the agent looks up), not the Go arch.
///
/// Only Snell ships with real pinned hashes today. Xray/sing-box/Mieru
/// entries must be added here per release (from a trusted channel, never
/// copied from the same release page at runtime) or supplied by the admin
/// via the `kernel_sha256_overrides` config; until then those kernels
/// fail closed instead of downloading with a same-origin checksum.
const PINNED_KERNEL_SHA256: &[(&str, &str, &str, &str)] = &[
    ("snell", "6.0.0", "amd64", "8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2"),
    ("snell", "6.0.0", "aarch64", "a0b2915cbc77dc3baf8fa069e741c20808d8a10c3a8a93e709a0a580645c3bd7"),
    ("snell", "5.0.1", "amd64", "9bea1c2b9e35b73b31634856c04d18c393072b9e5dcde6a32781d8b8f908c539"),
    ("snell", "5.0.1", "aarch64", "2f178bf5ac468ce1a130454efa40a0603fbbe4e47ecc4880a989f4abc7f824cf"),
    ("snell", "5.0.1", "armv7l", "14489f3e857569c8835dd3598b7ea6bca5371d4290ac7cf0f6c8dfb3381c1fb2"),
    ("snell", "4.1.1", "amd64", "cc2271b79c7506888b34e651e8741b3aa7fc7d5f60aa65ef8bb096f3313a193b"),
    ("snell", "4.1.1", "aarch64", "38d4cdc03dcdb3608af8594df83e1795265167fafc5d802f815148908902d758"),
    ("snell", "4.1.1", "armv7l", "d00b98ed803be4039f0f0630b810932cd3d3d87ee3e6ed224106fdc63347d8e6"),
    // ("xray", "<version>", "64", "<sha256>"),
    // ("singbox", "<version>", "amd64", "<sha256>"),
    // ("mieru", "<version>", "amd64", "<sha256>"),
];

/// Config key (vite_config) where the admin may pin hashes for versions
/// not in the built-in manifest. JSON shape:
/// `{"xray":{"25.1.1":{"64":"<sha256>","arm64-v8a":"<sha256>",...}}}`
/// keyed by kernel type -> version (no leading v) -> mapped arch.
pub const KERNEL_SHA256_OVERRIDES_KEY: &str = "kernel_sha256_overrides";

/// Config key for geodata files: JSON array of
/// `{"name":"geoip.dat","url":"https://...","sha256":"<sha256>"}`.
pub const GEODATA_FILES_KEY: &str = "geodata_files";

fn normalize_sha256(raw: &str) -> Option<String> {
    let v = raw.trim().to_ascii_lowercase();
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(v)
    } else {
        None
    }
}

/// Parse + validate the admin override JSON. Every entry must be a
/// well-formed SHA-256; a malformed entry is an error, never ignored,
/// so a typo cannot silently fall back to an unverified download.
fn parse_sha256_overrides(
    config_json: &str,
) -> Result<HashMap<String, HashMap<String, HashMap<String, String>>>, String> {
    let trimmed = config_json.trim();
    if trimmed.is_empty() {
        return Ok(HashMap::new());
    }
    let parsed: HashMap<String, HashMap<String, HashMap<String, String>>> =
        serde_json::from_str(trimmed).map_err(|e| {
            format!("配置 {KERNEL_SHA256_OVERRIDES_KEY} 不是合法 JSON（期望 {{\"内核\":{{\"版本\":{{\"架构\":\"sha256\"}}}}}}）: {e}")
        })?;
    let mut out = HashMap::new();
    for (kernel, by_version) in parsed {
        let mut versions = HashMap::new();
        for (version, by_arch) in by_version {
            let version = version.trim().trim_start_matches('v').to_string();
            let mut archs = HashMap::new();
            for (arch, hash) in by_arch {
                let normalized = normalize_sha256(&hash).ok_or_else(|| {
                    format!(
                        "配置 {KERNEL_SHA256_OVERRIDES_KEY} 中 {kernel} {version} {arch} 的 sha256 格式非法（须为 64 位十六进制）"
                    )
                })?;
                archs.insert(arch, normalized);
            }
            versions.insert(version, archs);
        }
        out.insert(kernel, versions);
    }
    Ok(out)
}

fn pinned_sha256(kernel_type: &str, version: &str, mapped_arch: &str) -> Option<&'static str> {
    PINNED_KERNEL_SHA256
        .iter()
        .find(|(k, v, a, _)| *k == kernel_type && *v == version && *a == mapped_arch)
        .map(|(_, _, _, h)| *h)
}

/// Build a kernel download spec that always carries an expected SHA-256
/// for every arch in the spec. Fail closed (Err) when:
/// - the version is empty/"latest" (mutable, cannot be pinned; Snell
///   keeps its historical pinned default 5.0.1),
/// - any arch lacks a built-in pinned hash and an admin override,
/// - the override config is malformed.
/// The mirror only rewrites the download URL; the expected hash always
/// comes from the manifest/override, so changing source cannot change
/// what is accepted. Same-origin checksum files (.dgst/sha256sum.txt)
/// and the GitHub release API are no longer consulted.
pub fn kernel_download_spec(
    kernel_type: &str,
    version: &str,
    mirror_prefix: &str,
    overrides_json: &str,
) -> Result<KernelDownload, String> {
    if !crate::routes::config::kernel_version_valid(version) {
        return Err(format!(
            "内核版本号格式不合法: {}（版本会拼入下载 URL，只允许数字版本如 1.14.9）",
            version.trim()
        ));
    }
    let ver = if version.trim().is_empty() || version.trim() == "latest" {
        None
    } else {
        Some(version.trim().trim_start_matches('v').to_string())
    };
    let clean_mirror = {
        let m = mirror_prefix.trim();
        // https mirrors always; plain http only for the panel's own
        // relay endpoint (the 面板中转 preset on an http panel), where
        // the panel signs the URL and the archive hash is still pinned.
        // Userinfo/query/fragment in the prefix would corrupt the
        // spliced download URL (and the agent rejects userinfo), so
        // a malformed mirror is ignored like a non-https one.
        let shape_ok = (m.starts_with("https://")
            || (m.starts_with("http://") && m.trim_end_matches('/').ends_with("/api/v1/open_api/gh")))
            && url::Url::parse(m).is_ok_and(|u| {
                u.host_str().is_some_and(|h| !h.is_empty())
                    && u.username().is_empty()
                    && u.password().is_none()
                    && u.query().is_none()
                    && u.fragment().is_none()
            });
        if shape_ok {
            m.trim_end_matches('/').to_string()
        } else {
            if !m.is_empty() {
                tracing::warn!(mirror = %m, "ignoring invalid github_proxy_url");
            }
            String::new()
        }
    };
    let apply_mirror = |url: &str| -> String {
        if clean_mirror.is_empty() || !url.starts_with("https://github.com/") {
            url.to_string()
        } else {
            format!("{clean_mirror}/{url}")
        }
    };

    let (resolved_ver, url, archive, bin_name, arch_map): (
        String,
        String,
        &str,
        &str,
        HashMap<String, String>,
    ) = match kernel_type {
        "xray" => {
            let ver = ver.ok_or_else(|| {
                "Xray 未指定具体版本：latest 无法 pin 哈希，请在内核设置中填写具体版本号并配置 sha256".to_string()
            })?;
            let arch_map = HashMap::from([
                ("amd64".into(), "64".into()),
                ("arm64".into(), "arm64-v8a".into()),
                ("386".into(), "32".into()),
                ("arm".into(), "arm32-v7a".into()),
            ]);
            (
                ver,
                apply_mirror("https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-linux-{ARCH}.zip"),
                "zip",
                "xray",
                arch_map,
            )
        }
        "singbox" => {
            let ver = ver.ok_or_else(|| {
                "sing-box 未指定具体版本：latest 无法 pin 哈希，请填写具体版本号并配置 sha256".to_string()
            })?;
            let arch_map = HashMap::from([
                ("amd64".into(), "amd64".into()),
                ("arm64".into(), "arm64".into()),
                ("arm".into(), "armv7".into()),
                ("386".into(), "386".into()),
            ]);
            (
                ver,
                apply_mirror("https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/sing-box-{VERSION}-linux-{ARCH}-musl.tar.gz"),
                "tar.gz",
                "sing-box",
                arch_map,
            )
        }
        "snell" => {
            let arch_map = HashMap::from([
                ("amd64".into(), "amd64".into()),
                ("arm64".into(), "aarch64".into()),
                ("arm".into(), "armv7l".into()),
            ]);
            let resolved_ver = ver.unwrap_or_else(|| "5.0.1".into());
            let url = format!(
                "https://dl.nssurge.com/snell/snell-server-v{resolved_ver}-linux-{{ARCH}}.zip"
            );
            (resolved_ver, url, "zip", "snell-server", arch_map)
        }
        "mieru" => {
            let ver = ver.ok_or_else(|| {
                "Mieru 未指定具体版本：latest 无法 pin 哈希，请填写具体版本号并配置 sha256".to_string()
            })?;
            let arch_map = HashMap::from([
                ("amd64".into(), "amd64".into()),
                ("arm64".into(), "arm64".into()),
            ]);
            (
                ver,
                apply_mirror("https://github.com/enfein/mieru/releases/download/v{VERSION}/mita_{VERSION}_linux_{ARCH}.tar.gz"),
                "tar.gz",
                "mita",
                arch_map,
            )
        }
        other => {
            return Err(format!(
                "未知内核类型 {other}：无下载规格，拒绝静默沿用节点上已装二进制"
            ));
        }
    };

    let overrides = parse_sha256_overrides(overrides_json)?;
    let admin_hashes = overrides
        .get(kernel_type)
        .and_then(|by_version| by_version.get(&resolved_ver));

    let mut sha256 = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    for mapped_arch in arch_map.values() {
        if let Some(hash) = pinned_sha256(kernel_type, &resolved_ver, mapped_arch) {
            sha256.insert(mapped_arch.clone(), hash.to_string());
        } else if let Some(hash) = admin_hashes.and_then(|m| m.get(mapped_arch)) {
            sha256.insert(mapped_arch.clone(), hash.clone());
        } else {
            missing.push(mapped_arch.clone());
        }
    }
    if !missing.is_empty() {
        missing.sort();
        return Err(format!(
            "内核 {kernel_type} {resolved_ver} 缺少 pinned sha256（架构: {}），拒绝无校验下载。\
             请升级面板内置清单，或在配置 {KERNEL_SHA256_OVERRIDES_KEY} 中提供管理员哈希，\
             形如 {{\"{kernel_type}\":{{\"{resolved_ver}\":{{\"{}\":\"<64位sha256>\"}}}}}}（架构名为下载包架构后缀）",
            missing.join(", "),
            missing[0]
        ));
    }

    Ok(KernelDownload {
        url,
        // No same-origin checksum file: the expected hash is pinned above.
        checksum_url: String::new(),
        archive: archive.into(),
        bin_name: bin_name.into(),
        arch_map,
        sha256,
        github: None,
    })
}

/// Build geodata specs from the `geodata_files` config. Every entry must
/// carry a well-formed sha256; entries without one are never dispatched.
/// The hash travels in GeoFile.sha256; the agent downloads only when
/// it matches and re-verifies the installed file on every start.
pub fn geo_data_specs(config_json: &str) -> Result<Vec<GeoFile>, String> {
    let trimmed = config_json.trim();
    if trimmed.is_empty() {
        return Ok(vec![]);
    }
    let entries: Vec<Value> = serde_json::from_str(trimmed)
        .map_err(|e| format!("配置 {GEODATA_FILES_KEY} 不是合法 JSON 数组: {e}"))?;
    // Same cap as backup-import validation; dispatch must not rely
    // on every writer of the config having enforced it.
    if entries.len() > 64 {
        return Err(format!(
            "配置 {GEODATA_FILES_KEY} 条目过多（上限 64），拒绝下发 geodata"
        ));
    }
    let mut out: Vec<GeoFile> = Vec::new();
    for entry in &entries {
        let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let url = entry.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let hash = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        if name.trim().is_empty() || url.trim().is_empty() {
            return Err(format!(
                "配置 {GEODATA_FILES_KEY} 中存在缺少 name/url 的条目，拒绝下发 geodata"
            ));
        }
        // Defense in depth at dispatch time (import also validates):
        // bare file names only, https URL with host, no userinfo.
        let name_t = name.trim();
        if name_t.contains('/')
            || name_t.contains('\\')
            || name_t.starts_with('.')
            || name_t.eq_ignore_ascii_case("config.json")
            || name_t.eq_ignore_ascii_case("acme")
            || !name_t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(format!("geodata 文件名不合法: {name_t}，拒绝下发"));
        }
        match url::Url::parse(url.trim()) {
            Ok(parsed)
                if parsed.scheme() == "https"
                    && parsed.host_str().is_some_and(|h| !h.is_empty())
                    && parsed.username().is_empty()
                    && parsed.password().is_none() => {}
            _ => return Err(format!("geodata URL 必须为 https 且带主机名、无 userinfo: {url}")),
        }
        if normalize_sha256(hash).is_none() {
            tracing::warn!(file = %name, "geodata entry without valid sha256, not dispatching");
            return Err(format!(
                "geodata 文件 {name} 缺少合法 sha256，拒绝无校验下发；请在配置 {GEODATA_FILES_KEY} 中为其提供 64 位 sha256"
            ));
        }
        // Duplicate names would let a later entry silently
        // overwrite an earlier file on the agent.
        if out.iter().any(|g: &GeoFile| g.name == name_t) {
            return Err(format!(
                "配置 {GEODATA_FILES_KEY} 中 geodata 文件名重复: {name_t}，拒绝下发"
            ));
        }
        out.push(GeoFile {
            name: name_t.to_string(),
            url: url.trim().to_string(),
            sha256: normalize_sha256(hash).unwrap_or_default(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod download_spec_tests {
    use super::*;

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const HASH_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    #[test]
    fn snell_pinned_spec_carries_hashes() {
        let spec = kernel_download_spec("snell", "5.0.1", "", "").unwrap();
        assert_eq!(spec.sha256.len(), 3);
        assert_eq!(
            spec.sha256.get("amd64").map(String::as_str),
            Some("9bea1c2b9e35b73b31634856c04d18c393072b9e5dcde6a32781d8b8f908c539")
        );
        assert!(spec.checksum_url.is_empty());
        assert!(spec.github.is_none());
        // Empty version keeps the pinned Snell default.
        assert!(kernel_download_spec("snell", "", "", "").is_ok());
    }

    #[test]
    fn unpinned_kernel_version_rejected_without_admin_hash() {
        // No built-in pinned hashes for xray/singbox/mieru yet, and
        // "latest" can never be pinned: both must fail closed.
        assert!(kernel_download_spec("xray", "25.1.1", "", "").is_err());
        assert!(kernel_download_spec("xray", "latest", "", "").is_err());
        assert!(kernel_download_spec("singbox", "", "", "").is_err());
        assert!(kernel_download_spec("mieru", "3.0.0", "", "").is_err());
        // Snell version outside the manifest, and unknown kernel types,
        // must not silently reuse whatever binary is on the node.
        assert!(kernel_download_spec("snell", "9.9.9", "", "").is_err());
        assert!(kernel_download_spec("unknown-kernel", "1.0.0", "", "").is_err());
        // Snell 6.0.0 has no pinned armv7l hash: partial coverage rejects.
        assert!(kernel_download_spec("snell", "6.0.0", "", "").is_err());
    }

    #[test]
    fn admin_override_hashes_accepted_and_mirror_keeps_hash() {
        let overrides = format!(
            r#"{{"xray":{{"25.1.1":{{"64":"{HASH_A}","arm64-v8a":"{HASH_B}","32":"{HASH_C}","arm32-v7a":"{HASH_D}"}}}}}}"#
        );
        let spec = kernel_download_spec("xray", "v25.1.1", "", &overrides).unwrap();
        assert_eq!(spec.sha256.get("64").map(String::as_str), Some(HASH_A));
        assert_eq!(spec.sha256.len(), 4);
        // Mirror rewrites the URL only; expected hashes are unchanged.
        let mirrored =
            kernel_download_spec("xray", "25.1.1", "https://mirror.example.com", &overrides)
                .unwrap();
        assert!(mirrored.url.starts_with("https://mirror.example.com/https://github.com/"));
        assert_eq!(mirrored.sha256, spec.sha256);
        // Partial admin coverage still rejects, naming the missing arch.
        let partial = format!(r#"{{"xray":{{"25.1.1":{{"64":"{HASH_A}"}}}}}}"#);
        let err = kernel_download_spec("xray", "25.1.1", "", &partial).unwrap_err();
        assert!(err.contains("arm64-v8a"), "{err}");
    }

    #[test]
    fn admin_override_format_validated() {
        for bad in [
            r#"{"xray":{"25.1.1":{"64":"xyz"}}}"#,
            r#"{"xray":{"25.1.1":{"64":"aaaa"}}}"#,
            "not json",
            r#"{"xray":[]}"#,
        ] {
            assert!(
                kernel_download_spec("xray", "25.1.1", "", bad).is_err(),
                "should reject: {bad}"
            );
        }
        // Uppercase hex is normalized.
        let upper = format!(
            r#"{{"mieru":{{"3.0.0":{{"amd64":"{}","arm64":"{HASH_B}"}}}}}}"#,
            HASH_A.to_uppercase()
        );
        let spec = kernel_download_spec("mieru", "3.0.0", "", &upper).unwrap();
        assert_eq!(spec.sha256.get("amd64").map(String::as_str), Some(HASH_A));
    }

    #[test]
    fn geodata_without_hash_not_dispatched() {
        assert!(geo_data_specs("").unwrap().is_empty());
        assert!(geo_data_specs("[]").unwrap().is_empty());
        let no_hash = r#"[{"name":"geoip.dat","url":"https://example.com/geoip.dat"}]"#;
        assert!(geo_data_specs(no_hash).is_err());
        let bad_hash =
            r#"[{"name":"geoip.dat","url":"https://example.com/geoip.dat","sha256":"xyz"}]"#;
        assert!(geo_data_specs(bad_hash).is_err());
        // Even with a hash, the protocol cannot carry it yet: refuse
        // rather than dispatch an unverifiable download.
        let with_hash = format!(
            r#"[{{"name":"geoip.dat","url":"https://example.com/geoip.dat","sha256":"{HASH_A}"}}]"#
        );
        let specs = geo_data_specs(&with_hash).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].sha256, HASH_A);
    }

    #[test]
    fn geodata_duplicates_and_overflow_rejected() {
        let dup = format!(
            r#"[{{"name":"geoip.dat","url":"https://example.com/a","sha256":"{HASH_A}"}},{{"name":" geoip.dat ","url":"https://example.com/b","sha256":"{HASH_B}"}}]"#
        );
        assert!(geo_data_specs(&dup).is_err());
        let many = format!(
            "[{}]",
            (0..65)
                .map(|i| format!(
                    r#"{{"name":"g{i}.dat","url":"https://example.com/g{i}","sha256":"{HASH_A}"}}"#
                ))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(geo_data_specs(&many).is_err());
        // Names/URLs are dispatched trimmed, as validated.
        let padded = format!(
            r#"[{{"name":" geoip.dat ","url":" https://example.com/geoip.dat ","sha256":"{HASH_A}"}}]"#
        );
        let specs = geo_data_specs(&padded).unwrap();
        assert_eq!(specs[0].name, "geoip.dat");
        assert_eq!(specs[0].url, "https://example.com/geoip.dat");
    }

    #[test]
    fn malformed_mirror_ignored_not_spliced() {
        let overrides = format!(
            r#"{{"xray":{{"25.1.1":{{"64":"{HASH_A}","arm64-v8a":"{HASH_B}","32":"{HASH_C}","arm32-v7a":"{HASH_D}"}}}}}}"#
        );
        for bad in [
            "https://user:pass@mirror.example.com",
            "https://mirror.example.com/?x=1",
            "https://mirror.example.com/#frag",
            "http://mirror.example.com",
        ] {
            let spec = kernel_download_spec("xray", "25.1.1", bad, &overrides).unwrap();
            assert!(
                spec.url.starts_with("https://github.com/"),
                "{bad} -> {}",
                spec.url
            );
        }
    }
}
