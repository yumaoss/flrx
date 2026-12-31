pub mod compat;
pub mod render;
pub mod self_cert;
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

/// Kernel x protocol x transport x security whitelist. This is the
/// single source validate_inbound_combo checks against, so every
/// entry here must have a real renderer: Snell is its own kernel
/// (sing-box has no Snell inbound renderer in this panel), and the
/// standalone Snell kernel has no ShadowTLS wrapper.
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
                        TransportCap {
                            r#type: "httpupgrade".into(),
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
                        TransportCap {
                            r#type: "httpupgrade".into(),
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
                        TransportCap {
                            r#type: "httpupgrade".into(),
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
                        TransportCap {
                            r#type: "httpupgrade".into(),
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
                    securities: vec!["none".into()],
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
    // Inject each kernel's verified-maximum/minimum version line so
    // the install UI can warn + require confirmation before submit
    // (the API enforces the same gate regardless).
    let kernels: Vec<Value> = catalog()
        .into_iter()
        .map(|info| {
            let mut value = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
            if let Some(rule) = compat::compat_rule(&info.r#type) {
                value["verifiedMax"] = json!(format!(
                    "{}.{}",
                    rule.verified_max_minor.0, rule.verified_max_minor.1
                ));
                value["minVersion"] = json!(rule.min.unwrap_or(""));
            }
            value
        })
        .collect();
    json!({
        "defaults": {
            "fingerprint": "chrome",
            "flow": "xtls-rprx-vision",
            "realitySni": "www.microsoft.com",
            "ssMethod": "2022-blake3-aes-128-gcm",
        },
        "kernels": kernels,
        "splitCategories": crate::kernel::render::split_categories_json(),
        "ssMethods": [
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            "aes-256-gcm",
            "aes-128-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ],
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

/// Config key (vite_config) recording the upstream GitHub release
/// `prerelease` flag per kernel version, learned at release
/// resolution and persisted when its digests are pinned. JSON
/// shape: `{"xray":{"26.13.0":true}}`. A tag can be a prerelease
/// without a semver suffix, and the covered-pin install path does
/// not consult GitHub — without this marker it cannot tell a
/// no-suffix prerelease from a release and used to assume the
/// latter, bypassing the confirm gate. Deliberately not a
/// backup-importable config key: a restored pin without a marker
/// reads as unknown and fails closed into a confirmation prompt
/// (or a fresh release lookup), never as "not a prerelease".
pub const KERNEL_PRERELEASE_FLAGS_KEY: &str = "kernel_release_prerelease";

/// Persisted upstream prerelease flag for one kernel version.
/// `None` = unknown (no marker, malformed config, non-bool
/// value): callers must not read it as `false`.
pub fn kernel_prerelease_flag(config_json: &str, kernel_type: &str, version: &str) -> Option<bool> {
    let ver = version.trim().trim_start_matches('v');
    if ver.is_empty() {
        return None;
    }
    let root: Value = serde_json::from_str(config_json).ok()?;
    root.get(kernel_type.trim().to_ascii_lowercase().as_str())?
        .get(ver)?
        .as_bool()
}

/// Merge one learned flag into the marker config JSON. A
/// malformed existing value is an error (never silently reset:
/// dropping known prerelease markers would reopen the bypass).
pub fn merge_kernel_prerelease_flag(
    config_json: &str,
    kernel_type: &str,
    version: &str,
    prerelease: bool,
) -> Result<String, String> {
    let ver = version.trim().trim_start_matches('v');
    if ver.is_empty() {
        return Err("记录 prerelease 标志失败：版本号为空".into());
    }
    let mut root: Value = if config_json.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(config_json)
            .map_err(|e| format!("现有 {KERNEL_PRERELEASE_FLAGS_KEY} 不是合法 JSON: {e}"))?
    };
    let Some(root_obj) = root.as_object_mut() else {
        return Err(format!("现有 {KERNEL_PRERELEASE_FLAGS_KEY} 不是 JSON 对象"));
    };
    let kt = kernel_type.trim().to_ascii_lowercase();
    let entry = root_obj
        .entry(kt.clone())
        .or_insert_with(|| json!({}));
    let Some(entry_obj) = entry.as_object_mut() else {
        return Err(format!(
            "现有 {KERNEL_PRERELEASE_FLAGS_KEY} 中 {kt} 不是 JSON 对象"
        ));
    };
    entry_obj.insert(ver.to_string(), json!(prerelease));
    Ok(root.to_string())
}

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
/// The URL is always the official direct download (github.com /
/// dl.nssurge.com); there is no mirror/proxy rewriting. Nodes that
/// cannot reach the official host get the same file from the panel
/// cache instead (panel_tokens, filled at sync time for
/// download_via_panel nodes). The expected hash always comes from
/// the manifest/override. Same-origin checksum files
/// (.dgst/sha256sum.txt) and the GitHub release API are not consulted.
pub fn kernel_download_spec(
    kernel_type: &str,
    version: &str,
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
                "https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-linux-{ARCH}.zip".into(),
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
                "https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/sing-box-{VERSION}-linux-{ARCH}-musl.tar.gz".into(),
                "tar.gz",
                "sing-box",
                arch_map,
            )
        }
        "snell" => {
            let resolved_ver = ver.unwrap_or_else(|| "5.0.1".into());
            let major: u32 = resolved_ver
                .split('.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(5);
            let mut arch_map = HashMap::from([
                ("amd64".into(), "amd64".into()),
                ("arm64".into(), "aarch64".into()),
            ]);
            // Snell v6 dropped 32-bit armv7l upstream; only require armv7l for v4/v5.
            if major < 6 {
                arch_map.insert("arm".into(), "armv7l".into());
            }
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
                "https://github.com/enfein/mieru/releases/download/v{VERSION}/mita_{VERSION}_linux_{ARCH}.tar.gz".into(),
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
        // Filled at sync time for download_via_panel nodes only
        // (see kernel::render::sync_node_kernel); empty means the
        // agent downloads from the official URL directly.
        panel_tokens: HashMap::new(),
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
            // Filled at sync time for download_via_panel nodes only.
            panel_token: String::new(),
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
        let spec = kernel_download_spec("snell", "5.0.1", "").unwrap();
        assert_eq!(spec.sha256.len(), 3);
        assert_eq!(
            spec.sha256.get("amd64").map(String::as_str),
            Some("9bea1c2b9e35b73b31634856c04d18c393072b9e5dcde6a32781d8b8f908c539")
        );
        assert!(spec.checksum_url.is_empty());
        assert!(spec.github.is_none());
        assert_eq!(
            spec.url,
            "https://dl.nssurge.com/snell/snell-server-v5.0.1-linux-{ARCH}.zip"
        );
        // Empty version keeps the pinned Snell default.
        assert!(kernel_download_spec("snell", "", "").is_ok());
    }

    #[test]
    fn unpinned_kernel_version_rejected_without_admin_hash() {
        // No built-in pinned hashes for xray/singbox/mieru yet, and
        // "latest" can never be pinned: both must fail closed.
        assert!(kernel_download_spec("xray", "25.1.1", "").is_err());
        assert!(kernel_download_spec("xray", "latest", "").is_err());
        assert!(kernel_download_spec("singbox", "", "").is_err());
        assert!(kernel_download_spec("mieru", "3.0.0", "").is_err());
        // Snell version outside the manifest, and unknown kernel types,
        // must not silently reuse whatever binary is on the node.
        assert!(kernel_download_spec("snell", "9.9.9", "").is_err());
        assert!(kernel_download_spec("unknown-kernel", "1.0.0", "").is_err());
        // Snell 6.0.0 dropped 32-bit armv7l upstream; amd64/arm64 are
        // pinned and accepted while unsupported arm is omitted from arch_map.
        let snell6 = kernel_download_spec("snell", "6.0.0", "").unwrap();
        assert!(!snell6.arch_map.contains_key("arm"));
        assert_eq!(snell6.sha256.len(), 2);
    }

    #[test]
    fn admin_override_hashes_accepted_official_url() {
        let overrides = format!(
            r#"{{"xray":{{"25.1.1":{{"64":"{HASH_A}","arm64-v8a":"{HASH_B}","32":"{HASH_C}","arm32-v7a":"{HASH_D}"}}}}}}"#
        );
        let spec = kernel_download_spec("xray", "v25.1.1", &overrides).unwrap();
        assert_eq!(spec.sha256.get("64").map(String::as_str), Some(HASH_A));
        assert_eq!(spec.sha256.len(), 4);
        // URL is always the official direct download template; no
        // mirror rewriting, and no panel tokens until sync fills them
        // for download_via_panel nodes.
        assert_eq!(
            spec.url,
            "https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-linux-{ARCH}.zip"
        );
        assert!(spec.panel_tokens.is_empty());
        // Partial admin coverage still rejects, naming the missing arch.
        let partial = format!(r#"{{"xray":{{"25.1.1":{{"64":"{HASH_A}"}}}}}}"#);
        let err = kernel_download_spec("xray", "25.1.1", &partial).unwrap_err();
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
                kernel_download_spec("xray", "25.1.1", bad).is_err(),
                "should reject: {bad}"
            );
        }
        // Uppercase hex is normalized.
        let upper = format!(
            r#"{{"mieru":{{"3.0.0":{{"amd64":"{}","arm64":"{HASH_B}"}}}}}}"#,
            HASH_A.to_uppercase()
        );
        let spec = kernel_download_spec("mieru", "3.0.0", &upper).unwrap();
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
        assert!(specs[0].panel_token.is_empty());
    }

    #[test]
    fn prerelease_flag_marker_roundtrip_and_unknown() {
        // Unknown shapes never read as false.
        assert_eq!(kernel_prerelease_flag("", "xray", "26.12.22"), None);
        assert_eq!(kernel_prerelease_flag("not json", "xray", "26.12.22"), None);
        assert_eq!(
            kernel_prerelease_flag(r#"{"xray":{"26.12.22":"yes"}}"#, "xray", "26.12.22"),
            None
        );
        assert_eq!(
            kernel_prerelease_flag(r#"{"xray":{"26.12.22":true}}"#, "singbox", "26.12.22"),
            None
        );
        // Merge + read back, v-prefix and case normalized, other
        // entries preserved.
        let merged = merge_kernel_prerelease_flag("", "xray", "v26.12.22", true).unwrap();
        assert_eq!(kernel_prerelease_flag(&merged, "Xray", "26.12.22"), Some(true));
        let merged = merge_kernel_prerelease_flag(&merged, "singbox", "1.14.9", false).unwrap();
        assert_eq!(kernel_prerelease_flag(&merged, "xray", "26.12.22"), Some(true));
        assert_eq!(kernel_prerelease_flag(&merged, "singbox", "1.14.9"), Some(false));
        // Malformed existing marker config errors instead of
        // silently dropping known prerelease markers.
        assert!(merge_kernel_prerelease_flag("not json", "xray", "1.0", true).is_err());
        assert!(merge_kernel_prerelease_flag("[1]", "xray", "1.0", true).is_err());
        assert!(merge_kernel_prerelease_flag("", "xray", " ", true).is_err());
    }

    #[test]
    fn capabilities_catalog_alignment() {
        let caps = capabilities_json();
        let methods = caps["ssMethods"].as_array().unwrap();
        assert!(!methods.iter().any(|m| m == "none"), "{methods:?}");
        let kernels = catalog();
        let singbox = kernels.iter().find(|k| k.r#type == "singbox").unwrap();
        assert!(
            !singbox.protocols.iter().any(|p| p.protocol == "snell"),
            "sing-box must not offer snell (no renderer; snell is standalone)"
        );
        let snell = kernels.iter().find(|k| k.r#type == "snell").unwrap();
        assert_eq!(snell.protocols.len(), 1);
        assert_eq!(snell.protocols[0].protocol, "snell");
        assert_eq!(snell.protocols[0].transports[0].securities, vec!["none".to_string()]);
        // SS transport/security whitelist per kernel.
        for (kernel, secs) in [
            ("xray", vec!["none".to_string()]),
            ("singbox", vec!["none".to_string(), "shadowtls".to_string()]),
        ] {
            let k = kernels.iter().find(|k| k.r#type == kernel).unwrap();
            let ss = k.protocols.iter().find(|p| p.protocol == "shadowsocks").unwrap();
            assert_eq!(ss.transports.len(), 1);
            assert_eq!(ss.transports[0].r#type, "tcp");
            assert_eq!(ss.transports[0].securities, secs);
        }
    }
}
