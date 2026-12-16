use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareNode {
    pub id: i64,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub settings: Value,
    pub transport: Value,
    pub security: Value,
    pub extra: Value,
    pub region: String,
    pub tags: String,
    pub remark: String,
}

/// Derive a per-client Shadowsocks-2022 user PSK from a subscription (or
/// admin/global client) password. The server side renders the same value
/// into the inbound's client list, so each subscription gets an
/// independently revocable credential without extra storage.
pub fn derive_ss2022_user_psk(inbound_id: i64, client_password: &str, key_len: usize) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(
        format!("flyx-ss2022-user-v1:{inbound_id}:{client_password}").as_bytes(),
    );
    general_purpose::STANDARD.encode(&digest[..key_len.min(digest.len())])
}

/// Password a client should present for this node.
///
/// Multi-user protocols use the per-subscription password. Single-credential
/// protocols (Snell, WireGuard, legacy Shadowsocks methods) cannot carry
/// per-subscription credentials on one port, so they keep the inbound
/// password; revocation for those is handled by rotating the inbound
/// password when a subscription is deactivated (see render::reconcile).
/// Shadowsocks-2022 uses the `serverPSK:userPSK` multi-user form.
pub fn effective_client_password(node: &ShareNode, pwd_override: Option<&str>) -> String {
    let inbound_pwd = node
        .settings
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let client_pwd = pwd_override.filter(|s| !s.is_empty());
    match node.protocol.as_str() {
        "snell" | "wireguard" => inbound_pwd.to_string(),
        "shadowsocks" => {
            let method = node
                .settings
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match (crate::kernel::ss2022_key_len(method), client_pwd) {
                (Some(key_len), Some(cp)) => format!(
                    "{inbound_pwd}:{}",
                    derive_ss2022_user_psk(node.id, cp, key_len)
                ),
                _ => inbound_pwd.to_string(),
            }
        }
        _ => client_pwd.unwrap_or(inbound_pwd).to_string(),
    }
}

pub fn build_share_uri(
    node: &ShareNode,
    uuid_override: Option<&str>,
    pwd_override: Option<&str>,
    username_override: Option<&str>,
) -> String {
    let name_enc = urlencoding::encode(&node.name);
    let uuid = uuid_override
        .filter(|s| !s.is_empty())
        .or_else(|| node.settings.get("uuid").and_then(|v| v.as_str()))
        .unwrap_or("");
    let password_owned = effective_client_password(node, pwd_override);
    let password = password_owned.as_str();
    let host = format_host(&node.server);
    let port = node.port;
    let sec_type = node
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let net_type = node
        .transport
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let sni = node
        .security
        .get("sni")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            node.security
                .get("serverName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            node.security
                .get("serverNames")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
        })
        .unwrap_or("");

    match node.protocol.as_str() {
        "vless" => {
            let mut params = vec![
                format!("type={}", urlencoding::encode(net_type)),
                format!("security={}", urlencoding::encode(sec_type)),
            ];
            if let Some(enc) = node.settings.get("encryption").and_then(|v| v.as_str()) {
                if enc.starts_with("mlkem768x25519plus.") {
                    params.push(format!("encryption={}", urlencoding::encode(enc)));
                }
            }
            if let Some(flow) = node.settings.get("flow").and_then(|v| v.as_str()) {
                if !flow.is_empty() {
                    params.push(format!("flow={}", urlencoding::encode(flow)));
                }
            }
            if !sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(sni)));
            }
            if sec_type == "reality" {
                if let Some(pbk) = node
                    .security
                    .get("realityPublicKey")
                    .or_else(|| node.security.get("publicKey"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    params.push(format!("pbk={}", urlencoding::encode(pbk)));
                }
                if let Some(sid) = node
                    .security
                    .get("realityShortIds")
                    .or_else(|| node.security.get("shortIds"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                {
                    if !sid.is_empty() {
                        params.push(format!("sid={}", urlencoding::encode(sid)));
                    }
                }
                params.push("fp=chrome".into());
            }
            if net_type == "ws" {
                let path = node
                    .transport
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/");
                params.push(format!("path={}", urlencoding::encode(path)));
            } else if net_type == "grpc" {
                let sn = node
                    .transport
                    .get("serviceName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !sn.is_empty() {
                    params.push(format!("serviceName={}", urlencoding::encode(sn)));
                }
            }
            format!(
                "vless://{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(uuid),
                params.join("&")
            )
        }
        "vmess" => {
            let obj = json!({
                "v": "2",
                "ps": node.name,
                "add": strip_crlf(&node.server),
                "port": port.to_string(),
                "id": uuid,
                "aid": "0",
                "net": net_type,
                "type": "none",
                "host": node.transport.get("host").and_then(|v| v.as_str()).unwrap_or(""),
                "path": node.transport.get("path").and_then(|v| v.as_str()).unwrap_or("/"),
                "tls": if sec_type == "tls" { "tls" } else { "" },
                "sni": sni,
            });
            let b64 = general_purpose::STANDARD.encode(obj.to_string());
            format!("vmess://{b64}")
        }
        "trojan" => {
            let mut params = vec![
                format!("type={}", urlencoding::encode(net_type)),
                format!("security={}", urlencoding::encode(sec_type)),
            ];
            if !sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(sni)));
            }
            format!(
                "trojan://{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(password),
                params.join("&")
            )
        }
        "shadowsocks" => {
            let method = node
                .settings
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("aes-256-gcm");
            let userinfo = general_purpose::URL_SAFE_NO_PAD.encode(format!("{method}:{password}"));
            format!("ss://{userinfo}@{host}:{port}#{name_enc}")
        }
        "hysteria2" => {
            let mut params = Vec::new();
            if !sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(sni)));
            }
            if node
                .security
                .get("insecure")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                params.push("insecure=1".into());
            }
            let q = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "hysteria2://{}@{host}:{port}{q}#{name_enc}",
                urlencoding::encode(password)
            )
        }
        "tuic" => {
            let mut params = vec!["congestion_control=bbr".to_string()];
            if !sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(sni)));
            }
            format!(
                "tuic://{}:{}@{host}:{port}?{}#{name_enc}",
                urlencoding::encode(uuid),
                urlencoding::encode(password),
                params.join("&")
            )
        }
        "anytls" => {
            let mut params = Vec::new();
            if !sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(sni)));
            }
            let q = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "anytls://{}@{host}:{port}{q}#{name_enc}",
                urlencoding::encode(password)
            )
        }
        "snell" => {
            let ver = match node.settings.get("snellVersion") {
                Some(Value::Number(n)) => n.as_i64().unwrap_or(5),
                Some(Value::String(v)) => {
                    v.trim().trim_start_matches('v').parse().unwrap_or(5)
                }
                _ => 5,
            };
            format!(
                "snell://{}@{host}:{port}?version={ver}#{name_enc}",
                urlencoding::encode(password)
            )
        }
        "socks" | "http" | "mieru" => {
            // Kernel accounts are per-client labels (admin/global/sub-N),
            // not the inbound settings username.
            let user = username_override.filter(|u| !u.is_empty()).unwrap_or("admin");
            let scheme = if node.protocol == "socks" { "socks5" } else { node.protocol.as_str() };
            format!(
                "{scheme}://{}:{}@{host}:{port}#{name_enc}",
                urlencoding::encode(user),
                urlencoding::encode(password)
            )
        }
        _ => format!("{}://{host}:{port}#{name_enc}", urlencoding::encode(&node.protocol)),
    }
}

pub fn parse_import_text(raw: &str) -> Vec<ShareNode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // 1. Try sing-box JSON
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(outbounds) = val.get("outbounds").and_then(|v| v.as_array()) {
                return outbounds
                    .iter()
                    .filter_map(parse_singbox_outbound)
                    .collect();
            }
        }
    }

    // 2. Try Clash YAML
    if trimmed.contains("proxies:") {
        if let Ok(yaml) = serde_yaml::from_str::<Value>(trimmed) {
            if let Some(proxies) = yaml.get("proxies").and_then(|v| v.as_array()) {
                return proxies.iter().filter_map(parse_clash_proxy).collect();
            }
        }
    }

    // 3. Try base64-encoded link list
    let decoded = if !trimmed.contains("://") {
        general_purpose::STANDARD
            .decode(trimmed)
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };

    decoded
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && l.contains("://"))
        .filter_map(parse_share_link)
        .collect()
}

pub fn parse_share_link(link: &str) -> Option<ShareNode> {
    if let Some(rest) = link.strip_prefix("vmess://") {
        let decoded = general_purpose::STANDARD
            .decode(rest.trim())
            .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(rest.trim()))
            .ok()?;
        let obj: Value = serde_json::from_slice(&decoded).ok()?;
        let server = obj.get("add")?.as_str()?.to_string();
        let port = obj
            .get("port")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))? as u16;
        let name = obj
            .get("ps")
            .and_then(|v| v.as_str())
            .unwrap_or(&server)
            .to_string();
        let uuid = obj.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let net = obj.get("net").and_then(|v| v.as_str()).unwrap_or("tcp");
        let tls = obj.get("tls").and_then(|v| v.as_str()).unwrap_or("");
        return Some(ShareNode {
            id: 0,
            name,
            protocol: "vmess".into(),
            server,
            port,
            settings: json!({ "uuid": uuid }),
            transport: json!({ "type": net, "path": obj.get("path").and_then(|v| v.as_str()).unwrap_or("/") }),
            security: json!({ "type": if tls == "tls" { "tls" } else { "none" }, "serverName": obj.get("sni").and_then(|v| v.as_str()).unwrap_or("") }),
            extra: json!({}),
            region: String::new(),
            tags: String::new(),
            remark: String::new(),
        });
    }

    let normalized = link
        .replace("hy2://", "hysteria2://")
        .replace("shadowsocks://", "ss://");
    let url = Url::parse(&normalized).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let server = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    let name = url
        .fragment()
        .map(|f| urlencoding::decode(f).map(|s| s.into_owned()).unwrap_or_else(|_| f.to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let mut qmap = std::collections::HashMap::new();
    for (k, v) in url.query_pairs() {
        qmap.insert(k.to_string(), v.to_string());
    }

    match scheme.as_str() {
        "vless" | "trojan" | "hysteria2" | "anytls" => {
            let user = urlencoding::decode(url.username()).unwrap_or_default().to_string();
            let settings = if scheme == "vless" {
                json!({ "uuid": user, "flow": qmap.get("flow").cloned().unwrap_or_default() })
            } else {
                json!({ "password": user })
            };
            let net = qmap.get("type").cloned().unwrap_or_else(|| {
                if scheme == "hysteria2" { "quic".into() } else { "tcp".into() }
            });
            let sec = qmap.get("security").cloned().unwrap_or_else(|| {
                if scheme == "vless" { "none".into() } else { "tls".into() }
            });
            Some(ShareNode {
                id: 0,
                name,
                protocol: scheme,
                server,
                port,
                settings,
                transport: json!({ "type": net, "path": qmap.get("path").cloned().unwrap_or_default() }),
                security: json!({
                    "type": sec,
                    "serverName": qmap.get("sni").cloned().unwrap_or_default(),
                    "publicKey": qmap.get("pbk").cloned().unwrap_or_default(),
                }),
                extra: json!({}),
                region: String::new(),
                tags: String::new(),
                remark: String::new(),
            })
        }
        "ss" => {
            let raw_user = url.username();
            let (method, password) = if let Some(raw_pass) = url.password() {
                (
                    urlencoding::decode(raw_user).unwrap_or_default().to_string(),
                    urlencoding::decode(raw_pass).unwrap_or_default().to_string(),
                )
            } else if let Ok(bytes) = general_purpose::URL_SAFE_NO_PAD
                .decode(raw_user)
                .or_else(|_| general_purpose::STANDARD.decode(raw_user))
            {
                let dec = String::from_utf8_lossy(&bytes).to_string();
                dec.split_once(':')
                    .map(|(m, p)| (m.to_string(), p.to_string()))
                    .unwrap_or(("aes-256-gcm".into(), dec))
            } else {
                (
                    urlencoding::decode(raw_user).unwrap_or_default().to_string(),
                    String::new(),
                )
            };
            Some(ShareNode {
                id: 0,
                name,
                protocol: "shadowsocks".into(),
                server,
                port,
                settings: json!({ "method": method, "password": password }),
                transport: json!({ "type": "tcp" }),
                security: json!({ "type": "none" }),
                extra: json!({}),
                region: String::new(),
                tags: String::new(),
                remark: String::new(),
            })
        }
        "tuic" => {
            let uuid = urlencoding::decode(url.username()).unwrap_or_default().to_string();
            let password = urlencoding::decode(url.password().unwrap_or("")).unwrap_or_default().to_string();
            Some(ShareNode {
                id: 0,
                name,
                protocol: "tuic".into(),
                server,
                port,
                settings: json!({ "uuid": uuid, "password": password }),
                transport: json!({ "type": "quic" }),
                security: json!({ "type": "tls", "serverName": qmap.get("sni").cloned().unwrap_or_default() }),
                extra: json!({}),
                region: String::new(),
                tags: String::new(),
                remark: String::new(),
            })
        }
        _ => None,
    }
}

fn parse_clash_proxy(p: &Value) -> Option<ShareNode> {
    let typ = p.get("type")?.as_str()?.to_ascii_lowercase();
    let name = p.get("name")?.as_str()?.to_string();
    let server = p.get("server")?.as_str()?.to_string();
    let port = p.get("port")?.as_u64()? as u16;
    let protocol = match typ.as_str() {
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        other => other,
    }
    .to_string();
    Some(ShareNode {
        id: 0,
        name,
        protocol,
        server,
        port,
        settings: json!({
            "uuid": p.get("uuid").and_then(|v| v.as_str()).unwrap_or(""),
            "password": p.get("password").and_then(|v| v.as_str()).unwrap_or(""),
            "method": p.get("cipher").and_then(|v| v.as_str()).unwrap_or("aes-256-gcm"),
        }),
        transport: json!({ "type": p.get("network").and_then(|v| v.as_str()).unwrap_or("tcp") }),
        security: json!({
            "type": if p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false) { "tls" } else { "none" },
            "serverName": p.get("servername").or_else(|| p.get("sni")).and_then(|v| v.as_str()).unwrap_or("")
        }),
        extra: json!({}),
        region: String::new(),
        tags: String::new(),
        remark: String::new(),
    })
}

fn parse_singbox_outbound(p: &Value) -> Option<ShareNode> {
    let typ = p.get("type")?.as_str()?.to_ascii_lowercase();
    if matches!(typ.as_str(), "direct" | "block" | "dns" | "selector" | "urltest") {
        return None;
    }
    let server = p.get("server")?.as_str()?.to_string();
    let port = p.get("server_port")?.as_u64()? as u16;
    let name = p
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or(&server)
        .to_string();
    Some(ShareNode {
        id: 0,
        name,
        protocol: typ,
        server,
        port,
        settings: json!({
            "uuid": p.get("uuid").and_then(|v| v.as_str()).unwrap_or(""),
            "password": p.get("password").and_then(|v| v.as_str()).unwrap_or(""),
            "method": p.get("method").and_then(|v| v.as_str()).unwrap_or("aes-256-gcm"),
        }),
        transport: json!({ "type": "tcp" }),
        security: json!({ "type": "none" }),
        extra: json!({}),
        region: String::new(),
        tags: String::new(),
        remark: String::new(),
    })
}

fn strip_crlf(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .trim()
        .to_string()
}

fn format_host(host: &str) -> String {
    let clean = strip_crlf(host);
    let t = clean.trim_start_matches('[').trim_end_matches(']');
    if t.contains(':') {
        format!("[{t}]")
    } else {
        t.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ss_plain_and_ss2022_without_corrupting_cipher() {
        let items = parse_import_text(
            "ss://2022-blake3-aes-128-gcm:BASE64KEY123456==@1.2.3.4:8388#ss2022\nss://aes-256-gcm:my-secret@1.2.3.4:8389#plain",
        );
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].settings["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(items[0].settings["password"], "BASE64KEY123456==");
        assert_eq!(items[1].settings["method"], "aes-256-gcm");
        assert_eq!(items[1].settings["password"], "my-secret");
    }
}
