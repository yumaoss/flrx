use crate::db::{get_config_value, set_config_value};
use crate::kernel::share::derive_ss2022_user_psk;
use crate::kernel::subscription::collect_subscription_nodes;
use crate::kernel::{
    generate_ss2022_password, geo_data_specs, is_valid_ss2022_password, kernel_download_spec,
    ss2022_key_len, GEODATA_FILES_KEY, KERNEL_SHA256_OVERRIDES_KEY,
};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use chrono::Utc;
use flyx_common::crypto::{
    derive_reality_public_key, derive_wireguard_public_key, generate_reality_keypair,
    generate_reality_short_id, generate_wireguard_keypair, sha256_hex,
};
use flyx_common::protocol::{
    KernelApplyRequest, KernelFile, KernelPort, MuxConfig, MuxRoute, ProcessSpec,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::time::Duration;
use uuid::Uuid;

pub(crate) fn ensure_inbound_credentials(
    protocol: &str,
    settings: &mut Value,
    security: &mut Value,
    existing_security: Option<&Value>,
) -> bool {
    let mut changed = false;
    if !settings.is_object() {
        *settings = json!({});
        changed = true;
    }
    if !security.is_object() {
        *security = json!({});
        changed = true;
    }

    let proto = protocol.trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "vless" | "vmess" | "tuic") {
        let missing = settings
            .get("uuid")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if missing {
            settings["uuid"] = json!(Uuid::new_v4().to_string());
            changed = true;
        }
    }
    if matches!(
        proto.as_str(),
        "tuic" | "trojan" | "hysteria2" | "anytls" | "snell" | "mieru"
    ) {
        let missing = settings
            .get("password")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if missing {
            settings["password"] = json!(Uuid::new_v4().simple().to_string());
            changed = true;
        }
    }
    if proto == "shadowsocks" {
        let cur_method = settings
            .get("method")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let method = cur_method.unwrap_or_else(|| {
            changed = true;
            "2022-blake3-aes-128-gcm".to_string()
        });
        settings["method"] = json!(&method);
        let pwd = settings
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if pwd.is_empty()
            || (ss2022_key_len(&method).is_some() && !is_valid_ss2022_password(&method, pwd))
        {
            settings["password"] = json!(generate_ss2022_password(&method));
            changed = true;
        }
    }
    if proto == "wireguard" {
        let cur_priv = settings
            .get("privateKey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if cur_priv.is_empty() {
            let (sk, pk) = generate_wireguard_keypair();
            settings["privateKey"] = json!(sk);
            settings["publicKey"] = json!(pk);
            changed = true;
        } else if settings
            .get("publicKey")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            if let Ok(pk) = derive_wireguard_public_key(&cur_priv) {
                settings["publicKey"] = json!(pk);
                changed = true;
            }
        }
        let cur_peer_priv = settings
            .get("peerPrivateKey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if cur_peer_priv.is_empty() {
            let (sk, pk) = generate_wireguard_keypair();
            settings["peerPrivateKey"] = json!(sk);
            settings["peerPublicKey"] = json!(pk);
            changed = true;
        } else if settings
            .get("peerPublicKey")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            if let Ok(pk) = derive_wireguard_public_key(&cur_peer_priv) {
                settings["peerPublicKey"] = json!(pk);
                changed = true;
            }
        }
    }

    let sec_type = security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if sec_type == "reality" {
        let incoming_priv = sec_str(security, &["realityPrivateKey", "privateKey"]).to_string();
        if incoming_priv.is_empty() {
            let existing_priv = existing_security
                .map(|e| sec_str(e, &["realityPrivateKey", "privateKey"]).to_string())
                .unwrap_or_default();
            if !existing_priv.is_empty() {
                security["realityPrivateKey"] = json!(&existing_priv);
                if let Ok(pk) = derive_reality_public_key(&existing_priv) {
                    security["realityPublicKey"] = json!(pk);
                } else if let Some(ex) = existing_security {
                    let old_pub = sec_str(ex, &["realityPublicKey", "publicKey"]);
                    if !old_pub.is_empty() {
                        security["realityPublicKey"] = json!(old_pub);
                    }
                }
            } else {
                let (sk, pk) = generate_reality_keypair();
                security["realityPrivateKey"] = json!(sk);
                security["realityPublicKey"] = json!(pk);
            }
            changed = true;
        } else if let Ok(derived_pk) = derive_reality_public_key(&incoming_priv) {
            let cur_pub = sec_str(security, &["realityPublicKey", "publicKey"]);
            if cur_pub != derived_pk {
                security["realityPublicKey"] = json!(derived_pk);
                changed = true;
            }
        }

        let has_short_ids = sec_str_array(security, &["realityShortIds", "shortIds"]).is_some();
        if !has_short_ids {
            if let Some(ex_sids) =
                existing_security.and_then(|e| sec_str_array(e, &["realityShortIds", "shortIds"]))
            {
                security["realityShortIds"] = json!(ex_sids);
            } else {
                security["realityShortIds"] = json!([generate_reality_short_id()]);
            }
            changed = true;
        }
    } else if sec_type == "shadowtls" {
        let cur_pwd = sec_str(security, &["shadowTlsPassword"]).to_string();
        if cur_pwd.is_empty() {
            let existing_pwd = existing_security
                .map(|e| sec_str(e, &["shadowTlsPassword"]).to_string())
                .unwrap_or_default();
            let pwd = if existing_pwd.is_empty() {
                Uuid::new_v4().simple().to_string()
            } else {
                existing_pwd
            };
            security["shadowTlsPassword"] = json!(pwd);
            changed = true;
        }
    }

    changed
}

#[derive(Debug, Clone)]
pub struct InboundRow {
    pub id: i64,
    pub kernel_id: i64,
    pub node_id: i64,
    pub name: String,
    pub protocol: String,
    pub listen: String,
    pub port: i64,
    pub transport: Value,
    pub security: Value,
    pub settings: Value,
    pub extra: Value,
    pub mux_port: i64,
    pub accept_proxy_protocol: bool,
    pub relay_whitelist: bool,
    pub whitelist_extra: String,
    pub enabled: bool,
    pub rate_up_mbps: i32,
    pub rate_down_mbps: i32,
    pub outbound_id: i64,
    pub split_rules: Value,
    pub default_block: bool,
    pub outbound_ip_strategy: String,
}

pub fn load_kernel_inbounds(conn: &Connection, kernel_id: i64) -> Vec<InboundRow> {
    let mut stmt = match conn.prepare(
        "SELECT id, kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, mux_port, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, rate_up_mbps, rate_down_mbps, outbound_id, split_rules, default_block, outbound_ip_strategy
         FROM node_inbound WHERE kernel_id = ?1 AND source_id = 0 ORDER BY inx ASC, id ASC",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(params![kernel_id], |r| {
        Ok(InboundRow {
            id: r.get(0)?,
            kernel_id: r.get(1)?,
            node_id: r.get(2)?,
            name: r.get(3)?,
            protocol: r.get(4)?,
            listen: r.get(5)?,
            port: r.get(6)?,
            transport: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_else(|_| json!({})),
            security: serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_else(|_| json!({})),
            settings: serde_json::from_str(&r.get::<_, String>(9)?).unwrap_or_else(|_| json!({})),
            extra: serde_json::from_str(&r.get::<_, String>(10)?).unwrap_or_else(|_| json!({})),
            mux_port: r.get(11)?,
            accept_proxy_protocol: r.get::<_, i32>(12)? != 0,
            relay_whitelist: r.get::<_, i32>(13)? != 0,
            whitelist_extra: r.get(14)?,
            enabled: r.get::<_, i32>(15)? != 0,
            rate_up_mbps: r.get(16)?,
            rate_down_mbps: r.get(17)?,
            outbound_id: r.get(18)?,
            split_rules: serde_json::from_str(&r.get::<_, String>(19)?).unwrap_or_else(|_| json!([])),
            default_block: r.get::<_, i32>(20)? != 0,
            outbound_ip_strategy: r.get(21)?,
        })
    })
    .ok()
    .map(|it| it.flatten().collect())
    .unwrap_or_default()
}


/// One independently revocable client credential rendered into an inbound.
/// `subscription_id == 0` is the panel admin direct-share client, `-1` is
/// the global subscription token client. The inbound's own settings
/// credential is never rendered as a client for multi-user protocols: it
/// was previously distributed to every subscription and cannot be revoked.
#[derive(Debug, Clone)]
pub struct ClientCred {
    pub subscription_id: i64,
    pub uuid: String,
    pub password: String,
}

impl ClientCred {
    pub fn label(&self) -> String {
        match self.subscription_id {
            0 => "admin".to_string(),
            -1 => "global".to_string(),
            id => format!("sub-{id}"),
        }
    }
}

fn ensure_client_credential(conn: &Connection, prefix: &str) -> ClientCred {
    let uuid_key = format!("{prefix}_client_uuid");
    let pwd_key = format!("{prefix}_client_password");
    let uuid = get_config_value(conn, &uuid_key)
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            let v = Uuid::new_v4().to_string();
            let _ = set_config_value(conn, &uuid_key, &v);
            v
        });
    let password = get_config_value(conn, &pwd_key)
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            let v = Uuid::new_v4().simple().to_string();
            let _ = set_config_value(conn, &pwd_key, &v);
            v
        });
    ClientCred {
        subscription_id: if prefix == "admin" { 0 } else { -1 },
        uuid,
        password,
    }
}

pub fn admin_client_credential(conn: &Connection) -> ClientCred {
    ensure_client_credential(conn, "admin")
}

pub fn global_client_credential(conn: &Connection) -> ClientCred {
    ensure_client_credential(conn, "global")
}

/// Desired-active predicate shared by subscription rendering and kernel
/// client rendering: enabled, unexpired, under traffic limit, not
/// IP-suspended.
pub fn subscription_is_active(
    enabled: i32,
    expire_time: i64,
    upload: i64,
    download: i64,
    traffic_limit: i64,
    ip_suspended_until: i64,
    now_ms: i64,
) -> bool {
    enabled != 0
        && (expire_time <= 0 || expire_time > now_ms)
        && (traffic_limit <= 0 || upload.saturating_add(download) < traffic_limit)
        && ip_suspended_until <= now_ms
}

/// Map inbound_id -> client credentials entitled to use it, computed from
/// the same selector logic that renders subscription bodies, so what a
/// subscription is shown is exactly what the kernel accepts.
fn clients_by_inbound(conn: &Connection) -> HashMap<i64, Vec<ClientCred>> {
    let now = Utc::now().timestamp_millis();
    let mut map: HashMap<i64, Vec<ClientCred>> = HashMap::new();
    let admin = admin_client_credential(conn);
    let global_enabled = get_config_value(conn, "global_sub_token")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let global = if global_enabled {
        Some(global_client_credential(conn))
    } else {
        None
    };

    // Admin (and global, when configured) may use every local inbound.
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id FROM node_inbound WHERE source_id = 0 AND enabled = 1",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0)) {
            for ib_id in rows.flatten() {
                let entry = map.entry(ib_id).or_default();
                entry.push(admin.clone());
                if let Some(g) = &global {
                    entry.push(g.clone());
                }
            }
        }
    }

    let subs: Vec<(i64, String, String, String, i32, String, String, String, i64, i32, i64, i64, i64, i64)> =
        conn.prepare(
            "SELECT id, uuid, password, group_ids, source_all, inbound_ids, source_ids, options,
                    expire_time, enabled, upload_bytes, download_bytes, traffic_limit, ip_suspended_until
             FROM subscription ORDER BY id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?,
                    r.get(12)?, r.get(13)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    for (id, uuid, password, group_ids, source_all, inbound_ids, source_ids, options,
         expire_time, enabled, upload, download, limit, ip_suspended_until) in subs
    {
        if uuid.trim().is_empty() || password.trim().is_empty() {
            continue;
        }
        if !subscription_is_active(
            enabled, expire_time, upload, download, limit, ip_suspended_until, now,
        ) {
            continue;
        }
        let cred = ClientCred { subscription_id: id, uuid, password };
        for node in collect_subscription_nodes(
            conn, &group_ids, source_all != 0, &inbound_ids, &source_ids, &options,
        ) {
            map.entry(node.id).or_default().push(cred.clone());
        }
    }
    map
}

fn clients_for<'a>(
    map: &'a HashMap<i64, Vec<ClientCred>>,
    ib: &InboundRow,
) -> &'a [ClientCred] {
    map.get(&ib.id).map(|v| v.as_slice()).unwrap_or(&[])
}


/// Reject dangerous or silently-downgrading kernel/protocol/transport/
/// security combinations at render time instead of shipping a config that
/// runs weaker than the admin configured (M9/M10).
fn validate_inbound_combo(kernel_type: &str, ib: &InboundRow) -> Result<()> {
    let proto = ib.protocol.trim().to_ascii_lowercase();
    let sec = ib
        .security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    let known: &[&str] = match kernel_type {
        "xray" => &["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard"],
        "singbox" => &[
            "hysteria2", "tuic", "anytls", "naive", "vless", "vmess", "trojan",
            "shadowsocks", "socks", "http", "wireguard",
        ],
        "snell" => &["snell"],
        "mieru" => &["mieru"],
        other => return Err(anyhow!("未知内核类型: {other}")),
    };
    if !known.contains(&proto.as_str()) {
        return Err(anyhow!(
            "入站 {} 协议 {proto} 不被内核 {kernel_type} 支持",
            ib.id
        ));
    }
    if proto == "shadowsocks" {
        let method = ib.settings.get("method").and_then(|v| v.as_str()).unwrap_or("");
        if method.trim().eq_ignore_ascii_case("none") || method.trim().is_empty() {
            return Err(anyhow!("入站 {} Shadowsocks method 不得为空或 none", ib.id));
        }
    }
    // Protocols that are meaningless or plaintext without TLS/Reality.
    if matches!(proto.as_str(), "trojan" | "anytls" | "naive" | "hysteria2" | "tuic")
        && !matches!(sec.as_str(), "tls" | "reality")
    {
        return Err(anyhow!(
            "入站 {} 协议 {proto} 必须启用 TLS/Reality，当前 security={sec}",
            ib.id
        ));
    }
    let cert_mode = ib
        .security
        .get("certMode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if cert_mode == "acme" {
        if kernel_type != "singbox" {
            return Err(anyhow!(
                "入站 {} ACME 自动证书目前仅支持 sing-box 内核（证书在 agent 所在机器上由 sing-box 申请）",
                ib.id
            ));
        }
        let sni = resolve_sni(&ib.security);
        if sni.is_empty() || sni.parse::<std::net::IpAddr>().is_ok() {
            return Err(anyhow!(
                "入站 {} ACME 需要填写解析到本节点的域名（SNI），不能是 IP 或空",
                ib.id
            ));
        }
    }
    if sec == "shadowtls" && !(kernel_type == "singbox" && proto == "shadowsocks") {
        return Err(anyhow!(
            "入站 {} ShadowTLS 目前仅支持 sing-box + Shadowsocks 组合",
            ib.id
        ));
    }
    if sec == "shadowtls" {
        let pwd = ib
            .security
            .get("shadowTlsPassword")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if pwd.trim().is_empty() {
            return Err(anyhow!("入站 {} ShadowTLS 需要设置 shadowTlsPassword", ib.id));
        }
    }
    if proto == "vless" {
        // VLESS Encryption (Xray) decryption must be a generated
        // mlkem768x25519plus string (`xray vlessenc`); the frontend's
        // "auto" placeholder is not a valid value and crashes Xray at
        // startup, so reject it here with an actionable message.
        if let Some(dec) = ib.settings.get("decryption").and_then(|v| v.as_str()) {
            let dec = dec.trim();
            if !dec.is_empty()
                && !dec.eq_ignore_ascii_case("none")
                && !dec.starts_with("mlkem768x25519plus.")
            {
                return Err(anyhow!(
                    "入站 {} VLESS Encryption 的 decryption 无效（{dec}）：请关闭 Encryption 开关，或填入 xray vlessenc 生成的 mlkem768x25519plus 密钥串",
                    ib.id
                ));
            }
        }
    }
    if proto == "mieru" && ib.mux_port > 0 {
        return Err(anyhow!(
            "入站 {} Mieru 不支持 SNI mux（无法绑定 loopback），请取消 mux 端口",
            ib.id
        ));
    }
    // Certificate paths: absolute, no traversal, under agreed prefixes.
    for key in ["certFile", "certPath", "keyFile", "keyPath"] {
        if let Some(path) = ib.security.get(key).and_then(|v| v.as_str()) {
            let path = path.trim();
            if path.is_empty() {
                continue;
            }
            let allowed = ["/etc/ssl/", "/etc/letsencrypt/", "/var/lib/flyx", "/opt/flyx/"]
                .iter()
                .any(|prefix| path.starts_with(prefix));
            if !allowed || path.split('/').any(|seg| seg == "..") {
                return Err(anyhow!(
                    "入站 {} 证书路径不在允许目录内: {path}（允许 /etc/ssl、/etc/letsencrypt、/var/lib/flyx*、/opt/flyx）",
                    ib.id
                ));
            }
        }
    }
    Ok(())
}

pub fn build_kernel_apply_request(
    conn: &Connection,
    kernel_id: i64,
) -> Result<(i64, KernelApplyRequest)> {
    let krow: (i64, String, String, i32) = conn.query_row(
        "SELECT node_id, kernel_type, version, enabled FROM node_kernel WHERE id = ?1",
        params![kernel_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let (node_id, kernel_type, version, enabled) = krow;
    let mirror = get_config_value(conn, "github_proxy_url").unwrap_or_default();
    let sha_overrides = get_config_value(conn, KERNEL_SHA256_OVERRIDES_KEY).unwrap_or_default();
    let geodata_config = get_config_value(conn, GEODATA_FILES_KEY).unwrap_or_default();
    // M20: an enabled kernel must have a pinned-hash download spec for
    // its exact version; a version change with no spec is an explicit
    // error, never a silent reuse of the binary already on the node.
    // A disabled kernel only needs the stop path, so it is exempt.
    let download = if enabled != 0 {
        Some(
            kernel_download_spec(&kernel_type, &version, &mirror, &sha_overrides)
                .map_err(|e| anyhow!(e))?,
        )
    } else {
        None
    };
    let geo_data = if enabled != 0 {
        geo_data_specs(&geodata_config).map_err(|e| anyhow!(e))?
    } else {
        vec![]
    };
    let inbounds = load_kernel_inbounds(conn, kernel_id);

    let active_inbounds: Vec<&InboundRow> = inbounds.iter().filter(|i| i.enabled).collect();
    for ib in &active_inbounds {
        validate_inbound_combo(&kernel_type, ib)?;
    }
    let mut ports = Vec::new();
    for ib in &active_inbounds {
        let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
        let network = protocol_network(&ib.protocol);
        let allow = build_allow_list(conn, ib)?;
        let hop_from = ib
            .transport
            .get("hopFrom")
            .or_else(|| ib.extra.get("hopFrom"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let hop_to = ib
            .transport
            .get("hopTo")
            .or_else(|| ib.extra.get("hopTo"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;

        ports.push(KernelPort {
            inbound_id: ib.id,
            port: eff_port as u16,
            network,
            allow,
            hop_from,
            hop_to,
            limit_up_mbps: ib.rate_up_mbps,
            limit_down_mbps: ib.rate_down_mbps,
        });
    }

    let clients = clients_by_inbound(conn);
    let (files, args, processes) = match kernel_type.as_str() {
        "xray" => render_xray(&active_inbounds, &clients),
        "singbox" => render_singbox(&active_inbounds, &clients),
        "snell" => render_snell(&active_inbounds),
        "mieru" => render_mieru(&active_inbounds, &clients),
        other => (
            vec![KernelFile {
                name: "config.json".into(),
                content: json!({"kernel": other}).to_string(),
            }],
            vec![],
            vec![],
        ),
    };

    // Include version + expected hashes so a version/hash change alone
    // produces a new apply hash and cannot be skipped as "unchanged".
    let hash_input = serde_json::to_string(&(
        &files,
        &args,
        &processes,
        &ports,
        enabled,
        &version,
        &download.as_ref().map(|d| &d.sha256),
    ))?;
    let hash = sha256_hex(hash_input.as_bytes());
    let req = KernelApplyRequest {
        r#type: kernel_type.clone(),
        version: version.clone(),
        download,
        files,
        args,
        processes,
        extras: vec![],
        hash,
        enabled: enabled != 0
            && (!active_inbounds.is_empty() || matches!(kernel_type.as_str(), "xray" | "singbox")),
        ports,
        user_marks: vec![],
        geo_data,
    };
    Ok((node_id, req))
}

fn protocol_network(protocol: &str) -> String {
    match protocol {
        "hysteria2" | "tuic" | "wireguard" => "udp".into(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "mieru" => "tcp,udp".into(),
        _ => "tcp".into(),
    }
}

fn build_allow_list(conn: &Connection, ib: &InboundRow) -> Result<Option<Vec<String>>> {
    if !ib.relay_whitelist && ib.whitelist_extra.trim().is_empty() {
        return Ok(None);
    }
    // Fail closed on malformed entries: silently dropping a typo'd CIDR
    // would widen or narrow the whitelist without anyone noticing, and a
    // /0 entry would whitelist the whole internet.
    let mut cidrs = vec!["127.0.0.1/32".to_string(), "::1/128".to_string()];
    let push_validated = |raw: &str, cidrs: &mut Vec<String>| -> Result<()> {
        let normalized = normalize_cidr(raw)
            .ok_or_else(|| anyhow!("入站 {} 白名单条目不合法: {raw}", ib.id))?;
        if normalized.ends_with("/0") {
            return Err(anyhow!(
                "入站 {} 白名单不允许 /0 全网放行: {raw}",
                ib.id
            ));
        }
        cidrs.push(normalized);
        Ok(())
    };
    if ib.relay_whitelist {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT n.server_ip FROM node_inbound_relay r
             JOIN forward f ON f.id = r.forward_id
             JOIN forward_port fp ON fp.forward_id = f.id
             JOIN node n ON n.id = fp.node_id
             WHERE r.inbound_id = ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![ib.id], |r| r.get::<_, String>(0)) {
                for ip in rows.flatten() {
                    let t = ip.trim();
                    if !t.is_empty() {
                        push_validated(t, &mut cidrs)?;
                    }
                }
            }
        }
    }
    for part in ib.whitelist_extra.split([',', '\n', ' ']) {
        let t = part.trim();
        if !t.is_empty() {
            push_validated(t, &mut cidrs)?;
        }
    }
    cidrs.sort();
    cidrs.dedup();
    Ok(Some(cidrs))
}
fn sec_str<'a>(sec: &'a Value, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(s) = sec.get(*k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            return s;
        }
    }
    ""
}

fn resolve_sni(sec: &Value) -> &str {
    let direct = sec_str(sec, &["sni", "serverName"]);
    if !direct.is_empty() {
        return direct;
    }
    sec.get("serverNames")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

fn sec_str_array(sec: &Value, keys: &[&str]) -> Option<Vec<String>> {
    for k in keys {
        if let Some(arr) = sec.get(*k).and_then(|v| v.as_array()) {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToString::to_string)
                .collect();
            if !items.is_empty() {
                return Some(items);
            }
        }
    }
    None
}

fn normalize_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(match ip {
            std::net::IpAddr::V4(_) => format!("{ip}/32"),
            std::net::IpAddr::V6(_) => format!("{ip}/128"),
        });
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip = ip_part.trim().parse::<std::net::IpAddr>().ok()?;
        let prefix: u8 = prefix_part.trim().parse().ok()?;
        let max_prefix = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix <= max_prefix {
            return Some(format!("{ip}/{prefix}"));
        }
    }
    None
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let t = raw.trim();
    if t.is_empty() {
        return ("www.microsoft.com".into(), default_port);
    }
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, port_s)) = rest.split_once("]:") {
            let port = port_s.parse().unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_s)) = t.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_s.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }
    (t.to_string(), default_port)
}

fn xray_domain_strategy(strategy: &str) -> Option<&'static str> {
    match strategy {
        "ipv4_only" => Some("UseIPv4"),
        "ipv6_only" => Some("UseIPv6"),
        "prefer_ipv4" => Some("UseIPv4v6"),
        "prefer_ipv6" => Some("UseIPv6v4"),
        _ => None,
    }
}

fn format_xray_domain(raw: &str) -> String {
    let d = raw.trim();
    if d.starts_with("domain:")
        || d.starts_with("full:")
        || d.starts_with("regexp:")
        || d.starts_with("geosite:")
    {
        d.to_string()
    } else {
        format!("domain:{d}")
    }
}

fn str_list(val: Option<&Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn render_xray(inbounds: &[&InboundRow], clients: &HashMap<i64, Vec<ClientCred>>) -> (Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>) {
    let mut strategy_outbounds: Vec<String> = Vec::new();
    let mut routing_rules: Vec<Value> = Vec::new();

    let xray_inbounds: Vec<Value> = inbounds
        .iter()
        .map(|ib| {
            let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
            let eff_listen = if ib.mux_port > 0 {
                "127.0.0.1"
            } else if ib.listen.is_empty() {
                "::"
            } else {
                ib.listen.as_str()
            };
            let net_type = ib.transport.get("type").and_then(|v| v.as_str()).unwrap_or("tcp");
            let sec_type = ib.security.get("type").and_then(|v| v.as_str()).unwrap_or("none");
            let mut stream = json!({
                "network": net_type,
                "security": sec_type,
            });
            if ib.accept_proxy_protocol {
                stream["sockopt"] = json!({ "acceptProxyProtocol": true });
            }

            let path = ib.transport.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("/");
            let host = ib.transport.get("host").and_then(|v| v.as_str()).unwrap_or("");
            match net_type {
                "ws" => {
                    let mut ws = json!({ "path": path });
                    if !host.is_empty() {
                        ws["host"] = json!(host);
                    }
                    stream["wsSettings"] = ws;
                }
                "grpc" => {
                    let sn = ib.transport.get("serviceName").and_then(|v| v.as_str()).unwrap_or("");
                    stream["grpcSettings"] = json!({ "serviceName": sn });
                }
                "xhttp" => {
                    let mode = ib.transport.get("mode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("auto");
                    let mut xh = json!({ "path": path, "mode": mode });
                    if !host.is_empty() {
                        xh["host"] = json!(host);
                    }
                    stream["xhttpSettings"] = xh;
                }
                "httpupgrade" => {
                    let mut hu = json!({ "path": path });
                    if !host.is_empty() {
                        hu["host"] = json!(host);
                    }
                    stream["httpupgradeSettings"] = hu;
                }
                _ => {}
            }

            let sni = resolve_sni(&ib.security);
            if sec_type == "reality" {
                let dest = sec_str(&ib.security, &["realityDest", "dest"]);
                let dest_val = if !dest.is_empty() {
                    dest.to_string()
                } else if !sni.is_empty() {
                    format!("{sni}:443")
                } else {
                    "www.microsoft.com:443".to_string()
                };
                let server_names = if !sni.is_empty() {
                    vec![sni.to_string()]
                } else {
                    sec_str_array(&ib.security, &["serverNames"])
                        .unwrap_or_else(|| vec!["www.microsoft.com".to_string()])
                };
                let private_key = sec_str(&ib.security, &["realityPrivateKey", "privateKey"]);
                let short_ids = sec_str_array(&ib.security, &["realityShortIds", "shortIds"])
                    .unwrap_or_else(|| vec![String::new()]);
                let mut reality = json!({
                    "dest": dest_val,
                    "serverNames": server_names,
                    "privateKey": private_key,
                    "shortIds": short_ids,
                });
                // Xray >= 26.7 defaults minClientVer to 26.3.27, which
                // rejects mihomo/sing-box clients (they report 1.8.x).
                // Default to 1.8.0 for compatibility unless admin set one.
                let min_ver = sec_str(&ib.security, &["realityMinClientVer", "minClientVer"]);
                reality["minClientVer"] = json!(if min_ver.is_empty() { "1.8.0" } else { min_ver });
                let xver = ib
                    .security
                    .get("realityXver")
                    .or_else(|| ib.security.get("xver"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if xver > 0 {
                    reality["xver"] = json!(xver);
                }
                stream["realitySettings"] = reality;
            } else if sec_type == "tls" {
                // Whitelist TLS fields instead of cloning the whole
                // user-supplied object into the agent config.
                let mut tls_obj = json!({});
                if let Some(src) = ib.security.get("tls").filter(|v| v.is_object()) {
                    for key in [
                        "serverName", "alpn", "minVersion", "maxVersion", "cipherSuites",
                        "rejectUnknownSni", "disableSystemRoot", "enableSessionResumption",
                    ] {
                        if let Some(v) = src.get(key) {
                            tls_obj[key] = v.clone();
                        }
                    }
                }
                if !sni.is_empty() {
                    tls_obj["serverName"] = json!(sni);
                }
                if let Some(alpn) = sec_str_array(&ib.security, &["alpn"]) {
                    tls_obj["alpn"] = json!(alpn);
                }
                let cert_file = sec_str(&ib.security, &["certFile", "certPath"]);
                let key_file = sec_str(&ib.security, &["keyFile", "keyPath"]);
                if !cert_file.is_empty() && !key_file.is_empty() {
                    tls_obj["certificates"] = json!([{
                        "certificateFile": cert_file,
                        "keyFile": key_file,
                    }]);
                }
                stream["tlsSettings"] = tls_obj;
            }

            let creds = clients_for(clients, ib);
            let settings = match ib.protocol.as_str() {
                "vless" => json!({
                    "clients": creds.iter().map(|c| json!({
                        "id": c.uuid,
                        "email": c.label(),
                        "flow": ib.settings.get("flow").and_then(|v| v.as_str()).unwrap_or(""),
                    })).collect::<Vec<_>>(),
                    "decryption": ib.settings.get("decryption").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("none"),
                }),
                "vmess" => json!({
                    "clients": creds.iter().map(|c| json!({
                        "id": c.uuid,
                        "email": c.label(),
                    })).collect::<Vec<_>>()
                }),
                "trojan" => json!({
                    "clients": creds.iter().map(|c| json!({
                        "password": c.password,
                        "email": c.label(),
                    })).collect::<Vec<_>>()
                }),
                "shadowsocks" => {
                    let method = ib.settings.get("method").and_then(|v| v.as_str()).unwrap_or("aes-256-gcm");
                    let server_pwd = ib.settings.get("password").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(key_len) = ss2022_key_len(method) {
                        json!({
                            "method": method,
                            "password": server_pwd,
                            "network": "tcp,udp",
                            "clients": creds.iter().map(|c| json!({
                                "password": derive_ss2022_user_psk(ib.id, &c.password, key_len),
                                "email": c.label(),
                            })).collect::<Vec<_>>(),
                        })
                    } else {
                        // Legacy methods have no multi-user form; the shared
                        // password is rotated on subscription deactivation.
                        json!({
                            "method": method,
                            "password": server_pwd,
                            "network": "tcp,udp",
                        })
                    }
                }
                "socks" | "http" => {
                    let accounts: Vec<Value> = creds
                        .iter()
                        .map(|c| json!({ "user": c.label(), "pass": c.password }))
                        .collect();
                    if ib.protocol == "socks" {
                        json!({ "udp": true, "auth": "password", "accounts": accounts })
                    } else {
                        json!({ "accounts": accounts })
                    }
                }
                "wireguard" => json!({
                    "secretKey": ib.settings.get("privateKey").and_then(|v| v.as_str()).unwrap_or(""),
                    "peers": [{
                        "publicKey": ib.settings.get("peerPublicKey").and_then(|v| v.as_str()).unwrap_or(""),
                        "allowedIPs": ["0.0.0.0/0", "::/0"],
                    }],
                }),
                // validate_inbound_combo rejects anything else before render.
                _ => json!({}),
            };

            let in_tag = format!("in-{}", ib.id);
            let strat = ib.outbound_ip_strategy.as_str();
            let direct_tag = if xray_domain_strategy(strat).is_some() {
                if !strategy_outbounds.iter().any(|s| s == strat) {
                    strategy_outbounds.push(strat.to_string());
                }
                format!("direct-{strat}")
            } else {
                "direct".to_string()
            };

            if let Some(rules) = ib.split_rules.as_array() {
                for r in rules {
                    let domains: Vec<String> = str_list(r.get("domains"))
                        .into_iter()
                        .map(|d| format_xray_domain(&d))
                        .collect();
                    let ips: Vec<String> = str_list(r.get("ips"))
                        .into_iter()
                        .filter_map(|ip| normalize_cidr(&ip))
                        .collect();
                    if domains.is_empty() && ips.is_empty() {
                        continue;
                    }
                    let action = r.get("action").and_then(|v| v.as_str()).unwrap_or("direct");
                    let out_tag = if action == "block" {
                        "block"
                    } else {
                        direct_tag.as_str()
                    };
                    let mut rule = json!({
                        "type": "field",
                        "inboundTag": [&in_tag],
                        "outboundTag": out_tag,
                    });
                    if !domains.is_empty() {
                        rule["domain"] = json!(domains);
                    }
                    if !ips.is_empty() {
                        rule["ip"] = json!(ips);
                    }
                    routing_rules.push(rule);
                }
            }
            if ib.default_block {
                routing_rules.push(json!({
                    "type": "field",
                    "inboundTag": [&in_tag],
                    "outboundTag": "block",
                }));
            } else if direct_tag != "direct" {
                routing_rules.push(json!({
                    "type": "field",
                    "inboundTag": [&in_tag],
                    "outboundTag": direct_tag,
                }));
            }

            // WireGuard is its own UDP transport in Xray; a
            // streamSettings network of "udp" is rejected at startup
            // ("unknown transport protocol: udp") and kills the kernel.
            if ib.protocol == "wireguard" {
                json!({
                    "tag": in_tag,
                    "listen": eff_listen,
                    "port": eff_port,
                    "protocol": ib.protocol,
                    "settings": settings,
                })
            } else {
                json!({
                    "tag": in_tag,
                    "listen": eff_listen,
                    "port": eff_port,
                    "protocol": ib.protocol,
                    "settings": settings,
                    "streamSettings": stream,
                })
            }
        })
        .collect();

    let mut outbounds = vec![
        json!({ "tag": "direct", "protocol": "freedom" }),
        json!({ "tag": "block", "protocol": "blackhole" }),
    ];
    for strat in strategy_outbounds {
        if let Some(ds) = xray_domain_strategy(&strat) {
            outbounds.push(json!({
                "tag": format!("direct-{strat}"),
                "protocol": "freedom",
                "streamSettings": {
                    "sockopt": {
                        "domainStrategy": ds,
                    }
                }
            }));
        }
    }

    let mut cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": xray_inbounds,
        "outbounds": outbounds,
    });
    if !routing_rules.is_empty() {
        cfg["routing"] = json!({
            "domainStrategy": "AsIs",
            "rules": routing_rules,
        });
    }

    (
        vec![KernelFile {
            name: "config.json".into(),
            content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
        }],
        vec!["run".into(), "-c".into(), "config.json".into()],
        vec![],
    )
}

fn render_singbox(inbounds: &[&InboundRow], clients: &HashMap<i64, Vec<ClientCred>>) -> (Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>) {
    let mut route_rules: Vec<Value> = Vec::new();

    let sb_inbounds: Vec<Value> = inbounds
        .iter()
        .flat_map(|ib| {
            let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
            let eff_listen = if ib.mux_port > 0 {
                "127.0.0.1"
            } else if ib.listen.is_empty() {
                "::"
            } else {
                ib.listen.as_str()
            };
            let in_tag = format!("in-{}", ib.id);
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!(ib.protocol));
            obj.insert("tag".into(), json!(&in_tag));
            obj.insert("listen".into(), json!(eff_listen));
            obj.insert("listen_port".into(), json!(eff_port));

            let creds = clients_for(clients, ib);
            match ib.protocol.as_str() {
                "hysteria2" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "name": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                    if let Some(obfs_pwd) = ib.settings.get("obfsPassword").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        obj.insert(
                            "obfs".into(),
                            json!({ "type": "salamander", "password": obfs_pwd }),
                        );
                    }
                }
                "tuic" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({
                            "name": c.label(),
                            "uuid": c.uuid,
                            "password": c.password,
                        })).collect::<Vec<_>>()),
                    );
                    obj.insert("congestion_control".into(), json!("bbr"));
                }
                "anytls" | "trojan" | "naive" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "name": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                }
                "vless" => {
                    let net_type = ib.transport.get("type").and_then(|v| v.as_str()).unwrap_or("tcp");
                    let sec_type = ib.security.get("type").and_then(|v| v.as_str()).unwrap_or("none");
                    let flow = ib.settings.get("flow").and_then(|v| v.as_str()).unwrap_or("");
                    let users: Vec<Value> = creds
                        .iter()
                        .map(|c| {
                            let mut user_obj = json!({ "name": c.label(), "uuid": c.uuid });
                            if !flow.is_empty()
                                && (net_type.is_empty() || net_type == "tcp")
                                && (sec_type == "tls" || sec_type == "reality")
                            {
                                user_obj["flow"] = json!(flow);
                            }
                            user_obj
                        })
                        .collect();
                    obj.insert("users".into(), json!(users));
                }
                "vmess" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "name": c.label(), "uuid": c.uuid })).collect::<Vec<_>>()),
                    );
                }
                "shadowsocks" => {
                    let method = ib.settings.get("method").and_then(|v| v.as_str()).unwrap_or("2022-blake3-aes-128-gcm");
                    obj.insert("method".into(), json!(method));
                    obj.insert(
                        "password".into(),
                        json!(ib.settings.get("password").and_then(|v| v.as_str()).unwrap_or("")),
                    );
                    if let Some(key_len) = ss2022_key_len(method) {
                        obj.insert(
                            "users".into(),
                            json!(creds.iter().map(|c| json!({
                                "name": c.label(),
                                "password": derive_ss2022_user_psk(ib.id, &c.password, key_len),
                            })).collect::<Vec<_>>()),
                        );
                    }
                }
                "wireguard" => {
                    obj.insert(
                        "private_key".into(),
                        json!(ib.settings.get("privateKey").and_then(|v| v.as_str()).unwrap_or("")),
                    );
                    obj.insert(
                        "peers".into(),
                        json!([{
                            "public_key": ib.settings.get("peerPublicKey").and_then(|v| v.as_str()).unwrap_or(""),
                            "allowed_ips": ["0.0.0.0/0", "::/0"],
                        }]),
                    );
                }
                "socks" | "http" => {
                    obj.insert(
                        "users".into(),
                        json!(creds.iter().map(|c| json!({ "username": c.label(), "password": c.password })).collect::<Vec<_>>()),
                    );
                }
                _ => {}
            }

            let net_type = ib.transport.get("type").and_then(|v| v.as_str()).unwrap_or("tcp");
            let path = ib.transport.get("path").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("/");
            let host = ib.transport.get("host").and_then(|v| v.as_str()).unwrap_or("");
            match net_type {
                "ws" => {
                    let mut tr = json!({ "type": "ws", "path": path });
                    if !host.is_empty() {
                        tr["headers"] = json!({ "Host": host });
                    }
                    obj.insert("transport".into(), tr);
                }
                "grpc" => {
                    let sn = ib.transport.get("serviceName").and_then(|v| v.as_str()).unwrap_or("");
                    obj.insert("transport".into(), json!({ "type": "grpc", "service_name": sn }));
                }
                "httpupgrade" => {
                    let mut tr = json!({ "type": "httpupgrade", "path": path });
                    if !host.is_empty() {
                        tr["host"] = json!(host);
                    }
                    obj.insert("transport".into(), tr);
                }
                "http" => {
                    let mut tr = json!({ "type": "http", "path": path });
                    if !host.is_empty() {
                        tr["host"] = json!([host]);
                    }
                    obj.insert("transport".into(), tr);
                }
                _ => {}
            }

            let sec_type = ib.security.get("type").and_then(|v| v.as_str()).unwrap_or("none");
            if sec_type == "tls" || sec_type == "reality" {
                let sni = resolve_sni(&ib.security);
                let mut tls = json!({
                    "enabled": true,
                    "server_name": sni,
                });
                if sec_type == "reality" {
                    let raw_dest = sec_str(&ib.security, &["realityDest", "dest"]);
                    let fallback_dest = if !raw_dest.is_empty() { raw_dest } else if !sni.is_empty() { sni } else { "www.microsoft.com" };
                    let (server, server_port) = split_host_port(fallback_dest, 443);
                    let private_key = sec_str(&ib.security, &["realityPrivateKey", "privateKey"]);
                    let short_id = sec_str_array(&ib.security, &["realityShortIds", "shortIds"])
                        .unwrap_or_else(|| vec![String::new()]);
                    tls["reality"] = json!({
                        "enabled": true,
                        "handshake": {
                            "server": server,
                            "server_port": server_port
                        },
                        "private_key": private_key,
                        "short_id": short_id,
                    });
                } else if sec_str(&ib.security, &["certMode"]).eq_ignore_ascii_case("acme") {
                    // ACME runs inside sing-box on the agent host: it
                    // answers HTTP-01 on port 80 (or DNS-01 with the
                    // configured provider) and stores certs under
                    // ./acme in the kernel dir (agent makes it writable
                    // by the kernel uid).
                    let mut acme = json!({
                        "domain": [sni],
                        "data_directory": "acme",
                    });
                    let email = sec_str(&ib.security, &["acmeEmail"]);
                    if !email.is_empty() {
                        acme["email"] = json!(email);
                    }
                    let dns = sec_str(&ib.security, &["acmeDns"]).to_ascii_lowercase();
                    let dns_key = sec_str(&ib.security, &["acmeDnsKey"]);
                    let dns_secret = sec_str(&ib.security, &["acmeDnsSecret"]);
                    match dns.as_str() {
                        "cloudflare" if !dns_key.is_empty() => {
                            acme["dns01_challenge"] = json!({
                                "provider": "cloudflare",
                                "api_token": dns_key,
                            });
                        }
                        "alidns" if !dns_key.is_empty() => {
                            acme["dns01_challenge"] = json!({
                                "provider": "alidns",
                                "access_key_id": dns_key,
                                "access_key_secret": dns_secret,
                            });
                        }
                        _ => {}
                    }
                    tls["acme"] = acme;
                } else {
                    let cert = sec_str(&ib.security, &["certFile", "certPath"]);
                    let key = sec_str(&ib.security, &["keyFile", "keyPath"]);
                    if !cert.is_empty() {
                        tls["certificate_path"] = json!(cert);
                        tls["key_path"] = json!(key);
                    }
                    if let Some(alpn) = sec_str_array(&ib.security, &["alpn"]) {
                        tls["alpn"] = json!(alpn);
                    } else if matches!(ib.protocol.as_str(), "tuic" | "hysteria2") {
                        // QUIC clients require ALPN h3; without it the
                        // handshake fails ("server did not select ALPN").
                        tls["alpn"] = json!(["h3"]);
                    }
                }
                obj.insert("tls".into(), tls);
            }

            if matches!(
                ib.outbound_ip_strategy.as_str(),
                "ipv4_only" | "ipv6_only" | "prefer_ipv4" | "prefer_ipv6"
            ) {
                route_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "resolve",
                    "strategy": ib.outbound_ip_strategy,
                }));
            }

            if let Some(rules) = ib.split_rules.as_array() {
                for r in rules {
                    let mut exact_domains = Vec::new();
                    let mut suffix_domains = Vec::new();
                    for raw_d in str_list(r.get("domains")) {
                        if let Some(x) = raw_d.strip_prefix("full:") {
                            if !x.is_empty() {
                                exact_domains.push(x.to_string());
                            }
                        } else if let Some(x) = raw_d.strip_prefix("domain:") {
                            if !x.is_empty() {
                                suffix_domains.push(x.to_string());
                            }
                        } else if !raw_d.contains(':') {
                            suffix_domains.push(raw_d);
                        }
                    }
                    let ip_cidrs: Vec<String> = str_list(r.get("ips"))
                        .into_iter()
                        .filter_map(|ip| normalize_cidr(&ip))
                        .collect();
                    if exact_domains.is_empty() && suffix_domains.is_empty() && ip_cidrs.is_empty() {
                        continue;
                    }
                    let action = r.get("action").and_then(|v| v.as_str()).unwrap_or("direct");
                    let mut rule = if action == "block" {
                        json!({
                            "inbound": [&in_tag],
                            "action": "reject",
                        })
                    } else {
                        json!({
                            "inbound": [&in_tag],
                            "action": "route",
                            "outbound": "direct",
                        })
                    };
                    if !exact_domains.is_empty() {
                        rule["domain"] = json!(exact_domains);
                    }
                    if !suffix_domains.is_empty() {
                        rule["domain_suffix"] = json!(suffix_domains);
                    }
                    if !ip_cidrs.is_empty() {
                        rule["ip_cidr"] = json!(ip_cidrs);
                    }
                    route_rules.push(rule);
                }
            }

            if ib.default_block {
                route_rules.push(json!({
                    "inbound": [&in_tag],
                    "action": "reject",
                }));
            }

            // ShadowTLS: public shadowtls inbound detours to the
            // shadowsocks inbound, which must not listen itself.
            if sec_type == "shadowtls" {
                obj.remove("listen");
                obj.remove("listen_port");
                let sni = resolve_sni(&ib.security);
                let handshake_host = if sni.is_empty() { "www.microsoft.com" } else { sni };
                let st_pwd = ib
                    .security
                    .get("shadowTlsPassword")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let shadow = json!({
                    "type": "shadowtls",
                    "tag": format!("in-{}-st", ib.id),
                    "listen": eff_listen,
                    "listen_port": eff_port,
                    "version": 3,
                    "users": creds.iter().map(|c| json!({
                        "name": c.label(),
                        "password": st_pwd,
                    })).collect::<Vec<_>>(),
                    "handshake": { "server": handshake_host, "server_port": 443 },
                    "detour": in_tag,
                });
                return vec![shadow, Value::Object(obj)];
            }
            vec![Value::Object(obj)]
        })
        .collect();

    let mut cfg = json!({
        "log": { "level": "warn" },
        "inbounds": sb_inbounds,
        "outbounds": [
            { "type": "direct", "tag": "direct" }
        ]
    });
    if !route_rules.is_empty() {
        cfg["route"] = json!({
            "rules": route_rules,
            "final": "direct",
        });
    }

    (
        vec![KernelFile {
            name: "config.json".into(),
            content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
        }],
        vec!["run".into(), "-c".into(), "config.json".into()],
        vec![],
    )
}

fn render_snell(inbounds: &[&InboundRow]) -> (Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>) {
    let mut files = Vec::new();
    let mut processes = Vec::new();
    for ib in inbounds {
        let fname = format!("snell-{}.conf", ib.id);
        let psk: String = ib
            .settings
            .get("password")
            .or_else(|| ib.settings.get("psk"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .filter(|&c| c != '\r' && c != '\n' && c != '\0')
            .collect();
        let raw_listen: String = if ib.mux_port > 0 {
            // Behind the SNI mux: only loopback, on the mux target port.
            "127.0.0.1".to_string()
        } else {
            ib.listen
                .chars()
                .filter(|&c| !c.is_whitespace() && c != '\0')
                .collect()
        };
        let listen = if raw_listen.is_empty() {
            "0.0.0.0".to_string()
        } else if raw_listen.contains(':') && !raw_listen.starts_with('[') {
            format!("[{raw_listen}]")
        } else {
            raw_listen
        };
        let eff_port = if ib.mux_port > 0 { ib.mux_port } else { ib.port };
        let content = format!(
            "[snell-server]\nlisten = {listen}:{eff_port}\npsk = {psk}\nipv6 = true\n"
        );
        files.push(KernelFile {
            name: fname.clone(),
            content,
        });
        processes.push(ProcessSpec {
            name: format!("snell-{}", ib.id),
            bin: String::new(),
            args: vec!["-c".into(), fname],
            env: HashMap::new(),
        });
    }
    (files, vec![], processes)
}

fn render_mieru(inbounds: &[&InboundRow], clients: &HashMap<i64, Vec<ClientCred>>) -> (Vec<KernelFile>, Vec<String>, Vec<ProcessSpec>) {
    let bindings: Vec<Value> = inbounds
        .iter()
        .map(|ib| {
            let proto = ib
                .transport
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .to_ascii_uppercase();
            json!({
                "port": ib.port,
                "protocol": proto,
            })
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut users: Vec<Value> = Vec::new();
    for ib in inbounds {
        for c in clients_for(clients, ib) {
            if seen.insert(c.subscription_id) {
                users.push(json!({ "name": c.label(), "password": c.password }));
            }
        }
    }
    let cfg = json!({
        "portBindings": bindings,
        "users": users,
        "loggingLevel": "WARN",
    });
    let mut env = HashMap::new();
    env.insert("MITA_CONFIG_JSON_FILE".into(), "config.json".into());
    env.insert("MITA_LOG_NO_TIMESTAMP".into(), "1".into());
    (
        vec![KernelFile {
            name: "config.json".into(),
            content: serde_json::to_string_pretty(&cfg).unwrap_or_default(),
        }],
        vec!["run".into()],
        vec![ProcessSpec {
            name: "mieru".into(),
            bin: String::new(),
            args: vec!["run".into()],
            env,
        }],
    )
}

pub async fn sync_node_kernel(state: &AppState, kernel_id: i64) -> Result<()> {
    let (node_id, req) = {
        let conn = state.db.get()?;
        let heal_rows: Vec<(i64, String, String, String)> = conn
            .prepare("SELECT id, protocol, settings, security FROM node_inbound WHERE kernel_id = ?1 AND source_id = 0")
            .ok()
            .and_then(|mut s| {
                s.query_map(params![kernel_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let heal_now = Utc::now().timestamp_millis();
        for (ib_id, proto, settings_s, security_s) in heal_rows {
            let mut settings_val: Value =
                serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
            let mut security_val: Value =
                serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
            if ensure_inbound_credentials(&proto, &mut settings_val, &mut security_val, None) {
                let _ = conn.execute(
                    "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
                    params![
                        settings_val.to_string(),
                        security_val.to_string(),
                        heal_now,
                        ib_id
                    ],
                );
            }
        }
        build_kernel_apply_request(&conn, kernel_id)?
    };
    let hash = req.hash.clone();
    let payload = serde_json::to_value(&req)?;
    let resp = state
        .ws
        .send_command(node_id, "KernelApply", payload, Duration::from_secs(120))
        .await;

    let now = Utc::now().timestamp_millis();
    let conn = state.db.get()?;
    match resp {
        Ok(r) if r.success => {
            let inst_ver = r
                .data
                .as_ref()
                .and_then(|d| d.get("version"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let running = r
                .data
                .as_ref()
                .and_then(|d| d.get("running"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let err_str = r
                .data
                .as_ref()
                .and_then(|d| d.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let status = if !req.enabled {
                "stopped"
            } else if running {
                "running"
            } else {
                "error"
            };
            let saved_err = if status == "error" { err_str } else { String::new() };
            let _ = conn.execute(
                "UPDATE node_kernel SET status = ?1, installed_version = CASE WHEN ?2 != '' THEN ?2 ELSE installed_version END, config_hash = ?3, applied_hash = ?3, last_error = ?4, updated_time = ?5 WHERE id = ?6",
                params![status, inst_ver, hash, saved_err, now, kernel_id],
            );
            Ok(())
        }
        Ok(r) => {
            let _ = conn.execute(
                "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![r.message, now, kernel_id],
            );
            Err(anyhow!("{}", r.message))
        }
        Err(e) => {
            let _ = conn.execute(
                "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                params![e.to_string(), now, kernel_id],
            );
            Err(e)
        }
    }
}


/// Sync every kernel on every node. Used after subscription mutations so
/// credential changes reach agents immediately instead of on next login.
pub async fn sync_all_kernels(state: &AppState) {
    let kernel_ids: Vec<i64> = state
        .db
        .get()
        .ok()
        .and_then(|c| {
            c.prepare("SELECT id FROM node_kernel ORDER BY id ASC")
                .ok()
                .and_then(|mut stmt| {
                    stmt.query_map([], |r| r.get(0))
                        .ok()
                        .map(|it| it.flatten().collect())
                })
        })
        .unwrap_or_default();
    for kid in kernel_ids {
        if let Err(err) = sync_node_kernel(state, kid).await {
            tracing::warn!(kernel_id = kid, %err, "sync kernel after subscription change failed");
        }
    }
}

/// Rotate the shared password of single-credential inbounds (Snell, legacy
/// Shadowsocks) that a subscription could reach. Those protocols cannot
/// carry per-subscription credentials, so rotation is what makes
/// deactivation actually revoke previously distributed access; remaining
/// subscribers pick up the new password on their next pull.
fn rotate_single_credential_inbounds(conn: &Connection, subscription_id: i64) {
    let row: Option<(String, i32, String, String, String)> = conn
        .query_row(
            "SELECT group_ids, source_all, inbound_ids, source_ids, options FROM subscription WHERE id = ?1",
            params![subscription_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((group_ids, source_all, inbound_ids, source_ids, options)) = row else {
        return;
    };
    let now = Utc::now().timestamp_millis();
    for node in collect_subscription_nodes(
        conn, &group_ids, source_all != 0, &inbound_ids, &source_ids, &options,
    ) {
        let single_cred = match node.protocol.as_str() {
            "snell" => true,
            "shadowsocks" => {
                let method = node.settings.get("method").and_then(|v| v.as_str()).unwrap_or("");
                ss2022_key_len(method).is_none()
            }
            _ => false,
        };
        if !single_cred {
            continue;
        }
        // Only local inbounds are rendered by us; remote-source nodes keep
        // whatever credential the upstream issued.
        let local: Option<(String, String)> = conn
            .query_row(
                "SELECT protocol, settings FROM node_inbound WHERE id = ?1 AND source_id = 0",
                params![node.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        if let Some((_proto, settings_s)) = local {
            let mut settings: Value =
                serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
            if settings.is_object() {
                settings["password"] = json!(Uuid::new_v4().simple().to_string());
                let _ = conn.execute(
                    "UPDATE node_inbound SET settings = ?1, updated_time = ?2 WHERE id = ?3",
                    params![settings.to_string(), now, node.id],
                );
            }
        }
    }
}

/// Reconcile desired subscription activity with what kernels have applied.
///
/// `applied_active`: 0 = inactive applied, 1 = active applied,
/// 2 = revocation rotated but sync not yet confirmed. Runs periodically
/// (expiry/quota/IP-suspension transitions) and after subscription
/// mutations. On active->inactive it rotates single-credential inbound
/// passwords, then syncs all kernels; multi-user credentials disappear
/// from the rendered client lists by construction.
pub async fn reconcile_subscription_access(state: &AppState) {
    let now = Utc::now().timestamp_millis();
    let transitions: Vec<(i64, bool, i32)> = {
        let Ok(conn) = state.db.get() else { return };
        let rows: Vec<(i64, i32, i64, i64, i64, i64, i64, i32)> = conn
            .prepare(
                "SELECT id, enabled, expire_time, upload_bytes, download_bytes,
                        traffic_limit, ip_suspended_until, applied_active
                 FROM subscription ORDER BY id ASC",
            )
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
                })
                .ok()
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        let mut out = Vec::new();
        for (id, enabled, expire, up, down, limit, ip_susp, applied) in rows {
            let desired = subscription_is_active(enabled, expire, up, down, limit, ip_susp, now);
            let needs = (desired && applied != 1) || (!desired && applied != 0);
            if needs {
                if !desired && applied == 1 {
                    rotate_single_credential_inbounds(&conn, id);
                    let _ = conn.execute(
                        "UPDATE subscription SET applied_active = 2 WHERE id = ?1",
                        params![id],
                    );
                }
                out.push((id, desired, applied));
            }
        }
        out
    };
    if transitions.is_empty() {
        return;
    }
    sync_all_kernels(state).await;
    // Mark applied only for kernels we could reach; offline nodes rebuild
    // from the DB on reconnect, so recording the desired state is safe
    // even if a node is currently down.
    if let Ok(conn) = state.db.get() {
        for (id, desired, _applied) in transitions {
            let _ = conn.execute(
                "UPDATE subscription SET applied_active = ?1 WHERE id = ?2",
                params![if desired { 1 } else { 0 }, id],
            );
        }
    }
}

pub async fn sync_node_port_mux(state: &AppState, node_id: i64) -> Result<()> {
    let mux_cfg: Option<MuxConfig> = {
        let conn = state.db.get()?;
        let row: Option<(i32, String, i64, String, String, i32)> = conn
            .query_row(
                "SELECT enabled, listen, port, rules, fallback_target, fallback_proxy FROM node_port_mux WHERE node_id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        row.map(|(enabled, listen, port, rules_json, fb_target, fb_proxy)| {
            let routes: Vec<MuxRoute> = serde_json::from_str(&rules_json).unwrap_or_default();
            let hash_raw = format!("{enabled}|{listen}|{port}|{rules_json}|{fb_target}|{fb_proxy}");
            MuxConfig {
                enabled: enabled != 0,
                listen,
                port: port as u16,
                routes,
                fallback_target: fb_target,
                fallback_proxy: fb_proxy != 0,
                hash: sha256_hex(hash_raw.as_bytes()),
            }
        })
    };

    let Some(cfg) = mux_cfg else {
        return Ok(());
    };
    let resp = state
        .ws
        .send_command(
            node_id,
            "KernelMuxApply",
            serde_json::to_value(&cfg)?,
            Duration::from_secs(15),
        )
        .await;
    let now = Utc::now().timestamp_millis();
    let conn = state.db.get()?;
    match resp {
        Ok(r) if r.success => {
            let st = if cfg.enabled { "running" } else { "stopped" };
            let _ = conn.execute(
                "UPDATE node_port_mux SET status = ?1, last_error = '', config_hash = ?2, applied_hash = ?2, updated_time = ?3 WHERE node_id = ?4",
                params![st, cfg.hash, now, node_id],
            );
            Ok(())
        }
        Ok(r) => {
            let _ = conn.execute(
                "UPDATE node_port_mux SET status = 'error', last_error = ?1, updated_time = ?2 WHERE node_id = ?3",
                params![r.message, now, node_id],
            );
            Err(anyhow!("{}", r.message))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{generate_ss2022_password, is_valid_ss2022_password};

    fn sample_inbound(id: i64, protocol: &str) -> InboundRow {
        InboundRow {
            id,
            kernel_id: 1,
            node_id: 1,
            name: format!("test-{id}"),
            protocol: protocol.into(),
            listen: "::".into(),
            port: 10000 + id,
            transport: json!({}),
            security: json!({}),
            settings: json!({}),
            extra: json!({}),
            mux_port: 0,
            accept_proxy_protocol: false,
            relay_whitelist: false,
            whitelist_extra: String::new(),
            enabled: true,
            rate_up_mbps: 0,
            rate_down_mbps: 0,
            outbound_id: 0,
            split_rules: json!([]),
            default_block: false,
            outbound_ip_strategy: "auto".into(),
        }
    }

    #[test]
    fn vless_encryption_decryption_validated() {
        let mut ib = sample_inbound(1, "vless");
        ib.settings = json!({ "decryption": "auto" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.settings = json!({ "decryption": "none" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        ib.settings = json!({ "decryption": "mlkem768x25519plus.native.600s.abc" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());
        ib.settings = json!({});
        assert!(validate_inbound_combo("xray", &ib).is_ok());
    }

    #[test]
    fn ss2022_psk_generation_and_validation() {
        let k128 = generate_ss2022_password("2022-blake3-aes-128-gcm");
        assert!(is_valid_ss2022_password("2022-blake3-aes-128-gcm", &k128));
        assert!(!is_valid_ss2022_password(
            "2022-blake3-aes-128-gcm",
            "3e3eac72eda84648b0df97a53fed10a5"
        ));

        let k256 = generate_ss2022_password("2022-blake3-aes-256-gcm");
        assert!(is_valid_ss2022_password("2022-blake3-aes-256-gcm", &k256));
        assert!(!is_valid_ss2022_password("2022-blake3-aes-256-gcm", &k128));
    }

    #[test]
    fn render_singbox_transports_security_and_route() {
        let mut ib1 = sample_inbound(1, "vless");
        ib1.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision" });
        ib1.transport = json!({ "type": "ws", "path": "/ws", "host": "cdn.example.com" });
        ib1.security = json!({
            "type": "reality",
            "sni": "www.microsoft.com",
            "realityDest": "www.microsoft.com:443",
            "realityPrivateKey": "privkey",
            "realityShortIds": ["abcd"]
        });
        ib1.outbound_ip_strategy = "prefer_ipv4".into();
        ib1.split_rules = json!([
            { "domains": ["full:exact.example.com", "domain:ads.example.com"], "ips": ["1.1.1.1"], "action": "block" },
            { "domains": ["example.org"], "ips": [], "action": "direct" }
        ]);
        ib1.default_block = true;

        let mut ib2 = sample_inbound(2, "vless");
        ib2.settings = json!({ "uuid": "22222222-2222-2222-2222-222222222222" });
        ib2.transport = json!({ "type": "grpc", "serviceName": "grpc-svc" });
        ib2.security = json!({
            "type": "tls",
            "sni": "tls.example.com",
            "certFile": "/etc/ssl/cert.pem",
            "keyFile": "/etc/ssl/key.pem",
            "alpn": ["h2"]
        });

        let (files, _, _) = render_singbox(&[&ib1, &ib2], &HashMap::new());
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["transport"]["type"], "ws");
        assert_eq!(cfg["inbounds"][0]["transport"]["headers"]["Host"], "cdn.example.com");
        assert_eq!(cfg["inbounds"][0]["tls"]["reality"]["handshake"]["server"], "www.microsoft.com");
        assert_eq!(cfg["inbounds"][0]["tls"]["reality"]["private_key"], "privkey");
        assert_eq!(cfg["inbounds"][1]["transport"]["service_name"], "grpc-svc");
        assert_eq!(cfg["inbounds"][1]["tls"]["certificate_path"], "/etc/ssl/cert.pem");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "resolve");
        assert_eq!(rules[0]["strategy"], "prefer_ipv4");
        assert_eq!(rules[1]["action"], "reject");
        assert_eq!(rules[1]["domain"][0], "exact.example.com");
        assert_eq!(rules[1]["domain_suffix"][0], "ads.example.com");
        assert_eq!(rules[1]["ip_cidr"][0], "1.1.1.1/32");
        assert_eq!(rules[2]["action"], "route");
        assert_eq!(rules[2]["outbound"], "direct");
        assert_eq!(rules[3]["action"], "reject");
        assert_eq!(cfg["route"]["final"], "direct");
    }

    #[test]
    fn render_xray_transports_security_and_routing() {
        let mut ib1 = sample_inbound(1, "vless");
        ib1.settings = json!({ "uuid": "11111111-1111-1111-1111-111111111111" });
        ib1.transport = json!({ "type": "xhttp", "path": "/xh", "host": "x.example.com", "mode": "packet-up" });
        ib1.security = json!({
            "type": "reality",
            "sni": "www.apple.com",
            "realityDest": "www.apple.com:443",
            "realityPrivateKey": "privkey",
            "realityShortIds": ["1234"],
            "realityXver": 1
        });
        ib1.outbound_ip_strategy = "ipv4_only".into();
        ib1.split_rules = json!([
            { "domains": ["ads.example.com"], "ips": ["8.8.8.8/32"], "action": "block" }
        ]);

        let mut ib2 = sample_inbound(2, "vmess");
        ib2.settings = json!({ "uuid": "22222222-2222-2222-2222-222222222222" });
        ib2.transport = json!({ "type": "ws", "path": "/vm", "host": "ws.example.com" });
        ib2.security = json!({
            "type": "tls",
            "sni": "ws.example.com",
            "certFile": "/etc/ssl/cert.pem",
            "keyFile": "/etc/ssl/key.pem"
        });

        let (files, _, _) = render_xray(&[&ib1, &ib2], &HashMap::new());
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        assert_eq!(cfg["inbounds"][0]["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
        assert_eq!(cfg["inbounds"][0]["streamSettings"]["realitySettings"]["xver"], 1);
        assert_eq!(cfg["inbounds"][1]["streamSettings"]["wsSettings"]["host"], "ws.example.com");
        assert_eq!(cfg["inbounds"][1]["streamSettings"]["tlsSettings"]["certificates"][0]["certificateFile"], "/etc/ssl/cert.pem");
        assert_eq!(cfg["outbounds"][2]["tag"], "direct-ipv4_only");
        assert_eq!(cfg["outbounds"][2]["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "block");
        assert_eq!(cfg["routing"]["rules"][1]["outboundTag"], "direct-ipv4_only");
    }

    #[test]
    fn xray_clients_are_per_subscription_not_inbound_credential() {
        let mut ib = sample_inbound(7, "vless");
        ib.settings = json!({ "uuid": "inbound-shared-uuid", "flow": "" });
        let mut clients = HashMap::new();
        clients.insert(7, vec![
            ClientCred { subscription_id: 0, uuid: "admin-uuid".into(), password: "admin-pw".into() },
            ClientCred { subscription_id: 42, uuid: "sub-uuid".into(), password: "sub-pw".into() },
        ]);
        let (files, _, _) = render_xray(&[&ib], &clients);
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let rendered = cfg["inbounds"][0]["settings"]["clients"].as_array().unwrap();
        assert_eq!(rendered.len(), 2);
        assert_eq!(rendered[1]["id"], "sub-uuid");
        assert_eq!(rendered[1]["email"], "sub-42");
        assert!(!files[0].content.contains("inbound-shared-uuid"));
    }

    #[test]
    fn ss2022_clients_use_derived_user_psk() {
        let mut ib = sample_inbound(9, "shadowsocks");
        ib.settings = json!({ "method": "2022-blake3-aes-128-gcm", "password": "c2VydmVyLXBza2tleTEyMzQ1Ng==" });
        let mut clients = HashMap::new();
        clients.insert(9, vec![
            ClientCred { subscription_id: 3, uuid: "u".into(), password: "sub-pw".into() },
        ]);
        let (files, _, _) = render_singbox(&[&ib], &clients);
        let cfg: Value = serde_json::from_str(&files[0].content).unwrap();
        let user_psk = cfg["inbounds"][0]["users"][0]["password"].as_str().unwrap();
        assert_eq!(user_psk, derive_ss2022_user_psk(9, "sub-pw", 16));
        assert_ne!(user_psk, "sub-pw");
    }

    #[test]
    fn subscription_active_predicate() {
        assert!(subscription_is_active(1, 0, 0, 0, 0, 0, 1000));
        assert!(!subscription_is_active(0, 0, 0, 0, 0, 0, 1000));
        assert!(!subscription_is_active(1, 999, 0, 0, 0, 0, 1000));
        assert!(!subscription_is_active(1, 0, 60, 40, 100, 0, 1000));
        assert!(!subscription_is_active(1, 0, 0, 0, 0, 2000, 1000));
    }

    #[test]
    fn validate_combo_rejects_downgrades() {
        let mut ib = sample_inbound(1, "trojan");
        ib.security = json!({ "type": "none" });
        assert!(validate_inbound_combo("xray", &ib).is_err());
        ib.security = json!({ "type": "tls" });
        assert!(validate_inbound_combo("xray", &ib).is_ok());

        let mut ss = sample_inbound(2, "shadowsocks");
        ss.settings = json!({ "method": "none", "password": "x" });
        assert!(validate_inbound_combo("singbox", &ss).is_err());
        ss.settings = json!({ "method": "aes-256-gcm", "password": "x" });
        ss.security = json!({ "type": "shadowtls" });
        assert!(validate_inbound_combo("singbox", &ss).is_err());

        let unknown = sample_inbound(3, "dokodemo-door");
        assert!(validate_inbound_combo("xray", &unknown).is_err());

        let mut cert = sample_inbound(4, "vless");
        cert.security = json!({ "type": "tls", "certFile": "/root/.ssh/id_rsa", "keyFile": "/etc/ssl/key.pem" });
        assert!(validate_inbound_combo("xray", &cert).is_err());
        cert.security = json!({ "type": "tls", "certFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem" });
        assert!(validate_inbound_combo("xray", &cert).is_ok());
    }

    #[test]
    fn ensure_reality_and_tuic_credentials() {
        let mut settings = json!({});
        let mut security = json!({ "type": "reality", "sni": "www.microsoft.com" });
        assert!(ensure_inbound_credentials("vless", &mut settings, &mut security, None));
        assert!(!settings["uuid"].as_str().unwrap_or("").is_empty());
        let sk = security["realityPrivateKey"].as_str().unwrap().to_string();
        let pk = security["realityPublicKey"].as_str().unwrap().to_string();
        assert_eq!(sk.len(), 43);
        assert_eq!(pk, derive_reality_public_key(&sk).unwrap());
        assert_eq!(security["realityShortIds"].as_array().unwrap().len(), 1);

        // Partial update preserving existing keys when omitted
        let existing_sec = security.clone();
        let mut incoming_sec = json!({ "type": "reality", "sni": "www.apple.com" });
        assert!(ensure_inbound_credentials(
            "vless",
            &mut settings,
            &mut incoming_sec,
            Some(&existing_sec)
        ));
        assert_eq!(incoming_sec["realityPrivateKey"], sk);
        assert_eq!(incoming_sec["realityPublicKey"], pk);
        assert_eq!(incoming_sec["realityShortIds"], existing_sec["realityShortIds"]);

        // TUIC gets both uuid and password
        let mut tuic_settings = json!({});
        let mut tuic_sec = json!({ "type": "tls" });
        assert!(ensure_inbound_credentials("tuic", &mut tuic_settings, &mut tuic_sec, None));
        assert!(!tuic_settings["uuid"].as_str().unwrap_or("").is_empty());
        assert!(!tuic_settings["password"].as_str().unwrap_or("").is_empty());
    }
}
