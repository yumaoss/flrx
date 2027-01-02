use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use flyx_common::crypto::{
    ws_aad, ws_auth_key_id, ws_auth_mac, AesCrypto, WS_DIR_AGENT_TO_PANEL,
    WS_DIR_PANEL_TO_AGENT,
};
use flyx_common::protocol::{CommandResponse, EncryptedMessage, WsCommand};
use flyx_panel::build_app_with_pool;
use flyx_panel::config::PanelConfig;
use flyx_panel::db::init_memory_pool;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::sync::watch;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message},
};

async fn spawn_test_server_with_pool(
) -> (String, reqwest::Client, watch::Sender<bool>, flyx_panel::db::DbPool) {
    spawn_test_server_with_theme_dirs(
        PathBuf::from("/nonexistent-theme"),
        PathBuf::from("/nonexistent-themes"),
    )
    .await
}

async fn spawn_test_server_with_theme_dirs(
    builtin_status_theme_dir: PathBuf,
    status_themes_dir: PathBuf,
) -> (String, reqwest::Client, watch::Sender<bool>, flyx_panel::db::DbPool) {
    let (pool, jwt_secret) = init_memory_pool("test-jwt-secret").unwrap();
    let cfg = PanelConfig {
        addr: "127.0.0.1:0".into(),
        db_path: PathBuf::from(":memory:"),
        jwt_secret: jwt_secret.clone(),
        frontend_dir: PathBuf::from("/nonexistent-frontend"),
        builtin_status_theme_dir,
        status_themes_dir,
        version: "4.0.0-test".into(),
        agent_bin_dir: PathBuf::from("/nonexistent-bin"),
        trusted_proxies: vec![
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ],
        cors_allowed_origins: Vec::new(),
    };
    let (tx, rx) = watch::channel(false);
    let (router, _state) = build_app_with_pool(cfg, pool.clone(), jwt_secret, rx);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let client = reqwest::Client::new();
    (format!("127.0.0.1:{}", addr.port()), client, tx, pool)
}

async fn spawn_test_server() -> (String, reqwest::Client, watch::Sender<bool>) {
    let (host, client, tx, _pool) = spawn_test_server_with_pool().await;
    (host, client, tx)
}

fn session_token_from_headers(headers: &reqwest::header::HeaderMap) -> String {
    let set_cookie = headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("flyx_session="))
        .expect("login must set flyx_session cookie");
    assert!(
        set_cookie.contains("HttpOnly"),
        "session cookie must be HttpOnly: {set_cookie}"
    );
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("flyx_session=")
        .unwrap()
        .to_string()
}

/// Log in through the public endpoint: the JWT must only be delivered
/// in the HttpOnly Set-Cookie header, never in the JSON response body.
async fn login_session(
    client: &reqwest::Client,
    host: &str,
    username: &str,
    password: &str,
) -> (Value, String) {
    let resp = client
        .post(format!("http://{host}/api/v1/user/login"))
        .json(&json!({"username": username, "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let token = session_token_from_headers(resp.headers());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["code"], 0, "login failed for {username}: {body}");
    assert!(
        body["data"].get("token").is_none(),
        "login response must not expose session token: {body}"
    );
    (body, token)
}

async fn login_token(client: &reqwest::Client, host: &str, username: &str, password: &str) -> String {
    login_session(client, host, username, password).await.1
}

async fn fetch_agent_challenge(host: &str) -> String {
    let client = reqwest::Client::new();
    let res: Value = client
        .get(format!("http://{host}/api/v1/open_api/agent/challenge"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["code"], 0, "challenge fetch failed: {res}");
    res["data"]["challenge"]
        .as_str()
        .unwrap()
        .to_string()
}

struct MockAgent {
    crypto: AesCrypto,
    tx_out: tokio::sync::mpsc::Sender<String>,
    commands: std::sync::Arc<std::sync::Mutex<Vec<WsCommand>>>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl MockAgent {
    async fn send_encrypted(&self, val: &Value) {
        let ts = Utc::now().timestamp_millis();
        let enc = self
            .crypto
            .encrypt_with_aad(
                &serde_json::to_vec(val).unwrap(),
                &ws_aad(WS_DIR_AGENT_TO_PANEL, ts),
            )
            .unwrap();
        let msg = serde_json::to_string(&EncryptedMessage {
            encrypted: true,
            data: enc,
            timestamp: ts,
        })
        .unwrap();
        self.tx_out.send(msg).await.unwrap();
    }

    fn last_nft_rules(&self) -> Vec<Value> {
        let cmds = self.commands.lock().unwrap();
        cmds.iter()
            .rev()
            .find(|c| c.r#type == "NftForwardApply")
            .and_then(|c| c.data.get("rules").and_then(|r| r.as_array()))
            .cloned()
            .unwrap_or_default()
    }

    fn last_nft_generation(&self) -> String {
        let cmds = self.commands.lock().unwrap();
        cmds.iter()
            .rev()
            .find(|c| c.r#type == "NftForwardApply")
            .and_then(|c| c.data.get("generation").and_then(|g| g.as_str()))
            .unwrap_or_default()
            .to_string()
    }

    fn has_command(&self, cmd_type: &str, pred: impl Fn(&WsCommand) -> bool) -> bool {
        self.commands
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.r#type == cmd_type && pred(c))
    }

    /// Simulate the agent dropping its connection (node offline).
    fn disconnect(self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

/// Mock-agent reply payload honouring the agent contract: a
/// KernelApply ack must carry KernelState (incl. `running`),
/// KernelMuxApply a MuxState, KernelControl a KernelState —
/// the panel treats an enabled kernel/mux whose ack omits
/// `running` as not running, so a bare `{"available": true}`
/// fixture would (correctly) read as a failed sync. Other
/// commands keep the generic probe-shaped payload.
fn mock_command_data(cmd: &WsCommand) -> Value {
    let enabled = cmd.data.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    match cmd.r#type.as_str() {
        "KernelApply" => json!({
            "type": cmd.data.get("type").cloned().unwrap_or_else(|| json!("xray")),
            "running": enabled,
            "enabled": enabled,
            "pid": if enabled { 4242 } else { 0 },
            "version": cmd.data.get("version").cloned().unwrap_or_else(|| json!("")),
            "configHash": cmd.data.get("hash").cloned().unwrap_or_else(|| json!("")),
            "error": "",
            "restarts": 0,
            "startedAt": 0,
            "logs": [],
        }),
        "KernelMuxApply" => json!({
            "enabled": enabled,
            "running": enabled,
            "listen": cmd.data.get("listen").cloned().unwrap_or_else(|| json!("")),
            "port": cmd.data.get("port").cloned().unwrap_or_else(|| json!(0)),
            "configHash": cmd.data.get("hash").cloned().unwrap_or_else(|| json!("")),
            "error": "",
            "routeCount": cmd.data.get("routes").and_then(|r| r.as_array()).map_or(0, |r| r.len()),
        }),
        "KernelControl" => {
            let running = cmd.data.get("action").and_then(|v| v.as_str()) != Some("stop");
            json!({
                "type": cmd.data.get("type").cloned().unwrap_or_else(|| json!("xray")),
                "running": running,
                "enabled": running,
                "pid": if running { 4242 } else { 0 },
                "version": "",
                "configHash": "",
                "error": "",
                "restarts": 0,
                "startedAt": 0,
                "logs": [],
            })
        }
        _ => json!({
            "available": true,
            "success": true,
            "averageTime": 12.5,
            "packetLoss": 0.0
        }),
    }
}

async fn build_v2_agent_request(
    host: &str,
    secret: &str,
) -> tokio_tungstenite::tungstenite::http::Request<()> {
    let challenge = fetch_agent_challenge(host).await;
    let auth_ts = Utc::now().timestamp_millis();
    let key_id = ws_auth_key_id(secret);
    let auth_mac = ws_auth_mac(secret, auth_ts, &challenge);
    let mut req = format!("ws://{host}/system-info?type=1")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("x-ws-kdf", HeaderValue::from_static("v2"));
    req.headers_mut()
        .insert("x-node-key-id", HeaderValue::from_str(&key_id).unwrap());
    req.headers_mut()
        .insert("x-node-auth-ts", HeaderValue::from_str(&auth_ts.to_string()).unwrap());
    req.headers_mut()
        .insert("x-node-auth", HeaderValue::from_str(&auth_mac).unwrap());
    req.headers_mut()
        .insert("x-node-challenge", HeaderValue::from_str(&challenge).unwrap());
    req
}

type MockCommandHook = std::sync::Arc<dyn Fn(&WsCommand) + Send + Sync>;

async fn connect_mock_agent(host: &str, secret: &str) -> MockAgent {
    connect_mock_agent_with_hook(host, secret, None).await
}

async fn connect_mock_agent_with_hook(
    host: &str,
    secret: &str,
    hook: Option<MockCommandHook>,
) -> MockAgent {
    let ws_req = build_v2_agent_request(host, secret).await;
    let (ws_stream, _) = connect_async(ws_req).await.unwrap();
    let (mut ws_write, mut ws_read) = ws_stream.split();
    let crypto = AesCrypto::new_ws_v2(secret).unwrap();
    let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<String>(32);
    let commands = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let writer_task = tokio::spawn(async move {
        while let Some(m) = rx_out.recv().await {
            if ws_write.send(Message::Text(m)).await.is_err() {
                break;
            }
        }
    });

    let crypto_clone = crypto.clone();
    let tx_reply = tx_out.clone();
    let commands_clone = commands.clone();
    let reader_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_read.next().await {
            // Panel WS pings every 30s must not end the mock reader.
            let Message::Text(txt) = msg else {
                continue;
            };
            let Ok(env) = serde_json::from_str::<EncryptedMessage>(&txt) else {
                continue;
            };
            let Ok((plain_bytes, _)) = crypto_clone
                .decrypt_with_aad(&env.data, &ws_aad(WS_DIR_PANEL_TO_AGENT, env.timestamp))
            else {
                continue;
            };
            let Ok(plain) = String::from_utf8(plain_bytes) else {
                continue;
            };
            let Ok(cmd) = serde_json::from_str::<WsCommand>(&plain) else {
                continue;
            };
            commands_clone.lock().unwrap().push(cmd.clone());
            if let Some(hook) = hook.as_ref() {
                hook(&cmd);
            }
            let resp = CommandResponse {
                r#type: format!("{}Response", cmd.r#type),
                success: true,
                message: "ok".into(),
                data: Some(mock_command_data(&cmd)),
                request_id: cmd.request_id,
            };
            let reply_ts = Utc::now().timestamp_millis();
            let enc = crypto_clone
                .encrypt_with_aad(
                    &serde_json::to_vec(&resp).unwrap(),
                    &ws_aad(WS_DIR_AGENT_TO_PANEL, reply_ts),
                )
                .unwrap();
            let reply = serde_json::to_string(&EncryptedMessage {
                encrypted: true,
                data: enc,
                timestamp: reply_ts,
            })
            .unwrap();
            let _ = tx_reply.send(reply).await;
        }
    });

    let agent = MockAgent {
        crypto,
        tx_out,
        commands,
        reader_task,
        writer_task,
    };
    agent
        .send_encrypted(&json!({
            "uptime": 100,
            "bytes_received": 1024,
            "bytes_transmitted": 2048,
            "net_in_speed": 100,
            "net_out_speed": 200,
            "cpu_usage": 5.0,
            "memory_usage": 20.0,
            "disk_usage": 10.0,
        }))
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    agent
}

async fn api_post(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> Value {
    let mut req = client.post(format!("http://{base}{path}")).json(&body);
    if let Some(t) = token {
        req = req.header("Authorization", t);
    }
    tokio::time::timeout(std::time::Duration::from_secs(300), req.send())
        .await
        .unwrap_or_else(|_| panic!("api_post {path} timed out after 300s"))
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()
}

#[tokio::test]
async fn full_panel_and_agent_nft_flow() {
    let (host, client, shutdown_tx) = spawn_test_server().await;

    // 1. Unauthenticated request returns code 401; captcha/check returns 0 when disabled
    let captcha = api_post(&client, &host, "/api/v1/captcha/check", None, json!({})).await;
    assert_eq!(captcha["code"], 0);
    assert_eq!(captcha["data"], 0);

    let unauth = api_post(&client, &host, "/api/v1/node/list", None, json!({})).await;
    assert_eq!(unauth["code"], 401);

    // 2. Login as default admin_user / admin_user
    let (login, token) = login_session(&client, &host, "admin_user", "admin_user").await;
    assert_eq!(login["code"], 0);
    assert_eq!(login["data"]["requirePasswordChange"], false);

    // 3. Create a node (only agent mode allowed)
    let bad_node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&token),
        json!({"name": "bad", "serverIp": "1.2.3.4", "forwardMode": "nftables"}),
    )
    .await;
    assert_ne!(bad_node["code"], 0);

    let ok_node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&token),
        json!({"name": "hk-edge", "serverIp": "203.0.113.10", "port": "10000-10010"}),
    )
    .await;
    assert_eq!(ok_node["code"], 0);
    let node_id = ok_node["data"]["id"].as_i64().unwrap();

    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&token), json!({})).await;
    let secret = nodes["data"][0]["secret"].as_str().unwrap().to_string();
    // forwardMode/isRemote/sshConfig were dead constants (only
    // agent mode exists); node/list must not emit them.
    assert!(nodes["data"][0].get("forwardMode").is_none());
    assert!(nodes["data"][0].get("isRemote").is_none());
    assert!(nodes["data"][0].get("sshConfig").is_none());
    assert!(nodes["data"][0]["latencyTargets"].is_null());

    let set_targets = api_post(
        &client,
        &host,
        "/api/v1/node/latency/targets",
        Some(&token),
        json!({"ids": [node_id], "custom": true, "points": ["Cloudflare"], "pinned": []}),
    )
    .await;
    assert_eq!(set_targets["code"], 0);
    let nodes_after = api_post(&client, &host, "/api/v1/node/list", Some(&token), json!({})).await;
    assert_eq!(nodes_after["data"][0]["latencyTargets"]["points"], json!(["Cloudflare"]));

    let clear_targets = api_post(
        &client,
        &host,
        "/api/v1/node/latency/targets",
        Some(&token),
        json!({"ids": [node_id], "custom": false, "points": [], "pinned": []}),
    )
    .await;
    assert_eq!(clear_targets["code"], 0);
    let nodes_cleared = api_post(&client, &host, "/api/v1/node/list", Some(&token), json!({})).await;
    assert!(nodes_cleared["data"][0]["latencyTargets"].is_null());

    // 4. Native systemd install command (no Docker) — requires explicit public `ip` config
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update-single",
            Some(&token),
            json!({"name": "ip", "value": format!("http://{host}")}),
        )
        .await["code"],
        0
    );
    let install = api_post(
        &client,
        &host,
        "/api/v1/node/install",
        Some(&token),
        json!({"id": node_id}),
    )
    .await;
    assert_eq!(install["code"], 0);
    let install_script = install["data"]["script"].as_str().unwrap().to_string();
    assert!(install_script.contains("/api/v1/open_api/agent/install.sh?token="));
    assert!(!install_script.contains(&secret), "long-lived node secret must not appear in the install command");
    assert_eq!(install["data"]["docker"], "");
    let install_token = install_script
        .split("token=")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
        .to_string();

    let sh_body = client
        .get(format!(
            "http://{host}/api/v1/open_api/agent/install.sh?token={install_token}"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(sh_body.contains("flyx-agent.service"));
    assert!(sh_body.contains(&secret));
    assert!(sh_body.contains("sha256sum -c"));
    assert!(sh_body.contains("flyx-kernel"));
    assert!(sh_body.contains("CAP_SETUID CAP_SETGID"));
    // One-click script installs the canonical non-root unit, same
    // as scripts/install-agent.sh (no legacy root form).
    assert!(sh_body.contains("User=flyx-agent"));
    assert!(sh_body.contains("SupplementaryGroups=flyx-kernel"));
    assert!(sh_body.contains("AmbientCapabilities="));
    assert!(sh_body.contains("CAP_CHOWN"));
    // Tune persistence renamed to 99-zz- (sorts after
    // 99-sysctl.conf); legacy name stays for migration/rollback.
    assert!(sh_body.contains("99-zz-flyx-tune.conf"));
    assert!(sh_body.contains("LEGACY_TUNE_PATH=\"/etc/sysctl.d/99-flyx-tune.conf\""));
    assert!(sh_body.contains("rollback_install"));
    // ACME store excluded from migration chown; drop-ins abort.
    assert!(sh_body.contains("chown_tree_excluding_acme"));
    assert!(sh_body.contains("kernels/singbox/acme"));
    assert!(sh_body.contains("flyx-agent.service.d"));
    assert!(!sh_body.contains("chown -R flyx-agent:flyx-agent"));

    // Install tokens are single-use.
    let reused = client
        .get(format!(
            "http://{host}/api/v1/open_api/agent/install.sh?token={install_token}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(reused.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. Connect mock encrypted WS agent (v2 HMAC+KDF handshake)
    let ws_req = build_v2_agent_request(&host, &secret).await;
    let (ws_stream, _) = connect_async(ws_req).await.unwrap();
    let (mut ws_write, mut ws_read) = ws_stream.split();
    let crypto = AesCrypto::new_ws_v2(&secret).unwrap();

    // Send initial SystemInfo
    let info_ts = Utc::now().timestamp_millis();
    let info_enc = crypto
        .encrypt_with_aad(
            br#"{"uptime":100,"cpu_usage":5.5,"memory_usage":20.0,"disk_usage":15.0,"host":{"os":"Debian 13","kernel":"6.12","arch":"x86_64","cpu_name":"EPYC","virtualization":"kvm"}}"#,
            &ws_aad(WS_DIR_AGENT_TO_PANEL, info_ts),
        )
        .unwrap();
    let info_msg = serde_json::to_string(&EncryptedMessage {
        encrypted: true,
        data: info_enc,
        timestamp: info_ts,
    })
    .unwrap();
    ws_write.send(Message::Text(info_msg)).await.unwrap();

    // Spawn mock agent responder capturing commands
    let seen_cmds = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = seen_cmds.clone();
    let last_gen = std::sync::Arc::new(tokio::sync::Mutex::new(String::new()));
    let last_gen_clone = last_gen.clone();
    let crypto_clone = crypto.clone();
    let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<String>(16);
    let tx_telemetry = tx_out.clone();

    tokio::spawn(async move {
        while let Some(m) = rx_out.recv().await {
            let _ = ws_write.send(Message::Text(m)).await;
        }
    });

    tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_read.next().await {
            // Panel WS pings every 30s must not end the mock reader.
            let Message::Text(txt) = msg else {
                continue;
            };
            let env: EncryptedMessage = serde_json::from_str(&txt).unwrap();
            let (plain_bytes, _) = crypto_clone
                .decrypt_with_aad(&env.data, &ws_aad(WS_DIR_PANEL_TO_AGENT, env.timestamp))
                .unwrap();
            let plain = String::from_utf8(plain_bytes).unwrap();
            let cmd: WsCommand = serde_json::from_str(&plain).unwrap();
            seen_clone.lock().await.push(cmd.r#type.clone());
            if cmd.r#type == "NftForwardApply" {
                if let Some(g) = cmd.data.get("generation").and_then(|g| g.as_str()) {
                    *last_gen_clone.lock().await = g.to_string();
                }
            }
            let resp = CommandResponse {
                r#type: format!("{}Response", cmd.r#type),
                success: true,
                message: "ok".into(),
                data: Some(mock_command_data(&cmd)),
                request_id: cmd.request_id,
            };
            let reply_ts = Utc::now().timestamp_millis();
            let enc = crypto_clone
                .encrypt_with_aad(
                    &serde_json::to_vec(&resp).unwrap(),
                    &ws_aad(WS_DIR_AGENT_TO_PANEL, reply_ts),
                )
                .unwrap();
            let reply = serde_json::to_string(&EncryptedMessage {
                encrypted: true,
                data: enc,
                timestamp: reply_ts,
            })
            .unwrap();
            let _ = tx_out.send(reply).await;
        }
    });

    // Wait briefly for initial sync on node online
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // 6. Tunnel validation: reject type=2 & realm; accept type=1
    let bad_tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&token),
        json!({"name": "bad", "type": 2, "inNodeId": [{"nodeId": node_id}]}),
    )
    .await;
    assert_ne!(bad_tunnel["code"], 0);

    let ok_tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&token),
        json!({"name": "hk-nft", "type": 1, "trafficRatio": 1.0, "inNodeId": [{"nodeId": node_id}]}),
    )
    .await;
    assert_eq!(ok_tunnel["code"], 0);
    let tunnel_id = ok_tunnel["data"]["id"].as_i64().unwrap();

    // 7. Create forward -> triggers NftForwardApply on mock agent
    let fwd = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&token),
        json!({"name": "web-fwd", "tunnelId": tunnel_id, "remoteAddr": "198.51.100.2:443"}),
    )
    .await;
    assert_eq!(fwd["code"], 0);

    let fwds = api_post(&client, &host, "/api/v1/forward/list", Some(&token), json!({})).await;
    let fid = fwds["data"][0]["id"].as_i64().unwrap();
    assert_eq!(fwds["data"][0]["inPort"], 10000);

    // 8. Pause & resume forward -> triggers NftForwardSetBlocked
    let paused = api_post(
        &client,
        &host,
        "/api/v1/forward/pause",
        Some(&token),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(paused["code"], 0);

    {
        let cmds = seen_cmds.lock().await;
        assert!(cmds.iter().any(|c| c == "NftForwardApply"));
        assert!(cmds.iter().any(|c| c == "NftForwardSetBlocked"));
    }

    // 9. Send telemetry counter sample -> verify forward traffic increments
    let gen = last_gen.lock().await.clone();
    let tele = json!({
        "type": "AgentTelemetry",
        "nftCounters": {
            "available": true,
            "error": "",
            "samples": [
                {"generation": gen, "forward_id": fid, "direction": "to-target", "protocol": "tcp", "bytes": 2048, "packets": 10},
                {"generation": gen, "forward_id": fid, "direction": "from-target", "protocol": "tcp", "bytes": 8192, "packets": 20}
            ]
        }
    });
    let tele_ts = Utc::now().timestamp_millis();
    let tele_enc = crypto
        .encrypt_with_aad(
            &serde_json::to_vec(&tele).unwrap(),
            &ws_aad(WS_DIR_AGENT_TO_PANEL, tele_ts),
        )
        .unwrap();
    let tele_msg = serde_json::to_string(&EncryptedMessage {
        encrypted: true,
        data: tele_enc,
        timestamp: tele_ts,
    })
    .unwrap();
    tx_telemetry.send(tele_msg).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let fwds2 = api_post(&client, &host, "/api/v1/forward/list", Some(&token), json!({})).await;
    assert_eq!(fwds2["data"][0]["inFlow"], 2048);
    assert_eq!(fwds2["data"][0]["outFlow"], 8192);

    // 10. Create inbound & subscription -> test /api/v1/open_api/sub/{token}
    // M20: xray needs a concrete version + admin sha256 overrides.
    let dummy_hash = "b".repeat(64);
    let overrides = format!(
        "{{\"xray\":{{\"26.5.9\":{{\"64\":\"{dummy_hash}\",\"arm64-v8a\":\"{dummy_hash}\",\"32\":\"{dummy_hash}\",\"arm32-v7a\":\"{dummy_hash}\"}}}}}}"
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update-single",
            Some(&token),
            json!({"name": "kernel_sha256_overrides", "value": overrides}),
        )
        .await["code"],
        0
    );
    let k = api_post(
        &client,
        &host,
        "/api/v1/kernel/install",
        Some(&token),
        json!({"nodeId": node_id, "kernelType": "xray", "version": "26.5.9"}),
    )
    .await;
    assert_eq!(k["code"], 0);
    let kid = k["data"]["id"].as_i64().unwrap();

    let ib = api_post(
        &client,
        &host,
        "/api/v1/inbound/create",
        Some(&token),
        json!({"kernelId": kid, "name": "HK-VLESS", "protocol": "vless", "port": 20443}),
    )
    .await;
    assert_eq!(ib["code"], 0);
    // The mock agent acks KernelApply with KernelState.running,
    // so the inbound sync must land cleanly (no syncError).
    assert!(ib["data"].get("syncError").is_none(), "inbound sync failed: {ib}");
    let ibid = ib["data"]["id"].as_i64().unwrap();

    let sub = api_post(
        &client,
        &host,
        "/api/v1/subscription/save",
        Some(&token),
        json!({"name": "MySub", "sourceAll": false, "inboundIds": [ibid], "enabled": true}),
    )
    .await;
    assert_eq!(sub["code"], 0);

    let sub_list = api_post(&client, &host, "/api/v1/subscription/list", Some(&token), json!({})).await;
    let sub_token = sub_list["data"]["items"][0]["token"].as_str().unwrap();

    let b64_res = client
        .get(format!("http://{host}/api/v1/open_api/sub/{sub_token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let decoded = String::from_utf8(general_purpose::STANDARD.decode(b64_res.trim()).unwrap()).unwrap();
    assert!(decoded.contains("vless://"));
    assert!(decoded.contains("203.0.113.10:20443"));

    let clash_res = client
        .get(format!("http://{host}/api/v1/open_api/sub/{sub_token}?format=clash"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(clash_res.contains("proxies:"));
    assert!(clash_res.contains("HK-VLESS"));

    // 11. Public status page toggle & query
    let _ = api_post(
        &client,
        &host,
        "/api/v1/config/update-single",
        Some(&token),
        json!({"name": "status_page_enabled", "value": "true"}),
    )
    .await;
    let pub_status = client
        .get(format!("http://{host}/api/v1/public/status"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(pub_status["data"]["enabled"], true);
    assert_eq!(pub_status["data"]["nodes"][0]["online"], true);

    // 12. Config page endpoints (/system/version, /system/storage, /status-theme/list, /kernel/capabilities)
    let sys_ver = api_post(&client, &host, "/api/v1/system/version", Some(&token), json!({})).await;
    assert_eq!(sys_ver["code"], 0);
    assert!(sys_ver["data"]["capability"]["capable"].is_boolean());

    let sys_storage = client
        .get(format!("http://{host}/api/v1/system/storage"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(sys_storage["code"], 0);
    assert!(sys_storage["data"]["databaseSizeText"].as_str().is_some());

    let k_caps = api_post(&client, &host, "/api/v1/kernel/capabilities", Some(&token), json!({})).await;
    assert_eq!(k_caps["code"], 0);
    assert!(k_caps["data"]["defaults"]["ssMethod"].as_str().is_some());

    let theme_list = api_post(&client, &host, "/api/v1/status-theme/list", Some(&token), json!({})).await;
    assert_eq!(theme_list["code"], 0);
    assert_eq!(theme_list["data"]["apiVersion"], 1);

    // 13. Batch 1 security & P0 API contract checks
    let unauth_secret_cfg = api_post(
        &client,
        &host,
        "/api/v1/config/get",
        None,
        json!({"name": "notify_tg_bot_token"}),
    )
    .await;
    assert_eq!(unauth_secret_cfg["code"], 403);

    let unauth_pub_cfg = api_post(
        &client,
        &host,
        "/api/v1/config/get",
        None,
        json!({"name": "status_page_enabled"}),
    )
    .await;
    assert_eq!(unauth_pub_cfg["code"], 0);
    assert_eq!(unauth_pub_cfg["data"]["value"], "true");

    let bad_install = client
        .get(format!("http://{host}/api/v1/open_api/agent/install.sh?secret=bad$(id)"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_install.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_arch_bin_unauth = client
        .get(format!("http://{host}/api/v1/open_api/agent/binary?arch=riscv64"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_arch_bin_unauth.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_arch_bin = client
        .get(format!("http://{host}/api/v1/open_api/agent/binary?arch=riscv64"))
        .header("X-Node-Secret", &secret)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_arch_bin.status(), reqwest::StatusCode::NOT_FOUND);

    let ib_list = api_post(&client, &host, "/api/v1/inbound/list", Some(&token), json!({})).await;
    assert_eq!(ib_list["code"], 0);
    assert!(ib_list["data"][0]["tags"].is_array());

    let relay_list = api_post(
        &client,
        &host,
        "/api/v1/inbound/relay/list",
        Some(&token),
        json!({"inboundId": 0}),
    )
    .await;
    assert_eq!(relay_list["code"], 0);
    assert!(relay_list["data"].is_array());

    assert!(sub_list["data"]["items"][0]["tags"].is_array());
    assert!(sub_list["data"]["items"][0]["sharedIds"].is_array());
    let sub_id = sub_list["data"]["items"][0]["id"].as_i64().unwrap();
    let sub_reset = api_post(
        &client,
        &host,
        "/api/v1/subscription/reset-traffic",
        Some(&token),
        json!({"id": sub_id}),
    )
    .await;
    assert_eq!(sub_reset["code"], 0);
    assert!(sub_reset["data"]["sharedIds"].is_array());
    assert!(sub_reset["data"]["tags"].is_array());

    let ng_save = api_post(
        &client,
        &host,
        "/api/v1/subscription/group/save",
        Some(&token),
        json!({"name": "HK-Group", "sourceAll": true, "inboundIds": [], "sourceIds": [], "options": {}}),
    )
    .await;
    assert_eq!(ng_save["code"], 0);
    let ng_list = api_post(&client, &host, "/api/v1/subscription/group/list", Some(&token), json!({})).await;
    assert_eq!(ng_list["code"], 0);
    assert!(ng_list["data"]["items"][0]["subscriptions"].is_array());
    assert!(ng_list["data"]["items"][0]["options"]["regions"].is_array());
    assert!(ng_list["data"]["items"][0]["options"]["protocols"].is_array());
    assert!(ng_list["data"]["items"][0]["options"]["rename"].is_string());

    let icon_list = api_post(
        &client,
        &host,
        "/api/v1/subscription/icon-library/list",
        Some(&token),
        json!({}),
    )
    .await;
    assert_eq!(icon_list["code"], 0);
    assert!(icon_list["data"]["libraries"].is_array());
    assert!(icon_list["data"]["defaults"].is_object());

    let tpl_check = api_post(
        &client,
        &host,
        "/api/v1/subscription/template/check",
        Some(&token),
        json!({"kind": "clash", "content": "proxies: []", "sourceUrl": ""}),
    )
    .await;
    assert_eq!(tpl_check["code"], 0);
    assert!(tpl_check["data"]["summary"]["groups"].is_array());
    assert_eq!(tpl_check["data"]["content"], "proxies: []");

    let lat_hist = api_post(
        &client,
        &host,
        "/api/v1/node/latency/history",
        Some(&token),
        json!({"id": node_id, "hours": 24}),
    )
    .await;
    assert_eq!(lat_hist["code"], 0);
    assert!(lat_hist["data"]["since"].is_i64());
    assert!(lat_hist["data"]["until"].is_i64());
    assert!(lat_hist["data"]["points"].is_array());

    assert!(pub_status["data"]["totals"].is_object());
    assert_eq!(pub_status["data"]["days"].as_array().unwrap().len(), 30);
    assert_eq!(pub_status["data"]["nodes"][0]["availability"]["days"].as_array().unwrap().len(), 30);

    let pub_hist = client
        .get(format!("http://{host}/api/v1/public/status/history?node={node_id}&range=24h"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(pub_hist["code"], 0);
    assert_eq!(pub_hist["data"]["range"], "24h");
    assert!(pub_hist["data"]["bucketSec"].is_i64());
    assert!(pub_hist["data"]["points"].is_array());

    // 14. Batch 2 checks: config/get unset=-1, diagnose fromChainType, monitor services & tunnel quality, kernel/versions, singbox 0-inbound enabled, user flowLimitBytes
    let unset_cfg = api_post(
        &client,
        &host,
        "/api/v1/config/get",
        Some(&token),
        json!({"name": "monitor_tunnel_quality_enabled"}),
    )
    .await;
    assert_eq!(unset_cfg["code"], -1);

    let t_diag = api_post(
        &client,
        &host,
        "/api/v1/tunnel/diagnose",
        Some(&token),
        json!({"tunnelId": tunnel_id}),
    )
    .await;
    assert_eq!(t_diag["code"], 0);
    assert_eq!(t_diag["data"]["results"][0]["fromChainType"], 1);

    let f_diag = api_post(
        &client,
        &host,
        "/api/v1/forward/diagnose",
        Some(&token),
        json!({"forwardId": fid}),
    )
    .await;
    assert_eq!(f_diag["code"], 0);
    assert_eq!(f_diag["data"]["results"][0]["fromChainType"], 1);

    let m_create = api_post(
        &client,
        &host,
        "/api/v1/monitor/services/create",
        Some(&token),
        json!({"name": "cf-ping", "type": "icmp", "target": "1.1.1.1", "intervalSec": 60, "timeoutSec": 5, "nodeId": node_id, "enabled": 1}),
    )
    .await;
    assert_eq!(m_create["code"], 0);
    let mid = m_create["data"]["id"].as_i64().unwrap();

    let m_list = client
        .get(format!("http://{host}/api/v1/monitor/services"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(m_list["code"], 0);
    assert_eq!(m_list["data"][0]["enabled"], 1);

    let m_run = api_post(
        &client,
        &host,
        "/api/v1/monitor/services/run",
        Some(&token),
        json!({"id": mid}),
    )
    .await;
    assert_eq!(m_run["code"], 0);
    assert_eq!(m_run["data"]["monitorId"], mid);
    assert!(m_run["data"]["timestamp"].is_i64());
    assert!(m_run["data"]["success"] == 0 || m_run["data"]["success"] == 1);

    let m_latest = client
        .get(format!("http://{host}/api/v1/monitor/services/latest-results"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(m_latest["code"], 0);
    assert_eq!(m_latest["data"][0]["monitorId"], mid);

    let m_hist = client
        .get(format!("http://{host}/api/v1/monitor/services/{mid}/results?limit=20"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(m_hist["code"], 0);
    assert_eq!(m_hist["data"][0]["monitorId"], mid);

    let tq = client
        .get(format!("http://{host}/api/v1/monitor/tunnels/quality"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(tq["code"], 0);
    assert!(tq["data"].is_array());

    let tq_id = client
        .get(format!("http://{host}/api/v1/monitor/tunnels/{tunnel_id}/quality"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(tq_id["code"], 0);
    assert!(tq_id["data"].is_array());

    let tm_id = client
        .get(format!("http://{host}/api/v1/monitor/tunnels/{tunnel_id}/metrics"))
        .header("Authorization", &token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(tm_id["code"], 0);
    assert!(tm_id["data"].is_array());

    let k_vers = api_post(
        &client,
        &host,
        "/api/v1/kernel/versions",
        Some(&token),
        json!({"kernelType": "snell"}),
    )
    .await;
    assert_eq!(k_vers["code"], 0);
    assert!(k_vers["data"][0]["version"].is_string());
    assert!(k_vers["data"][0]["prerelease"].is_boolean());

    let dummy_hash = "a".repeat(64);
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update-single",
            Some(&token),
            json!({"name": "kernel_sha256_overrides", "value": format!("{{\"singbox\":{{\"1.14.9\":{{\"amd64\":\"{dummy_hash}\",\"arm64\":\"{dummy_hash}\",\"armv7\":\"{dummy_hash}\",\"386\":\"{dummy_hash}\"}}}}}}")}),
        )
        .await["code"],
        0
    );
    let sb = api_post(
        &client,
        &host,
        "/api/v1/kernel/install",
        Some(&token),
        json!({"nodeId": node_id, "kernelType": "singbox", "version": "1.14.9"}),
    )
    .await;
    assert_eq!(sb["code"], 0);
    let (sb_pool, _) = flyx_panel::db::init_memory_pool("s").unwrap();
    let sb_conn = sb_pool.get().unwrap();
    // M20: enabled kernels need a pinned/admin sha256 per arch; latest
    // cannot be pinned, so use a concrete version + admin overrides.
    let dummy_hash = "a".repeat(64);
    sb_conn
        .execute(
            "INSERT INTO vite_config (name, value, time) VALUES ('kernel_sha256_overrides', ?1, 1)",
            [format!(
                "{{\"singbox\":{{\"1.14.9\":{{\"amd64\":\"{dummy_hash}\",\"arm64\":\"{dummy_hash}\",\"armv7\":\"{dummy_hash}\",\"386\":\"{dummy_hash}\"}}}}}}"
            )],
        )
        .unwrap();
    sb_conn
        .execute(
            "INSERT INTO node_kernel (node_id, kernel_type, version, enabled, created_time, updated_time) VALUES (1, 'singbox', '1.14.9', 1, 1, 1)",
            [],
        )
        .unwrap();
    let sb_kid = sb_conn.last_insert_rowid();
    let (_, sb_req) = flyx_panel::kernel::render::build_kernel_apply_request(&sb_conn, sb_kid).unwrap();
    assert!(sb_req.enabled, "singbox with 0 inbounds should stay enabled");

    let u_create = api_post(
        &client,
        &host,
        "/api/v1/user/create",
        Some(&token),
        json!({"user": "alice", "pwd": "alice_password", "flow": 10, "flowMiB": 10240, "num": 5}),
    )
    .await;
    assert_eq!(u_create["code"], 0);
    let u_list = api_post(&client, &host, "/api/v1/user/list", Some(&token), json!({})).await;
    let alice = u_list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "alice")
        .unwrap();
    assert_eq!(alice["flowLimitBytes"], 10i64 * 1024 * 1024 * 1024);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn rbac_idor_and_non_admin_ssrf_isolation() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let n = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "n1", "serverIp": "203.0.113.10", "port": "20000-20010"}),
    )
    .await;
    let nid = n["data"]["id"].as_i64().unwrap();

    let t = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "t1", "type": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    let tid = t["data"]["id"].as_i64().unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "alice", "pwd": "alice_pass_123", "flow": 10, "num": 5}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "bob", "pwd": "bob_pass_123", "flow": 10, "num": 5}),
        )
        .await["code"],
        0
    );

    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let alice_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "alice")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let bob_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "bob")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    for uid in [alice_id, bob_id] {
        let assign = api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": tid}]}),
        )
        .await;
        assert_eq!(assign["code"], 0);
    }

    let alice_tok = login_token(&client, &host, "alice", "alice_pass_123").await;
    let bob_tok = login_token(&client, &host, "bob", "bob_pass_123").await;

    // Non-admin blocked from admin endpoints with 403
    for admin_path in [
        "/api/v1/node/list",
        "/api/v1/user/list",
        "/api/v1/config/update",
        "/api/v1/backup/export",
    ] {
        let res = api_post(&client, &host, admin_path, Some(&alice_tok), json!({})).await;
        assert_eq!(res["code"], 403, "expected 403 on {admin_path}, got {res}");
    }

    // Non-admin SSRF blocked on private/reserved/metadata targets
    for bad_target in [
        "169.254.169.254:80",
        "100.100.100.200:80",
        "127.0.0.1:22",
        "[::1]:80",
    ] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&alice_tok),
            json!({"name": "ssrf", "tunnelId": tid, "remoteAddr": bad_target}),
        )
        .await;
        assert_ne!(res["code"], 0, "SSRF target {bad_target} should be blocked");
    }

    // Valid public target allowed
    let good = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&alice_tok),
        json!({"name": "alice-fwd", "tunnelId": tid, "remoteAddr": "1.1.1.1:443"}),
    )
    .await;
    assert_eq!(good["code"], 0);

    let alice_fwds = api_post(&client, &host, "/api/v1/forward/list", Some(&alice_tok), json!({})).await;
    let fid = alice_fwds["data"][0]["id"].as_i64().unwrap();

    // Cross-user IDOR denied
    let bob_upd = api_post(
        &client,
        &host,
        "/api/v1/forward/update",
        Some(&bob_tok),
        json!({"id": fid, "name": "hijacked", "tunnelId": tid, "remoteAddr": "1.1.1.1:443"}),
    )
    .await;
    assert_eq!(bob_upd["code"], 403);

    let bob_pause = api_post(
        &client,
        &host,
        "/api/v1/forward/pause",
        Some(&bob_tok),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(bob_pause["code"], 403);

    let bob_del = api_post(
        &client,
        &host,
        "/api/v1/forward/delete",
        Some(&bob_tok),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(bob_del["code"], 403);

    // Alice's forward remains intact
    let alice_fwds_after = api_post(&client, &host, "/api/v1/forward/list", Some(&alice_tok), json!({})).await;
    assert_eq!(alice_fwds_after["data"][0]["name"], "alice-fwd");
    assert_eq!(alice_fwds_after["data"][0]["status"], 1);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn password_change_and_user_disable_invalidate_jwt() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "charlie", "pwd": "old_password", "flow": 5, "num": 3}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let charlie_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "charlie")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    let tok1 = login_token(&client, &host, "charlie", "old_password").await;
    let pkg1 = api_post(&client, &host, "/api/v1/user/package", Some(&tok1), json!({})).await;
    assert_eq!(pkg1["code"], 0);

    // Changing password invalidates existing JWT
    let chg = api_post(
        &client,
        &host,
        "/api/v1/user/updatePassword",
        Some(&tok1),
        json!({"currentPassword": "old_password", "newPassword": "new_password_456"}),
    )
    .await;
    assert_eq!(chg["code"], 0);

    let pkg_after_pw = api_post(&client, &host, "/api/v1/user/package", Some(&tok1), json!({})).await;
    assert_eq!(pkg_after_pw["code"], 401);

    // Login with new password succeeds
    let tok2 = login_token(&client, &host, "charlie", "new_password_456").await;
    assert_eq!(
        api_post(&client, &host, "/api/v1/user/package", Some(&tok2), json!({}))
            .await["code"],
        0
    );

    // Partial user update disabling charlie invalidates tok2 while preserving flow/num
    let dis = api_post(
        &client,
        &host,
        "/api/v1/user/update",
        Some(&admin_tok),
        json!({"id": charlie_id, "status": 0}),
    )
    .await;
    assert_eq!(dis["code"], 0);

    let pkg_after_disable = api_post(&client, &host, "/api/v1/user/package", Some(&tok2), json!({})).await;
    assert_eq!(pkg_after_disable["code"], 401);

    let users_after = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let charlie_row = users_after["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == charlie_id)
        .unwrap();
    assert_eq!(charlie_row["flow"], 5);
    assert_eq!(charlie_row["num"], 3);
    assert_eq!(charlie_row["status"], 0);

    // Cannot disable admin account
    let dis_admin = api_post(
        &client,
        &host,
        "/api/v1/user/update",
        Some(&admin_tok),
        json!({"id": 1, "status": 0}),
    )
    .await;
    assert_ne!(dis_admin["code"], 0);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn quota_enforcement_and_tunnel_migration() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let n1 = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "n1", "serverIp": "203.0.113.11", "port": "21000-21010"}),
    )
    .await;
    let nid1 = n1["data"]["id"].as_i64().unwrap();
    let n2 = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "n2", "serverIp": "198.51.100.20", "port": "22000-22010"}),
    )
    .await;
    let nid2 = n2["data"]["id"].as_i64().unwrap();

    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let sec1 = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid1)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let sec2 = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid2)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let agent1 = connect_mock_agent(&host, &sec1).await;
    let _agent2 = connect_mock_agent(&host, &sec2).await;

    let t1 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "t1", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid1}]}),
    )
    .await;
    let tid1 = t1["data"]["id"].as_i64().unwrap();
    let t2 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "t2", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid2}]}),
    )
    .await;
    let tid2 = t2["data"]["id"].as_i64().unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "dave", "pwd": "dave_password", "flow": 0, "flowMiB": 1, "num": 1}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let dave_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "dave")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": dave_id, "tunnels": [{"tunnelId": tid1}, {"tunnelId": tid2}]}),
        )
        .await["code"],
        0
    );

    let dave_tok = login_token(&client, &host, "dave", "dave_password").await;

    // 1st forward succeeds, 2nd blocked by num = 1
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&dave_tok),
            json!({"name": "dave-f1", "tunnelId": tid1, "remoteAddr": "1.1.1.1:443"}),
        )
        .await["code"],
        0
    );
    assert_ne!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&dave_tok),
            json!({"name": "dave-f2", "tunnelId": tid2, "remoteAddr": "1.1.1.1:80"}),
        )
        .await["code"],
        0
    );

    let fwds = api_post(&client, &host, "/api/v1/forward/list", Some(&dave_tok), json!({})).await;
    let fid = fwds["data"][0]["id"].as_i64().unwrap();

    // Update t1 entry node from n1 to n2 -> migrates forward_port to n2
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/update",
            Some(&admin_tok),
            json!({"id": tid1, "name": "t1", "flow": 1, "inNodeId": [{"nodeId": nid2}]}),
        )
        .await["code"],
        0
    );
    let fwds_migrated = api_post(&client, &host, "/api/v1/forward/list", Some(&dave_tok), json!({})).await;
    assert_eq!(fwds_migrated["data"][0]["inIp"], "198.51.100.20");
    assert_eq!(fwds_migrated["data"][0]["inPort"], 22000);

    // Create t3 on n1, replace t1 -> t3 via delete-with-forwards
    let t3 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "t3", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid1}]}),
    )
    .await;
    let tid3 = t3["data"]["id"].as_i64().unwrap();
    let del_rep = api_post(
        &client,
        &host,
        "/api/v1/tunnel/delete-with-forwards",
        Some(&admin_tok),
        json!({"id": tid1, "action": "replace", "targetTunnelId": tid3}),
    )
    .await;
    assert_eq!(del_rep["code"], 0);
    assert_eq!(del_rep["data"]["migratedCount"], 1);

    let fwds_t3 = api_post(&client, &host, "/api/v1/forward/list", Some(&admin_tok), json!({})).await;
    assert_eq!(fwds_t3["data"][0]["tunnelId"], tid3);
    assert_eq!(fwds_t3["data"][0]["inIp"], "203.0.113.11");

    // Exceed dave's 1 MiB quota via telemetry -> forward auto-paused
    let gen1 = agent1.last_nft_generation();
    agent1
        .send_encrypted(&json!({
            "type": "AgentTelemetry",
            "nftCounters": {
                "available": true,
                "error": "",
                "samples": [
                    {"generation": gen1, "forward_id": fid, "direction": "from-target", "protocol": "tcp", "bytes": 2_000_000, "packets": 100}
                ]
            }
        }))
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(180)).await;

    let fwds_paused = api_post(&client, &host, "/api/v1/forward/list", Some(&admin_tok), json!({})).await;
    assert_eq!(fwds_paused["data"][0]["status"], 0);

    // Deleting node n1 cleans up orphaned t3 & f1
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/node/delete",
            Some(&admin_tok),
            json!({"id": nid1}),
        )
        .await["code"],
        0
    );
    let t_list = api_post(&client, &host, "/api/v1/tunnel/list", Some(&admin_tok), json!({})).await;
    let t3_row = t_list["data"].as_array().unwrap().iter().find(|x| x["id"] == tid3).unwrap();
    assert!(t3_row["inNodeId"].as_array().unwrap().is_empty());
    let f_list = api_post(&client, &host, "/api/v1/forward/list", Some(&admin_tok), json!({})).await;
    assert!(f_list["data"].as_array().unwrap().is_empty());

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn backup_export_import_roundtrip() {
    let (host_a, client_a, sd_a) = spawn_test_server().await;
    let tok_a = login_token(&client_a, &host_a, "admin_user", "admin_user").await;

    assert_eq!(
        api_post(
            &client_a,
            &host_a,
            "/api/v1/config/update-single",
            Some(&tok_a),
            json!({"name": "app_name", "value": "FlyxBackupTest"}),
        )
        .await["code"],
        0
    );
    let n = api_post(
        &client_a,
        &host_a,
        "/api/v1/node/create",
        Some(&tok_a),
        json!({"name": "bk-node", "serverIp": "203.0.113.55", "port": "30000-30010"}),
    )
    .await;
    let nid = n["data"]["id"].as_i64().unwrap();
    let t = api_post(
        &client_a,
        &host_a,
        "/api/v1/tunnel/create",
        Some(&tok_a),
        json!({"name": "bk-tunnel", "type": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    let tid = t["data"]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client_a,
            &host_a,
            "/api/v1/forward/create",
            Some(&tok_a),
            json!({"name": "bk-fwd", "tunnelId": tid, "remoteAddr": "1.1.1.1:443"}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client_a,
            &host_a,
            "/api/v1/user/create",
            Some(&tok_a),
            json!({"user": "eve", "pwd": "eve_password", "flow": 10, "num": 5}),
        )
        .await["code"],
        0
    );

    let exported: Value = client_a
        .post(format!("http://{host_a}/api/v1/backup/export"))
        .header("Authorization", &tok_a)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!exported["chainTunnels"].as_array().unwrap().is_empty());
    assert!(!exported["forwardPorts"].as_array().unwrap().is_empty());
    // Plaintext export masks every secret: containsSecrets describes
    // the file as written (false), secretsMasked says what was removed.
    assert_eq!(exported["containsSecrets"], false);
    assert_eq!(exported["secretsMasked"], true);
    assert!(exported["sensitiveCategories"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "node_secrets"));

    // Encrypted export: envelope only, no plaintext secrets.
    let encrypted: Value = client_a
        .post(format!("http://{host_a}/api/v1/backup/export"))
        .header("Authorization", &tok_a)
        .json(&json!({"password": "backup-pass-123"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(encrypted["format"], "flyx-backup-encrypted");
    assert_eq!(encrypted["encrypted"], true);
    assert!(!encrypted.to_string().contains("FlyxBackupTest"));

    // Import into fresh server B. H6: unconfirmed import skips sensitive
    // fields and reports them; confirmed import restores everything.
    let (host_b, client_b, sd_b) = spawn_test_server().await;
    let tok_b = login_token(&client_b, &host_b, "admin_user", "admin_user").await;
    let imp_default = api_post(
        &client_b,
        &host_b,
        "/api/v1/backup/import",
        Some(&tok_b),
        exported.clone(),
    )
    .await;
    assert_eq!(imp_default["code"], 0);
    assert_eq!(imp_default["data"]["preview"], true);
    assert_eq!(imp_default["data"]["autoSync"], false);
    let skipped = imp_default["data"]["skippedSensitive"].as_array().unwrap();
    assert!(
        skipped.iter().any(|x| x["category"] == "node_secret"),
        "node secret must be skipped unconfirmed: {imp_default}"
    );
    assert!(
        skipped.iter().any(|x| x["category"] == "user_password_hash"),
        "user password hash must be skipped unconfirmed: {imp_default}"
    );
    // Full restore (node secrets, password hashes) requires the
    // encrypted export; the masked plaintext file cannot restore them.
    let mut encrypted = encrypted;
    encrypted["password"] = json!("backup-pass-123");
    encrypted["confirmSensitive"] = json!(true);
    let imp = api_post(
        &client_b,
        &host_b,
        "/api/v1/backup/import",
        Some(&tok_b),
        encrypted,
    )
    .await;
    assert_eq!(imp["code"], 0);
    assert_eq!(imp["data"]["chainTunnelsImported"], 1);
    assert_eq!(imp["data"]["forwardPortsImported"], 1);

    let cfg = api_post(
        &client_b,
        &host_b,
        "/api/v1/config/get",
        Some(&tok_b),
        json!({"name": "app_name"}),
    )
    .await;
    assert_eq!(cfg["data"]["value"], "FlyxBackupTest");

    let t_list = api_post(&client_b, &host_b, "/api/v1/tunnel/list", Some(&tok_b), json!({})).await;
    assert_eq!(t_list["data"][0]["name"], "bk-tunnel");
    assert_eq!(t_list["data"][0]["inNodeId"][0]["nodeId"], nid);

    let f_list = api_post(&client_b, &host_b, "/api/v1/forward/list", Some(&tok_b), json!({})).await;
    assert_eq!(f_list["data"][0]["name"], "bk-fwd");
    assert_eq!(f_list["data"][0]["inPort"], 30000);

    let u_list = api_post(&client_b, &host_b, "/api/v1/user/list", Some(&tok_b), json!({})).await;
    assert!(u_list["data"].as_array().unwrap().iter().any(|u| u["user"] == "eve"));

    let _ = sd_a.send(true);
    let _ = sd_b.send(true);
}

#[tokio::test]
async fn subscription_global_token_suspend_and_status_privacy() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let tok = login_token(&client, &host, "admin_user", "admin_user").await;

    for (k, v) in [
        ("global_sub_token", "global-secret-123"),
        ("status_page_enabled", "true"),
        ("status_page_show_traffic", "false"),
    ] {
        assert_eq!(
            api_post(
                &client,
                &host,
                "/api/v1/config/update-single",
                Some(&tok),
                json!({"name": k, "value": v}),
            )
            .await["code"],
            0
        );
    }

    let n = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&tok),
        json!({"name": "sub-node", "serverIp": "203.0.113.88", "port": "31000-31010"}),
    )
    .await;
    let nid = n["data"]["id"].as_i64().unwrap();
    let secret = api_post(&client, &host, "/api/v1/node/list", Some(&tok), json!({}))
        .await["data"][0]["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let agent = connect_mock_agent(&host, &secret).await;

    // Status page traffic privacy hides monthUp/monthDown/speedUp/speedDown
    let pub_status: Value = client
        .get(format!("http://{host}/api/v1/public/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pub_status["code"], 0);
    assert_eq!(pub_status["data"]["showTraffic"], false);
    let node_obj = pub_status["data"]["nodes"][0].as_object().unwrap();
    assert!(!node_obj.contains_key("monthUp"));
    assert!(!node_obj.contains_key("monthDown"));
    assert!(!node_obj.contains_key("speedUp"));
    assert!(!node_obj.contains_key("speedDown"));

    // M20: xray needs a concrete version + admin sha256 overrides.
    let dummy_hash = "b".repeat(64);
    let overrides = format!(
        "{{\"xray\":{{\"26.5.9\":{{\"64\":\"{dummy_hash}\",\"arm64-v8a\":\"{dummy_hash}\",\"32\":\"{dummy_hash}\",\"arm32-v7a\":\"{dummy_hash}\"}}}}}}"
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update-single",
            Some(&tok),
            json!({"name": "kernel_sha256_overrides", "value": overrides}),
        )
        .await["code"],
        0
    );
    let k = api_post(
        &client,
        &host,
        "/api/v1/kernel/install",
        Some(&tok),
        json!({"nodeId": nid, "kernelType": "xray", "version": "26.5.9"}),
    )
    .await;
    let kid = k["data"]["id"].as_i64().unwrap();
    let ib = api_post(
        &client,
        &host,
        "/api/v1/inbound/create",
        Some(&tok),
        json!({"kernelId": kid, "name": "Node-1", "protocol": "vless", "port": 24443}),
    )
    .await;
    let ibid = ib["data"]["id"].as_i64().unwrap();

    let sub = api_post(
        &client,
        &host,
        "/api/v1/subscription/save",
        Some(&tok),
        json!({
            "name": "LimitedSub",
            "sourceAll": false,
            "inboundIds": [ibid],
            "enabled": true,
            "maxOnlineIps": 1,
            "ipAction": "suspend",
            "ipSuspendMinutes": 10
        }),
    )
    .await;
    assert_eq!(sub["code"], 0);
    let sub_id = sub["data"]["id"].as_i64().unwrap();
    let sub_token = sub["data"]["token"].as_str().unwrap().to_string();

    // Both per-sub token and global_sub_token return 200
    let sub_resp = client
        .get(format!("http://{host}/api/v1/open_api/sub/{sub_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), reqwest::StatusCode::OK);

    let global_resp = client
        .get(format!("http://{host}/api/v1/open_api/sub/global-secret-123"))
        .send()
        .await
        .unwrap();
    assert_eq!(global_resp.status(), reqwest::StatusCode::OK);

    // Agent reports 2 distinct online IPs -> triggers ip_suspended_until
    agent
        .send_encrypted(&json!({
            "type": "AgentTelemetry",
            "kernelStatus": {
                "nftAvailable": true,
                "userIps": [
                    {"id": sub_id, "ip": "203.0.113.1", "lastSeen": 1},
                    {"id": sub_id, "ip": "203.0.113.2", "lastSeen": 2}
                ]
            }
        }))
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(180)).await;

    let sub_suspended = client
        .get(format!("http://{host}/api/v1/open_api/sub/{sub_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_suspended.status(), reqwest::StatusCode::FORBIDDEN);

    // Unknown /api/* route returns HTTP 404 JSON
    let unknown_api = client
        .post(format!("http://{host}/api/v1/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_api.status(), reqwest::StatusCode::NOT_FOUND);
    let unknown_json: Value = unknown_api.json().await.unwrap();
    assert_eq!(unknown_json["code"], 404);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn multihop_tunnel_and_forward_lifecycle() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let token = login_token(&client, &host, "admin_user", "admin_user").await;

    // 1. Create 3 nodes (Entry -> Mid -> Exit) and connect 3 mock agents
    let n_entry = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&token),
        json!({"name": "Entry", "serverIp": "10.10.0.1", "port": "18000-18999"}),
    )
    .await;
    let n_mid = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&token),
        json!({"name": "Mid", "serverIp": "10.10.0.2", "port": "20000-20999"}),
    )
    .await;
    let n_exit = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&token),
        json!({"name": "Exit", "serverIp": "10.10.0.3", "port": "30000-30999"}),
    )
    .await;
    assert_eq!(n_entry["code"], 0);
    assert_eq!(n_mid["code"], 0);
    assert_eq!(n_exit["code"], 0);

    let entry_id = n_entry["data"]["id"].as_i64().unwrap();
    let mid_id = n_mid["data"]["id"].as_i64().unwrap();
    let exit_id = n_exit["data"]["id"].as_i64().unwrap();

    let node_list = api_post(&client, &host, "/api/v1/node/list", Some(&token), json!({})).await;
    let node_items = node_list["data"].as_array().unwrap();
    let secret_of = |id: i64| -> String {
        node_items
            .iter()
            .find(|n| n["id"] == id)
            .unwrap()["secret"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let agent_a = connect_mock_agent(&host, &secret_of(entry_id)).await;
    let agent_b = connect_mock_agent(&host, &secret_of(mid_id)).await;
    let agent_c = connect_mock_agent(&host, &secret_of(exit_id)).await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    // 2. Create type=2 3-hop tunnel
    let t_res = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&token),
        json!({
            "name": "chain-3hop",
            "type": 2,
            "flow": 2,
            "trafficRatio": 1.0,
            "inNodeId": [{"nodeId": entry_id}],
            "chainNodes": [[{"nodeId": mid_id}]],
            "outNodeId": [{"nodeId": exit_id}]
        }),
    )
    .await;
    assert_eq!(t_res["code"], 0, "tunnel/create failed: {t_res}");
    let tunnel_id = t_res["data"]["id"].as_i64().unwrap();

    let t_list = api_post(&client, &host, "/api/v1/tunnel/list", Some(&token), json!({})).await;
    let t_row = t_list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == tunnel_id)
        .unwrap();
    assert_eq!(t_row["type"], 2);
    assert_eq!(t_row["entryNodeId"], entry_id);
    assert_eq!(t_row["exitNodeId"], exit_id);
    assert_eq!(t_row["inNodeId"][0]["nodeId"], entry_id);
    assert_eq!(t_row["chainNodes"][0][0]["nodeId"], mid_id);
    assert_eq!(t_row["outNodeId"][0]["nodeId"], exit_id);

    // 3. Create forward rule on the 3-hop tunnel
    let fwd_res = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&token),
        json!({
            "name": "chain-rule",
            "tunnelId": tunnel_id,
            "inPort": 18080,
            "remoteAddr": "1.1.1.1:443"
        }),
    )
    .await;
    assert_eq!(fwd_res["code"], 0, "forward/create failed: {fwd_res}");
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // 4. Verify NftForwardApply plans across Exit, Mid, Entry
    let exit_rules = agent_c.last_nft_rules();
    assert_eq!(exit_rules.len(), 1, "exit rules: {exit_rules:?}");
    let p_exit = exit_rules[0]["in_port"].as_u64().unwrap();
    assert_eq!(exit_rules[0]["target_host"], "1.1.1.1");
    assert_eq!(exit_rules[0]["target_port"], 443);
    assert_eq!(exit_rules[0]["allow_private_target"], true);

    let mid_rules = agent_b.last_nft_rules();
    assert_eq!(mid_rules.len(), 1, "mid rules: {mid_rules:?}");
    let p_mid = mid_rules[0]["in_port"].as_u64().unwrap();
    assert_eq!(mid_rules[0]["target_host"], "10.10.0.3");
    assert_eq!(mid_rules[0]["target_port"], p_exit);
    assert_eq!(mid_rules[0]["allow_private_target"], true);

    let entry_rules = agent_a.last_nft_rules();
    assert_eq!(entry_rules.len(), 1, "entry rules: {entry_rules:?}");
    assert_eq!(entry_rules[0]["in_port"], 18080);
    assert_eq!(entry_rules[0]["target_host"], "10.10.0.2");
    assert_eq!(entry_rules[0]["target_port"], p_mid);

    // 5. Verify forward/list single row + multi-hop metadata
    let fwd_list = api_post(&client, &host, "/api/v1/forward/list", Some(&token), json!({})).await;
    let fwd_rows = fwd_list["data"].as_array().unwrap();
    assert_eq!(fwd_rows.len(), 1);
    let fid = fwd_rows[0]["id"].as_i64().unwrap();
    assert_eq!(fwd_rows[0]["inPort"], 18080);
    assert_eq!(fwd_rows[0]["tunnelType"], 2);
    assert_eq!(fwd_rows[0]["hopCount"], 3);
    assert_eq!(fwd_rows[0]["hopPath"], json!(["Entry", "Mid", "Exit"]));

    // 6. Send telemetry nftCounters from ALL 3 agents -> billed once (Entry hop only)
    let gen_a = agent_a.last_nft_generation();
    let counter_tele = json!({
        "type": "AgentTelemetry",
        "nftCounters": {
            "available": true,
            "error": "",
            "samples": [
                {"generation": gen_a, "forward_id": fid, "direction": "to-target", "protocol": "tcp", "bytes": 1000, "packets": 5},
                {"generation": gen_a, "forward_id": fid, "direction": "from-target", "protocol": "tcp", "bytes": 2000, "packets": 8}
            ]
        }
    });
    agent_a.send_encrypted(&counter_tele).await;
    agent_b.send_encrypted(&counter_tele).await;
    agent_c.send_encrypted(&counter_tele).await;
    tokio::time::sleep(std::time::Duration::from_millis(220)).await;

    let fwd_billed = api_post(&client, &host, "/api/v1/forward/list", Some(&token), json!({})).await;
    assert_eq!(fwd_billed["data"][0]["inFlow"], 1000);
    assert_eq!(fwd_billed["data"][0]["outFlow"], 2000);

    // 7. Pause & resume forward across all hops
    let pause_res = api_post(
        &client,
        &host,
        "/api/v1/forward/pause",
        Some(&token),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(pause_res["code"], 0);
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(agent_a.has_command("NftForwardSetBlocked", |c| c.data["blocked"] == true && c.data["port"] == 18080));
    assert!(agent_b.has_command("NftForwardSetBlocked", |c| c.data["blocked"] == true && c.data["port"] == p_mid));
    assert!(agent_c.has_command("NftForwardSetBlocked", |c| c.data["blocked"] == true && c.data["port"] == p_exit));

    let resume_res = api_post(
        &client,
        &host,
        "/api/v1/forward/resume",
        Some(&token),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(resume_res["code"], 0);
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(agent_a.has_command("NftForwardSetBlocked", |c| c.data["blocked"] == false && c.data["port"] == 18080));
    assert!(agent_b.has_command("NftForwardSetBlocked", |c| c.data["blocked"] == false && c.data["port"] == p_mid));
    assert!(agent_c.has_command("NftForwardSetBlocked", |c| c.data["blocked"] == false && c.data["port"] == p_exit));

    // 8. Diagnose multi-hop forward
    let diag_res = api_post(
        &client,
        &host,
        "/api/v1/forward/diagnose",
        Some(&token),
        json!({"forwardId": fid}),
    )
    .await;
    assert_eq!(diag_res["code"], 0, "diagnose failed: {diag_res}");
    let diag_results = diag_res["data"]["results"].as_array().unwrap();
    assert!(
        diag_results.len() >= 3,
        "expected >=3 multi-hop diagnostic items, got: {diag_results:?}"
    );
    assert!(diag_results.iter().all(|r| r["success"] == true));

    // 9. Update tunnel removing Mid hop -> rebuilds chain to Entry -> Exit
    let upd_res = api_post(
        &client,
        &host,
        "/api/v1/tunnel/update",
        Some(&token),
        json!({
            "id": tunnel_id,
            "name": "chain-2hop",
            "type": 2,
            "flow": 2,
            "trafficRatio": 1.0,
            "inNodeId": [{"nodeId": entry_id}],
            "chainNodes": [],
            "outNodeId": [{"nodeId": exit_id}]
        }),
    )
    .await;
    assert_eq!(upd_res["code"], 0, "tunnel/update failed: {upd_res}");
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    assert!(agent_b.last_nft_rules().is_empty(), "removed mid node must be cleared");
    let exit_after = agent_c.last_nft_rules();
    let entry_after = agent_a.last_nft_rules();
    assert_eq!(exit_after.len(), 1);
    assert_eq!(entry_after.len(), 1);
    let new_exit_port = exit_after[0]["in_port"].as_u64().unwrap();
    assert_eq!(entry_after[0]["target_host"], "10.10.0.3");
    assert_eq!(entry_after[0]["target_port"], new_exit_port);

    let fwd_after_upd = api_post(&client, &host, "/api/v1/forward/list", Some(&token), json!({})).await;
    assert_eq!(fwd_after_upd["data"][0]["hopCount"], 2);
    assert_eq!(fwd_after_upd["data"][0]["hopPath"], json!(["Entry", "Exit"]));

    // 10. Backup export & import roundtrip preserves type=2 and multi-hop forwardPorts
    let exported: Value = client
        .post(format!("http://{host}/api/v1/backup/export"))
        .header("Authorization", &token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exported["tunnels"][0]["type"], 2);
    let exp_ports = exported["forwardPorts"].as_array().unwrap();
    assert_eq!(exp_ports.len(), 2);
    assert!(exp_ports.iter().any(|p| p["hopIndex"] == 0 && p["targetAddr"].as_str().unwrap().starts_with("10.10.0.3:")));
    assert!(exp_ports.iter().any(|p| p["hopIndex"] == 1 && p["targetAddr"] == ""));

    let (host_b, client_b, sd_b) = spawn_test_server().await;
    let tok_b = login_token(&client_b, &host_b, "admin_user", "admin_user").await;
    // Plaintext export masks node secrets and masked nodes are not
    // imported, so a full multi-hop restore uses the encrypted export.
    // Multi-hop forwardPorts target private hop addresses: sensitive,
    // requires explicit confirmation.
    let mut exported: Value = client
        .post(format!("http://{host}/api/v1/backup/export"))
        .header("Authorization", &token)
        .json(&json!({"password": "backup-pass-123"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    exported["password"] = json!("backup-pass-123");
    exported["confirmSensitive"] = json!(true);
    let imp_res = api_post(
        &client_b,
        &host_b,
        "/api/v1/backup/import",
        Some(&tok_b),
        exported,
    )
    .await;
    assert_eq!(imp_res["code"], 0, "backup/import failed: {imp_res}");
    assert_eq!(imp_res["data"]["forwardPortsImported"], 2);

    let b_tunnels = api_post(&client_b, &host_b, "/api/v1/tunnel/list", Some(&tok_b), json!({})).await;
    assert_eq!(b_tunnels["data"][0]["type"], 2);
    let b_fwds = api_post(&client_b, &host_b, "/api/v1/forward/list", Some(&tok_b), json!({})).await;
    assert_eq!(b_fwds["data"][0]["tunnelType"], 2);
    assert_eq!(b_fwds["data"][0]["hopCount"], 2);
    let _ = sd_b.send(true);

    // 11. Delete forward cleans all remaining hop nodes
    let del_res = api_post(
        &client,
        &host,
        "/api/v1/forward/delete",
        Some(&token),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(del_res["code"], 0);
    // Sync delivery is asynchronous at the mock; poll briefly instead of
    // a fixed sleep (debug builds under CPU limits can lag).
    for _ in 0..50 {
        if agent_a.last_nft_rules().is_empty() && agent_c.last_nft_rules().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(agent_a.last_nft_rules().is_empty());
    assert!(agent_c.last_nft_rules().is_empty());

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn default_password_lock() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE \"user\" SET password_changed_at = 0 WHERE user = 'admin_user'",
            [],
        )
        .unwrap();
    }

    let (login_res, token) = login_session(&client, &host, "admin_user", "admin_user").await;
    assert_eq!(login_res["code"], 0);
    assert_eq!(login_res["data"]["requirePasswordChange"], true);

    // Admin APIs must be locked (403) until default password is changed
    let node_list = api_post(&client, &host, "/api/v1/node/list", Some(&token), json!({})).await;
    assert_eq!(node_list["code"], 403);

    // Password update endpoint must be allowed
    let upd = api_post(
        &client,
        &host,
        "/api/v1/user/updatePassword",
        Some(&token),
        json!({
            "currentPassword": "admin_user",
            "newPassword": "new_strong_password_123",
            "newUsername": "admin_user"
        }),
    )
    .await;
    assert_eq!(upd["code"], 0, "updatePassword failed: {upd}");

    let new_token = login_token(&client, &host, "admin_user", "new_strong_password_123").await;
    let node_list_ok = api_post(
        &client,
        &host,
        "/api/v1/node/list",
        Some(&new_token),
        json!({}),
    )
    .await;
    assert_eq!(node_list_ok["code"], 0);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn per_tunnel_quota_and_batch_cap_enforced() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let n = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "q-node", "serverIp": "203.0.113.30", "port": "25000-25010"}),
    )
    .await;
    let nid = n["data"]["id"].as_i64().unwrap();
    let t = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "q-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    let tid = t["data"]["id"].as_i64().unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "bob", "pwd": "bob_password_123", "flow": 100, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let bob_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "bob")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    // Assign per-tunnel permission, then set num=1, flow=1 GiB on user_tunnel
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({
                "userId": bob_id,
                "tunnels": [{"tunnelId": tid}]
            }),
        )
        .await["code"],
        0
    );
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE user_tunnel SET flow = 1, num = 1 WHERE user_id = ?1 AND tunnel_id = ?2",
            rusqlite::params![bob_id, tid],
        )
        .unwrap();
    }

    let bob_tok = login_token(&client, &host, "bob", "bob_password_123").await;
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&bob_tok),
            json!({"name": "bob-f1", "tunnelId": tid, "remoteAddr": "1.1.1.1:443"}),
        )
        .await["code"],
        0
    );
    // 2nd forward on same tunnel must fail due to ut.num = 1
    assert_ne!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&bob_tok),
            json!({"name": "bob-f2", "tunnelId": tid, "remoteAddr": "1.1.1.1:80"}),
        )
        .await["code"],
        0
    );

    let fwds = api_post(&client, &host, "/api/v1/forward/list", Some(&bob_tok), json!({})).await;
    let fid = fwds["data"][0]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/pause",
            Some(&bob_tok),
            json!({"id": fid}),
        )
        .await["code"],
        0
    );

    // Exhaust user_tunnel flow (> 1 GiB) and confirm resume & create are both blocked
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE user_tunnel SET in_flow = 2147483648 WHERE user_id = ?1 AND tunnel_id = ?2",
            rusqlite::params![bob_id, tid],
        )
        .unwrap();
    }
    assert_ne!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/resume",
            Some(&bob_tok),
            json!({"id": fid}),
        )
        .await["code"],
        0
    );
    assert_ne!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&bob_tok),
            json!({"name": "bob-f3", "tunnelId": tid, "remoteAddr": "1.1.1.1:8443"}),
        )
        .await["code"],
        0
    );

    // Batch operation cap (> 500 unique ids) must be rejected
    let too_many: Vec<i64> = (1..=501).collect();
    let batch_res = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-delete",
        Some(&admin_tok),
        json!({"ids": too_many}),
    )
    .await;
    assert_ne!(batch_res["code"], 0);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn batch2_ws_v2_ticket_and_open_api_hardening() {
    use flyx_common::crypto::{ws_auth_key_id, ws_auth_mac};

    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    // 1. Admin WS one-time ticket: works once, second use rejected with 403
    let t_res = api_post(
        &client,
        &host,
        "/api/v1/ws/ticket",
        Some(&admin_tok),
        json!({}),
    )
    .await;
    assert_eq!(t_res["code"], 0, "ws/ticket failed: {t_res}");
    let ticket = t_res["data"]["ticket"].as_str().unwrap().to_string();
    assert_eq!(ticket.len(), 64);

    let ws_url = format!("ws://{host}/system-info?type=0&ticket={ticket}");
    let (admin_ws, _) = connect_async(ws_url.clone()).await.expect("first ticket use must succeed");
    drop(admin_ws);
    assert!(connect_async(ws_url).await.is_err(), "ticket reuse must fail");

    // 2. Node WS v2 HMAC+KDF handshake (no x-node-secret header!)
    let n = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "v2-node", "serverIp": "203.0.113.99", "port": "28000-28010"}),
    )
    .await;
    let nid = n["data"]["id"].as_i64().unwrap();
    let secret = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({}))
        .await["data"][0]["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let challenge = fetch_agent_challenge(&host).await;
    let auth_ts = Utc::now().timestamp_millis();
    let key_id = ws_auth_key_id(&secret);
    let auth_mac = ws_auth_mac(&secret, auth_ts, &challenge);
    let mut node_req = format!("ws://{host}/system-info?type=1")
        .into_client_request()
        .unwrap();
    node_req.headers_mut().insert("x-ws-kdf", HeaderValue::from_static("v2"));
    node_req
        .headers_mut()
        .insert("x-node-key-id", HeaderValue::from_str(&key_id).unwrap());
    node_req
        .headers_mut()
        .insert("x-node-auth-ts", HeaderValue::from_str(&auth_ts.to_string()).unwrap());
    node_req
        .headers_mut()
        .insert("x-node-auth", HeaderValue::from_str(&auth_mac).unwrap());
    node_req
        .headers_mut()
        .insert("x-node-challenge", HeaderValue::from_str(&challenge).unwrap());

    let (node_ws, _) = connect_async(node_req).await.expect("v2 node WS connect must succeed");
    let (mut ws_write, _ws_read) = node_ws.split();
    let v2_crypto = AesCrypto::new_ws_v2(&secret).unwrap();
    let info_ts = Utc::now().timestamp_millis();
    let enc = v2_crypto
        .encrypt_with_aad(
            &serde_json::to_vec(&json!({
                "uptime": 55,
                "bytes_received": 100,
                "bytes_transmitted": 200,
                "cpu_usage": 2.0,
                "memory_usage": 10.0,
                "disk_usage": 10.0
            }))
            .unwrap(),
            &ws_aad(WS_DIR_AGENT_TO_PANEL, info_ts),
        )
        .unwrap();
    let payload = serde_json::to_string(&EncryptedMessage {
        encrypted: true,
        data: enc,
        timestamp: info_ts,
    })
    .unwrap();
    ws_write.send(Message::Text(payload)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let nodes_after = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    assert_eq!(nodes_after["data"][0]["id"], nid);
    assert_eq!(nodes_after["data"][0]["status"], 1);

    // 3. Subscription pull log throttling (60s window) & 256-char UA truncation
    let sub = api_post(
        &client,
        &host,
        "/api/v1/subscription/save",
        Some(&admin_tok),
        json!({"name": "ThrottleSub", "sourceAll": true, "enabled": true}),
    )
    .await;
    assert_eq!(sub["code"], 0);
    let sub_id = sub["data"]["id"].as_i64().unwrap();
    let sub_token = sub["data"]["token"].as_str().unwrap().to_string();

    let long_ua = "X".repeat(400);
    for _ in 0..2 {
        let r = client
            .get(format!("http://{host}/api/v1/open_api/sub/{sub_token}"))
            .header("User-Agent", &long_ua)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
    }

    {
        let conn = pool.get().unwrap();
        let (cnt, ua_len): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), MAX(LENGTH(user_agent)) FROM subscription_pull_log WHERE subscription_id = ?1",
                rusqlite::params![sub_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(cnt, 1, "rapid pulls within 60s must be deduplicated");
        assert_eq!(ua_len, 256, "User-Agent must be truncated to 256 chars");
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn batch3_security_and_bug_fixes() {
    use flyx_common::crypto::{ws_auth_key_id, ws_auth_mac};

    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    // 1. Admin with password_changed_at == 0 must be rejected from /system-info?type=0
    {
        let conn = pool.get().unwrap();
        conn.execute("UPDATE \"user\" SET password_changed_at = 0 WHERE user = 'admin_user'", [])
            .unwrap();
    }
    let ws_secret_url = format!("ws://{host}/system-info?type=0&secret={admin_tok}");
    assert!(
        connect_async(ws_secret_url).await.is_err(),
        "admin with default password must not connect to WS via ?secret"
    );
    let mut auth_req = format!("ws://{host}/system-info?type=0")
        .into_client_request()
        .unwrap();
    auth_req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {admin_tok}")).unwrap(),
    );
    assert!(
        connect_async(auth_req).await.is_err(),
        "admin with default password must not connect to WS via Authorization header"
    );
    {
        let conn = pool.get().unwrap();
        conn.execute("UPDATE \"user\" SET password_changed_at = 1 WHERE user = 'admin_user'", [])
            .unwrap();
    }

    // 2. Node WS v2 handshake replay blocked + late CommandResponse does not zero traffic baseline
    let n1 = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "b3-n1", "serverIp": "203.0.113.101", "port": "29000-29050"}),
    )
    .await;
    let n1_id = n1["data"]["id"].as_i64().unwrap();
    let n2 = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "b3-n2", "serverIp": "203.0.113.102", "port": "29000-29050"}),
    )
    .await;
    let n2_id = n2["data"]["id"].as_i64().unwrap();

    let n1_secret = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({}))
        .await["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"].as_i64() == Some(n1_id))
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let challenge = fetch_agent_challenge(&host).await;
    let auth_ts = Utc::now().timestamp_millis();
    let key_id = ws_auth_key_id(&n1_secret);
    let auth_mac = ws_auth_mac(&n1_secret, auth_ts, &challenge);
    let build_v2_req = || {
        let mut r = format!("ws://{host}/system-info?type=1")
            .into_client_request()
            .unwrap();
        r.headers_mut().insert("x-ws-kdf", HeaderValue::from_static("v2"));
        r.headers_mut()
            .insert("x-node-key-id", HeaderValue::from_str(&key_id).unwrap());
        r.headers_mut()
            .insert("x-node-auth-ts", HeaderValue::from_str(&auth_ts.to_string()).unwrap());
        r.headers_mut()
            .insert("x-node-auth", HeaderValue::from_str(&auth_mac).unwrap());
        r.headers_mut()
            .insert("x-node-challenge", HeaderValue::from_str(&challenge).unwrap());
        r
    };

    let (node_ws, _) = connect_async(build_v2_req())
        .await
        .expect("initial v2 handshake must succeed");
    assert!(
        connect_async(build_v2_req()).await.is_err(),
        "replaying identical v2 handshake headers must be rejected"
    );

    let (mut ws_write, _ws_read) = node_ws.split();
    let v2_crypto = AesCrypto::new_ws_v2(&n1_secret).unwrap();
    let send_enc = |val: serde_json::Value| {
        let ts = Utc::now().timestamp_millis();
        let enc = v2_crypto
            .encrypt_with_aad(
                &serde_json::to_vec(&val).unwrap(),
                &ws_aad(WS_DIR_AGENT_TO_PANEL, ts),
            )
            .unwrap();
        serde_json::to_string(&EncryptedMessage {
            encrypted: true,
            data: enc,
            timestamp: ts,
        })
        .unwrap()
    };

    // Send genuine SystemInfo baseline
    ws_write
        .send(Message::Text(
            send_enc(json!({
                "uptime": 500,
                "bytes_received": 1_000_000,
                "bytes_transmitted": 2_000_000,
                "cpu_usage": 10.0,
                "memory_usage": 20.0,
                "disk_usage": 30.0
            })),
        ))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    // Send a late/unmatched CommandResponse; must NOT wipe node_traffic_baseline or corrupt samples
    ws_write
        .send(Message::Text(
            send_enc(json!({
                "type": "TcpPingResponse",
                "success": true,
                "message": "ok",
                "requestId": "late-expired-req-id"
            })),
        ))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    {
        let conn = pool.get().unwrap();
        let (in_b, out_b, up): (i64, i64, i64) = conn
            .query_row(
                "SELECT in_bytes, out_bytes, uptime FROM node_traffic_baseline WHERE node_id = ?1",
                rusqlite::params![n1_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((in_b, out_b, up), (1_000_000, 2_000_000, 500));
    }
    drop(ws_write);
    drop(_ws_read);
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 3. Multihop tunnel hopPath visibility + forward_update inIp preservation + batch_assign_user_tunnel preservation
    let tun = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({
            "name": "b3-multihop",
            "type": 2,
            "flow": 1,
            "inNodeId": [{"nodeId": n1_id}],
            "outNodeId": [{"nodeId": n2_id}]
        }),
    )
    .await;
    assert_eq!(tun["code"], 0, "create multihop tunnel failed: {tun}");

    let adm_vis = api_post(
        &client,
        &host,
        "/api/v1/tunnel/user/tunnel",
        Some(&admin_tok),
        json!({}),
    )
    .await;
    assert_eq!(adm_vis["code"], 0);
    let adm_mh = adm_vis["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "b3-multihop")
        .unwrap();
    assert_eq!(adm_mh["hopPath"], json!(["b3-n1", "b3-n2"]));
    let mh_tid = adm_mh["id"].as_i64().unwrap();

    // Create normal user & assign tunnel with custom quota/usage
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({
                "user": "b3bob",
                "pwd": "b3bob_password",
                "flow": 100,
                "num": 10,
                "expTime": 4102444800000_i64
            }),
        )
        .await["code"],
        0
    );
    let bob_tok = login_token(&client, &host, "b3bob", "b3bob_password").await;
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let bob_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "b3bob")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": bob_id, "tunnels": [{"tunnelId": mh_tid, "speedId": null}]}),
        )
        .await["code"],
        0
    );

    // Non-admin user/tunnel must return privacy-safe hopPath labels
    let bob_vis = api_post(
        &client,
        &host,
        "/api/v1/tunnel/user/tunnel",
        Some(&bob_tok),
        json!({}),
    )
    .await;
    let bob_mh = bob_vis["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"].as_i64() == Some(mh_tid))
        .unwrap();
    assert_eq!(bob_mh["hopPath"], json!(["入口", "出口"]));

    // Seed quota/usage on user_tunnel and re-run batch-assign; must preserve quota & usage
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE user_tunnel SET flow = 50, in_flow = 12345, exp_time = 4102444800000, num = 3 WHERE user_id = ?1 AND tunnel_id = ?2",
            rusqlite::params![bob_id, mh_tid],
        )
        .unwrap();
    }
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": bob_id, "tunnels": [{"tunnelId": mh_tid, "speedId": null}]}),
        )
        .await["code"],
        0
    );
    {
        let conn = pool.get().unwrap();
        let (flow, in_flow, exp_time, num): (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT flow, in_flow, exp_time, num FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
                rusqlite::params![bob_id, mh_tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!((flow, in_flow, exp_time, num), (50, 12345, 4102444800000, 3));
    }

    // Create forward with custom inIp, then update without inIp key -> must preserve inIp
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({
                "name": "preserve-ip",
                "tunnelId": mh_tid,
                "remoteAddr": "1.1.1.1:443",
                "inIp": "203.0.113.101"
            }),
        )
        .await["code"],
        0
    );
    let fwds = api_post(&client, &host, "/api/v1/forward/list", Some(&admin_tok), json!({})).await;
    let fid = fwds["data"][0]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/update",
            Some(&admin_tok),
            json!({
                "id": fid,
                "name": "preserve-ip-renamed",
                "tunnelId": mh_tid,
                "remoteAddr": "1.1.1.1:8443"
            }),
        )
        .await["code"],
        0
    );
    {
        let conn = pool.get().unwrap();
        let saved_in_ip: String = conn
            .query_row(
                "SELECT COALESCE(in_ip, '') FROM forward_port WHERE forward_id = ?1 AND hop_index = 0",
                rusqlite::params![fid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(saved_in_ip, "203.0.113.101");
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn batch4_consistency_and_hardening() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    // Create two nodes: one public visible, one hidden
    let n_vis = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "b4-vis", "serverIp": "203.0.113.51", "port": "29000-29050"}),
    )
    .await;
    let nid_vis = n_vis["data"]["id"].as_i64().unwrap();

    let n_hid = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "b4-hid", "serverIp": "203.0.113.52", "port": "29000-29050"}),
    )
    .await;
    let nid_hid = n_hid["data"]["id"].as_i64().unwrap();

    // Mark n_vis status_visible=1, n_hid status_visible=0, enable status page
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE node SET status_visible = 1 WHERE id = ?1",
            rusqlite::params![nid_vis],
        )
        .unwrap();
        conn.execute(
            "UPDATE node SET status_visible = 0 WHERE id = ?1",
            rusqlite::params![nid_hid],
        )
        .unwrap();
    }
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update",
            Some(&admin_tok),
            json!({"status_page_enabled": "true"}),
        )
        .await["code"],
        0
    );

    // 1. public_status_history downsampling & hidden node exclusion
    let now_ms = Utc::now().timestamp_millis();
    let bucket_base = (now_ms / 300_000) * 300_000 + 1_000;
    {
        let conn = pool.get().unwrap();
        for (offset, cpu) in [(0i64, 10.0f64), (30_000, 20.0), (60_000, 30.0)] {
            conn.execute(
                "INSERT INTO node_metric (node_id, timestamp, cpu_usage, memory_usage, disk_usage, load1, tcp_conns, udp_conns, net_in_speed, net_out_speed)
                 VALUES (?1, ?2, ?3, 40.0, 50.0, 0.5, 10, 2, 100, 200)",
                rusqlite::params![nid_vis, bucket_base + offset, cpu],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_metric (node_id, timestamp, cpu_usage, memory_usage, disk_usage, load1, tcp_conns, udp_conns, net_in_speed, net_out_speed)
                 VALUES (?1, ?2, 99.0, 99.0, 99.0, 9.9, 99, 99, 999, 999)",
                rusqlite::params![nid_hid, bucket_base + offset],
            )
            .unwrap();
        }
    }

    let hid_hist: Value = client
        .get(format!(
            "http://{host}/api/v1/public/status/history?range=24h&node={nid_hid}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hid_hist["code"], 404);

    let vis_hist: Value = client
        .get(format!(
            "http://{host}/api/v1/public/status/history?range=24h&node={nid_vis}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vis_hist["code"], 0, "vis_hist failed: {vis_hist}");
    let metrics_arr = vis_hist["data"]["points"].as_array().unwrap();
    assert_eq!(
        metrics_arr.len(),
        1,
        "3 samples in the same 300s bucket should downsample into 1 bucket: {vis_hist}"
    );
    let avg_cpu = metrics_arr[0]["cpu"].as_f64().unwrap();
    assert!((avg_cpu - 20.0).abs() < 0.01, "expected avg cpu 20.0, got {avg_cpu}");

    let all_hist: Value = client
        .get(format!(
            "http://{host}/api/v1/public/status/history?range=24h"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all_hist["code"], 0);
    let all_metrics = all_hist["data"]["points"].as_array().unwrap();
    assert_eq!(all_metrics.len(), 1);
    let all_avg_cpu = all_metrics[0]["cpu"].as_f64().unwrap();
    assert!(
        (all_avg_cpu - 20.0).abs() < 0.01,
        "hidden node metrics must be excluded from global history, got {all_avg_cpu}"
    );

    // 2. Create two tunnels, non-admin user bob, forwards on both tunnels
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/create",
            Some(&admin_tok),
            json!({
                "name": "b4-t1",
                "type": 1,
                "protocol": "tcp",
                "flow": 1,
                "inNodeId": [{"nodeId": nid_vis, "protocol": "tcp"}]
            }),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/create",
            Some(&admin_tok),
            json!({
                "name": "b4-t2",
                "type": 1,
                "protocol": "tcp",
                "flow": 1,
                "inNodeId": [{"nodeId": nid_hid, "protocol": "tcp"}]
            }),
        )
        .await["code"],
        0
    );
    let tunnels = api_post(&client, &host, "/api/v1/tunnel/list", Some(&admin_tok), json!({})).await;
    let tid1 = tunnels["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "b4-t1")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let tid2 = tunnels["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "b4-t2")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "b4_bob", "pwd": "BobPassword!99", "roleId": 1, "flow": 100, "num": 10, "status": 1}),
        )
        .await["code"],
        0
    );
    let bob_tok = login_token(&client, &host, "b4_bob", "BobPassword!99").await;
    let bob_id = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({}))
        .await["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "b4_bob")
        .unwrap()["id"]
        .as_i64()
        .unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({
                "userId": bob_id,
                "tunnels": [{"tunnelId": tid1, "speedId": null}, {"tunnelId": tid2, "speedId": null}]
            }),
        )
        .await["code"],
        0
    );

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "b4-f1", "tunnelId": tid1, "remoteAddr": "1.1.1.1:443"}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "b4-f2", "tunnelId": tid2, "remoteAddr": "1.0.0.1:443"}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "b4-f3-manual", "tunnelId": tid1, "remoteAddr": "1.1.1.1:8443"}),
        )
        .await["code"],
        0
    );
    let fwds = api_post(&client, &host, "/api/v1/forward/list", Some(&admin_tok), json!({})).await;
    let f1_id = fwds["data"].as_array().unwrap().iter().find(|f| f["name"] == "b4-f1").unwrap()["id"].as_i64().unwrap();
    let f2_id = fwds["data"].as_array().unwrap().iter().find(|f| f["name"] == "b4-f2").unwrap()["id"].as_i64().unwrap();
    let f3_id = fwds["data"].as_array().unwrap().iter().find(|f| f["name"] == "b4-f3-manual").unwrap()["id"].as_i64().unwrap();

    // Assign both quota-paused forwards to bob, and manually pause a
    // third forward on the reset tunnel via the real API path.
    let ut1_id: i64;
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET user_id = ?1, user_name = 'b4_bob', status = 0, paused_reason = 'quota' WHERE id IN (?2, ?3)",
            rusqlite::params![bob_id, f1_id, f2_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET user_id = ?1, user_name = 'b4_bob' WHERE id = ?2",
            rusqlite::params![bob_id, f3_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE user_tunnel SET flow = 1, in_flow = 2000000000 WHERE user_id = ?1",
            rusqlite::params![bob_id],
        )
        .unwrap();
        ut1_id = conn
            .query_row(
                "SELECT id FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
                rusqlite::params![bob_id, tid1],
                |r| r.get(0),
            )
            .unwrap();
    }

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/pause",
            Some(&bob_tok),
            json!({"id": f3_id}),
        )
        .await["code"],
        0
    );
    {
        let conn = pool.get().unwrap();
        let reason: String = conn
            .query_row(
                "SELECT paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![f3_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(reason, "manual");
    }

    // 3. user_reset_flow(type=2) must ONLY reset tid1 & restore f1_id, leaving tid2 & f2_id untouched
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/reset",
            Some(&admin_tok),
            json!({"id": ut1_id, "type": 2}),
        )
        .await["code"],
        0
    );
    {
        let conn = pool.get().unwrap();
        let f1_status: i32 = conn
            .query_row("SELECT status FROM forward WHERE id = ?1", rusqlite::params![f1_id], |r| r.get(0))
            .unwrap();
        let f2_status: i32 = conn
            .query_row("SELECT status FROM forward WHERE id = ?1", rusqlite::params![f2_id], |r| r.get(0))
            .unwrap();
        let ut1_in: i64 = conn
            .query_row("SELECT in_flow FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2", rusqlite::params![bob_id, tid1], |r| r.get(0))
            .unwrap();
        let ut2_in: i64 = conn
            .query_row("SELECT in_flow FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2", rusqlite::params![bob_id, tid2], |r| r.get(0))
            .unwrap();
        assert_eq!(ut1_in, 0);
        assert_eq!(ut2_in, 2_000_000_000);
        let f1_reason: String = conn
            .query_row("SELECT paused_reason FROM forward WHERE id = ?1", rusqlite::params![f1_id], |r| r.get(0))
            .unwrap();
        let f3_status: i32 = conn
            .query_row("SELECT status FROM forward WHERE id = ?1", rusqlite::params![f3_id], |r| r.get(0))
            .unwrap();
        let f3_reason: String = conn
            .query_row("SELECT paused_reason FROM forward WHERE id = ?1", rusqlite::params![f3_id], |r| r.get(0))
            .unwrap();
        assert_eq!(f1_status, 1, "quota-paused forward on reset tunnel must be restored");
        assert_eq!(f1_reason, "", "restored forward clears its pause reason");
        assert_eq!(f2_status, 0, "forward on other tunnel must stay paused");
        assert_eq!(f3_status, 0, "manually paused forward must stay paused after reset");
        assert_eq!(f3_reason, "manual");

        // Missing user_tunnel grant is a revoked authorization, not
        // "no restriction": reset must not restore a quota-paused forward
        // on a tunnel the user no longer has a grant row for.
        conn.execute(
            "INSERT INTO \"user\" (user, pwd, role_id, created_time, status, flow)
             VALUES ('b4_carol', 'x', 1, 0, 1, 0)",
            [],
        )
        .unwrap();
        let carol_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
             VALUES (?1, 'b4_carol', 'b4-f4-revoked', ?2, '1.1.1.1:9443', 0, 0, 0, 'quota')",
            rusqlite::params![carol_id, tid1],
        )
        .unwrap();
        let f4_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
             VALUES (?1, ?2, 29999, 0, '1.1.1.1:443')",
            rusqlite::params![f4_id, nid_vis],
        )
        .unwrap();
        drop(conn);
        assert_eq!(
            api_post(
                &client,
                &host,
                "/api/v1/user/reset",
                Some(&admin_tok),
                json!({"id": carol_id, "type": 1}),
            )
            .await["code"],
            0
        );
        let conn = pool.get().unwrap();
        let (f4_status, f4_reason): (i32, String) = conn
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![f4_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(f4_status, 0, "reset must not restore forward with revoked tunnel grant");
        assert_eq!(f4_reason, "quota");
        conn.execute("DELETE FROM forward_port WHERE forward_id = ?1", rusqlite::params![f4_id]).unwrap();
        conn.execute("DELETE FROM forward WHERE id = ?1", rusqlite::params![f4_id]).unwrap();
        conn.execute("DELETE FROM \"user\" WHERE id = ?1", rusqlite::params![carol_id]).unwrap();
    }

    // 4. forward_diagnose: non-admin paused forward rejection, quota rejection, and rate limit
    let diag_paused = api_post(
        &client,
        &host,
        "/api/v1/forward/diagnose",
        Some(&bob_tok),
        json!({"forwardId": f2_id}),
    )
    .await;
    assert_ne!(diag_paused["code"], 0);
    assert_ne!(diag_paused["code"], 429);

    // Exhaust user quota & verify diagnose blocks before probing
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE \"user\" SET flow = 1, in_flow = 2000000000 WHERE id = ?1",
            rusqlite::params![bob_id],
        )
        .unwrap();
    }
    let diag_quota = api_post(
        &client,
        &host,
        "/api/v1/forward/diagnose",
        Some(&bob_tok),
        json!({"forwardId": f1_id}),
    )
    .await;
    assert_ne!(diag_quota["code"], 0);
    assert_ne!(diag_quota["code"], 429);

    // 2 calls already made; make 8 more (total 10 allowed per 60s), then 11th must return 429
    for _ in 0..8 {
        let r = api_post(
            &client,
            &host,
            "/api/v1/forward/diagnose",
            Some(&bob_tok),
            json!({"forwardId": f1_id}),
        )
        .await;
        assert_ne!(r["code"], 429);
    }
    let diag_rl = api_post(
        &client,
        &host,
        "/api/v1/forward/diagnose",
        Some(&bob_tok),
        json!({"forwardId": f1_id}),
    )
    .await;
    assert_eq!(diag_rl["code"], 429, "11th diagnose call must hit rate limit: {diag_rl}");

    // 5. backup_import bumps password_changed_at and invalidates pre-import user tokens
    let before_pkg = api_post(&client, &host, "/api/v1/user/package", Some(&bob_tok), json!({})).await;
    assert_eq!(before_pkg["code"], 0);

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/backup/import",
            Some(&admin_tok),
            json!({
                "types": ["users"],
                "confirmSensitive": true,
                "users": [{
                    "id": bob_id,
                    "user": "b4_bob",
                    "pwd": "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
                    "roleId": 1,
                    "flow": 100,
                    "num": 10,
                    "status": 1
                }]
            }),
        )
        .await["code"],
        0
    );

    let resp_after_import =
        api_post(&client, &host, "/api/v1/user/package", Some(&bob_tok), json!({})).await;
    assert_eq!(
        resp_after_import["code"],
        401,
        "pre-import token must be rejected after backup_import bumps password_changed_at: {resp_after_import}"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn security_hardening_login_ticket_and_install() {
    let (host, client, shutdown_tx, _pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    // Password policy and case-insensitive username uniqueness.
    let short_pwd = api_post(
        &client,
        &host,
        "/api/v1/user/create",
        Some(&admin_tok),
        json!({"user": "shortpw", "pwd": "short"}),
    )
    .await;
    assert_ne!(short_pwd["code"], 0, "short passwords must be rejected");

    let created = api_post(
        &client,
        &host,
        "/api/v1/user/create",
        Some(&admin_tok),
        json!({"user": "CaseUser", "pwd": "CasePass123"}),
    )
    .await;
    assert_eq!(created["code"], 0);
    let dup = api_post(
        &client,
        &host,
        "/api/v1/user/create",
        Some(&admin_tok),
        json!({"user": "caseuser", "pwd": "CasePass123"}),
    )
    .await;
    assert_ne!(dup["code"], 0, "usernames must be unique case-insensitively");

    let audit = api_post(
        &client,
        &host,
        "/api/v1/system/audit",
        Some(&admin_tok),
        json!({"limit": 100}),
    )
    .await;
    assert_eq!(audit["code"], 0);
    let actions: Vec<&str> = audit["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["action"].as_str())
        .collect();
    assert!(actions.contains(&"login.success"), "login audit missing: {actions:?}");
    assert!(actions.contains(&"user.create"), "user.create audit missing: {actions:?}");

    // Disabling and re-enabling an account must invalidate tokens issued before.
    let case_tok = login_token(&client, &host, "CaseUser", "CasePass123").await;
    // Current-password checks in updatePassword must reject weak new passwords.
    let weak_update = api_post(
        &client,
        &host,
        "/api/v1/user/updatePassword",
        Some(&case_tok),
        json!({"currentPassword": "CasePass123", "newPassword": "short"}),
    )
    .await;
    assert_ne!(weak_update["code"], 0);

    // Login attempts are reserved atomically before bcrypt; after five
    // failed attempts for one exact username the next must be throttled.
    for _ in 0..5 {
        let failed = api_post(
            &client,
            &host,
            "/api/v1/user/login",
            None,
            json!({"username": "ghost_user", "password": "wrong_password"}),
        )
        .await;
        assert_ne!(failed["code"], 429);
    }
    let throttled = api_post(
        &client,
        &host,
        "/api/v1/user/login",
        None,
        json!({"username": "ghost_user", "password": "wrong_password"}),
    )
    .await;
    assert_eq!(throttled["code"], 429);

    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let case_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "CaseUser")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/update",
            Some(&admin_tok),
            json!({"id": case_id, "status": 0}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/update",
            Some(&admin_tok),
            json!({"id": case_id, "status": 1}),
        )
        .await["code"],
        0
    );
    let pkg = api_post(&client, &host, "/api/v1/user/package", Some(&case_tok), json!({})).await;
    assert_eq!(pkg["code"], 401, "pre-disable token must not revive after re-enable");

    // Admin WebSocket must require a one-time ticket, even with a valid JWT.
    let ws_secret = format!("ws://{host}/system-info?type=0&secret={admin_tok}");
    assert!(connect_async(ws_secret).await.is_err());
    let mut auth_req = format!("ws://{host}/system-info?type=0")
        .into_client_request()
        .unwrap();
    auth_req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {admin_tok}")).unwrap(),
    );
    assert!(connect_async(auth_req).await.is_err());
    let ticket_res = api_post(&client, &host, "/api/v1/ws/ticket", Some(&admin_tok), json!({})).await;
    assert_eq!(ticket_res["code"], 0);
    let ticket = ticket_res["data"]["ticket"].as_str().unwrap();
    let (admin_ws, _) = connect_async(format!("ws://{host}/system-info?type=0&ticket={ticket}"))
        .await
        .expect("ticket-based admin WebSocket must connect");
    drop(admin_ws);

    // Non-loopback plaintext panels must not be used for agent installation.
    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "install-node", "serverIp": "203.0.113.77", "port": "30000-30010"}),
    )
    .await;
    let node_id = node["data"]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update-single",
            Some(&admin_tok),
            json!({"name": "ip", "value": "http://example.com"}),
        )
        .await["code"],
        0
    );
    let insecure_install = api_post(
        &client,
        &host,
        "/api/v1/node/install",
        Some(&admin_tok),
        json!({"id": node_id}),
    )
    .await;
    assert_ne!(insecure_install["code"], 0);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn node_secret_rotation_invalidates_old_v2_handshake() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;
    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "rotate-node", "serverIp": "203.0.113.88", "port": "31000-31010"}),
    )
    .await;
    let node_id = node["data"]["id"].as_i64().unwrap();
    let old_secret = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({}))
        .await["data"][0]["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let rotated = api_post(
        &client,
        &host,
        "/api/v1/node/rotate-secret",
        Some(&admin_tok),
        json!({"id": node_id}),
    )
    .await;
    assert_eq!(rotated["code"], 0);
    let new_secret = rotated["data"]["secret"].as_str().unwrap().to_string();
    assert_ne!(new_secret, old_secret);

    assert!(
        connect_async(build_v2_agent_request(&host, &old_secret).await)
            .await
            .is_err(),
        "old node secret must stop working after rotation"
    );
    let (ws, _) = connect_async(build_v2_agent_request(&host, &new_secret).await)
        .await
        .expect("new node secret must be accepted");
    drop(ws);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn pending_teardown_cleans_old_agent_after_external_switch() {
    let (host, client, shutdown_tx) = spawn_test_server().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;
    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "teardown-node", "serverIp": "203.0.113.89", "port": "31000-31010"}),
    )
    .await;
    let node_id = node["data"]["id"].as_i64().unwrap();
    let old_secret = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({}))
        .await["data"][0]["secret"]
        .as_str()
        .unwrap()
        .to_string();

    // Switching to external while offline records a pending teardown
    // tombstone (the online path clears rules synchronously).
    let switched = api_post(
        &client,
        &host,
        "/api/v1/node/update",
        Some(&admin_tok),
        json!({
            "id": node_id,
            "name": "teardown-node",
            "serverIp": "203.0.113.89",
            "external": true
        }),
    )
    .await;
    assert_eq!(switched["code"], 0, "{switched}");
    let _ = api_post(
        &client,
        &host,
        "/api/v1/config/update-single",
        Some(&admin_tok),
        json!({"name": "ip", "value": "https://panel.example.com"}),
    )
    .await;

    // The old agent reconnects with its old secret and receives only
    // the teardown sequence (no normal node session is granted).
    let agent = connect_mock_agent(&host, &old_secret).await;
    for _ in 0..50 {
        if agent.has_command("KernelMuxApply", |_| true) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(agent.has_command("NftForwardClear", |_| true));
    assert!(agent.has_command("FirewallClear", |_| true));
    assert!(agent.has_command(
        "KernelMuxApply",
        |c| c.data.get("enabled").and_then(|v| v.as_bool()) == Some(false)
    ));
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    // Tombstone cleared: a second reconnect with the old secret is refused.
    assert!(
        connect_async(build_v2_agent_request(&host, &old_secret).await)
            .await
            .is_err(),
        "old secret must be rejected after pending teardown completed"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn cookie_session_csrf_and_logout_revocation() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let base = format!("http://{host}");

    // Login must set an HttpOnly cookie.
    let login_resp = client
        .post(format!("{base}/api/v1/user/login"))
        .json(&json!({"username": "admin_user", "password": "admin_user"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("flyx_session="))
        .expect("login must set flyx_session cookie")
        .to_string();
    assert!(set_cookie.contains("HttpOnly"), "cookie not HttpOnly: {set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie SameSite missing: {set_cookie}");
    let cookie = set_cookie.split(';').next().unwrap().to_string();
    let token = cookie.strip_prefix("flyx_session=").unwrap().to_string();
    let login_body: Value = login_resp.json().await.unwrap();
    assert!(
        login_body["data"].get("token").is_none(),
        "login response must not expose session token: {login_body}"
    );

    // A request with only the HttpOnly cookie authenticates.
    let cookie_only_body: Value = client
        .post(format!("{base}/api/v1/node/list"))
        .header("Cookie", &cookie)
        .header("Origin", base.clone())
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cookie_only_body["code"], 0, "cookie-only request failed: {cookie_only_body}");

    // Cookie-authenticated mutating API rejects a cross-site browser request.
    let csrf_body: Value = client
        .post(format!("{base}/api/v1/node/create"))
        .header("Cookie", &cookie)
        .header("Origin", "http://evil.example")
        .header("Sec-Fetch-Site", "cross-site")
        .json(&json!({"name": "csrf", "serverIp": "203.0.113.3"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(csrf_body["code"], 403, "cross-site cookie mutation must be blocked: {csrf_body}");

    // Same-origin cookie request is allowed.
    let same_origin_body: Value = client
        .post(format!("{base}/api/v1/node/create"))
        .header("Cookie", &cookie)
        .header("Origin", base.clone())
        .json(&json!({"name": "oknode", "serverIp": "203.0.113.4"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(same_origin_body["code"], 0, "same-origin cookie mutation should work: {same_origin_body}");

    // Explicit Authorization still works for non-browser clients and is exempt from CSRF.
    let header_body: Value = client
        .post(format!("{base}/api/v1/node/list"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Origin", "http://evil.example")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(header_body["code"], 0, "Authorization header compatibility broken: {header_body}");

    // Logout bumps token_version, clears the cookie, and revokes the old JWT cookie.
    let logout_resp = client
        .post(format!("{base}/api/v1/user/logout"))
        .header("Cookie", &cookie)
        .header("Origin", base.clone())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let clear_cookie = logout_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("flyx_session="))
        .expect("logout must clear cookie")
        .to_string();
    assert!(clear_cookie.contains("Max-Age=0"), "logout cookie not expired: {clear_cookie}");

    let after_logout: Value = client
        .post(format!("{base}/api/v1/node/list"))
        .header("Cookie", &cookie)
        .header("Origin", base.clone())
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_logout["code"], 401, "old cookie token must be revoked: {after_logout}");

    let after_logout_header: Value = api_post(&client, &host, "/api/v1/node/list", Some(&token), json!({})).await;
    assert_eq!(after_logout_header["code"], 401, "old bearer token must be revoked after logout");

    // Password change also revokes sessions.
    let (_, tok2) = login_session(&client, &host, "admin_user", "admin_user").await;
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/updatePassword",
            Some(&tok2),
            json!({"currentPassword": "admin_user", "newPassword": "new_strong_password_123"}),
        )
        .await["code"],
        0
    );
    let old_after_pw = api_post(&client, &host, "/api/v1/user/package", Some(&tok2), json!({})).await;
    assert_eq!(old_after_pw["code"], 401);

    let _ = pool;
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn cookie_session_allows_configured_cors_origin() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let base = format!("http://{host}");

    // Default configuration rejects cross-origin cookie writes; an explicitly
    // configured CORS origin (used by WebView/desktop clients) is allowed.
    let login_resp = client
        .post(format!("{base}/api/v1/user/login"))
        .json(&json!({"username": "admin_user", "password": "admin_user"}))
        .send()
        .await
        .unwrap();
    let cookie = login_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("flyx_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_body: Value = login_resp.json().await.unwrap();
    assert!(
        login_body["data"].get("token").is_none(),
        "login response must not expose session token: {login_body}"
    );

    let blocked: Value = client
        .post(format!("{base}/api/v1/node/list"))
        .header("Cookie", &cookie)
        .header("Origin", "http://webview.local")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blocked["code"], 403);

    // Simulate the same request with the allowed CORS list by rebuilding the
    // router in this isolated in-memory pool.
    let (pool2, jwt_secret) = flyx_panel::db::init_memory_pool("test-jwt-secret").unwrap();
    let cfg = PanelConfig {
        addr: "127.0.0.1:0".into(),
        db_path: PathBuf::from(":memory:"),
        jwt_secret: jwt_secret.clone(),
        frontend_dir: PathBuf::from("/nonexistent-frontend"),
        builtin_status_theme_dir: PathBuf::from("/nonexistent-theme"),
        status_themes_dir: PathBuf::from("/nonexistent-themes"),
        version: "4.0.0-test".into(),
        agent_bin_dir: PathBuf::from("/nonexistent-bin"),
        trusted_proxies: vec![
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ],
        cors_allowed_origins: vec!["http://webview.local".into()],
    };
    let (tx, rx) = watch::channel(false);
    let (router, _state) = build_app_with_pool(cfg, pool2, jwt_secret, rx);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let cors_host = format!("http://127.0.0.1:{}", addr.port());
    let login_allowed = client
        .post(format!("{cors_host}/api/v1/user/login"))
        .json(&json!({"username": "admin_user", "password": "admin_user"}))
        .send()
        .await
        .unwrap();
    let allowed_cookie = login_allowed
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("flyx_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let allowed: Value = client
        .post(format!("{cors_host}/api/v1/node/list"))
        .header("Cookie", &allowed_cookie)
        .header("Origin", "http://webview.local")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(allowed["code"], 0);
    let _ = pool;
    let _ = tx;
    let _ = shutdown_tx;
}

/// Every status theme (builtin, third-party live and admin preview) is
/// served in the sandboxed opaque origin with a host-bound CSP; none may
/// carry panel-origin cookies/storage or exfiltrate to arbitrary hosts.
#[tokio::test]
async fn status_theme_csp_builtin_unsandboxed_third_party_sandboxed() {
    let root = std::env::temp_dir().join(format!(
        "flyx-status-csp-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let builtin_dir = root.join("builtin");
    let themes_dir = root.join("themes");
    let demo_dir = themes_dir.join("demo");
    std::fs::create_dir_all(&builtin_dir).unwrap();
    std::fs::create_dir_all(&demo_dir).unwrap();
    std::fs::write(builtin_dir.join("index.html"), "<html>builtin</html>").unwrap();
    std::fs::write(demo_dir.join("index.html"), "<html>demo</html>").unwrap();
    std::fs::write(
        demo_dir.join("theme.json"),
        br#"{"name":"Demo","short":"demo","version":"1"}"#,
    )
    .unwrap();

    let (host, client, shutdown_tx, _pool) =
        spawn_test_server_with_theme_dirs(builtin_dir, themes_dir).await;
    let tok = login_token(&client, &host, "admin_user", "admin_user").await;
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/config/update-single",
            Some(&tok),
            json!({"name": "status_page_enabled", "value": "true"}),
        )
        .await["code"],
        0
    );

    let csp_of = |resp: &reqwest::Response| {
        resp.headers()
            .get(reqwest::header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };

    // Live builtin (default selection): sandboxed host-bound CSP.
    let resp = client
        .get(format!("http://{host}/status/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let csp = csp_of(&resp);
    assert!(csp.contains("sandbox allow-scripts"), "builtin sandboxed: {csp}");
    assert!(!csp.contains("allow-same-origin"), "builtin opaque: {csp}");
    assert!(csp.contains(&format!("http://{host}")), "host-bound CSP: {csp}");
    assert!(resp.text().await.unwrap().contains("builtin"));

    // Admin preview of the builtin: same sandbox.
    let resp = client
        .get(format!("http://{host}/status-preview/default/"))
        .header("Authorization", &tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let csp = csp_of(&resp);
    assert!(csp.contains("sandbox allow-scripts"), "builtin preview sandboxed: {csp}");
    assert!(!csp.contains("allow-same-origin"), "builtin preview opaque: {csp}");

    // Admin preview of a third-party theme: sandboxed, no same-origin.
    let resp = client
        .get(format!("http://{host}/status-preview/demo/"))
        .header("Authorization", &tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let csp = csp_of(&resp);
    assert!(csp.contains("sandbox allow-scripts"), "demo preview sandboxed: {csp}");
    assert!(!csp.contains("allow-same-origin"), "demo preview opaque: {csp}");

    // Selecting the third-party theme sandboxes the live page too.
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/status-theme/select",
            Some(&tok),
            json!({"short": "demo"}),
        )
        .await["code"],
        0
    );
    let resp = client
        .get(format!("http://{host}/status/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let csp = csp_of(&resp);
    assert!(csp.contains("sandbox allow-scripts"), "live demo sandboxed: {csp}");
    assert!(!csp.contains("allow-same-origin"), "live demo opaque: {csp}");
    assert!(resp.text().await.unwrap().contains("demo"));

    // Back to the builtin: panel CSP again (fallback/selection both
    // resolve the kind from the theme actually served).
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/status-theme/select",
            Some(&tok),
            json!({"short": "default"}),
        )
        .await["code"],
        0
    );
    let resp = client
        .get(format!("http://{host}/status/"))
        .send()
        .await
        .unwrap();
    let csp = csp_of(&resp);
    assert!(csp.contains("sandbox allow-scripts"));
    assert!(!csp.contains("allow-same-origin"));

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn subscription_credentials_encrypted_at_rest_and_backup_roundtrip() {
    let (host_a, client_a, sd_a, pool_a) = spawn_test_server_with_pool().await;
    let tok_a = login_token(&client_a, &host_a, "admin_user", "admin_user").await;

    let created = api_post(
        &client_a,
        &host_a,
        "/api/v1/subscription/save",
        Some(&tok_a),
        json!({"name": "enc-sub", "sourceAll": false, "enabled": true}),
    )
    .await;
    assert_eq!(created["code"], 0, "{created}");
    let sub_id = created["data"]["id"].as_i64().unwrap();
    let plain_token = created["data"]["token"].as_str().unwrap().to_string();
    let plain_uuid = created["data"]["uuid"].as_str().unwrap().to_string();
    let plain_password = created["data"]["password"].as_str().unwrap().to_string();
    assert!(!plain_token.is_empty() && !plain_uuid.is_empty() && !plain_password.is_empty());

    let read_stored = |pool: &flyx_panel::db::DbPool| -> (String, String, String) {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT token, uuid, password FROM subscription WHERE id = ?1",
                rusqlite::params![sub_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    };
    let (stored_token, stored_uuid, stored_password) = read_stored(&pool_a);
    for (stored, plain) in [
        (&stored_token, &plain_token),
        (&stored_uuid, &plain_uuid),
        (&stored_password, &plain_password),
    ] {
        assert!(stored.starts_with("enc2:"), "credential not encrypted: {stored}");
        assert!(!stored.contains(plain.as_str()), "plaintext leaked in storage: {stored}");
    }
    assert_ne!(stored_token, plain_token);
    assert_ne!(stored_uuid, plain_uuid);
    assert_ne!(stored_password, plain_password);

    // List/API responses decrypt back to the original plaintext.
    let listed = api_post(
        &client_a,
        &host_a,
        "/api/v1/subscription/list",
        Some(&tok_a),
        json!({}),
    )
    .await;
    let item = listed["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["id"].as_i64() == Some(sub_id))
        .unwrap()
        .clone();
    assert_eq!(item["token"], plain_token);
    assert_eq!(item["uuid"], plain_uuid);
    assert_eq!(item["password"], plain_password);
    assert_eq!(item["path"], format!("/api/v1/open_api/sub/{plain_token}"));

    // The public subscription endpoint still resolves the plaintext token
    // through the deterministic encrypted lookup.
    let open = client_a
        .get(format!("http://{host_a}/api/v1/open_api/sub/{plain_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(open.status(), reqwest::StatusCode::OK);

    // Plaintext export still masks subscription credentials (decrypted
    // before masking, never leaking ciphertext or plaintext).
    let plain_export: Value = client_a
        .post(format!("http://{host_a}/api/v1/backup/export"))
        .header("Authorization", &tok_a)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let masked_sub = plain_export["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_i64() == Some(sub_id))
        .unwrap();
    assert_eq!(masked_sub["token"], "********");
    assert_eq!(masked_sub["uuid"], "********");
    assert_eq!(masked_sub["password"], "********");
    assert!(!plain_export.to_string().contains(&plain_token));
    assert!(!plain_export.to_string().contains("enc2:"));

    // Encrypted backup decrypts to plaintext for portability; importing it
    // onto another panel re-encrypts under that panel's master key.
    let envelope: Value = client_a
        .post(format!("http://{host_a}/api/v1/backup/export"))
        .header("Authorization", &tok_a)
        .json(&json!({"password": "backup-pass-123"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(envelope["format"], "flyx-backup-encrypted");
    let env: flyx_common::crypto::BackupEnvelope = serde_json::from_value(envelope.clone()).unwrap();
    let plain = flyx_common::crypto::decrypt_backup(&env, "backup-pass-123").unwrap();
    let plain_json: Value = serde_json::from_slice(&plain).unwrap();
    let exported_sub = plain_json["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_i64() == Some(sub_id))
        .unwrap();
    assert_eq!(exported_sub["token"], plain_token);
    assert_eq!(exported_sub["uuid"], plain_uuid);
    assert_eq!(exported_sub["password"], plain_password);

    let (host_b, client_b, sd_b, pool_b) = spawn_test_server_with_pool().await;
    let tok_b = login_token(&client_b, &host_b, "admin_user", "admin_user").await;
    let mut import_body = envelope.clone();
    import_body["password"] = json!("backup-pass-123");
    import_body["confirmSensitive"] = json!(true);
    let imported = api_post(
        &client_b,
        &host_b,
        "/api/v1/backup/import",
        Some(&tok_b),
        import_body,
    )
    .await;
    assert_eq!(imported["code"], 0, "{imported}");
    let (b_token, b_uuid, b_password) = read_stored(&pool_b);
    assert!(b_token.starts_with("enc2:") && b_uuid.starts_with("enc2:") && b_password.starts_with("enc2:"));
    let list_b = api_post(
        &client_b,
        &host_b,
        "/api/v1/subscription/list",
        Some(&tok_b),
        json!({}),
    )
    .await;
    let item_b = list_b["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["id"].as_i64() == Some(sub_id))
        .unwrap();
    assert_eq!(item_b["token"], plain_token);
    assert_eq!(item_b["uuid"], plain_uuid);
    assert_eq!(item_b["password"], plain_password);

    // Reset rotates and stores new ciphertext; old token stops resolving.
    let reset = api_post(
        &client_a,
        &host_a,
        "/api/v1/subscription/reset",
        Some(&tok_a),
        json!({"id": sub_id}),
    )
    .await;
    assert_eq!(reset["code"], 0, "{reset}");
    let new_token = reset["data"]["token"].as_str().unwrap().to_string();
    assert_ne!(new_token, plain_token);
    let (rotated_stored, _, _) = read_stored(&pool_a);
    assert!(rotated_stored.starts_with("enc2:"));
    assert_ne!(rotated_stored, stored_token);
    assert_eq!(
        client_a
            .get(format!("http://{host_a}/api/v1/open_api/sub/{plain_token}"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::NOT_FOUND
    );
    assert_eq!(
        client_a
            .get(format!("http://{host_a}/api/v1/open_api/sub/{new_token}"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    let _ = sd_a.send(true);
    let _ = sd_b.send(true);
}


#[tokio::test]
async fn forward_unblock_race_rechecks_db_after_agent_command() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "race-node", "serverIp": "203.0.113.77", "port": "29500-29550"}),
    )
    .await;
    assert_eq!(node["code"], 0);
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    // Simulate a concurrent manual pause landing while an unblock command
    // is in flight: the hook flips DB to paused/manual before the agent
    // replies to NftForwardSetBlocked(blocked=false).
    let race_fid: Arc<Mutex<Option<i64>>> = Arc::new(Mutex::new(None));
    let raced = Arc::new(AtomicBool::new(false));
    let hook_fid = race_fid.clone();
    let hook_raced = raced.clone();
    let hook_pool = pool.clone();
    let hook: MockCommandHook = Arc::new(move |cmd: &WsCommand| {
        if cmd.r#type != "NftForwardSetBlocked"
            || cmd.data.get("blocked").and_then(|v| v.as_bool()) != Some(false)
        {
            return;
        }
        if hook_raced.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(fid) = *hook_fid.lock().unwrap() else {
            return;
        };
        let conn = hook_pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual', updated_time = ?1 WHERE id = ?2",
            rusqlite::params![Utc::now().timestamp_millis(), fid],
        )
        .unwrap();
    });
    let agent = connect_mock_agent_with_hook(&host, &secret, Some(hook)).await;

    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "race-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();
    let fwd = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&admin_tok),
        json!({"name": "race-fwd", "tunnelId": tid, "remoteAddr": "198.51.100.9:443"}),
    )
    .await;
    assert_eq!(fwd["code"], 0, "{fwd}");
    let (fid, port, admin_id): (i64, i64, i64) = {
        let conn = pool.get().unwrap();
        let fid: i64 = conn
            .query_row(
                "SELECT id FROM forward WHERE name = 'race-fwd'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let port: i64 = conn
            .query_row(
                "SELECT port FROM forward_port WHERE forward_id = ?1",
                rusqlite::params![fid],
                |r| r.get(0),
            )
            .unwrap();
        let admin_id: i64 = conn
            .query_row("SELECT id FROM \"user\" WHERE user = 'admin_user'", [], |r| r.get(0))
            .unwrap();
        (fid, port, admin_id)
    };
    *race_fid.lock().unwrap() = Some(fid);

    let last_blocked = || -> Option<bool> {
        agent
            .commands
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|c| {
                c.r#type == "NftForwardSetBlocked"
                    && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
            })
            .and_then(|c| c.data.get("blocked").and_then(|v| v.as_bool()))
    };
    let assert_paused_manual_reblocked = || {
        let conn = pool.get().unwrap();
        let (status, reason): (i32, String) = conn
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, 0, "raced manual pause must survive");
        assert_eq!(reason, "manual", "raced manual pause reason must survive");
        drop(conn);
        assert_eq!(
            last_blocked(),
            Some(true),
            "stale unblock must be followed by a re-block; commands: {:?}",
            agent
                .commands
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.r#type == "NftForwardSetBlocked")
                .map(|c| (c.data.get("port").clone(), c.data.get("blocked").clone()))
                .collect::<Vec<_>>()
        );
    };

    // 1. Single resume race.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![fid],
        )
        .unwrap();
    }
    raced.store(false, Ordering::SeqCst);
    let res = api_post(
        &client,
        &host,
        "/api/v1/forward/resume",
        Some(&admin_tok),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(res["code"], 0, "{res}");
    assert!(raced.load(Ordering::SeqCst), "hook must have raced the resume unblock");
    assert_paused_manual_reblocked();

    // 2. Admin flow reset race (quota-paused forward restored, then pause wins).
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![fid],
        )
        .unwrap();
    }
    raced.store(false, Ordering::SeqCst);
    let res = api_post(
        &client,
        &host,
        "/api/v1/user/reset",
        Some(&admin_tok),
        json!({"id": admin_id, "type": 1}),
    )
    .await;
    assert_eq!(res["code"], 0, "{res}");
    assert!(raced.load(Ordering::SeqCst), "hook must have raced the reset unblock");
    assert_paused_manual_reblocked();

    // 3. Batch resume race.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![fid],
        )
        .unwrap();
    }
    raced.store(false, Ordering::SeqCst);
    let res = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-resume",
        Some(&admin_tok),
        json!({"ids": [fid]}),
    )
    .await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(res["data"]["successCount"], 1, "{res}");
    assert!(raced.load(Ordering::SeqCst), "hook must have raced the batch-resume unblock");
    assert_paused_manual_reblocked();

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn forward_pause_reason_batch_backup_and_legacy_reset() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p3-node", "serverIp": "203.0.113.88", "port": "29600-29650"}),
    )
    .await;
    assert_eq!(node["code"], 0);
    let nid = node["data"]["id"].as_i64().unwrap();
    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p3-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0);
    let tid = tunnel["data"]["id"].as_i64().unwrap();
    for name in ["p3-f1", "p3-f2"] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": name, "tunnelId": tid, "remoteAddr": "198.51.100.11:443"}),
        )
        .await;
        assert_eq!(res["code"], 0, "{res}");
    }
    let (f1, f2, admin_id): (i64, i64, i64) = {
        let conn = pool.get().unwrap();
        let f1: i64 = conn
            .query_row("SELECT id FROM forward WHERE name = 'p3-f1'", [], |r| r.get(0))
            .unwrap();
        let f2: i64 = conn
            .query_row("SELECT id FROM forward WHERE name = 'p3-f2'", [], |r| r.get(0))
            .unwrap();
        let admin_id: i64 = conn
            .query_row("SELECT id FROM \"user\" WHERE user = 'admin_user'", [], |r| r.get(0))
            .unwrap();
        (f1, f2, admin_id)
    };
    let reason_of = |fid: i64| -> (i32, String) {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };

    // 1. Batch pause records reason=manual for every forward; batch resume
    // clears it.
    let res = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-pause",
        Some(&admin_tok),
        json!({"ids": [f1, f2]}),
    )
    .await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(res["data"]["successCount"], 2, "{res}");
    assert_eq!(reason_of(f1), (0, "manual".to_string()));
    assert_eq!(reason_of(f2), (0, "manual".to_string()));
    let res = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-resume",
        Some(&admin_tok),
        json!({"ids": [f1, f2]}),
    )
    .await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(reason_of(f1), (1, String::new()));
    assert_eq!(reason_of(f2), (1, String::new()));

    // 2. Backup export carries pausedReason; a roundtrip restores it.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![f1],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f2],
        )
        .unwrap();
    }
    let exported: Value = client
        .post(format!("http://{host}/api/v1/backup/export"))
        .header("Authorization", &admin_tok)
        .json(&json!({"types": ["forwards"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let exported_forwards = exported["forwards"].as_array().unwrap();
    let f1_entry = exported_forwards
        .iter()
        .find(|f| f["id"].as_i64() == Some(f1))
        .unwrap()
        .clone();
    let f2_entry = exported_forwards
        .iter()
        .find(|f| f["id"].as_i64() == Some(f2))
        .unwrap()
        .clone();
    assert_eq!(f1_entry["pausedReason"], "manual");
    assert_eq!(f2_entry["pausedReason"], "quota");
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET paused_reason = '' WHERE id IN (?1, ?2)",
            rusqlite::params![f1, f2],
        )
        .unwrap();
    }
    let import = |forwards: Vec<Value>| {
        let client = client.clone();
        let host = host.clone();
        let tok = admin_tok.clone();
        async move {
            api_post(
                &client,
                &host,
                "/api/v1/backup/import",
                Some(&tok),
                json!({"types": ["forwards"], "confirmSensitive": true, "forwards": forwards}),
            )
            .await
        }
    };
    let res = import(vec![f1_entry.clone(), f2_entry.clone()]).await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(reason_of(f1), (0, "manual".to_string()));
    assert_eq!(reason_of(f2), (0, "quota".to_string()));

    // 3. Old backup without pausedReason + arbitrary reason value both fall
    // back to the manual-safe empty reason; out-of-range status maps to 0.
    let mut old_entry = f1_entry.clone();
    old_entry.as_object_mut().unwrap().remove("pausedReason");
    old_entry["status"] = json!(0);
    let res = import(vec![old_entry]).await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(reason_of(f1), (0, String::new()));

    let mut bogus_entry = f2_entry.clone();
    bogus_entry["status"] = json!(0);
    bogus_entry["pausedReason"] = json!("future-reason");
    let res = import(vec![bogus_entry]).await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(reason_of(f2), (0, String::new()));

    let mut bad_status = f1_entry.clone();
    bad_status["status"] = json!(7);
    bad_status["pausedReason"] = json!("manual");
    let res = import(vec![bad_status]).await;
    assert_eq!(res["code"], 0, "{res}");
    let (f1_status, _) = reason_of(f1);
    assert_eq!(f1_status, 0, "out-of-range import status must stay paused");

    // 4. Legacy empty-reason paused row is manual-safe: reset leaves it alone.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = '' WHERE id = ?1",
            rusqlite::params![f1],
        )
        .unwrap();
    }
    let res = api_post(
        &client,
        &host,
        "/api/v1/user/reset",
        Some(&admin_tok),
        json!({"id": admin_id, "type": 1}),
    )
    .await;
    assert_eq!(res["code"], 0, "{res}");
    assert_eq!(reason_of(f1), (0, String::new()));

    // 5. A forward query failure after the flow reset is reported instead of
    // being swallowed as a plain success.
    {
        let conn = pool.get().unwrap();
        conn.execute("DROP TABLE forward_port", []).unwrap();
    }
    let res = api_post(
        &client,
        &host,
        "/api/v1/user/reset",
        Some(&admin_tok),
        json!({"id": admin_id, "type": 1}),
    )
    .await;
    assert_ne!(res["code"], 0, "{res}");
    assert!(
        res["msg"].as_str().unwrap_or("").contains("查询待恢复转发失败"),
        "{res}"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn quota_enforce_undo_does_not_unblock_manual_pause() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p21-node", "serverIp": "203.0.113.121", "port": "29750-29770"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let rig: Arc<Mutex<Option<(i64, i64, i64)>>> = Arc::new(Mutex::new(None));
    let armed = Arc::new(AtomicBool::new(false));
    let raced = Arc::new(AtomicBool::new(false));
    let hook_rig = rig.clone();
    let hook_armed = armed.clone();
    let hook_raced = raced.clone();
    let hook_pool = pool.clone();
    let hook: MockCommandHook = Arc::new(move |cmd: &WsCommand| {
        if !hook_armed.load(Ordering::SeqCst) {
            return;
        }
        if cmd.r#type != "NftForwardSetBlocked"
            || cmd.data.get("blocked").and_then(|v| v.as_bool()) != Some(true)
        {
            return;
        }
        let Some((_, port, uid)) = *hook_rig.lock().unwrap() else {
            return;
        };
        if cmd.data.get("port").and_then(|v| v.as_i64()) != Some(port) {
            return;
        }
        if hook_raced.swap(true, Ordering::SeqCst) {
            return;
        }
        // Admin reset lands while the enforce block command is in flight.
        let conn = hook_pool.get().unwrap();
        conn.execute(
            "UPDATE \"user\" SET in_flow = 0, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
        conn.execute(
            "UPDATE user_tunnel SET in_flow = 0, out_flow = 0 WHERE user_id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
    });
    let agent = connect_mock_agent_with_hook(&host, &secret, Some(hook)).await;

    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p21-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "p21carol", "pwd": "p21_carol_password", "flow": 0, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "p21carol")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": tid}]}),
        )
        .await["code"],
        0
    );
    let carol_tok = login_token(&client, &host, "p21carol", "p21_carol_password").await;

    let fwd = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&carol_tok),
        json!({"name": "p21-fwd", "tunnelId": tid, "inPort": 29751, "remoteAddr": "198.51.100.21:443"}),
    )
    .await;
    assert_eq!(fwd["code"], 0, "{fwd}");
    let (fid, port): (i64, i64) = {
        let conn = pool.get().unwrap();
        conn.query_row(
            "SELECT f.id, fp.port FROM forward f JOIN forward_port fp ON fp.forward_id = f.id
             WHERE f.name = 'p21-fwd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    *rig.lock().unwrap() = Some((fid, port, uid));

    // Manual pause first; wait for the debounced paused plan to land so
    // it cannot rotate dispatched_generations after we snapshot `gen`.
    let pause = api_post(
        &client,
        &host,
        "/api/v1/forward/pause",
        Some(&carol_tok),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(pause["code"], 0, "{pause}");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let paused_applied = agent.last_nft_rules().iter().any(|r| {
            r["forward_id"].as_i64() == Some(fid) && r["paused"].as_bool() == Some(true)
        });
        if paused_applied {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "paused plan for forward {fid} did not arrive"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    // User is over quota before enforcement runs.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE \"user\" SET flow = 0, flow_mib = 1, in_flow = 2000000, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
    }
    let cmd_start = agent.commands.lock().unwrap().len();
    armed.store(true, Ordering::SeqCst);
    let gen = agent.last_nft_generation();
    assert!(!gen.is_empty(), "forward pause/sync must have dispatched a plan");
    agent
        .send_encrypted(&json!({
            "type": "AgentTelemetry",
            "nftCounters": {
                "available": true,
                "error": "",
                "samples": [
                    {"generation": gen, "forward_id": fid, "direction": "to-target", "protocol": "tcp", "bytes": 100, "packets": 1}
                ]
            }
        }))
        .await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !raced.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(raced.load(Ordering::SeqCst), "enforce block must have raced the reset");
    // Give the in-flight enforcement round time to finish its undo check.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let conn = pool.get().unwrap();
    let (status, reason): (i32, String) = conn
        .query_row(
            "SELECT status, paused_reason FROM forward WHERE id = ?1",
            rusqlite::params![fid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, 0, "manual pause status must survive");
    assert_eq!(reason, "manual");
    drop(conn);

    let block_commands: Vec<Option<bool>> = agent
        .commands
        .lock()
        .unwrap()
        .iter()
        .skip(cmd_start)
        .filter(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
        })
        .map(|c| c.data.get("blocked").and_then(|v| v.as_bool()))
        .collect();
    assert!(!block_commands.is_empty(), "expected block commands for port {port}");
    assert!(
        !block_commands.contains(&Some(false)),
        "enforce undo must not unblock a manually paused forward: {block_commands:?}"
    );
    assert_eq!(block_commands.last().copied(), Some(Some(true)));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn forward_pause_syncs_paused_plan_for_current_port() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p22-node", "serverIp": "203.0.113.122", "port": "29800-29820"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let agent = connect_mock_agent(&host, &secret).await;

    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p22-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();
    let fwd = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&admin_tok),
        json!({"name": "p22-fwd", "tunnelId": tid, "inPort": 29801, "remoteAddr": "198.51.100.22:443"}),
    )
    .await;
    assert_eq!(fwd["code"], 0, "{fwd}");
    let fid: i64 = {
        let conn = pool.get().unwrap();
        conn.query_row("SELECT id FROM forward WHERE name = 'p22-fwd'", [], |r| r.get(0))
            .unwrap()
    };
    assert!(agent.has_command("NftForwardApply", |c| {
        c.data["rules"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["in_port"] == 29801 && r["paused"] == false))
    }));

    // Simulate a concurrent update that already committed the new port
    // while the agent's plan still holds the old active port.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward_port SET port = 29802 WHERE forward_id = ?1",
            rusqlite::params![fid],
        )
        .unwrap();
    }

    let pause = api_post(
        &client,
        &host,
        "/api/v1/forward/pause",
        Some(&admin_tok),
        json!({"id": fid}),
    )
    .await;
    assert_eq!(pause["code"], 0, "{pause}");

    let rules = agent.last_nft_rules();
    let ruled = rules
        .iter()
        .find(|r| r["forward_id"].as_i64() == Some(fid))
        .unwrap_or_else(|| panic!("paused plan must include forward rule: {rules:?}"));
    assert_eq!(ruled["in_port"], 29802, "plan must contain the current port: {rules:?}");
    assert_eq!(ruled["paused"], true, "plan must pause the current port: {rules:?}");
    assert!(
        agent.has_command("NftForwardSetBlocked", |c| {
            c.data.get("blocked").and_then(|v| v.as_bool()) == Some(true)
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(29802)
        }),
        "pause must block the current port"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn offline_forward_resume_queues_and_replays_unblocks_on_reconnect() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p23-node", "serverIp": "203.0.113.123", "port": "29900-29920"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let agent = connect_mock_agent(&host, &secret).await;

    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p23-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "p23bob", "pwd": "p23_bob_password", "flow": 0, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "p23bob")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": tid}]}),
        )
        .await["code"],
        0
    );
    let bob_tok = login_token(&client, &host, "p23bob", "p23_bob_password").await;

    for (name, port) in [("p23-f1", 29901), ("p23-f2", 29902), ("p23-f3", 29903)] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&bob_tok),
            json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.23:443"}),
        )
        .await;
        assert_eq!(res["code"], 0, "{res}");
    }
    let rows: Vec<(i64, i64)> = {
        let conn = pool.get().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT f.id, fp.port FROM forward f JOIN forward_port fp ON fp.forward_id = f.id
                 WHERE f.name LIKE 'p23-f%' ORDER BY f.name",
            )
            .unwrap();
        let rows: Vec<(i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .flatten()
            .collect();
        rows
    };
    assert_eq!(rows.len(), 3);
    let (f1, p1) = rows[0];
    let (f2, p2) = rows[1];
    let (f3, p3) = rows[2];
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE user_id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
    }

    // Take the node offline.
    agent.disconnect();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status: i32 = pool
            .get()
            .unwrap()
            .query_row("SELECT status FROM node WHERE id = ?1", rusqlite::params![nid], |r| {
                r.get(0)
            })
            .unwrap();
        if status == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "node did not go offline");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let pending = |fid: i64| -> i64 {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2",
                rusqlite::params![fid, nid],
                |r| r.get(0),
            )
            .unwrap()
    };

    // 1. Single resume offline queues the unblock.
    let single = api_post(
        &client,
        &host,
        "/api/v1/forward/resume",
        Some(&bob_tok),
        json!({"id": f1}),
    )
    .await;
    assert_eq!(single["code"], 0, "{single}");
    assert_eq!(pending(f1), 1);

    // 2. Batch resume offline queues every resumed port.
    let batch = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-resume",
        Some(&admin_tok),
        json!({"ids": [f2]}),
    )
    .await;
    assert_eq!(batch["code"], 0, "{batch}");
    assert_eq!(batch["data"]["successCount"], 1, "{batch}");
    assert_eq!(pending(f2), 1);

    // 3. Admin flow reset offline restores the quota pause and queues it.
    let reset = api_post(
        &client,
        &host,
        "/api/v1/user/reset",
        Some(&admin_tok),
        json!({"id": uid, "type": 1}),
    )
    .await;
    assert_eq!(reset["code"], 0, "{reset}");
    for fid in [f1, f2, f3] {
        let status: i32 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT status FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, 1, "forward {fid} must be open in DB");
        assert_eq!(pending(fid), 1, "forward {fid} must have a queued unblock");
    }
    let pending_total: i64 = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_total, 3);

    // Reconnect: plan sync runs and queued unblocks are replayed.
    let agent2 = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let left: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
                rusqlite::params![nid],
                |r| r.get(0),
            )
            .unwrap();
        if left == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pending unblocks were not replayed after reconnect ({left} left)"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    for port in [p1, p2, p3] {
        assert!(
            agent2.has_command("NftForwardSetBlocked", |c| {
                c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
                    && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
            }),
            "reconnect must unblock port {port}; commands: {:?}",
            agent2
                .commands
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.r#type == "NftForwardSetBlocked")
                .map(|c| (c.data.get("port").clone(), c.data.get("blocked").clone()))
                .collect::<Vec<_>>()
        );
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn expired_pending_unblock_does_not_unblock_reused_paused_port() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p21-exp-node", "serverIp": "203.0.113.131", "port": "30010-30030"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p21-exp-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();

    let f1_res = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&admin_tok),
        json!({"name": "p21-exp-f1", "tunnelId": tid, "inPort": 30011, "remoteAddr": "198.51.100.31:443"}),
    )
    .await;
    assert_eq!(f1_res["code"], 0, "{f1_res}");
    let f1: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'p21-exp-f1'", [], |r| r.get(0))
        .unwrap();

    // Pause f1 then resume while offline -> queues (f1, nid, 30011).
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/pause", Some(&admin_tok), json!({"id": f1}))
            .await["code"],
        0
    );
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/resume", Some(&admin_tok), json!({"id": f1}))
            .await["code"],
        0
    );
    let pending_count = |fid: i64, port: i64| -> i64 {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3",
                rusqlite::params![fid, nid, port],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(pending_count(f1, 30011), 1);

    // Pausing f1 clears its pending unblock inside the pause transaction.
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/pause", Some(&admin_tok), json!({"id": f1}))
            .await["code"],
        0
    );
    assert_eq!(pending_count(f1, 30011), 0);

    // Re-resume offline to queue (f1, nid, 30011), then move f1 to 30012.
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/resume", Some(&admin_tok), json!({"id": f1}))
            .await["code"],
        0
    );
    assert_eq!(pending_count(f1, 30011), 1);
    let upd = api_post(
        &client,
        &host,
        "/api/v1/forward/update",
        Some(&admin_tok),
        json!({"id": f1, "name": "p21-exp-f1", "tunnelId": tid, "inPort": 30012, "remoteAddr": "198.51.100.31:443"}),
    )
    .await;
    assert_eq!(upd["code"], 0, "{upd}");
    assert_eq!(
        pending_count(f1, 30011),
        0,
        "changing port must clear stale pending unblock for old port"
    );

    // Create paused f2 reusing 30011 and manually inject a stale pending row
    // for (f1, nid, 30011) simulating a racing stale row.
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p21-exp-f2", "tunnelId": tid, "inPort": 30011, "remoteAddr": "198.51.100.32:443"}),
        )
        .await["code"],
        0
    );
    let f2: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'p21-exp-f2'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/pause", Some(&admin_tok), json!({"id": f2}))
            .await["code"],
        0
    );
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO forward_unblock_pending (forward_id, node_id, port, created_time)
             VALUES (?1, ?2, 30011, 1)",
            rusqlite::params![f1, nid],
        )
        .unwrap();
    }

    // Reconnect: stale pending for (f1, 30011) must be dropped without ever
    // unblocking reused paused port 30011.
    let agent = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if pending_count(f1, 30011) == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stale pending unblock was not cleared on reconnect"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !agent.has_command("NftForwardSetBlocked", |c| {
            c.data.get("port").and_then(|v| v.as_i64()) == Some(30011)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }),
        "stale pending must never unblock reused paused port 30011"
    );
    let f2_status: i32 = pool
        .get()
        .unwrap()
        .query_row("SELECT status FROM forward WHERE id = ?1", rusqlite::params![f2], |r| r.get(0))
        .unwrap();
    assert_eq!(f2_status, 0);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn enforce_undo_failure_queues_pending_and_replays_on_reconnect() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p22-enf-node", "serverIp": "203.0.113.132", "port": "30040-30060"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    // Case A: block succeeds while reset lands -> undo unblock fails (agent
    // disconnects immediately) -> pending row persisted -> reconnect replays.
    let rig: Arc<Mutex<Option<(i64, i64, i64)>>> = Arc::new(Mutex::new(None));
    let armed = Arc::new(AtomicBool::new(false));
    let raced = Arc::new(AtomicBool::new(false));
    let abort_slot: Arc<Mutex<Option<(tokio::task::AbortHandle, tokio::task::AbortHandle)>>> =
        Arc::new(Mutex::new(None));
    let hook_rig = rig.clone();
    let hook_armed = armed.clone();
    let hook_raced = raced.clone();
    let hook_pool = pool.clone();
    let hook_abort = abort_slot.clone();
    let hook: MockCommandHook = Arc::new(move |cmd: &WsCommand| {
        if !hook_armed.load(Ordering::SeqCst) {
            return;
        }
        let Some((_, port, uid)) = *hook_rig.lock().unwrap() else {
            return;
        };
        if cmd.r#type == "NftForwardSetBlocked"
            && cmd.data.get("port").and_then(|v| v.as_i64()) == Some(port)
            && cmd.data.get("blocked").and_then(|v| v.as_bool()) == Some(true)
            && !hook_raced.swap(true, Ordering::SeqCst)
        {
            let conn = hook_pool.get().unwrap();
            conn.execute(
                "UPDATE \"user\" SET in_flow = 0, out_flow = 0 WHERE id = ?1",
                rusqlite::params![uid],
            )
            .unwrap();
            conn.execute(
                "UPDATE user_tunnel SET in_flow = 0, out_flow = 0 WHERE user_id = ?1",
                rusqlite::params![uid],
            )
            .unwrap();
            // Drop the mock agent right after the block command lands so the
            // follow-up undo unblock hits an offline/disconnected node.
            if let Some((r, w)) = hook_abort.lock().unwrap().take() {
                r.abort();
                w.abort();
            }
        }
    });
    let agent = connect_mock_agent_with_hook(&host, &secret, Some(hook)).await;
    *abort_slot.lock().unwrap() = Some((
        agent.reader_task.abort_handle(),
        agent.writer_task.abort_handle(),
    ));

    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p22-enf-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "p22dave", "pwd": "p22_dave_password", "flow": 0, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "p22dave")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": tid}]}),
        )
        .await["code"],
        0
    );
    let dave_tok = login_token(&client, &host, "p22dave", "p22_dave_password").await;
    let fwd = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&dave_tok),
        json!({"name": "p22-enf-fwd", "tunnelId": tid, "inPort": 30041, "remoteAddr": "198.51.100.33:443"}),
    )
    .await;
    assert_eq!(fwd["code"], 0, "{fwd}");
    let (fid, port): (i64, i64) = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT f.id, fp.port FROM forward f JOIN forward_port fp ON fp.forward_id = f.id WHERE f.name = 'p22-enf-fwd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    *rig.lock().unwrap() = Some((fid, port, uid));

    // Wait for initial debounced plan sync so generation is bound.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let gen = loop {
        let g = agent.last_nft_generation();
        if !g.is_empty() {
            break g;
        }
        assert!(tokio::time::Instant::now() < deadline, "initial plan did not arrive");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };

    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE \"user\" SET flow = 0, flow_mib = 1, in_flow = 2000000, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
    }
    armed.store(true, Ordering::SeqCst);
    agent
        .send_encrypted(&json!({
            "type": "AgentTelemetry",
            "nftCounters": {
                "available": true,
                "error": "",
                "samples": [
                    {"generation": gen, "forward_id": fid, "direction": "to-target", "protocol": "tcp", "bytes": 100, "packets": 1}
                ]
            }
        }))
        .await;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let queued: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3",
                rusqlite::params![fid, nid, port],
                |r| r.get(0),
            )
            .unwrap();
        if raced.load(Ordering::SeqCst) && queued == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "enforce Err-while-allowed must queue pending unblock (raced={}, queued={queued})",
            raced.load(Ordering::SeqCst)
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    // Reconnect replays the queued unblock and clears pending.
    let agent2 = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let queued: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3",
                rusqlite::params![fid, nid, port],
                |r| r.get(0),
            )
            .unwrap();
        if queued == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "queued enforce undo unblock was not replayed on reconnect"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(agent2.has_command("NftForwardSetBlocked", |c| {
        c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn enforce_ok_block_undo_failure_queues_and_replays_on_reconnect() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p22-ok-node", "serverIp": "203.0.113.135", "port": "30100-30120"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    // Block succeeds while reset lands in flight; then the follow-up undo
    // unblock disconnects before replying -> pending row persisted ->
    // reconnect replays the unblock.
    let rig: Arc<Mutex<Option<(i64, i64, i64)>>> = Arc::new(Mutex::new(None));
    let armed = Arc::new(AtomicBool::new(false));
    let raced = Arc::new(AtomicBool::new(false));
    let undo_dropped = Arc::new(AtomicBool::new(false));
    let abort_slot: Arc<Mutex<Option<(tokio::task::AbortHandle, tokio::task::AbortHandle)>>> =
        Arc::new(Mutex::new(None));
    let hook_rig = rig.clone();
    let hook_armed = armed.clone();
    let hook_raced = raced.clone();
    let hook_undo_dropped = undo_dropped.clone();
    let hook_pool = pool.clone();
    let hook_abort = abort_slot.clone();
    let hook: MockCommandHook = Arc::new(move |cmd: &WsCommand| {
        if !hook_armed.load(Ordering::SeqCst) {
            return;
        }
        let Some((_, port, uid)) = *hook_rig.lock().unwrap() else {
            return;
        };
        if cmd.r#type != "NftForwardSetBlocked"
            || cmd.data.get("port").and_then(|v| v.as_i64()) != Some(port)
        {
            return;
        }
        if cmd.data.get("blocked").and_then(|v| v.as_bool()) == Some(true)
            && !hook_raced.swap(true, Ordering::SeqCst)
        {
            let conn = hook_pool.get().unwrap();
            conn.execute(
                "UPDATE \"user\" SET in_flow = 0, out_flow = 0 WHERE id = ?1",
                rusqlite::params![uid],
            )
            .unwrap();
            conn.execute(
                "UPDATE user_tunnel SET in_flow = 0, out_flow = 0 WHERE user_id = ?1",
                rusqlite::params![uid],
            )
            .unwrap();
        } else if cmd.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            && hook_raced.load(Ordering::SeqCst)
            && !hook_undo_dropped.swap(true, Ordering::SeqCst)
        {
            if let Some((r, w)) = hook_abort.lock().unwrap().take() {
                r.abort();
                w.abort();
            }
        }
    });
    let agent = connect_mock_agent_with_hook(&host, &secret, Some(hook)).await;
    *abort_slot.lock().unwrap() = Some((
        agent.reader_task.abort_handle(),
        agent.writer_task.abort_handle(),
    ));

    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p22-ok-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "p22eve", "pwd": "p22_eve_password", "flow": 0, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "p22eve")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": tid}]}),
        )
        .await["code"],
        0
    );
    let eve_tok = login_token(&client, &host, "p22eve", "p22_eve_password").await;
    let fwd = api_post(
        &client,
        &host,
        "/api/v1/forward/create",
        Some(&eve_tok),
        json!({"name": "p22-ok-fwd", "tunnelId": tid, "inPort": 30101, "remoteAddr": "198.51.100.34:443"}),
    )
    .await;
    assert_eq!(fwd["code"], 0, "{fwd}");
    let (fid, port): (i64, i64) = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT f.id, fp.port FROM forward f JOIN forward_port fp ON fp.forward_id = f.id WHERE f.name = 'p22-ok-fwd'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    *rig.lock().unwrap() = Some((fid, port, uid));

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let gen = loop {
        let g = agent.last_nft_generation();
        if !g.is_empty() {
            break g;
        }
        assert!(tokio::time::Instant::now() < deadline, "initial plan did not arrive");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };

    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE \"user\" SET flow = 0, flow_mib = 1, in_flow = 2000000, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
    }
    armed.store(true, Ordering::SeqCst);
    agent
        .send_encrypted(&json!({
            "type": "AgentTelemetry",
            "nftCounters": {
                "available": true,
                "error": "",
                "samples": [
                    {"generation": gen, "forward_id": fid, "direction": "to-target", "protocol": "tcp", "bytes": 100, "packets": 1}
                ]
            }
        }))
        .await;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let queued: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3",
                rusqlite::params![fid, nid, port],
                |r| r.get(0),
            )
            .unwrap();
        if raced.load(Ordering::SeqCst) && undo_dropped.load(Ordering::SeqCst) && queued == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "enforce Ok-block undo failure must queue pending unblock (raced={}, dropped={}, queued={queued})",
            raced.load(Ordering::SeqCst),
            undo_dropped.load(Ordering::SeqCst)
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let agent2 = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let queued: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = ?3",
                rusqlite::params![fid, nid, port],
                |r| r.get(0),
            )
            .unwrap();
        if queued == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "queued enforce undo unblock (Ok-block branch) was not replayed on reconnect"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(agent2.has_command("NftForwardSetBlocked", |c| {
        c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn reuse_quota_blocked_port_on_new_active_forward_unblocks_online_and_offline() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    // Narrow 1-port range ensures auto-allocation deterministically reuses 30071.
    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p23-reuse-node", "serverIp": "203.0.113.133", "port": "30071-30072"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let agent = connect_mock_agent(&host, &secret).await;
    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p23-reuse-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();

    // Online: create manually on 30071, delete, re-create manually on 30071.
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p23-on-1", "tunnelId": tid, "inPort": 30071, "remoteAddr": "198.51.100.41:443"}),
        )
        .await["code"],
        0
    );
    let f1: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'p23-on-1'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/delete", Some(&admin_tok), json!({"id": f1}))
            .await["code"],
        0
    );
    let cmd_start = agent.commands.lock().unwrap().len();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p23-on-2", "tunnelId": tid, "inPort": 30071, "remoteAddr": "198.51.100.41:443"}),
        )
        .await["code"],
        0
    );
    let saw_unblock = agent
        .commands
        .lock()
        .unwrap()
        .iter()
        .skip(cmd_start)
        .any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30071)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        });
    assert!(saw_unblock, "online create reusing port 30071 must unblock it");

    // Online auto-allocate + update onto 30071 also unblocks.
    let f2: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'p23-on-2'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/delete", Some(&admin_tok), json!({"id": f2}))
            .await["code"],
        0
    );
    let cmd_start = agent.commands.lock().unwrap().len();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p23-on-auto", "tunnelId": tid, "remoteAddr": "198.51.100.41:443"}),
        )
        .await["code"],
        0
    );
    let (f_auto, p_auto): (i64, i64) = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT f.id, fp.port FROM forward f JOIN forward_port fp ON fp.forward_id = f.id WHERE f.name = 'p23-on-auto'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(p_auto, 30071);
    let saw_auto_unblock = agent
        .commands
        .lock()
        .unwrap()
        .iter()
        .skip(cmd_start)
        .any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30071)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        });
    assert!(saw_auto_unblock, "online auto-allocated create must unblock port 30071");

    // Offline: delete, recreate (manual on 30072 + auto on 30071) -> queued ->
    // reconnect replays unblock for both.
    agent.disconnect();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status: i32 = pool
            .get()
            .unwrap()
            .query_row("SELECT status FROM node WHERE id = ?1", rusqlite::params![nid], |r| r.get(0))
            .unwrap();
        if status == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/delete", Some(&admin_tok), json!({"id": f_auto}))
            .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p23-off-auto", "tunnelId": tid, "remoteAddr": "198.51.100.41:443"}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p23-off-manual", "tunnelId": tid, "inPort": 30072, "remoteAddr": "198.51.100.41:443"}),
        )
        .await["code"],
        0
    );
    let pending_total: i64 = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_total, 2, "offline creates must queue unblocks");

    let agent2 = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let left: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
                rusqlite::params![nid],
                |r| r.get(0),
            )
            .unwrap();
        if left == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "offline create unblocks not replayed");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    for port in [30071, 30072] {
        assert!(
            agent2.has_command("NftForwardSetBlocked", |c| {
                c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            }),
            "reconnect must unblock port {port}"
        );
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn backup_roundtrip_forward_unblock_pending_and_prunes_stale() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "p33-node", "serverIp": "203.0.113.134", "port": "30080-30090"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let tunnel = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "p33-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(tunnel["code"], 0, "{tunnel}");
    let tid = tunnel["data"]["id"].as_i64().unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p33-open", "tunnelId": tid, "inPort": 30081, "remoteAddr": "198.51.100.51:443"}),
        )
        .await["code"],
        0
    );
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&admin_tok),
            json!({"name": "p33-paused", "tunnelId": tid, "inPort": 30082, "remoteAddr": "198.51.100.52:443"}),
        )
        .await["code"],
        0
    );
    let (f_open, f_paused): (i64, i64) = {
        let conn = pool.get().unwrap();
        let o: i64 = conn.query_row("SELECT id FROM forward WHERE name = 'p33-open'", [], |r| r.get(0)).unwrap();
        let p: i64 = conn.query_row("SELECT id FROM forward WHERE name = 'p33-paused'", [], |r| r.get(0)).unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![p],
        )
        .unwrap();
        // Offline forward_create already queued (f_open, nid, 30081).
        // Inject a mismatched port row for f_open and a paused row for f_paused.
        let existing_open_pending: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2 AND port = 30081",
                rusqlite::params![o, nid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(existing_open_pending, 1);
        conn.execute(
            "INSERT OR REPLACE INTO forward_unblock_pending (forward_id, node_id, port, created_time)
             VALUES (?1, ?2, 30099, 101), (?3, ?2, 30082, 102)",
            rusqlite::params![o, nid, p],
        )
        .unwrap();
        (o, p)
    };

    let exported: Value = client
        .post(format!("http://{host}/api/v1/backup/export"))
        .header("Authorization", &admin_tok)
        .json(&json!({"types": ["nodes", "tunnels", "forwards"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pending_exported = exported["forwardUnblockPending"]
        .as_array()
        .expect("backup must include forwardUnblockPending");
    assert_eq!(pending_exported.len(), 3);

    // Wipe pending, then restore backup with a new node secret (agent node):
    // valid active pending survives, mismatched port & paused pending are pruned.
    pool.get()
        .unwrap()
        .execute("DELETE FROM forward_unblock_pending", [])
        .unwrap();
    let mut payload = exported.clone();
    // Duplicate an exported pending entry to verify forwardUnblockPendingImported does not double-count.
    if let Some(arr) = payload["forwardUnblockPending"].as_array_mut() {
        if let Some(first) = arr.first().cloned() {
            arr.push(first);
        }
    }
    payload["confirmSensitive"] = json!(true);
    payload["types"] = json!(["nodes", "tunnels", "forwards"]);
    if let Some(arr) = payload["nodes"].as_array_mut() {
        for n in arr {
            if n["id"].as_i64() == Some(nid) {
                n["secret"] = json!("bC4eF6hI8kL0nO2qR4tU6wY8zB2dF4hJ6");
            }
        }
    }
    let imported = api_post(
        &client,
        &host,
        "/api/v1/backup/import",
        Some(&admin_tok),
        payload,
    )
    .await;
    assert_eq!(imported["code"], 0, "{imported}");
    assert_eq!(
        imported["data"]["forwardUnblockPendingImported"], 1,
        "only the surviving active agent pending row should be counted as imported"
    );

    let rows: Vec<(i64, i64, i64)> = {
        let conn = pool.get().unwrap();
        let mut stmt = conn
            .prepare("SELECT forward_id, node_id, port FROM forward_unblock_pending ORDER BY forward_id, port")
            .unwrap();
        let rows: Vec<(i64, i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .flatten()
            .collect();
        rows
    };
    assert_eq!(rows, vec![(f_open, nid, 30081)], "only active matching pending survives (paused {f_paused} and stale port pruned)");

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn policy_blocked_pending_survives_drain_and_unblocks_on_tunnel_reenable_and_quota_recovery() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "pb-node", "serverIp": "203.0.113.141", "port": "30200-30220"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let t1 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "pb-t1", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let t2 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "pb-t2", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "pbuser", "pwd": "pb_user_password", "flow": 0, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "pbuser")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": t1}, {"tunnelId": t2}]}),
        )
        .await["code"],
        0
    );
    let user_tok = login_token(&client, &host, "pbuser", "pb_user_password").await;

    // Create forwards while node is offline (all queue pending unblocks).
    for (name, tid, port, tok) in [
        ("pb-f-tunnel", t2, 30201, &admin_tok),
        ("pb-f-quota", t1, 30202, &user_tok),
        ("pb-f-grant", t1, 30203, &user_tok),
        ("pb-f-manual", t1, 30204, &user_tok),
    ] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(tok),
            json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.61:443"}),
        )
        .await;
        assert_eq!(res["code"], 0, "{res}");
    }
    let fid_of = |name: &str| -> i64 {
        pool.get()
            .unwrap()
            .query_row("SELECT id FROM forward WHERE name = ?1", rusqlite::params![name], |r| r.get(0))
            .unwrap()
    };
    let f_tunnel = fid_of("pb-f-tunnel");
    let f_quota = fid_of("pb-f-quota");
    let f_grant = fid_of("pb-f-grant");
    let f_manual = fid_of("pb-f-manual");
    let pending_of = |fid: i64| -> i64 {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE forward_id = ?1 AND node_id = ?2",
                rusqlite::params![fid, nid],
                |r| r.get(0),
            )
            .unwrap()
    };

    // Disable tunnel t2 (status-only), make pbuser over quota, and manually pause f_manual.
    {
        let conn = pool.get().unwrap();
        conn.execute("UPDATE tunnel SET status = 0 WHERE id = ?1", rusqlite::params![t2])
            .unwrap();
        conn.execute(
            "UPDATE \"user\" SET flow = 0, flow_mib = 1, in_flow = 2000000, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![f_manual],
        )
        .unwrap();
    }

    // Reconnect: drain runs; f_manual pending must be cleared, while PolicyBlocked rows survive.
    let agent = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if pending_of(f_manual) == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "manual-paused pending was not cleared on drain");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(pending_of(f_tunnel), 1, "tunnel-disabled pending must survive drain");
    assert_eq!(pending_of(f_quota), 1, "over-quota pending must survive drain");
    assert_eq!(pending_of(f_grant), 1, "grant-blocked pending must survive drain");
    for port in [30201, 30202, 30203, 30204] {
        assert!(
            !agent.has_command("NftForwardSetBlocked", |c| {
                c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            }),
            "drain must not unblock port {port} while blocked"
        );
    }

    // 1. Status-only tunnel update re-enables t2 -> unblocks f_tunnel (30201).
    let upd_t2 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/update",
        Some(&admin_tok),
        json!({"id": t2, "name": "pb-t2", "status": 1}),
    )
    .await;
    assert_eq!(upd_t2["code"], 0, "{upd_t2}");
    assert!(agent.has_command("NftForwardSetBlocked", |c| {
        c.data.get("port").and_then(|v| v.as_i64()) == Some(30201)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));
    assert_eq!(pending_of(f_tunnel), 0);

    // 2. Raise user quota via /user/update while t1 grant is valid -> unblocks f_quota (30202) & f_grant (30203).
    let upd_user = api_post(
        &client,
        &host,
        "/api/v1/user/update",
        Some(&admin_tok),
        json!({"id": uid, "user": "pbuser", "flow": 100, "flowMiB": 0, "num": 10, "status": 1}),
    )
    .await;
    assert_eq!(upd_user["code"], 0, "{upd_user}");
    for port in [30202, 30203] {
        assert!(
            agent.has_command("NftForwardSetBlocked", |c| {
                c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            }),
            "user/update raising quota must unblock port {port}"
        );
    }
    assert_eq!(pending_of(f_quota), 0);
    assert_eq!(pending_of(f_grant), 0);

    // 3. Simulate revoked t1 grant with a queued pending row for f_grant (status=1):
    // batch-assign restoring t1 grant unblocks f_grant (30203) and clears pending.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "DELETE FROM user_tunnel WHERE user_id = ?1 AND tunnel_id = ?2",
            rusqlite::params![uid, t1],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO forward_unblock_pending (forward_id, node_id, port, created_time)
             VALUES (?1, ?2, 30203, 1)",
            rusqlite::params![f_grant, nid],
        )
        .unwrap();
    }
    let cmd_before_assign = agent.commands.lock().unwrap().len();
    let assign = api_post(
        &client,
        &host,
        "/api/v1/tunnel/user/batch-assign",
        Some(&admin_tok),
        json!({"userId": uid, "tunnels": [{"tunnelId": t1}, {"tunnelId": t2}]}),
    )
    .await;
    assert_eq!(assign["code"], 0, "{assign}");
    assert!(
        agent
            .commands
            .lock()
            .unwrap()
            .iter()
            .skip(cmd_before_assign)
            .any(|c| {
                c.r#type == "NftForwardSetBlocked"
                    && c.data.get("port").and_then(|v| v.as_i64()) == Some(30203)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            }),
        "batch-assign restoring grant must unblock port 30203"
    );
    assert_eq!(pending_of(f_grant), 0);
    assert!(
        !agent.has_command("NftForwardSetBlocked", |c| {
            c.data.get("port").and_then(|v| v.as_i64()) == Some(30204)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }),
        "manual pause port 30204 must never be unblocked by recovery"
    );
    let (m_status, m_reason): (i32, String) = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT status, paused_reason FROM forward WHERE id = ?1",
            rusqlite::params![f_manual],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((m_status, m_reason), (0, "manual".to_string()));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn old_backup_without_pending_reusing_blocked_port_unblocks_on_manual_reconcile() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "oldbk-node", "serverIp": "203.0.113.142", "port": "30230-30240"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let agent = connect_mock_agent(&host, &secret).await;
    let tid = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "oldbk-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();

    // Import an old backup (NO forwardUnblockPending field) with one active and one manually paused forward.
    let cmd_before_import = agent.commands.lock().unwrap().len();
    let imported = api_post(
        &client,
        &host,
        "/api/v1/backup/import",
        Some(&admin_tok),
        json!({
            "confirmSensitive": true,
            "types": ["forwards"],
            "forwards": [
                {"id": 9101, "userId": 1, "userName": "admin_user", "name": "old-open", "tunnelId": tid, "remoteAddr": "198.51.100.71:443", "status": 1, "pausedReason": ""},
                {"id": 9102, "userId": 1, "userName": "admin_user", "name": "old-paused", "tunnelId": tid, "remoteAddr": "198.51.100.72:443", "status": 0, "pausedReason": "manual"}
            ],
            "forwardPorts": [
                {"forwardId": 9101, "nodeId": nid, "port": 30231, "hopIndex": 0, "targetAddr": ""},
                {"forwardId": 9102, "nodeId": nid, "port": 30232, "hopIndex": 0, "targetAddr": ""}
            ]
        }),
    )
    .await;
    assert_eq!(imported["code"], 0, "{imported}");
    assert_eq!(imported["data"]["autoSync"], false);
    // H6: no automatic agent commands during import, no pending seeded.
    assert_eq!(agent.commands.lock().unwrap().len(), cmd_before_import);
    let pending_cnt: i64 = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_cnt, 0);

    // Manual reconcile applies the plan AND unblocks desired-Open port 30231 while leaving paused 30232 blocked.
    let rec = api_post(
        &client,
        &host,
        "/api/v1/node/nftables/reconcile",
        Some(&admin_tok),
        json!({"nodeId": nid}),
    )
    .await;
    assert_eq!(rec["code"], 0, "{rec}");
    assert!(agent.has_command("NftForwardApply", |_| true));
    assert!(agent.has_command("NftForwardSetBlocked", |c| {
        c.data.get("port").and_then(|v| v.as_i64()) == Some(30231)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));
    assert!(!agent.has_command("NftForwardSetBlocked", |c| {
        c.data.get("port").and_then(|v| v.as_i64()) == Some(30232)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn external_to_agent_switch_and_batch_redeploy_unblock_open_ports() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let node = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "ext2ag-node", "serverIp": "203.0.113.143", "port": "30250-30260"}),
    )
    .await;
    assert_eq!(node["code"], 0, "{node}");
    let nid = node["data"]["id"].as_i64().unwrap();
    let nodes = api_post(&client, &host, "/api/v1/node/list", Some(&admin_tok), json!({})).await;
    let secret = nodes["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == nid)
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let agent = connect_mock_agent(&host, &secret).await;
    let tid = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "ext2ag-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();

    for (name, port) in [("e2a-open", 30251), ("e2a-paused", 30252)] {
        assert_eq!(
            api_post(
                &client,
                &host,
                "/api/v1/forward/create",
                Some(&admin_tok),
                json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.81:443"}),
            )
            .await["code"],
            0
        );
    }
    let f_open: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'e2a-open'", [], |r| r.get(0))
        .unwrap();
    let f_paused: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'e2a-paused'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/pause", Some(&admin_tok), json!({"id": f_paused}))
            .await["code"],
        0
    );

    // 1. forward/batch-redeploy unblocks open 30251, never paused 30252.
    let cmd_start = agent.commands.lock().unwrap().len();
    let f_redeploy = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [f_open, f_paused]}),
    )
    .await;
    assert_eq!(f_redeploy["code"], 0, "{f_redeploy}");
    {
        let cmds = agent.commands.lock().unwrap();
        assert!(cmds.iter().skip(cmd_start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30251)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }));
        assert!(!cmds.iter().skip(cmd_start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30252)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }));
    }

    // 2. tunnel/batch-redeploy unblocks open 30251, never paused 30252.
    let cmd_start = agent.commands.lock().unwrap().len();
    let t_redeploy = api_post(
        &client,
        &host,
        "/api/v1/tunnel/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [tid]}),
    )
    .await;
    assert_eq!(t_redeploy["code"], 0, "{t_redeploy}");
    assert_eq!(t_redeploy["data"]["successCount"], 1, "{t_redeploy}");
    {
        let cmds = agent.commands.lock().unwrap();
        assert!(cmds.iter().skip(cmd_start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30251)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }));
        assert!(!cmds.iter().skip(cmd_start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30252)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }));
    }

    // 3. external -> agent switch unblocks open 30251, never paused 30252.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE node SET forward_mode = 'external' WHERE id = ?1",
            rusqlite::params![nid],
        )
        .unwrap();
    }
    let cmd_start = agent.commands.lock().unwrap().len();
    let upd = api_post(
        &client,
        &host,
        "/api/v1/node/update",
        Some(&admin_tok),
        json!({"id": nid, "name": "ext2ag-node", "serverIp": "203.0.113.143", "forwardMode": "agent"}),
    )
    .await;
    assert_eq!(upd["code"], 0, "{upd}");
    {
        let cmds = agent.commands.lock().unwrap();
        assert!(cmds.iter().skip(cmd_start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30251)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }));
        assert!(!cmds.iter().skip(cmd_start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(30252)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        }));
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn enforce_quota_pause_recovers_on_user_update_batch_assign_and_tunnel_reenable() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let nid = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "qp-node", "serverIp": "203.0.113.151", "port": "30300-30320"}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let secret: String = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT secret FROM node WHERE id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    let agent = connect_mock_agent(&host, &secret).await;
    let t1 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "qp-t1", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let t2 = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "qp-t2", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "qpuser", "pwd": "qp_user_password", "flow": 100, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "qpuser")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": t1}, {"tunnelId": t2}]}),
        )
        .await["code"],
        0
    );
    let user_tok = login_token(&client, &host, "qpuser", "qp_user_password").await;

    for (name, tid, port) in [
        ("qp-f1", t1, 30301),
        ("qp-f2", t1, 30302),
        ("qp-f3", t2, 30303),
        ("qp-manual", t1, 30304),
        ("qp-legacy", t1, 30305),
    ] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&user_tok),
            json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.71:443"}),
        )
        .await;
        assert_eq!(res["code"], 0, "{res}");
    }
    let fid_of = |name: &str| -> i64 {
        pool.get()
            .unwrap()
            .query_row("SELECT id FROM forward WHERE name = ?1", rusqlite::params![name], |r| r.get(0))
            .unwrap()
    };
    let status_of = |fid: i64| -> (i32, String) {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    let f1 = fid_of("qp-f1");
    let f2 = fid_of("qp-f2");
    let f3 = fid_of("qp-f3");
    let f_manual = fid_of("qp-manual");
    let f_legacy = fid_of("qp-legacy");

    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![f_manual],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = '' WHERE id = ?1",
            rusqlite::params![f_legacy],
        )
        .unwrap();
        conn.execute(
            "UPDATE \"user\" SET in_flow = 2000000, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
    }

    // 1. Trigger enforce via user/update keeping user over quota -> f1/f2/f3 paused as 'quota' and blocked.
    let before = agent.commands.lock().unwrap().len();
    let lower = api_post(
        &client,
        &host,
        "/api/v1/user/update",
        Some(&admin_tok),
        json!({"id": uid, "user": "qpuser", "flow": 0, "flowMiB": 1, "num": 10, "status": 1}),
    )
    .await;
    assert_eq!(lower["code"], 0, "{lower}");
    for fid in [f1, f2, f3] {
        assert_eq!(status_of(fid), (0, "quota".to_string()));
    }
    for port in [30301, 30302, 30303] {
        assert!(
            agent
                .commands
                .lock()
                .unwrap()
                .iter()
                .skip(before)
                .any(|c| {
                    c.r#type == "NftForwardSetBlocked"
                        && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                        && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(true)
                }),
            "enforce must block port {port}"
        );
    }

    // 2. Raise quota via user/update -> f1/f2/f3 auto-restore & unblock; manual/legacy stay paused & blocked.
    let before = agent.commands.lock().unwrap().len();
    let raise = api_post(
        &client,
        &host,
        "/api/v1/user/update",
        Some(&admin_tok),
        json!({"id": uid, "user": "qpuser", "flow": 100, "flowMiB": 0, "num": 10, "status": 1}),
    )
    .await;
    assert_eq!(raise["code"], 0, "{raise}");
    for fid in [f1, f2, f3] {
        assert_eq!(status_of(fid), (1, "".to_string()));
    }
    {
        let cmds = agent.commands.lock().unwrap();
        for port in [30301, 30302, 30303] {
            assert!(
                cmds.iter().skip(before).any(|c| {
                    c.r#type == "NftForwardSetBlocked"
                        && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                        && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
                }),
                "user/update raising quota must unblock port {port}"
            );
        }
        for port in [30304, 30305] {
            assert!(
                !cmds.iter().skip(before).any(|c| {
                    c.r#type == "NftForwardSetBlocked"
                        && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                        && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
                }),
                "manual/legacy paused port {port} must never be unblocked"
            );
        }
    }

    // 3. Revoke t1 grant via batch-assign (enforce sets f1/f2 to quota-pause), then restore t1 -> f1/f2 recover.
    let revoke = api_post(
        &client,
        &host,
        "/api/v1/tunnel/user/batch-assign",
        Some(&admin_tok),
        json!({"userId": uid, "tunnels": [{"tunnelId": t2}]}),
    )
    .await;
    assert_eq!(revoke["code"], 0, "{revoke}");
    assert_eq!(status_of(f1), (0, "quota".to_string()));
    assert_eq!(status_of(f2), (0, "quota".to_string()));
    assert_eq!(status_of(f3), (1, "".to_string()));

    let before = agent.commands.lock().unwrap().len();
    let restore = api_post(
        &client,
        &host,
        "/api/v1/tunnel/user/batch-assign",
        Some(&admin_tok),
        json!({"userId": uid, "tunnels": [{"tunnelId": t1}, {"tunnelId": t2}]}),
    )
    .await;
    assert_eq!(restore["code"], 0, "{restore}");
    assert_eq!(status_of(f1), (1, "".to_string()));
    assert_eq!(status_of(f2), (1, "".to_string()));
    {
        let cmds = agent.commands.lock().unwrap();
        for port in [30301, 30302] {
            assert!(
                cmds.iter().skip(before).any(|c| {
                    c.r#type == "NftForwardSetBlocked"
                        && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                        && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
                }),
                "batch-assign restoring grant must unblock quota-paused port {port}"
            );
        }
        for port in [30304, 30305] {
            assert!(!cmds.iter().skip(before).any(|c| {
                c.r#type == "NftForwardSetBlocked"
                    && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            }));
        }
    }

    // 4. Disable t2 and quota-pause f3, then status-only tunnel/update re-enable -> f3 recovers.
    {
        let conn = pool.get().unwrap();
        conn.execute("UPDATE tunnel SET status = 0 WHERE id = ?1", rusqlite::params![t2])
            .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f3],
        )
        .unwrap();
    }
    let before = agent.commands.lock().unwrap().len();
    let reenable = api_post(
        &client,
        &host,
        "/api/v1/tunnel/update",
        Some(&admin_tok),
        json!({"id": t2, "name": "qp-t2", "status": 1}),
    )
    .await;
    assert_eq!(reenable["code"], 0, "{reenable}");
    assert_eq!(status_of(f3), (1, "".to_string()));
    assert!(
        agent
            .commands
            .lock()
            .unwrap()
            .iter()
            .skip(before)
            .any(|c| {
                c.r#type == "NftForwardSetBlocked"
                    && c.data.get("port").and_then(|v| v.as_i64()) == Some(30303)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            }),
        "tunnel/update re-enable must unblock quota-paused port 30303"
    );
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn offline_reconcile_and_batch_redeploy_queue_unblocks_for_reconnect() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let nid = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "offrec-node", "serverIp": "203.0.113.152", "port": "30310-30320"}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let secret: String = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT secret FROM node WHERE id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    let agent = connect_mock_agent(&host, &secret).await;
    let tid = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "offrec-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    for (name, port) in [("offrec-open", 30311), ("offrec-paused", 30312)] {
        assert_eq!(
            api_post(
                &client,
                &host,
                "/api/v1/forward/create",
                Some(&admin_tok),
                json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.82:443"}),
            )
            .await["code"],
            0
        );
    }
    let f_open: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'offrec-open'", [], |r| r.get(0))
        .unwrap();
    let f_paused: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT id FROM forward WHERE name = 'offrec-paused'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        api_post(&client, &host, "/api/v1/forward/pause", Some(&admin_tok), json!({"id": f_paused}))
            .await["code"],
        0
    );

    // Take node offline and clear any pending rows.
    agent.disconnect();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status: i32 = pool
            .get()
            .unwrap()
            .query_row("SELECT status FROM node WHERE id = ?1", rusqlite::params![nid], |r| {
                r.get(0)
            })
            .unwrap();
        if status == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "node did not go offline");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let clear_pending = || {
        pool.get()
            .unwrap()
            .execute("DELETE FROM forward_unblock_pending", [])
            .unwrap();
    };
    let pending_ports = || -> Vec<(i64, i64)> {
        let conn = pool.get().unwrap();
        let mut s = conn
            .prepare("SELECT forward_id, port FROM forward_unblock_pending WHERE node_id = ?1 ORDER BY forward_id, port")
            .unwrap();
        let rows: Vec<(i64, i64)> = s
            .query_map(rusqlite::params![nid], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .flatten()
            .collect();
        rows
    };

    // 1. Offline node/nftables/reconcile returns error AND still queues f_open (not f_paused).
    clear_pending();
    let rec = api_post(
        &client,
        &host,
        "/api/v1/node/nftables/reconcile",
        Some(&admin_tok),
        json!({"nodeId": nid}),
    )
    .await;
    assert_ne!(rec["code"], 0, "offline reconcile must report failure: {rec}");
    assert_eq!(pending_ports(), vec![(f_open, 30311)]);

    // 2. Offline admin forward/batch-redeploy reports failCount AND still queues f_open (not f_paused).
    clear_pending();
    let fre = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [f_open, f_paused]}),
    )
    .await;
    assert_eq!(fre["code"], 0, "{fre}");
    assert!(fre["data"]["failCount"].as_i64().unwrap_or(0) >= 1, "{fre}");
    assert_eq!(pending_ports(), vec![(f_open, 30311)]);

    // 3. Offline tunnel/batch-redeploy reports failCount == 1 AND still queues f_open (not f_paused).
    clear_pending();
    let tre = api_post(
        &client,
        &host,
        "/api/v1/tunnel/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [tid]}),
    )
    .await;
    assert_eq!(tre["code"], 0, "{tre}");
    assert_eq!(tre["data"]["failCount"], 1, "{tre}");
    assert_eq!(pending_ports(), vec![(f_open, 30311)]);

    // Reconnect: pending unblock replays for 30311, clears table, and never touches 30312.
    let agent2 = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if pending_ports().is_empty()
            && agent2.has_command("NftForwardSetBlocked", |c| {
                c.data.get("port").and_then(|v| v.as_i64()) == Some(30311)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            })
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "queued unblock was not replayed on reconnect");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(!agent2.has_command("NftForwardSetBlocked", |c| {
        c.data.get("port").and_then(|v| v.as_i64()) == Some(30312)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn quota_paused_forward_recovers_on_tunnel_change_and_manual_recovery_entries() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let nid = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "r4-node", "serverIp": "203.0.113.161", "port": "30400-30430"}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let secret: String = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT secret FROM node WHERE id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    let agent = connect_mock_agent(&host, &secret).await;

    let t_blocked = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "r4-t-blocked", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let t_ok = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "r4-t-ok", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "r4user", "pwd": "r4_user_password", "flow": 100, "flowMiB": 0, "num": 20}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "r4user")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": t_blocked}, {"tunnelId": t_ok}]}),
        )
        .await["code"],
        0
    );
    let user_tok = login_token(&client, &host, "r4user", "r4_user_password").await;

    for (name, tid, port) in [
        ("r4-upd", t_blocked, 30401),
        ("r4-batch", t_blocked, 30402),
        ("r4-manual", t_blocked, 30403),
        ("r4-legacy", t_blocked, 30404),
        ("r4-rec-fwd", t_ok, 30405),
        ("r4-rec-node", t_ok, 30406),
        ("r4-rec-tun", t_ok, 30407),
        ("r4-rec-e2a", t_ok, 30408),
    ] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&user_tok),
            json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.91:443"}),
        )
        .await;
        assert_eq!(res["code"], 0, "{res}");
    }

    let fid_of = |name: &str| -> i64 {
        pool.get()
            .unwrap()
            .query_row("SELECT id FROM forward WHERE name = ?1", rusqlite::params![name], |r| r.get(0))
            .unwrap()
    };
    let status_of = |fid: i64| -> (i32, String) {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    let unblocked_since = |start: usize, port: i64| -> bool {
        agent.commands.lock().unwrap().iter().skip(start).any(|c| {
            c.r#type == "NftForwardSetBlocked"
                && c.data.get("port").and_then(|v| v.as_i64()) == Some(port)
                && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
        })
    };

    let f_upd = fid_of("r4-upd");
    let f_batch = fid_of("r4-batch");
    let f_manual = fid_of("r4-manual");
    let f_legacy = fid_of("r4-legacy");
    let f_rec_fwd = fid_of("r4-rec-fwd");
    let f_rec_node = fid_of("r4-rec-node");
    let f_rec_tun = fid_of("r4-rec-tun");
    let f_rec_e2a = fid_of("r4-rec-e2a");

    // Exhaust t_blocked per-tunnel quota so enforce pauses f_upd/f_batch as 'quota';
    // mark f_manual ('manual'), f_legacy (''), and recovery fixtures on t_ok ('quota').
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE user_tunnel SET flow = 0, flow_mib = 1, in_flow = 2000000, out_flow = 0
             WHERE user_id = ?1 AND tunnel_id = ?2",
            rusqlite::params![uid, t_blocked],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id IN (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![f_upd, f_batch, f_rec_fwd, f_rec_node, f_rec_tun, f_rec_e2a],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![f_manual],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = '' WHERE id = ?1",
            rusqlite::params![f_legacy],
        )
        .unwrap();
    }

    // 1. forward/update moves quota-paused f_upd from t_blocked -> t_ok: auto-restores & unblocks.
    let before = agent.commands.lock().unwrap().len();
    let upd = api_post(
        &client,
        &host,
        "/api/v1/forward/update",
        Some(&user_tok),
        json!({"id": f_upd, "name": "r4-upd", "tunnelId": t_ok, "inPort": 30401, "remoteAddr": "198.51.100.91:443"}),
    )
    .await;
    assert_eq!(upd["code"], 0, "{upd}");
    assert_eq!(status_of(f_upd), (1, "".to_string()));
    assert!(unblocked_since(before, 30401), "forward/update must unblock port 30401");

    // 2. forward/batch-change-tunnel moves [f_batch, f_manual, f_legacy] -> t_ok:
    // only f_batch recovers; manual & legacy stay paused and blocked.
    let before = agent.commands.lock().unwrap().len();
    let bct = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-change-tunnel",
        Some(&user_tok),
        json!({"forwardIds": [f_batch, f_manual, f_legacy], "targetTunnelId": t_ok}),
    )
    .await;
    assert_eq!(bct["code"], 0, "{bct}");
    assert_eq!(bct["data"]["successCount"], 3, "{bct}");
    assert_eq!(status_of(f_batch), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(unblocked_since(before, 30402), "batch-change-tunnel must unblock port 30402");
    assert!(!unblocked_since(before, 30403), "manual pause 30403 must never be unblocked");
    assert!(!unblocked_since(before, 30404), "legacy pause 30404 must never be unblocked");

    // 3a. forward/batch-redeploy restores quota-paused f_rec_fwd (never manual/legacy).
    let before = agent.commands.lock().unwrap().len();
    let fre = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [f_rec_fwd, f_manual, f_legacy]}),
    )
    .await;
    assert_eq!(fre["code"], 0, "{fre}");
    assert_eq!(status_of(f_rec_fwd), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(unblocked_since(before, 30405), "batch-redeploy must unblock port 30405");
    assert!(!unblocked_since(before, 30403));
    assert!(!unblocked_since(before, 30404));

    // 3b. node/nftables/reconcile restores remaining policy-allowed quota-paused rows (f_rec_node, f_rec_tun, f_rec_e2a).
    let before = agent.commands.lock().unwrap().len();
    let rec = api_post(
        &client,
        &host,
        "/api/v1/node/nftables/reconcile",
        Some(&admin_tok),
        json!({"nodeId": nid}),
    )
    .await;
    assert_eq!(rec["code"], 0, "{rec}");
    assert_eq!(status_of(f_rec_node), (1, "".to_string()));
    assert_eq!(status_of(f_rec_tun), (1, "".to_string()));
    assert_eq!(status_of(f_rec_e2a), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(unblocked_since(before, 30406));
    assert!(unblocked_since(before, 30407));
    assert!(unblocked_since(before, 30408));
    assert!(!unblocked_since(before, 30403));
    assert!(!unblocked_since(before, 30404));

    // 3c. tunnel/batch-redeploy restores quota-paused f_rec_tun.
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_rec_tun],
        )
        .unwrap();
    let before = agent.commands.lock().unwrap().len();
    let tre = api_post(
        &client,
        &host,
        "/api/v1/tunnel/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [t_ok]}),
    )
    .await;
    assert_eq!(tre["code"], 0, "{tre}");
    assert_eq!(status_of(f_rec_tun), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(unblocked_since(before, 30407));
    assert!(!unblocked_since(before, 30403));
    assert!(!unblocked_since(before, 30404));

    // 3d. node/update (external -> agent) restores quota-paused f_rec_e2a.
    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE node SET forward_mode = 'external' WHERE id = ?1",
            rusqlite::params![nid],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_rec_e2a],
        )
        .unwrap();
    }
    let before = agent.commands.lock().unwrap().len();
    let e2a = api_post(
        &client,
        &host,
        "/api/v1/node/update",
        Some(&admin_tok),
        json!({"id": nid, "name": "r4-node", "serverIp": "203.0.113.161", "forwardMode": "agent"}),
    )
    .await;
    assert_eq!(e2a["code"], 0, "{e2a}");
    assert_eq!(status_of(f_rec_e2a), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(unblocked_since(before, 30408));
    assert!(!unblocked_since(before, 30403));
    assert!(!unblocked_since(before, 30404));

    // 4. user/reset restores a portless quota-paused forward (never manual/legacy).
    let f_portless: i64 = {
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
             VALUES (?1, 'r4user', 'r4-portless', ?2, '198.51.100.92:443', 0, 0, 0, 'quota')",
            rusqlite::params![uid, t_ok],
        )
        .unwrap();
        conn.last_insert_rowid()
    };
    let rst = api_post(
        &client,
        &host,
        "/api/v1/user/reset",
        Some(&admin_tok),
        json!({"id": uid, "type": 1}),
    )
    .await;
    assert_eq!(rst["code"], 0, "{rst}");
    assert_eq!(status_of(f_portless), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn tunnel_chain_ip_pref_update_and_offline_user_update_recover_quota_pause() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let nid = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "r4b-node", "serverIp": "203.0.113.162", "port": "30440-30460"}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let secret: String = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT secret FROM node WHERE id = ?1",
            rusqlite::params![nid],
            |r| r.get(0),
        )
        .unwrap();
    let agent = connect_mock_agent(&host, &secret).await;

    let tid = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "r4b-tunnel", "type": 1, "flow": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "r4buser", "pwd": "r4b_user_password", "flow": 100, "flowMiB": 0, "num": 10}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "r4buser")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": tid}]}),
        )
        .await["code"],
        0
    );
    let user_tok = login_token(&client, &host, "r4buser", "r4b_user_password").await;

    for (name, port) in [
        ("r4b-quota", 30441),
        ("r4b-manual", 30442),
        ("r4b-legacy", 30443),
    ] {
        let res = api_post(
            &client,
            &host,
            "/api/v1/forward/create",
            Some(&user_tok),
            json!({"name": name, "tunnelId": tid, "inPort": port, "remoteAddr": "198.51.100.93:443"}),
        )
        .await;
        assert_eq!(res["code"], 0, "{res}");
    }
    let fid_of = |name: &str| -> i64 {
        pool.get()
            .unwrap()
            .query_row("SELECT id FROM forward WHERE name = ?1", rusqlite::params![name], |r| r.get(0))
            .unwrap()
    };
    let status_of = |fid: i64| -> (i32, String) {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    let f_quota = fid_of("r4b-quota");
    let f_manual = fid_of("r4b-manual");
    let f_legacy = fid_of("r4b-legacy");

    {
        let conn = pool.get().unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'manual' WHERE id = ?1",
            rusqlite::params![f_manual],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = '' WHERE id = ?1",
            rusqlite::params![f_legacy],
        )
        .unwrap();
    }

    // 1. tunnel/update with chain update (`inNodeId`) restores quota-paused f_quota (not manual/legacy).
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_quota],
        )
        .unwrap();
    let before = agent.commands.lock().unwrap().len();
    let chain_upd = api_post(
        &client,
        &host,
        "/api/v1/tunnel/update",
        Some(&admin_tok),
        json!({"id": tid, "name": "r4b-tunnel", "status": 1, "inNodeId": [{"nodeId": nid}]}),
    )
    .await;
    assert_eq!(chain_upd["code"], 0, "{chain_upd}");
    assert_eq!(status_of(f_quota), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(agent.commands.lock().unwrap().iter().skip(before).any(|c| {
        c.r#type == "NftForwardSetBlocked"
            && c.data.get("port").and_then(|v| v.as_i64()) == Some(30441)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    // 2. tunnel/update with ipPreference change restores quota-paused f_quota (not manual/legacy).
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_quota],
        )
        .unwrap();
    let before = agent.commands.lock().unwrap().len();
    let ip_upd = api_post(
        &client,
        &host,
        "/api/v1/tunnel/update",
        Some(&admin_tok),
        json!({"id": tid, "name": "r4b-tunnel", "status": 1, "ipPreference": "v4"}),
    )
    .await;
    assert_eq!(ip_upd["code"], 0, "{ip_upd}");
    assert_eq!(status_of(f_quota), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    assert!(agent.commands.lock().unwrap().iter().skip(before).any(|c| {
        c.r#type == "NftForwardSetBlocked"
            && c.data.get("port").and_then(|v| v.as_i64()) == Some(30441)
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    // 3. Offline user/update raising quota restores f_quota and queues pending unblock for reconnect.
    agent.disconnect();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let st: i32 = pool
            .get()
            .unwrap()
            .query_row("SELECT status FROM node WHERE id = ?1", rusqlite::params![nid], |r| {
                r.get(0)
            })
            .unwrap();
        if st == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "node did not go offline");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    {
        let conn = pool.get().unwrap();
        conn.execute("DELETE FROM forward_unblock_pending", []).unwrap();
        conn.execute(
            "UPDATE \"user\" SET flow = 0, flow_mib = 1, in_flow = 2000000, out_flow = 0 WHERE id = ?1",
            rusqlite::params![uid],
        )
        .unwrap();
        conn.execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_quota],
        )
        .unwrap();
    }
    let raise_off = api_post(
        &client,
        &host,
        "/api/v1/user/update",
        Some(&admin_tok),
        json!({"id": uid, "user": "r4buser", "flow": 100, "flowMiB": 0, "num": 10, "status": 1}),
    )
    .await;
    assert_eq!(raise_off["code"], 0, "{raise_off}");
    assert_eq!(status_of(f_quota), (1, "".to_string()));
    assert_eq!(status_of(f_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_legacy), (0, "".to_string()));
    let pending_ports: Vec<(i64, i64)> = {
        let conn = pool.get().unwrap();
        let mut s = conn
            .prepare("SELECT forward_id, port FROM forward_unblock_pending WHERE node_id = ?1 ORDER BY forward_id, port")
            .unwrap();
        let rows: Vec<(i64, i64)> = s
            .query_map(rusqlite::params![nid], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .flatten()
            .collect();
        rows
    };
    assert_eq!(pending_ports, vec![(f_quota, 30441)]);

    let agent2 = connect_mock_agent(&host, &secret).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let cnt: i64 = pool
            .get()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM forward_unblock_pending WHERE node_id = ?1",
                rusqlite::params![nid],
                |r| r.get(0),
            )
            .unwrap();
        if cnt == 0
            && agent2.has_command("NftForwardSetBlocked", |c| {
                c.data.get("port").and_then(|v| v.as_i64()) == Some(30441)
                    && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
            })
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "queued unblock not replayed on reconnect");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(!agent2.has_command("NftForwardSetBlocked", |c| {
        matches!(c.data.get("port").and_then(|v| v.as_i64()), Some(30442 | 30443))
            && c.data.get("blocked").and_then(|v| v.as_bool()) == Some(false)
    }));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn manual_recovery_restores_external_direct_inbound_and_portless_quota_forwards() {
    let (host, client, shutdown_tx, pool) = spawn_test_server_with_pool().await;
    let admin_tok = login_token(&client, &host, "admin_user", "admin_user").await;

    let n_ext = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "r5-ext", "serverIp": "203.0.113.171", "port": "30500-30520"}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let n_land = api_post(
        &client,
        &host,
        "/api/v1/node/create",
        Some(&admin_tok),
        json!({"name": "r5-land", "serverIp": "203.0.113.172", "port": "30521-30540"}),
    )
    .await["data"]["id"]
        .as_i64()
        .unwrap();
    let land_secret: String = pool
        .get()
        .unwrap()
        .query_row(
            "SELECT secret FROM node WHERE id = ?1",
            rusqlite::params![n_land],
            |r| r.get(0),
        )
        .unwrap();
    let _land_agent = connect_mock_agent(&host, &land_secret).await;

    let t_ext_res = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "r5-t-ext", "type": 1, "flow": 1, "inNodeId": [{"nodeId": n_ext}]}),
    )
    .await;
    assert_eq!(t_ext_res["code"], 0, "t_ext create failed: {t_ext_res}");
    let t_ext = t_ext_res["data"]["id"].as_i64().unwrap();
    let t_dir_res = api_post(
        &client,
        &host,
        "/api/v1/tunnel/create",
        Some(&admin_tok),
        json!({"name": "r5-t-dir", "type": 2, "flow": 1, "inNodeId": [{"nodeId": n_ext}], "outNodeId": [{"nodeId": n_land}]}),
    )
    .await;
    assert_eq!(t_dir_res["code"], 0, "t_dir create failed: {t_dir_res}");
    let t_dir = t_dir_res["data"]["id"].as_i64().unwrap();
    // Switch n_ext to external after tunnel creation to simulate legacy/imported external-only tunnel.
    pool.get()
        .unwrap()
        .execute(
            "UPDATE node SET forward_mode = 'external' WHERE id = ?1",
            rusqlite::params![n_ext],
        )
        .unwrap();

    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/user/create",
            Some(&admin_tok),
            json!({"user": "r5user", "pwd": "r5_user_password", "flow": 100, "flowMiB": 0, "num": 20}),
        )
        .await["code"],
        0
    );
    let users = api_post(&client, &host, "/api/v1/user/list", Some(&admin_tok), json!({})).await;
    let uid = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"] == "r5user")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        api_post(
            &client,
            &host,
            "/api/v1/tunnel/user/batch-assign",
            Some(&admin_tok),
            json!({"userId": uid, "tunnels": [{"tunnelId": t_ext}, {"tunnelId": t_dir}]}),
        )
        .await["code"],
        0
    );
    let user_tok = login_token(&client, &host, "r5user", "r5_user_password").await;

    let seed_fwd = |name: &str, tid: i64, status: i32, reason: &str, fp_node_port: Option<(i64, i64)>| -> i64 {
        let conn = pool.get().unwrap();
        conn.execute(
            "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, created_time, updated_time, status, paused_reason)
             VALUES (?1, 'r5user', ?2, ?3, '198.51.100.95:443', 0, 0, ?4, ?5)",
            rusqlite::params![uid, name, tid, status, reason],
        )
        .unwrap();
        let fid = conn.last_insert_rowid();
        if let Some((nid, port)) = fp_node_port {
            conn.execute(
                "INSERT INTO forward_port (forward_id, node_id, port, hop_index, target_addr)
                 VALUES (?1, ?2, ?3, 0, '198.51.100.95:443')",
                rusqlite::params![fid, nid, port],
            )
            .unwrap();
        }
        fid
    };
    let status_of = |fid: i64| -> (i32, String) {
        pool.get()
            .unwrap()
            .query_row(
                "SELECT status, paused_reason FROM forward WHERE id = ?1",
                rusqlite::params![fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };

    let f_ext_rec = seed_fwd("r5-ext-rec", t_ext, 0, "quota", Some((n_ext, 30501)));
    let f_ext_tun = seed_fwd("r5-ext-tun", t_ext, 0, "quota", Some((n_ext, 30502)));
    let f_ext_manual = seed_fwd("r5-ext-manual", t_ext, 0, "manual", Some((n_ext, 30503)));
    let f_ext_legacy = seed_fwd("r5-ext-legacy", t_ext, 0, "", Some((n_ext, 30504)));
    // Direct-inbound style: tunnel t_dir contains n_land (agent), but forward only has fp on n_ext.
    let f_dir_quota = seed_fwd("r5-dir-quota", t_dir, 0, "quota", Some((n_ext, 30505)));
    let f_portless_quota = seed_fwd("r5-portless-quota", t_ext, 0, "quota", None);
    let f_portless_manual = seed_fwd("r5-portless-manual", t_ext, 0, "manual", None);
    let f_portless_legacy = seed_fwd("r5-portless-legacy", t_ext, 0, "", None);

    // Backup export -> wipe forwards -> backup import (H6: keeps quota rows paused until manual recovery).
    let exported: Value = client
        .post(format!("http://{host}/api/v1/backup/export"))
        .header("Authorization", &admin_tok)
        .json(&json!({"types": ["nodes", "tunnels", "users", "userTunnels", "forwards"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    {
        let conn = pool.get().unwrap();
        conn.execute("DELETE FROM forward_port", []).unwrap();
        conn.execute("DELETE FROM forward", []).unwrap();
    }
    let mut payload = exported;
    payload["confirmSensitive"] = json!(true);
    payload["types"] = json!(["nodes", "tunnels", "users", "userTunnels", "forwards"]);
    let imported = api_post(
        &client,
        &host,
        "/api/v1/backup/import",
        Some(&admin_tok),
        payload,
    )
    .await;
    assert_eq!(imported["code"], 0, "{imported}");
    assert_eq!(status_of(f_ext_rec), (0, "quota".to_string()));
    assert_eq!(status_of(f_dir_quota), (0, "quota".to_string()));
    assert_eq!(status_of(f_portless_quota), (0, "quota".to_string()));

    // 1a. Reconcile on landing agent n_land (no fp row for f_dir_quota) restores f_dir_quota.
    let rec_land = api_post(
        &client,
        &host,
        "/api/v1/node/nftables/reconcile",
        Some(&admin_tok),
        json!({"nodeId": n_land}),
    )
    .await;
    assert_eq!(rec_land["code"], 0, "{rec_land}");
    assert_eq!(status_of(f_dir_quota), (1, "".to_string()));
    assert_eq!(status_of(f_ext_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_ext_legacy), (0, "".to_string()));

    // 1b. Reconcile on external node n_ext restores external-only & portless quota rows on t_ext.
    let rec_ext = api_post(
        &client,
        &host,
        "/api/v1/node/nftables/reconcile",
        Some(&admin_tok),
        json!({"nodeId": n_ext}),
    )
    .await;
    assert_eq!(rec_ext["code"], 0, "{rec_ext}");
    assert_eq!(status_of(f_ext_rec), (1, "".to_string()));
    assert_eq!(status_of(f_ext_tun), (1, "".to_string()));
    assert_eq!(status_of(f_portless_quota), (1, "".to_string()));
    assert_eq!(status_of(f_ext_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_ext_legacy), (0, "".to_string()));
    assert_eq!(status_of(f_portless_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_portless_legacy), (0, "".to_string()));

    // 1c. tunnel/batch-redeploy on external-only tunnel t_ext restores quota rows (including portless).
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id IN (?1, ?2)",
            rusqlite::params![f_ext_tun, f_portless_quota],
        )
        .unwrap();
    let tre = api_post(
        &client,
        &host,
        "/api/v1/tunnel/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [t_ext]}),
    )
    .await;
    assert_eq!(tre["code"], 0, "{tre}");
    assert_eq!(status_of(f_ext_tun), (1, "".to_string()));
    assert_eq!(status_of(f_portless_quota), (1, "".to_string()));
    assert_eq!(status_of(f_ext_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_ext_legacy), (0, "".to_string()));
    assert_eq!(status_of(f_portless_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_portless_legacy), (0, "".to_string()));

    // 2. forward/batch-redeploy on portless quota forward restores status (admin & non-admin without 403).
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_portless_quota],
        )
        .unwrap();
    let fre_user = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-redeploy",
        Some(&user_tok),
        json!({"ids": [f_portless_quota, f_portless_manual, f_portless_legacy]}),
    )
    .await;
    assert_eq!(fre_user["code"], 0, "owned portless batch-redeploy must not 403: {fre_user}");
    assert_eq!(fre_user["data"]["successCount"], 1, "{fre_user}");
    assert_eq!(fre_user["data"]["failCount"], 2, "{fre_user}");
    assert_eq!(status_of(f_portless_quota), (1, "".to_string()));
    assert_eq!(status_of(f_portless_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_portless_legacy), (0, "".to_string()));

    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_portless_quota],
        )
        .unwrap();
    let fre_admin = api_post(
        &client,
        &host,
        "/api/v1/forward/batch-redeploy",
        Some(&admin_tok),
        json!({"ids": [f_portless_quota, f_portless_manual, f_portless_legacy]}),
    )
    .await;
    assert_eq!(fre_admin["code"], 0, "{fre_admin}");
    assert_eq!(fre_admin["data"]["successCount"], 1, "{fre_admin}");
    assert_eq!(fre_admin["data"]["failCount"], 2, "{fre_admin}");
    assert_eq!(status_of(f_portless_quota), (1, "".to_string()));
    assert_eq!(status_of(f_portless_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_portless_legacy), (0, "".to_string()));

    // 2b. node/update address change restores single-hop external/portless quota forward (never manual/legacy).
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id IN (?1, ?2)",
            rusqlite::params![f_ext_rec, f_portless_quota],
        )
        .unwrap();
    let addr_upd = api_post(
        &client,
        &host,
        "/api/v1/node/update",
        Some(&admin_tok),
        json!({"id": n_ext, "name": "r5-ext", "serverIp": "203.0.113.175", "forwardMode": "external"}),
    )
    .await;
    assert_eq!(addr_upd["code"], 0, "{addr_upd}");
    assert_eq!(status_of(f_ext_rec), (1, "".to_string()));
    assert_eq!(status_of(f_portless_quota), (1, "".to_string()));
    assert_eq!(status_of(f_ext_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_ext_legacy), (0, "".to_string()));
    assert_eq!(status_of(f_portless_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_portless_legacy), (0, "".to_string()));

    // 3. external -> agent switch on n_ext restores portless quota forward on t_ext (not manual/legacy).
    pool.get()
        .unwrap()
        .execute(
            "UPDATE forward SET status = 0, paused_reason = 'quota' WHERE id = ?1",
            rusqlite::params![f_portless_quota],
        )
        .unwrap();
    let e2a = api_post(
        &client,
        &host,
        "/api/v1/node/update",
        Some(&admin_tok),
        json!({"id": n_ext, "name": "r5-ext", "serverIp": "203.0.113.175", "forwardMode": "agent"}),
    )
    .await;
    assert_eq!(e2a["code"], 0, "{e2a}");
    assert_eq!(status_of(f_portless_quota), (1, "".to_string()));
    assert_eq!(status_of(f_portless_manual), (0, "manual".to_string()));
    assert_eq!(status_of(f_portless_legacy), (0, "".to_string()));

    let _ = shutdown_tx.send(true);
}
