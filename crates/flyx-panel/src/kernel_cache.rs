//! Panel-side content-addressed cache of kernel archives and geodata
//! files, for nodes flagged `download_via_panel` whose network cannot
//! reach GitHub / the geodata source directly.
//!
//! Files live in `kernel-cache/{sha256}` next to `agent-cache` (see
//! [`crate::agent_cache`]). The panel downloads each file once from its
//! official https URL (github.com, dl.nssurge.com) or the admin
//! configured geodata https URL, verifies the pinned SHA-256 while
//! streaming, and only then dispatches the kernel apply command with a
//! per-node, per-file download token (`panelTokens` / `panelToken` in
//! the protocol). The agent pulls the file from
//! `GET /api/v1/open_api/kernel/file/{sha256}?token=...` over the panel
//! channel and re-verifies the hash itself.
//!
//! Download tokens mirror the agent-release tokens in
//! [`crate::agent_cache`]: stateless SHA-256 signatures keyed by the
//! panel JWT secret, bound to one node and one file hash, short TTL,
//! in-memory use limit counted under a distinct key so kernel and
//! agent tokens never share a budget. Turning `download_via_panel`
//! off (or deleting the node) revokes outstanding tokens at once.

use crate::agent_cache::{consume_download_token, random_hex, set_perms, sha256_file, TokenError};
use crate::config::PanelConfig;
use crate::db::record_audit;
use crate::routes::helpers::{extract_client_ip, validate_fetch_http_target};
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Extension, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// TTL for kernel/geodata download tokens. The apply command is
/// dispatched right after issuance and the agent downloads within
/// seconds; 900s leaves room for a slow panel channel + retries.
pub const KERNEL_TOKEN_TTL_SECS: i64 = 900;
/// A token may fetch its file at most this many times (one download
/// plus retries), same budget as agent-release tokens.
pub const KERNEL_TOKEN_MAX_USES: u32 = crate::agent_cache::TOKEN_MAX_USES;

const MAX_KERNEL_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CONCURRENT_DOWNLOADS: usize = 4;
const MAX_REDIRECT_HOPS: usize = 5;

/// Cache root: `kernel-cache` next to the `agent-cache` directory.
pub fn kernel_cache_dir(cfg: &PanelConfig) -> PathBuf {
    let agent_dir = crate::agent_cache::cache_dir(cfg);
    match agent_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("kernel-cache"),
        _ => PathBuf::from("kernel-cache"),
    }
}

/// Normalize a SHA-256 hex string (64 hex chars, lowercased). This is
/// the only shape allowed to become a cache file name or a token
/// binding, so path traversal through the hash is impossible.
pub fn normalize_sha256(raw: &str) -> Option<String> {
    let v = raw.trim().to_ascii_lowercase();
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(v)
    } else {
        None
    }
}

fn kernel_file_path(dir: &FsPath, sha256: &str) -> PathBuf {
    dir.join(sha256)
}

#[derive(Debug, Clone)]
pub struct CachedKernelFile {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

/// Hostnames that are private by definition (no DNS needed):
/// localhost names, mDNS/internal suffixes, cloud metadata names,
/// and single-label names, which only resolve inside a private
/// network. Official kernel hosts and admin geodata sources are
/// always FQDNs or public IP literals.
fn host_is_private_name(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || !h.contains('.') {
        return true;
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".intranet")
        || h.ends_with(".lan")
        || h.ends_with(".home")
        || h.ends_with(".corp")
        || h == "metadata.google"
        || h == "metadata.google.internal"
}

/// Validate a panel-side download URL: https only, no userinfo, a
/// public host (no localhost/private names, no private IP literals;
/// non-canonical IPv4 encodings are normalized by the URL parser
/// into dotted form and caught by the IP check). DNS answers are
/// screened again at connect time by the pinned resolver in
/// `validate_fetch_http_target`, so a public name rebinding to a
/// private address is still refused, on the initial URL and on
/// every redirect hop. The fragment is stripped (never sent).
///
/// Kernel archives come from the fixed official hosts baked into
/// `kernel_download_spec` (github.com, dl.nssurge.com); geodata
/// URLs are admin-configured and may be any public https host.
/// Both go through this same screen.
fn validate_kernel_download_url(raw: &str) -> Result<url::Url, String> {
    let mut parsed =
        url::Url::parse(raw.trim()).map_err(|e| format!("下载 URL 不合法: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "拒绝非 https 下载 URL（host={}）",
            parsed.host_str().unwrap_or("")
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("下载 URL 不得包含 userinfo".into());
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err("下载 URL 缺少主机名".into());
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if flyx_common::netsec::is_forbidden_ssrf_ip(ip) {
            return Err(format!("拒绝下载私网/回环/保留地址 {bare}"));
        }
    } else if host_is_private_name(bare) {
        return Err(format!("拒绝下载内网主机名 {bare}"));
    }
    parsed.set_fragment(None);
    Ok(parsed)
}

fn sha_lock(key: String) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = locks.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Size of the cached file at `path` when it is a regular file (not
/// a symlink) whose content hashes to `sha256`; None otherwise.
async fn valid_cached_file(path: &FsPath, sha256: &str) -> Option<u64> {
    let meta = tokio::fs::symlink_metadata(path).await.ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if meta.len() == 0 || meta.len() > MAX_KERNEL_FILE_BYTES {
        return None;
    }
    if sha256_file(path).await.as_deref() != Some(sha256) {
        return None;
    }
    Some(meta.len())
}

/// Ensure the file with the given pinned SHA-256 is in the panel
/// kernel cache, downloading it from `url` when needed. A cached
/// file whose hash matches is used as-is (content addressing: the
/// hash is the identity, the URL is only a fetch source). Concurrent
/// calls for the same hash share one download. On any failure the
/// error is explicit and no unverified file is left in place.
pub async fn ensure_kernel_file_cached(
    state: &AppState,
    url: &str,
    sha256: &str,
) -> Result<CachedKernelFile, String> {
    let sha256 = normalize_sha256(sha256)
        .ok_or_else(|| format!("sha256 格式非法，拒绝缓存: {sha256}"))?;
    let dir = kernel_cache_dir(&state.cfg);
    // Serialize per (cache dir, hash): a batch sync of many
    // panel-channel nodes must not stampede the upstream with
    // duplicate downloads of the same archive.
    let lock = sha_lock(format!("{}|{sha256}", dir.display()));
    let _guard = lock.lock().await;

    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| format!("创建内核缓存目录失败 {}: {e}", dir.display()))?;
    set_perms(&dir, 0o700);

    let path = kernel_file_path(&dir, &sha256);
    if let Some(size) = valid_cached_file(&path, &sha256).await {
        set_perms(&path, 0o600);
        return Ok(CachedKernelFile {
            path,
            size,
            sha256,
        });
    }
    // Whatever is there is missing/incomplete/corrupt (or a planted
    // symlink); remove it so a failed re-download never leaves a bad
    // file servable under this hash.
    let _ = tokio::fs::remove_file(&path).await;

    let validated = validate_kernel_download_url(url)?;
    let tmp_path = dir.join(format!(".tmp-{sha256}-{}", random_hex(8)));
    let download_result = download_to_tmp(validated.as_str(), &tmp_path).await;
    let (size, actual_sha) = match download_result {
        Ok(v) => v,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e);
        }
    };
    if actual_sha != sha256 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!(
            "面板下载文件 SHA-256 校验失败（期望 {sha256}，实际 {actual_sha}，host={}），已丢弃，不缓存坏文件",
            validated.host_str().unwrap_or("")
        ));
    }
    set_perms(&tmp_path, 0o600);
    if let Err(e) = tokio::fs::rename(&tmp_path, &path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("写入内核缓存失败 {}: {e}", path.display()));
    }
    set_perms(&path, 0o600);
    tracing::info!(sha256 = %sha256, size, "kernel file cached on panel");
    Ok(CachedKernelFile {
        path,
        size,
        sha256,
    })
}

/// Build a client pinned to the already-screened `addr` for `host`,
/// with redirects disabled (each hop is re-validated and re-pinned
/// by the caller). No env proxy: it would resolve and dial outside
/// the screened address.
fn build_pinned_client(host: &str, addr: std::net::SocketAddr) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .user_agent(concat!("flyx-panel/", env!("CARGO_PKG_VERSION")));
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if bare_host.parse::<std::net::IpAddr>().is_err() {
        builder = builder.resolve(bare_host, addr);
    }
    builder
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))
}

/// Stream `url` to `tmp_path` (created exclusively, mode 0600),
/// hashing as it arrives and refusing bodies over the cap while
/// reading (not after). Redirects are followed manually so every
/// hop passes the https/public-host screen and the pinned resolver;
/// an https -> http downgrade hop is refused.
async fn download_to_tmp(url: &str, tmp_path: &FsPath) -> Result<(u64, String), String> {
    let mut current = url.to_string();
    for _hop in 0..=MAX_REDIRECT_HOPS {
        let validated = validate_kernel_download_url(&current)?;
        let host = validated.host_str().unwrap_or("").to_string();
        let (target, resolved_host, addr) = validate_fetch_http_target(validated.as_str(), false)
            .await
            .map_err(|e| format!("面板下载 {host} 失败: {e}"))?;
        let client = build_pinned_client(&resolved_host, addr)?;
        let mut resp = client
            .get(target.clone())
            .header(header::USER_AGENT, concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
            .send()
            .await
            .map_err(|e| format!("面板下载 {host} 失败：无法连接上游（{e}）"))?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("面板下载 {host} 失败：重定向缺少 Location 头"))?;
            let next = target
                .join(loc.trim())
                .map_err(|e| format!("面板下载 {host} 失败：重定向 URL 无效（{e}）"))?;
            current = next.to_string();
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!(
                "面板下载 {host} 失败：上游返回 HTTP {}",
                resp.status()
            ));
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_KERNEL_FILE_BYTES)
        {
            return Err(format!("面板下载 {host} 的文件超过 256MiB 上限，拒绝缓存"));
        }
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp_path)
            .await
            .map_err(|e| format!("创建缓存临时文件失败 {}: {e}", tmp_path.display()))?;
        set_perms(tmp_path, 0o600);
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("面板读取 {host} 下载内容失败（{e}）"))?
        {
            total = total.saturating_add(chunk.len() as u64);
            if total > MAX_KERNEL_FILE_BYTES {
                return Err(format!("面板下载 {host} 的文件超过 256MiB 上限，拒绝缓存"));
            }
            hasher.update(&chunk);
            file.write_all(&chunk)
                .await
                .map_err(|e| format!("写入缓存临时文件失败 {}: {e}", tmp_path.display()))?;
        }
        file.flush()
            .await
            .map_err(|e| format!("写入缓存临时文件失败 {}: {e}", tmp_path.display()))?;
        let _ = file.sync_all().await;
        if total == 0 {
            return Err(format!("面板下载 {host} 的文件为空，拒绝缓存"));
        }
        let sha = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        return Ok((total, sha));
    }
    Err("面板下载失败：重定向次数过多".into())
}

// ---------------------------------------------------------------------------
// Download tokens: {nodeId}.{exp}.{nonce}.{sig}
// sig = sha256hex("flyx-kernel-dl-v1:{nodeId}:{exp}:{nonce}:{sha256}:{jwt_secret}")
// ---------------------------------------------------------------------------

pub fn issue_kernel_file_token(secret: &str, node_id: i64, sha256: &str, now_secs: i64) -> String {
    let sha256 = normalize_sha256(sha256).unwrap_or_else(|| sha256.trim().to_ascii_lowercase());
    let exp = now_secs + KERNEL_TOKEN_TTL_SECS;
    let nonce = random_hex(16);
    let sig = flyx_common::crypto::sha256_hex(
        format!("flyx-kernel-dl-v1:{node_id}:{exp}:{nonce}:{sha256}:{secret}").as_bytes(),
    );
    format!("{node_id}.{exp}.{nonce}.{sig}")
}

/// Verify a token's signature, node/file binding and expiry. Returns
/// `(node_id, exp)`; use-count limiting is separate
/// (`consume_kernel_file_token`) so a 404/429 before serving does not
/// burn one of the token's uses.
pub fn verify_kernel_file_token(
    secret: &str,
    token: &str,
    sha256: &str,
    now_secs: i64,
) -> Result<(i64, i64), TokenError> {
    let sha256 = normalize_sha256(sha256).ok_or(TokenError::Invalid)?;
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 4 {
        return Err(TokenError::Invalid);
    }
    let node_id: i64 = parts[0].parse().map_err(|_| TokenError::Invalid)?;
    let exp: i64 = parts[1].parse().map_err(|_| TokenError::Invalid)?;
    // Reject non-canonical encodings like `+7` or `007` so the raw token
    // string cannot mint distinct keys in `token_uses` for the same signature.
    if parts[0] != node_id.to_string() || parts[1] != exp.to_string() {
        return Err(TokenError::Invalid);
    }
    let nonce = parts[2];
    let sig = parts[3];
    if node_id <= 0
        || !(8..=64).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || sig.len() != 64
        || !sig.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(TokenError::Invalid);
    }
    let expected = flyx_common::crypto::sha256_hex(
        format!("flyx-kernel-dl-v1:{node_id}:{exp}:{nonce}:{sha256}:{secret}").as_bytes(),
    );
    // Constant-time compare over equal-length hex strings.
    let sig_ok = sig
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0;
    if !sig_ok {
        return Err(TokenError::Invalid);
    }
    if exp < now_secs {
        return Err(TokenError::Expired);
    }
    // Panel-issued TTL is 900s; anything far beyond that was not
    // minted by the current issuance path.
    if exp > now_secs + KERNEL_TOKEN_TTL_SECS + 300 {
        return Err(TokenError::Invalid);
    }
    Ok((node_id, exp))
}

/// Record one use of a verified kernel token; false once it has been
/// used `KERNEL_TOKEN_MAX_USES` times. Reuses the agent-token counter
/// with a `kernel:` key prefix so the two budgets never mix.
pub fn consume_kernel_file_token(token: &str, exp: i64, now_secs: i64) -> bool {
    consume_download_token(&format!("kernel:{token}"), exp, now_secs)
}

// ---------------------------------------------------------------------------
// GET /api/v1/open_api/kernel/file/{sha256}?token=...
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct KernelFileQuery {
    #[serde(default)]
    pub token: String,
}

fn download_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DOWNLOADS)))
}

pub async fn kernel_file_download(
    State(state): State<AppState>,
    Path(sha256_raw): Path<String>,
    Query(query): Query<KernelFileQuery>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
) -> impl IntoResponse {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(ConnectInfo(a))| a));
    if !state
        .check_rate_limit_ns("kernel_dl_ip", &client_ip, 30, 60)
        .await
    {
        return (StatusCode::TOO_MANY_REQUESTS, "请求过于频繁，请稍后再试").into_response();
    }
    // The hash becomes a path component: strict format first.
    let Some(sha256) = normalize_sha256(&sha256_raw) else {
        return (StatusCode::BAD_REQUEST, "sha256 格式无效").into_response();
    };
    let token = query.token.trim().to_string();
    if token.is_empty() || token.len() > 256 {
        return (StatusCode::FORBIDDEN, "下载令牌无效").into_response();
    }
    let now = Utc::now().timestamp();
    let (node_id, exp) = match verify_kernel_file_token(&state.jwt_secret, &token, &sha256, now) {
        Ok(v) => v,
        Err(TokenError::Expired) => {
            return (StatusCode::FORBIDDEN, "下载令牌已过期，请重新同步内核").into_response();
        }
        Err(TokenError::Invalid) => {
            return (StatusCode::FORBIDDEN, "下载令牌无效").into_response();
        }
    };
    // The token is bound to a node that must still exist and still be
    // on the panel channel; turning the flag off revokes downloads.
    let node_via_panel: Option<bool> = state.db.get().ok().and_then(|conn| {
        conn.query_row(
            "SELECT COALESCE(download_via_panel, 0) FROM node WHERE id = ?1",
            params![node_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
        .map(|v| v != 0)
    });
    if node_via_panel != Some(true) {
        return (StatusCode::FORBIDDEN, "节点不存在或未开启面板下载通道").into_response();
    }

    let path = kernel_file_path(&kernel_cache_dir(&state.cfg), &sha256);
    // Never serve a symlink or an oversized/empty plant under a hash
    // name; ensure_kernel_file_cached only ever renames verified
    // regular files into place.
    let servable = tokio::fs::symlink_metadata(&path)
        .await
        .map(|m| {
            !m.file_type().is_symlink()
                && m.is_file()
                && m.len() > 0
                && m.len() <= MAX_KERNEL_FILE_BYTES
        })
        .unwrap_or(false);
    if !servable {
        return (
            StatusCode::NOT_FOUND,
            "文件尚未在面板缓存，请重新同步内核后重试",
        )
            .into_response();
    }
    let Ok(opened) = tokio::fs::File::open(&path).await else {
        return (
            StatusCode::NOT_FOUND,
            "文件尚未在面板缓存，请重新同步内核后重试",
        )
            .into_response();
    };
    let Ok(permit) = download_semaphore().clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "面板下载并发已满，请稍后重试",
        )
            .into_response();
    };
    if !consume_kernel_file_token(&token, exp, now) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "下载令牌使用次数已达上限，请重新同步内核",
        )
            .into_response();
    }
    if let Ok(conn) = state.db.get() {
        record_audit(
            &conn,
            0,
            "kernel-download",
            "node.kernel_file_downloaded",
            &client_ip,
            &format!("node_id={node_id} sha256={sha256}"),
        );
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    if let Ok(meta) = opened.metadata().await {
        if let Ok(val) = meta.len().to_string().parse() {
            resp_headers.insert(header::CONTENT_LENGTH, val);
        }
    }
    if let Ok(val) = format!("attachment; filename=\"{sha256}\"").parse() {
        resp_headers.insert(header::CONTENT_DISPOSITION, val);
    }
    // The semaphore permit rides along in the stream state so the
    // concurrency cap covers the whole body transfer, not just setup.
    let stream = futures_util::stream::unfold((opened, permit), |(mut f, permit)| async move {
        let mut buf = vec![0u8; 65_536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((
                    Ok::<_, std::io::Error>(axum::body::Bytes::from(buf)),
                    (f, permit),
                ))
            }
            Err(e) => Some((Err(e), (f, permit))),
        }
    });
    (
        StatusCode::OK,
        resp_headers,
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn token_binds_node_and_file_hash() {
        let now = 1_700_000_000;
        let token = issue_kernel_file_token("secret", 7, HASH_A, now);
        assert_eq!(
            verify_kernel_file_token("secret", &token, HASH_A, now + 10),
            Ok((7, now + KERNEL_TOKEN_TTL_SECS))
        );
        // Uppercase hash in the path normalizes to the same binding.
        assert!(verify_kernel_file_token("secret", &token, &HASH_A.to_uppercase(), now + 10)
            .is_ok());
        // Another file: signature no longer matches.
        assert_eq!(
            verify_kernel_file_token("secret", &token, HASH_B, now + 10),
            Err(TokenError::Invalid)
        );
        // Tampered node id: signature no longer matches.
        let tampered = token.replacen("7.", "8.", 1);
        assert_eq!(
            verify_kernel_file_token("secret", &tampered, HASH_A, now + 10),
            Err(TokenError::Invalid)
        );
        // Wrong secret / garbage shapes / bad hash.
        assert_eq!(
            verify_kernel_file_token("other", &token, HASH_A, now + 10),
            Err(TokenError::Invalid)
        );
        for bad in ["", "1.2.3", "x.y.z.w", "7.9999999999.short.abc"] {
            assert_eq!(
                verify_kernel_file_token("secret", bad, HASH_A, now),
                Err(TokenError::Invalid),
                "{bad}"
            );
        }
        assert_eq!(
            verify_kernel_file_token("secret", &token, "not-a-hash", now),
            Err(TokenError::Invalid)
        );
        // An agent-release token never verifies as a kernel token
        // (domain-separated signature), and vice versa.
        let agent_token = crate::agent_cache::issue_download_token(
            "secret",
            7,
            "4.1.0",
            crate::agent_cache::TOKEN_TTL_SECS,
            now,
        );
        assert_eq!(
            verify_kernel_file_token("secret", &agent_token, HASH_A, now + 10),
            Err(TokenError::Invalid)
        );
    }

    #[test]
    fn token_expiry_and_use_limit_distinct_from_agent() {
        let now = 1_700_000_000;
        let token = issue_kernel_file_token("secret", 3, HASH_A, now);
        assert!(verify_kernel_file_token("secret", &token, HASH_A, now + KERNEL_TOKEN_TTL_SECS)
            .is_ok());
        assert_eq!(
            verify_kernel_file_token("secret", &token, HASH_A, now + KERNEL_TOKEN_TTL_SECS + 1),
            Err(TokenError::Expired)
        );
        let exp = now + KERNEL_TOKEN_TTL_SECS;
        for _ in 0..KERNEL_TOKEN_MAX_USES {
            assert!(consume_kernel_file_token(&token, exp, now));
        }
        assert!(!consume_kernel_file_token(&token, exp, now));
        // The agent-token budget for the same raw string is separate.
        assert!(crate::agent_cache::consume_download_token(&token, exp, now));
    }

    #[test]
    fn download_url_validation() {
        // Official kernel hosts and admin geodata https URLs pass.
        for ok in [
            "https://github.com/XTLS/Xray-core/releases/download/v1/x.zip",
            "https://dl.nssurge.com/snell/snell-server-v5.0.1-linux-amd64.zip",
            "https://example.com/geoip.dat",
            "https://geo.example.com:8443/geoip.dat?sig=abc",
            "https://1.1.1.1/geoip.dat",
        ] {
            assert!(validate_kernel_download_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "http://github.com/a/b.zip",
            "ftp://example.com/x",
            "https://user:pw@github.com/a",
            "https://user@github.com/a",
            "https://localhost/x",
            "https://foo.localhost/x",
            "https://printer.local/x",
            "https://db.internal/x",
            "https://metadata.google/x",
            "https://intranet/x",
            "https://127.0.0.1/x",
            "https://10.0.0.5/x",
            "https://192.168.1.1/x",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://2130706433/x",
            "https://0x7f000001/x",
        ] {
            assert!(validate_kernel_download_url(bad).is_err(), "{bad}");
        }
        // Fragment is stripped, query kept.
        let parsed = validate_kernel_download_url("https://example.com/g?x=1#frag").unwrap();
        assert_eq!(parsed.as_str(), "https://example.com/g?x=1");
    }

    #[test]
    fn sha256_and_cache_dir() {
        assert_eq!(normalize_sha256(HASH_A).as_deref(), Some(HASH_A));
        assert_eq!(
            normalize_sha256(&HASH_A.to_uppercase()).as_deref(),
            Some(HASH_A)
        );
        for bad in ["", "abc", "../etc/passwd", &"g".repeat(64), &"a".repeat(63)] {
            assert_eq!(normalize_sha256(bad), None, "{bad}");
        }
        let mut cfg = PanelConfig {
            addr: String::new(),
            db_path: PathBuf::from("/srv/flyx/data/flyx.db"),
            jwt_secret: String::new(),
            frontend_dir: PathBuf::new(),
            builtin_status_theme_dir: PathBuf::new(),
            status_themes_dir: PathBuf::new(),
            version: String::new(),
            agent_bin_dir: PathBuf::new(),
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
        };
        assert_eq!(
            kernel_cache_dir(&cfg),
            PathBuf::from("/srv/flyx/data/kernel-cache")
        );
        cfg.db_path = PathBuf::from(":memory:");
        cfg.agent_bin_dir = PathBuf::from("/srv/flyx/data/agent-bin");
        assert_eq!(
            kernel_cache_dir(&cfg),
            PathBuf::from("/srv/flyx/data/kernel-cache")
        );
    }

    #[tokio::test]
    async fn valid_cached_file_requires_hash_match() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-kernel-cache-test-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // sha256("hello")
        let hello_sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let path = kernel_file_path(&dir, hello_sha);
        assert_eq!(valid_cached_file(&path, hello_sha).await, None);
        std::fs::write(&path, b"hello").unwrap();
        assert_eq!(valid_cached_file(&path, hello_sha).await, Some(5));
        assert_eq!(valid_cached_file(&path, HASH_A).await, None);
        std::fs::write(&path, b"tampered").unwrap();
        assert_eq!(valid_cached_file(&path, hello_sha).await, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
