use crate::config::PanelConfig;
use crate::master_key::MasterKey;
use crate::db::DbPool;
use crate::ws_hub::WsHub;
use base64::{engine::general_purpose, Engine as _};
use flyx_common::protocol::SystemInfo;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Clone)]
pub struct LiveNodeSample {
    pub at: Instant,
    pub info: SystemInfo,
}

#[derive(Default)]
pub struct StatusLiveStore {
    pub nodes: RwLock<HashMap<i64, LiveNodeSample>>,
}

impl StatusLiveStore {
    pub async fn set(&self, node_id: i64, info: SystemInfo) {
        let mut g = self.nodes.write().await;
        g.insert(
            node_id,
            LiveNodeSample {
                at: Instant::now(),
                info,
            },
        );
    }

    pub async fn get(&self, node_id: i64) -> Option<SystemInfo> {
        let g = self.nodes.read().await;
        let sample = g.get(&node_id)?;
        if sample.at.elapsed() > Duration::from_secs(180) {
            return None;
        }
        Some(sample.info.clone())
    }

    pub async fn remove(&self, node_id: i64) {
        self.nodes.write().await.remove(&node_id);
    }
}

#[derive(Default)]
pub struct NftRuntimeState {
    pub dispatched_generations: std::sync::Mutex<HashMap<i64, String>>,
    pub build_warnings_by_node: std::sync::Mutex<HashMap<i64, String>>,
    pub sync_errors_by_node: std::sync::Mutex<HashMap<i64, String>>,
    pub identity_gates: std::sync::Mutex<HashMap<i64, Arc<std::sync::Mutex<()>>>>,
    pub resync_attempts: std::sync::Mutex<HashMap<i64, u32>>,
    pub node_sync_debounce: std::sync::Mutex<HashMap<i64, u64>>,
    pub pause_retry_backoff: std::sync::Mutex<HashMap<i64, (u32, Instant)>>,
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: PanelConfig,
    pub db: DbPool,
    pub jwt_secret: String,
    /// Master key for at-rest credential encryption; independent of
    /// the JWT secret so rotating either does not orphan the other.
    pub master_key: Arc<MasterKey>,
    pub ws: Arc<WsHub>,
    pub http: reqwest::Client,
    pub live_store: Arc<StatusLiveStore>,
    pub nft_sync_locks: Arc<RwLock<HashMap<i64, Arc<Mutex<()>>>>>,
    pub nft_runtime: Arc<NftRuntimeState>,
    pub draining_unblock_locks: Arc<RwLock<HashMap<i64, Arc<Mutex<()>>>>>,
    pub retrying_pause_nodes: Arc<std::sync::Mutex<HashSet<i64>>>,
    pub latency_cache: Arc<RwLock<HashMap<i64, serde_json::Value>>>,
    pub login_failures: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    pub rate_limits: RateLimitMap,
    pub ws_tickets: WsTicketMap,
    pub ws_challenges: WsChallengeMap,
    pub install_tokens: InstallTokenMap,
    pub syncing_nodes: Arc<std::sync::Mutex<HashSet<i64>>>,
    /// Upgrade-all batch runner slot: the batch id currently being
    /// orchestrated by this process (`Some(-1)` while a create /
    /// retry is claiming the slot). A persisted active batch with
    /// no runner here means the panel restarted mid-batch.
    pub agent_upgrade_batch_runner: Arc<Mutex<Option<i64>>>,
    /// Nodes with a single / selected-batch upgrade dispatch in
    /// flight; an upgrade-all batch must not start over them, and
    /// vice versa (see routes/upgrade_batch.rs).
    pub agent_upgrade_inflight: Arc<Mutex<HashSet<i64>>>,
    pub quota_checking_users: Arc<std::sync::Mutex<HashSet<i64>>>,
    pub agent_sha_cache: AgentShaCache,
    pub cf_access_jwks: crate::cf_access::CfAccessJwksCacheHandle,
    pub public_status_cache: PublicStatusCache,
    /// Rendered public-subscription bodies keyed by subscription/format and
    /// the DB-wide `cache_generation.subscription_render` counter. Bounded
    /// and short-TTL; invalidated immediately by SQLite triggers.
    pub subscription_render_cache: SubscriptionRenderCache,
    pub csp: String,
}

type RateLimitMap = Arc<Mutex<HashMap<String, HashMap<String, (Duration, Vec<Instant>)>>>>;
type WsTicketMap = Arc<Mutex<HashMap<String, (i64, String, Instant)>>>;
type WsChallengeMap = Arc<Mutex<HashMap<String, Instant>>>;
type InstallTokenMap = Arc<Mutex<HashMap<String, (i64, Instant)>>>;
type AgentShaCache = Arc<RwLock<HashMap<String, (u64, u64, String)>>>;
type PublicStatusCache = Arc<RwLock<Option<(Instant, serde_json::Value)>>>;
pub type SubscriptionRenderCache =
    Arc<std::sync::Mutex<HashMap<String, (Instant, String, String, Option<String>)>>>;

/// Builds the CSP for the panel and status-page HTML. Inline scripts are
/// allowed only through per-file SHA-256 hashes computed from the actual built
/// HTML, so injected inline scripts are blocked without restricting the theme
/// bootstrap scripts.
pub fn build_csp_header(frontend_dir: &Path, status_theme_dir: &Path) -> String {
    let mut hashes: Vec<String> = Vec::new();
    let tag_re = regex::Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").ok();
    let src_re = regex::Regex::new(r"(?i)\bsrc\s*=").ok();
    if let Some(tag_re) = tag_re {
        for dir in [frontend_dir, status_theme_dir] {
            let Ok(html) = std::fs::read_to_string(dir.join("index.html")) else {
                continue;
            };
            for caps in tag_re.captures_iter(&html) {
                let attrs = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if src_re
                    .as_ref()
                    .is_some_and(|re| re.is_match(attrs))
                {
                    continue;
                }
                let content = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let digest = Sha256::digest(content.as_bytes());
                let hash = format!("'sha256-{}'", general_purpose::STANDARD.encode(digest));
                if !hashes.contains(&hash) {
                    hashes.push(hash);
                }
            }
        }
    }
    let mut script_src = String::from("'self'");
    for hash in &hashes {
        script_src.push(' ');
        script_src.push_str(hash);
    }
    script_src.push_str(" https://challenges.cloudflare.com https://challenges.fed.cloudflare.com https://challenges.cloudflare-cn.com https://challenges-staging.cloudflare.com");
    format!(
        "default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data: https://cdn.jsdelivr.net; connect-src 'self' https://api.github.com; frame-src 'self' https://challenges.cloudflare.com https://challenges.fed.cloudflare.com https://challenges.cloudflare-cn.com https://challenges-staging.cloudflare.com; worker-src 'self' blob:; manifest-src 'self'; media-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
}

pub struct ActiveIdGuard {
    set: Arc<std::sync::Mutex<HashSet<i64>>>,
    id: i64,
}

impl ActiveIdGuard {
    pub fn try_acquire(set: Arc<std::sync::Mutex<HashSet<i64>>>, id: i64) -> Option<Self> {
        let mut g = set.lock().unwrap_or_else(|e| e.into_inner());
        if !g.insert(id) {
            return None;
        }
        drop(g);
        Some(Self { set, id })
    }
}

impl Drop for ActiveIdGuard {
    fn drop(&mut self) {
        let mut g = self.set.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&self.id);
    }
}

/// DNS resolver for the shared HTTP client. Every connection the
/// shared client makes — the initial request and each redirect hop
/// reqwest follows internally — resolves through here, so a hostname
/// that (re)binds to a loopback/private/link-local/metadata address
/// is refused at connect time and the checked addresses are the ones
/// actually dialed (no second, unchecked lookup). If *any* answer is
/// forbidden the whole resolution fails, matching
/// `routes::helpers::resolve_fetch_host_port`, so happy-eyeballs can
/// never pick the private answer out of a mixed set.
///
/// All shared-client callers talk to fixed public endpoints (GitHub,
/// Cloudflare, Turnstile, ipapi); admin-configured fetch URLs
/// go through the pinned clients in `routes::helpers` instead, which
/// is where the `fetch_allow_local` opt-in lives. IP-literal URLs
/// bypass DNS entirely, so redirect hops to literals are screened by
/// `shared_redirect_target_allowed` below.
struct PublicOnlyResolver;

fn filter_public_addrs(addrs: Vec<std::net::SocketAddr>) -> Result<Vec<std::net::SocketAddr>, String> {
    if addrs.is_empty() {
        return Err("DNS resolution returned no addresses".into());
    }
    if addrs
        .iter()
        .any(|a| flyx_common::netsec::is_forbidden_ssrf_ip(a.ip()))
    {
        return Err("target resolves to a private, loopback or reserved address".into());
    }
    Ok(addrs)
}

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            // Bound resolution like helpers::resolve_fetch_host_port:
            // getaddrinfo runs on the blocking pool and an unresponsive
            // resolver must not pin request tasks indefinitely.
            let addrs = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((host.as_str(), 0)),
            )
            .await
            .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
                "DNS resolution timed out".into()
            })?
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            // Port 0 is replaced by reqwest with the scheme default
            // (80/443), so one resolution serves both schemes.
            let filtered = filter_public_addrs(addrs.collect())
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            Ok(Box::new(filtered.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Synchronous per-hop screen for redirects the shared client follows
/// internally. DNS answers are re-checked by `PublicOnlyResolver` on
/// every hop; this covers what DNS cannot see: scheme downgrade to
/// non-HTTP, embedded credentials, non-default ports (every shared
/// caller uses 80/443, so a redirect elsewhere is never legitimate),
/// and IP literals (which skip the resolver).
fn shared_redirect_target_allowed(url: &reqwest::Url) -> bool {
    if url.scheme() != "http" && url.scheme() != "https" {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    // `Url::port()` is `None` for an absent or scheme-default port.
    if url.port().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return !flyx_common::netsec::is_forbidden_ssrf_ip(ip);
    }
    let lower = bare.to_ascii_lowercase();
    lower != "localhost" && !lower.ends_with(".localhost")
}

fn build_shared_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("flyx-panel/4.0")
        // An env-configured proxy would resolve (and could reach
        // private targets) outside PublicOnlyResolver and would see
        // bearer tokens; the shared client never uses one.
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnlyResolver))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if shared_redirect_target_allowed(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("redirect to a disallowed target")
            }
        }))
        .build()
        // Fail closed: falling back to a default client would silently
        // drop the resolver/redirect screening above.
        .expect("构造共享 HTTP 客户端失败")
}

const INSTALL_TOKEN_TTL: Duration = Duration::from_secs(600);

fn peek_install_token_in(
    map: &mut HashMap<String, (i64, Instant)>,
    token: &str,
    now: Instant,
) -> Option<i64> {
    let (node_id, issued_at) = map.get(token).copied()?;
    if now.duration_since(issued_at) < INSTALL_TOKEN_TTL {
        Some(node_id)
    } else {
        map.remove(token);
        None
    }
}

fn consume_install_token_in(
    map: &mut HashMap<String, (i64, Instant)>,
    token: &str,
    now: Instant,
) -> Option<i64> {
    let (node_id, issued_at) = map.remove(token)?;
    if now.duration_since(issued_at) < INSTALL_TOKEN_TTL {
        Some(node_id)
    } else {
        None
    }
}

impl AppState {
    pub fn new(cfg: PanelConfig, db: DbPool, jwt_secret: String) -> Self {
        let csp = build_csp_header(&cfg.frontend_dir, &cfg.builtin_status_theme_dir);
        let http = build_shared_http_client();
        // Hard-fail on master-key problems: silently downgrading to a
        // JWT-derived or ephemeral key would orphan stored credentials.
        let master_key = Arc::new(
            MasterKey::load(&cfg.db_path)
                .unwrap_or_else(|e| panic!("主密钥初始化失败: {e}")),
        );
        crate::master_key::install_process_master(
            (*master_key).clone(),
            jwt_secret.clone(),
        );
        let live_store = Arc::new(StatusLiveStore::default());
        let ws = Arc::new(WsHub::new(db.clone(), jwt_secret.clone(), live_store.clone()));

        Self {
            cfg,
            db,
            jwt_secret,
            master_key,
            ws,
            http,
            live_store,
            nft_sync_locks: Arc::new(RwLock::new(HashMap::new())),
            nft_runtime: Arc::new(NftRuntimeState::default()),
            draining_unblock_locks: Arc::new(RwLock::new(HashMap::new())),
            retrying_pause_nodes: Arc::new(std::sync::Mutex::new(HashSet::new())),
            latency_cache: Arc::new(RwLock::new(HashMap::new())),
            login_failures: Arc::new(Mutex::new(HashMap::new())),
            rate_limits: Arc::new(Mutex::new(HashMap::new())),
            ws_tickets: Arc::new(Mutex::new(HashMap::new())),
            ws_challenges: Arc::new(Mutex::new(HashMap::new())),
            install_tokens: Arc::new(Mutex::new(HashMap::new())),
            syncing_nodes: Arc::new(std::sync::Mutex::new(HashSet::new())),
            agent_upgrade_batch_runner: Arc::new(Mutex::new(None)),
            agent_upgrade_inflight: Arc::new(Mutex::new(HashSet::new())),
            quota_checking_users: Arc::new(std::sync::Mutex::new(HashSet::new())),
            agent_sha_cache: Arc::new(RwLock::new(HashMap::new())),
            cf_access_jwks: Arc::new(crate::cf_access::CfAccessJwksCache::default()),
            public_status_cache: Arc::new(RwLock::new(None)),
            subscription_render_cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
            csp,
        }
    }

    pub async fn invalidate_public_status_cache(&self) {
        *self.public_status_cache.write().await = None;
        crate::routes::status::invalidate_status_history_cache();
    }

    pub async fn issue_ws_ticket(&self, user_id: i64, token: String) -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let ticket: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let now = Instant::now();
        let ttl = Duration::from_secs(30);
        let mut guard = self.ws_tickets.lock().await;
        guard.retain(|_, (_, _, issued_at)| now.duration_since(*issued_at) < ttl);
        if guard.len() >= 1024 {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (_, _, issued_at))| *issued_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(ticket.clone(), (user_id, token, now));
        ticket
    }

    pub async fn consume_ws_ticket(&self, ticket: &str) -> Option<(i64, String)> {
        let mut guard = self.ws_tickets.lock().await;
        let (uid, token, issued_at) = guard.remove(ticket)?;
        if Instant::now().duration_since(issued_at) < Duration::from_secs(30) {
            Some((uid, token))
        } else {
            None
        }
    }

    /// Issues a short-lived challenge for the v2 node handshake. A captured
    /// handshake cannot be replayed because the challenge is consumed before
    /// the MAC is accepted and is covered by the MAC itself.
    pub async fn issue_ws_challenge(&self) -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let challenge: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        let mut guard = self.ws_challenges.lock().await;
        guard.retain(|_, issued_at| now.duration_since(*issued_at) < ttl);
        if guard.len() >= 4096 {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, issued_at)| *issued_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(challenge.clone(), now);
        challenge
    }

    pub async fn consume_ws_challenge(&self, challenge: &str) -> bool {
        let Some(issued_at) = self.ws_challenges.lock().await.remove(challenge) else {
            return false;
        };
        Instant::now().duration_since(issued_at) < Duration::from_secs(60)
    }

    /// Issues a short-lived, single-use token for fetching an agent install
    /// script. The long-lived node secret must never be placed in the install
    /// URL, where it would leak through shell history, process lists and
    /// reverse-proxy access logs.
    pub async fn issue_install_token(&self, node_id: i64) -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let now = Instant::now();
        let ttl = Duration::from_secs(600);
        let mut guard = self.install_tokens.lock().await;
        guard.retain(|_, (_, issued_at)| now.duration_since(*issued_at) < ttl);
        if guard.len() >= 1024 {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (_, issued_at))| *issued_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(token.clone(), (node_id, now));
        token
    }

    /// Validate an install token without consuming it, so callers
    /// can run every other check (node exists, secret valid, panel
    /// URL configured, release cached) before burning the one-time
    /// token on a script that is actually handed out. Expired
    /// tokens are dropped.
    pub async fn peek_install_token(&self, token: &str) -> Option<i64> {
        let mut guard = self.install_tokens.lock().await;
        peek_install_token_in(&mut guard, token, Instant::now())
    }

    pub async fn consume_install_token(&self, token: &str) -> Option<i64> {
        let mut guard = self.install_tokens.lock().await;
        consume_install_token_in(&mut guard, token, Instant::now())
    }

    pub async fn check_rate_limit(&self, key: &str, max_requests: usize, window_secs: u64) -> bool {
        let (ns, sub_key) = key
            .split_once(':')
            .unwrap_or(("default", key));
        self.check_rate_limit_ns(ns, sub_key, max_requests, window_secs)
            .await
    }

    pub async fn check_rate_limit_ns(
        &self,
        namespace: &str,
        key: &str,
        max_requests: usize,
        window_secs: u64,
    ) -> bool {
        const MAX_KEYS_PER_NS: usize = 2048;
        const MAX_KEY_LEN: usize = 128;

        let bounded_key = if key.len() > MAX_KEY_LEN {
            flyx_common::crypto::sha256_hex(key.as_bytes())
        } else {
            key.to_string()
        };

        let mut root = self.rate_limits.lock().await;
        let bucket = root.entry(namespace.to_string()).or_default();
        let now = Instant::now();
        let window = Duration::from_secs(window_secs.max(1));

        if bucket.len() >= MAX_KEYS_PER_NS && !bucket.contains_key(&bounded_key) {
            bucket.retain(|_, (entry_win, times)| {
                times.retain(|t| now.duration_since(*t) < *entry_win);
                !times.is_empty()
            });
            if bucket.len() >= MAX_KEYS_PER_NS {
                if let Some(oldest_key) = bucket
                    .iter()
                    .min_by_key(|(_, (_, times))| times.iter().max().copied())
                    .map(|(k, _)| k.clone())
                {
                    bucket.remove(&oldest_key);
                }
            }
        }

        let (entry_win, times) = bucket
            .entry(bounded_key)
            .or_insert_with(|| (window, Vec::new()));
        *entry_win = window;
        times.retain(|t| now.duration_since(*t) < window);
        if times.len() >= max_requests {
            return false;
        }
        times.push(now);
        true
    }

    fn bounded_login_key(key: &str) -> String {
        const MAX_KEY_LEN: usize = 128;
        if key.len() > MAX_KEY_LEN {
            flyx_common::crypto::sha256_hex(key.as_bytes())
        } else {
            key.to_string()
        }
    }

    /// Atomically reserves one login attempt for the client IP before any
    /// password/captcha work happens. Counting attempts (not only completed
    /// failures) closes the concurrency window where many requests all observe
    /// a zero failure count before bcrypt finishes.
    ///
    /// The per-username counter is still recorded (for diagnostics/cleanup),
    /// but it must NOT reject before password verification: a global
    /// per-username cap let any unauthenticated attacker lock the real admin
    /// out of password login from every IP with 5 requests/minute. Account
    /// brute-force protection is keyed by (username, IP) in the persistent
    /// lockout table and by this per-IP bucket.
    pub async fn try_reserve_login_attempt(
        &self,
        ip: &str,
        user_key: &str,
        ip_max: usize,
    ) -> bool {
        let ip_key = Self::bounded_login_key(ip);
        let user_key = Self::bounded_login_key(user_key);
        let mut guard = self.login_failures.lock().await;
        let now = Instant::now();
        let window = Duration::from_secs(60);

        guard.retain(|_, times| {
            times.retain(|t| now.duration_since(*t) < window);
            !times.is_empty()
        });

        let ip_count = guard.get(&ip_key).map_or(0, Vec::len);
        if ip_count >= ip_max {
            return false;
        }

        let new_keys = usize::from(!guard.contains_key(&ip_key))
            + usize::from(!guard.contains_key(&user_key));
        while guard.len() + new_keys > 4096 {
            let Some(oldest_key) = guard
                .iter()
                .filter(|(k, _)| *k != &ip_key && *k != &user_key)
                .min_by_key(|(_, times)| times.iter().max().copied())
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.remove(&oldest_key);
        }

        guard.entry(ip_key).or_default().push(now);
        guard.entry(user_key).or_default().push(now);
        true
    }

    /// Removes the most recent reservation for a successful login (or an
    /// attempt that failed before reaching password verification). Successful
    /// logins must only clear their own username failures; they must not reset
    /// the per-IP counter for unrelated accounts.
    pub async fn release_login_attempt(&self, ip: &str, user_key: &str) {
        let keys = [Self::bounded_login_key(ip), Self::bounded_login_key(user_key)];
        let mut guard = self.login_failures.lock().await;
        for key in keys {
            let empty = if let Some(times) = guard.get_mut(&key) {
                times.pop();
                times.is_empty()
            } else {
                false
            };
            if empty {
                guard.remove(&key);
            }
        }
    }

    pub async fn clear_login_failures(&self, key: &str) {
        self.login_failures
            .lock()
            .await
            .remove(&Self::bounded_login_key(key));
    }

    pub async fn node_nft_lock(&self, node_id: i64) -> Arc<Mutex<()>> {
        if let Some(lock) = self.nft_sync_locks.read().await.get(&node_id).cloned() {
            return lock;
        }
        let mut g = self.nft_sync_locks.write().await;
        g.entry(node_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn node_unblock_drain_lock(&self, node_id: i64) -> Arc<Mutex<()>> {
        if let Some(lock) = self.draining_unblock_locks.read().await.get(&node_id).cloned() {
            return lock;
        }
        let mut g = self.draining_unblock_locks.write().await;
        g.entry(node_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose;
    use sha2::{Digest, Sha256};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn install_token_peek_does_not_consume() {
        let now = Instant::now();
        let mut map: HashMap<String, (i64, Instant)> = HashMap::new();
        map.insert("tok".to_string(), (7, now));
        // Peek validates repeatedly without burning the token, so a
        // failed script build leaves it usable.
        assert_eq!(peek_install_token_in(&mut map, "tok", now), Some(7));
        assert_eq!(peek_install_token_in(&mut map, "tok", now), Some(7));
        assert_eq!(peek_install_token_in(&mut map, "nope", now), None);
        // Consume is one-time.
        assert_eq!(consume_install_token_in(&mut map, "tok", now), Some(7));
        assert_eq!(consume_install_token_in(&mut map, "tok", now), None);
        assert_eq!(peek_install_token_in(&mut map, "tok", now), None);
        // Expired tokens fail both and are dropped by peek.
        map.insert(
            "old".to_string(),
            (9, now - INSTALL_TOKEN_TTL - Duration::from_secs(1)),
        );
        assert_eq!(peek_install_token_in(&mut map, "old", now), None);
        assert!(!map.contains_key("old"));
    }

    #[test]
    fn csp_hashes_only_inline_scripts() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "flyx-csp-test-{}-{nanos}",
            std::process::id()
        ));
        let front = root.join("front");
        let status = root.join("status");
        std::fs::create_dir_all(&front).unwrap();
        std::fs::create_dir_all(&status).unwrap();
        std::fs::write(
            front.join("index.html"),
            r#"<html><head><script>window.__inline = 1;</script><script src="/app.js"></script></head></html>"#,
        )
        .unwrap();
        std::fs::write(
            status.join("index.html"),
            r#"<html><body><script>window.__status = 1;</script></body></html>"#,
        )
        .unwrap();

        let csp = build_csp_header(&front, &status);
        let inline_hash = format!(
            "'sha256-{}'",
            general_purpose::STANDARD.encode(Sha256::digest(b"window.__inline = 1;"))
        );
        let status_hash = format!(
            "'sha256-{}'",
            general_purpose::STANDARD.encode(Sha256::digest(b"window.__status = 1;"))
        );
        let empty_hash = format!(
            "'sha256-{}'",
            general_purpose::STANDARD.encode(Sha256::digest(b""))
        );
        assert!(csp.contains(&inline_hash), "inline hash missing: {csp}");
        assert!(csp.contains(&status_hash), "status hash missing: {csp}");
        assert!(!csp.contains(&empty_hash), "external script must not be hashed: {csp}");
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("https://challenges.cloudflare.com"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn shared_redirect_screen_blocks_ssrf_hops() {
        let allowed = |u: &str| shared_redirect_target_allowed(&reqwest::Url::parse(u).unwrap());
        assert!(allowed("https://api.github.com/repos/x/y"));
        assert!(allowed("https://api.github.com:443/repos/x/y"));
        assert!(allowed("http://ip-api.com/json/1.2.3.4"));
        assert!(allowed("https://1.1.1.1/x"));
        // Private / loopback / link-local / metadata literals skip DNS,
        // so the redirect screen itself must refuse them.
        for bad in [
            "http://127.0.0.1/admin",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/",
            "http://localhost/admin",
            "http://foo.localhost/admin",
            // Non-default ports and embedded credentials are never
            // legitimate for the shared client's fixed public APIs.
            "https://api.github.com:8443/repos",
            "http://ip-api.com:8080/json",
            "https://user:pass@api.github.com/repos",
            "https://user@api.github.com/repos",
            "ftp://api.github.com/repos",
            "file:///etc/passwd",
        ] {
            assert!(!allowed(bad), "expected redirect to {bad} to be refused");
        }
    }

    #[test]
    fn public_addr_filter_rejects_any_forbidden_answer() {
        let addr = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        assert!(filter_public_addrs(vec![addr("1.1.1.1:0")]).is_ok());
        assert!(filter_public_addrs(vec![]).is_err());
        for bad in [
            "127.0.0.1:0",
            "10.0.0.5:0",
            "169.254.169.254:0",
            "[::1]:0",
            "[fe80::1]:0",
        ] {
            assert!(filter_public_addrs(vec![addr(bad)]).is_err(), "{bad}");
            // A mixed public+private answer set fails as a whole so
            // connection racing cannot select the private address.
            assert!(
                filter_public_addrs(vec![addr("1.1.1.1:0"), addr(bad)]).is_err(),
                "mixed set with {bad}"
            );
        }
    }
}
