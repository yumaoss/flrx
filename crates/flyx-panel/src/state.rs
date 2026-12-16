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
    pub latency_cache: Arc<RwLock<HashMap<i64, serde_json::Value>>>,
    pub login_failures: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    pub rate_limits: RateLimitMap,
    pub ws_tickets: WsTicketMap,
    pub ws_challenges: WsChallengeMap,
    pub install_tokens: InstallTokenMap,
    pub syncing_nodes: Arc<std::sync::Mutex<HashSet<i64>>>,
    pub quota_checking_users: Arc<std::sync::Mutex<HashSet<i64>>>,
    pub agent_sha_cache: AgentShaCache,
    pub public_status_cache: PublicStatusCache,
    pub csp: String,
}

type RateLimitMap = Arc<Mutex<HashMap<String, HashMap<String, (Duration, Vec<Instant>)>>>>;
type WsTicketMap = Arc<Mutex<HashMap<String, (i64, String, Instant)>>>;
type WsChallengeMap = Arc<Mutex<HashMap<String, Instant>>>;
type InstallTokenMap = Arc<Mutex<HashMap<String, (i64, Instant)>>>;
type AgentShaCache = Arc<RwLock<HashMap<String, (u64, u64, String)>>>;
type PublicStatusCache = Arc<RwLock<Option<(Instant, serde_json::Value)>>>;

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
        "default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; font-src 'self' data: https://cdn.jsdelivr.net; connect-src 'self' https: http: wss: ws:; frame-src 'self' https://challenges.cloudflare.com https://challenges.fed.cloudflare.com https://challenges.cloudflare-cn.com https://challenges-staging.cloudflare.com; worker-src 'self' blob:; manifest-src 'self'; media-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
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

impl AppState {
    pub fn new(cfg: PanelConfig, db: DbPool, jwt_secret: String) -> Self {
        let csp = build_csp_header(&cfg.frontend_dir, &cfg.builtin_status_theme_dir);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("flyx-panel/4.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        // Hard-fail on master-key problems: silently downgrading to a
        // JWT-derived or ephemeral key would orphan stored credentials.
        let master_key = Arc::new(
            MasterKey::load(&cfg.db_path)
                .unwrap_or_else(|e| panic!("主密钥初始化失败: {e}")),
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
            latency_cache: Arc::new(RwLock::new(HashMap::new())),
            login_failures: Arc::new(Mutex::new(HashMap::new())),
            rate_limits: Arc::new(Mutex::new(HashMap::new())),
            ws_tickets: Arc::new(Mutex::new(HashMap::new())),
            ws_challenges: Arc::new(Mutex::new(HashMap::new())),
            install_tokens: Arc::new(Mutex::new(HashMap::new())),
            syncing_nodes: Arc::new(std::sync::Mutex::new(HashSet::new())),
            quota_checking_users: Arc::new(std::sync::Mutex::new(HashSet::new())),
            agent_sha_cache: Arc::new(RwLock::new(HashMap::new())),
            public_status_cache: Arc::new(RwLock::new(None)),
            csp,
        }
    }

    pub async fn invalidate_public_status_cache(&self) {
        *self.public_status_cache.write().await = None;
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

    pub async fn consume_install_token(&self, token: &str) -> Option<i64> {
        let mut guard = self.install_tokens.lock().await;
        let (node_id, issued_at) = guard.remove(token)?;
        if Instant::now().duration_since(issued_at) < Duration::from_secs(600) {
            Some(node_id)
        } else {
            None
        }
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

    /// Atomically reserves one login attempt for both the client IP and the
    /// username before any password/captcha work happens. Counting attempts
    /// (not only completed failures) closes the concurrency window where many
    /// requests all observe a zero failure count before bcrypt finishes.
    pub async fn try_reserve_login_attempt(
        &self,
        ip: &str,
        user_key: &str,
        ip_max: usize,
        user_max: usize,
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
        let user_count = guard.get(&user_key).map_or(0, Vec::len);
        if ip_count >= ip_max || user_count >= user_max {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose;
    use sha2::{Digest, Sha256};
    use std::time::{SystemTime, UNIX_EPOCH};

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
}
