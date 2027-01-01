use anyhow::{anyhow, bail, Result};
use flyx_common::protocol::{MuxConfig, MuxState};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock, Semaphore};
use tokio::time::{sleep_until, timeout, Duration, Instant};
use tracing::{debug, warn};

/// Total cap on raw bytes buffered while reassembling a ClientHello
/// across TLS records (M21). Post-quantum key shares make hellos large,
/// but 64 KiB is far above any legitimate ClientHello.
const MAX_INITIAL_BYTES: usize = 64 * 1024;
const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;
const MAX_TLS_RECORDS: usize = 512;
/// RFC 8446: TLSCiphertext fragment max 2^14 + 2048 overhead.
const MAX_RECORD_PAYLOAD: usize = 18_432;
const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IDLE_COPY_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_CONCURRENT_CONNS: usize = 4096;
const MAX_CONNS_PER_IP: usize = 128;
/// Hard cap on one mux connection's total lifetime. Idle timeout
/// alone lets a trickle (1 byte per idle window) pin a semaphore
/// permit + per-IP slot forever; 24h is far above legitimate
/// TLS/WebSocket sessions through the mux, and clients reconnect.
const MAX_CONN_DURATION: Duration = Duration::from_secs(24 * 3600);

struct IpConnGuard {
    counts: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl IpConnGuard {
    fn try_acquire(
        counts: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
        ip: IpAddr,
    ) -> Option<Self> {
        let mut map = counts.lock().ok()?;
        let cur = map.get(&ip).copied().unwrap_or(0);
        if cur >= MAX_CONNS_PER_IP {
            return None;
        }
        map.insert(ip, cur + 1);
        drop(map);
        Some(Self { counts, ip })
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock() {
            if let Some(c) = map.get_mut(&self.ip) {
                if *c <= 1 {
                    map.remove(&self.ip);
                } else {
                    *c -= 1;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRoute {
    wildcard: bool,
    suffix: String,
    target: String,
    proxy_protocol: bool,
    allow: Option<Vec<(IpAddr, u8)>>,
}

#[derive(Debug, Clone, Default)]
struct MuxTable {
    exact: HashMap<String, CompiledRoute>,
    wildcards: Vec<CompiledRoute>,
    fallback_target: String,
    fallback_proxy: bool,
    fallback_allow: Option<Vec<(IpAddr, u8)>>,
}

impl MuxTable {
    fn from_config(cfg: &MuxConfig) -> Result<Self> {
        let mut table = Self::default();
        for route in &cfg.routes {
            let sni = normalize_sni(&route.sni);
            if sni.is_empty() {
                bail!("SNI 路由的 sni 为空（目标 {}），拒绝静默丢弃该路由", route.target);
            }
            // SNI routes front local kernel inbounds; requiring a
            // loopback target prevents the mux being turned into an
            // open SNI router to arbitrary hosts and keeps the
            // loopback-origin trust boundary explicit (M21).
            let target = validate_loopback_target(&route.target)?;
            let allow = match &route.allow {
                Some(entries) => {
                    let parsed = parse_allow_list(entries)?;
                    if parsed.is_empty() {
                        bail!("SNI 路由 {} 的 allow 列表为空", route.sni);
                    }
                    Some(parsed)
                }
                None => None,
            };
            if let Some(suffix) = sni.strip_prefix('*') {
                if !suffix.starts_with('.') || suffix.len() < 3 {
                    bail!("非法通配符 SNI: {}", route.sni);
                }
                if table.wildcards.iter().any(|w| w.suffix == suffix) {
                    bail!("通配符 SNI 重复: {}", route.sni);
                }
                table.wildcards.push(CompiledRoute {
                    wildcard: true,
                    suffix: suffix.to_string(),
                    target,
                    proxy_protocol: route.proxy_protocol,
                    allow,
                });
            } else {
                if table.exact.contains_key(&sni) {
                    bail!("SNI 路由重复: {}", route.sni);
                }
                table.exact.insert(
                    sni,
                    CompiledRoute {
                        wildcard: false,
                        suffix: String::new(),
                        target,
                        proxy_protocol: route.proxy_protocol,
                        allow,
                    },
                );
            }
        }
        table
            .wildcards
            .sort_by_key(|a| std::cmp::Reverse(a.suffix.len()));
        if !cfg.fallback_target.trim().is_empty() {
            // Fallback receives unauthenticated NonTls/NoSni/unknown
            // SNI traffic: it must be a local camouflage/inbound
            // service, never an arbitrary host. A non-loopback
            // fallback would turn the mux into an open TCP relay /
            // SSRF jump host into the node LAN (hostname fallbacks
            // could also rebind). Same loopback rule as SNI routes.
            table.fallback_target = validate_loopback_target(&cfg.fallback_target)
                .map_err(|e| anyhow!("SNI mux fallback 目标必须是 loopback 地址: {e}"))?;
            table.fallback_proxy = cfg.fallback_proxy;
            table.fallback_allow = match &cfg.fallback_allow {
                Some(entries) => {
                    let parsed = parse_allow_list(entries)?;
                    if parsed.is_empty() {
                        bail!("SNI mux fallback allow 列表为空");
                    }
                    Some(parsed)
                }
                None => None,
            };
        }
        Ok(table)
    }

    fn resolve(&self, sni: &str, client_ip: IpAddr) -> Option<(String, bool)> {
        let normalized = normalize_sni(sni);
        let route = if !normalized.is_empty() {
            self.exact.get(&normalized).or_else(|| {
                self.wildcards
                    .iter()
                    .find(|w| w.wildcard && normalized.ends_with(&w.suffix) && normalized.len() > w.suffix.len())
            })
        } else {
            None
        };

        if let Some(r) = route {
            if let Some(allow) = &r.allow {
                if !ip_in_allow(client_ip, allow) {
                    return None;
                }
            }
            return Some((r.target.clone(), r.proxy_protocol));
        }

        if !self.fallback_target.is_empty() {
            if let Some(allow) = &self.fallback_allow {
                if !ip_in_allow(client_ip, allow) {
                    return None;
                }
            }
            return Some((self.fallback_target.clone(), self.fallback_proxy));
        }
        None
    }
}

pub struct SniMuxManager {
    table: Arc<RwLock<MuxTable>>,
    state: Arc<RwLock<MuxState>>,
    state_path: Option<PathBuf>,
    idle_timeout: Duration,
    max_conn_duration: Duration,
    apply_mu: tokio::sync::Mutex<()>,
    stop_tx: MutexStopHandle,
    task_handle: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

type MutexStopHandle = tokio::sync::Mutex<Option<watch::Sender<bool>>>;

impl SniMuxManager {
    pub fn new() -> Self {
        Self {
            table: Arc::new(RwLock::new(MuxTable::default())),
            state: Arc::new(RwLock::new(MuxState::default())),
            state_path: None,
            idle_timeout: DEFAULT_IDLE_COPY_TIMEOUT,
            max_conn_duration: MAX_CONN_DURATION,
            apply_mu: tokio::sync::Mutex::new(()),
            stop_tx: tokio::sync::Mutex::new(None),
            task_handle: tokio::sync::Mutex::new(None),
        }
    }

    pub fn with_state_path(state_path: PathBuf) -> Self {
        let mut s = Self::new();
        s.state_path = Some(state_path);
        s
    }

    #[cfg(test)]
    fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    #[cfg(test)]
    fn with_max_conn_duration(mut self, timeout: Duration) -> Self {
        self.max_conn_duration = timeout;
        self
    }

    pub async fn state(&self) -> MuxState {
        self.state.read().await.clone()
    }

    fn persist_mux_config_locked(&self, cfg: Option<&MuxConfig>) {
        let Some(path) = &self.state_path else {
            return;
        };
        match cfg {
            Some(c) => {
                if let Ok(bytes) = serde_json::to_vec_pretty(c) {
                    let _ = crate::config::write_file_atomic(path, &bytes);
                }
            }
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    pub async fn apply(&self, cfg: MuxConfig) -> MuxState {
        let _apply_guard = self.apply_mu.lock().await;
        if !cfg.enabled {
            self.stop().await;
            self.persist_mux_config_locked(None);
            let st = MuxState {
                enabled: false,
                running: false,
                listen: cfg.listen,
                port: cfg.port,
                config_hash: cfg.hash,
                error: String::new(),
                route_count: cfg.routes.len(),
            };
            *self.state.write().await = st.clone();
            return st;
        }

        let new_table = match MuxTable::from_config(&cfg) {
            Ok(t) => t,
            Err(err) => {
                // Keep the running mux table/listener alive on invalid config
                // rather than taking down live 443 traffic.
                let cur = self.state.read().await.clone();
                let st = MuxState {
                    enabled: true,
                    running: cur.running,
                    listen: if cur.running { cur.listen } else { cfg.listen.clone() },
                    port: if cur.running { cur.port } else { cfg.port },
                    config_hash: if cur.running { cur.config_hash } else { cfg.hash.clone() },
                    error: err.to_string(),
                    route_count: if cur.running { cur.route_count } else { cfg.routes.len() },
                };
                *self.state.write().await = st.clone();
                return st;
            }
        };

        // Validate listen before touching the running table/listener:
        // a hostname would make TcpListener::bind do DNS resolution
        // (rebinding surface), and multicast/reserved can never be a
        // local bind. A specific unicast that is not assigned locally
        // fails explicitly at bind time below (floating IPs must be
        // assigned before the mux can listen on them).
        let listen_ip = match validate_listen_addr(&cfg.listen) {
            Ok(ip) => ip,
            Err(err) => {
                let cur = self.state.read().await.clone();
                let st = MuxState {
                    enabled: true,
                    running: cur.running,
                    listen: if cur.running { cur.listen } else { cfg.listen.clone() },
                    port: if cur.running { cur.port } else { cfg.port },
                    config_hash: if cur.running { cur.config_hash } else { cfg.hash.clone() },
                    error: err.to_string(),
                    route_count: if cur.running { cur.route_count } else { cfg.routes.len() },
                };
                *self.state.write().await = st.clone();
                return st;
            }
        };
        let port = if cfg.port == 0 { 443 } else { cfg.port };
        let cur_state = self.state.read().await.clone();
        let needs_rebind =
            !cur_state.running || cur_state.listen != listen_ip || cur_state.port != port;

        *self.table.write().await = new_table;

        if !needs_rebind {
            let st = {
                let mut st = self.state.write().await;
                st.config_hash = cfg.hash.clone();
                st.error.clear();
                st.route_count = cfg.routes.len();
                st.clone()
            };
            if st.running && st.error.is_empty() {
                self.persist_mux_config_locked(Some(&cfg));
            }
            return st;
        }

        self.stop().await;

        let bind_addr = format_bind_addr(&listen_ip, port);
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(l) => l,
            Err(_) if listen_ip == "::" => {
                // Fallback to 0.0.0.0 on IPv4-only hosts
                match TcpListener::bind(format!("0.0.0.0:{port}")).await {
                    Ok(l) => l,
                    Err(err) => {
                        let st = MuxState {
                            enabled: true,
                            running: false,
                            listen: listen_ip,
                            port,
                            config_hash: cfg.hash,
                            error: format!("监听 443 SNI 复用端口失败: {err}"),
                            route_count: cfg.routes.len(),
                        };
                        *self.state.write().await = st.clone();
                        return st;
                    }
                }
            }
            Err(err) => {
                let st = MuxState {
                    enabled: true,
                    running: false,
                    listen: listen_ip,
                    port,
                    config_hash: cfg.hash,
                    error: format!("监听 SNI 复用端口失败: {err}"),
                    route_count: cfg.routes.len(),
                };
                *self.state.write().await = st.clone();
                return st;
            }
        };

        let (tx, mut rx) = watch::channel(false);
        let conn_stop_rx = tx.subscribe();
        *self.stop_tx.lock().await = Some(tx);
        let table = self.table.clone();
        let ip_counts: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let idle_timeout = self.idle_timeout;
        let max_conn_duration = self.max_conn_duration;

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = sem.clone().try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let peer_ip = normalize_ip(peer.ip());
                                let Some(ip_guard) = IpConnGuard::try_acquire(ip_counts.clone(), peer_ip) else {
                                    drop(stream);
                                    continue;
                                };
                                let tbl = table.clone();
                                let stop_rx = conn_stop_rx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ip_guard = ip_guard;
                                    if let Err(err) = handle_mux_conn(stream, peer, tbl, stop_rx, idle_timeout, max_conn_duration).await {
                                        debug!(%err, "sni mux connection closed");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%err, "sni mux accept error");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        });
        *self.task_handle.lock().await = Some(handle);

        let st = MuxState {
            enabled: true,
            running: true,
            listen: listen_ip,
            port,
            config_hash: cfg.hash.clone(),
            error: String::new(),
            route_count: cfg.routes.len(),
        };
        *self.state.write().await = st.clone();
        self.persist_mux_config_locked(Some(&cfg));
        st
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(true);
        }
        if let Some(mut handle) = self.task_handle.lock().await.take() {
            if timeout(Duration::from_secs(2), &mut handle).await.is_err() {
                handle.abort();
            }
        }
        let mut st = self.state.write().await;
        st.running = false;
    }
}

/// Classification of the initial bytes on a mux connection.
///
/// Routing semantics (M21):
/// - `Sni`: a complete, strictly parsed ClientHello with an SNI; routed
///   by SNI (allow-list failure drops the connection, never falls back).
/// - `NoSni`: a complete, strictly parsed ClientHello without SNI;
///   eligible for the configured fallback.
/// - `NonTls`: first bytes are not a TLS handshake record; eligible for
///   the configured fallback (e.g. plain HTTP camouflage).
/// Anything that looks like TLS (`0x16 0x03`) but is truncated,
/// malformed, or over limits is an error: the connection is dropped
/// fail-closed and never reaches the fallback.
#[derive(Debug, PartialEq, Eq)]
enum InitialKind {
    Sni(String),
    NoSni,
    NonTls,
}

struct InitialBytes {
    /// Exact bytes read from the client, forwarded verbatim (original
    /// record fragmentation preserved) before relaying the rest.
    raw: Vec<u8>,
    kind: InitialKind,
}

async fn fill_more<R: tokio::io::AsyncRead + Unpin>(
    client: &mut R,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<usize> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        bail!("tls clienthello read timeout");
    }
    if buf.len() >= MAX_INITIAL_BYTES {
        bail!("tls clienthello exceeds {MAX_INITIAL_BYTES} bytes");
    }
    let mut tmp = [0u8; 4096];
    let to_read = tmp.len().min(MAX_INITIAL_BYTES - buf.len());
    let n = timeout(deadline - now, client.read(&mut tmp[..to_read]))
        .await
        .map_err(|_| anyhow!("tls clienthello read timeout"))??;
    buf.extend_from_slice(&tmp[..n]);
    Ok(n)
}

/// Read and classify the initial bytes, reassembling a ClientHello that
/// is fragmented across TLS records (and across TCP segments at any
/// boundary) before parsing the SNI.
async fn read_initial<R: tokio::io::AsyncRead + Unpin>(client: &mut R) -> Result<InitialBytes> {
    let deadline = tokio::time::Instant::now() + PEEK_TIMEOUT;
    let mut raw = Vec::with_capacity(2048);

    // Need two bytes to tell a TLS handshake record (0x16 0x03) apart
    // from other protocols.
    while raw.len() < 2 {
        if fill_more(client, &mut raw, deadline).await? == 0 {
            break;
        }
    }
    if raw.is_empty() {
        return Ok(InitialBytes {
            raw,
            kind: InitialKind::NonTls,
        });
    }
    if raw.len() < 2 {
        if raw[0] == 0x16 {
            bail!("truncated tls record header");
        }
        return Ok(InitialBytes {
            raw,
            kind: InitialKind::NonTls,
        });
    }
    if raw[0] != 0x16 || raw[1] != 0x03 {
        return Ok(InitialBytes {
            raw,
            kind: InitialKind::NonTls,
        });
    }

    // TLS handshake: consume whole records until the ClientHello
    // handshake message is complete.
    let mut offset = 0usize; // next record header in raw
    let mut payload: Vec<u8> = Vec::new(); // reassembled handshake bytes
    let mut records = 0usize;
    loop {
        while raw.len() < offset + 5 {
            if fill_more(client, &mut raw, deadline).await? == 0 {
                bail!("truncated tls record header");
            }
        }
        if raw[offset] != 0x16 || raw[offset + 1] != 0x03 {
            bail!("unexpected tls record type/version inside clienthello");
        }
        let rec_len = u16::from_be_bytes([raw[offset + 3], raw[offset + 4]]) as usize;
        if rec_len > MAX_RECORD_PAYLOAD {
            bail!("tls record payload too large: {rec_len}");
        }
        records += 1;
        if records > MAX_TLS_RECORDS {
            bail!("tls clienthello fragmented into too many records");
        }
        let rec_end = offset + 5 + rec_len;
        if rec_end > MAX_INITIAL_BYTES {
            bail!("tls clienthello exceeds {MAX_INITIAL_BYTES} bytes");
        }
        while raw.len() < rec_end {
            if fill_more(client, &mut raw, deadline).await? == 0 {
                bail!("truncated tls record payload");
            }
        }
        payload.extend_from_slice(&raw[offset + 5..rec_end]);
        offset = rec_end;

        if payload.len() >= 4 {
            if payload[0] != 0x01 {
                bail!("first tls handshake message is not clienthello");
            }
            let hs_len = ((payload[1] as usize) << 16)
                | ((payload[2] as usize) << 8)
                | (payload[3] as usize);
            if hs_len > MAX_HANDSHAKE_BYTES {
                bail!("tls clienthello handshake too large: {hs_len}");
            }
            if payload.len() >= 4 + hs_len {
                let sni = parse_client_hello_body(&payload[4..4 + hs_len])?;
                return Ok(InitialBytes {
                    raw,
                    kind: match sni {
                        Some(name) => InitialKind::Sni(name),
                        None => InitialKind::NoSni,
                    },
                });
            }
        }
        if offset >= MAX_INITIAL_BYTES {
            bail!("tls clienthello exceeds {MAX_INITIAL_BYTES} bytes");
        }
    }
}

async fn relay_half<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    start: Instant,
    last_activity_ms: &AtomicU64,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    let res: std::io::Result<()> = async {
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
            writer.write_all(&buf[..n]).await?;
            last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }
    .await;
    // Always signal EOF to the peer half on both clean EOF and I/O error
    // (ECONNRESET/EPIPE) so the opposite relay_half exits immediately
    // instead of hanging until idle_timeout (5 minutes).
    let _ = writer.shutdown().await;
    res
}

async fn handle_mux_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    table: Arc<RwLock<MuxTable>>,
    mut stop_rx: watch::Receiver<bool>,
    idle_timeout: Duration,
    max_conn_duration: Duration,
) -> Result<()> {
    // Total-lifetime deadline covers the ClientHello phase too; the
    // peek timeout (5s) is the tighter bound there.
    let conn_deadline = Instant::now() + max_conn_duration;
    let local_addr = client.local_addr()?;
    // Parse failure / truncation / over-limit errors propagate and drop
    // the connection fail-closed; only NoSni/NonTls may use fallback.
    let initial = read_initial(&mut client).await?;
    if initial.raw.is_empty() {
        return Ok(());
    }
    let (sni, kind_label) = match &initial.kind {
        InitialKind::Sni(name) => (name.as_str(), "sni"),
        InitialKind::NoSni => ("", "tls-no-sni"),
        InitialKind::NonTls => ("", "non-tls"),
    };

    let target = {
        let guard = table.read().await;
        guard.resolve(sni, normalize_ip(peer.ip()))
    };
    let Some((target_addr, send_proxy)) = target else {
        debug!(peer = %peer, kind = kind_label, sni, "sni mux: no route, dropping");
        return Ok(());
    };
    // Record the real source: the backend only sees a loopback origin,
    // so this log (and PROXY protocol when enabled) is the audit trail
    // for which client reached which route.
    debug!(
        peer = %peer,
        kind = kind_label,
        sni,
        target = %target_addr,
        proxy_protocol = send_proxy,
        "sni mux: routed"
    );
    let initial = initial.raw;

    let mut upstream = timeout(DIAL_TIMEOUT, TcpStream::connect(&target_addr)).await??;
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);

    if send_proxy {
        let header = format_proxy_v1(peer, local_addr);
        timeout(DIAL_TIMEOUT, upstream.write_all(header.as_bytes())).await??;
    }
    timeout(DIAL_TIMEOUT, upstream.write_all(&initial)).await??;
    drop(initial);

    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();

    let c2u = relay_half(cr, uw, start, &last_activity_ms);
    let u2c = relay_half(ur, cw, start, &last_activity_ms);
    let copy_fut = async move {
        let _ = tokio::join!(c2u, u2c);
    };
    let cancel_fut = async {
        loop {
            if *stop_rx.borrow() {
                break;
            }
            if stop_rx.changed().await.is_err() {
                break;
            }
        }
    };
    let idle_fut = async {
        let timeout_ms = idle_timeout.as_millis() as u64;
        loop {
            let last = last_activity_ms.load(Ordering::Relaxed);
            let elapsed = start.elapsed().as_millis() as u64;
            let remaining = last.saturating_add(timeout_ms).saturating_sub(elapsed);
            if remaining == 0 {
                break;
            }
            sleep_until(Instant::now() + Duration::from_millis(remaining)).await;
        }
    };

    tokio::select! {
        _ = copy_fut => {}
        _ = cancel_fut => {}
        _ = idle_fut => {}
        // Total lifetime cap: closes only this connection; existing
        // connections and the listener are unaffected.
        _ = sleep_until(conn_deadline) => {
            debug!(peer = %peer, "sni mux: connection hit max duration, closing");
        }
    }
    Ok(())
}

fn format_proxy_v1(src: SocketAddr, dst: SocketAddr) -> String {
    let src_ip = normalize_ip(src.ip());
    let dst_ip = normalize_ip(dst.ip());
    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            format!("PROXY TCP4 {s4} {d4} {} {}\r\n", src.port(), dst.port())
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            format!("PROXY TCP6 {s6} {d6} {} {}\r\n", src.port(), dst.port())
        }
        (IpAddr::V4(s4), IpAddr::V6(d6)) => {
            let s6 = s4.to_ipv6_mapped();
            format!("PROXY TCP6 {s6} {d6} {} {}\r\n", src.port(), dst.port())
        }
        (IpAddr::V6(s6), IpAddr::V4(d4)) => {
            let d6 = d4.to_ipv6_mapped();
            format!("PROXY TCP6 {s6} {d6} {} {}\r\n", src.port(), dst.port())
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

/// Strictly parse a ClientHello body (after the 4-byte handshake
/// header). Returns the SNI, or `None` for a well-formed hello without
/// one. Any structural inconsistency is an error, so callers can tell
/// "no SNI" apart from "unparseable" (M21 fail-closed).
fn parse_client_hello_body(hs: &[u8]) -> Result<Option<String>> {
    let need = |pos: usize, n: usize| -> Result<()> {
        if pos.checked_add(n).is_none_or(|end| end > hs.len()) {
            bail!("truncated clienthello body");
        }
        Ok(())
    };
    need(0, 34)?;
    let mut pos = 2 + 32; // version + random
    let sess_len = hs[pos] as usize;
    if sess_len > 32 {
        bail!("clienthello session id too long");
    }
    pos += 1;
    need(pos, sess_len)?;
    pos += sess_len;
    need(pos, 2)?;
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    if cs_len < 2 || cs_len % 2 != 0 {
        bail!("clienthello cipher suites length invalid");
    }
    pos += 2;
    need(pos, cs_len)?;
    pos += cs_len;
    need(pos, 1)?;
    let comp_len = hs[pos] as usize;
    if comp_len == 0 {
        bail!("clienthello compression methods empty");
    }
    pos += 1;
    need(pos, comp_len)?;
    pos += comp_len;
    if pos == hs.len() {
        return Ok(None); // no extensions block: well-formed, no SNI
    }
    need(pos, 2)?;
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_total != hs.len() {
        bail!("clienthello extensions length mismatch");
    }
    let ext_end = hs.len();
    let mut sni: Option<String> = None;
    while pos < ext_end {
        need(pos, 4)?;
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        need(pos, ext_len)?;
        if ext_type == 0x0000 {
            if sni.is_some() {
                bail!("duplicate server_name extension");
            }
            sni = Some(parse_server_name_extension(&hs[pos..pos + ext_len])?);
        }
        pos += ext_len;
    }
    Ok(sni)
}

fn parse_server_name_extension(ext: &[u8]) -> Result<String> {
    if ext.len() < 2 {
        bail!("server_name extension truncated");
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if 2 + list_len != ext.len() {
        bail!("server_name list length mismatch");
    }
    let mut pos = 2;
    let mut found: Option<String> = None;
    while pos < ext.len() {
        if pos + 3 > ext.len() {
            bail!("server_name entry truncated");
        }
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > ext.len() {
            bail!("server_name entry overruns extension");
        }
        if name_type == 0x00 {
            if found.is_some() {
                bail!("multiple host_name entries in server_name");
            }
            let name = std::str::from_utf8(&ext[pos..pos + name_len])
                .map_err(|_| anyhow!("server_name is not valid utf-8"))?;
            if name.is_empty() {
                bail!("server_name host_name empty");
            }
            found = Some(name.to_string());
        }
        pos += name_len;
    }
    found.ok_or_else(|| anyhow!("server_name extension without host_name"))
}

/// Extract the SNI from a complete in-memory ClientHello, reassembling
/// handshake fragments across TLS records. Returns `None` for non-TLS,
/// truncated, malformed, or SNI-less input.
#[allow(dead_code)]
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() > MAX_INITIAL_BYTES {
        return None;
    }
    let mut offset = 0usize;
    let mut payload: Vec<u8> = Vec::new();
    let mut records = 0usize;
    loop {
        if data.len() < offset + 5 {
            return None;
        }
        if data[offset] != 0x16 || data[offset + 1] != 0x03 {
            return None;
        }
        let rec_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        if rec_len > MAX_RECORD_PAYLOAD {
            return None;
        }
        records += 1;
        if records > MAX_TLS_RECORDS {
            return None;
        }
        let rec_end = offset + 5 + rec_len;
        if rec_end > data.len() {
            return None;
        }
        payload.extend_from_slice(&data[offset + 5..rec_end]);
        offset = rec_end;
        if payload.len() >= 4 {
            if payload[0] != 0x01 {
                return None;
            }
            let hs_len = ((payload[1] as usize) << 16)
                | ((payload[2] as usize) << 8)
                | (payload[3] as usize);
            if hs_len > MAX_HANDSHAKE_BYTES {
                return None;
            }
            if payload.len() >= 4 + hs_len {
                return parse_client_hello_body(&payload[4..4 + hs_len])
                    .ok()
                    .flatten();
            }
        }
    }
}

fn normalize_sni(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn validate_target(raw: &str) -> Result<String> {
    let val = raw.trim();
    let (host, port_str) = if val.starts_with('[') {
        let end = val.find(']').ok_or_else(|| anyhow!("非法目标地址: {raw}"))?;
        let h = &val[1..end];
        let p = val[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("非法目标地址: {raw}"))?;
        (h, p)
    } else {
        val.rsplit_once(':')
            .ok_or_else(|| anyhow!("非法目标地址: {raw}"))?
    };
    let port: u16 = port_str.parse().map_err(|_| anyhow!("非法目标端口: {raw}"))?;
    if host.trim().is_empty() || port == 0 {
        bail!("非法目标地址: {raw}");
    }
    if host.contains(':') {
        Ok(format!("[{}]:{port}", host.trim()))
    } else {
        Ok(format!("{}:{port}", host.trim()))
    }
}

/// SNI route targets must be loopback (local kernel inbounds).
fn validate_loopback_target(raw: &str) -> Result<String> {
    let target = validate_target(raw)?;
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("非法目标地址: {raw}"))?;
        (h.to_string(), p.to_string())
    } else {
        let (h, p) = target
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("非法目标地址: {raw}"))?;
        (h.to_string(), p.to_string())
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(format!("127.0.0.1:{port}"));
    }
    let ip: IpAddr = host
        .parse()
        .map_err(|_| anyhow!("目标必须是 loopback IP: {raw}"))?;
    if !normalize_ip(ip).is_loopback() {
        bail!("目标必须是 loopback 地址: {raw}");
    }
    Ok(target)
}

fn parse_allow_list(entries: &[String]) -> Result<Vec<(IpAddr, u8)>> {
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if let Some((ip_s, p_s)) = s.split_once('/') {
            let ip: IpAddr = ip_s.trim().parse().map_err(|_| anyhow!("非法白名单 CIDR: {s}"))?;
            let prefix: u8 = p_s.trim().parse().map_err(|_| anyhow!("非法白名单 CIDR: {s}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        bail!("非法白名单 CIDR: {s}");
                    }
                    out.push((IpAddr::V4(v4), prefix));
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        bail!("非法白名单 CIDR: {s}");
                    }
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        if prefix >= 96 {
                            out.push((IpAddr::V4(v4), prefix - 96));
                        } else {
                            out.push((IpAddr::V6(v6), prefix));
                        }
                    } else {
                        out.push((IpAddr::V6(v6), prefix));
                    }
                }
            }
        } else {
            let ip: IpAddr = s.parse().map_err(|_| anyhow!("非法白名单 IP: {s}"))?;
            let ip = normalize_ip(ip);
            let p = if ip.is_ipv4() { 32 } else { 128 };
            out.push((ip, p));
        }
    }
    Ok(out)
}

fn ip_in_allow(ip: IpAddr, allow: &[(IpAddr, u8)]) -> bool {
    let ip = normalize_ip(ip);
    allow.iter().any(|&(net_ip, prefix)| match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix == 0 {
                true
            } else {
                let mask = !0u32 << (32 - prefix.min(32));
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix == 0 {
                true
            } else {
                let mask = !0u128 << (128 - prefix.min(128));
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
        }
        _ => false,
    })
}

/// Normalize + validate a mux listen address. Empty means wildcard
/// `::`; `0.0.0.0`/`::` are legal wildcards; loopback/private/public
/// unicast pass (bind itself proves locality). Hostnames, multicast,
/// broadcast and reserved addresses are explicit errors.
fn validate_listen_addr(raw: &str) -> Result<String> {
    let v = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if v.is_empty() {
        return Ok("::".to_string());
    }
    let ip: IpAddr = v
        .parse()
        .map_err(|_| anyhow!("SNI 复用监听地址不合法: {raw}（应为 IP 或 [::] / 0.0.0.0 通配，不接受域名）"))?;
    let bad = match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 0 && !v4.is_unspecified())
                || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    if bad {
        bail!("SNI 复用监听地址 {ip} 不是可绑定的本地地址（组播/广播/保留地址）");
    }
    Ok(ip.to_string())
}

fn format_bind_addr(listen: &str, port: u16) -> String {
    let l = listen.trim().trim_start_matches('[').trim_end_matches(']');
    if l.contains(':') {
        format!("[{l}]:{port}")
    } else {
        format!("{l}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_client_hello_sni_and_wildcard_route() {
        let sni = "sub.example.com".as_bytes();
        let mut ext = Vec::new();
        // server_name extension (0x0000)
        ext.extend_from_slice(&0u16.to_be_bytes());
        let list_len = (1 + 2 + sni.len()) as u16;
        ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]); // cipher suite
        hs.push(1);
        hs.push(0); // compression null
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        let hs_total = 4 + hs.len();
        record.extend_from_slice(&(hs_total as u16).to_be_bytes());
        record.push(0x01); // ClientHello
        record.push(((hs.len() >> 16) & 0xff) as u8);
        record.push(((hs.len() >> 8) & 0xff) as u8);
        record.push((hs.len() & 0xff) as u8);
        record.extend_from_slice(&hs);

        assert_eq!(extract_tls_sni(&record).as_deref(), Some("sub.example.com"));

        let cfg = MuxConfig {
            enabled: true,
            listen: "::".into(),
            port: 443,
            routes: vec![flyx_common::protocol::MuxRoute {
                sni: "*.example.com".into(),
                target: "127.0.0.1:8443".into(),
                proxy_protocol: true,
                allow: Some(vec!["10.0.0.0/8".into()]),
            }],
            fallback_target: "127.0.0.1:8080".into(),
            fallback_proxy: false,
            fallback_allow: None,
            hash: "h".into(),
        };
        let table = MuxTable::from_config(&cfg).unwrap();
        assert_eq!(
            table.resolve("sub.example.com", "10.1.2.3".parse().unwrap()),
            Some(("127.0.0.1:8443".into(), true))
        );
        assert_eq!(
            table.resolve("sub.example.com", "1.2.3.4".parse().unwrap()),
            None
        );
        assert_eq!(
            table.resolve("other.org", "1.2.3.4".parse().unwrap()),
            Some(("127.0.0.1:8080".into(), false))
        );
    }

    #[test]
    fn fallback_allow_filters_client_ip() {
        let cfg = |allow: Option<Vec<String>>| MuxConfig {
            enabled: true,
            listen: "::".into(),
            port: 443,
            routes: vec![],
            fallback_target: "127.0.0.1:8080".into(),
            fallback_proxy: false,
            fallback_allow: allow,
            hash: String::new(),
        };
        let table = MuxTable::from_config(&cfg(Some(vec!["203.0.113.9/32".into()]))).unwrap();
        assert_eq!(
            table
                .resolve("", "203.0.113.9".parse().unwrap())
                .map(|(t, _)| t),
            Some("127.0.0.1:8080".to_string())
        );
        assert!(table.resolve("", "203.0.113.10".parse().unwrap()).is_none());
        assert!(MuxTable::from_config(&cfg(Some(vec![]))).is_err());
    }

    #[tokio::test]
    async fn mux_reads_fragmented_pq_client_hello() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
                if got.len() >= 1700 {
                    break;
                }
            }
            sock.write_all(b"UPSTREAM_OK").await.unwrap();
            got
        });

        let probe_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mux_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let mux = SniMuxManager::new();
        let cfg = MuxConfig {
            enabled: true,
            listen: "127.0.0.1".into(),
            port: mux_port,
            routes: vec![flyx_common::protocol::MuxRoute {
                sni: "pq.example.com".into(),
                target: up_addr.to_string(),
                proxy_protocol: false,
                allow: None,
            }],
            fallback_target: String::new(),
            fallback_proxy: false,
            fallback_allow: None,
            hash: "pq".into(),
        };
        let st = mux.apply(cfg).await;
        assert!(st.running, "mux failed to bind: {}", st.error);

        // Build >1700-byte TLS ClientHello with large padding/PQ key_share before SNI
        let sni = b"pq.example.com";
        let mut ext = Vec::new();
        // padding extension (0x0015) of 1650 bytes before SNI
        ext.extend_from_slice(&0x0015u16.to_be_bytes());
        ext.extend_from_slice(&1650u16.to_be_bytes());
        ext.extend(std::iter::repeat_n(0u8, 1650));
        // server_name extension (0x0000)
        ext.extend_from_slice(&0u16.to_be_bytes());
        let list_len = (1 + 2 + sni.len()) as u16;
        ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&((4 + hs.len()) as u16).to_be_bytes());
        record.push(0x01);
        record.push(((hs.len() >> 16) & 0xff) as u8);
        record.push(((hs.len() >> 8) & 0xff) as u8);
        record.push((hs.len() & 0xff) as u8);
        record.extend_from_slice(&hs);

        let mut client = TcpStream::connect(("127.0.0.1", mux_port)).await.unwrap();
        let split_at = 1000;
        client.write_all(&record[..split_at]).await.unwrap();
        client.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        client.write_all(&record[split_at..]).await.unwrap();
        client.flush().await.unwrap();

        let mut reply = [0u8; 32];
        let n = timeout(Duration::from_secs(3), client.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..n], b"UPSTREAM_OK");
        let received = up_task.await.unwrap();
        assert_eq!(received, record);
        mux.stop().await;
    }

    fn build_hello_message(sni: Option<&[u8]>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(sni) = sni {
            ext.extend_from_slice(&0u16.to_be_bytes());
            let list_len = (1 + 2 + sni.len()) as u16;
            ext.extend_from_slice(&(2 + list_len).to_be_bytes());
            ext.extend_from_slice(&list_len.to_be_bytes());
            ext.push(0x00);
            ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            ext.extend_from_slice(sni);
        }
        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut msg = vec![0x01];
        msg.push(((hs.len() >> 16) & 0xff) as u8);
        msg.push(((hs.len() >> 8) & 0xff) as u8);
        msg.push((hs.len() & 0xff) as u8);
        msg.extend_from_slice(&hs);
        msg
    }

    fn fragment_records(msg: &[u8], chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in msg.chunks(chunk.max(1)) {
            out.push(0x16);
            out.extend_from_slice(&[0x03, 0x01]);
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn fragmented_client_hello_across_records_parses_sni() {
        let msg = build_hello_message(Some(b"frag.example.com"));
        // 1-byte record payloads split every header/extension boundary.
        for chunk in [1usize, 2, 3, 5, 7, 16] {
            let wire = fragment_records(&msg, chunk);
            assert_eq!(
                extract_tls_sni(&wire).as_deref(),
                Some("frag.example.com"),
                "chunk={chunk}"
            );
        }
        // Truncated fragment stream must not parse.
        let wire = fragment_records(&msg, 4);
        assert_eq!(extract_tls_sni(&wire[..wire.len() - 3]), None);
        // Oversized handshake length is rejected.
        let mut bad = build_hello_message(Some(b"x.example.com"));
        bad[1] = 0x0f;
        bad[2] = 0xff;
        bad[3] = 0xff;
        assert_eq!(extract_tls_sni(&fragment_records(&bad, 64)), None);
    }

    #[test]
    fn no_sni_hello_is_well_formed_but_sni_less() {
        let msg = build_hello_message(None);
        assert_eq!(parse_client_hello_body(&msg[4..]).unwrap(), None);
        assert_eq!(extract_tls_sni(&fragment_records(&msg, 3)), None);
        // Malformed extensions are an error, not "no SNI".
        let mut bad = build_hello_message(Some(b"a.example.com"));
        bad[4 + 41] = 0xff; // corrupt extensions total length
        assert!(parse_client_hello_body(&bad[4..]).is_err());
    }

    #[tokio::test]
    async fn read_initial_classifies_and_fails_closed() {
        use tokio::io::duplex;
        // Fragmented hello, fed byte-by-byte over the stream.
        let wire = fragment_records(&build_hello_message(Some(b"byte.example.com")), 3);
        let (mut client_side, mut mux_side) = duplex(64 * 1024);
        let wire_clone = wire.clone();
        let writer = tokio::spawn(async move {
            for b in wire_clone.chunks(1) {
                client_side.write_all(b).await.unwrap();
            }
            client_side
        });
        let initial = read_initial(&mut mux_side).await.unwrap();
        assert_eq!(initial.kind, InitialKind::Sni("byte.example.com".into()));
        assert_eq!(initial.raw, wire); // original fragmentation preserved
        let _ = writer.await.unwrap();

        // Truncated hello then EOF: error, never fallback-eligible.
        let (mut client_side, mut mux_side) = duplex(4096);
        let partial = fragment_records(&build_hello_message(Some(b"t.example.com")), 8);
        client_side
            .write_all(&partial[..partial.len() / 2])
            .await
            .unwrap();
        drop(client_side);
        assert!(read_initial(&mut mux_side).await.is_err());

        // No-SNI hello classifies as NoSni; plain bytes as NonTls.
        let (mut client_side, mut mux_side) = duplex(4096);
        client_side
            .write_all(&fragment_records(&build_hello_message(None), 5))
            .await
            .unwrap();
        assert_eq!(read_initial(&mut mux_side).await.unwrap().kind, InitialKind::NoSni);
        let (mut client_side, mut mux_side) = duplex(4096);
        client_side.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        assert_eq!(read_initial(&mut mux_side).await.unwrap().kind, InitialKind::NonTls);
    }

    #[test]
    fn route_target_must_be_loopback() {
        assert!(validate_loopback_target("127.0.0.1:8443").is_ok());
        assert!(validate_loopback_target("[::1]:8443").is_ok());
        assert_eq!(validate_loopback_target("localhost:8443").unwrap(), "127.0.0.1:8443");
        assert!(validate_loopback_target("203.0.113.5:8443").is_err());
        assert!(validate_loopback_target("example.com:8443").is_err());
    }

    #[test]
    fn fallback_target_must_be_loopback() {
        let cfg = |fb: &str| MuxConfig {
            enabled: true,
            listen: "::".into(),
            port: 443,
            routes: vec![],
            fallback_target: fb.into(),
            fallback_proxy: false,
            fallback_allow: None,
            hash: String::new(),
        };
        assert!(MuxTable::from_config(&cfg("127.0.0.1:8080")).is_ok());
        assert_eq!(
            MuxTable::from_config(&cfg("localhost:8080")).unwrap().fallback_target,
            "127.0.0.1:8080"
        );
        for bad in ["169.254.169.254:80", "10.0.0.1:6379", "example.com:443", "203.0.113.5:443"] {
            assert!(MuxTable::from_config(&cfg(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn allow_list_mapped_v6_and_cidr_bounds() {
        let allow = parse_allow_list(&["::ffff:10.0.0.0/104".to_string()]).unwrap();
        assert!(ip_in_allow("10.1.2.3".parse().unwrap(), &allow));
        assert!(!ip_in_allow("11.0.0.1".parse().unwrap(), &allow));
        assert!(parse_allow_list(&["10.0.0.0/33".to_string()]).is_err());
        assert!(parse_allow_list(&["2001:db8::/129".to_string()]).is_err());
    }

    #[test]
    fn proxy_v1_mixed_families_normalize_to_tcp6() {
        let hdr = format_proxy_v1(
            "192.0.2.10:12345".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        );
        assert!(hdr.starts_with("PROXY TCP6 ::ffff:192.0.2.10 2001:db8::1 12345 443\r\n"));
    }

    #[test]
    fn per_ip_connection_limit_enforced_and_released_on_drop() {
        let counts: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let mut guards = Vec::new();
        for _ in 0..MAX_CONNS_PER_IP {
            guards.push(IpConnGuard::try_acquire(counts.clone(), ip).expect("slot available"));
        }
        assert!(IpConnGuard::try_acquire(counts.clone(), ip).is_none());
        guards.pop();
        assert!(IpConnGuard::try_acquire(counts.clone(), ip).is_some());
        drop(guards);
        assert!(counts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn active_connection_survives_idle_timeout_while_streaming_and_closes_when_idle() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mux_port = probe.local_addr().unwrap().port();
        drop(probe);

        let mux = SniMuxManager::new().with_idle_timeout(Duration::from_millis(120));
        let cfg = MuxConfig {
            enabled: true,
            listen: "127.0.0.1".into(),
            port: mux_port,
            routes: vec![],
            fallback_target: up_addr.to_string(),
            fallback_proxy: false,
            fallback_allow: None,
            hash: "idle-test".into(),
        };
        let st = mux.apply(cfg).await;
        assert!(st.running, "mux failed to bind: {}", st.error);

        let mut client = TcpStream::connect(("127.0.0.1", mux_port)).await.unwrap();
        // Send initial non-TLS packet + keep sending every 50ms for >250ms (well past 120ms idle)
        for round in 0..5u8 {
            let msg = [b'P', b'I', b'N', b'G', round];
            client.write_all(&msg).await.unwrap();
            let mut echo = [0u8; 5];
            timeout(Duration::from_secs(1), client.read_exact(&mut echo))
                .await
                .expect("read timeout")
                .expect("connection must stay open while active");
            assert_eq!(echo, msg);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Now remain idle past 120ms -> mux should close the idle tunnel
        tokio::time::sleep(Duration::from_millis(220)).await;
        let mut eof_buf = [0u8; 8];
        let n = timeout(Duration::from_secs(1), client.read(&mut eof_buf))
            .await
            .expect("mux should close idle connection")
            .unwrap_or(0);
        assert_eq!(n, 0);

        mux.stop().await;
        let _ = up_task.await;
    }
    #[test]
    fn listen_addr_validation() {
        assert_eq!(validate_listen_addr("").unwrap(), "::");
        assert_eq!(validate_listen_addr("[::]").unwrap(), "::");
        assert_eq!(validate_listen_addr("0.0.0.0").unwrap(), "0.0.0.0");
        assert_eq!(validate_listen_addr("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(validate_listen_addr("192.168.1.5").unwrap(), "192.168.1.5");
        for bad in [
            "example.com", "localhost", "224.0.0.1", "255.255.255.255",
            "240.0.0.1", "0.1.2.3", "ff02::1", "999.1.1.1",
        ] {
            assert!(validate_listen_addr(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn empty_and_duplicate_sni_routes_rejected() {
        let cfg = |routes: Vec<flyx_common::protocol::MuxRoute>| MuxConfig {
            enabled: true,
            listen: "::".into(),
            port: 443,
            routes,
            fallback_target: String::new(),
            fallback_proxy: false,
            fallback_allow: None,
            hash: "h".into(),
        };
        let route = |sni: &str| flyx_common::protocol::MuxRoute {
            sni: sni.into(),
            target: "127.0.0.1:8443".into(),
            proxy_protocol: false,
            allow: None,
        };
        assert!(MuxTable::from_config(&cfg(vec![route("")])).is_err());
        assert!(MuxTable::from_config(&cfg(vec![route("  ")])).is_err());
        assert!(MuxTable::from_config(&cfg(vec![
            route("a.example.com"),
            route("A.Example.COM"),
        ]))
        .is_err());
        assert!(MuxTable::from_config(&cfg(vec![
            route("*.example.com"),
            route("*.example.com"),
        ]))
        .is_err());
        assert!(MuxTable::from_config(&cfg(vec![
            route("a.example.com"),
            route("*.example.com"),
        ]))
        .is_ok());
    }

    #[tokio::test]
    async fn max_conn_duration_closes_active_connection_only() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = up_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mux_port = probe.local_addr().unwrap().port();
        drop(probe);

        // Idle timeout is long; only the total-duration cap can close.
        let mux = SniMuxManager::new()
            .with_idle_timeout(Duration::from_secs(30))
            .with_max_conn_duration(Duration::from_millis(250));
        let cfg = MuxConfig {
            enabled: true,
            listen: "127.0.0.1".into(),
            port: mux_port,
            routes: vec![],
            fallback_target: up_addr.to_string(),
            fallback_proxy: false,
            fallback_allow: None,
            hash: "maxdur-test".into(),
        };
        let st = mux.apply(cfg).await;
        assert!(st.running, "mux failed to bind: {}", st.error);

        let mut client = TcpStream::connect(("127.0.0.1", mux_port)).await.unwrap();
        client.write_all(b"PING").await.unwrap();
        let mut echo = [0u8; 4];
        timeout(Duration::from_secs(1), client.read_exact(&mut echo))
            .await
            .expect("read timeout")
            .expect("echo before cap");
        assert_eq!(&echo, b"PING");
        // Stay active past the cap: connection must still close.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut buf = [0u8; 8];
        let n = timeout(Duration::from_secs(1), client.read(&mut buf))
            .await
            .expect("mux should close at max duration")
            .unwrap_or(0);
        assert_eq!(n, 0);

        // Listener unaffected: a fresh connection still routes.
        let mut client2 = TcpStream::connect(("127.0.0.1", mux_port)).await.unwrap();
        client2.write_all(b"PONG").await.unwrap();
        let mut echo2 = [0u8; 4];
        timeout(Duration::from_secs(1), client2.read_exact(&mut echo2))
            .await
            .expect("read timeout")
            .expect("new connection after cap close");
        assert_eq!(&echo2, b"PONG");

        mux.stop().await;
        up_task.abort();
    }

}
