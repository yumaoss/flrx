//! Agent side of managed one-shot iperf3 bandwidth tests.
//!
//! One iperf activity at a time per agent (server or client);
//! concurrent requests get an explicit busy error. The server is
//! `--one-off` on a panel-allocated random high port with a hard
//! TTL watchdog (force-kill), so it can never become a resident
//! service or outlive its window — and PR_SET_PDEATHSIG kills it
//! even if the agent itself dies. The client runs with whitelisted
//! parameters as an exec argument array (no shell), a bounded
//! runtime, and capped output. Both run with capabilities cleared
//! and a clean environment; the binary itself is the pinned
//! artifact from `<data_dir>/iperf3/` (see
//! `KernelManager::ensure_iperf3`), never a system iperf3.

use crate::kernel::KernelManager;
use anyhow::{bail, Context, Result};
use flyx_common::iperf::{
    iperf_client_args, iperf_server_args, parse_iperf_json, validate_iperf_server_port,
    validate_iperf_target, IperfClientRequest, IperfResult, IperfServerRequest,
    IPERF_SERVER_MAX_TTL_SECS,
};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::{info, warn};

/// Client stdout cap: 30 intervals x 8 streams of JSON is well
/// under this; anything larger is not a measurement we parse.
const MAX_CLIENT_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
/// Reservation expiry for a client run (download + test). The
/// internal bounds finish far sooner; this only unsticks the
/// activity slot if the command future is dropped mid-flight.
const CLIENT_RESERVATION_TTL: Duration = Duration::from_secs(300);
const START_RESERVATION_TTL: Duration = Duration::from_secs(180);

enum Activity {
    Starting { task_id: i64 },
    Server { task_id: i64, port: u16, child: Child },
    Client { task_id: i64 },
}

impl Activity {
    fn task_id(&self) -> i64 {
        match self {
            Activity::Starting { task_id }
            | Activity::Server { task_id, .. }
            | Activity::Client { task_id } => *task_id,
        }
    }
    fn describe(&self) -> String {
        match self {
            Activity::Starting { task_id } => format!("iperf server 正在启动（任务 {task_id}）"),
            Activity::Server { task_id, port, .. } => {
                format!("iperf server 正在运行（任务 {task_id}，端口 {port}）")
            }
            Activity::Client { task_id } => format!("iperf client 正在运行（任务 {task_id}）"),
        }
    }
}

pub struct IperfManager {
    activity: Mutex<Option<Activity>>,
}

/// RAII guard for an activity reservation. If the command future
/// holding it is dropped mid-flight (WS disconnect, panel cancel
/// racing the dispatch), the slot is released immediately instead
/// of staying busy until the reservation TTL expiry. Dropping a
/// `Server` activity kills the child (`kill_on_drop`), so an
/// abandoned start never leaves a listener behind; a successful
/// start disarms the guard and hands ownership to the TTL
/// watchdog / stop command.
struct ReservationGuard {
    mgr: Arc<IperfManager>,
    task_id: i64,
    armed: bool,
}

impl ReservationGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match self.mgr.activity.try_lock() {
            Ok(mut guard) => {
                if guard.as_ref().is_some_and(|a| a.task_id() == self.task_id) {
                    // Take + drop: a Server child dies via
                    // kill_on_drop; Starting/Client just frees.
                    let _ = guard.take();
                }
            }
            Err(_) => {
                // Contended: clear asynchronously if a runtime is
                // available; the TTL expiry remains the backstop.
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let mgr = self.mgr.clone();
                    let task_id = self.task_id;
                    handle.spawn(async move {
                        mgr.clear_if_task(task_id).await;
                    });
                }
            }
        }
    }
}

pub fn manager() -> Arc<IperfManager> {
    static MANAGER: OnceLock<Arc<IperfManager>> = OnceLock::new();
    MANAGER
        .get_or_init(|| {
            Arc::new(IperfManager {
                activity: Mutex::new(None),
            })
        })
        .clone()
}

fn hardened_command(bin: &Path, args: &[String]) -> Command {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    crate::privs::clean_env_tokio(&mut cmd);
    crate::privs::harden_tokio(&mut cmd, crate::privs::ChildPrivs::ClearCaps);
    // Die with the agent: a one-shot server must never be orphaned
    // into a resident listener if the agent crashes/restarts.
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

impl IperfManager {
    /// Reap a finished server (one-off exit after its client) so
    /// the slot frees without waiting for the TTL watchdog.
    async fn reap_finished_server(&self) {
        let mut guard = self.activity.lock().await;
        if let Some(Activity::Server { task_id, child, .. }) = guard.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    info!(task_id = *task_id, %status, "iperf one-shot server exited");
                    *guard = None;
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(task_id = *task_id, %e, "iperf server try_wait failed, clearing slot");
                    *guard = None;
                }
            }
        }
    }

    async fn reserve_guarded(
        self: &Arc<Self>,
        activity: Activity,
    ) -> Result<ReservationGuard> {
        let task_id = activity.task_id();
        self.reserve(activity).await?;
        Ok(ReservationGuard {
            mgr: self.clone(),
            task_id,
            armed: true,
        })
    }

    async fn reserve(&self, activity: Activity) -> Result<()> {
        self.reap_finished_server().await;
        let mut guard = self.activity.lock().await;
        if let Some(current) = guard.as_ref() {
            bail!("该节点正忙：{}，请等待当前测试结束", current.describe());
        }
        *guard = Some(activity);
        Ok(())
    }

    async fn clear_if_task(&self, task_id: i64) {
        let mut guard = self.activity.lock().await;
        if guard.as_ref().is_some_and(|a| a.task_id() == task_id) {
            if let Some(Activity::Server { mut child, .. }) = guard.take() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            } else {
                *guard = None;
            }
        }
    }

    /// Expiry watchdog: after `ttl`, kill/clear the activity if it
    /// is still this task's. This is the hard bound on the server
    /// exposure window and on stuck reservations.
    fn spawn_expiry(self: &Arc<Self>, task_id: i64, ttl: Duration) {
        let mgr = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            let mut guard = mgr.activity.lock().await;
            if guard.as_ref().is_some_and(|a| a.task_id() == task_id) {
                match guard.take() {
                    Some(Activity::Server { port, mut child, .. }) => {
                        warn!(task_id, port, "iperf one-shot server TTL expired, force-killing");
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                    }
                    Some(_) => {
                        warn!(task_id, "iperf activity reservation expired, clearing slot");
                    }
                    None => {}
                }
            }
        });
    }

    /// Download/verify the pinned binary ahead of a test.
    pub async fn prepare(
        &self,
        kernel: &KernelManager,
        req: flyx_common::iperf::IperfPrepareRequest,
    ) -> Result<serde_json::Value> {
        let bin = kernel.ensure_iperf3(&req.download).await?;
        Ok(serde_json::json!({
            "version": flyx_common::iperf::IPERF3_VERSION,
            "path": bin.display().to_string(),
        }))
    }

    pub async fn start_server(
        self: &Arc<Self>,
        kernel: &KernelManager,
        req: IperfServerRequest,
    ) -> Result<serde_json::Value> {
        validate_iperf_server_port(req.port)?;
        if !matches!(req.ip_version.as_str(), "" | "auto" | "ipv4" | "ipv6") {
            bail!("iperf server IP 版本无效: {}", req.ip_version);
        }
        let ttl_secs = if req.ttl_secs == 0 {
            IPERF_SERVER_MAX_TTL_SECS
        } else {
            req.ttl_secs.clamp(5, IPERF_SERVER_MAX_TTL_SECS)
        };
        let mut guard = self
            .reserve_guarded(Activity::Starting { task_id: req.task_id })
            .await?;
        self.spawn_expiry(req.task_id, START_RESERVATION_TTL);
        let bin = match kernel.ensure_iperf3(&req.download).await {
            Ok(bin) => bin,
            Err(e) => {
                self.clear_if_task(req.task_id).await;
                return Err(e);
            }
        };
        match self.spawn_server(&bin, &req, ttl_secs).await {
            Ok(v) => {
                // Server is running; TTL watchdog / stop command
                // own the slot from here.
                guard.disarm();
                Ok(v)
            }
            Err(e) => {
                self.clear_if_task(req.task_id).await;
                Err(e)
            }
        }
    }

    async fn spawn_server(
        self: &Arc<Self>,
        bin: &Path,
        req: &IperfServerRequest,
        ttl_secs: u32,
    ) -> Result<serde_json::Value> {
        let args = iperf_server_args(
            req.port,
            &req.ip_version,
            req.max_duration_secs,
            req.max_bitrate_mbps,
        );
        let mut child = hardened_command(bin, &args)
            .spawn()
            .with_context(|| format!("启动 iperf3 server 失败: {}", bin.display()))?;
        let pid = child.id().unwrap_or(0);
        // Give it a moment to bind; an immediate exit means the
        // port is taken or the bind family is unavailable. Never
        // probe-connect: that would consume the one-off client.
        tokio::time::sleep(Duration::from_millis(400)).await;
        if let Some(status) = child.try_wait()? {
            let mut out = String::new();
            if let Some(mut stdout) = child.stdout.take() {
                let _ = stdout.read_to_string(&mut out).await;
            }
            let detail = parse_iperf_json(out.as_bytes())
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| format!("退出码 {status}"));
            bail!(
                "iperf3 server 在端口 {} 启动失败（端口可能被占用）: {detail}",
                req.port
            );
        }
        // Drain stdout/stderr so a chatty server can never block
        // on a full pipe during the test.
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(async move {
                let mut sink = Vec::new();
                let _ = stdout.take(256 * 1024).read_to_end(&mut sink).await;
            });
        }
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut sink = Vec::new();
                let _ = stderr.take(64 * 1024).read_to_end(&mut sink).await;
            });
        }
        {
            let mut guard = self.activity.lock().await;
            // The reservation may have been cleared by a stop
            // request while we spawned; do not resurrect it.
            match guard.as_ref() {
                Some(Activity::Starting { task_id }) if *task_id == req.task_id => {
                    *guard = Some(Activity::Server {
                        task_id: req.task_id,
                        port: req.port,
                        child,
                    });
                }
                _ => {
                    drop(guard);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    bail!("iperf server 启动已被取消");
                }
            }
        }
        self.spawn_expiry(req.task_id, Duration::from_secs(ttl_secs as u64));
        info!(
            task_id = req.task_id,
            port = req.port,
            ttl_secs,
            expected_sources = ?req.expected_source_ips,
            "iperf one-shot server listening"
        );
        Ok(serde_json::json!({
            "taskId": req.task_id,
            "port": req.port,
            "pid": pid,
            "ttlSecs": ttl_secs,
        }))
    }

    /// Stop the one-shot server for `task_id` (panel cleanup /
    /// cancel). Returns whether a server was actually stopped.
    pub async fn stop_server(&self, task_id: i64) -> bool {
        let mut guard = self.activity.lock().await;
        let matches = matches!(
            guard.as_ref(),
            Some(Activity::Server { task_id: t, .. }) | Some(Activity::Starting { task_id: t })
            if *t == task_id
        );
        if !matches {
            return false;
        }
        if let Some(Activity::Server { mut child, .. }) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        } else {
            *guard = None;
        }
        info!(task_id, "iperf one-shot server stopped by panel request");
        true
    }

    pub async fn run_client(
        self: &Arc<Self>,
        kernel: &KernelManager,
        req: IperfClientRequest,
    ) -> Result<IperfResult> {
        req.params.validate()?;
        validate_iperf_server_port(req.target_port)?;
        let target = validate_iperf_target(
            &req.target_host,
            req.allow_private,
            crate::config::allow_private_targets(),
        )?;
        // Stack consistency: an ipv4 test must not silently run
        // over a v6 literal or vice versa.
        match (req.params.ip_version.as_str(), target.is_ipv6()) {
            ("ipv4", true) => bail!("iperf 仅 IPv4 测试的目标是 IPv6 地址: {target}"),
            ("ipv6", false) => bail!("iperf 仅 IPv6 测试的目标是 IPv4 地址: {target}"),
            _ => {}
        }
        let _guard = self
            .reserve_guarded(Activity::Client { task_id: req.task_id })
            .await?;
        self.spawn_expiry(req.task_id, CLIENT_RESERVATION_TTL);
        let result = self.run_client_inner(kernel, &req, target).await;
        self.clear_if_task(req.task_id).await;
        result
    }

    async fn run_client_inner(
        &self,
        kernel: &KernelManager,
        req: &IperfClientRequest,
        target: std::net::IpAddr,
    ) -> Result<IperfResult> {
        let bin = kernel.ensure_iperf3(&req.download).await?;
        self.exec_client(&bin, req, target).await
    }

    async fn exec_client(
        &self,
        bin: &Path,
        req: &IperfClientRequest,
        target: std::net::IpAddr,
    ) -> Result<IperfResult> {
        let args = iperf_client_args(target, req.target_port, &req.params);
        let mut child = hardened_command(bin, &args)
            .spawn()
            .with_context(|| format!("启动 iperf3 client 失败: {}", bin.display()))?;
        let stdout = child.stdout.take().expect("stdout piped");
        let stderr = child.stderr.take().expect("stderr piped");
        // Hard bound: connect timeout + test duration + drain.
        let deadline = Instant::now()
            + Duration::from_secs(req.params.duration_secs as u64 + 25);
        let read_out = async {
            let mut buf = Vec::new();
            let _ = stdout
                .take(MAX_CLIENT_OUTPUT_BYTES)
                .read_to_end(&mut buf)
                .await;
            buf
        };
        let read_err = async {
            let mut buf = Vec::new();
            let _ = stderr.take(64 * 1024).read_to_end(&mut buf).await;
            buf
        };
        let (out, err, status) = tokio::select! {
            joined = async { tokio::join!(read_out, read_err, child.wait()) } => {
                let (out, err, status) = joined;
                (out, err, status?)
            }
            _ = tokio::time::sleep_until(deadline) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                bail!(
                    "iperf3 client 超时（{} 秒测试 + 连接/排空宽限），已强杀",
                    req.params.duration_secs
                );
            }
        };
        match parse_iperf_json(&out) {
            Ok(result) => {
                info!(
                    task_id = req.task_id,
                    target = %target,
                    port = req.target_port,
                    sent_mbps = result.sent_mbps,
                    received_mbps = result.received_mbps,
                    "iperf client finished"
                );
                Ok(result)
            }
            Err(parse_err) => {
                let stderr_text = String::from_utf8_lossy(&err);
                let snippet: String = stderr_text.chars().take(300).collect();
                if snippet.trim().is_empty() {
                    Err(parse_err.context(format!("iperf3 client 退出码 {status}")))
                } else {
                    Err(parse_err.context(format!(
                        "iperf3 client 退出码 {status}，stderr: {}",
                        snippet.trim()
                    )))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flyx_common::iperf::IperfParams;
    use std::os::unix::fs::PermissionsExt;

    fn fake_iperf3(dir: &Path) -> std::path::PathBuf {
        // Server mode: sleep (one-off/TTL are manager concerns).
        // Client mode: emit a canned -J result.
        let path = dir.join("fake-iperf3");
        std::fs::write(
            &path,
            "#!/bin/sh\n\
             case \" $* \" in\n\
             *\" -s \"*) exec sleep 30 ;;\n\
             *) echo '{\"end\":{\"sum_sent\":{\"bytes\":125000000,\"bits_per_second\":1000000000,\"retransmits\":2},\"sum_received\":{\"bytes\":124000000,\"bits_per_second\":992000000}}}' ;;\n\
             esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "flyx-iperf-test-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn server_req(task_id: i64, port: u16) -> IperfServerRequest {
        IperfServerRequest {
            task_id,
            port,
            ttl_secs: 60,
            ip_version: "auto".into(),
            expected_source_ips: vec!["8.8.8.8".into()],
            max_duration_secs: 15,
            max_bitrate_mbps: 100_000,
            download: Default::default(),
        }
    }

    #[tokio::test]
    async fn server_busy_stop_and_ttl() {
        let dir = temp_dir("server");
        let bin = fake_iperf3(&dir);
        let mgr = Arc::new(IperfManager {
            activity: Mutex::new(None),
        });
        // Reserve like start_server does, then spawn directly.
        mgr.reserve(Activity::Starting { task_id: 1 }).await.unwrap();
        let v = mgr.spawn_server(&bin, &server_req(1, 40001), 60).await.unwrap();
        assert_eq!(v["port"], 40001);
        // Second activity (server or client) is refused as busy.
        assert!(mgr.reserve(Activity::Client { task_id: 2 }).await.is_err());
        // Stop with the wrong task id does nothing; right id kills.
        assert!(!mgr.stop_server(99).await);
        assert!(mgr.stop_server(1).await);
        mgr.reserve(Activity::Client { task_id: 2 }).await.unwrap();
        mgr.clear_if_task(2).await;

        // TTL watchdog force-kills a server nobody connects to.
        mgr.reserve(Activity::Starting { task_id: 3 }).await.unwrap();
        mgr.spawn_server(&bin, &server_req(3, 40002), 1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1600)).await;
        mgr.reserve(Activity::Client { task_id: 4 }).await.unwrap();
        mgr.clear_if_task(4).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reservation_guard_drop_releases_slot() {
        let mgr = Arc::new(IperfManager {
            activity: Mutex::new(None),
        });
        // Dropped future (guard dropped armed) frees the slot at
        // once, not at reservation TTL expiry.
        {
            let _guard = mgr
                .reserve_guarded(Activity::Client { task_id: 10 })
                .await
                .unwrap();
            assert!(mgr.reserve(Activity::Client { task_id: 11 }).await.is_err());
        }
        mgr.reserve(Activity::Client { task_id: 11 }).await.unwrap();
        mgr.clear_if_task(11).await;
        // Disarmed guard (server handed to TTL watchdog) keeps it.
        {
            let mut guard = mgr
                .reserve_guarded(Activity::Starting { task_id: 12 })
                .await
                .unwrap();
            guard.disarm();
        }
        assert!(mgr.reserve(Activity::Client { task_id: 13 }).await.is_err());
        mgr.clear_if_task(12).await;
        // A stale guard for another task never clears the slot.
        let stale = ReservationGuard {
            mgr: mgr.clone(),
            task_id: 99,
            armed: true,
        };
        mgr.reserve(Activity::Client { task_id: 14 }).await.unwrap();
        drop(stale);
        assert!(mgr.reserve(Activity::Client { task_id: 15 }).await.is_err());
        mgr.clear_if_task(14).await;
    }

    #[tokio::test]
    async fn client_exec_parses_json() {
        let dir = temp_dir("client");
        let bin = fake_iperf3(&dir);
        let mgr = IperfManager {
            activity: Mutex::new(None),
        };
        let req = IperfClientRequest {
            task_id: 7,
            target_host: "8.8.8.8".into(),
            target_port: 40001,
            params: IperfParams::default(),
            allow_private: false,
            download: Default::default(),
        };
        let result = mgr
            .exec_client(&bin, &req, "8.8.8.8".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(result.sent_mbps, 1000.0);
        assert_eq!(result.received_mbps, 992.0);
        assert_eq!(result.retransmits, Some(2));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
