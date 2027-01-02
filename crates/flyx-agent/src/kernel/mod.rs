pub mod nft_kernel;
pub mod sni_mux;
pub mod stats_grpc;

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use flyx_common::netsec::is_forbidden_ssrf_ip;
use flyx_common::protocol::{
    DeprecationWarning, KernelApplyRequest, KernelControlRequest, KernelDownload,
    KernelPort, KernelState, KernelStatus, MuxConfig, MuxState, ProcessSpec, UserCounter,
    UserOnlineIp, STATS_PORT_RANGE_END, STATS_PORT_RANGE_START,
};
use nft_kernel::{
    kernel_port_covers, ports_require_protection, validate_kernel_ports, EgressGuard,
    KernelNftManager,
};
use serde::{Deserialize, Serialize};
use sni_mux::SniMuxManager;
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock};
use tokio::time::{sleep, timeout, Duration, Instant};
use tracing::{info, warn};

const SUPPORTED_KERNELS: [&str; 4] = ["xray", "singbox", "snell", "mieru"];
const ALLOWED_ENV_KEYS: [&str; 4] = [
    "MITA_CONFIG_JSON_FILE",
    "MITA_UDS_PATH",
    "MITA_INSECURE_UDS",
    "MITA_LOG_NO_TIMESTAMP",
];
const MAX_LOGS: usize = 200;
const MAX_LOG_LINE_BYTES: usize = 4096;
const MAX_DOWNLOAD_BYTES: usize = 150 * 1024 * 1024;
const MAX_EXTRACT_BYTES: u64 = 256 * 1024 * 1024;
// M11 hard caps: a single apply message must not be able to exhaust
// processes, memory, or disk. Values are generous vs. what the panel
// actually sends (1 config file, <=1 process per snell inbound, no
// extras/geo today) while bounding worst-case abuse.
const MAX_PROCESSES: usize = 64; // snell is one process per inbound
const MAX_ARGS_PER_PROCESS: usize = 16;
const MAX_ARG_BYTES: usize = 512;
const MAX_ENV_PER_PROCESS: usize = 16;
const MAX_ENV_VALUE_BYTES: usize = 512;
const MAX_FILES: usize = 128; // snell writes one .conf per inbound
const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FILES_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXTRAS: usize = 8;
const MAX_EXTRA_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_GEO_FILES: usize = 16;
/// Panel file-cache tokens per download spec (one per mapped arch).
const MAX_PANEL_TOKENS: usize = 16;
/// Cumulative download budget for one apply (main + extras + geodata).
const MAX_APPLY_DOWNLOAD_BYTES: usize = 320 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 4096;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const EXTRACT_TIMEOUT: Duration = Duration::from_secs(120);

/// Configure a tokio Command for a kernel child spawned by the root
/// daemon: same per-kernel uid/gid drop, rlimits, bind-only ambient
/// capability and NO_NEW_PRIVS as the agent-local path.
pub(crate) fn configure_daemon_child(cmd: &mut tokio::process::Command, ids: (u32, u32)) {
    #[cfg(target_os = "linux")]
    {
        kernel_privs::configure_child(cmd, Some(ids));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, ids);
    }
}

/// Whether the kernel type is one of the supported proxy kernels.
pub(crate) fn kernel_type_supported(ktype: &str) -> bool {
    SUPPORTED_KERNELS.contains(&ktype)
}

/// Resolve the dedicated kernel UID/GID inside the root daemon.
/// The daemon derives this itself from `/etc/passwd`/`/etc/group`
/// rather than trusting a uid/gid pair supplied on the command line.
pub(crate) fn kernel_identity_for_helper(ktype: &str) -> Result<(u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        kernel_privs::identity_for(ktype)
            .ok_or_else(|| anyhow::anyhow!("内核 {ktype} 的专用身份不可用或与系统用户冲突"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ktype;
        bail!("非 Linux 平台不支持内核身份降级")
    }
}

/// One output stream of a kernel/check child, either a local pipe or
/// a socket fd received from the root daemon.
pub(crate) enum ChildPipe {
    Stdout(tokio::process::ChildStdout),
    Stderr(tokio::process::ChildStderr),
    Remote(tokio::net::UnixStream),
}

impl AsyncRead for ChildPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ChildPipe::Stdout(s) => Pin::new(s).poll_read(cx, buf),
            ChildPipe::Stderr(s) => Pin::new(s).poll_read(cx, buf),
            ChildPipe::Remote(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

#[derive(Debug, Clone)]
enum RemoteWait {
    Pending,
    Done(std::process::ExitStatus),
    Error(String),
}

struct RemoteChild {
    control: Option<StdUnixStream>,
    rx: tokio::sync::watch::Receiver<RemoteWait>,
    event_task: Option<tokio::task::JoinHandle<()>>,
    exited: bool,
}

impl RemoteChild {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let state = self.rx.borrow().clone();
        match state {
            RemoteWait::Pending => Ok(None),
            RemoteWait::Done(st) => {
                self.exited = true;
                Ok(Some(st))
            }
            RemoteWait::Error(e) => {
                self.exited = true;
                Err(std::io::Error::new(std::io::ErrorKind::Other, e))
            }
        }
    }

    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        loop {
            let state = self.rx.borrow_and_update().clone();
            match state {
                RemoteWait::Pending => {
                    if self.rx.changed().await.is_err() {
                        self.exited = true;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "root daemon 退出事件流已关闭",
                        ));
                    }
                }
                RemoteWait::Done(st) => {
                    self.exited = true;
                    return Ok(st);
                }
                RemoteWait::Error(e) => {
                    self.exited = true;
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, e));
                }
            }
        }
    }

    fn send_byte(&self, b: u8) -> std::io::Result<()> {
        let s = self
            .control
            .as_ref()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "control closed"))?;
        loop {
            let rc = unsafe {
                libc::send(
                    s.as_raw_fd(),
                    &b as *const u8 as *const libc::c_void,
                    1,
                    libc::MSG_NOSIGNAL,
                )
            };
            if rc == 1 {
                return Ok(());
            }
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short control send",
            ));
        }
    }

    fn signal(&self, sig: i32, group: bool) -> std::io::Result<()> {
        let b = match (sig, group) {
            (libc::SIGTERM, false) => b't',
            (libc::SIGTERM, true) => b'T',
            (libc::SIGKILL, false) => b'k',
            (libc::SIGKILL, true) => b'K',
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "不支持的信号",
                ))
            }
        };
        self.send_byte(b)
    }
}

impl Drop for RemoteChild {
    fn drop(&mut self) {
        if let Some(h) = self.event_task.take() {
            h.abort();
        }
        // Dropping control closes the socket; the daemon kills the
        // child process group on control EOF (unless the child already
        // exited and its supervisor task has ended).
        self.control.take();
    }
}

enum ChildKind {
    Local(tokio::process::Child),
    Remote(RemoteChild),
}

/// Process handle for a kernel/check child: either a local child or a
/// child spawned and supervised by the root daemon.
pub(crate) struct KernelChild {
    pid: Option<u32>,
    pub(crate) stdout: Option<ChildPipe>,
    pub(crate) stderr: Option<ChildPipe>,
    kind: ChildKind,
}

impl KernelChild {
    fn from_local(mut child: tokio::process::Child) -> Self {
        let pid = child.id();
        let stdout = child.stdout.take().map(ChildPipe::Stdout);
        let stderr = child.stderr.take().map(ChildPipe::Stderr);
        Self {
            pid,
            stdout,
            stderr,
            kind: ChildKind::Local(child),
        }
    }

    fn from_remote(raw: crate::root_daemon::RawSpawned) -> anyhow::Result<Self> {
        let make_pipe = |s: StdUnixStream| -> anyhow::Result<ChildPipe> {
            s.set_nonblocking(true)?;
            Ok(ChildPipe::Remote(tokio::net::UnixStream::from_std(s)?))
        };
        let stdout = raw.stdout.map(make_pipe).transpose()?;
        let stderr = raw.stderr.map(make_pipe).transpose()?;
        let mut event_stream = raw.event;
        event_stream.set_nonblocking(true)?;
        let mut event_stream = tokio::net::UnixStream::from_std(event_stream)?;
        let (tx, rx) = tokio::sync::watch::channel(RemoteWait::Pending);
        let event_task = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            let state = match event_stream.read_exact(&mut buf).await {
                Ok(_) if buf[0] == 0 => {
                    let raw = i32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    RemoteWait::Done(std::process::ExitStatus::from_raw(raw))
                }
                Ok(_) if buf[0] == 1 => {
                    let code = i32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    RemoteWait::Error(format!("root daemon 等待子进程失败 (errno {code})"))
                }
                _ => RemoteWait::Error("root daemon 退出事件流提前关闭".to_string()),
            };
            let _ = tx.send(state);
        });
        Ok(Self {
            pid: Some(raw.pid),
            stdout,
            stderr,
            kind: ChildKind::Remote(RemoteChild {
                control: Some(raw.control),
                rx,
                event_task: Some(event_task),
                exited: false,
            }),
        })
    }

    pub(crate) fn id(&self) -> Option<u32> {
        self.pid
    }

    pub(crate) fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match &mut self.kind {
            ChildKind::Local(c) => c.try_wait(),
            ChildKind::Remote(r) => r.try_wait(),
        }
    }

    pub(crate) async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        match &mut self.kind {
            ChildKind::Local(c) => c.wait().await,
            ChildKind::Remote(r) => r.wait().await,
        }
    }

    pub(crate) fn start_kill(&mut self) -> std::io::Result<()> {
        match &mut self.kind {
            ChildKind::Local(c) => c.start_kill(),
            ChildKind::Remote(r) => r.signal(libc::SIGKILL, false),
        }
    }

    pub(crate) fn signal(&self, sig: i32, group: bool) -> std::io::Result<()> {
        match &self.kind {
            ChildKind::Local(_) => {
                let pid = self
                    .pid
                    .filter(|p| *p > 0 && *p <= i32::MAX as u32)
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no pid"))?;
                kernel_privs::signal_pid(pid, sig, group)
            }
            ChildKind::Remote(r) => r.signal(sig, group),
        }
    }
}

#[cfg(target_os = "linux")]
mod kernel_privs {
    use super::*;
    use std::collections::HashSet;
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};

    const PR_SET_KEEPCAPS: libc::c_int = 8;
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    const CAP_NET_BIND_SERVICE: u32 = 10;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

    /// Per-kernel numeric identity segment (M6). Each kernel type gets its
    /// own uid/gid so a compromised kernel cannot read another kernel's
    /// config (which contains subscription credentials / private keys).
    /// No passwd entry is required for setuid to a numeric id. If the
    /// deployment creates `flyx-kernel-<type>` system users (M7), those
    /// are used instead. The segment sits above the usual system-user
    /// range and below nobody/overflow ids; a collision with an existing
    /// passwd/group entry fails closed rather than silently sharing.
    const KERNEL_ID_BASE: u32 = 61_100;

    pub fn kernel_id_offset(ktype: &str) -> Option<u32> {
        match ktype {
            "xray" => Some(0),
            "singbox" => Some(1),
            "snell" => Some(2),
            "mieru" => Some(3),
            _ => None,
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IdentityDecision {
        /// Drop to this per-kernel uid/gid before exec.
        Drop(u32, u32),
        /// Run as the agent's own identity. Only reachable from unit tests
        /// (FLYX_ALLOW_KERNEL_AS_AGENT is ignored in production builds):
        /// the shared uid loses per-kernel isolation and egress guards.
        AsAgent,
        /// Root agent that cannot drop: refuse to start the kernel.
        Refuse,
    }

    /// Pure decision matrix (M6 fail-closed). A root agent must never run
    /// a third-party kernel as root just because the drop is unavailable.
    pub fn decide_identity(
        euid: u32,
        caps_ok: bool,
        ids: Option<(u32, u32)>,
        allow_as_agent: bool,
    ) -> IdentityDecision {
        // M7 deployment: the root daemon can drop each kernel to its
        // own uid. Without that mechanism this is fail-closed: only an
        // explicit operator opt-in may fall back to the shared agent
        // identity.
        if euid != 0 && !(caps_ok && ids.is_some()) {
            return if allow_as_agent {
                IdentityDecision::AsAgent
            } else {
                IdentityDecision::Refuse
            };
        }
        match (caps_ok, ids) {
            (true, Some((uid, gid))) => IdentityDecision::Drop(uid, gid),
            _ if allow_as_agent => IdentityDecision::AsAgent,
            _ => IdentityDecision::Refuse,
        }
    }

    fn env_allow_kernel_as_agent() -> bool {
        matches!(
            std::env::var("FLYX_ALLOW_KERNEL_AS_AGENT")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes"
        )
    }

    pub(crate) fn allow_as_agent_decision(requested: bool, is_test_build: bool) -> bool {
        requested && is_test_build
    }

    /// Whether the test-only AsAgent fallback is allowed. Production builds
    /// must always refuse when a per-kernel identity drop is unavailable:
    /// sharing the agent uid drops per-kernel isolation and egress guards.
    pub fn allow_kernel_as_agent() -> bool {
        let requested = env_allow_kernel_as_agent();
        let allowed = allow_as_agent_decision(requested, cfg!(test));
        if requested && !allowed {
            static WARNED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
            WARNED.get_or_init(|| {
                warn!(
                    "FLYX_ALLOW_KERNEL_AS_AGENT is ignored in production builds; \
                     per-kernel identity drop via flyx-agent-rootd is required"
                );
            });
        }
        allowed
    }

    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn effective_caps() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(value) = line.strip_prefix("CapEff:") {
                return u64::from_str_radix(value.trim(), 16).ok();
            }
        }
        None
    }

    fn lookup_passwd_user(name: &str) -> Option<(u32, u32)> {
        let content = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in content.lines() {
            let mut parts = line.split(':');
            let user = parts.next()?;
            if user != name {
                continue;
            }
            let _password = parts.next()?;
            let uid = parts.next()?.parse().ok()?;
            let gid = parts.next()?.parse().ok()?;
            return Some((uid, gid));
        }
        None
    }

    fn used_ids(path: &str) -> Option<HashSet<u32>> {
        let content = std::fs::read_to_string(path).ok()?;
        let mut ids = HashSet::new();
        for line in content.lines() {
            let mut parts = line.split(':');
            let _name = parts.next();
            let _password = parts.next();
            if let Some(id) = parts.next().and_then(|value| value.parse::<u32>().ok()) {
                ids.insert(id);
            }
        }
        Some(ids)
    }

    /// Resolve the dedicated identity for one kernel type. Returns None
    /// when the numeric id collides with an existing user/group (the
    /// caller then fails closed for a root agent).
    pub fn identity_for(ktype: &str) -> Option<(u32, u32)> {
        // mita (Mieru server) requires a system user literally named
        // "mita": it chowns its RPC socket to that user and refuses to
        // start without it. Run it as that identity when present.
        if ktype == "mieru" {
            if let Some(ids) = lookup_passwd_user("mita") {
                if ids.0 != 0 && ids.1 != 0 {
                    return Some(ids);
                }
            }
        }
        if let Some(ids) = lookup_passwd_user(&format!("flyx-kernel-{ktype}")) {
            if ids.0 != 0 && ids.1 != 0 {
                return Some(ids);
            }
            return None;
        }
        let candidate = KERNEL_ID_BASE + kernel_id_offset(ktype)?;
        let uids = used_ids("/etc/passwd")?;
        let gids = used_ids("/etc/group")?;
        if uids.contains(&candidate) || gids.contains(&candidate) {
            warn!(
                kernel = %ktype,
                id = candidate,
                "per-kernel numeric identity collides with an existing user/group"
            );
            return None;
        }
        Some((candidate, candidate))
    }

    /// Identity the kernel child must run as. Ok(Some) = drop to it,
    /// Ok(None) = run as the agent identity (unit tests only), Err =
    /// refuse to start when no dedicated per-kernel drop is available.
    /// This is the M6 fail-closed gate.
    pub fn process_ids(ktype: &str) -> Result<Option<(u32, u32)>> {
        let euid = unsafe { libc::geteuid() };
        let caps = effective_caps().unwrap_or(0);
        let needed = (1u64 << 6) | (1u64 << 7) | (1u64 << CAP_NET_BIND_SERVICE);
        let local_caps_ok = caps & needed == needed;
        // The root daemon carries CAP_SETUID/CAP_SETGID on the agent's
        // behalf. A root agent with a restricted bounding set still
        // needs its own local caps.
        let daemon_ok = euid != 0 && crate::root_daemon::socket_available();
        let caps_ok = local_caps_ok || daemon_ok;
        let ids = identity_for(ktype);
        match decide_identity(euid, caps_ok, ids, allow_kernel_as_agent()) {
            IdentityDecision::Drop(uid, gid) => Ok(Some((uid, gid))),
            IdentityDecision::AsAgent => {
                if euid == 0 {
                    warn!(
                        kernel = %ktype,
                        "FLYX_ALLOW_KERNEL_AS_AGENT is set: running third-party kernel as root (privilege drop unavailable)"
                    );
                }
                Ok(None)
            }
            IdentityDecision::Refuse => bail!(
                "内核 {ktype} 拒绝启动：无法降级到独立内核用户（需要 root daemon socket {} 与可用的每内核 uid/gid）。请检查 flyx-agent-rootd.service 或重新运行安装脚本；生产环境不会回退到与 Agent 共享 uid 运行",
                crate::root_daemon::ROOT_DAEMON_SOCKET
            ),
        }
    }

    /// Kernel dir owned by root with the kernel's dedicated gid,
    /// 0750/0640 (0750 for executables): the kernel can read/execute
    /// but cannot modify its config, binary, or meta.json (which holds
    /// the recorded hashes), and other kernels (different gid) cannot
    /// read it at all. Ancestors get 0711 (traverse-only) since they
    /// are shared between kernels. For an unprivileged agent modes are
    /// 0700/0600 without chown; kernels then share the agent uid and
    /// isolation rests on these modes vs. other local users only
    /// (documented residual until M7 dedicated users). Any failure is
    /// an error: starting with wrong ownership would either break the
    /// kernel or leak its config.
    /// Ownership state of one kernel-dir path. `Agent` is the desired
    /// state (agent-owned, kernel group read/execute). `Kernel` is a
    /// pre-existing state from an earlier deployment that handed the
    /// path to the kernel uid: an unprivileged agent without
    /// CAP_CHOWN can neither chown nor chmod it back, and the kernel
    /// can already read/execute it, so it is accepted as-is (same
    ///口径 as the ACME writable dir) instead of failing every start.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PathOwnership {
        Agent,
        Kernel,
        Foreign,
    }

    pub fn classify_ownership(
        uid: u32,
        gid: u32,
        euid: u32,
        ids: Option<(u32, u32)>,
    ) -> PathOwnership {
        match ids {
            Some((kernel_uid, kernel_gid)) => {
                if uid == euid && gid == kernel_gid {
                    PathOwnership::Agent
                } else if uid == kernel_uid && gid == kernel_gid {
                    PathOwnership::Kernel
                } else {
                    PathOwnership::Foreign
                }
            }
            None => {
                if uid == euid {
                    PathOwnership::Agent
                } else {
                    PathOwnership::Foreign
                }
            }
        }
    }

    /// A mode is acceptable without chmod when it grants nothing
    /// beyond `desired` (and no setuid/setgid/sticky bits). Used for
    /// kernel-owned paths the agent cannot chmod.
    pub fn mode_within(current: u32, desired: u32) -> bool {
        let current = current & 0o7777;
        current & 0o7000 == 0 && current & !desired == 0
    }

    pub fn prepare_permissions(dir: &Path, ids: Option<(u32, u32)>) -> Result<()> {
        for ancestor in dir.ancestors().skip(1).take(2) {
            if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    let mode = meta.permissions().mode() & 0o7777;
                    // Already traverse-only (or stricter but still
                    // traversable by others, no group/other write):
                    // skip chmod — a non-root agent may not own the
                    // ancestor and cannot chmod it at all.
                    if mode == 0o711 || (mode & 0o001 != 0 && mode & 0o022 == 0 && mode & 0o7000 == 0) {
                        continue;
                    }
                    std::fs::set_permissions(
                        ancestor,
                        std::fs::Permissions::from_mode(0o711),
                    )
                    .with_context(|| {
                        format!("设置内核父目录权限失败: {}", ancestor.display())
                    })?;
                }
            }
        }
        walk_permissions(dir, ids)
    }

    fn walk_permissions(path: &Path, ids: Option<(u32, u32)>) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            // Fail closed: a link inside the kernel dir could point
            // the kernel (or a later chown/chmod) outside it. Kernel
            // archives are extracted without links, so a symlink here
            // is tampering or a bad restore.
            bail!(
                "内核路径 {} 是符号链接，拒绝启动内核；请检查并移除后重试",
                path.display()
            );
        }
        // sing-box ACME data dir is owned/written by the kernel uid
        // (group = agent egid, 0750, set by ensure_kernel_writable_dir
        // so the agent can inspect cert presence); resetting
        // ownership/modes here would roll that back to the kernel
        // gid / break cert renewal, so the subtree is left alone.
        if path.file_name().is_some_and(|n| n == "acme") && meta.is_dir() {
            return Ok(());
        }
        let desired_mode = if meta.is_dir() {
            if ids.is_some() { 0o750 } else { 0o700 }
        } else if meta.is_file() {
            let executable = meta.permissions().mode() & 0o111 != 0;
            match (ids.is_some(), executable) {
                (true, true) => 0o750,
                (true, false) => 0o640,
                (false, true) => 0o700,
                (false, false) => 0o600,
            }
        } else {
            return Ok(());
        };
        let euid = unsafe { libc::geteuid() };
        match classify_ownership(meta.uid(), meta.gid(), euid, ids) {
            PathOwnership::Agent => {
                // Ownership already correct: do not chown again. A
                // non-root agent without CAP_CHOWN (older unit) gets
                // EPERM even for a no-op chown to the same owner/gid,
                // which used to fail every kernel start.
                if meta.permissions().mode() & 0o7777 != desired_mode {
                    std::fs::set_permissions(
                        path,
                        std::fs::Permissions::from_mode(desired_mode),
                    )
                    .with_context(|| {
                        format!("设置内核路径权限失败: {}", path.display())
                    })?;
                }
            }
            PathOwnership::Kernel => {
                if !mode_within(meta.permissions().mode(), desired_mode) {
                    bail!(
                        "内核路径 {} 已归内核用户所有但权限 {:o} 过宽，且 agent 无权修正；请以 root 执行 chown/chmod 后重试",
                        path.display(),
                        meta.permissions().mode() & 0o7777
                    );
                }
                // Accepted as-is; still walk children we can read so
                // agent-owned files inside get normalized. An
                // unreadable kernel-owned dir (750, kernel group) is
                // accepted whole — the kernel can read it, which is
                // what starting needs.
                if meta.is_dir() {
                    match std::fs::read_dir(path) {
                        Ok(entries) => {
                            for entry in entries {
                                walk_permissions(&entry?.path(), ids)?;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                            warn!(
                                path = %path.display(),
                                "kernel dir owned by kernel uid and not readable by agent; accepting as-is"
                            );
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                return Ok(());
            }
            PathOwnership::Foreign => {
                if let Some((_uid, gid)) = ids {
                    // Owner stays the agent (root or the M7 service
                    // user) so it can rewrite config on the next
                    // apply; the kernel only gets group read/execute
                    // via its dedicated gid.
                    chown(path, Some(euid), Some(gid)).with_context(|| {
                        format!("chown 内核路径失败: {}", path.display())
                    })?;
                }
                std::fs::set_permissions(
                    path,
                    std::fs::Permissions::from_mode(desired_mode),
                )
                .with_context(|| {
                    format!("设置内核路径权限失败: {}", path.display())
                })?;
            }
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(path)? {
                walk_permissions(&entry?.path(), ids)?;
            }
        }
        Ok(())
    }

    #[cfg(target_env = "musl")]
    type RlimitResource = libc::c_int;
    #[cfg(not(target_env = "musl"))]
    type RlimitResource = libc::__rlimit_resource_t;

    fn set_rlimit(resource: RlimitResource, wanted: libc::rlim_t) -> std::io::Result<()> {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Never raise the hard limit; clamp the soft limit to it.
        lim.rlim_cur = wanted.min(lim.rlim_max);
        if unsafe { libc::setrlimit(resource, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Spawn a kernel/check/probe child. Transport selection:
    ///  * root daemon (shipped unprivileged agent unit);
    ///  * local direct drop only when the whole agent runs as root.
    pub async fn spawn_child(
        ktype: &str,
        exe: &Path,
        cwd: &Path,
        args: &[String],
        env: &[(String, String)],
        ids: Option<(u32, u32)>,
        capture_stdout: bool,
        capture_stderr: bool,
    ) -> Result<KernelChild> {
        let euid = unsafe { libc::geteuid() };
        if ids.is_some() && euid != 0 {
            if !crate::root_daemon::socket_available() {
                bail!(
                    "无法降级到独立内核用户：root daemon socket 不可用（{}）；请检查 flyx-agent-rootd.service 或重新运行安装脚本",
                    crate::root_daemon::ROOT_DAEMON_SOCKET
                );
            }
            let req = crate::root_helper::KernelExecRequest {
                ktype: ktype.to_string(),
                cwd: cwd
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("内核工作目录不是 UTF-8: {}", cwd.display()))?
                    .to_string(),
                exe: exe
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("内核二进制路径不是 UTF-8: {}", exe.display()))?
                    .to_string(),
                args: args.to_vec(),
                env: env
                    .iter()
                    .map(|(k, v)| [k.clone(), v.clone()])
                    .collect(),
            };
            let raw = tokio::task::spawn_blocking(move || {
                crate::root_daemon::spawn_kernel_raw(req, capture_stdout, capture_stderr)
            })
            .await
            .context("root daemon 启动任务异常")??;
            return KernelChild::from_remote(raw);
        }
        let mut cmd = Command::new(exe);
        cmd.args(args).env_clear();
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(if capture_stdout { Stdio::piped() } else { Stdio::null() })
            .stderr(if capture_stderr { Stdio::piped() } else { Stdio::null() })
            .kill_on_drop(true);
        configure_child(&mut cmd, ids);
        let child = cmd.spawn().context("启动内核子进程失败")?;
        Ok(KernelChild::from_local(child))
    }

    /// Signal a locally spawned kernel process/process-group. Daemon-spawned
    /// children use the control socket (`RemoteChild::signal`), so this
    /// path only handles root-run local children or same-uid AsAgent ones.
    pub fn signal_pid(pid: u32, sig: i32, group: bool) -> std::io::Result<()> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let target = if group { -(pid as i32) } else { pid as i32 };
        if unsafe { libc::kill(target, sig) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    pub fn configure_child(cmd: &mut Command, ids: Option<(u32, u32)>) {
        // Decided in the parent: the child may keep at most
        // CAP_NET_BIND_SERVICE (low-port binds), and only when it is
        // already in the permitted set (or we are root). Every other
        // capability — in particular the unit's ambient
        // CAP_SETUID/SETGID/CHOWN/KILL/NET_ADMIN — is cleared in
        // pre_exec on BOTH paths: Drop (per-kernel uid) and AsAgent
        // (uid collision / caps incomplete / operator opt-in), so a
        // compromised kernel can never setuid(0) with inherited caps.
        let keep_bind = unsafe { libc::geteuid() } == 0
            || crate::privs::permitted_caps() & (1u64 << CAP_NET_BIND_SERVICE) != 0;
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGTERM as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                // Resource bounds for the third-party kernel (M6).
                set_rlimit(libc::RLIMIT_NOFILE, 65_536)?;
                set_rlimit(libc::RLIMIT_NPROC, 4_096)?;
                set_rlimit(libc::RLIMIT_FSIZE, 512 * 1024 * 1024)?;
                set_rlimit(libc::RLIMIT_CORE, 0)?;
                // Clear inherited ambient caps first; permitted is
                // untouched, so the identity drop below still works.
                if libc::prctl(
                    PR_CAP_AMBIENT,
                    PR_CAP_AMBIENT_CLEAR_ALL,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some((uid, gid)) = ids {
                    if libc::prctl(
                        PR_SET_KEEPCAPS,
                        1 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setgroups(0, std::ptr::null::<libc::gid_t>()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // Converge permitted/effective/inheritable to at most
                // CAP_NET_BIND_SERVICE, then re-raise it as ambient so
                // it (alone) survives execve.
                let mask: u32 = if keep_bind {
                    1u32 << CAP_NET_BIND_SERVICE
                } else {
                    0
                };
                let header = CapUserHeader {
                    version: LINUX_CAPABILITY_VERSION_3,
                    pid: 0,
                };
                let mut data = [
                    CapUserData {
                        effective: mask,
                        permitted: mask,
                        inheritable: mask,
                    },
                    CapUserData {
                        effective: 0,
                        permitted: 0,
                        inheritable: 0,
                    },
                ];
                if libc::syscall(libc::SYS_capset, &header, data.as_mut_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if keep_bind
                    && libc::prctl(
                        PR_CAP_AMBIENT,
                        PR_CAP_AMBIENT_RAISE,
                        CAP_NET_BIND_SERVICE as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                // No privilege gain across execve (setuid/file-cap files
                // in the kernel dir cannot escalate the child).
                if libc::prctl(
                    PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod kernel_privs_tests {
    use super::kernel_privs::*;
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    #[ignore = "requires root to verify setuid/ambient capability drop"]
    async fn drops_to_kernel_identity_and_keeps_bind_capability() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let Some((uid, gid)) = process_ids("xray").unwrap() else {
            panic!("root test requires CAP_SETUID/CAP_SETGID/CAP_NET_BIND_SERVICE");
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "flyx-kernel-priv-test-{}-{nanos}",
            std::process::id()
        ));
        let kdir = root.join("kernels").join("xray");
        std::fs::create_dir_all(&kdir).unwrap();
        let config = kdir.join("config.json");
        std::fs::write(&config, b"{\"ok\":true}").unwrap();
        prepare_permissions(&kdir, Some((uid, gid))).unwrap();

        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!(
                "id -u; grep '^CapAmb:' /proc/self/status; cat '{}'",
                config.display()
            ),
        ]);
        configure_child(&mut cmd, Some((uid, gid)));
        let out = cmd.output().await.unwrap();
        assert!(
            out.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.lines().any(|line| line == uid.to_string()),
            "unexpected uid output: {stdout}"
        );
        let cap_line = stdout
            .lines()
            .find(|line| line.starts_with("CapAmb:"))
            .unwrap_or("");
        let hex = cap_line.trim().strip_prefix("CapAmb:").unwrap_or("").trim();
        let caps = u64::from_str_radix(hex, 16).unwrap_or(0);
        assert_ne!(caps & (1u64 << 10), 0, "ambient CAP_NET_BIND_SERVICE missing: {stdout}");
        assert!(
            stdout.contains("{\"ok\":true}"),
            "kernel config was not readable by the kernel user: {stdout}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn as_agent_child_caps_converged_to_bind_only() {
        // AsAgent path (ids=None): ambient/permitted must converge to
        // at most CAP_NET_BIND_SERVICE, never inherit SETUID etc.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "grep -E '^Cap(Amb|Prm|Eff):' /proc/self/status"]);
        configure_child(&mut cmd, None);
        let out = cmd.output().await.unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let hex = line.split(':').nth(1).unwrap_or("").trim();
            let caps = u64::from_str_radix(hex, 16).unwrap_or(u64::MAX);
            assert_eq!(caps & !(1u64 << 10), 0, "dangerous caps retained: {text}");
        }
    }

    #[test]
    fn identity_decision_matrix_fail_closed() {
        // Fail closed: an unprivileged agent with no drop mechanism
        // (no root daemon socket) refuses by default; only the explicit
        // operator opt-in runs as the agent uid.
        assert_eq!(
            decide_identity(1000, false, None, false),
            IdentityDecision::Refuse
        );
        assert_eq!(
            decide_identity(1000, false, None, true),
            IdentityDecision::AsAgent
        );
        assert_eq!(
            decide_identity(1000, false, Some((61100, 61100)), false),
            IdentityDecision::Refuse
        );
        // Root with caps + identity: drop.
        assert_eq!(
            decide_identity(0, true, Some((61100, 61100)), false),
            IdentityDecision::Drop(61100, 61100)
        );
        // Root without caps or without identity: refuse (never run as root).
        assert_eq!(decide_identity(0, false, Some((61100, 61100)), false), IdentityDecision::Refuse);
        assert_eq!(decide_identity(0, true, None, false), IdentityDecision::Refuse);
        // M7: unprivileged agent with ambient caps still drops.
        assert_eq!(
            decide_identity(1000, true, Some((61100, 61100)), false),
            IdentityDecision::Drop(61100, 61100)
        );
        // Explicit test-only opt-in path (production ignores the env var).
        assert_eq!(decide_identity(0, false, None, true), IdentityDecision::AsAgent);
    }

    #[test]
    fn as_agent_override_is_disabled_in_production_builds() {
        assert!(allow_as_agent_decision(true, true));
        assert!(!allow_as_agent_decision(true, false));
        assert!(!allow_as_agent_decision(false, true));
        assert!(!allow_as_agent_decision(false, false));
    }

    #[test]
    fn per_kernel_identities_are_distinct() {
        let offsets: Vec<u32> = ["xray", "singbox", "snell", "mieru"]
            .iter()
            .map(|t| kernel_id_offset(t).unwrap())
            .collect();
        let mut dedup = offsets.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(offsets.len(), dedup.len());
        assert!(kernel_id_offset("unknown").is_none());
        // When resolvable on this host, identities differ per kernel.
        let ids: Vec<(u32, u32)> = ["xray", "singbox", "snell", "mieru"]
            .iter()
            .filter_map(|t| identity_for(t))
            .collect();
        let mut uniq = ids.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(ids.len(), uniq.len());
    }

    #[test]
    fn ownership_classification_accepts_agent_and_kernel_owned() {
        let ids = Some((61101, 61101));
        // Desired: agent-owned, kernel group.
        assert_eq!(classify_ownership(1000, 61101, 1000, ids), PathOwnership::Agent);
        // Pre-existing kernel-owned path: accepted, no re-chown.
        assert_eq!(classify_ownership(61101, 61101, 1000, ids), PathOwnership::Kernel);
        // Root-owned legacy or wrong group: must be fixed by chown.
        assert_eq!(classify_ownership(0, 0, 1000, ids), PathOwnership::Foreign);
        assert_eq!(classify_ownership(1000, 1000, 1000, ids), PathOwnership::Foreign);
        // AsAgent: only own files are fine.
        assert_eq!(classify_ownership(1000, 1000, 1000, None), PathOwnership::Agent);
        assert_eq!(classify_ownership(61101, 61101, 1000, None), PathOwnership::Foreign);
    }

    #[test]
    fn mode_within_rejects_broader_and_special_bits() {
        assert!(mode_within(0o750, 0o750));
        assert!(mode_within(0o700, 0o750));
        assert!(mode_within(0o640, 0o640));
        assert!(!mode_within(0o755, 0o750));
        assert!(!mode_within(0o777, 0o750));
        assert!(!mode_within(0o4750, 0o750));
        assert!(!mode_within(0o2750, 0o750));
    }

    #[test]
    fn prepare_permissions_idempotent_and_symlink_fail_closed() {
        use std::os::unix::fs::MetadataExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "flyx-kernel-perm-test-{}-{nanos}",
            std::process::id()
        ));
        let kdir = root.join("kernels").join("singbox");
        std::fs::create_dir_all(&kdir).unwrap();
        std::fs::write(kdir.join("config.json"), b"{}").unwrap();
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        // ids with gid == own group: first run normalizes, second run
        // must succeed without any chown (already-correct ownership).
        prepare_permissions(&kdir, Some((euid, egid))).unwrap();
        prepare_permissions(&kdir, Some((euid, egid))).unwrap();
        let meta = std::fs::symlink_metadata(&kdir).unwrap();
        assert_eq!(meta.uid(), euid);
        assert_eq!(meta.permissions().mode() & 0o7777, 0o750);
        // Symlink inside the kernel dir fails closed.
        std::os::unix::fs::symlink("/etc/passwd", kdir.join("evil")).unwrap();
        assert!(prepare_permissions(&kdir, Some((euid, egid))).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(not(target_os = "linux"))]
mod kernel_privs {
    use super::*;

    pub fn process_ids(_ktype: &str) -> Result<Option<(u32, u32)>> {
        Ok(None)
    }

    pub fn prepare_permissions(_dir: &Path, _ids: Option<(u32, u32)>) -> Result<()> {
        Ok(())
    }

    pub fn mode_within(current: u32, desired: u32) -> bool {
        let current = current & 0o7777;
        current & 0o7000 == 0 && current & !desired == 0
    }

    pub fn configure_child(cmd: &mut Command, _ids: Option<(u32, u32)>) {
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
    }

    pub async fn spawn_child(
        _ktype: &str,
        exe: &Path,
        cwd: &Path,
        args: &[String],
        env: &[(String, String)],
        ids: Option<(u32, u32)>,
        capture_stdout: bool,
        capture_stderr: bool,
    ) -> Result<KernelChild> {
        let mut cmd = Command::new(exe);
        cmd.args(args).env_clear();
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(if capture_stdout { Stdio::piped() } else { Stdio::null() })
            .stderr(if capture_stderr { Stdio::piped() } else { Stdio::null() })
            .kill_on_drop(true);
        configure_child(&mut cmd, ids);
        let child = cmd.spawn().context("启动内核子进程失败")?;
        Ok(KernelChild::from_local(child))
    }

    pub fn signal_pid(pid: u32, sig: i32, group: bool) -> std::io::Result<()> {
        let target = if group { -(pid as i32) } else { pid as i32 };
        if unsafe { libc::kill(target, sig) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedKernelMeta {
    version: String,
    installed_version: String,
    config_hash: String,
    enabled: bool,
    args: Vec<String>,
    processes: Vec<ProcessSpec>,
    #[serde(default)]
    bin_name: String,
    #[serde(default)]
    ports: Vec<KernelPort>,
    /// Loopback stats API port + metered subscription ids from the
    /// last apply (per-user traffic metering). Legacy meta with
    /// user_marks simply deserializes with these empty.
    #[serde(default)]
    stats_port: u16,
    #[serde(default)]
    stats_users: Vec<i64>,
    /// SHA-256 of the installed main binary file, recorded at install
    /// time and re-verified on every apply/start (M20). Empty in legacy
    /// meta written before this field existed.
    #[serde(default)]
    installed_sha256: String,
    /// Panel-pinned SHA-256 of the archive the installed binary came
    /// from. Compared against the panel spec on every apply: a pin
    /// change for the same version forces reinstall, so the meta
    /// self-record alone never authorizes the installed file.
    #[serde(default)]
    archive_sha256: String,
    #[serde(default)]
    extra_archive_sha256: HashMap<String, String>,
    #[serde(default)]
    extra_sha256: HashMap<String, String>,
    #[serde(default)]
    extra_versions: HashMap<String, String>,
    #[serde(default)]
    geo_sha256: HashMap<String, String>,
    /// Staged-apply commit marker: true while the swapped-in
    /// binary/config has not yet survived a start (apply settle
    /// window). Written with the new meta at swap time, cleared
    /// after a successful start. A restore that finds it set and
    /// cannot start rolls back once to the `.flyx-prev` trio —
    /// that is the crash-between-swap-and-start signature.
    /// Absent (false) in legacy meta.
    #[serde(default)]
    pending_start: bool,
    /// Measured binary version (the binary's own version command)
    /// and the installed-binary SHA-256 it was measured from, so an
    /// agent restart reports it without re-probing and a binary swap
    /// invalidates it. "unknown" = probe timed out / unparsable.
    #[serde(default)]
    measured_version: String,
    #[serde(default)]
    measured_for_sha256: String,
}

/// Bounded kernel log buffer with a monotonic sequence per line, so
/// an apply/start can name exactly the lines it produced ("本次
/// apply 新增日志") even after older lines were evicted.
#[derive(Default)]
struct KernelLog {
    next_seq: u64,
    lines: VecDeque<(u64, String)>,
}

type LogBuf = Arc<Mutex<KernelLog>>;
/// Agent-side deduplicated deprecation warnings for one kernel.
type DeprecationBuf = Arc<Mutex<Vec<DeprecationWarning>>>;

fn new_log_buf() -> LogBuf {
    Arc::new(Mutex::new(KernelLog {
        next_seq: 0,
        lines: VecDeque::with_capacity(MAX_LOGS),
    }))
}

async fn log_snapshot(logs: &LogBuf) -> Vec<String> {
    logs.lock()
        .await
        .lines
        .iter()
        .map(|(_, line)| line.clone())
        .collect()
}

async fn log_current_seq(logs: &LogBuf) -> u64 {
    logs.lock().await.next_seq
}

/// Last `max_lines` non-empty lines produced after `since_seq`,
/// each truncated, joined for a one-line last_error. This is what
/// keeps an `unknown field "x"` line (rarely the very last line)
/// from being lost behind a generic process-exit message.
async fn new_log_tail(logs: &LogBuf, since_seq: u64, max_lines: usize) -> String {
    let guard = logs.lock().await;
    let mut tail: Vec<String> = guard
        .lines
        .iter()
        .filter(|(seq, line)| *seq > since_seq && !line.trim().is_empty())
        .map(|(_, line)| line.trim().chars().take(300).collect::<String>())
        .collect();
    if tail.len() > max_lines {
        tail.drain(..tail.len() - max_lines);
    }
    tail.join(" | ")
}

struct SupervisedKernel {
    kernel_type: String,
    version: String,
    config_hash: String,
    /// Last version/config-hash that actually started (or was
    /// restored as the running state). Telemetry reports these,
    /// never the in-flight apply target: the panel advances
    /// `applied_hash`/`installed_version` from telemetry, so an
    /// apply that later fails check/start/rollback must not have
    /// already advanced them during the settle window.
    reported_version: String,
    reported_config_hash: String,
    enabled: bool,
    running: bool,
    pid: u32,
    error: String,
    restarts: i32,
    started_at: i64,
    consecutive_failures: u32,
    next_restart_at: Option<Instant>,
    logs: LogBuf,
    deprecations: DeprecationBuf,
    /// Measured binary version for `binary_version_for_sha`
    /// ("unknown" when the probe failed, "" before any probe).
    binary_version: String,
    binary_version_for_sha: String,
    /// Log sequence at the most recent spawn, so a later exit can
    /// quote the lines this start produced.
    last_start_log_seq: u64,
    children: Vec<KernelChild>,
    args: Vec<String>,
    processes: Vec<ProcessSpec>,
    bin_path: PathBuf,
    dir: PathBuf,
    stats_port: u16,
    stats_users: Vec<i64>,
    /// Metering degradation note (e.g. sing-box binary without
    /// with_v2ray_api), surfaced in KernelStatus.stats_error.
    stats_error: String,
    /// ACME domain -> first time (ms) this agent saw it configured
    /// without a cert. The issuance grace period runs from here,
    /// not from kernel start, so adding an ACME inbound to a
    /// long-running kernel does not false-alarm immediately.
    acme_first_seen: HashMap<String, i64>,
    /// ACME domain -> last "cert state unknown" warn (ms), throttled.
    acme_unknown_warned: HashMap<String, i64>,
}

impl SupervisedKernel {
    fn to_state(
        &self,
        include_logs: bool,
        logs_snapshot: Vec<String>,
        deprecation_warnings: Vec<DeprecationWarning>,
    ) -> KernelState {
        KernelState {
            r#type: self.kernel_type.clone(),
            running: self.running,
            enabled: self.enabled,
            pid: self.pid,
            version: self.reported_version.clone(),
            config_hash: self.reported_config_hash.clone(),
            error: self.error.clone(),
            restarts: self.restarts,
            started_at: self.started_at,
            logs: if include_logs {
                logs_snapshot
            } else {
                Vec::new()
            },
            binary_version: self.binary_version.clone(),
            deprecation_warnings,
        }
    }

    async fn deprecation_snapshot(&self) -> Vec<DeprecationWarning> {
        self.deprecations.lock().await.clone()
    }
}

#[derive(Debug, Clone)]
pub struct SsrfSafeDnsResolver;

impl reqwest::dns::Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), 0)),
            )
            .await
            .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "DNS 解析超时",
                ))
            })??
            .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS 未返回可用地址",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            if addrs.iter().any(|a| is_forbidden_ssrf_ip(a.ip())) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "禁止解析到内网或保留地址",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}


/// Monotonic settlement for kernel stats counters. Raw counters
/// reset on every kernel restart; the panel bills cumulative totals
/// per (node, subscription, direction), so the agent folds each
/// kernel's raw counter into a persisted offset: when raw drops
/// below the last seen value, the last value is added to the offset
/// (traffic between the final collect and the restart is lost,
/// bounded by the telemetry interval — same口径 as the panel's
/// rollback handling). Totals reported to the panel are the sum
/// over kernels and never decrease while this state file survives;
/// losing it degrades to the panel's bounded rollback path.
const STATS_PERSIST_INTERVAL: Duration = Duration::from_secs(60);
const STATS_ABSENT_GRACE_POLLS: u32 = 18;

#[derive(Debug, Default, Serialize, Deserialize)]
struct StatsSettlement {
    /// key: "{kernel}:{subscription_id}:{up|down}"
    entries: HashMap<String, SettledCounter>,
    #[serde(skip)]
    path: PathBuf,
    #[serde(skip)]
    dirty: bool,
    #[serde(skip)]
    must_persist: bool,
    #[serde(skip)]
    last_persisted: Option<std::time::Instant>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct SettledCounter {
    offset: i64,
    last_raw: i64,
    #[serde(default)]
    absent_polls: u32,
}

impl StatsSettlement {
    fn load(base_dir: &Path) -> Self {
        let path = base_dir.join("stats-state.json");
        let mut state: StatsSettlement = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        state.path = path;
        state
    }

    fn settle(&mut self, kernel: &str, sub_id: i64, dir: &str, raw: i64) -> i64 {
        let raw = raw.max(0);
        let entry = self
            .entries
            .entry(format!("{kernel}:{sub_id}:{dir}"))
            .or_default();
        if raw < entry.last_raw {
            entry.offset = entry.offset.saturating_add(entry.last_raw);
            self.must_persist = true;
        }
        if entry.last_raw != raw || entry.absent_polls != 0 {
            entry.last_raw = raw;
            entry.absent_polls = 0;
            self.dirty = true;
        }
        entry.offset.saturating_add(raw)
    }

    /// Prune deleted/unmetered subscriptions for `kernel` after a grace
    /// window so `stats-state.json` cannot grow unboundedly over months.
    fn prune_inactive(&mut self, kernel: &str, active_users: &[i64]) {
        let prefix = format!("{kernel}:");
        let active: std::collections::HashSet<i64> = active_users.iter().copied().collect();
        let mut to_remove: Vec<String> = Vec::new();
        for (key, entry) in self.entries.iter_mut() {
            let Some(rest) = key.strip_prefix(&prefix) else {
                continue;
            };
            let Some((sub_str, _)) = rest.split_once(':') else {
                continue;
            };
            let Ok(sub_id) = sub_str.parse::<i64>() else {
                continue;
            };
            if active.contains(&sub_id) {
                continue;
            }
            entry.absent_polls = entry.absent_polls.saturating_add(1);
            if entry.absent_polls > STATS_ABSENT_GRACE_POLLS {
                to_remove.push(key.clone());
            }
        }
        if !to_remove.is_empty() {
            for k in to_remove {
                self.entries.remove(&k);
            }
            self.dirty = true;
            self.must_persist = true;
        }
    }

    fn persist(&mut self, force: bool) {
        if !self.dirty || self.path.as_os_str().is_empty() {
            return;
        }
        let due = force
            || self.must_persist
            || self
                .last_persisted
                .is_none_or(|t| t.elapsed() >= STATS_PERSIST_INTERVAL);
        if !due {
            return;
        }
        if let Ok(json) = serde_json::to_vec(&*self) {
            if crate::config::write_file_atomic(&self.path, &json).is_ok() {
                self.dirty = false;
                self.must_persist = false;
                self.last_persisted = Some(std::time::Instant::now());
            }
        }
    }
}

pub struct KernelManager {
    base_dir: PathBuf,
    http: reqwest::Client,
    /// Agent's own configured panel HTTP origin
    /// (`AgentConfig::http_base_url`), the only base the panel
    /// file-cache channel is ever built from — never a
    /// panel-supplied URL. `None` when the scheme config is
    /// invalid; a panel-token download then fails explicitly
    /// instead of falling back to GitHub.
    panel_http_base: Option<String>,
    /// Dedicated panel-cache client: no proxy, no redirects (the
    /// panel must serve the file itself, never bounce the agent
    /// to an external host), and no SSRF DNS guard — the panel is
    /// the origin the agent already trusts for commands and may
    /// legitimately be loopback/private.
    panel_http: reqwest::Client,
    nft: Arc<KernelNftManager>,
    mux: Arc<SniMuxManager>,
    kernels: Arc<RwLock<HashMap<String, Arc<Mutex<SupervisedKernel>>>>>,
    ports_by_kernel: Arc<Mutex<HashMap<String, Vec<KernelPort>>>>,
    stats_ports_by_kernel: Arc<Mutex<HashMap<String, u16>>>,
    stats_settlement: Arc<Mutex<StatsSettlement>>,
    nft_sync_mu: Arc<Mutex<()>>,
    apply_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

/// Parse `xray vlessenc` output: take the ML-KEM-768 section's
/// decryption/encryption pair and switch appearance native -> random.
fn parse_vlessenc_output(output: &str) -> anyhow::Result<(String, String)> {
    let mut in_mlkem = false;
    let (mut decryption, mut encryption) = (String::new(), String::new());
    for line in output.lines() {
        if line.contains("ML-KEM-768") {
            in_mlkem = true;
            continue;
        }
        if !in_mlkem {
            continue;
        }
        for (key, slot) in [("decryption", &mut decryption), ("encryption", &mut encryption)] {
            if let Some(rest) = line.split(&format!("\"{key}\":")).nth(1) {
                if let Some(v) = rest.trim().trim_start_matches('"').split('"').next() {
                    if v.starts_with("mlkem768x25519plus.") {
                        *slot = v.replace(".native.", ".random.");
                    }
                }
            }
        }
    }
    if decryption.is_empty() || encryption.is_empty() {
        anyhow::bail!("无法解析 xray vlessenc 输出（Xray 版本可能不支持 VLESS Encryption）");
    }
    Ok((decryption, encryption))
}

/// Local listening/bound TCP+UDP ports from /proc/net (capped and
/// deduplicated), reported to the panel so non-admin forward entry
/// ports and auto-allocation can avoid services outside the static
/// reserved-port list.
fn parse_proc_net_listening_port(line: &str, want_state: &str) -> Option<u16> {
    let mut cols = line.split_whitespace();
    let _sl = cols.next()?;
    let local = cols.next()?;
    let _rem = cols.next()?;
    let state = cols.next()?;
    if state != want_state {
        return None;
    }
    let (_, port_hex) = local.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    (port > 0).then_some(port)
}

fn collect_listening_ports() -> Vec<u16> {
    let mut ports = std::collections::BTreeSet::new();
    for (path, want_state) in [
        ("/proc/net/tcp", "0A"),
        ("/proc/net/tcp6", "0A"),
        ("/proc/net/udp", "07"),
        ("/proc/net/udp6", "07"),
    ] {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            if let Some(port) = parse_proc_net_listening_port(line, want_state) {
                ports.insert(port);
                if ports.len() >= 1024 {
                    return ports.into_iter().collect();
                }
            }
        }
    }
    ports.into_iter().collect()
}

impl KernelManager {
    pub fn new(data_dir: &Path, panel_http_base: Option<String>) -> Self {
        let base_dir = data_dir.join("kernels");
        let _ = std::fs::create_dir_all(&base_dir);
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("flyx-agent/", env!("CARGO_PKG_VERSION")))
            .dns_resolver(Arc::new(SsrfSafeDnsResolver))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 10 {
                    return attempt.error(anyhow::anyhow!("下载重定向次数过多"));
                }
                // An https download must never be redirected down
                // to http; every hop is re-validated against the
                // download allowlist below.
                if redirect_is_downgrade(attempt.previous(), attempt.url()) {
                    return attempt.error(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "下载重定向从 https 降级到 http，拒绝跟随",
                    ));
                }
                if let Err(e) = validate_http_url(attempt.url().as_str()) {
                    return attempt.error(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        e.to_string(),
                    ));
                }
                attempt.follow()
            }))
            .build()
            .expect("failed to build kernel download HTTP client");
        let panel_http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("flyx-agent/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build panel file-cache HTTP client");
        let stats_settlement = StatsSettlement::load(&base_dir);

        Self {
            nft: Arc::new(KernelNftManager::new(&base_dir)),
            mux: Arc::new(SniMuxManager::with_state_path(base_dir.join("mux.json"))),
            base_dir,
            http,
            panel_http_base,
            panel_http,
            kernels: Arc::new(RwLock::new(HashMap::new())),
            ports_by_kernel: Arc::new(Mutex::new(HashMap::new())),
            stats_ports_by_kernel: Arc::new(Mutex::new(HashMap::new())),
            stats_settlement: Arc::new(Mutex::new(stats_settlement)),
            nft_sync_mu: Arc::new(Mutex::new(())),
            apply_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Generate a VLESS Encryption key pair with the installed Xray
    /// binary (`xray vlessenc`), ML-KEM-768 section, `random` appearance
    /// + 0-RTT (same fixed profile as common one-click scripts).
    /// Returns (decryption, encryption).
    pub async fn generate_vless_encryption(&self) -> anyhow::Result<(String, String)> {
        let kdir = self.base_dir.join("xray");
        let bin = kdir.join("xray");
        if !bin.exists() {
            anyhow::bail!("该节点尚未安装 Xray 内核，请先安装 Xray 再启用 VLESS Encryption");
        }
        // Re-verify the installed binary against the recorded hash
        // before executing it, and run it with the same privilege
        // shaping as the kernel itself (per-kernel uid drop when
        // available, caps converged to bind-only otherwise,
        // NO_NEW_PRIVS, cleared environment): a swapped/poisoned
        // binary must not inherit the agent's ambient capabilities.
        let meta = read_meta(&kdir).unwrap_or_default();
        verify_recorded_hash(&bin, &meta.installed_sha256, "内核 xray")?;
        let kernel_ids = kernel_privs::process_ids("xray")?;
        let env = vec![("PATH".to_string(), "/usr/sbin:/usr/bin:/sbin:/bin".to_string())];
        let mut child = kernel_privs::spawn_child(
            "xray",
            &bin,
            &kdir,
            &["vlessenc".to_string()],
            &env,
            kernel_ids,
            true,
            true,
        )
        .await
        .context("启动 xray vlessenc 失败")?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let read_capped = |pipe: Option<ChildPipe>| async move {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let mut chunk = [0u8; 4096];
                loop {
                    match p.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() + n > 64 * 1024 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
            buf
        };
        let read_capped_err = |pipe: Option<ChildPipe>| async move {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let mut chunk = [0u8; 4096];
                loop {
                    match p.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() + n > 64 * 1024 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
            buf
        };
        let timed = tokio::time::timeout(Duration::from_secs(15), async {
            let (o, e) = tokio::join!(read_capped(stdout), read_capped_err(stderr));
            let st = child.wait().await;
            (st, o, e)
        })
        .await;
        let (status, out, err) = match timed {
            Ok(v) => v,
            Err(_) => {
                let _ = child.signal(libc::SIGKILL, true);
                let _ = child.signal(libc::SIGKILL, false);
                let _ = timeout(Duration::from_secs(2), child.wait()).await;
                anyhow::bail!("xray vlessenc 超时");
            }
        };
        let status = status.context("xray vlessenc 等待失败")?;
        if !status.success() {
            anyhow::bail!(
                "xray vlessenc 失败（Xray 版本可能不支持 VLESS Encryption）: {}",
                String::from_utf8_lossy(&err).trim()
            );
        }
        parse_vlessenc_output(&String::from_utf8_lossy(&out))
    }
    async fn kernel_apply_lock(&self, ktype: &str) -> Arc<Mutex<()>> {
        let mut map = self.apply_locks.lock().await;
        map.entry(ktype.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn restore_on_startup(&self) {
        let mut any_kernel_registered = false;
        let entries = std::fs::read_dir(&self.base_dir);
        if let Ok(entries) = entries {
            for ent in entries.flatten() {
                let kdir = ent.path();
                if !kdir.is_dir() {
                    continue;
                }
                let Some(ktype) = kdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                else {
                    continue;
                };
                if !SUPPORTED_KERNELS.contains(&ktype.as_str()) {
                    continue;
                }
                // Crash residue from an interrupted staged apply:
                // drop staging copies, recover prev rotation.
                sweep_staged_scratch(&kdir);
                let Some(meta) = read_meta(&kdir) else {
                    continue;
                };
                if !meta.enabled {
                    continue;
                }
                if !kernel_has_work(&ktype, meta.processes.is_empty(), meta.args.is_empty()) {
                    warn!(kernel = %ktype, "persisted kernel has no inbounds/processes, leaving stopped");
                    continue;
                }
                let bin_name = if meta.bin_name.is_empty() {
                    default_bin_name(&ktype).to_string()
                } else {
                    if !is_safe_rel_path(&meta.bin_name) {
                        warn!(kernel = %ktype, bin = %meta.bin_name, "skipping persisted kernel with unsafe bin_name");
                        continue;
                    }
                    meta.bin_name.clone()
                };
                let mut persisted_extras: Vec<String> = meta
                    .extra_versions
                    .keys()
                    .chain(meta.extra_sha256.keys())
                    .chain(meta.extra_archive_sha256.keys())
                    .cloned()
                    .collect();
                persisted_extras.sort();
                persisted_extras.dedup();
                if validate_kernel_args(&ktype, &meta.args).is_err()
                    || validate_process_specs(&ktype, &meta.processes, &persisted_extras).is_err()
                {
                    warn!(kernel = %ktype, "skipping persisted kernel with invalid args/processes");
                    continue;
                }
                let bin_path = kdir.join(&bin_name);
                if !bin_path.exists()
                    && !(meta.pending_start && read_prev_manifest(&kdir).is_some())
                {
                    continue;
                }
                // Fail-closed: sync nft protection before starting; on failure
                // register the kernel in an error state but do not start it.
                // supervise_tick retries the sync before any restart attempt.
                let nft_result = self
                    .update_kernel_nft(&ktype, true, meta.ports.clone(), meta.stats_port)
                    .await;
                let entry = {
                    let mut map = self.kernels.write().await;
                    map.entry(ktype.clone())
                        .or_insert_with(|| {
                            Arc::new(Mutex::new(SupervisedKernel {
                                kernel_type: ktype.clone(),
                                version: meta.installed_version.clone(),
                                config_hash: meta.config_hash.clone(),
                                // A pending (never-started) swap must
                                // not advance panel installed/applied
                                // state via telemetry: report the
                                // previous trio until the new version
                                // survives a start+settle.
                                reported_version: if meta.pending_start {
                                    read_prev_manifest(&kdir)
                                        .map(|m| m.version)
                                        .unwrap_or_default()
                                } else {
                                    meta.installed_version.clone()
                                },
                                reported_config_hash: if meta.pending_start {
                                    read_prev_manifest(&kdir)
                                        .map(|m| m.config_hash)
                                        .unwrap_or_default()
                                } else {
                                    meta.config_hash.clone()
                                },
                                enabled: true,
                                running: false,
                                pid: 0,
                                error: String::new(),
                                restarts: 0,
                                started_at: 0,
                                consecutive_failures: 0,
                                next_restart_at: None,
                                logs: new_log_buf(),
                                deprecations: Arc::new(Mutex::new(Vec::new())),
                                binary_version: if !meta.measured_for_sha256.is_empty()
                                    && meta.measured_for_sha256 == meta.installed_sha256
                                {
                                    meta.measured_version.clone()
                                } else {
                                    String::new()
                                },
                                binary_version_for_sha: meta.measured_for_sha256.clone(),
                                last_start_log_seq: 0,
                                children: Vec::new(),
                                args: meta.args.clone(),
                                processes: meta.processes.clone(),
                                bin_path: bin_path.clone(),
                                dir: kdir.clone(),
                                stats_port: meta.stats_port,
                                stats_users: meta.stats_users.clone(),
                                stats_error: String::new(),
                                acme_first_seen: HashMap::new(),
                                acme_unknown_warned: HashMap::new(),
                            }))
                        })
                        .clone()
                };
                let mut guard = entry.lock().await;
                if let Err(err) = nft_result {
                    warn!(kernel = %ktype, %err, "nft protection sync failed, not restoring kernel (fail-closed)");
                    stop_children(&mut guard.children).await;
                    guard.running = false;
                    guard.pid = 0;
                    guard.error = err.to_string();
                } else if let Err(err) = async {
                    start_kernel_processes(&mut guard).await?;
                    if meta.pending_start {
                        settle_children(&mut guard, APPLY_SETTLE).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await
                {
                    warn!(kernel = %ktype, %err, "failed to restore persisted kernel");
                    guard.running = false;
                    guard.pid = 0;
                    guard.error = err.to_string();
                    // Crash-between-swap-and-start signature: the
                    // swapped-in version never survived a start.
                    // Roll back once to the previous trio instead
                    // of crash-looping the unproven version.
                    if let Some(msg) =
                        self.rollback_pending_start(&mut guard, &ktype, &err).await
                    {
                        guard.error = msg;
                    }
                } else {
                    let _ = commit_started(&mut guard);
                    info!(kernel = %ktype, pid = guard.pid, "restored persisted kernel");
                }
                any_kernel_registered = true;
            }
        }
        if !any_kernel_registered {
            // No enabled kernel will run: aggregate-reconcile the
            // kernel nft table so residual guard/hop rules from a
            // previous life do not keep enforcing (and cannot be
            // resurrected by read_counters self-heal — a successful
            // clear empties the applied script; a failed clear
            // keeps it with last_error set, protection retained).
            if let Err(err) = self.clear_nft().await {
                warn!(%err, "failed to clear residual flyx_kernel table on startup");
            }
        }

        let mux_path = self.base_dir.join("mux.json");
        if let Ok(raw) = std::fs::read_to_string(&mux_path) {
            if let Ok(cfg) = serde_json::from_str::<MuxConfig>(&raw) {
                if cfg.enabled {
                    let st = self.mux.apply(cfg).await;
                    if !st.error.is_empty() {
                        warn!(error = %st.error, "failed to restore persisted sni mux");
                    } else {
                        info!(port = st.port, routes = st.route_count, "restored persisted sni mux");
                    }
                }
            }
        }
    }

    /// Sync the aggregate nftables table after recording this kernel's
    /// desired ports/stats port.
    ///
    /// Fail-closed: if this kernel is being enabled with ports that need
    /// protection (allow-list / rate limit / port hopping), a sync failure
    /// is returned as an error and the caller must not start the kernel.
    /// The same applies in the removing direction: when the previously
    /// applied table carries protection (this kernel stopping, an
    /// allow-list/limit/hop being removed, another kernel's protection
    /// in the aggregate table), a failed sync must be reported, never
    /// degraded to success while the old table may still be enforcing
    /// stale rules. Only a sync where neither the old nor the new table
    /// carries protection degrades to a warning (counters may be
    /// missing; `nft -f` is atomic so other rules stay as applied).
    async fn update_kernel_nft(
        &self,
        ktype: &str,
        enabled: bool,
        ports: Vec<KernelPort>,
        stats_port: u16,
    ) -> Result<()> {
        let this_requires_protection = enabled && ports_require_protection(&ports);
        let _sync_guard = self.nft_sync_mu.lock().await;
        // Protection present in the table before this sync (aggregate
        // desired state plus the manager's persisted applied flag, which
        // also covers a retry after a failed removal mutated the maps).
        let old_aggregate_protection = {
            let ports_map = self.ports_by_kernel.lock().await;
            let stats_map = self.stats_ports_by_kernel.lock().await;
            ports_map.values().any(|v| ports_require_protection(v))
                || !stats_map.is_empty()
        };
        let old_applied_protection = self.nft.applied_protection().await;
        let mut ports_map = self.ports_by_kernel.lock().await;
        if enabled {
            ports_map.insert(ktype.to_string(), ports);
        } else {
            ports_map.remove(ktype);
        }
        let mut stats_map = self.stats_ports_by_kernel.lock().await;
        if enabled && stats_port > 0 {
            stats_map.insert(ktype.to_string(), stats_port);
        } else {
            stats_map.remove(ktype);
        }
        let all_ports: Vec<KernelPort> = ports_map.values().flatten().cloned().collect();
        let all_stats_ports: Vec<u16> = stats_map.values().copied().collect();
        // Egress SSRF guard for every enabled kernel running under a
        // dedicated uid. AsAgent kernels share the agent uid, so an
        // skuid rule would also block the agent itself (panel ws may
        // be loopback/private); those rely on panel routing guards.
        let euid = unsafe { libc::geteuid() };
        let mut egress_uids: Vec<u32> = Vec::new();
        for enabled_type in ports_map.keys() {
            if let Ok(Some((uid, _))) = kernel_privs::process_ids(enabled_type) {
                if uid != euid && !egress_uids.contains(&uid) {
                    egress_uids.push(uid);
                }
            }
        }
        drop(ports_map);
        drop(stats_map);
        let this_egress_guarded = enabled
            && matches!(kernel_privs::process_ids(ktype), Ok(Some((uid, _))) if uid != euid);
        let egress = EgressGuard {
            uids: egress_uids,
            allow_private: crate::config::allow_kernel_private_egress(),
            stats_ports: all_stats_ports,
            dns_servers: nft_kernel::host_resolv_conf_nameservers(),
        };
        match self.nft.sync_with_egress(&all_ports, &egress).await {
            Ok(()) => Ok(()),
            Err(err)
                if this_requires_protection
                    || this_egress_guarded
                    || old_aggregate_protection
                    || old_applied_protection =>
            {
                Err(err).with_context(|| {
                    if this_requires_protection || this_egress_guarded {
                        format!("内核 {ktype} 需要 nftables 防护（白名单/限速/端口跳跃/出口 SSRF 守卫）但同步失败，拒绝无防护启动")
                    } else {
                        format!("内核 {ktype} 的 nftables 同步失败且旧表含防护规则（停内核/撤防护方向），旧规则可能仍在生效，拒绝报告成功")
                    }
                })
            }
            Err(err) => {
                warn!(
                    kernel = %ktype,
                    %err,
                    aggregate_protection = ports_require_protection(&all_ports),
                    "kernel nft sync failed; this kernel needs no protection, continuing degraded (counters may be missing)"
                );
                Ok(())
            }
        }
    }

    /// Mark a persisted kernel enabled and sync its nft protection before
    /// (re)starting it. Missing meta means the protection requirement is
    /// unknown, which is treated as an error rather than assumed safe.
    async fn prepare_kernel_start(&self, ktype: &str, dir: &Path) -> Result<()> {
        let Some(mut meta) = read_meta(dir) else {
            bail!("内核 {ktype} 的 meta.json 缺失或损坏，无法确认 nftables 防护需求，拒绝启动");
        };
        meta.enabled = true;
        let _ = crate::config::write_file_atomic(
            &dir.join("meta.json"),
            &serde_json::to_vec_pretty(&meta).unwrap_or_default(),
        );
        self.update_kernel_nft(ktype, true, meta.ports, meta.stats_port)
            .await
    }

    /// Delete the kernel nft table. Failure is reported (and desired
    /// state kept) so callers such as agent uninstall can abort instead
    /// of leaving guard/hop rules behind with no agent to remove them.
    pub async fn clear_nft(&self) -> Result<()> {
        let _sync_guard = self.nft_sync_mu.lock().await;
        self.nft.remove().await.with_context(|| {
            "删除内核 nftables 表失败，防护/跳跃规则可能仍在生效".to_string()
        })?;
        self.ports_by_kernel.lock().await.clear();
        self.stats_ports_by_kernel.lock().await.clear();
        Ok(())
    }

    /// Staged apply (see the staged-apply section below
    /// `start_kernel_processes`): download/stage, check the new
    /// config with the new binary, snapshot the previous trio,
    /// swap, start with a settle window, roll back once on
    /// failure. A failure before the swap never stops the old
    /// process; the error is noted on the supervised entry so
    /// telemetry keeps reporting it as last_error while the old
    /// version keeps serving.
    pub async fn apply(&self, req: KernelApplyRequest) -> Result<KernelState> {
        let ktype = req.r#type.trim().to_ascii_lowercase();
        match self.apply_inner(req).await {
            Ok(state) => Ok(state),
            Err(err) => {
                if SUPPORTED_KERNELS.contains(&ktype.as_str()) {
                    if let Some(entry) = {
                        let map = self.kernels.read().await;
                        map.get(&ktype).cloned()
                    } {
                        let mut guard = entry.lock().await;
                        guard.error = err.to_string();
                    }
                }
                Err(err)
            }
        }
    }

    async fn apply_inner(&self, mut req: KernelApplyRequest) -> Result<KernelState> {
        let ktype = req.r#type.trim().to_ascii_lowercase();
        if req.enabled && !kernel_has_work(&ktype, req.processes.is_empty(), req.args.is_empty()) {
            // No inbounds to serve: stopped, not a crash loop.
            req.enabled = false;
        }
        if !SUPPORTED_KERNELS.contains(&ktype.as_str()) {
            bail!("不支持的内核类型: {}", req.r#type);
        }
        validate_apply_request(&req)?;
        if req.enabled {
            // Reject unrenderable protection config before downloading or
            // writing anything, so a bad allow-list cannot take effect
            // partially.
            validate_kernel_ports(&req.ports)?;
        }
        // The check/probe runs the new binary under the kernel's
        // privilege shaping; a root agent that cannot drop refuses
        // here, before anything is downloaded or stopped (the same
        // fail-closed gate start would hit).
        let kernel_ids = if req.enabled {
            Some(kernel_privs::process_ids(&ktype)?)
        } else {
            None
        };

        let apply_lock = self.kernel_apply_lock(&ktype).await;
        let _apply_guard = apply_lock.lock().await;

        let kdir = self.base_dir.join(&ktype);
        tokio::fs::create_dir_all(&kdir).await?;
        // Under the per-kernel apply lock, any download tmp file
        // present is residue from a killed/crashed apply (the
        // TempFileGuard drop never ran); sweep it so repeated
        // crashes cannot accumulate up-to-cap-sized partials.
        sweep_stale_download_tmps(&kdir);
        sweep_staged_scratch(&kdir);
        let staging = staging_dir(&kdir);
        std::fs::create_dir_all(&staging)
            .with_context(|| format!("创建内核 staging 目录失败: {}", staging.display()))?;
        // Traversable by the kernel uid for the sing-box version
        // probe before prepare_permissions normalizes it to
        // 0750/kernel-gid (the kernel dir itself contains it).
        let _ = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755));
        // From here on, any early return must not leave the staged
        // config copies (credentials) behind.
        let result = self
            .apply_staged(&ktype, req, &kdir, &staging, kernel_ids)
            .await;
        remove_scratch_path(&staging);
        result
    }

    async fn apply_staged(
        &self,
        ktype: &str,
        req: KernelApplyRequest,
        kdir: &Path,
        staging: &Path,
        kernel_ids: Option<Option<(u32, u32)>>,
    ) -> Result<KernelState> {
        let bin_name = req
            .download
            .as_ref()
            .map(|d| d.bin_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_bin_name(ktype).to_string());
        let bin_path = kdir.join(&bin_name);

        let old_meta = read_meta(kdir).unwrap_or_default();
        let mut installed_version = old_meta.installed_version.clone();
        let mut installed_sha256 = old_meta.installed_sha256.clone();
        let mut archive_sha256 = old_meta.archive_sha256.clone();
        let mut extra_archive_sha256 = old_meta.extra_archive_sha256.clone();
        let mut extra_sha256 = old_meta.extra_sha256.clone();
        let mut extra_versions = old_meta.extra_versions.clone();
        let mut geo_sha256 = old_meta.geo_sha256.clone();

        let target_version = if req.version.trim().is_empty() {
            "latest".to_string()
        } else {
            req.version.trim().to_string()
        };
        // A disabled / no-work apply (kernel disabled, or
        // snell/mieru with no active inbounds — the panel strips
        // the download spec and sends enabled=false with the
        // desired version) must always land: stopping/revoking
        // cannot fail on a version mismatch, a missing spec, or
        // a tampered-binary hash. Nothing installs or swaps
        // through this path; meta.version records the desired
        // version while installed_version keeps the old value
        // (empty when never installed), and the first enabled
        // sync installs the desired version behind the check
        // gate. The hard failures below therefore only guard
        // applies that will actually run the binary.
        if req.enabled {
            check_version_change(
                ktype,
                &installed_version,
                &target_version,
                req.download.is_some(),
            )?;
        }

        // M11: one cumulative download budget for the whole apply, so many
        // extras/geodata cannot each spend the per-file cap and fill disk.
        let mut download_budget = MAX_APPLY_DOWNLOAD_BYTES;
        // Files staged for the swap: (relative name, staged path).
        let mut staged_files: Vec<(String, PathBuf)> = Vec::new();

        // Install when missing / version changed / installed file fails
        // re-verification against the recorded hash (M20). A tampered or
        // legacy-unrecorded binary is reinstalled from the pinned spec;
        // without a spec it is refused rather than trusted. The new
        // binary lands in staging (archive hash verified inside
        // install_binary) and only replaces the live one after the
        // config check passes.
        let mut needs_install = req.enabled
            && (!bin_path.exists()
                || (target_version != "latest" && installed_version != target_version));
        // Panel archive pin is authoritative on every apply: if the
        // spec's pinned archive hash differs from the one recorded at
        // install time (pin corrected / TOFU replaced / legacy meta
        // without a recorded pin), reinstall even at the same
        // version. The meta self-record alone never authorizes the
        // installed binary.
        if req.enabled && !needs_install {
            if let Some(dl) = &req.download {
                let expected_archive = expected_archive_sha(dl)?;
                if !archive_sha256.eq_ignore_ascii_case(&expected_archive) {
                    warn!(kernel = %ktype, "panel archive pin changed or unrecorded, reinstalling same version");
                    needs_install = true;
                }
            }
        }
        if req.enabled && !needs_install {
            match verify_recorded_hash(&bin_path, &installed_sha256, &format!("内核 {ktype}")) {
                Ok(actual) => installed_sha256 = actual,
                Err(err) => {
                    if req.download.is_some() {
                        warn!(kernel = %ktype, %err, "installed binary failed re-verification, reinstalling from pinned spec");
                        needs_install = true;
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        let check_bin = if needs_install {
            if let Some(dl) = &req.download {
                let staged_bin = staging.join(&bin_name);
                if let Some(parent) = staged_bin.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let cap = MAX_DOWNLOAD_BYTES.min(download_budget);
                let (resolved_ver, used, bin_sha, archive_sha) = self
                    .install_binary(dl, &target_version, &staged_bin, cap)
                    .await
                    .with_context(|| format!("安装内核 {ktype} 失败"))?;
                download_budget = download_budget.saturating_sub(used);
                installed_version = resolved_ver;
                installed_sha256 = bin_sha;
                archive_sha256 = archive_sha;
                staged_files.push((bin_name.clone(), staged_bin.clone()));
                staged_bin
            } else if !bin_path.exists() {
                bail!("内核 {ktype} 未安装且未提供下载地址");
            } else {
                bail!("内核 {ktype} 需要重装但未提供下载规格，拒绝沿用现有二进制");
            }
        } else {
            bin_path.clone()
        };

        // Extra binaries: same pinned-hash + re-verification rules,
        // staged like the main binary. Skipped entirely on a
        // disabled apply (recorded hashes/versions carry over).
        let mut staged_extras: HashMap<String, PathBuf> = HashMap::new();
        for extra in req.extras.iter().filter(|_| req.enabled) {
            let extra_bin = kdir.join(&extra.name);
            let recorded_ver = extra_versions.get(&extra.name).cloned().unwrap_or_default();
            if !extra.version.trim().is_empty()
                && !recorded_ver.is_empty()
                && recorded_ver != extra.version.trim()
                && extra.download.is_none()
            {
                bail!(
                    "附加程序 {} 版本变化 {recorded_ver} -> {} 但未提供下载规格，拒绝静默沿用旧版",
                    extra.name,
                    extra.version.trim()
                );
            }
            let mut extra_needs_install = !extra_bin.exists()
                || (!extra.version.trim().is_empty()
                    && !recorded_ver.is_empty()
                    && recorded_ver != extra.version.trim());
            if !extra_needs_install {
                if let Some(dl) = &extra.download {
                    let expected_archive = expected_archive_sha(dl)?;
                    let recorded_archive = extra_archive_sha256
                        .get(&extra.name)
                        .cloned()
                        .unwrap_or_default();
                    if !recorded_archive.eq_ignore_ascii_case(&expected_archive) {
                        warn!(extra = %extra.name, "panel archive pin changed or unrecorded, reinstalling extra");
                        extra_needs_install = true;
                    }
                }
            }
            if !extra_needs_install {
                let recorded = extra_sha256.get(&extra.name).cloned().unwrap_or_default();
                match verify_recorded_hash(
                    &extra_bin,
                    &recorded,
                    &format!("附加程序 {}", extra.name),
                ) {
                    Ok(actual) => {
                        extra_sha256.insert(extra.name.clone(), actual);
                    }
                    Err(err) => {
                        if extra.download.is_some() {
                            warn!(extra = %extra.name, %err, "extra binary failed re-verification, reinstalling");
                            extra_needs_install = true;
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            if extra_needs_install {
                if let Some(dl) = &extra.download {
                    if download_budget == 0 {
                        bail!("本次 apply 下载配额已耗尽，拒绝继续下载附加程序 {}", extra.name);
                    }
                    let staged_extra = staging.join(&extra.name);
                    if let Some(parent) = staged_extra.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let cap = MAX_EXTRA_DOWNLOAD_BYTES.min(download_budget);
                    let (resolved_ver, used, bin_sha, archive_sha) = self
                        .install_binary(dl, &extra.version, &staged_extra, cap)
                        .await
                        .with_context(|| format!("安装附加程序 {} 失败", extra.name))?;
                    download_budget = download_budget.saturating_sub(used);
                    extra_sha256.insert(extra.name.clone(), bin_sha);
                    extra_archive_sha256.insert(extra.name.clone(), archive_sha);
                    extra_versions.insert(extra.name.clone(), resolved_ver);
                    staged_files.push((extra.name.clone(), staged_extra.clone()));
                    staged_extras.insert(extra.name.clone(), staged_extra);
                } else if !extra_bin.exists() {
                    bail!("附加程序 {} 未安装且未提供下载规格", extra.name);
                } else {
                    bail!("附加程序 {} 需要重装但未提供下载规格，拒绝沿用现有二进制", extra.name);
                }
            } else if !extra.version.trim().is_empty() {
                extra_versions
                    .entry(extra.name.clone())
                    .or_insert_with(|| extra.version.trim().to_string());
            }
        }

        // Geodata: download only against the panel-pinned SHA-256;
        // an existing file matching the pin is kept, a mismatched or
        // unrecorded one is re-downloaded (or refused without URL).
        // Downloads land in staging so the config check sees the new
        // data (xray via XRAY_LOCATION_ASSET) before the swap.
        // Skipped on a disabled apply like the binary itself.
        for geo in req.geo_data.iter().filter(|_| req.enabled) {
            if !is_safe_name(&geo.name) {
                bail!("非法 geodata 文件名: {}", geo.name);
            }
            let dest = kdir.join(&geo.name);
            let pinned = geo.sha256.trim().to_ascii_lowercase();
            if dest.exists() && is_valid_sha256_hex(&pinned) {
                if let Ok(actual) = hash_file_sha256(&dest) {
                    if actual == pinned {
                        geo_sha256.insert(geo.name.clone(), actual);
                        // Mirror into staging so the check asset dir
                        // is complete (hardlink, cheap).
                        let _ = link_or_copy(&dest, &staging.join(&geo.name));
                        continue;
                    }
                }
            }
            // A panel token selects the panel file-cache channel
            // (url may be empty — cache direct supply); without one,
            // an empty url can only reuse an existing pinned file.
            if geo.url.trim().is_empty() && geo.panel_token.is_empty() {
                // The panel pin is authoritative even without a URL:
                // a recorded hash alone never authorizes the file.
                if !is_valid_sha256_hex(&pinned) {
                    bail!(
                        "geodata {} 未提供 pinned SHA-256，拒绝沿用已记录哈希授权现有文件",
                        geo.name
                    );
                }
                if dest.exists() {
                    let actual = hash_file_sha256(&dest)?;
                    if actual != pinned {
                        bail!(
                            "geodata {} 现有文件与 panel pinned SHA-256 不符且未提供下载 URL，拒绝沿用",
                            geo.name
                        );
                    }
                    geo_sha256.insert(geo.name.clone(), actual);
                    let _ = link_or_copy(&dest, &staging.join(&geo.name));
                    continue;
                }
                bail!("geodata {} 不存在且未提供下载 URL", geo.name);
            }
            if !is_valid_sha256_hex(&pinned) {
                bail!(
                    "geodata {} 未提供 pinned SHA-256，拒绝下载未经校验的数据文件",
                    geo.name
                );
            }
            if download_budget == 0 {
                bail!("本次 apply 下载配额已耗尽，拒绝继续下载 geodata {}", geo.name);
            }
            let resp = if !geo.panel_token.is_empty() {
                // Panel cache channel; failure is explicit and
                // never falls back to the official URL.
                self.fetch_panel_file(&pinned, &geo.panel_token)
                    .await
                    .with_context(|| format!("从面板文件缓存下载 geodata {} 失败", geo.name))?
            } else {
                let parsed = validate_http_url(geo.url.trim())?;
                info!(url = %redact_url_for_log(geo.url.trim()), "downloading geodata");
                self.http.get(parsed).send().await?.error_for_status()?
            };
            let staged_geo = staging.join(&geo.name);
            let mut tmp = TempFileGuard::new(unique_tmp_path(&staged_geo));
            let cap = MAX_EXTRA_DOWNLOAD_BYTES.min(download_budget);
            let (actual, used) =
                stream_response_to_file_and_sha256(resp, tmp.path(), cap).await?;
            download_budget = download_budget.saturating_sub(used);
            if actual != pinned {
                bail!("geodata {} SHA-256 校验失败: expected {pinned}, got {actual}", geo.name);
            }
            rename_and_sync_dir(tmp.path(), &staged_geo).await?;
            tmp.disarm();
            geo_sha256.insert(geo.name.clone(), actual);
            staged_files.push((geo.name.clone(), staged_geo));
        }

        // Stage config files. sing-box metering degradation is
        // decided here (against the staged/current binary) so the
        // check validates exactly the config that will be swapped
        // in, v2ray_api already stripped for tag-less builds.
        let mut stats_error_note = String::new();
        let mut staged_configs: HashMap<String, String> = HashMap::new();
        for f in &req.files {
            if !is_safe_name(&f.name) {
                bail!("非法配置文件名: {}", f.name);
            }
            let mut content = f.content.clone();
            if req.enabled && ktype == "singbox" && req.stats_port > 0 && f.name == "config.json" {
                if let Some(stripped) = strip_v2ray_api_content(&content) {
                    let ids = kernel_ids.flatten();
                    if !singbox_has_v2ray_api(&check_bin, kdir, ids).await {
                        content = stripped;
                        stats_error_note =
                            "sing-box 二进制不含 with_v2ray_api，per-user 计量不可用（官方构建限制）"
                                .into();
                    }
                } else if !req.stats_users.is_empty()
                    && !singbox_has_v2ray_api(&check_bin, kdir, kernel_ids.flatten()).await
                {
                    stats_error_note =
                        "sing-box 二进制不含 with_v2ray_api，per-user 计量不可用（官方构建限制）"
                            .into();
                }
            }
            crate::config::write_file_atomic(&staging.join(&f.name), content.as_bytes())?;
            staged_configs.insert(f.name.clone(), content);
            staged_files.push((f.name.clone(), staging.join(&f.name)));
        }

        // Check the new config with the new binary before anything
        // live is touched. Disabled applies skip the gate: nothing
        // will run, and refusing the swap would keep revoked
        // inbounds serving; the next enable checks again.
        if req.enabled {
            let ids = kernel_ids.flatten();
            let jobs = self.build_check_jobs(
                ktype,
                &req,
                kdir,
                staging,
                &check_bin,
                &staged_extras,
                &staged_configs,
            )?;
            // Same permission shaping as start (incl. root daemon
            // repair), so the kernel uid can read staged files and
            // the acme/mita writable dirs exist. This only
            // normalizes modes/ownership; the old process keeps
            // running throughout.
            // Mirror live auxiliary files (geodata, certs, rule-set
            // cache, acme store) into staging so the check, run
            // with staging as working directory, resolves relative
            // paths exactly like the swapped-in kernel will —
            // including staged self-cert files that do not exist
            // live yet.
            mirror_live_files_for_check(kdir, staging, &staged_files);
            prepare_with_root_repair(kdir, ktype, ids, || {
                kernel_privs::prepare_permissions(kdir, ids)?;
                if ktype == "singbox" {
                    ensure_acme_writable_dir(&kdir.join("acme"), ids)?;
                }
                if ktype == "mieru" {
                    ensure_kernel_writable_dir(Path::new("/run/mita"), ids, 0o755, false)?;
                }
                Ok(())
            })
            .context("准备内核校验权限失败，未切换（旧版继续运行）")?;
            fix_staged_acme_modes(staging, ids);
            // The check/probe phase runs before the normal kernel nft
            // guard is swapped in. Install a temporary egress guard for
            // the candidate kernel uid first so a malicious config
            // (e.g. sing-box remote rule_set.url) cannot SSRF metadata/
            // loopback/private services during check. Only dedicated
            // per-kernel UIDs are guarded (AsAgent shares the agent uid).
            let check_guard_uid = match kernel_privs::process_ids(ktype) {
                Ok(Some((uid, _))) if uid != unsafe { libc::geteuid() } => Some(uid),
                _ => None,
            };
            if let Some(uid) = check_guard_uid {
                self.nft
                    .apply_check_egress_guard(uid, crate::config::allow_kernel_private_egress())
                    .await
                    .context("安装内核校验期出网隔离规则失败，拒绝执行校验")?;
            }
            let check_res = run_kernel_checks(&jobs, staging, ids).await;
            if check_guard_uid.is_some() {
                if let Err(err) = self.nft.clear_check_egress_guard().await {
                    warn!(%err, kernel = %ktype, "清理校验期出网隔离规则失败（将随下次 apply 清理）");
                }
            }
            check_res.map_err(|e| {
                anyhow::anyhow!("内核 {ktype} 新配置校验失败，未切换（旧版继续运行）: {e}")
            })?;
        }

        // Snapshot the previous trio. Failure degrades honestly:
        // the apply proceeds (check already passed) but without
        // automatic rollback, and the stale generation is dropped
        // so it can never be mistaken for the immediate previous.
        let mut snapshot_names: Vec<String> = Vec::new();
        let push_name = |name: &str, list: &mut Vec<String>| {
            if !name.is_empty() && name != "meta.json" && !list.iter().any(|n| n == name) {
                list.push(name.to_string());
            }
        };
        let old_bin_name = if old_meta.bin_name.is_empty() {
            default_bin_name(ktype).to_string()
        } else {
            old_meta.bin_name.clone()
        };
        push_name(&old_bin_name, &mut snapshot_names);
        push_name(&bin_name, &mut snapshot_names);
        for f in &req.files {
            push_name(&f.name, &mut snapshot_names);
        }
        if let Ok(entries) = std::fs::read_dir(kdir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if is_kernel_config_name(name) {
                        push_name(name, &mut snapshot_names);
                    }
                }
            }
        }
        for name in old_meta
            .extra_versions
            .keys()
            .chain(old_meta.extra_sha256.keys())
            .chain(req.extras.iter().map(|e| &e.name))
            .chain(old_meta.geo_sha256.keys())
            .chain(req.geo_data.iter().map(|g| &g.name))
        {
            push_name(name, &mut snapshot_names);
        }
        let (prev_manifest, snapshot_warning) = match snapshot_prev(kdir, &snapshot_names, &old_meta)
        {
            Ok(manifest) => (Some(manifest), String::new()),
            Err(e) => {
                warn!(kernel = %ktype, %e, "previous-version snapshot failed; apply proceeds without automatic rollback");
                remove_scratch_path(&prev_dir(kdir));
                (
                    None,
                    format!("上一版快照失败（{e}），本次切换无自动回滚"),
                )
            }
        };

        // Settle the outgoing kernel's stats counters BEFORE
        // stopping it / updating nftables rules.
        if let Some(existing_entry) = {
            let map = self.kernels.read().await;
            map.get(ktype).cloned()
        } {
            let (old_port, old_users, was_running) = {
                let g = existing_entry.lock().await;
                (g.stats_port, g.stats_users.clone(), g.running)
            };
            if was_running && old_port > 0 && !old_users.is_empty() {
                if let Err(err) = self.collect_kernel_stats(ktype, old_port, &old_users).await {
                    warn!(kernel = %ktype, %err, "stats collect before apply failed; tail traffic may be lost");
                }
            }
        }

        let meta = PersistedKernelMeta {
            version: target_version.clone(),
            // Disabled apply with nothing installed yet (fresh
            // snell/mieru pre-install): installed stays empty —
            // claiming the desired version would make the panel
            // record a binary that does not exist on the node.
            installed_version: if installed_version.is_empty() && req.enabled {
                target_version.clone()
            } else {
                installed_version.clone()
            },
            config_hash: req.hash.clone(),
            enabled: req.enabled,
            args: req.args.clone(),
            processes: req.processes.clone(),
            bin_name: bin_name.clone(),
            ports: req.ports.clone(),
            stats_port: req.stats_port,
            stats_users: req.stats_users.clone(),
            installed_sha256: installed_sha256.clone(),
            archive_sha256,
            extra_archive_sha256,
            extra_sha256,
            extra_versions,
            geo_sha256,
            pending_start: req.enabled,
            measured_version: if !old_meta.measured_for_sha256.is_empty()
                && old_meta.measured_for_sha256 == installed_sha256
            {
                old_meta.measured_version.clone()
            } else {
                String::new()
            },
            measured_for_sha256: if !old_meta.measured_for_sha256.is_empty()
                && old_meta.measured_for_sha256 == installed_sha256
            {
                old_meta.measured_for_sha256.clone()
            } else {
                String::new()
            },
        };

        // Get or create supervised kernel entry. Reported
        // version/hash stay at the previous applied state until
        // the new one survives its settle window.
        let entry = {
            let mut map = self.kernels.write().await;
            map.entry(ktype.to_string())
                .or_insert_with(|| {
                    Arc::new(Mutex::new(SupervisedKernel {
                        kernel_type: ktype.to_string(),
                        version: old_meta.installed_version.clone(),
                        config_hash: old_meta.config_hash.clone(),
                        reported_version: old_meta.installed_version.clone(),
                        reported_config_hash: old_meta.config_hash.clone(),
                        enabled: old_meta.enabled,
                        running: false,
                        pid: 0,
                        error: String::new(),
                        restarts: 0,
                        started_at: 0,
                        consecutive_failures: 0,
                        next_restart_at: None,
                        logs: new_log_buf(),
                        deprecations: Arc::new(Mutex::new(Vec::new())),
                        binary_version: if !old_meta.measured_for_sha256.is_empty()
                            && old_meta.measured_for_sha256 == old_meta.installed_sha256
                        {
                            old_meta.measured_version.clone()
                        } else {
                            String::new()
                        },
                        binary_version_for_sha: old_meta.measured_for_sha256.clone(),
                        last_start_log_seq: 0,
                        children: Vec::new(),
                        args: old_meta.args.clone(),
                        processes: old_meta.processes.clone(),
                        bin_path: kdir.join(&old_bin_name),
                        dir: kdir.to_path_buf(),
                        stats_port: old_meta.stats_port,
                        stats_users: old_meta.stats_users.clone(),
                        stats_error: String::new(),
                        acme_first_seen: HashMap::new(),
                        acme_unknown_warned: HashMap::new(),
                    }))
                })
                .clone()
        };

        let mut guard = entry.lock().await;
        // Only now — check passed, trio snapshotted — does the old
        // process stop.
        guard.pid = 0;
        stop_children(&mut guard.children).await;

        // Swap staged files in, delete stale config files the new
        // apply no longer sends, write meta last (commit point).
        let swap_result = (|| -> Result<()> {
            for (name, staged_path) in &staged_files {
                let dest = kdir.join(name);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::rename(staged_path, &dest)
                    .with_context(|| format!("切换内核文件 {name} 失败"))?;
            }
            let new_config_names: std::collections::HashSet<&str> =
                req.files.iter().map(|f| f.name.as_str()).collect();
            if let Ok(entries) = std::fs::read_dir(kdir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if is_kernel_config_name(name) && !new_config_names.contains(name) {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
            }
            crate::config::write_file_atomic(
                &kdir.join("meta.json"),
                &serde_json::to_vec_pretty(&meta).context("序列化 meta.json 失败")?,
            )
            .context("写入 meta.json 失败")?;
            if let Ok(dir) = std::fs::File::open(kdir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        guard.stats_port = req.stats_port;
        guard.stats_users = req.stats_users.clone();
        guard.stats_error = stats_error_note;
        guard.version = meta.installed_version.clone();
        guard.config_hash = req.hash.clone();
        guard.enabled = req.enabled;
        guard.args = req.args.clone();
        guard.processes = req.processes.clone();
        guard.bin_path = bin_path.clone();
        guard.dir = kdir.to_path_buf();
        guard.error.clear();
        guard.consecutive_failures = 0;
        guard.next_restart_at = None;
        if !meta.installed_sha256.is_empty()
            && guard.binary_version_for_sha != meta.installed_sha256
        {
            guard.binary_version.clear();
            guard.binary_version_for_sha.clear();
        }
        guard.deprecations.lock().await.clear();

        if !req.enabled {
            guard.running = false;
            guard.pid = 0;
            // Disabled swap is committed as-is (nothing runs);
            // reported state advances with it. An nft failure
            // still surfaces: old guard/hop rules may enforce
            // for a stopped kernel.
            if let Err(e) = swap_result {
                // Partial swap must not strand a mixed trio: restore
                // the previous files/meta (staying stopped — this
                // apply's intent was disable/revoke).
                if let Some(manifest) = &prev_manifest {
                    match self
                        .rollback_to_prev(&mut guard, ktype, kdir, manifest, false)
                        .await
                    {
                        Ok(_) => {
                            let msg = format!(
                                "内核 {ktype} 停用切换失败，已恢复上一版文件并保持停止: {e}"
                            );
                            guard.error = msg.clone();
                            bail!("{msg}");
                        }
                        Err(rollback_err) => {
                            let msg = format!(
                                "内核 {ktype} 停用切换失败且恢复上一版失败，内核已停止: {e}；恢复错误: {rollback_err}"
                            );
                            guard.error = msg.clone();
                            bail!("{msg}");
                        }
                    }
                }
                guard.error = e.to_string();
                return Err(e);
            }
            guard.reported_version = guard.version.clone();
            guard.reported_config_hash = guard.config_hash.clone();
            if !snapshot_warning.is_empty() {
                guard.error = snapshot_warning;
            }
            if let Err(err) = self.update_kernel_nft(ktype, false, Vec::new(), 0).await {
                guard.error = err.to_string();
                return Err(err);
            }
            let logs_snap = log_snapshot(&guard.logs).await;
            let warnings = guard.deprecation_snapshot().await;
            return Ok(guard.to_state(false, logs_snap, warnings));
        }

        // Enabled: nft protection first, then start + settle. Any
        // failure rolls back to the trio once.
        let start_result = async {
            swap_result?;
            self.update_kernel_nft(ktype, true, req.ports.clone(), req.stats_port)
                .await?;
            start_kernel_processes(&mut guard).await?;
            settle_children(&mut guard, APPLY_SETTLE).await
        }
        .await;

        match start_result {
            Ok(()) => {
                let mut warnings: Vec<String> = Vec::new();
                if !snapshot_warning.is_empty() {
                    warnings.push(snapshot_warning);
                }
                if let Some(w) = commit_started(&mut guard) {
                    warnings.push(w);
                }
                guard.error = warnings.join("；");
                let logs_snap = log_snapshot(&guard.logs).await;
                let dep_warnings = guard.deprecation_snapshot().await;
                Ok(guard.to_state(false, logs_snap, dep_warnings))
            }
            Err(err) => {
                guard.running = false;
                guard.pid = 0;
                stop_children(&mut guard.children).await;
                let Some(manifest) = prev_manifest else {
                    // No trio (snapshot degraded): the new meta
                    // stays pending and supervise retries; report
                    // the failure plus the missing rollback.
                    let msg = format!(
                        "内核 {ktype} 新版启动失败且无上一版可回滚（{snapshot_warning}）: {err}"
                    );
                    guard.error = msg.clone();
                    bail!("{msg}");
                };
                let rollback = self
                    .rollback_to_prev(&mut guard, ktype, kdir, &manifest, true)
                    .await;
                match rollback {
                    Ok(prev_meta) => {
                        let prev_label = if manifest.meta_present {
                            format!(
                                "上一版 {}",
                                if prev_meta.installed_version.is_empty() {
                                    "（版本未知）".to_string()
                                } else {
                                    prev_meta.installed_version.clone()
                                }
                            )
                        } else {
                            "未安装状态".to_string()
                        };
                        let msg = format!(
                            "内核 {ktype} 新版启动失败，已自动回滚到{prev_label}（{}）: {err}",
                            if guard.running {
                                "旧版已恢复运行"
                            } else {
                                "旧版未启用，保持停止"
                            }
                        );
                        guard.error = msg.clone();
                        bail!("{msg}");
                    }
                    Err(rollback_err) => {
                        guard.running = false;
                        guard.pid = 0;
                        let msg = format!(
                            "内核 {ktype} 新版启动失败且自动回滚失败，内核已停止: {err}；回滚错误: {rollback_err}"
                        );
                        guard.error = msg.clone();
                        bail!("{msg}");
                    }
                }
            }
        }
    }

    /// Roll back to the `.flyx-prev` trio once: restore files+meta,
    /// re-sync nft for the previous ports, and (when the previous
    /// state was enabled and `restart_prev`) restart the previous
    /// process with a settle window. Reported version/hash only
    /// advance to the previous state after it actually starts (or
    /// is confirmed stopped). `restart_prev=false` is the disabled
    /// apply path: files are restored but nothing restarts —
    /// revocation intent wins over the previous enabled state.
    async fn rollback_to_prev(
        &self,
        guard: &mut SupervisedKernel,
        ktype: &str,
        kdir: &Path,
        manifest: &PrevManifest,
        restart_prev: bool,
    ) -> Result<PersistedKernelMeta> {
        let mut prev_meta = restore_prev(kdir, manifest)?;
        let prev_enabled = restart_prev
            && manifest.meta_present
            && prev_meta.enabled
            && kernel_has_work(
                ktype,
                prev_meta.processes.is_empty(),
                prev_meta.args.is_empty(),
            );
        if !restart_prev && manifest.meta_present {
            prev_meta.enabled = false;
            prev_meta.pending_start = false;
            let _ = crate::config::write_file_atomic(
                &kdir.join("meta.json"),
                &serde_json::to_vec_pretty(&prev_meta).unwrap_or_default(),
            );
        }
        guard.version = prev_meta.installed_version.clone();
        guard.config_hash = prev_meta.config_hash.clone();
        guard.enabled = prev_enabled;
        guard.args = prev_meta.args.clone();
        guard.processes = prev_meta.processes.clone();
        guard.bin_path = kdir.join(if prev_meta.bin_name.is_empty() {
            default_bin_name(ktype).to_string()
        } else {
            prev_meta.bin_name.clone()
        });
        guard.stats_port = prev_meta.stats_port;
        guard.stats_users = prev_meta.stats_users.clone();
        guard.stats_error.clear();
        guard.consecutive_failures = 0;
        guard.next_restart_at = None;
        if guard.binary_version_for_sha != prev_meta.installed_sha256 {
            guard.binary_version.clear();
            guard.binary_version_for_sha.clear();
        }
        self.update_kernel_nft(
            ktype,
            prev_enabled,
            if prev_enabled {
                prev_meta.ports.clone()
            } else {
                Vec::new()
            },
            if prev_enabled {
                prev_meta.stats_port
            } else {
                0
            },
        )
        .await?;
        if prev_enabled {
            start_kernel_processes(guard).await?;
            settle_children(guard, ROLLBACK_SETTLE).await?;
        } else {
            guard.running = false;
            guard.pid = 0;
        }
        guard.reported_version = prev_meta.installed_version.clone();
        guard.reported_config_hash = prev_meta.config_hash.clone();
        let _ = commit_started(guard);
        Ok(prev_meta)
    }

    /// Pending-start rollback shared by restore/control/supervise:
    /// when the persisted meta still carries the pending marker
    /// (swapped-in version never survived a start) and a prev trio
    /// exists, roll back once instead of crash-looping the
    /// unproven version. Returns the operator-facing error text
    /// when a rollback was attempted, None when not applicable.
    async fn rollback_pending_start(
        &self,
        guard: &mut SupervisedKernel,
        ktype: &str,
        err: &anyhow::Error,
    ) -> Option<String> {
        let kdir = guard.dir.clone();
        if !read_meta(&kdir).is_some_and(|m| m.pending_start) {
            return None;
        }
        let manifest = read_prev_manifest(&kdir)?;
        guard.running = false;
        guard.pid = 0;
        stop_children(&mut guard.children).await;
        match self
            .rollback_to_prev(guard, ktype, &kdir, &manifest, true)
            .await
        {
            Ok(prev_meta) => Some(format!(
                "内核 {ktype} 新版启动失败，已自动回滚到上一版 {}（{}）: {err}",
                prev_meta.installed_version,
                if guard.running {
                    "旧版已恢复运行"
                } else {
                    "旧版未启用，保持停止"
                }
            )),
            Err(rollback_err) => {
                guard.running = false;
                guard.pid = 0;
                Some(format!(
                    "内核 {ktype} 新版启动失败且自动回滚失败，内核已停止: {err}；回滚错误: {rollback_err}"
                ))
            }
        }
    }

    /// Build the check/probe jobs for an enabled apply. Fixed argv
    /// per kernel (no shell, config names already validated as
    /// safe names): xray `run -test -c <staged>`, sing-box
    /// `check -c <staged>`, snell/mita trial-start probes with
    /// loopback-ephemeral listen rewrites written into staging.
    #[allow(clippy::too_many_arguments)]
    fn build_check_jobs(
        &self,
        ktype: &str,
        req: &KernelApplyRequest,
        kdir: &Path,
        staging: &Path,
        check_bin: &Path,
        staged_extras: &HashMap<String, PathBuf>,
        staged_configs: &HashMap<String, String>,
    ) -> Result<Vec<CheckJob>> {
        let specs: Vec<ProcessSpec> = if req.processes.is_empty() {
            vec![ProcessSpec {
                name: ktype.to_string(),
                bin: String::new(),
                args: req.args.clone(),
                env: HashMap::new(),
            }]
        } else {
            req.processes.clone()
        };
        let mut jobs: Vec<CheckJob> = Vec::with_capacity(specs.len());
        // Probe processes run in parallel: ephemeral ports must
        // be distinct among them (bind-drop can repeat a port).
        let mut used_probe_ports: std::collections::HashSet<u16> = std::collections::HashSet::new();
        let mut next_probe_port = |udp: bool,
                                   used: &mut std::collections::HashSet<u16>|
         -> Result<u16> {
            for _ in 0..64 {
                let port = ephemeral_port(udp)?;
                if used.insert(port) {
                    return Ok(port);
                }
            }
            bail!("无法分配互不冲突的探活端口")
        };
        for (idx, spec) in specs.iter().enumerate() {
            let bin = if spec.bin.trim().is_empty() {
                check_bin.to_path_buf()
            } else if let Some(staged) = staged_extras.get(&spec.bin) {
                staged.clone()
            } else {
                kdir.join(&spec.bin)
            };
            let mut env: HashMap<String, String> = spec
                .env
                .iter()
                .filter(|(k, _)| ALLOWED_ENV_KEYS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let job = match ktype {
                "xray" => {
                    let cfg = check_config_name(&spec.args, ktype)?;
                    if !staged_configs.contains_key(&cfg) {
                        bail!("内核 {ktype} 配置 {cfg} 未随 apply 下发，无法校验，拒绝切换");
                    }
                    env.insert(
                        "XRAY_LOCATION_ASSET".into(),
                        staging.to_string_lossy().into_owned(),
                    );
                    CheckJob {
                        ktype: ktype.to_string(),
                        label: format!("xray run -test ({})", spec.name),
                        bin,
                        args: vec![
                            "run".into(),
                            "-test".into(),
                            "-c".into(),
                            cfg.clone(),
                        ],
                        env,
                        probe: false,
                    }
                }
                "singbox" => {
                    let cfg = check_config_name(&spec.args, ktype)?;
                    if !staged_configs.contains_key(&cfg) {
                        bail!("内核 {ktype} 配置 {cfg} 未随 apply 下发，无法校验，拒绝切换");
                    }
                    CheckJob {
                        ktype: ktype.to_string(),
                        label: format!("sing-box check ({})", spec.name),
                        bin,
                        args: vec![
                            "check".into(),
                            "-c".into(),
                            cfg.clone(),
                        ],
                        env,
                        probe: false,
                    }
                }
                "snell" => {
                    let cfg = check_config_name(&spec.args, ktype)?;
                    let Some(content) = staged_configs.get(&cfg) else {
                        bail!("内核 {ktype} 配置 {cfg} 未随 apply 下发，无法校验，拒绝切换");
                    };
                    let probe_name = format!("probe-{idx}-{cfg}");
                    let rewritten = rewrite_snell_probe(content, next_probe_port(false, &mut used_probe_ports)?)
                        .map_err(|e| {
                            anyhow::anyhow!("Snell 配置 {cfg} 校验失败，未切换: {e}")
                        })?;
                    crate::config::write_file_atomic(
                        &staging.join(&probe_name),
                        rewritten.as_bytes(),
                    )?;
                    CheckJob {
                        ktype: ktype.to_string(),
                        label: format!("snell 试启动探活 ({})", spec.name),
                        bin,
                        args: vec!["-c".into(), probe_name.clone()],
                        env,
                        probe: true,
                    }
                }
                "mieru" => {
                    let cfg = spec
                        .env
                        .get("MITA_CONFIG_JSON_FILE")
                        .cloned()
                        .unwrap_or_default();
                    let Some(content) = staged_configs.get(&cfg) else {
                        bail!(
                            "内核 {ktype} 配置 {cfg} 未随 apply 下发，无法校验，拒绝切换"
                        );
                    };
                    let probe_name = format!("probe-{idx}-{cfg}");
                    let udp = mieru_config_uses_udp(content);
                    let rewritten =
                        rewrite_mieru_probe(content, next_probe_port(udp, &mut used_probe_ports)?)
                        .map_err(|e| {
                            anyhow::anyhow!("Mieru 配置 {cfg} 校验失败，未切换: {e}")
                        })?;
                    crate::config::write_file_atomic(
                        &staging.join(&probe_name),
                        rewritten.as_bytes(),
                    )?;
                    env.insert("MITA_CONFIG_JSON_FILE".into(), probe_name.clone());
                    env.insert(
                        "MITA_UDS_PATH".into(),
                        format!("/run/mita/flyx-probe-{}-{idx}.sock", std::process::id()),
                    );
                    CheckJob {
                        ktype: ktype.to_string(),
                        label: format!("mita 试启动探活 ({})", spec.name),
                        bin,
                        args: vec!["run".into()],
                        env,
                        probe: true,
                    }
                }
                other => bail!("不支持的内核类型: {other}"),
            };
            jobs.push(job);
        }
        if jobs.is_empty() {
            bail!("内核 {ktype} 无可校验的进程规格，拒绝切换");
        }
        Ok(jobs)
    }


    pub async fn control(&self, req: KernelControlRequest) -> Result<KernelState> {
        let ktype = req.r#type.trim().to_ascii_lowercase();
        if !SUPPORTED_KERNELS.contains(&ktype.as_str()) {
            bail!("不支持的内核类型: {ktype}");
        }
        let action = req.action.trim().to_ascii_lowercase();
        let _apply_guard = if action != "logs" {
            let apply_lock = self.kernel_apply_lock(&ktype).await;
            Some(apply_lock.lock_owned().await)
        } else {
            None
        };
        let entry = {
            let map = self.kernels.read().await;
            map.get(&ktype).cloned()
        };
        let Some(entry) = entry else {
            bail!("内核 {ktype} 尚未配置");
        };

        // Settle stats counters before any action that stops the
        // process (its in-memory counters die with it).
        if matches!(action.as_str(), "stop" | "start" | "restart" | "remove") {
            let (port, users, was_running) = {
                let g = entry.lock().await;
                (g.stats_port, g.stats_users.clone(), g.running)
            };
            if was_running && port > 0 && !users.is_empty() {
                if let Err(err) = self.collect_kernel_stats(&ktype, port, &users).await {
                    warn!(kernel = %ktype, %err, "stats collect before control failed; tail traffic may be lost");
                }
            }
        }
        let mut guard = entry.lock().await;
        match action.as_str() {
            "stop" => {
                stop_children(&mut guard.children).await;
                guard.running = false;
                guard.pid = 0;
                guard.enabled = false;
                guard.consecutive_failures = 0;
                guard.next_restart_at = None;
                let dir = guard.dir.clone();
                if let Some(mut meta) = read_meta(&dir) {
                    meta.enabled = false;
                    let _ = crate::config::write_file_atomic(
                        &dir.join("meta.json"),
                        &serde_json::to_vec_pretty(&meta).unwrap_or_default(),
                    );
                }
                // Withdrawing protection: failure must surface, not
                // report a clean stop while guard/hop rules may
                // still enforce for the stopped kernel.
                if let Err(err) = self.update_kernel_nft(&ktype, false, Vec::new(), 0).await {
                    guard.error = err.to_string();
                    return Err(err);
                }
            }
            "start" => {
                stop_children(&mut guard.children).await;
                guard.pid = 0;
                guard.enabled = true;
                guard.error.clear();
                guard.consecutive_failures = 0;
                guard.next_restart_at = None;
                let dir = guard.dir.clone();
                if let Err(err) = self.prepare_kernel_start(&ktype, &dir).await {
                    // Fail-closed: children already stopped above; do not
                    // start without confirmed nft protection.
                    guard.running = false;
                    guard.pid = 0;
                    guard.error = err.to_string();
                    return Err(err);
                }
                // A pending (never-started) swap must survive the
                // settle window before commit, and a start failure
                // rolls back once instead of crash-looping.
                let start_result = async {
                    start_kernel_processes(&mut guard).await?;
                    if read_meta(&dir).is_some_and(|m| m.pending_start) {
                        settle_children(&mut guard, APPLY_SETTLE).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await;
                if let Err(err) = start_result {
                    guard.running = false;
                    guard.pid = 0;
                    guard.error = err.to_string();
                    if let Some(msg) =
                        self.rollback_pending_start(&mut guard, &ktype, &err).await
                    {
                        guard.error = msg;
                    }
                } else if let Some(w) = commit_started(&mut guard) {
                    guard.error = w;
                }
            }
            "restart" => {
                stop_children(&mut guard.children).await;
                guard.pid = 0;
                guard.enabled = true;
                guard.error.clear();
                guard.consecutive_failures = 0;
                guard.next_restart_at = None;
                let dir = guard.dir.clone();
                if let Err(err) = self.prepare_kernel_start(&ktype, &dir).await {
                    // Fail-closed: children already stopped above; do not
                    // start without confirmed nft protection.
                    guard.running = false;
                    guard.pid = 0;
                    guard.error = err.to_string();
                    return Err(err);
                }
                // A pending (never-started) swap must survive the
                // settle window before commit, and a start failure
                // rolls back once instead of crash-looping.
                let start_result = async {
                    start_kernel_processes(&mut guard).await?;
                    if read_meta(&dir).is_some_and(|m| m.pending_start) {
                        settle_children(&mut guard, APPLY_SETTLE).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await;
                if let Err(err) = start_result {
                    guard.running = false;
                    guard.pid = 0;
                    guard.error = err.to_string();
                    if let Some(msg) =
                        self.rollback_pending_start(&mut guard, &ktype, &err).await
                    {
                        guard.error = msg;
                    }
                } else if let Some(w) = commit_started(&mut guard) {
                    guard.error = w;
                }
            }
            "logs" => {}
            "remove" => {
                stop_children(&mut guard.children).await;
                guard.running = false;
                guard.pid = 0;
                guard.enabled = false;
                let dir = guard.dir.clone();
                // Withdraw nft protection BEFORE deleting the
                // kernel directory/entry: on failure keep both so
                // the removal can be retried and the stale rules
                // are not stranded with no record of them.
                if let Err(err) = self.update_kernel_nft(&ktype, false, Vec::new(), 0).await {
                    guard.error = err.to_string();
                    return Err(err);
                }
                drop(guard);
                self.kernels.write().await.remove(&ktype);
                if let Err(err) = tokio::fs::remove_dir_all(&dir).await {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(err).with_context(|| {
                            format!("内核 {ktype} 已停止且 nft 防护已撤除，但删除目录 {} 失败", dir.display())
                        });
                    }
                }
                return Ok(KernelState {
                    r#type: ktype,
                    ..Default::default()
                });
            }
            other => bail!("未知控制指令: {other}"),
        }

        let include_logs = req.action.eq_ignore_ascii_case("logs");
        let logs_snap: Vec<String> = {
            let l = guard.logs.lock().await;
            let n = if req.lines > 0 { req.lines } else { MAX_LOGS };
            l.lines
                .iter()
                .rev()
                .take(n)
                .map(|(_, line)| line.clone())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect()
        };
        let warnings = guard.deprecation_snapshot().await;
        Ok(guard.to_state(include_logs, logs_snap, warnings))
    }

    pub async fn apply_mux(&self, cfg: MuxConfig) -> MuxState {
        self.mux.apply(cfg).await
    }

    /// Query one kernel's stats API and settle its raw counters
    /// into monotonic per-subscription totals. Returns
    /// (subscription_id, dir, total_bytes) for every metered user,
    /// including zero-traffic users (absent counter = raw 0, which
    /// is also how a restart reset is detected).
    async fn collect_kernel_stats(
        &self,
        ktype: &str,
        port: u16,
        users: &[i64],
    ) -> Result<Vec<(i64, &'static str, i64)>> {
        let raw = stats_grpc::query_user_stats(port).await?;
        let mut settlement = self.stats_settlement.lock().await;
        let mut out = Vec::with_capacity(users.len() * 2);
        for &sub_id in users {
            let traffic = raw.get(&sub_id).copied().unwrap_or_default();
            out.push((sub_id, "up", settlement.settle(ktype, sub_id, "up", traffic.up)));
            out.push((sub_id, "down", settlement.settle(ktype, sub_id, "down", traffic.down)));
        }
        settlement.prune_inactive(ktype, users);
        settlement.persist(false);
        Ok(out)
    }

    pub async fn status(&self) -> KernelStatus {
        let entries: Vec<Arc<Mutex<SupervisedKernel>>> = {
            self.kernels.read().await.values().cloned().collect()
        };
        let mut states = Vec::with_capacity(entries.len());
        let mut stats_targets: Vec<(String, u16, Vec<i64>)> = Vec::new();
        let mut stats_errors: Vec<String> = Vec::new();
        for entry in entries {
            let mut guard = entry.lock().await;
            // Reap dead children if any. A kernel that exits after
            // the start probe (150ms) must not have its actionable
            // log lines overwritten by a generic "process exited":
            // quote this start's new log tail, and keep any richer
            // error already recorded.
            let mut alive = true;
            let mut exit_status = None;
            for child in &mut guard.children {
                if let Ok(Some(status)) = child.try_wait() {
                    alive = false;
                    exit_status = Some(status.to_string());
                }
            }
            if let Some(status) = exit_status {
                let tail =
                    new_log_tail(&guard.logs, guard.last_start_log_seq, 5).await;
                guard.error = merge_exit_error(&guard.error, &status, &tail);
            }
            if !alive {
                guard.running = false;
                guard.pid = 0;
            }
            // ACME issuance failure is otherwise silent: sing-box
            // stays up, TLS handshakes fail, error stays empty.
            // Report configured ACME domains with no cert on disk in
            // the kernel error (panel surfaces it as last_error);
            // clear it once issued. The grace period runs from when
            // a domain is first seen configured (not kernel start),
            // so adding an ACME inbound to a long-running kernel
            // does not false-alarm while issuance is in flight.
            // Cert state Unknown (acme store unreadable by the
            // agent) never reports unissued — warn log only.
            if guard.kernel_type == "singbox" && guard.running {
                let now = chrono_now_ms();
                let states = acme_cert_states(&guard.dir);
                let configured: std::collections::HashSet<&str> =
                    states.iter().map(|(d, _)| d.as_str()).collect();
                guard
                    .acme_first_seen
                    .retain(|d, _| configured.contains(d.as_str()));
                guard
                    .acme_unknown_warned
                    .retain(|d, _| configured.contains(d.as_str()));
                let mut missing: Vec<String> = Vec::new();
                for (domain, state) in &states {
                    match state {
                        AcmeCertState::Present => {
                            guard.acme_first_seen.remove(domain);
                            guard.acme_unknown_warned.remove(domain);
                        }
                        AcmeCertState::Unknown => {
                            // Keep first-seen so a later readable
                            // Missing does not restart the grace.
                            guard.acme_first_seen.entry(domain.clone()).or_insert(now);
                            let last = guard.acme_unknown_warned.get(domain).copied().unwrap_or(0);
                            if now - last > 3_600_000 {
                                guard.acme_unknown_warned.insert(domain.clone(), now);
                                warn!(
                                    domain = %domain,
                                    "ACME cert state unknown: acme store not readable by agent; not reporting unissued"
                                );
                            }
                        }
                        AcmeCertState::Missing => {
                            let first = *guard.acme_first_seen.entry(domain.clone()).or_insert(now);
                            if acme_should_report(*state, first, now) {
                                missing.push(domain.clone());
                            }
                        }
                    }
                }
                if missing.is_empty() {
                    if guard.error.starts_with("ACME 证书尚未签发") {
                        guard.error.clear();
                    }
                } else if guard.error.is_empty()
                    || guard.error.starts_with("ACME 证书尚未签发")
                {
                    guard.error = format!(
                        "ACME 证书尚未签发（{}）：可能仍在签发中；若持续不消，请检查域名解析是否指向本机、80 端口是否可达或 DNS 凭据是否正确，详见内核日志",
                        missing.join(", ")
                    );
                }
            }
            if guard.running
                && guard.stats_port > 0
                && !guard.stats_users.is_empty()
                && guard.stats_error.is_empty()
            {
                stats_targets.push((
                    guard.kernel_type.clone(),
                    guard.stats_port,
                    guard.stats_users.clone(),
                ));
            }
            if !guard.stats_error.is_empty() {
                stats_errors.push(format!("{}: {}", guard.kernel_type, guard.stats_error));
            }
            let warnings = guard.deprecation_snapshot().await;
            states.push(guard.to_state(false, Vec::new(), warnings));
        }

        // Per-user metering from the kernel stats APIs, summed over
        // kernels into the UserCounter shape the panel already
        // ingests. For any kernel that is temporarily stopped or
        // failed its stats query, add its last settled total from
        // `stats_settlement` so the summed per-user counter stays
        // strictly monotonic across single-kernel restarts/outages
        // (avoiding rollback + phantom double-billing).
        let mut totals: HashMap<(i64, &'static str), i64> = HashMap::new();
        let mut succeeded_kernels: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for (ktype, port, users) in stats_targets {
            match self.collect_kernel_stats(&ktype, port, &users).await {
                Ok(samples) => {
                    succeeded_kernels.insert(ktype);
                    for (sub_id, dir, bytes) in samples {
                        let slot = totals.entry((sub_id, dir)).or_insert(0);
                        *slot = slot.saturating_add(bytes);
                    }
                }
                Err(err) => {
                    stats_errors.push(format!("{ktype} stats API 查询失败: {err}"));
                }
            }
        }
        {
            let settle = self.stats_settlement.lock().await;
            for (key, c) in &settle.entries {
                let mut parts = key.splitn(3, ':');
                let (Some(ktype), Some(sub_s), Some(dir_s)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if succeeded_kernels.contains(ktype) {
                    continue;
                }
                let Ok(sub_id) = sub_s.parse::<i64>() else {
                    continue;
                };
                let dir: &'static str = match dir_s {
                    "up" => "up",
                    "down" => "down",
                    _ => continue,
                };
                let settled = c.offset.saturating_add(c.last_raw);
                if settled > 0 {
                    let slot = totals.entry((sub_id, dir)).or_insert(0);
                    *slot = slot.saturating_add(settled);
                }
            }
        }
        let mut users: Vec<UserCounter> = totals
            .into_iter()
            .map(|((id, dir), bytes)| UserCounter {
                id,
                dir: dir.to_string(),
                bytes,
            })
            .collect();
        users.sort_by_key(|u| (u.id, u.dir.clone()));
        let stats_error: String = stats_errors.join("; ").chars().take(512).collect();

        let (counters, epoch, nft_available, nft_error) = self.nft.read_counters().await;
        let mux = Some(self.mux.state().await);

        KernelStatus {
            kernels: states,
            counters,
            users,
            stats_error,
            user_ips: Vec::<UserOnlineIp>::new(),
            epoch,
            nft_available,
            nft_error,
            mux,
            listen_ports: Some(collect_listening_ports()),
        }
    }

    /// Periodic kernel-nft reconciliation (external-flush heal /
    /// residual delete) on the agent's own cadence, so it runs
    /// even while the panel is disconnected — not only when the
    /// panel collects kernel counters.
    pub async fn reconcile_kernel_nft_periodic(&self) {
        self.nft.reconcile_periodic().await;
    }

    pub async fn stop_all(&self) {
        self.mux.stop().await;
        let entries: Vec<Arc<Mutex<SupervisedKernel>>> = {
            self.kernels.read().await.values().cloned().collect()
        };
        for entry in entries {
            let mut guard = entry.lock().await;
            stop_children(&mut guard.children).await;
            guard.running = false;
            guard.pid = 0;
        }
    }

    /// Returns true if `port` belongs to any currently managed kernel
    /// inbound (used by `LocalInboundCheck` to safely probe loopback
    /// inbounds without opening generic `TcpPing` to arbitrary local services).
    pub async fn has_managed_port(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let ports_map = self.ports_by_kernel.lock().await;
        ports_map
            .values()
            .any(|list| list.iter().any(|p| kernel_port_covers(p, port)))
    }

    pub async fn supervise_tick(&self) {
        let entries: Vec<(String, Arc<Mutex<SupervisedKernel>>)> = {
            self.kernels
                .read()
                .await
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        for (ktype, entry) in entries {
            // Skip any kernel currently undergoing apply/control so
            // supervise_tick never races binary/meta.json updates.
            let apply_lock = self.kernel_apply_lock(&ktype).await;
            let Ok(_apply_guard) = apply_lock.try_lock() else {
                continue;
            };
            let mut guard = entry.lock().await;
            if !guard.enabled {
                continue;
            }
            if !kernel_has_work(
                &guard.kernel_type,
                guard.processes.is_empty(),
                guard.args.is_empty(),
            ) {
                if guard.running || !guard.children.is_empty() {
                    stop_children(&mut guard.children).await;
                }
                guard.running = false;
                guard.pid = 0;
                guard.enabled = false;
                guard.error.clear();
                continue;
            }
            let mut dead = guard.children.is_empty();
            let mut exit_status = None;
            for child in &mut guard.children {
                if let Ok(Some(status)) = child.try_wait() {
                    dead = true;
                    exit_status = Some(status.to_string());
                }
            }
            if let Some(status) = exit_status {
                let tail =
                    new_log_tail(&guard.logs, guard.last_start_log_seq, 5).await;
                guard.error = merge_exit_error(&guard.error, &status, &tail);
            }
            if !dead && guard.running {
                if guard.consecutive_failures > 0
                    && guard.started_at > 0
                    && chrono_now_ms() - guard.started_at >= 60_000
                {
                    guard.consecutive_failures = 0;
                    guard.next_restart_at = None;
                }
                continue;
            }

            if !guard.children.is_empty() {
                stop_children(&mut guard.children).await;
            }
            guard.running = false;
            guard.pid = 0;

            if let Some(until) = guard.next_restart_at {
                if Instant::now() < until {
                    continue;
                }
            }

            // Fail-closed: re-sync nft protection (from persisted meta)
            // before every restart. This also covers kernels that failed
            // their initial sync at apply/restore time, and re-applies
            // rules if the table was flushed externally.
            let dir = guard.dir.clone();
            let ktype = guard.kernel_type.clone();
            if let Err(err) = self.prepare_kernel_start(&ktype, &dir).await {
                guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
                let backoff_secs = restart_backoff_secs(guard.consecutive_failures);
                warn!(
                    kernel = %ktype,
                    %err,
                    consecutive_failures = guard.consecutive_failures,
                    "nft protection sync failed, not restarting kernel (fail-closed)"
                );
                guard.error = err.to_string();
                guard.next_restart_at = Some(Instant::now() + Duration::from_secs(backoff_secs));
                continue;
            }

            guard.restarts += 1;
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            let backoff_secs = restart_backoff_secs(guard.consecutive_failures);
            warn!(
                kernel = %guard.kernel_type,
                restarts = guard.restarts,
                consecutive_failures = guard.consecutive_failures,
                "kernel exited, restarting"
            );
            let start_result = async {
                start_kernel_processes(&mut guard).await?;
                if read_meta(&dir).is_some_and(|m| m.pending_start) {
                    settle_children(&mut guard, APPLY_SETTLE).await?;
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(err) = start_result {
                guard.running = false;
                guard.pid = 0;
                guard.error = err.to_string();
                // Pending swap that cannot start (e.g. nft failed
                // at restore, then start fails here) rolls back
                // once; a successful rollback needs no restart
                // backoff for the restored previous version.
                if let Some(msg) =
                    self.rollback_pending_start(&mut guard, &ktype, &err).await
                {
                    guard.error = msg;
                    if guard.running {
                        guard.consecutive_failures = 0;
                        guard.next_restart_at = None;
                        continue;
                    }
                }
                guard.next_restart_at = Some(Instant::now() + Duration::from_secs(backoff_secs));
            } else {
                guard.error.clear();
                let _ = commit_started(&mut guard);
                // If it died repeatedly, enforce cooldown only if it exits again soon;
                // consecutive_failures stays until 60s of stable uptime above.
                guard.next_restart_at = if guard.consecutive_failures > 1 {
                    Some(Instant::now() + Duration::from_secs(backoff_secs))
                } else {
                    None
                };
            }
        }
    }

    /// Fetch one file from the panel file cache:
    /// `GET {panel_http_base}/api/v1/open_api/kernel/file/{sha256}?token=...`.
    /// The base comes only from the agent's own config; the panel
    /// supplies just the token and the pinned hash (which is also
    /// the cache key — the caller still verifies the streamed
    /// content against it). No panel base or a malformed token is
    /// an explicit error: this channel never falls back to a
    /// direct GitHub/official download. The token-bearing URL is
    /// never logged or embedded in errors (reqwest errors are
    /// stripped of their URL).
    async fn fetch_panel_file(&self, sha256: &str, token: &str) -> Result<reqwest::Response> {
        validate_panel_file_token(token)?;
        let Some(base) = self.panel_http_base.as_deref() else {
            bail!(
                "面板下发了 panelToken，但 agent 未配置可用的面板 HTTP 地址（scheme 配置无效），拒绝回退 GitHub/官方源直连"
            );
        };
        let url = panel_kernel_file_url(base, sha256, token)?;
        let label = panel_kernel_file_label(base, sha256);
        info!(url = %label, "downloading from panel file cache");
        let resp = self
            .panel_http
            .get(&url)
            .send()
            .await
            .map_err(|e| e.without_url())
            .with_context(|| format!("从面板文件缓存下载失败: {label}"))?;
        if !resp.status().is_success() {
            // Redirects land here too (Policy::none): the panel
            // must serve the file itself.
            bail!(
                "面板文件缓存返回 HTTP {} ({label})，拒绝回退 GitHub/官方源直连；请检查面板缓存是否就绪、下载令牌是否过期",
                resp.status()
            );
        }
        Ok(resp)
    }

    async fn install_binary(
        &self,
        dl: &KernelDownload,
        version: &str,
        dest_bin: &Path,
        max_bytes: usize,
    ) -> Result<(String, usize, String, String)> {
        validate_version_str(version)?;
        let go_arch = go_arch_name();
        let mapped_arch = dl
            .arch_map
            .get(go_arch)
            .cloned()
            .unwrap_or_else(|| go_arch.to_string());
        validate_arch_str(&mapped_arch)?;

        let mut resolved_version = version.trim().trim_start_matches('v').to_string();
        let mut download_url = dl
            .url
            .replace("{VERSION}", &resolved_version)
            .replace("{ARCH}", &mapped_arch);
        // M20: expected hash must come from the panel spec, pinned.
        // Fail before any network traffic when it is absent/invalid.
        let expected_sha = required_expected_sha(dl, &mapped_arch)?;

        // Panel file-cache channel: a token for this host's mapped
        // arch means the panel has the pinned archive cached and
        // the version is already concrete. Fetch from the panel
        // origin only — no GitHub API latest resolution first, and
        // no fallback to direct download on any failure.
        let resp = if let Some(token) = dl.panel_tokens.get(&mapped_arch) {
            validate_panel_file_token(token)?;
            if resolved_version == "latest" || resolved_version.is_empty() {
                bail!(
                    "面板文件缓存通道要求具体版本号（panelTokens 已下发但版本为 latest/空），拒绝先走 GitHub API 解析 latest；请在面板指定具体版本"
                );
            }
            self.fetch_panel_file(&expected_sha, token).await?
        } else {
            // Resolve via GitHub releases API only to find the latest tag /
            // asset URL; its digest field is same-origin and not trusted.
            if let Some(gh) = &dl.github {
                if !validate_github_repo(&gh.repo) {
                    bail!("非法的 GitHub 仓库名: {}", gh.repo);
                }
                if resolved_version == "latest" {
                    let api_url = if resolved_version == "latest" {
                        format!("https://api.github.com/repos/{}/releases/latest", gh.repo)
                    } else {
                        let tag = if gh.tag.trim().is_empty() {
                            format!("v{resolved_version}")
                        } else {
                            gh.tag.trim().to_string()
                        };
                        if !validate_github_tag(&tag) {
                            bail!("非法的 GitHub release tag: {tag}");
                        }
                        format!(
                            "https://api.github.com/repos/{}/releases/tags/{tag}",
                            gh.repo
                        )
                    };
                    let gh_json: Option<serde_json::Value> = match self.http.get(&api_url).send().await {
                        Ok(resp) if resp.status().is_success() => match read_json_capped(resp, 4 * 1024 * 1024).await {
                            Ok(j) => Some(j),
                            Err(e) => {
                                if resolved_version == "latest" {
                                    return Err(e).context("解析 GitHub Release API 响应失败");
                                }
                                warn!(url = %api_url, %e, "failed to parse GitHub Release API response, continuing with fallback checksum if available");
                                None
                            }
                        },
                        Ok(resp) => {
                            if resolved_version == "latest" {
                                bail!(
                                    "GitHub Release API 返回错误状态 {} ({})",
                                    resp.status(),
                                    api_url
                                );
                            }
                            warn!(url = %api_url, status = %resp.status(), "GitHub Release API returned non-success, continuing with fallback checksum if available");
                            None
                        }
                        Err(e) => {
                            if resolved_version == "latest" {
                                return Err(e)
                                    .with_context(|| format!("请求 GitHub Release API 失败 ({api_url})"));
                            }
                            warn!(url = %api_url, %e, "GitHub Release API request failed, continuing with fallback checksum if available");
                            None
                        }
                    };
                    if let Some(json) = gh_json {
                        if resolved_version == "latest" {
                            if let Some(tag) = json.get("tag_name").and_then(|v| v.as_str()) {
                                resolved_version = tag.trim_start_matches('v').to_string();
                                validate_version_str(&resolved_version)?;
                            }
                        }
                        if resolved_version == "latest" || resolved_version.is_empty() {
                            bail!("无法从 GitHub API 解析最新版本（可能受限流或网络限制），请指定具体版本号");
                        }
                        let wanted_asset = gh
                            .asset
                            .replace("{VERSION}", &resolved_version)
                            .replace("{ARCH}", &mapped_arch);
                        if let Some(assets) = json.get("assets").and_then(|v| v.as_array()) {
                            for asset in assets {
                                let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                if name == wanted_asset {
                                    if let Some(u) = asset
                                        .get("browser_download_url")
                                        .and_then(|v| v.as_str())
                                    {
                                        download_url = u.to_string();
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if resolved_version == "latest" || resolved_version.is_empty() {
                bail!("无法确定内核下载版本号，请指定具体版本");
            }

            download_url = download_url
                .replace("{VERSION}", &resolved_version)
                .replace("{ARCH}", &mapped_arch);
            let parsed_dl_url = validate_http_url(&download_url)?;

            info!(url = %redact_url_for_log(&download_url), "downloading kernel binary");
            self.http
                .get(parsed_dl_url)
                .send()
                .await?
                .error_for_status()?
        };
        if let Some(parent) = dest_bin.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let archive_tmp = TempFileGuard::new(unique_tmp_path(dest_bin));
        let mut bin_tmp = TempFileGuard::new(unique_tmp_path(dest_bin));
        let (actual, downloaded) =
            stream_response_to_file_and_sha256(resp, archive_tmp.path(), max_bytes).await?;
        if !actual.eq_ignore_ascii_case(&expected_sha) {
            bail!("SHA-256 校验失败: expected {expected_sha}, got {actual}");
        }

        let archive_path = archive_tmp.path().to_path_buf();
        let bin_tmp_path = bin_tmp.path().to_path_buf();
        let archive_kind = dl.archive.clone();
        let wanted_bin = dl.bin_name.clone();
        // Bounded extraction time; on timeout the blocking task may keep
        // running briefly but apply fails and nothing is installed.
        timeout(
            EXTRACT_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                extract_binary_from_file(&archive_path, &archive_kind, &wanted_bin, &bin_tmp_path)
            }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("内核解压超时（{} 秒）", EXTRACT_TIMEOUT.as_secs()))?
        .context("内核解压任务异常中止")??;
        drop(archive_tmp);

        let mut perms = tokio::fs::metadata(bin_tmp.path()).await?.permissions();
        perms.set_mode(0o755);
        tokio::fs::set_permissions(bin_tmp.path(), perms).await?;
        // Record the extracted binary's own hash (the spec hash covers
        // the archive) so later starts can re-verify the installed file.
        let bin_sha256 = hash_file_sha256(bin_tmp.path())?;
        rename_and_sync_dir(bin_tmp.path(), dest_bin).await?;
        bin_tmp.disarm();
        Ok((resolved_version, downloaded, bin_sha256, actual))
    }

    /// Ensure the pinned iperf3 binary is present under
    /// `<data_dir>/iperf3/` (isolated from kernels and from any
    /// system iperf3) and return its path. The panel-supplied
    /// download spec must agree with the compiled-in artifact pin
    /// for this architecture, and the file on disk is re-hashed
    /// against the pin on every call: a cached binary that was
    /// tampered with is re-downloaded, never executed. Downloads
    /// reuse the KernelDownload machinery (direct GitHub release
    /// asset, or the panel file cache when `panelTokens` is set,
    /// with no fallback between channels).
    pub async fn ensure_iperf3(&self, dl: &KernelDownload) -> Result<PathBuf> {
        use flyx_common::iperf::{iperf3_pinned_sha256, IPERF3_VERSION};
        let arch = go_arch_name();
        let pin = iperf3_pinned_sha256(arch).ok_or_else(|| {
            anyhow::anyhow!("当前架构 {arch} 无 iperf3 托管产物（仅 amd64/arm64），无法进行带宽测试")
        })?;
        if !dl.archive.trim().eq_ignore_ascii_case("raw") {
            bail!("iperf3 下载规格 archive 须为 raw，拒绝安装");
        }
        // The panel pin must equal the compiled-in pin: whoever
        // controls the panel/channel cannot substitute a binary by
        // supplying a matching hash for different content.
        match dl.sha256.get(arch) {
            Some(v) if v.trim().eq_ignore_ascii_case(pin) => {}
            _ => bail!(
                "iperf3 下载规格 SHA-256 与 agent 内置 pin 不一致（arch={arch}），拒绝下载/执行；请升级面板与 agent 到同一版本"
            ),
        }
        let data_dir = self
            .base_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.base_dir.clone());
        let dir = data_dir.join("iperf3");
        let dest = dir.join(format!("iperf3-{IPERF3_VERSION}"));
        if dest.is_file() {
            if let Ok(actual) = hash_file_sha256(&dest) {
                if actual.eq_ignore_ascii_case(pin) {
                    return Ok(dest);
                }
                warn!("cached iperf3 hash mismatch, re-downloading pinned artifact");
            }
        }
        tokio::fs::create_dir_all(&dir).await?;
        let mut perms = tokio::fs::metadata(&dir).await?.permissions();
        perms.set_mode(0o700);
        let _ = tokio::fs::set_permissions(&dir, perms).await;
        // ~260KB artifact; 16MB cap is generous headroom.
        self.install_binary(dl, IPERF3_VERSION, &dest, 16 * 1024 * 1024)
            .await
            .context("下载 iperf3 托管二进制失败")?;
        let actual = hash_file_sha256(&dest)?;
        if !actual.eq_ignore_ascii_case(pin) {
            let _ = tokio::fs::remove_file(&dest).await;
            bail!("iperf3 二进制 SHA-256 与内置 pin 不一致，已删除并拒绝执行");
        }
        info!(path = %dest.display(), "iperf3 pinned binary ready");
        Ok(dest)
    }
}


/// Returns a degradation note when the sing-box binary lacks
/// with_v2ray_api (block stripped from config.json), empty when
/// metering is intact. The binary hash was already re-verified by
/// the caller; `version` runs with the same privilege shaping as
/// the kernel itself.
async fn strip_singbox_v2ray_api_if_unsupported(
    k: &SupervisedKernel,
    kernel_ids: Option<(u32, u32)>,
) -> String {
    let config_path = k.dir.join("config.json");
    let Ok(raw) = std::fs::read_to_string(&config_path) else {
        return String::new();
    };
    let Ok(mut cfg) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return String::new();
    };
    if cfg
        .get("experimental")
        .and_then(|e| e.get("v2ray_api"))
        .is_none()
    {
        // Already stripped (or panel rendered none): metering is
        // degraded only if we were asked to meter.
        return if k.stats_users.is_empty() {
            String::new()
        } else {
            "sing-box 二进制不含 with_v2ray_api，per-user 计量不可用（官方构建限制）".into()
        };
    }
    if singbox_has_v2ray_api(&k.bin_path, &k.dir, kernel_ids).await {
        return String::new();
    }
    if let Some(exp) = cfg.get_mut("experimental").and_then(|e| e.as_object_mut()) {
        exp.remove("v2ray_api");
        if exp.is_empty() {
            if let Some(obj) = cfg.as_object_mut() {
                obj.remove("experimental");
            }
        }
    }
    match serde_json::to_string_pretty(&cfg) {
        Ok(text) => {
            if let Err(err) = crate::config::write_file_atomic(&config_path, text.as_bytes()) {
                warn!(%err, "failed to strip v2ray_api from sing-box config");
            }
        }
        Err(err) => warn!(%err, "failed to serialize stripped sing-box config"),
    }
    "sing-box 二进制不含 with_v2ray_api，per-user 计量不可用（官方构建限制）".into()
}

async fn singbox_has_v2ray_api(
    bin: &Path,
    dir: &Path,
    kernel_ids: Option<(u32, u32)>,
) -> bool {
    let env = vec![("PATH".to_string(), "/usr/sbin:/usr/bin:/sbin:/bin".to_string())];
    let mut child = match kernel_privs::spawn_child(
        "singbox",
        bin,
        dir,
        &["version".to_string()],
        &env,
        kernel_ids,
        true,
        false,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, "failed to prepare sing-box version probe command");
            return false;
        }
    };
    let stdout = child.stdout.take();
    let run = async {
        let mut out = Vec::new();
        if let Some(mut stdout) = stdout {
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        if out.len() >= 8192 {
                            break;
                        }
                    }
                }
            }
        }
        let _ = child.wait().await;
        parse_singbox_version_tags(&String::from_utf8_lossy(&out))
    };
    match timeout(Duration::from_secs(5), run).await {
        Ok(v) => v,
        Err(_) => {
            let _ = child.signal(libc::SIGKILL, true);
            let _ = child.signal(libc::SIGKILL, false);
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            false
        }
    }
}

/// `sing-box version` prints a `Tags: with_quic,with_utls,...` line.
fn parse_singbox_version_tags(output: &str) -> bool {
    output.lines().any(|line| {
        line.trim()
            .strip_prefix("Tags:")
            .map(|tags| tags.split(',').any(|t| t.trim() == "with_v2ray_api"))
            .unwrap_or(false)
    })
}

/// A kernel with no process specs and no args has nothing to run
/// (e.g. snell/mieru whose inbounds were all deleted but whose
/// persisted meta still says enabled). Starting the bare binary
/// crash-loops (snell picks a random port and exits), so such
/// kernels are treated as stopped everywhere.
fn kernel_has_work(kernel_type: &str, processes_empty: bool, args_empty: bool) -> bool {
    // xray/sing-box always render a config file and run with args;
    // snell/mieru run one process per inbound.
    if matches!(kernel_type, "snell" | "mieru") {
        !processes_empty
    } else {
        !(processes_empty && args_empty)
    }
}

/// Restart backoff: 5s doubling to 60s, then 300s once a kernel has
/// failed 10+ times in a row so a permanently broken config does
/// not churn CPU/logs forever. Stable uptime resets the counter.
fn restart_backoff_secs(consecutive_failures: u32) -> u64 {
    if consecutive_failures >= 10 {
        300
    } else {
        (5u64 << (consecutive_failures.saturating_sub(1).min(4))).min(60)
    }
}

/// Ownership/mode target for a kernel-dir repair. With a per-kernel
/// identity the tree is agent-owned with the kernel's gid and
/// 0750/0640 (0750 executables) — exactly what `prepare_permissions`
/// wants. AsAgent (no identity) it is agent uid/gid 0700/0600/0700.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KernelRepairPlan {
    owner_uid: u32,
    group_gid: u32,
    kernel_uid: u32,
    kernel_gid: u32,
    /// Agent egid: group of the sing-box acme store (0750) so the
    /// agent can read cert presence. The kernel gid (numeric
    /// per-kernel id, e.g. 61101) is NOT the flyx-kernel group the
    /// agent unit carries as SupplementaryGroups, so grouping acme
    /// by kernel gid would leave it unreadable.
    agent_gid: u32,
    dir_mode: u32,
    file_mode: u32,
    exec_mode: u32,
}

fn kernel_repair_plan(ids: Option<(u32, u32)>, euid: u32, egid: u32) -> KernelRepairPlan {
    match ids {
        Some((kernel_uid, kernel_gid)) => KernelRepairPlan {
            owner_uid: euid,
            group_gid: kernel_gid,
            kernel_uid,
            kernel_gid,
            agent_gid: egid,
            dir_mode: 0o750,
            file_mode: 0o640,
            exec_mode: 0o750,
        },
        None => KernelRepairPlan {
            owner_uid: euid,
            group_gid: egid,
            kernel_uid: euid,
            kernel_gid: egid,
            agent_gid: egid,
            dir_mode: 0o700,
            file_mode: 0o600,
            exec_mode: 0o700,
        },
    }
}

/// Only permission-shaped failures are eligible for the root repair:
/// EPERM/EACCES anywhere in the chain, or our own ownership/mode
/// messages (kernel-owned-but-too-wide carries no io error).
/// EROFS counts too: under ProtectSystem=strict a missing
/// `/run/mita` cannot be created inside the agent's mount
/// namespace, but the root daemon (outside it) can pre-create it.
/// Symlink/tampering refusals must never trigger a root chown.
fn is_permission_failure(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(io.raw_os_error(), Some(1) | Some(13) | Some(30))
            {
                return true;
            }
        }
    }
    let text = format!("{err:#}");
    [
        "chown 内核路径失败",
        "设置内核路径权限失败",
        "设置内核父目录权限失败",
        "权限",
        "过宽",
        "Operation not permitted",
        "Permission denied",
    ]
    .iter()
    .any(|marker| text.contains(marker))
        && !text.contains("符号链接")
}

/// Fixed-path gate for the root repair: only
/// `<data_dir>/kernels/<whitelisted-type>`, absolute, no traversal,
/// and neither the kernel dir nor its `kernels` parent may be a
/// symlink. Anything else is refused before a root daemon is even
/// spawned (the script re-checks all of this as root).
fn validate_kernel_dir_for_repair(dir: &Path, kernel_type: &str) -> Result<()> {
    if !SUPPORTED_KERNELS.contains(&kernel_type) {
        bail!("内核类型 {kernel_type} 不在白名单，拒绝自动修复权限");
    }
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || dir.file_name().is_none_or(|n| n != kernel_type)
        || dir
            .parent()
            .and_then(|p| p.file_name())
            .is_none_or(|n| n != "kernels")
        || dir.to_string_lossy().chars().any(|c| c.is_control())
    {
        bail!(
            "内核目录 {} 不是固定的 <数据目录>/kernels/{kernel_type} 路径，拒绝自动修复权限",
            dir.display()
        );
    }
    for path in [dir, dir.parent().unwrap()] {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("检查内核目录失败: {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "内核目录 {} 不是真实目录（可能是符号链接重定向），拒绝自动修复权限",
                path.display()
            );
        }
    }
    Ok(())
}

/// Root repair script for a kernel dir tree. Args (argv only):
/// dir owner_uid group_gid kernel_uid kernel_gid dir_mode file_mode
/// exec_mode agent_gid (modes as octal text). Re-validates the path and
/// whitelist as root, refuses any symlink in the tree (including the
/// `acme` subtree), re-checking before every mutating pass so a link
/// planted mid-repair aborts before the next chown/chmod, normalizes
/// the sing-box `acme` store separately (kernel-owned; dirs/certs
/// group=agent egid 0750/0640 for presence checks, keys 0600),
/// pre-creates/normalizes the mieru `/run/mita` socket dir
/// (kernel-owned 0755; tmpfs, so missing is normal after reboot),
/// ownership/modes, makes the two ancestors traverse-only (0711,
/// same as prepare_permissions), then verifies the result.
pub(crate) const KERNEL_REPAIR_SCRIPT: &str = r#"
dir="$1"; owner="$2"; group="$3"; kuser="$4"; kgroup="$5"
dmode="$6"; fmode="$7"; emode="$8"; agroup="$9"
for n in "$owner" "$group" "$kuser" "$kgroup" "$agroup"; do
  case "$n" in ''|*[!0-9]*) exit 20;; esac
done
case "$dmode" in 700|750) ;; *) exit 21;; esac
case "$fmode" in 600|640) ;; *) exit 21;; esac
case "$emode" in 700|750) ;; *) exit 21;; esac
case "$dir" in /*) ;; *) exit 22;; esac
case "$dir" in */../*|*/..) exit 22;; esac
base=$(basename "$dir")
case "$base" in xray|singbox|snell|mieru) ;; *) exit 23;; esac
parent=$(dirname "$dir")
[ "$(basename "$parent")" = "kernels" ] || exit 23
# Any symlink in the whole tree, acme subtree included, is
# tampering: refuse. find never follows links (default -P), so a
# link is reported as -type l without descending into its target;
# the acme root itself is covered the same way. This runs before
# every mutating pass below (and before the ancestor chmod and
# before success is reported), so a link planted after an earlier
# pass aborts the repair before the next chown/chmod instead of
# only being caught by a one-time pre-check. It narrows, but
# cannot eliminate, the race inside a single pass: batched {}
# paths are resolved when chown/chmod exec, so a path swapped for
# a link mid-pass can still be followed by chmod (chown -h below
# at least never follows the final component), and a swapped
# intermediate directory component resolves through the link.
# Closing that fully needs an fd-relative helper, not shell.
# A failed scan also fails closed (exit 25, same as a found link).
check_no_symlinks() {
  [ -d "$dir" ] && [ ! -L "$dir" ] || exit 24
  [ -d "$parent" ] && [ ! -L "$parent" ] || exit 24
  links=$(find "$dir" -type l -print) || exit 25
  [ -z "$links" ] || exit 25
}
check_no_symlinks
find "$dir" -path "$dir/acme" -prune -o -type d \
  -exec chown -h "$owner:$group" {} + -exec chmod "$dmode" {} + || exit 26
check_no_symlinks
find "$dir" -path "$dir/acme" -prune -o -type f -perm /111 \
  -exec chown -h "$owner:$group" {} + -exec chmod "$emode" {} + || exit 27
check_no_symlinks
find "$dir" -path "$dir/acme" -prune -o -type f ! -perm /111 \
  -exec chown -h "$owner:$group" {} + -exec chmod "$fmode" {} + || exit 28
# ACME store: contents stay kernel-owned; dirs and public certs
# get group=$agroup (agent egid) 750/640 so the agent can inspect
# cert presence (kernel gid is not a group the agent belongs to).
# Private keys / account files stay 600. The whole-tree symlink
# re-check above already covers this subtree; -type d/-type f
# never match a symlink itself either. A missing acme dir is
# created here (sing-box only) so the retry does not create it
# agent-owned and then fail chown without CAP_CHOWN; a symlinked
# acme is left for check_no_symlinks to refuse.
if [ "$base" = singbox ] && [ ! -e "$dir/acme" ] && [ ! -L "$dir/acme" ]; then
  check_no_symlinks
  mkdir "$dir/acme" || exit 29
fi
if [ -d "$dir/acme" ] && [ ! -L "$dir/acme" ]; then
  check_no_symlinks
  find "$dir/acme" -type d -exec chown -h "$kuser:$agroup" {} + -exec chmod "$dmode" {} + || exit 29
  check_no_symlinks
  find "$dir/acme" -type f -name '*.crt' -exec chown -h "$kuser:$agroup" {} + -exec chmod "$fmode" {} + || exit 29
  check_no_symlinks
  find "$dir/acme" -type f ! -name '*.crt' -exec chown -h "$kuser:$kgroup" {} + -exec chmod 600 {} + || exit 29
fi
# mita RPC socket dir: same trap as acme, one level further out.
# /run is tmpfs, so a missing /run/mita is the normal post-reboot
# state when tmpfiles did not run; an agent without CAP_CHOWN
# (capability-restricted root, or flyx-agent) that creates it
# itself then cannot chown it to the kernel uid and mieru never
# starts. Pre-create/normalize it here as root (fixed path only,
# symlink/non-dir refused, contents untouched — stale sockets are
# mita's to unlink).
if [ "$base" = mieru ]; then
  if [ -L /run/mita ]; then exit 35; fi
  if [ ! -e /run/mita ]; then
    check_no_symlinks
    mkdir /run/mita || exit 35
  fi
  [ -d /run/mita ] && [ ! -L /run/mita ] || exit 35
  check_no_symlinks
  chown -h "$kuser:$kgroup" /run/mita || exit 35
  chmod 755 /run/mita || exit 35
fi
check_no_symlinks
# Ancestors traverse-only, mirroring prepare_permissions; never
# touch shallow paths (depth guard keeps / and /var out).
case "$dir" in
  /*/*/*/*)
    grand=$(dirname "$parent")
    if [ ! -L "$parent" ]; then chmod 711 "$parent" || exit 30; fi
    if [ "$grand" != "/" ] && [ ! -L "$grand" ]; then chmod 711 "$grand" || exit 30; fi
    ;;
esac
# Verify ownership and modes actually landed.
if find "$dir" -path "$dir/acme" -prune -o \( -type d -o -type f \) \
     \( ! -uid "$owner" -o ! -gid "$group" \) -print | grep -q .; then
  exit 31
fi
if find "$dir" -path "$dir/acme" -prune -o -type d ! -perm "$dmode" -print | grep -q .; then
  exit 32
fi
if find "$dir" -path "$dir/acme" -prune -o -type f -perm /111 ! -perm "$emode" -print | grep -q .; then
  exit 33
fi
if find "$dir" -path "$dir/acme" -prune -o -type f ! -perm /111 ! -perm "$fmode" -print | grep -q .; then
  exit 34
fi
# Success means no symlink anywhere in the tree at the end either
# (e.g. one planted during the ancestor chmod / verify above).
check_no_symlinks
exit 0
"#;

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Manual equivalent of the repair script, shown when the root
/// helper is unavailable so the operator can fix it in one paste.
/// Same symlink caliber as KERNEL_REPAIR_SCRIPT: the kernel dir
/// and its `kernels` parent must be real directories and the
/// whole tree (acme subtree included) must contain no symlink,
/// re-checked immediately before every mutating pass so a link
/// planted mid-repair aborts before the next chown/chmod, and
/// every chown is `-h` so a path swapped for a link mid-pass does
/// not change its target's ownership. Fail-closed `&&` chain in a
/// subshell (the helper function does not leak into the
/// operator's shell); a missing `acme` dir is created for
/// sing-box and a missing `/run/mita` for mieru, like the script,
/// the two ancestors are made traverse-only (0711) like the
/// script — without that, an operator stuck on an ancestor mode
/// pastes the command, it "succeeds", and the start fails the
/// same way forever — and real failures are not masked.
fn kernel_root_fix_command(dir: &Path, plan: &KernelRepairPlan) -> String {
    let d = shell_quote(&dir.to_string_lossy());
    let p = shell_quote(&dir.parent().unwrap_or(dir).to_string_lossy());
    let mkdir_acme = if dir.file_name().is_some_and(|n| n == "singbox") {
        format!(
            "if [ ! -e {d}/acme ] && [ ! -L {d}/acme ]; then check_no_symlinks && mkdir {d}/acme; fi && "
        )
    } else {
        String::new()
    };
    let fix_mita = if dir.file_name().is_some_and(|n| n == "mieru") {
        format!(
            " && [ ! -L /run/mita ] && \
             if [ ! -e /run/mita ]; then check_no_symlinks && mkdir /run/mita; fi && \
             [ -d /run/mita ] && [ ! -L /run/mita ] && \
             check_no_symlinks && chown -h {ku}:{kg} /run/mita && chmod 755 /run/mita",
            ku = plan.kernel_uid,
            kg = plan.kernel_gid,
        )
    } else {
        String::new()
    };
    format!(
        "( check_no_symlinks() {{ [ -d {d} ] && [ ! -L {d} ] && [ -d {p} ] && [ ! -L {p} ] \
         && links=$(find {d} -type l -print) && [ -z \"$links\" ]; }}; \
         check_no_symlinks && find {d} -path {d}/acme -prune -o -type d -exec chown -h {o}:{g} {{}} + -exec chmod {dm:o} {{}} + && \
         check_no_symlinks && find {d} -path {d}/acme -prune -o -type f -perm /111 -exec chown -h {o}:{g} {{}} + -exec chmod {em:o} {{}} + && \
         check_no_symlinks && find {d} -path {d}/acme -prune -o -type f ! -perm /111 -exec chown -h {o}:{g} {{}} + -exec chmod {fm:o} {{}} + && \
         {mkdir_acme}\
         if [ -d {d}/acme ] && [ ! -L {d}/acme ]; then \
         check_no_symlinks && find {d}/acme -type d -exec chown -h {ku}:{ag} {{}} + -exec chmod {dm:o} {{}} + && \
         check_no_symlinks && find {d}/acme -type f -name '*.crt' -exec chown -h {ku}:{ag} {{}} + -exec chmod {fm:o} {{}} + && \
         check_no_symlinks && find {d}/acme -type f ! -name '*.crt' -exec chown -h {ku}:{kg} {{}} + -exec chmod 600 {{}} +; \
         fi{fix_mita} && check_no_symlinks && \
         case {d} in /*/*/*/*) grand=$(dirname {p}); \
         if [ ! -L {p} ]; then chmod 711 {p}; fi && \
         if [ \"$grand\" != / ] && [ ! -L \"$grand\" ]; then chmod 711 \"$grand\"; fi ;; esac )",
        o = plan.owner_uid,
        g = plan.group_gid,
        ku = plan.kernel_uid,
        kg = plan.kernel_gid,
        ag = plan.agent_gid,
        dm = plan.dir_mode,
        fm = plan.file_mode,
        em = plan.exec_mode,
    )
}

/// Repair a kernel dir tree via the shared root daemon. Path and
/// ids are derived locally (fixed layout + process/kernel identity)
/// and passed as argv; nothing comes from the panel.
fn repair_kernel_dir_permissions(
    dir: &Path,
    kernel_type: &str,
    plan: &KernelRepairPlan,
) -> Result<()> {
    validate_kernel_dir_for_repair(dir, kernel_type)?;
    let args: Vec<String> = vec![
        dir.to_string_lossy().into_owned(),
        plan.owner_uid.to_string(),
        plan.group_gid.to_string(),
        plan.kernel_uid.to_string(),
        plan.kernel_gid.to_string(),
        format!("{:o}", plan.dir_mode),
        format!("{:o}", plan.file_mode),
        format!("{:o}", plan.exec_mode),
        plan.agent_gid.to_string(),
    ];
    crate::root_helper::run_root_op_wait(
        crate::root_helper::RootOp::KernelRepair,
        &format!("flyx-kernel-perm-{kernel_type}"),
        &args,
        Duration::from_secs(60),
    )
}

/// Prepare kernel-dir permissions, auto-repairing via the root
/// helper when the failure is permission-shaped (root-era ownership
/// or over-wide modes a non-root agent cannot chown/chmod back).
/// `prepare` is the local attempt (prepare_permissions + writable
/// dirs); after a successful repair it is retried. Up to two
/// repairs run: the first attempt can fail in the tree walk before
/// `ensure_acme_writable_dir` ever creates a missing `acme` dir, so
/// the repair (which now pre-creates it for sing-box, but a state
/// change between repair and retry can still surface a new
/// permission failure on the retry) must not be the only chance —
/// a capability-restricted root agent without CAP_CHOWN cannot
/// chown the freshly created acme dir itself. When the helper is
/// unavailable the original error is kept and a root fix command
/// is appended.
fn prepare_with_root_repair<F>(
    dir: &Path,
    kernel_type: &str,
    ids: Option<(u32, u32)>,
    prepare: F,
) -> Result<()>
where
    F: FnMut() -> Result<()>,
{
    #[cfg(unix)]
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    #[cfg(not(unix))]
    let (euid, egid) = (0, 0);
    let plan = kernel_repair_plan(ids, euid, egid);
    prepare_with_repair_fn(dir, kernel_type, &plan, prepare, |plan| {
        repair_kernel_dir_permissions(dir, kernel_type, plan)
    })
}

fn prepare_with_repair_fn<F, R>(
    dir: &Path,
    kernel_type: &str,
    plan: &KernelRepairPlan,
    mut prepare: F,
    mut repair: R,
) -> Result<()>
where
    F: FnMut() -> Result<()>,
    R: FnMut(&KernelRepairPlan) -> Result<()>,
{
    let mut first: Option<anyhow::Error> = None;
    for attempt in 0..=2 {
        match prepare() {
            Ok(()) => return Ok(()),
            Err(e) => {
                if !is_permission_failure(&e) {
                    return Err(e);
                }
                if first.is_none() {
                    first = Some(anyhow::anyhow!("{e:#}"));
                }
                if attempt == 2 {
                    return Err(anyhow::anyhow!(
                        "内核目录权限已自动修复但仍无法准备启动：{e:#}（首次失败：{:#}）",
                        first.as_ref().unwrap()
                    ));
                }
                match repair(plan) {
                    Ok(()) => {
                        warn!(
                            kernel = %kernel_type,
                            dir = %dir.display(),
                            attempt = attempt + 1,
                            "kernel dir permissions auto-repaired via root daemon; retrying start"
                        );
                    }
                    Err(helper) => {
                        return Err(anyhow::anyhow!(
                            "{e:#}；自动修复不可用（{helper:#}）。请以 root 执行：{}",
                            kernel_root_fix_command(dir, plan)
                        ));
                    }
                }
            }
        }
    }
    unreachable!("prepare loop returns on every path")
}

/// A kernel-writable dir is usable as-is when the kernel uid owns
/// it with owner rwx and a mode no broader than desired (no
/// special bits), whatever group it carries. Group/mode exactness
/// (acme: agent egid + 0750) only serves the agent's cert-presence
/// inspection, which already degrades to Unknown instead of a
/// false "unissued" report when unreadable — it must never block
/// the kernel start on a capability-restricted agent (root without
/// CAP_CHOWN/CAP_FOWNER) that cannot chown/chmod a legacy
/// kernel:kernel 0700 store into the exact shape. Migration to
/// the exact shape still happens whenever chown/chmod succeed.
fn writable_dir_usable(uid: u32, mode: u32, ids: Option<(u32, u32)>, desired_mode: u32) -> bool {
    let Some((kernel_uid, _)) = ids else {
        return false;
    };
    uid == kernel_uid
        && mode & 0o700 == 0o700
        && kernel_privs::mode_within(mode, desired_mode)
}

/// Create a kernel-writable directory (sing-box ACME store, mita
/// run dir) without ever following a symlink. The kernel uid owns
/// the contents, so a compromised kernel (or a pre-planted link in
/// a restored data dir) could otherwise point `acme` at e.g.
/// `/etc/flyx-agent` and have the agent's chown/chmod — and the
/// kernel's own cert writes — land outside the kernel dir.
/// Fail closed: a symlinked/non-directory path refuses the start.
///
/// `ids` is (owner, group). `exact_mode` requires the mode to match
/// exactly (acme: agent group-read must actually be present, a
/// legacy 0700 must be migrated); otherwise a kernel-owned mode no
/// broader than desired is accepted as-is (mita run dir). Either
/// way, a usable kernel-owned dir (see `writable_dir_usable`) is
/// accepted when chown/chmod are denied (no CAP_CHOWN/CAP_FOWNER).
fn ensure_kernel_writable_dir(
    dir: &Path,
    ids: Option<(u32, u32)>,
    mode: u32,
    exact_mode: bool,
) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "{} 不是真实目录（可能是符号链接重定向），拒绝启动内核；请检查并移除后重试",
                    dir.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(dir)
                .with_context(|| format!("创建目录失败: {}", dir.display()))?;
            // Re-check after creation: what we made must be a real
            // directory, not something swapped in concurrently.
            let meta = std::fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!("{} 创建后不是真实目录，拒绝启动内核", dir.display());
            }
        }
        Err(e) => {
            return Err(e).with_context(|| format!("检查目录失败: {}", dir.display()));
        }
    }
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir)?;
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let current_mode = meta.permissions().mode() & 0o7777;
    // Usable kernel-owned state is accepted when the exact-shape
    // migration is denied; checked against a fresh stat at each
    // failure point, never assumed from the pre-chown snapshot.
    let usable_now = |dir: &Path| -> bool {
        std::fs::symlink_metadata(dir).is_ok_and(|m| {
            m.is_dir()
                && !m.file_type().is_symlink()
                && writable_dir_usable(m.uid(), m.permissions().mode() & 0o7777, ids, mode)
        })
    };
    if let Some((uid, gid)) = ids {
        if meta.uid() != uid || meta.gid() != gid {
            if let Err(e) = chown(dir, Some(uid), Some(gid)) {
                // EPERM (no CAP_CHOWN) does not reliably map to
                // ErrorKind::PermissionDenied; check the raw errno.
                if matches!(e.raw_os_error(), Some(1) | Some(13)) && usable_now(dir) {
                    warn!(
                        dir = %dir.display(),
                        uid = meta.uid(),
                        gid = meta.gid(),
                        mode = format!("{:o}", current_mode),
                        "kernel-writable dir already usable; accepting without chown (no CAP_CHOWN)"
                    );
                    return Ok(());
                }
                return Err(e).with_context(|| format!("chown {} 失败", dir.display()));
            }
        }
    }
    if current_mode != mode {
        // Kernel-owned with a mode no broader than desired: the
        // agent cannot chmod it and does not need to (non-exact).
        let kernel_owned = ids.is_some_and(|(uid, gid)| meta.uid() == uid && meta.gid() == gid);
        if !exact_mode && kernel_owned && kernel_privs::mode_within(current_mode, mode) {
            return Ok(());
        }
        match std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)) {
            Ok(()) => {}
            Err(e) if matches!(e.raw_os_error(), Some(1) | Some(13)) => {
                // Not the owner (kernel uid owns it) and no
                // CAP_FOWNER: with CAP_CHOWN the agent can take
                // ownership, chmod, and hand it back. Without
                // CAP_CHOWN a usable dir is accepted as-is; only a
                // genuinely unusable one fails into root repair.
                if usable_now(dir) {
                    warn!(
                        dir = %dir.display(),
                        mode = format!("{:o}", current_mode),
                        "kernel-writable dir already usable; accepting without chmod (no CAP_FOWNER/CAP_CHOWN)"
                    );
                    return Ok(());
                }
                let Some((uid, gid)) = ids.filter(|(uid, _)| *uid != euid) else {
                    return Err(e).with_context(|| format!("设置 {} 权限失败", dir.display()));
                };
                chown(dir, Some(euid), Some(egid))
                    .with_context(|| format!("chown {} 失败", dir.display()))?;
                let chmod = std::fs::set_permissions(
                    dir,
                    std::fs::Permissions::from_mode(mode),
                );
                // Always hand ownership back, even if chmod failed.
                chown(dir, Some(uid), Some(gid))
                    .with_context(|| format!("chown {} 失败", dir.display()))?;
                chmod.with_context(|| format!("设置 {} 权限失败", dir.display()))?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("设置 {} 权限失败", dir.display()));
            }
        }
    }
    Ok(())
}

/// sing-box ACME store: kernel uid owns it (writes certs), group is
/// the agent egid with 0750 so the agent can inspect cert presence.
/// Grouping by the kernel gid would not help: that is a numeric
/// per-kernel id (e.g. 61101), not the flyx-kernel supplementary
/// group in the agent unit, and the agent has no CAP_DAC_OVERRIDE.
/// Private keys inside stay 0600 (kernel-created / repair script).
/// AsAgent (no drop) the agent itself is the kernel: plain 0700.
fn ensure_acme_writable_dir(dir: &Path, kernel_ids: Option<(u32, u32)>) -> Result<()> {
    match kernel_ids {
        Some((kernel_uid, _kernel_gid)) => {
            let egid = unsafe { libc::getegid() };
            ensure_kernel_writable_dir(dir, Some((kernel_uid, egid)), 0o750, true)?;
        }
        None => ensure_kernel_writable_dir(dir, None, 0o700, false)?,
    }
    // The subtree must be normalized too, not just the top dir:
    // walk_permissions skips acme entirely, so a recursive chown
    // outside the agent (the v4.1.16 one-click migration script
    // chowned the whole data dir to flyx-agent) left certs/keys
    // agent-owned 0600 — the kernel uid could not read its own
    // private key and the TLS inbound never came up, while the
    // top dir looked correct. Self-heal contents here; a denied
    // chown/chmod is permission-shaped and triggers root repair,
    // whose script applies the same acme shape.
    normalize_acme_tree(dir, kernel_ids)
}

/// Desired (uid, gid, mode) for one acme entry — the same shape
/// KERNEL_REPAIR_SCRIPT applies: dirs and certs kernel-owned,
/// agent-group readable (cert-presence inspection); private keys
/// and everything else kernel-owned 0600. AsAgent the agent is
/// the kernel: plain 0700/0600.
fn acme_entry_target(
    is_dir: bool,
    is_crt: bool,
    kernel_ids: Option<(u32, u32)>,
    euid: u32,
    egid: u32,
) -> (u32, u32, u32) {
    match kernel_ids {
        Some((kernel_uid, kernel_gid)) => {
            if is_dir {
                (kernel_uid, egid, 0o750)
            } else if is_crt {
                (kernel_uid, egid, 0o640)
            } else {
                (kernel_uid, kernel_gid, 0o600)
            }
        }
        None => {
            if is_dir {
                (euid, egid, 0o700)
            } else {
                (euid, egid, 0o600)
            }
        }
    }
}

fn normalize_acme_tree(dir: &Path, kernel_ids: Option<(u32, u32)>) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let c_dir = CString::new(dir.as_os_str().as_bytes())
        .with_context(|| format!("非法路径 {}", dir.display()))?;
    let raw_fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            warn!(
                dir = %dir.display(),
                "acme dir not readable by agent; accepting subtree as-is"
            );
            return Ok(());
        }
        if e.raw_os_error() == Some(libc::ELOOP) {
            bail!(
                "内核路径 {} 是符号链接，拒绝启动内核；请检查并移除后重试",
                dir.display()
            );
        }
        return Err(e).with_context(|| format!("打开 {} 失败", dir.display()));
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    normalize_acme_dirfd(dir_fd.as_raw_fd(), dir, kernel_ids, euid, egid)
}

/// TOCTOU-safe fd-relative ACME tree normalization: opens each child via
/// `openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` and applies
/// `fchmod`/`fchown` strictly on the opened descriptor so a compromised
/// kernel cannot swap intermediate directories or leaf files to symlinks.
fn normalize_acme_dirfd(
    dirfd: libc::c_int,
    display_dir: &Path,
    kernel_ids: Option<(u32, u32)>,
    euid: u32,
    egid: u32,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    // Dup dirfd for fdopendir (which takes ownership of its fd).
    let dup_fd = unsafe { libc::fcntl(dirfd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("复制目录描述符失败 {}", display_dir.display()));
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(e).with_context(|| format!("读取目录失败 {}", display_dir.display()));
    }
    let mut names: Vec<CString> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dir_ptr) };
        if ent.is_null() {
            break;
        }
        let cname = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if let Ok(cs) = CString::new(bytes) {
            names.push(cs);
        }
    }
    unsafe { libc::closedir(dir_ptr) };

    for name in names {
        let os_name = std::ffi::OsStr::from_bytes(name.as_bytes());
        let child_path = display_dir.join(os_name);
        let child_raw = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if child_raw < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "内核路径 {} 是符号链接，拒绝启动内核；请检查并移除后重试",
                    child_path.display()
                );
            }
            if e.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                // Kernel-owned 0600 private key unreadable by agent:
                // check lstat via fstatat(AT_SYMLINK_NOFOLLOW) to verify
                // it is not a symlink and already kernel-owned with safe mode.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(dirfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                } == 0
                {
                    let ftype = st.st_mode & libc::S_IFMT;
                    if ftype == libc::S_IFLNK {
                        bail!(
                            "内核路径 {} 是符号链接，拒绝启动内核；请检查并移除后重试",
                            child_path.display()
                        );
                    }
                    let is_dir = ftype == libc::S_IFDIR;
                    let is_crt = child_path.extension().is_some_and(|ex| ex == "crt");
                    let (uid, _gid, mode) =
                        acme_entry_target(is_dir, is_crt, kernel_ids, euid, egid);
                    if st.st_uid == uid && kernel_privs::mode_within(st.st_mode, mode) {
                        continue;
                    }
                }
            }
            return Err(e).with_context(|| format!("打开 {} 失败", child_path.display()));
        }
        let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(child_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("fstat {} 失败", child_path.display()));
        }
        let ftype = st.st_mode & libc::S_IFMT;
        let is_dir = ftype == libc::S_IFDIR;
        let is_file = ftype == libc::S_IFREG;
        if !is_dir && !is_file {
            continue;
        }
        let is_crt = child_path.extension().is_some_and(|ex| ex == "crt");
        let (uid, gid, mode) = acme_entry_target(is_dir, is_crt, kernel_ids, euid, egid);
        let usable = st.st_uid == uid
            && kernel_privs::mode_within(st.st_mode, mode)
            && (!is_dir || st.st_mode & 0o700 == 0o700);
        if st.st_mode & 0o7777 != mode {
            if unsafe { libc::fchmod(child_fd.as_raw_fd(), mode as libc::mode_t) } != 0 {
                let e = std::io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(1) | Some(13)) && usable {
                    warn!(
                        path = %child_path.display(),
                        "acme entry already usable; accepting without fchmod (no CAP_FOWNER)"
                    );
                } else {
                    return Err(e)
                        .with_context(|| format!("设置 {} 权限失败", child_path.display()));
                }
            }
        }
        if st.st_uid != uid || st.st_gid != gid {
            if unsafe { libc::fchown(child_fd.as_raw_fd(), uid, gid) } != 0 {
                let e = std::io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(1) | Some(13)) && usable {
                    warn!(
                        path = %child_path.display(),
                        "acme entry already usable; accepting without fchown (no CAP_CHOWN)"
                    );
                } else {
                    return Err(e)
                        .with_context(|| format!("fchown {} 失败", child_path.display()));
                }
            }
        }
        if is_dir {
            normalize_acme_dirfd(child_fd.as_raw_fd(), &child_path, kernel_ids, euid, egid)?;
        }
    }
    Ok(())
}


/// Extract the config file name from a validated `run -c <cfg>` /
/// `-c <cfg>` arg shape for check construction.
fn check_config_name(args: &[String], ktype: &str) -> Result<String> {
    let shape: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let cfg = match shape.as_slice() {
        ["run", "-c", cfg] => *cfg,
        ["-c", cfg] => *cfg,
        _ => bail!("内核 {ktype} 参数形态无法校验: {args:?}，拒绝切换"),
    };
    if !is_safe_name(cfg) {
        bail!("内核 {ktype} 配置文件名非法: {cfg}，拒绝切换");
    }
    Ok(cfg.to_string())
}

// ─── Staged apply: check-before-swap + one-generation rollback ───
//
// A kernel apply never overwrites the live binary/config in place
// any more. The new binary (hash-verified at download), extras,
// geodata and config files land in `.flyx-staging/` inside the
// kernel dir; the new binary then validates the new config
// (xray `run -test -c`, sing-box `check -c`; snell/mita have no
// offline check command upstream — `mita apply config` is an RPC
// to the running daemon and mutates it — so they get a trial-start
// probe on a loopback ephemeral port with every other config line
// verbatim). Only after the check passes is the previous
// binary+config+meta trio snapshotted to `.flyx-prev/` (exactly
// one generation, hardlinks where possible) and the staged files
// swapped in, meta last with `pending_start` set. A start/settle
// failure rolls back to the trio once and reports it; a check
// failure never stops the old process. Everything lives inside
// the kernel dir, so the ownership/mode shaping (per-kernel uid,
// non-root flyx-agent, capability-restricted root) is exactly the
// one `prepare_permissions` already applies to the live files.

const STAGING_DIR_NAME: &str = ".flyx-staging";
const PREV_DIR_NAME: &str = ".flyx-prev";
const PREV_NEW_DIR_NAME: &str = ".flyx-prev.new";
const PREV_OLD_DIR_NAME: &str = ".flyx-prev.old";
/// Per check-command bound. Config checks are local parses; the
/// generous bound covers sing-box remote rule-set loading.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// Trial-start probe: how long a snell/mita probe process must
/// stay alive to count as "config accepted".
const PROBE_ALIVE: Duration = Duration::from_millis(900);
/// Post-swap settle window in apply: a kernel that dies inside it
/// (bind failure, removed-field rejection at init, ...) triggers
/// the one-shot rollback instead of a crash loop under supervise.
const APPLY_SETTLE: Duration = Duration::from_millis(1200);
const ROLLBACK_SETTLE: Duration = Duration::from_millis(600);
const CHECK_OUTPUT_CAP: usize = 64 * 1024;

fn staging_dir(kdir: &Path) -> PathBuf {
    kdir.join(STAGING_DIR_NAME)
}
fn prev_dir(kdir: &Path) -> PathBuf {
    kdir.join(PREV_DIR_NAME)
}

/// Remove a staging/prev scratch path without following symlinks.
fn remove_scratch_path(path: &Path) {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            let _ = std::fs::remove_dir_all(path);
        }
        Ok(_) => {
            let _ = std::fs::remove_file(path);
        }
        Err(_) => {}
    }
}

/// Sweep crash residue under the apply lock: a leftover staging
/// dir (contains config copies with credentials) must not linger,
/// and a prev rotation interrupted between renames recovers the
/// old generation instead of losing the rollback trio.
fn sweep_staged_scratch(kdir: &Path) {
    let prev = prev_dir(kdir);
    let prev_old = kdir.join(PREV_OLD_DIR_NAME);
    if !prev.exists() && prev_old.exists() {
        let _ = std::fs::rename(&prev_old, &prev);
    }
    remove_scratch_path(&staging_dir(kdir));
    remove_scratch_path(&kdir.join(PREV_NEW_DIR_NAME));
    if prev.exists() {
        remove_scratch_path(&prev_old);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrevEntry {
    name: String,
    present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrevManifest {
    entries: Vec<PrevEntry>,
    meta_present: bool,
    #[serde(default)]
    version: String,
    #[serde(default)]
    config_hash: String,
}

fn read_prev_manifest(kdir: &Path) -> Option<PrevManifest> {
    let raw = std::fs::read_to_string(prev_dir(kdir).join("manifest.json")).ok()?;
    let manifest: PrevManifest = serde_json::from_str(&raw).ok()?;
    // A tampered manifest must never point the restore outside
    // the kernel dir or at meta.json itself.
    if manifest
        .entries
        .iter()
        .any(|e| !is_safe_rel_path(&e.name) || e.name == "meta.json")
    {
        return None;
    }
    Some(manifest)
}

fn copy_preserve_mode(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mode = std::fs::metadata(src)?.permissions().mode() & 0o777;
    std::fs::copy(src, dst)?;
    std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Hardlink first: zero-copy and the live name is only ever
    // replaced by rename, so the snapshot inode stays intact.
    // protected_hardlinks / cross-device / ownership can refuse;
    // a plain copy is the fallback (needs read permission).
    if std::fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    let mode = std::fs::metadata(src)?.permissions().mode() & 0o777;
    std::fs::copy(src, dst)?;
    std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Snapshot the current binary+config+meta trio into `.flyx-prev`
/// (one generation; the previous generation is discarded only
/// after the new snapshot is complete). `names` is every relative
/// path the swap may create/overwrite/delete, so rollback also
/// removes files the new apply added and restores files it
/// deleted. Failure leaves the old prev untouched; the caller
/// decides whether to proceed without rollback (honest degrade)
/// and must then not use the stale generation.
fn snapshot_prev(kdir: &Path, names: &[String], old_meta: &PersistedKernelMeta) -> Result<PrevManifest> {
    let prev_new = kdir.join(PREV_NEW_DIR_NAME);
    remove_scratch_path(&prev_new);
    std::fs::create_dir_all(&prev_new)
        .with_context(|| format!("创建上一版快照目录失败: {}", prev_new.display()))?;
    let build = (|| -> Result<PrevManifest> {
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            if !is_safe_rel_path(name) || name == "meta.json" {
                bail!("快照文件名非法: {name}");
            }
            let src = kdir.join(name);
            match std::fs::symlink_metadata(&src) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    bail!("内核文件 {name} 是符号链接，拒绝快照/切换")
                }
                Ok(meta) if meta.is_file() => {
                    // Config-sized files are copied: a hardlinked
                    // snapshot would be corrupted by any in-place
                    // write to the live file. Only large
                    // binaries/geodata take the hardlink path
                    // (the swap itself is rename-only).
                    let dst = prev_new.join(name);
                    let result = if meta.len() > 4 * 1024 * 1024 {
                        link_or_copy(&src, &dst)
                    } else {
                        copy_preserve_mode(&src, &dst)
                    };
                    result.with_context(|| format!("快照内核文件 {name} 失败"))?;
                    entries.push(PrevEntry {
                        name: name.clone(),
                        present: true,
                    });
                }
                Ok(_) => bail!("内核路径 {name} 不是普通文件，拒绝快照/切换"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    entries.push(PrevEntry {
                        name: name.clone(),
                        present: false,
                    });
                }
                Err(e) => return Err(e).with_context(|| format!("读取内核文件 {name} 状态失败")),
            }
        }
        let meta_src = kdir.join("meta.json");
        let meta_present = meta_src.is_file() && !meta_src.is_symlink();
        if meta_present {
            // Copy, not link: meta is small and must survive even
            // an in-place edit of the live file.
            let bytes = std::fs::read(&meta_src).context("快照 meta.json 失败")?;
            crate::config::write_file_atomic(&prev_new.join("meta.json"), &bytes)
                .context("写入快照 meta.json 失败")?;
        }
        let manifest = PrevManifest {
            entries,
            meta_present,
            version: old_meta.installed_version.clone(),
            config_hash: old_meta.config_hash.clone(),
        };
        crate::config::write_file_atomic(
            &prev_new.join("manifest.json"),
            &serde_json::to_vec_pretty(&manifest).context("序列化快照 manifest 失败")?,
        )
        .context("写入快照 manifest 失败")?;
        Ok(manifest)
    })();
    let manifest = match build {
        Ok(m) => m,
        Err(e) => {
            remove_scratch_path(&prev_new);
            return Err(e);
        }
    };
    // Rotate generations: prev -> prev.old, prev.new -> prev,
    // then drop prev.old. A crash mid-rotation is recovered by
    // sweep_staged_scratch (prev.old restored when prev missing).
    let prev = prev_dir(kdir);
    let prev_old = kdir.join(PREV_OLD_DIR_NAME);
    remove_scratch_path(&prev_old);
    if prev.exists() {
        std::fs::rename(&prev, &prev_old).context("轮换上一版快照失败")?;
    }
    if let Err(e) = std::fs::rename(&prev_new, &prev) {
        if prev_old.exists() && !prev.exists() {
            let _ = std::fs::rename(&prev_old, &prev);
        }
        remove_scratch_path(&prev_new);
        return Err(e).context("安装上一版快照失败");
    }
    remove_scratch_path(&prev_old);
    Ok(manifest)
}

/// Restore the `.flyx-prev` trio over the live files. The prev
/// generation is kept (copied, not moved) so a failed rollback
/// start can be retried/inspected; the next successful apply
/// snapshots afresh. Returns the restored meta (default when the
/// snapshot predates any install).
fn restore_prev(kdir: &Path, manifest: &PrevManifest) -> Result<PersistedKernelMeta> {
    let prev = prev_dir(kdir);
    for entry in &manifest.entries {
        let dest = kdir.join(&entry.name);
        if entry.present {
            let src = prev.join(&entry.name);
            let meta = std::fs::symlink_metadata(&src)
                .with_context(|| format!("上一版快照缺少文件 {}", entry.name))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                bail!("上一版快照文件 {} 不是普通文件，拒绝回滚恢复", entry.name);
            }
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = unique_tmp_path(&dest);
            let _guard = TempFileGuard::new(tmp.clone());
            copy_preserve_mode(&src, &tmp)
                .with_context(|| format!("恢复上一版文件 {} 失败", entry.name))?;
            std::fs::rename(&tmp, &dest)
                .with_context(|| format!("恢复上一版文件 {} 失败", entry.name))?;
        } else {
            match std::fs::symlink_metadata(&dest) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                    bail!("回滚需删除的路径 {} 是目录，拒绝删除", entry.name)
                }
                Ok(_) => {
                    std::fs::remove_file(&dest)
                        .with_context(|| format!("回滚删除新增文件 {} 失败", entry.name))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    if manifest.meta_present {
        let bytes = std::fs::read(prev.join("meta.json")).context("读取上一版 meta.json 失败")?;
        crate::config::write_file_atomic(&kdir.join("meta.json"), &bytes)
            .context("恢复上一版 meta.json 失败")?;
        Ok(serde_json::from_slice(&bytes).unwrap_or_default())
    } else {
        let _ = std::fs::remove_file(kdir.join("meta.json"));
        Ok(PersistedKernelMeta::default())
    }
}

/// Config-file shapes the panel renders; a stale one left by a
/// deleted inbound is removed at swap (and restored on rollback).
fn is_kernel_config_name(name: &str) -> bool {
    is_safe_name(name)
        && (name == "config.json"
            || (name.starts_with("snell-") && name.ends_with(".conf"))
            || (name.starts_with("mieru-") && name.ends_with(".json")))
}

/// Tail-truncate check/probe output for error reporting: the
/// actionable line is at the end, and panel last_error is capped
/// downstream anyway. Never echo a whole config back.
fn truncate_check_output(raw: &str) -> String {
    let cleaned: String = raw
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let chars: Vec<char> = cleaned.chars().collect();
    if chars.len() > 800 {
        format!("…{}", chars[chars.len() - 800..].iter().collect::<String>())
    } else {
        cleaned
    }
}

fn ephemeral_port(udp: bool) -> Result<u16> {
    if udp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        Ok(sock.local_addr()?.port())
    } else {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        Ok(listener.local_addr()?.port())
    }
}

/// Snell has no check flag: rewrite only the listen line to a
/// loopback ephemeral port (the old process still holds the real
/// port) and trial-start. Every other line is verbatim, so an
/// unknown key / bad mode / empty PSK the new binary rejects
/// still fails the probe. The original listen value is validated
/// here since the probe no longer exercises it.
fn rewrite_snell_probe(content: &str, port: u16) -> Result<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen_listen = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if seen_listen && trimmed.starts_with("listen") {
            let key = trimmed.split('=').next().unwrap_or("").trim();
            if key == "listen" {
                bail!("Snell 配置 listen 行重复，拒绝切换");
            }
            out.push(line.to_string());
        } else if !seen_listen && trimmed.starts_with("listen") {
            let Some((key, value)) = trimmed.split_once('=') else {
                bail!("Snell 配置 listen 行格式非法: {trimmed}");
            };
            if key.trim() != "listen" {
                out.push(line.to_string());
                continue;
            }
            for part in value.split(',') {
                let part = part.trim();
                let Some((host, port_s)) = part.rsplit_once(':') else {
                    bail!("Snell 配置 listen 地址非法: {part}");
                };
                let host = host.trim().trim_start_matches('[').trim_end_matches(']');
                if host.parse::<std::net::IpAddr>().is_err() {
                    bail!("Snell 配置 listen 必须是 IP 字面量: {part}");
                }
                match port_s.trim().parse::<u32>() {
                    Ok(p) if (1..=65535).contains(&p) => {}
                    _ => bail!("Snell 配置 listen 端口非法: {part}"),
                }
            }
            seen_listen = true;
            out.push(format!("listen = 127.0.0.1:{port}"));
        } else {
            out.push(line.to_string());
        }
    }
    if !seen_listen {
        bail!("Snell 配置缺少 listen 行，拒绝切换");
    }
    Ok(out.join("\n") + "\n")
}

/// Mita has no offline check (`apply config` is a mutating RPC):
/// rewrite only the port bindings to loopback ephemeral ports and
/// trial-start. Users/dns/mtu/trafficPattern stay verbatim.
fn rewrite_mieru_probe(content: &str, port: u16) -> Result<String> {
    let mut cfg: serde_json::Value =
        serde_json::from_str(content).context("Mieru 配置不是合法 JSON，拒绝切换")?;
    let Some(obj) = cfg.as_object_mut() else {
        bail!("Mieru 配置不是 JSON 对象，拒绝切换");
    };
    let Some(bindings) = obj.get_mut("portBindings").and_then(|v| v.as_array_mut()) else {
        bail!("Mieru 配置缺少 portBindings，拒绝切换");
    };
    if bindings.is_empty() {
        bail!("Mieru 配置 portBindings 为空，拒绝切换");
    }
    for (i, binding) in bindings.iter_mut().enumerate() {
        let protocol = binding
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("TCP")
            .to_ascii_uppercase();
        if protocol != "TCP" && protocol != "UDP" {
            bail!("Mieru 配置 portBindings protocol 非法: {protocol}");
        }
        // The probe rewrites the binding, so validate the original
        // port/portRange here — otherwise an invalid range would
        // pass the probe and only fail the real start.
        if let Some(range) = binding.get("portRange").and_then(|v| v.as_str()) {
            let mut parts = range.splitn(2, '-');
            let from = parts.next().unwrap_or("").trim().parse::<u32>().ok();
            let to = parts.next().map(|v| v.trim().parse::<u32>().ok());
            match (from, to) {
                (Some(from), Some(Some(to)))
                    if (1..=65535).contains(&from) && from <= to && to <= 65535 => {}
                _ => bail!("Mieru 配置 portRange 非法: {range}"),
            }
        } else if let Some(orig) = binding.get("port").and_then(|v| v.as_u64()) {
            if !(1..=65535).contains(&orig) {
                bail!("Mieru 配置 portBindings port 非法: {orig}");
            }
        } else {
            bail!("Mieru 配置 portBindings 缺少 port/portRange，拒绝切换");
        }
        let probe_port = u32::from(port) + i as u32;
        if probe_port > 65535 {
            bail!("Mieru 探活端口溢出，拒绝切换");
        }
        *binding = serde_json::json!({
            "port": probe_port,
            "protocol": protocol,
        });
    }
    obj.insert(
        "listenIPAddress".into(),
        serde_json::Value::String("127.0.0.1".into()),
    );
    Ok(serde_json::to_string_pretty(&cfg)?)
}

/// Strip `experimental.v2ray_api` from a staged sing-box config
/// when the binary lacks the build tag (same degradation the
/// start path applies; without it `sing-box check` would reject
/// every metered config on official builds). Returns the
/// stripped text, or None when there is nothing to strip.
fn strip_v2ray_api_content(content: &str) -> Option<String> {
    let mut cfg: serde_json::Value = serde_json::from_str(content).ok()?;
    cfg.get("experimental")?.get("v2ray_api")?;
    if let Some(exp) = cfg.get_mut("experimental").and_then(|e| e.as_object_mut()) {
        exp.remove("v2ray_api");
        if exp.is_empty() {
            if let Some(obj) = cfg.as_object_mut() {
                obj.remove("experimental");
            }
        }
    }
    serde_json::to_string_pretty(&cfg).ok()
}

struct CheckJob {
    ktype: String,
    label: String,
    bin: PathBuf,
    args: Vec<String>,
    env: HashMap<String, String>,
    probe: bool,
}

/// Environment for a check/probe child: same clean set as the
/// kernel itself, plus the job's explicit overrides. Fixed argv,
/// no shell anywhere in the check path.
fn check_child_env(overrides: &HashMap<String, String>) -> HashMap<String, String> {
    let mut env: HashMap<String, String> = HashMap::new();
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "TZ",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if let Ok(value) = std::env::var(key) {
            env.insert(key.to_string(), value);
        }
    }
    for (k, v) in overrides {
        env.insert(k.clone(), v.clone());
    }
    env
}

struct SpawnedCheck {
    label: String,
    child: KernelChild,
    out_task: tokio::task::JoinHandle<Vec<u8>>,
    err_task: tokio::task::JoinHandle<Vec<u8>>,
}

async fn read_capped_drain<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut kept: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&chunk[..take]);
                }
                // Beyond the cap: drain and discard so the child
                // never blocks on a full pipe.
            }
        }
    }
    kept
}

async fn spawn_check(
    job: &CheckJob,
    cwd: &Path,
    kernel_ids: Option<(u32, u32)>,
) -> Result<SpawnedCheck> {
    let env_map = check_child_env(&job.env);
    let env: Vec<(String, String)> = env_map.into_iter().collect();
    let mut child = kernel_privs::spawn_child(
        &job.ktype,
        &job.bin,
        cwd,
        &job.args,
        &env,
        kernel_ids,
        true,
        true,
    )
    .await
    .with_context(|| format!("启动内核校验进程 {} 失败", job.label))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("校验进程 {} 缺少 stdout", job.label))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("校验进程 {} 缺少 stderr", job.label))?;
    Ok(SpawnedCheck {
        label: job.label.clone(),
        child,
        out_task: tokio::spawn(read_capped_drain(stdout, CHECK_OUTPUT_CAP)),
        err_task: tokio::spawn(read_capped_drain(stderr, CHECK_OUTPUT_CAP)),
    })
}

fn kill_check_group(child: &KernelChild) {
    let _ = child.signal(libc::SIGTERM, true);
}

async fn finish_check(mut spawned: SpawnedCheck) -> String {
    let _ = timeout(Duration::from_secs(2), spawned.child.wait()).await;
    if matches!(spawned.child.try_wait(), Ok(None)) {
        let _ = spawned.child.signal(libc::SIGKILL, true);
        let _ = spawned.child.signal(libc::SIGKILL, false);
        let _ = spawned.child.start_kill();
        let _ = timeout(Duration::from_secs(2), spawned.child.wait()).await;
    }
    // Bounded drain: a grandchild that escaped the process group
    // and holds the pipe must not hang the apply lock forever.
    let drain = async |mut task: tokio::task::JoinHandle<Vec<u8>>| -> Vec<u8> {
        match timeout(Duration::from_secs(2), &mut task).await {
            Ok(Ok(bytes)) => bytes,
            _ => {
                task.abort();
                Vec::new()
            }
        }
    };
    let out = drain(spawned.out_task).await;
    let err = drain(spawned.err_task).await;
    let mut text = String::from_utf8_lossy(&err).into_owned();
    if !out.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&out));
    }
    truncate_check_output(&text)
}


fn mieru_config_uses_udp(content: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| {
            v.get("portBindings")?.as_array().map(|bindings| {
                bindings.iter().any(|b| {
                    b.get("protocol")
                        .and_then(|p| p.as_str())
                        .is_some_and(|p| p.eq_ignore_ascii_case("udp"))
                })
            })
        })
        .unwrap_or(false)
}

/// Mirror live auxiliary files into staging for the check's
/// working directory (see apply). Best effort per file: a file
/// that cannot be mirrored surfaces as a check error naming it,
/// never as a silent skip of the check itself.
fn mirror_live_files_for_check(
    kdir: &Path,
    staging: &Path,
    staged_files: &[(String, PathBuf)],
) {
    let staged_names: std::collections::HashSet<&str> =
        staged_files.iter().map(|(n, _)| n.as_str()).collect();
    if let Ok(entries) = std::fs::read_dir(kdir) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name == "meta.json"
                || name == STAGING_DIR_NAME
                || name == PREV_DIR_NAME
                || staged_names.contains(name.as_str())
                || is_download_tmp_name(&name)
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_file() && !entry.path().is_symlink() {
                let dst = staging.join(&name);
                if !dst.exists() {
                    let _ = link_or_copy(&entry.path(), &dst);
                }
            }
        }
    }
    // sing-box ACME store: bounded recursive copy so an acme
    // inbound check sees the issued certs/account.
    fn mirror_acme(src: &Path, dst: &Path, depth: usize, budget: &mut usize) {
        if depth > 4 || *budget == 0 {
            return;
        }
        let _ = std::fs::create_dir_all(dst);
        if let Ok(entries) = std::fs::read_dir(src) {
            for entry in entries.flatten() {
                if *budget == 0 {
                    return;
                }
                let path = entry.path();
                if path.is_symlink() {
                    continue;
                }
                if path.is_dir() {
                    mirror_acme(&path, &dst.join(entry.file_name()), depth + 1, budget);
                } else if path.is_file() {
                    *budget -= 1;
                    let _ = copy_preserve_mode(&path, &dst.join(entry.file_name()));
                }
            }
        }
    }
    let acme = kdir.join("acme");
    if acme.is_dir() && !acme.is_symlink() {
        let mut budget = 256usize;
        mirror_acme(&acme, &staging.join("acme"), 0, &mut budget);
    }
}

/// prepare_permissions deliberately skips `acme` subtrees, so
/// the mirrored staging copy needs its own kernel-readable
/// modes (group kernel gid when possible, else contained 0755).
fn fix_staged_acme_modes(staging: &Path, ids: Option<(u32, u32)>) {
    fn walk(path: &Path, ids: Option<(u32, u32)>, depth: usize) {
        if depth > 4 {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if let Some((_, gid)) = ids {
            let _ = std::os::unix::fs::chown(path, None, Some(gid));
        }
        let grouped = ids.is_some_and(|(_, gid)| {
            std::fs::metadata(path).map(|m| m.gid() == gid).unwrap_or(false)
        });
        let mode = match (meta.is_dir(), grouped, ids.is_some()) {
            (true, true, _) => 0o750,
            (true, false, true) => 0o755,
            (true, _, false) => 0o700,
            (false, true, _) => 0o640,
            (false, false, true) => 0o644,
            (false, _, false) => 0o600,
        };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    walk(&entry.path(), ids, depth + 1);
                }
            }
        }
    }
    let acme = staging.join("acme");
    if acme.exists() {
        walk(&acme, ids, 0);
    }
}

/// Run every check job. `run -test` / `check` jobs must exit 0
/// within CHECK_TIMEOUT; probe jobs (snell/mita) are spawned
/// together and must all still be alive after PROBE_ALIVE, then
/// are stopped. Any failure is an error naming the job and the
/// truncated output tail.
async fn run_kernel_checks(
    jobs: &[CheckJob],
    cwd: &Path,
    kernel_ids: Option<(u32, u32)>,
) -> Result<()> {
    for job in jobs.iter().filter(|j| !j.probe) {
        let mut spawned = spawn_check(job, cwd, kernel_ids).await?;
        match timeout(CHECK_TIMEOUT, spawned.child.wait()).await {
            Ok(Ok(status)) if status.success() => {
                let _ = finish_check(spawned).await;
            }
            Ok(Ok(status)) => {
                let tail = finish_check(spawned).await;
                bail!(
                    "内核配置校验失败（{}，{status}）{}",
                    job.label,
                    if tail.is_empty() {
                        String::new()
                    } else {
                        format!(": {tail}")
                    }
                );
            }
            Ok(Err(e)) => {
                let _ = finish_check(spawned).await;
                bail!("内核配置校验进程 {} 等待失败: {e}", job.label);
            }
            Err(_) => {
                kill_check_group(&spawned.child);
                let tail = finish_check(spawned).await;
                bail!(
                    "内核配置校验超时（{}，{} 秒）{}",
                    job.label,
                    CHECK_TIMEOUT.as_secs(),
                    if tail.is_empty() {
                        String::new()
                    } else {
                        format!(": {tail}")
                    }
                );
            }
        }
    }
    let probe_jobs: Vec<&CheckJob> = jobs.iter().filter(|j| j.probe).collect();
    if !probe_jobs.is_empty() {
        let mut spawned: Vec<SpawnedCheck> = Vec::with_capacity(probe_jobs.len());
        for job in &probe_jobs {
            if let Some(uds) = job.env.get("MITA_UDS_PATH") {
                let _ = std::fs::remove_file(uds);
            }
            match spawn_check(job, cwd, kernel_ids).await {
                Ok(s) => spawned.push(s),
                Err(e) => {
                    for s in spawned {
                        kill_check_group(&s.child);
                        let _ = finish_check(s).await;
                    }
                    return Err(e);
                }
            }
        }
        sleep(PROBE_ALIVE).await;
        let mut failure: Option<String> = None;
        for s in &mut spawned {
            if let Ok(Some(status)) = s.child.try_wait() {
                if failure.is_none() {
                    failure = Some(format!(
                        "内核试启动探活失败（{}，进程已退出 {status}）",
                        s.label
                    ));
                }
            }
        }
        for s in spawned {
            kill_check_group(&s.child);
            let tail = finish_check(s).await;
            if let Some(msg) = &mut failure {
                if !tail.is_empty() && !msg.contains(&tail) {
                    *msg = format!("{msg}: {tail}");
                }
            }
        }
        for job in &probe_jobs {
            if let Some(uds) = job.env.get("MITA_UDS_PATH") {
                let _ = std::fs::remove_file(uds);
            }
        }
        if let Some(msg) = failure {
            bail!("{}", truncate_check_output(&msg));
        }
    }
    Ok(())
}

/// Poll freshly started children for the settle window; an exit
/// inside it is a start failure (children stopped, error carries
/// the log tail).
async fn settle_children(k: &mut SupervisedKernel, window: Duration) -> Result<()> {
    let deadline = Instant::now() + window;
    loop {
        for child in &mut k.children {
            if let Ok(Some(status)) = child.try_wait() {
                stop_children(&mut k.children).await;
                k.running = false;
                k.pid = 0;
                sleep(Duration::from_millis(30)).await;
                // Last several lines this start produced, not just
                // the final one: the actionable line (unknown
                // field "x") is rarely last.
                let tail = new_log_tail(&k.logs, k.last_start_log_seq, 5).await;
                if tail.is_empty() {
                    bail!("内核启动后立即退出: {status}");
                } else {
                    bail!("内核启动后立即退出: {status} ({tail})");
                }
            }
        }
        if Instant::now() >= deadline {
            return Ok(());
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// Mark the current version/config as actually applied: telemetry
/// may now report it, and the meta pending-start marker clears.
/// Returns a warning when the meta rewrite fails (the kernel is
/// running; a later restore may roll back if it then fails to
/// start, which is the safe direction).
fn commit_started(k: &mut SupervisedKernel) -> Option<String> {
    k.reported_version = k.version.clone();
    k.reported_config_hash = k.config_hash.clone();
    if let Some(mut meta) = read_meta(&k.dir) {
        if meta.pending_start {
            meta.pending_start = false;
            if let Err(e) = crate::config::write_file_atomic(
                &k.dir.join("meta.json"),
                &serde_json::to_vec_pretty(&meta).unwrap_or_default(),
            ) {
                return Some(format!(
                    "内核已启动但清除 meta 待启动标记失败: {e}（agent 重启后若启动失败可能回滚上一版）"
                ));
            }
        }
    }
    None
}

async fn start_kernel_processes(k: &mut SupervisedKernel) -> Result<()> {
    k.pid = 0;
    // M20: re-verify installed files against meta-recorded hashes on
    // every start path (apply / control / supervise / restore).
    let meta = read_meta(&k.dir).unwrap_or_default();
    verify_recorded_hash(
        &k.bin_path,
        &meta.installed_sha256,
        &format!("内核 {}", k.kernel_type),
    )?;
    for spec in &k.processes {
        if !spec.bin.trim().is_empty() {
            let recorded = meta.extra_sha256.get(&spec.bin).cloned().unwrap_or_default();
            verify_recorded_hash(
                &k.dir.join(&spec.bin),
                &recorded,
                &format!("附加程序 {}", spec.bin),
            )?;
        }
    }
    for (name, recorded) in &meta.geo_sha256 {
        if is_safe_name(name) && k.dir.join(name).exists() {
            verify_recorded_hash(&k.dir.join(name), recorded, &format!("geodata {name}"))?;
        }
    }
    // M6 fail-closed: a root agent that cannot drop to the per-kernel
    // identity refuses to start instead of running the kernel as root.
    let kernel_ids = kernel_privs::process_ids(&k.kernel_type)?;
    // Permission-shaped preparation failures (root-era ownership /
    // over-wide modes the non-root agent cannot chown back) are
    // auto-repaired once via the root daemon, then retried. Run this
    // BEFORE probing `sing-box version` under `kernel_ids`, otherwise
    // fresh 0700 kernel dirs fail with EACCES and falsely strip v2ray_api.
    prepare_with_root_repair(&k.dir, &k.kernel_type, kernel_ids, || {
        kernel_privs::prepare_permissions(&k.dir, kernel_ids)?;
        if k.kernel_type == "singbox" {
            // sing-box ACME stores account/certs in ./acme under the
            // kernel dir; the kernel uid needs write access there
            // (the rest of the dir stays read-only for it).
            ensure_acme_writable_dir(&k.dir.join("acme"), kernel_ids)?;
        }
        if k.kernel_type == "mieru" {
            // mita binds its RPC socket at /var/run/mita/mita.sock
            // and fails to start when the directory does not exist
            // (/run is tmpfs, so recreate it on every start). This
            // must stay inside the repair loop, like acme: outside
            // it, a missing dir created agent-owned (or not
            // creatable at all under ProtectSystem=strict) fails
            // chown without CAP_CHOWN and mieru never starts; the
            // root repair pre-creates/normalizes /run/mita and the
            // retry then finds it kernel-owned 0755.
            ensure_kernel_writable_dir(Path::new("/run/mita"), kernel_ids, 0o755, false)?;
        }
        Ok(())
    })?;
    if k.kernel_type == "singbox" && k.stats_port > 0 {
        // Official sing-box builds lack with_v2ray_api and refuse
        // the rendered experimental.v2ray_api block at startup.
        // Strip it for such binaries (metering degraded, reported
        // via stats_error) instead of taking the kernel down;
        // custom builds with the tag keep per-user metering.
        k.stats_error = strip_singbox_v2ray_api_if_unsupported(k, kernel_ids).await;
        if !k.stats_error.is_empty() {
            let _ = kernel_privs::prepare_permissions(&k.dir, kernel_ids);
        }
    }
    let specs = if k.processes.is_empty() {
        vec![ProcessSpec {
            name: k.kernel_type.clone(),
            bin: String::new(),
            args: k.args.clone(),
            env: HashMap::new(),
        }]
    } else {
        k.processes.clone()
    };

    // Lines after this sequence belong to this start attempt.
    k.last_start_log_seq = log_current_seq(&k.logs).await;
    for spec in specs {
        let exe = if spec.bin.trim().is_empty() {
            k.bin_path.clone()
        } else {
            k.dir.join(&spec.bin)
        };
        // Do not leak agent credentials (for example FLYX_SECRET) into
        // third-party kernel processes; preserve only generic runtime vars.
        let mut env: Vec<(String, String)> = Vec::new();
        for key in [
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "TZ",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ] {
            if let Some(value) = std::env::var_os(key).and_then(|v| v.to_str().map(str::to_string)) {
                env.push((key.to_string(), value));
            }
        }
        for (ek, ev) in &spec.env {
            if ALLOWED_ENV_KEYS.contains(&ek.as_str()) {
                env.push((ek.clone(), ev.clone()));
            }
        }
        let mut child = match kernel_privs::spawn_child(
            &k.kernel_type,
            &exe,
            &k.dir,
            &spec.args,
            &env,
            kernel_ids,
            true,
            true,
        )
        .await
        .with_context(|| format!("启动进程 {} ({}) 失败", spec.name, exe.display()))
        {
            Ok(c) => c,
            Err(err) => {
                stop_children(&mut k.children).await;
                k.pid = 0;
                k.running = false;
                return Err(err);
            }
        };
        if k.pid == 0 {
            k.pid = child.id().unwrap_or(0);
        }
        let logs = k.logs.clone();
        let deprecations = k.deprecations.clone();
        if let Some(stdout) = child.stdout.take() {
            let l = logs.clone();
            let d = deprecations.clone();
            tokio::spawn(async move {
                read_bounded_lines(stdout, l, d).await;
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let l = logs.clone();
            let d = deprecations.clone();
            tokio::spawn(async move {
                read_bounded_lines(stderr, l, d).await;
            });
        }
        k.children.push(child);
    }

    sleep(Duration::from_millis(150)).await;
    for child in &mut k.children {
        if let Ok(Some(status)) = child.try_wait() {
            stop_children(&mut k.children).await;
            k.pid = 0;
            k.running = false;
            sleep(Duration::from_millis(30)).await;
            let tail = new_log_tail(&k.logs, k.last_start_log_seq, 5).await;
            if tail.is_empty() {
                bail!("内核启动后立即退出: {status}");
            } else {
                bail!("内核启动后立即退出: {status} ({tail})");
            }
        }
    }
    k.running = true;
    k.started_at = chrono_now_ms();
    // Measured binary version, cached per installed-binary hash:
    // probe once per binary, not on every restart. The recorded
    // hash was re-verified above (M20) before anything runs.
    let installed_sha = meta.installed_sha256.clone();
    if k.binary_version.is_empty()
        || (!installed_sha.is_empty() && k.binary_version_for_sha != installed_sha)
    {
        k.binary_version =
            probe_binary_version(&k.kernel_type, &k.bin_path, &k.dir, kernel_ids).await;
        k.binary_version_for_sha = installed_sha.clone();
        if let Some(mut stored) = read_meta(&k.dir) {
            if stored.installed_sha256 == installed_sha
                && (stored.measured_version != k.binary_version
                    || stored.measured_for_sha256 != installed_sha)
            {
                stored.measured_version = k.binary_version.clone();
                stored.measured_for_sha256 = installed_sha;
                let _ = crate::config::write_file_atomic(
                    &k.dir.join("meta.json"),
                    &serde_json::to_vec_pretty(&stored).unwrap_or_default(),
                );
            }
        }
    }
    Ok(())
}

/// Merge a process-exit observation into the recorded error without
/// destroying actionable detail: a rich existing error (apply
/// failure, ACME note, earlier log tail) is kept and annotated once;
/// an empty/generic error becomes the exit status plus this start's
/// new log tail.
fn merge_exit_error(existing: &str, status: &str, tail: &str) -> String {
    let existing = existing.trim();
    let generic = existing.is_empty()
        || existing.starts_with("process exited")
        || existing.starts_with("exited:");
    if generic {
        if tail.is_empty() {
            format!("process exited: {status}")
        } else {
            format!("process exited: {status} ({tail})")
        }
    } else if existing.contains("进程已退出") {
        existing.to_string()
    } else if tail.is_empty() || existing.contains(tail) {
        format!("{existing}（进程已退出 {status}）")
    } else {
        format!("{existing}（进程已退出 {status}: {tail}）")
    }
}

/// Strip control characters (ANSI escapes, CR, NUL...) from a kernel
/// log line before it is parsed/stored/reported: log content is
/// attacker-influencable via client-controlled fields and must not
/// smuggle terminal escapes or fake structure into the panel.
fn clean_log_line(line: &str) -> String {
    line.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// First version-looking token at/after `marker` in a cleaned line:
/// "deprecated in sing-box 1.12.0" -> "1.12.0",
/// "will be removed in 1.14.0" -> "1.14.0".
fn version_after_marker(lower: &str, marker: &str) -> String {
    let Some(pos) = lower.find(marker) else {
        return String::new();
    };
    for token in lower[pos + marker.len()..].split_whitespace().take(4) {
        let token = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        let token = token.trim_start_matches('v');
        let parts: Vec<&str> = token.split('.').collect();
        if (2..=3).contains(&parts.len())
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return token.to_string();
        }
    }
    String::new()
}

/// Parse one kernel log line into a structured deprecation warning.
/// Generic across kernels (sing-box is the primary source; xray /
/// mieru / snell lines of the same shape parse identically):
///   WARN[0000] legacy DNS servers is deprecated in sing-box 1.12.0
///   and will be removed in sing-box 1.14.0, checkout documentation
///   for migration: https://...
/// URLs are dropped, every field is truncated, control characters
/// are stripped — the panel re-validates on ingest regardless.
fn parse_deprecation_warning(line: &str) -> Option<DeprecationWarning> {
    let cleaned = clean_log_line(line);
    let lower = cleaned.to_ascii_lowercase();
    if !lower.contains("deprecated") && !lower.contains("deprecation") {
        return None;
    }
    // Feature = text before the deprecation verb, minus any
    // level/timestamp prefix ("WARN[0000] ", "[Warning] ").
    let verb_pos = [" is deprecated", " are deprecated", " was deprecated", " deprecated"]
        .iter()
        .filter_map(|m| lower.find(m))
        .min()?;
    let mut feature = cleaned[..verb_pos].trim().to_string();
    if let Some(bracket) = feature.rfind("] ") {
        feature = feature[bracket + 2..].trim().to_string();
    }
    let feature: String = feature
        .trim_matches(|c: char| matches!(c, ':' | '-' | '|' | '"'))
        .trim()
        .chars()
        .take(120)
        .collect();
    if feature.is_empty() || !feature.chars().any(|c| c.is_alphabetic()) {
        return None;
    }
    let deprecated_in = version_after_marker(&lower, "deprecated in ")
        .if_empty_then(|| version_after_marker(&lower, "deprecated since "));
    let removed_in = version_after_marker(&lower, "removed in ");
    let message: String = cleaned
        .split_whitespace()
        .filter(|t| !t.contains("://"))
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(300)
        .collect();
    Some(DeprecationWarning {
        feature,
        deprecated_in,
        removed_in,
        message,
    })
}

trait IfEmptyThen {
    fn if_empty_then(self, f: impl FnOnce() -> String) -> String;
}
impl IfEmptyThen for String {
    fn if_empty_then(self, f: impl FnOnce() -> String) -> String {
        if self.is_empty() {
            f()
        } else {
            self
        }
    }
}

const MAX_DEPRECATION_WARNINGS: usize = 20;

async fn record_deprecation(deprecations: &DeprecationBuf, line: &str) {
    let Some(warning) = parse_deprecation_warning(line) else {
        return;
    };
    let mut guard = deprecations.lock().await;
    let key = warning.feature.to_ascii_lowercase();
    if guard
        .iter()
        .any(|w| w.feature.to_ascii_lowercase() == key)
    {
        return;
    }
    if guard.len() >= MAX_DEPRECATION_WARNINGS {
        return;
    }
    guard.push(warning);
}

/// Fixed-argv version probe per kernel. Snell has no verified
/// version flag (an unknown flag may start the server), so it
/// honestly reports "unknown" instead of guessing; the panel shows
/// that as measured-unknown, never as drift.
fn binary_version_args(kernel_type: &str) -> Option<&'static [&'static str]> {
    match kernel_type {
        "singbox" | "xray" | "mieru" => Some(&["version"]),
        _ => None,
    }
}

/// First semver-looking token in version-command output:
/// "sing-box version 1.14.9", "Xray 26.12.22 (Xray, ...)",
/// mita's banner. Build/go tokens after the version never win
/// because the scan takes the first match.
fn parse_binary_version_output(output: &str) -> Option<String> {
    for token in output.split_whitespace() {
        let token = token.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | ',' | ':' | '"' | '\'')
        });
        let token = token.trim_start_matches('v').trim_start_matches('V');
        let (core, pre) = match token.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (token, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            continue;
        }
        if !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        if let Some(pre) = pre {
            if pre.is_empty()
                || !pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
            {
                continue;
            }
            return Some(format!("{core}-{pre}"));
        }
        return Some(core.to_string());
    }
    None
}

/// Run the kernel's version command under the kernel identity with
/// a clean environment, 2s timeout and capped output. Any failure
/// (spawn, timeout, unparsable) is an honest "unknown".
async fn probe_binary_version(
    kernel_type: &str,
    bin: &Path,
    dir: &Path,
    kernel_ids: Option<(u32, u32)>,
) -> String {
    let Some(args) = binary_version_args(kernel_type) else {
        return "unknown".to_string();
    };
    let env = vec![("PATH".to_string(), "/usr/sbin:/usr/bin:/sbin:/bin".to_string())];
    let args_vec: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut child = match kernel_privs::spawn_child(
        kernel_type,
        bin,
        dir,
        &args_vec,
        &env,
        kernel_ids,
        true,
        false,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            warn!(%err, kernel = %kernel_type, "failed to prepare kernel version probe command");
            return "unknown".to_string();
        }
    };
    let stdout = child.stdout.take();
    let run = async {
        let mut out = Vec::new();
        if let Some(mut stdout) = stdout {
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        if out.len() >= 8192 {
                            break;
                        }
                    }
                }
            }
        }
        let _ = child.wait().await;
        out
    };
    match timeout(Duration::from_secs(2), run).await {
        Ok(bytes) => parse_binary_version_output(&String::from_utf8_lossy(&bytes))
            .unwrap_or_else(|| "unknown".to_string()),
        Err(_) => {
            let _ = child.signal(libc::SIGKILL, true);
            let _ = child.signal(libc::SIGKILL, false);
            // The timeout future was dropped, releasing its mutable
            // borrow of `child`; reap it briefly so no zombie remains.
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            "unknown".to_string()
        }
    }
}

async fn read_bounded_lines<R: AsyncRead + Unpin>(
    mut reader: R,
    logs: LogBuf,
    deprecations: DeprecationBuf,
) {
    let mut chunk = [0u8; 4096];
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut discarding_until_nl = false;

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                if !line_buf.is_empty() {
                    let s = String::from_utf8_lossy(&line_buf).to_string();
                    record_deprecation(&deprecations, &s).await;
                    push_log(&logs, s).await;
                }
                break;
            }
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        let s = String::from_utf8_lossy(&line_buf).to_string();
                        if !s.is_empty() || !discarding_until_nl {
                            record_deprecation(&deprecations, &s).await;
                            push_log(&logs, s).await;
                        }
                        line_buf.clear();
                        discarding_until_nl = false;
                    } else if !discarding_until_nl {
                        if line_buf.len() < MAX_LOG_LINE_BYTES {
                            line_buf.push(b);
                        } else {
                            line_buf.extend_from_slice(b" ...[truncated]");
                            discarding_until_nl = true;
                        }
                    }
                }
            }
        }
    }
}

async fn stop_children(children: &mut Vec<KernelChild>) {
    let drained: Vec<KernelChild> = std::mem::take(children);
    if drained.is_empty() {
        return;
    }
    for child in &drained {
        let _ = child.signal(libc::SIGTERM, true);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    for mut child in drained {
        if matches!(child.try_wait(), Ok(Some(_))) {
            continue;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || timeout(remaining, child.wait()).await.is_err() {
            if matches!(child.try_wait(), Ok(Some(_))) {
                continue;
            }
            let _ = child.signal(libc::SIGKILL, true);
            let _ = child.signal(libc::SIGKILL, false);
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(5), child.wait()).await;
        }
    }
}

async fn push_log(logs: &LogBuf, line: String) {
    let mut g = logs.lock().await;
    if g.lines.len() >= MAX_LOGS {
        g.lines.pop_front();
    }
    g.next_seq += 1;
    let seq = g.next_seq;
    g.lines.push_back((seq, line));
}

fn redact_url_for_log(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

/// Official kernel/geodata download hosts. Panel-supplied download
/// URLs (kernel, extras, geodata, checksum) must land on one of
/// these or on an agent-locally configured mirror host
/// (`--download-hosts` / FLYX_DOWNLOAD_HOSTS / config
/// `download_hosts`), over https. There is no panel-relay URL
/// shape anymore: restricted-network downloads use the panel file
/// cache, whose endpoint the agent builds from its own panel
/// config (see `panel_kernel_file_url`), never from a
/// panel-supplied URL. The archive hash pin still applies on top;
/// the allowlist stops a compromised panel from pointing the
/// agent at arbitrary hosts.
const OFFICIAL_DOWNLOAD_HOSTS: [&str; 7] = [
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "dl.nssurge.com",
];

fn download_host_allowed(host: &str, port: Option<u16>) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if OFFICIAL_DOWNLOAD_HOSTS.contains(&host.as_str()) {
        return port.is_none() || port == Some(443);
    }
    crate::config::download_hosts().iter().any(|entry| {
        match entry.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => {
                h == host && p.parse::<u16>().ok() == port.or(Some(443))
            }
            _ => entry == &host,
        }
    })
}

fn validate_download_url(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw.trim()).map_err(|e| anyhow::anyhow!("非法 URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("下载 URL 不允许携带 userinfo");
    }
    let Some(host) = url.host_str().map(str::trim).filter(|s| !s.is_empty()) else {
        bail!("URL 缺少主机名");
    };
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if clean_host.eq_ignore_ascii_case("localhost") {
        bail!("禁止下载 localhost 地址");
    }
    if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
        if is_forbidden_ssrf_ip(ip) {
            bail!("禁止下载内网或保留 IP 地址");
        }
    }
    if url.scheme() != "https" {
        bail!("仅支持 https 下载地址");
    }
    if !download_host_allowed(host, url.port()) {
        bail!(
            "下载主机 {host} 不在 allowlist（官方发布主机或 agent 本地配置的 download_hosts 镜像），拒绝下载"
        );
    }
    Ok(url)
}

/// Back-compat name: every panel-supplied download URL goes
/// through the allowlist check.
fn validate_http_url(raw: &str) -> Result<url::Url> {
    validate_download_url(raw)
}

/// Validate a panel file-cache download token's charset/length.
/// Tokens are expected to be URL-safe already; whitespace,
/// control and non-ASCII bytes are rejected, and anything
/// outside the RFC 3986 unreserved set is percent-encoded when
/// the URL is built, so a token can never break out of its
/// query parameter. The error never echoes the token.
fn validate_panel_file_token(token: &str) -> Result<()> {
    if token.is_empty() || token.len() > 1024 {
        bail!("面板下发的 panelToken 为空或过长，拒绝下载（不回退 GitHub/官方源直连）");
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("面板下发的 panelToken 含非法字符，拒绝下载（不回退 GitHub/官方源直连）");
    }
    Ok(())
}

fn percent_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Validate the panel base URL (agent's own config): http(s)
/// origin — a path prefix is allowed — with no
/// query/fragment/userinfo, returned without trailing `/`.
fn normalize_panel_http_base(raw: &str) -> Result<String> {
    let base = raw.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))
        .ok_or_else(|| {
            anyhow::anyhow!("agent 配置的面板地址不是 http(s) URL，无法走面板文件缓存通道")
        })?;
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty()
        || rest.bytes().any(|b| !b.is_ascii_graphic())
        || rest.contains(['?', '#', '@'])
    {
        bail!("agent 配置的面板地址格式无效，无法走面板文件缓存通道");
    }
    Ok(base.to_string())
}

/// Panel file-cache endpoint for one pinned file:
/// `{base}/api/v1/open_api/kernel/file/{sha256}?token={token}`.
/// `sha256` must be the panel-pinned 64-hex hash (normalized to
/// lowercase); it is both the cache key and the hash the caller
/// verifies the streamed content against. The returned URL
/// contains the token — never log it; use
/// [`panel_kernel_file_label`] for messages.
fn panel_kernel_file_url(base: &str, sha256: &str, token: &str) -> Result<String> {
    validate_panel_file_token(token)?;
    if !is_valid_sha256_hex(sha256) {
        bail!("面板文件缓存通道的 SHA-256 格式非法（须为 64 位十六进制），拒绝下载");
    }
    let base = normalize_panel_http_base(base)?;
    Ok(format!(
        "{base}/api/v1/open_api/kernel/file/{}?token={}",
        sha256.trim().to_ascii_lowercase(),
        percent_encode_query_value(token)
    ))
}

/// Token-free form of the panel file-cache endpoint, safe for
/// logs/errors.
fn panel_kernel_file_label(base: &str, sha256: &str) -> String {
    let base = base.trim().trim_end_matches('/');
    format!(
        "{base}/api/v1/open_api/kernel/file/{}?token=<redacted>",
        sha256.trim().to_ascii_lowercase()
    )
}

/// Kernel/extra version strings are spliced into download URLs and
/// GitHub API paths; restrict the charset so `../` etc. can never
/// traverse to another repo/path. `latest` and empty are allowed
/// here (resolved/pinned rules apply elsewhere).
fn validate_version_str(version: &str) -> Result<()> {
    let v = version.trim();
    if v.is_empty() || v == "latest" {
        return Ok(());
    }
    let v = v.trim_start_matches('v');
    if v.is_empty()
        || v.len() > 64
        || v.contains("..")
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        || !v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
    {
        bail!("非法版本号: {version}");
    }
    Ok(())
}

fn validate_arch_str(arch: &str) -> Result<()> {
    if arch.is_empty()
        || arch.len() > 32
        || !arch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        bail!("非法架构名: {arch}");
    }
    Ok(())
}
fn validate_github_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.trim().split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn validate_github_tag(tag: &str) -> bool {
    let t = tag.trim();
    !t.is_empty()
        && t.len() <= 128
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '+' || c == '-')
}

fn validate_download_spec(dl: &KernelDownload) -> Result<()> {
    if !dl.bin_name.is_empty() && !is_safe_rel_path(&dl.bin_name) {
        bail!("非法下载二进制路径: {}", dl.bin_name);
    }
    if !dl.url.trim().is_empty() {
        validate_http_url(&dl.url)?;
    }
    if !dl.checksum_url.trim().is_empty() {
        // Accepted for protocol compatibility but never trusted as the
        // expected-hash source (M20 same-origin checksum).
        validate_http_url(&dl.checksum_url)?;
    }
    for arch in dl.arch_map.values() {
        validate_arch_str(arch)?;
    }
    for (arch, hash) in &dl.sha256 {
        if !is_valid_sha256_hex(hash) {
            bail!("下载规格 SHA-256 格式非法 (arch={arch})，拒绝安装");
        }
    }
    // Panel file-cache tokens: keyed by mapped arch, each token
    // charset/length-checked up front so a malformed spec fails
    // before any download (and never silently downgrades to the
    // direct channel). Errors name the arch, never the token.
    if dl.panel_tokens.len() > MAX_PANEL_TOKENS {
        bail!("panelTokens 条目过多: {} > {MAX_PANEL_TOKENS}", dl.panel_tokens.len());
    }
    for (arch, token) in &dl.panel_tokens {
        validate_arch_str(arch)
            .map_err(|_| anyhow::anyhow!("panelTokens 的 arch 名非法: {arch}，拒绝安装"))?;
        validate_panel_file_token(token)
            .map_err(|_| anyhow::anyhow!("panelTokens[{arch}] 令牌格式非法，拒绝安装"))?;
    }
    if let Some(gh) = &dl.github {
        if !validate_github_repo(&gh.repo) {
            bail!("非法的 GitHub 仓库: {}", gh.repo);
        }
        if !gh.tag.trim().is_empty() && !validate_github_tag(&gh.tag) {
            bail!("非法的 GitHub release tag: {}", gh.tag);
        }
    }
    Ok(())
}

fn unique_tmp_path(dest: &Path) -> PathBuf {
    let fname = dest.file_name().and_then(|n| n.to_str()).unwrap_or("bin");
    let suffix: u64 = rand::random();
    dest.with_file_name(format!(
        ".{fname}.{}.{suffix:016x}.tmp",
        std::process::id()
    ))
}

/// Whether `name` matches the `unique_tmp_path` shape
/// `.{fname}.{pid}.{16-hex}.tmp` (fname itself may contain dots).
fn is_download_tmp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) else {
        return false;
    };
    let mut parts = rest.rsplitn(3, '.');
    let (Some(hex), Some(pid), Some(fname)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !fname.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !pid.is_empty()
        && hex.len() == 16
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sweep_stale_download_tmps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        // Only regular files (never symlinks/dirs) with our tmp
        // shape; anything else in the kernel dir is left alone.
        if is_download_tmp_name(name)
            && entry
                .file_type()
                .is_ok_and(|t| t.is_file() && !t.is_symlink())
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// True when a redirect chain that started on https would hop to
/// http. Downloads are https-only, so this is a downgrade that
/// must never be followed.
fn redirect_is_downgrade(previous: &[url::Url], next: &url::Url) -> bool {
    next.scheme() == "http" && previous.iter().any(|u| u.scheme() == "https")
}

/// Rename a verified tmp file into place and fsync the parent
/// directory, so a crash cannot resurrect the old name pointing
/// at a zero-length/half-written file (the tmp contents are
/// fsynced before this by the download/extract writers).
async fn rename_and_sync_dir(tmp: &Path, dest: &Path) -> Result<()> {
    tokio::fs::rename(tmp, dest).await?;
    if let Some(parent) = dest.parent() {
        if let Ok(dir) = tokio::fs::File::open(parent).await {
            let _ = dir.sync_all().await;
        }
    }
    Ok(())
}

/// Grace period after an ACME domain is first seen configured
/// before a missing cert is reported as an issuance failure.
/// Two minutes: normal issuance lands well inside that, and a
/// domain resolved to the wrong IP must surface while the
/// operator is still looking at the panel — the old 10-minute
/// grace read as "agent reported nothing". Slow DNS-01
/// propagation may trip it briefly; the error clears itself
/// once the cert appears.
const ACME_ISSUE_GRACE_MS: i64 = 120_000;

/// ACME domains configured in a rendered sing-box config
/// (`inbounds[].tls.acme.domain`, string or array).
fn acme_domains_from_config(cfg: &serde_json::Value) -> Vec<String> {
    let mut domains = Vec::new();
    let mut push_domain_value = |domain: &serde_json::Value| match domain {
        serde_json::Value::String(d) => domains.push(d.clone()),
        serde_json::Value::Array(list) => {
            for d in list.iter().filter_map(|v| v.as_str()) {
                domains.push(d.to_string());
            }
        }
        _ => {}
    };
    if let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) {
        for ib in inbounds {
            let Some(tls) = ib.get("tls") else {
                continue;
            };
            if let Some(domain) = tls.get("acme").and_then(|a| a.get("domain")) {
                push_domain_value(domain);
            }
            if let Some(cp) = tls.get("certificate_provider").and_then(|x| x.as_object()) {
                if cp.get("type").and_then(|t| t.as_str()) == Some("acme") {
                    if let Some(domain) = cp.get("domain") {
                        push_domain_value(domain);
                    }
                }
            }
        }
    }
    if let Some(providers) = cfg.get("certificate_providers").and_then(|x| x.as_array()) {
        for cp in providers {
            if cp.get("type").and_then(|t| t.as_str()) == Some("acme") {
                if let Some(domain) = cp.get("domain") {
                    push_domain_value(domain);
                }
            }
        }
    }
    domains
        .into_iter()
        .filter(|d| {
            !d.is_empty()
                && d.len() <= 253
                && !d.contains('/')
                && !d.contains("..")
                && d.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*'))
        })
        .collect()
}

/// Tri-state ACME cert presence. `Unknown` means the agent could
/// not inspect the store (e.g. kernel-uid-owned 0700 dirs and the
/// agent has neither group read nor CAP_DAC_OVERRIDE): that must
/// never be reported as "not issued".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcmeCertState {
    Present,
    Missing,
    Unknown,
}

/// Whether a non-empty `{domain}.crt` exists under the sing-box
/// ACME data dir (certmagic layout
/// `certificates/<issuer>/<domain>/<domain>.crt`, searched to a
/// bounded depth so layout tweaks do not false-alarm).
fn acme_cert_state(acme_dir: &Path, domain: &str) -> AcmeCertState {
    fn search(dir: &Path, wanted: &str, depth: usize) -> AcmeCertState {
        if depth > 4 {
            // Unexplored subtree: cannot claim missing.
            return AcmeCertState::Unknown;
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return AcmeCertState::Missing;
            }
            Err(_) => return AcmeCertState::Unknown,
        };
        let mut unknown = false;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    unknown = true;
                    continue;
                }
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => {
                    unknown = true;
                    continue;
                }
            };
            if ft.is_dir() && !ft.is_symlink() {
                match search(&entry.path(), wanted, depth + 1) {
                    AcmeCertState::Present => return AcmeCertState::Present,
                    AcmeCertState::Unknown => unknown = true,
                    AcmeCertState::Missing => {}
                }
            } else if ft.is_file() && entry.file_name().to_str() == Some(wanted) {
                match entry.metadata() {
                    Ok(m) if m.len() > 0 => return AcmeCertState::Present,
                    Ok(_) => {}
                    Err(_) => unknown = true,
                }
            }
        }
        if unknown {
            AcmeCertState::Unknown
        } else {
            AcmeCertState::Missing
        }
    }
    // CertMagic stores wildcard certs (`*.example.com`) as `wildcard_.example.com.crt`.
    let canonical = if let Some(rest) = domain.strip_prefix('*') {
        format!("wildcard_{rest}.crt")
    } else {
        format!("{domain}.crt")
    };
    search(acme_dir, &canonical, 0)
}

/// Configured ACME domains and their cert states. ACME issuance
/// happens inside sing-box after start; without this check a
/// failed issuance (DNS/HTTP-01 unreachable, rate limit) leaves
/// the process "running" with every TLS handshake failing and
/// nothing in the reported kernel error.
fn acme_cert_states(kernel_dir: &Path) -> Vec<(String, AcmeCertState)> {
    let config_path = kernel_dir.join("config.json");
    let Ok(raw) = std::fs::read(&config_path) else {
        return Vec::new();
    };
    if raw.len() > 4 * 1024 * 1024 {
        return Vec::new();
    }
    let Ok(cfg) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let acme_dir = kernel_dir.join("acme");
    acme_domains_from_config(&cfg)
        .into_iter()
        .map(|d| {
            let state = acme_cert_state(&acme_dir, &d);
            (d, state)
        })
        .collect()
}

/// Pure grace/report decision for one domain, extracted for tests:
/// only a readable Missing past the grace period reports.
fn acme_should_report(state: AcmeCertState, first_seen_ms: i64, now_ms: i64) -> bool {
    state == AcmeCertState::Missing && now_ms - first_seen_ms > ACME_ISSUE_GRACE_MS
}



/// Env keys that inject code/paths into the child process; rejected with
/// an explicit error even before the allow-list check (M11).
fn is_dangerous_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || matches!(
            upper.as_str(),
            "PATH" | "HOME" | "SHELL" | "IFS" | "ENV" | "BASH_ENV" | "ZDOTDIR"
                | "PYTHONPATH" | "PYTHONSTARTUP" | "NODE_OPTIONS" | "RUBYOPT"
                | "PERL5OPT" | "JAVA_TOOL_OPTIONS" | "_JAVA_OPTIONS" | "GODEBUG"
                | "SSL_CERT_FILE" | "SSL_CERT_DIR"
        )
}

fn validate_env(ktype: &str, env: &HashMap<String, String>) -> Result<()> {
    if env.len() > MAX_ENV_PER_PROCESS {
        bail!("进程环境变量过多: {} > {MAX_ENV_PER_PROCESS}", env.len());
    }
    if ktype != "mieru" && !env.is_empty() {
        bail!("内核 {ktype} 不支持进程环境变量");
    }
    for (k, v) in env {
        if k.is_empty()
            || k.len() > 64
            || !k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            || k.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            bail!("非法环境变量名: {k}");
        }
        if is_dangerous_env_key(k) {
            bail!("拒绝危险环境变量: {k}");
        }
        if !ALLOWED_ENV_KEYS.contains(&k.as_str()) {
            bail!("不允许的进程环境变量: {k}");
        }
        if v.len() > MAX_ENV_VALUE_BYTES || v.contains('\0') || v.contains('\n') {
            bail!("环境变量 {k} 的值过长或含非法字符");
        }
        if k == "MITA_CONFIG_JSON_FILE" && !is_safe_name(v) {
            bail!("MITA_CONFIG_JSON_FILE 必须是安全的配置文件名");
        }
        if k == "MITA_UDS_PATH" {
            // Only the agent's own /run/mita socket directory; the
            // check/probe path removes this file and mita creates it.
            let Some(rest) = v.strip_prefix("/run/mita/") else {
                bail!("MITA_UDS_PATH 必须位于 /run/mita/ 下");
            };
            if rest.is_empty()
                || rest.len() > 128
                || rest.contains('/')
                || rest == "."
                || rest == ".."
                || rest.contains("..")
                || !rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                bail!("MITA_UDS_PATH 文件名不合法");
            }
        }
    }
    Ok(())
}

/// Per-kernel argument template allow-list (M11). Shapes mirror exactly
/// what the panel renders today:
/// - xray/singbox: `run -c config.json` (top-level args, no processes)
/// - snell: `-c snell-<id>.conf` per process, no top-level args
/// - mieru: `run`
/// Anything else (extra flags, absolute/traversal paths) is rejected.
fn validate_kernel_args(ktype: &str, args: &[String]) -> Result<()> {
    if args.len() > MAX_ARGS_PER_PROCESS {
        bail!("进程参数过多: {} > {MAX_ARGS_PER_PROCESS}", args.len());
    }
    for a in args {
        if a.len() > MAX_ARG_BYTES || a.contains('\0') {
            bail!("进程参数过长或含非法字符");
        }
    }
    let shape: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let ok = match ktype {
        "xray" | "singbox" => {
            shape.is_empty()
                || (shape.len() == 3
                    && shape[0] == "run"
                    && shape[1] == "-c"
                    && is_safe_name(shape[2])
                    && shape[2].ends_with(".json"))
        }
        "snell" => {
            shape.is_empty()
                || (shape.len() == 2
                    && shape[0] == "-c"
                    && is_safe_name(shape[1])
                    && shape[1].ends_with(".conf"))
        }
        "mieru" => shape.is_empty() || shape == ["run"],
        _ => false,
    };
    if !ok {
        bail!("内核 {ktype} 不允许的参数形态: {args:?}");
    }
    Ok(())
}

fn validate_process_specs(
    ktype: &str,
    processes: &[ProcessSpec],
    extra_names: &[String],
) -> Result<()> {
    if processes.len() > MAX_PROCESSES {
        bail!("进程数量过多: {} > {MAX_PROCESSES}", processes.len());
    }
    for p in processes {
        if !is_safe_name(&p.name) {
            bail!("非法进程名: {}", p.name);
        }
        // bin must be the kernel binary (empty) or a declared extra;
        // never an arbitrary file dropped into the kernel dir.
        if !p.bin.is_empty()
            && (!is_safe_rel_path(&p.bin) || !extra_names.iter().any(|n| n == &p.bin))
        {
            bail!("进程 {} 的二进制 {} 未在 extras 中声明", p.name, p.bin);
        }
        validate_kernel_args(ktype, &p.args)?;
        validate_env(ktype, &p.env)?;
    }
    Ok(())
}

fn validate_apply_request(req: &KernelApplyRequest) -> Result<()> {
    let ktype = req.r#type.trim().to_ascii_lowercase();
    let main_bin = req
        .download
        .as_ref()
        .map(|d| d.bin_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_bin_name(&ktype));
    let main_bin_base = Path::new(main_bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(main_bin);

    if req.extras.len() > MAX_EXTRAS {
        bail!("附加组件过多: {} > {MAX_EXTRAS}", req.extras.len());
    }
    if req.stats_users.len() > 8192 || req.stats_users.iter().any(|id| *id <= 0) {
        bail!("statsUsers 非法");
    }
    if req.stats_port != 0
        && !(STATS_PORT_RANGE_START..STATS_PORT_RANGE_END).contains(&req.stats_port)
    {
        bail!(
            "statsPort {} 不在保留段 {STATS_PORT_RANGE_START}-{STATS_PORT_RANGE_END}",
            req.stats_port
        );
    }
    if req.stats_port > 0 && req.ports.iter().any(|p| p.port == req.stats_port) {
        bail!("statsPort {} 与入站端口冲突", req.stats_port);
    }
    if req.geo_data.len() > MAX_GEO_FILES {
        bail!("geodata 文件过多: {} > {MAX_GEO_FILES}", req.geo_data.len());
    }
    if req.files.len() > MAX_FILES {
        bail!("配置文件过多: {} > {MAX_FILES}", req.files.len());
    }
    let files_total: usize = req.files.iter().map(|f| f.content.len()).sum();
    if files_total > MAX_FILES_TOTAL_BYTES {
        bail!("配置文件总大小 {files_total} 超出上限 {MAX_FILES_TOTAL_BYTES}");
    }
    if req.version.len() > 128 || req.hash.len() > 256 {
        bail!("version/hash 字段过长");
    }
    validate_version_str(&req.version)?;
    validate_kernel_args(&ktype, &req.args)?;
    if let Some(dl) = &req.download {
        validate_download_spec(dl)?;
    }
    if main_bin == "meta.json"
        || is_kernel_config_name(main_bin)
        || is_kernel_config_name(main_bin_base)
    {
        bail!("主二进制名不能与元数据/配置文件名冲突: {main_bin}");
    }
    for e in &req.extras {
        validate_version_str(&e.version)?;
        if !is_safe_rel_path(&e.name) {
            bail!("非法附加组件路径: {}", e.name);
        }
        let base = Path::new(&e.name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if e.name == "meta.json"
            || base == "meta.json"
            || e.name == main_bin
            || is_kernel_config_name(&e.name)
            || is_kernel_config_name(base)
        {
            bail!("附加组件名不允许与元数据/可执行文件/配置文件名冲突: {}", e.name);
        }
        if let Some(dl) = &e.download {
            validate_download_spec(dl)?;
        }
    }
    for geo in &req.geo_data {
        if geo.url.len() > 2048 {
            bail!("geodata URL 过长: {}", geo.name);
        }
        if !is_safe_name(&geo.name) {
            bail!("非法 geodata 文件名: {}", geo.name);
        }
        if geo.name == "meta.json"
            || geo.name == main_bin
            || geo.name == main_bin_base
            || req.extras.iter().any(|e| {
                e.name == geo.name
                    || Path::new(&e.name)
                        .file_name()
                        .and_then(|s| s.to_str())
                        == Some(geo.name.as_str())
            })
        {
            bail!("geodata 文件名不能覆盖元数据或可执行文件: {}", geo.name);
        }
        if !geo.panel_token.is_empty() {
            validate_panel_file_token(&geo.panel_token).map_err(|_| {
                anyhow::anyhow!("geodata {} 的 panelToken 格式非法，拒绝下载", geo.name)
            })?;
        }
        // Either download channel (official URL or panel cache
        // token, the latter with a possibly empty URL) requires
        // the pinned hash: it is the cache key and the
        // verification hash on the panel channel.
        if (!geo.url.trim().is_empty() || !geo.panel_token.is_empty())
            && !is_valid_sha256_hex(&geo.sha256)
        {
            bail!("geodata {} 未提供 pinned SHA-256，拒绝下载未经校验的数据文件", geo.name);
        }
    }
    for f in &req.files {
        if f.content.len() > MAX_FILE_BYTES {
            bail!("配置文件 {} 过大: {} > {MAX_FILE_BYTES}", f.name, f.content.len());
        }
        if !is_safe_name(&f.name) {
            bail!("非法配置文件名: {}", f.name);
        }
        if f.name == "meta.json"
            || f.name == main_bin
            || f.name == main_bin_base
            || req.extras.iter().any(|e| {
                e.name == f.name
                    || Path::new(&e.name).file_name().and_then(|n| n.to_str()) == Some(f.name.as_str())
            })
        {
            bail!("配置文件名不允许覆盖可执行文件或元数据: {}", f.name);
        }
    }
    // Duplicate names would make the staged swap rename the same
    // staged file twice (second rename fails mid-swap); scratch
    // directory names must never be file/extra/geo targets.
    let scratch = [STAGING_DIR_NAME, PREV_DIR_NAME, PREV_NEW_DIR_NAME, PREV_OLD_DIR_NAME];
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for name in req
        .files
        .iter()
        .map(|f| f.name.clone())
        .chain(req.extras.iter().map(|e| e.name.clone()))
        .chain(req.geo_data.iter().map(|g| g.name.clone()))
    {
        let first = name.split('/').next().unwrap_or("");
        if scratch.contains(&first) || scratch.contains(&name.as_str()) {
            bail!("文件名不允许使用内核 staging/快照目录名: {name}");
        }
        if !seen.insert(name.clone()) {
            bail!("apply 文件名重复: {name}");
        }
    }
    if scratch.contains(&main_bin) {
        bail!("主二进制名不允许使用内核 staging/快照目录名: {main_bin}");
    }
    let extra_names: Vec<String> = req.extras.iter().map(|e| e.name.clone()).collect();
    validate_process_specs(&ktype, &req.processes, &extra_names)?;
    Ok(())
}

fn is_safe_rel_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && !p.starts_with('/')
        && !p.contains("..")
        && !p.contains('\\')
        && !p.contains('\0')
        && p.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}

fn default_bin_name(ktype: &str) -> &'static str {
    match ktype {
        "xray" => "xray",
        "singbox" => "sing-box",
        "snell" => "snell-server",
        "mieru" => "mita",
        _ => "kernel",
    }
}

fn is_valid_sha256_hex(value: &str) -> bool {
    let v = value.trim();
    v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())
}

/// The only trusted expected hash is the one in the panel-issued
/// download spec itself (M20). Same-origin checksum files / GitHub
/// release digests are no longer consulted: whoever can replace the
/// binary there could replace its checksum too.
fn required_expected_sha(dl: &KernelDownload, mapped_arch: &str) -> Result<String> {
    let candidate = dl
        .sha256
        .get(mapped_arch)
        .or_else(|| dl.sha256.get(go_arch_name()));
    match candidate {
        Some(v) if is_valid_sha256_hex(v) => Ok(v.trim().to_ascii_lowercase()),
        Some(_) => bail!("下载规格中的 SHA-256 格式非法，拒绝安装"),
        None => bail!(
            "下载规格未提供 SHA-256（arch={mapped_arch}），拒绝下载/安装未经面板 pinned hash 校验的二进制；请更新面板的内核下载规格"
        ),
    }
}

/// Panel-pinned archive hash for this host's arch (same selection
/// as install). Used to detect pin changes at the same version.
fn expected_archive_sha(dl: &KernelDownload) -> Result<String> {
    let go_arch = go_arch_name();
    let mapped_arch = dl
        .arch_map
        .get(go_arch)
        .cloned()
        .unwrap_or_else(|| go_arch.to_string());
    required_expected_sha(dl, &mapped_arch)
}

fn hash_file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("打开文件计算哈希失败: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Re-verify an installed file against the hash recorded at install
/// time. Missing/invalid record or mismatch is an error (M20): a
/// poisoned or swapped file must not silently keep running.
fn verify_recorded_hash(path: &Path, recorded: &str, label: &str) -> Result<String> {
    if !is_valid_sha256_hex(recorded) {
        bail!("{label} 无已记录的 SHA-256，无法复验已装文件，拒绝启动（请通过面板重新下发安装）");
    }
    let actual = hash_file_sha256(path)?;
    if !actual.eq_ignore_ascii_case(recorded.trim()) {
        bail!(
            "{label} SHA-256 复验失败（文件可能已被篡改）: recorded {recorded}, actual {actual}，拒绝启动"
        );
    }
    Ok(actual)
}

/// Version moved but no download spec to install it with: explicit
/// error instead of silently keeping the old binary (M20).
fn check_version_change(
    ktype: &str,
    installed_version: &str,
    target_version: &str,
    has_download: bool,
) -> Result<()> {
    if target_version != "latest"
        && !installed_version.is_empty()
        && installed_version != target_version
        && !has_download
    {
        bail!(
            "内核 {ktype} 版本变化 {installed_version} -> {target_version} 但未提供下载规格，拒绝静默沿用旧版"
        );
    }
    Ok(())
}

fn read_meta(dir: &Path) -> Option<PersistedKernelMeta> {
    std::fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

fn go_arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => other,
    }
}



struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Read a JSON response body with a hard byte cap (streamed, so an
/// oversized body is rejected without buffering it whole).
async fn read_json_capped(mut resp: reqwest::Response, cap: usize) -> Result<serde_json::Value> {
    if let Some(len) = resp.content_length() {
        if len > cap as u64 {
            bail!("响应体过大（{len} 字节，上限 {cap}）");
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("读取响应失败")? {
        if buf.len() + chunk.len() > cap {
            bail!("响应体超过大小上限 {cap} 字节");
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).context("解析 JSON 响应失败")
}

async fn stream_response_to_file_and_sha256(
    mut resp: reqwest::Response,
    dest: &Path,
    max_bytes: usize,
) -> Result<(String, usize)> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;

    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            bail!("下载内容过大: {len} 字节，超出上限 {max_bytes}");
        }
    }
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .await?;
    let mut hasher = Sha256::new();
    let mut total = 0usize;
    // without_url: on the panel-cache channel the response URL
    // carries the download token, which must never reach an error.
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.without_url())? {
        total = total.saturating_add(chunk.len());
        if total > max_bytes {
            bail!("下载内容超出上限 {max_bytes} 字节");
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    if total == 0 {
        bail!("下载内容为空");
    }
    file.flush().await?;
    // Durable before the caller hash-checks and renames into
    // place; otherwise a crash can leave the destination name
    // pointing at a truncated file.
    file.sync_all().await?;
    Ok((
        hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        total,
    ))
}

fn copy_bounded_to_file<R: Read>(mut reader: R, out_path: &Path) -> Result<()> {
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out_path)?;
    let copied = std::io::copy(&mut (&mut reader).take(MAX_EXTRACT_BYTES + 1), &mut out)?;
    if copied > MAX_EXTRACT_BYTES {
        bail!("解压文件体积超过限制");
    }
    out.sync_all()?;
    Ok(())
}


/// Archive entry path must be relative without traversal (M11). Entries
/// are never materialized except the single wanted binary written to a
/// fixed output path, but hostile archives are rejected outright.
fn validate_archive_entry_path(name: &str) -> Result<()> {
    if name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.split('/').any(|seg| seg == "..")
    {
        bail!("压缩包条目路径非法: {name}");
    }
    Ok(())
}

fn extract_binary_from_file(
    archive_path: &Path,
    archive: &str,
    bin_name: &str,
    out_path: &Path,
) -> Result<()> {
    let wanted_name = Path::new(bin_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(bin_name);
    match archive.trim().to_ascii_lowercase().as_str() {
        "raw" | "" => {
            let file = std::fs::File::open(archive_path)?;
            copy_bounded_to_file(file, out_path)?;
            Ok(())
        }
        "zip" => {
            let file = std::fs::File::open(archive_path)?;
            let mut zip = zip::ZipArchive::new(file)?;
            if zip.len() > MAX_ARCHIVE_ENTRIES {
                bail!("压缩包条目过多: {} > {MAX_ARCHIVE_ENTRIES}", zip.len());
            }
            // Pre-scan central directory: total declared size + paths.
            let mut total_declared: u64 = 0;
            for i in 0..zip.len() {
                let entry = zip.by_index(i)?;
                let entry_name = entry.name()?;
                validate_archive_entry_path(&entry_name)?;
                total_declared = total_declared.saturating_add(entry.size());
                if total_declared > MAX_ARCHIVE_TOTAL_BYTES {
                    bail!("压缩包解压总大小超出上限 {MAX_ARCHIVE_TOTAL_BYTES}");
                }
                // Symlink entries (unix mode) are never extracted; one
                // masquerading as the wanted binary rejects the archive.
                #[cfg(unix)]
                if entry
                    .unix_mode()
                    .is_some_and(|m| m & 0o170000 == 0o120000)
                    && Path::new(entry_name.as_ref())
                        .file_name()
                        .and_then(|n| n.to_str())
                        == Some(wanted_name)
                {
                    bail!("压缩包内目标二进制是符号链接，拒绝安装");
                }
            }
            for i in 0..zip.len() {
                let entry = zip.by_index(i)?;
                if !entry.is_file() {
                    continue;
                }
                let entry_name = entry.name()?;
                let name = Path::new(entry_name.as_ref())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if name == wanted_name {
                    copy_bounded_to_file(entry, out_path)?;
                    return Ok(());
                }
            }
            bail!("压缩包内未找到可执行文件 {bin_name}");
        }
        "tar.gz" | "tgz" => {
            use std::io::Read;
            let file = std::fs::File::open(archive_path)?;
            let gz = GzDecoder::new(std::io::BufReader::new(file))
                .take(MAX_ARCHIVE_TOTAL_BYTES + 64 * 1024 * 1024);
            let mut tar = tar::Archive::new(gz);
            let deadline = std::time::Instant::now() + EXTRACT_TIMEOUT;
            let mut entries_seen = 0usize;
            let mut total_declared: u64 = 0;
            for entry in tar.entries()? {
                let entry = entry?;
                entries_seen += 1;
                if entries_seen > MAX_ARCHIVE_ENTRIES {
                    bail!("压缩包条目过多: > {MAX_ARCHIVE_ENTRIES}");
                }
                if std::time::Instant::now() > deadline {
                    bail!("解压超时");
                }
                let path = entry.path()?;
                validate_archive_entry_path(&path.to_string_lossy())?;
                total_declared = total_declared.saturating_add(entry.header().size()?);
                if total_declared > MAX_ARCHIVE_TOTAL_BYTES {
                    bail!("压缩包解压总大小超出上限 {MAX_ARCHIVE_TOTAL_BYTES}");
                }
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let etype = entry.header().entry_type();
                if (etype.is_symlink() || etype.is_hard_link()) && name == wanted_name {
                    bail!("压缩包内目标二进制是链接，拒绝安装");
                }
                if !etype.is_file() {
                    continue;
                }
                if name == wanted_name {
                    copy_bounded_to_file(entry, out_path)?;
                    return Ok(());
                }
            }
            bail!("tar.gz 内未找到可执行文件 {bin_name}");
        }
        other => bail!("不支持的压缩包格式: {other}"),
    }
}

#[cfg(test)]
fn extract_binary(data: &[u8], archive: &str, bin_name: &str) -> Result<Vec<u8>> {
    let wanted_name = Path::new(bin_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(bin_name);
    match archive.trim().to_ascii_lowercase().as_str() {
        "raw" | "" => {
            if data.len() as u64 > MAX_EXTRACT_BYTES {
                bail!("二进制体积超过限制");
            }
            Ok(data.to_vec())
        }
        "zip" => {
            let cursor = std::io::Cursor::new(data);
            let mut zip = zip::ZipArchive::new(cursor)?;
            if zip.len() > MAX_ARCHIVE_ENTRIES {
                bail!("压缩包条目过多: {} > {MAX_ARCHIVE_ENTRIES}", zip.len());
            }
            let mut total_declared: u64 = 0;
            for i in 0..zip.len() {
                let entry = zip.by_index(i)?;
                let entry_name = entry.name()?;
                validate_archive_entry_path(&entry_name)?;
                total_declared = total_declared.saturating_add(entry.size());
                if total_declared > MAX_ARCHIVE_TOTAL_BYTES {
                    bail!("压缩包解压总大小超出上限 {MAX_ARCHIVE_TOTAL_BYTES}");
                }
            }
            for i in 0..zip.len() {
                let mut file = zip.by_index(i)?;
                if !file.is_file() {
                    continue;
                }
                let file_name = file.name()?;
                let name = Path::new(file_name.as_ref())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if name == wanted_name {
                    let mut buf = Vec::new();
                    file.take(MAX_EXTRACT_BYTES + 1).read_to_end(&mut buf)?;
                    if buf.len() as u64 > MAX_EXTRACT_BYTES {
                        bail!("解压文件体积超过限制");
                    }
                    return Ok(buf);
                }
            }
            bail!("压缩包内未找到可执行文件 {bin_name}");
        }
        "tar.gz" | "tgz" => {
            let gz = GzDecoder::new(std::io::Cursor::new(data));
            let mut tar = tar::Archive::new(gz);
            let mut entries_seen = 0usize;
            let mut total_declared: u64 = 0;
            for entry in tar.entries()? {
                let entry = entry?;
                entries_seen += 1;
                if entries_seen > MAX_ARCHIVE_ENTRIES {
                    bail!("压缩包条目过多: > {MAX_ARCHIVE_ENTRIES}");
                }
                let path = entry.path()?;
                validate_archive_entry_path(&path.to_string_lossy())?;
                total_declared = total_declared.saturating_add(entry.header().size()?);
                if total_declared > MAX_ARCHIVE_TOTAL_BYTES {
                    bail!("压缩包解压总大小超出上限 {MAX_ARCHIVE_TOTAL_BYTES}");
                }
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let etype = entry.header().entry_type();
                if (etype.is_symlink() || etype.is_hard_link()) && name == wanted_name {
                    bail!("压缩包内目标二进制是链接，拒绝安装");
                }
                if !etype.is_file() {
                    continue;
                }
                if name == wanted_name {
                    let mut buf = Vec::new();
                    entry.take(MAX_EXTRACT_BYTES + 1).read_to_end(&mut buf)?;
                    if buf.len() as u64 > MAX_EXTRACT_BYTES {
                        bail!("解压文件体积超过限制");
                    }
                    return Ok(buf);
                }
            }
            bail!("tar.gz 内未找到可执行文件 {bin_name}");
        }
        other => bail!("不支持的压缩包格式: {other}"),
    }
}

fn chrono_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn no_inbound_kernels_have_no_work_and_backoff_caps() {
        assert!(!kernel_has_work("snell", true, true));
        assert!(!kernel_has_work("mieru", true, false));
        assert!(kernel_has_work("snell", false, true));
        assert!(kernel_has_work("xray", true, false));
        assert!(!kernel_has_work("xray", true, true));
        assert_eq!(restart_backoff_secs(1), 5);
        assert_eq!(restart_backoff_secs(5), 60);
        assert_eq!(restart_backoff_secs(9), 60);
        assert_eq!(restart_backoff_secs(10), 300);
        assert_eq!(restart_backoff_secs(1000), 300);
    }


    fn staged_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "flyx-staged-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn staged_snapshot_restore_trio_added_and_removed_files() {
        let kdir = staged_test_dir("snapshot");
        std::fs::write(kdir.join("xray"), b"old-bin").unwrap();
        std::fs::write(kdir.join("config.json"), b"old-config").unwrap();
        std::fs::write(kdir.join("snell-1.conf"), b"stale").unwrap();
        let old_meta = PersistedKernelMeta {
            installed_version: "1.0".into(),
            config_hash: "hash1".into(),
            bin_name: "xray".into(),
            ..Default::default()
        };
        crate::config::write_file_atomic(
            &kdir.join("meta.json"),
            &serde_json::to_vec(&old_meta).unwrap(),
        )
        .unwrap();
        let names = vec![
            "xray".to_string(),
            "config.json".to_string(),
            "snell-1.conf".to_string(),
            "geoip.dat".to_string(),
        ];
        let manifest = snapshot_prev(&kdir, &names, &old_meta).unwrap();
        assert!(manifest.meta_present);
        // Simulate swap: overwrite, delete stale, add new file.
        std::fs::write(kdir.join("xray"), b"new-bin").unwrap();
        std::fs::write(kdir.join("config.json"), b"new-config").unwrap();
        std::fs::remove_file(kdir.join("snell-1.conf")).unwrap();
        std::fs::write(kdir.join("geoip.dat"), b"geo").unwrap();
        std::fs::write(kdir.join("meta.json"), b"{}").unwrap();
        let restored = restore_prev(&kdir, &manifest).unwrap();
        assert_eq!(restored.installed_version, "1.0");
        assert_eq!(std::fs::read(kdir.join("xray")).unwrap(), b"old-bin");
        assert_eq!(
            std::fs::read(kdir.join("config.json")).unwrap(),
            b"old-config"
        );
        assert_eq!(std::fs::read(kdir.join("snell-1.conf")).unwrap(), b"stale");
        assert!(!kdir.join("geoip.dat").exists());
        // Prev generation kept for inspection/retry, exactly one.
        assert!(read_prev_manifest(&kdir).is_some());
        assert!(!kdir.join(PREV_NEW_DIR_NAME).exists());
        assert!(!kdir.join(PREV_OLD_DIR_NAME).exists());
        let _ = std::fs::remove_dir_all(&kdir);
    }

    #[test]
    fn staged_probe_rewrites_and_output_truncation() {
        let snell = "[snell-server]\nlisten = [::]:8443\npsk = secret\nmode = default\n";
        let out = rewrite_snell_probe(snell, 19001).unwrap();
        assert!(out.contains("listen = 127.0.0.1:19001"), "{out}");
        assert!(out.contains("psk = secret"));
        assert!(rewrite_snell_probe("[snell-server]\npsk = x\n", 1).is_err());
        assert!(rewrite_snell_probe("listen = example.com:8443\n", 1).is_err());
        assert!(rewrite_snell_probe("listen = 0.0.0.0:99999\n", 1).is_err());

        let mieru = r#"{"portBindings":[{"portRange":"8000-8010","protocol":"UDP"}],"users":[{"name":"a","password":"p"}],"listenIPAddress":"0.0.0.0","mtu":1400}"#;
        let out = rewrite_mieru_probe(mieru, 19002).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["portBindings"][0]["port"], 19002);
        assert_eq!(v["portBindings"][0]["protocol"], "UDP");
        assert_eq!(v["listenIPAddress"], "127.0.0.1");
        assert_eq!(v["mtu"], 1400);
        assert!(rewrite_snell_probe("listen = 0.0.0.0:8443\nlisten = 0.0.0.0:8444\n", 1).is_err());
        assert!(rewrite_mieru_probe(
            r#"{"portBindings":[{"portRange":"9000-8000","protocol":"TCP"}]}"#,
            19003
        )
        .is_err());
        assert!(rewrite_mieru_probe(
            r#"{"portBindings":[{"port":99999,"protocol":"TCP"}]}"#,
            19003
        )
        .is_err());
        assert!(rewrite_mieru_probe("not json", 1).is_err());
        assert!(rewrite_mieru_probe(r#"{"users":[]}"#, 1).is_err());

        let long = "x".repeat(5000);
        let truncated = truncate_check_output(&format!("first\n{long}\nlast line"));
        assert!(truncated.chars().count() <= 801);
        assert!(truncated.ends_with("last line"));

        let cfg = r#"{"experimental":{"v2ray_api":{"listen":"127.0.0.1:1"}},"inbounds":[]}"#;
        let stripped = strip_v2ray_api_content(cfg).unwrap();
        assert!(!stripped.contains("v2ray_api"), "{stripped}");
        assert!(strip_v2ray_api_content(r#"{"inbounds":[]}"#).is_none());
    }

    #[tokio::test]
    async fn staged_check_probe_alive_and_exit() {
        let dir = staged_test_dir("probe");
        let alive = dir.join("alive.sh");
        std::fs::write(&alive, "#!/bin/sh\nexec sleep 30\n").unwrap();
        let dead = dir.join("dead.sh");
        std::fs::write(&dead, "#!/bin/sh\necho 'bad mode' >&2\nexit 3\n").unwrap();
        for f in [&alive, &dead] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let job = |bin: &Path| CheckJob {
            ktype: "xray".into(),
            label: "probe".into(),
            bin: bin.to_path_buf(),
            args: vec![],
            env: HashMap::new(),
            probe: true,
        };
        run_kernel_checks(&[job(&alive)], &dir, None).await.unwrap();
        let err = run_kernel_checks(&[job(&dead)], &dir, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("探活失败") && err.contains("bad mode"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fake xray: `-test` rejects configs containing BAD, the real
    /// run dies on DIE and otherwise sleeps. Exercises the full
    /// staged apply: check failure keeps the old process/config,
    /// start failure rolls back to the previous trio.
    #[tokio::test]
    async fn staged_apply_check_fail_keeps_old_and_start_fail_rolls_back() {
        if unsafe { libc::geteuid() } == 0 {
            // Root test env would need the privilege-drop caps;
            // the AsAgent path is what this exercises.
            return;
        }
        // Unprivileged test runners should not hit a live host root daemon
        // socket (which would chown the temp dir and fail with EPERM).
        struct DisableRootdGuard;
        impl Drop for DisableRootdGuard {
            fn drop(&mut self) {
                crate::root_daemon::set_disable_socket_for_test(false);
            }
        }
        crate::root_daemon::set_disable_socket_for_test(true);
        let _disable_rootd = DisableRootdGuard;
        std::env::set_var("FLYX_ALLOW_KERNEL_AS_AGENT", "1");
        let data = staged_test_dir("apply");
        let kdir = data.join("kernels").join("xray");
        std::fs::create_dir_all(&kdir).unwrap();
        let bin = kdir.join("xray");
        std::fs::write(
            &bin,
            "#!/bin/sh\n\
             if [ \"$2\" = \"-test\" ]; then\n\
             \x20 grep -q BAD \"$4\" && { echo 'unknown field BAD' >&2; exit 1; }\n\
             \x20 exit 0\n\
             fi\n\
             grep -q DIE config.json && { echo 'bind failed DIE' >&2; exit 1; }\n\
             exec sleep 1000\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin_sha = hash_file_sha256(&bin).unwrap();
        let meta = PersistedKernelMeta {
            version: "1.0".into(),
            installed_version: "1.0".into(),
            config_hash: "hash0".into(),
            enabled: true,
            args: vec!["run".into(), "-c".into(), "config.json".into()],
            bin_name: "xray".into(),
            installed_sha256: bin_sha,
            ..Default::default()
        };
        crate::config::write_file_atomic(
            &kdir.join("meta.json"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();
        std::fs::write(kdir.join("config.json"), "{\"v\":0}").unwrap();

        let manager = KernelManager::new(&data, None);
        let apply = |content: &str, hash: &str| KernelApplyRequest {
            r#type: "xray".into(),
            version: "1.0".into(),
            files: vec![flyx_common::protocol::KernelFile {
                name: "config.json".into(),
                content: content.into(),
            }],
            args: vec!["run".into(), "-c".into(), "config.json".into()],
            hash: hash.into(),
            enabled: true,
            ..Default::default()
        };

        // Good apply 1 + 2: second snapshots the first as prev.
        let st = manager.apply(apply("{\"v\":1}", "hash1")).await.unwrap();
        assert!(st.running && st.config_hash == "hash1", "{st:?}");
        let st = manager.apply(apply("{\"v\":2}", "hash2")).await.unwrap();
        assert!(st.running && st.config_hash == "hash2", "{st:?}");
        assert!(!read_meta(&kdir).unwrap().pending_start);

        // Check failure: old process/config/meta untouched.
        let err = manager
            .apply(apply("{\"BAD\":true}", "hash-bad"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("校验失败") && err.contains("旧版继续运行"), "{err}");
        let status = manager.status().await;
        let k = &status.kernels[0];
        assert!(k.running, "{k:?}");
        assert_eq!(k.config_hash, "hash2");
        assert!(k.error.contains("校验失败"), "{}", k.error);
        assert_eq!(
            std::fs::read_to_string(kdir.join("config.json")).unwrap(),
            "{\"v\":2}"
        );
        assert_eq!(read_meta(&kdir).unwrap().config_hash, "hash2");
        assert!(!staging_dir(&kdir).exists());

        // Start failure after check passes: rollback to hash2 trio.
        let err = manager
            .apply(apply("{\"DIE\":true}", "hash-die"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("已自动回滚"), "{err}");
        let status = manager.status().await;
        let k = &status.kernels[0];
        assert!(k.running, "{k:?}");
        assert_eq!(k.config_hash, "hash2");
        assert_eq!(k.version, "1.0");
        assert!(k.error.contains("已自动回滚"), "{}", k.error);
        assert_eq!(
            std::fs::read_to_string(kdir.join("config.json")).unwrap(),
            "{\"v\":2}"
        );
        let meta = read_meta(&kdir).unwrap();
        assert_eq!(meta.config_hash, "hash2");
        assert!(!meta.pending_start);
        assert!(!staging_dir(&kdir).exists());
        manager.stop_all().await;
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Disabled apply with a desired version that differs from
    /// the installed one and no download spec (panel strips it
    /// when the kernel will not run): the stop/config must land,
    /// installed_version keeps the old value, and even a binary
    /// failing hash re-verification cannot block the stop. The
    /// desired version installs on the first enabled sync.
    #[tokio::test]
    async fn disabled_apply_version_mismatch_still_stops() {
        let data = staged_test_dir("disabled-mismatch");
        let kdir = data.join("kernels").join("xray");
        std::fs::create_dir_all(&kdir).unwrap();
        // Binary content deliberately disagrees with the
        // recorded hash (tampered / legacy shape).
        std::fs::write(kdir.join("xray"), b"tampered-bin").unwrap();
        std::fs::write(kdir.join("config.json"), "{\"v\":0}").unwrap();
        let meta = PersistedKernelMeta {
            version: "1.0".into(),
            installed_version: "1.0".into(),
            config_hash: "hash0".into(),
            enabled: true,
            args: vec!["run".into(), "-c".into(), "config.json".into()],
            bin_name: "xray".into(),
            installed_sha256: "0".repeat(64),
            ..Default::default()
        };
        crate::config::write_file_atomic(
            &kdir.join("meta.json"),
            &serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .unwrap();

        let manager = KernelManager::new(&data, None);
        let st = manager
            .apply(KernelApplyRequest {
                r#type: "xray".into(),
                version: "2.0".into(),
                download: None,
                files: vec![flyx_common::protocol::KernelFile {
                    name: "config.json".into(),
                    content: "{\"v\":2}".into(),
                }],
                args: vec!["run".into(), "-c".into(), "config.json".into()],
                hash: "hash-disabled".into(),
                enabled: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!st.running && !st.enabled, "{st:?}");
        // Reported version is the actually-installed one.
        assert_eq!(st.version, "1.0");
        assert_eq!(st.config_hash, "hash-disabled");
        let meta = read_meta(&kdir).unwrap();
        assert_eq!(meta.version, "2.0", "desired version recorded");
        assert_eq!(meta.installed_version, "1.0", "installed keeps old value");
        assert!(!meta.enabled && !meta.pending_start);
        // Config landed, binary untouched.
        assert_eq!(
            std::fs::read_to_string(kdir.join("config.json")).unwrap(),
            "{\"v\":2}"
        );
        assert_eq!(std::fs::read(kdir.join("xray")).unwrap(), b"tampered-bin");
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Fresh snell/mieru with no inbounds (pre-install): panel
    /// sends enabled=false + desired version + no download spec
    /// (mieru shape below also exercises the agent-side no-work
    /// flip from enabled=true). Must succeed as stopped, create
    /// no binary, and not claim the desired version installed —
    /// so the panel neither errors nor reverts the desired
    /// version, and the first inbound sync installs for real.
    #[tokio::test]
    async fn no_inbound_snell_mieru_preinstall_apply_stopped() {
        let data = staged_test_dir("preinstall");
        let manager = KernelManager::new(&data, None);
        for (ktype, version, enabled) in
            [("snell", "5.0.1", false), ("mieru", "3.41.0", true)]
        {
            let st = manager
                .apply(KernelApplyRequest {
                    r#type: ktype.into(),
                    version: version.into(),
                    download: None,
                    hash: format!("hash-{ktype}"),
                    enabled,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(!st.running && !st.enabled, "{ktype}: {st:?}");
            assert_eq!(st.version, "", "{ktype} must not claim installed");
            let kdir = data.join("kernels").join(ktype);
            let meta = read_meta(&kdir).unwrap();
            assert_eq!(meta.version, version);
            assert_eq!(meta.installed_version, "");
            assert!(!meta.enabled && !meta.pending_start);
            assert!(
                !kdir.join(default_bin_name(ktype)).exists(),
                "{ktype} binary must not be created by a stopped apply"
            );
        }
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn kernel_writable_dir_rejects_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-acme-symlink-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        // Fresh create works and is a real 0700 dir.
        let acme = dir.join("acme");
        ensure_kernel_writable_dir(&acme, None, 0o700, false).unwrap();
        assert!(acme.is_dir() && !acme.is_symlink());
        // Existing real dir is fine.
        ensure_kernel_writable_dir(&acme, None, 0o700, false).unwrap();
        // Symlink redirect is refused.
        std::fs::remove_dir(&acme).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &acme).unwrap();
        assert!(ensure_kernel_writable_dir(&acme, None, 0o700, false).is_err());
        // Regular file in the way is refused.
        std::fs::remove_file(&acme).unwrap();
        std::fs::write(&acme, b"x").unwrap();
        assert!(ensure_kernel_writable_dir(&acme, None, 0o700, false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_writable_dir_agent_group_0750() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "flyx-acme-mode-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let acme = dir.join("acme");
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // Kernel uid = self here (chown to self always allowed);
        // group must become agent egid, mode exactly 0750, even
        // starting from a legacy 0700.
        ensure_acme_writable_dir(&acme, Some((euid, 61101))).unwrap();
        let meta = std::fs::symlink_metadata(&acme).unwrap();
        assert_eq!(meta.uid(), euid);
        assert_eq!(meta.gid(), egid);
        assert_eq!(meta.permissions().mode() & 0o7777, 0o750);
        std::fs::set_permissions(&acme, std::fs::Permissions::from_mode(0o700)).unwrap();
        ensure_acme_writable_dir(&acme, Some((euid, 61101))).unwrap();
        let meta = std::fs::symlink_metadata(&acme).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o750);
        // AsAgent: plain 0700.
        ensure_acme_writable_dir(&acme, None).unwrap();
        let meta = std::fs::symlink_metadata(&acme).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn kernel_repair_plan_modes() {
        let p = kernel_repair_plan(Some((61101, 61101)), 1000, 1000);
        assert_eq!((p.owner_uid, p.group_gid), (1000, 61101));
        assert_eq!((p.kernel_uid, p.kernel_gid), (61101, 61101));
        // acme group is the agent egid, not the kernel gid.
        assert_eq!(p.agent_gid, 1000);
        assert_eq!((p.dir_mode, p.file_mode, p.exec_mode), (0o750, 0o640, 0o750));
        let p = kernel_repair_plan(None, 1000, 1001);
        assert_eq!((p.owner_uid, p.group_gid), (1000, 1001));
        assert_eq!((p.dir_mode, p.file_mode, p.exec_mode), (0o700, 0o600, 0o700));
    }

    #[test]
    fn permission_failure_classification() {
        let eperm = anyhow::anyhow!(std::io::Error::from_raw_os_error(1))
            .context("chown 内核路径失败: /var/lib/flyx-agent/kernels/singbox");
        assert!(is_permission_failure(&eperm));
        // EROFS: missing /run/mita under ProtectSystem=strict —
        // the root daemon outside the namespace can pre-create it.
        let erofs = anyhow::anyhow!(std::io::Error::from_raw_os_error(30))
            .context("创建目录失败: /run/mita");
        assert!(is_permission_failure(&erofs));
        let wide = anyhow::anyhow!("内核路径 /x 已归内核用户所有但权限 777 过宽，且 agent 无权修正");
        assert!(is_permission_failure(&wide));
        let link = anyhow::anyhow!("内核路径 /x 是符号链接，拒绝启动内核；请检查并移除后重试");
        assert!(!is_permission_failure(&link));
        let other = anyhow::anyhow!("内核配置解析失败");
        assert!(!is_permission_failure(&other));
    }

    #[test]
    fn kernel_dir_repair_validation_fixed_path() {
        let root = std::env::temp_dir().join(format!(
            "flyx-kernel-repair-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("kernels").join("singbox");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(validate_kernel_dir_for_repair(&dir, "singbox").is_ok());
        // Wrong type / non-whitelisted / mismatched leaf.
        assert!(validate_kernel_dir_for_repair(&dir, "xray").is_err());
        assert!(validate_kernel_dir_for_repair(&dir, "../../etc").is_err());
        // Traversal component.
        let trav = root.join("kernels").join("..").join("kernels").join("singbox");
        assert!(validate_kernel_dir_for_repair(&trav, "singbox").is_err());
        // Relative path.
        assert!(validate_kernel_dir_for_repair(
            Path::new("kernels/singbox"),
            "singbox"
        )
        .is_err());
        // Symlinked kernel dir refused.
        let real = root.join("real-singbox");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&real, &dir).unwrap();
        assert!(validate_kernel_dir_for_repair(&dir, "singbox").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn kernel_repair_script_contract() {
        // Whitelist + fixed layout re-checked as root, symlink refusal,
        // acme contents pruned from the main passes, argv-only
        // ids/modes, post-verify.
        assert!(KERNEL_REPAIR_SCRIPT.contains("xray|singbox|snell|mieru"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("[ \"$(basename \"$parent\")\" = \"kernels\" ]"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("-type l"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("-path \"$dir/acme\" -prune"));
        // Symlink refusal covers the whole tree, acme subtree
        // included: the scan is a plain whole-tree -type l find
        // (never follows links), not the old acme-pruned check, and
        // a failed scan fails closed with the same exit 25.
        assert!(KERNEL_REPAIR_SCRIPT.contains("check_no_symlinks() {"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("links=$(find \"$dir\" -type l -print) || exit 25"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("[ -z \"$links\" ] || exit 25"));
        assert!(!KERNEL_REPAIR_SCRIPT.contains("-path \"$dir/acme\" -prune -o -type l"));
        // The kernel dir / kernels parent themselves are re-checked
        // as real directories on every scan (exit 24), so swapping
        // either for a link mid-repair also aborts.
        assert!(KERNEL_REPAIR_SCRIPT
            .contains("[ -d \"$dir\" ] && [ ! -L \"$dir\" ] || exit 24"));
        assert!(KERNEL_REPAIR_SCRIPT
            .contains("[ -d \"$parent\" ] && [ ! -L \"$parent\" ] || exit 24"));
        // Re-check immediately before every mutating find pass:
        // main dirs / exec files / regular files, then the three
        // acme passes. A link planted after an earlier pass must
        // abort before the next chown/chmod, not slip through on
        // the strength of the initial pre-check.
        for pass in [
            "check_no_symlinks\nfind \"$dir\" -path \"$dir/acme\" -prune -o -type d",
            "check_no_symlinks\nfind \"$dir\" -path \"$dir/acme\" -prune -o -type f -perm /111",
            "check_no_symlinks\nfind \"$dir\" -path \"$dir/acme\" -prune -o -type f ! -perm /111",
            "check_no_symlinks\n  find \"$dir/acme\" -type d",
            "check_no_symlinks\n  find \"$dir/acme\" -type f -name '*.crt'",
            "check_no_symlinks\n  find \"$dir/acme\" -type f ! -name '*.crt'",
        ] {
            assert!(
                KERNEL_REPAIR_SCRIPT.contains(pass),
                "mutating pass not preceded by symlink re-check: {pass}"
            );
        }
        // Plus the re-check before the acme mkdir, before the
        // /run/mita mkdir and its chown, before the ancestor chmod
        // and the final one before success is reported: 6 passes
        // + 5 = 11 calls (the definition line is
        // `check_no_symlinks() {`, so it is not counted by the
        // trailing-newline pattern).
        assert_eq!(KERNEL_REPAIR_SCRIPT.matches("check_no_symlinks\n").count(), 11);
        // mieru /run/mita is pre-created/normalized by the repair
        // (kernel-owned 0755), symlink refused — the acme trap one
        // level further out, on tmpfs.
        assert!(KERNEL_REPAIR_SCRIPT.contains("if [ \"$base\" = mieru ]; then"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("if [ -L /run/mita ]; then exit 35; fi"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("mkdir /run/mita || exit 35"));
        assert!(KERNEL_REPAIR_SCRIPT
            .contains("chown -h \"$kuser:$kgroup\" /run/mita || exit 35"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod 755 /run/mita || exit 35"));
        // Missing acme is created by the repair (sing-box only) so
        // the retry cannot create it agent-owned and fail chown
        // without CAP_CHOWN; a symlinked acme is never mkdir'd over.
        assert!(KERNEL_REPAIR_SCRIPT.contains(
            "if [ \"$base\" = singbox ] && [ ! -e \"$dir/acme\" ] && [ ! -L \"$dir/acme\" ]; then"
        ));
        assert!(KERNEL_REPAIR_SCRIPT.contains("mkdir \"$dir/acme\" || exit 29"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("check_no_symlinks\nexit 0"));
        // Every chown is -h: a path swapped for a link mid-pass
        // must not have its target's ownership changed.
        assert_eq!(KERNEL_REPAIR_SCRIPT.matches("-exec chown -h ").count(), 6);
        assert!(!KERNEL_REPAIR_SCRIPT.contains("-exec chown \""));
        // acme store: dirs/certs agent-group readable, keys 600,
        // never rolled back to kernel-group 700.
        assert!(KERNEL_REPAIR_SCRIPT.contains("agroup=\"$9\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chown -h \"$kuser:$agroup\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chown -h \"$kuser:$kgroup\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("-name '*.crt'"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod \"$dmode\" {} + || exit 29"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod \"$fmode\" {} + || exit 29"));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod 600"));
        assert!(!KERNEL_REPAIR_SCRIPT.contains("chmod 700 \"$dir/acme\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chown -h \"$owner:$group\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod \"$dmode\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod \"$fmode\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("chmod \"$emode\""));
        assert!(KERNEL_REPAIR_SCRIPT.contains("! -uid \"$owner\""));
        // Exit-code contract: per-pass failures stay distinct.
        for code in ["exit 20", "exit 21", "exit 22", "exit 23", "exit 24", "exit 25",
                     "exit 26", "exit 27", "exit 28", "exit 29", "exit 30", "exit 31",
                     "exit 32", "exit 33", "exit 34", "exit 35"] {
            assert!(KERNEL_REPAIR_SCRIPT.contains(code), "missing {code}");
        }
        // No panel/user input is interpolated into the script text.
        assert!(!KERNEL_REPAIR_SCRIPT.contains("flyx-agent/kernels"));
    }

    #[test]
    fn kernel_root_fix_command_contents() {
        let plan = kernel_repair_plan(Some((61101, 61101)), 1000, 1000);
        let cmd = kernel_root_fix_command(
            Path::new("/var/lib/flyx-agent/kernels/singbox"),
            &plan,
        );
        assert!(cmd.contains("chown -h 1000:61101"));
        assert!(cmd.contains("chmod 750"));
        assert!(cmd.contains("chmod 640"));
        assert!(cmd.contains("-prune"));
        assert!(cmd.contains("chown -h 61101:61101"));
        // acme dirs/certs grouped by agent egid (1000 here).
        assert!(cmd.contains("chown -h 61101:1000"));
        assert!(cmd.contains("*.crt"));
        // Same symlink caliber as KERNEL_REPAIR_SCRIPT: kernel dir
        // and kernels parent must be real directories, and the
        // whole tree (acme included) is scanned for links — not
        // the old acme-pruned check — with a failed scan failing
        // closed via the `links=$(...) && [ -z ... ]` chain.
        assert!(cmd.contains("[ -d '/var/lib/flyx-agent/kernels/singbox' ]"));
        assert!(cmd.contains("[ ! -L '/var/lib/flyx-agent/kernels/singbox' ]"));
        assert!(cmd.contains("[ -d '/var/lib/flyx-agent/kernels' ]"));
        assert!(cmd.contains("[ ! -L '/var/lib/flyx-agent/kernels' ]"));
        assert!(cmd.contains("links=$(find '/var/lib/flyx-agent/kernels/singbox' -type l -print)"));
        assert!(cmd.contains("[ -z \"$links\" ]"));
        assert!(!cmd.contains("-prune -o -type l"));
        // Re-checked immediately before every mutating pass (3 main
        // + 3 acme), exactly like the repair script.
        assert_eq!(cmd.matches("check_no_symlinks && find").count(), 6);
        // Every chown is -h; none may follow a swapped-in link.
        assert_eq!(cmd.matches("-exec chown ").count(), 6);
        assert_eq!(cmd.matches("-exec chown -h ").count(), 6);
        // Missing acme is created for sing-box (like the repair
        // script); a symlinked acme is refused by the scan, and
        // failures are no longer masked by `; true` / stderr
        // suppression.
        assert!(cmd.contains("mkdir '/var/lib/flyx-agent/kernels/singbox'/acme"));
        assert!(cmd.contains("if [ -d '/var/lib/flyx-agent/kernels/singbox'/acme ]"));
        assert!(cmd.contains("[ ! -L '/var/lib/flyx-agent/kernels/singbox'/acme ]"));
        assert!(!cmd.contains("; true"));
        assert!(!cmd.contains("2>/dev/null"));
        // Ancestors made traverse-only like the repair script, so
        // an operator stuck on an ancestor mode does not paste a
        // command that "succeeds" and fails the same way forever.
        assert!(cmd.contains("grand=$(dirname '/var/lib/flyx-agent/kernels')"));
        assert!(cmd.contains("chmod 711 '/var/lib/flyx-agent/kernels'"));
        assert!(cmd.contains("chmod 711 \"$grand\""));
        // sing-box command must not touch /run/mita.
        assert!(!cmd.contains("/run/mita"));
        // mieru variant pre-creates/normalizes /run/mita like the
        // repair script (symlink refused, kernel-owned 0755).
        let plan = kernel_repair_plan(Some((61103, 61103)), 0, 0);
        let cmd = kernel_root_fix_command(
            Path::new("/var/lib/flyx-agent/kernels/mieru"),
            &plan,
        );
        assert!(cmd.contains("[ ! -L /run/mita ]"));
        assert!(cmd.contains("mkdir /run/mita"));
        assert!(cmd.contains("chown -h 61103:61103 /run/mita"));
        assert!(cmd.contains("chmod 755 /run/mita"));
        assert!(cmd.contains("chmod 711 '/var/lib/flyx-agent/kernels'"));
        assert!(!cmd.contains("; true"));
    }

    #[test]
    fn writable_dir_usable_accepts_kernel_owned_within_mode() {
        let ids = Some((61101, 1000)); // kernel uid, agent egid
        // Exact shape and legacy kernel:kernel 0700 both usable:
        // group exactness only serves cert-presence inspection.
        assert!(writable_dir_usable(61101, 0o750, ids, 0o750));
        assert!(writable_dir_usable(61101, 0o700, ids, 0o750));
        // Not kernel-owned, kernel cannot write, broader than
        // desired, special bits, or AsAgent: not usable.
        assert!(!writable_dir_usable(0, 0o750, ids, 0o750));
        assert!(!writable_dir_usable(61101, 0o500, ids, 0o750));
        assert!(!writable_dir_usable(61101, 0o755, ids, 0o750));
        assert!(!writable_dir_usable(61101, 0o2750, ids, 0o750));
        assert!(!writable_dir_usable(61101, 0o700, None, 0o750));
    }

    #[test]
    fn acme_usable_legacy_group_does_not_block_start() {
        // Legacy acme owned by the kernel uid with a foreign group
        // and 0700: migration to agent-group 0750 is attempted,
        // but where chown is denied (no CAP_CHOWN) the usable
        // state must be accepted instead of failing the start.
        // (As root the migration simply succeeds; either way Ok.)
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "flyx-acme-usable-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let acme = dir.join("acme");
        std::fs::create_dir_all(&acme).unwrap();
        std::fs::set_permissions(&acme, std::fs::Permissions::from_mode(0o700)).unwrap();
        let euid = unsafe { libc::geteuid() };
        ensure_acme_writable_dir(&acme, Some((euid, 61101))).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_tree_normalized_recursively() {
        // Migration chown -R left the whole acme store agent-owned
        // with loose modes: ensure must fix contents recursively,
        // not just the top dir — dirs/certs agent-group readable,
        // private keys 0600 kernel-owned.
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(
            acme_entry_target(true, false, Some((61101, 61101)), 1000, 1000),
            (61101, 1000, 0o750)
        );
        assert_eq!(
            acme_entry_target(false, true, Some((61101, 61101)), 1000, 1000),
            (61101, 1000, 0o640)
        );
        assert_eq!(
            acme_entry_target(false, false, Some((61101, 61101)), 1000, 1000),
            (61101, 61101, 0o600)
        );
        assert_eq!(acme_entry_target(true, false, None, 1000, 1001), (1000, 1001, 0o700));
        assert_eq!(acme_entry_target(false, true, None, 1000, 1001), (1000, 1001, 0o600));

        // The filesystem half chowns the private key to the
        // kernel gid (61101): unprivileged test runs (not root,
        // not in that group) get EPERM by design, which made the
        // whole suite red on the build machine. Skip that half
        // with a note; root runs still exercise it for real.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!(
                "acme_tree_normalized_recursively: skipping filesystem half (non-root, chown to kernel gid would EPERM)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "flyx-acme-tree-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let acme = dir.join("acme");
        let sub = acme.join("certificates").join("example.com");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("example.com.crt"), b"cert").unwrap();
        std::fs::write(sub.join("example.com.key"), b"key").unwrap();
        for p in [&acme, &acme.join("certificates"), &sub] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        for p in [sub.join("example.com.crt"), sub.join("example.com.key")] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        }
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // Kernel uid = self so chown succeeds unprivileged.
        ensure_acme_writable_dir(&acme, Some((euid, 61101))).unwrap();
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&acme), 0o750);
        assert_eq!(mode(&sub), 0o750);
        assert_eq!(std::fs::symlink_metadata(&sub).unwrap().gid(), egid);
        assert_eq!(mode(&sub.join("example.com.crt")), 0o640);
        assert_eq!(mode(&sub.join("example.com.key")), 0o600);
        // Symlink inside the store fails closed.
        std::os::unix::fs::symlink("/etc/passwd", acme.join("link")).unwrap();
        assert!(ensure_acme_writable_dir(&acme, Some((euid, 61101))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_with_repair_fn_repairs_twice_for_late_acme_failure() {
        // First attempt fails in the tree walk (acme not yet
        // created), repair succeeds, retry creates acme agent-owned
        // and fails chown (no CAP_CHOWN): a second repair must run
        // instead of surfacing 已自动修复但仍无法准备启动.
        let plan = kernel_repair_plan(Some((61101, 61101)), 0, 0);
        let mut attempts = 0;
        let mut repairs = 0;
        prepare_with_repair_fn(
            Path::new("/var/lib/flyx-agent/kernels/singbox"),
            "singbox",
            &plan,
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(anyhow::anyhow!(std::io::Error::from_raw_os_error(1))
                        .context("chown 内核路径失败: /var/lib/flyx-agent/kernels/singbox"))
                } else {
                    Ok(())
                }
            },
            |_| {
                repairs += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(attempts, 3);
        assert_eq!(repairs, 2);
        // Permission failure that never clears: bounded at two
        // repairs, then the 已自动修复 error surfaces.
        let mut repairs = 0;
        let err = prepare_with_repair_fn(
            Path::new("/var/lib/flyx-agent/kernels/singbox"),
            "singbox",
            &plan,
            || {
                Err(anyhow::anyhow!(std::io::Error::from_raw_os_error(1))
                    .context("chown /var/lib/flyx-agent/kernels/singbox/acme 失败"))
            },
            |_| {
                repairs += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(repairs, 2);
        assert!(format!("{err:#}").contains("已自动修复但仍无法准备启动"));
    }

    #[test]
    fn prepare_with_root_repair_skips_non_permission_errors() {
        // Symlink refusal must not reach the root daemon: the error
        // comes back untouched (no 自动修复 wording appended).
        let err = prepare_with_root_repair(
            Path::new("/var/lib/flyx-agent/kernels/singbox"),
            "singbox",
            Some((61101, 61101)),
            || Err(anyhow::anyhow!("内核路径 /x 是符号链接，拒绝启动内核")),
        )
        .unwrap_err();
        assert!(!format!("{err:#}").contains("自动修复"));
        // Success path never repairs.
        let mut calls = 0;
        prepare_with_root_repair(
            Path::new("/var/lib/flyx-agent/kernels/singbox"),
            "singbox",
            None,
            || {
                calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
    }

    #[test]
    fn extract_binary_skips_directory_with_same_basename() {
        // ZIP containing directory "xray/" before actual binary "xray/xray"
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts = zip::write::SimpleFileOptions::default();
            w.add_directory("xray/", opts).unwrap();
            w.start_file("xray/xray", opts).unwrap();
            w.write_all(b"REAL_XRAY_ELF").unwrap();
            w.finish().unwrap();
        }
        let extracted = extract_binary(&zip_bytes, "zip", "xray").unwrap();
        assert_eq!(extracted, b"REAL_XRAY_ELF");

        // tar.gz containing directory "sing-box/" before regular file "sing-box/sing-box"
        let mut tar_gz = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut tar_gz, flate2::Compression::default());
            let mut tar = tar::Builder::new(enc);
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(tar::EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_mode(0o755);
            tar.append_data(&mut dir_hdr, "sing-box", std::io::empty())
                .unwrap();

            let payload = b"REAL_SINGBOX_ELF";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o755);
            tar.append_data(&mut file_hdr, "sing-box/sing-box", &payload[..])
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let extracted_tar = extract_binary(&tar_gz, "tar.gz", "sing-box").unwrap();
        assert_eq!(extracted_tar, b"REAL_SINGBOX_ELF");
    }

    #[test]
    fn extract_binary_from_file_streams_and_skips_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-kernel-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build tar.gz with a symlink named "xray" BEFORE the regular file "xray/xray"
        let tar_path = dir.join("test.tar.gz");
        let tar_out = dir.join("xray-from-tar");
        {
            let file = std::fs::File::create(&tar_path).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut tar = tar::Builder::new(enc);

            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            tar.append_link(&mut link_hdr, "xray", "/etc/passwd").unwrap();

            let payload = b"STREAMED_TAR_BIN";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o755);
            tar.append_data(&mut file_hdr, "xray/xray", &payload[..]).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        // M11: a symlink masquerading as the wanted binary rejects the
        // whole archive instead of being silently skipped.
        assert!(extract_binary_from_file(&tar_path, "tar.gz", "xray", &tar_out).is_err());

        // Build zip with directory entry before regular binary
        let zip_path = dir.join("test.zip");
        let zip_out = dir.join("xray-from-zip");
        {
            let file = std::fs::File::create(&zip_path).unwrap();
            let mut w = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            w.add_directory("bin/", opts).unwrap();
            w.start_file("bin/xray", opts).unwrap();
            w.write_all(b"STREAMED_ZIP_BIN").unwrap();
            w.finish().unwrap();
        }
        extract_binary_from_file(&zip_path, "zip", "xray", &zip_out).unwrap();
        assert_eq!(std::fs::read(&zip_out).unwrap(), b"STREAMED_ZIP_BIN");

        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn validate_apply_request_m11_caps_and_templates() {
        use flyx_common::protocol::{ExtraBinary, GeoFile, KernelFile};
        let spec = |args: Vec<&str>| ProcessSpec {
            name: "p1".into(),
            bin: String::new(),
            args: args.into_iter().map(|a| a.to_string()).collect(),
            env: HashMap::new(),
        };
        // Panel shapes pass.
        let mut req = KernelApplyRequest {
            r#type: "xray".into(),
            args: vec!["run".into(), "-c".into(), "config.json".into()],
            ..Default::default()
        };
        assert!(validate_apply_request(&req).is_ok());
        req.r#type = "snell".into();
        req.args = vec![];
        req.processes = vec![spec(vec!["-c", "snell-3.conf"])];
        assert!(validate_apply_request(&req).is_ok());
        req.r#type = "mieru".into();
        req.args = vec!["run".into()];
        req.processes = vec![spec(vec!["run"])];
        req.processes[0].env.insert("MITA_CONFIG_JSON_FILE".into(), "config.json".into());
        assert!(validate_apply_request(&req).is_ok());

        // Arbitrary args / traversal rejected.
        req.args = vec!["run".into(), "-c".into(), "../etc/passwd".into()];
        assert!(validate_apply_request(&req).is_err());
        req.r#type = "xray".into();
        req.processes = vec![];
        req.args = vec!["run".into(), "-c".into(), "config.json".into(), "--evil".into()];
        assert!(validate_apply_request(&req).is_err());

        // Process count cap.
        req.args = vec!["run".into(), "-c".into(), "config.json".into()];
        req.processes = (0..=MAX_PROCESSES).map(|_| spec(vec!["run", "-c", "config.json"])).collect();
        assert!(validate_apply_request(&req).is_err());
        req.processes = vec![];

        // Dangerous / non-allowlisted env rejected.
        let mut p = spec(vec!["run", "-c", "config.json"]);
        p.env.insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
        req.processes = vec![p.clone()];
        assert!(validate_apply_request(&req).is_err());
        p.env.clear();
        p.env.insert("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into());
        req.processes = vec![p.clone()];
        assert!(validate_apply_request(&req).is_err());
        p.env.clear();
        p.env.insert("MITA_UDS_PATH".into(), "x".repeat(MAX_ENV_VALUE_BYTES + 1));
        req.processes = vec![p];
        assert!(validate_apply_request(&req).is_err());
        req.processes = vec![];

        // Undeclared process bin rejected; declared extra passes.
        let mut p = spec(vec!["run", "-c", "config.json"]);
        p.bin = "helper".into();
        req.processes = vec![p.clone()];
        assert!(validate_apply_request(&req).is_err());
        req.extras = vec![ExtraBinary { name: "helper".into(), version: "1".into(), download: None }];
        assert!(validate_apply_request(&req).is_ok());
        req.processes = vec![];

        // Extras / geo / files caps.
        req.extras = (0..=MAX_EXTRAS)
            .map(|i| ExtraBinary { name: format!("h{i}"), version: "1".into(), download: None })
            .collect();
        assert!(validate_apply_request(&req).is_err());
        req.extras = vec![];
        req.geo_data = (0..=MAX_GEO_FILES)
            .map(|i| GeoFile { name: format!("g{i}.dat"), url: "https://example.com/x".into(), sha256: String::new(), panel_token: String::new() })
            .collect();
        assert!(validate_apply_request(&req).is_err());
        req.geo_data = vec![];
        req.files = vec![KernelFile {
            name: "config.json".into(),
            content: "x".repeat(MAX_FILE_BYTES + 1),
        }];
        assert!(validate_apply_request(&req).is_err());
    }

    #[test]
    fn extract_rejects_traversal_and_oversized_archives() {
        // Zip with traversal entry name.
        let mut zip_bytes = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("../xray", opts).unwrap();
            w.write_all(b"EVIL").unwrap();
            w.finish().unwrap();
        }
        assert!(extract_binary(&zip_bytes, "zip", "xray").is_err());

        // Tar whose single entry declares more than the total cap:
        // rejected on the header before any payload is read.
        let mut tar_gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut tar_gz, flate2::Compression::fast());
            let mut hdr = tar::Header::new_gnu();
            hdr.set_path("xray").unwrap();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(MAX_ARCHIVE_TOTAL_BYTES + 1);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            enc.write_all(hdr.as_bytes()).unwrap();
            enc.finish().unwrap();
        }
        assert!(extract_binary(&tar_gz, "tar.gz", "xray").is_err());

        assert!(validate_archive_entry_path("/etc/passwd").is_err());
        assert!(validate_archive_entry_path("a/../../b").is_err());
        assert!(validate_archive_entry_path("sing-box/sing-box").is_ok());
    }

    #[test]
    fn validate_apply_request_geodata_checks() {
        use flyx_common::protocol::{ExtraBinary, GeoFile};

        let mut req = KernelApplyRequest {
            r#type: "xray".to_string(),
            ..Default::default()
        };
        req.geo_data.push(GeoFile {
            name: "geoip.dat".to_string(),
            url: String::new(),
            sha256: String::new(),
            panel_token: String::new(),
        });
        assert!(validate_apply_request(&req).is_ok());

        // M20: geodata download without pinned hash rejected.
        req.geo_data[0].url = "https://example.com/geoip.dat".to_string();
        assert!(validate_apply_request(&req).is_err());
        req.geo_data[0].url = String::new();

        // Path traversal / invalid name rejected
        req.geo_data[0].name = "../evil.dat".to_string();
        assert!(validate_apply_request(&req).is_err());

        // Collision with meta.json rejected
        req.geo_data[0].name = "meta.json".to_string();
        assert!(validate_apply_request(&req).is_err());

        // Collision with main binary rejected
        req.geo_data[0].name = "xray".to_string();
        assert!(validate_apply_request(&req).is_err());

        // Collision with extra binary rejected
        req.extras.push(ExtraBinary {
            name: "bin/helper".to_string(),
            version: "1.0".to_string(),
            download: None,
        });
        req.geo_data[0].name = "helper".to_string();
        assert!(validate_apply_request(&req).is_err());
    }

    #[test]
    fn m20_pinned_hash_required_and_validated() {
        let mut dl = KernelDownload {
            url: "https://github.com/XTLS/Xray-core/releases/download/v1/x.zip".into(),
            checksum_url: "https://github.com/XTLS/Xray-core/releases/download/v1/x.zip.dgst".into(),
            archive: "zip".into(),
            bin_name: "xray".into(),
            arch_map: HashMap::new(),
            sha256: HashMap::new(),
            github: None,
            panel_tokens: HashMap::new(),
        };
        // No pinned hash: same-origin checksum_url does not substitute.
        assert!(required_expected_sha(&dl, "amd64").is_err());
        assert!(validate_download_spec(&dl).is_ok());
        // Malformed hash rejected at spec validation and install gate.
        dl.sha256.insert("amd64".into(), "not-a-hash".into());
        assert!(required_expected_sha(&dl, "amd64").is_err());
        assert!(validate_download_spec(&dl).is_err());
        // Valid pinned hash accepted (case-normalized).
        dl.sha256.insert("amd64".into(), "A".repeat(64));
        assert_eq!(required_expected_sha(&dl, "amd64").unwrap(), "a".repeat(64));
        assert!(validate_download_spec(&dl).is_ok());
        // Hash for a different arch does not cover this arch.
        assert!(required_expected_sha(&dl, "arm64").is_err() || go_arch_name() == "amd64");
    }

    #[test]
    fn m20_installed_file_reverification() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-m20-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("xray");
        std::fs::write(&bin, b"REAL_BIN").unwrap();
        let recorded = hash_file_sha256(&bin).unwrap();
        assert!(verify_recorded_hash(&bin, &recorded, "xray").is_ok());
        // Tampered file refused.
        std::fs::write(&bin, b"EVIL_BIN").unwrap();
        assert!(verify_recorded_hash(&bin, &recorded, "xray").is_err());
        // Legacy meta without recorded hash refused.
        assert!(verify_recorded_hash(&bin, "", "xray").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_url_allowlist() {
        // Official hosts pass.
        assert!(validate_download_url("https://github.com/XTLS/Xray-core/releases/download/v1/x.zip").is_ok());
        assert!(validate_download_url("https://objects.githubusercontent.com/x").is_ok());
        assert!(validate_download_url("https://dl.nssurge.com/snell/x.zip").is_ok());
        // Arbitrary / mirror hosts refused without agent-local config.
        assert!(validate_download_url("https://evil.example.com/x.zip").is_err());
        assert!(validate_download_url("https://unconfigured-mirror.example.org/https://github.com/a/b").is_err());
        assert!(validate_download_url("https://github.com.evil.example.com/x").is_err());
        // Non-default port / userinfo / http on official host refused.
        assert!(validate_download_url("https://github.com:8443/x").is_err());
        assert!(validate_download_url("https://user@github.com/x").is_err());
        assert!(validate_download_url("http://github.com/x").is_err());
        // The old panel-relay mirror shape is gone: relay URLs are
        // just non-allowlisted hosts now, signed or not, https or
        // http. Panel-cache downloads are built by the agent from
        // its own panel config, never accepted as a supplied URL —
        // so even the kernel/file endpoint shape is refused here.
        assert!(validate_download_url(
            "https://panel.example.com/api/v1/open_api/gh/t/123.abc/https://github.com/a/b/releases/x.zip"
        )
        .is_err());
        assert!(validate_download_url(
            "http://panel.example.com:6365/api/v1/open_api/gh/https://github.com/a/b/x.zip"
        )
        .is_err());
        assert!(validate_download_url(
            "https://panel.example.com/api/v1/open_api/gh/https://evil.example.com/x.zip"
        )
        .is_err());
        assert!(validate_download_url(
            "https://panel.example.com/api/v1/open_api/kernel/file/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?token=x"
        )
        .is_err());
    }

    #[test]
    fn panel_kernel_file_url_building() {
        let sha = "a".repeat(64);
        // Base trailing slash trimmed; sha is the path segment,
        // token the only query parameter.
        assert_eq!(
            panel_kernel_file_url("https://panel.example.com/", &sha, "tok123").unwrap(),
            format!(
                "https://panel.example.com/api/v1/open_api/kernel/file/{sha}?token=tok123"
            )
        );
        // http panel + port + path prefix (agent's own config).
        assert_eq!(
            panel_kernel_file_url("http://127.0.0.1:6365", &sha, "tok123").unwrap(),
            format!("http://127.0.0.1:6365/api/v1/open_api/kernel/file/{sha}?token=tok123")
        );
        // Uppercase pinned hash normalized to lowercase cache key.
        let upper = "A".repeat(64);
        assert!(panel_kernel_file_url("https://panel.example.com", &upper, "t")
            .unwrap()
            .contains(&format!("/file/{sha}?")));
        // Token characters outside the unreserved set are
        // percent-encoded: a token cannot break out of its query
        // parameter or smuggle a second one.
        assert_eq!(
            panel_kernel_file_url("https://panel.example.com", &sha, "a+b/c=&d?e#f").unwrap(),
            format!(
                "https://panel.example.com/api/v1/open_api/kernel/file/{sha}?token=a%2Bb%2Fc%3D%26d%3Fe%23f"
            )
        );
        // Label is token-free.
        let label = panel_kernel_file_label("https://panel.example.com/", &sha);
        assert_eq!(
            label,
            format!(
                "https://panel.example.com/api/v1/open_api/kernel/file/{sha}?token=<redacted>"
            )
        );
        // Invalid sha / token / base rejected; errors never echo
        // the token.
        for (base, hash, token) in [
            ("https://panel.example.com", "not-a-hash", "tok-secret"),
            ("https://panel.example.com", sha.as_str(), ""),
            ("https://panel.example.com", sha.as_str(), "has space-secret"),
            ("ftp://panel.example.com", sha.as_str(), "tok-secret"),
            ("https://user@panel.example.com", sha.as_str(), "tok-secret"),
            ("https://panel.example.com?x=1", sha.as_str(), "tok-secret"),
            ("https://panel.example.com#frag", sha.as_str(), "tok-secret"),
            ("https://", sha.as_str(), "tok-secret"),
            ("", sha.as_str(), "tok-secret"),
        ] {
            let err = panel_kernel_file_url(base, hash, token).unwrap_err();
            assert!(
                !format!("{err:#}").contains("secret"),
                "error leaked token: {err:#}"
            );
        }
    }

    #[test]
    fn panel_file_token_validation() {
        assert!(validate_panel_file_token("abc123").is_ok());
        assert!(validate_panel_file_token("exp.sig-_~+/=").is_ok());
        assert!(validate_panel_file_token(&"a".repeat(1024)).is_ok());
        assert!(validate_panel_file_token("").is_err());
        assert!(validate_panel_file_token(&"a".repeat(1025)).is_err());
        assert!(validate_panel_file_token("has space").is_err());
        assert!(validate_panel_file_token("line\nbreak").is_err());
        assert!(validate_panel_file_token("tab\ttoken").is_err());
        assert!(validate_panel_file_token("令牌").is_err());
    }

    #[test]
    fn validate_download_spec_panel_tokens() {
        let mut dl = KernelDownload {
            url: String::new(),
            checksum_url: String::new(),
            archive: "zip".into(),
            bin_name: "xray".into(),
            arch_map: HashMap::new(),
            sha256: HashMap::from([("amd64".to_string(), "a".repeat(64))]),
            github: None,
            panel_tokens: HashMap::from([("amd64".to_string(), "tok123".to_string())]),
        };
        assert!(validate_download_spec(&dl).is_ok());
        // Bad arch key rejected.
        dl.panel_tokens = HashMap::from([("../amd64".to_string(), "tok123".to_string())]);
        assert!(validate_download_spec(&dl).is_err());
        // Empty / malformed token rejected (never silently
        // downgraded to the direct channel), without leaking it.
        dl.panel_tokens = HashMap::from([("amd64".to_string(), String::new())]);
        assert!(validate_download_spec(&dl).is_err());
        dl.panel_tokens =
            HashMap::from([("amd64".to_string(), "bad token-secret".to_string())]);
        let err = validate_download_spec(&dl).unwrap_err();
        assert!(!format!("{err:#}").contains("secret"), "{err:#}");
        dl.panel_tokens = HashMap::from([("amd64".to_string(), "a".repeat(1025))]);
        assert!(validate_download_spec(&dl).is_err());
        // Entry-count cap.
        dl.panel_tokens = (0..=MAX_PANEL_TOKENS)
            .map(|i| (format!("arch{i}"), "tok123".to_string()))
            .collect();
        assert!(validate_download_spec(&dl).is_err());
    }

    #[test]
    fn validate_apply_request_geodata_panel_token() {
        use flyx_common::protocol::GeoFile;
        let mut req = KernelApplyRequest {
            r#type: "xray".to_string(),
            ..Default::default()
        };
        // Panel cache direct supply: empty url + token + pin passes.
        req.geo_data.push(GeoFile {
            name: "geoip.dat".to_string(),
            url: String::new(),
            sha256: "b".repeat(64),
            panel_token: "tok123".to_string(),
        });
        assert!(validate_apply_request(&req).is_ok());
        // Token without pinned hash rejected (pin is cache key +
        // verification hash).
        req.geo_data[0].sha256 = String::new();
        assert!(validate_apply_request(&req).is_err());
        req.geo_data[0].sha256 = "b".repeat(64);
        // Malformed token rejected without leaking it.
        req.geo_data[0].panel_token = "bad token-secret".to_string();
        let err = validate_apply_request(&req).unwrap_err();
        assert!(!format!("{err:#}").contains("secret"), "{err:#}");
        // Token alongside an official URL also passes (panel
        // channel wins at download time).
        req.geo_data[0].panel_token = "tok123".to_string();
        req.geo_data[0].url = "https://github.com/a/b/geoip.dat".to_string();
        assert!(validate_apply_request(&req).is_ok());
    }

    #[test]
    fn version_and_arch_charset() {
        assert!(validate_version_str("26.11.9").is_ok());
        assert!(validate_version_str("v1.14.9").is_ok());
        assert!(validate_version_str("latest").is_ok());
        assert!(validate_version_str("").is_ok());
        assert!(validate_version_str("../../etc").is_err());
        assert!(validate_version_str("1.0/../x").is_err());
        assert!(validate_version_str("1.0;rm").is_err());
        assert!(validate_version_str("-1.0").is_err());
        assert!(validate_arch_str("arm64-v8a").is_ok());
        assert!(validate_arch_str("../x").is_err());
    }

    #[test]
    fn m20_version_change_without_download_errors() {
        assert!(check_version_change("xray", "1.0", "2.0", false).is_err());
        assert!(check_version_change("xray", "1.0", "2.0", true).is_ok());
        assert!(check_version_change("xray", "1.0", "1.0", false).is_ok());
        assert!(check_version_change("xray", "1.0", "latest", false).is_ok());
        assert!(check_version_change("xray", "", "2.0", false).is_ok());
    }

    #[test]
    fn stats_settlement_monotonic_across_restarts() {
        let mut st = StatsSettlement::default();
        assert_eq!(st.settle("xray", 7, "up", 100), 100);
        assert_eq!(st.settle("xray", 7, "up", 250), 250);
        // Kernel restart: raw resets, offset folds the old total.
        assert_eq!(st.settle("xray", 7, "up", 30), 280);
        assert_eq!(st.settle("xray", 7, "up", 30), 280);
        // Second restart with no traffic in between (absent = 0).
        assert_eq!(st.settle("xray", 7, "up", 0), 280);
        assert_eq!(st.settle("xray", 7, "up", 10), 290);
        // Directions and kernels settle independently; panel sums.
        assert_eq!(st.settle("xray", 7, "down", 500), 500);
        assert_eq!(st.settle("singbox", 7, "up", 50), 50);
        assert_eq!(st.settle("xray", 8, "up", 5), 5);
    }

    #[test]
    fn singbox_version_tags_parse() {
        assert!(parse_singbox_version_tags(
            "sing-box version 1.14.9\nTags: with_quic,with_v2ray_api,with_acme\n"
        ));
        assert!(!parse_singbox_version_tags(
            "sing-box version 1.14.9\nTags: with_quic,with_clash_api,with_acme\n"
        ));
        assert!(!parse_singbox_version_tags("sing-box version 1.14.9\n"));
    }

    #[test]
    fn deprecation_warning_parse_singbox_and_generic() {
        let w = parse_deprecation_warning(
            "WARN[0000] legacy DNS servers is deprecated in sing-box 1.12.0 and will be removed in sing-box 1.14.0, checkout documentation for migration: https://sing-box.sagernet.org/migration/",
        )
        .unwrap();
        assert_eq!(w.feature, "legacy DNS servers");
        assert_eq!(w.deprecated_in, "1.12.0");
        assert_eq!(w.removed_in, "1.14.0");
        assert!(!w.message.contains("://"), "{}", w.message);
        let w = parse_deprecation_warning(
            "2026/12/30 08:00:00 [Warning] transport/internet: the feature X is deprecated and will be removed in 27.1.0",
        )
        .unwrap();
        assert!(w.feature.contains("feature X"), "{}", w.feature);
        assert_eq!(w.removed_in, "27.1.0");
        assert!(parse_deprecation_warning("INFO started").is_none());
        assert!(parse_deprecation_warning("deprecated").is_none());
        // Control characters / ANSI are stripped, fields truncated.
        let long = format!("WARN[0000] \x1b[31m{} is deprecated in 1.12.0", "x".repeat(500));
        let w = parse_deprecation_warning(&long).unwrap();
        assert!(w.feature.chars().count() <= 120);
        assert!(!w.message.contains('\x1b'));
        assert!(w.message.chars().count() <= 300);
    }

    #[tokio::test]
    async fn deprecation_dedupe_and_log_tail() {
        let deps: DeprecationBuf = Arc::new(Mutex::new(Vec::new()));
        record_deprecation(&deps, "WARN[0000] legacy DNS servers is deprecated in sing-box 1.12.0").await;
        record_deprecation(&deps, "WARN[0001] legacy DNS servers is deprecated in sing-box 1.12.0").await;
        record_deprecation(&deps, "WARN[0002] legacy special outbounds is deprecated in sing-box 1.11.0").await;
        assert_eq!(deps.lock().await.len(), 2);

        let logs = new_log_buf();
        push_log(&logs, "old line".into()).await;
        let since = log_current_seq(&logs).await;
        push_log(&logs, "FATAL unknown field \"bogus_field\"".into()).await;
        push_log(&logs, "".into()).await;
        push_log(&logs, "exit".into()).await;
        let tail = new_log_tail(&logs, since, 5).await;
        assert!(tail.contains("unknown field"), "{tail}");
        assert!(!tail.contains("old line"), "{tail}");
    }

    #[test]
    fn binary_version_output_parse() {
        assert_eq!(
            parse_binary_version_output("sing-box version 1.14.9\nTags: with_quic\n").as_deref(),
            Some("1.14.9")
        );
        assert_eq!(
            parse_binary_version_output("Xray 26.12.22 (Xray, Penetrates Everything.) abc (go1.27.1 linux/amd64)\n").as_deref(),
            Some("26.12.22")
        );
        assert_eq!(
            parse_binary_version_output("mita version 3.41.0").as_deref(),
            Some("3.41.0")
        );
        assert_eq!(
            parse_binary_version_output("sing-box version 1.15.0-alpha.2").as_deref(),
            Some("1.15.0-alpha.2")
        );
        assert!(parse_binary_version_output("no version here").is_none());
        assert!(binary_version_args("snell").is_none());
    }

    #[test]
    fn merge_exit_error_keeps_rich_detail() {
        // Generic/empty becomes exit + tail (unknown field survives).
        let e = merge_exit_error("", "exit status: 1", "unknown field \"x\" | exit");
        assert!(e.contains("unknown field"), "{e}");
        // Rich error kept, annotated once.
        let e = merge_exit_error("校验失败: unknown field \"x\"", "exit status: 1", "tail");
        assert!(e.starts_with("校验失败"), "{e}");
        assert!(e.contains("进程已退出"), "{e}");
        let e2 = merge_exit_error(&e, "exit status: 1", "tail");
        assert_eq!(e, e2);
        // Generic previous exit is replaced, not stacked.
        let e = merge_exit_error("process exited: exit status: 1", "exit status: 2", "");
        assert_eq!(e, "process exited: exit status: 2");
    }

    #[test]
    fn download_tmp_name_shape_and_sweep() {
        assert!(is_download_tmp_name(".xray.1234.0123456789abcdef.tmp"));
        assert!(is_download_tmp_name(".geoip.dat.42.aaaaaaaaaaaaaaaa.tmp"));
        assert!(!is_download_tmp_name("xray.1234.0123456789abcdef.tmp"));
        assert!(!is_download_tmp_name(".xray.tmp"));
        assert!(!is_download_tmp_name(".xray.1234.short.tmp"));
        assert!(!is_download_tmp_name(".config.json"));
        assert!(!is_download_tmp_name("..tmp"));

        let dir = std::env::temp_dir().join(format!(
            "flyx-tmp-sweep-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".xray.1.0123456789abcdef.tmp"), b"partial").unwrap();
        std::fs::write(dir.join("config.json"), b"{}").unwrap();
        std::fs::write(dir.join(".keep.tmp"), b"x").unwrap();
        sweep_stale_download_tmps(&dir);
        assert!(!dir.join(".xray.1.0123456789abcdef.tmp").exists());
        assert!(dir.join("config.json").exists());
        assert!(dir.join(".keep.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redirect_downgrade_detection() {
        let https = url::Url::parse("https://github.com/a/b").unwrap();
        let http = url::Url::parse("http://objects.githubusercontent.com/a/b").unwrap();
        assert!(redirect_is_downgrade(std::slice::from_ref(&https), &http));
        assert!(!redirect_is_downgrade(std::slice::from_ref(&http), &http));
        assert!(!redirect_is_downgrade(std::slice::from_ref(&https), &https));
        assert!(!redirect_is_downgrade(&[], &http));
    }

    #[test]
    fn acme_missing_cert_detection() {
        let cfg = serde_json::json!({
            "inbounds": [
                { "type": "vless", "tls": { "enabled": true,
                    "acme": { "domain": ["node.example.com"] } } },
                { "type": "trojan", "tls": { "enabled": true,
                    "acme": { "domain": "b.example.com" } } },
                { "type": "socks" },
                { "type": "vless", "tls": { "acme": { "domain": ["../evil"] } } },
            ]
        });
        assert_eq!(
            acme_domains_from_config(&cfg),
            vec!["node.example.com".to_string(), "b.example.com".to_string()]
        );

        let dir = std::env::temp_dir().join(format!(
            "flyx-acme-missing-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cert_dir = dir
            .join("acme/certificates/acme-v02.api.letsencrypt.org-directory/node.example.com");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
        // No cert yet: both domains missing (readable store).
        assert_eq!(
            acme_cert_states(&dir),
            vec![
                ("node.example.com".to_string(), AcmeCertState::Missing),
                ("b.example.com".to_string(), AcmeCertState::Missing),
            ]
        );
        std::fs::write(cert_dir.join("node.example.com.crt"), b"cert").unwrap();
        assert_eq!(
            acme_cert_states(&dir),
            vec![
                ("node.example.com".to_string(), AcmeCertState::Present),
                ("b.example.com".to_string(), AcmeCertState::Missing),
            ]
        );
        // Empty cert file does not count as issued.
        std::fs::write(cert_dir.join("node.example.com.crt"), b"").unwrap();
        assert!(acme_cert_states(&dir)
            .iter()
            .all(|(_, st)| *st == AcmeCertState::Missing));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_cert_state_unknown_when_store_unreadable() {
        let dir = std::env::temp_dir().join(format!(
            "flyx-acme-unknown-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // acme path is a regular file: read_dir fails with a
        // non-NotFound error -> Unknown, never Missing.
        std::fs::write(dir.join("acme"), b"x").unwrap();
        assert_eq!(
            acme_cert_state(&dir.join("acme"), "node.example.com"),
            AcmeCertState::Unknown
        );
        // Absent store is genuinely Missing.
        assert_eq!(
            acme_cert_state(&dir.join("nope"), "node.example.com"),
            AcmeCertState::Missing
        );
        // PermissionDenied on a subdir -> Unknown (root bypasses
        // DAC, so only assert for non-root test runs).
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let store = dir.join("store");
            let sub = store.join("certificates");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                acme_cert_state(&store, "node.example.com"),
                AcmeCertState::Unknown
            );
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acme_report_grace_from_first_seen() {
        // 2 minutes, pinned: a wrong-IP domain must surface
        // promptly, not after the old 10-minute silence.
        assert_eq!(ACME_ISSUE_GRACE_MS, 120_000);
        let t0 = 1_000_000_000i64;
        // Within grace: never report, even readable Missing.
        assert!(!acme_should_report(AcmeCertState::Missing, t0, t0));
        assert!(!acme_should_report(
            AcmeCertState::Missing,
            t0,
            t0 + ACME_ISSUE_GRACE_MS
        ));
        // Past grace: only Missing reports.
        assert!(acme_should_report(
            AcmeCertState::Missing,
            t0,
            t0 + ACME_ISSUE_GRACE_MS + 1
        ));
        assert!(!acme_should_report(
            AcmeCertState::Unknown,
            t0,
            t0 + ACME_ISSUE_GRACE_MS + 1
        ));
        assert!(!acme_should_report(
            AcmeCertState::Present,
            t0,
            t0 + ACME_ISSUE_GRACE_MS + 1
        ));
    }
}


#[cfg(test)]
mod listening_port_tests {
    use super::parse_proc_net_listening_port;

    #[test]
    fn parses_tcp_listen_and_udp_bound_ports_only() {
        let tcp_listen = "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0";
        let tcp_estab = "   1: 0100007F:1F91 0100007F:C350 01 00000000:00000000 00:00000000 00000000 0 0";
        let udp_bound = "   2: 00000000:2328 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0";
        let udp_conn = "   3: 00000000:2329 0100007F:0035 01 00000000:00000000 00:00000000 00000000 0 0";
        assert_eq!(parse_proc_net_listening_port(tcp_listen, "0A"), Some(8080));
        assert_eq!(parse_proc_net_listening_port(tcp_estab, "0A"), None);
        assert_eq!(parse_proc_net_listening_port(udp_bound, "07"), Some(9000));
        assert_eq!(parse_proc_net_listening_port(udp_conn, "07"), None);
        assert_eq!(parse_proc_net_listening_port("garbage", "0A"), None);
    }
}
