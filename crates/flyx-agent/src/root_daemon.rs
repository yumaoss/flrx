//! Privileged root daemon.
//!
//! Runs as a separate root systemd service and exposes a narrow Unix
//! socket to the unprivileged `flyx-agent` service. The agent service
//! keeps `NoNewPrivileges=yes` and has no capability that can cross
//! into root; all privileged operations and per-kernel uid drops go
//! through this daemon.
//!
//! The daemon:
//!   * verifies the connecting peer uid via SO_PEERCRED (root or
//!     flyx-agent only), with a 0660 root:flyx-agent socket;
//!   * maps fixed opcodes to compile-time scripts/validators in
//!     `root_helper.rs`, rejecting any argument the agent did not derive;
//!   * spawns kernel processes itself (dropping to per-kernel uid/gid
//!     with bind-only caps + NO_NEW_PRIVS), handing the agent socket
//!     fds for stdout/stderr, exit status and signals. If the agent
//!     dies (control socket EOF), the child process group is killed;
//!   * runs the upgrade smoke candidate as nobody with a timeout.

use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::root_helper::{Caller, KernelExecRequest, RootOp};

pub const ROOT_DAEMON_PATH: &str = "/usr/local/lib/flyx/flyx-agent-rootd";
pub const ROOT_DAEMON_FLAG: &str = "--flyx-root-daemon";
pub const EARLY_APPLY_FLAG: &str = "--flyx-early-apply";
pub const ROOT_DAEMON_DIR: &str = "/run/flyx-agent-rootd";
pub const ROOT_DAEMON_SOCKET: &str = "/run/flyx-agent-rootd/helper.sock";

/// Wire protocol version implemented by this daemon. Bumped when new
/// request variants/fields are introduced in a way the agent must know
/// about; agents negotiate via `Hello` (legacy protocol 1 daemons close
/// the connection on the unknown request and are treated as compatible).
pub(crate) const ROOT_DAEMON_PROTOCOL: u32 = 3;
const LEGACY_DAEMON_PROTOCOL: u32 = 1;
const MAX_MSG_BYTES: usize = 32 * 1024 * 1024;
const MAX_NFT_SCRIPT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SMOKE_BYTES: u64 = 512 * 1024 * 1024;
const OWNED_NFT_TABLES: [&str; 5] = [
    "flyx",
    "flyx_quota",
    "flyx_fw",
    "flyx_kernel",
    "flyx_check_guard",
];

pub fn is_daemon_invocation() -> bool {
    std::env::args_os()
        .nth(1)
        .map(|a| a == std::ffi::OsStr::new(ROOT_DAEMON_FLAG))
        .unwrap_or(false)
}

pub fn is_early_apply_invocation() -> bool {
    std::env::args_os()
        .nth(1)
        .map(|a| a == std::ffi::OsStr::new(EARLY_APPLY_FLAG))
        .unwrap_or(false)
}

fn early_fragment_path_for_roots(path: &str, roots: &[std::path::PathBuf]) -> Option<String> {
    let norm = crate::root_helper::normalize_abs_path(path)?;
    let allowed = roots.iter().any(|root| {
        crate::root_helper::normalize_abs_path(
            &root.join("firewall-early.nft").to_string_lossy(),
        )
        .as_deref()
            == Some(norm.as_str())
    });
    allowed.then_some(norm)
}

/// Early-boot nft fragment applier: `flyx-fw-early.service` runs this
/// as root before network-pre. The fragment lives in the agent-writable
/// data dir, so it must pass the same FLYX-table script allowlist as
/// the daemon's runtime nft RPC before being handed to `nft -f -`.
pub(crate) fn run_early_apply() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("early firewall apply 仅允许 root 运行");
    }
    let args: Vec<String> = std::env::args().skip(2).collect();
    if args.len() != 1 {
        bail!("early firewall apply 参数错误");
    }
    let roots = crate::root_helper::trusted_data_roots();
    let path = early_fragment_path_for_roots(&args[0], &roots)
        .ok_or_else(|| anyhow!("early firewall 片段路径不在受信任数据目录"))?;
    let meta = std::fs::symlink_metadata(&path)
        .with_context(|| format!("检查 early firewall 片段失败: {path}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("early firewall 片段不是普通文件或为符号链接");
    }
    if meta.len() == 0 || meta.len() > MAX_NFT_SCRIPT_BYTES as u64 {
        bail!("early firewall 片段大小非法");
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("打开 early firewall 片段失败: {path}"))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() || fmeta.len() == 0 || fmeta.len() > MAX_NFT_SCRIPT_BYTES as u64 {
        bail!("early firewall 片段属性非法");
    }
    let mut script = String::new();
    Read::by_ref(&mut file)
        .take(MAX_NFT_SCRIPT_BYTES as u64 + 1)
        .read_to_string(&mut script)
        .context("读取 early firewall 片段失败")?;
    if script.len() as u64 > MAX_NFT_SCRIPT_BYTES as u64 {
        bail!("early firewall 片段过大");
    }
    validate_nft_script(&script)?;
    let Some(mut cmd) = crate::privs::helper_std("nft", crate::privs::MASK_NET_ADMIN) else {
        bail!("找不到受信任的 nft 可执行文件");
    };
    cmd.args(["-f", "-"]).stdin(Stdio::piped());
    let mut child = cmd.spawn().context("启动 nft 失败")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .context("向 nft 写入 early firewall 脚本失败")?;
    }
    let status = child.wait().context("等待 nft 失败")?;
    if !status.success() {
        bail!("nft 应用 early firewall 脚本失败: {status}");
    }
    Ok(())
}

#[cfg(test)]
static DISABLE_SOCKET_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn set_disable_socket_for_test(disabled: bool) {
    DISABLE_SOCKET_FOR_TEST.store(disabled, std::sync::atomic::Ordering::SeqCst);
}

pub fn socket_available() -> bool {
    #[cfg(test)]
    if DISABLE_SOCKET_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    std::fs::symlink_metadata(ROOT_DAEMON_SOCKET)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_socket())
        .unwrap_or(false)
}

fn lookup_uid_gid(name: &str) -> Option<(u32, u32)> {
    let content = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in content.lines() {
        let mut p = line.split(':');
        if p.next()? != name {
            continue;
        }
        let _pw = p.next()?;
        let uid = p.next()?.parse().ok()?;
        let gid = p.next()?.parse().ok()?;
        return Some((uid, gid));
    }
    None
}

fn lookup_gid(name: &str) -> Option<u32> {
    let content = std::fs::read_to_string("/etc/group").ok()?;
    for line in content.lines() {
        let mut p = line.split(':');
        if p.next()? != name {
            continue;
        }
        let _pw = p.next()?;
        let gid = p.next()?.parse().ok()?;
        return Some(gid);
    }
    None
}

fn allowed_uid(uid: u32) -> bool {
    uid == 0 || lookup_uid_gid("flyx-agent").map(|(u, _)| u) == Some(uid)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum DaemonRequest {
    Root {
        op: String,
        prefix: String,
        args: Vec<String>,
    },
    Spawn {
        ktype: String,
        cwd: String,
        exe: String,
        args: Vec<String>,
        env: Vec<[String; 2]>,
        capture_stdout: bool,
        capture_stderr: bool,
    },
    Smoke {
        path: String,
    },
    Hello {
        protocol: u32,
        agent_version: String,
    },
    Nft {
        args: Vec<String>,
        stdin: Option<String>,
    },
    Conntrack {
        args: Vec<String>,
        timeout_ms: u64,
    },
    Probe {
        kind: String,
        ip: String,
        timeout_ms: u64,
        max_hops: u32,
    },
    SysctlWrite {
        path: String,
        value: String,
    },
    SysctlProbe {
        path: String,
    },
    TuneConf {
        path: String,
        content: String,
    },
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DaemonResponse {
    ok: bool,
    error: Option<String>,
    pid: Option<u32>,
    output: Option<String>,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

impl DaemonResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            ..Default::default()
        }
    }
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------
// SCM_RIGHTS helpers
// ---------------------------------------------------------------------------

fn try_send_fds(
    sock: RawFd,
    data: &[u8],
    fds: &[RawFd],
    flags: libc::c_int,
) -> std::io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let data_len = std::mem::size_of_val(fds) as u32;
    let space = unsafe { libc::CMSG_SPACE(data_len) } as usize;
    let mut cmsg = vec![0u64; (space + 7) / 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = space as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(data_len) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr() as *const u8,
                libc::CMSG_DATA(c),
                data_len as usize,
            );
        }
    }
    let n = unsafe { libc::sendmsg(sock, &msg, flags | libc::MSG_NOSIGNAL) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

async fn send_fds_async(stream: &UnixStream, data: &[u8], fds: &[RawFd]) -> std::io::Result<()> {
    loop {
        match try_send_fds(
            stream.as_raw_fd(),
            data,
            fds,
            libc::MSG_DONTWAIT,
        ) {
            Ok(n) if n == data.len() => return Ok(()),
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short sendmsg",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                stream.writable().await?;
            }
            Err(e) => return Err(e),
        }
    }
}

fn recv_fds_raw(
    sock: RawFd,
    data: &mut [u8],
    max_fds: usize,
) -> std::io::Result<(usize, Vec<RawFd>)> {
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let space = unsafe { libc::CMSG_SPACE((max_fds * 4) as u32) } as usize;
    let mut cmsg = vec![0u64; (space + 7) / 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    let n = loop {
        let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n;
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    let mut fds = Vec::new();
    if n > 0 {
        let mut c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !c.is_null() {
            if unsafe { (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS } {
                let hdr = unsafe { libc::CMSG_LEN(0) } as usize;
                let clen = unsafe { (*c).cmsg_len } as usize;
                if clen >= hdr && (clen - hdr) % 4 == 0 {
                    let count = (clen - hdr) / 4;
                    let ptr = unsafe { libc::CMSG_DATA(c) };
                    for i in 0..count {
                        let mut fd: RawFd = -1;
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                ptr.add(i * 4),
                                &mut fd as *mut RawFd as *mut u8,
                                4,
                            );
                        }
                        if fd >= 0 {
                            fds.push(fd);
                        }
                    }
                }
            }
            c = unsafe { libc::CMSG_NXTHDR(&msg, c) };
        }
    }
    Ok((n.max(0) as usize, fds))
}

fn write_json_sync(stream: &mut StdUnixStream, value: &DaemonRequest) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_MSG_BYTES {
        bail!("daemon 请求过大");
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    Ok(())
}

fn read_json_sync<T: DeserializeOwned>(stream: &mut StdUnixStream) -> Result<T> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_MSG_BYTES {
        bail!("daemon 响应长度非法");
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn read_json_async<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_MSG_BYTES {
        bail!("daemon 请求长度非法");
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn write_json_async(stream: &mut UnixStream, value: &DaemonResponse) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

fn connect_daemon(timeout: Duration) -> Result<StdUnixStream> {
    if !socket_available() {
        bail!(
            "root daemon socket 不可用: {ROOT_DAEMON_SOCKET}（请检查 flyx-agent-rootd.service）"
        );
    }
    let stream = StdUnixStream::connect(ROOT_DAEMON_SOCKET)
        .with_context(|| format!("无法连接 root daemon: {ROOT_DAEMON_SOCKET}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

fn request_response(
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<(DaemonResponse, Vec<RawFd>)> {
    let mut stream = connect_daemon(timeout)?;
    write_json_sync(&mut stream, req)?;
    let resp: DaemonResponse = read_json_sync(&mut stream)?;
    let mut fds = Vec::new();
    if resp.ok && matches!(req, DaemonRequest::Spawn { .. }) {
        let mut marker = [0u8; 1];
        let (n, got) = recv_fds_raw(stream.as_raw_fd(), &mut marker, 8)?;
        if n != 1 || marker[0] != b'F' {
            for fd in &got {
                unsafe { libc::close(*fd) };
            }
            bail!("root daemon 未返回进程文件描述符");
        }
        fds = got;
    }
    // Drain one byte/token? No: response ends after JSON unless fds message;
    // closing stream tells daemon we are done.
    Ok((resp, fds))
}


// ---------------------------------------------------------------------------
// Network administration RPCs
//
// The agent service no longer carries CAP_NET_ADMIN / CAP_NET_RAW. nft,
// conntrack, /proc/sys/net writes and ping/traceroute probes are executed
// by the root daemon instead. Every argument packet is validated here
// before a trusted binary is spawned or a sysctl file is touched.
// ---------------------------------------------------------------------------

/// Result of a daemon-executed trusted command (nft/conntrack/probe).
pub(crate) struct RemoteCmdOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl RemoteCmdOutput {
    pub(crate) fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// True when the agent itself still holds `mask` (legacy unit/root agent):
/// keep working locally for backward compatibility. The shipped unit only
/// carries CAP_NET_BIND_SERVICE, so every network admin op goes via daemon.
pub(crate) fn has_local_net_cap(mask: u64) -> bool {
    crate::privs::has_cap_mask(mask)
}

fn valid_nft_ident(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_owned_nft_table_name(name: &str) -> bool {
    OWNED_NFT_TABLES.contains(&name)
}

fn valid_nft_family(s: &str) -> bool {
    matches!(s, "inet" | "ip" | "ip6" | "arp" | "bridge" | "netdev")
}

fn valid_quota_element(raw: &str) -> bool {
    let t = raw.trim();
    let Some(inner) = t.strip_prefix('{').and_then(|x| x.strip_suffix('}')) else {
        return false;
    };
    let inner = inner.trim();
    if inner.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() || p.parse::<u16>().is_err() {
            return false;
        }
        count += 1;
        if count > 64 {
            return false;
        }
    }
    true
}

/// Validate the top-level statement of an nft script (outside table braces).
fn validate_nft_top_level(stmt: &str, header: bool) -> Result<()> {
    let tokens: Vec<&str> = stmt.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(());
    }
    match tokens.as_slice() {
        ["table", "inet", name] if is_owned_nft_table_name(name) => {
            let _ = header;
            Ok(())
        }
        ["delete", "table", "inet", name] if !header && is_owned_nft_table_name(name) => Ok(()),
        ["add", "table", "inet", name] if !header && is_owned_nft_table_name(name) => Ok(()),
        ["flush", "table", "inet", name] if !header && is_owned_nft_table_name(name) => Ok(()),
        _ => bail!("nft 脚本包含不允许的顶层语句: {stmt}"),
    }
}

/// Validate an nft script before the daemon feeds it to `nft -f -`.
///
/// Only FLYX-owned tables may be declared or mutated. The parser tracks
/// braces/quotes/comments so a script cannot close a FLYX table block and
/// issue commands against host tables (`ip filter`, `inet firewalld`, ...)
/// or global directives (`flush ruleset`, `include`, ...).
pub(crate) fn validate_nft_script(script: &str) -> Result<()> {
    if script.trim().is_empty() {
        bail!("nft 脚本为空");
    }
    if script.len() > MAX_NFT_SCRIPT_BYTES {
        bail!("nft 脚本过大");
    }
    let mut depth = 0usize;
    let mut stmt = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut comment = false;
    let mut word = String::new();
    let mut prev_word = String::new();
    let flush_stmt = |stmt: &mut String| -> Result<()> {
        if !stmt.trim().is_empty() {
            validate_nft_top_level(stmt, false)?;
            stmt.clear();
        }
        Ok(())
    };
    let check_word = |word: &mut String,
                          prev_word: &mut String|
     -> Result<()> {
        if word.is_empty() {
            return Ok(());
        }
        let lower = word.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "include" | "import" | "define" | "undefine" | "redefine"
        ) {
            bail!("nft 脚本包含不允许的指令: {lower}");
        }
        if lower == "ruleset"
            && matches!(prev_word.as_str(), "flush" | "destroy" | "add" | "delete")
        {
            bail!("nft 脚本包含不允许的全局 ruleset 操作");
        }
        *prev_word = lower;
        word.clear();
        Ok(())
    };
    for c in script.chars() {
        if comment {
            if c == '\n' {
                comment = false;
                check_word(&mut word, &mut prev_word)?;
                if depth == 0 {
                    flush_stmt(&mut stmt)?;
                }
            }
            continue;
        }
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                in_quote = None;
            }
            continue;
        }
        match c {
            '#' => {
                check_word(&mut word, &mut prev_word)?;
                comment = true;
            }
            '"' | '\'' => {
                check_word(&mut word, &mut prev_word)?;
                if depth == 0 {
                    stmt.push(c);
                }
                in_quote = Some(c);
            }
            '{' => {
                check_word(&mut word, &mut prev_word)?;
                if depth == 0 {
                    validate_nft_top_level(&stmt, true)?;
                    stmt.clear();
                }
                depth += 1;
            }
            '}' => {
                check_word(&mut word, &mut prev_word)?;
                if depth == 0 {
                    bail!("nft 脚本花括号不匹配");
                }
                depth -= 1;
                if depth == 0 {
                    stmt.clear();
                }
            }
            '\n' | ';' if depth == 0 => {
                check_word(&mut word, &mut prev_word)?;
                flush_stmt(&mut stmt)?;
            }
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' => {
                word.push(c);
                if depth == 0 {
                    stmt.push(c);
                }
            }
            _ => {
                check_word(&mut word, &mut prev_word)?;
                if depth == 0 {
                    stmt.push(c);
                }
            }
        }
    }
    check_word(&mut word, &mut prev_word)?;
    if in_quote.is_some() {
        bail!("nft 脚本引号不匹配");
    }
    if depth != 0 {
        bail!("nft 脚本花括号不匹配");
    }
    flush_stmt(&mut stmt)?;
    Ok(())
}

pub(crate) fn validate_nft_request(args: &[String], stdin: Option<&str>) -> Result<()> {
    if args.len() > 16 {
        bail!("nft 参数过多");
    }
    if args.iter().any(|a| a.len() > 256 || a.chars().any(|c| c.is_control())) {
        bail!("nft 参数非法");
    }
    let mut need_stdin = false;
    let ok = match args {
        [flag] if flag == "-v" => true,
        [a, b] if a == "list" && (b == "tables" || b == "chains") => true,
        [a, b, fam, tbl] if a == "list" && b == "table" => {
            valid_nft_family(fam) && valid_nft_ident(tbl, 64)
        }
        [a, b, c, fam, tbl] if a == "-j" && b == "list" && c == "table" => {
            fam == "inet" && valid_nft_ident(tbl, 64)
        }
        [a, b, c, fam, tbl] if a == "list" && b == "counters" && c == "table" => {
            fam == "inet" && valid_nft_ident(tbl, 64)
        }
        [a, b, c, tbl] if a == "delete" && b == "table" && c == "inet" => {
            is_owned_nft_table_name(tbl)
        }
        [a, b, c, tbl, set, elem] if a == "add" && b == "element" && c == "inet" => {
            tbl == "flyx_quota" && set == "blocked_ports" && valid_quota_element(elem)
        }
        [a, b, c, tbl, set, elem] if a == "get" && b == "element" && c == "inet" => {
            tbl == "flyx_quota" && set == "blocked_ports" && valid_quota_element(elem)
        }
        [a, b, c, tbl, set, elem] if a == "delete" && b == "element" && c == "inet" => {
            tbl == "flyx_quota" && set == "blocked_ports" && valid_quota_element(elem)
        }
        [a, b, c] if a == "-c" && b == "-f" && c == "-" => {
            need_stdin = true;
            true
        }
        [a, b] if a == "-f" && b == "-" => {
            need_stdin = true;
            true
        }
        _ => false,
    };
    if !ok {
        bail!("nft 参数不在允许范围内");
    }
    if need_stdin {
        let script = stdin.ok_or_else(|| anyhow!("nft -f - 需要 stdin 脚本"))?;
        validate_nft_script(script)?;
    } else if stdin.is_some() {
        bail!("该 nft 请求不接受 stdin");
    }
    Ok(())
}

pub(crate) fn validate_conntrack_args(args: &[String]) -> Result<()> {
    if args.len() < 5 || args.len() > 13 {
        bail!("conntrack 参数数量非法");
    }
    if args[0] != "-D" || args[1] != "-f" || args[3] != "-p" {
        bail!("conntrack 参数不在允许范围内");
    }
    if !matches!(args[2].as_str(), "ipv4" | "ipv6") {
        bail!("conntrack 地址族非法");
    }
    if !valid_nft_ident(&args[4].to_ascii_lowercase(), 16) {
        bail!("conntrack 协议非法");
    }
    let mut i = 5usize;
    let mut saw_port = false;
    let mut saw_source = false;
    let mut saw_dest = false;
    let mut saw_mark = false;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--orig-dst" if !saw_dest && i + 1 < args.len() => {
                let dst = &args[i + 1];
                if dst.is_empty() || dst.len() > 64 || dst.parse::<IpAddr>().is_err() {
                    bail!("conntrack 目标地址非法");
                }
                saw_dest = true;
                i += 2;
            }
            "--orig-port-dst" if !saw_port && i + 1 < args.len() => {
                let p = &args[i + 1];
                if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("conntrack 端口非法");
                }
                if p.parse::<u16>().is_err() {
                    bail!("conntrack 端口非法");
                }
                saw_port = true;
                i += 2;
            }
            "-s" if !saw_source && i + 1 < args.len() => {
                let src = &args[i + 1];
                if src.is_empty()
                    || src.len() > 64
                    || !src
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'/'))
                {
                    bail!("conntrack 源地址非法");
                }
                if src.parse::<IpAddr>().is_err()
                    && !src
                        .split_once('/')
                        .is_some_and(|(ip, p)| {
                            ip.parse::<IpAddr>().is_ok()
                                && p.parse::<u8>().is_ok_and(|n| n <= 128)
                        })
                {
                    bail!("conntrack 源地址非法");
                }
                saw_source = true;
                i += 2;
            }
            "-m" if !saw_mark && i + 1 < args.len() => {
                if !args[i + 1].eq_ignore_ascii_case(flyx_common::nft::FLYX_DNAT_MARK) {
                    bail!("conntrack mark 参数不在允许范围内");
                }
                saw_mark = true;
                i += 2;
            }
            _ => bail!("conntrack 参数不在允许范围内"),
        }
    }
    if !(saw_port || saw_source || saw_dest || saw_mark) {
        bail!("conntrack 删除请求必须限定端口、源/目标地址或 FLYX mark");
    }
    Ok(())
}

fn config_json_allows_private_targets(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.get("allow_private_targets").and_then(|v| v.as_bool()))
        .unwrap_or(false)
}

/// Daemon-side local approval check for private probe targets: a
/// root-owned marker or the node-local config.json explicitly enabling
/// allow_private_targets. A panel request (or a direct RPC from a
/// compromised agent) cannot satisfy this by itself.
fn private_probe_local_approval() -> bool {
    let marker = std::path::Path::new("/etc/flyx-agent/allow-private-targets");
    if crate::config::local_policy_file_is_trusted(marker) {
        return true;
    }
    let cfg = std::path::Path::new("/etc/flyx-agent/config.json");
    if !crate::config::local_policy_file_is_trusted(cfg) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(cfg) else {
        return false;
    };
    if meta.len() == 0 || meta.len() > 1024 * 1024 {
        return false;
    }
    std::fs::read_to_string(cfg)
        .map(|text| config_json_allows_private_targets(&text))
        .unwrap_or(false)
}

fn probe_target_allowed_for_daemon(ip: IpAddr, local_private_ok: bool) -> bool {
    flyx_common::netsec::target_ip_allowed(ip, local_private_ok, local_private_ok)
}

pub(crate) fn validate_probe_request(
    kind: &str,
    ip: &str,
    timeout_ms: u64,
    max_hops: u32,
) -> Result<()> {
    let parsed: IpAddr = ip
        .parse()
        .map_err(|_| anyhow!("探测目标必须是 IP 字面量"))?;
    if !probe_target_allowed_for_daemon(parsed, private_probe_local_approval()) {
        bail!("探测目标地址不允许（私网目标还需节点本地 allow_private_targets 授权）");
    }
    match kind {
        "ping" => {
            if !(200..=60_000).contains(&timeout_ms) {
                bail!("ping 超时参数非法");
            }
        }
        "traceroute" => {
            if max_hops == 0 || max_hops > 64 {
                bail!("traceroute 跳数非法");
            }
        }
        _ => bail!("未知探测类型"),
    }
    Ok(())
}

pub(crate) fn validate_sysctl_path(path: &str) -> Result<()> {
    if !crate::tune::sysctl_path_allowed_for_daemon(path) {
        bail!("sysctl 路径不在允许范围内: {path}");
    }
    Ok(())
}

pub(crate) fn validate_sysctl_write(path: &str, value: &str) -> Result<()> {
    validate_sysctl_path(path)?;
    crate::tune::validate_daemon_sysctl_write(path, value).map_err(|e| anyhow!(e))
}

fn write_tune_conf_daemon(path: &str, content: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !crate::tune::is_tune_conf_path(path) {
        bail!("调优持久化路径不在允许范围: {path}");
    }
    crate::tune::validate_tune_conf_content(content).map_err(|e| anyhow!(e))?;
    let path_ref = Path::new(path);
    let parent = path_ref
        .parent()
        .ok_or_else(|| anyhow!("调优持久化路径缺少父目录"))?;
    let parent_meta = std::fs::symlink_metadata(parent)
        .map_err(|e| anyhow!("检查调优持久化目录失败: {e}"))?;
    if parent_meta.file_type().is_symlink()
        || !parent_meta.is_dir()
        || parent_meta.uid() != 0
        || parent_meta.mode() & 0o022 != 0
    {
        bail!("调优持久化目录属性不安全（需 root 所有、非组/其他可写、非符号链接）");
    }
    let existing = std::fs::symlink_metadata(path_ref)
        .map_err(|e| anyhow!("读取调优持久化文件失败（请重跑安装脚本预创建）: {e}"))?;
    if existing.file_type().is_symlink() || !existing.is_file() {
        bail!("调优持久化文件不是真实普通文件，拒绝写入: {path}");
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = opts
        .open(path_ref)
        .map_err(|e| anyhow!("打开调优持久化文件失败: {e}"))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("调优持久化文件不是真实普通文件，拒绝写入: {path}");
    }
    let nlink = meta.nlink();
    if nlink > 1 {
        let other = if path == crate::tune::SYSCTL_CONF_PATH {
            crate::tune::LEGACY_SYSCTL_CONF_PATH
        } else {
            crate::tune::SYSCTL_CONF_PATH
        };
        let same_pair = std::fs::symlink_metadata(other)
            .ok()
            .is_some_and(|m| {
                !m.file_type().is_symlink()
                    && m.is_file()
                    && m.dev() == meta.dev()
                    && m.ino() == meta.ino()
            });
        if !(nlink == 2 && same_pair) {
            bail!("调优持久化文件存在额外硬链接，拒绝写入: {path}");
        }
    }
    let fd = file.as_raw_fd();
    if unsafe { libc::fchown(fd, 0, 0) } != 0 {
        bail!("设置调优持久化文件属主失败: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::fchmod(fd, 0o644) } != 0 {
        bail!("设置调优持久化文件权限失败: {}", std::io::Error::last_os_error());
    }
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn response_to_cmd(resp: DaemonResponse) -> Result<RemoteCmdOutput> {
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "daemon 命令执行失败".into()));
    }
    Ok(RemoteCmdOutput {
        exit_code: resp.exit_code,
        stdout: resp.stdout.unwrap_or_default(),
        stderr: resp.stderr.unwrap_or_default(),
    })
}

fn request_cmd_blocking(
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<RemoteCmdOutput> {
    let (resp, _) = request_response(req, timeout)?;
    response_to_cmd(resp)
}

/// Execute `nft` via the root daemon (async clients).
pub(crate) async fn nft_exec_via_daemon(
    args: Vec<String>,
    stdin: Option<String>,
) -> Result<RemoteCmdOutput> {
    tokio::task::spawn_blocking(move || {
        request_cmd_blocking(
            &DaemonRequest::Nft { args, stdin },
            Duration::from_secs(25),
        )
    })
    .await
    .map_err(|e| anyhow!("nft daemon 任务异常: {e}"))?
}

pub(crate) async fn conntrack_via_daemon(
    args: Vec<String>,
    timeout_ms: u64,
) -> Result<RemoteCmdOutput> {
    tokio::task::spawn_blocking(move || {
        request_cmd_blocking(
            &DaemonRequest::Conntrack { args, timeout_ms },
            Duration::from_millis(timeout_ms.saturating_add(3000).min(15_000)),
        )
    })
    .await
    .map_err(|e| anyhow!("conntrack daemon 任务异常: {e}"))?
}

pub(crate) async fn probe_ping_via_daemon(
    ip: IpAddr,
    timeout_ms: u64,
) -> Result<RemoteCmdOutput> {
    tokio::task::spawn_blocking(move || {
        request_cmd_blocking(
            &DaemonRequest::Probe {
                kind: "ping".into(),
                ip: ip.to_string(),
                timeout_ms,
                max_hops: 0,
            },
            Duration::from_millis(timeout_ms.saturating_add(4500).min(70_000)),
        )
    })
    .await
    .map_err(|e| anyhow!("ping daemon 任务异常: {e}"))?
}

pub(crate) async fn probe_traceroute_via_daemon(
    ip: IpAddr,
    max_hops: usize,
) -> Result<RemoteCmdOutput> {
    let hops = max_hops.clamp(1, 35) as u32;
    tokio::task::spawn_blocking(move || {
        request_cmd_blocking(
            &DaemonRequest::Probe {
                kind: "traceroute".into(),
                ip: ip.to_string(),
                timeout_ms: 0,
                max_hops: hops,
            },
            Duration::from_secs(25),
        )
    })
    .await
    .map_err(|e| anyhow!("traceroute daemon 任务异常: {e}"))?
}

pub(crate) fn sysctl_write_sync(path: &str, value: &str) -> Result<()> {
    let (resp, _) = request_response(
        &DaemonRequest::SysctlWrite {
            path: path.to_string(),
            value: value.to_string(),
        },
        Duration::from_secs(5),
    )?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "sysctl 写入失败".into()));
    }
    Ok(())
}

pub(crate) fn sysctl_probe_sync(path: &str) -> Result<(), String> {
    let (resp, _) = request_response(
        &DaemonRequest::SysctlProbe {
            path: path.to_string(),
        },
        Duration::from_secs(5),
    )
    .map_err(|e| e.to_string())?;
    if resp.ok {
        Ok(())
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "sysctl 不可写".to_string()))
    }
}

/// Write a root-owned, root-daemon-validated tune conf file under
/// /etc/sysctl.d. The agent has no write access there; the daemon
/// checks the path, managed-key content, ownership/mode and shared
/// inode rules before rewriting the pre-created file in place.
pub(crate) fn tune_conf_write_sync(path: &str, content: &str) -> Result<()> {
    let (resp, _) = request_response(
        &DaemonRequest::TuneConf {
            path: path.to_string(),
            content: content.to_string(),
        },
        Duration::from_secs(5),
    )?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "调优持久化写入失败".into()));
    }
    Ok(())
}

/// Write a /proc/sys file from the agent. With the shipped unit the
/// agent has no CAP_NET_ADMIN, so /proc/sys writes go through the root
/// daemon; legacy units/root agents keep writing locally. Non-/proc/sys
/// paths (unit tests use temp files) are plain fs writes.
pub(crate) fn write_proc_sys(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    let Some(path_str) = path.to_str() else {
        return std::fs::write(path, content);
    };
    if !path_str.starts_with("/proc/sys/") {
        return std::fs::write(path, content);
    }
    if has_local_net_cap(crate::privs::MASK_NET_ADMIN) {
        return std::fs::write(path, content);
    }
    if !socket_available() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "root daemon 不可用（{ROOT_DAEMON_SOCKET}），agent 无 CAP_NET_ADMIN，无法写入 {path_str}；请检查 flyx-agent-rootd.service"
            ),
        ));
    }
    let value = std::str::from_utf8(content)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "sysctl 值不是 UTF-8"))?
        .trim_end_matches('\n');
    sysctl_write_sync(path_str, value).map_err(|e| std::io::Error::other(e.to_string()))
}

/// Writability probe for /proc/sys keys (tune status/apply precheck).
pub(crate) fn probe_proc_sys_writable(path_str: &str) -> Result<(), String> {
    if has_local_net_cap(crate::privs::MASK_NET_ADMIN) {
        return std::fs::OpenOptions::new()
            .write(true)
            .open(path_str)
            .map(|_| ())
            .map_err(|e| e.to_string());
    }
    if !socket_available() {
        return Err(format!(
            "root daemon 不可用（{ROOT_DAEMON_SOCKET}），agent 无 CAP_NET_ADMIN"
        ));
    }
    sysctl_probe_sync(path_str)
}

/// Result of the root daemon/agent protocol handshake.
#[derive(Debug, Clone)]
pub(crate) struct DaemonPeerInfo {
    pub protocol: u32,
    pub version: String,
    /// True for a pre-handshake (protocol 1) daemon that closed the
    /// connection on the unknown Hello request.
    pub legacy: bool,
}

fn hello_response(protocol: u32, agent_version: &str) -> DaemonResponse {
    if protocol == 0 || protocol > ROOT_DAEMON_PROTOCOL {
        return DaemonResponse::err(format!(
            "root daemon 协议不兼容: agent={protocol} daemon={ROOT_DAEMON_PROTOCOL}"
        ));
    }
    tracing::debug!(
        protocol,
        agent_version = %agent_version,
        daemon_version = crate::config::AGENT_VERSION,
        "root daemon handshake"
    );
    DaemonResponse {
        ok: true,
        protocol: Some(ROOT_DAEMON_PROTOCOL),
        version: Some(crate::config::AGENT_VERSION.to_string()),
        ..Default::default()
    }
}

fn legacy_daemon_transport_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("failed to fill whole buffer")
        || low.contains("unexpected eof")
        || low.contains("unexpected end of file")
        || low.contains("connection reset")
        || low.contains("broken pipe")
        || low.contains("early eof")
}

fn hello_blocking() -> Result<DaemonPeerInfo> {
    let req = DaemonRequest::Hello {
        protocol: ROOT_DAEMON_PROTOCOL,
        agent_version: crate::config::AGENT_VERSION.to_string(),
    };
    match request_response(&req, Duration::from_secs(3)) {
        Ok((resp, _)) => {
            if !resp.ok {
                bail!(
                    "root daemon 协议兼容检查失败: {}",
                    resp.error.unwrap_or_else(|| "未说明原因".into())
                );
            }
            let protocol = resp
                .protocol
                .ok_or_else(|| anyhow!("root daemon 未返回协议版本"))?;
            if protocol == 0 || protocol > ROOT_DAEMON_PROTOCOL {
                bail!(
                    "root daemon 协议版本 {protocol} 高于当前 agent 支持的版本 {ROOT_DAEMON_PROTOCOL}；请升级 agent 或重装匹配版本"
                );
            }
            Ok(DaemonPeerInfo {
                protocol,
                version: resp.version.unwrap_or_default(),
                legacy: false,
            })
        }
        Err(e) => {
            let msg = format!("{e:#}");
            if legacy_daemon_transport_error(&msg) {
                Ok(DaemonPeerInfo {
                    protocol: LEGACY_DAEMON_PROTOCOL,
                    version: String::new(),
                    legacy: true,
                })
            } else {
                Err(e.context("root daemon 协议兼容检查失败"))
            }
        }
    }
}

/// Perform the protocol handshake; legacy daemons are reported as
/// protocol 1 (`legacy = true`) so callers can keep compatibility while
/// newer daemons can negotiate new request fields.
pub(crate) fn check_protocol_compatible() -> Result<DaemonPeerInfo> {
    hello_blocking()
}

/// Startup compatibility log (best effort, never fatal).
pub(crate) fn log_startup_compatibility() {
    if !socket_available() {
        return;
    }
    match hello_blocking() {
        Ok(info) if info.legacy => {
            tracing::warn!(
                "root daemon 为旧协议实现（未响应握手），暂以兼容模式运行；重新安装/重启同步新版本后启用版本与协议校验"
            );
        }
        Ok(info) => {
            if !info.version.is_empty() && info.version != crate::config::AGENT_VERSION {
                tracing::warn!(
                    daemon_version = %info.version,
                    agent_version = crate::config::AGENT_VERSION,
                    "root daemon 与 agent 二进制版本不一致；升级后将同步"
                );
            } else {
                tracing::info!(protocol = info.protocol, "root daemon 协议兼容检查通过");
            }
        }
        Err(e) => {
            tracing::warn!(%e, "root daemon 协议兼容检查失败，特权操作可能不可用");
        }
    }
}

/// Client: run a fixed root op through the root daemon.
pub(crate) fn run_root_op(
    op: RootOp,
    prefix: &str,
    args: &[std::ffi::OsString],
    timeout: Duration,
) -> Result<()> {
    let args: Vec<String> = args
        .iter()
        .map(|a| {
            a.to_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("root op 参数包含非 UTF-8 字节"))
        })
        .collect::<Result<_>>()?;
    let req = DaemonRequest::Root {
        op: op.id().to_string(),
        prefix: prefix.to_string(),
        args,
    };
    let (resp, _) = request_response(&req, timeout)?;
    if !resp.ok {
        bail!(
            "root daemon 操作 {} 失败: {}",
            op.id(),
            resp.error.unwrap_or_else(|| "unknown error".into())
        );
    }
    Ok(())
}

pub(crate) struct RawSpawned {
    pub pid: u32,
    pub stdout: Option<StdUnixStream>,
    pub stderr: Option<StdUnixStream>,
    pub event: StdUnixStream,
    pub control: StdUnixStream,
}

fn fd_to_stream(fd: RawFd) -> StdUnixStream {
    unsafe { StdUnixStream::from_raw_fd(fd) }
}

pub(crate) fn spawn_kernel_raw(
    req: KernelExecRequest,
    capture_stdout: bool,
    capture_stderr: bool,
) -> Result<RawSpawned> {
    let dreq = DaemonRequest::Spawn {
        ktype: req.ktype,
        cwd: req.cwd,
        exe: req.exe,
        args: req.args,
        env: req.env,
        capture_stdout,
        capture_stderr,
    };
    let (resp, fds) = request_response(&dreq, Duration::from_secs(30))?;
    if !resp.ok {
        bail!(
            "root daemon 启动内核失败: {}",
            resp.error.unwrap_or_else(|| "unknown error".into())
        );
    }
    let mut it = fds.into_iter();
    let mut next = || -> Result<StdUnixStream> {
        let fd = it
            .next()
            .ok_or_else(|| anyhow!("root daemon 返回的 fd 数量不足"))?;
        Ok(fd_to_stream(fd))
    };
    let stdout = if capture_stdout {
        Some(next()?)
    } else {
        None
    };
    let stderr = if capture_stderr {
        Some(next()?)
    } else {
        None
    };
    let event = next()?;
    let control = next()?;
    if it.next().is_some() {
        bail!("root daemon 返回了多余 fd");
    }
    Ok(RawSpawned {
        pid: resp.pid.ok_or_else(|| anyhow!("root daemon 未返回 pid"))?,
        stdout,
        stderr,
        event,
        control,
    })
}

pub(crate) fn smoke_run(path: &std::path::Path) -> Result<String> {
    let path = path
        .to_str()
        .ok_or_else(|| anyhow!("smoke 路径不是 UTF-8"))?
        .to_string();
    let req = DaemonRequest::Smoke { path };
    let (resp, _) = request_response(&req, Duration::from_secs(15))?;
    if !resp.ok {
        let mut msg = resp.error.unwrap_or_else(|| "冒烟测试失败".into());
        if let Some(out) = resp.output {
            if !out.is_empty() && !msg.contains(&out) {
                msg.push_str(": ");
                msg.push_str(&out);
            }
        }
        bail!("{msg}");
    }
    Ok(resp.output.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Daemon server
// ---------------------------------------------------------------------------

pub(crate) async fn run_daemon() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("root daemon 必须以 root 运行");
    }
    let dir = Path::new(ROOT_DAEMON_DIR);
    if !dir.exists() {
        std::fs::create_dir_all(dir).context("创建 root daemon 运行目录失败")?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let dir_meta = std::fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        bail!("{} 不是真实目录", dir.display());
    }
    let _ = std::fs::remove_file(ROOT_DAEMON_SOCKET);
    let listener = UnixListener::bind(ROOT_DAEMON_SOCKET)
        .with_context(|| format!("绑定 root daemon socket 失败: {ROOT_DAEMON_SOCKET}"))?;
    let agent_gid = lookup_gid("flyx-agent")
        .ok_or_else(|| anyhow!("找不到 flyx-agent 组，无法设置 socket 权限"))?;
    std::fs::set_permissions(ROOT_DAEMON_SOCKET, std::fs::Permissions::from_mode(0o660))?;
    unsafe {
        let c = std::ffi::CString::new(ROOT_DAEMON_SOCKET)?;
        if libc::chown(c.as_ptr(), 0, agent_gid) != 0 {
            bail!("chown root daemon socket 失败: {}", std::io::Error::last_os_error());
        }
    }
    // The socket is bound and owned root:flyx-agent 0660; CAP_CHOWN is not
    // needed again for the rest of the daemon's lifetime (root ops run in
    // transient systemd units, kernels/probes use their own bounded masks).
    // Converge it away so a compromised daemon does not retain it.
    crate::privs::drop_permitted_capability(crate::privs::CAP_CHOWN)
        .context("丢弃 root daemon CAP_CHOWN 失败")?;
    tracing::info!("root daemon listening on {ROOT_DAEMON_SOCKET}");
    notify_systemd_ready();

    loop {
        let (stream, _) = listener.accept().await.context("accept root daemon 连接失败")?;
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream).await {
                tracing::warn!(%e, "root daemon request failed");
            }
        });
    }
}

/// Tell systemd (Type=notify) that the socket is bound and ready, so
/// flyx-agent.service (After=flyx-agent-rootd.service) never races
/// ahead of the daemon socket at boot or restart.
fn notify_systemd_ready() {
    let Ok(sock) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock.is_empty() {
        return;
    }
    use std::os::unix::net::UnixDatagram;
    let dg = match UnixDatagram::unbound() {
        Ok(d) => d,
        Err(_) => return,
    };
    if let Some(name) = sock.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()) {
            use std::os::unix::net::SocketAddr;
            let addr: SocketAddr = addr;
            let _ = dg.send_to_addr(b"READY=1", &addr);
        }
    } else {
        let _ = dg.send_to(b"READY=1", sock);
    }
}

fn peer_cred(stream: &UnixStream) -> std::io::Result<(u32, u32)> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((cred.uid, cred.gid))
}

enum CmdFailure {
    Timeout,
    Error(anyhow::Error),
}

async fn run_privileged_command(
    name: &str,
    mask: u64,
    args: &[String],
    stdin: Option<&str>,
    timeout: Duration,
) -> std::result::Result<(Option<i32>, String, String), CmdFailure> {
    let mut cmd = crate::privs::helper_tokio(name, mask).map_err(CmdFailure::Error)?;
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| {
        CmdFailure::Error(anyhow!("启动 {name} 失败: {e}"))
    })?;
    let stdin_task = match (child.stdin.take(), stdin) {
        (Some(mut pipe), Some(input)) => {
            let input = input.to_string();
            Some(tokio::spawn(async move {
                if let Err(e) = pipe.write_all(input.as_bytes()).await {
                    if e.kind() != std::io::ErrorKind::BrokenPipe {
                        return Err(e);
                    }
                }
                if let Err(e) = pipe.shutdown().await {
                    if e.kind() != std::io::ErrorKind::BrokenPipe {
                        return Err(e);
                    }
                }
                Ok::<(), std::io::Error>(())
            }))
        }
        _ => None,
    };
    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            return Err(CmdFailure::Error(anyhow!("等待 {name} 失败: {e}")));
        }
        Err(_) => return Err(CmdFailure::Timeout),
    };
    if let Some(task) = stdin_task {
        let _ = task.await;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((output.status.code(), stdout, stderr))
}

fn cmd_response(
    result: std::result::Result<(Option<i32>, String, String), CmdFailure>,
    timeout_msg: &str,
) -> DaemonResponse {
    match result {
        Ok((code, stdout, stderr)) => DaemonResponse {
            ok: true,
            exit_code: code,
            output: Some(stdout.clone()),
            stdout: Some(stdout),
            stderr: Some(stderr),
            ..Default::default()
        },
        Err(CmdFailure::Timeout) => DaemonResponse::err(timeout_msg.to_string()),
        Err(CmdFailure::Error(e)) => DaemonResponse::err(format!("{e:#}")),
    }
}

async fn handle_connection(mut stream: UnixStream) -> Result<()> {
    let (uid, gid) = peer_cred(&stream)?;
    if !allowed_uid(uid) {
        let _ = write_json_async(&mut stream, &DaemonResponse::err("caller uid 未授权")).await;
        return Ok(());
    }
    let caller = Caller { uid, gid };
    let req: DaemonRequest = tokio::time::timeout(
        Duration::from_secs(10),
        read_json_async(&mut stream),
    )
    .await
    .map_err(|_| anyhow!("读取 daemon 请求超时"))??;

    match req {
        DaemonRequest::Root { op, prefix, args } => {
            let op = RootOp::from_id(&op).ok_or_else(|| anyhow!("未知 root 操作: {op}"))?;
            let result = tokio::task::spawn_blocking(move || {
                crate::root_helper::execute_root_op(op, &prefix, &args, caller)
            })
            .await
            .map_err(|e| anyhow!("root op 任务异常: {e}"))?;
            let resp = match result {
                Ok(()) => DaemonResponse::ok(),
                Err(e) => DaemonResponse::err(format!("{e:#}")),
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::Smoke { path } => {
            let result = tokio::task::spawn_blocking(move || smoke_run_blocking(&path, caller))
                .await
                .map_err(|e| anyhow!("smoke 任务异常: {e}"))?;
            let resp = match result {
                Ok((success, output)) => DaemonResponse {
                    ok: success,
                    error: if success {
                        None
                    } else {
                        Some("冒烟测试可执行文件退出异常".into())
                    },
                    output: Some(output),
                    ..Default::default()
                },
                Err(e) => DaemonResponse::err(format!("{e:#}")),
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::Spawn {
            ktype,
            cwd,
            exe,
            args,
            env,
            capture_stdout,
            capture_stderr,
        } => {
            let exec_req = KernelExecRequest {
                ktype: ktype.clone(),
                cwd: cwd.clone(),
                exe: exe.clone(),
                args: args.clone(),
                env: env.clone(),
            };
            if let Err(e) = crate::root_helper::validate_kernel_exec_request(&exec_req, caller) {
                write_json_async(&mut stream, &DaemonResponse::err(format!("{e:#}"))).await?;
                return Ok(());
            }
            let (uid_k, gid_k) = crate::kernel::kernel_identity_for_helper(&ktype)?;
            if uid_k == 0 || gid_k == 0 || uid_k == caller.uid || gid_k == caller.gid {
                write_json_async(&mut stream, &DaemonResponse::err("派生内核身份非法")).await?;
                return Ok(());
            }
            spawn_kernel_connection(
                &mut stream,
                exec_req,
                (uid_k, gid_k),
                capture_stdout,
                capture_stderr,
            )
            .await?;
        }
        DaemonRequest::Hello {
            protocol,
            agent_version,
        } => {
            let resp = hello_response(protocol, &agent_version);
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::Nft { args, stdin } => {
            let resp = match validate_nft_request(&args, stdin.as_deref()) {
                Err(e) => DaemonResponse::err(format!("{e:#}")),
                Ok(()) => {
                    let out = run_privileged_command(
                        "nft",
                        crate::privs::MASK_NET_ADMIN,
                        &args,
                        stdin.as_deref(),
                        Duration::from_secs(15),
                    )
                    .await;
                    cmd_response(out, "nft 命令执行超时")
                }
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::Conntrack { args, timeout_ms } => {
            let resp = match validate_conntrack_args(&args) {
                Err(e) => DaemonResponse::err(format!("{e:#}")),
                Ok(()) => {
                    let timeout_ms = timeout_ms.clamp(200, 10_000);
                    let out = run_privileged_command(
                        "conntrack",
                        crate::privs::MASK_NET_ADMIN,
                        &args,
                        None,
                        Duration::from_millis(timeout_ms),
                    )
                    .await;
                    cmd_response(out, "conntrack 超时")
                }
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::Probe {
            kind,
            ip,
            timeout_ms,
            max_hops,
        } => {
            let resp = match validate_probe_request(&kind, &ip, timeout_ms, max_hops) {
                Err(e) => DaemonResponse::err(format!("{e:#}")),
                Ok(()) => {
                    let ip: IpAddr = match ip.parse() {
                        Ok(ip) => ip,
                        Err(_) => {
                            let resp = DaemonResponse::err("探测目标非法");
                            write_json_async(&mut stream, &resp).await?;
                            return Ok(());
                        }
                    };
                    match kind.as_str() {
                        "ping" => {
                            let wait_secs = ((timeout_ms + 999) / 1000).clamp(1, 60);
                            let args = crate::probe::ping_args(ip, wait_secs);
                            let out = run_privileged_command(
                                "ping",
                                crate::privs::MASK_NET_RAW,
                                &args,
                                None,
                                Duration::from_millis(timeout_ms.clamp(200, 60_000) + 1000),
                            )
                            .await;
                            cmd_response(out, "ping 超时")
                        }
                        _ => {
                            let max_hops = if max_hops == 0 { 24 } else { max_hops.min(35) };
                            let is_traceroute =
                                crate::privs::trusted_program("traceroute").is_some();
                            let tool = if is_traceroute { "traceroute" } else { "tracepath" };
                            let args = crate::probe::traceroute_args(ip, max_hops as usize, is_traceroute);
                            let out = run_privileged_command(
                                tool,
                                crate::privs::MASK_NET_RAW,
                                &args,
                                None,
                                Duration::from_secs(20),
                            )
                            .await;
                            cmd_response(out, "traceroute 超时")
                        }
                    }
                }
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::SysctlWrite { path, value } => {
            let resp = match validate_sysctl_write(&path, &value) {
                Err(e) => DaemonResponse::err(format!("{e:#}")),
                Ok(()) => {
                    let data = format!("{value}\n");
                    match tokio::task::spawn_blocking(move || std::fs::write(&path, data)).await {
                        Ok(Ok(())) => DaemonResponse::ok(),
                        Ok(Err(e)) => DaemonResponse::err(format!("写入 sysctl 失败: {e}")),
                        Err(e) => DaemonResponse::err(format!("sysctl 写入任务异常: {e}")),
                    }
                }
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::SysctlProbe { path } => {
            let resp = match validate_sysctl_path(&path) {
                Err(e) => DaemonResponse::err(format!("{e:#}")),
                Ok(()) => {
                    let res = tokio::task::spawn_blocking(move || {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(&path)
                            .map(|_| ())
                    })
                    .await;
                    match res {
                        Ok(Ok(())) => DaemonResponse::ok(),
                        Ok(Err(e)) => DaemonResponse::err(e.to_string()),
                        Err(e) => DaemonResponse::err(format!("sysctl 探测任务异常: {e}")),
                    }
                }
            };
            write_json_async(&mut stream, &resp).await?;
        }
        DaemonRequest::TuneConf { path, content } => {
            let res = tokio::task::spawn_blocking(move || write_tune_conf_daemon(&path, &content))
                .await
                .map_err(|e| anyhow!("调优持久化任务异常: {e}"))?;
            let resp = match res {
                Ok(()) => DaemonResponse::ok(),
                Err(e) => DaemonResponse::err(format!("{e:#}")),
            };
            write_json_async(&mut stream, &resp).await?;
        }
    }
    Ok(())
}

async fn spawn_kernel_connection(
    stream: &mut UnixStream,
    req: KernelExecRequest,
    ids: (u32, u32),
    capture_stdout: bool,
    capture_stderr: bool,
) -> Result<()> {
    fn pair() -> Result<(StdUnixStream, StdUnixStream)> {
        let (a, b) = StdUnixStream::pair().context("创建 Unix socket pair 失败")?;
        Ok((a, b))
    }
    let stdout_pair = if capture_stdout { Some(pair()?) } else { None };
    let stderr_pair = if capture_stderr { Some(pair()?) } else { None };
    let (event_daemon, event_agent) = pair()?;
    let (ctrl_daemon, ctrl_agent) = pair()?;

    let mut cmd = tokio::process::Command::new(&req.exe);
    cmd.args(&req.args)
        .env_clear()
        .current_dir(&req.cwd)
        .stdin(Stdio::null());
    for pair in &req.env {
        cmd.env(&pair[0], &pair[1]);
    }
    if let Some((child_end, _agent_end)) = &stdout_pair {
        let fd = unsafe { libc::fcntl(child_end.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            bail!("复制 stdout fd 失败: {}", std::io::Error::last_os_error());
        }
        cmd.stdout(Stdio::from(unsafe { OwnedFd::from_raw_fd(fd) }));
    } else {
        cmd.stdout(Stdio::null());
    }
    if let Some((child_end, _agent_end)) = &stderr_pair {
        let fd = unsafe { libc::fcntl(child_end.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            bail!("复制 stderr fd 失败: {}", std::io::Error::last_os_error());
        }
        cmd.stderr(Stdio::from(unsafe { OwnedFd::from_raw_fd(fd) }));
    } else {
        cmd.stderr(Stdio::null());
    }
    crate::kernel::configure_daemon_child(&mut cmd, ids);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = write_json_async(stream, &DaemonResponse::err(format!("启动内核失败: {e}"))).await;
            return Ok(());
        }
    };
    drop(cmd);
    let pid = child.id().unwrap_or(0);
    if pid == 0 {
        let _ = child.start_kill();
        let _ = write_json_async(stream, &DaemonResponse::err("内核 pid 无效")).await;
        return Ok(());
    }
    let resp = DaemonResponse {
        ok: true,
        pid: Some(pid),
        ..Default::default()
    };
    if let Err(e) = write_json_async(stream, &resp).await {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let _ = child.wait().await;
        return Err(e.into());
    }
    // Agent-side fds to pass: stdout, stderr, event, control.
    let mut send_fds: Vec<RawFd> = Vec::new();
    let mut keep_agent_fds: Vec<StdUnixStream> = Vec::new();
    if let Some((_, agent_end)) = stdout_pair.as_ref() {
        send_fds.push(agent_end.as_raw_fd());
    }
    if let Some((_, agent_end)) = stderr_pair.as_ref() {
        send_fds.push(agent_end.as_raw_fd());
    }
    // Keep agent-side ends alive until after sendmsg, and drop the
    // daemon's copies of the child-side ends before returning.
    if let Some((_, agent_end)) = stdout_pair {
        keep_agent_fds.push(agent_end);
    }
    if let Some((_, agent_end)) = stderr_pair {
        keep_agent_fds.push(agent_end);
    }
    send_fds.push(event_agent.as_raw_fd());
    send_fds.push(ctrl_agent.as_raw_fd());
    keep_agent_fds.push(event_agent);
    keep_agent_fds.push(ctrl_agent);
    if let Err(e) = send_fds_async(stream, b"F", &send_fds).await {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let _ = child.wait().await;
        return Err(e.into());
    }
    // Closing the daemon's copies of the agent-side ends and the
    // Command's duplicated child-side ends leaves only the child and
    // the agent holding the socket pair, so EOF reaches the agent
    // exactly when the kernel exits.
    drop(keep_agent_fds);

    event_daemon.set_nonblocking(true)?;
    ctrl_daemon.set_nonblocking(true)?;
    let mut event = UnixStream::from_std(event_daemon)?;
    let mut ctrl = UnixStream::from_std(ctrl_daemon)?;
    tokio::spawn(async move {
        let pid_i = pid as i32;
        let mut ctrl_closed = false;
        let mut cbuf = [0u8; 16];
        let status = loop {
            tokio::select! {
                res = child.wait() => break res,
                r = ctrl.read(&mut cbuf), if !ctrl_closed => {
                    match r {
                        Ok(0) | Err(_) => {
                            ctrl_closed = true;
                            // Agent process died or dropped the child:
                            // do not leave an orphan kernel behind.
                            unsafe { libc::kill(-pid_i, libc::SIGKILL); }
                        }
                        Ok(n) => {
                            for b in &cbuf[..n] {
                                let (sig, group) = match b {
                                    b't' => (libc::SIGTERM, false),
                                    b'T' => (libc::SIGTERM, true),
                                    b'k' => (libc::SIGKILL, false),
                                    b'K' => (libc::SIGKILL, true),
                                    _ => continue,
                                };
                                let target = if group { -pid_i } else { pid_i };
                                unsafe { libc::kill(target, sig); }
                            }
                        }
                    }
                }
            }
        };
        let mut payload = [0u8; 5];
        match status {
            Ok(st) => {
                payload[0] = 0;
                let raw: i32 = std::os::unix::process::ExitStatusExt::into_raw(st);
                payload[1..].copy_from_slice(&raw.to_le_bytes());
            }
            Err(e) => {
                payload[0] = 1;
                let code = e.raw_os_error().unwrap_or(libc::EIO);
                payload[1..].copy_from_slice(&code.to_le_bytes());
            }
        }
        let _ = event.write_all(&payload).await;
        let _ = event.shutdown().await;
    });
    Ok(())
}

fn smoke_run_blocking(path: &str, caller: Caller) -> Result<(bool, String)> {
    let mut src = crate::root_helper::open_owned_regular(path, caller, MAX_SMOKE_BYTES)?;
    smoke_run_opened(&mut src)
}

/// Run `--version` on an already-opened candidate stream as nobody.
/// Used by persist-release on the root-verified archive entry so the
/// version check cannot be raced through an agent-writable path.
pub(crate) fn smoke_run_opened(src: &mut std::fs::File) -> Result<(bool, String)> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    let suffix = crate::root_helper::unique_suffix();
    let dir = std::env::temp_dir().join(format!("flyx-smoke-{suffix}"));
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    std::fs::create_dir(&dir).context("创建冒烟目录失败")?;
    let _guard = Guard(dir.clone());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711))?;
    let cand = dir.join(format!("candidate-{suffix}"));
    let mut out_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&cand)
        .context("创建冒烟候选文件失败")?;
    let mut limited = std::io::Read::by_ref(src).take(MAX_SMOKE_BYTES + 1);
    let copied = std::io::copy(&mut limited, &mut out_file)?;
    if copied == 0 || copied > MAX_SMOKE_BYTES {
        bail!("冒烟候选文件大小非法");
    }
    out_file.sync_all()?;
    out_file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    drop(out_file);

    let mut cmd = Command::new(&cand);
    cmd.arg("--version")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::privs::clean_env_std(&mut cmd);
    crate::privs::harden_std(&mut cmd, crate::privs::ChildPrivs::Nobody);
    let mut child = cmd.spawn().context("启动冒烟候选失败")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let reader = |mut r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(ref mut r) = r {
                let mut chunk = [0u8; 4096];
                loop {
                    match r.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < 64 * 1024 {
                                let take = n.min(64 * 1024 - buf.len());
                                buf.extend_from_slice(&chunk[..take]);
                            }
                        }
                    }
                }
            }
            buf
        })
    };
    let out_t = reader(stdout.map(|x| Box::new(x) as Box<dyn Read + Send>));
    let err_t = reader(stderr.map(|x| Box::new(x) as Box<dyn Read + Send>));
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        match child.try_wait().context("等待冒烟候选失败")? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("冒烟测试超时");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    let mut text = String::from_utf8_lossy(&stdout).into_owned();
    let err = String::from_utf8_lossy(&stderr);
    if !err.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(err.trim());
    }
    let text: String = text.chars().take(4096).collect();
    Ok((status.success(), text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn early_fragment_path_must_match_trusted_data_root() {
        let roots = vec![
            std::path::PathBuf::from("/var/lib/flyx-agent"),
            std::path::PathBuf::from("/srv/flyx"),
        ];
        assert_eq!(
            early_fragment_path_for_roots("/var/lib/flyx-agent/firewall-early.nft", &roots)
                .as_deref(),
            Some("/var/lib/flyx-agent/firewall-early.nft")
        );
        assert_eq!(
            early_fragment_path_for_roots("/srv/flyx/firewall-early.nft", &roots).as_deref(),
            Some("/srv/flyx/firewall-early.nft")
        );
        for bad in [
            "/var/lib/flyx-agent/other.nft",
            "/var/lib/flyx-agent/../etc/evil.nft",
            "/etc/flyx-agent/firewall-early.nft",
            "relative/firewall-early.nft",
            "/var/lib/flyx-agent/firewall-early.nft/",
        ] {
            assert!(
                early_fragment_path_for_roots(bad, &roots).is_none(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn hello_protocol_negotiation() {
        let ok = hello_response(ROOT_DAEMON_PROTOCOL, "4.3.40");
        assert!(ok.ok);
        assert_eq!(ok.protocol, Some(ROOT_DAEMON_PROTOCOL));
        assert_eq!(ok.version.as_deref(), Some(crate::config::AGENT_VERSION));
        assert!(hello_response(1, "old").ok);
        assert!(!hello_response(0, "x").ok);
        assert!(!hello_response(ROOT_DAEMON_PROTOCOL + 1, "future").ok);
        let legacy = legacy_daemon_transport_error(
            "root daemon 协议兼容检查失败: failed to fill whole buffer",
        );
        assert!(legacy);
        assert!(!legacy_daemon_transport_error("Permission denied"));
    }

    #[test]
    fn nft_request_allowlist() {
        for args in [
            s(&["-v"]),
            s(&["list", "tables"]),
            s(&["list", "chains"]),
            s(&["list", "table", "ip", "filter"]),
            s(&["list", "table", "inet", "flyx_fw"]),
            s(&["-j", "list", "table", "inet", "flyx"]),
            s(&["list", "counters", "table", "inet", "flyx_kernel"]),
            s(&["delete", "table", "inet", "flyx"]),
            s(&["delete", "table", "inet", "flyx_kernel"]),
            s(&["add", "element", "inet", "flyx_quota", "blocked_ports", "{ 443 }"]),
            s(&["get", "element", "inet", "flyx_quota", "blocked_ports", "{ 443 }"]),
            s(&["delete", "element", "inet", "flyx_quota", "blocked_ports", "{ 443 }"]),
        ] {
            assert!(validate_nft_request(&args, None).is_ok(), "{args:?}");
        }
        let mini = "table inet flyx_fw {}\ndelete table inet flyx_fw\n";
        assert!(validate_nft_request(&s(&["-c", "-f", "-"]), Some(mini)).is_ok());
        assert!(validate_nft_request(&s(&["-c", "-f", "-"]), None).is_err());
        for args in [
            s(&["flush", "ruleset"]),
            s(&["delete", "table", "inet", "filter"]),
            s(&["delete", "table", "ip", "filter"]),
            s(&["list", "table", "inet", "../x"]),
            s(&["list", "ruleset"]),
            s(&["add", "element", "inet", "flyx", "blocked_ports", "{ 1 }"]),
            s(&["add", "element", "inet", "flyx_quota", "blocked_ports", "{ 1 }; flush ruleset"]),
            s(&["-f", "-"]),
        ] {
            assert!(validate_nft_request(&args, None).is_err(), "{args:?}");
        }
    }

    #[test]
    fn nft_script_allows_only_owned_tables() {
        let firewall = "\
table inet flyx_fw {}
delete table inet flyx_fw
table inet flyx_fw {
  chain input {
    type filter hook input priority filter + 5; policy drop;
    iifname \"lo\" accept
    tcp dport 22 comment \"a { b } # not a comment\"
  }
}
";
        assert!(validate_nft_script(firewall).is_ok());

        let forward = "\
table inet flyx_quota {}
delete table inet flyx_quota
table inet flyx_quota {
    set blocked_ports { type inet_service; elements = { 80, 443 }; }
    chain incoming {
        type filter hook prerouting priority -110; policy accept;
        fib daddr type local meta l4proto { tcp, udp } th dport @blocked_ports drop
    }
}
add table inet flyx
flush table inet flyx
table inet flyx {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
  }
}
";
        assert!(validate_nft_script(forward).is_ok());

        let kernel = "\
table inet flyx_kernel {}
delete table inet flyx_kernel
table inet flyx_kernel {
    counter in_1_tcp {}
    chain input {
        type filter hook input priority -150; policy accept;
    }
}
table inet flyx_check_guard {}
delete table inet flyx_check_guard
";
        assert!(validate_nft_script(kernel).is_ok());

        for bad in [
            "flush ruleset\n",
            "table inet flyx_fw {\n chain input { include \"/etc/nftables.conf\" }\n}\n",
            "table inet flyx_fw {\n flush ruleset\n}\n",
            "table ip filter {}\n",
            "table inet filter {}\n",
            "delete table inet filter\n",
            "table inet flyx_fw {}\ndelete table inet flyx_fw\nadd table ip filter\n",
            "table inet flyx_fw {} }\ntable ip filter {}\n",
            "table inet flyx_fw {\n chain input { policy drop; }\n",
            "table inet flyx_fw {\n chain input { comment \"unterminated }\n}\n",
            "include \"/etc/nftables.conf\"\n",
            "add rule ip filter INPUT drop\n",
            "",
        ] {
            assert!(validate_nft_script(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn conntrack_request_validation() {
        for args in [
            s(&["-D", "-f", "ipv4", "-p", "tcp", "--orig-port-dst", "443"]),
            s(&["-D", "-f", "ipv6", "-p", "udp", "-s", "2001:db8::/32"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-s", "192.0.2.1/32"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-m", "0x464c5958", "--orig-port-dst", "80"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-d", "192.0.2.10", "--orig-port-dst", "443", "-s", "203.0.113.0/24", "-m", "0x464c5958"]),
        ] {
            assert!(validate_conntrack_args(&args).is_ok(), "{args:?}");
        }
        for args in [
            s(&["-D", "-f", "ipv4", "-p", "tcp"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-m", "0x1"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "--orig-port-dst", "99999"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-s", "not-an-ip"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-d", "not-an-ip"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-d", "192.0.2.0/24"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "-d", "192.0.2.10", "-d", "192.0.2.11"]),
            s(&["-F", "-f", "ipv4", "-p", "tcp"]),
            s(&["-D", "-f", "inet", "-p", "tcp"]),
            s(&["-D", "-f", "ipv4", "-p", "tcp", "--unknown", "x"]),
        ] {
            assert!(validate_conntrack_args(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn probe_private_target_policy_requires_local_approval() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for private in ["10.0.0.1", "192.168.1.1", "172.16.0.1", "fd00::1"] {
            assert!(!probe_target_allowed_for_daemon(ip(private), false), "{private}");
            assert!(probe_target_allowed_for_daemon(ip(private), true), "{private}");
        }
        for blocked in ["127.0.0.1", "169.254.169.254", "::1", "fe80::1"] {
            assert!(!probe_target_allowed_for_daemon(ip(blocked), true), "{blocked}");
        }
        for public in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(probe_target_allowed_for_daemon(ip(public), false), "{public}");
        }
        assert!(config_json_allows_private_targets(r#"{"allow_private_targets":true}"#));
        assert!(!config_json_allows_private_targets(r#"{"allow_private_targets":false}"#));
        assert!(!config_json_allows_private_targets("not json"));
    }

    #[test]
    fn sysctl_and_probe_validation() {
        for (path, value) in [
            ("/proc/sys/net/ipv4/ip_forward", "1"),
            ("/proc/sys/net/core/somaxconn", "4096"),
            ("/proc/sys/net/ipv4/tcp_rmem", "4096 87380 6291456"),
            ("/proc/sys/net/core/default_qdisc", "fq"),
            ("/proc/sys/net/ipv4/tcp_congestion_control", "bbr"),
            ("/proc/sys/net/ipv6/conf/all/forwarding", "1"),
            ("/proc/sys/net/ipv6/conf/all/accept_ra", "2"),
            ("/proc/sys/net/ipv6/conf/eth0.100/accept_ra", "2"),
        ] {
            assert!(validate_sysctl_path(path).is_ok(), "{path}");
            assert!(validate_sysctl_write(path, value).is_ok(), "{path}={value}");
        }
        for path in [
            "/proc/sys/kernel/core_pattern",
            "/proc/sys/net/ipv4/conf/all/route_localnet",
            "/proc/sys/net/ipv6/conf/../accept_ra",
            "/etc/shadow",
        ] {
            assert!(validate_sysctl_path(path).is_err(), "{path}");
            assert!(validate_sysctl_write(path, "1").is_err(), "{path}");
        }
        for (path, value) in [
            ("/proc/sys/net/ipv4/ip_forward", ""),
            ("/proc/sys/net/ipv4/ip_forward", "1\nkernel.core_pattern=|/tmp/x"),
            ("/proc/sys/net/ipv4/ip_forward", "a;b"),
            ("/proc/sys/net/ipv4/ip_forward", "999"),
            ("/proc/sys/net/core/somaxconn", "1"),
            ("/proc/sys/net/core/default_qdisc", "whatever"),
            ("/proc/sys/net/ipv4/tcp_rmem", "1"),
            ("/proc/sys/net/ipv6/conf/all/accept_ra", "9"),
            ("/proc/sys/net/ipv6/conf/eth0/accept_ra", "9"),
        ] {
            assert!(validate_sysctl_write(path, value).is_err(), "{path}={value:?}");
        }
        assert!(validate_probe_request("ping", "198.51.100.1", 1000, 0).is_ok());
        assert!(validate_probe_request("traceroute", "2001:db8::1", 0, 24).is_ok());
        assert!(validate_probe_request("ping", "example.com", 1000, 0).is_err());
        assert!(validate_probe_request("ping", "127.0.0.1", 1000, 0).is_err());
        assert!(validate_probe_request("ping", "169.254.169.254", 1000, 0).is_err());
        assert!(validate_probe_request("ping", "198.51.100.1", 10, 0).is_err());
        assert!(validate_probe_request("traceroute", "198.51.100.1", 0, 0).is_err());
        assert!(validate_probe_request("other", "198.51.100.1", 1000, 24).is_err());
    }
}
