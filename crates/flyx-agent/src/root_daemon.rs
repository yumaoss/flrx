//! Privileged root daemon (replaces the setuid helper).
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
//!   * maps fixed opcodes to the same compile-time scripts/validators
//!     used by the helper, rejecting any argument the agent did not
//!     derive;
//!   * spawns kernel processes itself (dropping to per-kernel uid/gid
//!     with bind-only caps + NO_NEW_PRIVS), handing the agent socket
//!     fds for stdout/stderr, exit status and signals. If the agent
//!     dies (control socket EOF), the child process group is killed;
//!   * runs the upgrade smoke candidate as nobody with a timeout.

use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::root_helper::{Caller, KernelExecRequest, RootOp};

pub const ROOT_DAEMON_PATH: &str = "/usr/local/lib/flyx/flyx-agent-rootd";
pub const ROOT_DAEMON_FLAG: &str = "--flyx-root-daemon";
pub const ROOT_DAEMON_DIR: &str = "/run/flyx-agent-rootd";
pub const ROOT_DAEMON_SOCKET: &str = "/run/flyx-agent-rootd/helper.sock";

const MAX_MSG_BYTES: usize = 2 * 1024 * 1024;
const MAX_SMOKE_BYTES: u64 = 512 * 1024 * 1024;

pub fn is_daemon_invocation() -> bool {
    std::env::args_os()
        .nth(1)
        .map(|a| a == std::ffi::OsStr::new(ROOT_DAEMON_FLAG))
        .unwrap_or(false)
}

pub fn socket_available() -> bool {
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
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DaemonResponse {
    ok: bool,
    error: Option<String>,
    pid: Option<u32>,
    output: Option<String>,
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
            let kind = if op == RootOp::PersistRelease {
                "daemon"
            } else {
                ""
            };
            let result = tokio::task::spawn_blocking(move || {
                crate::root_helper::execute_root_op(op, &prefix, &args, caller, kind)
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
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    let mut src = crate::root_helper::open_owned_regular(path, caller, MAX_SMOKE_BYTES)?;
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
    let mut limited = std::io::Read::by_ref(&mut src).take(MAX_SMOKE_BYTES + 1);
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
