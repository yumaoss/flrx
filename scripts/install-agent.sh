#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行安装脚本" >&2
  exit 1
fi

PANEL_ADDR="${1:-${FLYX_PANEL_ADDR:-}}"
PANEL_SCHEME="${3:-${FLYX_SCHEME:-wss}}"
if [ -n "${FLYX_SECRET:-}" ] && [ -z "${3:-}" ] && { [ "${2:-}" = "ws" ] || [ "${2:-}" = "wss" ]; }; then
  NODE_SECRET="$FLYX_SECRET"
  PANEL_SCHEME="$2"
elif [ -n "${2:-}" ]; then
  echo "警告: 通过命令行参数传入密钥会暴露于 ps/命令行历史，建议改用环境变量 FLYX_SECRET" >&2
  NODE_SECRET="$2"
else
  NODE_SECRET="${FLYX_SECRET:-}"
fi

if [ -z "$PANEL_ADDR" ] || [ -z "$NODE_SECRET" ]; then
  echo "用法: FLYX_SECRET=<节点密钥> $0 <面板地址 host:port> [ws|wss]" >&2
  exit 1
fi

case "$PANEL_SCHEME" in
  ws|wss) ;;
  *)
    echo "非法协议: $PANEL_SCHEME（仅支持 ws 或 wss）" >&2
    exit 1
    ;;
esac

if [[ "$PANEL_ADDR" =~ [\"\\[:space:]] ]] || [[ "$NODE_SECRET" =~ [\"\\[:space:]] ]]; then
  echo "面板地址或节点密钥包含非法字符" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Dedicated system accounts (M7): flyx-agent runs the agent itself (no
# longer root; capabilities come from AmbientCapabilities in the unit),
# flyx-kernel is the identity third-party proxy kernels drop to. If
# flyx-kernel cannot be created, the agent falls back to an unassigned
# numeric UID/GID; flyx-agent is mandatory because the unit has User=.
ensure_system_user() {
  local name="$1"
  if id -u "$name" >/dev/null 2>&1; then
    return 0
  fi
  if ! command -v useradd >/dev/null 2>&1; then
    return 1
  fi
  if useradd --system --no-create-home --shell /usr/sbin/nologin --user-group "$name" 2>/dev/null; then
    return 0
  fi
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system "$name" 2>/dev/null || true
  fi
  useradd --system --no-create-home --shell /usr/sbin/nologin -g "$name" "$name" 2>/dev/null
}

if ! ensure_system_user flyx-agent; then
  echo "无法创建系统用户 flyx-agent，agent 服务将无法启动，请手动创建后重试" >&2
  exit 1
fi
ensure_system_user flyx-kernel || true
# mita (Mieru server) refuses to start without a system user named
# "mita" (it chowns its RPC socket to it) and needs /run/mita.
ensure_system_user mita || true
mkdir -p /run/mita && chown mita:mita /run/mita 2>/dev/null || true
if [ -d /etc/tmpfiles.d ]; then
  printf 'd /run/mita 0755 mita mita -\n' > /etc/tmpfiles.d/flyx-mita.conf
fi

if ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y nftables
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y nftables
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nftables
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache nftables
  fi
fi


# If local build artifacts are missing, download the release bundle
# from GitHub (override with FLYX_RELEASE_BASE / FLYX_VERSION).
download_release_bundle() {
  local arch asset base tmp
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) echo "不支持的架构: $(uname -m)，请从源码构建" >&2; return 1 ;;
  esac
  asset="flrx-linux-${arch}.tar.gz"
  base="${FLYX_RELEASE_BASE:-https://github.com/yumaoss/flrx/releases/${FLYX_VERSION:-latest}/download}"
  if [ -n "${FLYX_VERSION:-}" ] && [ "${FLYX_VERSION}" != "latest" ]; then
    base="${FLYX_RELEASE_BASE:-https://github.com/yumaoss/flrx/releases/download/${FLYX_VERSION}}"
  fi
  case "$base" in
    https://*) ;;
    *) echo "拒绝非 HTTPS 发布包地址: $base（FLYX_RELEASE_BASE 必须为 https://）" >&2; return 1 ;;
  esac
  tmp="$(mktemp -d)"
  echo "下载发布包: ${base}/${asset}"
  curl -fL --proto '=https' --retry 3 -o "$tmp/$asset" "${base}/${asset}" || { echo "下载失败: ${base}/${asset}" >&2; return 1; }
  # checksums.txt is mandatory: installing an unverified bundle as
  # root is never acceptable, including on mirror overrides.
  curl -fsL --proto '=https' -o "$tmp/checksums.txt" "${base}/checksums.txt" || { echo "下载 checksums.txt 失败，拒绝安装未校验的发布包" >&2; return 1; }
  expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1; exit}' "$tmp/checksums.txt")"
  if ! [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "checksums.txt 中缺少 ${asset} 的合法 SHA-256，拒绝安装" >&2; return 1
  fi
  actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
  if [ "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" != "$actual" ]; then
    echo "SHA-256 校验失败（期望 $expected，实际 $actual），拒绝安装" >&2; return 1
  fi
  # Reject absolute paths, .. components, and link/device entries
  # before extracting as root: a symlink entry followed by a file
  # entry through it would write outside the temp dir.
  if tar -tzf "$tmp/$asset" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
    echo "发布包包含绝对路径或 .. 条目，拒绝解包" >&2; return 1
  fi
  if tar -tvzf "$tmp/$asset" | grep -Eq '^[lhcbps]'; then
    echo "发布包包含链接/设备条目，拒绝解包" >&2; return 1
  fi
  tar --no-same-owner --no-same-permissions -xzf "$tmp/$asset" -C "$tmp"
  REPO_ROOT="$(find "$tmp" -maxdepth 2 -type d -name scripts | head -1 | xargs -r dirname)"
  [ -n "$REPO_ROOT" ] && [ -d "$REPO_ROOT/scripts" ] || { echo "发布包结构异常" >&2; return 1; }
  SCRIPT_DIR="$REPO_ROOT/scripts"
}

if [ ! -f "$REPO_ROOT/target/release/flyx-agent" ]; then
  # No silent fallback to a previously installed binary: a failed
  # download/checksum must stop the install, not quietly reinstall
  # the old build while rewriting config as if upgraded.
  download_release_bundle || exit 1
fi
if [ -f "$REPO_ROOT/target/release/flyx-agent" ]; then
  install -m 0755 "$REPO_ROOT/target/release/flyx-agent" /usr/local/bin/flyx-agent
elif [ ! -x /usr/local/bin/flyx-agent ]; then
  echo "未找到 flyx-agent 二进制（下载发布包失败且本机未安装）" >&2
  exit 1
fi

mkdir -p -m 700 /etc/flyx-agent /var/lib/flyx-agent
chmod 700 /etc/flyx-agent /var/lib/flyx-agent
# The unit narrows ReadWritePaths to this single tune file; it must exist
# before systemd sets up the mount namespace.
mkdir -p /etc/sysctl.d
touch /etc/sysctl.d/99-flyx-tune.conf
chown flyx-agent:flyx-agent /etc/sysctl.d/99-flyx-tune.conf
chmod 600 /etc/sysctl.d/99-flyx-tune.conf
# Migrate an existing root deployment: everything under the config/data
# dirs becomes flyx-agent-owned. Kernel dirs/configs are re-chowned for
# the kernel identity on every kernel start, so this is safe to repeat
# (idempotent on re-install).
chown -R flyx-agent:flyx-agent /etc/flyx-agent /var/lib/flyx-agent
ALLOW_INSECURE_JSON=""
if [ "$PANEL_SCHEME" = "ws" ]; then
  # Plaintext ws is auto-allowed only to a loopback panel. For a
  # remote panel the operator must explicitly opt in with
  # FLYX_ALLOW_INSECURE_WS=1; the script must not silently persist
  # allow_insecure_ws=true just because ws was selected.
  panel_host="${PANEL_ADDR%%:*}"
  case "$PANEL_ADDR" in
    \[::1\]:*) panel_host="::1" ;;
  esac
  case "$panel_host" in
    127.*|localhost|::1)
      echo "警告: 当前配置使用明文 ws://（本地面板），生产环境建议使用 wss://" >&2
      ALLOW_INSECURE_JSON=',
  "allow_insecure_ws": true'
      ;;
    *)
      if [ "${FLYX_ALLOW_INSECURE_WS:-}" = "1" ]; then
        echo "警告: 已按 FLYX_ALLOW_INSECURE_WS=1 对远程面板启用明文 ws://，流量与握手可被窃听/中继" >&2
        ALLOW_INSECURE_JSON=',
  "allow_insecure_ws": true'
      else
        echo "拒绝: 远程面板 ${PANEL_ADDR} 使用明文 ws://。请改用 wss，或显式设置 FLYX_ALLOW_INSECURE_WS=1 后重试" >&2
        exit 1
      fi
      ;;
  esac
fi
(
  umask 077
  cat > /etc/flyx-agent/config.json.tmp <<EOF
{
  "addr": "${PANEL_ADDR}",
  "secret": "${NODE_SECRET}",
  "scheme": "${PANEL_SCHEME}",
  "data_dir": "/var/lib/flyx-agent"${ALLOW_INSECURE_JSON}
}
EOF
  chmod 600 /etc/flyx-agent/config.json.tmp
  mv /etc/flyx-agent/config.json.tmp /etc/flyx-agent/config.json
)
chown flyx-agent:flyx-agent /etc/flyx-agent/config.json
chmod 600 /etc/flyx-agent/config.json

install -m 0644 "$SCRIPT_DIR/flyx-agent.service" /etc/systemd/system/flyx-agent.service
systemctl daemon-reload
systemctl enable flyx-agent
if ! systemctl restart flyx-agent; then
  echo "flyx-agent 启动失败，请查看: journalctl -u flyx-agent -n 50" >&2
  echo "常见原因: flyx-agent 用户不存在、/etc/flyx-agent 或 /var/lib/flyx-agent 权限未迁移、" >&2
  echo "或旧内核的 SystemCallFilter 兼容问题（可临时注释 unit 中的 SystemCallFilter 行验证）。" >&2
  echo "回滚: 恢复旧 unit 后 systemctl daemon-reload && systemctl restart flyx-agent（数据目录属主需改回 root）。" >&2
  exit 1
fi
echo "flyx-agent 已启动（以 flyx-agent 用户运行）"
