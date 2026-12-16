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

if [ -f "$REPO_ROOT/target/release/flyx-agent" ]; then
  install -m 0755 "$REPO_ROOT/target/release/flyx-agent" /usr/local/bin/flyx-agent
elif [ ! -x /usr/local/bin/flyx-agent ]; then
  echo "未找到 /usr/local/bin/flyx-agent，请先编译或从面板下载" >&2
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
  echo "警告: 当前配置使用明文 ws://，生产环境建议使用 wss://" >&2
  ALLOW_INSECURE_JSON=',
  "allow_insecure_ws": true'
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
