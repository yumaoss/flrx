#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行安装脚本" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="/opt/flyx-panel"
CONFIG_DIR="/etc/flyx-panel"
DATA_DIR="/var/lib/flyx-panel"
BIN_PANEL="/usr/local/bin/flyx-panel"
BIN_AGENT="/usr/local/bin/flyx-agent"

PORT="${SERVER_PORT:-6365}"
BIND_ADDR="${PANEL_BIND:-127.0.0.1}"

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "非法的端口: $PORT（应为 1-65535 的纯数字）" >&2
  exit 1
fi
if ! [[ "$BIND_ADDR" =~ ^[A-Za-z0-9._:-]+$ ]] && ! [[ "$BIND_ADDR" =~ ^\[[0-9A-Fa-f:]+\]$ ]]; then
  echo "非法的监听地址: $BIND_ADDR" >&2
  exit 1
fi

if [ ! -f "$REPO_ROOT/target/release/flyx-panel" ]; then
  echo "未找到 target/release/flyx-panel，请先执行: cargo build --release --workspace" >&2
  exit 1
fi

if [ ! -d "$REPO_ROOT/vite-frontend/dist" ]; then
  echo "未找到 vite-frontend/dist，请先在 vite-frontend 目录执行: pnpm run build && pnpm run build:status-theme" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR/themes" "$DATA_DIR/agent-bin"
chown root:flyx "$CONFIG_DIR" 2>/dev/null || true

if ! id -u flyx >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin flyx
fi
chown root:flyx "$CONFIG_DIR"
chmod 750 "$CONFIG_DIR"

if [ -f "$DATA_DIR/flyx.db" ]; then
  BK_TS="$(date +%Y%m%d%H%M%S)"
  BK_SUFFIX="$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  BK_PATH="$DATA_DIR/flyx.db.bak-${BK_TS}-${BK_SUFFIX}"
  BK_TMP_DIR="$(mktemp -d)"
  chmod 700 "$BK_TMP_DIR"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DATA_DIR/flyx.db" ".backup '$BK_TMP_DIR/flyx.db'"
  else
    systemctl stop flyx-panel 2>/dev/null || true
    cp -p "$DATA_DIR/flyx.db" "$BK_TMP_DIR/flyx.db"
  fi
  install -m 0640 -o flyx -g flyx "$BK_TMP_DIR/flyx.db" "$BK_PATH"
  rm -rf "$BK_TMP_DIR"
fi

install -m 0755 "$REPO_ROOT/target/release/flyx-panel" "$BIN_PANEL"
if [ -f "$REPO_ROOT/target/release/flyx-agent" ]; then
  install -m 0755 "$REPO_ROOT/target/release/flyx-agent" "$DATA_DIR/agent-bin/flyx-agent"
  install -m 0755 "$REPO_ROOT/target/release/flyx-agent" "$BIN_AGENT"
fi

rm -rf "$INSTALL_DIR/frontend" "$INSTALL_DIR/status-theme"
cp -r "$REPO_ROOT/vite-frontend/dist" "$INSTALL_DIR/frontend"
chown -R root:flyx "$INSTALL_DIR/frontend"
chmod -R u=rwX,g=rX,o= "$INSTALL_DIR/frontend"
if [ -d "$REPO_ROOT/vite-frontend/dist-status-theme" ]; then
  cp -r "$REPO_ROOT/vite-frontend/dist-status-theme" "$INSTALL_DIR/status-theme"
  chown -R root:flyx "$INSTALL_DIR/status-theme"
  chmod -R u=rwX,g=rX,o= "$INSTALL_DIR/status-theme"
fi

FRESH_ENV=0
if [ ! -f "$CONFIG_DIR/env" ]; then
  FRESH_ENV=1
  JWT_GEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  (
    umask 077
    SERVER_HOST="$BIND_ADDR"
    if [[ "$BIND_ADDR" == *:* && "$BIND_ADDR" != \[*\] ]]; then
      SERVER_HOST="[${BIND_ADDR}]"
    fi
    cat > "$CONFIG_DIR/env" <<EOF
SERVER_ADDR=${SERVER_HOST}:${PORT}
DB_PATH=${DATA_DIR}/flyx.db
JWT_SECRET=${JWT_GEN}
FRONTEND_DIR=${INSTALL_DIR}/frontend
BUILTIN_STATUS_THEME_DIR=${INSTALL_DIR}/status-theme
STATUS_THEMES_DIR=${DATA_DIR}/themes
AGENT_BIN_DIR=${DATA_DIR}/agent-bin
RUST_LOG=info
EOF
  )
fi

chown -R flyx:flyx "$DATA_DIR"
chmod 750 "$DATA_DIR"
chown -R root:flyx "$DATA_DIR/agent-bin"
chmod 750 "$DATA_DIR/agent-bin"
chmod 755 "$DATA_DIR/agent-bin/flyx-agent" 2>/dev/null || true
chown root:flyx "$CONFIG_DIR/env"
chmod 640 "$CONFIG_DIR/env"

install -m 0644 "$SCRIPT_DIR/flyx-panel.service" /etc/systemd/system/flyx-panel.service
systemctl daemon-reload
systemctl enable flyx-panel
systemctl restart flyx-panel

echo "FLYX Panel (Rust) 已安装并启动！"
if [ "$FRESH_ENV" -eq 1 ]; then
  echo "监听地址: ${BIND_ADDR}:${PORT}（公网暴露请前置 Caddy/Nginx HTTPS 反向代理，或显式设置 PANEL_BIND=0.0.0.0）"
  INIT_PWD_FILE="${DATA_DIR}/initial-admin-password"
  for _ in $(seq 1 20); do
    if [ -s "$INIT_PWD_FILE" ]; then
      break
    fi
    sleep 0.5
  done
  if [ -s "$INIT_PWD_FILE" ]; then
    echo "初始管理员凭据（请登录后立即修改密码）："
    cat "$INIT_PWD_FILE"
  fi
else
  echo "已保留现有配置 ($CONFIG_DIR/env) 与管理员凭据。"
fi
