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


DOWNLOAD_TMP_DIR=""
cleanup_tmp() {
  if [ -n "${DOWNLOAD_TMP_DIR:-}" ] && [ -d "$DOWNLOAD_TMP_DIR" ]; then
    rm -rf "$DOWNLOAD_TMP_DIR"
  fi
}
trap cleanup_tmp EXIT

# If local build artifacts are missing, download the release bundle
# from GitHub (override with FLYX_RELEASE_BASE / FLYX_VERSION).
# One or more stacked PEM blocks (rotation transition: keep old + new
# while publishing a release accepted by old installers).
RELEASE_PUBKEYS_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAkGBM8SnhN/niynjTPy7v0+5ji8JVCPxqeZ6z7dB/BfE=
-----END PUBLIC KEY-----'
verify_signed_release() {
  local sums="$1"
  local sig="$2"
  if ! command -v openssl >/dev/null 2>&1; then
    echo "缺少 openssl，无法校验发布清单签名，拒绝安装" >&2
    return 1
  fi
  if [ ! -f "$sig" ] || [ "$(wc -c < "$sig" | tr -d ' ')" != "64" ]; then
    echo "发布清单签名文件缺失或长度无效，拒绝安装" >&2
    return 1
  fi
  local tmpd
  tmpd="$(mktemp -d)" || return 1
  chmod 700 "$tmpd"
  printf '%s\n' "$RELEASE_PUBKEYS_PEM" | awk -v d="$tmpd" '
    /-----BEGIN PUBLIC KEY-----/ { n++; f = d "/key" n ".pem" }
    n > 0 { print > f }
    /-----END PUBLIC KEY-----/ { if (f != "") close(f); f = "" }
  '
  { printf 'flyx-release-v1\0'; cat "$sums"; } > "$tmpd/msg"
  local ok=0 pub
  for pub in "$tmpd"/key*.pem; do
    [ -f "$pub" ] || continue
    if openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$tmpd/msg" -sigfile "$sig" >/dev/null 2>&1; then
      ok=1
      break
    fi
  done
  if [ "$ok" != "1" ]; then
    rm -rf "$tmpd"
    echo "发布清单签名校验失败，拒绝安装" >&2
    return 1
  fi
  rm -rf "$tmpd"
  return 0
}


# Signed release version binding: checksums.txt carries a marker inside
# the signed bytes; explicit FLYX_VERSION must agree, the versioned
# binary must match, and downgrades require FLYX_ALLOW_DOWNGRADE=1.
normalize_release_version() {
  local raw="$1" v
  v="${raw#v}"
  v="${v#V}"
  if ! printf '%s' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$'; then
    return 1
  fi
  printf '%s' "$v"
}
release_manifest_version_file() {
  sed -n 's/^[[:space:]]*# flyx-release-version:[[:space:]]*//p' "$1" | tr -d '\r' | head -n1
}
# Natural semver-ish ordering matching Rust's is_downgrade
# (flyx-panel self_upgrade): release > prerelease of the same core,
# and prerelease tokens compare numerically / alpha+number naturally
# (rc18 > rc9). `sort -V` does the opposite for the release-vs-rc case.
_release_cmp_num() {
  local a="$1" b="$2"
  local LC_ALL=C
  a="${a#"${a%%[!0]*}"}"
  [ -n "$a" ] || a=0
  b="${b#"${b%%[!0]*}"}"
  [ -n "$b" ] || b=0
  if [ "${#a}" -ne "${#b}" ]; then
    if [ "${#a}" -lt "${#b}" ]; then _release_cmp_result=-1; else _release_cmp_result=1; fi
  elif [ "$a" = "$b" ]; then
    _release_cmp_result=0
  elif [[ "$a" < "$b" ]]; then
    _release_cmp_result=-1
  else
    _release_cmp_result=1
  fi
}
_release_cmp_ident() {
  local x="$1" y="$2" px="" nx="" py="" ny=""
  local LC_ALL=C
  if [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]]; then
    _release_cmp_num "$x" "$y"
    return
  fi
  if [[ "$x" =~ ^[0-9]+$ ]]; then _release_cmp_result=-1; return; fi
  if [[ "$y" =~ ^[0-9]+$ ]]; then _release_cmp_result=1; return; fi
  if [[ "$x" =~ ^([^0-9]+)([0-9]+)$ ]]; then px="${BASH_REMATCH[1]}"; nx="${BASH_REMATCH[2]}"; fi
  if [[ "$y" =~ ^([^0-9]+)([0-9]+)$ ]]; then py="${BASH_REMATCH[1]}"; ny="${BASH_REMATCH[2]}"; fi
  if [ -n "$px" ] && [ -n "$py" ]; then
    px="${px,,}" py="${py,,}"
    if [ "$px" != "$py" ]; then
      if [[ "$px" < "$py" ]]; then _release_cmp_result=-1; else _release_cmp_result=1; fi
      return
    fi
    _release_cmp_num "$nx" "$ny"
    return
  fi
  if [ "$x" = "$y" ]; then _release_cmp_result=0
  elif [[ "$x" < "$y" ]]; then _release_cmp_result=-1
  else _release_cmp_result=1; fi
}
_release_cmp() {
  local a="${1#v}" b="${2#v}" ac ap bc bp i n m max
  a="${a#V}" b="${b#V}"
  ac="${a%%-*}" bc="${b%%-*}"
  ap="" bp=""
  case "$a" in *-*) ap="${a#*-}" ;; esac
  case "$b" in *-*) bp="${b#*-}" ;; esac
  local IFS=.
  local -a av bv apv bpv
  read -r -a av <<< "$ac"
  read -r -a bv <<< "$bc"
  for i in 0 1 2; do
    _release_cmp_num "${av[i]:-0}" "${bv[i]:-0}"
    if [ "$_release_cmp_result" -ne 0 ]; then return; fi
  done
  if [ -z "$ap" ] && [ -z "$bp" ]; then _release_cmp_result=0; return; fi
  if [ -z "$ap" ]; then _release_cmp_result=1; return; fi
  if [ -z "$bp" ]; then _release_cmp_result=-1; return; fi
  read -r -a apv <<< "$ap"
  read -r -a bpv <<< "$bp"
  n=${#apv[@]} m=${#bpv[@]}
  if [ "$n" -gt "$m" ]; then max=$n; else max=$m; fi
  for ((i=0; i<max; i++)); do
    if [ "$i" -ge "$n" ]; then _release_cmp_result=-1; return; fi
    if [ "$i" -ge "$m" ]; then _release_cmp_result=1; return; fi
    _release_cmp_ident "${apv[i]}" "${bpv[i]}"
    if [ "$_release_cmp_result" -ne 0 ]; then return; fi
  done
  _release_cmp_result=0
}
release_version_lt() {
  _release_cmp "$1" "$2"
  [ "$_release_cmp_result" -lt 0 ]
}
verify_release_version_against_installed() {
  local expected="$1" bin="$2" label="$3" cur_raw cur
  if [ ! -e "$bin" ] && [ ! -L "$bin" ]; then
    return 0
  fi
  if [ ! -x "$bin" ]; then
    if [ "${FLYX_ALLOW_DOWNGRADE:-}" = "1" ]; then
      echo "警告: 已安装 ${label} 路径存在但不可执行（$bin），已按 FLYX_ALLOW_DOWNGRADE=1 允许继续" >&2
      return 0
    fi
    echo "已安装 ${label} 路径存在但不可执行（$bin），无法确认已装版本；确认覆盖请修复权限或设置 FLYX_ALLOW_DOWNGRADE=1 后重试" >&2
    return 1
  fi
  cur_raw="$("$bin" --version 2>/dev/null | awk -v l="$label" '$1==l {print $2; exit}')" || true
  if ! cur="$(normalize_release_version "$cur_raw" 2>/dev/null)"; then
    if [ "${FLYX_ALLOW_DOWNGRADE:-}" = "1" ]; then
      echo "警告: 无法解析已安装 ${label} 的版本号（输出: ${cur_raw:-空}），已按 FLYX_ALLOW_DOWNGRADE=1 允许继续" >&2
      return 0
    fi
    echo "无法解析已安装 ${label} 的版本号（输出: ${cur_raw:-空}），无法确认是否为降级，拒绝安装；确认覆盖请修复已装二进制或设置 FLYX_ALLOW_DOWNGRADE=1 后重试" >&2
    return 1
  fi
  if release_version_lt "$expected" "$cur"; then
    if [ "${FLYX_ALLOW_DOWNGRADE:-}" != "1" ]; then
      echo "检测到降级：已安装 v${cur}，发布包 v${expected}；默认拒绝静默降级，确需降级请设置 FLYX_ALLOW_DOWNGRADE=1 后重试" >&2
      return 1
    fi
    echo "警告: 已按 FLYX_ALLOW_DOWNGRADE=1 允许降级 v${cur} -> v${expected}" >&2
  fi
  return 0
}
verify_release_binary_version() {
  local bin="$1" label="$2" expected="$3" raw ver
  raw="$("$bin" --version 2>/dev/null | awk -v l="$label" '$1==l {print $2; exit}')" || true
  if ! ver="$(normalize_release_version "$raw")"; then
    echo "无法从发布包内 ${label} --version 解析有效版本号（输出: ${raw:-空}），拒绝安装" >&2
    return 1
  fi
  if [ "$ver" != "$expected" ]; then
    echo "发布包内 ${label} 版本 v${ver} 与签名清单版本 v${expected} 不一致，拒绝安装" >&2
    return 1
  fi
  return 0
}
resolve_expected_release_version() {
  local sums="$1" requested="${2:-}" manifest_raw manifest="" expected
  if [ -n "$requested" ]; then
    requested="$(normalize_release_version "$requested")" || { echo "FLYX_VERSION 格式无效: $requested" >&2; return 1; }
  fi
  manifest_raw="$(release_manifest_version_file "$sums")"
  if [ -n "$manifest_raw" ]; then
    manifest="$(normalize_release_version "$manifest_raw")" || { echo "发布清单版本标记格式无效: $manifest_raw" >&2; return 1; }
  fi
  if [ -n "$requested" ] && [ -n "$manifest" ] && [ "$requested" != "$manifest" ]; then
    echo "请求版本 v${requested} 与签名清单版本 v${manifest} 不一致（疑似重放旧发布），拒绝安装" >&2
    return 1
  fi
  if [ -z "$manifest" ] && [ -z "$requested" ]; then
    echo "最新版发布清单缺少签名版本标记，拒绝安装无法绑定版本的发布包" >&2
    return 1
  fi
  if [ -z "$manifest" ]; then
    echo "警告: 显式指定的旧版发布清单未带签名版本标记，将按请求版本 v${requested} 与包内二进制 --version 校验" >&2
    manifest="$requested"
  fi
  printf '%s' "$manifest"
}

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
  DOWNLOAD_TMP_DIR="$tmp"
  echo "下载发布包: ${base}/${asset}"
  curl -fL --proto '=https' --retry 3 -o "$tmp/$asset" "${base}/${asset}" || { echo "下载失败: ${base}/${asset}" >&2; return 1; }
  # checksums.txt is mandatory: installing an unverified bundle as
  # root is never acceptable, including on mirror overrides.
  curl -fsL --proto '=https' -o "$tmp/checksums.txt" "${base}/checksums.txt" || { echo "下载 checksums.txt 失败，拒绝安装未校验的发布包" >&2; return 1; }
  curl -fsL --proto '=https' -o "$tmp/checksums.txt.sig" "${base}/checksums.txt.sig" || { echo "下载 checksums.txt.sig 失败，拒绝安装未签名发布包" >&2; return 1; }
  verify_signed_release "$tmp/checksums.txt" "$tmp/checksums.txt.sig" || return 1
  local req_ver="${FLYX_VERSION:-}"
  if [ "$req_ver" = "latest" ]; then req_ver=""; fi
  local release_version
  release_version="$(resolve_expected_release_version "$tmp/checksums.txt" "$req_ver")" || return 1
  verify_release_version_against_installed "$release_version" "/usr/local/bin/flyx-panel" "flyx-panel" || return 1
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
  verify_release_binary_version "$REPO_ROOT/target/release/flyx-panel" "flyx-panel" "$release_version" || return 1
  SCRIPT_DIR="$REPO_ROOT/scripts"
}

if [ ! -f "$REPO_ROOT/target/release/flyx-panel" ] || [ ! -d "$REPO_ROOT/vite-frontend/dist" ]; then
  download_release_bundle || exit 1
fi
if [ ! -f "$REPO_ROOT/target/release/flyx-panel" ] || [ ! -d "$REPO_ROOT/vite-frontend/dist" ]; then
  echo "发布包缺少面板二进制或前端资源" >&2
  exit 1
fi

# Refuse symlinks on privileged paths before any mkdir/backup/chown/chmod
# so an unprivileged `flyx` user cannot redirect root operations.
for p in \
  "$INSTALL_DIR" \
  "$CONFIG_DIR" \
  "$CONFIG_DIR/env" \
  "$DATA_DIR" \
  "$DATA_DIR/flyx.db" \
  "$DATA_DIR/flyx.db-wal" \
  "$DATA_DIR/flyx.db-shm" \
  "$DATA_DIR/flyx.db-journal" \
  "$DATA_DIR/upgrade" \
  "$DATA_DIR/agent-bin" \
  "$DATA_DIR/agent-bin/flyx-agent" \
  "$DATA_DIR/themes"; do
  if [ -L "$p" ]; then
    echo "Refusing symlink at $p" >&2
    exit 1
  fi
done

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR/themes" "$DATA_DIR/agent-bin" "$DATA_DIR/upgrade"
chown root:flyx "$CONFIG_DIR" 2>/dev/null || true

if ! id -u flyx >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin flyx
fi
chown root:flyx "$CONFIG_DIR"
chmod 750 "$CONFIG_DIR"

if [ -f "$DATA_DIR/flyx.db" ]; then
  for sfx in "" -wal -shm -journal; do
    if [ -L "$DATA_DIR/flyx.db$sfx" ]; then
      echo "Refusing symlink at $DATA_DIR/flyx.db$sfx" >&2
      exit 1
    fi
  done
  BK_TS="$(date +%Y%m%d%H%M%S)"
  BK_SUFFIX="$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  BK_PATH="$DATA_DIR/flyx.db.bak-${BK_TS}-${BK_SUFFIX}"
  BK_TMP_DIR="$(mktemp -d)"
  chmod 700 "$BK_TMP_DIR"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DATA_DIR/flyx.db" ".backup '$BK_TMP_DIR/flyx.db'"
  else
    # No sqlite3 CLI: stop the panel and copy the WAL/SHM sidecars too,
    # otherwise committed transactions still in flyx.db-wal are lost.
    # Copy with --no-dereference and reject symlinks/non-regular files
    # in both source and staged copy: `cp -p` would follow a symlink a
    # compromised flyx user placed at flyx.db-wal/-shm and copy a
    # root-only file into the backup.
    systemctl stop flyx-panel 2>/dev/null || true
    copy_db_file() {
      if [ -L "$1" ] || [ ! -f "$1" ]; then
        echo "Refusing symlink or non-regular file at $1" >&2
        return 1
      fi
      cp -P -- "$1" "$2" || return 1
      if [ -L "$2" ] || [ ! -f "$2" ]; then
        echo "Refusing symlink or non-regular file at $1" >&2
        return 1
      fi
      return 0
    }
    copy_db_file "$DATA_DIR/flyx.db" "$BK_TMP_DIR/flyx.db" || { rm -rf "$BK_TMP_DIR"; exit 1; }
    for sfx in -wal -shm; do
      src="$DATA_DIR/flyx.db$sfx"
      if [ -e "$src" ] || [ -L "$src" ]; then
        copy_db_file "$src" "$BK_TMP_DIR/flyx.db$sfx" || { rm -rf "$BK_TMP_DIR"; exit 1; }
      fi
    done
  fi
  install -m 0600 -o root -g root "$BK_TMP_DIR/flyx.db" "$BK_PATH"
  if [ -f "$BK_TMP_DIR/flyx.db-wal" ]; then
    install -m 0600 -o root -g root "$BK_TMP_DIR/flyx.db-wal" "$BK_PATH-wal"
  fi
  if [ -f "$BK_TMP_DIR/flyx.db-shm" ]; then
    install -m 0600 -o root -g root "$BK_TMP_DIR/flyx.db-shm" "$BK_PATH-shm"
  fi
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

# Recursive chown must not hand root-only DB backups to flyx
# (they contain node secrets and credentials). Prune them from the
# walk and tighten any older backups left flyx-owned by previous
# installer versions.
find "$DATA_DIR" -path "$DATA_DIR/flyx.db.bak-*" -prune -o -exec chown -h flyx:flyx {} +
while IFS= read -r -d '' bf; do
  chown -h root:root "$bf" 2>/dev/null || true
  chmod 0600 "$bf" 2>/dev/null || true
done < <(find "$DATA_DIR" -maxdepth 1 -type f -name 'flyx.db.bak-*' -print0 2>/dev/null)
chmod 750 "$DATA_DIR"
chown -hR root:flyx "$DATA_DIR/agent-bin"
chmod 750 "$DATA_DIR/agent-bin"
chmod 755 "$DATA_DIR/agent-bin/flyx-agent" 2>/dev/null || true
# Self-upgrade staging/request dir: panel (flyx) writes request.json
# here, the root path-unit helper consumes it. Set ownership/mode
# explicitly after the recursive chown above so re-running the
# installer to enable online upgrade always leaves it correct.
if [ -L "$DATA_DIR/upgrade" ]; then
  echo "Refusing symlink at $DATA_DIR/upgrade" >&2
  exit 1
fi
mkdir -p "$DATA_DIR/upgrade"
chown -h flyx:flyx "$DATA_DIR/upgrade"
chmod 750 "$DATA_DIR/upgrade"
chown -h root:flyx "$CONFIG_DIR/env"
chmod 640 "$CONFIG_DIR/env"

install -m 0644 "$SCRIPT_DIR/flyx-panel.service" /etc/systemd/system/flyx-panel.service
install -m 0644 "$SCRIPT_DIR/flyx-panel-upgrade.service" /etc/systemd/system/flyx-panel-upgrade.service
install -m 0644 "$SCRIPT_DIR/flyx-panel-upgrade.path" /etc/systemd/system/flyx-panel-upgrade.path
# A stale pending request must not fire the moment the path unit is
# (re)enabled: this install just put the bundle version in place,
# so any earlier online-upgrade request is superseded. The admin
# can click upgrade again if a newer version is wanted.
if [ -f "$DATA_DIR/upgrade/request.json" ] || [ -f "$DATA_DIR/upgrade/request.processing.json" ]; then
  echo "已清除残留的面板自升级请求（本次安装已取代该请求，如需更新版本请在面板重新发起升级）"
  rm -rf "$DATA_DIR/upgrade/request.json" "$DATA_DIR/upgrade/request.processing.json" "$DATA_DIR/upgrade/result.json" "$DATA_DIR/upgrade"/staging-*
fi
systemctl daemon-reload
systemctl enable flyx-panel
systemctl enable --now flyx-panel-upgrade.path
systemctl restart flyx-panel

echo "FLYX Panel (Rust) 已安装并启动！面板内在线升级已启用（设置页检查更新后点升级按钮）"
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
