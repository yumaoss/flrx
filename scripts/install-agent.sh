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
# longer root; only network-related AmbientCapabilities are on the
# agent, NoNewPrivileges=yes; root operations go through the separate
# root daemon service), flyx-kernel is the identity third-party proxy
# kernels drop to. Both
# are mandatory: the unit has User=flyx-agent and
# SupplementaryGroups=flyx-kernel, and a missing group fails systemd
# namespace setup. Create them before touching any existing install
# so a failure aborts with the old agent still running. This script
# and the panel one-click script install the same unit
# (scripts/flyx-agent.service, embedded in the panel binary) with
# the same backup/rollback migration for legacy root-form nodes.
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

# 99-zz- sorts after 99-sysctl.conf (Debian/Ubuntu symlink to
# /etc/sysctl.conf) in systemd-sysctl's lexicographic order, so
# the tune wins at boot. The legacy 99-flyx-tune.conf is kept
# as a byte-identical mirror (downgrade path), see below.
TUNE_PATH="/etc/sysctl.d/99-zz-flyx-tune.conf"
LEGACY_TUNE_PATH="/etc/sysctl.d/99-flyx-tune.conf"
# Refuse symlinked install dirs/unit/tune files: chown -R /
# install / the tune migration copy would follow them outside
# the expected tree.
for p in /etc/flyx-agent /etc/flyx-agent/config.json /var/lib/flyx-agent /etc/systemd/system/flyx-agent.service /etc/systemd/system/flyx-agent-rootd.service /etc/systemd/system/flyx-fw-early.service "$TUNE_PATH" "$LEGACY_TUNE_PATH"; do
  if [ -L "$p" ]; then
    echo "拒绝安装: $p 是符号链接，请先移除后重试" >&2
    exit 1
  fi
done
# Refuse non-regular or multiply-hardlinked tune files: the
# migration/mirror writes below truncate in place and would
# follow them outside the tune files. New/legacy being the
# same inode (hardlinked pair) is the one allowed exception:
# both names already share one content.
_tune_new_id=""
_tune_legacy_id=""
if [ -e "$TUNE_PATH" ]; then _tune_new_id="$(stat -c '%d:%i' "$TUNE_PATH")"; fi
if [ -e "$LEGACY_TUNE_PATH" ]; then _tune_legacy_id="$(stat -c '%d:%i' "$LEGACY_TUNE_PATH")"; fi
for p in "$TUNE_PATH" "$LEGACY_TUNE_PATH"; do
  if [ -e "$p" ] && [ ! -f "$p" ]; then
    echo "拒绝安装: $p 不是普通文件，请先移除后重试" >&2
    exit 1
  fi
  if [ -e "$p" ] && [ "$(stat -c %h "$p")" -gt 1 ] \
    && { [ -z "$_tune_new_id" ] || [ "$_tune_new_id" != "$_tune_legacy_id" ] || [ "$(stat -c %h "$p")" -ne 2 ]; }; then
    echo "拒绝安装: $p 有多个硬链接，请先移除多余硬链接后重试" >&2
    exit 1
  fi
done
if [ -n "$_tune_new_id" ] && [ "$_tune_new_id" = "$_tune_legacy_id" ]; then
  echo "提示: 新旧调优持久化文件为同一文件（硬链接），将保留该形态并同步内容"
fi
# Refuse to install over systemd drop-ins: flyx-agent.service.d/*.conf
# (e.g. a caps.conf stopgap from the legacy root form) overrides the
# canonical unit's User=/AmbientCapabilities= and would silently
# survive the migration. Abort before touching anything; the
# operator moves it aside deliberately.
for _d in /etc/systemd/system/flyx-agent.service.d /run/systemd/system/flyx-agent.service.d /usr/lib/systemd/system/flyx-agent.service.d; do
  if [ -d "$_d" ]; then
    for _f in "$_d"/*.conf; do
      [ -e "$_f" ] || continue
      echo "拒绝安装: 检测到 systemd drop-in $_f，它会覆盖新 unit 的 User=/AmbientCapabilities=" >&2
      echo "请先移走或备份该文件（systemctl cat flyx-agent 可查看全部覆盖），再重跑安装脚本（现有安装未改动）" >&2
      exit 1
    done
  fi
done
if ! ensure_system_user flyx-agent; then
  echo "无法创建系统用户 flyx-agent，agent 服务将无法启动，请手动创建后重试（现有安装未改动）" >&2
  exit 1
fi
if ! ensure_system_user flyx-kernel; then
  echo "无法创建系统用户 flyx-kernel，agent 服务将无法启动，请手动创建后重试（现有安装未改动）" >&2
  exit 1
fi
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
  verify_release_version_against_installed "$release_version" "/usr/local/bin/flyx-agent" "flyx-agent" || return 1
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
  verify_release_binary_version "$REPO_ROOT/target/release/flyx-agent" "flyx-agent" "$release_version" || return 1
  SCRIPT_DIR="$REPO_ROOT/scripts"
}

if [ ! -f "$REPO_ROOT/target/release/flyx-agent" ]; then
  # No silent fallback to a previously installed binary: a failed
  # download/checksum must stop the install, not quietly reinstall
  # the old build while rewriting config as if upgraded.
  download_release_bundle || exit 1
fi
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
BIN_PATH="/usr/local/bin/flyx-agent"
HELPER_DIR="/usr/local/lib/flyx"
# New root daemon binary/unit; HELPER_PATH is only the legacy filename
# removed (if present) after the daemon is verified up.
HELPER_PATH="$HELPER_DIR/flyx-agent-helper"
ROOTD_PATH="$HELPER_DIR/flyx-agent-rootd"
ROOTD_UNIT_PATH="/etc/systemd/system/flyx-agent-rootd.service"
CFG_DIR="/etc/flyx-agent"
DATA_DIR="/var/lib/flyx-agent"
# Custom data_dir (FW-28 + recheck P2-2): an existing config
# may point the agent at a non-default data dir; every path
# below (mkdir, chown, backup/rollback, both units'
# ReadWritePaths and the early fragment location, rewritten
# config) must follow it, or the early unit restores from the
# wrong place and the agent cannot write its real data dir
# under the unit sandbox. Parsed with sed only (no jq/python
# assumption) and validated before any data-dir mutation:
# absolute (a single segment like /data is fine), safe charset
# (letters/digits and . _ / - + @ , = : ~ — every use is
# quoted shell, a sed replacement, a systemd path or a JSON
# string, so shell/sed/systemd-specifier/JSON metacharacters
# stay rejected), no . or .. or empty components, not a
# system root/dangerous dir or the config dir, not a symlink.
# /home/* and /root/* are refused too: the unit's
# ProtectHome=yes is meant to keep the agent out of home
# dirs, so a data dir there would rely on ReadWritePaths
# punching through that hardening.
# An existing dir must also be dedicated — empty or holding
# only flyx's own entries: the installer recursively chowns
# the data dir and chmods it 700, so a shared dir (e.g. /data
# with other services' files) aborts loudly here instead of
# taking ownership of foreign files and locking their owners
# out. Invalid aborts instead of silently installing against
# the default.
# Refuse a symlinked config dir/file before sed reads
# through it (R-06; the panel script's general symlink loop
# runs only after this block, so the check lives here too).
if [ -L "$CFG_DIR" ] || [ -L "$CFG_DIR/config.json" ]; then
  echo "拒绝安装: $CFG_DIR 或 $CFG_DIR/config.json 是符号链接，请先移除后重试" >&2
  exit 1
fi
if [ -f "$CFG_DIR/config.json" ]; then
  _raw_data_dir="$(sed -n 's/.*"data_dir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CFG_DIR/config.json" | head -n 1)"
  # Judge the raw value before normalizing (R-06): "/"
  # used to strip to "" and silently fall back to the
  # default while a kept config still pointed the agent at
  # "/", and "//" stripped to "/" past the blacklist. An
  # absent/empty value is the agent's own default too, so
  # only a non-empty raw value that normalizes away (all
  # slashes) is rejected outright; other values get every
  # trailing slash stripped before validation.
  _custom_data_dir="$_raw_data_dir"
  while [ "$_custom_data_dir" != "${_custom_data_dir%/}" ]; do
    _custom_data_dir="${_custom_data_dir%/}"
  done
  if [ -n "$_raw_data_dir" ] && [ -z "$_custom_data_dir" ]; then
    echo "拒绝安装: 现有 config.json 的 data_dir 不合法或不安全: $_raw_data_dir（不能为 /），请修正后重试" >&2
    exit 1
  fi
  if [ -n "$_custom_data_dir" ] && [ "$_custom_data_dir" != "$DATA_DIR" ]; then
    _bad_data_dir=0
    case "$_custom_data_dir" in
      /*) ;;
      *) _bad_data_dir=1 ;;
    esac
    case "$_custom_data_dir" in
      *[!A-Za-z0-9._/+@,=:~-]*|*/../*|*/..|*/./*|*/.|*//*) _bad_data_dir=1 ;;
    esac
    case "$_custom_data_dir" in
      /|/etc|/etc/*|/usr|/usr/*|/var|/var/lib|/var/lib/*|/var/log|/var/log/*|/var/cache|/var/cache/*|/var/tmp|/var/tmp/*|/home|/home/*|/root|/root/*|/bin|/sbin|/lib|/lib64|/proc|/sys|/dev|/run|/run/*|/boot|/boot/*|/opt|/opt/*|/tmp|/lost+found|"$CFG_DIR"|"$CFG_DIR"/*) _bad_data_dir=1 ;;
    esac
    if [ -L "$_custom_data_dir" ]; then _bad_data_dir=1; fi
    if [ -e "$_custom_data_dir" ] && [ ! -d "$_custom_data_dir" ]; then _bad_data_dir=1; fi
    if [ "$_bad_data_dir" = 1 ]; then
      echo "拒绝安装: 现有 config.json 的 data_dir 不合法或不安全: $_custom_data_dir（需为绝对路径、无 ./..、非系统目录/符号链接，字符集限字母数字与 ._/−+@,=:~），请修正后重试" >&2
      exit 1
    fi
    # Dedicated-dir check, before any recursive chown/chmod
    # of the data dir (recheck P2-2): top-level entries must
    # all be flyx's own (kernel/iperf/upgrade trees, state
    # files and their atomic-write temps; lost+found of a
    # dedicated mount is left alone and pruned from the
    # recursive chown below).
    if [ -d "$_custom_data_dir" ]; then
      _foreign_count=0
      _foreign_names=""
      for _entry in "$_custom_data_dir"/* "$_custom_data_dir"/.[!.]* "$_custom_data_dir"/..?*; do
        [ -e "$_entry" ] || [ -L "$_entry" ] || continue
        case "${_entry##*/}" in
          kernels|iperf3|upgrade|firewall-state.json|firewall-early.nft|nft-forwards.json|ws-replay.txt|tune-snapshot.conf|sshd-probe-hostkey|sshd-probe-hostkey.pub|lost+found|.tune-snapshot.conf.tmp|.sshd-probe-hostkey.tmp-*|.firewall-state.json.*.tmp|.firewall-early.nft.*.tmp|.nft-forwards.json.*.tmp|.ws-replay.txt.*.tmp) ;;
          *)
            _foreign_count=$((_foreign_count + 1))
            if [ "$_foreign_count" -le 5 ]; then _foreign_names="$_foreign_names ${_entry##*/}"; fi
            ;;
        esac
      done
      if [ "$_foreign_count" -gt 0 ]; then
        echo "拒绝安装: 自定义 data_dir $_custom_data_dir 含非 flyx 文件（共 $_foreign_count 项，如:$_foreign_names），安装脚本会对 data_dir 递归 chown 并 chmod 700，不能接管共享目录" >&2
        echo "请将 data_dir 改为专用目录（如 $_custom_data_dir/flyx-agent）或先移走上述文件，再重跑安装脚本（现有安装未改动）" >&2
        exit 1
      fi
    fi
    DATA_DIR="$_custom_data_dir"
    echo "使用现有 config.json 的自定义 data_dir: $DATA_DIR"
  fi
fi

UNIT_PATH="/etc/systemd/system/flyx-agent.service"
# Tune conf handling, same rules as the agent: a conf counts as
# holding a tune only when it parses to at least one managed
# key (comment/unknown-key files never shadow the other file,
# and their header/skipped markers never revive), the
# effective tune is the union of both files' managed keys,
# unknown keys are dropped (logged), and both files end up
# byte-identical so the legacy name stays a downgrade mirror
# for old agents. Managed-key conflicts are decided by mtime:
# the legacy file wins only when clearly newer than the new
# file (more than 2s; a mirror sync writes both back to
# back), which is the downgrade shape where an old agent's
# apply or a manual edit rewrote only the legacy name after
# the sync. Close/equal mtimes keep the new file winning.
tune_has_managed_key() {
  [ -f "$1" ] && grep -Eq '^[[:space:]]*-?[[:space:]]*(net[./]core[./]default_qdisc|net[./]ipv4[./]tcp_congestion_control|net[./]ipv4[./]ip_forward|net[./]ipv6[./]conf[./]all[./]accept_ra|net[./]ipv6[./]conf[./]default[./]accept_ra|net[./]ipv6[./]conf[./]all[./]forwarding|net[./]core[./]rmem_max|net[./]core[./]wmem_max|net[./]ipv4[./]tcp_rmem|net[./]ipv4[./]tcp_wmem|net[./]core[./]somaxconn|net[./]ipv4[./]tcp_fastopen|net[./]netfilter[./]nf_conntrack_max|net[./]netfilter[./]nf_conntrack_tcp_be_liberal|net[./]netfilter[./]nf_conntrack_tcp_timeout_established|net[./]netfilter[./]nf_conntrack_tcp_timeout_time_wait|net[./]netfilter[./]nf_conntrack_tcp_timeout_fin_wait|net[./]netfilter[./]nf_conntrack_tcp_timeout_close_wait|net[./]ipv4[./]tcp_tw_reuse|net[./]ipv4[./]tcp_fin_timeout|net[./]ipv4[./]tcp_keepalive_time|net[./]ipv4[./]tcp_keepalive_intvl|net[./]ipv4[./]tcp_keepalive_probes|net[./]ipv4[./]tcp_max_syn_backlog|net[./]core[./]netdev_max_backlog|net[./]ipv4[./]tcp_mtu_probing|net[./]ipv4[./]tcp_slow_start_after_idle|net[./]ipv4[./]tcp_notsent_lowat)[[:space:]]*=' "$1"
}
# Merge legacy ($1) and new ($2) confs to stdout: header and
# skipped marker preserved only from files holding managed
# keys (conflict winner's header first), managed keys only
# (union, mtime conflict winner), fixed key order with
# accept_ra before IPv6 forwarding. Conflict/only keys and
# dropped unknown keys are reported on stderr. No managed
# key in either file prints nothing, so both files are
# cleared of unknown-key-only residue.
tune_merge_confs() {
  _tune_legacy_mtime=0
  _tune_new_mtime=0
  if [ -f "$1" ]; then _tune_legacy_mtime="$(stat -c %Y "$1" 2>/dev/null || echo 0)"; fi
  if [ -f "$2" ]; then _tune_new_mtime="$(stat -c %Y "$2" 2>/dev/null || echo 0)"; fi
  awk -v legacy_mtime="$_tune_legacy_mtime" -v new_mtime="$_tune_new_mtime" '
    BEGIN {
      n = split("net.core.default_qdisc net.ipv4.tcp_congestion_control net.ipv4.ip_forward net.ipv6.conf.all.accept_ra net.ipv6.conf.default.accept_ra net.ipv6.conf.all.forwarding net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.somaxconn net.ipv4.tcp_fastopen net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_be_liberal net.netfilter.nf_conntrack_tcp_timeout_established net.netfilter.nf_conntrack_tcp_timeout_time_wait net.netfilter.nf_conntrack_tcp_timeout_fin_wait net.netfilter.nf_conntrack_tcp_timeout_close_wait net.ipv4.tcp_tw_reuse net.ipv4.tcp_fin_timeout net.ipv4.tcp_keepalive_time net.ipv4.tcp_keepalive_intvl net.ipv4.tcp_keepalive_probes net.ipv4.tcp_max_syn_backlog net.core.netdev_max_backlog net.ipv4.tcp_mtu_probing net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_notsent_lowat", ord, " ")
      for (i = 1; i <= n; i++) managed[ord[i]] = 1
    }
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function norm(s,   m, parts, i, t, out) {
      m = split(s, parts, /[ \t]+/)
      out = ""
      for (i = 1; i <= m; i++) {
        t = parts[i]
        if (t ~ /^[0-9]+$/) { sub(/^0+/, "", t); if (t == "") t = "0" }
        out = out (out == "" ? "" : " ") t
      }
      return out
    }
    {
      line = trim($0)
      if (line ~ /^# Generated by flyx-agent/) {
        if (is_legacy) { if (header_legacy == "") header_legacy = line }
        else if (header_new == "") header_new = line
        next
      }
      if (line ~ /^# flyx-skipped:/) {
        rest = trim(substr(line, 16))
        m = split(rest, parts, ",")
        for (i = 1; i <= m; i++) {
          k = trim(parts[i])
          if (k == "") continue
          if (is_legacy) {
            if (!(k in skipped_legacy_seen)) {
              skipped_legacy_seen[k] = 1
              skipped_legacy = skipped_legacy (skipped_legacy == "" ? "" : ",") k
            }
          } else if (!(k in skipped_new_seen)) {
            skipped_new_seen[k] = 1
            skipped_new = skipped_new (skipped_new == "" ? "" : ",") k
          }
        }
        next
      }
      if (line == "" || line ~ /^#/ || line ~ /^;/) next
      eq = index(line, "=")
      if (eq == 0) {
        print "调优持久化文件丢弃无法解析行: " line > "/dev/stderr"
        next
      }
      key = trim(substr(line, 1, eq - 1))
      sub(/^-/, "", key)
      key = trim(key)
      gsub(/\//, ".", key)
      value = trim(substr(line, eq + 1))
      if (key == "" || value == "") next
      if (key in managed) {
        if (is_legacy) { legacy_values[key] = value; legacy_managed = 1 }
        else { new_values[key] = value; new_managed = 1 }
      } else if (!(key in dropped_seen)) {
        dropped_seen[key] = 1
        print "调优持久化文件丢弃非受管键: " key > "/dev/stderr"
      }
    }
    END {
      if (!legacy_managed && !new_managed) exit 0
      legacy_wins = (legacy_managed && new_managed && legacy_mtime > new_mtime + 2)
      conflicts = ""; legacy_only = ""; new_only = ""
      for (i = 1; i <= n; i++) {
        k = ord[i]
        if ((k in legacy_values) && (k in new_values)) {
          if (norm(legacy_values[k]) != norm(new_values[k]))
            conflicts = conflicts (conflicts == "" ? "" : ", ") k
        } else if (k in legacy_values) {
          legacy_only = legacy_only (legacy_only == "" ? "" : ", ") k
        } else if (k in new_values) {
          new_only = new_only (new_only == "" ? "" : ", ") k
        }
      }
      if (conflicts != "")
        print "调优持久化文件受管键冲突（" conflicts "），以" (legacy_wins ? "旧文件为准（旧文件修改时间明显较新，疑似降级期间旧版 agent 应用或手动修改旧文件）" : "新文件为准（两文件修改时间接近或新文件较新）") > "/dev/stderr"
      if (legacy_managed && new_managed && legacy_only != "")
        print "调优持久化文件旧文件独有键（" legacy_only "）按并集保留" > "/dev/stderr"
      if (legacy_managed && new_managed && new_only != "")
        print "调优持久化文件新文件独有键（" new_only "）按并集保留" > "/dev/stderr"
      if (legacy_wins) {
        header = legacy_managed ? header_legacy : ""
        if (header == "" && new_managed) header = header_new
      } else {
        header = new_managed ? header_new : ""
        if (header == "" && legacy_managed) header = header_legacy
      }
      if (header == "") header = sprintf("%c Generated by flyx-agent", 35)
      print header
      skipped = ""
      if (legacy_managed && skipped_legacy != "") {
        m = split(skipped_legacy, parts, ",")
        for (i = 1; i <= m; i++) if (!(parts[i] in skipped_seen)) {
          skipped_seen[parts[i]] = 1
          skipped = skipped (skipped == "" ? "" : ",") parts[i]
        }
      }
      if (new_managed && skipped_new != "") {
        m = split(skipped_new, parts, ",")
        for (i = 1; i <= m; i++) if (!(parts[i] in skipped_seen)) {
          skipped_seen[parts[i]] = 1
          skipped = skipped (skipped == "" ? "" : ",") parts[i]
        }
      }
      if (skipped != "") printf "%c flyx-skipped: %s\n", 35, skipped
      for (i = 1; i <= n; i++) {
        k = ord[i]
        if (legacy_wins) {
          if (k in legacy_values) print k " = " legacy_values[k]
          else if (k in new_values) print k " = " new_values[k]
        } else {
          if (k in new_values) print k " = " new_values[k]
          else if (k in legacy_values) print k " = " legacy_values[k]
        }
      }
    }
  ' is_legacy=1 "$1" is_legacy=0 "$2"
}
# Back up the current install (legacy root form or current form)
# before anything is replaced, so a failed migration rolls back
# unit/config/binary/both tune files and directory ownership (root-owned
# again for a legacy root unit, whose capability-restricted root
# has no CAP_DAC_OVERRIDE to read flyx-agent-owned 0700 dirs).
# Root-only: the config copy contains the node secret.
# Recursive chown that never touches the sing-box ACME store
# or a dedicated mount's lost+found: kernels/singbox/acme/** is
# kernel-uid-owned (private keys 0600); chowning it to
# flyx-agent/root leaves the kernel unable to read its own key
# and the TLS inbound down. The agent normalizes the acme
# subtree itself on every sing-box start.
chown_tree_excluding_acme() {
  _owner="$1"; shift
  for _dir in "$@"; do
    [ -e "$_dir" ] || continue
    find "$_dir" \( -path "$DATA_DIR/kernels/singbox/acme" -o -path "$DATA_DIR/lost+found" \) -prune -o -exec chown -h "$_owner" {} +
  done
}
BACKUP_DIR="$(mktemp -d /root/.flyx-agent-install-backup.XXXXXX)"
chmod 700 "$BACKUP_DIR"
HAD_UNIT=0
HAD_CONFIG=0
HAD_BINARY=0
HAD_ROOTD_BIN=0
HAD_ROOTD_UNIT=0
HAD_TUNE=0
HAD_LEGACY_TUNE=0
WAS_ACTIVE=0
MIGRATION_STARTED=0
if [ -f "$UNIT_PATH" ]; then cp -a "$UNIT_PATH" "$BACKUP_DIR/flyx-agent.service"; HAD_UNIT=1; fi
if [ -f "$CFG_DIR/config.json" ]; then cp -a "$CFG_DIR/config.json" "$BACKUP_DIR/config.json"; HAD_CONFIG=1; fi
if [ -f "$BIN_PATH" ]; then cp -a "$BIN_PATH" "$BACKUP_DIR/flyx-agent"; HAD_BINARY=1; fi
if [ -f "$ROOTD_PATH" ]; then cp -a "$ROOTD_PATH" "$BACKUP_DIR/flyx-agent-rootd"; HAD_ROOTD_BIN=1; fi
if [ -f "$ROOTD_UNIT_PATH" ]; then cp -a "$ROOTD_UNIT_PATH" "$BACKUP_DIR/flyx-agent-rootd.service"; HAD_ROOTD_UNIT=1; fi
if [ -f "$TUNE_PATH" ]; then cp -a "$TUNE_PATH" "$BACKUP_DIR/99-zz-flyx-tune.conf"; HAD_TUNE=1; fi
if [ -f "$LEGACY_TUNE_PATH" ]; then cp -a "$LEGACY_TUNE_PATH" "$BACKUP_DIR/99-flyx-tune.conf"; HAD_LEGACY_TUNE=1; fi
if systemctl is-active --quiet flyx-agent 2>/dev/null; then WAS_ACTIVE=1; fi
cleanup_backup() { rm -rf "$BACKUP_DIR"; }
rollback_install() {
  set +e
  echo "安装/迁移失败，正在回滚到安装前状态…" >&2
  systemctl stop flyx-agent >/dev/null 2>&1
  systemctl stop flyx-agent-rootd >/dev/null 2>&1
  if [ "$HAD_BINARY" = 1 ]; then cp -a "$BACKUP_DIR/flyx-agent" "$BIN_PATH"; else rm -f "$BIN_PATH"; fi
  if [ "$HAD_ROOTD_BIN" = 1 ]; then
    mkdir -p "$HELPER_DIR"
    cp -a "$BACKUP_DIR/flyx-agent-rootd" "$ROOTD_PATH"
    chown root:root "$ROOTD_PATH" 2>/dev/null || true
    chmod 0700 "$ROOTD_PATH" 2>/dev/null || true
  else
    rm -f "$ROOTD_PATH"
  fi
  if [ "$HAD_ROOTD_UNIT" = 1 ]; then
    cp -a "$BACKUP_DIR/flyx-agent-rootd.service" "$ROOTD_UNIT_PATH"
  else
    systemctl disable flyx-agent-rootd >/dev/null 2>&1
    rm -f "$ROOTD_UNIT_PATH" /etc/systemd/system/multi-user.target.wants/flyx-agent-rootd.service
  fi
  if [ "$HAD_UNIT" = 1 ]; then cp -a "$BACKUP_DIR/flyx-agent.service" "$UNIT_PATH"; else rm -f "$UNIT_PATH"; fi
  mkdir -p "$CFG_DIR" "$DATA_DIR" /etc/sysctl.d
  if [ "$HAD_CONFIG" = 1 ]; then cp -a "$BACKUP_DIR/config.json" "$CFG_DIR/config.json"; else rm -f "$CFG_DIR/config.json"; fi
  # Restore both tune files to their pre-install existence/content,
  # undoing the union/mirror sync below.
  if [ "$HAD_TUNE" = 1 ]; then cp -a "$BACKUP_DIR/99-zz-flyx-tune.conf" "$TUNE_PATH"; else rm -f "$TUNE_PATH"; fi
  if [ "$HAD_LEGACY_TUNE" = 1 ]; then cp -a "$BACKUP_DIR/99-flyx-tune.conf" "$LEGACY_TUNE_PATH"; else rm -f "$LEGACY_TUNE_PATH"; fi
  if [ "$HAD_UNIT" = 1 ] && grep -q '^User=flyx-agent' "$UNIT_PATH"; then
    chown_tree_excluding_acme flyx-agent:flyx-agent "$DATA_DIR"
    chown -h root:flyx-agent "$CFG_DIR"
    chmod 750 "$CFG_DIR"
    chown -h root:flyx-agent "$CFG_DIR/config.json"
    chmod 640 "$CFG_DIR/config.json"
    if [ "$HAD_TUNE" = 1 ]; then chown flyx-agent:flyx-agent "$TUNE_PATH"; fi
    if [ "$HAD_LEGACY_TUNE" = 1 ]; then chown flyx-agent:flyx-agent "$LEGACY_TUNE_PATH"; fi
  else
    chown_tree_excluding_acme root:root "$DATA_DIR"
    chown -h root:root "$CFG_DIR" "$CFG_DIR/config.json"
    chmod 700 "$CFG_DIR"
    chmod 600 "$CFG_DIR/config.json"
    if [ "$HAD_TUNE" = 1 ]; then chown root:root "$TUNE_PATH"; fi
    if [ "$HAD_LEGACY_TUNE" = 1 ]; then chown root:root "$LEGACY_TUNE_PATH"; fi
  fi
  systemctl daemon-reload
  if [ "$HAD_ROOTD_UNIT" = 1 ]; then systemctl restart flyx-agent-rootd; fi
  if [ "$WAS_ACTIVE" = 1 ]; then systemctl restart flyx-agent; fi
}
on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ "$MIGRATION_STARTED" = 1 ]; then
    if rollback_install; then
      cleanup_backup
    else
      echo "回滚未完全成功，备份保留在 $BACKUP_DIR，请手动恢复后 systemctl daemon-reload && systemctl restart flyx-agent" >&2
    fi
  else
    cleanup_backup
  fi
  exit "$rc"
}
trap on_exit EXIT
MIGRATION_STARTED=1
# Stop the existing agent before replacing the binary and migrating
# ownership so it does not write state mid-chown.
if [ "$WAS_ACTIVE" = 1 ]; then systemctl stop flyx-agent; fi
systemctl stop flyx-agent-rootd >/dev/null 2>&1 || true

if [ -f "$REPO_ROOT/target/release/flyx-agent" ]; then
  install -m 0755 "$REPO_ROOT/target/release/flyx-agent" /usr/local/bin/flyx-agent
elif [ ! -x /usr/local/bin/flyx-agent ]; then
  echo "未找到 flyx-agent 二进制（下载发布包失败且本机未安装）" >&2
  exit 1
fi

# Install the root daemon binary (root-only 0700, not setuid). The
# agent unit keeps NoNewPrivileges=yes and talks to the daemon over a
# 0660 Unix socket.
install -d -m 0755 -o root -g root "$HELPER_DIR"
_rootd_tmp="$(mktemp "$HELPER_DIR/.flyx-agent-rootd.XXXXXX")" || exit 1
if ! ( cp "$BIN_PATH" "$_rootd_tmp" && chown root:root "$_rootd_tmp" && chmod 0700 "$_rootd_tmp" && mv -f "$_rootd_tmp" "$ROOTD_PATH" ); then
  rm -f "$_rootd_tmp"
  echo "安装 root daemon 失败: $ROOTD_PATH" >&2
  exit 1
fi

mkdir -p -m 700 "$CFG_DIR" "$DATA_DIR"
chmod 750 "$CFG_DIR"
chmod 700 "$DATA_DIR"
# The unit narrows ReadWritePaths to the tune files. Merge the
# legacy 99-flyx-tune.conf and the new 99-zz-flyx-tune.conf by
# managed-key union (mtime conflict winner, unknown keys
# dropped and logged) and write the result to BOTH files: the legacy
# name stays a byte-identical mirror so downgrading to an old
# agent (which only reads the legacy name) still sees the
# tune. Pre-create both files root-owned 0644: the root daemon's
# ReadWritePaths entries need them to exist before systemd sets up
# the mount namespace, and the unprivileged agent must only read
# (never write) boot-loaded sysctl configuration. A failed install
# rolls both files back from the backup above.
mkdir -p /etc/sysctl.d
if tune_has_managed_key "$LEGACY_TUNE_PATH" && tune_has_managed_key "$TUNE_PATH"; then
  if cmp -s "$LEGACY_TUNE_PATH" "$TUNE_PATH"; then
    echo "新旧调优持久化文件内容一致（降级镜像已同步）"
  else
    echo "提示: 新旧调优持久化文件均含受管键，将按受管键并集合并（冲突按修改时间判胜方：旧文件明显较新时以旧文件为准，否则以新文件为准；独有键保留，冲突键与胜方见下）并同步为一致镜像"
  fi
fi
_tune_legacy_src="$LEGACY_TUNE_PATH"
[ -f "$_tune_legacy_src" ] || _tune_legacy_src=/dev/null
_tune_new_src="$TUNE_PATH"
[ -f "$_tune_new_src" ] || _tune_new_src=/dev/null
_tune_merge_tmp="$(mktemp /root/.flyx-tune-merge.XXXXXX)"
tune_merge_confs "$_tune_legacy_src" "$_tune_new_src" > "$_tune_merge_tmp"
cat "$_tune_merge_tmp" > "$TUNE_PATH"
cat "$_tune_merge_tmp" > "$LEGACY_TUNE_PATH"
rm -f "$_tune_merge_tmp"
touch "$TUNE_PATH" "$LEGACY_TUNE_PATH"
chown root:root "$TUNE_PATH" "$LEGACY_TUNE_PATH"
chmod 644 "$TUNE_PATH" "$LEGACY_TUNE_PATH"
# Migrate an existing root deployment: the data dir becomes
# flyx-agent-owned (except the sing-box acme store, kernel-owned; see
# chown_tree_excluding_acme). /etc/flyx-agent stays root:flyx-agent 0750
# with config.json root:flyx-agent 0640 so the agent can read it but a
# compromised agent cannot rewrite local policy or delete root-owned
# markers. Kernel dirs/configs are re-chowned for the kernel identity on
# every kernel start, so this is safe to repeat (idempotent on re-install).
chown_tree_excluding_acme flyx-agent:flyx-agent "$DATA_DIR"
chown -h root:flyx-agent "$CFG_DIR"
chmod 750 "$CFG_DIR"
# Preserve an existing config that already targets this panel and
# node: local policy fields (allow_private_targets,
# download_hosts) must survive a migration re-run. Anything else
# is rewritten from the given values (old copy is in the backup
# until the install succeeds). Same rule as the panel script.
KEEP_CONFIG=0
if [ "$HAD_CONFIG" = 1 ] \
  && grep -Fq "\"$PANEL_ADDR\"" "$CFG_DIR/config.json" \
  && grep -Fq "\"$NODE_SECRET\"" "$CFG_DIR/config.json" \
  && grep -Fq "\"$PANEL_SCHEME\"" "$CFG_DIR/config.json"; then
  KEEP_CONFIG=1
  echo "保留现有 config.json（面板地址/节点密钥/协议一致，含本地策略字段）"
fi
if [ "$KEEP_CONFIG" = 0 ]; then
  if [ "$HAD_CONFIG" = 1 ]; then
    echo "警告: 现有 config.json 与本次面板地址/密钥/协议不一致，将被重写，allow_private_targets/download_hosts 等本地策略字段会丢失（安装成功后备份即删除，如需保留请先自行备份）" >&2
  fi
  # Root-only temp directory in /etc (same filesystem as CFG_DIR) so
  # the flyx-agent-owned CFG_DIR cannot symlink-race the write; the
  # final rename atomically replaces (never follows) config.json.
  _cfg_tmp_dir="$(mktemp -d /etc/.flyx-agent-cfg.XXXXXX)" || exit 1
  chmod 700 "$_cfg_tmp_dir"
  if ! (
    umask 077
    cat > "$_cfg_tmp_dir/config.json" <<EOF
{
  "addr": "${PANEL_ADDR}",
  "secret": "${NODE_SECRET}",
  "scheme": "${PANEL_SCHEME}",
  "data_dir": "$DATA_DIR"${ALLOW_INSECURE_JSON}
}
EOF
    chmod 600 "$_cfg_tmp_dir/config.json"
    [ ! -L "$_cfg_tmp_dir/config.json" ]
  ); then
    rm -rf "$_cfg_tmp_dir"
    exit 1
  fi
  if ! mv -f "$_cfg_tmp_dir/config.json" /etc/flyx-agent/config.json; then
    rm -rf "$_cfg_tmp_dir"
    exit 1
  fi
  rmdir "$_cfg_tmp_dir" 2>/dev/null || true
fi
chown -h root:flyx-agent "$CFG_DIR"
chmod 750 "$CFG_DIR"
chown -h root:flyx-agent "$CFG_DIR/config.json"
chmod 640 "$CFG_DIR/config.json"

install -m 0644 "$SCRIPT_DIR/flyx-agent.service" /etc/systemd/system/flyx-agent.service
# ReadWritePaths must cover the real (possibly custom) data dir.
sed -i "s|/var/lib/flyx-agent|$DATA_DIR|g" /etc/systemd/system/flyx-agent.service
install -m 0644 "$SCRIPT_DIR/flyx-agent-rootd.service" "$ROOTD_UNIT_PATH"
sed -i "s|/var/lib/flyx-agent|$DATA_DIR|g" "$ROOTD_UNIT_PATH"
# Early-boot firewall restore: applies the agent-maintained
# confirmed-plan fragment before network-pre.target. Left in
# place on install rollback (it only ever holds the confirmed
# plan or the delete script).
if [ -f "$SCRIPT_DIR/flyx-fw-early.service" ]; then
  install -m 0644 "$SCRIPT_DIR/flyx-fw-early.service" /etc/systemd/system/flyx-fw-early.service
  # Point the unit at the real data dir (fragment lives beside
  # firewall-state.json there, not necessarily the default path).
  sed -i "s|/var/lib/flyx-agent|$DATA_DIR|g" /etc/systemd/system/flyx-fw-early.service
fi
systemctl daemon-reload
systemctl enable flyx-agent-rootd
systemctl enable flyx-agent
systemctl enable flyx-fw-early || echo "警告: flyx-fw-early 启用失败，开机早期防火墙恢复未生效（agent 启动恢复仍兜底）" >&2
systemctl restart flyx-agent-rootd
systemctl restart flyx-agent
# Verify the agent is actually up as flyx-agent, not silently
# still root or crash-looping; failure triggers the rollback.
AGENT_UID="$(id -u flyx-agent)"
VERIFY_OK=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if systemctl is-active --quiet flyx-agent; then
    MAIN_PID="$(systemctl show -p MainPID --value flyx-agent 2>/dev/null || echo 0)"
    if [ -n "$MAIN_PID" ] && [ "$MAIN_PID" != 0 ] && [ -r "/proc/$MAIN_PID/status" ]; then
      RUN_UID="$(awk '/^Uid:/ {print $2}' "/proc/$MAIN_PID/status")"
      # Ambient/permitted/effective caps must be exactly
      # NET_BIND_SERVICE, NNP=1, and the root daemon must be active
      # with its 0660 socket + 0700 binary.
      CAP_AMB="$(awk '/^CapAmb:/ {print $2}' "/proc/$MAIN_PID/status")"
      CAP_PRM="$(awk '/^CapPrm:/ {print $2}' "/proc/$MAIN_PID/status")"
      CAP_EFF="$(awk '/^CapEff:/ {print $2}' "/proc/$MAIN_PID/status")"
      NNP="$(awk '/^NoNewPrivs:/ {print $2}' "/proc/$MAIN_PID/status")"
      REQUIRED_CAPS=$(( 1<<10 ))
      ROOTD_OK=0
      if systemctl is-active --quiet flyx-agent-rootd \
        && [ -f "$ROOTD_PATH" ] && [ ! -L "$ROOTD_PATH" ] \
        && [ "$(stat -c %u:%g:%a "$ROOTD_PATH" 2>/dev/null)" = "0:0:700" ] \
        && [ -S /run/flyx-agent-rootd/helper.sock ] \
        && [ "$(stat -c %u:%g:%a /run/flyx-agent-rootd/helper.sock 2>/dev/null)" = "0:$(id -g flyx-agent):660" ]; then
        ROOTD_OK=1
      fi
      if [ "$RUN_UID" = "$AGENT_UID" ] && [ -n "$CAP_AMB" ] && [ -n "$CAP_PRM" ] && [ -n "$CAP_EFF" ] \
        && [ $((16#$CAP_AMB)) -eq $REQUIRED_CAPS ] \
        && [ $((16#$CAP_PRM)) -eq $REQUIRED_CAPS ] \
        && [ $((16#$CAP_EFF)) -eq $REQUIRED_CAPS ] \
        && [ "$NNP" = "1" ] && [ "$ROOTD_OK" = 1 ]; then VERIFY_OK=1; break; fi
    fi
  fi
  sleep 1
done
if [ "$VERIFY_OK" != 1 ]; then
  echo "flyx-agent 未以 flyx-agent 用户正常启动，请查看: journalctl -u flyx-agent -n 50" >&2
  echo "检查: 进程应以 flyx-agent 运行、仅有 NET_BIND_SERVICE capability 且 NoNewPrivs=1；" >&2
  echo "      flyx-agent-rootd.service 必须 active，$ROOTD_PATH 为 root:root 0700，/run/flyx-agent-rootd/helper.sock 为 root:flyx-agent 0660。" >&2
  echo "常见原因: flyx-agent/flyx-kernel 用户不存在、/etc/flyx-agent 或 /var/lib/flyx-agent 权限未迁移、" >&2
  echo "或旧内核的 SystemCallFilter 兼容问题（可临时注释 unit 中的 SystemCallFilter 行验证）。" >&2
  exit 1
fi
# Remove any leftover legacy setuid helper now that the root daemon is
# verified up (the agent has no code path that invokes it anymore).
if [ -e "$HELPER_PATH" ] || [ -L "$HELPER_PATH" ]; then
  rm -f "$HELPER_PATH"
  echo "已移除旧 setuid helper 文件: $HELPER_PATH"
fi
echo "flyx-agent 已启动（以 flyx-agent 用户运行，root daemon 代理特权操作，NoNewPrivileges=yes）"
