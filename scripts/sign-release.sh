#!/usr/bin/env bash
# Sign a release checksums.txt with the offline Ed25519 release key.
# Produces <checksums>.sig (raw 64-byte Ed25519 signature over
# "flyx-release-v1\0" + checksums.txt bytes). Upload both checksums.txt
# and checksums.txt.sig as release assets; installers, the panel
# self-upgrade helper and agents verify the signature and the signed
# version marker against the requested version (and the public key(s)
# embedded in release-public-key.hex / the scripts).
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 3 ]; then
  echo "用法: $0 <checksums.txt> [release-signing-key.pem] [version]" >&2
  exit 1
fi
sums="$1"
key="${2:-${FLYX_RELEASE_SIGNING_KEY:-}}"
version="${3:-${FLYX_RELEASE_VERSION:-}}"
if [ -z "$key" ]; then
  echo "缺少私钥路径：请传第 2 个参数或设置 FLYX_RELEASE_SIGNING_KEY（离线私钥，勿入库）" >&2
  exit 1
fi
if [ ! -f "$sums" ] || [ ! -f "$key" ]; then
  echo "输入文件不存在: checksums=$sums key=$key" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "需要 openssl 3（Ed25519 pkeyutl -rawin）" >&2
  exit 1
fi
normalize_version() {
  local v="${1#v}"
  v="${v#V}"
  if ! printf '%s' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$'; then
    echo "版本号格式无效: $1" >&2
    return 1
  fi
  printf '%s' "$v"
}
if [ -n "$version" ]; then
  version="$(normalize_version "$version")"
  tmp="$(mktemp)"
  {
    printf '# flyx-release-version: %s\n' "$version"
    grep -v '^[[:space:]]*# flyx-release-version:' "$sums" || true
  } > "$tmp"
  cat "$tmp" > "$sums"
  rm -f "$tmp"
fi
markers="$(grep -c '^[[:space:]]*# flyx-release-version:' "$sums" || true)"
if [ "$markers" != "1" ]; then
  echo "checksums.txt 必须包含且仅包含一行 '# flyx-release-version: <版本>'（可用第 3 个参数或 FLYX_RELEASE_VERSION 写入），当前匹配 ${markers} 行，拒绝签名" >&2
  exit 1
fi
signed_version="$(sed -n 's/^[[:space:]]*# flyx-release-version:[[:space:]]*//p' "$sums" | tr -d '\r' | head -n1)"
signed_version="$(normalize_version "$signed_version")"
if [ -n "$version" ] && [ "$signed_version" != "$version" ]; then
  echo "checksums.txt 版本标记 $signed_version 与指定版本 $version 不一致，拒绝签名" >&2
  exit 1
fi
tmpd="$(mktemp -d)"
trap 'rm -rf "$tmpd"' EXIT
chmod 700 "$tmpd"
{
  printf 'flyx-release-v1\0'
  cat "$sums"
} > "$tmpd/msg"
openssl pkeyutl -sign -inkey "$key" -rawin -in "$tmpd/msg" -out "$sums.sig"
chmod 644 "$sums.sig"
if [ "$(wc -c < "$sums.sig" | tr -d ' ')" != "64" ]; then
  echo "生成的签名长度异常，拒绝使用" >&2
  exit 1
fi
echo "已生成签名: $sums.sig（版本 v$signed_version）"
