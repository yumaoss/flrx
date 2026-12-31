#!/usr/bin/env bash
# Sign a release checksums.txt with the offline Ed25519 release key.
# Produces <checksums>.sig (raw 64-byte Ed25519 signature over
# "flyx-release-v1\0" + checksums.txt bytes). Upload both checksums.txt
# and checksums.txt.sig as release assets; installers, the panel
# self-upgrade helper and agents verify the signature against the
# public key embedded in release-public-key.hex / the scripts.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "用法: $0 <checksums.txt> [release-signing-key.pem]" >&2
  exit 1
fi
sums="$1"
key="${2:-${FLYX_RELEASE_SIGNING_KEY:-}}"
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
echo "已生成签名: $sums.sig"
