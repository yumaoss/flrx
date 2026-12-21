#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行卸载脚本" >&2
  exit 1
fi

PURGE=0
if [ "${1:-}" = "--purge" ]; then
  PURGE=1
fi

systemctl stop flyx-agent 2>/dev/null || true
systemctl disable flyx-agent 2>/dev/null || true
rm -f /etc/systemd/system/flyx-agent.service
systemctl daemon-reload

if command -v nft >/dev/null 2>&1; then
  nft delete table inet flyx 2>/dev/null || true
  nft delete table inet flyx_quota 2>/dev/null || true
  nft delete table inet flyx_kernel 2>/dev/null || true
fi

rm -f /usr/local/bin/flyx-agent

if [ "$PURGE" -eq 1 ]; then
  rm -rf /etc/flyx-agent /var/lib/flyx-agent /etc/sysctl.d/99-flyx-tune.conf
  # mita tmpfiles entry + socket dir (install-agent.sh / panel
  # one-click script create both); leaving the conf behind would
  # keep recreating /run/mita on every boot after uninstall.
  rm -f /etc/tmpfiles.d/flyx-mita.conf
  rm -rf /run/mita
  # Data is gone, so the dedicated accounts can go too. Removing them
  # frees the numeric uid/gid for reuse; that is only safe because no
  # files owned by them remain (checked above by the rm -rf).
  for u in flyx-agent flyx-kernel mita; do
    if id -u "$u" >/dev/null 2>&1 && command -v userdel >/dev/null 2>&1; then
      userdel "$u" 2>/dev/null || true
    fi
    if getent group "$u" >/dev/null 2>&1 && command -v groupdel >/dev/null 2>&1; then
      groupdel "$u" 2>/dev/null || true
    fi
  done
  echo "flyx-agent 及所有配置、内核数据与专用用户已彻底删除。"
else
  # Keep the flyx-agent/flyx-kernel accounts: retained data files are
  # owned by them, and deleting the accounts would orphan the files and
  # risk uid reuse by an unrelated service.
  echo "flyx-agent 已卸载（已保留 /etc/flyx-agent、/var/lib/flyx-agent 与 flyx-agent/flyx-kernel 用户；如需一并删除请追加 --purge）。"
fi
