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

systemctl stop flyx-panel-upgrade.path 2>/dev/null || true
systemctl disable flyx-panel-upgrade.path 2>/dev/null || true
systemctl stop flyx-panel-upgrade.service 2>/dev/null || true
systemctl stop flyx-panel 2>/dev/null || true
systemctl disable flyx-panel 2>/dev/null || true
rm -f /etc/systemd/system/flyx-panel.service \
  /etc/systemd/system/flyx-panel-upgrade.service \
  /etc/systemd/system/flyx-panel-upgrade.path
systemctl daemon-reload

rm -f /usr/local/bin/flyx-panel /usr/local/bin/flyx-panel.bak /usr/local/bin/flyx-panel.bak.sha256
rm -rf /opt/flyx-panel

if [ "$PURGE" -eq 1 ]; then
  rm -rf /etc/flyx-panel /var/lib/flyx-panel
  echo "flyx-panel 及所有配置与数据已彻底删除。"
else
  echo "flyx-panel 已卸载（已保留 /etc/flyx-panel 与 /var/lib/flyx-panel；如需一并删除请追加 --purge）。"
fi
