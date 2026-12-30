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

TUNE_CONF="/etc/sysctl.d/99-zz-flyx-tune.conf"
# Legacy name (pre-rename installs that never re-ran install):
# restored from and deleted alongside the current file.
LEGACY_TUNE_CONF="/etc/sysctl.d/99-flyx-tune.conf"
TUNE_SNAPSHOT="/var/lib/flyx-agent/tune-snapshot.conf"

# --- Restore tuned sysctls to their pre-tune runtime values ------
# Removing the conf alone (the old behavior, and only under
# --purge) left tuned values live until reboot and, in keep-data
# mode, reapplied them at every boot after uninstall. Both modes
# now write back the first-apply snapshot per key; without a
# snapshot they write kernel-default estimates and say so. The
# key set is the union of both persisted confs (current
# 99-zz-flyx-tune.conf and legacy 99-flyx-tune.conf) and the full
# snapshot (profile-switch/cutover/skipped keys and keys manually
# removed from the conf may still hold tuned runtime values).
# Only whitelisted managed keys
# are ever written, whatever the files contain.
TUNE_RESTORE_FAILURES=0
TUNE_GUARD_SKIPPED=0
NFT_DELETE_FAILURES=0

tune_is_managed_key() {
  case "$1" in
    net.core.default_qdisc|net.ipv4.tcp_congestion_control|\
net.ipv4.ip_forward|net.ipv6.conf.all.forwarding|\
net.ipv6.conf.all.accept_ra|net.ipv6.conf.default.accept_ra|\
net.core.rmem_max|net.core.wmem_max|net.ipv4.tcp_rmem|\
net.ipv4.tcp_wmem|net.core.somaxconn|net.ipv4.tcp_fastopen|\
net.netfilter.nf_conntrack_max|\
net.netfilter.nf_conntrack_tcp_be_liberal|\
net.netfilter.nf_conntrack_tcp_timeout_established|\
net.netfilter.nf_conntrack_tcp_timeout_time_wait|\
net.netfilter.nf_conntrack_tcp_timeout_fin_wait|\
net.netfilter.nf_conntrack_tcp_timeout_close_wait|\
net.ipv4.tcp_tw_reuse|net.ipv4.tcp_fin_timeout|\
net.ipv4.tcp_keepalive_time|net.ipv4.tcp_keepalive_intvl|\
net.ipv4.tcp_keepalive_probes|net.ipv4.tcp_max_syn_backlog|\
net.core.netdev_max_backlog|net.ipv4.tcp_mtu_probing|\
net.ipv4.tcp_slow_start_after_idle|net.ipv4.tcp_notsent_lowat)
      return 0 ;;
    *) return 1 ;;
  esac
}

# Switch values judge by number, not spelling: a persisted
# 00 is zero and must not slip past the Docker forwarding
# guard below.
tune_is_zero() {
  case "$1" in
    ''|*[!0]*) return 1 ;;
    *) return 0 ;;
  esac
}
tune_is_nonzero() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    *[!0]*) return 0 ;;
    *) return 1 ;;
  esac
}

# Kernel-default estimates, kept in sync with kernel_default_value
# in crates/flyx-agent/src/tune.rs. Prints nothing when no sane
# default can be estimated (nf_conntrack_max without hashsize).
tune_kernel_default() {
  case "$1" in
    net.core.default_qdisc) echo "fq_codel" ;;
    net.ipv4.tcp_congestion_control) echo "cubic" ;;
    net.ipv4.ip_forward|net.ipv6.conf.all.forwarding) echo "0" ;;
    net.ipv6.conf.all.accept_ra|net.ipv6.conf.default.accept_ra) echo "1" ;;
    net.core.rmem_max|net.core.wmem_max) echo "212992" ;;
    net.ipv4.tcp_rmem) echo "4096 131072 6291456" ;;
    net.ipv4.tcp_wmem) echo "4096 16384 4194304" ;;
    net.core.somaxconn) echo "4096" ;;
    net.core.netdev_max_backlog) echo "1000" ;;
    net.ipv4.tcp_max_syn_backlog) echo "512" ;;
    net.ipv4.tcp_fastopen) echo "1" ;;
    net.ipv4.tcp_slow_start_after_idle) echo "1" ;;
    net.ipv4.tcp_mtu_probing) echo "0" ;;
    net.ipv4.tcp_notsent_lowat) echo "4294967295" ;;
    net.ipv4.tcp_tw_reuse) echo "2" ;;
    net.ipv4.tcp_fin_timeout) echo "60" ;;
    net.ipv4.tcp_keepalive_time) echo "7200" ;;
    net.ipv4.tcp_keepalive_intvl) echo "75" ;;
    net.ipv4.tcp_keepalive_probes) echo "9" ;;
    net.netfilter.nf_conntrack_max)
      _hashsize="$(cat /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true)"
      case "$_hashsize" in
        ''|*[!0-9]*) : ;;
        *) echo $((_hashsize * 4)) ;;
      esac
      ;;
    net.netfilter.nf_conntrack_tcp_be_liberal) echo "0" ;;
    net.netfilter.nf_conntrack_tcp_timeout_established) echo "432000" ;;
    net.netfilter.nf_conntrack_tcp_timeout_time_wait) echo "120" ;;
    net.netfilter.nf_conntrack_tcp_timeout_fin_wait) echo "120" ;;
    net.netfilter.nf_conntrack_tcp_timeout_close_wait) echo "60" ;;
    *) : ;;
  esac
}

# Print "key=value" lines from a sysctl-style file (comments and
# blank lines dropped, keys normalized to dotted form).
tune_parse_kv() {
  [ -f "$1" ] || return 0
  while IFS= read -r _line || [ -n "$_line" ]; do
    _line="$(printf '%s' "$_line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$_line" in
      ''|'#'*|';'*) continue ;;
      *=*) : ;;
      *) continue ;;
    esac
    _key="$(printf '%s' "${_line%%=*}" | tr -d ' \t' | sed 's/^-//;s|/|.|g')"
    _value="$(printf '%s' "${_line#*=}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [ -n "$_key" ] && [ -n "$_value" ] && printf '%s=%s\n' "$_key" "$_value"
  done < "$1"
}

restore_tuned_sysctls() {
  _conf_kv="$(tune_parse_kv "$TUNE_CONF"; tune_parse_kv "$LEGACY_TUNE_CONF")"
  _snap_kv="$(tune_parse_kv "$TUNE_SNAPSHOT")"
  _keys="$(printf '%s\n%s\n' "$_conf_kv" "$_snap_kv" | cut -d= -f1 | sed '/^$/d' | sort -u)"
  if [ -z "$_keys" ]; then
    echo "未发现 FLYX 调优配置与快照，无需恢复 sysctl 运行时参数。"
    return 0
  fi
  _docker=0
  if [ -S /var/run/docker.sock ] || [ -S /run/docker.sock ] || [ -e /sys/class/net/docker0 ]; then
    _docker=1
  fi
  _restored=0
  _estimated=""
  for _key in $_keys; do
    if ! tune_is_managed_key "$_key"; then
      echo "跳过非 FLYX 受管键 $_key（未改动其运行时值）。"
      continue
    fi
    _value="$(printf '%s\n' "$_snap_kv" | sed -n "s|^${_key}=||p" | tail -n 1)"
    _source="快照原值"
    if [ -z "$_value" ]; then
      _value="$(tune_kernel_default "$_key")"
      _source="内核默认推定值"
      _estimated="$_estimated $_key=$_value"
    fi
    if [ -z "$_value" ]; then
      echo "恢复失败: $_key 无快照且无法推定内核默认，未写" >&2
      TUNE_RESTORE_FAILURES=$((TUNE_RESTORE_FAILURES + 1))
      continue
    fi
    _path="/proc/sys/$(printf '%s' "$_key" | tr '.' '/')"
    # Never pull forwarding out from under a running Docker.
    case "$_key" in
      net.ipv4.ip_forward|net.ipv6.conf.all.forwarding|\
net.ipv6.conf.all.accept_ra|net.ipv6.conf.default.accept_ra)
        if [ "$_docker" -eq 1 ] && tune_is_zero "$_value" \
           && tune_is_nonzero "$(cat "$_path" 2>/dev/null || true)"; then
          echo "保留 $_key=1（检测到 Docker，未写回 0；如确认无需转发请自行关闭）。"
          TUNE_GUARD_SKIPPED=$((TUNE_GUARD_SKIPPED + 1))
          continue
        fi
        ;;
    esac
    if printf '%s\n' "$_value" > "$_path" 2>/dev/null; then
      _restored=$((_restored + 1))
      echo "已恢复 $_key = $_value（$_source）"
    else
      echo "恢复失败: $_key 写回 $_value 失败（$_path 不可写）" >&2
      TUNE_RESTORE_FAILURES=$((TUNE_RESTORE_FAILURES + 1))
    fi
  done
  if [ -n "$_estimated" ]; then
    echo "注意：以下参数无首次调优前快照，已写入内核默认推定值，未必是本机原值:$_estimated"
  fi
  echo "sysctl 运行时恢复完成：成功 $_restored 个键，失败 $TUNE_RESTORE_FAILURES 个键。"
}

# Refuse symlinked/non-regular/multiply-hardlinked tune paths
# before parsing them: tune_parse_kv would follow a symlink
# outside /etc/sysctl.d, and rm -f would then delete the link
# while the target keeps applying at boot; a third hard link
# (another name, possibly another sysctl.d file) would keep
# the tune content alive after both known names are removed.
# New/legacy being the same inode with exactly two links is
# the one allowed exception: removing both names removes the
# file. Nothing has been changed yet at this point.
_tune_new_id=""
_tune_legacy_id=""
if [ -e "$TUNE_CONF" ]; then _tune_new_id="$(stat -c '%d:%i' "$TUNE_CONF")"; fi
if [ -e "$LEGACY_TUNE_CONF" ]; then _tune_legacy_id="$(stat -c '%d:%i' "$LEGACY_TUNE_CONF")"; fi
for _p in "$TUNE_CONF" "$LEGACY_TUNE_CONF"; do
  if [ -L "$_p" ]; then
    echo "拒绝卸载: $_p 是符号链接，请先手动移除该链接（及其目标中的调优配置）后重试" >&2
    exit 1
  fi
  if [ -e "$_p" ] && [ ! -f "$_p" ]; then
    echo "拒绝卸载: $_p 不是普通文件，请先手动移除后重试" >&2
    exit 1
  fi
  if [ -e "$_p" ] && [ "$(stat -c %h "$_p")" -gt 1 ] \
    && { [ -z "$_tune_new_id" ] || [ "$_tune_new_id" != "$_tune_legacy_id" ] || [ "$(stat -c %h "$_p")" -ne 2 ]; }; then
    echo "拒绝卸载: $_p 有多个硬链接（第三个名字可能仍在开机加载调优），请先手动移除多余硬链接后重试" >&2
    exit 1
  fi
done

# Stop/disable the agent BEFORE restoring sysctls: a running
# agent could reapply the tune (startup hook on a restart, a
# panel apply racing the uninstall) after the restore, leaving
# tuned values live with no agent left to undo them.
systemctl stop flyx-agent 2>/dev/null || true
systemctl disable flyx-agent 2>/dev/null || true
systemctl disable flyx-fw-early 2>/dev/null || true

# Restore while the snapshot (in the data dir) still exists, i.e.
# before any --purge deletion below.
restore_tuned_sysctls
# Both modes drop the persisted tune (current and legacy names):
# keeping either would reapply FLYX sysctls at every boot after
# the agent is gone.
rm -f "$TUNE_CONF" "$LEGACY_TUNE_CONF"
# Snapshot deletion timing: only after a restore that wrote every
# key back. Failures / Docker guard skips keep the snapshot so a
# later retry (or reinstall) still knows the originals; a clean
# restore deletes it even in keep-data mode, so an ancient
# snapshot cannot revert manual sysctl changes after a reinstall.
if [ "$TUNE_RESTORE_FAILURES" -eq 0 ] && [ "$TUNE_GUARD_SKIPPED" -eq 0 ]; then
  rm -f "$TUNE_SNAPSHOT"
fi

rm -f /etc/systemd/system/flyx-agent.service /etc/systemd/system/flyx-fw-early.service
# Early-boot fragment must not re-apply a drop policy after uninstall.
rm -f /var/lib/flyx-agent/firewall-early.nft
systemctl daemon-reload

# Delete every FLYX nft table, flyx_fw (host firewall, possibly
# policy drop) included. A present table that cannot be deleted
# is a failure (nonzero exit): silently leaving drop/DNAT/guard
# rules enforcing with no agent left is the worst outcome. An
# absent table is a no-op.
if command -v nft >/dev/null 2>&1; then
  for _table in flyx flyx_quota flyx_kernel flyx_fw; do
    if _tables="$(nft list tables 2>/dev/null)"; then
      if printf '%s\n' "$_tables" | grep -qx "table inet $_table"; then
        if nft delete table inet "$_table" 2>/dev/null; then
          echo "已删除 nft 表 inet $_table。"
        else
          echo "删除 nft 表 inet $_table 失败：其规则可能仍在生效，请手动执行 nft delete table inet $_table" >&2
          NFT_DELETE_FAILURES=$((NFT_DELETE_FAILURES + 1))
        fi
      fi
    else
      echo "无法列出 nft 表（权限不足？），不能确认 inet $_table 是否存在/已删除" >&2
      NFT_DELETE_FAILURES=$((NFT_DELETE_FAILURES + 1))
    fi
  done
else
  echo "警告：未找到 nft 命令，无法删除/确认 FLYX nft 表（flyx/flyx_quota/flyx_kernel/flyx_fw）是否残留" >&2
  NFT_DELETE_FAILURES=$((NFT_DELETE_FAILURES + 1))
fi

rm -f /usr/local/bin/flyx-agent

if [ "$PURGE" -eq 1 ]; then
  rm -rf /etc/flyx-agent /var/lib/flyx-agent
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
  echo "flyx-agent 及所有配置、内核数据与专用用户已彻底删除（调优快照随数据目录一并删除）。"
else
  # Keep the flyx-agent/flyx-kernel accounts: retained data files are
  # owned by them, and deleting the accounts would orphan the files and
  # risk uid reuse by an unrelated service.
  echo "flyx-agent 已卸载（已保留 /etc/flyx-agent、/var/lib/flyx-agent 与 flyx-agent/flyx-kernel 用户；调优持久化配置 $TUNE_CONF 与旧版 $LEGACY_TUNE_CONF 已删除、运行时已恢复，调优快照在恢复完整时已删除、未完整时保留于 $TUNE_SNAPSHOT 供重试；如需一并删除数据请追加 --purge）。"
fi

_exit=0
if [ "$TUNE_RESTORE_FAILURES" -ne 0 ]; then
  echo "警告：有 $TUNE_RESTORE_FAILURES 个 sysctl 参数未能恢复（见上），其运行时值仍为调优值，重启后因持久化配置已删除将回到系统默认/其他 sysctl 文件的值。" >&2
  _exit=1
fi
if [ "$TUNE_GUARD_SKIPPED" -ne 0 ]; then
  echo "警告：有 $TUNE_GUARD_SKIPPED 个转发键因 Docker 保护未写回 0（见上），调优快照已保留。" >&2
  _exit=1
fi
if [ "$NFT_DELETE_FAILURES" -ne 0 ]; then
  echo "警告：FLYX nft 表未能全部确认删除（见上），残留规则可能仍在生效。" >&2
  _exit=1
fi
exit $_exit
