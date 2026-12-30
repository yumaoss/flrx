export const NODE_NOTIFY_EVENTS = [
  {
    key: "node_offline",
    label: "服务器掉线 / 恢复",
    description: "断开超过 90 秒才提醒，重启和升级不打扰",
  },
  {
    key: "inbound_down",
    label: "节点连不上 / 恢复",
    description: "连续两次检测失败（约 6 分钟）才提醒",
  },
  {
    key: "latency_bad",
    label: "延迟 / 丢包异常",
    description: "某个测试点连续 3 次（约 9 分钟）超过阈值才提醒，恢复时也通知",
  },
  {
    key: "tunnel_failover",
    label: "入口故障切换 / 恢复",
    description: "入口连续探测失败切到备用入口、恢复切回时提醒，含冷却防抖不重复刷屏",
  },
  {
    key: "route_change",
    label: "回程线路变化",
    description: "每天对每台在线服务器向国内目标做一次回程 traceroute，与上次成功路径对比，跳点变化（复测确认）时提醒；不识别 CN2/163 等线路商",
  },
  {
    key: "kernel_deprecation",
    label: "内核弃用警告",
    description: "内核日志出现弃用警告时提醒一次（同版本不重复），升级前需迁移配置",
  },
  {
    key: "kernel_error",
    label: "内核运行出错",
    description: "Xray / sing-box / Snell / Mieru 报错时提醒",
  },
  {
    key: "firewall_error",
    label: "宿主机防火墙异常",
    description: "已确认防火墙恢复/同步失败（可能 fail-open）时提醒，恢复时也通知",
  },
  {
    key: "node_expiry",
    label: "服务器即将到期",
    description: "到期前 3 天提醒一次",
  },
] as const;

export type NodeNotifyEvent = (typeof NODE_NOTIFY_EVENTS)[number]["key"];

export type NodeNotifyEvents = Partial<Record<NodeNotifyEvent, boolean>>;

export const NOTIFY_EVENTS = [
  ...NODE_NOTIFY_EVENTS,
  {
    key: "user_quota",
    label: "订阅流量 / 到期",
    description: "所有启用中的订阅流量用到 90%、用完，或 3 天内到期时提醒",
  },
  {
    key: "backup_failed",
    label: "Gist 备份失败",
    description: "自动上传到 GitHub Gist 失败时提醒",
  },
  {
    key: "daily_report",
    label: "每日汇总",
    description: "每天定时发一条：服务器在线、出错、流量、共享用户",
  },
] as const;
