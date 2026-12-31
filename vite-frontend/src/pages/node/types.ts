import { type NodeRenewalCycle } from "@/pages/node/renewal";
import { type NodeSystemInfo } from "@/pages/node/system-info";
import { type InboundProbe } from "@/api/types";
import { type NodeNotifyEvents } from "@/utils/notification-events";

/** Shapes used by the node page. */
export interface Node {
  id: number;
  inx?: number;
  name: string;
  /** Latency from the node to each reference point. */
  latency?: InboundProbe | null;
  /** The node's own probe-point selection; null follows the defaults. */
  latencyTargets?: {
    custom: boolean;
    pointIds: number[];
    points: string[];
    pinned: string[];
  } | null;
  /** Missing event overrides follow the global notification settings. */
  notifyEvents?: NodeNotifyEvents;
  remark?: string;
  expiryTime?: number;
  renewalCycle?: NodeRenewalCycle;
  /** 管理员选的地区（ISO 代码），空为自动识别。 */
  region?: string;
  /** 面板按地址识别出的地区。 */
  regionDetected?: string;
  /** The admin's group ("" = none) and the note shown on the status page. */
  group?: string;
  publicNote?: string;
  /** Price per renewal cycle in currency (ISO 4217, "" = CNY); 0 = none. */
  price?: number;
  currency?: string;
  /** Monthly traffic quota (GB, 0 = none), how it is counted, reset day. */
  trafficQuotaGb?: number;
  trafficCalc?: TrafficCalc;
  trafficResetDay?: number;
  /** Shown on the public status page. */
  statusVisible?: boolean;
  /** Agent 升级 / 内核下载经面板拉取（国内机器封 443 时用）。 */
  downloadViaPanel?: boolean;
  /** 允许 Agent 对 RFC1918 私网目标执行转发与反测（代理内核主动私网出站仍默认拦截）。 */
  allowPrivateTargets?: boolean;
  /** 外部入口（无 Agent）：仅作多跳隧道入口、拓扑展示与下一跳反测。 */
  external?: boolean;
  /** 外部入口被下一跳反测的 TCP 端口（0 表示不探测，仅展示拓扑）。 */
  probePort?: number;
  /** 宿主机防火墙是否已启用并确认持久化。 */
  firewallEnabled?: boolean;
  firewallConfirmed?: boolean;
  /** 是否配置过宿主机防火墙（区分新节点未配置与已关闭）。 */
  firewallConfigured?: boolean;
  /** 最近防火墙同步/恢复错误（仅错误层，警告不混入）。 */
  firewallLastError?: string;
  /** 节点列表徽标：真故障或未已知悉的风险警告（服务端判定）。 */
  firewallBadge?: boolean;
  firewallHasError?: boolean;
  firewallUnackedWarnings?: number;
  expiryReminderDismissed?: number;
  ip: string;
  serverIp: string;
  serverIpV4?: string;
  serverIpV6?: string;
  port: string;
  tcpListenAddr?: string;
  udpListenAddr?: string;
  extraIPs?: string;
  version?: string;
  /** What the agent reports about the machine (agents 3.9.0 on). */
  hostOs?: string;
  hostKernel?: string;
  hostArch?: string;
  hostCpuName?: string;
  hostVirtualization?: string;
  status: number;
  connectionStatus: "online" | "offline";
  systemInfo?: NodeSystemInfo | null;
  copyLoading?: boolean;
  upgradeLoading?: boolean;
  rollbackLoading?: boolean;
}

/** Agent upgrade/rollback progress pushed over the admin WebSocket. */
export interface NodeUpgradeProgress {
  stage: string;
  percent: number;
  message: string;
  /** Version the agent should report after restarting, when known. */
  targetVersion?: string;
  /** When this update arrived (ms); drives stale-progress expiry. */
  updatedAt: number;
}

/** How traffic counts against the quota: up + down, the larger, one side. */
export type TrafficCalc = "" | "max" | "up" | "down";

export interface NodeForm {
  id: number | null;
  name: string;
  remark: string;
  group: string;
  publicNote: string;
  statusVisible: boolean;
  downloadViaPanel: boolean;
  allowPrivateTargets: boolean;
  external: boolean;
  probePort: string;
  /** Typed values; "" is none. */
  price: string;
  currency: string;
  trafficQuotaGb: string;
  trafficCalc: TrafficCalc;
  trafficResetDay: string;
  /** 流量校正: what the provider says was used this period (GB); "" = keep. */
  correctUpGb: string;
  correctDownGb: string;
  notifyEvents: NodeNotifyEvents;
  expiryTime: number;
  renewalCycle: NodeRenewalCycle;
  /** 管理员选的地区（ISO 代码），空为自动识别。 */
  region: string;
  /** 面板按地址识别出的地区，只读。 */
  regionDetected: string;
  serverHost: string;
  serverIpV4: string;
  serverIpV6: string;
  port: string;
  tcpListenAddr: string;
  udpListenAddr: string;
  interfaceName: string;
  extraIPs: string;
}

export type NodeExpiryState =
  | "permanent"
  | "healthy"
  | "expiringSoon"
  | "expired";

export type NodeFilterMode = "all" | "expiringSoon" | "expired" | "withExpiry";

/** Node-list firewall badge tier. Only real failures and
 * unacknowledged standing warnings badge; acknowledged
 * warnings (已知悉) and notices do not. Older panels omit
 * `firewallBadge`: fall back to the legacy lastError test. */
export type FirewallBadgeKind =
  | "healthy"
  | "error"
  | "warning"
  | "unconfigured"
  | "offline"
  | "off";

export function firewallBadgeKind(node: Node): FirewallBadgeKind {
  const badged = node.firewallBadge ?? Boolean(node.firewallLastError);
  if (
    node.connectionStatus === "online" &&
    node.firewallEnabled &&
    node.firewallConfirmed &&
    !badged
  ) {
    return "healthy";
  }
  if (node.firewallHasError) return "error";
  if (node.firewallBadge === undefined && node.firewallLastError) {
    // Legacy panel: warnings merged into lastError. Marker
    // list mirrors the panel's firewall_last_error_is_failure
    // in full (FW-27): a partial list downgraded real
    // failures (预检失败/安全拦截/持久化失败/…) to warnings.
    return /后台同步防火墙失败|已暂停免确认后台同步|启动恢复防火墙失败|持久化防火墙规则无效|无 nftables 权限|重新应用失败|自动回滚失败|可能无防火墙防护|表缺失\/为空|持久化失败|degraded|回收过期临时|SSH 端口集已变更|不支持受限临时放行|nftables 规则预检失败|应用防火墙规则失败|安全拦截：|已暂停同步/.test(
      node.firewallLastError,
    )
      ? "error"
      : "warning";
  }
  if (badged && node.firewallEnabled && node.firewallConfirmed) {
    return "warning";
  }
  if (node.firewallConfigured === false) return "unconfigured";
  if (node.connectionStatus !== "online") return "offline";
  return "off";
}

/** Accessible label for the node-list firewall badge button,
 * per badge kind (FW-27): error/warning/offline/unconfigured
 * must not all read as 未开启 to assistive tech. */
export function firewallBadgeAriaLabel(node: Node): string {
  switch (firewallBadgeKind(node)) {
    case "healthy":
      return "宿主机防火墙已开启，点击管理";
    case "error":
      return "宿主机防火墙异常，点击查看";
    case "warning":
      return "宿主机防火墙有未确认风险警告，点击查看";
    case "unconfigured":
      return "宿主机防火墙未配置，宿主机端口未受保护，点击配置";
    case "offline":
      return "宿主机防火墙状态未知（服务器离线），点击查看";
    default:
      return "宿主机防火墙未开启，宿主机端口未受保护，点击配置";
  }
}

/** Tooltip for the node-list firewall badge (FW-48): an
 * offline node whose firewall is enabled+confirmed must not
 * read as 未开启 — its state is the last confirmed one.
 * Priority mirrors firewallBadgeKind (R-15②): unconfigured
 * is panel-DB truth known even while offline, so it wins
 * over the offline branch instead of the badge reading
 * 未配置 while the tooltip claimed 状态未知; a confirmed
 * disabled firewall is 已关闭, not 未确认开启. */
export function firewallBadgeTitle(
  node: Node,
  t: (s: string) => string,
): string {
  if (firewallBadgeKind(node) === "healthy") {
    return t("宿主机防火墙已开启 · 点击管理");
  }
  if (node.firewallLastError) return node.firewallLastError;
  if (node.firewallUnackedWarnings) {
    return t("有未已知悉的防火墙风险警告 · 点击查看");
  }
  if (node.firewallConfigured === false) {
    return t("宿主机防火墙未配置，宿主机端口未受保护 · 点击配置");
  }
  if (node.connectionStatus !== "online") {
    if (node.firewallEnabled && node.firewallConfirmed) {
      return t("宿主机防火墙已开启（节点离线，状态为上次确认）· 点击查看");
    }
    if (!node.firewallEnabled && node.firewallConfirmed) {
      return t("宿主机防火墙已关闭（节点离线，状态为上次确认）· 点击查看");
    }
    if (node.firewallConfigured) {
      return t("宿主机防火墙已配置但未确认开启（节点离线）· 点击查看");
    }
    return t("宿主机防火墙状态未知（节点离线）· 点击查看");
  }
  return t("宿主机防火墙未开启，宿主机端口未受保护 · 点击配置");
}
