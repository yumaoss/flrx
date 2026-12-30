import { Fragment, memo, type ReactNode } from "react";
import { GripVertical, ShieldAlert, ShieldCheck } from "lucide-react";

import { Chip } from "@/shadcn-bridge/heroui/chip";
import { LatencyCell, probePoints } from "@/components/latency-cell";
import { ListRow } from "@/components/page-kit";
import { useI18n } from "@/i18n";
import { getConnectionStatusMeta } from "@/pages/node/display";
import { Node, type NodeUpgradeProgress } from "@/pages/node/types";
import { getNodeExpiryMeta, SortableItem } from "@/pages/node/helpers";
import { NodeLiveStats } from "@/pages/node/node-live-stats";
import { formatUptime } from "@/pages/node/format";
import { nodeRegionFlag } from "@/pages/node/region";

export interface NodeRowActions {
  toggleSelect: (id: number) => void;
  probeNode: (id: number) => Promise<void>;
  setTargetNodes: (nodes: Node[]) => void;
  setSheetNodeId: (id: number) => void;
  setRouteNode: (node: Node) => void;
  setTrendNode: (node: Node) => void;
  onOpenFirewall: (node: Node) => void;
  refreshUpgradeStatus: (id: number) => void;
}
interface NodeRowProps {
  node: Node;
  progress?: NodeUpgradeProgress;
  month?: [number, number];
  selected: boolean;
  probing: boolean;
  selectMode: boolean;
  isDisplayFiltered: boolean;
  wide: boolean;
  actions: NodeRowActions;
}
export const NodeRow = memo(function NodeRow(props: NodeRowProps) {
  return (
    <SortableItem id={props.node.id}>
      {(listeners) => <NodeRowContent {...props} listeners={listeners} />}
    </SortableItem>
  );
});

const NodeRowContent = memo(function NodeRowContent({
  node,
  progress,
  month,
  selected,
  probing,
  selectMode,
  isDisplayFiltered,
  wide,
  actions,
  listeners,
}: NodeRowProps & { listeners: any }) {
  const { t } = useI18n();
  const {
    toggleSelect,
    probeNode,
    setTargetNodes,
    setSheetNodeId,
    setRouteNode,
    setTrendNode,
    onOpenFirewall,
    refreshUpgradeStatus,
  } = actions;
  const renderLatency = (node: Node) =>
    node.connectionStatus === "online" ? (
      node.latencyTargets?.custom && node.latencyTargets.pointIds.length === 0 ? (
        <button
          className="rounded-full bg-default-100 px-2 py-0.5 text-xs text-default-500 hover:text-default-700"
          title={t("这台服务器没选测试点，点此设置")}
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            setTargetNodes([node]);
          }}
        >
          {t("不测延迟")}
        </button>
      ) : probePoints(node.latency).length === 0 ? null : (
        // Nothing until the first round (every 3 minutes) has a result;
        // re-probing is in the result's menu.
        <LatencyCell
          probe={node.latency}
          probing={probing}
          onEditTargets={() => setTargetNodes([node])}
          onProbe={() => probeNode(node.id)}
          onShowRoute={() => setRouteNode(node)}
          onShowTrend={() => setTrendNode(node)}
        />
      )
    ) : null;

  const online = node.connectionStatus === "online";
  const expiryMeta = getNodeExpiryMeta(node.expiryTime, node.renewalCycle);
  const showExpiry = Boolean(
    node.expiryTime &&
      node.expiryTime > 0 &&
      node.renewalCycle &&
      !node.expiryReminderDismissed &&
      expiryMeta.isHighlighted,
  );

  const upgrading = Boolean(
    progress && progress.stage !== "done" && progress.stage !== "failed",
  );
  const quota = quotaUsage(node, month);
  const address =
    node.serverIpV4?.trim() || node.serverIpV6?.trim() || node.serverIp.trim();
  const meta = [
    address,
    node.external ? (
      node.probePort ? `反测 TCP :${node.probePort}` : t("无 Agent")
    ) : upgrading ? (
      <span key="upgrading">
        {t("升级中 {pct}%", { pct: progress?.percent ?? 0 })}{" "}
        <button
          className="text-primary hover:underline"
          title={t("刷新状态")}
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            refreshUpgradeStatus(node.id);
          }}
        >
          {t("刷新状态")}
        </button>
      </span>
    ) : (
      node.version || t("未连接过")
    ),
    !node.external && online && node.systemInfo
      ? `${t("已运行")} ${formatUptime(node.systemInfo.uptime)}`
      : "",
  ];

  // The machine right after the agent version, before the uptime, so a
  // narrow row truncates the uptime first.
  const host = hostSummary(node);
  const metaParts: ReactNode[] = meta.filter(Boolean);

  if (host) {
    metaParts.splice(
      Math.min(2, metaParts.length),
      0,
      <span key="host" title={host.full}>
        {host.short}
      </span>,
    );
  }

  return (
    <ListRow
      badges={
        <>
          {!node.external && (
            <button
              aria-label={
                node.connectionStatus === "online" && node.firewallEnabled && node.firewallConfirmed && !node.firewallLastError
                  ? t("宿主机防火墙已开启，点击管理")
                  : t("宿主机防火墙未开启，宿主机端口未受保护，点击配置")
              }
              className={`inline-flex shrink-0 items-center justify-center rounded-md p-1 transition-colors ${
                node.connectionStatus === "online" && node.firewallEnabled && node.firewallConfirmed && !node.firewallLastError
                  ? "bg-success/15 text-success-600 dark:text-success-400 hover:bg-success/25"
                  : "bg-warning/15 text-warning-700 dark:text-warning-400 hover:bg-warning/25"
              }`}
              title={
                node.connectionStatus === "online" && node.firewallEnabled && node.firewallConfirmed && !node.firewallLastError
                  ? t("宿主机防火墙已开启 · 点击管理")
                  : node.firewallLastError ||
                      t("宿主机防火墙未开启，宿主机端口未受保护 · 点击配置")
              }
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onOpenFirewall(node);
              }}
            >
              {node.connectionStatus === "online" && node.firewallEnabled && node.firewallConfirmed && !node.firewallLastError ? (
                <ShieldCheck className="h-3.5 w-3.5" />
              ) : (
                <>
                  <ShieldAlert className="h-3.5 w-3.5" />
                  <span className="ml-1 text-[11px] font-medium">
                    {node.firewallLastError &&
                    /后台同步防火墙失败|已暂停免确认后台同步|启动恢复防火墙失败|无 nftables 权限|自动回滚失败/.test(
                      node.firewallLastError,
                    )
                      ? t("防火墙异常")
                      : node.firewallLastError
                        ? t("防火墙提示")
                      : node.firewallConfigured === false
                        ? t("防火墙未配置")
                      : node.connectionStatus !== "online"
                        ? t("防火墙状态未知（离线）")
                        : t("防火墙未开启")}
                  </span>
                </>
              )}
            </button>
          )}
          {node.external && (
            <Chip
              className="shrink-0"
              color="primary"
              size="sm"
              title={t("外部入口（无 Agent），可在多跳隧道中作为入口参与拓扑与订阅")}
              variant="flat"
            >
              {t("外部入口")}
            </Chip>
          )}
          {node.downloadViaPanel && !node.external && (
            <Chip
              className="shrink-0"
              color="primary"
              size="sm"
              title={t("agent 升级/安装、内核与 geodata 经面板缓存拉取")}
              variant="flat"
            >
              {t("面板通道")}
            </Chip>
          )}
          {showExpiry && (
            <Chip
              className="shrink-0"
              color={expiryMeta.tone}
              size="sm"
              variant="flat"
            >
              {expiryMeta.label}
            </Chip>
          )}
          {quota && (
            <Chip
              className="shrink-0"
              color={
                quota.pct >= 100
                  ? "danger"
                  : quota.pct >= 90
                    ? "warning"
                    : "default"
              }
              size="sm"
              title={t("本期已用 {used} / 每月额度 {total}", {
                used: quota.used,
                total: quota.total,
              })}
              variant="flat"
            >
              {quota.used} / {quota.total}
            </Chip>
          )}
          {node.group?.trim() && (
            <span className="hidden shrink-0 text-xs text-default-400 sm:inline">
              {node.group.trim()}
            </span>
          )}
        </>
      }
      footer={
        !wide && !node.external ? (
          <NodeLiveStats
            info={online ? (node.systemInfo ?? null) : null}
            month={month}
            resetDay={node.trafficResetDay}
            variant="footer"
          />
        ) : undefined
      }
      meta={metaParts.map((part, i) => (
        <Fragment key={i}>
          {i > 0 && " · "}
          {part}
        </Fragment>
      ))}
      right={
        <>
          {wide && !node.external && (
            <NodeLiveStats
              info={online ? (node.systemInfo ?? null) : null}
              month={month}
              resetDay={node.trafficResetDay}
              variant="row"
            />
          )}
          {/* A fixed slot keeps the stats in line across rows. */}
          <div className="contents lg:flex lg:w-56 lg:justify-end">
            {renderLatency(node)}
          </div>
          {!isDisplayFiltered && (
            <span
              className="cursor-grab touch-none p-1 text-default-300 transition-opacity hover:text-default-500 active:cursor-grabbing sm:opacity-0 sm:group-hover:opacity-100"
              title="拖动排序"
              {...listeners}
            >
              <GripVertical className="h-4 w-4" />
            </span>
          )}
        </>
      }
      selectMode={selectMode}
      selected={selected}
      status={node.external ? "off" : upgrading ? "warn" : online ? "ok" : "bad"}
      statusTitle={
        node.external
          ? t("外部入口（无 Agent）")
          : getConnectionStatusMeta(node.connectionStatus).text
      }
      title={withRegionFlag(node)}
      onPress={() => setSheetNodeId(node.id)}
      onSelect={() => toggleSelect(node.id)}
    />
  );
});

/** The name with the node's country flag in front (admin's choice, else detected). */
function withRegionFlag(node: Node): string {
  const flag = nodeRegionFlag(node.region || "") || nodeRegionFlag(node.regionDetected || "");

  // Names that already start with a flag ("🇭🇰 香港") keep their own.
  if (!flag || /^\s*[\u{1F1E6}-\u{1F1FF}]/u.test(node.name)) return node.name;

  return `${flag} ${node.name}`;
}

/** "Debian 12 · kvm" for the row, every fact for its tooltip. */
function hostSummary(node: Node): { short: string; full: string } | null {
  const os = node.hostOs?.trim() ?? "";
  const virt = node.hostVirtualization?.trim() ?? "";

  if (!os && !virt) return null;
  const shortOs = os
    .replace(/\s*\(.*\)\s*$/, "")
    .replace(/\s*GNU\/Linux/, "")
    .replace(/\s+LTS$/, "");
  const short = [shortOs, virt && virt !== "none" ? virt : ""]
    .filter(Boolean)
    .join(" · ");
  const full = [
    os && `系统：${os}`,
    node.hostKernel && `内核：${node.hostKernel}`,
    node.hostArch && `架构：${node.hostArch}`,
    node.hostCpuName && `CPU：${node.hostCpuName}`,
    virt && `虚拟化：${virt === "none" ? "无（物理机）" : virt}`,
  ]
    .filter(Boolean)
    .join("\n");

  return { short: short || os, full };
}

const gbText = (bytes: number) => {
  const gb = bytes / 2 ** 30;

  if (gb >= 1024) return `${(gb / 1024).toFixed(gb >= 10240 ? 0 : 1)} TB`;

  return `${gb >= 100 ? Math.round(gb) : gb.toFixed(1)} GB`;
};

/** This period's traffic against the monthly quota, as the node counts it. */
function quotaUsage(
  node: Node,
  month?: [number, number],
): { used: string; total: string; pct: number } | null {
  if (!node.trafficQuotaGb || !month) return null;
  const [down, up] = month;
  const used =
    node.trafficCalc === "max"
      ? Math.max(up, down)
      : node.trafficCalc === "up"
        ? up
        : node.trafficCalc === "down"
          ? down
          : up + down;
  const total = node.trafficQuotaGb * 2 ** 30;

  return {
    used: gbText(used),
    total: gbText(total),
    pct: (used / total) * 100,
  };
}
