import { useCallback, useEffect, useRef, useState } from "react";
import toast from "react-hot-toast";

import {
  cancelIperfTask,
  createIperfTask,
  getIperfMeta,
  listIperfTasks,
  type IperfMeta,
  type IperfTask,
} from "@/api";
import { useVisiblePolling } from "@/hooks/use-visible-polling";
import { useI18n } from "@/i18n";
import { Alert } from "@/shadcn-bridge/heroui/alert";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Checkbox } from "@/shadcn-bridge/heroui/checkbox";
import { Chip } from "@/shadcn-bridge/heroui/chip";
import { Input } from "@/shadcn-bridge/heroui/input";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";
import { Spinner } from "@/shadcn-bridge/heroui/spinner";

const ACTIVE = ["pending", "server_ready", "running"];

const STATUS_LABEL: Record<string, string> = {
  pending: "准备中（同步防火墙临时放行）",
  server_ready: "目标 server 已启动，等待 client",
  running: "测试中",
  done: "完成",
  failed: "失败",
  timeout: "超时",
  cancelled: "已取消",
};

function formatMbps(mbps: number | null | undefined): string {
  if (mbps == null || !Number.isFinite(mbps)) return "-";
  if (mbps >= 1000) return `${(mbps / 1000).toFixed(2)} Gbps`;
  return `${mbps >= 100 ? Math.round(mbps) : mbps.toFixed(1)} Mbps`;
}

function formatTime(ms: number): string {
  return new Date(ms).toLocaleString();
}

/**
 * Managed one-shot iperf3 bandwidth test from this server (source)
 * to a chosen target. The panel orchestrates a temporary
 * source-restricted firewall opening + one-off server on the
 * target; results land in the history below and never count
 * toward traffic quotas.
 */
export function NodeIperfModal({
  node,
  onClose,
}: {
  node: { id: number; name: string } | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [meta, setMeta] = useState<IperfMeta | null>(null);
  const [tasks, setTasks] = useState<IperfTask[]>([]);
  const [loading, setLoading] = useState(false);
  const [starting, setStarting] = useState(false);
  const [targetId, setTargetId] = useState("");
  const [direction, setDirection] = useState<"upload" | "download">("upload");
  const [protocol, setProtocol] = useState<"tcp" | "udp">("tcp");
  const [durationSecs, setDurationSecs] = useState("10");
  const [parallel, setParallel] = useState("1");
  const [udpMbps, setUdpMbps] = useState("100");
  const [ipVersion, setIpVersion] = useState<"auto" | "ipv4" | "ipv6">("auto");
  const [confirmUnprotected, setConfirmUnprotected] = useState(false);
  const generation = useRef(0);

  const refresh = useCallback(async () => {
    if (!node) return;
    const current = generation.current;
    try {
      const [metaRes, listRes] = await Promise.all([
        getIperfMeta(),
        listIperfTasks(node.id, 30),
      ]);
      if (generation.current !== current) return;
      if (metaRes.code === 0 && metaRes.data) setMeta(metaRes.data);
      if (listRes.code === 0 && listRes.data) setTasks(listRes.data.tasks);
    } catch {
      // Polling retries; a transient failure keeps the last view.
    }
  }, [node?.id]);

  useEffect(() => {
    generation.current++;
    setMeta(null);
    setTasks([]);
    setTargetId("");
    setConfirmUnprotected(false);
    if (!node) return;
    setLoading(true);
    void refresh().finally(() => setLoading(false));
    return () => {
      generation.current++;
    };
  }, [node?.id, refresh]);

  const activeTask = tasks.find((task) => ACTIVE.includes(task.status));
  useVisiblePolling(refresh, activeTask ? 2000 : 15000, Boolean(node));

  if (!node) return null;

  const sourceMeta = meta?.nodes.find((n) => n.id === node.id);
  const targets = (meta?.nodes ?? []).filter((n) => n.id !== node.id);
  const targetMeta = targets.find((n) => String(n.id) === targetId);
  const busyTask = meta?.activeTasks.find(
    (task) =>
      task.sourceNodeId === node.id ||
      task.targetNodeId === node.id ||
      (targetId !== "" &&
        (task.sourceNodeId === Number(targetId) ||
          task.targetNodeId === Number(targetId))),
  );
  const udpMbpsNum = Number(udpMbps);
  const udpValid =
    protocol !== "udp" ||
    (Number.isInteger(udpMbpsNum) && udpMbpsNum >= 1 && udpMbpsNum <= 10000);
  const targetUnprotected = targetMeta?.firewallProtection === "unprotected";
  const targetBlocked = targetMeta?.firewallProtection === "blocked";
  const canStart =
    Boolean(sourceMeta?.eligible) &&
    Boolean(targetMeta?.eligible) &&
    !busyTask &&
    udpValid &&
    !starting &&
    !targetBlocked &&
    (!targetUnprotected || confirmUnprotected);

  const start = async () => {
    if (!canStart || !targetMeta) return;
    setStarting(true);
    try {
      const res = await createIperfTask({
        sourceNodeId: node.id,
        targetNodeId: targetMeta.id,
        direction,
        protocol,
        durationSecs: Number(durationSecs),
        parallel: Number(parallel),
        udpBandwidthMbps: protocol === "udp" ? udpMbpsNum : 0,
        ipVersion,
        confirmUnprotected: targetUnprotected ? confirmUnprotected : undefined,
      });
      if (res.code === 0) {
        toast.success(t("带宽测试已开始"));
        await refresh();
      } else {
        toast.error(res.msg || t("发起带宽测试失败"));
      }
    } catch {
      toast.error(t("发起带宽测试失败"));
    } finally {
      setStarting(false);
    }
  };

  const cancel = async (task: IperfTask) => {
    try {
      const res = await cancelIperfTask(task.id);
      if (res.code === 0) {
        toast.success(t("已请求取消带宽测试"));
        await refresh();
      } else {
        toast.error(res.msg || t("取消失败"));
      }
    } catch {
      toast.error(t("取消失败"));
    }
  };

  const select = (
    label: string,
    value: string,
    onChange: (v: string) => void,
    options: Array<[string, string]>,
    disabledKeys?: string[],
  ) => (
    <div className="space-y-1">
      <p className="text-xs text-default-500">{label}</p>
      <Select
        aria-label={label}
        className="w-full"
        disabledKeys={disabledKeys}
        selectedKeys={[value]}
        variant="bordered"
        onSelectionChange={(keys) => {
          const selected = Array.from(keys)[0] as string | undefined;
          if (selected) onChange(selected);
        }}
      >
        {options.map(([key, text]) => (
          <SelectItem key={key}>{text}</SelectItem>
        ))}
      </Select>
    </div>
  );

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={Boolean(node)}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={(open) => !open && onClose()}
    >
      <ModalContent>
        <ModalHeader className="flex flex-col gap-1">
          <h2 className="text-xl font-bold">{t("带宽测试")}</h2>
          <p className="text-sm font-normal text-default-500">
            {t(
              "从「{name}」向目标服务器发起一次性 iperf3 测试（托管二进制；目标机防火墙受保护时临时规则只放行本机 IP，未受保护时随机端口在短窗口内对公网开放、须确认后发起，测后自动回收）。结果不计入用户/服务器流量额度。",
              { name: node.name },
            )}
          </p>
        </ModalHeader>
        <ModalBody className="space-y-4">
          {loading && !meta ? (
            <div className="flex items-center gap-2 text-sm text-default-500">
              <Spinner size="sm" /> {t("加载中…")}
            </div>
          ) : (
            <>
              {sourceMeta && !sourceMeta.eligible && (
                <Alert
                  color="danger"
                  description={sourceMeta.reason}
                  variant="flat"
                />
              )}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div className="col-span-2 space-y-1 sm:col-span-3">
                  <p className="text-xs text-default-500">{t("目标服务器")}</p>
                  <Select
                    aria-label={t("目标服务器")}
                    className="w-full"
                    disabledKeys={targets
                      .filter((n) => !n.eligible)
                      .map((n) => String(n.id))}
                    placeholder={t("选择目标服务器")}
                    selectedKeys={targetId ? [targetId] : []}
                    variant="bordered"
                    onSelectionChange={(keys) => {
                      const selected = Array.from(keys)[0] as
                        | string
                        | undefined;
                      setTargetId(selected || "");
                      setConfirmUnprotected(false);
                    }}
                  >
                    {targets.map((n) => (
                      <SelectItem key={String(n.id)}>
                        {n.eligible
                          ? `${n.name}（v${n.version || "?"}）`
                          : `${n.name} — ${n.reason}`}
                      </SelectItem>
                    ))}
                  </Select>
                </div>
                {select(
                  t("方向"),
                  direction,
                  (v) => setDirection(v as "upload" | "download"),
                  [
                    ["upload", t("上行（本机 → 目标）")],
                    ["download", t("下行（目标 → 本机）")],
                  ],
                )}
                {select(
                  t("协议"),
                  protocol,
                  (v) => setProtocol(v as "tcp" | "udp"),
                  [
                    ["tcp", "TCP"],
                    ["udp", "UDP"],
                  ],
                )}
                {select(t("时长"), durationSecs, setDurationSecs, [
                  ["5", "5 秒"],
                  ["10", "10 秒"],
                  ["15", "15 秒"],
                  ["30", "30 秒"],
                ])}
                {select(t("并行流"), parallel, setParallel, [
                  ["1", "1"],
                  ["2", "2"],
                  ["4", "4"],
                  ["8", "8"],
                ])}
                {select(
                  t("IP 版本"),
                  ipVersion,
                  (v) => setIpVersion(v as "auto" | "ipv4" | "ipv6"),
                  [
                    ["auto", t("双栈自动")],
                    ["ipv4", t("仅 IPv4")],
                    ["ipv6", t("仅 IPv6")],
                  ],
                  [
                    ...(targetMeta && !targetMeta.hasIpv4 ? ["ipv4"] : []),
                    ...(targetMeta && !targetMeta.hasIpv6 ? ["ipv6"] : []),
                  ],
                )}
                {protocol === "udp" && (
                  <div className="space-y-1">
                    <p className="text-xs text-default-500">
                      {t("UDP 目标带宽（Mbps）")}
                    </p>
                    <Input
                      aria-label={t("UDP 目标带宽（Mbps）")}
                      isInvalid={!udpValid}
                      max={10000}
                      min={1}
                      type="number"
                      value={udpMbps}
                      variant="bordered"
                      onChange={(e) => setUdpMbps(e.target.value)}
                    />
                  </div>
                )}
              </div>
              <Alert
                color="warning"
                description={
                  protocol === "udp"
                    ? t(
                        "流量提醒：UDP 将按 {mbps} Mbps 打满 {secs} 秒，两端各产生约 {gb} GB 流量（计入云厂商流量计费，不计入面板额度）。",
                        {
                          mbps: udpValid ? udpMbpsNum : "?",
                          secs: durationSecs,
                          gb: udpValid
                            ? ((udpMbpsNum * Number(durationSecs)) / 8000).toFixed(2)
                            : "?",
                        },
                      )
                    : t(
                        "流量提醒：TCP 测试会尽量打满两端带宽 {secs} 秒，可能产生数 GB 流量并短暂影响线上业务（计入云厂商流量计费，不计入面板额度）。建议低峰期测试。",
                        { secs: durationSecs },
                      )
                }
                variant="flat"
              />
              {targetMeta && targetBlocked && (
                <Alert
                  color="danger"
                  description={targetMeta.firewallWarning}
                  variant="flat"
                />
              )}
              {targetMeta && targetUnprotected && (
                <div className="space-y-2">
                  <Alert
                    color="danger"
                    description={t(
                      "目标机防火墙未保护本次测试：{warning}。随机一次性端口在短窗口内对公网开放（单客户端、时长/速率有上限），任何人抢先连接都可能占用本次测试。",
                      { warning: targetMeta.firewallWarning },
                    )}
                    variant="flat"
                  />
                  <Checkbox
                    isSelected={confirmUnprotected}
                    onValueChange={setConfirmUnprotected}
                  >
                    {t("我确认在目标机未受防火墙保护的情况下发起测试")}
                  </Checkbox>
                </div>
              )}
              {busyTask && (
                <Alert
                  color="warning"
                  description={t(
                    "任务 #{id} 正在进行（{src} → {tgt}，{status}），同一台服务器同时只能测一次。",
                    {
                      id: busyTask.id,
                      src: busyTask.sourceName,
                      tgt: busyTask.targetName,
                      status: STATUS_LABEL[busyTask.status] ?? busyTask.status,
                    },
                  )}
                  variant="flat"
                />
              )}
              <div className="flex justify-end">
                <Button
                  color="primary"
                  isDisabled={!canStart}
                  isLoading={starting}
                  onPress={() => void start()}
                >
                  {t("开始测试")}
                </Button>
              </div>

              <div className="space-y-2">
                <p className="text-sm font-semibold">{t("测试历史")}</p>
                {tasks.length === 0 ? (
                  <p className="text-sm text-default-500">
                    {t("暂无带宽测试记录")}
                  </p>
                ) : (
                  tasks.map((task) => (
                    <div
                      key={task.id}
                      className="space-y-1 rounded-lg border border-default-200 p-3 text-sm"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">
                          {task.sourceName} → {task.targetName}
                        </span>
                        <Chip
                          color={
                            task.status === "done"
                              ? "success"
                              : ACTIVE.includes(task.status)
                                ? "warning"
                                : "danger"
                          }
                          size="sm"
                          variant="flat"
                        >
                          {STATUS_LABEL[task.status] ?? task.status}
                          {task.cancelRequested &&
                          ACTIVE.includes(task.status)
                            ? t("（取消中）")
                            : ""}
                        </Chip>
                        <span className="text-xs text-default-500">
                          {task.direction === "upload" ? t("上行") : t("下行")}{" "}
                          {task.protocol.toUpperCase()} · {task.durationSecs}s
                          · {t("并行")} {task.parallel}
                          {task.protocol === "udp"
                            ? ` · ${task.udpBandwidthMbps} Mbps`
                            : ""}{" "}
                          · {task.ipVersion}
                        </span>
                        {ACTIVE.includes(task.status) && (
                          <Button
                            className="ml-auto"
                            color="danger"
                            size="sm"
                            variant="flat"
                            onPress={() => void cancel(task)}
                          >
                            {t("取消")}
                          </Button>
                        )}
                      </div>
                      {task.status === "done" && (
                        <p className="tabular-nums">
                          {task.upMbps != null &&
                            `${t("上行")} ${formatMbps(task.upMbps)}`}
                          {task.downMbps != null &&
                            `${t("下行")} ${formatMbps(task.downMbps)}`}
                          <span className="text-default-500">
                            {" "}
                            （{t("发送端")} {formatMbps(task.sentMbps)}）
                            {task.retransmits != null &&
                              ` · ${t("重传")} ${task.retransmits}`}
                            {task.jitterMs != null &&
                              ` · ${t("抖动")} ${task.jitterMs.toFixed(2)} ms`}
                            {task.lostPercent != null &&
                              ` · ${t("丢包")} ${task.lostPercent.toFixed(2)}%`}
                          </span>
                        </p>
                      )}
                      {task.error && (
                        <p className="break-all text-xs text-danger">
                          {task.error}
                        </p>
                      )}
                      {task.warning && (
                        <p className="break-all text-xs text-warning-600 dark:text-warning-400">
                          {task.warning}
                        </p>
                      )}
                      <p className="text-xs text-default-400">
                        #{task.id} · {formatTime(task.createdTime)}
                        {task.createdByName
                          ? ` · ${t("发起人")} ${task.createdByName}`
                          : ""}
                      </p>
                    </div>
                  ))
                )}
              </div>
            </>
          )}
        </ModalBody>
        <ModalFooter>
          <Button color="default" variant="flat" onPress={onClose}>
            {t("关闭")}
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}
