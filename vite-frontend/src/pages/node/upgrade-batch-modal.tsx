import { useCallback, useEffect, useRef, useState } from "react";
import toast from "react-hot-toast";

import {
  cancelUpgradeBatch,
  continueUpgradeBatch,
  createUpgradeBatch,
  getNodeReleases,
  getUpgradeBatchStatus,
  previewUpgradeBatch,
  retryUpgradeBatchFailed,
  type ReleaseChannel,
  type UpgradeBatch,
  type UpgradeBatchItem,
  type UpgradeBatchPlan,
} from "@/api";
import { useI18n } from "@/i18n";
import { Alert } from "@/shadcn-bridge/heroui/alert";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Chip } from "@/shadcn-bridge/heroui/chip";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import { Progress } from "@/shadcn-bridge/heroui/progress";
import { Spinner } from "@/shadcn-bridge/heroui/spinner";
import { ReleaseVersionPicker } from "@/pages/node/agent-modals";

const ACTIVE_STATUSES = ["running", "paused_panel_failed", "cancelling"];

type ReleaseItem = {
  version: string;
  name: string;
  publishedAt: string;
  prerelease: boolean;
  channel: ReleaseChannel;
};

export interface UpgradeBatchModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/**
 * Upgrade-all agent batch: plan preview (panel-machine
 * identification, exclusions, downgrade refusal), then the live
 * batch view with per-node states, pause continue/abort, cancel
 * and retry-failed. Status is polled while the modal is open;
 * the backend also broadcasts `upgrade_batch` to admins.
 */
export function UpgradeBatchModal({ open, onOpenChange }: UpgradeBatchModalProps) {
  const { t } = useI18n();
  const [batch, setBatch] = useState<UpgradeBatch | null>(null);
  const [plan, setPlan] = useState<UpgradeBatchPlan | null>(null);
  const [showPlan, setShowPlan] = useState(true);
  const [loading, setLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [channel, setChannel] = useState<ReleaseChannel>("stable");
  const [channelTouched, setChannelTouched] = useState(false);
  const [selectedVersion, setSelectedVersion] = useState("");
  const [releases, setReleases] = useState<ReleaseItem[]>([]);
  const [releasesLoading, setReleasesLoading] = useState(false);
  const planSeq = useRef(0);

  const loadPlan = useCallback(
    async (version: string, nextChannel?: ReleaseChannel) => {
      const seq = ++planSeq.current;
      try {
        const res = await previewUpgradeBatch(version || undefined, nextChannel);

        if (seq !== planSeq.current) return;
        if (res.code === 0 && res.data) {
          setPlan(res.data);
          if (!channelTouched && res.data.channel) {
            setChannel(res.data.channel);
          }
        } else {
          toast.error(res.msg || t("获取升级计划失败"));
        }
      } catch {
        if (seq === planSeq.current) toast.error(t("获取升级计划失败"));
      }
    },
    [channelTouched, t],
  );

  const loadReleases = useCallback(async (nextChannel: ReleaseChannel) => {
    setReleasesLoading(true);
    try {
      const res = await getNodeReleases(nextChannel);

      if (res.code === 0 && res.data) {
        setReleases(
          res.data.map((r) => ({
            version: r.version,
            name: r.name,
            publishedAt: r.publishedAt,
            prerelease: r.prerelease,
            channel: nextChannel,
          })),
        );
      }
    } catch {
      // Version list is optional: empty selection = panel version.
    } finally {
      setReleasesLoading(false);
    }
  }, []);

  const refreshBatch = useCallback(async () => {
    try {
      const res = await getUpgradeBatchStatus();

      if (res.code === 0 && res.data) {
        setBatch(res.data.batch);
        return res.data.batch;
      }
    } catch {
      // Keep the last known state; polling retries.
    }
    return null;
  }, []);

  // On open: show the active/latest batch when there is one,
  // otherwise the plan for a new batch.
  useEffect(() => {
    if (!open) return;
    setLoading(true);
    setSelectedVersion("");
    setChannelTouched(false);
    void (async () => {
      const current = await refreshBatch();

      if (current && ACTIVE_STATUSES.includes(current.status)) {
        setShowPlan(false);
      } else {
        setShowPlan(true);
        await loadPlan("");
      }
      setLoading(false);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  useEffect(() => {
    if (open && showPlan) void loadReleases(channel);
  }, [open, showPlan, channel, loadReleases]);

  // Re-preview when the target selection changes.
  useEffect(() => {
    if (!open || !showPlan || loading) return;
    const timer = window.setTimeout(() => {
      void loadPlan(selectedVersion, channelTouched ? channel : undefined);
    }, 250);

    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, channel, showPlan]);

  // Poll while a batch is active.
  const batchActive = batch !== null && ACTIVE_STATUSES.includes(batch.status);

  useEffect(() => {
    if (!open || !batchActive) return;
    const timer = window.setInterval(() => void refreshBatch(), 2500);

    return () => window.clearInterval(timer);
  }, [open, batchActive, refreshBatch]);

  const handleChangeChannel = (next: ReleaseChannel) => {
    setChannelTouched(true);
    setChannel(next);
    setSelectedVersion("");
  };

  const runAction = async (action: () => Promise<{ code: number; msg?: string; data?: UpgradeBatch }>) => {
    setActionLoading(true);
    try {
      const res = await action();

      if (res.code === 0 && res.data) {
        setBatch(res.data);
        setShowPlan(false);
      } else {
        toast.error(res.msg || t("操作失败"));
        await refreshBatch();
      }
    } catch {
      toast.error(t("网络错误，请重试"));
    } finally {
      setActionLoading(false);
    }
  };

  const handleStart = () =>
    runAction(() =>
      createUpgradeBatch(selectedVersion || undefined, channelTouched ? channel : undefined),
    );

  const itemStatusLabel = (item: UpgradeBatchItem) => {
    switch (item.status) {
      case "waiting":
        return t("等待");
      case "downloading":
        return t("下载中");
      case "restarting":
        return t("重启确认中");
      case "done":
        return t("已确认新版");
      case "failed":
        return t("失败");
      case "skipped":
        return t("跳过");
      case "cancelled":
        return t("已取消");
    }
  };

  const itemStatusColor = (item: UpgradeBatchItem) => {
    switch (item.status) {
      case "done":
        return "success" as const;
      case "failed":
        return "danger" as const;
      case "downloading":
      case "restarting":
        return "primary" as const;
      case "skipped":
      case "cancelled":
        return "default" as const;
      default:
        return "warning" as const;
    }
  };

  const renderItems = (items: UpgradeBatchItem[], targetVersion: string) => (
    <ul className="divide-y divide-divider/60 rounded-lg border border-divider/80">
      {items.map((item) => (
        <li
          key={item.nodeId}
          className={`flex items-start justify-between gap-3 px-3 py-2 ${
            item.counted ? "" : "opacity-60"
          }`}
        >
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="truncate text-sm font-medium">{item.name}</span>
              {item.isPanel && (
                <Chip color="secondary" size="sm" variant="flat">
                  {t("面板机")}
                </Chip>
              )}
              <span className="text-xs tabular-nums text-default-400">
                {item.fromVersion ? `v${item.fromVersion}` : t("版本未知")}
                {" → "}v{targetVersion}
                {item.attempts > 1 &&
                  ` · ${t("第 {count} 次", { count: item.attempts })}`}
              </span>
            </div>
            {(item.reason || item.message) && (
              <p className="mt-0.5 break-words text-xs text-default-500">
                {item.reason || item.message}
              </p>
            )}
          </div>
          <Chip
            className="shrink-0"
            color={itemStatusColor(item)}
            size="sm"
            variant="flat"
          >
            {itemStatusLabel(item)}
          </Chip>
        </li>
      ))}
    </ul>
  );

  const renderCounts = (counts: UpgradeBatch["counts"]) => (
    <p className="text-xs tabular-nums text-default-500">
      {t(
        "共 {total} 台计入进度：等待 {waiting} · 进行中 {active} · 已确认 {done} · 失败 {failed} · 跳过 {skipped} · 已取消 {cancelled}",
        {
          total: counts.total,
          waiting: counts.waiting,
          active: counts.downloading + counts.restarting,
          done: counts.done,
          failed: counts.failed,
          skipped: counts.skipped,
          cancelled: counts.cancelled,
        },
      )}
      {counts.excluded > 0 &&
        ` · ${t("无 agent 不计数 {count} 台", { count: counts.excluded })}`}
    </p>
  );

  const batchStatusLabel = (status: UpgradeBatch["status"]) => {
    switch (status) {
      case "running":
        return t("升级进行中");
      case "paused_panel_failed":
        return t("已暂停：面板机 agent 升级失败");
      case "cancelling":
        return t("取消中（等当前台终态）");
      case "completed":
        return t("全部完成");
      case "completed_with_failures":
        return t("完成（有失败）");
      case "cancelled":
        return t("已取消");
      case "interrupted":
        return t("面板重启，批次中断");
    }
  };

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={open}
      placement="center"
      scrollBehavior="inside"
      size="lg"
      onOpenChange={onOpenChange}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col gap-1">
              <h2 className="text-lg font-semibold">
                {t("一键升级全部 agent")}
              </h2>
              <p className="text-xs font-normal text-default-500">
                {t(
                  "顺序逐台升级，面板机 agent 优先；每台以重连上报目标版本为准确认完成",
                )}
              </p>
            </ModalHeader>
            <ModalBody>
              {loading ? (
                <div className="flex justify-center py-10">
                  <Spinner size="lg" />
                </div>
              ) : showPlan && plan ? (
                <div className="space-y-4">
                  <ReleaseVersionPicker
                    emptyHint={t("未选择版本，将使用面板同版 v{version}", {
                      version: plan.panelVersion,
                    })}
                    emptyPlaceholder={t("留空则使用面板同版 v{version}", {
                      version: plan.panelVersion,
                    })}
                    onChangeChannel={handleChangeChannel}
                    releaseChannel={channel}
                    releases={releases}
                    releasesLoading={releasesLoading}
                    selectedVersion={selectedVersion}
                    setSelectedVersion={setSelectedVersion}
                  />
                  {plan.warning && (
                    <Alert color="warning" description={plan.warning} variant="flat" />
                  )}
                  <Alert
                    color={plan.panelNodeId ? "success" : "warning"}
                    description={plan.panelIdentification}
                    variant="flat"
                  />
                  {plan.downgradeNodes.length > 0 && (
                    <Alert
                      color="danger"
                      description={t(
                        "目标版本低于 {count} 台服务器的当前版本（{names}），降级目标整批拒绝，请改选不低于现网最高版本的目标",
                        {
                          count: plan.downgradeNodes.length,
                          names: plan.downgradeNodes
                            .map((n) => `${n.name} v${n.currentVersion}`)
                            .join("、"),
                        },
                      )}
                      variant="flat"
                    />
                  )}
                  {plan.activeBatchId != null && (
                    <Alert
                      color="warning"
                      description={t("已有升级批次 #{id} 运行中，不能并发创建", {
                        id: plan.activeBatchId,
                      })}
                      variant="flat"
                    />
                  )}
                  {plan.singleUpgradeInflight && (
                    <Alert
                      color="warning"
                      description={t("有单节点/批量升级正在进行中，请等其结束")}
                      variant="flat"
                    />
                  )}
                  {renderCounts(plan.counts)}
                  {renderItems(plan.items, plan.targetVersion)}
                </div>
              ) : batch ? (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Chip
                      color={
                        batch.status === "paused_panel_failed"
                          ? "danger"
                          : batch.status === "completed"
                            ? "success"
                            : batchActive
                              ? "primary"
                              : "warning"
                      }
                      size="sm"
                      variant="flat"
                    >
                      {batchStatusLabel(batch.status)}
                    </Chip>
                    <span className="text-xs tabular-nums text-default-500">
                      {t("批次 #{id} · 目标 v{version} · 面板 v{panel}", {
                        id: batch.id,
                        version: batch.targetVersion,
                        panel: batch.panelVersion,
                      })}
                    </span>
                  </div>
                  <Progress
                    aria-label={t("批次总进度")}
                    color={batch.counts.failed > 0 ? "warning" : "primary"}
                    showValueLabel
                    value={batch.progressPercent}
                  />
                  {renderCounts(batch.counts)}
                  <Alert
                    color={batch.panelNodeId ? "success" : "warning"}
                    description={batch.panelIdentification}
                    variant="flat"
                  />
                  {batch.note && (
                    <Alert color="warning" description={batch.note} variant="flat" />
                  )}
                  {batch.status === "paused_panel_failed" && (
                    <Alert
                      color="danger"
                      description={t(
                        "面板机 agent 升级失败/超时，整批已暂停。确认面板与该 agent 状态后，可继续升级其余服务器，或中止批次（未开始的将取消）",
                      )}
                      variant="flat"
                    />
                  )}
                  {renderItems(batch.items, batch.targetVersion)}
                </div>
              ) : (
                <p className="py-6 text-center text-sm text-default-500">
                  {t("暂无升级批次")}
                </p>
              )}
            </ModalBody>
            <ModalFooter className="flex-wrap">
              <Button variant="light" onPress={onClose}>
                {t("关闭")}
              </Button>
              {showPlan && plan ? (
                <>
                  {batch && !batchActive && (
                    <Button
                      variant="flat"
                      onPress={() => setShowPlan(false)}
                    >
                      {t("查看上一批次")}
                    </Button>
                  )}
                  <Button
                    color="warning"
                    isDisabled={
                      !plan.canStart ||
                      plan.activeBatchId != null ||
                      plan.singleUpgradeInflight
                    }
                    isLoading={actionLoading}
                    onPress={handleStart}
                  >
                    {t("开始升级（{count} 台）", { count: plan.counts.waiting })}
                  </Button>
                </>
              ) : batch ? (
                <>
                  {!batchActive && (
                    <Button
                      variant="flat"
                      onPress={() => {
                        setShowPlan(true);
                        void loadPlan(selectedVersion);
                      }}
                    >
                      {t("新建批次")}
                    </Button>
                  )}
                  {!batchActive && batch.counts.failed > 0 && (
                    <Button
                      color="primary"
                      isLoading={actionLoading}
                      onPress={() =>
                        runAction(() => retryUpgradeBatchFailed(batch.id))
                      }
                    >
                      {t("只重试失败（{count} 台）", {
                        count: batch.counts.failed,
                      })}
                    </Button>
                  )}
                  {batch.status === "paused_panel_failed" && (
                    <>
                      <Button
                        color="danger"
                        isLoading={actionLoading}
                        variant="flat"
                        onPress={() => {
                          if (
                            window.confirm(
                              t("中止批次？未开始的服务器将取消升级"),
                            )
                          ) {
                            void runAction(() => cancelUpgradeBatch(batch.id));
                          }
                        }}
                      >
                        {t("中止批次")}
                      </Button>
                      <Button
                        color="warning"
                        isLoading={actionLoading}
                        onPress={() =>
                          runAction(() => continueUpgradeBatch(batch.id))
                        }
                      >
                        {t("继续升级其余")}
                      </Button>
                    </>
                  )}
                  {(batch.status === "running" ||
                    batch.status === "cancelling") && (
                    <Button
                      color="danger"
                      isDisabled={batch.status === "cancelling"}
                      isLoading={actionLoading}
                      variant="flat"
                      onPress={() => {
                        if (
                          window.confirm(
                            t(
                              "取消批次？未开始的服务器将取消，正在升级的等其终态",
                            ),
                          )
                        ) {
                          void runAction(() => cancelUpgradeBatch(batch.id));
                        }
                      }}
                    >
                      {batch.status === "cancelling"
                        ? t("取消中")
                        : t("取消批次")}
                    </Button>
                  )}
                </>
              ) : null}
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
