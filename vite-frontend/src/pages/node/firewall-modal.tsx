import type {
  FirewallConfig,
  FirewallLocalForward,
  FirewallRule,
  NodeFirewallApiData,
} from "@/api/types";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import toast from "react-hot-toast";
import {
  ArrowDown,
  ArrowUp,
  Check,
  Code2,
  Copy,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";

import {
  applyNodeFirewall,
  confirmNodeFirewall,
  getNodeFirewall,
  previewNodeFirewall,
  rollbackNodeFirewall,
  takeoverExternalFirewall,
} from "@/api";
import { Alert } from "@/shadcn-bridge/heroui/alert";
import { Button } from "@/shadcn-bridge/heroui/button";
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
import { Switch } from "@/shadcn-bridge/heroui/switch";
import { copyWithToast } from "@/utils/clipboard";

interface FirewallNode {
  id: number;
  name: string;
}

const DEFAULT_CONFIG: FirewallConfig = {
  enabled: false,
  inputPolicy: "drop",
  forwardPolicy: "drop",
  allowIcmp: true,
  autoAllowInbounds: true,
  autoAllowForwards: true,
  mssClamp: 1420,
  dockerMode: "off",
  customInterfaces: [],
  rules: [],
  localForwards: [],
};

const mkId = (prefix: string) =>
  `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

const parseCsv = (raw: string): string[] =>
  raw
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

export function NodeFirewallModal({
  node,
  onClose,
}: {
  node: FirewallNode | null;
  onClose: () => void;
}) {
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [data, setData] = useState<NodeFirewallApiData | null>(null);
  const [cfg, setCfg] = useState<FirewallConfig>(DEFAULT_CONFIG);
  const [customIfacesText, setCustomIfacesText] = useState("");
  const [mssText, setMssText] = useState("1420");
  const [sourcesTextMap, setSourcesTextMap] = useState<Record<string, string>>(
    {},
  );
  const [lfSourcesTextMap, setLfSourcesTextMap] = useState<
    Record<string, string>
  >({});

  // Confirmation rollback countdown state
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [rollbackAtMs, setRollbackAtMs] = useState<number | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Preview state
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewScript, setPreviewScript] = useState("");
  const [previewSshCovered, setPreviewSshCovered] = useState(true);

  // Takeover confirmation guard
  const [takeoverArm, setTakeoverArm] = useState<"ufw" | "firewalld" | null>(
    null,
  );

  const generation = useRef(0);

  const hydrateConfig = useCallback((c: FirewallConfig) => {
    const normalized: FirewallConfig = {
      ...DEFAULT_CONFIG,
      ...c,
      customInterfaces: c.customInterfaces ?? [],
      rules: (c.rules ?? []).map((r, i) => ({
        ...r,
        id: r.id || `rule_${i}_${Date.now().toString(36)}`,
        sources: r.sources ?? [],
        sourceNodeIds: r.sourceNodeIds ?? [],
      })),
      localForwards: (c.localForwards ?? []).map((lf, i) => ({
        ...lf,
        id: lf.id || `lf_${i}_${Date.now().toString(36)}`,
        sources: lf.sources ?? [],
        sourceNodeIds: lf.sourceNodeIds ?? [],
      })),
    };
    setCfg(normalized);
    setCustomIfacesText(normalized.customInterfaces.join(", "));
    setMssText(String(normalized.mssClamp ?? 1420));
    const rm: Record<string, string> = {};
    for (const r of normalized.rules) {
      rm[r.id] = (r.sources ?? []).join(", ");
    }
    setSourcesTextMap(rm);
    const lfm: Record<string, string> = {};
    for (const lf of normalized.localForwards) {
      lfm[lf.id] = (lf.sources ?? []).join(", ");
    }
    setLfSourcesTextMap(lfm);
  }, []);

  const fetchStatus = useCallback(
    async (nodeId: number, silent = false) => {
      const cur = ++generation.current;
      if (!silent) setLoading(true);
      try {
        const res = await getNodeFirewall(nodeId);
        if (generation.current !== cur) return;
        if (res.code !== 0 || !res.data) {
          toast.error(res.msg || "读取防火墙配置失败");
          return;
        }
        setData(res.data);
        const activeCfg = res.data.pendingConfig ?? res.data.config;
        hydrateConfig(activeCfg ?? DEFAULT_CONFIG);
        setPreviewScript(res.data.previewScript ?? "");
        const probe = res.data.probe;
        if (probe?.pendingConfirm && probe.confirmToken && probe.rollbackAtMs) {
          setPendingToken(probe.confirmToken);
          setRollbackAtMs(probe.rollbackAtMs);
        } else {
          setPendingToken(null);
          setRollbackAtMs(null);
        }
      } catch {
        if (generation.current === cur) {
          toast.error("读取防火墙状态失败");
        }
      } finally {
        if (generation.current === cur) setLoading(false);
      }
    },
    [hydrateConfig],
  );

  useEffect(() => {
    setData(null);
    setPendingToken(null);
    setRollbackAtMs(null);
    setPreviewOpen(false);
    setTakeoverArm(null);
    if (!node) return;
    void fetchStatus(node.id);
    return () => {
      generation.current++;
    };
  }, [node?.id, fetchStatus]);

  // Countdown tick while pending confirmation
  useEffect(() => {
    if (!pendingToken || !rollbackAtMs || !node) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      const t = Date.now();
      setNowMs(t);
      if (t >= rollbackAtMs + 1500) {
        window.clearInterval(timer);
        setPendingToken(null);
        setRollbackAtMs(null);
        toast("确认倒计时已结束，正在同步节点回滚状态…");
        void fetchStatus(node.id, true);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [pendingToken, rollbackAtMs, node, fetchStatus]);

  const remainingSecs = useMemo(() => {
    if (!rollbackAtMs) return 0;
    return Math.max(0, Math.ceil((rollbackAtMs - nowMs) / 1000));
  }, [rollbackAtMs, nowMs]);

  const probe = data?.probe ?? null;
  const sshPorts = probe?.sshPorts?.length ? probe.sshPorts : [22];
  const sourceNodes = data?.sourceNodes ?? [];
  const managedPorts = data?.managedPorts ?? [];

  const buildPayloadConfig = (): FirewallConfig => {
    const mssParsed = Number(mssText.trim());
    const mssClamp =
      Number.isFinite(mssParsed) && mssParsed >= 0 && mssParsed <= 1460
        ? Math.floor(mssParsed)
        : 1420;
    return {
      ...cfg,
      mssClamp,
      customInterfaces: parseCsv(customIfacesText),
      rules: cfg.rules.map((r) => ({
        ...r,
        sources: parseCsv(sourcesTextMap[r.id] ?? r.sources.join(", ")),
      })),
      localForwards: cfg.localForwards.map((lf) => ({
        ...lf,
        sources: parseCsv(lfSourcesTextMap[lf.id] ?? lf.sources.join(", ")),
      })),
    };
  };

  // When toggling firewall ON for the first time with 0 rules, auto-insert detected SSH rule
  const handleToggleEnabled = (checked: boolean) => {
    setCfg((prev) => {
      let nextRules = prev.rules;
      let nextDockerMode = prev.dockerMode;
      if (checked && prev.rules.length === 0) {
        const sshRule: FirewallRule = {
          id: mkId("ssh"),
          name: "SSH 管理端口",
          enabled: true,
          action: "accept",
          protocol: "tcp",
          port: sshPorts.join(","),
          sources: [],
          sourceNodeIds: [],
          rateLimit: { count: 10, unit: "minute", burst: 5 },
        };
        nextRules = [sshRule];
        setSourcesTextMap((m) => ({ ...m, [sshRule.id]: "" }));
        toast.success(`已自动添加检测到的 SSH 端口（${sshPorts.join(", ")}）放行规则`);
      }
      if (checked && prev.dockerMode === "off" && probe?.dockerInstalled) {
        nextDockerMode = "standard";
        toast("检测到 Docker，已自动选择「标准放行」模式");
      }
      return {
        ...prev,
        enabled: checked,
        rules: nextRules,
        dockerMode: nextDockerMode,
      };
    });
  };

  const addRule = (partial?: Partial<FirewallRule>) => {
    const id = mkId("rule");
    const rule: FirewallRule = {
      id,
      name: "",
      enabled: true,
      action: "accept",
      protocol: "tcp",
      port: "",
      sources: [],
      sourceNodeIds: [],
      rateLimit: null,
      ...partial,
    };
    setCfg((prev) => ({ ...prev, rules: [...prev.rules, rule] }));
    setSourcesTextMap((m) => ({
      ...m,
      [id]: (rule.sources ?? []).join(", "),
    }));
  };

  const updateRule = (id: string, patch: Partial<FirewallRule>) => {
    setCfg((prev) => ({
      ...prev,
      rules: prev.rules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    }));
  };

  const moveRule = (index: number, delta: -1 | 1) => {
    setCfg((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.rules.length) return prev;
      const next = [...prev.rules];
      [next[index], next[target]] = [next[target], next[index]];
      return { ...prev, rules: next };
    });
  };

  const removeRule = (id: string) => {
    setCfg((prev) => ({
      ...prev,
      rules: prev.rules.filter((r) => r.id !== id),
    }));
  };

  const toggleRuleSourceNode = (ruleId: string, sourceNodeId: number) => {
    setCfg((prev) => ({
      ...prev,
      rules: prev.rules.map((r) => {
        if (r.id !== ruleId) return r;
        const exists = r.sourceNodeIds.includes(sourceNodeId);
        return {
          ...r,
          sourceNodeIds: exists
            ? r.sourceNodeIds.filter((x) => x !== sourceNodeId)
            : [...r.sourceNodeIds, sourceNodeId],
        };
      }),
    }));
  };

  const addLocalForward = () => {
    const id = mkId("lf");
    const lf: FirewallLocalForward = {
      id,
      name: "",
      enabled: true,
      protocol: "tcp",
      inPort: 8443,
      toPort: 443,
      sources: [],
      sourceNodeIds: [],
    };
    setCfg((prev) => ({
      ...prev,
      localForwards: [...prev.localForwards, lf],
    }));
    setLfSourcesTextMap((m) => ({ ...m, [id]: "" }));
  };

  const updateLocalForward = (
    id: string,
    patch: Partial<FirewallLocalForward>,
  ) => {
    setCfg((prev) => ({
      ...prev,
      localForwards: prev.localForwards.map((lf) =>
        lf.id === id ? { ...lf, ...patch } : lf,
      ),
    }));
  };

  const removeLocalForward = (id: string) => {
    setCfg((prev) => ({
      ...prev,
      localForwards: prev.localForwards.filter((lf) => lf.id !== id),
    }));
  };

  const handlePreview = async () => {
    if (!node) return;
    setPreviewLoading(true);
    try {
      const payload = buildPayloadConfig();
      const res = await previewNodeFirewall(node.id, payload, sshPorts);
      if (res.code !== 0 || !res.data) {
        toast.error(res.msg || "生成预览失败");
        return;
      }
      setPreviewScript(res.data.script);
      setPreviewSshCovered(res.data.sshCovered);
      setPreviewOpen(true);
    } catch {
      toast.error("请求预览失败");
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleApply = async () => {
    if (!node) return;
    setBusy(true);
    try {
      const payload = buildPayloadConfig();
      const res = await applyNodeFirewall(node.id, payload, {
        confirmTimeoutSecs: 60,
      });
      if (res.code !== 0 || !res.data) {
        toast.error(res.msg || "应用防火墙规则失败");
        return;
      }
      setPreviewScript(res.data.script ?? "");
      const apply = res.data.apply;
      if (apply.pendingConfirm && apply.confirmToken && apply.rollbackAtMs) {
        setPendingToken(apply.confirmToken);
        setRollbackAtMs(apply.rollbackAtMs);
        toast.success("规则已临时生效，请在 60 秒内确认保留！");
      } else {
        setPendingToken(null);
        setRollbackAtMs(null);
        toast.success(
          payload.enabled ? "防火墙规则已应用" : "宿主机防火墙已关闭并清理",
        );
        await fetchStatus(node.id, true);
      }
    } catch {
      toast.error("下发防火墙规则失败");
    } finally {
      setBusy(false);
    }
  };

  const handleConfirm = async () => {
    if (!node || !pendingToken) return;
    setBusy(true);
    try {
      const res = await confirmNodeFirewall(node.id, pendingToken);
      if (res.code !== 0) {
        toast.error(res.msg || "确认失败");
        return;
      }
      setPendingToken(null);
      setRollbackAtMs(null);
      toast.success("防火墙规则已确认并持久化（重启后自动恢复）");
      await fetchStatus(node.id, true);
    } catch {
      toast.error("确认请求失败");
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async () => {
    if (!node) return;
    setBusy(true);
    try {
      const res = await rollbackNodeFirewall(
        node.id,
        pendingToken ?? undefined,
      );
      if (res.code !== 0) {
        toast.error(res.msg || "回滚失败");
        return;
      }
      setPendingToken(null);
      setRollbackAtMs(null);
      toast.success("已回滚至上一次确认状态");
      await fetchStatus(node.id, true);
    } catch {
      toast.error("回滚请求失败");
    } finally {
      setBusy(false);
    }
  };

  const handleTakeover = async (target: "ufw" | "firewalld") => {
    if (!node) return;
    setBusy(true);
    try {
      const res = await takeoverExternalFirewall(node.id, target);
      if (res.code !== 0) {
        toast.error(res.msg || `停用 ${target} 失败`);
        return;
      }
      setTakeoverArm(null);
      toast.success(res.data?.message || `已停用 ${target}`);
      await fetchStatus(node.id, true);
    } catch {
      toast.error(`停用 ${target} 请求失败`);
    } finally {
      setBusy(false);
    }
  };

  const canTakeoverNow = Boolean(
    probe?.tableActive &&
      probe?.confirmed &&
      !pendingToken &&
      probe?.canTakeoverExternal,
  );

  return (
    <Modal
      isOpen={Boolean(node)}
      scrollBehavior="inside"
      size="4xl"
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <ModalContent>
        <ModalHeader className="flex items-center justify-between gap-2 pr-10">
          <div className="flex items-center gap-2 min-w-0">
            <Shield className="h-5 w-5 text-primary shrink-0" />
            <span className="truncate">
              宿主机防火墙 (nftables) · {node?.name}
            </span>
          </div>
          {node && (
            <Button
              isDisabled={loading || busy}
              size="sm"
              startContent={<RefreshCw className="h-3.5 w-3.5" />}
              variant="flat"
              onPress={() => void fetchStatus(node.id)}
            >
              刷新检测
            </Button>
          )}
        </ModalHeader>

        <ModalBody className="space-y-4">
          {loading && !data ? (
            <div className="flex items-center justify-center py-12">
              <Spinner label="正在探测节点防火墙环境..." />
            </div>
          ) : (
            <>
              {/* Live environment badges */}
              <div className="flex flex-wrap items-center gap-2">
                <Chip
                  color={
                    pendingToken
                      ? "warning"
                      : probe?.tableActive
                        ? "success"
                        : "default"
                  }
                  size="sm"
                  variant="flat"
                >
                  {pendingToken
                    ? `待确认（${remainingSecs}s 后自动回滚）`
                    : probe?.tableActive
                      ? "flyx_fw 运行中"
                      : "flyx_fw 未启用"}
                </Chip>
                {probe?.nftAvailable ? (
                  <Chip color="default" size="sm" variant="flat">
                    {probe.nftVersion || "nftables 可用"}
                  </Chip>
                ) : (
                  <Chip color="danger" size="sm" variant="flat">
                    {data?.online
                      ? "未检测到 nftables（或 Agent 版本过低）"
                      : "服务器离线"}
                  </Chip>
                )}
                <Chip color="primary" size="sm" variant="flat">
                  检测到 SSH 端口: {sshPorts.join(", ")}
                </Chip>
                {probe?.dockerInstalled && (
                  <Chip
                    color={probe.dockerActive ? "secondary" : "default"}
                    size="sm"
                    variant="flat"
                  >
                    Docker {probe.dockerActive ? "运行中" : "已安装"}
                    {probe.dockerInterfaces.length > 0
                      ? ` (${probe.dockerInterfaces.slice(0, 3).join(", ")}${probe.dockerInterfaces.length > 3 ? "…" : ""})`
                      : ""}
                  </Chip>
                )}
              </div>

              {data?.lastError && (
                <Alert
                  color="danger"
                  description={data.lastError}
                  title="最近错误"
                />
              )}

              {/* 60-second confirmation dead-man's switch banner */}
              {pendingToken && (
                <div className="rounded-xl border-2 border-warning bg-warning-50/70 dark:bg-warning-900/20 p-4 space-y-3">
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert className="h-5 w-5 text-warning shrink-0 mt-0.5" />
                    <div className="space-y-1 text-sm">
                      <p className="font-semibold text-warning-700 dark:text-warning-400">
                        防火墙规则已临时生效！请在 {remainingSecs}{" "}
                        秒内确认保留
                      </p>
                      <p className="text-xs text-default-600">
                        请立刻测试 SSH
                        与关键业务端口是否畅通。若超时未确认或失联，节点将自动回滚至上一次已确认的状态（新规则尚未写入磁盘）。
                      </p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      color="success"
                      isLoading={busy}
                      size="sm"
                      startContent={<Check className="h-4 w-4" />}
                      onPress={() => void handleConfirm()}
                    >
                      立即确认保留（持久化）
                    </Button>
                    <Button
                      color="danger"
                      isLoading={busy}
                      size="sm"
                      startContent={<RotateCcw className="h-4 w-4" />}
                      variant="flat"
                      onPress={() => void handleRollback()}
                    >
                      立即回滚
                    </Button>
                  </div>
                </div>
              )}

              {/* External firewall conflict warnings (UFW / firewalld / custom nft tables) */}
              {(probe?.ufwActive || probe?.firewalldActive) && (
                <div className="rounded-xl border border-warning/60 bg-warning-50/50 dark:bg-warning-900/15 p-3.5 space-y-2.5">
                  <div className="text-sm font-medium text-warning-700 dark:text-warning-400">
                    检测到外部防火墙正在运行：
                    {[
                      probe.ufwActive ? "UFW" : "",
                      probe.firewalldActive ? "firewalld" : "",
                    ]
                      .filter(Boolean)
                      .join(" / ")}
                  </div>
                  <p className="text-xs text-default-600">
                    Linux netfilter 会对多个防火墙表的过滤链取交集（两边都放行才通）。建议先在下方启用并确认
                    FLYX 防火墙规则，再点击安全接管停用外部防火墙，避免规则冲突或主机无防护窗口。
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    {probe.ufwActive && (
                      <>
                        {takeoverArm === "ufw" ? (
                          <div className="flex items-center gap-2">
                            <span className="text-xs text-danger font-medium">
                              确认停用并禁用 UFW 开机自启？
                            </span>
                            <Button
                              color="danger"
                              isLoading={busy}
                              size="sm"
                              onPress={() => void handleTakeover("ufw")}
                            >
                              确认停用 UFW
                            </Button>
                            <Button
                              size="sm"
                              variant="flat"
                              onPress={() => setTakeoverArm(null)}
                            >
                              取消
                            </Button>
                          </div>
                        ) : (
                          <Button
                            color="warning"
                            isDisabled={!canTakeoverNow || busy}
                            size="sm"
                            startContent={<ShieldCheck className="h-3.5 w-3.5" />}
                            variant="flat"
                            onPress={() => setTakeoverArm("ufw")}
                          >
                            {canTakeoverNow
                              ? "安全接管：停用 UFW"
                              : "请先启用并确认 FLYX 防火墙后再接管 UFW"}
                          </Button>
                        )}
                      </>
                    )}
                    {probe.firewalldActive && (
                      <>
                        {takeoverArm === "firewalld" ? (
                          <div className="flex items-center gap-2">
                            <span className="text-xs text-danger font-medium">
                              确认停用并禁用 firewalld？
                            </span>
                            <Button
                              color="danger"
                              isLoading={busy}
                              size="sm"
                              onPress={() => void handleTakeover("firewalld")}
                            >
                              确认停用 firewalld
                            </Button>
                            <Button
                              size="sm"
                              variant="flat"
                              onPress={() => setTakeoverArm(null)}
                            >
                              取消
                            </Button>
                          </div>
                        ) : (
                          <Button
                            color="warning"
                            isDisabled={!canTakeoverNow || busy}
                            size="sm"
                            startContent={<ShieldCheck className="h-3.5 w-3.5" />}
                            variant="flat"
                            onPress={() => setTakeoverArm("firewalld")}
                          >
                            {canTakeoverNow
                              ? "安全接管：停用 firewalld"
                              : "请先启用并确认 FLYX 防火墙后再接管 firewalld"}
                          </Button>
                        )}
                      </>
                    )}
                  </div>
                </div>
              )}

              {probe && probe.otherNftTables.length > 0 && (
                <div className="rounded-lg border border-default-200 bg-default-50 px-3 py-2 text-xs text-default-600">
                  检测到宿主机存在其他 nftables 表：
                  <span className="font-mono text-foreground ml-1">
                    {probe.otherNftTables.join(", ")}
                  </span>
                  （FLYX 仅管理独立表{" "}
                  <code className="font-mono">inet flyx_fw</code>
                  ，不会修改或删除您的自定义表，请注意 filter 链策略叠加）。
                </div>
              )}

              {/* Late-installed Docker warning */}
              {cfg.enabled &&
                cfg.dockerMode === "off" &&
                probe?.dockerInstalled && (
                  <div className="rounded-xl border border-secondary/50 bg-secondary-50/50 dark:bg-secondary-900/15 p-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs text-default-700">
                      <span className="font-semibold text-secondary">
                        检测到宿主机已安装 Docker
                      </span>
                      ，但当前 Docker 放行模式为「关闭」，容器出网或{" "}
                      <code className="font-mono">-p</code>{" "}
                      映射端口可能被默认转发策略拦截。
                    </div>
                    <Button
                      color="secondary"
                      size="sm"
                      variant="flat"
                      onPress={() =>
                        setCfg((p) => ({ ...p, dockerMode: "standard" }))
                      }
                    >
                      一键切换为「标准放行」
                    </Button>
                  </div>
                )}

              {/* Master enable & core policy */}
              <div className="rounded-xl border border-default-200 p-4 space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <p className="text-sm font-semibold">
                      启用 FLYX 宿主机防火墙（table inet flyx_fw）
                    </p>
                    <p className="text-xs text-default-500">
                      独立于转发与内核表，支持 IPv4/IPv6 双栈、SSH 防锁死校验与
                      60 秒失联自动回滚。
                    </p>
                  </div>
                  <Switch
                    isSelected={cfg.enabled}
                    onValueChange={handleToggleEnabled}
                  />
                </div>

                {cfg.enabled && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 pt-2 border-t border-default-100">
                    <Select
                      label="入站默认策略 (input)"
                      selectedKeys={[cfg.inputPolicy]}
                      size="sm"
                      onSelectionChange={(keys) => {
                        const v = Array.from(keys)[0] as "drop" | "accept";
                        if (v) setCfg((p) => ({ ...p, inputPolicy: v }));
                      }}
                    >
                      <SelectItem key="drop">默认拒绝 (drop · 推荐)</SelectItem>
                      <SelectItem key="accept">默认放行 (accept)</SelectItem>
                    </Select>

                    <Select
                      label="转发默认策略 (forward)"
                      selectedKeys={[cfg.forwardPolicy]}
                      size="sm"
                      onSelectionChange={(keys) => {
                        const v = Array.from(keys)[0] as "drop" | "accept";
                        if (v) setCfg((p) => ({ ...p, forwardPolicy: v }));
                      }}
                    >
                      <SelectItem key="drop">默认拒绝 (drop · 推荐)</SelectItem>
                      <SelectItem key="accept">默认放行 (accept)</SelectItem>
                    </Select>

                    <Select
                      label="Docker 网卡放行模式"
                      selectedKeys={[cfg.dockerMode]}
                      size="sm"
                      onSelectionChange={(keys) => {
                        const v = Array.from(keys)[0] as
                          | "off"
                          | "standard"
                          | "strict";
                        if (v) setCfg((p) => ({ ...p, dockerMode: v }));
                      }}
                    >
                      <SelectItem key="off">关闭（无 Docker）</SelectItem>
                      <SelectItem key="standard">
                        标准放行（docker0 / br-* 与 -p 端口）
                      </SelectItem>
                      <SelectItem key="strict">
                        严格模式（容器出网放行，-p 端口须配规则）
                      </SelectItem>
                    </Select>

                    <Input
                      description="DNAT 转发 TCP MSS 钳制（0 关闭，推荐 1420）"
                      label="DNAT MSS Clamp"
                      size="sm"
                      type="number"
                      value={mssText}
                      onChange={(e) => setMssText(e.target.value)}
                    />

                    <div className="sm:col-span-2">
                      <Input
                        description="逗号分隔（如 tailscale0, wg0），支持尾部 * 通配符"
                        label="信任网卡（自动放行入站与转发）"
                        placeholder="tailscale0, wg0"
                        size="sm"
                        value={customIfacesText}
                        onChange={(e) => setCustomIfacesText(e.target.value)}
                      />
                      {probe && probe.otherInterfaces.length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-1.5">
                          {probe.otherInterfaces.map((iface) => (
                            <button
                              key={iface}
                              className="text-[11px] px-2 py-0.5 rounded-full bg-default-100 hover:bg-primary/15 text-default-600 hover:text-primary transition-colors"
                              type="button"
                              onClick={() => {
                                const cur = parseCsv(customIfacesText);
                                if (!cur.includes(iface)) {
                                  setCustomIfacesText(
                                    [...cur, iface].join(", "),
                                  );
                                }
                              }}
                            >
                              + {iface}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {cfg.enabled && (
                  <div className="flex flex-wrap gap-x-6 gap-y-2 pt-2 border-t border-default-100">
                    <Switch
                      isSelected={cfg.allowIcmp}
                      size="sm"
                      onValueChange={(v) =>
                        setCfg((p) => ({ ...p, allowIcmp: v }))
                      }
                    >
                      <span className="text-xs">
                        允许 ICMP / Ping（IPv6 NDP 始终放行）
                      </span>
                    </Switch>
                    <Switch
                      isSelected={cfg.autoAllowInbounds}
                      size="sm"
                      onValueChange={(v) =>
                        setCfg((p) => ({ ...p, autoAllowInbounds: v }))
                      }
                    >
                      <span className="text-xs">
                        自动放行本节点入站 / 端口复用 / ACME 80（
                        {managedPorts.length} 项）
                      </span>
                    </Switch>
                    <Switch
                      isSelected={cfg.autoAllowForwards}
                      size="sm"
                      onValueChange={(v) =>
                        setCfg((p) => ({ ...p, autoAllowForwards: v }))
                      }
                    >
                      <span className="text-xs">自动放行 FLYX 转发 (DNAT)</span>
                    </Switch>
                  </div>
                )}

                {cfg.enabled &&
                  cfg.autoAllowInbounds &&
                  managedPorts.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {managedPorts.map((mp, idx) => (
                        <Chip
                          key={`${mp.protocol}-${mp.port}-${idx}`}
                          color="primary"
                          size="sm"
                          variant="flat"
                        >
                          {mp.port}/{mp.protocol} · {mp.source}
                        </Chip>
                      ))}
                    </div>
                  )}
              </div>

              {/* Custom Input Rules */}
              {cfg.enabled && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-sm font-semibold">
                        自定义入站规则（按顺序匹配）
                      </p>
                      <p className="text-xs text-default-500">
                        支持自定义端口/范围、来源 IP/CIDR、关联面板节点白名单与新建连接限流。
                      </p>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <Button
                        size="sm"
                        variant="flat"
                        onPress={() =>
                          addRule({
                            name: "SSH 限流",
                            action: "accept",
                            protocol: "tcp",
                            port: sshPorts.join(","),
                            rateLimit: { count: 10, unit: "minute", burst: 5 },
                          })
                        }
                      >
                        + SSH ({sshPorts.join(",")})
                      </Button>
                      <Button
                        size="sm"
                        variant="flat"
                        onPress={() =>
                          addRule({
                            name: "HTTP/HTTPS",
                            action: "accept",
                            protocol: "tcp",
                            port: "80,443",
                          })
                        }
                      >
                        + Web (80,443)
                      </Button>
                      <Button
                        color="primary"
                        size="sm"
                        startContent={<Plus className="h-3.5 w-3.5" />}
                        variant="flat"
                        onPress={() => addRule()}
                      >
                        添加规则
                      </Button>
                    </div>
                  </div>

                  {cfg.rules.length === 0 ? (
                    <div className="rounded-xl border border-dashed border-default-300 p-6 text-center text-xs text-default-500">
                      暂无自定义规则，点击上方按钮添加（默认拒绝模式下请务必保留
                      SSH 端口放行规则）。
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {cfg.rules.map((rule, idx) => (
                        <div
                          key={rule.id}
                          className={`rounded-xl border p-3 space-y-2.5 ${
                            rule.enabled
                              ? "border-default-200 bg-content1"
                              : "border-default-100 bg-default-50/50 opacity-70"
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2 flex-1 min-w-[200px]">
                              <Switch
                                isSelected={rule.enabled}
                                size="sm"
                                onValueChange={(v) =>
                                  updateRule(rule.id, { enabled: v })
                                }
                              />
                              <Input
                                aria-label="规则名称"
                                className="max-w-[220px]"
                                placeholder="备注（如 SSH / 落地端口）"
                                size="sm"
                                value={rule.name}
                                onChange={(e) =>
                                  updateRule(rule.id, { name: e.target.value })
                                }
                              />
                            </div>
                            <div className="flex items-center gap-1">
                              <Button
                                isIconOnly
                                aria-label="上移"
                                isDisabled={idx === 0}
                                size="sm"
                                variant="light"
                                onPress={() => moveRule(idx, -1)}
                              >
                                <ArrowUp className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                isIconOnly
                                aria-label="下移"
                                isDisabled={idx === cfg.rules.length - 1}
                                size="sm"
                                variant="light"
                                onPress={() => moveRule(idx, 1)}
                              >
                                <ArrowDown className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                isIconOnly
                                aria-label="删除"
                                color="danger"
                                size="sm"
                                variant="light"
                                onPress={() => removeRule(rule.id)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </div>

                          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                            <div className="sm:col-span-2">
                              <Select
                                aria-label="动作"
                                label="动作"
                                selectedKeys={[rule.action]}
                                size="sm"
                                onSelectionChange={(keys) => {
                                  const v = Array.from(keys)[0] as
                                    | "accept"
                                    | "drop";
                                  if (v) {
                                    updateRule(rule.id, {
                                      action: v,
                                      rateLimit:
                                        v === "drop" ? null : rule.rateLimit,
                                    });
                                  }
                                }}
                              >
                                <SelectItem key="accept">放行</SelectItem>
                                <SelectItem key="drop">拒绝</SelectItem>
                              </Select>
                            </div>
                            <div className="sm:col-span-2">
                              <Select
                                aria-label="协议"
                                label="协议"
                                selectedKeys={[rule.protocol]}
                                size="sm"
                                onSelectionChange={(keys) => {
                                  const v = Array.from(keys)[0] as
                                    | "tcp"
                                    | "udp"
                                    | "both"
                                    | "any";
                                  if (v) {
                                    updateRule(rule.id, {
                                      protocol: v,
                                      port: v === "any" ? "" : rule.port,
                                    });
                                  }
                                }}
                              >
                                <SelectItem key="tcp">TCP</SelectItem>
                                <SelectItem key="udp">UDP</SelectItem>
                                <SelectItem key="both">TCP+UDP</SelectItem>
                                <SelectItem key="any">全部(IP)</SelectItem>
                              </Select>
                            </div>
                            <div className="sm:col-span-3">
                              <Input
                                isDisabled={rule.protocol === "any"}
                                label="端口 / 范围"
                                placeholder={
                                  rule.protocol === "any"
                                    ? "全部协议留空"
                                    : "443 或 80,443 或 8000-8100"
                                }
                                size="sm"
                                value={rule.port}
                                onChange={(e) =>
                                  updateRule(rule.id, { port: e.target.value })
                                }
                              />
                            </div>
                            <div className="sm:col-span-5">
                              <Input
                                label="来源 IP / CIDR（留空为任意）"
                                placeholder="1.2.3.4, 10.0.0.0/24"
                                size="sm"
                                value={sourcesTextMap[rule.id] ?? ""}
                                onChange={(e) =>
                                  setSourcesTextMap((m) => ({
                                    ...m,
                                    [rule.id]: e.target.value,
                                  }))
                                }
                              />
                            </div>
                          </div>

                          {/* Panel node source whitelist picker */}
                          {sourceNodes.length > 0 && (
                            <div className="space-y-1">
                              <span className="text-[11px] text-default-500">
                                快捷限定来源为面板服务器 IP（服务器更换 IP
                                时自动同步）：
                              </span>
                              <div className="flex flex-wrap gap-1">
                                {sourceNodes
                                  .filter((sn) => sn.id !== node?.id)
                                  .map((sn) => {
                                    const selected =
                                      rule.sourceNodeIds.includes(sn.id);
                                    return (
                                      <button
                                        key={sn.id}
                                        className={`text-[11px] px-2 py-0.5 rounded-full border transition-colors ${
                                          selected
                                            ? "border-primary bg-primary/15 text-primary font-medium"
                                            : "border-default-200 bg-default-50 text-default-600 hover:border-default-300"
                                        }`}
                                        title={
                                          sn.ips.length > 0
                                            ? sn.ips.join(", ")
                                            : "未检测到字面量 IP"
                                        }
                                        type="button"
                                        onClick={() =>
                                          toggleRuleSourceNode(rule.id, sn.id)
                                        }
                                      >
                                        {selected ? "✓ " : ""}
                                        {sn.name}
                                        {sn.ips.length > 0
                                          ? ` (${sn.ips.length})`
                                          : " (无IP)"}
                                      </button>
                                    );
                                  })}
                              </div>
                            </div>
                          )}

                          {/* Optional rate limiting */}
                          {rule.action === "accept" && (
                            <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-default-100">
                              <Switch
                                isSelected={Boolean(rule.rateLimit)}
                                size="sm"
                                onValueChange={(on) =>
                                  updateRule(rule.id, {
                                    rateLimit: on
                                      ? { count: 10, unit: "minute", burst: 5 }
                                      : null,
                                  })
                                }
                              >
                                <span className="text-xs">新建连接限流</span>
                              </Switch>
                              {rule.rateLimit && (
                                <>
                                  <Input
                                    aria-label="限流次数"
                                    className="w-24"
                                    size="sm"
                                    type="number"
                                    value={String(rule.rateLimit.count)}
                                    onChange={(e) =>
                                      updateRule(rule.id, {
                                        rateLimit: {
                                          ...rule.rateLimit!,
                                          count: Math.max(
                                            1,
                                            parseInt(e.target.value || "1", 10) ||
                                              1,
                                          ),
                                        },
                                      })
                                    }
                                  />
                                  <Select
                                    aria-label="限流单位"
                                    className="w-28"
                                    selectedKeys={[rule.rateLimit.unit]}
                                    size="sm"
                                    onSelectionChange={(keys) => {
                                      const u = Array.from(keys)[0] as
                                        | "second"
                                        | "minute"
                                        | "hour";
                                      if (u) {
                                        updateRule(rule.id, {
                                          rateLimit: {
                                            ...rule.rateLimit!,
                                            unit: u,
                                          },
                                        });
                                      }
                                    }}
                                  >
                                    <SelectItem key="second">每秒</SelectItem>
                                    <SelectItem key="minute">每分钟</SelectItem>
                                    <SelectItem key="hour">每小时</SelectItem>
                                  </Select>
                                  <Input
                                    aria-label="突发 burst"
                                    className="w-28"
                                    placeholder="burst"
                                    size="sm"
                                    startContent={
                                      <span className="text-[11px] text-default-400">
                                        burst
                                      </span>
                                    }
                                    type="number"
                                    value={String(rule.rateLimit.burst)}
                                    onChange={(e) =>
                                      updateRule(rule.id, {
                                        rateLimit: {
                                          ...rule.rateLimit!,
                                          burst: Math.max(
                                            0,
                                            parseInt(e.target.value || "0", 10) ||
                                              0,
                                          ),
                                        },
                                      })
                                    }
                                  />
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Local Port Redirects */}
              {cfg.enabled && (
                <div className="space-y-2.5 pt-2 border-t border-default-200">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <p className="text-sm font-semibold">
                        本机端口转发（nftables redirect）
                      </p>
                      <p className="text-xs text-default-500">
                        将本机入口端口重定向到本机另一监听端口（目标服务需监听
                        0.0.0.0 / :: 或接口 IP）。
                      </p>
                    </div>
                    <Button
                      size="sm"
                      startContent={<Plus className="h-3.5 w-3.5" />}
                      variant="flat"
                      onPress={addLocalForward}
                    >
                      添加本机转发
                    </Button>
                  </div>

                  {cfg.localForwards.length > 0 && (
                    <div className="space-y-2">
                      {cfg.localForwards.map((lf) => (
                        <div
                          key={lf.id}
                          className="rounded-xl border border-default-200 p-3 grid grid-cols-1 sm:grid-cols-12 gap-2 items-end"
                        >
                          <div className="sm:col-span-2 flex items-center gap-2 pb-1">
                            <Switch
                              isSelected={lf.enabled}
                              size="sm"
                              onValueChange={(v) =>
                                updateLocalForward(lf.id, { enabled: v })
                              }
                            />
                            <Input
                              aria-label="名称"
                              placeholder="备注"
                              size="sm"
                              value={lf.name}
                              onChange={(e) =>
                                updateLocalForward(lf.id, {
                                  name: e.target.value,
                                })
                              }
                            />
                          </div>
                          <div className="sm:col-span-2">
                            <Select
                              label="协议"
                              selectedKeys={[lf.protocol]}
                              size="sm"
                              onSelectionChange={(keys) => {
                                const v = Array.from(keys)[0] as
                                  | "tcp"
                                  | "udp"
                                  | "both";
                                if (v)
                                  updateLocalForward(lf.id, { protocol: v });
                              }}
                            >
                              <SelectItem key="tcp">TCP</SelectItem>
                              <SelectItem key="udp">UDP</SelectItem>
                              <SelectItem key="both">TCP+UDP</SelectItem>
                            </Select>
                          </div>
                          <div className="sm:col-span-2">
                            <Input
                              label="入口端口"
                              size="sm"
                              type="number"
                              value={String(lf.inPort || "")}
                              onChange={(e) =>
                                updateLocalForward(lf.id, {
                                  inPort: parseInt(e.target.value || "0", 10) || 0,
                                })
                              }
                            />
                          </div>
                          <div className="sm:col-span-2">
                            <Input
                              label="本机目标端口"
                              size="sm"
                              type="number"
                              value={String(lf.toPort || "")}
                              onChange={(e) =>
                                updateLocalForward(lf.id, {
                                  toPort: parseInt(e.target.value || "0", 10) || 0,
                                })
                              }
                            />
                          </div>
                          <div className="sm:col-span-3">
                            <Input
                              label="来源 IP/CIDR"
                              placeholder="留空为任意"
                              size="sm"
                              value={lfSourcesTextMap[lf.id] ?? ""}
                              onChange={(e) =>
                                setLfSourcesTextMap((m) => ({
                                  ...m,
                                  [lf.id]: e.target.value,
                                }))
                              }
                            />
                          </div>
                          <div className="sm:col-span-1 flex justify-end pb-1">
                            <Button
                              isIconOnly
                              aria-label="删除本机转发"
                              color="danger"
                              size="sm"
                              variant="light"
                              onPress={() => removeLocalForward(lf.id)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Preview nftables script */}
              {previewOpen && (
                <div className="space-y-2 pt-2 border-t border-default-200">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold">
                      生成的 nftables 规则预览（table inet flyx_fw）
                    </span>
                    <Button
                      size="sm"
                      startContent={<Copy className="h-3.5 w-3.5" />}
                      variant="light"
                      onPress={() =>
                        void copyWithToast(previewScript, "已复制 nft 规则")
                      }
                    >
                      复制
                    </Button>
                  </div>
                  {!previewSshCovered &&
                    cfg.enabled &&
                    cfg.inputPolicy === "drop" && (
                      <Alert
                        color="danger"
                        description={`当前规则未覆盖检测到的 SSH 端口（${sshPorts.join(", ")}），下发时将被 Agent 安全拦截，请先添加 SSH 放行规则。`}
                        title="SSH 锁死风险预警"
                      />
                    )}
                  <pre className="rounded-lg bg-default-100 p-3 text-xs font-mono overflow-x-auto max-h-64 whitespace-pre">
                    {previewScript}
                  </pre>
                </div>
              )}
            </>
          )}
        </ModalBody>

        <ModalFooter className="flex flex-wrap items-center justify-between gap-2">
          <Button
            isDisabled={!node || loading}
            isLoading={previewLoading}
            size="sm"
            startContent={<Code2 className="h-4 w-4" />}
            variant="flat"
            onPress={() => void handlePreview()}
          >
            预览 nftables 规则
          </Button>
          <div className="flex items-center gap-2">
            <Button variant="flat" onPress={onClose}>
              关闭
            </Button>
            <Button
              color={cfg.enabled ? "primary" : "warning"}
              isDisabled={!data?.online || !probe?.nftAvailable || busy}
              isLoading={busy}
              startContent={<Shield className="h-4 w-4" />}
              onPress={() => void handleApply()}
            >
              {cfg.enabled
                ? "应用规则（60s 安全确认）"
                : "关闭并清理宿主机防火墙"}
            </Button>
          </div>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}
