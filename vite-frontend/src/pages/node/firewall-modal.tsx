import type {
  FirewallConfig,
  FirewallLocalForward,
  FirewallRule,
  FirewallWarning,
  NodeFirewallApiData,
  SshAuthState,
} from "@/api/types";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import toast from "react-hot-toast";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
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
  setNodeFirewallSshKeyLoginConfirmed,
  setNodeFirewallWarningAck,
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

const parseCsv = (raw: string): string[] => {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const tokens = trimmed
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  // Malformed input made solely of separators must not silently
  // become [] (= any source / no interface); send a blank element
  // so the backend rejects it with a clear validation error.
  return tokens.length > 0 ? tokens : [""];
};

const isSshAnySourceWarningText = (text: string): boolean => {
  const seg = text.trim();
  const m = /^规则「[^」]*」(.*)$/.exec(seg);
  if (!m) return false;
  return m[1].startsWith("将 SSH 端口 ") && m[1].includes("对任意来源放行");
};

const shortNftVersion = (raw: string): string =>
  raw.replace(/\s*\([^)]*\)\s*/g, "").trim() || "nftables 可用";

/** Partial node-list firewall state the modal reports back
 * after every action (FW-34): enabled/confirmed alone left
 * the list badge (firewallBadge/firewallHasError/
 * firewallUnackedWarnings/firewallLastError/
 * firewallConfigured) stale after ack / ack-all / SSH
 * key-login confirm / confirm / apply until a full list
 * reload. Absent fields keep the list's current value. */
export interface FirewallStatusPatch {
  enabled?: boolean;
  confirmed?: boolean;
  configured?: boolean;
  badge?: boolean;
  hasError?: boolean;
  unackedWarnings?: number;
  lastError?: string;
  /** A server-side mutation succeeded (or may have landed,
   * mid-flight disconnect): the list must silently reload
   * on modal close even when every patched field already
   * equals the list value, because fields the modal cannot
   * know yet (hasError/badge/lastError after confirm /
   * apply / rollback / takeover) may have changed and the
   * trailing fetchStatus is cancelled by closing (R-11). */
  mutated?: boolean;
}

/** Badge fields mirroring the panel's
 * firewall_badge_state_for_enabled: a real error or an
 * unacknowledged standing warning badges; acknowledged
 * warnings do not, and a disabled firewall does not badge
 * for a stale old_agent_degraded entry (FW-42). */
const badgePatchFields = (
  enabled: boolean,
  warnings: FirewallWarning[],
  lastError: string,
): Required<
  Pick<
    FirewallStatusPatch,
    "badge" | "hasError" | "unackedWarnings" | "lastError"
  >
> => {
  const unackedWarnings = warnings.filter(
    (w) => !w.acked && (enabled || w.kind !== "old_agent_degraded"),
  ).length;
  const hasError = Boolean(lastError.trim());

  return {
    badge: hasError || unackedWarnings > 0,
    hasError,
    unackedWarnings,
    lastError,
  };
};

/** Local-clock rollback deadline (FW-13): anchor on the
 * agent-reported relative seconds so a browser clock ahead
 * of the agent cannot expire the countdown instantly and
 * re-probe in a loop. Older agents without rollbackInSecs
 * fall back to their wall-clock rollbackAtMs (the expiry
 * handler probes only once per token, so even that cannot
 * storm). */
const localRollbackDeadlineMs = (
  rollbackInSecs: number | null | undefined,
  rollbackAtMs: number | null | undefined,
): number | null => {
  if (rollbackInSecs != null && Number.isFinite(rollbackInSecs)) {
    return Date.now() + Math.max(0, rollbackInSecs) * 1000;
  }

  return rollbackAtMs ?? null;
};

function FieldLabel({ children }: { children: React.ReactNode }) {
  return (
    <span className="text-xs font-medium text-default-600">{children}</span>
  );
}

function ToggleCard({
  title,
  desc,
  checked,
  onChange,
}: {
  title: string;
  desc: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <div
      className="flex items-center justify-between gap-3 rounded-lg border border-default-200/80 bg-default-50/60 dark:bg-default-100/40 px-3 py-2.5 cursor-pointer hover:border-default-300 transition-colors"
      role="button"
      tabIndex={0}
      onClick={() => onChange(!checked)}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onChange(!checked);
        }
      }}
    >
      <div className="min-w-0">
        <p className="text-xs font-medium text-foreground leading-snug">
          {title}
        </p>
        <p className="text-[11px] text-default-500 leading-snug mt-0.5 truncate">
          {desc}
        </p>
      </div>
      <div
        className="shrink-0 flex items-center"
        role="presentation"
        onClick={(e) => e.stopPropagation()}
      >
        <Switch
          aria-label={title}
          isSelected={checked}
          size="sm"
          onValueChange={onChange}
        />
      </div>
    </div>
  );
}

export function NodeFirewallModal({
  node,
  onClose,
  onStatusChange,
}: {
  node: FirewallNode | null;
  onClose: () => void;
  onStatusChange?: (nodeId: number, patch: FirewallStatusPatch) => void;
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
  // Local-clock deadline derived from rollbackInSecs (FW-13),
  // never the agent wall clock directly.
  const [rollbackDeadlineMs, setRollbackDeadlineMs] = useState<number | null>(
    null,
  );
  const [loadFailed, setLoadFailed] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Preview state
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewScript, setPreviewScript] = useState("");
  const [previewSshCovered, setPreviewSshCovered] = useState(true);
  // Manual SSH key-login confirmation (unknown detection only),
  // offered inside the SSH any-source warning entry itself.
  const [sshKeyLoginBusy, setSshKeyLoginBusy] = useState(false);
  const [warningAckBusy, setWarningAckBusy] = useState<string | null>(null);
  const [ackAllBusy, setAckAllBusy] = useState(false);
  // Risk-warning summary popup: opens once per modal session
  // for each unacknowledged warning fingerprint (a config
  // change producing a new fingerprint re-prompts), then the
  // warnings collapse to a one-line weak hint.
  const [warningSummaryOpen, setWarningSummaryOpen] = useState(false);
  const [warningsExpanded, setWarningsExpanded] = useState(false);
  // R-04: held while a manual rollback refetches. Clearing
  // pendingToken before fetchStatus returns would render
  // one frame where the rolled-back candidate's warnings
  // look like standing warnings: the summary would flash
  // for a config that no longer exists and its keys would
  // poison promptedWarningKeysRef, silently suppressing
  // the prompt if the same config is later really
  // confirmed in this session.
  const [warningPromptHold, setWarningPromptHold] = useState(false);
  const promptedWarningKeysRef = useRef<Set<string>>(new Set());

  // Takeover confirmation guard
  const [takeoverArm, setTakeoverArm] = useState<"ufw" | "firewalld" | null>(
    null,
  );

  // Modal-session generation (FW-14): bumped only when the
  // modal switches node or closes. Every async action, the
  // disconnect-retry timers and ack/ssh-confirm callbacks
  // capture it and drop their result when it has moved on,
  // so a slow response for node A can never write into node
  // B's panel (or clear B's busy flags). fetchSeq separately
  // orders overlapping fetches within one session.
  const generation = useRef(0);
  const fetchSeq = useRef(0);
  // Draft tracking (fix: refresh/background re-probe must not
  // discard unsaved rule edits). A snapshot of the editable
  // form state is compared against the last hydrated/saved
  // baseline.
  const draftBaselineRef = useRef("");
  const resetDraftBaselineRef = useRef(true);
  const draftDirtyRef = useRef(false);
  // Token whose countdown expiry already triggered a
  // re-probe; prevents a 1s RPC loop when an older agent's
  // wall-clock deadline stays in the past (FW-13).
  const expiredTokenRef = useRef<string | null>(null);
  const confirmBannerRef = useRef<HTMLDivElement | null>(null);
  const recoveryTimersRef = useRef<number[]>([]);
  const onStatusChangeRef = useRef(onStatusChange);
  onStatusChangeRef.current = onStatusChange;

  const clearRecoveryTimers = useCallback(() => {
    for (const id of recoveryTimersRef.current) {
      window.clearTimeout(id);
    }
    recoveryTimersRef.current = [];
  }, []);

  const hydrateConfig = useCallback((c: FirewallConfig) => {
    resetDraftBaselineRef.current = true;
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

  useEffect(() => {
    const snapshot = JSON.stringify([
      cfg,
      customIfacesText,
      mssText,
      sourcesTextMap,
      lfSourcesTextMap,
    ]);
    if (resetDraftBaselineRef.current) {
      resetDraftBaselineRef.current = false;
      draftBaselineRef.current = snapshot;
      draftDirtyRef.current = false;
      return;
    }
    draftDirtyRef.current = snapshot !== draftBaselineRef.current;
    if (draftDirtyRef.current) {
      // A preview describes the form state at request time; edits
      // make the displayed script / SSH coverage stale.
      setPreviewOpen(false);
    }
  }, [cfg, customIfacesText, mssText, sourcesTextMap, lfSourcesTextMap]);

  const syncStatus = useCallback(
    (nodeId: number, patch: FirewallStatusPatch) => {
      onStatusChangeRef.current?.(nodeId, patch);
    },
    [],
  );

  const fetchStatus = useCallback(
    async (nodeId: number, silent = false) => {
      const gen = generation.current;
      const seq = ++fetchSeq.current;
      const stale = () =>
        generation.current !== gen || fetchSeq.current !== seq;
      if (!silent) {
        setLoading(true);
        setLoadFailed(false);
      }
      try {
        const res = await getNodeFirewall(nodeId);
        if (stale()) {
          // The probe behind this GET may have written
          // last_error / the warning snapshot server-side;
          // the dropped result cannot sync the list, so
          // mark it mutated (dirty on close, or an
          // immediate reload if already closed).
          syncStatus(nodeId, { mutated: true });
          return;
        }
        if (res.code !== 0 || !res.data) {
          syncStatus(nodeId, { mutated: true });
          setLoadFailed(true);
          toast.error(res.msg || "读取防火墙配置失败");
          return;
        }
        const d = res.data;
        setLoadFailed(false);
        setData(d);
        // Sync every list-badge field, not just enabled/
        // confirmed (FW-34). While a candidate awaits
        // confirmation its warnings must not badge the node
        // yet (the panel snapshots only the confirmed set),
        // so badge fields sync only outside the pending
        // window.
        const pending = Boolean(d.pendingConfig || d.probe?.pendingConfirm);
        syncStatus(nodeId, {
          enabled: d.enabled,
          confirmed: d.confirmed,
          configured: d.updatedTime > 0 || pending,
          ...(pending
            ? {}
            : badgePatchFields(d.enabled, d.warnings ?? [], d.lastError)),
        });
        const activeCfg = d.pendingConfig ?? d.config;
        if (!draftDirtyRef.current) {
          hydrateConfig(activeCfg ?? DEFAULT_CONFIG);
          setPreviewScript(d.previewScript ?? "");
        }
        const probe = d.probe;
        const deadline = probe
          ? localRollbackDeadlineMs(probe.rollbackInSecs, probe.rollbackAtMs)
          : null;
        if (probe?.pendingConfirm && probe.confirmToken && deadline) {
          if (deadline > Date.now()) expiredTokenRef.current = null;
          setPendingToken(probe.confirmToken);
          setRollbackDeadlineMs(deadline);
          setNowMs(Date.now());
        } else {
          setPendingToken(null);
          setRollbackDeadlineMs(null);
        }
      } catch {
        syncStatus(nodeId, { mutated: true });
        if (!stale()) {
          setLoadFailed(true);
          toast.error("读取防火墙状态失败");
        }
      } finally {
        if (!stale()) setLoading(false);
      }
    },
    [hydrateConfig, syncStatus],
  );

  const scheduleRecoveryReprobe = useCallback(
    (nodeId: number, gen: number) => {
      for (const delayMs of [2500, 6500]) {
        const timerId = window.setTimeout(() => {
          if (generation.current !== gen) return;
          void fetchStatus(nodeId, true);
        }, delayMs);
        recoveryTimersRef.current.push(timerId);
      }
    },
    [fetchStatus],
  );

  useEffect(() => {
    // Full reset on node switch / close (FW-14): every piece
    // of per-node state, so a failed probe for the next node
    // can never render (or preview/apply) the previous
    // node's residual form.
    clearRecoveryTimers();
    setData(null);
    setCfg(DEFAULT_CONFIG);
    setSourcesTextMap({});
    setLfSourcesTextMap({});
    setCustomIfacesText("");
    setMssText("1420");
    setPendingToken(null);
    setRollbackDeadlineMs(null);
    setPreviewOpen(false);
    setPreviewScript("");
    setPreviewSshCovered(true);
    setPreviewLoading(false);
    setBusy(false);
    setWarningAckBusy(null);
    setSshKeyLoginBusy(false);
    setAckAllBusy(false);
    setLoading(false);
    setLoadFailed(false);
    setTakeoverArm(null);
    setWarningSummaryOpen(false);
    setWarningsExpanded(false);
    setWarningPromptHold(false);
    promptedWarningKeysRef.current.clear();
    expiredTokenRef.current = null;
    resetDraftBaselineRef.current = true;
    draftDirtyRef.current = false;
    draftBaselineRef.current = "";
    if (!node) return;
    void fetchStatus(node.id);
    return () => {
      // Invalidate every in-flight action/timer/fetch of
      // this session (FW-14).
      generation.current++;
      fetchSeq.current++;
      clearRecoveryTimers();
    };
  }, [node?.id, fetchStatus, clearRecoveryTimers]);

  // Auto-scroll the 60s confirmation banner into view when it appears (e.g.
  // after clicking "应用规则" at the bottom of a long rules list).
  useEffect(() => {
    if (!pendingToken) return;
    window.requestAnimationFrame(() => {
      confirmBannerRef.current?.scrollIntoView({
        behavior: "smooth",
        block: "nearest",
      });
    });
  }, [pendingToken]);

  // Countdown tick while pending confirmation. The deadline
  // is on the local clock (FW-13); expiry re-probes exactly
  // once per token — if the agent still reports the same
  // candidate (older agent, skewed wall clock), the banner
  // stays at 0s with confirm/rollback still usable instead
  // of flashing and re-probing every second.
  useEffect(() => {
    if (!pendingToken || !rollbackDeadlineMs || !node) return;
    const gen = generation.current;
    const nodeId = node.id;
    const token = pendingToken;
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      if (generation.current !== gen) {
        window.clearInterval(timer);
        return;
      }
      const t = Date.now();
      setNowMs(t);
      if (t >= rollbackDeadlineMs + 1500) {
        window.clearInterval(timer);
        if (expiredTokenRef.current === token) return;
        expiredTokenRef.current = token;
        toast("确认倒计时已结束，正在同步节点回滚状态…");
        void fetchStatus(nodeId, true);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [pendingToken, rollbackDeadlineMs, node?.id, fetchStatus]);

  const remainingSecs = useMemo(() => {
    if (!rollbackDeadlineMs) return 0;
    return Math.max(0, Math.ceil((rollbackDeadlineMs - nowMs) / 1000));
  }, [rollbackDeadlineMs, nowMs]);

  const probe = data?.probe ?? null;
  // A candidate config is inside its 60s confirmation
  // window (R-15): data.warnings then describes the
  // unconfirmed candidate, so ack / SSH-confirm must not
  // push its badge fields onto the node list — the panel
  // snapshots only the confirmed warning set. pendingToken
  // covers a just-applied candidate (data.pendingConfig is
  // not refreshed in place); the data fields cover opening
  // the modal onto an already-pending candidate.
  const candidatePending = Boolean(
    pendingToken || data?.pendingConfig || probe?.pendingConfirm,
  );
  const sshPorts = probe?.sshPorts?.length ? probe.sshPorts : [22];
  // Panel-resolved SSH auth state (detected key-only /
  // manually confirmed / password enabled / unknown). Older
  // panels omit it: unknown keeps the any-source warning.
  const sshAuthState: SshAuthState = data?.sshAuthState ?? "unknown";
  const sshKeyOnly =
    sshAuthState === "key_only_detected" ||
    sshAuthState === "key_only_confirmed";
  const sshConfirmationStale = Boolean(data?.sshKeyLoginConfirmationStale);
  // Tier partition from the panel: lastError is the error
  // tier only (red box), standing risk warnings render as a
  // weak hint list with 已知悉 acknowledgement, notices are
  // weak info. Older panels merge warnings into lastError;
  // the SSH any-source segment is still dropped here when
  // key-only so a stale warning cannot outlive the red box.
  const mergedLastError = (data?.lastError ?? "")
    .split(/[；;]/)
    .map((y) => y.trim())
    .filter(Boolean)
    .filter(
      (seg) =>
        !sshKeyOnly ||
        !(seg.includes("SSH 端口") && seg.includes("对任意来源放行")),
    )
    .join("；");
  const backendWarnings: FirewallWarning[] = data?.warnings ?? [];
  const firewallNotices: string[] = data?.notices ?? [];
  // Locally synthesized entries for risks the backend warning
  // set cannot see yet: SSH any-source in the (possibly
  // unapplied / just-revoked-confirmation) local config, and
  // relay-only inbounds without whitelist while the firewall
  // is disabled (backend warnings require an enabled config).
  // Unackable until a refresh replaces them with fingerprinted
  // backend entries; the SSH one still carries the manual
  // key-login confirmation.
  const localSshAnySource =
    cfg.enabled &&
    !sshKeyOnly &&
    cfg.rules.some(
      (r) =>
        r.enabled &&
        r.action === "accept" &&
        r.protocol !== "udp" &&
        parseCsv(sourcesTextMap[r.id] ?? r.sources.join(",")).length === 0 &&
        r.sourceNodeIds.length === 0 &&
        sshPorts.some((sp) =>
          r.port.split(",").some((tok) => {
            const t = tok.trim();
            if (t.includes("-")) {
              const [a, b] = t.split("-").map(Number);
              return sp >= a && sp <= b;
            }
            return Number(t) === sp;
          }),
        ),
    );
  const syntheticWarnings: FirewallWarning[] = [];
  if (
    localSshAnySource &&
    !backendWarnings.some((w) => w.kind === "ssh_any_source")
  ) {
    syntheticWarnings.push({
      kind: "ssh_any_source",
      fingerprint: "local-unapplied",
      message: `SSH 端口（${sshPorts.join(", ")}）对任意来源放行（本地配置，应用后生成可已知悉的警告）；建议限制来源 IP/节点，避免全网扫描与爆破`,
      ackable: false,
      acked: false,
    });
  }
  const relayOnlyUnprotectedCount = data?.role?.relayOnlyUnprotectedCount ?? 0;
  if (
    relayOnlyUnprotectedCount > 0 &&
    !backendWarnings.some((w) => w.kind === "relay_only_unprotected")
  ) {
    syntheticWarnings.push({
      kind: "relay_only_unprotected",
      fingerprint: "local-relay-only",
      message: `有 ${relayOnlyUnprotectedCount} 个仅中转入站未开启中转白名单：订阅里虽不给直连地址，但知道落地地址即可绕过中转直连（防火墙未启用/未自动放行时后端警告不生成）。请到入站设置开启「仅允许中转机访问」，或确认直连可接受`,
      ackable: false,
      acked: false,
    });
  }
  const firewallWarnings: FirewallWarning[] = [
    ...backendWarnings,
    ...syntheticWarnings,
  ];
  const unackedWarnings = firewallWarnings.filter((w) => !w.acked);
  const ackedWarningCount = firewallWarnings.length - unackedWarnings.length;
  const warningKey = (w: FirewallWarning) => `${w.kind}:${w.fingerprint}`;
  // Only backend-returned (applied, fingerprinted) warnings
  // may auto-pop the summary (FW-35). Locally synthesized
  // edit-state entries (ssh_any_source:local-unapplied,
  // relay-only:local-relay-only) appear/disappear as the
  // admin types — clearing the SSH source box to type a new
  // IP, first enabling the firewall, or revoking the SSH
  // confirmation must not steal focus with a popup that
  // cannot even be acknowledged; they stay inline in the
  // collapsed hint area.
  const promptableWarnings = unackedWarnings.filter(
    (w) => !w.fingerprint.startsWith("local-"),
  );
  const promptableWarningKeys = promptableWarnings.map(warningKey).join("\n");
  const ackedWarningKeys = firewallWarnings
    .filter((w) => w.acked)
    .map(warningKey)
    .join("\n");
  // Pop the summary once per unacknowledged fingerprint in
  // this modal session: acknowledged warnings never pop (their
  // keys are seeded as prompted, so revoking one in the
  // expanded list does not immediately re-pop), a fingerprint
  // change (config slice changed) pops again, and the 60s
  // confirmation window is never covered by the summary.
  // Reopening the modal re-prompts.
  useEffect(() => {
    // warningPromptHold is deliberately not a dependency:
    // releasing the hold after the rollback refetch must
    // not by itself re-prompt for the restored confirmed
    // warnings; the next warning-key change prompts again.
    if (!node || !data || pendingToken) return;
    for (const w of firewallWarnings) {
      if (w.acked) promptedWarningKeysRef.current.add(warningKey(w));
    }
    // P3-1: during the hold (rollback refetch) seed the
    // restored config's acked keys but never pop — the
    // early return used to skip seeding too, so revoking
    // one of those acks later looked like a fresh warning
    // and popped the summary. Seeding acked keys from the
    // pre-refetch candidate snapshot is harmless: an acked
    // key only suppresses the pop for that exact
    // fingerprint, which is the revoke-no-repop behavior.
    if (warningPromptHold) return;
    const fresh = promptableWarnings.filter(
      (w) => !promptedWarningKeysRef.current.has(warningKey(w)),
    );
    if (fresh.length > 0) {
      for (const w of fresh) promptedWarningKeysRef.current.add(warningKey(w));
      setWarningSummaryOpen(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [promptableWarningKeys, ackedWarningKeys, node?.id, Boolean(data), pendingToken]);
  // Close the summary by itself once no promptable
  // unacknowledged warning remains (row-by-row ack / SSH
  // manual confirmation inside); a leftover local edit-state
  // entry alone does not keep it open (FW-35).
  useEffect(() => {
    if (
      warningSummaryOpen &&
      data &&
      promptableWarnings.length === 0 &&
      !ackAllBusy
    ) {
      setWarningSummaryOpen(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [warningSummaryOpen, Boolean(data), promptableWarningKeys, ackAllBusy]);
  const sshProbeError = probe?.sshAuthProbeError ?? null;
  const sshAuthFromConfig = probe?.sshAuthSource === "config";
  const sourceNodes = data?.sourceNodes ?? [];
  const managedPorts = data?.managedPorts ?? [];

  const buildPayloadConfig = (): FirewallConfig => {
    const mssRaw = mssText.trim();
    const mssParsed = mssRaw === "" ? NaN : Number(mssRaw);
    const mssClamp =
      Number.isFinite(mssParsed) &&
      Math.floor(mssParsed) === mssParsed &&
      (mssParsed === 0 || (mssParsed >= 536 && mssParsed <= 1460))
        ? mssParsed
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
    // FW-29: compute from current state and fire side
    // effects once, outside the setCfg updater (StrictMode
    // may double-invoke updaters; toasts/maps must not).
    let nextRules = cfg.rules;
    let nextDockerMode = cfg.dockerMode;
    if (checked && cfg.rules.length === 0) {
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
      toast.success(
        `已自动添加检测到的 SSH 端口（${sshPorts.join(", ")}）放行规则`,
      );
    }
    if (checked && cfg.dockerMode === "off" && probe?.dockerInstalled) {
      // Default strict, never standard: standard lets bridges
      // reach every host service and any published port.
      nextDockerMode = "strict";
      toast("检测到 Docker，已默认选择「严格模式」（-p 端口需按规则放行）");
    }
    setCfg((prev) => ({
      ...prev,
      enabled: checked,
      rules: nextRules,
      dockerMode: nextDockerMode,
    }));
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

  const showFirewallWarnings = (warnings?: string[]) => {
    const visible = (warnings ?? []).filter(
      (w) => !sshKeyOnly || !isSshAnySourceWarningText(w),
    );
    if (visible.length) {
      const warnings = visible;
      const shown = warnings.slice(0, 5);
      const rest = warnings.length - shown.length;
      toast(shown.join("\n") + (rest > 0 ? `\n…另有 ${rest} 条提示` : ""), {
        icon: "⚠️",
        duration: 10000,
      });
    }
  };

  // Every async action captures the session generation
  // (FW-14): a result arriving after a node switch / close
  // is dropped whole — no state writes, no toasts, no busy
  // flag clearing for the new session. The one exception
  // is syncStatus({mutated:true}) on every outcome
  // (success / error / catch / stale) of every handler
  // below, preview and fetchStatus included: the request
  // may have written server-side, and the parent list
  // converges via dirty-on-close or, if already closed,
  // an immediate silent reload.
  const handlePreview = async () => {
    if (!node || !data) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    // Invalidate any in-flight GET so its older state cannot land
    // after this newer action.
    fetchSeq.current++;
    setPreviewLoading(true);
    try {
      const payload = buildPayloadConfig();
      const res = await previewNodeFirewall(nodeId, payload, sshPorts);
      if (stale()) {
        // Preview probes the node and may write
        // last_error / SSH-auth state server-side; a
        // dropped result must still converge the list.
        syncStatus(nodeId, { mutated: true });
        return;
      }
      if (res.code !== 0 || !res.data) {
        syncStatus(nodeId, { mutated: true });
        toast.error(res.msg || "生成预览失败");
        return;
      }
      setPreviewScript(res.data.script);
      setPreviewSshCovered(res.data.sshCovered);
      if (res.data.sshAuthState || res.data.structuredWarnings) {
        setData((d) =>
          d
            ? {
                ...d,
                ...(res.data!.sshAuthState
                  ? {
                      sshAuthState: res.data!.sshAuthState,
                      sshKeyLoginConfirmationStale:
                        res.data!.sshKeyLoginConfirmationStale,
                    }
                  : {}),
                ...(res.data!.structuredWarnings
                  ? { warnings: res.data!.structuredWarnings }
                  : {}),
              }
            : d,
        );
      }
      showFirewallWarnings(res.data.warnings);
      setPreviewOpen(true);
    } catch {
      syncStatus(nodeId, { mutated: true });
      if (!stale()) toast.error("请求预览失败");
    } finally {
      if (!stale()) setPreviewLoading(false);
    }
  };

  const handleApply = async () => {
    if (!node || !data) return;
    // No nftables permission: apply can only fail (FW-27).
    if (probe?.nftPermissionOk === false) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    fetchSeq.current++;
    clearRecoveryTimers();
    setBusy(true);
    const payload = buildPayloadConfig();
    const scheduleReprobeAfterInterrupt = () => {
      if (!payload.enabled) return;
      for (const delayMs of [2500, 6500]) {
        const timerId = window.setTimeout(() => {
          // Disconnect-retry timers belong to this session
          // only (FW-14): never re-probe a previous node
          // into the current panel.
          if (generation.current !== gen) return;
          void fetchStatus(nodeId, true);
        }, delayMs);
        recoveryTimersRef.current.push(timerId);
      }
    };
    try {
      const res = await applyNodeFirewall(nodeId, payload, {
        confirmTimeoutSecs: 60,
      });
      if (res.code !== 0 || !res.data) {
        // P2-1: an error response is not proof nothing
        // changed — the backend may already have written
        // last_error, and the candidate (or, on the
        // disable path, the teardown) may have landed.
        // Mark the list dirty on every error branch,
        // including when this session is already stale
        // (modal closed/switched mid-flight): syncStatus
        // only flags the parent list, it writes no panel
        // state, so it is safe past the stale guard.
        syncStatus(nodeId, { mutated: true });
        if (stale()) return;
        const msg = res.msg || "应用防火墙规则失败";
        const mayBeMidFlightDisconnect =
          payload.enabled && /传输中断|中断|502|503|504/i.test(msg);
        if (mayBeMidFlightDisconnect) {
          toast(
            `${msg}；规则可能已在节点临时生效，正在自动重新探测以拉起确认倒计时…`,
          );
          scheduleReprobeAfterInterrupt();
        } else {
          toast.error(msg);
        }
        return;
      }
      if (stale()) {
        // Applied server-side but the session moved on:
        // the field patch below is dropped, so the list
        // must reload from server truth.
        syncStatus(nodeId, { mutated: true });
        return;
      }
      setPreviewScript(res.data.script ?? "");
      if (res.data.sshAuthState) {
        setData((d) =>
          d
            ? {
                ...d,
                sshAuthState: res.data!.sshAuthState,
                // FW-27: a manual confirmation invalidated by
                // the applied config must show as stale now,
                // not after the next GET.
                sshKeyLoginConfirmationStale:
                  res.data!.sshKeyLoginConfirmationStale ??
                  d.sshKeyLoginConfirmationStale,
              }
            : d,
        );
      }
      showFirewallWarnings(res.data.warnings);
      // FW-48: candidate warnings are live during the
      // pending-confirm window too; keep modal state fresh
      // in both branches, not only after confirm/refetch.
      if (res.data.structuredWarnings) {
        const structured = res.data.structuredWarnings;
        setData((d) => (d ? { ...d, warnings: structured } : d));
      }
      const apply = res.data.apply;
      const deadline = localRollbackDeadlineMs(
        apply.rollbackInSecs,
        apply.rollbackAtMs,
      );
      if (apply.pendingConfirm && apply.confirmToken && deadline) {
        expiredTokenRef.current = null;
        setPendingToken(apply.confirmToken);
        setRollbackDeadlineMs(deadline);
        setNowMs(Date.now());
        setData((d) =>
          d
            ? {
                ...d,
                pendingConfig: payload,
                lastError: "",
                ...(res.data!.structuredWarnings
                  ? { warnings: res.data!.structuredWarnings }
                  : {}),
                probe: d.probe
                  ? {
                      ...d.probe,
                      tableActive: true,
                      pendingConfirm: true,
                      confirmToken: apply.confirmToken,
                      rollbackAtMs: apply.rollbackAtMs ?? null,
                      rollbackInSecs: apply.rollbackInSecs ?? null,
                      lastError: "",
                    }
                  : d.probe,
              }
            : d,
        );
        // Candidate not confirmed yet: the list keeps the
        // confirmed enabled/confirmed + badge state (FW-34).
        syncStatus(nodeId, {
          enabled: data.enabled,
          confirmed: data.confirmed,
          configured: true,
          mutated: true,
        });
        toast.success("规则已临时生效，请在 60 秒内确认保留！");
      } else {
        setPendingToken(null);
        setRollbackDeadlineMs(null);
        syncStatus(nodeId, {
          enabled: Boolean(payload.enabled),
          confirmed: true,
          configured: true,
          mutated: true,
          ...(res.data.structuredWarnings
            ? {
                unackedWarnings: res.data.structuredWarnings.filter(
                  (w) => !w.acked,
                ).length,
              }
            : {}),
        });
        setData((d) =>
          d
            ? {
                ...d,
                enabled: Boolean(payload.enabled),
                confirmed: true,
                pendingConfig: null,
                lastError: "",
                ...(res.data!.structuredWarnings
                  ? { warnings: res.data!.structuredWarnings }
                  : {}),
                probe: d.probe
                  ? {
                      ...d.probe,
                      tableActive: Boolean(payload.enabled),
                      confirmed: true,
                      pendingConfirm: false,
                      confirmToken: null,
                      rollbackAtMs: null,
                      rollbackInSecs: null,
                      lastError: "",
                    }
                  : d.probe,
              }
            : d,
        );
        draftDirtyRef.current = false;
        toast.success(
          payload.enabled ? "防火墙规则已应用" : "宿主机防火墙已关闭并清理",
        );
        await fetchStatus(nodeId, true);
      }
    } catch {
      // P2-1: same dirty marking as the error-response
      // branch, disable path included — a thrown request
      // may still have landed server-side.
      syncStatus(nodeId, { mutated: true });
      if (stale()) return;
      if (payload.enabled) {
        toast("下发连接中断，规则可能已在节点临时生效，正在自动重新探测…");
        scheduleReprobeAfterInterrupt();
      } else {
        toast.error("下发防火墙规则失败");
      }
    } finally {
      if (!stale()) setBusy(false);
    }
  };

  const handleConfirm = async () => {
    if (!node || !pendingToken) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    fetchSeq.current++;
    setBusy(true);
    try {
      const res = await confirmNodeFirewall(nodeId, pendingToken);
      if (res.code !== 0) {
        // P2-1: backend may have written last_error (or
        // confirmed) despite the error; dirty the list
        // even if this session is already stale.
        syncStatus(nodeId, { mutated: true });
        if (!stale()) toast.error(res.msg || "确认失败");
        return;
      }
      if (stale()) {
        syncStatus(nodeId, { mutated: true });
        return;
      }
      setPendingToken(null);
      setRollbackDeadlineMs(null);
      setData((d) =>
        d
          ? {
              ...d,
              enabled: true,
              confirmed: true,
              pendingConfig: null,
              lastError: "",
              ...(res.data?.structuredWarnings
                ? { warnings: res.data.structuredWarnings }
                : {}),
              probe: d.probe
                ? {
                    ...d.probe,
                    confirmed: true,
                    tableActive: true,
                    pendingConfirm: false,
                    confirmToken: null,
                    rollbackAtMs: null,
                    rollbackInSecs: null,
                    lastError: "",
                  }
                : d.probe,
            }
          : d,
      );
      draftDirtyRef.current = false;
      syncStatus(nodeId, {
        enabled: true,
        confirmed: true,
        configured: true,
        mutated: true,
        ...(res.data?.structuredWarnings
          ? {
              unackedWarnings: res.data.structuredWarnings.filter(
                (w) => !w.acked,
              ).length,
            }
          : {}),
      });
      toast.success("防火墙规则已确认并持久化（重启后自动恢复）");
      showFirewallWarnings(res.data?.warnings);
      await fetchStatus(nodeId, true);
    } catch {
      syncStatus(nodeId, { mutated: true });
      if (!stale()) {
        toast.error("确认请求失败，正在重新同步节点状态");
        scheduleRecoveryReprobe(nodeId, gen);
      }
    } finally {
      if (!stale()) setBusy(false);
    }
  };

  const handleRollback = async () => {
    if (!node) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    fetchSeq.current++;
    setBusy(true);
    try {
      const res = await rollbackNodeFirewall(nodeId, pendingToken ?? undefined);
      if (res.code !== 0) {
        // P2-1: backend may have written last_error (or
        // rolled back) despite the error; dirty the list
        // even if this session is already stale.
        syncStatus(nodeId, { mutated: true });
        if (!stale()) toast.error(res.msg || "回滚失败");
        return;
      }
      if (stale()) {
        syncStatus(nodeId, { mutated: true });
        return;
      }
      // R-04: hold the warning summary while refetching
      // so the rolled-back candidate's warnings neither
      // flash the popup nor poison the prompted-key set.
      // R-11: mark the list dirty now, before the refetch
      // that closing the modal would cancel.
      setWarningPromptHold(true);
      setPendingToken(null);
      setRollbackDeadlineMs(null);
      syncStatus(nodeId, { mutated: true });
      toast.success("已回滚至上一次确认状态");
      try {
        await fetchStatus(nodeId, true);
      } finally {
        if (!stale()) setWarningPromptHold(false);
      }
    } catch {
      syncStatus(nodeId, { mutated: true });
      if (!stale()) {
        toast.error("回滚请求失败，正在重新同步节点状态");
        scheduleRecoveryReprobe(nodeId, gen);
      }
    } finally {
      if (!stale()) setBusy(false);
    }
  };

  const handleSshKeyLoginConfirm = async (confirmed: boolean) => {
    if (!node || !data) return;
    // Mutually exclusive with warning ack / ack-all (FW-47):
    // concurrent writes race the warning snapshot and can
    // surface as bogus failures.
    if (ackAllBusy || warningAckBusy) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    setSshKeyLoginBusy(true);
    try {
      // Omit the draft config: the backend binds/computes against
      // the stored effective config, so unrelated unsaved/invalid
      // edits in the modal cannot block confirm or revoke.
      const res = await setNodeFirewallSshKeyLoginConfirmed(
        nodeId,
        confirmed,
      );
      if (stale()) {
        // The confirmation may have been written (or
        // last_error) server-side; converge the list.
        syncStatus(nodeId, { mutated: true });
        return;
      }
      if (res.code !== 0 || !res.data) {
        syncStatus(nodeId, { mutated: true });
        toast.error(res.msg || "保存密钥登录确认失败");
        return;
      }
      // Merge in place instead of refetching: the admin may
      // have unapplied rule edits in the modal that a refetch
      // would overwrite. The confirmation binds to the exact
      // config sent above; applying a different SSH source
      // rule set invalidates it server-side. The refreshed
      // structuredWarnings snapshot (revoke brings the SSH
      // warning back) is authoritative when present.
      const nextWarnings =
        res.data.structuredWarnings ??
        (confirmed
          ? backendWarnings.filter((w) => w.kind !== "ssh_any_source")
          : backendWarnings);
      const nextLastError = confirmed
        ? data.lastError
            .split("；")
            .map((seg) => seg.trim())
            .filter(
              (seg) =>
                seg &&
                !(seg.includes("SSH 端口") && seg.includes("对任意来源放行")),
            )
            .join("；")
        : data.lastError;
      if (!confirmed) {
        // R-12②: revoking the confirmation brings the
        // ssh_any_source warning back in this very
        // response; the admin just caused that knowingly,
        // so seed its key as prompted instead of letting
        // the summary popup steal focus (mirrors revoking
        // a 已知悉 ack, which never re-pops).
        for (const w of nextWarnings) {
          if (w.kind === "ssh_any_source") {
            promptedWarningKeysRef.current.add(warningKey(w));
          }
        }
      }
      setData((d) =>
        d
          ? {
              ...d,
              sshAuthState: res.data!.sshAuthState,
              sshKeyLoginConfirmedAt: res.data!.sshKeyLoginConfirmedAt,
              sshKeyLoginConfirmationStale:
                res.data!.sshKeyLoginConfirmationStale,
              lastError: nextLastError,
              warnings: nextWarnings,
            }
          : d,
      );
      syncStatus(nodeId, {
        enabled: data.enabled,
        confirmed: data.confirmed,
        mutated: true,
        // R-15①: key_only_detected returns success
        // without creating/updating a firewall row
        // (nothing to store), so it must not flip an
        // unconfigured node to configured on the list;
        // every other success path writes the row.
        ...(res.data.sshAuthState === "key_only_detected"
          ? {}
          : { configured: true }),
        // R-15①: during the pending window nextWarnings
        // describes the unconfirmed candidate; keep its
        // badge fields off the list.
        ...(candidatePending
          ? {}
          : badgePatchFields(data.enabled, nextWarnings, nextLastError)),
      });
      toast.success(
        confirmed
          ? res.data.message ||
              "已确认 SSH 密钥登录，任意来源警告已关闭（端口集或 SSH 来源规则变化后需重新确认）"
          : "已撤销 SSH 密钥登录确认",
      );
    } catch {
      syncStatus(nodeId, { mutated: true });
      if (!stale()) toast.error("保存密钥登录确认失败");
    } finally {
      if (!stale()) setSshKeyLoginBusy(false);
    }
  };

  const ackOneWarning = async (
    warning: FirewallWarning,
    acked: boolean,
    nodeId: number,
    gen: number,
  ): Promise<{ ok: boolean; msg?: string; warnings?: FirewallWarning[] }> => {
    try {
      const res = await setNodeFirewallWarningAck(
        nodeId,
        warning.kind,
        warning.fingerprint,
        acked,
      );
      if (res.code !== 0 || !res.data) {
        return { ok: false, msg: res.msg || undefined };
      }
      // Merge in place only if this modal session still
      // shows the node (FW-14): a slow ack must not write
      // one node's warnings into another node's panel.
      // Unapplied rule edits are not overwritten by a
      // refetch.
      if (generation.current === gen) {
        setData((d) => (d ? { ...d, warnings: res.data!.warnings } : d));
      }
      return { ok: true, warnings: res.data.warnings };
    } catch {
      return { ok: false };
    }
  };

  const syncBadgeFromWarnings = (
    nodeId: number,
    warnings: FirewallWarning[],
  ) => {
    if (!data) {
      // Ack already landed server-side; without modal
      // state only the mutated flag can converge the list.
      syncStatus(nodeId, { mutated: true });
      return;
    }
    syncStatus(nodeId, {
      enabled: data.enabled,
      confirmed: data.confirmed,
      // Acking writes the firewall row, so configured is
      // real here; badge fields are not during the
      // pending window (R-15①: warnings then describe
      // the unconfirmed candidate).
      configured: true,
      mutated: true,
      ...(candidatePending
        ? {}
        : badgePatchFields(data.enabled, warnings, data.lastError)),
    });
  };

  const handleWarningAck = async (warning: FirewallWarning, acked: boolean) => {
    // R-10: a single ack in flight blocks every other
    // ack — concurrent acks race the warning snapshot,
    // and the first to return would clear warningAckBusy
    // and prematurely unlock 全部已知悉.
    if (!node || ackAllBusy || sshKeyLoginBusy || warningAckBusy) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    setWarningAckBusy(`${warning.kind}:${warning.fingerprint}`);
    const { ok, msg, warnings } = await ackOneWarning(
      warning,
      acked,
      nodeId,
      gen,
    );
    if (stale()) {
      // The ack may have landed server-side (ok, error
      // and thrown outcomes alike — ackOneWarning folds
      // all three into its result).
      syncStatus(nodeId, { mutated: true });
      return;
    }
    setWarningAckBusy(null);
    if (!ok) {
      syncStatus(nodeId, { mutated: true });
      toast.error(msg || "保存已知悉确认失败");
      return;
    }
    if (warnings) {
      syncBadgeFromWarnings(nodeId, warnings);
    } else {
      syncStatus(nodeId, { mutated: true });
    }
    toast.success(
      acked
        ? "已确认已知悉，该警告降为弱提示（相关配置变化后会重新提示）"
        : "已撤销已知悉确认",
    );
  };

  // Acknowledge every ackable unacknowledged warning on this
  // node in one action (per-warning endpoint, sequentially so
  // each response's warning set stays authoritative).
  // Unackable entries stay listed as 需修复后消失.
  const handleAckAllWarnings = async () => {
    if (!node) return;
    // FW-47: never race a single ack or the SSH key-login
    // confirmation; the summary button is disabled in those
    // states too, this guards the entry point itself.
    if (ackAllBusy || warningAckBusy || sshKeyLoginBusy) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    const targets = unackedWarnings.filter((w) => w.ackable);
    if (targets.length === 0) {
      setWarningSummaryOpen(false);
      return;
    }
    setAckAllBusy(true);
    let failed = 0;
    let attempted = 0;
    let firstMsg: string | undefined;
    let lastWarnings: FirewallWarning[] | undefined;
    for (const w of targets) {
      if (stale()) break;
      attempted++;
      const { ok, msg, warnings } = await ackOneWarning(w, true, nodeId, gen);
      if (warnings) lastWarnings = warnings;
      if (!ok) {
        failed++;
        firstMsg ??= msg;
      }
    }
    if (stale()) {
      // Partial success (or a failed attempt that landed
      // anyway) before the session moved on: the badge
      // sync below is dropped, so converge via mutated.
      if (attempted > 0) syncStatus(nodeId, { mutated: true });
      return;
    }
    setAckAllBusy(false);
    if (lastWarnings) {
      syncBadgeFromWarnings(nodeId, lastWarnings);
    } else if (attempted > 0) {
      // Every attempt failed; any of them may still have
      // landed server-side.
      syncStatus(nodeId, { mutated: true });
    }
    if (failed > 0) {
      toast.error(
        firstMsg
          ? `${failed} 项已知悉确认保存失败：${firstMsg}`
          : `${failed} 项已知悉确认保存失败，请重试`,
      );
      return;
    }
    setWarningSummaryOpen(false);
    toast.success(
      unackedWarnings.some((w) => !w.ackable)
        ? "可确认项已全部已知悉；不可确认项仍需修复后消失"
        : "已全部确认已知悉，警告收起为弱提示（相关配置变化后会重新提示）",
    );
  };

  const handleTakeover = async (target: "ufw" | "firewalld") => {
    if (!node) return;
    const gen = generation.current;
    const nodeId = node.id;
    const stale = () => generation.current !== gen;
    setBusy(true);
    try {
      const res = await takeoverExternalFirewall(nodeId, target);
      if (res.code !== 0) {
        // P2-1: backend may have written last_error (or
        // stopped the external firewall) despite the
        // error; dirty the list even if already stale.
        syncStatus(nodeId, { mutated: true });
        if (!stale()) toast.error(res.msg || `停用 ${target} 失败`);
        return;
      }
      if (stale()) {
        syncStatus(nodeId, { mutated: true });
        return;
      }
      setTakeoverArm(null);
      // R-11: same dirty marking as rollback — closing
      // before the refetch returns must not leave the
      // pre-takeover badge/error on the list.
      syncStatus(nodeId, { mutated: true });
      toast.success(res.data?.message || `已停用 ${target}`);
      await fetchStatus(nodeId, true);
    } catch {
      syncStatus(nodeId, { mutated: true });
      if (!stale()) toast.error(`停用 ${target} 请求失败`);
    } finally {
      if (!stale()) setBusy(false);
    }
  };

  const canTakeoverNow = Boolean(
    probe?.tableActive &&
      probe?.confirmed &&
      !pendingToken &&
      probe?.canTakeoverExternal,
  );

  // One standing risk-warning entry, shared by the summary
  // popup and the expanded weak-hint list. The SSH any-source
  // warning lives here like every other warning: tightening
  // the source happens on the SSH row of the custom rules
  // below, and the manual key-login confirmation (unknown
  // detection only) is offered inside the entry.
  const renderWarningRow = (w: FirewallWarning) => (
    <div
      key={`${w.kind}:${w.fingerprint}:${w.message}`}
      className="flex flex-wrap items-start justify-between gap-2"
    >
      <div className="min-w-0 flex-1 space-y-1">
        <p
          className={`text-xs leading-relaxed ${
            w.acked ? "text-default-400" : "text-default-600"
          }`}
        >
          {w.acked ? "（已确认已知悉）" : ""}
          {w.message}
        </p>
        {w.kind === "ssh_any_source" && !w.acked && (
          <p className="text-[11px] text-default-500 leading-relaxed">
            {sshAuthState === "password_enabled"
              ? `已检测到 SSH 密码/键盘交互登录开启${sshAuthFromConfig ? "（sshd -T 不可用，已按 sshd 配置文件判定）" : ""}，不能用手动确认盖过；请在 sshd 禁用密码登录（PasswordAuthentication no 且 KbdInteractiveAuthentication no）后刷新检测，或收紧来源。`
              : sshConfirmationStale
                ? `此前手动确认的密钥登录已因 SSH 端口集或来源规则变化失效，请重新确认。${sshProbeError ? `agent 未能通过 sshd -T 检测 sshd 认证方式：${sshProbeError.message}；按配置文件也未能确判。` : ""}`
                : sshProbeError
                  ? `agent 未能通过 sshd -T 检测 sshd 认证方式：${sshProbeError.message}；按配置文件也未能确判。若已禁用密码登录，可手动确认密钥登录。`
                  : "agent 未能检测 sshd 认证方式（旧 agent 或 sshd -T 不可用）；若已禁用密码登录，可手动确认密钥登录。"}
            收紧来源：在下方自定义规则的 SSH 行填写来源 IP/CIDR 或关联节点白名单。
          </p>
        )}
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        {w.kind === "ssh_any_source" &&
          !w.acked &&
          sshAuthState === "unknown" && (
            <Button
              color="primary"
              isDisabled={ackAllBusy || Boolean(warningAckBusy)}
              isLoading={sshKeyLoginBusy}
              size="sm"
              variant="flat"
              onPress={() => void handleSshKeyLoginConfirm(true)}
            >
              已确认密钥登录
            </Button>
          )}
        {w.ackable ? (
          <Button
            isDisabled={
              ackAllBusy || sshKeyLoginBusy || Boolean(warningAckBusy)
            }
            isLoading={warningAckBusy === `${w.kind}:${w.fingerprint}`}
            size="sm"
            variant="flat"
            onPress={() => void handleWarningAck(w, !w.acked)}
          >
            {w.acked ? "撤销已知悉" : "已知悉"}
          </Button>
        ) : (
          <span className="text-[11px] text-default-400">{w.fingerprint.startsWith("local-") ? "应用/刷新后可已知悉" : "需修复后消失"}</span>
        )}
      </div>
    </div>
  );

  return (
    <>
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={Boolean(node)}
      placement="center"
      scrollBehavior="inside"
      size="4xl"
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <ModalContent>
        <ModalHeader className="flex flex-col gap-1">
          <div className="flex items-center gap-2 pr-8">
            <Shield className="h-4 w-4 text-primary shrink-0" />
            <h2 className="text-base font-semibold tracking-tight">
              宿主机防火墙
            </h2>
            <Chip
              color={
                pendingToken || data?.pendingConfig
                  ? "warning"
                  : probe?.tableActive || (data?.enabled && data?.confirmed)
                    ? "success"
                    : "warning"
              }
              size="sm"
              variant="flat"
            >
              {pendingToken
                ? `待确认 · ${remainingSecs}s`
                : data?.pendingConfig
                  ? "待确认 · 离线"
                  : probe?.tableActive || (data?.enabled && data?.confirmed)
                    ? "运行中"
                    : "未启用"}
            </Chip>
          </div>
          {node && (
            <p className="text-xs font-normal text-default-500">
              {node.name} · 独立双栈表{" "}
              <code className="font-mono text-[11px]">table inet flyx_fw</code>
              ，支持 SSH 防锁死校验与 60 秒失联自动回滚
            </p>
          )}
        </ModalHeader>

        <ModalBody className="space-y-4">
          {!data ? (
            loadFailed && !loading ? (
              <div className="flex flex-col items-center justify-center gap-3 py-12">
                <p className="text-sm text-default-500">
                  读取防火墙状态失败，未加载到该节点的配置。
                </p>
                {node && (
                  <Button
                    size="sm"
                    startContent={<RefreshCw className="h-3.5 w-3.5" />}
                    variant="flat"
                    onPress={() => void fetchStatus(node.id)}
                  >
                    重试
                  </Button>
                )}
              </div>
            ) : (
              <div className="flex items-center justify-center py-12">
                <Spinner label="正在探测节点防火墙环境..." size="md" />
              </div>
            )
          ) : (
            <>
              {/* Live environment status strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-divider bg-default-50/70 dark:bg-default-100/30 px-3 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {probe?.nftAvailable ? (
                    <Chip
                      color="default"
                      size="sm"
                      title={probe.nftVersion}
                      variant="flat"
                    >
                      <span className="font-mono text-[11px]">
                        {shortNftVersion(probe.nftVersion)}
                      </span>
                    </Chip>
                  ) : (
                    <Chip color="danger" size="sm" variant="flat">
                      {data?.online
                        ? "未检测到 nftables（或 Agent 版本过低）"
                        : "服务器离线"}
                    </Chip>
                  )}
                  <Chip
                    color="primary"
                    size="sm"
                    title={
                      probe?.sshPortsSource
                        ? `检测来源: ${probe.sshPortsSource}（sshd -T 为生效配置，config 为配置文件回退并集）`
                        : undefined
                    }
                    variant="flat"
                  >
                    <span className="tabular-nums">
                      SSH 端口: {sshPorts.join(", ")}
                      {probe?.sshPortsSource
                        ? ` (${probe.sshPortsSource})`
                        : ""}
                    </span>
                  </Chip>
                  {sshKeyOnly && (
                    <Chip color="success" size="sm" variant="flat">
                      SSH 密钥登录
                      {sshAuthState === "key_only_confirmed"
                        ? "（已确认）"
                        : "（密码已禁用）"}
                    </Chip>
                  )}
                  {sshAuthState === "password_enabled" && (
                    <Chip color="warning" size="sm" variant="flat">
                      SSH 密码登录开启
                    </Chip>
                  )}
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
                {node && (
                  <Button
                    isDisabled={loading || busy}
                    size="sm"
                    startContent={<RefreshCw className="h-3.5 w-3.5" />}
                    variant="light"
                    onPress={() => void fetchStatus(node.id)}
                  >
                    刷新检测
                  </Button>
                )}
              </div>

              {mergedLastError && (
                <Alert
                  color="danger"
                  description={mergedLastError}
                  title="最近错误（含 agent 探针）"
                />
              )}

              {/* R-09: nft not installed also reports
                  nftPermissionOk=false; that case already
                  shows 未检测到 nftables above and must not
                  additionally claim a permission problem. */}
              {probe?.nftAvailable && probe?.nftPermissionOk === false && (
                <Alert
                  color="danger"
                  description="agent 无 nftables 权限（需要 CAP_NET_ADMIN），无法读取/应用宿主机防火墙规则，「应用规则」已禁用。请以 root 或带 CAP_NET_ADMIN 的方式运行 agent 后刷新检测。"
                  title="无 nftables 权限"
                />
              )}

              {/* Standing risk warnings collapse to a one-line
                  weak hint once acknowledged (the summary popup
                  handles unacknowledged ones on open); notices
                  fold into the same expandable area. Real faults
                  stay in the red error box above, never here. */}
              {(firewallWarnings.length > 0 ||
                firewallNotices.length > 0 ||
                sshAuthState === "key_only_confirmed" ||
                // FW-46: key-only judged from the config file
                // (sshd -T failed) must stay visible even with
                // no warnings/notices, or the explanation and
                // probe error below can never render.
                (sshKeyOnly && sshAuthFromConfig)) && (
                <div className="rounded-lg border border-divider bg-default-50/70 dark:bg-default-100/30 px-3 py-2">
                  <button
                    aria-expanded={warningsExpanded}
                    className="flex w-full items-center gap-1.5 text-left text-xs text-default-500 hover:text-foreground transition-colors"
                    type="button"
                    onClick={() => setWarningsExpanded((v) => !v)}
                  >
                    {warningsExpanded ? (
                      <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                    )}
                    <span
                      className={
                        unackedWarnings.length > 0
                          ? "font-medium text-warning-700 dark:text-warning-400"
                          : ""
                      }
                    >
                      {[
                        unackedWarnings.length > 0
                          ? `未确认 ${unackedWarnings.length} 项风险`
                          : "",
                        ackedWarningCount > 0
                          ? `已确认 ${ackedWarningCount} 项风险`
                          : "",
                        firewallNotices.length > 0
                          ? `${firewallNotices.length} 项提示`
                          : "",
                        sshAuthState === "key_only_confirmed" &&
                        firewallWarnings.length === 0 &&
                        firewallNotices.length === 0
                          ? "SSH 密钥登录已确认"
                          : "",
                        sshKeyOnly && sshAuthFromConfig
                          ? "SSH 按 sshd 配置文件判定"
                          : "",
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                  </button>
                  {warningsExpanded && (
                    <div className="mt-2 space-y-2 border-t border-divider pt-2">
                      {firewallWarnings.map(renderWarningRow)}
                      {sshAuthState === "key_only_confirmed" && (
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="min-w-0 flex-1 text-xs text-default-400 leading-relaxed">
                            SSH 密钥登录已手动确认（任意来源警告已关闭；端口集或 SSH
                            来源规则变化后需重新确认，检测到密码登录开启时确认自动失效）
                          </p>
                          <Button
                            isDisabled={ackAllBusy || Boolean(warningAckBusy)}
                            isLoading={sshKeyLoginBusy}
                            size="sm"
                            variant="flat"
                            onPress={() =>
                              void handleSshKeyLoginConfirm(false)
                            }
                          >
                            撤销确认
                          </Button>
                        </div>
                      )}
                      {sshKeyOnly && sshAuthFromConfig && (
                        <p className="text-xs text-default-500 leading-relaxed">
                          SSH 密钥登录按 sshd 配置文件判定（sshd -T
                          不可用{sshProbeError ? `：${sshProbeError.message}` : ""}）
                        </p>
                      )}
                      {firewallNotices.map((notice) => (
                        <p
                          key={notice}
                          className="text-xs text-default-500 leading-relaxed"
                        >
                          {notice}
                        </p>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {data && !data.enabled && !data.confirmed && !pendingToken && !data.pendingConfig && (
                <Alert
                  color="warning"
                  description={
                    sshKeyOnly
                      ? `宿主机防火墙默认关闭：当前所有监听端口（SSH ${sshPorts.join(", ")}、面板/内核端口等）都未受 flrx 防火墙保护。首次启用引导：打开下方开关会自动预填检测到的全部 SSH 端口规则（按来源限流，IPv6 按 /64 聚合）；${sshAuthState === "key_only_confirmed" ? "已确认" : "已检测到"} SSH 密钥登录（密码登录已禁用），预填规则对任意来源开放可直接应用，也可在 SSH 规则行填来源 IP/CIDR 进一步收紧。入站/转发默认 drop，Docker 默认严格模式；点击应用后有 60 秒确认窗口，失联会自动回滚，不会无确认自动启用。`
                      : `宿主机防火墙默认关闭：当前所有监听端口（SSH ${sshPorts.join(", ")}、面板/内核端口等）都未受 flrx 防火墙保护。首次启用引导：打开下方开关会自动预填检测到的全部 SSH 端口规则（按来源限流，IPv6 按 /64 聚合）；预填规则默认对任意来源开放，应用前请务必在 SSH 规则行来源里填你的管理 IP/CIDR，否则全网可扫描爆破 SSH。入站/转发默认 drop，Docker 默认严格模式；点击应用后有 60 秒确认窗口，失联会自动回滚，不会无确认自动启用。`
                  }
                  title="防火墙未启用（新节点首次上线请配置）"
                />
              )}

              {data && !data.enabled && data.confirmed && !pendingToken && !data.pendingConfig && (
                <Alert
                  color="warning"
                  description="这台服务器曾启用并确认过宿主机防火墙，现已关闭：所有监听端口（SSH、入站、转发入口等）不再受 flrx 防火墙保护，仅剩云安全组/其他防火墙（如果有）。重新打开下方开关并应用+确认即可恢复，规则会保留上次配置。"
                  title="防火墙已关闭（曾启用）"
                />
              )}

              {probe?.tableActive && !data?.enabled && !pendingToken && !data?.pendingConfig && (
                <Alert
                  color="warning"
                  description="检测到宿主机内核已有 table inet flyx_fw 在运行，但当前面板尚未记录其规则（通常来自旧版 Agent 持久化残留或下发时连接中断）。升级节点 Agent 后点击「刷新检测」可自动同步规则；也可直接在此重新配置应用，或点击下方「关闭并清理宿主机防火墙」。"
                  title="宿主机规则与面板状态未同步"
                />
              )}

              {/* 60-second confirmation dead-man's switch banner */}
              {pendingToken && (
                <div
                  ref={confirmBannerRef}
                  className="rounded-xl border-2 border-warning bg-warning-50/70 dark:bg-warning-900/20 p-3.5 space-y-3"
                >
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert className="h-5 w-5 text-warning shrink-0 mt-0.5" />
                    <div className="space-y-1">
                      <p className="text-sm font-semibold text-warning-700 dark:text-warning-400 tabular-nums">
                        防火墙规则已临时生效！请在 {remainingSecs}{" "}
                        秒内确认保留
                      </p>
                      <p className="text-xs text-default-600 leading-relaxed">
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

              {/* Pending candidate visible without a live probe/token
                  (offline node or probe failure): never present it as
                  a normal confirmed config. */}
              {data?.pendingConfig && !pendingToken && (
                <Alert
                  color="warning"
                  description="当前显示的是尚未确认的候选配置。节点离线或无法探测，暂时无法提供确认/回滚操作；请等待节点上线并点击「刷新检测」后再确认或回滚。"
                  title="存在待确认的防火墙变更（无法获取确认令牌）"
                />
              )}

              {/* External firewall conflict warnings (UFW / firewalld) */}
              {(probe?.ufwActive || probe?.firewalldActive) && (
                <div className="rounded-xl border border-warning/60 bg-warning-50/50 dark:bg-warning-900/15 p-3.5 space-y-2.5">
                  <div className="text-[13px] font-semibold text-warning-700 dark:text-warning-400">
                    检测到外部防火墙正在运行：
                    {[
                      probe.ufwActive ? "UFW" : "",
                      probe.firewalldActive ? "firewalld" : "",
                    ]
                      .filter(Boolean)
                      .join(" / ")}
                  </div>
                  <p className="text-xs text-default-600 leading-relaxed">
                    Linux netfilter
                    会对多个防火墙表的过滤链取交集（两边都放行才通）。建议先启用并确认
                    FLYX 防火墙规则，再点击安全接管停用外部防火墙，避免无防护窗口。
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    {probe.ufwActive &&
                      (takeoverArm === "ufw" ? (
                        <div className="flex flex-wrap items-center gap-2">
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
                      ))}
                    {probe.firewalldActive &&
                      (takeoverArm === "firewalld" ? (
                        <div className="flex flex-wrap items-center gap-2">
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
                      ))}
                  </div>
                </div>
              )}

              {probe && probe.otherNftTables.length > 0 && (
                <div className="rounded-lg border border-divider bg-default-50/70 dark:bg-default-100/30 px-3 py-2 text-xs text-default-600 leading-relaxed">
                  检测到宿主机存在其他 nftables 表：
                  <code className="font-mono text-[11px] text-foreground ml-1">
                    {probe.otherNftTables.join(", ")}
                  </code>
                  （FLYX 仅管理独立表{" "}
                  <code className="font-mono text-[11px]">inet flyx_fw</code>
                  ，不会修改或删除您的自定义表，请注意 filter 链策略叠加）。
                </div>
              )}

              {/* Late-installed Docker warning */}
              {cfg.enabled &&
                cfg.dockerMode === "off" &&
                probe?.dockerInstalled && (
                  <div className="rounded-lg border border-secondary/50 bg-secondary-50/50 dark:bg-secondary-900/15 px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs text-default-700 leading-relaxed">
                      <span className="font-semibold text-secondary">
                        检测到宿主机已安装 Docker
                      </span>
                      ，但当前 Docker 放行模式为「关闭」，容器出网或{" "}
                      <code className="font-mono text-[11px]">-p</code>{" "}
                      映射端口可能被默认转发策略拦截。
                    </div>
                    <Button
                      color="secondary"
                      size="sm"
                      variant="flat"
                      onPress={() =>
                        setCfg((p) => ({ ...p, dockerMode: "strict" }))
                      }
                    >
                      一键切换为「严格模式」
                    </Button>
                  </div>
                )}

              {/* Master enable & core policy */}
              <div className="rounded-xl border border-divider p-3.5 space-y-3.5">
                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-[13px] font-semibold text-foreground">
                      启用宿主机防火墙
                    </p>
                    <p className="text-xs text-default-500 mt-0.5">
                      独立于转发与内核表；关闭时自动清理{" "}
                      <code className="font-mono text-[11px]">
                        table inet flyx_fw
                      </code>
                    </p>
                  </div>
                  <div className="shrink-0 flex items-center">
                    <Switch
                      aria-label="启用宿主机防火墙"
                      isSelected={cfg.enabled}
                      size="sm"
                      onValueChange={handleToggleEnabled}
                    />
                  </div>
                </div>

                {cfg.enabled && (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-3 border-t border-divider">
                      <Select
                        label={<FieldLabel>入站默认策略 (input)</FieldLabel>}
                        selectedKeys={[cfg.inputPolicy]}
                        size="sm"
                        onSelectionChange={(keys) => {
                          const v = Array.from(keys)[0] as "drop" | "accept";
                          if (v) setCfg((p) => ({ ...p, inputPolicy: v }));
                        }}
                      >
                        <SelectItem key="drop">
                          默认拒绝 (drop · 推荐)
                        </SelectItem>
                        <SelectItem key="accept">默认放行 (accept)</SelectItem>
                      </Select>

                      <Select
                        label={<FieldLabel>转发默认策略 (forward)</FieldLabel>}
                        selectedKeys={[cfg.forwardPolicy]}
                        size="sm"
                        onSelectionChange={(keys) => {
                          const v = Array.from(keys)[0] as "drop" | "accept";
                          if (v) setCfg((p) => ({ ...p, forwardPolicy: v }));
                        }}
                      >
                        <SelectItem key="drop">
                          默认拒绝 (drop · 推荐)
                        </SelectItem>
                        <SelectItem key="accept">默认放行 (accept)</SelectItem>
                      </Select>

                      <Select
                        label={<FieldLabel>Docker 网卡放行模式</FieldLabel>}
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
                          标准放行（桥可达除 SSH/面板/stats 外的宿主机服务、任意 -p 端口，不推荐）
                        </SelectItem>
                        <SelectItem key="strict">
                          严格模式（容器出网，-p 须配规则）
                        </SelectItem>
                      </Select>
                    </div>

                    {(cfg.inputPolicy === "accept" ||
                      cfg.forwardPolicy === "accept") && (
                      <Alert
                        color="danger"
                        description="默认策略 accept 表示未被规则命中的流量全部放行，防火墙基本不提供保护；除非明确需要兼容未知服务，请改回 drop。"
                        title="默认放行（accept）风险"
                      />
                    )}
                    {cfg.dockerMode === "standard" && (
                      <Alert
                        color="warning"
                        description="标准放行下容器桥可访问除 SSH/面板/stats 外的宿主机全部服务、任意已发布（-p）端口对任意来源放行。建议改用严格模式并按端口添加规则。"
                        title="Docker 标准放行范围过宽"
                      />
                    )}
                    {cfg.rules.some(
                      (r) =>
                        r.enabled &&
                        r.action === "accept" &&
                        r.protocol !== "udp" &&
                        parseCsv(sourcesTextMap[r.id] ?? r.sources.join(",")).length === 0 &&
                        r.sourceNodeIds.length === 0 &&
                        [2375, 2379, 3306, 5432, 5984, 6379, 9200, 10250, 11211, 27017].some(
                          (sp) =>
                            r.port.split(",").some((tok) => {
                              const t = tok.trim();
                              if (t.includes("-")) {
                                const [a, b] = t.split("-").map(Number);
                                return sp >= a && sp <= b;
                              }
                              return Number(t) === sp;
                            }),
                        ),
                    ) && (
                      <Alert
                        color="danger"
                        description="有规则将数据库/管理类敏感服务端口（Docker API/etcd/MySQL/PostgreSQL/Redis/Elasticsearch/Memcached/MongoDB 等）对任意来源放行。这类服务不应暴露全网，请限制来源 IP/节点或改走隧道。"
                        title="敏感服务端口对任意来源开放"
                      />
                    )}
                    {cfg.localForwards.some(
                      (lf) =>
                        lf.enabled &&
                        lf.protocol !== "udp" &&
                        (lf.toPort === 6365 ||
                          (lf.toPort >= 29100 && lf.toPort <= 29200) ||
                          sshPorts.includes(lf.toPort) ||
                          lf.inPort === 6365 ||
                          (lf.inPort >= 29100 && lf.inPort <= 29200) ||
                          sshPorts.includes(lf.inPort)),
                    ) && (
                      <Alert
                        color="danger"
                        description="有本机端口转发重定向到 SSH / 面板（6365）/ 内核 stats（29100-29200）敏感端口。任意来源转发到面板/stats 会被拒绝；请确认来源限制足够严格。"
                        title="本机转发指向敏感端口"
                      />
                    )}

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <Input
                        classNames={{ input: "font-mono tabular-nums" }}
                        description="0=仅动态 rt mtu，IPv6 自动-20，推荐 1420"
                        label={<FieldLabel>DNAT MSS Clamp</FieldLabel>}
                        size="sm"
                        type="number"
                        value={mssText}
                        variant="bordered"
                        onChange={(e) => setMssText(e.target.value)}
                      />

                      <div className="sm:col-span-2">
                        <Input
                          classNames={{ input: "font-mono" }}
                          description="逗号分隔（如 tailscale0, wg0），支持尾部 * 通配符"
                          label={
                            <FieldLabel>信任网卡（放行入站与转发）</FieldLabel>
                          }
                          placeholder="tailscale0, wg0"
                          size="sm"
                          value={customIfacesText}
                          variant="bordered"
                          onChange={(e) => setCustomIfacesText(e.target.value)}
                        />
                        {probe && probe.otherInterfaces.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-1.5">
                            {probe.otherInterfaces.map((iface) => (
                              <button
                                key={iface}
                                className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-default-100 hover:bg-primary/15 text-default-600 hover:text-primary transition-colors"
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

                    {/* 3 clearly labeled toggle cards */}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
                      <ToggleCard
                        checked={cfg.allowIcmp}
                        desc="IPv6 NDP / SLAAC 始终保活"
                        title="允许 ICMP / Ping"
                        onChange={(v) =>
                          setCfg((p) => ({ ...p, allowIcmp: v }))
                        }
                      />
                      <ToggleCard
                        checked={cfg.autoAllowInbounds}
                        desc={`已关联 ${managedPorts.length} 个入站 / 复用 / ACME 端口，默认任意来源`}
                        title="自动放行本节点托管端口"
                        onChange={(v) =>
                          setCfg((p) => ({ ...p, autoAllowInbounds: v }))
                        }
                      />
                      <ToggleCard
                        checked={cfg.autoAllowForwards}
                        desc={data?.hasActiveForwards ? "本机有活跃转发：入口端口任意来源（客户端接入）" : "放行 FLYX 内核 DNAT 转发流量"}
                        title="自动放行 FLYX 转发"
                        onChange={(v) =>
                          setCfg((p) => ({ ...p, autoAllowForwards: v }))
                        }
                      />
                    </div>

                    {managedPorts.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                        <span className="text-[11px] text-default-500 mr-0.5">
                          {cfg.autoAllowInbounds
                            ? "自动放行列表（标注来源范围）："
                            : "托管端口（自动放行已关，未放行，入站将不通）："}
                        </span>
                        {managedPorts.map((mp, idx) => (
                          <Chip
                            key={`${mp.protocol}-${mp.port}-${idx}`}
                            color={
                              mp.relayOnly && !mp.relayWhitelist
                                ? "danger"
                                : mp.source.includes("ACME")
                                  ? "warning"
                                  : "primary"
                            }
                            size="sm"
                            variant="flat"
                          >
                            <span className="inline-flex items-baseline gap-1 leading-none">
                              <span className="font-mono text-[11px] font-medium">
                                {mp.port}/{mp.protocol}
                              </span>
                              <span className="text-[11px] opacity-80">
                                {mp.source}
                                {mp.listenAddrs?.length
                                  ? ` · 仅 ${mp.listenAddrs.join(",")}`
                                  : ""}
                                {mp.expiresAtMs ? " · 临时" : ""}
                                {" · "}
                                {mp.allowSources?.length
                                  ? `仅 ${mp.allowSources.join(",")}`
                                  : mp.relayWhitelist
                                    ? "来源：中转白名单（内核层）"
                                    : mp.relayOnly
                                      ? "任意来源 · 仅中转未保护，可绕中转直连"
                                      : "任意来源"}
                              </span>
                            </span>
                          </Chip>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>

              {/* Custom Input Rules */}
              {cfg.enabled && (
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-[13px] font-semibold text-foreground">
                        自定义入站规则（按顺序匹配）
                      </p>
                      <p className="text-xs text-default-500 mt-0.5">
                        支持端口/范围、来源 IP/CIDR、关联面板节点白名单与新建连接限流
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
                    <div className="rounded-lg border border-dashed border-default-300 py-4 px-3 text-center text-xs text-default-500">
                      暂无自定义规则，点击上方按钮添加（默认拒绝模式下请务必保留
                      SSH 端口放行规则）。
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      <div className="hidden sm:grid sm:grid-cols-[44px_88px_108px_minmax(104px,1fr)_minmax(140px,1.35fr)_minmax(110px,1fr)_92px] items-center gap-2 border border-transparent border-l-[3px] px-2.5 text-[11px] font-medium text-default-400">
                        <span>启用</span>
                        <span>动作</span>
                        <span>协议</span>
                        <span>端口 / 范围</span>
                        <span>来源 IP / CIDR</span>
                        <span>备注</span>
                        <span className="text-right">顺序</span>
                      </div>
                      {cfg.rules.map((rule, idx) => {
                        const otherNodes = sourceNodes.filter(
                          (sn) => sn.id !== node?.id,
                        );
                        const showSecondRow =
                          otherNodes.length > 0 || rule.action === "accept";
                        return (
                          <div
                            key={rule.id}
                            className={`rounded-lg border border-l-[3px] overflow-hidden transition-opacity ${
                              !rule.enabled
                                ? "border-default-200/80 border-l-default-300 bg-default-50/40 opacity-60"
                                : rule.action === "accept"
                                  ? "border-divider border-l-success bg-content1"
                                  : "border-divider border-l-danger bg-content1"
                            }`}
                          >
                            {/* Row 1: compact single-line primary fields */}
                            <div className="grid grid-cols-2 sm:grid-cols-[44px_88px_108px_minmax(104px,1fr)_minmax(140px,1.35fr)_minmax(110px,1fr)_92px] items-center gap-2 px-2.5 py-2">
                              <div className="flex items-center">
                                <Switch
                                  aria-label={
                                    rule.enabled ? "禁用规则" : "启用规则"
                                  }
                                  isSelected={rule.enabled}
                                  size="sm"
                                  onValueChange={(v) =>
                                    updateRule(rule.id, { enabled: v })
                                  }
                                />
                              </div>

                              <Select
                                aria-label="动作"
                                classNames={{ base: "min-w-0" }}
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

                              <Select
                                aria-label="协议"
                                classNames={{ base: "min-w-0" }}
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
                                <SelectItem key="any">全部</SelectItem>
                              </Select>

                              <Input
                                aria-label="端口或范围"
                                classNames={{
                                  base: "min-w-0",
                                  input: "font-mono tabular-nums text-xs",
                                }}
                                isDisabled={rule.protocol === "any"}
                                placeholder={
                                  rule.protocol === "any"
                                    ? "留空"
                                    : "443 / 80,443"
                                }
                                size="sm"
                                value={rule.port}
                                variant="bordered"
                                onChange={(e) =>
                                  updateRule(rule.id, { port: e.target.value })
                                }
                              />

                              <Input
                                aria-label="来源 IP 或 CIDR"
                                classNames={{
                                  base: "min-w-0",
                                  input: "font-mono text-xs",
                                }}
                                placeholder="任意（可填 IP/CIDR）"
                                size="sm"
                                value={sourcesTextMap[rule.id] ?? ""}
                                variant="bordered"
                                onChange={(e) =>
                                  setSourcesTextMap((m) => ({
                                    ...m,
                                    [rule.id]: e.target.value,
                                  }))
                                }
                              />

                              <Input
                                aria-label="备注"
                                classNames={{
                                  base: "min-w-0",
                                  input: "text-xs",
                                }}
                                placeholder="备注"
                                size="sm"
                                value={rule.name}
                                variant="bordered"
                                onChange={(e) =>
                                  updateRule(rule.id, { name: e.target.value })
                                }
                              />

                              <div className="col-span-2 sm:col-span-1 flex items-center justify-end gap-1">
                                <Button
                                  isIconOnly
                                  aria-label="上移"
                                  className="h-7 w-7 min-w-7"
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
                                  className="h-7 w-7 min-w-7"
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
                                  className="h-7 w-7 min-w-7"
                                  color="danger"
                                  size="sm"
                                  variant="light"
                                  onPress={() => removeRule(rule.id)}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </div>

                            {/* Row 2: compact secondary strip (node whitelist chips + inline rate limit) */}
                            {showSecondRow && (
                              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-t border-divider/60 bg-default-50/70 dark:bg-default-100/25 px-2.5 py-1.5">
                                {otherNodes.length > 0 ? (
                                  <div className="flex flex-wrap items-center gap-1 min-w-0">
                                    <span className="text-[11px] text-default-400 shrink-0 mr-0.5">
                                      节点白名单:
                                    </span>
                                    {otherNodes.map((sn) => {
                                      const selected =
                                        rule.sourceNodeIds.includes(sn.id);
                                      return (
                                        <button
                                          key={sn.id}
                                          className={`text-[11px] leading-tight px-1.5 py-0.5 rounded-md border transition-colors ${
                                            selected
                                              ? "border-primary/60 bg-primary/15 text-primary font-medium"
                                              : "border-default-200/90 bg-content1 text-default-600 hover:border-default-300"
                                          }`}
                                          title={
                                            sn.ips.length > 0
                                              ? `${sn.name}: ${sn.ips.join(", ")}（换 IP 自动同步）`
                                              : "未检测到字面量 IP"
                                          }
                                          type="button"
                                          onClick={() =>
                                            toggleRuleSourceNode(rule.id, sn.id)
                                          }
                                        >
                                          {selected ? "✓ " : ""}
                                          {sn.name}
                                        </button>
                                      );
                                    })}
                                  </div>
                                ) : (
                                  <span />
                                )}

                                {rule.action === "accept" && (
                                  <div className="flex flex-wrap items-center gap-1.5 shrink-0 ml-auto">
                                    <div className="inline-flex items-center gap-1.5">
                                      <Switch
                                        aria-label="新建连接限流"
                                        isSelected={Boolean(rule.rateLimit)}
                                        size="sm"
                                        onValueChange={(on) =>
                                          updateRule(rule.id, {
                                            rateLimit: on
                                              ? {
                                                  count: 10,
                                                  unit: "minute",
                                                  burst: 5,
                                                }
                                              : null,
                                          })
                                        }
                                      />
                                      <button
                                        className="text-[11px] font-medium text-default-600 cursor-pointer select-none bg-transparent border-0 p-0"
                                        type="button"
                                        onClick={() =>
                                          updateRule(rule.id, {
                                            rateLimit: rule.rateLimit
                                              ? null
                                              : {
                                                  count: 10,
                                                  unit: "minute",
                                                  burst: 5,
                                                },
                                          })
                                        }
                                      >
                                        限流
                                      </button>
                                    </div>

                                    {rule.rateLimit && (
                                      <div className="flex items-center gap-1.5">
                                        <Input
                                          aria-label="限流次数"
                                          classNames={{
                                            base: "!w-[72px] shrink-0",
                                            inputWrapper: "h-7 min-h-7 px-0",
                                            input:
                                              "h-7 px-2 text-center font-mono tabular-nums text-xs",
                                          }}
                                          inputMode="numeric"
                                          size="sm"
                                          type="text"
                                          value={String(rule.rateLimit.count)}
                                          variant="bordered"
                                          onChange={(e) => {
                                            const digits = e.target.value.replace(
                                              /[^\d]/g,
                                              "",
                                            );
                                            updateRule(rule.id, {
                                              rateLimit: {
                                                ...rule.rateLimit!,
                                                count: Math.max(
                                                  1,
                                                  parseInt(digits || "1", 10) ||
                                                    1,
                                                ),
                                              },
                                            });
                                          }}
                                        />
                                        <span className="text-[11px] text-default-400">
                                          次/
                                        </span>
                                        <Select
                                          aria-label="限流单位"
                                          classNames={{
                                            base: "!w-[76px] shrink-0",
                                            trigger: "h-7 min-h-7 px-2.5",
                                          }}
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
                                          <SelectItem key="second">秒</SelectItem>
                                          <SelectItem key="minute">分</SelectItem>
                                          <SelectItem key="hour">时</SelectItem>
                                        </Select>
                                        <span className="text-[11px] text-default-400">
                                          突发
                                        </span>
                                        <Input
                                          aria-label="突发 burst"
                                          classNames={{
                                            base: "!w-[72px] shrink-0",
                                            inputWrapper: "h-7 min-h-7 px-0",
                                            input:
                                              "h-7 px-2 text-center font-mono tabular-nums text-xs",
                                          }}
                                          inputMode="numeric"
                                          size="sm"
                                          type="text"
                                          value={String(rule.rateLimit.burst)}
                                          variant="bordered"
                                          onChange={(e) => {
                                            const digits = e.target.value.replace(
                                              /[^\d]/g,
                                              "",
                                            );
                                            updateRule(rule.id, {
                                              rateLimit: {
                                                ...rule.rateLimit!,
                                                burst: Math.max(
                                                  0,
                                                  parseInt(digits || "0", 10) ||
                                                    0,
                                                ),
                                              },
                                            });
                                          }}
                                        />
                                      </div>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {/* Local Port Redirects */}
              {cfg.enabled && (
                <div className="space-y-2 pt-2 border-t border-divider">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-[13px] font-semibold text-foreground">
                        本机端口转发（nftables redirect）
                      </p>
                      <p className="text-xs text-default-500 mt-0.5">
                        将入口端口重定向至本机另一监听端口（目标服务需监听
                        0.0.0.0 / :: 或接口 IP）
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
                    <div className="space-y-1.5">
                      <div className="hidden sm:grid sm:grid-cols-[44px_108px_84px_84px_minmax(130px,1.35fr)_minmax(100px,1fr)_36px] items-center gap-2 border border-transparent px-2.5 text-[11px] font-medium text-default-400">
                        <span>启用</span>
                        <span>协议</span>
                        <span>入口端口</span>
                        <span>目标端口</span>
                        <span>来源 IP / CIDR</span>
                        <span>备注</span>
                        <span />
                      </div>
                      {cfg.localForwards.map((lf) => (
                        <div
                          key={lf.id}
                          className={`rounded-lg border px-2.5 py-2 transition-opacity ${
                            lf.enabled
                              ? "border-divider bg-content1"
                              : "border-default-200/80 bg-default-50/40 opacity-60"
                          }`}
                        >
                          <div className="grid grid-cols-2 sm:grid-cols-[44px_108px_84px_84px_minmax(130px,1.35fr)_minmax(100px,1fr)_36px] items-center gap-2">
                            <div className="flex items-center">
                              <Switch
                                aria-label={
                                  lf.enabled ? "禁用本机转发" : "启用本机转发"
                                }
                                isSelected={lf.enabled}
                                size="sm"
                                onValueChange={(v) =>
                                  updateLocalForward(lf.id, { enabled: v })
                                }
                              />
                            </div>

                            <Select
                              aria-label="协议"
                              classNames={{ base: "min-w-0" }}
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

                            <Input
                              aria-label="入口端口"
                              classNames={{
                                base: "min-w-0",
                                input: "font-mono tabular-nums text-xs",
                              }}
                              placeholder="入口"
                              size="sm"
                              type="number"
                              value={String(lf.inPort || "")}
                              variant="bordered"
                              onChange={(e) =>
                                updateLocalForward(lf.id, {
                                  inPort:
                                    parseInt(e.target.value || "0", 10) || 0,
                                })
                              }
                            />

                            <Input
                              aria-label="目标端口"
                              classNames={{
                                base: "min-w-0",
                                input: "font-mono tabular-nums text-xs",
                              }}
                              placeholder="目标"
                              size="sm"
                              type="number"
                              value={String(lf.toPort || "")}
                              variant="bordered"
                              onChange={(e) =>
                                updateLocalForward(lf.id, {
                                  toPort:
                                    parseInt(e.target.value || "0", 10) || 0,
                                })
                              }
                            />

                            <Input
                              aria-label="来源 IP 或 CIDR"
                              classNames={{
                                base: "min-w-0",
                                input: "font-mono text-xs",
                              }}
                              placeholder="任意（可填 IP/CIDR）"
                              size="sm"
                              value={lfSourcesTextMap[lf.id] ?? ""}
                              variant="bordered"
                              onChange={(e) =>
                                setLfSourcesTextMap((m) => ({
                                  ...m,
                                  [lf.id]: e.target.value,
                                }))
                              }
                            />

                            <Input
                              aria-label="备注"
                              classNames={{
                                base: "min-w-0",
                                input: "text-xs",
                              }}
                              placeholder="备注"
                              size="sm"
                              value={lf.name}
                              variant="bordered"
                              onChange={(e) =>
                                updateLocalForward(lf.id, {
                                  name: e.target.value,
                                })
                              }
                            />

                            <div className="col-span-2 sm:col-span-1 flex justify-end">
                              <Button
                                isIconOnly
                                aria-label="删除本机转发"
                                className="h-7 w-7 min-w-7"
                                color="danger"
                                size="sm"
                                variant="light"
                                onPress={() => removeLocalForward(lf.id)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Preview nftables script */}
              {previewOpen && (
                <div className="space-y-2 pt-2 border-t border-divider">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-foreground">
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
                  <pre className="rounded-lg border border-divider bg-default-50 dark:bg-default-100/40 p-3 text-xs font-mono leading-relaxed overflow-x-auto max-h-64 whitespace-pre">
                    {previewScript}
                  </pre>
                </div>
              )}
            </>
          )}
        </ModalBody>

        <ModalFooter className="flex flex-wrap items-center justify-between gap-2">
          <Button
            isDisabled={!node || !data || loading || busy || previewLoading}
            isLoading={previewLoading}
            size="sm"
            startContent={<Code2 className="h-4 w-4" />}
            variant="flat"
            onPress={() => void handlePreview()}
          >
            预览 nftables 规则
          </Button>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="flat" onPress={onClose}>
              关闭
            </Button>
            <Button
              color={cfg.enabled ? "primary" : "warning"}
              isDisabled={
                !data?.online ||
                !probe?.nftAvailable ||
                probe?.nftPermissionOk === false ||
                busy ||
                loading ||
                previewLoading ||
                Boolean(data?.pendingConfig && !pendingToken)
              }
              isLoading={busy}
              size="sm"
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

    {/* Risk-warning summary: pops on open only while
        unacknowledged warnings exist; 全部已知悉 confirms
        every ackable one on this node at once, after which
        they collapse to the one-line weak hint. */}
    <Modal
      isOpen={warningSummaryOpen && Boolean(node)}
      placement="center"
      scrollBehavior="inside"
      size="lg"
      onOpenChange={(open) => {
        if (!open && !ackAllBusy) setWarningSummaryOpen(false);
      }}
    >
      <ModalContent>
        <ModalHeader className="flex flex-col gap-1">
          <div className="flex items-center gap-2 pr-8">
            <ShieldAlert className="h-4 w-4 text-warning shrink-0" />
            <h2 className="text-base font-semibold tracking-tight">
              风险警告（{unackedWarnings.length} 项未确认）
            </h2>
          </div>
          <p className="text-xs font-normal text-default-500">
            {node?.name} ·
            已知悉后降为弱提示且不再徽标提示，相关配置变化后重新提示；真故障不在此列，仍会在防火墙面板红框与列表徽标提示。
          </p>
        </ModalHeader>
        <ModalBody className="space-y-3">
          {unackedWarnings.length > 0 ? (
            unackedWarnings.map(renderWarningRow)
          ) : (
            <p className="text-xs text-default-500">已全部确认。</p>
          )}
        </ModalBody>
        <ModalFooter className="flex flex-wrap items-center justify-end gap-2">
          <Button
            isDisabled={ackAllBusy}
            size="sm"
            variant="flat"
            onPress={() => setWarningSummaryOpen(false)}
          >
            稍后处理
          </Button>
          <Button
            color="primary"
            isDisabled={Boolean(warningAckBusy) || sshKeyLoginBusy}
            isLoading={ackAllBusy}
            size="sm"
            onPress={() => void handleAckAllWarnings()}
          >
            {unackedWarnings.some((w) => w.ackable)
              ? "全部已知悉"
              : "知道了"}
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
    </>
  );
}
