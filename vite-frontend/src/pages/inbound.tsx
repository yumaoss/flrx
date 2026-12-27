import type { InboundPrecheckResult, RemoteSourceItem } from "@/api";
import type {
  InboundApiItem,
  InboundRelayApiItem,
  KernelApiItem,
  KernelCapabilitiesApiData,
  NodeApiItem,
} from "@/api/types";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import toast from "react-hot-toast";
import {
  AlertTriangle,
  ChevronsDownUp,
  ChevronsUpDown,
  Copy,
  LayoutGrid,
  List,
  Table2,
} from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";

import { getStoredValue, setStoredValue } from "@/utils/identity-storage";
import {
  batchDeleteInbounds,
  batchToggleInbounds,
  deleteInbound,
  getInboundList,
  getInboundPrecheck,
  getInboundRelays,
  getKernelCapabilities,
  getKernelList,
  getNodeList,
  getRemoteSources,
  probeInbounds,
  regenerateInbound,
  resetInboundTraffic,
  toggleInbound,
} from "@/api";
import {
  AnimatedPage,
  StaggerItem,
  StaggerList,
} from "@/components/animated-page";
import { PageLoadingState } from "@/components/page-state";
import {
  FilterPills,
  PageHeader,
  PageTabs,
  PageToolbar,
  ToolbarButton,
  ToolbarSelect,
  ViewModeSwitch,
  type FilterPillItem,
} from "@/components/page-kit";
import { useI18n } from "@/i18n";
import { useLocalStorageState } from "@/hooks/use-local-storage-state";
import {
  markPageCached,
  pageCached,
  useCachedState,
} from "@/hooks/use-cached-state";
import { useVisiblePolling } from "@/hooks/use-visible-polling";
import { GroupHeader, groupItems, useCollapsed } from "@/pages/inbound/group";
import {
  InboundCard,
  InboundTable,
  getInboundHealth,
  type InboundCardActions,
  type InboundGroupMode,
  type InboundRelayFilter,
  type InboundSortMode,
  type InboundStatusFilter,
  type InboundViewMode,
} from "@/pages/inbound/inbound-views";
import { LatencyCell } from "@/components/latency-cell";
import { RouteModal } from "@/components/route-modal";
import { LatencyTrendModal } from "@/components/lazy-charts";
import { ActionSheet } from "@/components/action-sheet";
import { SplitModal } from "@/pages/inbound/split-modal";
import {
  EXTERNAL_LABEL,
  ExternalEditModal,
  ImportModal,
  externalHost,
} from "@/pages/inbound/external";
import { InboundFormModal } from "@/pages/inbound/inbound-form-modal";
import { type NodeHubState } from "@/pages/node-hub";
import { nodeRegionLabel } from "@/pages/node/region";
import { RelayModal } from "@/pages/inbound/relay-modal";
import { isAmbiguousFailure } from "@/api/error-message";
import { sourceLastErrorKind } from "@/pages/inbound/import-issues";
import { RemoteSourcesSection } from "@/pages/inbound/sources";
import {
  MihomoPreviewModal,
  ShareModal,
  copyText,
} from "@/pages/inbound/share";
import { TagChips, TagsModal, collectTags } from "@/pages/inbound/tags";
import {
  type InboundForm,
  KERNEL_LABELS,
  SECURITY_FIELDS,
  SETTINGS_FIELDS,
  TRANSPORT_FIELDS,
  describeInbound,
  emptyForm,
  fieldKeys,
  kernelStatusText,
  formFromItem,
  storedListText,
  storedText,
} from "@/pages/inbound/presets";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Card, CardBody } from "@/shadcn-bridge/heroui/card";
import { Checkbox } from "@/shadcn-bridge/heroui/checkbox";
import { Chip } from "@/shadcn-bridge/heroui/chip";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import { Switch } from "@/shadcn-bridge/heroui/switch";
import { formatTraffic } from "@/utils/traffic";
import { latestProbe } from "@/utils/latest-probe";

const modalBase = "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden";

type ConfirmAction = "delete" | "regenerate" | "reset";

type PageTab = "inbounds" | "sources";

const TAB_KEY = "flyx_inbound_tab";

/** Remembers the selected tab; a convenience only, so storage errors are ignored. */
function usePageTab(): [PageTab, (t: PageTab) => void] {
  const [tab, setTabState] = useState<PageTab>(() => {
    try {
      const v = getStoredValue(localStorage, TAB_KEY);

      return v === "sources" ? v : "inbounds";
    } catch {
      return "inbounds";
    }
  });
  const setTab = useCallback((t: PageTab) => {
    setTabState(t);
    try {
      setStoredValue(localStorage, TAB_KEY, t);
    } catch {
      // Ignored.
    }
  }, []);

  return [tab, setTab];
}

const CONFIRM_TEXT: Record<
  ConfirmAction,
  { title: string; body: string; button: string; color: "danger" | "warning" }
> = {
  delete: {
    title: "删除入站",
    body: "删除后服务器上的该服务会立即停止，且无法恢复。",
    button: "确认删除",
    color: "danger",
  },
  regenerate: {
    title: "重新生成密钥",
    body: "会重新生成 UUID / 密码 / Reality 密钥，已有客户端需要重新导入配置。",
    button: "重新生成",
    color: "warning",
  },
  reset: {
    title: "重置流量",
    body: "将该入站的上传和下载流量清零。",
    button: "重置",
    color: "warning",
  },
};

function detailRows(item: InboundApiItem): Array<[string, string]> {
  const host = item.shareAddress || item.shareHost || item.nodeServerIp;

  if (item.importedParams) {
    return [
      ["地址", host],
      ["端口", String(item.port)],
      ["协议", describeInbound(item)],
      ...item.importedParams,
    ];
  }
  const rows: Array<[string, string]> = [
    ["地址", host],
    ["端口", String(item.port)],
    ["协议", describeInbound(item)],
  ];

  if (item.sharePort && item.sharePort !== item.port) {
    rows.push(["分享端口", String(item.sharePort)]);
  }
  if (item.muxPort) {
    rows.push(["端口复用", `SNI 分流 → 127.0.0.1:${item.muxPort}`]);
  }
  const s = item.settings;
  const t = item.transport;
  const sec = item.security;

  // Alias-aware: stock/imported rows may carry only an alias
  // spelling (user/psk/cipher/version/serverName/fp/...), and list
  // values may be the comma-string form — reading canonical keys
  // alone hides them, and .join on a string would throw.
  const uuid = storedText(s, fieldKeys(SETTINGS_FIELDS, "uuid"));
  const username = storedText(s, fieldKeys(SETTINGS_FIELDS, "username"));
  const method = storedText(s, fieldKeys(SETTINGS_FIELDS, "method"));
  const password = storedText(s, fieldKeys(SETTINGS_FIELDS, "password"));
  const snellVersion = storedText(
    s,
    fieldKeys(SETTINGS_FIELDS, "snellVersion"),
  );
  const snellMode = storedText(s, fieldKeys(SETTINGS_FIELDS, "snellMode"));

  if (uuid) rows.push(["UUID", uuid]);
  if (username) rows.push(["用户名", username]);
  if (s.flow) rows.push(["Flow", s.flow]);
  if (method) rows.push(["加密方式", method]);
  if (password)
    rows.push([item.protocol === "snell" ? "PSK" : "密码", password]);
  if (snellVersion) rows.push(["Snell 版本", `v${snellVersion}`]);
  if (snellMode) rows.push(["流量整形", snellMode]);
  if (item.protocol === "mieru") {
    if (s.mtu) rows.push(["MTU", String(s.mtu)]);
    const mux = storedText(s, fieldKeys(SETTINGS_FIELDS, "mieruMultiplexing"));
    const handshake = storedText(
      s,
      fieldKeys(SETTINGS_FIELDS, "mieruHandshakeMode"),
    );

    if (mux) rows.push(["多路复用", mux]);
    if (handshake) rows.push(["握手模式", handshake]);
  }
  if (s.masquerade) rows.push(["伪装网站", s.masquerade]);
  const obfsPassword = storedText(
    s,
    fieldKeys(SETTINGS_FIELDS, "obfsPassword"),
  );

  if (obfsPassword) rows.push(["Salamander 混淆密码", obfsPassword]);
  const portHopping = storedListText(
    s,
    fieldKeys(SETTINGS_FIELDS, "portHopping"),
  );

  if (portHopping) rows.push(["端口跳跃", `${portHopping}（UDP）`]);
  const tPath = storedText(t, fieldKeys(TRANSPORT_FIELDS, "path"));
  const tHost = storedText(t, fieldKeys(TRANSPORT_FIELDS, "host"));
  const serviceName = storedText(t, fieldKeys(TRANSPORT_FIELDS, "serviceName"));

  if (tPath) rows.push(["路径", tPath]);
  if (tHost) rows.push(["Host", tHost]);
  if (serviceName) rows.push(["serviceName", serviceName]);
  if (t.mode) rows.push(["XHTTP 模式", t.mode]);
  const sni =
    storedText(
      sec,
      fieldKeys(SECURITY_FIELDS, "sni").filter((k) => k !== "serverNames"),
    ) ||
    storedListText(sec, fieldKeys(SECURITY_FIELDS, "serverNames"))
      .split(",")[0]
      ?.trim() ||
    "";

  if (sni) {
    rows.push([sec.type === "shadowtls" ? "ShadowTLS 伪装网站" : "SNI", sni]);
  }
  const shadowTlsPassword =
    sec.type === "shadowtls"
      ? storedText(sec, fieldKeys(SECURITY_FIELDS, "shadowTlsPassword"))
      : storedText(sec, ["shadowTlsPassword"]);

  if (shadowTlsPassword) {
    rows.push(["ShadowTLS 密码", shadowTlsPassword]);
    rows.push([
      "ShadowTLS 版本",
      storedText(sec, fieldKeys(SECURITY_FIELDS, "shadowTlsVersion")) || "3",
    ]);
  }
  const fingerprint = storedText(
    sec,
    fieldKeys(SECURITY_FIELDS, "fingerprint"),
  );

  if (fingerprint) rows.push(["指纹 (fp)", fingerprint]);
  if (sec.realityPublicKey)
    rows.push(["Reality 公钥 (pbk)", sec.realityPublicKey]);
  // Stored shortIds may be the comma-string form or an alias key.
  const shortId = storedListText(
    sec,
    fieldKeys(SECURITY_FIELDS, "realityShortIds"),
  )
    .split(",")[0]
    ?.trim();

  if (shortId) {
    rows.push(["shortId (sid)", shortId]);
  }
  if (
    sec.type === "tls" &&
    storedText(sec, fieldKeys(SECURITY_FIELDS, "certMode")) === "self"
  ) {
    rows.push(["证书", "自签（客户端需允许不安全证书或固定证书）"]);
  }
  if (
    sec.type === "tls" &&
    storedText(sec, fieldKeys(SECURITY_FIELDS, "certMode")) === "acme"
  ) {
    rows.push([
      "证书",
      `自动申请（${sec.acmeDns ? `${sec.acmeDns} DNS 验证` : "HTTP 验证"}）`,
    ]);
  }

  return rows;
}

/** Servers first, then hand-imported nodes, then each remote source. */
function groupKeyOf(i: InboundApiItem): string {
  if (!i.external) return String(i.nodeId);

  return i.sourceId ? `source:${i.sourceId}` : "external";
}

function groupLabelOf(i: InboundApiItem): string {
  if (!i.external) return i.nodeName || `服务器 ${i.nodeId}`;

  return i.sourceId ? `订阅源 · ${i.sourceName || i.sourceId}` : EXTERNAL_LABEL;
}

function groupRank(key: string): number {
  return key.startsWith("source:") ? 2 : key === "external" ? 1 : 0;
}

const PAGE = "inbound";

/** Route state for deep-linking from the Servers page (e.g. "2 入站"). */
export interface InboundPageState {
  nodeId?: number;
}

export default function InboundPage() {
  const { t: tr } = useI18n();
  const location = useLocation();
  // A revisit shows the last data at once and reloads in the background.
  const [loading, setLoading] = useState(() => !pageCached(PAGE));
  const [caps, setCaps] = useCachedState<KernelCapabilitiesApiData | null>(
    PAGE,
    "caps",
    null,
  );
  const [nodes, setNodes] = useCachedState<NodeApiItem[]>(PAGE, "nodes", []);
  const [kernels, setKernels] = useCachedState<KernelApiItem[]>(
    PAGE,
    "kernels",
    [],
  );
  const [inbounds, setInbounds] = useCachedState<InboundApiItem[]>(
    PAGE,
    "inbounds",
    [],
  );
  const [relays, setRelays] = useCachedState<InboundRelayApiItem[]>(
    PAGE,
    "relays",
    [],
  );
  const [isCollapsed, toggleCollapsed, setManyCollapsed] = useCollapsed();
  const [searchKeyword, setSearchKeyword] = useLocalStorageState(
    "inbound-search-keyword",
    "",
  );
  const [rawViewMode, setViewMode] = useLocalStorageState<InboundViewMode>(
    "inbound-view-mode",
    "cards",
  );
  const viewMode: InboundViewMode =
    rawViewMode === "table" || rawViewMode === "list" ? rawViewMode : "cards";
  const [groupMode, setGroupMode] = useLocalStorageState<InboundGroupMode>(
    "inbound-group-mode",
    "server",
  );
  const [statusFilter, setStatusFilter] = useState<InboundStatusFilter>("all");
  const [relayFilter, setRelayFilter] = useState<InboundRelayFilter>("all");
  const [sortMode, setSortMode] = useLocalStorageState<InboundSortMode>(
    "inbound-sort-mode",
    "default",
  );
  const [selectedGroupKey, setSelectedGroupKey] = useState("");
  const [tagFilter, setTagFilter] = useLocalStorageState(
    "inbound-tag-filter",
    "",
  );
  const [tagTarget, setTagTarget] = useState<{
    ids: number[];
    tags: string[];
    title: string;
  } | null>(null);
  const [tab, setTab] = usePageTab();
  const navigate = useNavigate();
  const [sheetFor, setSheetFor] = useState<number | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [externalEdit, setExternalEdit] = useState<InboundApiItem | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [formInitial, setFormInitial] = useState<InboundForm>(() =>
    emptyForm(null),
  );
  const [details, setDetails] = useState<InboundApiItem | null>(null);
  const [sharing, setSharing] = useState<InboundApiItem | null>(null);
  const [previewing, setPreviewing] = useState<InboundApiItem | null>(null);
  const [relaying, setRelaying] = useState<InboundApiItem | null>(null);
  const [splitting, setSplitting] = useState<InboundApiItem | null>(null);
  const [confirm, setConfirm] = useState<{
    action: ConfirmAction;
    item: InboundApiItem;
  } | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [toggling, setToggling] = useState<number | null>(null);
  const [selectMode, setSelectMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [batchDeleteOpen, setBatchDeleteOpen] = useState(false);
  const [batchDeleting, setBatchDeleting] = useState(false);
  const [batchToggling, setBatchToggling] = useState(false);
  const [probing, setProbing] = useState(false);
  const [probingIds, setProbingIds] = useState<Set<number>>(new Set());
  const [routeNode, setRouteNode] = useState<{
    id: number;
    name: string;
  } | null>(null);
  const [trendNode, setTrendNode] = useState<{
    id: number;
    name: string;
  } | null>(null);
  const [sources, setSources] = useCachedState<RemoteSourceItem[]>(
    PAGE,
    "sources",
    [],
  );
  // Stored inbounds the panel can no longer render for their
  // kernel, with the server's authoritative counts and coverage
  // boundary (older backends send only checked + issues).
  const [precheck, setPrecheck] = useState<InboundPrecheckResult | null>(null);
  const [precheckStale, setPrecheckStale] = useState(false);
  const [precheckError, setPrecheckError] = useState("");
  const loadingRef = useRef(false);
  const reloadPendingRef = useRef(false);
  const metadataLoadedAtRef = useRef(0);
  const precheckRetryRef = useRef(false);

  // Consume deep-link filter (e.g. clicking "2 入站" on a server card).
  useEffect(() => {
    const state = location.state as InboundPageState | null;

    if (state?.nodeId) {
      setTab("inbounds");
      setGroupMode("server");
      setSelectedGroupKey(String(state.nodeId));
      navigate(location.pathname, { replace: true });
    }
  }, [location.pathname, location.state, navigate, setGroupMode, setTab]);

  const loadData = useCallback(
    async (initial = false, options?: { silent?: boolean }): Promise<void> => {
      const silent = options?.silent ?? false;

      if (loadingRef.current) {
        if (!silent && !initial) reloadPendingRef.current = true;

        return;
      }
      loadingRef.current = true;
      if (initial) setLoading(true);
      try {
        // Status comes with every poll; form capabilities and subscription
        // sources at most every thirty seconds.
        const metadata =
          !silent || Date.now() - metadataLoadedAtRef.current >= 30_000;
        const shouldPrecheck = metadata || precheckRetryRef.current;
        const [
          capsRes,
          nodeRes,
          kernelRes,
          inboundRes,
          sourceRes,
          relayRes,
          precheckRes,
        ] = await Promise.all([
          metadata ? getKernelCapabilities() : null,
          metadata ? getNodeList() : null,
          metadata ? getKernelList() : null,
          getInboundList(),
          metadata ? getRemoteSources() : null,
          getInboundRelays(0).catch(() => null),
          shouldPrecheck ? getInboundPrecheck().catch(() => null) : null,
        ]);

        if (metadata) metadataLoadedAtRef.current = Date.now();
        if (shouldPrecheck) {
          if (precheckRes?.code === 0) {
            setPrecheck(precheckRes.data ?? null);
            setPrecheckStale(false);
            setPrecheckError("");
            precheckRetryRef.current = false;
          } else if (!(precheckRes?.code === -2 && !precheckRes.msg)) {
            // Keep the last result but mark it stale instead of
            // silently presenting it as current (or as clean), and
            // schedule a retry on the next poll instead of waiting 30s.
            setPrecheckStale(true);
            setPrecheckError(precheckRes?.msg || "");
            precheckRetryRef.current = true;
          }
        }
        if (capsRes?.code === 0) setCaps(capsRes.data);
        if (sourceRes?.code === 0) setSources(sourceRes.data ?? []);
        if (nodeRes?.code === 0) setNodes(nodeRes.data || []);
        if (kernelRes?.code === 0) setKernels(kernelRes.data || []);
        if (relayRes?.code === 0) setRelays(relayRes.data || []);
        if (inboundRes.code === 0) {
          const rows = inboundRes.data || [];

          setInbounds((prev) => {
            const previous = new Map(prev.map((i) => [i.id, i]));

            return rows.map((i) => ({
              ...i,
              probe: latestProbe(i.probe, previous.get(i.id)?.probe),
            }));
          });
          markPageCached(PAGE);
          setSelectedIds((prev) => {
            if (prev.size === 0) return prev;
            const alive = new Set(rows.map((i) => i.id));

            return new Set([...prev].filter((id) => alive.has(id)));
          });
        } else if (!silent && inboundRes.code !== -2) {
          // Code -2 is a cancelled request, not a failure — never toast it.
          toast.error(inboundRes.msg || "获取入站列表失败");
        }
      } catch {
        if (!silent) toast.error("加载数据失败");
      } finally {
        loadingRef.current = false;
        if (initial) setLoading(false);
        if (reloadPendingRef.current) {
          reloadPendingRef.current = false;
          void loadData(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    // With cached data on screen, reload silently without the loading state.
    const cached = pageCached(PAGE);

    loadData(!cached, { silent: cached });
  }, [loadData]);
  useVisiblePolling(
    useCallback(() => loadData(false, { silent: true }), [loadData]),
  );

  const relaysByInbound = useMemo(() => {
    const map = new Map<number, InboundRelayApiItem[]>();

    for (const r of relays) {
      const list = map.get(r.inboundId);

      if (list) list.push(r);
      else map.set(r.inboundId, [r]);
    }

    return map;
  }, [relays]);

  const nodeRegionMap = useMemo(() => {
    const map = new Map<number, string>();

    for (const n of nodes) {
      const code = (n.region || n.regionDetected || "").trim();

      if (code) map.set(n.id, code);
    }

    return map;
  }, [nodes]);

  const allTags = useMemo(() => collectTags(inbounds), [inbounds]);
  // A remembered tag that no node carries any more filters nothing.
  const activeTag = allTags.includes(tagFilter) ? tagFilter : "";

  const statusCounts = useMemo(() => {
    let running = 0;
    let issue = 0;
    let disabled = 0;

    for (const i of inbounds) {
      const h = getInboundHealth(i);

      if (!i.enabled) disabled++;
      else if (h.running) running++;
      else issue++;
    }

    return { all: inbounds.length, running, issue, disabled };
  }, [inbounds]);

  const sortItems = useCallback(
    (items: InboundApiItem[]) => {
      if (sortMode === "default") return items;
      const copy = [...items];

      if (sortMode === "traffic_desc") {
        copy.sort(
          (a, b) =>
            b.uploadBytes + b.downloadBytes - (a.uploadBytes + a.downloadBytes),
        );
      } else if (sortMode === "name_asc") {
        copy.sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
      } else if (sortMode === "port_asc") {
        copy.sort((a, b) => a.port - b.port);
      }

      return copy;
    },
    [sortMode],
  );

  // Base filtered list (before the horizontal group pill selection).
  const baseFiltered = useMemo(() => {
    const kw = searchKeyword.trim().toLowerCase();

    const matched = inbounds.filter((i) => {
      if (activeTag && !(i.tags ?? []).includes(activeTag)) return false;
      if (statusFilter !== "all") {
        const h = getInboundHealth(i);

        if (statusFilter === "running" && !h.running) return false;
        if (statusFilter === "disabled" && i.enabled) return false;
        if (statusFilter === "issue" && (h.running || !i.enabled)) return false;
      }
      if (relayFilter !== "all") {
        const count = relaysByInbound.get(i.id)?.length || i.relayCount;

        if (relayFilter === "relayed" && count <= 0) return false;
        if (relayFilter === "direct" && count > 0) return false;
      }
      if (kw) {
        const hay = [
          i.name,
          i.nodeName,
          i.sourceName,
          i.protocol,
          String(i.port),
          i.remark,
          ...(i.tags ?? []),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();

        if (!hay.includes(kw)) return false;
      }

      return true;
    });

    return sortItems(matched);
  }, [
    inbounds,
    activeTag,
    statusFilter,
    relayFilter,
    searchKeyword,
    relaysByInbound,
    sortItems,
  ]);

  const groupMetaOf = useCallback(
    (i: InboundApiItem): { key: string; title: string; rank: number } => {
      switch (groupMode) {
        case "region": {
          if (i.external) {
            return {
              key: i.sourceId ? `source:${i.sourceId}` : "external",
              title: groupLabelOf(i),
              rank: i.sourceId ? 2 : 1,
            };
          }
          const code = nodeRegionMap.get(i.nodeId) || "";

          return {
            key: code || "unknown",
            title: code ? nodeRegionLabel(code) : tr("未设置地区"),
            rank: code ? 0 : 1,
          };
        }
        case "protocol": {
          const proto = (i.protocol || "unknown").toUpperCase();

          return { key: proto, title: proto, rank: 0 };
        }
        case "tag": {
          const first = i.tags?.[0]?.trim() || "";

          return {
            key: first || "__untagged__",
            title: first ? `# ${first}` : tr("未打标签"),
            rank: first ? 0 : 1,
          };
        }
        case "server":
        default: {
          const key = groupKeyOf(i);

          return { key, title: groupLabelOf(i), rank: groupRank(key) };
        }
      }
    },
    [groupMode, nodeRegionMap, tr],
  );

  const inboundGroups = useMemo(() => {
    if (groupMode === "none") return [];
    const rankMap = new Map<string, number>();
    const groups = groupItems(
      baseFiltered,
      (i) => {
        const m = groupMetaOf(i);

        rankMap.set(m.key, m.rank);

        return m.key;
      },
      (_key, first) => groupMetaOf(first).title,
    );

    return groups.sort(
      (a, b) =>
        (rankMap.get(a.key) ?? 0) - (rankMap.get(b.key) ?? 0) ||
        a.title.localeCompare(b.title, "zh-CN"),
    );
  }, [baseFiltered, groupMode, groupMetaOf]);

  const activeGroupKey =
    groupMode !== "none" &&
    selectedGroupKey &&
    inboundGroups.some((g) => g.key === selectedGroupKey)
      ? selectedGroupKey
      : "";

  const filtered = useMemo(() => {
    if (!activeGroupKey) return baseFiltered;

    return (
      inboundGroups.find((g) => g.key === activeGroupKey)?.items ?? baseFiltered
    );
  }, [activeGroupKey, baseFiltered, inboundGroups]);

  const groupPills: FilterPillItem<string>[] = useMemo(() => {
    if (groupMode === "none" || inboundGroups.length <= 1) return [];

    return [
      { key: "", label: tr("全部"), count: baseFiltered.length },
      ...inboundGroups.map((g) => {
        const hasBad = g.items.some(
          (i) => getInboundHealth(i).status === "bad",
        );
        const hasWarn = g.items.some(
          (i) => getInboundHealth(i).status === "warn",
        );

        return {
          key: g.key,
          label: g.title,
          count: g.items.length,
          tone: hasBad
            ? ("danger" as const)
            : hasWarn
              ? ("warning" as const)
              : ("default" as const),
        };
      }),
    ];
  }, [groupMode, inboundGroups, baseFiltered.length, tr]);

  const grouped =
    groupMode !== "none" && !activeGroupKey && inboundGroups.length > 1;

  const openCreate = () => {
    const firstKernelNode = kernels[0]?.nodeId;

    setFormInitial(
      emptyForm(caps, firstKernelNode ? String(firstKernelNode) : ""),
    );
    setFormOpen(true);
  };

  const openTags = (item: InboundApiItem) =>
    setTagTarget({ ids: [item.id], tags: item.tags ?? [], title: item.name });

  const openEdit = (item: InboundApiItem) => {
    setFormInitial(formFromItem(item));
    setFormOpen(true);
  };

  // Kernels live under 节点 → 内核.
  const handleInstallFromForm = useCallback(
    (nodeId: number, kernelType: string) => {
      setFormOpen(false);
      navigate("/node", {
        state: { install: { nodeId, kernelType } } satisfies NodeHubState,
      });
    },
    [navigate],
  );

  const handleToggle = async (item: InboundApiItem) => {
    setToggling(item.id);
    try {
      const res = await toggleInbound(item.id, !item.enabled);

      if (res.code !== 0) {
        toast.error(res.msg || "操作失败");
      } else if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️" });
      }
      await loadData(false);
    } finally {
      setToggling(null);
    }
  };

  const runConfirm = async () => {
    if (!confirm) return;
    setConfirmLoading(true);
    try {
      const { action, item } = confirm;
      const res =
        action === "delete"
          ? await deleteInbound(item.id)
          : action === "regenerate"
            ? await regenerateInbound(item.id)
            : await resetInboundTraffic(item.id);

      if (res.code !== 0) {
        // Timeout/drop: the delete/regenerate may have landed.
        // Refresh to the actual state instead of leaving the
        // stale row (and a retry that acts on it) on screen.
        toast.error(
          isAmbiguousFailure(res)
            ? "请求超时，结果未知，已刷新列表确认"
            : res.msg || "操作失败",
        );
        setConfirm(null);
        await loadData(false);

        return;
      }
      if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️" });
      } else {
        toast.success("操作成功");
      }
      setConfirm(null);
      await loadData(false);
    } finally {
      setConfirmLoading(false);
    }
  };

  const allFilteredSelected =
    filtered.length > 0 && filtered.every((i) => selectedIds.has(i.id));

  const toggleSelect = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);

      if (next.has(id)) next.delete(id);
      else next.add(id);

      return next;
    });
  };

  const toggleSelectAll = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);

      for (const i of filtered) {
        if (allFilteredSelected) next.delete(i.id);
        else next.add(i.id);
      }

      return next;
    });
  };

  const exitSelectMode = () => {
    setSelectMode(false);
    setSelectedIds(new Set());
  };

  const runBatchDelete = async () => {
    if (selectedIds.size === 0) return;
    setBatchDeleting(true);
    try {
      const res = await batchDeleteInbounds([...selectedIds]);

      if (res.code !== 0) {
        toast.error(
          isAmbiguousFailure(res)
            ? "请求超时，结果未知，已刷新列表确认（部分入站可能已删除）"
            : res.msg || "删除失败",
        );
        setBatchDeleteOpen(false);
        exitSelectMode();
        await loadData(false);

        return;
      }
      const { successCount = 0, failCount = 0 } = res.data ?? {};

      if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️" });
      } else if (failCount > 0) {
        toast(`已删除 ${successCount} 个，${failCount} 个失败`, {
          icon: "⚠️",
        });
      } else {
        toast.success(`已删除 ${successCount} 个入站`);
      }
      setBatchDeleteOpen(false);
      exitSelectMode();
      await loadData(false);
    } catch {
      toast.error("删除失败");
    } finally {
      setBatchDeleting(false);
    }
  };

  const runBatchToggle = async (enabled: boolean) => {
    if (selectedIds.size === 0) return;
    setBatchToggling(true);
    try {
      const res = await batchToggleInbounds([...selectedIds], enabled);

      if (res.code !== 0) {
        toast.error(
          isAmbiguousFailure(res)
            ? "请求超时，结果未知，已刷新列表确认"
            : res.msg || "操作失败",
        );
        exitSelectMode();
        await loadData(false);

        return;
      }
      const { successCount = 0, failCount = 0 } = res.data ?? {};
      const verb = enabled ? "启用" : "停用";

      if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️" });
      } else if (failCount > 0) {
        toast(`已${verb} ${successCount} 个，${failCount} 个失败`, {
          icon: "⚠️",
        });
      } else {
        toast.success(`已${verb} ${successCount} 个入站`);
      }
      exitSelectMode();
      await loadData(false);
    } catch {
      toast.error("操作失败");
    } finally {
      setBatchToggling(false);
    }
  };

  const runProbe = async () => {
    setProbing(true);
    try {
      const res = await probeInbounds();

      if (res.code !== 0) {
        toast.error(res.msg || "检测失败");

        return;
      }
      const results = Object.values(res.data ?? {}).filter(
        (p) => p && !p.skipped,
      );
      const down = results.filter((p) => !p.ok).length;
      const summary =
        down > 0
          ? `${results.length - down} 个可连接，${down} 个连不上`
          : `${results.length} 个节点都能连接`;
      // Code 0 with a warning msg (e.g. probe results failed
      // to persist): surface it with the summary instead of
      // reporting pure success — the shown results would
      // vanish on reload.
      const warning = res.msg && res.msg !== "操作成功" ? res.msg : "";

      if (warning) {
        toast(`${summary}，但${warning}`, { icon: "⚠️" });
      } else if (down > 0) {
        toast(summary, { icon: "⚠️" });
      } else {
        toast.success(summary);
      }
      await loadData(false);
    } catch {
      toast.error("检测失败");
    } finally {
      setProbing(false);
    }
  };

  // Probes one inbound again and patches its result in place.
  const probeOne = async (id: number) => {
    setProbingIds((prev) => new Set(prev).add(id));
    try {
      const res = await probeInbounds([id]);
      const probe = res.code === 0 ? res.data?.[String(id)] : undefined;

      if (!probe) {
        toast.error(res.msg || "检测失败");

        return;
      }
      setInbounds((prev) =>
        prev.map((i) =>
          i.id === id ? { ...i, probe: latestProbe(probe, i.probe) } : i,
        ),
      );
      // Same warning channel as runProbe: a result that failed
      // to persist is patched in place here but lost on reload.
      if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️" });
      }
    } catch {
      toast.error("检测失败");
    } finally {
      setProbingIds((prev) => {
        const next = new Set(prev);

        next.delete(id);

        return next;
      });
    }
  };

  const gridClass = "flex flex-col";

  const renderInbound = (item: InboundApiItem) => {
    const probe = item.probe && !item.probe.skipped ? item.probe : undefined;
    const kernelBad =
      item.enabled && !item.external && item.kernelStatus !== "running";
    // A stopped kernel explains a failed probe, so it is shown instead.
    const unreachable =
      item.enabled && !kernelBad && Boolean(probe && !probe.ok);
    const running = item.enabled && !kernelBad && !unreachable;
    // The group header already names the server.
    const where = item.external
      ? grouped
        ? externalHost(item) || EXTERNAL_LABEL
        : EXTERNAL_LABEL
      : grouped
        ? (KERNEL_LABELS[item.kernelType] ?? item.kernelType)
        : item.nodeName;

    const selected = selectMode && selectedIds.has(item.id);
    // Built inbounds show their node's latency and routes on the 节点
    // page; only imported nodes, which have no node here, measure their own.
    const latency =
      item.external && item.enabled && item.probe?.skipped !== true ? (
        <LatencyCell
          probe={probe}
          probing={probingIds.has(item.id)}
          onProbe={() => probeOne(item.id)}
        />
      ) : null;
    const activate = () =>
      selectMode ? toggleSelect(item.id) : setSheetFor(item.id);
    const dotClass = unreachable
      ? "bg-danger"
      : running
        ? "bg-success"
        : item.enabled
          ? "bg-warning"
          : "bg-default-300";
    const stateText = unreachable
      ? `连不上：${probe?.error ?? ""}`
      : running
        ? probe
          ? item.external
            ? `可连接 · ${probe.latencyMs} ms`
            : "可连接"
          : "运行中"
        : item.enabled
          ? kernelStatusText(item.kernelStatus)
          : "已停用";

    const badges = (
      <>
        <TagChips max={3} tags={item.tags} />
        {item.outboundIpStrategy && item.outboundIpStrategy !== "auto" && (
          <Chip
            className="shrink-0 whitespace-nowrap"
            color="primary"
            size="sm"
            variant="flat"
          >
            {
              {
                ipv4_only: "IPv4 出站",
                ipv6_only: "IPv6 出站",
                prefer_ipv4: "优先 IPv4",
                prefer_ipv6: "优先 IPv6",
              }[item.outboundIpStrategy]
            }
          </Chip>
        )}
        {item.relayCount > 0 && (
          <Chip
            className="shrink-0 whitespace-nowrap"
            color="secondary"
            size="sm"
            variant="flat"
          >
            {item.relayCount} 中转
          </Chip>
        )}
        {item.outboundId > 0 && (
          <Chip
            className="shrink-0 whitespace-nowrap"
            color={item.outboundMissing ? "danger" : "warning"}
            size="sm"
            title={
              item.outboundMissing
                ? "出站节点已删除"
                : `经 ${item.outboundName} 出站`
            }
            variant="flat"
          >
            {item.outboundMissing ? "出站已删除" : "链式"}
          </Chip>
        )}
        {item.splitRules?.length > 0 && (
          <Chip
            className="shrink-0 whitespace-nowrap"
            color={item.defaultBlock ? "danger" : "primary"}
            size="sm"
            title={
              item.defaultBlock
                ? "只放行分流规则选中的流量，其他的丢弃"
                : undefined
            }
            variant="flat"
          >
            {item.defaultBlock ? "仅分流放行" : "分流"}
          </Chip>
        )}
        {Boolean(item.rateDownMbps || item.rateUpMbps) && (
          <Chip
            className="shrink-0 whitespace-nowrap"
            size="sm"
            title="节点总带宽限速"
            variant="flat"
          >
            限速
            {item.rateDownMbps ? ` ↓${item.rateDownMbps}M` : ""}
            {item.rateUpMbps ? ` ↑${item.rateUpMbps}M` : ""}
          </Chip>
        )}
        {item.relayOnly && (
          <Chip className="shrink-0 whitespace-nowrap" size="sm" variant="flat">
            仅中转
          </Chip>
        )}
        {kernelBad && (
          <Chip color="warning" size="sm" variant="flat">
            {kernelStatusText(item.kernelStatus)}
          </Chip>
        )}
      </>
    );

    return (
      <div
        key={item.id}
        aria-pressed={selectMode ? selected : undefined}
        className={`list-row group flex w-full cursor-pointer items-center gap-3 border-b border-divider px-2 py-3 text-left transition-colors ${
          selected ? "bg-default-100" : "hover:bg-default-50"
        }`}
        data-selected={selected ? "true" : undefined}
        role="button"
        tabIndex={0}
        onClick={activate}
        onKeyDown={(e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            activate();
          }
        }}
      >
        {selectMode && (
          <div
            className="flex shrink-0"
            role="presentation"
            onClick={(e) => e.stopPropagation()}
          >
            <Checkbox
              aria-label={`选择 ${item.name}`}
              isSelected={selected}
              onValueChange={() => toggleSelect(item.id)}
            />
          </div>
        )}
        <span
          className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`}
          title={stateText}
        />
        <div className="min-w-0 flex-1">
          {/* Badges wrap under the name rather than squeezing it out. */}
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
            <span className="min-w-0 max-w-full truncate">{item.name}</span>
            {badges}
          </div>
          <div className="truncate text-xs text-default-400">
            {describeInbound(item)} · {item.port}
            {where ? ` · ${where}` : ""}
            <span className="sm:hidden">
              {" "}
              · {formatTraffic(item.uploadBytes + item.downloadBytes)}
            </span>
          </div>
        </div>
        {latency && (
          <div className="flex shrink-0 justify-end sm:w-32">{latency}</div>
        )}
        <div
          className="hidden w-36 shrink-0 text-right text-sm tabular-nums sm:block"
          title={`↑ ${formatTraffic(item.uploadBytes)} · ↓ ${formatTraffic(item.downloadBytes)}`}
        >
          {formatTraffic(item.uploadBytes + item.downloadBytes)}
        </div>
        {/* Quick actions appear on hover; the row's menu has them too. */}
        <div
          className={`hidden shrink-0 gap-1 opacity-0 transition-opacity group-hover:opacity-100 ${selectMode ? "" : "md:flex"}`}
          role="presentation"
          onClick={(e) => e.stopPropagation()}
        >
          <Button size="sm" variant="light" onPress={() => setSharing(item)}>
            {tr("分享")}
          </Button>
          <Button size="sm" variant="light" onPress={() => setRelaying(item)}>
            {tr("中转")}
          </Button>
        </div>
        <div
          className={`shrink-0 ${selectMode ? "hidden" : ""}`}
          role="presentation"
          onClick={(e) => e.stopPropagation()}
        >
          <Switch
            isDisabled={toggling === item.id}
            isSelected={item.enabled}
            size="sm"
            onValueChange={() => handleToggle(item)}
          />
        </div>
      </div>
    );
  };

  if (loading) {
    return <PageLoadingState message="正在加载..." />;
  }

  const sheetItem = inbounds.find((i) => i.id === sheetFor) ?? null;
  const tabs: Array<{ key: PageTab; label: string; badge?: React.ReactNode }> =
    [
      {
        key: "inbounds",
        label: tr("入站"),
        badge: inbounds.length || undefined,
      },
      {
        key: "sources",
        label: tr("订阅源"),
        // lastError also carries a successful refresh's warning
        // summary: only a real failure is 异常, partial skips and
        // degraded-only notes are labelled as what they are.
        badge: sources.some(
          (s) => sourceLastErrorKind(s.lastError) === "error",
        ) ? (
          <span className="text-danger">{tr("异常")}</span>
        ) : sources.some(
            (s) => sourceLastErrorKind(s.lastError) === "skipped",
          ) ? (
          <span className="text-warning">{tr("部分跳过")}</span>
        ) : sources.some((s) => s.lastError) ? (
          <span className="text-warning">{tr("降级提示")}</span>
        ) : (
          sources.length || undefined
        ),
      },
    ];

  const cardActions: InboundCardActions = {
    selectMode,
    selectedIds,
    toggling,
    probingIds,
    onToggleSelect: toggleSelect,
    onOpenSheet: setSheetFor,
    onShare: setSharing,
    onRelay: setRelaying,
    onToggleEnabled: handleToggle,
    onProbeOne: probeOne,
  };

  const groupCollapseIds = inboundGroups.map(
    (g) => `inbound:${groupMode}:${g.key}`,
  );
  const allGroupsCollapsed =
    groupCollapseIds.length > 0 &&
    groupCollapseIds.every((id) => isCollapsed(id));
  const showExpandAllToggle =
    viewMode === "list" && grouped && inboundGroups.length > 1;

  // Precheck banner counts: the server's authoritative summary
  // when present, derived from the issue list on older backends.
  // Issues are per-problem, not per-inbound (one inbound can
  // carry several); kernel-level issues carry inboundId 0 and
  // are counted separately, both as problems and as the distinct
  // kernels carrying them. `checked` is only the enabled
  // inbounds on enabled kernels — its own scope, never the
  // denominator of the issue counts.
  const precheckIssues = precheck?.issues ?? [];
  const precheckCount = (n: number | undefined): number | undefined =>
    typeof n === "number" && Number.isInteger(n) && n >= 0 ? n : undefined;
  const precheckIssueCount =
    precheckCount(precheck?.issueCount) ?? precheckIssues.length;
  const precheckAffectedInbounds =
    precheckCount(precheck?.affectedInboundCount) ??
    new Set(
      precheckIssues.filter((i) => i.inboundId > 0).map((i) => i.inboundId),
    ).size;
  const precheckKernelLevelIssues = precheckIssues.filter(
    (i) => !(i.inboundId > 0),
  );
  const precheckKernelLevelCount =
    precheckCount(precheck?.kernelLevelIssueCount) ??
    precheckKernelLevelIssues.length;
  const precheckAffectedKernels =
    precheckCount(precheck?.affectedKernelCount) ??
    new Set(
      precheckKernelLevelIssues.map(
        (i) => `${i.nodeId}/${i.kernelId}/${i.kernelType}`,
      ),
    ).size;
  const precheckByCategory = precheck?.byCategory ?? {
    syncBlock: precheckIssues.filter((i) => i.category === "sync-block").length,
    startFailure: precheckIssues.filter((i) => i.category === "start-failure")
      .length,
    notice: precheckIssues.filter((i) => i.category === "notice").length,
    other: precheckIssues.filter(
      (i) =>
        i.category !== "sync-block" &&
        i.category !== "start-failure" &&
        i.category !== "notice",
    ).length,
  };
  const precheckCategoryText = [
    precheckByCategory.syncBlock > 0 &&
      tr("同步阻断 {n} 条", { n: precheckByCategory.syncBlock }),
    precheckByCategory.startFailure > 0 &&
      tr("启动失败 {n} 条", { n: precheckByCategory.startFailure }),
    precheckByCategory.notice > 0 &&
      tr("提示 {n} 条", { n: precheckByCategory.notice }),
    precheckByCategory.other > 0 &&
      tr("其他 {n} 条", { n: precheckByCategory.other }),
  ]
    .filter(Boolean)
    .join(tr("、"));
  const precheckCoverage =
    precheck?.coverage &&
    typeof precheck.coverage.scope === "string" &&
    Array.isArray(precheck.coverage.notCovered)
      ? precheck.coverage
      : null;
  // Honest boundary, folded away: a clean precheck only covers
  // its scope, and an older backend that sent no coverage must
  // not read as "everything was checked" either.
  // Coverage the backend summary does not state (its list is
  // server-owned): always appended so a clean precheck is
  // never read as covering these.
  const precheckCoverageSupplement = [
    tr("链式代理目标的 DNS 解析结果（预检不做网络解析，同步时才解析并校验）"),
    tr("未列出的内核版本功能门槛（旧版内核上的新协议/新字段组合）"),
    tr("节点上证书文件是否存在、端口是否被面板外进程占用、ACME 实际签发结果"),
    tr("订阅/分享链接的客户端兼容性（预检只查入站存量配置）"),
  ];
  const precheckCoverageNote = precheck ? (
    precheckCoverage ? (
      <details className="mt-1 text-xs leading-relaxed opacity-80">
        <summary className="cursor-pointer">
          {tr("预检未覆盖范围（通过不代表以下方面无问题）")}
          {precheckStale ? tr("（以下为上次预检结果，可能过期）") : ""}
        </summary>
        <p className="mt-0.5">
          {/* Server-sent scope/items go through tr() so the known
              strings translate; unknown wording falls back to the
              server text verbatim. */}
          {tr("预检范围：{scope}。", { scope: tr(precheckCoverage.scope) })}
        </p>
        <ul className="list-disc pl-5">
          {precheckCoverage.notCovered
            .filter((item) => typeof item === "string" && item)
            .map((item, index) => (
              <li key={index}>{tr(item)}</li>
            ))}
          {precheckCoverageSupplement.map((item, index) => (
            <li key={`supplement-${index}`}>{item}</li>
          ))}
        </ul>
      </details>
    ) : (
      <p className="mt-1 text-xs leading-relaxed opacity-80">
        {tr("后端未返回预检覆盖范围说明，未覆盖项未知。")}
      </p>
    )
  ) : null;
  // Notice-only findings (self-heal overwrites, disabled
  // kernel/mux bad config) must not render as a red alarm:
  // nothing blocks a sync today.
  const precheckNoticeOnly =
    precheckIssueCount > 0 &&
    precheckByCategory.syncBlock === 0 &&
    precheckByCategory.startFailure === 0 &&
    precheckByCategory.other === 0 &&
    precheckByCategory.notice > 0;

  return (
    <AnimatedPage className="px-4 py-6 lg:px-10 lg:py-8">
      <PageHeader
        description={tr(
          "客户端最终连上的节点：在自己的服务器上搭建，或导入现成的",
        )}
        title={tr("节点")}
      />
      <PageTabs tabs={tabs} value={tab} onChange={setTab} />

      {precheck && !precheckStale && precheckIssueCount === 0 && (
        <div className="mb-4 px-1 text-xs text-default-500">
          {tr("存量预检通过：检查了 {checked} 个启用入站，未发现问题。", {
            checked: precheck.checked,
          })}
          {precheckCoverageNote}
        </div>
      )}

      {(precheckIssueCount > 0 || precheckStale) && (
        <div
          className={
            precheckNoticeOnly && !precheckStale
              ? "mb-4 rounded-xl border border-warning/40 bg-warning/5 px-4 py-3 text-warning-700 dark:text-warning"
              : "mb-4 rounded-xl border border-danger/30 bg-danger/5 px-4 py-3 text-danger"
          }
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div className="min-w-0">
              <p className="text-sm font-semibold">
                {precheckIssueCount > 0
                  ? precheckNoticeOnly
                    ? tr(
                        "存量预检有 {issues} 条提示（涉及 {count} 个入站；均为提示类，不阻断同步）",
                        {
                          count: precheckAffectedInbounds,
                          issues: precheckIssueCount,
                        },
                      )
                    : tr(
                        "存量预检发现 {issues} 条问题（涉及 {count} 个入站、{kernels} 个内核级问题）",
                        {
                          count: precheckAffectedInbounds,
                          kernels: precheckKernelLevelCount,
                          issues: precheckIssueCount,
                        },
                      )
                  : tr("存量预检请求失败，无法确认存量配置是否可同步")}
                {precheckStale && precheckIssueCount > 0
                  ? tr("（预检请求失败，结果可能过期）")
                  : ""}
                {precheckStale && precheckError
                  ? `（${precheckError}）`
                  : ""}
                {precheckStale && (
                  <button
                    className="ml-2 inline-flex items-center rounded border border-current/30 px-1.5 py-0.5 text-xs font-normal hover:bg-danger/10"
                    type="button"
                    onClick={() => void loadData(false)}
                  >
                    {tr("重试")}
                  </button>
                )}
              </p>
              <p className="mt-0.5 text-xs leading-relaxed">
                {precheck &&
                  tr(
                    "预检范围：启用内核上的 {checked} 个启用入站计入 checked；禁用入站不检查，禁用内核/禁用端口复用的坏配置与孤儿入站（未归属或所属内核不存在）只报提示/问题、不计入 checked，所以涉及入站数可能大于 checked。",
                    { checked: precheck.checked },
                  )}
                {precheckKernelLevelCount > 0 &&
                  tr("内核级问题涉及 {kernels} 个内核。", {
                    kernels: precheckAffectedKernels,
                  })}
                {precheckCategoryText &&
                  tr("分类：{parts}。", { parts: precheckCategoryText })}
                {tr(
                  "同步阻断类会让对应内核同步卡住（旧配置仍在运行）；启动失败类下发后内核可能起不来；提示类不阻断同步（同步时自愈覆盖、或禁用内核/端口复用启用后才阻断）。请逐个编辑清理。",
                )}
              </p>
              {precheckCoverageNote}
            </div>
          </div>
          {precheckIssueCount > precheckIssues.length && (
            <p className="mt-2 text-xs leading-relaxed">
              {tr("问题列表未完整返回（共 {issues} 条，列出 {listed} 条）。", {
                issues: precheckIssueCount,
                listed: precheckIssues.length,
              })}
            </p>
          )}
          {precheckIssues.length > 0 && (
            <ul className="mt-2.5 space-y-1.5 text-xs leading-relaxed">
              {precheckIssues.map((issue, index) => (
                <li
                  key={`${issue.kernelId}-${issue.inboundId}-${index}`}
                  className={
                    issue.category === "notice"
                      ? "break-words rounded-lg bg-warning/10 px-2.5 py-1.5"
                      : "break-words rounded-lg bg-danger/5 px-2.5 py-1.5"
                  }
                >
                  <span className="font-medium">
                    {issue.category === "start-failure"
                      ? tr("[启动失败] ")
                      : issue.category === "notice"
                        ? tr("[提示] ")
                        : tr("[同步阻断] ")}
                    {issue.nodeName || tr("服务器 {id}", { id: issue.nodeId })}
                    {" / "}
                    {KERNEL_LABELS[issue.kernelType] ?? issue.kernelType}
                    {issue.kernelVersion ? ` ${issue.kernelVersion}` : ""}
                    {" / "}
                    {issue.inboundId > 0
                      ? issue.inboundName ||
                        tr("入站 {id}", { id: issue.inboundId })
                      : tr("内核级")}
                    {issue.protocol ? ` (${issue.protocol})` : ""}
                  </span>
                  {issue.reason ? `：${issue.reason}` : ""}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {tab === "sources" && (
        <RemoteSourcesSection
          inbounds={inbounds}
          sources={sources}
          onChanged={() => loadData(false)}
        />
      )}

      {tab === "inbounds" && (
        <>
          {!selectMode && (
            <>
              <PageToolbar
                more={[
                  {
                    key: "probe",
                    label: probing ? tr("检测中…") : tr("检测节点连通性"),
                    disabled: probing || inbounds.length === 0,
                    onPress: runProbe,
                  },
                  {
                    key: "import",
                    label: tr("导入节点"),
                    onPress: () => setImportOpen(true),
                  },
                  {
                    key: "batch",
                    label: tr("批量操作"),
                    disabled: inbounds.length === 0,
                    onPress: () => setSelectMode(true),
                  },
                ]}
                placeholder={tr("搜索名称、服务器、协议、端口、标签")}
                primary={{
                  key: "create",
                  label: tr("新建入站"),
                  disabled: kernels.length === 0,
                  onPress: openCreate,
                }}
                search={searchKeyword}
                onSearch={setSearchKeyword}
              >
                <ToolbarSelect
                  ariaLabel={tr("分组方式")}
                  className="max-w-[8rem]"
                  options={[
                    { value: "server", label: tr("按服务器") },
                    { value: "region", label: tr("按地区") },
                    { value: "protocol", label: tr("按协议") },
                    { value: "tag", label: tr("按标签") },
                    { value: "none", label: tr("不分组") },
                  ]}
                  value={groupMode}
                  onChange={(v) => {
                    setGroupMode(v as InboundGroupMode);
                    setSelectedGroupKey("");
                  }}
                />
                {allTags.length > 0 && (
                  <ToolbarSelect
                    ariaLabel={tr("按标签筛选")}
                    className="max-w-[8rem]"
                    options={[
                      { value: "", label: tr("全部标签") },
                      ...allTags.map((t) => ({ value: t, label: t })),
                    ]}
                    value={activeTag}
                    onChange={setTagFilter}
                  />
                )}
                {(statusCounts.issue > 0 || statusCounts.disabled > 0) && (
                  <ToolbarSelect
                    ariaLabel={tr("按状态筛选")}
                    className="max-w-[7.5rem]"
                    options={[
                      { value: "all", label: tr("全部状态") },
                      {
                        value: "running",
                        label: `${tr("运行中")} (${statusCounts.running})`,
                      },
                      ...(statusCounts.issue > 0
                        ? [
                            {
                              value: "issue",
                              label: `${tr("异常")} (${statusCounts.issue})`,
                            },
                          ]
                        : []),
                      ...(statusCounts.disabled > 0
                        ? [
                            {
                              value: "disabled",
                              label: `${tr("已停用")} (${statusCounts.disabled})`,
                            },
                          ]
                        : []),
                    ]}
                    value={statusFilter}
                    onChange={(v) => setStatusFilter(v as InboundStatusFilter)}
                  />
                )}
                <ToolbarSelect
                  ariaLabel={tr("排序方式")}
                  className="max-w-[7.5rem]"
                  options={[
                    { value: "default", label: tr("默认排序") },
                    { value: "traffic_desc", label: tr("流量最高") },
                    { value: "name_asc", label: tr("按名称") },
                    { value: "port_asc", label: tr("按端口") },
                  ]}
                  value={sortMode}
                  onChange={(v) => setSortMode(v as InboundSortMode)}
                />
                <ViewModeSwitch
                  ariaLabel={tr("视图模式")}
                  options={[
                    {
                      key: "cards",
                      label: tr("卡片"),
                      icon: <LayoutGrid className="h-3.5 w-3.5" />,
                    },
                    {
                      key: "table",
                      label: tr("表格"),
                      icon: <Table2 className="h-3.5 w-3.5" />,
                    },
                    {
                      key: "list",
                      label: tr("列表"),
                      icon: <List className="h-3.5 w-3.5" />,
                    },
                  ]}
                  value={viewMode}
                  onChange={setViewMode}
                />
              </PageToolbar>

              {inbounds.length > 0 && (
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  {groupPills.length > 0 ? (
                    <FilterPills
                      ariaLabel={tr("按分组筛选")}
                      className="mb-0"
                      items={groupPills}
                      value={activeGroupKey}
                      onChange={setSelectedGroupKey}
                    />
                  ) : (
                    <FilterPills
                      ariaLabel={tr("按状态筛选")}
                      className="mb-0"
                      items={[
                        {
                          key: "all",
                          label: tr("全部"),
                          count: statusCounts.all,
                        },
                        {
                          key: "running",
                          label: tr("运行中"),
                          count: statusCounts.running,
                          tone: "success",
                        },
                        ...(statusCounts.issue > 0
                          ? [
                              {
                                key: "issue" as const,
                                label: tr("异常"),
                                count: statusCounts.issue,
                                tone: "danger" as const,
                              },
                            ]
                          : []),
                        ...(statusCounts.disabled > 0
                          ? [
                              {
                                key: "disabled" as const,
                                label: tr("已停用"),
                                count: statusCounts.disabled,
                              },
                            ]
                          : []),
                      ]}
                      value={statusFilter}
                      onChange={setStatusFilter}
                    />
                  )}
                  <div className="flex flex-wrap items-center gap-1.5">
                    <ToolbarButton
                      active={relayFilter === "relayed"}
                      onPress={() =>
                        setRelayFilter((prev) =>
                          prev === "relayed" ? "all" : "relayed",
                        )
                      }
                    >
                      {tr("仅已中转")}
                    </ToolbarButton>
                    <ToolbarButton
                      active={relayFilter === "direct"}
                      onPress={() =>
                        setRelayFilter((prev) =>
                          prev === "direct" ? "all" : "direct",
                        )
                      }
                    >
                      {tr("仅直连")}
                    </ToolbarButton>
                    {showExpandAllToggle && (
                      <ToolbarButton
                        onPress={() =>
                          setManyCollapsed(
                            groupCollapseIds,
                            !allGroupsCollapsed,
                          )
                        }
                      >
                        {allGroupsCollapsed ? (
                          <ChevronsUpDown className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronsDownUp className="h-3.5 w-3.5" />
                        )}
                        <span>
                          {allGroupsCollapsed ? tr("全部展开") : tr("全部折叠")}
                        </span>
                      </ToolbarButton>
                    )}
                  </div>
                </div>
              )}
            </>
          )}

          {selectMode && (
            <div className="phone-sticky-bar sticky top-0 z-10 mb-2 flex flex-wrap items-center gap-2 border-b border-divider bg-background py-2">
              <span className="text-sm text-default-600">
                {tr("已选 {count} 个", { count: selectedIds.size })}
              </span>
              <div className="ml-auto flex flex-wrap justify-end gap-2">
                <Button
                  color="primary"
                  isDisabled={filtered.length === 0}
                  size="sm"
                  variant="flat"
                  onPress={toggleSelectAll}
                >
                  {allFilteredSelected ? tr("取消全选") : tr("全选")}
                </Button>
                <Button
                  color="success"
                  isDisabled={selectedIds.size === 0 || batchToggling}
                  size="sm"
                  variant="flat"
                  onPress={() => runBatchToggle(true)}
                >
                  {tr("启用")}
                </Button>
                <Button
                  color="warning"
                  isDisabled={selectedIds.size === 0 || batchToggling}
                  size="sm"
                  variant="flat"
                  onPress={() => runBatchToggle(false)}
                >
                  {tr("停用")}
                </Button>
                <Button
                  isDisabled={selectedIds.size === 0}
                  size="sm"
                  variant="flat"
                  onPress={() => {
                    const chosen = inbounds.filter((i) =>
                      selectedIds.has(i.id),
                    );
                    // Start from the tags they all share.
                    const shared = (chosen[0]?.tags ?? []).filter((t) =>
                      chosen.every((i) => (i.tags ?? []).includes(t)),
                    );

                    setTagTarget({
                      ids: chosen.map((i) => i.id),
                      tags: shared,
                      title: tr("已选 {count} 个", { count: chosen.length }),
                    });
                  }}
                >
                  {tr("标签")}
                </Button>
                <Button
                  color="danger"
                  isDisabled={selectedIds.size === 0}
                  size="sm"
                  variant="flat"
                  onPress={() => setBatchDeleteOpen(true)}
                >
                  {tr("删除")}
                </Button>
                <Button size="sm" variant="light" onPress={exitSelectMode}>
                  {tr("完成")}
                </Button>
              </div>
            </div>
          )}

          {filtered.length === 0 ? (
            <Card className="shadow-sm bg-default-50/50">
              <CardBody className="text-center py-16 flex flex-col items-center justify-center gap-3">
                <h3 className="text-lg font-medium">
                  {inbounds.length === 0
                    ? tr("暂无入站")
                    : tr("没有匹配的入站")}
                </h3>
                <p className="text-default-500 text-sm max-w-sm">
                  {kernels.length === 0 && inbounds.length === 0
                    ? tr(
                        "先在服务器上安装内核，然后在这里创建 VLESS-Reality、Shadowsocks 等入站；也可以点“导入”，导入别处搭好的 ss 节点用来对接中转。",
                      )
                    : inbounds.length === 0
                      ? tr("点击“新建入站”，选择一个模板即可快速创建。")
                      : tr("换个关键词、服务器或筛选条件试试。")}
                </p>
                {kernels.length === 0 && inbounds.length === 0 && (
                  <Button
                    color="primary"
                    size="sm"
                    variant="flat"
                    onPress={() =>
                      navigate("/node", {
                        state: { tab: "kernels" } satisfies NodeHubState,
                      })
                    }
                  >
                    {tr("去安装内核")}
                  </Button>
                )}
              </CardBody>
            </Card>
          ) : viewMode === "table" ? (
            <InboundTable
              actions={cardActions}
              items={filtered}
              relaysByInbound={relaysByInbound}
            />
          ) : viewMode === "cards" ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {filtered.map((item) => (
                <InboundCard
                  key={item.id}
                  actions={cardActions}
                  item={item}
                  relays={relaysByInbound.get(item.id) ?? []}
                  showServer={groupMode !== "server" || !activeGroupKey}
                />
              ))}
            </div>
          ) : !grouped ? (
            <StaggerList className={gridClass}>
              {filtered.map((i) => (
                <StaggerItem key={i.id}>{renderInbound(i)}</StaggerItem>
              ))}
            </StaggerList>
          ) : (
            <div>
              {inboundGroups.map((g) => {
                const id = `inbound:${groupMode}:${g.key}`;
                const folded = isCollapsed(id);
                const off = g.items.filter((i) => !i.enabled).length;

                return (
                  <div key={g.key}>
                    <GroupHeader
                      collapsed={folded}
                      count={g.items.length}
                      extra={
                        off > 0 ? (
                          <Chip size="sm" variant="flat">
                            {tr("{count} 个已停用", { count: off })}
                          </Chip>
                        ) : undefined
                      }
                      title={g.title}
                      unit={tr("个入站")}
                      onToggle={() => toggleCollapsed(id)}
                    />
                    {!folded && (
                      <div className={gridClass}>
                        {g.items.map(renderInbound)}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}

      <ActionSheet
        actions={
          sheetItem?.external
            ? [
                {
                  key: "share",
                  label: tr("分享"),
                  color: "primary" as const,
                  onPress: () => setSharing(sheetItem),
                },
                {
                  key: "preview",
                  label: tr("预览"),
                  onPress: () => setPreviewing(sheetItem),
                },
                {
                  key: "relay",
                  label: tr("中转"),
                  color: "secondary" as const,
                  onPress: () => setRelaying(sheetItem),
                },
                {
                  key: "details",
                  label: tr("参数"),
                  onPress: () => setDetails(sheetItem),
                },
                {
                  key: "edit",
                  label: tr("编辑"),
                  onPress: () => setExternalEdit(sheetItem),
                },
                {
                  key: "tags",
                  label: tr("标签"),
                  onPress: () => openTags(sheetItem),
                },
                {
                  key: "delete",
                  label: tr("删除"),
                  color: "danger" as const,
                  onPress: () =>
                    setConfirm({ action: "delete", item: sheetItem }),
                },
              ]
            : sheetItem
              ? [
                  {
                    key: "share",
                    label: tr("分享"),
                    color: "primary" as const,
                    onPress: () => setSharing(sheetItem),
                  },
                  {
                    key: "preview",
                    label: tr("预览"),
                    onPress: () => setPreviewing(sheetItem),
                  },
                  {
                    key: "relay",
                    label: tr("中转"),
                    color: "secondary" as const,
                    onPress: () => setRelaying(sheetItem),
                  },
                  ...(sheetItem.kernelType === "snell" ||
                  sheetItem.kernelType === "mieru"
                    ? []
                    : [
                        {
                          key: "split",
                          label: tr("出站"),
                          color: "success" as const,
                          onPress: () => setSplitting(sheetItem),
                        },
                      ]),
                  {
                    key: "details",
                    label: tr("参数"),
                    onPress: () => setDetails(sheetItem),
                  },
                  {
                    key: "edit",
                    label: tr("编辑"),
                    onPress: () => openEdit(sheetItem),
                  },
                  {
                    key: "tags",
                    label: tr("标签"),
                    onPress: () => openTags(sheetItem),
                  },
                  {
                    key: "reset",
                    label: tr("重置流量"),
                    onPress: () =>
                      setConfirm({ action: "reset", item: sheetItem }),
                  },
                  {
                    key: "regenerate",
                    label: "换密钥",
                    onPress: () =>
                      setConfirm({ action: "regenerate", item: sheetItem }),
                  },
                  {
                    key: "delete",
                    label: "删除",
                    color: "danger" as const,
                    onPress: () =>
                      setConfirm({ action: "delete", item: sheetItem }),
                  },
                ]
              : []
        }
        isOpen={Boolean(sheetItem)}
        subtitle={
          sheetItem &&
          (sheetItem.external
            ? `${EXTERNAL_LABEL} · ${
                externalHost(sheetItem)
                  ? `${externalHost(sheetItem)}:`
                  : ""
              }${sheetItem.port}`
            : `${sheetItem.nodeName} · ${
                sheetItem.listen === "::" || sheetItem.listen === "0.0.0.0"
                  ? ""
                  : `${sheetItem.listen}:`
              }${sheetItem.port}`)
        }
        title={sheetItem?.name ?? ""}
        onClose={() => setSheetFor(null)}
      >
        {sheetItem && (
          <div className="space-y-2">
            <div className="flex flex-wrap gap-1.5">
              <Chip color="primary" size="sm" variant="flat">
                {describeInbound(sheetItem)}
              </Chip>
              <TagChips tags={sheetItem.tags} />
              <Chip size="sm" variant="flat">
                {sheetItem.external
                  ? "导入"
                  : (KERNEL_LABELS[sheetItem.kernelType] ??
                    sheetItem.kernelType)}
              </Chip>
              {sheetItem.relayOnly && (
                <Chip size="sm" variant="flat">
                  仅中转
                </Chip>
              )}
              {sheetItem.acceptProxyProtocol && (
                <Chip size="sm" variant="flat">
                  真实 IP
                </Chip>
              )}
              {sheetItem.relayWhitelist && (
                <Chip color="warning" size="sm" variant="flat">
                  白名单
                </Chip>
              )}
            </div>
            <div className="flex justify-between text-sm">
              <span className="text-default-500">流量</span>
              <span className="tabular-nums text-xs">
                ↑ {formatTraffic(sheetItem.uploadBytes)} · ↓{" "}
                {formatTraffic(sheetItem.downloadBytes)}
              </span>
            </div>
            {sheetItem.external && (
              <p className="text-xs text-default-500">
                没有流量统计；原服务器上的配置变了，请在“编辑”里同步
              </p>
            )}
            {sheetItem.remark && (
              <p className="text-xs text-default-500">{sheetItem.remark}</p>
            )}
          </div>
        )}
      </ActionSheet>

      <ShareModal item={sharing} onClose={() => setSharing(null)} />
      <MihomoPreviewModal
        item={previewing}
        onClose={() => setPreviewing(null)}
      />
      <SplitModal
        categories={caps?.splitCategories ?? []}
        inbounds={inbounds}
        item={splitting}
        onClose={() => setSplitting(null)}
        onSaved={() => loadData(false)}
      />
      <ImportModal
        isOpen={importOpen}
        ssMethods={caps?.ssMethods ?? []}
        tagSuggestions={allTags}
        onClose={() => setImportOpen(false)}
        onImported={() => loadData(false)}
        onSourceAdded={() => {
          setTab("sources");
          loadData(false);
        }}
      />
      <TagsModal
        suggestions={allTags}
        target={tagTarget}
        onClose={() => setTagTarget(null)}
        onSaved={() => loadData(false)}
      />
      <ExternalEditModal
        item={externalEdit}
        ssMethods={caps?.ssMethods ?? []}
        onClose={() => setExternalEdit(null)}
        onSaved={() => loadData(false)}
      />
      <RelayModal
        item={relaying}
        onChanged={() => loadData(false)}
        onClose={() => setRelaying(null)}
      />

      <InboundFormModal
        caps={caps}
        inbounds={inbounds}
        initial={formInitial}
        isOpen={formOpen}
        kernels={kernels}
        nodes={nodes}
        onInstallKernel={handleInstallFromForm}
        onOpenChange={setFormOpen}
        onSaved={() => loadData(false)}
      />

      <Modal
        classNames={{ base: modalBase }}
        isOpen={Boolean(details)}
        placement="center"
        scrollBehavior="inside"
        size="2xl"
        onOpenChange={(open) => !open && setDetails(null)}
      >
        <ModalContent>
          {() => (
            <>
              <ModalHeader closable className="flex flex-col gap-1">
                <h2 className="text-lg font-bold">{details?.name}</h2>
                <p className="text-small text-default-500">
                  手动配置客户端时使用；一般直接用“分享”或订阅导入即可
                </p>
              </ModalHeader>
              <ModalBody>
                <div className="divide-y divide-divider">
                  {details &&
                    detailRows(details).map(([k, v]) => (
                      <div
                        key={k}
                        className="flex items-center justify-between gap-3 py-2"
                      >
                        <span className="text-sm text-default-500 shrink-0">
                          {k}
                        </span>
                        <div className="flex items-center gap-1 min-w-0">
                          <span className="text-sm tabular-nums break-all text-right">
                            {v}
                          </span>
                          <Button
                            isIconOnly
                            aria-label={`复制${k}`}
                            size="sm"
                            variant="light"
                            onPress={() => copyText(v)}
                          >
                            <Copy className="w-3.5 h-3.5" />
                          </Button>
                        </div>
                      </div>
                    ))}
                </div>
              </ModalBody>
            </>
          )}
        </ModalContent>
      </Modal>

      <Modal
        classNames={{ base: modalBase }}
        isOpen={Boolean(confirm)}
        placement="center"
        onOpenChange={(open) => !open && setConfirm(null)}
      >
        <ModalContent>
          {(onClose) =>
            confirm && (
              <>
                <ModalHeader>
                  <h2
                    className={`text-lg font-bold ${
                      confirm.action === "delete" ? "text-danger" : ""
                    }`}
                  >
                    {CONFIRM_TEXT[confirm.action].title}
                  </h2>
                </ModalHeader>
                <ModalBody>
                  <p className="text-default-600">
                    入站{" "}
                    <span className="font-semibold text-foreground">
                      {confirm.item.name}
                    </span>
                  </p>
                  <p className="text-small text-default-500">
                    {confirm.item.external && confirm.action === "delete"
                      ? "只删除面板里的记录和相关中转，原服务器上的节点不受影响。"
                      : CONFIRM_TEXT[confirm.action].body}
                  </p>
                </ModalBody>
                <ModalFooter>
                  <Button variant="light" onPress={onClose}>
                    取消
                  </Button>
                  <Button
                    color={CONFIRM_TEXT[confirm.action].color}
                    isLoading={confirmLoading}
                    onPress={runConfirm}
                  >
                    {CONFIRM_TEXT[confirm.action].button}
                  </Button>
                </ModalFooter>
              </>
            )
          }
        </ModalContent>
      </Modal>

      <Modal
        classNames={{ base: modalBase }}
        isOpen={batchDeleteOpen}
        placement="center"
        onOpenChange={(open) => !open && setBatchDeleteOpen(false)}
      >
        <ModalContent>
          {(onClose) => {
            const chosen = inbounds.filter((i) => selectedIds.has(i.id));
            const panelOnly = chosen.every((i) => i.external);

            return (
              <>
                <ModalHeader>
                  <h2 className="text-lg font-bold text-danger">
                    删除 {chosen.length} 个入站
                  </h2>
                </ModalHeader>
                <ModalBody>
                  <p className="max-h-40 overflow-y-auto text-small text-default-600 break-all">
                    {chosen.map((i) => i.name).join("、")}
                  </p>
                  <p className="text-small text-default-500">
                    {panelOnly
                      ? "只删除面板里的记录和相关中转，原服务器上的节点不受影响。"
                      : "相关中转会一并删除；面板创建的入站会在服务器上立即停止，且无法恢复。"}
                  </p>
                </ModalBody>
                <ModalFooter>
                  <Button variant="light" onPress={onClose}>
                    取消
                  </Button>
                  <Button
                    color="danger"
                    isLoading={batchDeleting}
                    onPress={runBatchDelete}
                  >
                    删除
                  </Button>
                </ModalFooter>
              </>
            );
          }}
        </ModalContent>
      </Modal>
      <RouteModal
        nodeId={routeNode?.id ?? null}
        nodeName={routeNode?.name}
        onClose={() => setRouteNode(null)}
      />
      <LatencyTrendModal
        nodeId={trendNode?.id ?? null}
        nodeName={trendNode?.name}
        onClose={() => setTrendNode(null)}
      />
    </AnimatedPage>
  );
}
