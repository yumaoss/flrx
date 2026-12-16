import type {
  TopologyHistoryBar,
  TopologyLink,
  TopologyNode,
  TopologyRoute,
  TopologyState,
  TopologyStatus,
} from "@/api/types";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import toast from "react-hot-toast";
import { Waypoints, X } from "lucide-react";

import { getTopologyHistory, getTopologyState } from "@/api";
import { AnimatedPage } from "@/components/animated-page";
import { PageHeader } from "@/components/page-kit";
import { useI18n } from "@/i18n";

/*
 * Topology monitoring: layered SVG graph of nodes/links, per-link
 * latency/loss history and per-route summaries. Visual design and
 * flag sprite from Karal23/linkscope (MIT), see public/flags.webp.
 */

const STATUS_COLOR: Record<TopologyStatus, string> = {
  ok: "#14b8a6",
  warn: "#f59e0b",
  bad: "#f43f5e",
  unknown: "#9ca3af",
};

const STATUS_GRADIENT: Record<TopologyStatus, string> = {
  ok: "linear-gradient(180deg,#2dd4bf,#0d9488)",
  warn: "linear-gradient(180deg,#fbbf24,#d97706)",
  bad: "linear-gradient(180deg,#fb7185,#e11d48)",
  unknown: "linear-gradient(180deg,#d1d5db,#9ca3af)",
};

/** Per-route flow colours (mobile light streaks), colour-blind friendly-ish. */
const ROUTE_COLORS = ["#2563eb", "#0891b2", "#65a30d", "#9333ea"];

const FLAG_CODES =
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CP CR CU CV CW CX CY CZ DE DG DJ DK DM DO DZ EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU IC ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PC PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM UN US UY UZ VA VC VE VG VI VN VU WF WS XK XX YE YT ZA ZM ZW".split(
    " ",
  );

function flagStyle(region?: string): React.CSSProperties | null {
  const code = (region ?? "").trim().toUpperCase();
  const i = FLAG_CODES.indexOf(code);

  if (i < 0) return null;
  const rows = Math.ceil(FLAG_CODES.length / 16);

  return {
    backgroundImage: "url(/flags.webp)",
    backgroundSize: `1600% ${rows * 100}%`,
    backgroundPosition: `${((i % 16) / 15) * 100}% ${(Math.floor(i / 16) / (rows - 1)) * 100}%`,
  };
}

function Flag({ region }: { region?: string }) {
  const style = flagStyle(region);

  if (!style) return null;

  return (
    <span
      aria-label={(region ?? "").toUpperCase()}
      className="inline-block h-[18px] w-6 shrink-0 rounded-[4px] shadow-[0_0_0_1px_rgba(0,0,0,0.12),0_1px_2px_rgba(0,0,0,0.15)]"
      role="img"
      style={style}
    />
  );
}

function FlagCircle({
  region,
  online,
  size = 52,
}: {
  region?: string;
  online?: boolean;
  size?: number;
}) {
  const style = flagStyle(region);

  return (
    <span
      className="relative inline-flex shrink-0 items-center justify-center rounded-full bg-default-100 text-[11px] font-semibold text-default-500 dark:bg-default-50"
      style={{
        width: size,
        height: size,
        ...style,
        boxShadow:
          online === undefined
            ? "0 0 0 2px rgba(156,163,175,.45), 0 2px 8px rgba(0,0,0,.18)"
            : online
              ? "0 0 0 2px rgba(20,184,166,.65), 0 0 14px rgba(20,184,166,.45), 0 2px 8px rgba(0,0,0,.18)"
              : "0 0 0 2px rgba(244,63,94,.7), 0 2px 8px rgba(0,0,0,.18)",
        filter: online === false ? "grayscale(0.85)" : undefined,
      }}
    >
      {!style && (region?.trim().toUpperCase().slice(0, 2) || "◎")}
    </span>
  );
}

function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "—";

  return `${v.toFixed(1)} ms`;
}

function fmtLoss(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "—";

  return `${v.toFixed(v % 1 === 0 ? 0 : 1)}%`;
}

function useIsMobile(): boolean {
  const [mobile, setMobile] = useState(
    () =>
      typeof window !== "undefined" &&
      window.matchMedia("(max-width: 767px)").matches,
  );

  useEffect(() => {
    const mq = window.matchMedia("(max-width: 767px)");
    const on = () => setMobile(mq.matches);

    mq.addEventListener("change", on);

    return () => mq.removeEventListener("change", on);
  }, []);

  return mobile;
}

interface PlacedNode {
  key: string;
  node?: TopologyNode;
  label: string;
  region?: string;
  online?: boolean;
  x: number;
  y: number;
  layer: number;
}

const NODE_W = 190;
const NODE_H = 76;
const COL_GAP = 130;
const ROW_GAP = 30;

function buildPlaced(state: TopologyState): {
  placed: Map<string, PlacedNode>;
  byLayer: Map<number, PlacedNode[]>;
} {
  const placed = new Map<string, PlacedNode>();

  for (const n of state.nodes) {
    placed.set(`n${n.id}`, {
      key: `n${n.id}`,
      node: n,
      label: n.name,
      region: n.region,
      online: n.online,
      x: 0,
      y: 0,
      layer: 0,
    });
  }
  for (const l of state.links) {
    if (!l.toNodeId) {
      const key = `x${l.key}`;

      if (!placed.has(key)) {
        placed.set(key, {
          key,
          label: l.toLabel || "目标",
          x: 0,
          y: 0,
          layer: 0,
        });
      }
    }
  }
  const edges = state.links
    .map((l) => ({
      from: `n${l.fromNodeId}`,
      to: l.toNodeId ? `n${l.toNodeId}` : `x${l.key}`,
    }))
    .filter((e) => placed.has(e.from) && placed.has(e.to) && e.from !== e.to);

  const layer = new Map<string, number>();

  for (const k of placed.keys()) layer.set(k, 0);
  for (let iter = 0; iter < placed.size; iter++) {
    let changed = false;

    for (const e of edges) {
      const want = (layer.get(e.from) ?? 0) + 1;

      if (want > (layer.get(e.to) ?? 0) && want <= placed.size) {
        layer.set(e.to, want);
        changed = true;
      }
    }
    if (!changed) break;
  }
  const byLayer = new Map<number, PlacedNode[]>();

  for (const p of placed.values()) {
    p.layer = layer.get(p.key) ?? 0;
    const arr = byLayer.get(p.layer) ?? [];

    arr.push(p);
    byLayer.set(p.layer, arr);
  }
  for (const arr of byLayer.values()) {
    arr.sort((a, b) => a.label.localeCompare(b.label));
  }

  return { placed, byLayer };
}

function layoutDesktop(state: TopologyState) {
  const { placed, byLayer } = buildPlaced(state);
  let width = 0;
  let height = 0;
  const layers = [...byLayer.entries()].sort((a, b) => a[0] - b[0]);
  const maxRows = Math.max(1, ...layers.map(([, a]) => a.length));
  const totalH = maxRows * NODE_H + (maxRows - 1) * ROW_GAP;

  for (const [lv, arr] of layers) {
    const colH = arr.length * NODE_H + (arr.length - 1) * ROW_GAP;
    const y0 = 28 + (totalH - colH) / 2;

    arr.forEach((p, i) => {
      p.x = 28 + lv * (NODE_W + COL_GAP);
      p.y = y0 + i * (NODE_H + ROW_GAP);
      width = Math.max(width, p.x + NODE_W + 28);
      height = Math.max(height, p.y + NODE_H + 28);
    });
  }

  return {
    placed,
    width: Math.max(width, 480),
    height: Math.max(height, 360),
  };
}

const M_NODE = 56;
const M_ROW = 148;

function layoutMobile(state: TopologyState) {
  const { placed, byLayer } = buildPlaced(state);
  const layers = [...byLayer.entries()].sort((a, b) => a[0] - b[0]);
  const maxCols = Math.max(1, ...layers.map(([, a]) => a.length));
  const width = Math.max(340, maxCols * 118 + 32);
  let height = 0;

  for (const [lv, arr] of layers) {
    arr.forEach((p, i) => {
      p.x = ((i + 1) / (arr.length + 1)) * width;
      p.y = 44 + lv * M_ROW;
      height = Math.max(height, p.y + 92);
    });
  }

  return { placed, width, height: Math.max(height, 320) };
}

function StatusDot({ status }: { status: TopologyStatus }) {
  return (
    <span
      className="inline-block h-2 w-2 shrink-0 rounded-full"
      style={{
        background: STATUS_COLOR[status],
        boxShadow: `0 0 6px ${STATUS_COLOR[status]}88`,
      }}
    />
  );
}

/** 8-cell remaining/health strip like linkscope node cards. */
function SegmentBar({
  ratio,
  status,
}: {
  ratio: number;
  status: TopologyStatus;
}) {
  const filled = Math.round(Math.max(0, Math.min(1, ratio)) * 8);

  return (
    <span aria-hidden className="inline-flex items-center gap-[2px]">
      {Array.from({ length: 8 }, (_, i) => (
        <span
          key={i}
          className="h-[9px] w-[5px] rounded-[1.5px]"
          style={{
            background:
              i < filled
                ? STATUS_GRADIENT[status === "unknown" ? "ok" : status]
                : "rgba(156,163,175,0.28)",
          }}
        />
      ))}
    </span>
  );
}

function StatusStrip({ bars }: { bars: TopologyHistoryBar[] }) {
  if (bars.length === 0) {
    return <p className="text-xs text-default-400">暂无历史数据</p>;
  }

  return (
    <div className="flex h-[18px] w-full gap-[2px]">
      {bars.map((b, i) => (
        <div
          key={i}
          className="min-w-[3px] flex-1 rounded-[3px] transition-transform hover:scale-y-125"
          style={{
            background:
              b.n === 0
                ? "repeating-linear-gradient(180deg,rgba(156,163,175,.18) 0 3px,transparent 3px 6px)"
                : STATUS_GRADIENT[b.status],
            opacity: b.n === 0 ? 1 : 0.92,
          }}
          title={`${new Date(b.t).toLocaleString()} · 中位 ${fmtMs(b.p50)} · 丢包 ${fmtLoss(b.loss)} · 样本 ${b.n}`}
        />
      ))}
    </div>
  );
}

function MinuteBars({ bars }: { bars: TopologyHistoryBar[] }) {
  const max = Math.max(10, ...bars.map((b) => b.p50 ?? 0));

  if (bars.length === 0) {
    return <p className="text-xs text-default-400">暂无历史数据</p>;
  }

  return (
    <div className="relative">
      <div className="pointer-events-none absolute inset-x-0 top-0 border-t border-dashed border-default-200/70 dark:border-default-100/50" />
      <div className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-default-200/50 dark:border-default-100/40" />
      <div className="flex h-24 w-full items-end gap-[2px]">
        {bars.map((b, i) => (
          <div
            key={i}
            className="min-w-[3px] flex-1 rounded-t-[3px] transition-[height] duration-500"
            style={{
              height:
                b.n === 0 || b.p50 === null
                  ? "4%"
                  : `${Math.max(7, (b.p50 / max) * 100)}%`,
              background:
                b.n === 0
                  ? "rgba(156,163,175,0.25)"
                  : STATUS_GRADIENT[b.status],
              boxShadow:
                b.n > 0 ? `0 0 6px ${STATUS_COLOR[b.status]}44` : undefined,
            }}
            title={`${new Date(b.t).toLocaleTimeString()} · 中位 ${fmtMs(b.p50)} · 丢包 ${fmtLoss(b.loss)} · 样本 ${b.n}`}
          />
        ))}
      </div>
    </div>
  );
}

type Selection =
  | { kind: "link"; key: string }
  | { kind: "node"; id: number }
  | { kind: "route"; tunnelId: number }
  | null;

const TOPO_CSS = `
@keyframes topo-flow { to { stroke-dashoffset: -28; } }
@keyframes topo-streak { to { stroke-dashoffset: -120; } }
.topo-flow-dots { animation: topo-flow 1.1s linear infinite; }
.topo-streak { animation: topo-streak 1.6s linear infinite; }
.topo-canvas {
  background-image: radial-gradient(circle, rgba(100,116,139,.28) 1px, transparent 1.4px);
  background-size: 22px 22px;
  background-position: center;
}
.dark .topo-canvas {
  background-image: radial-gradient(circle, rgba(148,163,184,.22) 1px, transparent 1.4px);
}
.topo-vignette {
  background: radial-gradient(ellipse 90% 90% at 50% 45%, transparent 55%, rgba(100,116,139,.10) 100%);
}
.dark .topo-vignette {
  background: radial-gradient(ellipse 90% 90% at 50% 45%, transparent 50%, rgba(0,0,0,.35) 100%);
}
@media (prefers-reduced-motion: reduce) {
  .topo-flow-dots, .topo-streak { animation: none; }
}
`;

export default function TopologyPage() {
  const { t } = useI18n();
  const isMobile = useIsMobile();
  const [state, setState] = useState<TopologyState | null>(null);
  const [highlightRoute, setHighlightRoute] = useState<number | null>(null);
  const [selection, setSelection] = useState<Selection>(null);
  const [dayBars, setDayBars] = useState<TopologyHistoryBar[]>([]);
  const [hourBars, setHourBars] = useState<TopologyHistoryBar[]>([]);
  const [routeBars, setRouteBars] = useState<
    Record<string, TopologyHistoryBar[]>
  >({});
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const firstLoad = useRef(true);

  const loadState = useCallback(async () => {
    try {
      const res = await getTopologyState();

      if (res.code === 0 && res.data) {
        setState({
          nodes: res.data.nodes ?? [],
          links: res.data.links ?? [],
          routes: res.data.routes ?? [],
        });
        setLastUpdated(Date.now());
      } else if (firstLoad.current) {
        toast.error(res.msg || "加载拓扑失败");
      }
    } catch {
      if (firstLoad.current) toast.error("加载拓扑失败");
    } finally {
      firstLoad.current = false;
    }
  }, []);

  useEffect(() => {
    loadState();
    const id = setInterval(loadState, 15_000);

    return () => clearInterval(id);
  }, [loadState]);

  const selectedLink: TopologyLink | undefined =
    selection?.kind === "link"
      ? state?.links.find((l) => l.key === selection.key)
      : undefined;
  const selectedRoute: TopologyRoute | undefined =
    selection?.kind === "route"
      ? state?.routes.find((r) => r.tunnelId === selection.tunnelId)
      : undefined;

  useEffect(() => {
    if (!selectedLink && !selectedRoute) return;
    let active = true;

    const load = async () => {
      try {
        if (selectedLink) {
          const [day, hour] = await Promise.all([
            getTopologyHistory({ linkKey: selectedLink.key, minutes: 1440 }),
            getTopologyHistory({ linkKey: selectedLink.key, minutes: 60 }),
          ]);

          if (!active) return;
          if (day.code === 0) setDayBars(day.data?.bars ?? []);
          if (hour.code === 0) setHourBars(hour.data?.bars ?? []);
        } else if (selectedRoute) {
          const entries = await Promise.all(
            selectedRoute.linkKeys.map(async (key) => {
              const res = await getTopologyHistory({
                linkKey: key,
                minutes: 1440,
              });

              return [
                key,
                res.code === 0 ? (res.data?.bars ?? []) : [],
              ] as const;
            }),
          );

          if (active) setRouteBars(Object.fromEntries(entries));
        }
      } catch {
        /* keep last history */
      }
    };

    load();
    const id = setInterval(load, 15_000);

    return () => {
      active = false;
      clearInterval(id);
    };
  }, [selection?.kind, selectedLink?.key, selectedRoute?.tunnelId]);

  const { placed, width, height } = useMemo(
    () =>
      state
        ? isMobile
          ? layoutMobile(state)
          : layoutDesktop(state)
        : { placed: new Map<string, PlacedNode>(), width: 480, height: 360 },
    [state, isMobile],
  );

  const highlightKeys = useMemo(() => {
    if (highlightRoute === null || !state) return null;
    const route = state.routes.find((r) => r.tunnelId === highlightRoute);

    return route ? new Set(route.linkKeys) : null;
  }, [highlightRoute, state]);

  const highlightNodes = useMemo(() => {
    if (!highlightKeys || !state) return null;
    const keys = new Set<string>();

    for (const l of state.links) {
      if (!highlightKeys.has(l.key)) continue;
      keys.add(`n${l.fromNodeId}`);
      keys.add(l.toNodeId ? `n${l.toNodeId}` : `x${l.key}`);
    }

    return keys;
  }, [highlightKeys, state]);

  /** link key -> route colour (first route containing it). */
  const linkRouteColor = useMemo(() => {
    const map = new Map<string, string>();

    state?.routes.forEach((r, i) => {
      for (const k of r.linkKeys) {
        if (!map.has(k)) map.set(k, ROUTE_COLORS[i % ROUTE_COLORS.length]);
      }
    });

    return map;
  }, [state]);

  const onlineCount = state?.nodes.filter((n) => n.online).length ?? 0;
  const abnormalCount =
    state?.links.filter((l) => l.status === "warn" || l.status === "bad")
      .length ?? 0;
  const empty = state !== null && state.nodes.length === 0;
  const noRoutes =
    state !== null && state.nodes.length > 0 && state.routes.length === 0;

  const nodeName = useCallback(
    (id: number) => state?.nodes.find((n) => n.id === id)?.name,
    [state],
  );

  const linkLabel = (l: TopologyLink) => {
    const to = l.toNodeId ? nodeName(l.toNodeId) : l.toLabel;

    return `${nodeName(l.fromNodeId) ?? `#${l.fromNodeId}`} → ${to ?? "目标"}`;
  };

  /** "入口 → 中转 → 落地" derived from the route's ordered links. */
  const routePathLabel = (r: TopologyRoute): string => {
    if (!state) return r.name;
    const names: string[] = [];

    for (const key of r.linkKeys) {
      const l = state.links.find((x) => x.key === key);

      if (!l) continue;
      const from = nodeName(l.fromNodeId) ?? `#${l.fromNodeId}`;
      const to = l.toNodeId
        ? (nodeName(l.toNodeId) ?? `#${l.toNodeId}`)
        : (l.toLabel ?? t("目标"));

      if (names[names.length - 1] !== from) names.push(from);
      if (names[names.length - 1] !== to) names.push(to);
    }

    return names.length >= 2 ? names.join(" → ") : r.name;
  };

  const nodeHealth = (p: PlacedNode) => {
    if (!state)
      return { ratio: 0, ok: 0, total: 0, status: "unknown" as TopologyStatus };
    const mine = p.node
      ? state.links.filter(
          (l) => l.fromNodeId === p.node!.id || l.toNodeId === p.node!.id,
        )
      : state.links.filter((l) => `x${l.key}` === p.key);
    const ok = mine.filter((l) => l.status === "ok").length;
    const worst: TopologyStatus = mine.some((l) => l.status === "bad")
      ? "bad"
      : mine.some((l) => l.status === "warn")
        ? "warn"
        : mine.length > 0
          ? "ok"
          : "unknown";

    return {
      ratio: mine.length ? ok / mine.length : p.online ? 1 : 0,
      ok,
      total: mine.length,
      status: worst,
    };
  };

  const latencyPill = (l: TopologyLink) => {
    if (!l.latest) return null;
    const warn = l.status === "warn" || l.status === "bad";
    const text = l.latest.success ? fmtMs(l.latest.latencyMs) : t("超时");

    return { warn, text };
  };

  const stats: Array<{ label: string; value: string; accent?: string }> = [
    {
      label: t("在线探针"),
      value: `${onlineCount}/${state?.nodes.length ?? 0}`,
    },
    {
      label: t("异常链路"),
      value: `${abnormalCount} ${t("段")}`,
      accent: abnormalCount > 0 ? "#f59e0b" : undefined,
    },
    { label: t("线路"), value: `${state?.routes.length ?? 0}` },
  ];

  return (
    <AnimatedPage className="px-4 py-6 lg:px-10 lg:py-8">
      <style>{TOPO_CSS}</style>
      <PageHeader
        description={t("分段延迟 / 丢包与线路汇总，每 15 秒刷新")}
        title={t("拓扑监控")}
      />

      {/* Stats strip */}
      <div className="mb-4 flex flex-wrap items-stretch overflow-hidden rounded-2xl border border-default-200/80 bg-white/70 shadow-sm backdrop-blur dark:border-default-100 dark:bg-default-50/60">
        {stats.map((s, i) => (
          <div
            key={s.label}
            className={`flex min-w-[110px] flex-1 flex-col justify-center px-5 py-3 ${
              i > 0
                ? "border-l border-default-200/70 dark:border-default-100/70"
                : ""
            }`}
          >
            <span
              className="font-mono text-[26px] font-semibold leading-none tracking-tight tabular-nums"
              style={s.accent ? { color: s.accent } : undefined}
            >
              {s.value}
            </span>
            <span className="mt-1.5 text-[11px] uppercase tracking-wider text-default-400">
              {s.label}
            </span>
          </div>
        ))}
        <div className="flex min-w-[130px] flex-1 flex-col justify-center border-l border-default-200/70 px-5 py-3 dark:border-default-100/70">
          <span className="flex items-center gap-2 font-mono text-sm tabular-nums">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-teal-400 opacity-70" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-teal-500" />
            </span>
            {lastUpdated ? new Date(lastUpdated).toLocaleTimeString() : "—"}
          </span>
          <span className="mt-1.5 text-[11px] uppercase tracking-wider text-default-400">
            {t("实时刷新")}
          </span>
        </div>
      </div>

      {state === null ? (
        <p className="py-16 text-center text-sm text-default-400">
          {t("正在加载...")}
        </p>
      ) : empty ? (
        <div className="flex flex-col items-center gap-2 py-16 text-center">
          <Waypoints className="h-8 w-8 text-default-300" />
          <p className="text-sm text-default-500">
            {t(
              "暂无节点，先在「服务器」添加节点并接入 agent，拓扑会自动生成。",
            )}
          </p>
        </div>
      ) : (
        <>
          {noRoutes && (
            <p className="mb-3 text-sm text-default-500">
              {t("暂无隧道线路，创建中转隧道后这里会显示分段延迟与丢包。")}
            </p>
          )}

          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_330px]">
            {/* Canvas */}
            <div className="topo-canvas relative overflow-x-auto rounded-2xl border border-default-200/80 bg-[#f7faf9] shadow-sm dark:border-default-100 dark:bg-[#0b1210]">
              <div className="topo-vignette pointer-events-none absolute inset-0" />
              <svg
                className="relative block"
                height={height}
                role="img"
                style={{ minWidth: isMobile ? undefined : width }}
                viewBox={`0 0 ${width} ${height}`}
                width={isMobile ? "100%" : width}
                onClick={() => {
                  setHighlightRoute(null);
                  setSelection(null);
                }}
              >
                <defs>
                  <filter
                    height="140%"
                    id="topo-card-shadow"
                    width="140%"
                    x="-20%"
                    y="-20%"
                  >
                    <feDropShadow
                      dx="0"
                      dy="3"
                      floodColor="#0f172a"
                      floodOpacity="0.14"
                      stdDeviation="5"
                    />
                  </filter>
                </defs>

                {state.links.map((l) => {
                  const a = placed.get(`n${l.fromNodeId}`);
                  const b = placed.get(
                    l.toNodeId ? `n${l.toNodeId}` : `x${l.key}`,
                  );

                  if (!a || !b) return null;

                  let d: string;
                  let mx: number;
                  let my: number;

                  if (isMobile) {
                    const x1 = a.x;
                    const y1 = a.y + M_NODE / 2;
                    const x2 = b.x;
                    const y2 = b.y - M_NODE / 2;
                    const bend = Math.max(36, Math.abs(y2 - y1) / 2);

                    d = `M ${x1} ${y1} C ${x1} ${y1 + bend}, ${x2} ${y2 - bend}, ${x2} ${y2}`;
                    mx = (x1 + x2) / 2;
                    my = (y1 + y2) / 2;
                  } else {
                    const x1 = a.x + NODE_W;
                    const y1 = a.y + NODE_H / 2;
                    const x2 = b.x;
                    const y2 = b.y + NODE_H / 2;
                    const bend = Math.max(48, Math.abs(x2 - x1) / 2);

                    d = `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`;
                    mx = (x1 + x2) / 2;
                    my = (y1 + y2) / 2;
                  }

                  const dimmed =
                    highlightKeys !== null && !highlightKeys.has(l.key);
                  const highlighted = highlightKeys?.has(l.key) ?? false;
                  const pill = latencyPill(l);
                  const abnormal = l.status === "warn" || l.status === "bad";
                  const routeColor = linkRouteColor.get(l.key) ?? "#14b8a6";
                  const flowSecs = l.latest?.latencyMs
                    ? Math.max(0.5, Math.min(2.4, l.latest.latencyMs / 90))
                    : 1.4;

                  return (
                    <g
                      key={l.key}
                      className="cursor-pointer transition-opacity duration-300"
                      opacity={dimmed ? 0.13 : 1}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelection({ kind: "link", key: l.key });
                      }}
                    >
                      <path
                        d={d}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={18}
                      />
                      {/* base curve */}
                      <path
                        d={d}
                        fill="none"
                        stroke={
                          abnormal
                            ? STATUS_COLOR[l.status]
                            : l.status === "unknown"
                              ? "#9ca3af"
                              : "#14b8a6"
                        }
                        strokeDasharray={
                          abnormal || l.status === "unknown" ? "6 5" : undefined
                        }
                        strokeLinecap="round"
                        strokeOpacity={abnormal ? 0.85 : 0.5}
                        strokeWidth={highlighted ? 2.6 : 1.7}
                      />
                      {/* flowing dots / coloured streak */}
                      {l.status !== "unknown" &&
                        (isMobile ? (
                          <path
                            className="topo-streak"
                            d={d}
                            fill="none"
                            stroke={abnormal ? "#f59e0b" : routeColor}
                            strokeDasharray="26 94"
                            strokeLinecap="round"
                            strokeOpacity={0.95}
                            strokeWidth={3}
                            style={{
                              animationDuration: `${flowSecs + 0.6}s`,
                              filter: `drop-shadow(0 0 4px ${abnormal ? "#f59e0b" : routeColor})`,
                            }}
                          />
                        ) : (
                          <path
                            className="topo-flow-dots"
                            d={d}
                            fill="none"
                            stroke={abnormal ? "#f59e0b" : "#0d9488"}
                            strokeDasharray="0.1 13.9"
                            strokeLinecap="round"
                            strokeOpacity={0.9}
                            strokeWidth={3.4}
                            style={{ animationDuration: `${flowSecs}s` }}
                          />
                        ))}
                      {pill && (
                        <foreignObject
                          height={26}
                          style={{ pointerEvents: "none" }}
                          width={isMobile && pill.warn ? 118 : 92}
                          x={mx - (isMobile && pill.warn ? 59 : 46)}
                          y={my - 13}
                        >
                          <div className="flex h-full items-center justify-center">
                            <span
                              className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-[2px] font-mono text-[11px] leading-none tabular-nums shadow-sm backdrop-blur ${
                                pill.warn
                                  ? "border-amber-300/80 bg-amber-50/95 text-amber-700 dark:border-amber-500/40 dark:bg-amber-950/90 dark:text-amber-300"
                                  : "border-default-200/90 bg-white/95 text-default-600 dark:border-default-100 dark:bg-default-50/95 dark:text-default-300"
                              }`}
                            >
                              {pill.warn && <span aria-hidden>⚠</span>}
                              {isMobile && pill.warn
                                ? t("延迟偏高")
                                : pill.text}
                            </span>
                          </div>
                        </foreignObject>
                      )}
                    </g>
                  );
                })}

                {[...placed.values()].map((p) => {
                  const dimmed =
                    highlightNodes !== null && !highlightNodes.has(p.key);
                  const health = nodeHealth(p);

                  if (isMobile) {
                    return (
                      <g
                        key={p.key}
                        className={`transition-opacity duration-300 ${p.node ? "cursor-pointer" : ""}`}
                        opacity={dimmed ? 0.15 : 1}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (p.node)
                            setSelection({ kind: "node", id: p.node.id });
                        }}
                      >
                        <foreignObject
                          height={96}
                          width={118}
                          x={p.x - 59}
                          y={p.y - M_NODE / 2}
                        >
                          <div className="flex flex-col items-center gap-1">
                            <FlagCircle
                              online={p.online}
                              region={p.region}
                              size={M_NODE}
                            />
                            <span className="max-w-[112px] truncate text-center text-[12px] font-medium leading-tight">
                              {p.label}
                            </span>
                            <span className="text-[10px] leading-none text-default-400">
                              {p.online === undefined
                                ? t("外部目标")
                                : p.online
                                  ? t("在线")
                                  : t("离线")}
                            </span>
                          </div>
                        </foreignObject>
                      </g>
                    );
                  }

                  return (
                    <g
                      key={p.key}
                      className={`transition-opacity duration-300 ${p.node ? "cursor-pointer" : ""}`}
                      filter="url(#topo-card-shadow)"
                      opacity={dimmed ? 0.15 : 1}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (p.node)
                          setSelection({ kind: "node", id: p.node.id });
                      }}
                    >
                      <rect
                        className="fill-white stroke-default-200/90 dark:fill-[#131c1a] dark:stroke-default-100"
                        height={NODE_H}
                        rx={14}
                        width={NODE_W}
                        x={p.x}
                        y={p.y}
                      />
                      <foreignObject
                        height={NODE_H}
                        width={NODE_W}
                        x={p.x}
                        y={p.y}
                      >
                        <div className="flex h-full flex-col justify-center gap-1 px-3.5">
                          <span className="flex items-center gap-2">
                            <Flag region={p.region} />
                            <span className="min-w-0 flex-1 truncate text-[14px] font-semibold leading-tight">
                              {p.label}
                            </span>
                            <span
                              className="h-2 w-2 shrink-0 rounded-full"
                              style={{
                                background:
                                  p.online === undefined
                                    ? "#9ca3af"
                                    : p.online
                                      ? "#14b8a6"
                                      : "#f43f5e",
                                boxShadow:
                                  p.online === true
                                    ? "0 0 7px rgba(20,184,166,.8)"
                                    : undefined,
                              }}
                            />
                          </span>
                          <span className="truncate pl-[32px] text-[11px] leading-tight text-default-400">
                            {p.region ? `${p.region} · ` : ""}
                            {p.online === undefined
                              ? t("外部目标")
                              : p.online
                                ? t("在线")
                                : t("离线")}
                          </span>
                          <span className="flex items-center gap-2 pl-[32px]">
                            <SegmentBar
                              ratio={health.ratio}
                              status={health.status}
                            />
                            <span className="font-mono text-[11px] tabular-nums text-default-500">
                              {Math.round(health.ratio * 100)}%
                            </span>
                            <span className="truncate text-[11px] text-default-400">
                              {health.total > 0
                                ? `${health.ok}/${health.total} ${t("段正常")}`
                                : t("暂无链路")}
                            </span>
                          </span>
                        </div>
                      </foreignObject>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Routes panel */}
            {state.routes.length > 0 && (
              <aside className="overflow-hidden rounded-2xl border border-default-200/80 bg-white/70 shadow-sm backdrop-blur dark:border-default-100 dark:bg-default-50/60">
                <h2 className="border-b border-default-200/70 px-4 py-3 text-sm font-semibold dark:border-default-100/70">
                  {t("线路")}
                  <span className="ml-2 font-mono text-xs font-normal tabular-nums text-default-400">
                    {state.routes.length}
                  </span>
                </h2>
                <div className="divide-y divide-default-200/60 dark:divide-default-100/60">
                  {state.routes.map((r, i) => {
                    const selected = highlightRoute === r.tunnelId;
                    const abnormal =
                      r.summary.status === "warn" || r.summary.status === "bad";
                    const firstLink = state.links.find(
                      (l) => l.key === r.linkKeys[0],
                    );
                    const firstNode = firstLink
                      ? state.nodes.find((n) => n.id === firstLink.fromNodeId)
                      : undefined;

                    return (
                      <button
                        key={r.tunnelId}
                        className={`relative flex w-full items-center gap-3 px-4 py-3 text-left transition-colors ${
                          selected
                            ? "bg-teal-50/90 dark:bg-teal-500/10"
                            : "hover:bg-default-50 dark:hover:bg-default-100/40"
                        }`}
                        type="button"
                        onClick={() => {
                          setHighlightRoute((cur) =>
                            cur === r.tunnelId ? null : r.tunnelId,
                          );
                          setSelection({
                            kind: "route",
                            tunnelId: r.tunnelId,
                          });
                        }}
                      >
                        <span
                          className="absolute inset-y-0 left-0 w-[3px]"
                          style={{
                            background: abnormal
                              ? STATUS_COLOR[r.summary.status]
                              : ROUTE_COLORS[i % ROUTE_COLORS.length],
                          }}
                        />
                        <Flag region={firstNode?.region} />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[13px] font-medium leading-snug">
                            {routePathLabel(r)}
                          </span>
                          <span
                            className={`mt-0.5 block text-[11px] leading-snug ${
                              abnormal
                                ? "text-amber-600 dark:text-amber-400"
                                : "text-default-400"
                            }`}
                          >
                            {abnormal
                              ? `⚠ ${t("分段异常")} · ${r.linkKeys.length} ${t("段")}`
                              : `${r.name} · ${r.linkKeys.length} ${t("段")} · ${t("分段估算")}`}
                          </span>
                        </span>
                        <span className="shrink-0 text-right">
                          <span
                            className="block font-mono text-[19px] font-semibold leading-none tabular-nums"
                            style={
                              abnormal
                                ? { color: STATUS_COLOR[r.summary.status] }
                                : undefined
                            }
                          >
                            {r.summary.latencyMs === null
                              ? "—"
                              : r.summary.latencyMs.toFixed(1)}
                            <span className="ml-0.5 text-[11px] font-normal text-default-400">
                              ms
                            </span>
                          </span>
                          <span className="mt-1 block font-mono text-[11px] tabular-nums text-default-400">
                            {t("丢包")} {fmtLoss(r.summary.lossPct)}
                          </span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </aside>
            )}
          </div>

          {selection && (
            <div className="mt-4 rounded-2xl border border-default-200/80 bg-white/70 p-4 shadow-sm backdrop-blur dark:border-default-100 dark:bg-default-50/60">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold">
                  {selectedLink
                    ? linkLabel(selectedLink)
                    : selectedRoute
                      ? routePathLabel(selectedRoute)
                      : (state.nodes.find(
                          (n) =>
                            selection.kind === "node" && n.id === selection.id,
                        )?.name ?? "")}
                </h2>
                <button
                  aria-label={t("关闭")}
                  className="rounded-md p-1 text-default-400 hover:bg-default-100"
                  type="button"
                  onClick={() => setSelection(null)}
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {selectedLink && (
                <div className="space-y-4 text-sm">
                  <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
                    <span className="flex items-baseline gap-2">
                      <StatusDot status={selectedLink.status} />
                      <span className="font-mono text-[22px] font-semibold leading-none tabular-nums">
                        {selectedLink.latest?.success
                          ? fmtMs(selectedLink.latest.latencyMs)
                          : selectedLink.latest
                            ? t("探测超时")
                            : t("待测")}
                      </span>
                    </span>
                    <span className="text-default-500">
                      {t("丢包")}{" "}
                      <span className="font-mono tabular-nums">
                        {fmtLoss(selectedLink.latest?.lossPct)}
                      </span>
                    </span>
                    <span className="text-default-500">
                      {t("基线")}{" "}
                      <span className="font-mono tabular-nums">
                        {fmtMs(selectedLink.baselineMs)}
                      </span>
                    </span>
                    {selectedLink.latest && (
                      <span className="font-mono text-xs tabular-nums text-default-400">
                        {new Date(selectedLink.latest.ts).toLocaleTimeString()}
                      </span>
                    )}
                  </div>
                  <div>
                    <p className="mb-1.5 text-xs text-default-500">
                      {t("近 24 小时（30 分钟一格）")}
                    </p>
                    <StatusStrip bars={dayBars} />
                  </div>
                  <div>
                    <p className="mb-1.5 text-xs text-default-500">
                      {t("近 1 小时延迟（1 分钟一柱）")}
                    </p>
                    <MinuteBars bars={hourBars} />
                  </div>
                </div>
              )}

              {selectedRoute && (
                <div className="space-y-3 text-sm">
                  <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
                    <span className="flex items-baseline gap-2">
                      <StatusDot status={selectedRoute.summary.status} />
                      <span className="text-default-500">{t("合计延迟")}</span>
                      <span className="font-mono text-[22px] font-semibold leading-none tabular-nums">
                        {fmtMs(selectedRoute.summary.latencyMs)}
                      </span>
                    </span>
                    <span className="text-default-500">
                      {t("丢包")}{" "}
                      <span className="font-mono tabular-nums">
                        {fmtLoss(selectedRoute.summary.lossPct)}
                      </span>
                    </span>
                  </div>
                  {selectedRoute.linkKeys.map((key) => {
                    const link = state.links.find((l) => l.key === key);

                    if (!link) return null;

                    return (
                      <button
                        key={key}
                        className="relative block w-full overflow-hidden rounded-xl border border-default-200/80 px-3.5 py-2.5 text-left transition-colors hover:bg-default-50 dark:border-default-100 dark:hover:bg-default-100/40"
                        type="button"
                        onClick={() => setSelection({ kind: "link", key })}
                      >
                        <span
                          className="absolute inset-y-0 left-0 w-[3px]"
                          style={{ background: STATUS_COLOR[link.status] }}
                        />
                        <span className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-0.5">
                          <StatusDot status={link.status} />
                          <span className="font-medium">{linkLabel(link)}</span>
                          <span className="font-mono tabular-nums text-default-500">
                            {link.latest?.success
                              ? fmtMs(link.latest.latencyMs)
                              : link.latest
                                ? t("超时")
                                : t("待测")}
                          </span>
                          <span className="text-default-500">
                            {t("丢包")} {fmtLoss(link.latest?.lossPct)}
                          </span>
                        </span>
                        <StatusStrip bars={routeBars[key] ?? []} />
                      </button>
                    );
                  })}
                </div>
              )}

              {selection.kind === "node" &&
                (() => {
                  const node = state.nodes.find((n) => n.id === selection.id);
                  const nodeLinks = state.links.filter(
                    (l) =>
                      l.fromNodeId === selection.id ||
                      l.toNodeId === selection.id,
                  );

                  if (!node) return null;

                  return (
                    <div className="space-y-2 text-sm">
                      <p className="flex items-center gap-2.5">
                        <FlagCircle
                          online={node.online}
                          region={node.region}
                          size={36}
                        />
                        <span>
                          {node.region ? `${node.region} · ` : ""}
                          {node.online ? t("在线") : t("离线")}
                          <span className="ml-2 text-default-400">
                            {nodeLinks.length} {t("段链路")}
                          </span>
                        </span>
                      </p>
                      {nodeLinks.length === 0 ? (
                        <p className="text-default-400">
                          {t("该节点暂无链路")}
                        </p>
                      ) : (
                        nodeLinks.map((l) => (
                          <button
                            key={l.key}
                            className="relative flex w-full flex-wrap items-center gap-x-3 gap-y-0.5 overflow-hidden rounded-xl border border-default-200/80 px-3.5 py-2.5 text-left transition-colors hover:bg-default-50 dark:border-default-100 dark:hover:bg-default-100/40"
                            type="button"
                            onClick={() =>
                              setSelection({ kind: "link", key: l.key })
                            }
                          >
                            <span
                              className="absolute inset-y-0 left-0 w-[3px]"
                              style={{ background: STATUS_COLOR[l.status] }}
                            />
                            <StatusDot status={l.status} />
                            <span>{linkLabel(l)}</span>
                            <span className="font-mono tabular-nums text-default-500">
                              {l.latest?.success
                                ? fmtMs(l.latest.latencyMs)
                                : l.latest
                                  ? t("超时")
                                  : t("待测")}
                            </span>
                          </button>
                        ))
                      )}
                    </div>
                  );
                })()}
            </div>
          )}
        </>
      )}

      <p className="mt-6 text-center text-[11px] text-default-300">
        {t("拓扑监控设计参考")}{" "}
        <a
          className="underline"
          href="https://github.com/Karal23/linkscope"
          rel="noreferrer"
          target="_blank"
        >
          linkscope
        </a>{" "}
        (MIT)
      </p>
    </AnimatedPage>
  );
}
