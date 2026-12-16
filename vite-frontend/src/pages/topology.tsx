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
 * latency/loss history and per-route summaries. Inspired by
 * Karal23/linkscope (MIT); flag sprite in public/flags.webp.
 */

const STATUS_COLOR: Record<TopologyStatus, string> = {
  ok: "#22c55e",
  warn: "#f59e0b",
  bad: "#f43f5e",
  unknown: "#9ca3af",
};

const FLAG_CODES =
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CP CR CU CV CW CX CY CZ DE DG DJ DK DM DO DZ EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU IC ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PC PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM UN US UY UZ VA VC VE VG VI VN VU WF WS XK XX YE YT ZA ZM ZW".split(
    " ",
  );

function Flag({ region }: { region?: string }) {
  const code = (region ?? "").trim().toUpperCase();
  const i = FLAG_CODES.indexOf(code);

  if (i < 0) return null;
  const rows = Math.ceil(FLAG_CODES.length / 16);

  return (
    <span
      aria-label={code}
      className="inline-block h-[15px] w-5 shrink-0 rounded-[3px] shadow-[0_0_0_1px_rgba(0,0,0,0.12)]"
      role="img"
      style={{
        backgroundImage: "url(/flags.webp)",
        backgroundSize: `1600% ${rows * 100}%`,
        backgroundPosition: `${((i % 16) / 15) * 100}% ${(Math.floor(i / 16) / (rows - 1)) * 100}%`,
      }}
    />
  );
}

function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "—";

  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ms`;
}

function fmtLoss(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "—";

  return `${v.toFixed(v % 1 === 0 ? 0 : 1)}%`;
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

const NODE_W = 168;
const NODE_H = 52;
const COL_GAP = 120;
const ROW_GAP = 28;

function layout(state: TopologyState): {
  placed: Map<string, PlacedNode>;
  width: number;
  height: number;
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
  // External targets become pseudo-nodes on the right.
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

  // BFS layering from sources (no incoming edge); cycles get the
  // longest-path layer via relaxation, bounded by node count.
  const layer = new Map<string, number>();

  for (const k of placed.keys()) layer.set(k, 0);
  for (let iter = 0; iter < placed.size; iter++) {
    let changed = false;

    for (const e of edges) {
      const want = (layer.get(e.from) ?? 0) + 1;

      if (want > (layer.get(e.to) ?? 0) && want <= placed.size) {
        // Avoid pushing a node right forever around a cycle: only
        // relax when it does not create a back-edge layer inversion
        // for every other incoming edge is overkill; cap iterations.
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
  let width = 0;
  let height = 0;

  for (const [lv, arr] of [...byLayer.entries()].sort((a, b) => a[0] - b[0])) {
    arr.sort((a, b) => a.label.localeCompare(b.label));
    arr.forEach((p, i) => {
      p.x = 16 + lv * (NODE_W + COL_GAP);
      p.y = 16 + i * (NODE_H + ROW_GAP);
      width = Math.max(width, p.x + NODE_W + 16);
      height = Math.max(height, p.y + NODE_H + 16);
    });
  }

  return { placed, width: Math.max(width, 320), height: Math.max(height, 140) };
}

function StatusDot({ status }: { status: TopologyStatus }) {
  return (
    <span
      className="inline-block h-2 w-2 shrink-0 rounded-full"
      style={{ background: STATUS_COLOR[status] }}
    />
  );
}

function StatusStrip({ bars }: { bars: TopologyHistoryBar[] }) {
  if (bars.length === 0) {
    return <p className="text-xs text-default-400">暂无历史数据</p>;
  }

  return (
    <div className="flex h-4 w-full gap-[2px]">
      {bars.map((b, i) => (
        <div
          key={i}
          className="min-w-[3px] flex-1 rounded-[2px]"
          style={{
            background:
              b.n === 0 ? "rgba(156,163,175,0.25)" : STATUS_COLOR[b.status],
            opacity: b.n === 0 ? 1 : 0.85,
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
    <div className="flex h-20 w-full items-end gap-[2px]">
      {bars.map((b, i) => (
        <div
          key={i}
          className="min-w-[3px] flex-1 rounded-t-[2px]"
          style={{
            height:
              b.n === 0 || b.p50 === null
                ? "4%"
                : `${Math.max(6, (b.p50 / max) * 100)}%`,
            background:
              b.n === 0 ? "rgba(156,163,175,0.3)" : STATUS_COLOR[b.status],
          }}
          title={`${new Date(b.t).toLocaleTimeString()} · 中位 ${fmtMs(b.p50)} · 丢包 ${fmtLoss(b.loss)} · 样本 ${b.n}`}
        />
      ))}
    </div>
  );
}

type Selection =
  | { kind: "link"; key: string }
  | { kind: "node"; id: number }
  | { kind: "route"; tunnelId: number }
  | null;

export default function TopologyPage() {
  const { t } = useI18n();
  const [state, setState] = useState<TopologyState | null>(null);
  const [highlightRoute, setHighlightRoute] = useState<number | null>(null);
  const [selection, setSelection] = useState<Selection>(null);
  const [dayBars, setDayBars] = useState<TopologyHistoryBar[]>([]);
  const [hourBars, setHourBars] = useState<TopologyHistoryBar[]>([]);
  const [routeBars, setRouteBars] = useState<
    Record<string, TopologyHistoryBar[]>
  >({});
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

  // History for the open detail, refreshed with the state poll.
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

              return [key, res.code === 0 ? (res.data?.bars ?? []) : []] as const;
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selection?.kind, selectedLink?.key, selectedRoute?.tunnelId]);

  const { placed, width, height } = useMemo(
    () =>
      state
        ? layout(state)
        : { placed: new Map<string, PlacedNode>(), width: 320, height: 140 },
    [state],
  );

  const highlightKeys = useMemo(() => {
    if (highlightRoute === null || !state) return null;
    const route = state.routes.find((r) => r.tunnelId === highlightRoute);

    return route ? new Set(route.linkKeys) : null;
  }, [highlightRoute, state]);

  const onlineCount = state?.nodes.filter((n) => n.online).length ?? 0;
  const abnormalCount =
    state?.links.filter((l) => l.status === "warn" || l.status === "bad")
      .length ?? 0;
  const empty = state !== null && state.nodes.length === 0;
  const noRoutes =
    state !== null && state.nodes.length > 0 && state.routes.length === 0;

  const linkLabel = (l: TopologyLink) => {
    const from = state?.nodes.find((n) => n.id === l.fromNodeId)?.name;
    const to = l.toNodeId
      ? state?.nodes.find((n) => n.id === l.toNodeId)?.name
      : l.toLabel;

    return `${from ?? `#${l.fromNodeId}`} → ${to ?? "目标"}`;
  };

  return (
    <AnimatedPage className="px-4 py-6 lg:px-10 lg:py-8">
      <PageHeader
        description={t("分段延迟 / 丢包与线路汇总，每 15 秒刷新")}
        title={t("拓扑监控")}
      />

      <div className="mb-4 flex flex-wrap gap-3 text-sm">
        <span className="rounded-lg border border-default-200 px-3 py-2 dark:border-default-100">
          {t("在线节点")} {onlineCount}/{state?.nodes.length ?? 0}
        </span>
        <span className="rounded-lg border border-default-200 px-3 py-2 dark:border-default-100">
          {t("异常链路")} {abnormalCount}
        </span>
        <span className="rounded-lg border border-default-200 px-3 py-2 dark:border-default-100">
          {t("线路")} {state?.routes.length ?? 0}
        </span>
      </div>

      {state === null ? (
        <p className="py-16 text-center text-sm text-default-400">
          {t("正在加载...")}
        </p>
      ) : empty ? (
        <div className="flex flex-col items-center gap-2 py-16 text-center">
          <Waypoints className="h-8 w-8 text-default-300" />
          <p className="text-sm text-default-500">
            {t("暂无节点，先在「服务器」添加节点并接入 agent，拓扑会自动生成。")}
          </p>
        </div>
      ) : (
        <>
          {noRoutes && (
            <p className="mb-3 text-sm text-default-500">
              {t("暂无隧道线路，创建中转隧道后这里会显示分段延迟与丢包。")}
            </p>
          )}
          <div className="overflow-x-auto rounded-xl border border-default-200 dark:border-default-100">
            <svg
              className="block"
              height={height}
              role="img"
              viewBox={`0 0 ${width} ${height}`}
              width={width}
              onClick={() => {
                setHighlightRoute(null);
                setSelection(null);
              }}
            >
              {state.links.map((l) => {
                const a = placed.get(`n${l.fromNodeId}`);
                const b = placed.get(
                  l.toNodeId ? `n${l.toNodeId}` : `x${l.key}`,
                );

                if (!a || !b) return null;
                const x1 = a.x + NODE_W;
                const y1 = a.y + NODE_H / 2;
                const x2 = b.x;
                const y2 = b.y + NODE_H / 2;
                const bend = Math.max(40, Math.abs(x2 - x1) / 2);
                const dimmed = highlightKeys !== null && !highlightKeys.has(l.key);
                const latency = l.latest?.success
                  ? fmtMs(l.latest.latencyMs)
                  : l.latest
                    ? t("超时")
                    : "";

                return (
                  <g
                    key={l.key}
                    className="cursor-pointer"
                    opacity={dimmed ? 0.15 : 1}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelection({ kind: "link", key: l.key });
                    }}
                  >
                    <path
                      d={`M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke="transparent"
                      strokeWidth={14}
                    />
                    <path
                      d={`M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke={STATUS_COLOR[l.status]}
                      strokeDasharray={
                        l.status === "unknown" ? "5 5" : undefined
                      }
                      strokeWidth={
                        highlightKeys?.has(l.key) ? 3.5 : 2
                      }
                    />
                    {latency && (
                      <text
                        className="fill-default-600 text-[11px] dark:fill-default-400"
                        textAnchor="middle"
                        x={(x1 + x2) / 2}
                        y={(y1 + y2) / 2 - 6}
                      >
                        {latency}
                      </text>
                    )}
                  </g>
                );
              })}
              {[...placed.values()].map((p) => (
                <g
                  key={p.key}
                  className={p.node ? "cursor-pointer" : undefined}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (p.node) setSelection({ kind: "node", id: p.node.id });
                  }}
                >
                  <rect
                    className="fill-white stroke-default-200 dark:fill-default-50 dark:stroke-default-100"
                    height={NODE_H}
                    rx={10}
                    width={NODE_W}
                    x={p.x}
                    y={p.y}
                  />
                  <circle
                    cx={p.x + 16}
                    cy={p.y + NODE_H / 2}
                    fill={
                      p.online === undefined
                        ? "#9ca3af"
                        : p.online
                          ? "#22c55e"
                          : "#f43f5e"
                    }
                    r={4}
                  />
                  <foreignObject
                    height={NODE_H}
                    width={NODE_W - 30}
                    x={p.x + 26}
                    y={p.y}
                  >
                    <div className="flex h-full flex-col justify-center gap-0.5 overflow-hidden pr-2">
                      <span className="flex items-center gap-1.5 truncate text-[13px] font-medium">
                        <Flag region={p.region} />
                        <span className="truncate">{p.label}</span>
                      </span>
                      <span className="truncate text-[11px] text-default-400">
                        {p.region ? `${p.region} · ` : ""}
                        {p.online === undefined
                          ? t("外部目标")
                          : p.online
                            ? t("在线")
                            : t("离线")}
                      </span>
                    </div>
                  </foreignObject>
                </g>
              ))}
            </svg>
          </div>

          {state.routes.length > 0 && (
            <div className="mt-4 space-y-2">
              <h2 className="text-sm font-medium">{t("线路")}</h2>
              {state.routes.map((r) => (
                <button
                  key={r.tunnelId}
                  className={`flex w-full flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border px-3 py-2 text-left text-sm transition-colors ${
                    highlightRoute === r.tunnelId
                      ? "border-primary bg-primary/5"
                      : "border-default-200 hover:bg-default-50 dark:border-default-100 dark:hover:bg-default-50"
                  }`}
                  type="button"
                  onClick={() => {
                    setHighlightRoute((cur) =>
                      cur === r.tunnelId ? null : r.tunnelId,
                    );
                    setSelection({ kind: "route", tunnelId: r.tunnelId });
                  }}
                >
                  <StatusDot status={r.summary.status} />
                  <span className="font-medium">{r.name}</span>
                  <span className="text-default-500">
                    {t("合计延迟")} {fmtMs(r.summary.latencyMs)}
                  </span>
                  <span className="text-default-500">
                    {t("丢包")} {fmtLoss(r.summary.lossPct)}
                  </span>
                  <span className="text-default-400">
                    {r.linkKeys.length} {t("段")}
                  </span>
                </button>
              ))}
            </div>
          )}

          {selection && (
            <div className="mt-4 rounded-xl border border-default-200 p-4 dark:border-default-100">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold">
                  {selectedLink
                    ? linkLabel(selectedLink)
                    : selectedRoute
                      ? selectedRoute.name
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
                  <div className="flex flex-wrap gap-x-5 gap-y-1">
                    <span className="flex items-center gap-1.5">
                      <StatusDot status={selectedLink.status} />
                      {selectedLink.latest?.success
                        ? fmtMs(selectedLink.latest.latencyMs)
                        : selectedLink.latest
                          ? t("探测超时")
                          : t("待测")}
                    </span>
                    <span>
                      {t("丢包")} {fmtLoss(selectedLink.latest?.lossPct)}
                    </span>
                    <span>
                      {t("基线")} {fmtMs(selectedLink.baselineMs)}
                    </span>
                    {selectedLink.latest && (
                      <span className="text-default-400">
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
                  <div className="flex flex-wrap gap-x-5 gap-y-1">
                    <span className="flex items-center gap-1.5">
                      <StatusDot status={selectedRoute.summary.status} />
                      {t("合计延迟")} {fmtMs(selectedRoute.summary.latencyMs)}
                    </span>
                    <span>
                      {t("丢包")} {fmtLoss(selectedRoute.summary.lossPct)}
                    </span>
                  </div>
                  {selectedRoute.linkKeys.map((key) => {
                    const link = state.links.find((l) => l.key === key);

                    if (!link) return null;

                    return (
                      <button
                        key={key}
                        className="block w-full rounded-lg border border-default-200 px-3 py-2 text-left dark:border-default-100"
                        type="button"
                        onClick={() => setSelection({ kind: "link", key })}
                      >
                        <span className="mb-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5">
                          <StatusDot status={link.status} />
                          <span className="font-medium">
                            {linkLabel(link)}
                          </span>
                          <span className="text-default-500">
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
                      <p className="flex items-center gap-2">
                        <Flag region={node.region} />
                        <span>
                          {node.region ? `${node.region} · ` : ""}
                          {node.online ? t("在线") : t("离线")}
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
                            className="flex w-full flex-wrap items-center gap-x-3 gap-y-0.5 rounded-lg border border-default-200 px-3 py-2 text-left dark:border-default-100"
                            type="button"
                            onClick={() =>
                              setSelection({ kind: "link", key: l.key })
                            }
                          >
                            <StatusDot status={l.status} />
                            <span>{linkLabel(l)}</span>
                            <span className="text-default-500">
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
