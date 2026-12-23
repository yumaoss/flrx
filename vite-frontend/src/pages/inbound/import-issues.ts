/**
 * Import/sync warning consumption, aligned with the backend
 * contract: `errors` carries only skipped entries and `warnings`
 * only degraded-but-imported ones (disjoint, never mirrored), each
 * tagged `[skipped] ` / `[degraded] `, identical entries collapsed
 * into one carrying a `×N` suffix (N > 1 only). Pure functions so
 * presets.test.ts can assert the contract without a DOM.
 */

/** Import/sync warnings split by what actually happened. */
export interface ImportIssues {
  /** Nodes/lines that were not imported. */
  skipped: string[];
  /** Degraded-but-imported notes (a parameter was ignored, or a
   * preserved value may not be emitted by every format). These are
   * not skips and must not be counted or labelled as such. */
  notes: string[];
  /** Server-authoritative totals (`skippedCount`/`degradedCount`,
   * or the counts in an all-skipped failure msg): they expand
   * `×N` collapses and cover entries beyond the bounded lists,
   * so display counts must prefer them over re-deriving from the
   * lists. Undefined on older backends / legacy msgs. */
  skippedTotal?: number;
  notesTotal?: number;
  /** False when sanitize dropped parsed nodes: a degraded note
   * may belong to a dropped node, so the list must not claim
   * every noted node was imported. Undefined = older backend. */
  notesAllImported?: boolean;
}

/** A server count worth trusting, or undefined to fall back. */
function validCount(n: number | null | undefined): number | undefined {
  return typeof n === "number" && Number.isInteger(n) && n >= 0 ? n : undefined;
}

/** Display totals: authoritative server counts when present,
 * otherwise derived from the lists (`×N` collapses included). */
export function issueTotals(issues: ImportIssues): {
  skipped: number;
  notes: number;
} {
  // Server totals are authoritative for entries beyond the
  // bounded lists, but a stale/inconsistent total below what
  // the lists themselves represent (incl. 0 with entries
  // present) must not hide listed warnings from the headline.
  return {
    skipped: Math.max(
      validCount(issues.skippedTotal) ?? 0,
      warningTotal(issues.skipped),
    ),
    notes: Math.max(
      validCount(issues.notesTotal) ?? 0,
      warningTotal(issues.notes),
    ),
  };
}

// Suffix-anchored on the importer's reason shapes, never a
// substring: a node named "ignored on import" that was skipped
// must stay a skip in the untagged legacy fallback too. A trailing
// `×N` collapse suffix is part of the entry, not the reason, so it
// is allowed after the anchored phrase.
const DEGRADED_WARNING =
  /(ignored on import|node imported but will be skipped in subscriptions|preserved but may not be emitted by every subscription format)( ×\d+)?$/i;

/** Real count of a warning entry (`×N` suffix = N identical). */
export function warningCount(w: string): number {
  const m = /\s×(\d+)\s*$/.exec(w);

  // The backend only appends ×N for N > 1; a trailing ×1/×0 is
  // literal warning text (e.g. part of a node name).
  return m && Number(m[1]) > 1 ? Number(m[1]) : 1;
}

/** Total warnings represented by a list, ×N collapses included. */
export function warningTotal(list: string[]): number {
  return list.reduce((a, w) => a + warningCount(w), 0);
}

export function classifyImportWarnings(list: string[]): ImportIssues {
  const issues: ImportIssues = { skipped: [], notes: [] };

  for (const raw of list ?? []) {
    // A non-string entry (older/partial backend payload) must
    // render as text, not throw on `.startsWith` and take the
    // whole import result down with it.
    const w =
      typeof raw === "string"
        ? raw
        : raw === null || raw === undefined
          ? ""
          : typeof raw === "object"
            ? JSON.stringify(raw)
            : String(raw);

    if (!w.trim()) continue;
    // The backend tags every warning [skipped]/[degraded]; trust
    // the tag and strip it for display. Tag case/spacing variants
    // from legacy payloads count too. Untagged legacy strings
    // fall back to the degraded phrasing.
    const tagged = /^\s*\[(skipped|degraded)\]\s*/i.exec(w);

    if (tagged) {
      const text = w.slice(tagged[0].length);

      if (tagged[1].toLowerCase() === "degraded") issues.notes.push(text);
      else issues.skipped.push(text);
    } else if (DEGRADED_WARNING.test(w)) issues.notes.push(w);
    else issues.skipped.push(w);
  }

  return issues;
}

/**
 * errors = skipped, warnings = degraded; the two lists are
 * disjoint, so every entry counts once, duplicates included
 * (deduping through a Set under-reported whenever two distinct
 * nodes produced the identical warning). The one exception is a
 * legacy backend that mirrored the same list into both fields:
 * an exactly identical pair is one list, not two.
 */
export function importIssues(
  errors: string[] | null | undefined,
  warnings: string[] | null | undefined,
  counts?: {
    skippedCount?: number | null;
    degradedCount?: number | null;
    degradedAllImported?: boolean | null;
  } | null,
): ImportIssues {
  const a = (errors ?? []).filter(Boolean);
  const b = (warnings ?? []).filter(Boolean);
  const mirrored = a.length === b.length && a.every((v, i) => v === b[i]);
  const list = mirrored ? a : [...a, ...b];
  const issues = classifyImportWarnings(list);

  // A mirrored legacy pair is one list counted once; the server
  // counts (which assume disjoint lists) cannot be attributed to
  // the reclassified halves, so they are dropped with it.
  if (!mirrored && counts) {
    issues.skippedTotal = validCount(counts.skippedCount);
    issues.notesTotal = validCount(counts.degradedCount);
    if (typeof counts.degradedAllImported === "boolean") {
      issues.notesAllImported = counts.degradedAllImported;
    }
  }

  return issues;
}

/** Structured staged failure from the backend. `stockUpdated`
 * decides the wording: kernel delivery failing after the stock
 * was replaced is not "更新失败，已保留旧节点". A bare string is
 * the legacy shape. */
export interface SyncErrorLike {
  stage?: string;
  stockUpdated?: boolean;
  message?: string;
}

export interface SyncResultLike {
  added: number;
  updated: number;
  removed: number;
  kept?: number;
  errors?: string[] | null;
  /** Server-authoritative totals; see ImportIssues. */
  skippedCount?: number | null;
  warnings?: string[] | null;
  degradedCount?: number | null;
  degradedAllImported?: boolean | null;
  syncError?: SyncErrorLike | string | null;
}

/** Toast wording for a staged sync failure, split by whether
 * the stored nodes were actually replaced. */
export function syncErrorText(
  syncError: SyncErrorLike | string | null | undefined,
): string {
  if (!syncError) return "";
  if (typeof syncError === "string") return `更新失败：${syncError}`;
  const message = syncError.message?.trim() || "未知错误";
  const stageLabel =
    syncError.stage === "kernel_sync"
      ? "下发到节点"
      : syncError.stage === "node_order"
        ? "节点顺序保存"
        : syncError.stage === "sync"
          ? "同步"
          : "后续处理";

  return syncError.stockUpdated
    ? `节点已更新，但${stageLabel}失败：${message}`
    : `更新失败，已保留旧节点：${message}`;
}

export function syncIssues(r: SyncResultLike | null | undefined): ImportIssues {
  if (!r) return { skipped: [], notes: [] };

  return importIssues(r.errors, r.warnings, r);
}

export function syncText(r: SyncResultLike): string {
  // `updated` is a subset of `kept` (matched nodes whose content
  // changed), so listing both as additive counts double-counts:
  // nest the updated figure inside the kept one.
  const parts = [`新增 ${r.added}`, `移除 ${r.removed}`];
  const issues = syncIssues(r);

  if (r.kept) {
    parts.splice(
      1,
      0,
      r.updated
        ? `保留 ${r.kept} 个旧节点（其中更新 ${r.updated} 个）`
        : `保留 ${r.kept} 个旧节点`,
    );
  } else if (r.updated) parts.splice(1, 0, `更新 ${r.updated}`);
  const { skipped: skippedCount, notes: notesCount } = issueTotals(issues);

  if (skippedCount) parts.push(`跳过 ${skippedCount} 条`);
  if (notesCount) parts.push(`降级提示 ${notesCount} 条`);

  return parts.join("，");
}

/**
 * The all-skipped import failure carries its reasons only in msg:
 * `未识别到有效的代理节点（N 个跳过: [skipped] a; [skipped] b；M 条降级提示: [degraded] c）`
 * (either section may be absent; the legacy shape was
 * `（N 个跳过）: a; b`). Entries are split only before a tag, so a
 * `; ` inside a warning (node name, reason) does not fragment it.
 * Returns null when the msg is not this shape.
 */
export function parseImportFailureMsg(
  msg: string | null | undefined,
): ImportIssues | null {
  if (!msg || !msg.includes("未识别到有效的代理节点")) return null;
  const entries = (section: string): string[] =>
    section
      .split(/; (?=\[(?:skipped|degraded)\] )/)
      .map((e) => e.trim())
      .filter(Boolean);
  const legacy = /(\d+) 个跳过）: ([\s\S]+)$/.exec(msg);

  if (legacy) {
    const issues = classifyImportWarnings(entries(legacy[2]));

    issues.skippedTotal = Number(legacy[1]);

    return issues;
  }
  const open = msg.indexOf("（");
  const close = msg.lastIndexOf("）");

  if (open < 0 || close <= open) return null;
  const body = msg.slice(open + 1, close);

  // Either section may stand alone: with no skipped entries the
  // degraded header starts the body instead of following "；".
  const degradedOnly = /^(\d+) 条降级提示: /.exec(body);

  if (degradedOnly) {
    const issues = classifyImportWarnings(
      entries(body.replace(/^\d+ 条降级提示: /, "")),
    );

    issues.notesTotal = Number(degradedOnly[1]);

    return issues;
  }
  const degradedAt = body.search(/；\d+ 条降级提示: /);
  const skippedSection = degradedAt >= 0 ? body.slice(0, degradedAt) : body;
  const degradedSection = degradedAt >= 0 ? body.slice(degradedAt + 1) : "";
  const stripHeader = (section: string): string =>
    section.replace(/^\d+ (?:个跳过|条降级提示): /, "");
  const list: string[] = [];

  const skippedHeader = /^(\d+) 个跳过: /.exec(skippedSection);
  const degradedHeader = /^(\d+) 条降级提示: /.exec(degradedSection);

  if (skippedHeader) list.push(...entries(stripHeader(skippedSection)));
  if (degradedSection) list.push(...entries(stripHeader(degradedSection)));
  if (list.length === 0) return null;
  const issues = classifyImportWarnings(list);

  // The msg headers carry the server's exact totals; the entry
  // lists after them are bounded, so prefer the headers.
  if (skippedHeader) issues.skippedTotal = Number(skippedHeader[1]);
  if (degradedHeader) issues.notesTotal = Number(degradedHeader[1]);

  return issues;
}

/**
 * What a remote source's persisted `lastError` actually means.
 * After a successful refresh the backend stores the warning
 * summary there ("导入跳过 N 个（…）；降级提示 M 个（节点已导入）",
 * optionally with the node-cap note), so a non-empty lastError is
 * not necessarily a failure: degraded-only means every node was
 * imported. Only an unrecognized segment (a fetch/parse failure,
 * the zero-node/collapse guard, …) is a real error. Legacy rows
 * may carry the raw tagged warnings joined by "；".
 */
export type SourceLastErrorKind = "error" | "skipped" | "degraded" | "";

export function sourceLastErrorKind(
  lastError: string | null | undefined,
): SourceLastErrorKind {
  const text = (lastError ?? "").trim();

  if (!text) return "";
  let kind: SourceLastErrorKind = "";

  for (const segment of text.split("；")) {
    const seg = segment.trim();

    if (!seg) continue;
    const degradedCount =
      /^降级提示 (\d+) 个（(?:节点已导入|部分对应节点可能已去重\/无效\/超上限，未必全部入库)）$/.exec(
        seg,
      );
    const skippedCount = /^导入跳过 (\d+) 个（.*）$/.exec(seg);
    // Sanitize accounting: 解析成功 N 个，入库/可用 M 个，去重/无效/超上限…
    const sanitizeNote =
      /^解析成功 \d+ 个，(?:入库|可用) \d+ 个(?:，(?:去重|无效|超上限) \d+ 个(?:（单源上限 \d+）)?)+$/.test(
        seg,
      );

    if (
      (degradedCount && Number(degradedCount[1]) > 0) ||
      /^\[degraded\]\s*/i.test(seg)
    ) {
      if (!kind) kind = "degraded";
    } else if (
      (skippedCount && Number(skippedCount[1]) > 0) ||
      sanitizeNote ||
      seg.startsWith("远程源节点已限制:") ||
      /^\[skipped\]\s*/i.test(seg)
    ) {
      kind = "skipped";
    } else if (degradedCount || skippedCount) {
      // A zero count segment is no issue at all.
      continue;
    } else {
      return "error";
    }
  }

  return kind;
}
