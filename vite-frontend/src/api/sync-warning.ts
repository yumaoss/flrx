import toast from "react-hot-toast";

/**
 * Saved-but-not-delivered responses: several save/delete endpoints
 * persist first, then push the new config to the nodes/kernels. When
 * that delivery fails they still answer code 0 (the save landed),
 * carrying the failure as a warning `msg` (anything other than the
 * default "操作成功") plus `data.syncError` — or `data.syncErrors`
 * for batch inbound ops, `data.warning` for partial batch outcomes,
 * and `data.result.syncError` for remote-source syncs. Toasting a
 * plain success for those hid that nodes keep running the old
 * config, so every mutation caller must surface the warning instead.
 */

interface SyncWarningPayload {
  syncError?: unknown;
  syncErrors?: unknown;
  warning?: unknown;
  result?: { syncError?: unknown } | null;
}

const asText = (value: unknown): string =>
  typeof value === "string"
    ? value.trim()
    : // Structured syncError {stage, stockUpdated, message}.
      typeof (value as { message?: unknown } | null)?.message === "string"
      ? ((value as { message: string }).message).trim()
      : "";

const syncErrorsText = (value: unknown): string => {
  if (!Array.isArray(value)) return "";

  return value
    .map((entry) =>
      typeof entry === "string"
        ? entry.trim()
        : asText((entry as { message?: unknown } | null)?.message),
    )
    .filter(Boolean)
    .join("; ");
};

/**
 * The warning text for a code-0 saved-but-not-delivered response,
 * or null for a plain success (and for failures, which callers
 * already toast as errors).
 */
export const getSyncWarning = (res: {
  code: number;
  msg?: string;
  data?: unknown;
}): string | null => {
  if (res.code !== 0) return null;

  const data = (res.data ?? null) as SyncWarningPayload | null;
  const detail =
    asText(data?.syncError) ||
    syncErrorsText(data?.syncErrors) ||
    asText(data?.warning) ||
    asText(data?.result?.syncError);
  const msg = asText(res.msg);
  const warningMsg = msg && msg !== "操作成功" ? msg : "";

  if (!detail && !warningMsg) return null;
  // The backend warning msg already reads as a full sentence
  // ("已保存，但下发到节点失败…: <detail>"); prefer it verbatim.
  if (warningMsg) return warningMsg;

  return `已保存，但下发到节点失败（节点仍运行旧配置）: ${detail}`;
};

/**
 * Toast a mutation outcome: the sync warning when delivery failed,
 * otherwise the caller's success message. Call only for code 0;
 * failures stay with the caller's error toast.
 */
export const showSyncResult = (
  res: { code: number; msg?: string; data?: unknown },
  successMsg: string,
): void => {
  const warning = getSyncWarning(res);

  if (warning) {
    toast(warning, { icon: "⚠️", duration: 8000 });
  } else {
    toast.success(successMsg);
  }
};
