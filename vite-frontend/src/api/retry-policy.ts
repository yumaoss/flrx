import axios from "axios";

export const TRANSIENT_GATEWAY_STATUSES = new Set([
  502, 503, 504, 520, 521, 522, 523, 524,
]);

export const RETRY_DELAYS_MS = [350, 900];

/**
 * Exact allowlist of pure read-only POST endpoints in FLYX.
 * Every entry here has zero write side effects (DB reads or cached
 * status queries), so retrying a transient proxy 502/503/504 on a
 * stale keep-alive connection when returning to a tab is safe.
 */
const SAFE_READ_POST_PATHS = new Set([
  "user/login/methods",
  "user/passkey/status",
  "user/passkey/list",
  "user/github/status",
  "user/github/info",
  "user/totp/status",
  "captcha/check",
  "user/list",
  "user/package",
  "user/subscriptions",
  "user/subscription/traffic",
  "ws/ticket",
  "config/get",
  "config/list",
  "public/config/get",
  "system/audit",
  "system/version",
  "system/check-updates",
  "system/upgrade/status",
  "backup/gist/status",
  "backup/gist/versions",
  "node/list",
  "node/check-status",
  "node/traffic/month",
  "node/traffic/history",
  "node/releases",
  "node/agent-cache/status",
  "node/firewall/get",
  "node/firewall/preview",
  "node/port-mux/get",
  "node/port-mux/list",
  "node/latency/targets",
  "node/latency/history",
  "node/route",
  "tunnel/list",
  "tunnel/get",
  "tunnel/delete-preview",
  "tunnel/batch-delete-preview",
  "tunnel/entry-failover/get",
  "tunnel/user/tunnel",
  "forward/list",
  "kernel/capabilities",
  "kernel/list",
  "kernel/versions",
  "kernel/logs",
  "inbound/list",
  "inbound/precheck",
  "inbound/share",
  "inbound/tags",
  "inbound/sub/info",
  "inbound/relay/list",
  "subscription/list",
  "subscription/preview",
  "subscription/traffic",
  "subscription/ip-activity",
  "subscription/group/list",
  "subscription/group/preview",
  "subscription/source/list",
  "subscription/template/catalog",
  "subscription/template/list",
  "subscription/icon-library/list",
  "subscription/icon-library/icons",
  "status-theme/list",
  "status-theme/config/get",
  "topology/state",
  "topology/history",
]);

export function isSafeReadPostPath(path: string): boolean {
  const normalized = path
    .split("?")[0]
    .replace(/^\/+/, "")
    .replace(/^api\/v1\//, "")
    .replace(/\/+$/, "");

  return SAFE_READ_POST_PATHS.has(normalized);
}

/** Caller cancelled via AbortSignal (page switch / superseded load).
 * Axios timeouts are ECONNABORTED and must not land here. */
export function isRequestAborted(
  error: unknown,
  signal?: AbortSignal,
): boolean {
  if (signal?.aborted) return true;
  if (axios.isCancel(error)) return true;

  return (
    error instanceof Error &&
    (error.name === "CanceledError" || error.name === "AbortError")
  );
}

export function isTransientGatewayError(
  error: unknown,
  signal?: AbortSignal,
): boolean {
  if (isRequestAborted(error, signal)) return false;
  if (!axios.isAxiosError(error)) return false;
  if (!error.response) {
    return error.code === "ERR_NETWORK";
  }

  return TRANSIENT_GATEWAY_STATUSES.has(error.response.status);
}
