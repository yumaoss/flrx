import type { BatchOperationFailure } from "@/api/types";

import axios from "axios";

interface ErrorPayload {
  msg?: string;
  message?: string;
}

interface BatchFailurePayload {
  id?: number;
  name?: string;
  reason?: string;
  msg?: string;
  message?: string;
}

interface BatchResultPayload {
  failures?: unknown[];
}

const MAX_BATCH_FAILURES_IN_TOAST = 3;

/** The request got no answer: the connection dropped or never came up. */
export const NETWORK_LOST = "网络连接中断";

/** Axios gave up waiting (its English "timeout of …ms exceeded"). */
export const REQUEST_TIMEOUT = "请求超时，请稍后重试";

/**
 * The request may have been applied but the answer never arrived:
 * client timeout, dropped connection, or a proxy 502/503/504/52x
 * while the panel/node restarted. Callers must not report these
 * as a plain failure (or invite a blind retry of a create/import
 * that would duplicate): the outcome is unknown until re-read.
 * Network resolves these as code -1 with the messages above.
 */
export const isAmbiguousFailure = (res: {
  code: number;
  msg: string;
}): boolean =>
  res.code === -1 &&
  (res.msg === REQUEST_TIMEOUT ||
    res.msg === NETWORK_LOST ||
    /timeout|502|503|504|520|522|524/i.test(res.msg || ""));

export const isUnauthorizedError = (error: unknown): boolean => {
  return axios.isAxiosError(error) && error.response?.status === 401;
};

/** Strip URLs / tokens / uuids that axios or backend errors may embed
 * (e.g. a subscription URL in a request-failed message) before the
 * text reaches a toast or screenshot. */
export const sanitizeErrorMessage = (raw: string): string =>
  raw
    .replace(/https?:\/\/[^\s"'<>]+/gi, "[url]")
    .replace(/\b(token|password|secret|uuid|key)=[^&\s"']+/gi, "$1=[redacted]")
    .replace(
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
      "[uuid]",
    )
    .slice(0, 300);

export const extractApiErrorMessage = (
  error: unknown,
  fallback = "网络请求失败",
): string => {
  if (axios.isAxiosError(error)) {
    if (
      error.code === "ECONNABORTED" ||
      /timeout of \d+ms exceeded/i.test(error.message)
    ) {
      return REQUEST_TIMEOUT;
    }
    if (!error.response && error.code === "ERR_NETWORK") {
      return NETWORK_LOST;
    }
    const payload = error.response?.data as ErrorPayload | undefined;
    const serverMsg =
      payload && typeof payload === "object"
        ? payload.msg || payload.message
        : undefined;

    if (serverMsg) {
      return sanitizeErrorMessage(serverMsg);
    }

    const status = error.response?.status;

    if (status === 502) return "网关暂时不可用 (502)，请稍后重试";
    if (status === 503) return "服务暂时不可用 (503)，请稍后重试";
    if (status === 504) return "网关超时 (504)，请稍后重试";
    if (status && status >= 520 && status <= 524) {
      return `上游连接异常 (${status})，请稍后重试`;
    }

    return sanitizeErrorMessage(error.message || fallback);
  }

  if (error instanceof Error && error.message) {
    return sanitizeErrorMessage(error.message);
  }

  return fallback;
};

const normalizeBatchFailure = (
  failure: unknown,
): BatchOperationFailure | null => {
  if (typeof failure === "string") {
    const reason = failure.trim();

    return reason ? { reason } : null;
  }

  const payload = (failure ?? {}) as BatchFailurePayload;
  const id =
    typeof payload.id === "number" && Number.isFinite(payload.id)
      ? payload.id
      : undefined;
  const name = typeof payload.name === "string" ? payload.name.trim() : "";
  const reasonSource = [payload.reason, payload.msg, payload.message].find(
    (item) => typeof item === "string" && item.trim() !== "",
  );
  const reason = typeof reasonSource === "string" ? reasonSource.trim() : "";

  if (!name && !reason && id === undefined) {
    return null;
  }

  return {
    ...(id !== undefined ? { id } : {}),
    ...(name ? { name } : {}),
    ...(reason ? { reason } : {}),
  };
};

const normalizeBatchFailureReason = (
  failure: BatchOperationFailure,
): string => {
  const name = typeof failure.name === "string" ? failure.name.trim() : "";
  const reason =
    typeof failure.reason === "string" ? failure.reason.trim() : "";

  if (name && reason) {
    return `${name}: ${reason}`;
  }

  if (reason) {
    if (typeof failure.id === "number" && Number.isFinite(failure.id)) {
      return `ID ${failure.id}: ${reason}`;
    }

    return reason;
  }

  if (name) {
    return name;
  }

  if (typeof failure.id === "number" && Number.isFinite(failure.id)) {
    return `ID ${failure.id} 下发失败`;
  }

  return "";
};

export const extractBatchFailures = (
  result: unknown,
): BatchOperationFailure[] => {
  const payload = (result ?? {}) as BatchResultPayload;

  return Array.isArray(payload.failures)
    ? payload.failures
        .map((item) => normalizeBatchFailure(item))
        .filter((item): item is BatchOperationFailure => item !== null)
    : [];
};

export const buildBatchFailureMessage = (
  result: unknown,
  fallbackSummary: string,
): string => {
  const failures = extractBatchFailures(result)
    .map((item) => normalizeBatchFailureReason(item))
    .filter((item) => item !== "");

  if (failures.length === 0) {
    return fallbackSummary;
  }

  const visibleFailures = failures.slice(0, MAX_BATCH_FAILURES_IN_TOAST);
  const hiddenCount = failures.length - visibleFailures.length;
  const hiddenSuffix = hiddenCount > 0 ? ` 等 ${failures.length} 项` : "";

  return `${fallbackSummary}：${visibleFailures.join("；")}${hiddenSuffix}`;
};
