import axios, { AxiosResponse } from "axios";

import {
  extractApiErrorMessage,
  isUnauthorizedError,
} from "@/api/error-message";
import {
  RETRY_DELAYS_MS,
  isRequestAborted,
  isSafeReadPostPath,
  isTransientGatewayError,
} from "@/api/retry-policy";
import { getPanelAddresses, isWebViewFunc } from "@/utils/panel";
import { clearSession } from "@/utils/session";

export { isSafeReadPostPath, isTransientGatewayError };

interface PanelAddress {
  name: string;
  address: string;
  inx: boolean;
}

const setPanelAddressesFunc = (newAddress: PanelAddress[]) => {
  newAddress.forEach((item) => {
    if (item.inx) {
      baseURL = `${item.address}/api/v1/`;
      axios.defaults.baseURL = baseURL;
    }
  });
};

function getWebViewPanelAddress() {
  (window as any).setAddresses = setPanelAddressesFunc;
  getPanelAddresses("setAddresses");
}

let baseURL: string = "";

export const reinitializeBaseURL = () => {
  if (isWebViewFunc()) {
    getWebViewPanelAddress();
  } else {
    baseURL = import.meta.env.VITE_API_BASE
      ? `${import.meta.env.VITE_API_BASE}/api/v1/`
      : "/api/v1/";
    axios.defaults.baseURL = baseURL;
  }
};

reinitializeBaseURL();

// Session credentials live in an HttpOnly cookie managed by the panel.
axios.defaults.withCredentials = true;

interface ApiResponse<T = unknown> {
  code: number;
  msg: string;
  data: T;
}

interface RequestOptions {
  /**
   * Defaults to 30s, enough for reads and plain DB writes. Saves
   * that wait on agent/kernel delivery or external fetches must
   * pass a longer budget (see SYNC_TIMEOUT / batchTimeout in
   * api/index.ts) or they report failure for work still running.
   */
  timeout?: number;
  /** Cancelling resolves `{code: -2, msg: "", data: null}` — not an error. */
  signal?: AbortSignal;
  /**
   * Retry transient gateway/network errors (502/503/504/52x/ERR_NETWORK).
   * Defaults to true for GET and for known pure read-only POST paths
   * (FLYX uses POST for list/get/status queries, which proxies like
   * cloudflared/nginx never auto-retry on a stale keep-alive reset).
   * Mutations default to false and must never be blindly retried.
   */
  retryable?: boolean;
}

function waitWithSignal(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);

  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);

    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function runWithRetry<T>(
  exec: () => Promise<AxiosResponse<ApiResponse<T>>>,
  retryable: boolean,
  signal?: AbortSignal,
): Promise<ApiResponse<T>> {
  const maxAttempts = retryable ? RETRY_DELAYS_MS.length + 1 : 1;

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    if (signal?.aborted) {
      return abortedResponse<T>();
    }
    try {
      const response = await exec();

      // 检查是否token失效
      if (isTokenExpired(response.data)) {
        handleTokenExpired();
      }

      return response.data;
    } catch (error: unknown) {
      if (isRequestAborted(error, signal)) {
        return abortedResponse<T>();
      }

      if (
        attempt + 1 < maxAttempts &&
        isTransientGatewayError(error, signal)
      ) {
        const continued = await waitWithSignal(RETRY_DELAYS_MS[attempt], signal);

        if (!continued) {
          return abortedResponse<T>();
        }
        continue;
      }

      const errorMessage = extractApiErrorMessage(error);

      // 检查是否是401错误（token失效）
      if (isUnauthorizedError(error)) {
        handleTokenExpired();

        return {
          code: 401,
          msg: "未登录或token已过期",
          data: null as T,
        };
      }

      // 后端 4xx/5xx 仍返回标准 ApiResponse；保留其业务 code/msg，
      // 避免 HTTP 状态码改造后把 403/404 等语义吞成 -1。
      if (axios.isAxiosError(error)) {
        const payload = error.response?.data as Partial<ApiResponse<T>> | undefined;

        if (
          payload &&
          typeof payload === "object" &&
          typeof payload.code === "number" &&
          typeof payload.msg === "string"
        ) {
          if (payload.code === 401) {
            handleTokenExpired();
          }

          return payload as ApiResponse<T>;
        }
      }

      return {
        code: -1,
        msg: errorMessage,
        data: null as T,
      };
    }
  }

  return abortedResponse<T>();
}

function abortedResponse<T>(): ApiResponse<T> {
  return { code: -2, msg: "", data: null as T };
}

// 处理token失效的逻辑
function handleTokenExpired() {
  clearSession();

  // 跳转到登录页面
  if (window.location.pathname !== "/login") {
    window.location.href = "/login";
  }
}

// 检查响应是否为token失效
function isTokenExpired(response: ApiResponse<unknown>) {
  return (
    response &&
    response.code === 401 &&
    (response.msg === "未登录或token已过期" ||
      response.msg === "无效的token或token已过期" ||
      response.msg === "无法获取用户权限信息")
  );
}

const Network = {
  get: function <T = unknown>(
    path: string = "",
    data: unknown = {},
    options: RequestOptions = {},
  ): Promise<ApiResponse<T>> {
    if (options.signal?.aborted) {
      return Promise.resolve(abortedResponse<T>());
    }
    // 如果baseURL是默认值且是WebView环境，说明没有设置面板地址
    if (baseURL === "") {
      return Promise.resolve({
        code: -1,
        msg: " - 请先设置面板地址",
        data: null as T,
      });
    }

    const retryable = options.retryable ?? true;

    return runWithRetry<T>(
      () =>
        axios.get(path, {
          params: data,
          timeout: options.timeout ?? 30000,
          signal: options.signal,
          withCredentials: true,
        }),
      retryable,
      options.signal,
    );
  },

  post: function <T = unknown>(
    path: string = "",
    data: unknown = {},
    options: RequestOptions = {},
  ): Promise<ApiResponse<T>> {
    if (options.signal?.aborted) {
      return Promise.resolve(abortedResponse<T>());
    }
    // 如果baseURL是默认值且是WebView环境，说明没有设置面板地址
    if (baseURL === "") {
      return Promise.resolve({
        code: -1,
        msg: " - 请先设置面板地址",
        data: null as T,
      });
    }

    const retryable = options.retryable ?? isSafeReadPostPath(path);

    return runWithRetry<T>(
      () =>
        axios.post(path, data, {
          timeout: options.timeout ?? 30000,
          signal: options.signal,
          withCredentials: true,
          headers: {
            "Content-Type": "application/json",
          },
        }),
      retryable,
      options.signal,
    );
  },
};

export default Network;
