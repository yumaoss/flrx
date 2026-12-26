import test from "node:test";
import assert from "node:assert/strict";
import { AxiosError, AxiosHeaders } from "axios";

import {
  extractApiErrorMessage,
  isAmbiguousFailure,
} from "./error-message.ts";
import {
  isSafeReadPostPath,
  isTransientGatewayError,
} from "./retry-policy.ts";

function makeAxiosStatusError(status: number, data: unknown = "<html>502</html>") {
  const err = new AxiosError(
    `Request failed with status code ${status}`,
    AxiosError.ERR_BAD_RESPONSE,
    undefined,
    undefined,
    {
      status,
      statusText: "Bad Gateway",
      headers: new AxiosHeaders(),
      config: { headers: new AxiosHeaders() },
      data,
    },
  );

  return err;
}

test("isSafeReadPostPath allows only pure read-only POST endpoints", () => {
  for (const path of [
    "/node/list",
    "node/list",
    "/api/v1/node/list/",
    "/tunnel/list?x=1",
    "/forward/list",
    "/inbound/list",
    "/inbound/precheck",
    "/inbound/share",
    "/inbound/relay/list",
    "/node/check-status",
    "/node/firewall/preview",
    "/system/check-updates",
    "/subscription/list",
    "/config/list",
    "/node/traffic/month",
    "/topology/state",
    "/ws/ticket",
  ]) {
    assert.equal(isSafeReadPostPath(path), true, `expected safe: ${path}`);
  }

  for (const path of [
    "/node/create",
    "/node/update",
    "/node/delete",
    "/tunnel/create",
    "/tunnel/diagnose",
    "/forward/create",
    "/forward/pause",
    "/inbound/create",
    "/inbound/relay/create",
    "/inbound/relay/probe",
    "/subscription/save",
    "/user/login",
    "/user/logout",
    "/system/upgrade",
    "/node/firewall/apply",
  ]) {
    assert.equal(isSafeReadPostPath(path), false, `expected unsafe: ${path}`);
  }
});

test("isTransientGatewayError matches 502/503/504/52x and ERR_NETWORK only", () => {
  for (const status of [502, 503, 504, 520, 522, 524]) {
    assert.equal(
      isTransientGatewayError(makeAxiosStatusError(status)),
      true,
      `status ${status} should be transient`,
    );
  }
  assert.equal(
    isTransientGatewayError(new AxiosError("Network Error", "ERR_NETWORK")),
    true,
  );

  for (const status of [400, 401, 403, 404, 429, 500]) {
    assert.equal(
      isTransientGatewayError(makeAxiosStatusError(status)),
      false,
      `status ${status} must not retry`,
    );
  }
  assert.equal(
    isTransientGatewayError(
      new AxiosError("timeout of 30000ms exceeded", "ECONNABORTED"),
    ),
    false,
  );
  const controller = new AbortController();

  controller.abort();
  assert.equal(
    isTransientGatewayError(makeAxiosStatusError(502), controller.signal),
    false,
  );
});

test("extractApiErrorMessage formats 502/503/504 cleanly and keeps isAmbiguousFailure", () => {
  const msg502 = extractApiErrorMessage(makeAxiosStatusError(502));

  assert.equal(msg502, "网关暂时不可用 (502)，请稍后重试");
  assert.equal(isAmbiguousFailure({ code: -1, msg: msg502 }), true);

  const msg522 = extractApiErrorMessage(makeAxiosStatusError(522));

  assert.equal(msg522, "上游连接异常 (522)，请稍后重试");
  assert.equal(isAmbiguousFailure({ code: -1, msg: msg522 }), true);

  // Explicit JSON msg from backend still takes precedence.
  const msgCustom = extractApiErrorMessage(
    makeAxiosStatusError(502, { msg: "上游代理不可达" }),
  );

  assert.equal(msgCustom, "上游代理不可达");
});
