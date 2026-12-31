import type { ProbePoint } from "@/utils/probe-points";
import type {
  BatchOperationResult,
  ForwardDiagnosisApiData,
  ForwardApiItem,
  NodeReleaseApiItem,
  NodeApiItem,
  TunnelBatchDeletePreviewApiData,
  TunnelBatchDeleteWithForwardsApiData,
  TunnelDeletePreviewApiData,
  TunnelDeleteWithForwardsApiData,
  TunnelDiagnosisApiData,
  TunnelApiItem,
  UserTunnelApiItem,
  NodeMutationPayload,
  TunnelMutationPayload,
  ForwardMutationPayload,
  UpdatePasswordPayload,
  BackupImportPayload,
  BackupImportResult,
  NodeMetricApiItem,
  TunnelMetricApiItem,
  ServiceMonitorApiItem,
  ServiceMonitorResultApiItem,
  ServiceMonitorLimitsApiData,
  ServiceMonitorMutationPayload,
  MonitorNodeApiItem,
  MonitorTunnelApiItem,
  TunnelQualityApiItem,
  StorageSummaryApiData,
  SystemUpgradeCheckApiData,
  SystemUpgradeStatusApiData,
  SystemUpgradeVersionApiData,
  KernelCapabilitiesApiData,
  KernelApiItem,
  KernelStateApiData,
  NodePortMuxApiData,
  NodePortMuxSavePayload,
  NodeFirewallApiData,
  NodeFirewallPreviewResult,
  NodeFirewallApplyResult,
  FirewallConfig,
  FirewallHostProbe,
  FirewallWarning,
  SshKeyLoginConfirmResult,
  InboundApiItem,
  InboundProbe,
  LatencyTrend,
  NodeRoute,
  InboundMutationPayload,
  SplitRule,
  InboundShareEntry,
  InboundRelayApiItem,
  SubInfoApiData,
  RelayLatency,
} from "./types";

import axios from "axios";

import Network from "./network";
import { extractApiErrorMessage } from "./error-message";

import { clearSession } from "@/utils/session";

export type ReleaseChannel = "stable" | "dev";

/**
 * Batch endpoints apply items sequentially server-side (each with
 * its own agent/kernel sync), so a flat 30s default timed out
 * mid-batch and reported failure for work that kept going.
 * Scale with the batch, capped like batch node upgrade (15m).
 */
const batchTimeout = (count: number) =>
  Math.min(15 * 60 * 1000, 300 * 1000 + count * 30 * 1000);

/**
 * Saves that re-sync every kernel sequentially backend-side
 * (sync_all_kernels: one KernelApply per kernel, each waiting up
 * to 120s on its agent) or chain-referencer kernels after the
 * primary sync. The 30s Network default reported failure for
 * saves that had landed and were still delivering.
 */
const SYNC_TIMEOUT = 300 * 1000;

// 登陆相关接口
export interface LoginData {
  username: string;
  totpCode?: string;
  password: string;
  captchaId: string;
}

export interface LoginResponse {
  requires2fa?: boolean;
  token: string;
  role_id: number;
  name: string;
  requirePasswordChange?: boolean;
}

export const login = (data: LoginData) =>
  Network.post<LoginResponse>("/user/login", data);

export const createWsTicket = () =>
  Network.post<{ ticket: string; expiresIn: number }>("/ws/ticket");

export interface PasskeyOptions {
  sessionId: string;
  options: { publicKey: Record<string, unknown> };
}

export interface PasskeyItem {
  id: string;
  name: string;
  createdAt: number;
  lastUsedAt: number;
}

export const getPasskeyStatus = () =>
  Network.post<{ enabled: boolean }>("/user/passkey/status");
export const beginPasskeyLogin = () =>
  Network.post<PasskeyOptions>("/user/passkey/login/begin", {});
export const finishPasskeyLogin = (sessionId: string, credential: unknown) =>
  Network.post<LoginResponse>("/user/passkey/login/finish", {
    sessionId,
    credential,
  });
export const beginPasskeyRegistration = (password: string) =>
  Network.post<PasskeyOptions>("/user/passkey/register/begin", { password });
export const finishPasskeyRegistration = (
  sessionId: string,
  credential: unknown,
  name: string,
) =>
  Network.post("/user/passkey/register/finish", {
    sessionId,
    credential,
    name,
  });
export const listPasskeys = () =>
  Network.post<PasskeyItem[]>("/user/passkey/list");
export const deletePasskey = (id: string, password: string) =>
  Network.post("/user/passkey/delete", { id, password });

export interface GithubInfo {
  enabled: boolean;
  bound: boolean;
  login?: string;
  createdAt?: number;
}

/** Which ways in the login page offers; no login needed. */
export const getLoginMethods = () =>
  Network.post<{
    password: boolean;
    userPassword?: boolean;
    github: boolean;
    passkey: boolean;
  }>("/user/login/methods");
export const getGithubStatus = () =>
  Network.post<{ enabled: boolean }>("/user/github/status");
export const beginGithubLogin = (redirectUri: string) =>
  Network.post<{ url: string }>("/user/github/login/begin", { redirectUri });
export const finishGithubLogin = (code: string, state: string) =>
  Network.post<LoginResponse>(
    "/user/github/login/finish",
    { code, state },
    // Token exchange + profile fetch are sequential 15s backend calls.
    { timeout: 60 * 1000 },
  );
export const getGithubInfo = () =>
  Network.post<GithubInfo>("/user/github/info");
export const beginGithubBind = (redirectUri: string, password: string) =>
  Network.post<{ url: string }>("/user/github/bind/begin", {
    redirectUri,
    password,
  });
export const finishGithubBind = (code: string, state: string) =>
  Network.post<{ login: string }>(
    "/user/github/bind/finish",
    { code, state },
    { timeout: 60 * 1000 },
  );
export interface TotpStatus {
  enabled: boolean;
  recoveryRemaining: number;
}

export const getTotpStatus = () =>
  Network.post<TotpStatus>("/user/totp/status");
export const beginTotpSetup = (password: string) =>
  Network.post<{ secret: string; otpauthUrl: string; expiresAt: number }>(
    "/user/totp/setup/begin",
    { password },
  );
export const confirmTotpSetup = (code: string) =>
  Network.post<{ enabled: boolean; recoveryCodes: string[] }>(
    "/user/totp/setup/confirm",
    { code },
  );
export const disableTotp = (password: string, code: string) =>
  Network.post("/user/totp/disable", { password, code });
export const regenerateTotpRecovery = (password: string, code: string) =>
  Network.post<{ recoveryCodes: string[] }>("/user/totp/recovery/regenerate", {
    password,
    code,
  });
export const adminResetTotp = (userId: number) =>
  Network.post("/user/totp/admin/reset", { userId });

export const unbindGithub = (password: string) =>
  Network.post("/user/github/unbind", { password });

// 节点CRUD操作 - 全部使用POST请求
export const createNode = (data: NodeMutationPayload) =>
  Network.post("/node/create", data);
export const getNodeList = (signal?: AbortSignal) =>
  Network.post<NodeApiItem[]>("/node/list", {}, { signal });
/** Each node's traffic in its current period (from its reset day, panel time zone), corrected: id → [in, out]. */
export const getNodeMonthTraffic = (signal?: AbortSignal) =>
  Network.post<Record<string, [number, number]>>(
    "/node/traffic/month",
    { tzOffset: -new Date().getTimezoneOffset() },
    { signal },
  );
/** Historical traffic (hour/day/month) for one server (nodeId > 0) or all servers (nodeId = 0). */
export const getNodeTrafficHistory = (nodeId: number, range: SubTrafficRange) =>
  Network.post<SubTraffic>("/node/traffic/history", {
    nodeId,
    range,
    tzOffset: -new Date().getTimezoneOffset(),
  });
export const getDashboardNodeExpiryList = () =>
  Network.post<NodeApiItem[]>("/node/list", {});
/** Only a server's price and renewal (the 价格与到期 dialog). */
export const updateNodeBilling = (data: {
  id: number;
  price: number;
  currency: string;
  renewalCycle: string;
  expiryTime: number;
}) => Network.post("/node/billing", data);
export const updateNode = (data: NodeMutationPayload) =>
  Network.post("/node/update", data, { timeout: SYNC_TIMEOUT });
/** Outcome of uninstalling the agent while deleting a server. */
/**
 * "done": agent accepted the uninstall now. "pending": agent
 * offline or uninstall failed — a tombstone is recorded and the
 * agent is told to uninstall itself on its next connection.
 * "none": no uninstall was requested (or external node).
 */
export type NodeUninstallOutcome = "done" | "pending" | "none" | "unsupported";
export interface NodeDeleteResult {
  uninstall?: NodeUninstallOutcome;
  /** Agent tune restore was partial during uninstall. */
  tunePartial?: boolean;
  nftClearError?: string | null;
  warnings?: string[];
}
export interface NodeBatchDeleteResult {
  deleted: number;
  failed: number;
  uninstalled: number;
  pending: number;
  unsupported: number;
  /** Nodes whose agent tune restore was partial. */
  tunePartial?: number;
  clearFailed?: number;
  clearErrors?: string[];
  warnings?: string[];
}
/** `uninstall` also removes the agent and what it installed on the server. */
export const deleteNode = (id: number, uninstall = false) =>
  Network.post<NodeDeleteResult>(
    "/node/delete",
    { id, uninstall },
    { timeout: SYNC_TIMEOUT },
  );
/** Rotating evicts the live agent session; the returned secret must be
 * put into the agent config (or a fresh install command) to reconnect. */
export const rotateNodeSecret = (id: number) =>
  Network.post<{ id: number; secret: string }>("/node/rotate-secret", { id });
export interface NodeInstallCommands {
  script: string;
  docker: string;
  dockerPrivileged: string;
  dockerCompose: string;
  dockerComposePrivileged: string;
}
export const getNodeInstallCommands = (
  id: number,
  channel: ReleaseChannel = "stable",
) =>
  Network.post<NodeInstallCommands>("/node/install", {
    id,
    channel,
    mode: "all",
  });
export const updateNodeOrder = (data: {
  nodes: Array<{ id: number; inx: number }>;
}) => Network.post("/node/update-order", data);
export const dismissNodeExpiryReminder = (id: number) =>
  Network.post("/node/dismiss-expiry-reminder", { id });
export const checkNodeStatus = (nodeId?: number) => {
  const params = nodeId ? { nodeId } : {};

  return Network.post("/node/check-status", params);
};

export interface NodeUpgradeResult {
  id: number;
  success: boolean;
  version?: string;
  message?: string;
  staged?: boolean;
  /** True when refused as a downgrade; resend with allowDowngrade. */
  downgrade?: boolean;
  currentVersion?: string;
}
export const upgradeNode = (
  id: number,
  version?: string,
  channel: ReleaseChannel = "stable",
  allowDowngrade = false,
) =>
  Network.post<NodeUpgradeResult>(
    "/node/upgrade",
    { id, version: version || "", channel, allowDowngrade },
    { timeout: 5 * 60 * 1000 },
  );
export const batchUpgradeNodes = (
  ids: number[],
  version?: string,
  channel: ReleaseChannel = "stable",
  allowDowngrade = false,
) =>
  Network.post<{
    version: string;
    total: number;
    successCount: number;
    results: NodeUpgradeResult[];
  }>(
    "/node/batch-upgrade",
    { ids, version: version || "", channel, allowDowngrade },
    { timeout: 15 * 60 * 1000 },
  );
export const getNodeReleases = (channel: ReleaseChannel = "stable") =>
  Network.post<NodeReleaseApiItem[]>("/node/releases", { channel });

/** Upgrade-all agent batch (sequential, panel agent first). */
export type UpgradeBatchItemStatus =
  | "waiting"
  | "downloading"
  | "restarting"
  | "done"
  | "failed"
  | "skipped"
  | "cancelled";
export type UpgradeBatchStatus =
  | "running"
  | "paused_panel_failed"
  | "cancelling"
  | "completed"
  | "completed_with_failures"
  | "cancelled"
  | "interrupted";
export interface UpgradeBatchItem {
  nodeId: number;
  name: string;
  fromVersion: string;
  status: UpgradeBatchItemStatus;
  reason: string;
  message: string;
  isPanel: boolean;
  counted: boolean;
  attempts: number;
  seq: number;
}
export interface UpgradeBatchCounts {
  total: number;
  waiting: number;
  downloading: number;
  restarting: number;
  done: number;
  failed: number;
  skipped: number;
  cancelled: number;
  excluded: number;
}
export interface UpgradeBatchPlan {
  targetVersion: string;
  channel: ReleaseChannel;
  panelVersion: string;
  versionMismatch: boolean;
  warning: string;
  panelNodeId: number | null;
  panelIdentification: string;
  canStart: boolean;
  downgradeNodes: { nodeId: number; name: string; currentVersion: string }[];
  counts: UpgradeBatchCounts;
  items: UpgradeBatchItem[];
  activeBatchId?: number | null;
  singleUpgradeInflight?: boolean;
}
export interface UpgradeBatch extends Omit<
  UpgradeBatchPlan,
  "canStart" | "downgradeNodes" | "activeBatchId" | "singleUpgradeInflight"
> {
  id: number;
  status: UpgradeBatchStatus;
  note: string;
  progressPercent: number;
  createdByName: string;
  createdTime: number;
  finishedTime: number | null;
}
export const previewUpgradeBatch = (version?: string, channel?: ReleaseChannel) =>
  Network.post<UpgradeBatchPlan>("/node/upgrade-batch/preview", {
    version: version || "",
    channel: channel || "",
  });
export const createUpgradeBatch = (version?: string, channel?: ReleaseChannel) =>
  Network.post<UpgradeBatch>("/node/upgrade-batch/create", {
    version: version || "",
    channel: channel || "",
  });
export const getUpgradeBatchStatus = (id?: number) =>
  Network.post<{ activeBatchId: number | null; batch: UpgradeBatch | null }>(
    "/node/upgrade-batch/status",
    id ? { id } : {},
  );
export const cancelUpgradeBatch = (id: number) =>
  Network.post<UpgradeBatch>("/node/upgrade-batch/cancel", { id });
export const continueUpgradeBatch = (id: number) =>
  Network.post<UpgradeBatch>("/node/upgrade-batch/continue", { id });
export const retryUpgradeBatchFailed = (id: number) =>
  Network.post<UpgradeBatch>("/node/upgrade-batch/retry-failed", { id });

/** Managed one-shot iperf3 bandwidth test between two agent nodes. */
export type IperfTaskStatus =
  | "pending"
  | "server_ready"
  | "running"
  | "done"
  | "failed"
  | "timeout"
  | "cancelled";
export interface IperfTask {
  id: number;
  sourceNodeId: number;
  targetNodeId: number;
  sourceName: string;
  targetName: string;
  direction: "upload" | "download";
  protocol: "tcp" | "udp";
  durationSecs: number;
  parallel: number;
  udpBandwidthMbps: number;
  ipVersion: "auto" | "ipv4" | "ipv6";
  targetHost: string;
  port: number;
  status: IperfTaskStatus;
  error: string;
  warning: string;
  sentMbps: number | null;
  receivedMbps: number | null;
  upMbps: number | null;
  downMbps: number | null;
  sentBytes: number | null;
  receivedBytes: number | null;
  retransmits: number | null;
  jitterMs: number | null;
  lostPercent: number | null;
  lostPackets: number | null;
  packets: number | null;
  cancelRequested: boolean;
  /** Admin confirmed unprotected exposure at create (persisted on the task). */
  confirmUnprotected?: boolean;
  createdByName: string;
  createdTime: number;
  startedTime: number | null;
  finishedTime: number | null;
}
export interface IperfNodeMeta {
  id: number;
  name: string;
  version: string;
  online: boolean;
  external: boolean;
  eligible: boolean;
  reason: string;
  hasIpv4: boolean;
  hasIpv6: boolean;
  /** Target-side host-firewall state for the temp opening. */
  firewallProtection: "protected" | "unprotected" | "blocked";
  firewallWarning: string;
}
export interface IperfMeta {
  panelVersion: string;
  iperfVersion: string;
  nodes: IperfNodeMeta[];
  activeTasks: IperfTask[];
}
export interface IperfCreateParams {
  sourceNodeId: number;
  targetNodeId: number;
  direction: "upload" | "download";
  protocol: "tcp" | "udp";
  durationSecs: number;
  parallel: number;
  udpBandwidthMbps: number;
  ipVersion: "auto" | "ipv4" | "ipv6";
  /** Required when the target firewall does not restrict sources. */
  confirmUnprotected?: boolean;
}
export const getIperfMeta = () => Network.post<IperfMeta>("/node/iperf/meta", {});
export const createIperfTask = (params: IperfCreateParams) =>
  Network.post<IperfTask>("/node/iperf/create", { ...params });
export const listIperfTasks = (nodeId: number, limit = 30) =>
  Network.post<{ tasks: IperfTask[] }>("/node/iperf/list", { nodeId, limit });
export const cancelIperfTask = (id: number) =>
  Network.post<IperfTask>("/node/iperf/cancel", { id });

/** One agent release package the panel has cached for 面板通道 nodes. */
export interface AgentCacheItem {
  version: string;
  size: number;
  sha256: string;
  cachedAt: string | number;
}
export interface AgentCacheStatus {
  items: AgentCacheItem[];
}
export const getAgentCacheStatus = () =>
  Network.post<AgentCacheStatus>("/node/agent-cache/status", {});
/** Download a release package into the panel cache; no version = latest on channel. */
export const refreshAgentCache = (version?: string, channel?: ReleaseChannel) =>
  Network.post<AgentCacheStatus>(
    "/node/agent-cache/refresh",
    {
      ...(version ? { version } : {}),
      ...(channel ? { channel } : {}),
    },
    { timeout: 5 * 60 * 1000 },
  );
// Backend waits up to 120s for the agent rollback command.
export const rollbackNode = (id: number) =>
  Network.post("/node/rollback", { id }, { timeout: 180 * 1000 });

export interface NodeTuneSetting {
  key: string;
  current: string;
  target: string;
  supported: boolean;
  /** Persisted in the FLYX tune conf (inConf && !ok = drift). */
  inConf?: boolean;
  /** Already meets the recommendation (limits are only ever raised). */
  ok: boolean;
}
export interface NodeTuneGroup {
  id: string;
  name: string;
  desc: string;
  applied: boolean;
  settings: NodeTuneSetting[];
}
/** The line the buffers are sized for. */
export interface NodeTuneLine {
  bandwidthMbps: number;
  rttMs: number;
}
export interface NodeTuneSizes {
  ramMb: number;
  bdp: number;
  bufMax: number;
  bufDefault: number;
  /** Why bufMax has its value (2×BDP, memory cap or the 4 MB floor). */
  bufReason: string;
  tcpMem: string;
}
export interface NodeTuneStatus {
  automatic?: boolean;
  detection?: {
    bandwidthMbps: number;
    bandwidthSource: string;
    rttSource: string;
    interface: string;
    peer: string;
    port: number;
    family: string;
    measuredAt: number;
    applied: boolean;
    before?: NodeTuneSample;
    single?: NodeTuneSample;
    parallel?: NodeTuneSample;
    shapeMbps: number;
    deepSummary?: string;
    estimatedGB: number;
    warnings?: string[];
  };
  job?: {
    id: string;
    mode: "auto" | "deep" | "restore";
    state: "running" | "succeeded" | "failed" | "cancelled";
    stage: string;
    percent: number;
    message: string;
    startedAt: number;
    finishedAt?: number;
    logs?: string;
  };
  /** Missing from agents before line-based sizing. */
  params?: NodeTuneLine;
  sizes?: NodeTuneSizes;
  kernel: string;
  congestion: string;
  available: string;
  hasBackup: boolean;
  profile?: string;
  recommendedProfile?: "relay" | "exit";
  hasRelayRules?: boolean;
  groups: NodeTuneGroup[];
  warnings?: string[];
  /** Informational state (normal sysctl layering, legacy/no
   * snapshot): shown weakened, separate from warnings. */
  notices?: string[];
  /** Apply/restore outcome detail forwarded from the agent. */
  notes?: string[];
  partial?: boolean;
  /** Keys the last apply could not write/persist (kept current). */
  skippedKeys?: string[];
  hasSnapshot?: boolean;
}
export interface NodeTuneSample {
  mbps: number;
  retransmits: number;
  lossPercent: number;
}
export type NodeTuneAction =
  | "status"
  | "auto"
  | "deep"
  | "relay"
  | "exit"
  | "cancel"
  | "restoreAuto"
  | "restore";
/** Long operations run on the agent; status requests remain short. */
export const nodeTune = (
  id: number,
  action: NodeTuneAction,
  options: { maxTrafficGB?: number } = {},
) =>
  Network.post<NodeTuneStatus>(
    "/node/tune",
    { id, action, ...options },
    { timeout: 40 * 1000 },
  );
// Agent commands wait 10-20s backend-side and queue behind the
// per-node nft sync lock, so the 30s default could fire first.
export const testNodeNftables = (nodeId: number) =>
  Network.post("/node/nftables/test", { nodeId }, { timeout: 60 * 1000 });
export const reconcileNodeNftables = (nodeId: number) =>
  Network.post("/node/nftables/reconcile", { nodeId }, { timeout: 120 * 1000 });
export const clearNodeNftables = (nodeId: number) =>
  Network.post("/node/nftables/clear", { nodeId }, { timeout: 60 * 1000 });

// 隧道CRUD操作 - 全部使用POST请求
export const createTunnel = (data: TunnelMutationPayload) =>
  Network.post("/tunnel/create", data, { timeout: 300 * 1000 });
export const getTunnelList = () =>
  Network.post<TunnelApiItem[]>("/tunnel/list");
export const getTunnelById = (id: number) =>
  Network.post<TunnelApiItem>("/tunnel/get", { id });
export interface TunnelEntryFailoverConfig {
  enabled: boolean;
  domain?: string;
  zoneId?: string;
  port?: number;
  backupNodeId?: number;
  checkIntervalSec?: number;
  failThreshold?: number;
  recoverThreshold?: number;
  state?: {
    activeIP?: string;
    activeNodeId?: number;
    lastCheckAt?: number;
    lastSwitchAt?: number;
    error?: string;
    entries?: {
      nodeId: number;
      name: string;
      ip: string;
      reachable: boolean;
    }[];
  } | null;
}
export const getTunnelEntryFailover = (id: number) =>
  Network.post<TunnelEntryFailoverConfig>("/tunnel/entry-failover/get", { id });
export const saveTunnelEntryFailover = (data: {
  tunnelId: number;
  enabled: boolean;
  domain?: string;
  zoneId?: string;
  apiToken?: string;
  port?: number;
  backupNodeId?: number;
  checkIntervalSec?: number;
  failThreshold?: number;
  recoverThreshold?: number;
}) => Network.post("/tunnel/entry-failover/save", data);
export const updateTunnel = (data: TunnelMutationPayload) =>
  Network.post("/tunnel/update", data, { timeout: 120_000 });
export const deleteTunnel = (id: number) =>
  Network.post("/tunnel/delete", { id });
export const previewTunnelDelete = (id: number) =>
  Network.post<TunnelDeletePreviewApiData>("/tunnel/delete-preview", { id });
export const deleteTunnelWithForwards = (data: {
  id: number;
  action: "replace" | "delete_forwards";
  targetTunnelId?: number;
}) =>
  Network.post<TunnelDeleteWithForwardsApiData | BatchOperationResult>(
    "/tunnel/delete-with-forwards",
    data,
    { timeout: SYNC_TIMEOUT },
  );
export const previewBatchTunnelDelete = (ids: number[]) =>
  Network.post<TunnelBatchDeletePreviewApiData>(
    "/tunnel/batch-delete-preview",
    {
      ids,
    },
  );
export const batchDeleteTunnelsWithForwards = (data: {
  ids: number[];
  action: "replace" | "delete_forwards";
  targetTunnelId?: number;
}) =>
  Network.post<TunnelBatchDeleteWithForwardsApiData>(
    "/tunnel/batch-delete-with-forwards",
    data,
    { timeout: batchTimeout(data.ids.length) },
  );
export const diagnoseTunnel = (tunnelId: number) =>
  Network.post<TunnelDiagnosisApiData>(
    "/tunnel/diagnose",
    { tunnelId },
    { timeout: 120 * 1000 },
  );
export const updateTunnelOrder = (data: {
  tunnels: Array<{ id: number; inx: number }>;
}) => Network.post("/tunnel/update-order", data);

export const batchAssignUserTunnel = (data: {
  userId: number;
  tunnels: Array<{ tunnelId: number; speedId?: number | null }>;
}) => Network.post("/tunnel/user/batch-assign", data, { timeout: 120 * 1000 });
export const userTunnel = () =>
  Network.post<UserTunnelApiItem[]>("/tunnel/user/tunnel");

// 转发CRUD操作 - 全部使用POST请求
export const createForward = (data: ForwardMutationPayload) =>
  Network.post("/forward/create", data, { timeout: 300 * 1000 });
export const getForwardList = () =>
  Network.post<ForwardApiItem[]>("/forward/list");
export const updateForward = (data: ForwardMutationPayload) =>
  Network.post("/forward/update", data, { timeout: 120 * 1000 });
export const deleteForward = (id: number) =>
  Network.post("/forward/delete", { id }, { timeout: 120 * 1000 });
export const forceDeleteForward = (id: number) =>
  Network.post("/forward/force-delete", { id }, { timeout: 120 * 1000 });

// 转发服务控制操作 - 通过Java后端接口
export const pauseForwardService = (forwardId: number) =>
  Network.post("/forward/pause", { id: forwardId }, { timeout: 120 * 1000 });
export const resumeForwardService = (forwardId: number) =>
  Network.post("/forward/resume", { id: forwardId }, { timeout: 120 * 1000 });
export const resetForwardFlow = (forwardId: number) =>
  Network.post("/forward/reset-flow", { id: forwardId });

// 转发诊断操作
export const diagnoseForward = (forwardId: number) =>
  Network.post<ForwardDiagnosisApiData>(
    "/forward/diagnose",
    { forwardId },
    { timeout: 120 * 1000 },
  );

// 转发排序操作
export const updateForwardOrder = (data: {
  forwards: Array<{ id: number; inx: number }>;
}) => Network.post("/forward/update-order", data);

// 修改密码接口
export const updatePassword = (data: UpdatePasswordPayload) =>
  Network.post("/user/updatePassword", data);

export interface UserApiItem {
  id: number;
  user: string;
  roleId: number;
  status: number;
  expTime: number;
  flow: number;
  flowMiB: number;
  flowLimitBytes: number;
  inFlow: number;
  outFlow: number;
  flowResetTime: number;
  num: number;
  forwardCount: number;
  tunnelIds: number[];
  subscriptionIds: number[];
  createdTime: number;
  overQuota: boolean;
  expired: boolean;
}

export interface UserMutationPayload {
  id?: number;
  user: string;
  pwd?: string;
  status?: number;
  expTime: number;
  flow: number;
  flowMiB: number;
  flowResetTime: number;
  num: number;
  tunnelIds?: number[];
  subscriptionIds?: number[];
}

export interface UserPackageApiData {
  userInfo: {
    id: number;
    name: string;
    roleId: number;
    status: number;
    expTime: number;
    flow: number;
    flowMiB: number;
    flowLimitBytes: number;
    inFlow: number;
    outFlow: number;
    flowResetTime: number;
    num: number;
    forwardCount: number;
    overQuota: boolean;
    expired: boolean;
  };
  tunnels: UserTunnelApiItem[];
}

export const getUserList = () => Network.post<UserApiItem[]>("/user/list");
export const createUser = (data: UserMutationPayload) =>
  Network.post<{ id: number }>("/user/create", data);
export const updateUser = (data: UserMutationPayload) =>
  Network.post<{ id: number; syncError?: string }>("/user/update", data, {
    timeout: SYNC_TIMEOUT,
  });
export const deleteUser = (id: number) =>
  Network.post<{ id: number; removed?: boolean; syncError?: string }>(
    "/user/delete",
    { id },
    { timeout: SYNC_TIMEOUT },
  );
export const resetUserFlow = (data: { id: number; type?: number }) =>
  Network.post("/user/reset", data);
export const getUserPackage = () =>
  Network.post<UserPackageApiData>("/user/package");
export const getUserSubscriptions = () =>
  Network.post<UserSubscription[]>("/user/subscriptions");
export const resetUserSubscription = (id: number) =>
  Network.post<UserSubscription & { syncError?: string }>(
    "/user/subscription/reset",
    { id },
    { timeout: SYNC_TIMEOUT },
  );
export const getUserSubscriptionTraffic = (
  id: number,
  range: SubTrafficRange,
) =>
  Network.post<SubTraffic>("/user/subscription/traffic", {
    id,
    range,
    tzOffsetMinutes: new Date().getTimezoneOffset(),
  });

// 网站配置相关接口
export const getConfigs = () =>
  Network.post<Record<string, string>>("/config/list");
export const getConfigByName = (name: string) =>
  Network.post<{ name: string; value: string }>("/config/get", { name });
export const getPublicConfigByName = (name: string) =>
  Network.post<{ name: string; value: string }>("/public/config/get", { name });
export const updateConfigs = (configMap: Record<string, string>) =>
  Network.post<{ syncError?: string }>("/config/update", configMap, {
    timeout: SYNC_TIMEOUT,
  });
export const updateConfig = (name: string, value: string) =>
  Network.post<{ syncError?: string }>(
    "/config/update-single",
    { name, value },
    { timeout: SYNC_TIMEOUT },
  );

export const getStorageSummary = () =>
  Network.get<StorageSummaryApiData>("/system/storage");

export interface AuditLogApiItem {
  id: number;
  timestamp: number;
  actorId: number;
  actorName: string;
  action: string;
  ip: string;
  detail: string;
}
export const getAuditLogs = (limit = 100) =>
  Network.post<AuditLogApiItem[]>("/system/audit", { limit });

/** Unauthenticated backend runtime version (footer / stale-shell check). */
export const getPublicVersion = () =>
  Network.get<{ currentVersion: string }>("/public/version");

export const getSystemUpgradeVersion = (channel: ReleaseChannel = "stable") =>
  Network.post<SystemUpgradeVersionApiData>("/system/version", { channel });

export const checkSystemUpgrade = (channel: ReleaseChannel = "stable") =>
  Network.post<SystemUpgradeCheckApiData>("/system/check-updates", {
    channel,
  });

/** Starts an in-panel self-upgrade (admin only); returns as soon as the
 * upgrade is accepted — progress is polled via getSystemUpgradeStatus. */
export const startSystemUpgrade = (version: string, confirmDowngrade = false) =>
  Network.post<SystemUpgradeStatusApiData>(
    "/system/upgrade",
    { version, confirmDowngrade },
    { timeout: 120000 },
  );

export const getSystemUpgradeStatus = () =>
  Network.post<SystemUpgradeStatusApiData>(
    "/system/upgrade/status",
    {},
    // Shorter than the default: while the panel restarts for the upgrade
    // these polls fail, and a quick failure keeps the retry cadence.
    { timeout: 10000 },
  );

// Same budget as the Gist restore wrapping the same import.
export const exportBackupData = () =>
  Network.post("/backup/export", {}, { timeout: 120000 });
export const importBackupData = (data: BackupImportPayload) =>
  Network.post("/backup/import", data, { timeout: 120000 });
export const restoreBackupData = (data: BackupImportPayload) =>
  Network.post("/backup/restore", data, { timeout: 120000 });

/** Backups uploaded to a private GitHub Gist (see gist_backup.go). */
export interface GistBackupStatus {
  configured: boolean;
  /** Automatic upload actually armed (interval + token + password). */
  autoBackupEnabled: boolean;
  /** Non-empty when an interval is set but auto upload is blocked. */
  autoBackupWarning: string;
  /** The saved token's start and end, e.g. "ghp_••••••••a1b2". */
  tokenHint: string;
  encrypted: boolean;
  /** 0 = automatic upload off. */
  intervalHours: number;
  gistUrl: string;
  /** Last attempt and last upload that made a revision (unix ms). */
  lastAt: number;
  lastUpload: number;
  lastError: string;
}
export interface GistBackupVersion {
  version: string;
  committedAt: number;
}
export const getGistBackupStatus = () =>
  Network.post<GistBackupStatus>("/backup/gist/status");
/** An empty token or password keeps the saved one. */
export const saveGistBackup = (data: {
  token?: string;
  clearToken?: boolean;
  password?: string;
  clearPassword?: boolean;
  intervalHours: number;
}) => Network.post<GistBackupStatus>("/backup/gist/save", data);
export const uploadGistBackup = () =>
  Network.post<{
    result: { uploaded: boolean; message: string };
    status: GistBackupStatus;
  }>("/backup/gist/upload", {}, { timeout: 120000 });
export const getGistBackupVersions = () =>
  Network.post<GistBackupVersion[]>(
    "/backup/gist/versions",
    {},
    {
      timeout: 120000,
    },
  );
export interface GistRestorePreview {
  preview: boolean;
  encrypted: boolean;
  private: boolean;
  version: string;
  exportedAt: number;
  containsSecrets: boolean;
  sensitiveCategories: string[];
  requiresPlaintextConfirm: boolean;
  requiresSensitiveConfirm?: boolean;
  staleWarning?: string | null;
  downgradeBlocked: boolean;
  /** Present on the actual restore (wraps /backup/import). */
  importErrors?: Array<{ kind?: string; error?: string }>;
  importErrorCount?: number;
}
export const restoreGistBackup = (data: {
  version: string;
  password: string;
  /** Explicit confirmation for restoring an unencrypted backup. */
  confirmPlaintext?: boolean;
  confirmSensitive?: boolean;
  confirmStale?: boolean;
  previewOnly?: boolean;
}) =>
  Network.post<GistRestorePreview>("/backup/gist/restore", data, {
    timeout: 120000,
  });

// 验证码相关接口
export const checkCaptcha = () => Network.post("/captcha/check");

// 批量操作接口
export const batchDeleteForwards = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/forward/batch-delete",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchPauseForwards = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/forward/batch-pause",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchResumeForwards = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/forward/batch-resume",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchDeleteTunnels = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/tunnel/batch-delete",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchDeleteNodes = (ids: number[], uninstall = false) =>
  Network.post<NodeBatchDeleteResult>(
    "/node/batch-delete",
    { ids, uninstall },
    { timeout: batchTimeout(ids.length) },
  );
export const batchRedeployForwards = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/forward/batch-redeploy",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchRedeployTunnels = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/tunnel/batch-redeploy",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchChangeTunnel = (data: {
  forwardIds: number[];
  targetTunnelId: number;
}) =>
  Network.post<BatchOperationResult>("/forward/batch-change-tunnel", data, {
    timeout: batchTimeout(data.forwardIds.length),
  });

export interface BackupTypes {
  users?: boolean;
  nodes?: boolean;
  tunnels?: boolean;
  forwards?: boolean;
  userTunnels?: boolean;
  speedLimits?: boolean;
  tunnelGroups?: boolean;
  userGroups?: boolean;
  permissions?: boolean;
  configs?: boolean;
  inbounds?: boolean;
}

export const exportBackup = async (types: string[] = [], password = "") => {
  const response = await axios.post(
    "/backup/export",
    password ? { types, password } : { types },
    {
      withCredentials: true,
      headers: {
        "Content-Type": "application/json",
      },
      responseType: "blob",
      timeout: 120_000,
    },
  );

  const blob: Blob =
    response.data instanceof Blob ? response.data : new Blob([response.data]);
  const contentType = String(
    response.headers?.["content-type"] || blob.type || "",
  ).toLowerCase();
  const disposition = String(response.headers?.["content-disposition"] || "");

  if (
    contentType.includes("application/json") &&
    !disposition.toLowerCase().includes("attachment")
  ) {
    try {
      const parsed = JSON.parse(await blob.text()) as {
        code?: number;
        msg?: string;
      };

      if (
        parsed &&
        typeof parsed === "object" &&
        typeof parsed.code === "number"
      ) {
        if (parsed.code === 401) {
          clearSession();
          if (typeof window !== "undefined") {
            window.location.href = "/login";
          }
          throw new Error(parsed.msg || "登录已失效，请重新登录");
        }
        if (parsed.code !== 0) {
          throw new Error(parsed.msg || "导出备份失败");
        }
      }
    } catch (error) {
      if (error instanceof Error && !(error instanceof SyntaxError)) {
        throw error;
      }
    }
  }

  let filename = `backup_${new Date().toISOString().slice(0, 19).replace(/[:-]/g, "")}.json`;
  const match = disposition.match(/filename\*?=(?:UTF-8''|")?([^";\r\n"]+)/i);

  if (match?.[1]) {
    try {
      filename = decodeURIComponent(match[1].trim());
    } catch {
      filename = match[1].trim();
    }
  }

  const url = window.URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.setAttribute("download", filename);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => {
    window.URL.revokeObjectURL(url);
  }, 1000);
};

export const importBackup = (data: BackupImportPayload) =>
  Network.post<BackupImportResult>("/backup/import", data, {
    timeout: 120000,
  });

export interface AnnouncementData {
  content: string;
  enabled: number;
  update_time?: number;
}

export const getNodeMetrics = (
  nodeId: number,
  start?: number,
  end?: number,
) => {
  const params: Record<string, string> = {};

  if (start) params.start = String(start);
  if (end) params.end = String(end);

  return Network.get<NodeMetricApiItem[]>(
    `/monitor/nodes/${nodeId}/metrics`,
    params,
    { timeout: 60_000 },
  );
};

export const getNodeMetricsLatest = (nodeId: number) =>
  Network.get<NodeMetricApiItem>(`/monitor/nodes/${nodeId}/metrics/latest`);

export const getTunnelMetrics = (
  tunnelId: number,
  start?: number,
  end?: number,
) => {
  const params: Record<string, string> = {};

  if (start) params.start = String(start);
  if (end) params.end = String(end);

  return Network.get<TunnelMetricApiItem[]>(
    `/monitor/tunnels/${tunnelId}/metrics`,
    params,
  );
};

export const getMonitorTunnels = () =>
  Network.get<MonitorTunnelApiItem[]>("/monitor/tunnels");

export const getMonitorTunnelQuality = () =>
  Network.get<TunnelQualityApiItem[]>("/monitor/tunnels/quality");

export const getMonitorTunnelQualityHistory = (
  tunnelId: number,
  start?: number,
  end?: number,
) => {
  const params: Record<string, string> = {};

  if (start) params.start = String(start);
  if (end) params.end = String(end);

  return Network.get<TunnelQualityApiItem[]>(
    `/monitor/tunnels/${tunnelId}/quality`,
    params,
  );
};

export const getServiceMonitorList = () =>
  Network.get<ServiceMonitorApiItem[]>("/monitor/services");

export const getServiceMonitorLimits = () =>
  Network.get<ServiceMonitorLimitsApiData>("/monitor/services/limits");

export const createServiceMonitor = (data: ServiceMonitorMutationPayload) =>
  Network.post<ServiceMonitorApiItem>("/monitor/services/create", data);

export const updateServiceMonitor = (data: ServiceMonitorMutationPayload) =>
  Network.post<ServiceMonitorApiItem>("/monitor/services/update", data);

export const deleteServiceMonitor = (id: number) =>
  Network.post("/monitor/services/delete", { id });

export const getServiceMonitorResults = (
  monitorId: number,
  options?: { limit?: number; start?: number; end?: number },
) => {
  const params: Record<string, string> = {};

  if (options?.start != null && options?.end != null) {
    params.start = String(options.start);
    params.end = String(options.end);
  } else if (options?.limit != null) {
    params.limit = String(options.limit);
  }

  return Network.get<ServiceMonitorResultApiItem[]>(
    `/monitor/services/${monitorId}/results`,
    params,
  );
};

export const getServiceMonitorLatestResults = () =>
  Network.get<ServiceMonitorResultApiItem[]>(
    "/monitor/services/latest-results",
  );

export const runServiceMonitor = (id: number) =>
  Network.post<ServiceMonitorResultApiItem>(
    "/monitor/services/run",
    { id },
    { timeout: 90 * 1000 },
  );

export const getMonitorNodes = () =>
  Network.get<MonitorNodeApiItem[]>("/monitor/nodes");

// 代理内核 / 入站（节点服务）
export const getKernelCapabilities = () =>
  Network.post<KernelCapabilitiesApiData>("/kernel/capabilities");
export const getKernelList = (nodeId?: number, signal?: AbortSignal) =>
  Network.post<KernelApiItem[]>("/kernel/list", nodeId ? { nodeId } : {}, {
    signal,
  });
export const getKernelVersions = (kernelType: string) =>
  Network.post<
    { version: string; prerelease: boolean; publishedAt?: string }[]
  >("/kernel/versions", { kernelType });

export const installKernel = (data: {
  nodeId: number;
  kernelType: string;
  version: string;
  /** Explicit confirmation for over-verified-max / prerelease. */
  confirmRisk?: boolean;
}) =>
  Network.post<{ id: number; syncError?: string }>("/kernel/install", data, {
    timeout: 300 * 1000,
  });
export const controlKernel = (
  id: number,
  action: "start" | "stop" | "restart" | "remove",
  force = false,
) =>
  Network.post<{ id?: number; removed?: boolean; syncError?: string }>(
    "/kernel/control",
    { id, action, force },
    { timeout: 60 * 1000 },
  );
export const getKernelLogs = (id: number) =>
  Network.post<KernelStateApiData>("/kernel/logs", { id });
export const getNodePortMux = (nodeId: number) =>
  Network.post<NodePortMuxApiData>("/node/port-mux/get", { nodeId });
export const getNodePortMuxList = () =>
  Network.post<NodePortMuxApiData[]>("/node/port-mux/list");
export const saveNodePortMux = (data: NodePortMuxSavePayload) =>
  Network.post<NodePortMuxApiData & { syncError?: string }>(
    "/node/port-mux/save",
    data,
    { timeout: 60 * 1000 },
  );
export const getNodeFirewall = (nodeId: number) =>
  Network.post<NodeFirewallApiData>(
    "/node/firewall/get",
    { nodeId },
    // Per-node lock may be held by a background sync/probe; budget
    // for lock wait + 15s probe + reconnect retries.
    { timeout: 60 * 1000 },
  );
export const previewNodeFirewall = (
  nodeId: number,
  config: FirewallConfig,
  sshPorts: number[] = [],
) =>
  Network.post<NodeFirewallPreviewResult>(
    "/node/firewall/preview",
    {
      nodeId,
      config,
      sshPorts,
    },
    { timeout: 60 * 1000 },
  );
export const applyNodeFirewall = (
  nodeId: number,
  config: FirewallConfig,
  options: { confirmTimeoutSecs?: number; allowSshLockout?: boolean } = {},
) =>
  Network.post<NodeFirewallApplyResult>(
    "/node/firewall/apply",
    { nodeId, config, ...options },
    { timeout: 45 * 1000 },
  );
export const confirmNodeFirewall = (nodeId: number, token: string) =>
  Network.post<{
    confirmed: boolean;
    warnings?: string[];
    structuredWarnings?: FirewallWarning[];
  }>(
    "/node/firewall/confirm",
    {
      nodeId,
      token,
    },
    { timeout: 45 * 1000 },
  );
export const rollbackNodeFirewall = (nodeId: number, token?: string) =>
  Network.post<{ rolledBack: boolean }>(
    "/node/firewall/rollback",
    {
      nodeId,
      token,
    },
    { timeout: 60 * 1000 },
  );
export const setNodeFirewallSshKeyLoginConfirmed = (
  nodeId: number,
  confirmed: boolean,
  config?: FirewallConfig,
) =>
  Network.post<SshKeyLoginConfirmResult>(
    "/node/firewall/ssh-key-login-confirm",
    { nodeId, confirmed, config },
    { timeout: 60 * 1000 },
  );
export const setNodeFirewallWarningAck = (
  nodeId: number,
  kind: string,
  fingerprint: string,
  acked: boolean,
) =>
  Network.post<{ warnings: FirewallWarning[] }>(
    "/node/firewall/warning-ack",
    { nodeId, kind, fingerprint, acked },
    { timeout: 25 * 1000 },
  );
export const takeoverExternalFirewall = (
  nodeId: number,
  target: "ufw" | "firewalld",
) =>
  Network.post<{ message: string; probe?: FirewallHostProbe }>(
    "/node/firewall/takeover",
    { nodeId, target },
    { timeout: 60 * 1000 },
  );
export const getInboundList = (signal?: AbortSignal) =>
  Network.post<InboundApiItem[]>("/inbound/list", {}, { signal });
/** One stored inbound whose config the panel can no longer render for its
 * kernel, so syncing that kernel is stuck on the previous config. */
export interface InboundPrecheckIssue {
  nodeId: number;
  nodeName: string;
  kernelId: number;
  kernelType: string;
  kernelVersion: string;
  inboundId: number;
  inboundName: string;
  protocol: string;
  /** sync-block = panel refuses to dispatch; start-failure =
   * dispatched but the kernel may fail to bind; notice = self-heals. */
  category?: "sync-block" | "start-failure" | "notice";
  reason: string;
}
export interface InboundPrecheckResult {
  checked: number;
  issues: InboundPrecheckIssue[];
  /** Server-authoritative counts (absent on older backends, where
   * the client derives them from `issues`): `issueCount` is
   * per-problem, `affectedInboundCount` distinct inbounds,
   * `kernelLevelIssueCount` inboundId=0 problems and
   * `affectedKernelCount` the distinct kernels carrying those. */
  issueCount?: number;
  /** Issues actually listed (backend caps the list; counts stay
   * full-set). Absent on older backends. */
  listedCount?: number;
  truncated?: boolean;
  affectedInboundCount?: number;
  kernelLevelIssueCount?: number;
  affectedKernelCount?: number;
  byCategory?: {
    syncBlock: number;
    startFailure: number;
    notice: number;
    other: number;
  };
  /** What the precheck does not prove: a clean result only
   * covers `scope`, never the `notCovered` items. */
  coverage?: {
    scope: string;
    notCovered: string[];
  };
}
export const getInboundPrecheck = (signal?: AbortSignal) =>
  // Full stock validation over every enabled inbound/kernel:
  // on a large stock this outlives the 30s default and the
  // banner would report stale/failed for a check still running.
  Network.post<InboundPrecheckResult>(
    "/inbound/precheck",
    {},
    { signal, timeout: 120 * 1000 },
  );
// KernelApply alone waits up to 120s backend-side, then chain
// referencers sync sequentially: the old 120s budget raced the
// backend and reported timeout for saves that had landed.
export const createInbound = (data: InboundMutationPayload) =>
  Network.post<{ id: number; syncError?: string }>("/inbound/create", data, {
    timeout: 300 * 1000,
  });
export const updateInbound = (data: InboundMutationPayload) =>
  Network.post<{ id: number; syncError?: string }>("/inbound/update", data, {
    timeout: 300 * 1000,
  });
export const deleteInbound = (id: number) =>
  Network.post<{ id: number; syncError?: string }>(
    "/inbound/delete",
    { id },
    { timeout: 300 * 1000 },
  );
export const batchDeleteInbounds = (ids: number[]) =>
  Network.post<BatchOperationResult>(
    "/inbound/batch-delete",
    { ids },
    {
      timeout: batchTimeout(ids.length),
    },
  );
export const batchToggleInbounds = (ids: number[], enabled: boolean) =>
  Network.post<BatchOperationResult>(
    "/inbound/batch-toggle",
    { ids, enabled },
    { timeout: batchTimeout(ids.length) },
  );
export interface SubPipeline {
  lines: "" | "relay" | "direct" | "prefer_relay";
  regions: string[];
  protocols: string[];
  include: string;
  exclude: string;
  rename: string;
  addFlag: boolean;
  prefix: string;
  dedupe: boolean;
  sort: "" | "name";
  nodeOrder?: string[];
  regionGroups: boolean;
  /** Client-side chain: names matching chainLanding dial through the relay group. */
  chainLanding: string;
  chainRelay: string;
  /** Routing rules, DNS and the picked service groups (Mihomo / sing-box / Surge). */
  rules: boolean;
  ruleGroups: string[];
  /** Nodes picked for the chain, by their name before the pipeline. */
  chainLandingNames: string[];
  chainRelayNames: string[];
  /** Remote sources whose nodes (in the node groups) take a chain role. */
  chainLandingSources: number[];
  chainRelaySources: number[];
  /** Every self-built node is a landing node. */
  chainLandingOwn: boolean;
  /** Nodes set to 不用 that a source or chainLandingOwn would take. */
  chainNoneNames: string[];
  /** Relay nodes stay out of the node lists; they are only in the relay group. */
  chainHideRelays: boolean;
  chainRelayAuto: boolean;
  /** Per chain source (by id): only nodes whose original name matches take its role. */
  chainSourceFilters?: Record<string, string>;
  /** A chain source's nodes that end up without a role are left out. */
  chainDropUnused: boolean;
  /** JavaScript `function operator(nodes)` run after the other steps. */
  script: string;
  /** Subscription template id per client kind; a kind without one gets the built-in profile. */
  templates?: Partial<Record<SubTemplateSlot, number>>;
  /** Expiry and traffic shown as placeholder nodes at the top of the list. */
  infoNodes?: boolean;
}
export interface SubTemplateServiceGroup {
  key: string;
  name: string;
  target: string;
  members: string[];
}
export interface SubTemplateBuilder {
  serviceGroups?: boolean;
  version: 1;
  preset: "minimal" | "balanced" | "full" | "custom";
  groups: Array<{
    name: string;
    type: "select" | "url-test";
    filter: string;
    /** Image URL; empty keeps the default (Auto for url-test, none for select). */
    icon?: string;
  }>;
  rules: Array<{
    type:
      | "category"
      | "domain"
      | "domain_suffix"
      | "domain_keyword"
      | "ip_cidr";
    value: string;
    target: string;
  }>;
  final: string;
  /** Group icon overrides by category key, "__main" or "__final". */
  icons?: Record<string, string>;
}
export interface SubTemplateCategory {
  key: string;
  name: string;
  /** Image URL, also written into exported Mihomo / Surge groups. */
  icon: string;
  target: string;
  presets: string[];
}
export const getSubTemplateCatalog = () =>
  Network.post<SubTemplateCategory[]>("/subscription/template/catalog");

/** An icon subscription (Quantumult X / Loon / BoxJs format) to pick group icons from. */
export interface SubIconLibrary {
  name: string;
  url: string;
  builtin?: boolean;
}
export interface SubIconLibraryIcon {
  name: string;
  url: string;
}
export const getSubIconLibraries = () =>
  Network.post<{
    libraries: SubIconLibrary[];
    /** Default icons for "__main", "__final" and "__auto" (url-test groups). */
    defaults: Record<string, string>;
  }>("/subscription/icon-library/list");
export const getSubIconLibraryIcons = (url: string) =>
  Network.post<{ name: string; icons: SubIconLibraryIcon[] }>(
    "/subscription/icon-library/icons",
    { url },
    { timeout: 90 * 1000 },
  );
export const saveSubIconLibrary = (url: string) =>
  Network.post<SubIconLibrary[]>(
    "/subscription/icon-library/save",
    { url },
    { timeout: 90 * 1000 },
  );
export const deleteSubIconLibrary = (url: string) =>
  Network.post<SubIconLibrary[]>("/subscription/icon-library/delete", { url });

export type SubTemplateKind = "clash" | "singbox" | "surge";
/** Clients a subscription picks a template for; Stash and Shadowrocket take Mihomo ("clash") templates. */
export type SubTemplateSlot = SubTemplateKind | "stash" | "shadowrocket";
/** A user's own Mihomo / sing-box / Surge profile that subscriptions render into. */
export interface SubTemplate {
  builder?: SubTemplateBuilder;
  id: number;
  name: string;
  kind: SubTemplateKind;
  content: string;
  /** Downloaded from here once a day; empty for pasted templates. */
  sourceUrl: string;
  lastFetch: number;
  lastError: string;
  updatedTime: number;
  usedBy: number;
  groups: number;
  autoGroups: number;
  rules: number;
}
export interface SubTemplateGroup {
  name: string;
  type: string;
  proxies: string[];
  /** Takes nodes (include-all / {all}); nodes are the ones it gets. */
  auto: boolean;
  nodes: string[] | null;
  /** The filter can't be previewed here (the client still applies it). */
  filterError?: string;
}
export interface SubTemplateSummary {
  groups: SubTemplateGroup[];
  rules: number;
  providers: number;
  warnings: string[];
}
export interface SubTemplateDraft {
  builder?: SubTemplateBuilder;
  id?: number;
  name: string;
  kind: SubTemplateKind;
  content: string;
  sourceUrl: string;
}
export const getSubTemplates = () =>
  Network.post<SubTemplate[]>("/subscription/template/list");
export const checkSubTemplate = (
  data: Omit<SubTemplateDraft, "id" | "name"> & { subscriptionId?: number },
) =>
  Network.post<{
    serviceGroups: SubTemplateServiceGroup[];
    summary: SubTemplateSummary;
    autoGroups: number;
    sample: string;
    nodes: number;
    content: string;
  }>("/subscription/template/check", data, { timeout: 90 * 1000 });
export const saveSubTemplate = (data: SubTemplateDraft) =>
  Network.post<SubTemplate>("/subscription/template/save", data, {
    timeout: 90 * 1000,
  });
export const refreshSubTemplate = (id: number) =>
  Network.post<SubTemplate>(
    "/subscription/template/refresh",
    { id },
    { timeout: 90 * 1000 },
  );
export const deleteSubTemplate = (id: number) =>
  Network.post("/subscription/template/delete", { id });
export interface SubRuleGroup {
  key: string;
  name: string;
}
export type SubscriptionIPAction = "alert" | "suspend" | "disable";
export interface SubscriptionItem {
  id: number;
  name: string;
  kind: "own" | "share";
  token: string;
  path: string;
  /** Node groups it lists, in order. */
  groupIds: number[];
  sourceAll?: boolean;
  inboundIds?: number[];
  sourceIds?: number[];
  sharedIds: number[];
  options: SubPipeline;
  expireTime: number;
  enabled: boolean;
  active: boolean;
  remark: string;
  pinned?: boolean;
  group?: string;
  tags?: string[];
  nodeCount: number;
  uploadBytes: number;
  downloadBytes: number;
  /** Bytes; 0 = unlimited. */
  trafficLimit: number;
  /** Day of month (1-28) the traffic resets; 0 = never. */
  resetDay: number;
  overQuota: boolean;
  /** When the used traffic started counting: creation or the last reset (ms). */
  trafficSince: number;
  /** Max concurrent online IPs across nodes; 0 = unlimited. */
  maxOnlineIps?: number;
  ipAction?: SubscriptionIPAction;
  ipSuspendMinutes?: number;
  /** Unix ms when temporary IP-overlimit suspension ends; 0 = not suspended. */
  ipSuspendedUntil?: number;
  /** Max distinct client IPs pulling the subscription link in 24h; 0 = unlimited. */
  maxPullIps?: number;
  onlineIpCount?: number;
  pullIpCount24h?: number;
  /** Panel user it is assigned to; 0 = none. */
  userId: number;
  userName?: string;
}
export interface SubscriptionDraft {
  id?: number;
  name: string;
  kind: "own" | "share";
  groupIds: number[];
  sourceAll?: boolean;
  inboundIds?: number[];
  sourceIds?: number[];
  userId?: number;
  options: SubPipeline;
  expireTime: number;
  enabled?: boolean;
  remark: string;
  pinned?: boolean;
  group?: string;
  tags?: string[];
  trafficLimit: number;
  resetDay: number;
  maxOnlineIps?: number;
  ipAction?: SubscriptionIPAction;
  ipSuspendMinutes?: number;
  maxPullIps?: number;
}
export type SubscriptionBatchAction =
  | "enable"
  | "disable"
  | "unsuspend"
  | "reset-traffic"
  | "extend-days"
  | "set-group"
  | "set-tags"
  | "add-tag"
  | "remove-tag"
  | "pin"
  | "unpin";
export interface SubPreviewItem {
  orderKey?: string;
  name: string;
  original: string;
  region: string;
  protocol: string;
  line: "direct" | "relay";
  chain?: "landing" | "relay";
  /** Remote source of an imported node. */
  sourceId?: number;
  /** A self-built node. */
  own?: boolean;
}
export const getSubscriptions = (signal?: AbortSignal) =>
  Network.post<{
    items: SubscriptionItem[];
    regions: string[];
    ruleGroups: SubRuleGroup[];
  }>("/subscription/list", {}, { signal });
// Save/delete re-sync every kernel sequentially backend-side.
export const saveSubscription = (data: SubscriptionDraft) =>
  Network.post<SubscriptionItem & { syncError?: string }>(
    "/subscription/save",
    data,
    {
      timeout: 300 * 1000,
    },
  );
export const deleteSubscription = (id: number) =>
  Network.post<{ id: number; removed?: boolean; syncError?: string }>(
    "/subscription/delete",
    { id },
    { timeout: 300 * 1000 },
  );
export const orderSubscriptions = (ids: number[]) =>
  Network.post("/subscription/order", { ids });
export const batchSubscriptions = (data: {
  ids: number[];
  action: SubscriptionBatchAction;
  days?: number;
  group?: string;
  tags?: string[];
}) =>
  Network.post<{ updated: number; failed?: number; syncError?: string }>(
    "/subscription/batch",
    data,
    { timeout: batchTimeout(data.ids.length) },
  );
export const resetSubscription = (id: number) =>
  Network.post<SubscriptionItem & { syncError?: string }>(
    "/subscription/reset",
    { id },
    { timeout: SYNC_TIMEOUT },
  );
/** A subscription as the user it is assigned to sees it. */
export interface UserSubscription {
  id: number;
  name: string;
  path: string;
  status: "ok" | "disabled" | "expired" | "over_quota" | "ip_suspended";
  ipSuspendedUntil?: number;
  expireTime: number;
  nodeCount: number;
  uploadBytes: number;
  downloadBytes: number;
  /** Bytes; 0 = unlimited. */
  trafficLimit: number;
  /** Day of month the traffic resets; 0 = never. */
  resetDay: number;
  /** Next monthly reset (ms); 0 = none. */
  nextResetTime: number;
  /** When the used traffic started counting: creation or the last reset (ms). */
  trafficSince: number;
  /** Routing rules on: some clients import a full config. */
  rules: boolean;
  /** Clients rendered from a template (Shadowrocket then imports a full config). */
  templates?: string[];
}
export type SubTrafficRange = "hour" | "day" | "month";
/** A subscription's traffic: 24 hours, 30 days or 12 months in the viewer's time zone. */
export interface SubTraffic {
  /** Coarse history crossed a local time boundary. */
  estimated?: boolean;
  range: SubTrafficRange;
  /** Each bucket's start (unix ms) and bytes. */
  points: Array<{ time: number; up: number; down: number }>;
  up: number;
  down: number;
  /** When the subscription's used traffic started counting (ms). */
  since: number;
}
const trafficQuery = (id: number, range: SubTrafficRange) => ({
  id,
  range,
  tzOffset: -new Date().getTimezoneOffset(),
});

export const getSubscriptionTraffic = (id: number, range: SubTrafficRange) =>
  Network.post<SubTraffic>("/subscription/traffic", trafficQuery(id, range));

export interface SubscriptionOnlineIP {
  ip: string;
  country?: string;
  nodeIds: number[];
  nodeNames: string[];
  lastSeen: number;
}
export interface SubscriptionPullLog {
  id: number;
  ip: string;
  country?: string;
  userAgent: string;
  format: string;
  blocked: boolean;
  createdTime: number;
}
export interface SubscriptionIPActivity {
  onlineIps: SubscriptionOnlineIP[];
  pullLogs: SubscriptionPullLog[];
  pullIpCount24h: number;
  maxOnlineIps: number;
  ipAction: SubscriptionIPAction;
  ipSuspendMinutes: number;
  ipSuspendedUntil: number;
  maxPullIps: number;
}
export const getSubscriptionIPActivity = (id: number) =>
  Network.post<SubscriptionIPActivity>("/subscription/ip-activity", { id });
/** What a source's nodes are for in a chain: plain nodes, relays (前置) or landing nodes. */
export type RemoteSourceRole = "" | "relay" | "landing";
export interface RemoteSourceItem {
  id: number;
  name: string;
  url: string;
  /** "file" sources are updated by uploading again. */
  kind: "url" | "file";
  role: RemoteSourceRole;
  /** 0 = refresh by hand only. */
  intervalHours: number;
  relayOnly: boolean;
  enabled: boolean;
  lastFetch: number;
  lastError: string;
  nodeCount: number;
  /** The provider's Subscription-Userinfo header. */
  userinfo: string;
  /** Sent when fetching; "" uses the panel's default (a Mihomo UA). */
  userAgent: string;
}
export interface RemoteSyncResult {
  added: number;
  updated: number;
  removed: number;
  kept: number;
  errors: string[];
  /** Server-authoritative totals expanding `×N` collapses and
   * entries beyond the bounded lists (absent on older backends,
   * where the client derives them from the lists). */
  skippedCount?: number;
  /** Degraded-but-imported notes, with the reason for each. */
  warnings?: string[];
  degradedCount?: number;
  /** False when sanitize dropped parsed nodes: a degraded note
   * may belong to a dropped node. */
  degradedAllImported?: boolean;
  /** Staged failure: `stockUpdated` says whether the stored
   * nodes were replaced (kernel delivery failed afterwards) or
   * the old stock stands. Bare string = legacy backend. */
  syncError?:
    | { stage: string; stockUpdated: boolean; message: string }
    | string
    | null;
}
export const getRemoteSources = () =>
  Network.post<RemoteSourceItem[]>("/subscription/source/list");
export const saveRemoteSource = (data: {
  id?: number;
  name: string;
  url: string;
  kind?: "url" | "file";
  role?: RemoteSourceRole;
  /** The uploaded file (file sources). */
  content?: string;
  intervalHours: number;
  relayOnly: boolean;
  enabled?: boolean;
  userAgent?: string;
  nodeOrder?: number[];
}) =>
  Network.post<
    RemoteSourceItem | { source: RemoteSourceItem; result: RemoteSyncResult }
  >("/subscription/source/save", data, { timeout: 300 * 1000 });
export const refreshRemoteSource = (id: number) =>
  Network.post<{ source: RemoteSourceItem; result: RemoteSyncResult }>(
    "/subscription/source/refresh",
    { id },
    { timeout: 300 * 1000 },
  );
export const deleteRemoteSource = (id: number, keepNodes: boolean) =>
  Network.post<{ id: number; removed?: boolean; syncError?: string }>(
    "/subscription/source/delete",
    { id, keepNodes },
    { timeout: 300 * 1000 },
  );
export const resetSubscriptionTraffic = (id: number) =>
  Network.post<SubscriptionItem>("/subscription/reset-traffic", { id });
export interface SubPreview {
  items: SubPreviewItem[];
  total: number;
  dropped: number;
  droppedReason?: string;
  /** Per-format emitted/skipped, derived from the actual
   * rendered bodies so preview matches delivery. */
  formats?: Record<
    string,
    { emitted: string[]; skipped: { name: string; reason: string }[] }
  >;
  /** Non-empty when the declarative script could not be applied. */
  scriptError?: string;
  /** Pipeline warnings, e.g. chain unsupported in some formats. */
  warnings?: string[];
  /** Relays of the picked inbounds left out because their forward is paused or deleted. */
  inactiveRelays?: { name: string; reason: string }[];
  /** The picked templates' groups with these nodes. */
  templates?: Partial<
    Record<
      SubTemplateSlot,
      {
        id: number;
        name: string;
        groups?: SubTemplateGroup[];
        warnings?: string[];
        error?: string;
      }
    >
  >;
}
export const previewSubscription = (data: SubscriptionDraft) =>
  Network.post<SubPreview>("/subscription/preview", data);

/** A node group's processing (the node half of SubPipeline). */
export type NodeGroupOptions = Pick<
  SubPipeline,
  | "lines"
  | "regions"
  | "protocols"
  | "include"
  | "exclude"
  | "rename"
  | "addFlag"
  | "prefix"
  | "dedupe"
  | "sort"
  | "script"
> & {
  /** Pick direct endpoints and relay lines separately instead of bundling both. */
  explicitLines?: boolean;
  directIds?: number[];
  relayIds?: number[];
};
/** A reusable node list: picked inbounds and remote sources, processed. */
export interface NodeGroupItem {
  id: number;
  name: string;
  sourceAll: boolean;
  inboundIds: number[];
  sourceIds: number[];
  options: NodeGroupOptions;
  nodeCount: number;
  /** Subscriptions that list it. */
  subscriptions: Array<{ id: number; name: string }>;
}
export interface NodeGroupDraft {
  id?: number;
  name: string;
  sourceAll: boolean;
  inboundIds: number[];
  sourceIds: number[];
  options: NodeGroupOptions;
}
export interface NodeGroupPreview {
  items: SubPreviewItem[];
  total: number;
  dropped: number;
  scriptError: string;
}
export const getNodeGroups = () =>
  Network.post<{ items: NodeGroupItem[]; regions: string[] }>(
    "/subscription/group/list",
  );
export const saveNodeGroup = (data: NodeGroupDraft) =>
  Network.post<NodeGroupItem & { syncError?: string }>(
    "/subscription/group/save",
    data,
    {
      timeout: 300 * 1000,
    },
  );
export const deleteNodeGroup = (id: number) =>
  Network.post<{ id: number; removed?: boolean; syncError?: string }>(
    "/subscription/group/delete",
    { id },
    { timeout: 300 * 1000 },
  );
export const orderNodeGroups = (ids: number[]) =>
  Network.post("/subscription/group/order", { ids });
export const previewNodeGroup = (data: NodeGroupDraft) =>
  Network.post<NodeGroupPreview>("/subscription/group/preview", data);

export const testNotify = (data: {
  telegramToken: string;
  telegramChatId: string;
  telegramApiBase: string;
  webhookUrl: string;
}) =>
  // Backend send itself times out at 30s; a 30s client budget
  // races it and reports timeout for a test that then succeeds.
  Network.post("/notify/test", data, { timeout: 60 * 1000 });
export const probeInbounds = (ids: number[] = []) =>
  Network.post<Record<string, InboundProbe>>(
    "/inbound/probe",
    { ids },
    { timeout: 60000 },
  );
/** Probes the nodes' latency to the reference points now. */
export const probeNodeLatency = (ids: number[] = []) =>
  Network.post<Record<string, InboundProbe>>(
    "/node/latency/probe",
    { ids },
    { timeout: 60000 },
  );
/** All stored probe points (测点 entities). */
export const listProbePoints = () =>
  Network.post<{ points: ProbePoint[] }>("/probe-point/list", {});
/** Replaces the probe-point list (config-page save); ids are preserved. */
export const saveProbePoints = (points: ProbePoint[]) =>
  Network.post<{ points: ProbePoint[] }>("/probe-point/save", { points });
/** Sets the nodes' probe points: their own selection by id, or the defaults. */
export const setNodeLatencyTargets = (data: {
  ids: number[];
  custom: boolean;
  pointIds: number[];
}) => Network.post("/node/latency/targets", data, { timeout: 60000 });
/** A node's latency to each reference point over the last hours. */
export const getNodeLatencyHistory = (id: number, hours: number) =>
  Network.post<LatencyTrend>("/node/latency/history", { id, hours });
/** A node's last return-route traces to the reference points. */
export const getNodeRoute = (id: number) =>
  Network.post<NodeRoute | null>("/node/route", { id });
/** Traces a node's return routes now (one reference point at a time). */
export const probeNodeRoute = (id: number) =>
  Network.post<NodeRoute | null>(
    "/node/route/probe",
    { id },
    { timeout: 300000 },
  );
export const updateInboundSplit = (data: {
  id: number;
  outboundId: number;
  splitRules: SplitRule[];
  defaultBlock?: boolean;
  outboundIpStrategy?:
    | "auto"
    | "ipv4_only"
    | "ipv6_only"
    | "prefer_ipv4"
    | "prefer_ipv6";
}) =>
  Network.post<{ id?: number; syncError?: string }>("/inbound/split", data, {
    timeout: 300 * 1000,
  });
export const toggleInbound = (id: number, enabled: boolean) =>
  Network.post<{ id: number; syncError?: string }>(
    "/inbound/toggle",
    { id, enabled },
    { timeout: 300 * 1000 },
  );
export const resetInboundTraffic = (id: number) =>
  Network.post("/inbound/reset-traffic", { id });
export const regenerateInbound = (id: number) =>
  Network.post<{ id: number; syncError?: string }>(
    "/inbound/regenerate",
    { id },
    { timeout: 300 * 1000 },
  );
export const importInbounds = (
  links: string,
  relayOnly: boolean,
  tags: string[] = [],
) =>
  Network.post<{
    created: number[];
    createdCount?: number;
    errors: string[];
    /** Server-authoritative totals; see RemoteSyncResult. */
    skippedCount?: number;
    warnings?: string[];
    degradedCount?: number;
    degradedAllImported?: boolean;
  }>(
    "/inbound/import",
    {
      links,
      relayOnly,
      tags,
    },
    // A full subscription file parses + inserts thousands of rows.
    { timeout: 120 * 1000 },
  );
export const setInboundTags = (ids: number[], tags: string[]) =>
  Network.post<{ updated: number; failed: number; warning?: string }>(
    "/inbound/tags",
    { ids, tags },
    { timeout: 120 * 1000 },
  );
export const updateExternalInbound = (data: {
  id: number;
  name: string;
  host: string;
  port: number;
  method?: string;
  password?: string;
  /** Replaces the node's parameters with this share link. */
  link?: string;
  remark: string;
  relayOnly: boolean;
}) =>
  Network.post<{ id: number; syncError?: string }>(
    "/inbound/external/update",
    data,
    { timeout: SYNC_TIMEOUT },
  );
export const getInboundShare = (id: number) =>
  Network.post<InboundShareEntry[]>("/inbound/share", { id });
export const getSubInfo = (reset = false) =>
  Network.post<SubInfoApiData & { syncError?: string }>(
    "/inbound/sub/info",
    { reset },
    // Only the reset path re-syncs every kernel.
    reset ? { timeout: SYNC_TIMEOUT } : {},
  );
export const rotateClientCredential = (target: "admin" | "global") =>
  Network.post<{ target: string; rotated: boolean; syncError?: string }>(
    "/inbound/credential/rotate",
    { target },
    { timeout: SYNC_TIMEOUT },
  );
export const getInboundRelays = (inboundId: number, signal?: AbortSignal) =>
  Network.post<InboundRelayApiItem[]>(
    "/inbound/relay/list",
    { inboundId },
    { signal },
  );
/** Measures relay lines (all when ids is empty) and their entry nodes now. */
export const probeInboundRelays = (ids: number[] = []) =>
  Network.post<Record<string, RelayLatency>>(
    "/inbound/relay/probe",
    { ids },
    { timeout: 90000 },
  );
export const createInboundRelay = (data: {
  inboundId: number;
  tunnelId: number;
  inPort?: number;
  nextHopPort?: number;
  directInbound?: boolean;
  name?: string;
  shareHost?: string;
}) =>
  Network.post<{ id: number; syncError?: string }>(
    "/inbound/relay/create",
    data,
    {
      timeout: 300 * 1000,
    },
  );
/** Renames a relay (and its managed forward rule) and changes its share host. */
export const updateInboundRelay = (data: {
  id: number;
  name: string;
  shareHost: string;
}) => Network.post("/inbound/relay/update", data);
export const deleteInboundRelay = (id: number, force = false) =>
  Network.post<{ id?: number; removed?: boolean; syncError?: string }>(
    "/inbound/relay/delete",
    { id, force },
    { timeout: 120 * 1000 },
  );

// ---- public status page (no login) ----
export interface PublicStatusAvailability {
  h24: number | null;
  d30: number | null;
  days: Array<number | null>;
  down: Array<number | null>;
}

export interface PublicStatusNode {
  id: number;
  name: string;
  online: boolean;
  availability: PublicStatusAvailability;
  cpu?: number;
  mem?: number;
  disk?: number;
  load?: [number, number, number];
  speedUp?: number;
  speedDown?: number;
  uptime?: number;
  tcp?: number;
  udp?: number;
  /** Capacity, from agents that report it. */
  cores?: number;
  memUsed?: number;
  memTotal?: number;
  diskUsed?: number;
  diskTotal?: number;
  /** The admin's group ("" or absent = none) and the public note. */
  group?: string;
  note?: string;
  /** Price per cycle ("month", "quarter", "year", "6m", "2y"), when shown. */
  price?: number;
  currency?: string;
  cycle?: string;
  /** Monthly traffic quota and what counts against it, in bytes. */
  quota?: number;
  quotaUsed?: number;
  periodStart?: number;
  monthUp?: number;
  monthDown?: number;
  expiry?: string;
  /** 国家代码（HK、JP…）：管理员选的，否则按服务器地址识别；没有时不出现。 */
  region?: string;
  ping?: PublicStatusPing[];
  // From agents of 3.9.0 on.
  swap?: number;
  swapUsed?: number;
  swapTotal?: number;
  procs?: number;
  // Only while the admin shows system information.
  os?: string;
  arch?: string;
  virtualization?: string;
  cpuName?: string;
}

/** GET /public/status/history?node=&range= (node is PublicStatusNode.id). */
export type PublicStatusRange = "1h" | "6h" | "24h" | "7d";

export interface PublicStatusMetricPoint {
  t: number;
  cpu: number;
  mem: number;
  swap: number;
  disk: number;
  load: number;
  tcp: number;
  udp: number;
  procs: number;
  /** Absent while the page hides traffic. */
  netIn?: number;
  netOut?: number;
}

export interface PublicStatusMetricHistory {
  range: PublicStatusRange;
  bucketSec: number;
  points: PublicStatusMetricPoint[];
}

/** GET /public/status/ping-history?node=&range= */
export interface PublicStatusPingHistory {
  range: PublicStatusRange;
  bucketSec: number;
  points: Array<{
    name: string;
    samples: Array<{ t: number; ms: number | null; loss: number }>;
  }>;
}

export interface PublicStatusPing {
  name: string;
  /** Latest round, null when it failed. */
  ms: number | null;
  /** Average loss over the hour, percent. */
  loss: number;
  /** The hour's rounds, oldest first; -1 = failed. */
  samples: number[];
  /** Return route line ("CN2 GIA", "9929"…), once traced. */
  route?: string;
  /** A dual-stack node's IPv6 line, when it differs. */
  routeV6?: string;
}

export interface PublicStatus {
  title: string;
  timezone: string;
  generatedAt: number;
  days: string[];
  showTraffic: boolean;
  /** How the page groups servers: the admin's groups or regions. */
  groupBy?: "group" | "region";
  nodes: PublicStatusNode[];
  totals: {
    nodes: number;
    online: number;
    speedUp: number;
    speedDown: number;
    monthUp: number;
    monthDown: number;
    d30: number | null;
  };
}

export const getPublicStatus = () =>
  Network.get<PublicStatus>("/public/status");

// ---------------------------------------------------------------- status page themes

/** A status page theme as the panel lists it (theme.json plus state). */
export interface StatusTheme {
  name: string;
  short: string;
  description: string;
  version: string;
  author: string;
  url: string;
  flyxApi: number;
  /** The settings form declared in theme.json, passed through unparsed. */
  config?: unknown;
  selected: boolean;
  builtin: boolean;
  preview: boolean;
}

export interface StatusThemeList {
  themes: StatusTheme[];
  apiVersion: number;
}

// Installing from GitHub downloads the package: allow for a slow link.
const THEME_FETCH_TIMEOUT = 150_000;

export const listStatusThemes = () =>
  Network.post<StatusThemeList>("/status-theme/list");
export const selectStatusTheme = (short: string) =>
  Network.post<null>("/status-theme/select", { short });
export const deleteStatusTheme = (short: string) =>
  Network.post<null>("/status-theme/delete", { short });
export const installStatusTheme = (url: string) =>
  Network.post<StatusTheme>(
    "/status-theme/install",
    { url },
    { timeout: THEME_FETCH_TIMEOUT },
  );
export const updateStatusTheme = (short: string) =>
  Network.post<{ updated: boolean; version: string; theme: StatusTheme }>(
    "/status-theme/update",
    { short },
    { timeout: THEME_FETCH_TIMEOUT },
  );

export const getStatusThemeConfig = (short: string) =>
  Network.post<{ theme: string; values: unknown }>("/status-theme/config/get", {
    short,
  });
export const saveStatusThemeConfig = (
  short: string,
  values: Record<string, unknown>,
) => Network.post<null>("/status-theme/config/save", { short, values });

/** Uploads a theme.tar.gz (multipart, so not through Network.post). */
export async function uploadStatusTheme(
  file: File,
): Promise<{ code: number; msg: string; data: StatusTheme | null }> {
  const form = new FormData();

  form.append("file", file);
  try {
    const res = await axios.post("/status-theme/upload", form, {
      timeout: THEME_FETCH_TIMEOUT,
      withCredentials: true,
    });

    return res.data;
  } catch (error) {
    return { code: -1, msg: extractApiErrorMessage(error), data: null };
  }
}

/** A theme's thumbnail as an object URL (the endpoint needs the token). */
export async function fetchStatusThemePreview(
  short: string,
): Promise<string | null> {
  try {
    const res = await axios.get<Blob>("/status-theme/preview", {
      params: { short },
      responseType: "blob",
      timeout: 30_000,
      withCredentials: true,
    });

    return res.data.type.startsWith("image/")
      ? URL.createObjectURL(res.data)
      : null;
  } catch {
    return null;
  }
}
