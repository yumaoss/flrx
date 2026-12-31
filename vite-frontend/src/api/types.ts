import type { NodeNotifyEvents } from "@/utils/notification-events";

export interface NodeApiItem {
  id: number;
  name: string;
  status: number;
  port?: string;
  inx?: number;
  notifyEvents?: NodeNotifyEvents;
  /** Why the agent cannot use nftables (no permission, not installed). */
  nftError?: string;
  remark?: string;
  expiryTime?: number;
  renewalCycle?: string;
  region?: string;
  regionDetected?: string;
  expiryReminderDismissed?: number;
  syncError?: string;
  downloadViaPanel?: boolean;
  allowPrivateTargets?: boolean;
  external?: boolean;
  probePort?: number;
  firewallEnabled?: boolean;
  firewallConfirmed?: boolean;
  /** 是否配置过宿主机防火墙（区分新节点未配置与已关闭）。 */
  firewallConfigured?: boolean;
  /** 最近防火墙同步/恢复错误（仅错误层，警告不混入）。 */
  firewallLastError?: string;
  /** 节点列表徽标：真故障或未已知悉的风险警告。 */
  firewallBadge?: boolean;
  firewallHasError?: boolean;
  firewallUnackedWarnings?: number;
  [key: string]: unknown;
}

export interface TunnelApiItem {
  id: number;
  name: string;
  type: number;
  status: number;
  flow?: number;
  trafficRatio?: number;
  inIp?: string;
  ipPreference?: string;
  probeTargetHost?: string;
  probeTargetPort?: number;
  hopSourceRestrict?: number;
  inNodeId?: TunnelChainNodePayload[];
  outNodeId?: TunnelChainNodePayload[];
  chainNodes?: TunnelChainNodePayload[][];
  entryNodeId: number;
  exitNodeId: number;
  entryExternal?: boolean;
  nextHopName?: string;
  hopCount?: number;
  inx?: number;
  [key: string]: unknown;
}

export interface ForwardApiItem {
  id: number;
  name: string;
  status: number;
  tunnelName?: string;
  tunnelTrafficRatio?: number;
  inIp?: string;
  inPort?: number;
  remoteAddr?: string;
  inFlow?: number;
  outFlow?: number;
  userId?: number;
  tunnelId?: number;
  tunnelType?: number;
  hopCount?: number;
  hopPath?: string[];
  speedId?: number | null;
  ipMaxConn?: number;
  ipSpeedId?: number | null;
  ipSpeedLimitName?: string;
  maxConn?: number;
  updatedTime?: number;
  inx?: number;
  [key: string]: unknown;
}

export interface UserTunnelApiItem {
  id: number;
  name: string;
  tunnelId?: number;
  tunnelName?: string;
  inNodePortSta?: number;
  inNodePortEnd?: number;
  speedId?: number | null;
  [key: string]: unknown;
}

export interface UserTunnelPermissionApiItem {
  id: number;
  userId: number;
  tunnelId: number;
  tunnelName: string;
  status: number;
  flow: number;
  flowMiB?: number;
  num: number;
  expTime: number;
  flowResetTime: number;
  speedId?: number | null;
  speedLimitName?: string;
  inFlow: number;
  outFlow: number;
  tunnelFlow?: number;
  [key: string]: unknown;
}

export interface StatisticsFlowApiItem {
  id: number;
  userId: number;
  flow: number;
  totalFlow: number;
  time: string;
  [key: string]: unknown;
}

export interface TunnelDiagnosisApiItem {
  success: boolean;
  description: string;
  nodeName: string;
  nodeId: string;
  targetIp: string;
  targetPort?: number;
  message?: string;
  averageTime?: number;
  packetLoss?: number;
  fromChainType?: number;
  fromInx?: number;
  toChainType?: number;
  toInx?: number;
  [key: string]: unknown;
}

export interface TunnelDiagnosisApiData {
  tunnelName: string;
  tunnelType: string;
  timestamp: number;
  results: TunnelDiagnosisApiItem[];
}

export interface ForwardDiagnosisApiData {
  forwardName: string;
  timestamp: number;
  results: TunnelDiagnosisApiItem[];
}

export interface NodeReleaseApiItem {
  version: string;
  name: string;
  publishedAt: string;
  prerelease: boolean;
  channel: "stable" | "dev";
}

export interface SystemUpgradeReleaseApiItem {
  version: string;
  name: string;
  publishedAt: string;
  prerelease: boolean;
  channel: "stable" | "dev";
  releaseUrl?: string;
  notes?: string;
}

export interface BatchOperationResult {
  successCount: number;
  failCount: number;
  failures?: BatchOperationFailure[];
  /** Batch inbound ops: saved, but these inbounds failed to sync. */
  syncErrors?: Array<{ id: number; message: string }>;
  [key: string]: unknown;
}

export interface BatchOperationFailure {
  id?: number;
  name?: string;
  reason?: string;
  [key: string]: unknown;
}

export interface TunnelDeletePreviewForwardApiItem {
  id: number;
  name: string;
  userId: number;
  userName: string;
  inPort: number;
  [key: string]: unknown;
}

export interface TunnelDeletePreviewApiData {
  tunnelId: number;
  tunnelName: string;
  forwardCount: number;
  sampleForwards: TunnelDeletePreviewForwardApiItem[];
  [key: string]: unknown;
}

export interface TunnelBatchDeletePreviewApiData {
  tunnelCount: number;
  totalForwardCount: number;
  items: TunnelDeletePreviewApiData[];
  [key: string]: unknown;
}

export interface TunnelDeleteWithForwardsApiData {
  forwardCount: number;
  migratedCount: number;
  deletedForwardCount: number;
  portAdjustedCount: number;
  warnings?: string[];
  [key: string]: unknown;
}

export interface TunnelBatchDeleteWithForwardsApiData {
  successCount: number;
  failCount: number;
  failures?: BatchOperationFailure[];
  deletedForwardCount: number;
  migratedCount: number;
  portAdjustedCount: number;
  warnings?: string[];
  [key: string]: unknown;
}

export interface NodeMutationPayload {
  id?: number | null;
  name?: string;
  status?: number;
  inx?: number;
  notifyEvents?: NodeNotifyEvents | null;
  remark?: string;
  expiryTime?: number;
  /** "month", "quarter", "year", "<n>m" or "<n>y"; "" for none. */
  renewalCycle?: string;
  /** 地区代码，空字符串为自动识别；不传则不修改。 */
  region?: string;
  /** Profile fields; absent ones are left as they are. */
  group?: string;
  publicNote?: string;
  statusVisible?: boolean;
  downloadViaPanel?: boolean;
  allowPrivateTargets?: boolean;
  external?: boolean;
  probePort?: number;
  price?: number;
  currency?: string;
  trafficQuotaGb?: number;
  trafficCalc?: string;
  trafficResetDay?: number;
  /** Sets this period's traffic to what the provider shows (GB). */
  trafficCorrection?: { upGb?: number; downGb?: number };
  serverIp?: string;
  serverIpV4?: string;
  serverIpV6?: string;
  extraIPs?: string;
  port?: string;
  tcpListenAddr?: string;
  udpListenAddr?: string;
  interfaceName?: string;
}

export interface TunnelChainNodePayload {
  nodeId: number;
  protocol?: string;
  strategy?: string;
  connectIp?: string;
  chainType?: number;
  inx?: number;
}

export interface TunnelMutationPayload {
  id?: number;
  name?: string;
  type?: number;
  status?: number;
  flow?: number;
  trafficRatio?: number;
  inIp?: string;
  ipPreference?: string;
  probeTargetHost?: string;
  probeTargetPort?: number;
  hopSourceRestrict?: number;
  inNodeId?: TunnelChainNodePayload[];
  outNodeId?: TunnelChainNodePayload[];
  chainNodes?: TunnelChainNodePayload[][];
}

export interface ForwardMutationPayload {
  id?: number;
  name?: string;
  tunnelId?: number | null;
  inIp?: string;
  inPort?: number | null;
  remoteAddr?: string;
  strategy?: string;
}

export interface UpdatePasswordPayload {
  currentPassword: string;
  newPassword: string;
  newUsername?: string;
}

export interface BackupImportPayload {
  types: string[];
  [key: string]: unknown;
}

export interface BackupImportResult {
  usersImported?: number;
  nodesImported?: number;
  tunnelsImported?: number;
  forwardsImported?: number;
  userTunnelsImported?: number;
  speedLimitsImported?: number;
  tunnelGroupsImported?: number;
  userGroupsImported?: number;
  permissionsImported?: number;
  configsImported?: number;
  inboundsImported?: number;
  needsSync?: boolean;
  preview?: boolean;
  notice?: string;
  adminUsersSkipped?: number;
  /** Sensitive/dangerous entries, list capped server-side. */
  skippedSensitive?: Array<{
    category?: string;
    identifier?: string;
    reason?: string;
  }>;
  /** Exact skipped-sensitive total, including beyond the cap
   * (absent on older backends: fall back to the list length). */
  skippedSensitiveCount?: number;
  /** The returned list was truncated to the cap. */
  skippedSensitiveTruncated?: boolean;
  /** Rows that failed to land (list capped server-side). */
  importErrors?: Array<{ kind?: string; error?: string }>;
  /** Exact failure total, including entries beyond the cap. */
  importErrorCount?: number;
  /** Probe points upserted from the backup probePoints section. */
  probePointsImported?: number;
  /** One note per probe-point triple merge onto a stock id
   * (backup id merged away; selections/bindings followed). */
  probePointsMerged?: string[];
  autoBackup?: unknown;
}

export interface NodeMetricApiItem {
  id: number;
  nodeId: number;
  timestamp: number;
  cpuUsage: number;
  memoryUsage: number;
  diskUsage: number;
  netInBytes: number;
  netOutBytes: number;
  netInSpeed: number;
  netOutSpeed: number;
  load1: number;
  load5: number;
  load15: number;
  tcpConns: number;
  udpConns: number;
  uptime: number;
}

export interface TunnelMetricApiItem {
  id: number;
  tunnelId: number;
  nodeId: number;
  timestamp: number;
  bytesIn: number;
  bytesOut: number;
  connections: number;
  errors: number;
  avgLatencyMs: number;
}

export interface ServiceMonitorApiItem {
  id: number;
  name: string;
  // Keep as string for forward-compatibility.
  type: string;
  target: string;
  intervalSec: number;
  timeoutSec: number;
  nodeId: number;
  enabled: number;
  createdTime: number;
  updatedTime: number;
}

export interface ServiceMonitorResultApiItem {
  id: number;
  monitorId: number;
  timestamp: number;
  success: number;
  latencyMs: number;
  statusCode: number;
  errorMessage: string;
}

export interface ServiceMonitorMutationPayload {
  id?: number;
  name: string;
  type: "tcp" | "icmp";
  target: string;
  intervalSec?: number;
  timeoutSec?: number;
  nodeId?: number;
  enabled?: number;
}

export interface ServiceMonitorLimitsApiData {
  checkerScanIntervalSec: number;
  minIntervalSec: number;
  defaultIntervalSec: number;
  minTimeoutSec: number;
  defaultTimeoutSec: number;
  maxTimeoutSec: number;
}

export interface StorageSummaryApiData {
  dbType: string;
  databaseSizeBytes: number;
  databaseSizeText: string;
}

export interface SystemUpgradeCapabilityApiData {
  capable: boolean;
  reasons: string[];
  deployDir: string;
  backendContainer: string;
  mode?: string;
  upgradeDir?: string;
}

export interface SystemUpgradeVersionApiData {
  currentVersion: string;
  /** Empty until a check-updates result is cached server-side. */
  latestVersion: string;
  hasUpdate: boolean;
  /** False when latestVersion is unknown (never checked). */
  updateKnown?: boolean;
  checkedAt?: number;
  channel: "stable" | "dev" | "prerelease";
  reason?: string;
  releaseUrl?: string;
  notes?: string;
  /**
   * @deprecated Capability is owned by /system/upgrade/status only.
   * The version/check payloads may still carry it for older frontends,
   * but current UI must not read it (dual sources can disagree while
   * requests race or a stale PWA bundle is running).
   */
  capability?: SystemUpgradeCapabilityApiData;
}

export interface SystemUpgradeCheckApiData extends SystemUpgradeVersionApiData {
  releases: SystemUpgradeReleaseApiItem[];
}

export type SystemUpgradeState =
  | "idle"
  | "downloading"
  | "verifying"
  | "applying"
  | "restarting"
  | "success"
  | "failed"
  | "rolled_back";

export interface SystemUpgradeStatusApiData {
  state: SystemUpgradeState;
  /** Target version of the running/last upgrade; empty when idle. */
  version: string;
  message: string;
  /** Unix time (s or ms) or ISO string of the last state change. */
  updatedAt: number | string;
  currentVersion?: string;
  /** Single source of truth for upgrade capability in the UI. */
  capability: SystemUpgradeCapabilityApiData;
}

export interface MonitorNodeApiItem {
  id: number;
  inx: number;
  name: string;
  status: number;
  version?: string;
  external?: boolean;
  updatedTime: number;
}

export interface MonitorTunnelApiItem {
  id: number;
  inx: number;
  name: string;
  status: number;
  updatedTime: number;
}

export interface TunnelQualityApiItem {
  tunnelId: number;
  entryToExitLatency: number;
  /**
   * False when some entry->exit hop segments were unmeasurable
   * and skipped: the latency/loss are a partial aggregate, not
   * the full path. Absent on older backends (treat as unknown,
   * not as complete or incomplete).
   */
  entryToExitComplete?: boolean;
  exitToBingLatency: number;
  entryToExitLoss: number;
  exitToBingLoss: number;
  probeTargetHost?: string;
  probeTargetPort?: number;
  success: boolean;
  errorMessage?: string;
  timestamp: number;
}

// ---- 代理内核 / 入站 ----

export interface KernelTransportCap {
  type: string;
  securities: string[];
}

export interface KernelProtocolCap {
  protocol: string;
  transports: KernelTransportCap[];
}

export interface KernelInfo {
  type: string;
  name: string;
  implemented: boolean;
  /** Runs realm-engine tunnel forwards; installed by the panel itself. */
  relay?: boolean;
  protocols: KernelProtocolCap[] | null;
  versions?: string[];
  certModes?: string[];
  /** Highest minor line the panel is verified against (e.g. "1.14"). */
  verifiedMax?: string;
  /** Lowest supported version, when the rendered schema needs one. */
  minVersion?: string;
}

/** A preset 分流 category (geosite list, China IPs, BT). */
export interface SplitCategory {
  key: string;
  label: string;
  group: string;
}

/** A 分流 rule as stored on an inbound. */
export interface SplitRule {
  categories?: string[];
  domains?: string[];
  ips?: string[];
  action: "direct" | "block" | "proxy";
  outboundId?: number;
}

export interface KernelCapabilitiesApiData {
  kernels: KernelInfo[];
  ssMethods: string[];
  splitCategories?: SplitCategory[];
  defaults: {
    realitySni: string;
    fingerprint: string;
    ssMethod: string;
    flow: string;
  };
}

export interface KernelApiItem {
  id: number;
  nodeId: number;
  nodeName: string;
  nodeOnline: boolean;
  kernelType: string;
  version: string;
  installedVersion: string;
  status: "pending" | "running" | "stopped" | "error" | string;
  lastError: string;
  /** Agent-measured binary version ("unknown" = probe failed). */
  binaryVersion?: string;
  /** Measured version differs from the recorded installed version. */
  versionDrift?: boolean;
  /** Over verified-maximum / prerelease prompt for stock rows. */
  versionRisk?: string;
  /** Desired version still needs explicit risk confirmation. */
  versionNeedsConfirm?: boolean;
  deprecationWarnings?: {
    feature: string;
    deprecatedIn?: string;
    removedIn?: string;
    message?: string;
  }[];
  synced: boolean;
  enabled: boolean;
  inboundCount: number;
  updatedTime: number;
}

export interface KernelStateApiData {
  type: string;
  running: boolean;
  enabled: boolean;
  pid: number;
  version: string;
  error: string;
  restarts: number;
  startedAt: number;
  logs?: string[];
}

/** Shadowsocks multiplex (smux) options (settings.multiplexOpts). */
export interface InboundMultiplexOpts {
  protocol?: string;
  padding?: boolean;
  maxConnections?: number;
  minStreams?: number;
  maxStreams?: number;
  brutal?: {
    enabled?: boolean;
    upMbps?: number;
    downMbps?: number;
  };
}

export interface InboundSettings {
  uuid?: string;
  flow?: string;
  password?: string;
  method?: string;
  ssSubscriptionUsers?: boolean;
  snellVersion?: number;
  /** Snell v6 traffic shaping: unset (default) or "unshaped". */
  snellMode?: string;
  masquerade?: string;
  obfsPassword?: string;
  portHopping?: string;
  username?: string;
  decryption?: string;
  encryption?: string;
  privateKey?: string;
  publicKey?: string;
  peerPrivateKey?: string;
  peerPublicKey?: string;
  /** WireGuard server tunnel address(es) (CIDRs). */
  address?: string[];
  /** WireGuard client tunnel address. */
  peerAddress?: string;
  mtu?: number;
  mieruMultiplexing?: string;
  mieruHandshakeMode?: string;
  /** AnyTLS padding scheme lines; unset = panel default scheme. */
  paddingScheme?: string[] | string;
  idleSessionCheckInterval?: number;
  idleSessionTimeout?: number;
  minIdleSession?: number;
  /** VLESS/VMess UDP packet encoding: "xudp" | "packetaddr" | "none". */
  packetEncoding?: string;
  /** VLESS: support X25519MLKEM768 hybrid key exchange (default true). */
  supportX25519Mlkem768?: boolean;
  /** UDP relay enabled (default true), every protocol. */
  udp?: boolean;
  /** Shadowsocks: UDP over TCP. */
  udpOverTcp?: boolean;
  udpOverTcpVersion?: number;
  /** Shadowsocks multiplex (smux). */
  multiplex?: boolean;
  multiplexOpts?: InboundMultiplexOpts;
  /** TCP Fast Open, every protocol. */
  tcpFastOpen?: boolean;
  /** Snell obfs mode ("http") and handshake Host. */
  obfs?: string;
  obfsHost?: string;
  /** TUIC UDP relay mode ("native" | "quic") and disable-SNI. */
  udpRelayMode?: string;
  disableSni?: boolean;
  /** VMess alterId (0 = AEAD); unset leaves the client default. */
  alterId?: number;
  /** VMess cipher/security: auto | aes-128-gcm | chacha20-poly1305 | none | zero. */
  cipher?: string;
  /** Hysteria2 obfuscation type: "salamander" | "gecko". */
  obfsType?: string;
  /** Hysteria2 Gecko obfuscation packet size bounds (bytes). */
  obfsMinPacketSize?: number;
  obfsMaxPacketSize?: number;
  /** NaïveProxy: use QUIC (HTTP/3) instead of HTTP/2 over TCP. */
  quic?: boolean;
  /** TUIC / NaïveProxy congestion control: TUIC bbr/cubic/new_reno, Naïve bbr/cubic/reno. */
  congestionControl?: string;
  /** NaïveProxy extra request headers (name -> value). */
  extraHeaders?: Record<string, string>;
  /** NaïveProxy insecure concurrency (parallel connections). */
  insecureConcurrency?: number;
  /** Snell connection reuse / multi-user userkey. */
  reuse?: boolean;
  userkey?: string;
  /** VMess global padding / authenticated length. */
  globalPadding?: boolean;
  authenticatedLength?: boolean;
  /** Hysteria2 bandwidth hints (Mbps, as typed or imported). */
  up?: string;
  down?: string;
  ignoreClientBandwidth?: boolean;
  bbrProfile?: string;
  hopInterval?: string;
  /** TUIC auth timeout / heartbeat (seconds), 0-RTT, UDP over stream. */
  authTimeout?: number;
  zeroRtt?: boolean;
  heartbeat?: number;
  udpOverStream?: boolean;
  /** Mieru port range, traffic pattern, listen override. */
  portRange?: string;
  /** Base64 pattern string, or the official object form. */
  trafficPattern?: string | Record<string, unknown> | unknown[];
  /** DNS strategy (Mieru dualStack; client ip-version elsewhere). */
  dnsStrategy?: string;
  listen?: string;
  /** WireGuard pre-shared key, reserved bytes, keepalive, DNS, allowed IPs. */
  preSharedKey?: string;
  reserved?: number[];
  keepalive?: number;
  dns?: string;
  allowedIps?: string[];
  /**
   * Unmodeled keys (fallbacks, imported client knobs, ...) ride along
   * verbatim so editing an inbound never silently deletes them.
   */
  [key: string]: unknown;
}

export interface InboundTransport {
  type: string;
  path?: string;
  host?: string;
  /** WS extra headers (name -> value). */
  headers?: Record<string, string>;
  /** WS max early data (bytes). */
  maxEarlyData?: number;
  serviceName?: string;
  /** gRPC authority / multi-mode. */
  authority?: string;
  multiMode?: boolean;
  mode?: string;
  /** Unmodeled transport keys are preserved across edits. */
  [key: string]: unknown;
}

export interface InboundSecurity {
  type: string;
  sni?: string;
  alpn?: string[] | string;
  /** uTLS client fingerprint. */
  fingerprint?: string;
  /** Pinned server certificate fingerprint (pinSHA256). */
  certFingerprint?: string;
  certMode?: string;
  certFile?: string;
  keyFile?: string;
  realityDest?: string;
  realityPrivateKey?: string;
  realityPublicKey?: string;
  /** Derived public half; never sent back by the form. */
  publicKey?: string;
  realityShortIds?: string[] | string;
  shortIds?: string[] | string;
  realityMinClientVer?: string;
  realityXver?: number;
  shadowTlsPassword?: string;
  shadowTlsVersion?: number;
  shadowTlsHandshakeHost?: string;
  /** ShadowTLS handshake port; unset = 443. */
  shadowTlsHandshakePort?: number;
  /** ShadowTLS client uTLS fingerprint. */
  shadowTlsFingerprint?: string;
  acmeEmail?: string;
  acmeDns?: string;
  acmeDnsKey?: string;
  acmeDnsSecret?: string;
  /** List output only: DNS credentials are stored but not returned. */
  acmeDnsSet?: boolean;
  /** Unmodeled security keys are preserved across edits. */
  [key: string]: unknown;
}

export interface NodePortMuxRule {
  sni: string;
  target: string;
  proxyProtocol?: boolean;
  remark?: string;
}

export interface NodePortMuxInboundBinding {
  id: number;
  name: string;
  kernelType: string;
  protocol: string;
  sni: string;
  muxPort: number;
  enabled: boolean;
}

export interface NodePortMuxApiData {
  nodeId: number;
  enabled: boolean;
  listen: string;
  port: number;
  rules: NodePortMuxRule[];
  fallbackTarget: string;
  fallbackProxy: boolean;
  status: string;
  lastError: string;
  synced: boolean;
  updatedTime: number;
  inbounds: NodePortMuxInboundBinding[];
}

export interface NodePortMuxSavePayload {
  nodeId: number;
  enabled: boolean;
  listen: string;
  port: number;
  rules: NodePortMuxRule[];
  fallbackTarget: string;
  fallbackProxy: boolean;
}

export interface InboundProbe {
  ok: boolean;
  skipped?: boolean;
  // Backend JSON uses null (not absent) for unmeasured values.
  latencyMs?: number | null;
  /** Packet loss over the probe's samples, when made by a node agent. */
  lossPct?: number | null;
  /** Vantage point the probe was made from (e.g. "浙江移动"); empty means the panel server. */
  from?: string | null;
  error?: string | null;
  checkedAt: number;
  /** Per reference point results, when the node measured several. */
  points?: (InboundProbePoint | null)[] | null;
}

export interface InboundProbePoint {
  /** Probe-point entity id; null for legacy/default-pool samples. */
  pointId?: number | null;
  name: string;
  region?: string;
  provider?: string;
  countryCode?: string;
  kind?: string;
  /** Chosen in settings to always show on cards. */
  pinned?: boolean;
  ok: boolean;
  latencyMs?: number | null;
  lossPct?: number | null;
  error?: string | null;
  /** Return route to this point, e.g. "电信 CN2 GIA". */
  route?: string | null;
  /** The IPv6 return route of a dual-stack node, when traced. */
  routeV6?: string | null;
}

export interface NodeRouteHop {
  ttl: number;
  ip?: string;
  rttMs?: number;
  /** Backbone the hop belongs to: CN2, 163, 4837, 9929, CMI (CT = IPv6 ChinaNet). */
  net?: string;
}

export interface NodeRoutePoint {
  name: string;
  route?: string;
  reached: boolean;
  /** "IPv6" when traced over IPv6. */
  family?: string;
  hops?: NodeRouteHop[];
  error?: string;
  /** A dual-stack node's IPv6 trace to the same point. */
  ipv6?: NodeRoutePoint;
}

export interface LatencyTrendPoint {
  pointId?: number | null;
  name: string;
  region?: string;
  provider?: string;
  countryCode?: string;
  kind?: string;
  /** Averaged buckets; ms is null when every probe in it failed. */
  samples: { t: number; ms: number | null; lossPct: number }[];
  avgMs: number;
  maxMs: number;
  lossPct: number;
}

export interface LatencyTrend {
  since: number;
  until: number;
  points: LatencyTrendPoint[];
}

export interface NodeRoute {
  checkedAt: number;
  points: NodeRoutePoint[];
}

export interface InboundApiItem {
  /** Local egress address family, independent of the inbound listener. */
  outboundIpStrategy?:
    | "auto"
    | "ipv4_only"
    | "ipv6_only"
    | "prefer_ipv4"
    | "prefer_ipv6";
  id: number;
  kernelId: number;
  kernelType: string;
  kernelStatus: string;
  /** Imported node: not deployed by the panel, only relayed and shared. */
  external: boolean;
  /** Remote subscription the imported node came from. */
  sourceId?: number;
  sourceName?: string;
  /** Imported nodes: protocol summary and flattened parameters. */
  importedSummary?: string;
  importedParams?: [string, string][];
  nodeId: number;
  nodeName: string;
  nodeServerIp: string;
  name: string;
  protocol: string;
  listen: string;
  port: number;
  network: string;
  settings: InboundSettings;
  transport: InboundTransport;
  security: InboundSecurity;
  extra: string;
  shareAddressMode?: "auto" | "ipv4" | "ipv6" | "custom";
  shareAddress?: string;
  /** Selected address family/custom host missing; shareAddress fell back. */
  shareAddressFallback?: boolean;
  shareHost: string;
  sharePort?: number;
  muxPort?: number;
  remark: string;
  relayOnly: boolean;
  relayCount: number;
  acceptProxyProtocol: boolean;
  relayWhitelist: boolean;
  whitelistExtra: string;
  enabled: boolean;
  uploadBytes: number;
  downloadBytes: number;
  createdTime: number;
  updatedTime: number;
  /** Last latency / reachability check. */
  /** Null until the inbound has been probed at least once. */
  probe?: InboundProbe | null;
  /** Inbound this one's traffic is chained through; 0 leaves directly. */
  outboundId: number;
  outboundName?: string;
  /** The chain target was deleted; traffic is dropped until changed. */
  outboundMissing?: boolean;
  /** 分流 rules, tried in order before the default exit. */
  splitRules: SplitRule[];
  /** The default exit is 阻断: only what a 分流 rule sends elsewhere gets out. */
  defaultBlock?: boolean;
  /** Speed limits in Mbit/s, the inbound's total; 0 = none. */
  rateUpMbps?: number;
  rateDownMbps?: number;
  /** The user's labels, for telling nodes apart in the list. */
  tags?: string[];
}

export interface InboundMutationPayload {
  outboundIpStrategy?:
    | "auto"
    | "ipv4_only"
    | "ipv6_only"
    | "prefer_ipv4"
    | "prefer_ipv6";
  id?: number;
  nodeId?: number;
  kernelType?: string;
  name: string;
  protocol: string;
  listen: string;
  port: number;
  settings: InboundSettings;
  transport: InboundTransport;
  security: InboundSecurity;
  extra: string;
  shareAddressMode?: "auto" | "ipv4" | "ipv6" | "custom";
  shareHost: string;
  sharePort?: number;
  remark: string;
  relayOnly: boolean;
  acceptProxyProtocol: boolean;
  relayWhitelist: boolean;
  whitelistExtra: string;
  outboundId: number;
  splitRules: SplitRule[];
  rateUpMbps?: number;
  rateDownMbps?: number;
  enabled?: boolean;
}

export interface InboundShareEntry {
  name: string;
  kind: "direct" | "relay";
  host: string;
  port: number;
  uri: string;
  surge: string;
  /** Single-node mihomo (Clash Meta) proxies YAML snippet. */
  mihomo?: string;
  /** WireGuard client config (wg-quick format). */
  conf?: string;
  shareAddressMode?: string;
  /** Requested address family missing; host fell back to auto. */
  shareAddressFallback?: boolean;
}

export interface InboundRelayApiItem {
  id: number;
  inboundId: number;
  forwardId: number;
  name: string;
  shareHost: string;
  managed: boolean;
  mode: "port" | "tunnel";
  forwardName: string;
  forwardStatus: number;
  forwardExists: boolean;
  tunnelId: number;
  tunnelName: string;
  remoteAddr: string;
  entries: { Host: string; Port: number }[];
  createdTime: number;
  /** True when hop 0 is an agentless external entry node. */
  entryExternal?: boolean;
  /** Next-hop agent IP:port that the external entry machine should forward to. */
  externalTarget?: string;
  /** True when external entry forwards directly to the inbound port without nft DNAT. */
  directInbound?: boolean;
  /** Last measurement of the line, when made. */
  latency?: RelayLatency | null;
}

/** One leg of a relay line, measured from its first node. */
export interface RelayHop {
  from: string;
  to: string;
  ok: boolean;
  latencyMs?: number | null;
  lossPct?: number | null;
  error?: string | null;
}

/**
 * A relay line's estimated latency to each reference point: the entry
 * node's latency plus every leg to the landing. Without reference points
 * the only point is the path itself.
 */
export interface RelayLatency extends InboundProbe {
  entry?: string | null;
  entryNodeId?: number;
  hops?: (RelayHop | null)[] | null;
  pathMs?: number | null;
}

export interface SubInfoApiData {
  token: string;
  path: string;
}

export interface FirewallRateLimit {
  count: number;
  unit: "second" | "minute" | "hour";
  burst: number;
}

export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  action: "accept" | "drop";
  protocol: "tcp" | "udp" | "both" | "any";
  port: string;
  sources: string[];
  sourceNodeIds: number[];
  resolvedSources?: string[];
  rateLimit?: FirewallRateLimit | null;
}

export interface FirewallLocalForward {
  id: string;
  name: string;
  enabled: boolean;
  protocol: "tcp" | "udp" | "both";
  inPort: number;
  toPort: number;
  sources: string[];
  sourceNodeIds: number[];
  resolvedSources?: string[];
}

export interface FirewallManagedPort {
  protocol: "tcp" | "udp" | "both" | string;
  port: string;
  source: string;
  allowSources?: string[];
  listenAddrs?: string[];
  expiresAtMs?: number;
  /** Relay-only inbound (no direct entry in subscriptions). */
  relayOnly?: boolean;
  /** Kernel-layer relay whitelist restricts sources. */
  relayWhitelist?: boolean;
}

export interface NodeFirewallRole {
  landing: boolean;
  relay: boolean;
  panelChannel: boolean;
  inboundCount: number;
  forwardCount: number;
  relayOnlyUnprotectedCount: number;
  relayWhitelistCount: number;
}

export interface FirewallConfig {
  enabled: boolean;
  inputPolicy: "drop" | "accept";
  forwardPolicy: "drop" | "accept";
  allowIcmp: boolean;
  autoAllowInbounds: boolean;
  autoAllowForwards: boolean;
  mssClamp: number;
  dockerMode: "off" | "standard" | "strict";
  customInterfaces: string[];
  rules: FirewallRule[];
  localForwards: FirewallLocalForward[];
}

/** Effective sshd auth from `sshd -T`; absent on old agents
 * or when sshd -T could not run (auth state unknown). */
export interface SshAuthProbe {
  passwordAuthentication?: boolean;
  kbdInteractiveAuthentication?: boolean;
  pubkeyAuthentication?: boolean;
  permitRootLogin?: string;
}

/** Panel-resolved SSH auth state: detected key-only, manually
 * confirmed key-only (unknown detection only), detected
 * password login, or unknown. Key-only states suppress the
 * SSH any-source warning. */
/** Classified sshd -T failure reported by the agent. */
export interface SshAuthProbeError {
  code: string;
  message: string;
}

/** One standing firewall risk warning with acknowledgement state. */
export interface FirewallWarning {
  kind: string;
  message: string;
  fingerprint: string;
  ackable: boolean;
  acked: boolean;
  ackedAt?: number;
}

export type SshAuthState =
  | "key_only_detected"
  | "key_only_confirmed"
  | "password_enabled"
  | "unknown";

export interface FirewallHostProbe {
  nftAvailable: boolean;
  nftVersion: string;
  tableActive: boolean;
  confirmed: boolean;
  pendingConfirm: boolean;
  confirmToken?: string | null;
  rollbackAtMs?: number | null;
  /** Relative seconds until rollback, computed on the agent
   * clock (FW-13); anchor the countdown on this, not on the
   * agent wall-clock rollbackAtMs. Absent on older agents. */
  rollbackInSecs?: number | null;
  sshPorts: number[];
  /** Detection source: "sshd -T" (authoritative) / "config" fallback etc. */
  sshPortsSource?: string;
  /** SSH ports the agent's confirmed plan was applied with. */
  confirmedSshPorts?: number[];
  sshAuth?: SshAuthProbe | null;
  /** "sshd -T" | "config"（sshd -T 失败时按配置文件判定）| ""。 */
  sshAuthSource?: string;
  /** sshd -T 失败的具体原因（同版 agent 上报；旧 agent 无此字段）。 */
  sshAuthProbeError?: SshAuthProbeError | null;
  dockerInstalled: boolean;
  dockerActive: boolean;
  dockerInterfaces: string[];
  otherInterfaces: string[];
  ufwInstalled: boolean;
  ufwActive: boolean;
  firewalldInstalled: boolean;
  firewalldActive: boolean;
  otherNftTables: string[];
  canTakeoverExternal: boolean;
  /** False when the agent cannot read/modify nftables
   * (no CAP_NET_ADMIN); applying would fail, so the modal
   * disables apply. Absent on older agents (= ok). */
  nftPermissionOk?: boolean;
  /** Whether the agent holds a persisted confirmed plan;
   * null/absent on older agents that do not report it. */
  hasConfirmedState?: boolean | null;
  lastError: string;
  activeConfig?: FirewallConfig | null;
}

export interface FirewallSourceNodeOption {
  id: number;
  name: string;
  ips: string[];
}

export interface NodeFirewallApiData {
  nodeId: number;
  online: boolean;
  enabled: boolean;
  confirmed: boolean;
  config: FirewallConfig;
  pendingConfig?: FirewallConfig | null;
  /** Error tier only; warnings/notices are separate. */
  lastError: string;
  warnings?: FirewallWarning[];
  notices?: string[];
  updatedTime: number;
  managedPorts: FirewallManagedPort[];
  hasActiveForwards: boolean;
  sourceNodes: FirewallSourceNodeOption[];
  probe?: FirewallHostProbe | null;
  role?: NodeFirewallRole | null;
  previewScript: string;
  sshAuthState?: SshAuthState;
  sshKeyLoginConfirmedAt?: number;
  /** Stored manual confirmation no longer matches the live
   * SSH port set / source rules; re-confirmation required. */
  sshKeyLoginConfirmationStale?: boolean;
}

export interface NodeFirewallPreviewResult {
  script: string;
  managedPorts: FirewallManagedPort[];
  hasActiveForwards: boolean;
  sshCovered: boolean;
  sshAuthState?: SshAuthState;
  sshKeyLoginConfirmationStale?: boolean;
  /** Source-resolution warnings, incl. a referenced node with
   * no IPs beside literal sources (partial fail-open). */
  warnings?: string[];
  structuredWarnings?: FirewallWarning[];
}

export interface NodeFirewallApplyResult {
  apply: {
    applied: boolean;
    pendingConfirm: boolean;
    confirmToken?: string | null;
    rollbackAtMs?: number | null;
    rollbackInSecs?: number | null;
    warning?: string | null;
  };
  script: string;
  /** Same warning set as preview, merged with agent warnings. */
  warnings?: string[];
  structuredWarnings?: FirewallWarning[];
  sshAuthState?: SshAuthState;
  /** Stored manual SSH confirmation no longer matches the
   * applied config; re-confirmation required (FW-27). */
  sshKeyLoginConfirmationStale?: boolean;
}

export interface SshKeyLoginConfirmResult {
  sshAuthState: SshAuthState;
  sshKeyLoginConfirmedAt: number;
  sshKeyLoginConfirmationStale: boolean;
  message?: string;
  /** Refreshed warning snapshot after the SSH state change;
   * null when the panel could not recompute it. */
  structuredWarnings?: FirewallWarning[] | null;
}
