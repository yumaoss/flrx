import type { SplitRuleForm } from "./split-rules";
import type {
  InboundApiItem,
  InboundMutationPayload,
  KernelCapabilitiesApiData,
  KernelProtocolCap,
} from "@/api/types";

export const PROTOCOL_LABELS: Record<string, string> = {
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  shadowsocks: "Shadowsocks",
  hysteria2: "Hysteria2",
  tuic: "TUIC v5",
  anytls: "AnyTLS",
  snell: "Snell",
  mieru: "Mieru",
  naive: "NaïveProxy",
  socks: "SOCKS5",
  http: "HTTP",
  wireguard: "WireGuard",
};

export const KERNEL_LABELS: Record<string, string> = {
  xray: "Xray",
  singbox: "sing-box",
  snell: "Snell",
  mieru: "Mieru",
};

export const MIERU_MUX_LABELS: Record<string, string> = {
  MULTIPLEXING_OFF: "关闭 (OFF)",
  MULTIPLEXING_LOW: "低 (LOW，默认)",
  MULTIPLEXING_MIDDLE: "中 (MIDDLE)",
  MULTIPLEXING_HIGH: "高 (HIGH)",
};

export const MIERU_HANDSHAKE_LABELS: Record<string, string> = {
  HANDSHAKE_STANDARD: "标准 1-RTT（默认）",
  HANDSHAKE_NO_WAIT: "0-RTT 免等待 (NO_WAIT)",
};

export const TRANSPORT_LABELS: Record<string, string> = {
  tcp: "TCP",
  ws: "WebSocket",
  grpc: "gRPC",
  xhttp: "XHTTP",
  quic: "QUIC",
  udp: "UDP",
};

export const SECURITY_LABELS: Record<string, string> = {
  none: "无",
  tls: "TLS",
  reality: "Reality",
  shadowtls: "ShadowTLS v3",
};

/** SS-2022 methods: the inbound password is the serverPSK and each
 * subscription's user PSK is derived from it (serverPSK:userPSK). */
export const SS2022_METHODS = [
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
];

/** Legacy AEAD methods Xray can also serve per-subscription users for. */
export const SS_LEGACY_METHODS = [
  "aes-128-gcm",
  "aes-256-gcm",
  "chacha20-ietf-poly1305",
  "xchacha20-ietf-poly1305",
];

export function isSS2022Method(method: string): boolean {
  return SS2022_METHODS.includes(method);
}

export const CERT_MODE_LABELS: Record<string, string> = {
  self: "自动生成自签证书",
  file: "使用服务器上的证书文件",
  acme: "自动申请证书（ACME）",
};

export const ACME_DNS_LABELS: Record<string, string> = {
  "": "HTTP 验证（需要服务器 80 端口）",
  cloudflare: "Cloudflare DNS",
  alidns: "阿里云 DNS",
};

export const KERNEL_STATUS: Record<
  string,
  { label: string; color: "success" | "warning" | "danger" | "default" }
> = {
  running: { label: "运行中", color: "success" },
  stopped: { label: "已停止", color: "default" },
  pending: { label: "待下发", color: "warning" },
  error: { label: "异常", color: "danger" },
  // The server is offline: the last reported state may be out of date.
  offline: { label: "服务器离线", color: "default" },
};

/** A kernel status for an inbound: "内核运行中", or "服务器离线". */
export function kernelStatusText(status: string): string {
  if (status === "offline") return KERNEL_STATUS.offline.label;

  return `内核${KERNEL_STATUS[status]?.label ?? "异常"}`;
}

export interface InboundForm {
  id?: number;
  nodeId: string;
  kernelType: string;
  name: string;
  protocol: string;
  listen: string;
  port: string;
  uuid: string;
  flowVision: boolean;
  password: string;
  method: string;
  ssSubscriptionUsers: boolean;
  snellVersion: string;
  snellMode: string;
  /** Snell connection reuse / multi-user userkey; "" leaves defaults. */
  snellReuse: boolean;
  snellUserkey: string;
  masquerade: string;
  obfsPassword: string;
  /** Hysteria2 obfuscation type: "salamander" | "gecko". */
  obfsType: string;
  /** Gecko packet size bounds as typed; "" leaves the default. */
  geckoMinPacketSize: string;
  geckoMaxPacketSize: string;
  portHopping: string;
  username: string;
  /** VMess alterId as typed; "" leaves the default (0/AEAD). */
  alterId: string;
  /** VMess cipher; "" leaves the default (auto). */
  cipher: string;
  vmessGlobalPadding: boolean;
  vmessAuthenticatedLength: boolean;
  /** Hysteria2 bandwidth hints as typed (Mbps); "" leaves defaults. */
  hy2Up: string;
  hy2Down: string;
  hy2IgnoreClientBandwidth: boolean;
  /** "" leaves the default BBR profile. */
  hy2BbrProfile: string;
  /** Port-hopping interval as typed (e.g. "30s"); "" leaves default. */
  hy2HopInterval: string;
  /** TUIC auth timeout / heartbeat, seconds as typed; "" = default. */
  tuicAuthTimeout: string;
  tuicZeroRtt: boolean;
  tuicHeartbeat: string;
  tuicUdpOverStream: boolean;
  /** NaïveProxy client knobs (settings quic/udpOverTcp/...). */
  naiveQuic: boolean;
  naiveUdpOverTcp: boolean;
  /** TUIC / NaïveProxy congestion control; "" leaves the default. */
  congestionControl: string;
  /** NaïveProxy extra headers, one "Name: value" per line. */
  extraHeaders: string;
  /** NaïveProxy insecure concurrency as typed; "" leaves the default. */
  insecureConcurrency: string;
  /** VLESS Encryption (Xray); decryption keeps the stored server key. */
  vlessEnc: boolean;
  decryption: string;
  /** VLESS packet encoding; "" leaves the client default. */
  vlessPacketEncoding: string;
  vlessSupportX25519Mlkem768: boolean;
  vlessUdp: boolean;
  /** Shadowsocks UDP / UDP-over-TCP / multiplex / TCP Fast Open. */
  ssUdp: boolean;
  ssUdpOverTcp: boolean;
  /** "" leaves the default version. */
  ssUdpOverTcpVersion: string;
  ssMultiplex: boolean;
  ssTcpFastOpen: boolean;
  wgPrivateKey: string;
  wgPeerPrivateKey: string;
  wgPeerAddress: string;
  wgMtu: string;
  wgPreSharedKey: string;
  /** Reserved bytes as typed ("1,2,3"); "" leaves unset. */
  wgReserved: string;
  /** Persistent keepalive seconds as typed; "" leaves default. */
  wgKeepalive: string;
  /** Client DNS as typed (comma separated); "" leaves default. */
  wgDns: string;
  /** Allowed IPs as typed (comma separated); "" leaves default. */
  wgAllowedIps: string;
  mieruMtu: string;
  /** Mieru port range ("9998-9999"); "" uses the single port. */
  mieruPortRange: string;
  mieruTrafficPattern: string;
  mieruDnsStrategy: string;
  /** Mieru server listen address override; "" uses the inbound listen. */
  mieruListen: string;
  mieruMultiplexing: string;
  mieruHandshakeMode: string;
  /** AnyTLS: padding scheme as typed (one rule per line); "" = panel default. */
  paddingScheme: string;
  idleSessionCheckInterval: string;
  idleSessionTimeout: string;
  minIdleSession: string;
  transportType: string;
  path: string;
  host: string;
  /** WS extra headers, one "Name: value" per line. */
  wsHeaders: string;
  /** WS max early data bytes as typed; "" leaves the default. */
  wsMaxEarlyData: string;
  serviceName: string;
  /** gRPC authority; "" leaves the default. */
  grpcAuthority: string;
  grpcMultiMode: boolean;
  xhttpMode: string;
  securityType: string;
  sni: string;
  alpn: string;
  fingerprint: string;
  /** Pinned server certificate fingerprint; "" does not pin. */
  certFingerprint: string;
  certMode: string;
  certFile: string;
  keyFile: string;
  realityDest: string;
  realityPrivateKey: string;
  realityShortIds: string;
  realityMinClientVer: string;
  realityXver: string;
  shadowTlsPassword: string;
  /** "" leaves the default version (v3). */
  shadowTlsVersion: string;
  shadowTlsHandshakeHost: string;
  shadowTlsFingerprint: string;
  acmeEmail: string;
  acmeDns: string;
  acmeDnsKey: string;
  acmeDnsSecret: string;
  acmeDnsSet: boolean;
  shareAddressMode: "auto" | "ipv4" | "ipv6" | "custom";
  shareHost: string;
  sharePort: string;
  remark: string;
  extra: string;
  relayOnly: boolean;
  acceptProxyProtocol: boolean;
  relayWhitelist: boolean;
  whitelistExtra: string;
  /** Speed limits in Mbit/s as typed; "" is no limit. */
  rateUpMbps: string;
  rateDownMbps: string;
  /** Chained outbound inbound id; "" leaves directly. */
  outboundId: string;
  outboundIpStrategy:
    | "auto"
    | "ipv4_only"
    | "ipv6_only"
    | "prefer_ipv4"
    | "prefer_ipv6";
  splitRules: SplitRuleForm[];
  enabled: boolean;
  /**
   * The stored settings/security/transport as loaded for editing.
   * toPayload merges them under the modeled fields so keys the form
   * does not model (fallbacks, imported client knobs, ...) survive a
   * save instead of being deleted by a whole-object replace.
   * preservedProtocol is the protocol as loaded; preserved settings
   * only merge when it is unchanged.
   */
  preservedProtocol?: string;
  preservedSettings?: Record<string, unknown>;
  preservedSecurity?: Record<string, unknown>;
  preservedTransport?: Record<string, unknown>;
}

export interface Preset {
  key: string;
  label: string;
  description: string;
  kernel?: string; // only offered for this kernel
  protocol: string;
  transport: string;
  security: string;
  vision?: boolean;
  vlessEnc?: boolean;
  needsDomain?: boolean;
  certMode?: string;
}

export const PRESETS: Preset[] = [
  {
    key: "vless-reality-vision",
    label: "VLESS + Reality + Vision",
    description: "推荐：无需域名和证书，抗探测",
    protocol: "vless",
    transport: "tcp",
    security: "reality",
    vision: true,
  },
  {
    key: "vless-xhttp-reality",
    label: "VLESS + XHTTP + Reality",
    description: "XHTTP 传输，适合中转/CDN 场景",
    protocol: "vless",
    transport: "xhttp",
    security: "reality",
  },
  {
    key: "vless-xhttp-tls",
    label: "VLESS + XHTTP + TLS（CDN）",
    description: "XHTTP + TLS，适合套 Cloudflare 等 CDN 使用",
    protocol: "vless",
    transport: "xhttp",
    security: "tls",
    needsDomain: true,
  },
  {
    key: "ss2022",
    label: "Shadowsocks",
    description: "轻量，客户端支持广泛，加密方式可选",
    protocol: "shadowsocks",
    transport: "tcp",
    security: "none",
  },
  {
    key: "trojan-tls",
    label: "Trojan + TLS（自签）",
    description: "需要填写域名，自动生成自签证书",
    protocol: "trojan",
    transport: "tcp",
    security: "tls",
    needsDomain: true,
  },
  {
    key: "vmess-ws-tls",
    label: "VMess + WS + TLS",
    description: "兼容老客户端",
    protocol: "vmess",
    transport: "ws",
    security: "tls",
    needsDomain: true,
  },
  {
    key: "hysteria2",
    label: "Hysteria2",
    description: "基于 QUIC，弱网/高延迟线路表现好（自签证书）",
    kernel: "singbox",
    protocol: "hysteria2",
    transport: "quic",
    security: "tls",
  },
  {
    key: "tuic",
    label: "TUIC v5",
    description: "基于 QUIC，BBR 拥塞控制（自签证书）",
    kernel: "singbox",
    protocol: "tuic",
    transport: "quic",
    security: "tls",
  },
  {
    key: "anytls",
    label: "AnyTLS",
    description: "TLS 内多路复用，减少 TLS-in-TLS 特征",
    kernel: "singbox",
    protocol: "anytls",
    transport: "tcp",
    security: "tls",
  },
  {
    key: "ss2022-shadowtls",
    label: "Shadowsocks + ShadowTLS",
    description: "握手伪装成访问真实网站（仅 TCP）",
    kernel: "singbox",
    protocol: "shadowsocks",
    transport: "tcp",
    security: "shadowtls",
  },
  {
    key: "naive",
    label: "NaïveProxy",
    description: "伪装成正常 HTTPS 访问，需要域名（自动申请证书）",
    kernel: "singbox",
    protocol: "naive",
    transport: "tcp",
    security: "tls",
    needsDomain: true,
    certMode: "acme",
  },
  {
    key: "wireguard",
    label: "WireGuard",
    description:
      "组网，或给只支持 WireGuard 的设备用；所有人共用一份客户端配置",
    protocol: "wireguard",
    transport: "udp",
    security: "none",
  },
  {
    key: "socks5",
    label: "SOCKS5",
    description: "普通代理，不加密；适合内网或给其他程序用",
    protocol: "socks",
    transport: "tcp",
    security: "none",
  },
  {
    key: "http",
    label: "HTTP 代理",
    description: "普通 HTTP 代理，不加密；适合内网或给其他程序用",
    protocol: "http",
    transport: "tcp",
    security: "none",
  },
  {
    key: "snell",
    label: "Snell",
    description: "Surge 专用协议",
    protocol: "snell",
    transport: "tcp",
    security: "none",
  },
  {
    key: "snell-shadowtls",
    label: "Snell + ShadowTLS",
    description: "Surge 专用，握手伪装成访问真实网站",
    protocol: "snell",
    transport: "tcp",
    security: "shadowtls",
  },
  {
    key: "mieru-tcp",
    label: "Mieru (TCP)",
    description:
      "高强度加密防探测，无需域名和证书；支持 Mihomo / Stash / Mieru 客户端",
    kernel: "mieru",
    protocol: "mieru",
    transport: "tcp",
    security: "none",
  },
  {
    key: "mieru-udp",
    label: "Mieru (UDP)",
    description: "基于 UDP 的 Mieru，无需域名和证书；弱网/丢包环境下延迟更低",
    kernel: "mieru",
    protocol: "mieru",
    transport: "udp",
    security: "none",
  },
];

/** Presets the given kernel can serve with its exact transport + security. */
export function presetsFor(
  caps: KernelCapabilitiesApiData | null,
  kernelType: string,
): Preset[] {
  return PRESETS.filter((p) => {
    if (p.kernel && p.kernel !== kernelType) return false;
    const cap = protocolCap(caps, kernelType, p.protocol);

    return Boolean(
      cap?.transports.some(
        (t) => t.type === p.transport && t.securities.includes(p.security),
      ),
    );
  });
}

export function emptyForm(
  caps: KernelCapabilitiesApiData | null,
  nodeId = "",
): InboundForm {
  return {
    nodeId,
    kernelType: "xray",
    name: "",
    protocol: "vless",
    listen: "::",
    port: "",
    uuid: "",
    flowVision: true,
    password: "",
    method: caps?.defaults.ssMethod ?? "2022-blake3-aes-128-gcm",
    ssSubscriptionUsers: false,
    snellVersion: "",
    snellMode: "",
    snellReuse: false,
    snellUserkey: "",
    masquerade: "",
    obfsPassword: "",
    obfsType: "salamander",
    geckoMinPacketSize: "",
    geckoMaxPacketSize: "",
    portHopping: "",
    username: "",
    alterId: "",
    cipher: "",
    vmessGlobalPadding: false,
    vmessAuthenticatedLength: false,
    hy2Up: "",
    hy2Down: "",
    hy2IgnoreClientBandwidth: false,
    hy2BbrProfile: "",
    hy2HopInterval: "",
    tuicAuthTimeout: "",
    tuicZeroRtt: false,
    tuicHeartbeat: "",
    tuicUdpOverStream: false,
    naiveQuic: false,
    naiveUdpOverTcp: false,
    congestionControl: "",
    extraHeaders: "",
    insecureConcurrency: "",
    vlessEnc: false,
    decryption: "",
    vlessPacketEncoding: "",
    vlessSupportX25519Mlkem768: false,
    vlessUdp: true,
    ssUdp: true,
    ssUdpOverTcp: false,
    ssUdpOverTcpVersion: "",
    ssMultiplex: false,
    ssTcpFastOpen: false,
    wgPrivateKey: "",
    wgPeerPrivateKey: "",
    wgPeerAddress: "",
    wgMtu: "",
    wgPreSharedKey: "",
    wgReserved: "",
    wgKeepalive: "",
    wgDns: "",
    wgAllowedIps: "",
    mieruMtu: "",
    mieruPortRange: "",
    mieruTrafficPattern: "",
    mieruDnsStrategy: "",
    mieruListen: "",
    mieruMultiplexing: "MULTIPLEXING_LOW",
    mieruHandshakeMode: "HANDSHAKE_STANDARD",
    paddingScheme: "",
    idleSessionCheckInterval: "",
    idleSessionTimeout: "",
    minIdleSession: "",
    transportType: "tcp",
    path: "",
    host: "",
    wsHeaders: "",
    wsMaxEarlyData: "",
    serviceName: "",
    grpcAuthority: "",
    grpcMultiMode: false,
    xhttpMode: "auto",
    securityType: "reality",
    sni: caps?.defaults.realitySni ?? "",
    alpn: "",
    fingerprint: caps?.defaults.fingerprint ?? "chrome",
    certFingerprint: "",
    certMode: "self",
    certFile: "",
    keyFile: "",
    realityDest: "",
    realityPrivateKey: "",
    realityShortIds: "",
    realityMinClientVer: "",
    realityXver: "0",
    shadowTlsPassword: "",
    shadowTlsVersion: "",
    shadowTlsHandshakeHost: "",
    shadowTlsFingerprint: "",
    acmeEmail: "",
    acmeDns: "",
    acmeDnsKey: "",
    acmeDnsSecret: "",
    acmeDnsSet: false,
    shareAddressMode: "auto",
    shareHost: "",
    sharePort: "",
    remark: "",
    extra: "",
    relayOnly: false,
    acceptProxyProtocol: false,
    relayWhitelist: false,
    whitelistExtra: "",
    rateUpMbps: "",
    rateDownMbps: "",
    outboundId: "",
    outboundIpStrategy: "auto",
    splitRules: [],
    enabled: true,
  };
}

/** A name still holding a template or protocol label was filled in by us. */
export function isAutoName(name: string): boolean {
  const n = name.trim();

  return (
    n === "" ||
    PRESETS.some((p) => p.label === n) ||
    Object.values(PROTOCOL_LABELS).includes(n)
  );
}

export function applyPreset(
  form: InboundForm,
  preset: Preset,
  caps: KernelCapabilitiesApiData | null,
): InboundForm {
  const realitySni = caps?.defaults.realitySni ?? "";
  // A borrowed public site (Reality / ShadowTLS) must not leak into a TLS
  // SNI and vice versa; QUIC/AnyTLS fall back to the server default.
  const borrowed = (t: string) => t === "reality" || t === "shadowtls";
  let sni = form.sni;

  if (borrowed(preset.security)) {
    sni = borrowed(form.securityType) && form.sni ? form.sni : realitySni;
  } else if (borrowed(form.securityType)) {
    sni = "";
  }

  // A Shadowsocks template must not resurrect the removed "none"
  // method (or an empty one) left over from an earlier selection.
  const methodReset =
    preset.protocol === "shadowsocks" &&
    (!form.method || form.method === "none");
  const method = methodReset
    ? (caps?.defaults.ssMethod ?? "2022-blake3-aes-128-gcm")
    : form.method;

  return {
    ...form,
    protocol: preset.protocol,
    method,
    password: methodReset ? "" : form.password,
    ssSubscriptionUsers:
      ssSubscriptionUsersAllowed({
        ...form,
        protocol: preset.protocol,
        method,
      }) && form.ssSubscriptionUsers,
    transportType: preset.transport,
    securityType: preset.security,
    // QUIC protocols negotiate their own ALPN (h3); a leftover
    // "h2,http/1.1" from a TCP/TLS template must not ride along.
    alpn:
      preset.protocol === "hysteria2" || preset.protocol === "tuic"
        ? ""
        : form.alpn,
    // QUIC (and Naïve) clients take no uTLS fingerprint; a leftover
    // "chrome" must not ride along into the payload.
    fingerprint:
      preset.protocol === "hysteria2" ||
      preset.protocol === "tuic" ||
      preset.protocol === "naive"
        ? ""
        : form.fingerprint,
    flowVision: Boolean(preset.vision),
    vlessEnc: Boolean(preset.vlessEnc),
    sni,
    certMode:
      preset.certMode ?? (form.certMode === "acme" ? "self" : form.certMode),
    name: isAutoName(form.name) ? preset.label : form.name,
  };
}

/** First present alias of a settings key, as a string ("" when absent). */
function settingStr(settings: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = settings[k];

    if (typeof v === "string" && v.trim()) return v.trim();
    if (typeof v === "number") return String(v);
  }

  return "";
}

function settingBool(
  settings: Record<string, unknown>,
  keys: string[],
): boolean {
  for (const k of keys) {
    const v = settings[k];

    if (typeof v === "boolean") return v;
    if (v === 1 || v === "1" || v === "true") return true;
    if (v === 0 || v === "0" || v === "false") return false;
  }

  return false;
}

/** Stored extraHeaders (object, "Name: value" lines, or line array) as text. */
export function extraHeadersText(v: unknown): string {
  if (!v) return "";
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.map(String).join("\n");
  if (typeof v === "object") {
    return Object.entries(v as Record<string, unknown>)
      .map(([k, val]) => `${k}: ${String(val)}`)
      .join("\n");
  }

  return "";
}

/**
 * "Name: value" lines as a header map; null when a line has no colon,
 * undefined when blank (clears the stored value).
 */
export function parseExtraHeaders(
  text: string,
): Record<string, string> | null | undefined {
  const out: Record<string, string> = {};

  for (const raw of text.split("\n")) {
    const line = raw.trim();

    if (!line) continue;
    const idx = line.indexOf(":");

    if (idx <= 0) return null;
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }

  return Object.keys(out).length ? out : undefined;
}

/** Stored list setting (array or comma string) as comma text. */
function settingListText(v: unknown): string {
  if (Array.isArray(v)) return v.map(String).join(",");
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);

  return "";
}

export function formFromItem(item: InboundApiItem): InboundForm {
  // Imported Hysteria2 nodes may carry obfs as an object instead of
  // the canonical obfsType/obfsPassword/obfs*PacketSize fields.
  const obfsObj =
    item.settings.obfs && typeof item.settings.obfs === "object"
      ? (item.settings.obfs as Record<string, unknown>)
      : {};
  const obfsObjStr = (k: string) =>
    typeof obfsObj[k] === "string" || typeof obfsObj[k] === "number"
      ? String(obfsObj[k])
      : "";

  return {
    id: item.id,
    nodeId: String(item.nodeId),
    kernelType: item.kernelType,
    name: item.name,
    protocol: item.protocol,
    listen: item.listen,
    port: String(item.port),
    uuid: item.settings.uuid ?? "",
    flowVision: Boolean(item.settings.flow),
    password: item.settings.password ?? "",
    method: item.settings.method ?? "",
    // Absent flag = pre-switch inbound: SS-2022 multi-user was on,
    // legacy methods shared. Mirror the backend default so editing
    // does not silently flip the behaviour.
    ssSubscriptionUsers:
      item.settings.ssSubscriptionUsers ??
      (item.settings.method ?? "").startsWith("2022-"),
    snellVersion: item.settings.snellVersion
      ? String(item.settings.snellVersion)
      : "",
    snellMode: item.settings.snellMode ?? "",
    snellReuse: settingBool(item.settings, ["reuse"]),
    snellUserkey: settingStr(item.settings, ["userkey", "userKey"]),
    masquerade: item.settings.masquerade ?? "",
    obfsPassword:
      item.settings.obfsPassword ||
      settingStr(item.settings, ["obfs-password"]) ||
      obfsObjStr("password"),
    obfsType:
      settingStr(item.settings, ["obfsType", "obfs_type", "obfs"]) ||
      obfsObjStr("type") ||
      "salamander",
    geckoMinPacketSize:
      settingStr(item.settings, [
        "obfsMinPacketSize",
        "geckoMinPacketSize",
        "gecko_min_packet_size",
        "minPacketSize",
      ]) || obfsObjStr("min_packet_size"),
    geckoMaxPacketSize:
      settingStr(item.settings, [
        "obfsMaxPacketSize",
        "geckoMaxPacketSize",
        "gecko_max_packet_size",
        "maxPacketSize",
      ]) || obfsObjStr("max_packet_size"),
    portHopping: item.settings.portHopping ?? "",
    username: item.settings.username ?? "",
    alterId: settingStr(item.settings, ["alterId", "aid"]),
    cipher: settingStr(item.settings, ["cipher", "security"]),
    vmessGlobalPadding: settingBool(item.settings, [
      "globalPadding",
      "global_padding",
    ]),
    vmessAuthenticatedLength: settingBool(item.settings, [
      "authenticatedLength",
      "authenticated_length",
    ]),
    hy2Up: settingStr(item.settings, ["up"]),
    hy2Down: settingStr(item.settings, ["down"]),
    hy2IgnoreClientBandwidth: settingBool(item.settings, [
      "ignoreClientBandwidth",
      "ignore_client_bandwidth",
    ]),
    hy2BbrProfile: settingStr(item.settings, ["bbrProfile", "bbr_profile"]),
    hy2HopInterval: settingStr(item.settings, ["hopInterval", "hop_interval"]),
    tuicAuthTimeout: settingStr(item.settings, ["authTimeout", "auth_timeout"]),
    tuicZeroRtt: settingBool(item.settings, [
      "zeroRtt",
      "zero_rtt",
      "reduceRtt",
      "reduce-rtt",
    ]),
    tuicHeartbeat: settingStr(item.settings, ["heartbeat"]),
    tuicUdpOverStream: settingBool(item.settings, [
      "udpOverStream",
      "udp_over_stream",
    ]),
    naiveQuic: settingBool(item.settings, ["quic"]),
    naiveUdpOverTcp: settingBool(item.settings, ["udpOverTcp", "udp-over-tcp"]),
    congestionControl: settingStr(item.settings, [
      "congestionControl",
      "congestion_control",
      "congestion",
    ]),
    extraHeaders: extraHeadersText(
      item.settings.extraHeaders ?? item.settings["extra_headers"],
    ),
    insecureConcurrency: settingStr(item.settings, [
      "insecureConcurrency",
      "insecure_concurrency",
    ]),
    vlessEnc: Boolean(item.settings.decryption),
    decryption: item.settings.decryption ?? "",
    vlessPacketEncoding: item.settings.packetEncoding ?? "",
    vlessSupportX25519Mlkem768: Boolean(item.settings.supportX25519Mlkem768),
    vlessUdp: item.settings.udp ?? true,
    ssUdp: item.settings.udp ?? true,
    ssUdpOverTcp: Boolean(item.settings.udpOverTcp),
    ssUdpOverTcpVersion: item.settings.udpOverTcpVersion
      ? String(item.settings.udpOverTcpVersion)
      : "",
    ssMultiplex: Boolean(item.settings.multiplex),
    ssTcpFastOpen: Boolean(item.settings.tcpFastOpen),
    wgPrivateKey: item.settings.privateKey ?? "",
    wgPeerPrivateKey: item.settings.peerPrivateKey ?? "",
    wgPeerAddress: item.settings.peerAddress ?? "",
    wgMtu:
      item.protocol === "wireguard" && item.settings.mtu
        ? String(item.settings.mtu)
        : "",
    mieruMtu:
      item.protocol === "mieru" && item.settings.mtu
        ? String(item.settings.mtu)
        : "",
    wgPreSharedKey: settingStr(item.settings, [
      "preSharedKey",
      "presharedKey",
      "pre_shared_key",
    ]),
    wgReserved: settingListText(item.settings.reserved),
    wgKeepalive: settingStr(item.settings, [
      "keepalive",
      "persistentKeepalive",
      "persistent-keepalive",
    ]),
    wgDns: settingListText(item.settings.dns),
    wgAllowedIps: settingListText(
      item.settings.allowedIps ?? item.settings.allowed_ips,
    ),
    mieruPortRange: settingStr(item.settings, ["portRange", "port-range"]),
    mieruTrafficPattern: settingStr(item.settings, [
      "trafficPattern",
      "traffic-pattern",
    ]),
    mieruDnsStrategy: settingStr(item.settings, [
      "dnsStrategy",
      "dns_strategy",
      "dns-strategy",
    ]),
    mieruListen: settingStr(item.settings, ["listen"]),
    mieruMultiplexing: item.settings.mieruMultiplexing || "MULTIPLEXING_LOW",
    mieruHandshakeMode:
      item.settings.mieruHandshakeMode || "HANDSHAKE_STANDARD",
    paddingScheme: (item.settings.paddingScheme ?? []).join("\n"),
    idleSessionCheckInterval: item.settings.idleSessionCheckInterval
      ? String(item.settings.idleSessionCheckInterval)
      : "",
    idleSessionTimeout: item.settings.idleSessionTimeout
      ? String(item.settings.idleSessionTimeout)
      : "",
    minIdleSession:
      item.settings.minIdleSession !== undefined
        ? String(item.settings.minIdleSession)
        : "",
    transportType: item.transport.type || "tcp",
    path: item.transport.path ?? "",
    host: item.transport.host ?? "",
    wsHeaders: extraHeadersText(item.transport.headers),
    wsMaxEarlyData:
      item.transport.maxEarlyData !== undefined &&
      item.transport.maxEarlyData !== null
        ? String(item.transport.maxEarlyData)
        : "",
    serviceName: item.transport.serviceName ?? "",
    grpcAuthority:
      typeof item.transport.authority === "string"
        ? item.transport.authority
        : "",
    grpcMultiMode: item.transport.multiMode === true,
    xhttpMode: item.transport.mode || "auto",
    securityType: item.security.type || "none",
    sni: item.security.sni ?? "",
    // QUIC protocols negotiate h3 themselves; a stored h2/http1.1
    // leftover is dropped on the next save, not shown or resent.
    alpn:
      item.protocol === "hysteria2" || item.protocol === "tuic"
        ? ""
        : (item.security.alpn ?? []).join(","),
    // QUIC (and Naïve) take no uTLS fingerprint; a stored leftover is
    // dropped on the next save, not shown or resent.
    fingerprint:
      item.protocol === "hysteria2" ||
      item.protocol === "tuic" ||
      item.protocol === "naive"
        ? ""
        : (item.security.fingerprint ?? ""),
    certFingerprint:
      item.security.certFingerprint ||
      (typeof item.security.pinSHA256 === "string"
        ? item.security.pinSHA256
        : ""),
    certMode: item.security.certMode || "self",
    certFile: item.security.certFile ?? "",
    keyFile: item.security.keyFile ?? "",
    realityDest: item.security.realityDest ?? "",
    realityPrivateKey: item.security.realityPrivateKey ?? "",
    realityShortIds: (item.security.realityShortIds ?? []).join(","),
    realityMinClientVer: item.security.realityMinClientVer ?? "",
    realityXver: String(item.security.realityXver ?? 0),
    shadowTlsPassword: item.security.shadowTlsPassword ?? "",
    shadowTlsVersion: item.security.shadowTlsVersion
      ? String(item.security.shadowTlsVersion)
      : "",
    shadowTlsHandshakeHost: item.security.shadowTlsHandshakeHost ?? "",
    shadowTlsFingerprint: item.security.shadowTlsFingerprint ?? "",
    acmeEmail: item.security.acmeEmail ?? "",
    acmeDns: item.security.acmeDns ?? "",
    acmeDnsKey: "",
    acmeDnsSecret: "",
    acmeDnsSet: Boolean(item.security.acmeDnsSet),
    shareAddressMode:
      item.shareAddressMode ?? (item.shareHost ? "custom" : "auto"),
    shareHost: item.shareHost,
    sharePort: item.sharePort ? String(item.sharePort) : "",
    remark: item.remark,
    extra: item.extra,
    relayOnly: item.relayOnly,
    acceptProxyProtocol: item.acceptProxyProtocol,
    relayWhitelist: item.relayWhitelist,
    whitelistExtra: item.whitelistExtra,
    rateUpMbps: item.rateUpMbps ? String(item.rateUpMbps) : "",
    rateDownMbps: item.rateDownMbps ? String(item.rateDownMbps) : "",
    outboundId: item.outboundId ? String(item.outboundId) : "",
    outboundIpStrategy: item.outboundIpStrategy || "auto",
    splitRules: splitFormFromItem(item),
    enabled: item.enabled,
    preservedProtocol: item.protocol,
    preservedSettings: { ...item.settings },
    preservedSecurity: { ...item.security },
    preservedTransport: { ...item.transport },
  };
}

/** An inbound's 分流 rules as edited. */
export function splitFormFromItem(item: InboundApiItem): SplitRuleForm[] {
  return (item.splitRules ?? []).map((r) => ({
    categories: r.categories ?? [],
    domains: (r.domains ?? []).join(", "),
    ips: (r.ips ?? []).join(", "),
    action: r.action,
    outboundId: r.outboundId ? String(r.outboundId) : "",
  }));
}

export function splitPayload(
  rules: SplitRuleForm[],
): InboundMutationPayload["splitRules"] {
  return rules.map((r) => ({
    categories: r.categories,
    domains: splitList(r.domains),
    ips: splitList(r.ips),
    action: r.action,
    outboundId: r.action === "proxy" ? Number(r.outboundId) || 0 : undefined,
  }));
}

export const uuidProtocols = ["vless", "vmess", "tuic"];
/**
 * Protocols whose inbound carries a shared password. NaïveProxy and
 * Mieru authenticate per-subscription labels generated by the panel,
 * so a settings username/password there would be a dead field: the
 * form neither shows nor sends one (a stored leftover is dropped on
 * save, since both keys are modeled).
 */
export const passwordProtocols = [
  "trojan",
  "shadowsocks",
  "hysteria2",
  "tuic",
  "anytls",
  "snell",
  "socks",
  "http",
];

/** Protocols with a username next to the password. */
export const usernameProtocols = ["socks", "http"];

/** TLS on these protocols defaults its SNI server-side, so it is optional. */
export const sniOptionalProtocols = ["hysteria2", "tuic", "anytls"];

/** Congestion control choices per protocol ("" = default). */
export const CONGESTION_CONTROLS: Record<string, string[]> = {
  tuic: ["bbr", "cubic", "new_reno"],
  naive: ["bbr", "cubic", "reno"],
};

/**
 * Protocols a source kernel can dial as a chain/分流 target outbound.
 * Mirrors the backend chain renderer: snell/mieru/wireguard can never
 * be dialed, and xray cannot dial the QUIC/AnyTLS/Naïve targets.
 * Source kernels other than xray/singbox cannot chain at all.
 */
export const CHAIN_TARGET_PROTOCOLS: Record<string, string[]> = {
  xray: ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"],
  singbox: [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "hysteria2",
    "tuic",
    "anytls",
    "naive",
  ],
};

export function chainTargetSupported(
  sourceKernelType: string,
  targetProtocol: string,
): boolean {
  return (CHAIN_TARGET_PROTOCOLS[sourceKernelType] ?? []).includes(
    targetProtocol,
  );
}

function splitList(v: string): string[] {
  return v
    .split(/[,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function visionAllowed(form: InboundForm): boolean {
  return (
    form.protocol === "vless" &&
    form.transportType === "tcp" &&
    (form.securityType !== "none" || (vlessEncAllowed(form) && form.vlessEnc))
  );
}

/** VLESS Encryption is an Xray feature. */
export function vlessEncAllowed(form: InboundForm): boolean {
  return form.protocol === "vless" && form.kernelType === "xray";
}

/**
 * Per-subscription Shadowsocks users: Xray serves them for every AEAD
 * method (legacy ones carry the subscription password itself, 2022
 * ones a derived user PSK); sing-box only renders users for SS-2022
 * methods, its legacy methods stay shared-password. "none" is not an
 * option on either kernel.
 */
export function ssSubscriptionUsersAllowed(
  form: Pick<InboundForm, "kernelType" | "protocol" | "method">,
): boolean {
  if (form.protocol !== "shadowsocks") return false;
  if (form.kernelType === "singbox") return isSS2022Method(form.method);
  if (form.kernelType === "xray") {
    return (
      SS_LEGACY_METHODS.includes(form.method) || isSS2022Method(form.method)
    );
  }

  return false;
}

/**
 * Keys the form models in settings/security/transport (plus their
 * stored aliases). A modeled key absent from the payload was cleared
 * by the user (or does not apply to the chosen protocol), so the
 * preserved copy must not resurrect it; every other preserved key
 * rides along verbatim. Derived keys (public halves, the VLESS
 * Encryption client string, list-only markers) are never carried
 * back — the backend re-derives or preserves them itself, and a
 * stale copy would mismatch a changed private key.
 */
const MODELED_SETTINGS_KEYS = new Set([
  "uuid",
  "flow",
  "password",
  "method",
  "ssSubscriptionUsers",
  "snellVersion",
  "snellMode",
  "masquerade",
  "obfsPassword",
  "obfsType",
  "obfsMinPacketSize",
  "obfsMaxPacketSize",
  "geckoMinPacketSize",
  "geckoMaxPacketSize",
  "portHopping",
  "username",
  "alterId",
  "cipher",
  "decryption",
  "packetEncoding",
  "supportX25519Mlkem768",
  "udp",
  "udpOverTcp",
  "udpOverTcpVersion",
  "multiplex",
  "tcpFastOpen",
  "privateKey",
  "peerPrivateKey",
  "peerAddress",
  "mtu",
  "mieruMultiplexing",
  "mieruHandshakeMode",
  "paddingScheme",
  "idleSessionCheckInterval",
  "idleSessionTimeout",
  "minIdleSession",
  "quic",
  "congestionControl",
  "extraHeaders",
  "insecureConcurrency",
  "reuse",
  "userkey",
  "globalPadding",
  "authenticatedLength",
  "up",
  "down",
  "ignoreClientBandwidth",
  "bbrProfile",
  "hopInterval",
  "authTimeout",
  "zeroRtt",
  "heartbeat",
  "udpOverStream",
  "portRange",
  "trafficPattern",
  "dnsStrategy",
  "listen",
  "preSharedKey",
  "reserved",
  "keepalive",
  "dns",
  "allowedIps",
  // Stored aliases of the modeled keys above.
  "aid",
  "security",
  "obfs",
  "obfs_type",
  "gecko_min_packet_size",
  "gecko_max_packet_size",
  "minPacketSize",
  "maxPacketSize",
  "congestion",
  "congestion_control",
  "extra_headers",
  "insecure_concurrency",
  "udp-over-tcp",
  "udp_over_tcp",
  "userKey",
  "global_padding",
  "authenticated_length",
  "ignore_client_bandwidth",
  "bbr_profile",
  "hop_interval",
  "auth_timeout",
  "zero_rtt",
  "reduceRtt",
  "reduce-rtt",
  "udp_over_stream",
  "port-range",
  "traffic-pattern",
  "dns_strategy",
  "dns-strategy",
  "presharedKey",
  "pre_shared_key",
  "persistentKeepalive",
  "persistent-keepalive",
  "allowed_ips",
  "allowedIPs",
]);
const DERIVED_SETTINGS_KEYS = new Set([
  "publicKey",
  "peerPublicKey",
  "encryption",
]);
const MODELED_SECURITY_KEYS = new Set([
  "type",
  "sni",
  "alpn",
  "fingerprint",
  "certFingerprint",
  "certMode",
  "certFile",
  "keyFile",
  "realityDest",
  "realityPrivateKey",
  "realityShortIds",
  "realityMinClientVer",
  "realityXver",
  "shadowTlsPassword",
  "shadowTlsVersion",
  "shadowTlsHandshakeHost",
  "shadowTlsFingerprint",
  "acmeEmail",
  "acmeDns",
  "acmeDnsKey",
  "acmeDnsSecret",
  // Stored aliases of the modeled keys above.
  "serverName",
  "pinSHA256",
]);
const DERIVED_SECURITY_KEYS = new Set(["realityPublicKey", "acmeDnsSet"]);
const MODELED_TRANSPORT_KEYS = new Set([
  "type",
  "path",
  "host",
  "headers",
  "maxEarlyData",
  "serviceName",
  "authority",
  "multiMode",
  "mode",
  // Stored aliases of the modeled keys above.
  "max_early_data",
  "max-early-data",
  "multi_mode",
]);

function mergePreserved<T extends Record<string, unknown>>(
  preserved: Record<string, unknown> | undefined,
  modeled: T,
  modeledKeys: Set<string>,
  derivedKeys: Set<string>,
): T {
  const out: Record<string, unknown> = {};

  for (const [k, v] of Object.entries(preserved ?? {})) {
    if (modeledKeys.has(k) || derivedKeys.has(k)) continue;
    if (v === undefined || v === null) continue;
    out[k] = v;
  }
  for (const [k, v] of Object.entries(modeled)) {
    if (v !== undefined) out[k] = v;
  }

  return out as T;
}

export function toPayload(form: InboundForm): InboundMutationPayload {
  const usesUUID = uuidProtocols.includes(form.protocol);
  const ssSubscriptionUsers =
    ssSubscriptionUsersAllowed(form) && form.ssSubscriptionUsers;
  // Always send the password: for SS-2022 it is the serverPSK (the
  // per-subscription user PSKs are derived from it), and omitting it
  // would make the backend generate a fresh one on every save.
  const usesPassword = passwordProtocols.includes(form.protocol);

  return {
    id: form.id,
    nodeId: form.nodeId ? Number(form.nodeId) : undefined,
    kernelType: form.kernelType,
    name: form.name.trim(),
    protocol: form.protocol,
    listen: form.listen.trim(),
    port: form.port.trim() ? Number(form.port) : 0,
    // Merge the stored settings under the modeled fields: unmodeled
    // keys survive, modeled keys the form cleared stay cleared. A
    // protocol change starts from modeled fields only — the old
    // protocol's unmodeled keys (e.g. fallbacks) do not apply.
    settings: mergePreserved(
      form.preservedProtocol === form.protocol
        ? form.preservedSettings
        : undefined,
      {
        uuid: usesUUID ? form.uuid.trim() : undefined,
        flow:
          visionAllowed(form) && form.flowVision
            ? "xtls-rprx-vision"
            : undefined,
        password: usesPassword ? form.password.trim() : undefined,
        method: form.protocol === "shadowsocks" ? form.method : undefined,
        // Explicit false matters: it turns per-subscription users off
        // (shared password). Absent would mean the legacy default, so
        // send it for every Shadowsocks inbound, supported or not.
        ssSubscriptionUsers:
          form.protocol === "shadowsocks" ? ssSubscriptionUsers : undefined,
        snellVersion:
          form.protocol === "snell" && form.snellVersion
            ? Number(form.snellVersion)
            : undefined,
        snellMode:
          form.protocol === "snell" && form.snellVersion === "6"
            ? form.snellMode || undefined
            : undefined,
        masquerade:
          form.protocol === "hysteria2" ? form.masquerade.trim() : undefined,
        obfsPassword:
          form.protocol === "hysteria2"
            ? form.obfsPassword.trim() || undefined
            : undefined,
        portHopping:
          form.protocol === "hysteria2"
            ? form.portHopping.trim() || undefined
            : undefined,
        username: usernameProtocols.includes(form.protocol)
          ? form.username.trim() || undefined
          : undefined,
        decryption:
          vlessEncAllowed(form) && form.vlessEnc
            ? form.decryption || "auto"
            : undefined,
        packetEncoding:
          form.protocol === "vless"
            ? form.vlessPacketEncoding || undefined
            : undefined,
        supportX25519Mlkem768:
          form.protocol === "vless"
            ? form.vlessSupportX25519Mlkem768
            : undefined,
        udp:
          form.protocol === "vless"
            ? form.vlessUdp
            : form.protocol === "shadowsocks"
              ? form.ssUdp
              : undefined,
        udpOverTcp:
          form.protocol === "shadowsocks"
            ? form.ssUdpOverTcp
            : form.protocol === "naive"
              ? form.naiveUdpOverTcp
              : undefined,
        udpOverTcpVersion:
          form.protocol === "shadowsocks" &&
          form.ssUdpOverTcp &&
          form.ssUdpOverTcpVersion
            ? Number(form.ssUdpOverTcpVersion)
            : undefined,
        multiplex:
          form.protocol === "shadowsocks" ? form.ssMultiplex : undefined,
        tcpFastOpen:
          form.protocol === "shadowsocks" ? form.ssTcpFastOpen : undefined,
        privateKey:
          form.protocol === "wireguard"
            ? form.wgPrivateKey || undefined
            : undefined,
        peerPrivateKey:
          form.protocol === "wireguard"
            ? form.wgPeerPrivateKey || undefined
            : undefined,
        peerAddress:
          form.protocol === "wireguard"
            ? form.wgPeerAddress.trim() || undefined
            : undefined,
        mtu:
          form.protocol === "wireguard" && form.wgMtu.trim()
            ? Number(form.wgMtu)
            : form.protocol === "mieru" && form.mieruMtu.trim()
              ? Number(form.mieruMtu)
              : undefined,
        mieruMultiplexing:
          form.protocol === "mieru"
            ? form.mieruMultiplexing || undefined
            : undefined,
        mieruHandshakeMode:
          form.protocol === "mieru"
            ? form.mieruHandshakeMode || undefined
            : undefined,
        paddingScheme:
          form.protocol === "anytls" && form.paddingScheme.trim()
            ? form.paddingScheme
                .split("\n")
                .map((l) => l.trim())
                .filter(Boolean)
            : undefined,
        idleSessionCheckInterval:
          form.protocol === "anytls" && form.idleSessionCheckInterval.trim()
            ? Number(form.idleSessionCheckInterval)
            : undefined,
        idleSessionTimeout:
          form.protocol === "anytls" && form.idleSessionTimeout.trim()
            ? Number(form.idleSessionTimeout)
            : undefined,
        minIdleSession:
          form.protocol === "anytls" && form.minIdleSession.trim()
            ? Number(form.minIdleSession)
            : undefined,
        alterId:
          form.protocol === "vmess" && form.alterId.trim()
            ? Number(form.alterId)
            : undefined,
        cipher:
          form.protocol === "vmess" ? form.cipher || undefined : undefined,
        obfsType:
          form.protocol === "hysteria2" && form.obfsPassword.trim()
            ? form.obfsType || "salamander"
            : undefined,
        obfsMinPacketSize:
          form.protocol === "hysteria2" &&
          form.obfsType === "gecko" &&
          form.obfsPassword.trim() &&
          form.geckoMinPacketSize.trim()
            ? Number(form.geckoMinPacketSize)
            : undefined,
        obfsMaxPacketSize:
          form.protocol === "hysteria2" &&
          form.obfsType === "gecko" &&
          form.obfsPassword.trim() &&
          form.geckoMaxPacketSize.trim()
            ? Number(form.geckoMaxPacketSize)
            : undefined,
        // Explicit booleans for NaïveProxy so turning a switch off
        // clears a stored true instead of leaving it to preservation.
        quic: form.protocol === "naive" ? form.naiveQuic : undefined,
        congestionControl:
          form.protocol === "naive" || form.protocol === "tuic"
            ? form.congestionControl || undefined
            : undefined,
        extraHeaders:
          form.protocol === "naive"
            ? (parseExtraHeaders(form.extraHeaders) ?? undefined)
            : undefined,
        insecureConcurrency:
          form.protocol === "naive" && form.insecureConcurrency.trim()
            ? Number(form.insecureConcurrency)
            : undefined,
        // Explicit booleans below so turning a switch off clears a
        // stored true instead of leaving it to preservation.
        reuse: form.protocol === "snell" ? form.snellReuse : undefined,
        userkey:
          form.protocol === "snell"
            ? form.snellUserkey.trim() || undefined
            : undefined,
        globalPadding:
          form.protocol === "vmess" ? form.vmessGlobalPadding : undefined,
        authenticatedLength:
          form.protocol === "vmess" ? form.vmessAuthenticatedLength : undefined,
        up:
          form.protocol === "hysteria2"
            ? form.hy2Up.trim() || undefined
            : undefined,
        down:
          form.protocol === "hysteria2"
            ? form.hy2Down.trim() || undefined
            : undefined,
        ignoreClientBandwidth:
          form.protocol === "hysteria2"
            ? form.hy2IgnoreClientBandwidth
            : undefined,
        bbrProfile:
          form.protocol === "hysteria2"
            ? form.hy2BbrProfile || undefined
            : undefined,
        hopInterval:
          form.protocol === "hysteria2"
            ? form.hy2HopInterval.trim() || undefined
            : undefined,
        authTimeout:
          form.protocol === "tuic" && form.tuicAuthTimeout.trim()
            ? Number(form.tuicAuthTimeout)
            : undefined,
        zeroRtt: form.protocol === "tuic" ? form.tuicZeroRtt : undefined,
        heartbeat:
          form.protocol === "tuic" && form.tuicHeartbeat.trim()
            ? Number(form.tuicHeartbeat)
            : undefined,
        udpOverStream:
          form.protocol === "tuic" ? form.tuicUdpOverStream : undefined,
        portRange:
          form.protocol === "mieru"
            ? form.mieruPortRange.trim() || undefined
            : undefined,
        trafficPattern:
          form.protocol === "mieru"
            ? form.mieruTrafficPattern.trim() || undefined
            : undefined,
        dnsStrategy:
          form.protocol === "mieru"
            ? form.mieruDnsStrategy.trim() || undefined
            : undefined,
        listen:
          form.protocol === "mieru"
            ? form.mieruListen.trim() || undefined
            : undefined,
        preSharedKey:
          form.protocol === "wireguard"
            ? form.wgPreSharedKey.trim() || undefined
            : undefined,
        reserved:
          form.protocol === "wireguard" && form.wgReserved.trim()
            ? splitList(form.wgReserved).map(Number)
            : undefined,
        keepalive:
          form.protocol === "wireguard" && form.wgKeepalive.trim()
            ? Number(form.wgKeepalive)
            : undefined,
        dns:
          form.protocol === "wireguard"
            ? form.wgDns.trim() || undefined
            : undefined,
        allowedIps:
          form.protocol === "wireguard" && form.wgAllowedIps.trim()
            ? splitList(form.wgAllowedIps)
            : undefined,
      },
      MODELED_SETTINGS_KEYS,
      DERIVED_SETTINGS_KEYS,
    ),
    transport: mergePreserved(
      // Unmodeled transport keys only apply to the same transport.
      form.preservedTransport?.type === form.transportType
        ? form.preservedTransport
        : undefined,
      {
        type: form.transportType,
        path: form.path.trim() || undefined,
        host: form.host.trim() || undefined,
        headers:
          form.transportType === "ws"
            ? (parseExtraHeaders(form.wsHeaders) ?? undefined)
            : undefined,
        maxEarlyData:
          form.transportType === "ws" && form.wsMaxEarlyData.trim()
            ? Number(form.wsMaxEarlyData)
            : undefined,
        serviceName: form.serviceName.trim() || undefined,
        authority:
          form.transportType === "grpc"
            ? form.grpcAuthority.trim() || undefined
            : undefined,
        multiMode:
          form.transportType === "grpc" ? form.grpcMultiMode : undefined,
        mode: form.transportType === "xhttp" ? form.xhttpMode : undefined,
      },
      MODELED_TRANSPORT_KEYS,
      new Set(),
    ),
    security: mergePreserved(
      form.preservedSecurity,
      {
        type: form.securityType,
        sni: form.sni.trim() || undefined,
        // Hysteria2/TUIC negotiate h3 themselves; never send a
        // leftover h2,http/1.1 from another protocol's form state.
        alpn:
          form.protocol === "hysteria2" || form.protocol === "tuic"
            ? undefined
            : form.alpn.trim()
              ? splitList(form.alpn)
              : undefined,
        // Sent as-is so an imported fingerprint survives a save even
        // when the VLESS fingerprint field is not on screen — except
        // QUIC/Naïve, which take no uTLS fingerprint at all.
        fingerprint:
          form.protocol === "hysteria2" ||
          form.protocol === "tuic" ||
          form.protocol === "naive"
            ? undefined
            : form.fingerprint.trim() || undefined,
        // Sent for every protocol (all TLS protocols can pin), even
        // when the pin field is off screen.
        certFingerprint: form.certFingerprint.trim() || undefined,
        certMode: form.securityType === "tls" ? form.certMode : undefined,
        // Certificate and key travel as a pair, and only in file
        // mode: a lone leftover path in self/ACME mode must not be
        // stored (the backend rejects an unpaired cert/key).
        certFile:
          form.securityType === "tls" && form.certMode === "file"
            ? form.certFile.trim() || undefined
            : undefined,
        keyFile:
          form.securityType === "tls" && form.certMode === "file"
            ? form.keyFile.trim() || undefined
            : undefined,
        realityDest: form.realityDest.trim() || undefined,
        realityPrivateKey: form.realityPrivateKey.trim() || undefined,
        realityShortIds: form.realityShortIds.trim()
          ? splitList(form.realityShortIds)
          : undefined,
        realityMinClientVer:
          form.securityType === "reality"
            ? form.realityMinClientVer.trim() || undefined
            : undefined,
        realityXver:
          form.securityType === "reality" && form.kernelType === "xray"
            ? Number(form.realityXver) || 0
            : undefined,
        shadowTlsPassword:
          form.securityType === "shadowtls"
            ? form.shadowTlsPassword.trim() || undefined
            : undefined,
        shadowTlsVersion:
          form.securityType === "shadowtls" && form.shadowTlsVersion
            ? Number(form.shadowTlsVersion)
            : undefined,
        shadowTlsHandshakeHost:
          form.securityType === "shadowtls"
            ? form.shadowTlsHandshakeHost.trim() || undefined
            : undefined,
        shadowTlsFingerprint:
          form.securityType === "shadowtls"
            ? form.shadowTlsFingerprint.trim() || undefined
            : undefined,
        ...(form.securityType === "tls" && form.certMode === "acme"
          ? {
              acmeEmail: form.acmeEmail.trim() || undefined,
              // Explicit "" = HTTP validation (clears stored DNS
              // credentials); omitting the field would mean "keep
              // the stored provider" to the backend.
              acmeDns: form.acmeDns,
              // Empty keeps the stored credentials when editing.
              acmeDnsKey: form.acmeDnsKey.trim() || undefined,
              acmeDnsSecret: form.acmeDnsSecret.trim() || undefined,
            }
          : {}),
      },
      MODELED_SECURITY_KEYS,
      DERIVED_SECURITY_KEYS,
    ),
    extra: form.extra.trim(),
    shareAddressMode: form.shareAddressMode,
    shareHost: form.shareAddressMode === "custom" ? form.shareHost.trim() : "",
    sharePort: form.sharePort.trim() ? Number(form.sharePort) : 0,
    remark: form.remark.trim(),
    relayOnly: form.relayOnly || form.acceptProxyProtocol,
    acceptProxyProtocol: form.acceptProxyProtocol,
    relayWhitelist: form.relayWhitelist,
    whitelistExtra: form.relayWhitelist ? form.whitelistExtra.trim() : "",
    rateUpMbps: rateMbps(form.rateUpMbps),
    rateDownMbps: rateMbps(form.rateDownMbps),
    outboundId: Number(form.outboundId) || 0,
    outboundIpStrategy: form.outboundIpStrategy,
    splitRules: splitPayload(form.splitRules),
    enabled: form.enabled,
  };
}

export function protocolCap(
  caps: KernelCapabilitiesApiData | null,
  kernelType: string,
  protocol: string,
): KernelProtocolCap | undefined {
  return caps?.kernels
    .find((k) => k.type === kernelType)
    ?.protocols?.find((p) => p.protocol === protocol);
}

export function describeInbound(item: InboundApiItem): string {
  if (item.importedSummary) return item.importedSummary;
  const parts = [PROTOCOL_LABELS[item.protocol] ?? item.protocol];

  const implicitTransport = [
    "shadowsocks",
    "snell",
    "hysteria2",
    "tuic",
    "anytls",
    "naive",
    "socks",
    "http",
    "wireguard",
  ];

  if (!implicitTransport.includes(item.protocol)) {
    parts.push(TRANSPORT_LABELS[item.transport.type] ?? item.transport.type);
  }
  if (item.protocol === "snell" && item.settings.snellVersion) {
    parts[0] = `Snell v${item.settings.snellVersion}`;
  }
  if (item.security.type && item.security.type !== "none") {
    parts.push(SECURITY_LABELS[item.security.type] ?? item.security.type);
  }
  if (item.settings.decryption) {
    parts.push("Encryption");
  }
  if (item.settings.flow) {
    parts.push("Vision");
  }
  if (item.security.certMode === "acme") {
    parts.push("ACME");
  }
  if (item.settings.obfsPassword) {
    parts.push(item.settings.obfsType === "gecko" ? "Gecko" : "Salamander");
  }
  if (item.settings.portHopping) {
    parts.push("端口跳跃");
  }

  return parts.join(" + ");
}

/** A typed speed limit as whole Mbit/s; blank or invalid is 0 (no limit). */
export function rateMbps(v: string): number {
  const n = Math.round(Number(v.trim()));

  return Number.isFinite(n) && n > 0 ? n : 0;
}
