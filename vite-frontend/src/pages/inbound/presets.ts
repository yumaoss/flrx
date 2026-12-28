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
  httpupgrade: "HTTPUpgrade",
  http: "HTTP (h2)",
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
  /** Exact stored VLESS flow ("" = none); keeps the -udp443 variant
   * (and any unknown value, so it surfaces instead of being
   * silently rewritten to xtls-rprx-vision or cleared). */
  flow: string;
  password: string;
  method: string;
  ssSubscriptionUsers: boolean;
  snellVersion: string;
  snellMode: string;
  /** Snell connection reuse / multi-user userkey; "" leaves defaults. */
  snellReuse: boolean;
  snellUserkey: string;
  /** Snell obfs mode: "" (off) | "http" (v4/v5; v6 has no obfs). */
  snellObfs: string;
  /** Snell obfs handshake Host; "" leaves the client default. */
  snellObfsHost: string;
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
  /** TUIC UDP relay mode: "" (default) | "native" | "quic". */
  tuicUdpRelayMode: string;
  tuicDisableSni: boolean;
  /** NaïveProxy client knobs (settings quic/udpOverTcp/...). */
  naiveQuic: boolean;
  naiveUdpOverTcp: boolean;
  /** TUIC / NaïveProxy congestion control; "" leaves the default. */
  congestionControl: string;
  /** NaïveProxy extra headers, one "Name: value" per line. */
  extraHeaders: string;
  /** NaïveProxy insecure concurrency as typed; "" leaves the default. */
  insecureConcurrency: string;
  /** VLESS Encryption (Xray); both halves keep their stored values. */
  vlessEnc: boolean;
  decryption: string;
  encryption: string;
  /** VLESS/VMess packet encoding; "" leaves the client default. */
  packetEncoding: string;
  vlessSupportX25519Mlkem768: boolean;
  /** UDP relay (settings.udp, default on) for every protocol. */
  udp: boolean;
  /** Shadowsocks UDP-over-TCP / multiplex. */
  ssUdpOverTcp: boolean;
  /** "" leaves the default version. */
  ssUdpOverTcpVersion: string;
  ssMultiplex: boolean;
  /** Multiplex (smux) options; "" / defaults leave the client default. */
  ssMuxProtocol: string;
  ssMuxPadding: boolean;
  ssMuxMaxConnections: string;
  ssMuxMinStreams: string;
  ssMuxMaxStreams: string;
  ssMuxBrutalEnabled: boolean;
  ssMuxBrutalUp: string;
  ssMuxBrutalDown: string;
  /** TCP Fast Open (settings.tcpFastOpen) for every protocol. */
  tcpFastOpen: boolean;
  wgPrivateKey: string;
  wgPeerPrivateKey: string;
  /** Server tunnel address(es) as typed (comma separated CIDRs). */
  wgAddress: string;
  /** Client tunnel address (peerAddress), e.g. 10.66.66.2. */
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
  /**
   * Mieru traffic pattern as typed: a base64 pattern string, or
   * the official object form as JSON text ({"seed":42,...}) when
   * the stored row carries the object; "" leaves unset.
   */
  mieruTrafficPattern: string;
  /** DNS strategy (settings.dnsStrategy) for every protocol. */
  dnsStrategy: string;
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
  /** Skip client certificate verification (security.insecure);
   * self-signed certs imply it server-side regardless. */
  tlsInsecure: boolean;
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
  /** ShadowTLS handshake port as typed; "" leaves the default (443). */
  shadowTlsHandshakePort: string;
  shadowTlsFingerprint: string;
  /** ShadowTLS v3 strict mode (security.shadowTlsStrictMode). */
  shadowTlsStrictMode: boolean;
  /** ShadowTLS v3 wildcard SNI: "" (off) | "authed" | "all". */
  shadowTlsWildcardSni: string;
  /**
   * ShadowTLS per-SNI handshake targets as JSON text
   * ({"sni.example.com":{"server":"cdn.example.com","server_port":443}});
   * "" leaves the single handshake host for every SNI.
   */
  shadowTlsHandshakeForServerName: string;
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
  /** Stored sections that were not JSON objects (malformed JSON
   * string, array, number, ...). Opening must not crash and
   * saving must not silently replace them with the blank form:
   * the modal blocks the save naming these sections. */
  malformedSections?: string[];
  /** Alias spellings carrying different values (or a modeled
   * field with an unusable type): the form shows the first
   * spelling's value, and the modal banners these so the save
   * dropping the other spelling is never silent. */
  aliasConflicts?: string[];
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
    description: "Surge 专用协议（无 ShadowTLS 包装，如需伪装握手用 Shadowsocks + ShadowTLS）",
    protocol: "snell",
    transport: "tcp",
    security: "none",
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
    flow: "xtls-rprx-vision",
    password: "",
    method: caps?.defaults.ssMethod ?? "2022-blake3-aes-128-gcm",
    ssSubscriptionUsers: false,
    snellVersion: "",
    snellMode: "",
    snellReuse: false,
    snellUserkey: "",
    snellObfs: "",
    snellObfsHost: "",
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
    tuicUdpRelayMode: "",
    tuicDisableSni: false,
    naiveQuic: false,
    naiveUdpOverTcp: false,
    congestionControl: "",
    extraHeaders: "",
    insecureConcurrency: "",
    vlessEnc: false,
    decryption: "",
    encryption: "",
    packetEncoding: "",
    // Backend default is true; the form must not send an explicit
    // false the user never chose.
    vlessSupportX25519Mlkem768: true,
    udp: true,
    ssUdpOverTcp: false,
    ssUdpOverTcpVersion: "",
    ssMultiplex: false,
    ssMuxProtocol: "",
    // Backend/client default padding is on; the switch mirrors it.
    ssMuxPadding: true,
    ssMuxMaxConnections: "",
    ssMuxMinStreams: "",
    ssMuxMaxStreams: "",
    ssMuxBrutalEnabled: false,
    ssMuxBrutalUp: "",
    ssMuxBrutalDown: "",
    tcpFastOpen: false,
    wgPrivateKey: "",
    wgPeerPrivateKey: "",
    wgAddress: "",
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
    dnsStrategy: "",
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
    tlsInsecure: false,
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
    shadowTlsHandshakePort: "",
    shadowTlsFingerprint: "",
    shadowTlsStrictMode: false,
    shadowTlsWildcardSni: "",
    shadowTlsHandshakeForServerName: "",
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
    // Only Reality requires a uTLS fingerprint by default; QUIC/Naïve take
    // none, and standard TLS presets (AnyTLS/Trojan/WS-TLS) leave it empty
    // unless explicitly filled so switching away from Reality does not drag
    // "chrome" along invisibly.
    fingerprint:
      preset.protocol === "hysteria2" ||
      preset.protocol === "tuic" ||
      preset.protocol === "naive"
        ? ""
        : preset.security === "reality"
          ? form.fingerprint || (caps?.defaults.fingerprint ?? "chrome")
          : form.securityType === "reality"
            ? ""
            : form.fingerprint,
    flowVision: Boolean(preset.vision),
    flow: preset.vision ? "xtls-rprx-vision" : "",
    vlessEnc: Boolean(preset.vlessEnc),
    acceptProxyProtocol:
      acceptProxyProtocolAllowed({
        kernelType: form.kernelType,
        protocol: preset.protocol,
      }) && form.acceptProxyProtocol,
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

/**
 * Stored Mieru trafficPattern as form text. The backend accepts
 * the base64 pattern string and the official object form
 * ({"seed":42,"unlockAll":true,...}, from API/clash import) under
 * any of the three spellings, first non-empty spelling winning
 * and an empty string/object meaning unset. The object must open
 * as JSON text: reading it through settingStr showed "" and the
 * next save stripped the modeled key, silently deleting the
 * pattern. A non-string/object stock value is shown as JSON too,
 * so saving surfaces the backend's type error instead of
 * silently clearing it.
 */
function trafficPatternText(
  settings: Record<string, unknown>,
  keys: string[],
): string {
  for (const k of keys) {
    const v = settings[k];

    if (v === undefined || v === null) continue;
    if (typeof v === "string") {
      if (v.trim()) return v.trim();
      continue;
    }
    if (
      typeof v === "object" &&
      !Array.isArray(v) &&
      Object.keys(v).length === 0
    )
      continue;

    return JSON.stringify(v);
  }

  return "";
}

/**
 * Form text back to the payload value: JSON object text (the
 * stored object form, possibly edited) parses back to the
 * object; anything else is the base64 pattern string verbatim.
 * Unparseable "{" text stays a string so the backend rejects it
 * visibly (the form validates it first).
 */
export function trafficPatternPayload(
  text: string,
): string | Record<string, unknown> | unknown[] | undefined {
  const t = text.trim();

  if (!t) return undefined;
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      return JSON.parse(t) as Record<string, unknown> | unknown[];
    } catch {
      return t;
    }
  }

  return t;
}

/**
 * A stored boolean in any spelling stock rows carry: bool, 0/1,
 * or a string ("true"/"False"/"yes"/"on"/...). The backend
 * rejects string booleans at save, so reading them here both
 * shows the real switch state and repairs the row on save;
 * reading only exact "true"/"false" flipped "False" to the
 * default. Undefined when absent/unrecognizable.
 */
export function boolValue(v: unknown): boolean | undefined {
  if (typeof v === "boolean") return v;
  if (v === 1) return true;
  if (v === 0) return false;
  if (typeof v === "string") {
    const t = v.trim().toLowerCase();

    if (["true", "1", "yes", "on"].includes(t)) return true;
    if (["false", "0", "no", "off"].includes(t)) return false;
  }

  return undefined;
}

function settingBool(
  settings: Record<string, unknown>,
  keys: string[],
): boolean {
  for (const k of keys) {
    const v = boolValue(settings[k]);

    if (v !== undefined) return v;
  }

  return false;
}

/** Like settingBool, but an absent/unparsable value is `fallback`. */
function settingBoolDefault(
  settings: Record<string, unknown>,
  keys: string[],
  fallback: boolean,
): boolean {
  for (const k of keys) {
    const v = boolValue(settings[k]);

    if (v !== undefined) return v;
  }

  return fallback;
}

/**
 * Stored list setting as joined text. Legacy/imported rows may carry
 * the string form ("h2,http/1.1", a multi-line padding scheme)
 * instead of an array; that must open in the editor, not throw.
 */
function listText(v: unknown, sep: string): string {
  if (Array.isArray(v))
    return v
      .map((x) =>
        x !== null && typeof x === "object" ? JSON.stringify(x) : String(x),
      )
      .join(sep);
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);

  return "";
}

/** Stored extraHeaders (object, "Name: value" lines, or line array) as text. */
export function extraHeadersText(v: unknown): string {
  if (!v) return "";
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.map(String).join("\n");
  if (typeof v === "object") {
    return Object.entries(v as Record<string, unknown>)
      .map(
        ([k, val]) =>
          `${k}: ${val !== null && typeof val === "object" ? JSON.stringify(val) : String(val)}`,
      )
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
    const name = line.slice(0, idx).trim();

    // A case-insensitive duplicate would silently keep only the
    // last value (and the backend rejects it); surface it.
    if (Object.keys(out).some((k) => k.toLowerCase() === name.toLowerCase()))
      return null;
    out[name] = line.slice(idx + 1).trim();
  }

  return Object.keys(out).length ? out : undefined;
}

/** Stored list setting (array or comma string) as comma text. */
function settingListText(v: unknown): string {
  if (Array.isArray(v))
    return v
      .map((x) =>
        x !== null && typeof x === "object" ? JSON.stringify(x) : String(x),
      )
      .join(",");
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);

  return "";
}

/** First non-empty list alias as joined text; canonical key first. */
function firstListText(
  record: Record<string, unknown>,
  keys: string[],
  sep = ",",
): string {
  for (const k of keys) {
    const text = listText(record[k], sep);

    if (text.trim()) return text;
  }

  return "";
}

/**
 * Alias-aware stored value as text, for display/edit sites outside
 * the form: a stock row may carry only an alias spelling (cipher,
 * psk, user, version, ...), and reading the canonical key alone
 * shows blank / saves blank over it. Non-string/number values read
 * as "" instead of throwing on .trim/.join downstream.
 */
export function storedText(
  record: Record<string, unknown>,
  keys: string[],
): string {
  return settingStr(record, keys);
}

/** Alias-aware stored list as comma text (array or string form). */
/** Alias-aware stored boolean with a default for absent values. */
export function storedBoolDefault(
  record: Record<string, unknown>,
  keys: string[],
  fallback: boolean,
): boolean {
  return settingBoolDefault(record, keys, fallback);
}

export function storedListText(
  record: Record<string, unknown>,
  keys: string[],
): string {
  return firstListText(record, keys);
}

function recordOf(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : {};
}

/** First present (non-null) alias value; canonical key first. */
function firstPresent(
  record: Record<string, unknown>,
  keys: string[],
): unknown {
  for (const k of keys) {
    if (record[k] !== undefined && record[k] !== null) return record[k];
  }

  return undefined;
}

/**
 * A switch stored as a bool, a truthy string/number, or an object
 * with `enabled` (sing-box udp_over_tcp / multiplex, mihomo smux).
 * An object carrying options but no `enabled` is the presence
 * form: on, matching the backend `multiplex_enabled`. An empty
 * object is unset: off, and shadows nothing.
 */
function enabledOf(v: unknown): boolean {
  if (v && typeof v === "object") {
    const obj = recordOf(v);
    const explicit = boolValue(obj.enabled);

    if (explicit !== undefined) return explicit;

    return Object.keys(obj).length > 0;
  }

  return settingBool({ v }, ["v"]);
}

/** First alias carrying a non-empty value (empty string/object/array shadows nothing). */
function firstNonEmpty(
  record: Record<string, unknown>,
  keys: string[],
): unknown {
  for (const k of keys) {
    const v = record[k];

    if (v === undefined || v === null) continue;
    if (typeof v === "string" && !v.trim()) continue;
    if (Array.isArray(v) && v.length === 0) continue;
    if (
      typeof v === "object" &&
      !Array.isArray(v) &&
      Object.keys(v as object).length === 0
    )
      continue;

    return v;
  }

  return undefined;
}

/**
 * Seconds as typed, accepting stored duration spellings
 * ("5s" / "1m" / "1h", the backend's setting_duration_secs
 * shapes). Reading only "5s" left a stock "1m" in the field,
 * where validation then blocked the edit save as non-numeric.
 */
function secondsText(v: string): string {
  const m = v.trim().match(/^(\d+)\s*([smh])$/i);

  if (!m) return v;
  const mult =
    m[2].toLowerCase() === "h" ? 3600 : m[2].toLowerCase() === "m" ? 60 : 1;

  return String(Number(m[1]) * mult);
}

/**
 * A stored integer version as canonical text: 6, "6", "06",
 * "6.0" and "v6" are the same stock version; leaving "03" in
 * the form made validation block a legal ShadowTLS v3 row and
 * the Snell v6 mode gate miss. Non-integers pass through so
 * validation can name them.
 */
function intText(v: string): string {
  const m = v.trim().match(/^v?(\d+)(?:\.0+)?$/i);

  return m ? String(Number(m[1])) : v;
}

/** A top-level scalar as form text; objects stay visible as JSON. */
function scalarText(v: unknown): string {
  if (v === undefined || v === null) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);

  return JSON.stringify(v);
}

/**
 * A stored settings/transport/security section as a record.
 * Stock rows may carry it as a JSON string (valid: parse and
 * edit it; malformed: report, never spread the string into
 * index keys or clear it on save), null/absent (empty), or a
 * non-object (array/number/bool: report). `malformed` names
 * the section for the modal's save block.
 */
function sectionRecord(
  v: unknown,
  label: string,
): { record: Record<string, unknown>; malformed?: string } {
  if (v === undefined || v === null) return { record: {} };
  if (typeof v === "object" && !Array.isArray(v))
    return { record: v as Record<string, unknown> };
  if (typeof v === "string") {
    if (!v.trim()) return { record: {} };
    try {
      const parsed: unknown = JSON.parse(v);

      if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
        return { record: parsed as Record<string, unknown> };
    } catch {
      // fall through to malformed
    }
  }

  return { record: {}, malformed: label };
}

/**
 * Stored `extra` as form text: a string verbatim, an object as
 * editable JSON (it round-trips), any other JSON value as its
 * JSON text so validation names it instead of `.trim` throwing
 * on open/save. Null/absent is empty.
 */
function extraText(v: unknown): string {
  if (v === undefined || v === null) return "";
  if (typeof v === "string") return v;

  return JSON.stringify(v, null, 2);
}

/** Lowercased enum text when it is a known spelling, else verbatim. */
function enumText(v: string, known: string[]): string {
  const t = v.trim();
  const lower = t.toLowerCase();

  return known.includes(lower) ? lower : t;
}

/**
 * The single field/alias table per section. Each entry maps the
 * canonical payload key to every stored spelling formFromItem
 * loads for it, in load-precedence order (the canonical key is
 * not always first: WireGuard keepalive mirrors the backend's
 * WG_KEEPALIVE_KEYS order). Everything else derives from this
 * one table, so the tables cannot drift apart:
 * - *_PAYLOAD_KEYS = the table keys; toPayload's modeled objects
 *   are typed Record<keyof typeof *_FIELDS, unknown>, so a field
 *   added here without a payload value (or vice versa) is a
 *   compile error, and presets.test.ts asserts the sendable key
 *   set matches exactly.
 * - *_ALIAS_KEYS = the non-canonical spellings; formFromItem and
 *   the display sites read through fieldKeys(), so an alias added
 *   here is loaded and stripped on save, never one without the
 *   other.
 * - MODELED_*_KEYS = payload ∪ alias: a modeled key absent from
 *   the payload was cleared by the user (or does not apply to the
 *   chosen protocol), so the preserved copy must not resurrect
 *   it; every other preserved key rides along verbatim.
 * A few spellings are shared between fields (psk is both the
 * password alias and a WireGuard PSK alias; cipher/obfs/
 * serverNames/fingerprint are canonical for one field and an
 * alias of another) — derivation dedupes them.
 * Derived keys (public halves, list-only markers) are never
 * carried back — the backend re-derives or preserves them
 * itself, and a stale copy would mismatch a changed private key.
 * The backend mirrors MODELED_* in routes/kernel.rs;
 * presets.test.ts reads that file and fails on any drift either
 * way (the known FE-only gap is listed there until the backend
 * table catches up — a stored alias only the frontend strips
 * resurrects through the backend merge).
 */
export const SETTINGS_FIELDS = {
  uuid: ["uuid"],
  flow: ["flow"],
  password: ["password", "psk"],
  // cipher is the Shadowsocks method alias and the VMess cipher
  // canonical key; the loader only reads it as method for SS.
  method: ["method", "cipher"],
  ssSubscriptionUsers: [
    "ssSubscriptionUsers",
    "ss-subscription-users",
    "ss_subscription_users",
  ],
  snellVersion: ["snellVersion", "version"],
  snellMode: ["snellMode", "mode", "snell-mode", "snell_mode"],
  masquerade: ["masquerade"],
  obfsPassword: [
    "obfsPassword",
    "obfs-password",
    "obfs_password",
    "geckoPassword",
    "gecko-password",
    "gecko_password",
    "salamanderPassword",
    "salamander-password",
    "salamander_password",
  ],
  portHopping: [
    "portHopping",
    "port-hopping",
    "port_hopping",
    "ports",
    "mport",
  ],
  username: ["username", "user"],
  decryption: ["decryption"],
  encryption: ["encryption"],
  packetEncoding: ["packetEncoding", "packet-encoding", "packet_encoding"],
  supportX25519Mlkem768: [
    "supportX25519Mlkem768",
    "support-x25519mlkem768",
    "supportX25519MLKEM768",
    "support_x25519_mlkem768",
  ],
  udp: ["udp"],
  udpOverTcp: ["udpOverTcp", "udp-over-tcp", "udp_over_tcp"],
  udpOverTcpVersion: [
    "udpOverTcpVersion",
    "udp-over-tcp-version",
    "udp_over_tcp_version",
  ],
  multiplex: ["multiplex", "smux"],
  multiplexOpts: ["multiplexOpts", "multiplex-opts", "multiplex_opts"],
  tcpFastOpen: ["tcpFastOpen", "tcp-fast-open", "tfo", "tcp_fast_open"],
  privateKey: ["privateKey", "private-key"],
  peerPrivateKey: ["peerPrivateKey", "peer-private-key"],
  address: ["address", "localAddress", "addresses"],
  peerAddress: ["peerAddress", "peer-address", "peer_address"],
  mtu: ["mtu"],
  mieruMultiplexing: [
    "mieruMultiplexing",
    "multiplexing",
    "mieru-multiplexing",
    "mieru_multiplexing",
  ],
  mieruHandshakeMode: [
    "mieruHandshakeMode",
    "handshakeMode",
    "handshake-mode",
    "mieru-handshake-mode",
    "mieru_handshake_mode",
  ],
  paddingScheme: ["paddingScheme", "padding_scheme"],
  idleSessionCheckInterval: [
    "idleSessionCheckInterval",
    "idle-session-check-interval",
    "idle_session_check_interval",
  ],
  idleSessionTimeout: [
    "idleSessionTimeout",
    "idle-session-timeout",
    "idle_session_timeout",
  ],
  minIdleSession: ["minIdleSession", "min-idle-session", "min_idle_session"],
  alterId: ["alterId", "alter-id", "alter_id", "aid"],
  cipher: ["cipher", "security"],
  // obfs is the Snell obfs canonical key and a Hysteria2 obfsType
  // alias (the object form is read separately in formFromItem).
  obfsType: ["obfsType", "obfs_type", "obfs-type", "obfs"],
  obfsMinPacketSize: [
    "obfsMinPacketSize",
    "geckoMinPacketSize",
    "obfs_min_packet_size",
    "gecko_min_packet_size",
    "minPacketSize",
    "obfs-min-packet-size",
    "gecko-min-packet-size",
    "min-packet-size",
    "min_packet_size",
  ],
  obfsMaxPacketSize: [
    "obfsMaxPacketSize",
    "geckoMaxPacketSize",
    "obfs_max_packet_size",
    "gecko_max_packet_size",
    "maxPacketSize",
    "obfs-max-packet-size",
    "gecko-max-packet-size",
    "max-packet-size",
    "max_packet_size",
  ],
  quic: ["quic"],
  // Backend TUIC_CONGESTION_KEYS order (share.rs, the one
  // congestion table every layer reads).
  congestionControl: [
    "congestionControl",
    "congestion_control",
    "congestion-control",
    "congestion",
    "congestion-controller",
    "congestion_controller",
    "congestionController",
    "quicCongestionControl",
    "quic_congestion_control",
    "quic-congestion-control",
  ],
  extraHeaders: ["extraHeaders", "extra_headers", "extra-headers"],
  insecureConcurrency: [
    "insecureConcurrency",
    "insecure_concurrency",
    "insecure-concurrency",
  ],
  obfs: ["obfs", "obfsMode", "obfs-mode"],
  obfsHost: ["obfsHost", "obfs-host"],
  reuse: ["reuse"],
  userkey: ["userkey", "userKey", "user-key", "user_key"],
  globalPadding: ["globalPadding", "global-padding", "global_padding"],
  authenticatedLength: [
    "authenticatedLength",
    "authenticated-length",
    "authenticated_length",
  ],
  up: [
    "up",
    "upMbps",
    "up_mbps",
    "up-mbps",
    "uploadBandwidth",
    "upload-bandwidth",
    "upload_bandwidth",
  ],
  down: [
    "down",
    "downMbps",
    "down_mbps",
    "down-mbps",
    "downloadBandwidth",
    "download-bandwidth",
    "download_bandwidth",
  ],
  ignoreClientBandwidth: [
    "ignoreClientBandwidth",
    "ignore_client_bandwidth",
    "ignore-client-bandwidth",
  ],
  bbrProfile: ["bbrProfile", "bbr_profile", "bbr-profile"],
  hopInterval: ["hopInterval", "hop_interval", "hop-interval"],
  authTimeout: ["authTimeout", "auth_timeout", "auth-timeout"],
  zeroRtt: [
    "zeroRtt",
    "zero_rtt",
    "zeroRttHandshake",
    "zero_rtt_handshake",
    "reduceRtt",
    "reduce-rtt",
    // Import spelling; modeled, so it must load or an edit save
    // would strip it while the switch showed off.
    "zero-rtt",
  ],
  heartbeat: ["heartbeat", "heartbeat-interval", "heartbeat_interval"],
  udpOverStream: ["udpOverStream", "udp_over_stream", "udp-over-stream"],
  udpRelayMode: ["udpRelayMode", "udp_relay_mode", "udp-relay-mode"],
  disableSni: ["disableSni", "disable-sni", "disable_sni"],
  portRange: ["portRange", "port-range"],
  trafficPattern: ["trafficPattern", "traffic-pattern", "traffic_pattern"],
  dnsStrategy: [
    "dnsStrategy",
    "dns_strategy",
    "dns-strategy",
    "dualStack",
    "dual_stack",
    "dual-stack",
  ],
  listen: ["listen", "listenIPAddress"],
  // Backend WG_PSK_KEYS order; "psk" in particular must load
  // here — it is also the password alias, so MODELED strips the
  // preserved copy and an unloaded value would vanish on save.
  preSharedKey: [
    "preSharedKey",
    "presharedKey",
    "peerPreSharedKey",
    "pre-shared-key",
    "preshared-key",
    "peer-pre-shared-key",
    "presharedkey",
    "pre_shared_key",
    "psk",
  ],
  reserved: ["reserved"],
  // Backend WG_KEEPALIVE_KEYS order (canonical keepalive is not
  // first there, and the loader must agree with render).
  keepalive: [
    "persistentKeepalive",
    "persistentKeepaliveInterval",
    "persistent-keepalive",
    "keepalive",
    "persistent_keepalive_interval",
    "persistent-keepalive-interval",
  ],
  dns: [
    "dns",
    "dnsServers",
    "dns-servers",
    "dns_servers",
    "dns-server",
    "dnsServer",
  ],
  allowedIps: [
    "allowedIps",
    "allowedIPs",
    "allowed_ips",
    "allowed-ips",
    "allowedips",
  ],
} as const;
export const SECURITY_FIELDS = {
  type: ["type"],
  // serverNames (Reality) supplies the SNI when no direct
  // sni/serverName is stored; it is also its own canonical key.
  // Backend SNI_SCALAR_KEYS / SERVER_NAMES_KEYS order
  // (share.rs): server-name/tls-host and the server-names /
  // server_names list spellings load and clear with the rest.
  sni: [
    "sni",
    "serverName",
    "servername",
    "server-name",
    "tlsHost",
    "tls-host",
    "serverNames",
  ],
  serverNames: ["serverNames", "server-names", "server_names"],
  alpn: ["alpn"],
  fingerprint: ["fingerprint", "fp", "clientFingerprint", "client-fingerprint"],
  // Backend CERT_FINGERPRINT_KEYS (share.rs), all 12
  // whole-certificate pin spellings in load order: a pin
  // stored as e.g. cert_fingerprint / tls-cert-sha256 /
  // certificate_sha256 loads into the form and clears with
  // it instead of resurrecting after an edit.
  certFingerprint: [
    "certFingerprint",
    "cert-fingerprint",
    "cert_fingerprint",
    "certificateFingerprint",
    "certificate-fingerprint",
    "server-cert-fingerprint",
    "serverCertFingerprint",
    "tls-cert-sha256",
    "pinSHA256",
    "pin-sha256",
    "pcs",
    "certificate_sha256",
  ],
  certMode: ["certMode", "cert-mode"],
  certFile: ["certFile", "certPath"],
  keyFile: ["keyFile", "keyPath"],
  realityDest: ["realityDest", "dest"],
  realityPrivateKey: ["realityPrivateKey", "privateKey"],
  realityShortIds: ["realityShortIds", "shortIds", "realityShortId", "shortId"],
  realityMinClientVer: ["realityMinClientVer", "minClientVer"],
  realityXver: ["realityXver", "xver"],
  // Backend SHADOWTLS_PASSWORD_KEYS (share.rs) order.
  shadowTlsPassword: [
    "shadowTlsPassword",
    "shadow-tls-password",
    "shadow_tls_password",
    "shadowTlsPass",
    "shadow-tls-pass",
    "password",
  ],
  shadowTlsVersion: [
    "shadowTlsVersion",
    "shadow-tls-version",
    "shadow_tls_version",
    "version",
  ],
  // Backend SHADOWTLS_HOST_KEYS (share.rs) order.
  shadowTlsHandshakeHost: [
    "shadowTlsHandshakeHost",
    "shadow-tls-handshake-host",
    "shadow_tls_handshake_host",
    "shadowTlsSni",
    "shadow-tls-sni",
    "handshakeHost",
    "handshake-host",
  ],
  shadowTlsHandshakePort: [
    "shadowTlsHandshakePort",
    "shadow-tls-handshake-port",
    "shadow_tls_handshake_port",
  ],
  insecure: [
    "insecure",
    "allowInsecure",
    "allow-insecure",
    "skipCertVerify",
    "skip-cert-verify",
  ],
  // The backend falls back to the generic fingerprint/fp for
  // ShadowTLS; that fallback is gated to ShadowTLS rows in
  // formFromItem, so it is not part of this field's spellings.
  shadowTlsFingerprint: [
    "shadowTlsFingerprint",
    "shadow-tls-fingerprint",
    "shadow_tls_fingerprint",
  ],
  shadowTlsStrictMode: [
    "shadowTlsStrictMode",
    "shadow-tls-strict-mode",
    "shadow_tls_strict_mode",
    "strictMode",
    "strict_mode",
  ],
  shadowTlsWildcardSni: [
    "shadowTlsWildcardSni",
    "shadow-tls-wildcard-sni",
    "shadow_tls_wildcard_sni",
    "wildcardSni",
    "wildcard_sni",
  ],
  shadowTlsHandshakeForServerName: [
    "shadowTlsHandshakeForServerName",
    "shadow-tls-handshake-for-server-name",
    "shadow_tls_handshake_for_server_name",
    "handshakeForServerName",
    "handshake_for_server_name",
  ],
  acmeEmail: ["acmeEmail"],
  acmeDns: ["acmeDns"],
  acmeDnsKey: ["acmeDnsKey"],
  acmeDnsSecret: ["acmeDnsSecret"],
} as const;
export const TRANSPORT_FIELDS = {
  type: ["type"],
  path: ["path", "ws-path", "ws_path"],
  host: ["host", "wsHost", "ws-host", "ws_host"],
  headers: ["headers"],
  maxEarlyData: ["maxEarlyData", "max_early_data", "max-early-data"],
  serviceName: [
    "serviceName",
    "service_name",
    "grpc-service-name",
    "service-name",
  ],
  authority: ["authority", "grpcAuthority", "grpc-authority", "grpc_authority"],
  multiMode: ["multiMode", "multi_mode", "multi-mode", "multimode"],
  mode: ["mode"],
} as const;

type FieldTable = Record<string, readonly string[]>;

/** Stored spellings of one modeled field, in load order. */
export function fieldKeys<T extends FieldTable>(
  table: T,
  field: keyof T & string,
): string[] {
  return [...table[field]];
}

function payloadKeys<T extends FieldTable>(table: T): (keyof T & string)[] {
  return Object.keys(table) as (keyof T & string)[];
}

function aliasKeys<T extends FieldTable>(table: T): string[] {
  const canonical = new Set(Object.keys(table));
  const out: string[] = [];

  for (const keys of Object.values(table)) {
    for (const k of keys) {
      if (!canonical.has(k) && !out.includes(k)) out.push(k);
    }
  }

  return out;
}

function modeledKeys<T extends FieldTable>(table: T): Set<string> {
  const out = new Set<string>(Object.keys(table));

  for (const keys of Object.values(table)) {
    for (const k of keys) out.add(k);
  }

  return out;
}

export const SETTINGS_PAYLOAD_KEYS = payloadKeys(SETTINGS_FIELDS);
export const SETTINGS_ALIAS_KEYS = aliasKeys(SETTINGS_FIELDS);
const MODELED_SETTINGS_KEYS = modeledKeys(SETTINGS_FIELDS);
const DERIVED_SETTINGS_KEYS = new Set(["publicKey", "peerPublicKey"]);

export const SECURITY_PAYLOAD_KEYS = payloadKeys(SECURITY_FIELDS);
export const SECURITY_ALIAS_KEYS = aliasKeys(SECURITY_FIELDS);
const MODELED_SECURITY_KEYS = modeledKeys(SECURITY_FIELDS);
const DERIVED_SECURITY_KEYS = new Set([
  "realityPublicKey",
  "publicKey",
  "acmeDnsSet",
]);

export const TRANSPORT_PAYLOAD_KEYS = payloadKeys(TRANSPORT_FIELDS);
export const TRANSPORT_ALIAS_KEYS = aliasKeys(TRANSPORT_FIELDS);
const MODELED_TRANSPORT_KEYS = modeledKeys(TRANSPORT_FIELDS);

/** Fields whose stored value is a boolean (invalid shapes surface). */
const BOOL_FIELDS = new Set([
  "ssSubscriptionUsers",
  "supportX25519Mlkem768",
  "udp",
  "tcpFastOpen",
  "quic",
  "reuse",
  "globalPadding",
  "authenticatedLength",
  "ignoreClientBandwidth",
  "zeroRtt",
  "udpOverStream",
  "disableSni",
  "multiMode",
  "insecure",
]);
/** Fields whose stored value may be a list (or its string form). */
const LIST_FIELDS = new Set([
  "portHopping",
  "address",
  "peerAddress",
  "paddingScheme",
  "reserved",
  "dns",
  "allowedIps",
  "serverNames",
  "alpn",
  "realityShortIds",
]);
/** Fields whose stored value may be an object. */
const OBJECT_FIELDS = new Set([
  "udpOverTcp",
  "multiplex",
  "multiplexOpts",
  "extraHeaders",
  "trafficPattern",
  "obfs",
  "headers",
]);
/** Enum fields compared case-insensitively for alias conflicts. */
const ENUM_FIELDS = new Set([
  "flow",
  "method",
  "cipher",
  "obfsType",
  "obfs",
  "packetEncoding",
  "congestionControl",
  "dnsStrategy",
  "bbrProfile",
  "udpRelayMode",
  "snellMode",
  "certMode",
  "acmeDns",
  "type",
  "mode",
  "fingerprint",
  "shadowTlsFingerprint",
  "alpn",
  "mieruMultiplexing",
  "mieruHandshakeMode",
]);

/**
 * Canonical multiplex-options object for alias comparison:
 * alias keys fold to canonical spellings (brutal-opts /
 * brutal_opts -> brutal, up_mbps -> upMbps, ...), the switch
 * itself is dropped, empty sub-objects vanish. Two spellings
 * of the same options compare equal; genuinely different
 * options conflict (the backend multiplex_opts agrees).
 */
function canonicalMuxOpts(v: unknown): string | null {
  const obj = recordOf(v);
  const keyMap: Record<string, string> = {
    "max-connections": "maxConnections",
    max_connections: "maxConnections",
    "min-streams": "minStreams",
    min_streams: "minStreams",
    "max-streams": "maxStreams",
    max_streams: "maxStreams",
    "brutal-opts": "brutal",
    brutal_opts: "brutal",
  };
  const brutalKeyMap: Record<string, string> = {
    up_mbps: "upMbps",
    "up-mbps": "upMbps",
    up: "upMbps",
    down_mbps: "downMbps",
    "down-mbps": "downMbps",
    down: "downMbps",
  };
  const out: Record<string, unknown> = {};

  for (const [k, val] of Object.entries(obj)) {
    if (k === "enabled" || val === undefined || val === null) continue;
    const canon = keyMap[k] ?? k;

    if (canon === "brutal") {
      const brutal: Record<string, unknown> = {};

      for (const [bk, bv] of Object.entries(recordOf(val))) {
        if (bv === undefined || bv === null) continue;
        brutal[brutalKeyMap[bk] ?? bk] =
          typeof bv === "string" && /^\d+$/.test(bv.trim())
            ? Number(bv.trim())
            : bv;
      }
      if (Object.keys(brutal).length) out.brutal = brutal;
      continue;
    }
    out[canon] =
      typeof val === "string" && /^\d+$/.test(val.trim())
        ? Number(val.trim())
        : typeof val === "string"
          ? val.trim().toLowerCase()
          : val;
  }

  return Object.keys(out).length
    ? JSON.stringify(
        Object.fromEntries(
          Object.entries(out).sort(([a], [b]) => a.localeCompare(b)),
        ),
      )
    : null;
}

/** Canonical extraHeaders (object / line array / "Name: value" text) for alias comparison. */
function canonicalExtraHeaders(v: unknown): string | null {
  const text = extraHeadersText(v);
  const parsed = parseExtraHeaders(text);

  if (!parsed) return text.trim() ? `invalid:${text.trim()}` : null;

  return Object.entries(parsed)
    .map(([k, val]) => `${k.toLowerCase()}=${val}`)
    .sort()
    .join("\n");
}

/**
 * Canonical trafficPattern object for alias comparison: alias
 * keys fold to canonical spellings recursively (unlock_all ->
 * unlockAll, ...), null spellings vanish. Conflicting
 * spellings of one field inside the object return the
 * `invalid:` marker so aliasConflictsFor can name it instead
 * of the form silently keeping one side (the backend errors).
 */
function canonicalTrafficPattern(v: unknown): string | null {
  const keyMap: Record<string, string> = {
    unlock_all: "unlockAll",
    "unlock-all": "unlockAll",
    tcp_fragment: "tcpFragment",
    "tcp-fragment": "tcpFragment",
    low_entropy: "lowEntropy",
    "low-entropy": "lowEntropy",
    max_sleep_ms: "maxSleepMs",
    "max-sleep-ms": "maxSleepMs",
    min_len: "minLen",
    "min-len": "minLen",
    max_len: "maxLen",
    "max-len": "maxLen",
    max_fragments: "maxFragments",
    "max-fragments": "maxFragments",
    apply_to_all_udp_packet: "applyToAllUDPPacket",
    "apply-to-all-udp-packet": "applyToAllUDPPacket",
    custom_hex_strings: "customHexStrings",
    "custom-hex-strings": "customHexStrings",
    max_middle_padding_len: "maxMiddlePaddingLen",
    "max-middle-padding-len": "maxMiddlePaddingLen",
    max_end_padding_len: "maxEndPaddingLen",
    "max-end-padding-len": "maxEndPaddingLen",
    mask_rotation: "maskRotation",
    "mask-rotation": "maskRotation",
  };
  const fold = (x: unknown): unknown => {
    if (!x || typeof x !== "object" || Array.isArray(x)) return x;
    const out: Record<string, unknown> = {};

    for (const [k, val] of Object.entries(x as Record<string, unknown>)) {
      if (val === undefined || val === null) continue;
      const canon = keyMap[k] ?? k;
      const folded = fold(val);

      if (
        folded &&
        typeof folded === "object" &&
        "__aliasConflict" in (folded as Record<string, unknown>)
      )
        return folded;
      if (canon in out && JSON.stringify(out[canon]) !== JSON.stringify(folded))
        return { __aliasConflict: canon };
      out[canon] = folded;
    }

    return Object.fromEntries(
      Object.entries(out).sort(([a], [b]) => a.localeCompare(b)),
    );
  };
  const folded = fold(v);

  if (
    folded &&
    typeof folded === "object" &&
    "__aliasConflict" in (folded as Record<string, unknown>)
  )
    return `invalid:trafficPattern-alias-conflict:${String(
      (folded as Record<string, unknown>).__aliasConflict,
    )}`;
  if (
    !folded ||
    typeof folded !== "object" ||
    Object.keys(folded as object).length === 0
  )
    return null;

  return JSON.stringify(folded);
}

/** Set-like list fields compare deduped and order-free, matching
 * the backend alias validators (WG dns/allowedIps/address sort
 * and dedupe before comparing); ordered lists (paddingScheme,
 * serverNames, alpn, reserved) keep their order and duplicates. */
const SET_LIST_FIELDS = new Set(["dns", "allowedIps", "address", "peerAddress"]);

function canonicalList(field: string, items: string[]): string | null {
  if (!items.length) return null;
  if (!SET_LIST_FIELDS.has(field)) return items.join(",");

  return [...new Set(items)].sort().join(",");
}

/** Comparable form of a stored value; null = absent/empty. */
function normalizedStoredValue(field: string, v: unknown): string | null {
  // Object-form switches compare by their enabled state, so
  // multiplex=true vs smux={enabled:true,...} is one value and
  // multiplex=true vs smux={enabled:false} is a conflict.
  if (field === "multiplex" || field === "udpOverTcp") {
    if (
      v &&
      typeof v === "object" &&
      !Array.isArray(v) &&
      Object.keys(v as object).length === 0
    )
      return null;
    if (v === undefined || v === null) return null;
    if (typeof v === "string" && !v.trim()) return null;

    return String(enabledOf(v));
  }
  if (field === "multiplexOpts") return canonicalMuxOpts(v);
  if (field === "extraHeaders") return canonicalExtraHeaders(v);
  if (field === "trafficPattern" && v && typeof v === "object")
    return canonicalTrafficPattern(v);
  if (v === undefined || v === null) return null;
  if (BOOL_FIELDS.has(field)) {
    const b = boolValue(v);

    return b === undefined ? `invalid:${scalarText(v)}` : String(b);
  }
  if (Array.isArray(v)) {
    // List entries may themselves be comma lists (WG dns
    // ["1.1.1.1,8.8.8.8"]); split before comparing or the same
    // set under two spellings reads as an alias conflict.
    const items = v
      .flatMap((x) => scalarText(x).split(/[,\n]/))
      .map((x) => x.trim())
      .filter(Boolean);

    return items.length ? canonicalList(field, items) : null;
  }
  if (typeof v === "object") {
    if (Object.keys(v).length === 0) return null;
    const sort = (x: unknown): unknown =>
      x && typeof x === "object" && !Array.isArray(x)
        ? Object.fromEntries(
            Object.entries(x as Record<string, unknown>)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, val]) => [k, sort(val)]),
          )
        : x;

    return JSON.stringify(sort(v));
  }
  const t = String(v).trim();

  if (!t) return null;
  if (field === "certFingerprint")
    return t.replace(/[:\s-]/g, "").toLowerCase();
  if (LIST_FIELDS.has(field))
    return canonicalList(
      field,
      t
        .split(/[,\n]/)
        .map((x) => x.trim())
        .filter(Boolean),
    );
  // 6, "6", "06", "6.0" and "v6" are one stored version/number.
  const num = t.match(/^v?(\d+(?:\.\d+)?)$/i);

  if (num && typeof v !== "string") return String(Number(num[1]));
  if (num && /^(v?\d+|\d+\.0+)$/i.test(t)) return String(Number(num[1]));
  if (ENUM_FIELDS.has(field)) return t.toLowerCase();

  return t;
}

/**
 * Alias spellings carrying different values, and modeled fields
 * with a type the form cannot show. The backend errors on
 * conflicting aliases for the fields it reads aliased, and the
 * form can only show one spelling: without this list an edit
 * save would silently drop the other spelling's value (which
 * may be the one render/subscription actually read). Values
 * themselves are never listed (they are credentials).
 */
function aliasConflictsFor(
  protocol: string,
  securityType: string,
  sections: [string, FieldTable, Record<string, unknown>][],
): string[] {
  const out: string[] = [];
  const applies = (field: string, record: Record<string, unknown>) => {
    switch (field) {
      case "method":
        return protocol === "shadowsocks";
      case "cipher":
        return protocol === "vmess";
      case "obfsType":
        return protocol === "hysteria2";
      case "obfs":
        return protocol === "snell";
      case "password":
        return protocol !== "wireguard";
      case "preSharedKey":
        return protocol === "wireguard";
      case "snellVersion":
        return protocol === "snell";
      case "shadowTlsPassword":
        return securityType === "shadowtls";
      case "shadowTlsVersion":
        return (
          securityType === "shadowtls" ||
          ["shadowTlsVersion", "shadow-tls-version", "shadow_tls_version"].some(
            (k) => record[k] !== undefined && record[k] !== null,
          )
        );
      default:
        return true;
    }
  };

  for (const [section, table, record] of sections) {
    for (const [field, keys] of Object.entries(table)) {
      if (!applies(field, record)) continue;
      // sni vs serverNames is a scalar plus its list, not a
      // conflict; the sni aliases among themselves still are.
      const scanKeys =
        field === "sni" ? keys.filter((k) => k !== "serverNames") : keys;
      const present: [string, string][] = [];

      for (const k of scanKeys) {
        const v = record[k];

        if (v === undefined || v === null) continue;
        // An object obfs is the nested shape, checked below.
        if (field === "obfsType" && k === "obfs" && typeof v === "object")
          continue;
        const normalized = normalizedStoredValue(field, v);

        if (normalized !== null) present.push([k, normalized]);
        // A modeled scalar stored as object/array/bool (or a
        // boolean stored as garbage) loads as blank/default:
        // name it so the save clearing it is not silent.
        const badType =
          (BOOL_FIELDS.has(field) &&
            boolValue(v) === undefined &&
            scalarText(v).trim() !== "") ||
          (!BOOL_FIELDS.has(field) &&
            !LIST_FIELDS.has(field) &&
            !OBJECT_FIELDS.has(field) &&
            (typeof v === "object" || typeof v === "boolean")) ||
          (LIST_FIELDS.has(field) &&
            typeof v === "object" &&
            !Array.isArray(v));

        if (badType)
          out.push(
            `${section}.${k} 的值类型异常（${Array.isArray(v) ? "array" : typeof v}），表单无法显示，保存将清空该字段`,
          );
      }
      if (new Set(present.map(([, v]) => v)).size > 1)
        out.push(
          `${section}.${field} 的别名字段（${present.map(([k]) => k).join("/")}）取值不一致，表单显示 ${present[0][0]} 的值，保存将以显示值为准`,
        );
      for (const [k, v] of present) {
        if (v.startsWith("invalid:trafficPattern-alias-conflict:"))
          out.push(
            `${section}.${k} 对象内 ${v.slice("invalid:trafficPattern-alias-conflict:".length)} 的别名字段取值不一致，后端保存将报错，请只保留一处`,
          );
      }
    }
  }

  // Nested Hysteria2 obfs object vs the top-level fields.
  const settings = sections[0][2];
  const obfsObj = recordOf(settings.obfs);

  if (protocol === "hysteria2" && Object.keys(obfsObj).length > 0) {
    const pairs: [string, string[], string[]][] = [
      [
        "obfsType",
        fieldKeys(SETTINGS_FIELDS, "obfsType").filter((k) => k !== "obfs"),
        ["type", "obfsType", "obfs_type", "obfs-type"],
      ],
      [
        "obfsPassword",
        fieldKeys(SETTINGS_FIELDS, "obfsPassword"),
        [
          "password",
          "obfsPassword",
          "obfs-password",
          "obfs_password",
          "geckoPassword",
          "gecko-password",
          "gecko_password",
          "salamanderPassword",
          "salamander-password",
          "salamander_password",
        ],
      ],
      [
        "obfsMinPacketSize",
        fieldKeys(SETTINGS_FIELDS, "obfsMinPacketSize"),
        [
          "min_packet_size",
          "minPacketSize",
          "min-packet-size",
          "obfsMinPacketSize",
          "geckoMinPacketSize",
          "obfs-min-packet-size",
          "gecko-min-packet-size",
          "obfs_min_packet_size",
          "gecko_min_packet_size",
        ],
      ],
      [
        "obfsMaxPacketSize",
        fieldKeys(SETTINGS_FIELDS, "obfsMaxPacketSize"),
        [
          "max_packet_size",
          "maxPacketSize",
          "max-packet-size",
          "obfsMaxPacketSize",
          "geckoMaxPacketSize",
          "obfs-max-packet-size",
          "gecko-max-packet-size",
          "obfs_max_packet_size",
          "gecko_max_packet_size",
        ],
      ],
    ];

    for (const [field, topKeys, objKeys] of pairs) {
      const top = topKeys
        .map((k) => normalizedStoredValue(field, settings[k]))
        .find((v) => v !== null);
      const nested = objKeys
        .map((k) => normalizedStoredValue(field, obfsObj[k]))
        .find((v) => v !== null);

      if (top && nested && top !== nested)
        out.push(
          `settings.${field} 与 settings.obfs 对象内的同名字段取值不一致，表单显示顶层值，保存将以显示值为准`,
        );
    }
    const knownObjKeys = new Set(pairs.flatMap(([, , ks]) => ks));

    for (const k of Object.keys(obfsObj)) {
      if (!knownObjKeys.has(k))
        out.push(`settings.obfs.${k} 不受支持，表单无法显示，保存将清空该字段`);
    }
  }

  // Multiplex options stated both in multiplexOpts and inside
  // a multiplex/smux object, and brutal stated under several
  // spellings: differing values conflict (backend errors);
  // the form shows the multiplexOpts / first brutal spelling.
  if (protocol === "shadowsocks") {
    const optsCanon = ["multiplexOpts", "multiplex-opts", "multiplex_opts"]
      .map((k) => canonicalMuxOpts(settings[k]))
      .find((v) => v !== null);
    const smuxCanon = ["multiplex", "smux"]
      .map((k) =>
        settings[k] && typeof settings[k] === "object"
          ? canonicalMuxOpts(settings[k])
          : null,
      )
      .find((v) => v !== null);

    if (optsCanon && smuxCanon && optsCanon !== smuxCanon)
      out.push(
        "settings.multiplexOpts 与 settings.multiplex/smux 对象内的选项取值不一致，表单显示 multiplexOpts 的值，保存将以显示值为准",
      );
    const optsObj = recordOf(
      firstNonEmpty(settings, [
        "multiplexOpts",
        "multiplex-opts",
        "multiplex_opts",
      ]) ??
        firstNonEmpty(settings, ["multiplex", "smux"]),
    );
    const brutalForms = ["brutal", "brutal-opts", "brutal_opts"]
      .map((k) => canonicalMuxOpts({ brutal: optsObj[k] }))
      .filter((v): v is string => v !== null);

    if (new Set(brutalForms).size > 1)
      out.push(
        "settings.multiplexOpts.brutal 的别名字段（brutal/brutal-opts/brutal_opts）取值不一致，表单显示第一个非空拼写的值，保存将以显示值为准",
      );
  }

  return [...new Set(out)];
}

export function formFromItem(item: InboundApiItem): InboundForm {
  // Stored spellings come from the single field table; only
  // nested-object keys (muxOpts/brutal/obfs object) and gated
  // fallbacks are spelled out below.
  const S = (f: keyof typeof SETTINGS_FIELDS) => fieldKeys(SETTINGS_FIELDS, f);
  const T = (f: keyof typeof TRANSPORT_FIELDS) =>
    fieldKeys(TRANSPORT_FIELDS, f);
  const SEC = (f: keyof typeof SECURITY_FIELDS) =>
    fieldKeys(SECURITY_FIELDS, f);
  // A stock section may be a JSON string or a non-object: parse
  // what is parseable, name the rest instead of crashing on
  // `.obfs` of null or spreading a string into index keys that
  // then ride into the payload while the real fields clear.
  const settingsSec = sectionRecord(item.settings, "settings");
  const transportSec = sectionRecord(item.transport, "transport");
  const securitySec = sectionRecord(item.security, "security");
  const settings = settingsSec.record;
  const transport = transportSec.record;
  const security = securitySec.record;
  const malformedSections = [
    settingsSec.malformed,
    transportSec.malformed,
    securitySec.malformed,
  ].filter((x): x is string => Boolean(x));
  // Case/synonym spellings of the combo: gating every field on
  // exact lowercase meant a stock "VLESS"/"TCP"/"Reality" row
  // opened with its uuid/flow/security fields blanked and the
  // save cleared them. Normalize known spellings, keep unknown
  // ones verbatim so they surface instead of being guessed.
  const protocolRaw = scalarText(item.protocol).trim().toLowerCase();
  const protocol =
    (
      {
        socks5: "socks",
        ss: "shadowsocks",
        hysteria: "hysteria2",
        naiveproxy: "naive",
        "wire-guard": "wireguard",
      } as Record<string, string>
    )[protocolRaw] ?? enumText(protocolRaw, Object.keys(PROTOCOL_LABELS));
  const kernelRaw = scalarText(item.kernelType).trim().toLowerCase();
  const kernelType =
    (
      {
        "sing-box": "singbox",
        sing_box: "singbox",
        "snell-server": "snell",
        mita: "mieru",
      } as Record<string, string>
    )[kernelRaw] ?? enumText(kernelRaw, Object.keys(KERNEL_LABELS));
  const transportRaw = settingStr(transport, T("type")).toLowerCase();
  const transportType =
    (
      {
        raw: "tcp",
        websocket: "ws",
        "http-upgrade": "httpupgrade",
        h2: "http",
      } as Record<string, string>
    )[transportRaw] ??
    (enumText(transportRaw, Object.keys(TRANSPORT_LABELS)) || "tcp");
  const securityRaw = settingStr(security, SEC("type")).toLowerCase();
  const securityType =
    securityRaw === "shadow-tls"
      ? "shadowtls"
      : enumText(securityRaw, Object.keys(SECURITY_LABELS)) || "none";
  const aliasConflicts = aliasConflictsFor(protocol, securityType, [
    ["settings", SETTINGS_FIELDS, settings],
    ["transport", TRANSPORT_FIELDS, transport],
    ["security", SECURITY_FIELDS, security],
  ]);
  // Imported Hysteria2 nodes may carry obfs as an object instead of
  // the canonical obfsType/obfsPassword/obfs*PacketSize fields; its
  // inner keys accept the same alias spellings as the top level
  // (reading only min_packet_size dropped camel/kebab sizes).
  const obfsObj = recordOf(settings.obfs);
  const obfsObjStr = (keys: string[]) => settingStr(obfsObj, keys);
  // UDP-over-TCP / multiplex may be stored under an alias and/or as
  // an {enabled, ...} object; canonical key wins over the alias.
  const udpOverTcpRaw = firstPresent(settings, S("udpOverTcp"));
  const udpOverTcpOn = enabledOf(udpOverTcpRaw);
  const multiplexRaw = firstNonEmpty(settings, S("multiplex"));
  // Options live in multiplexOpts (or its spellings), else inside a
  // multiplex/smux object itself.
  const muxOpts = (() => {
    // An empty multiplexOpts spelling shadows nothing: fall
    // through to the next spelling, then to the options inside
    // a multiplex/smux object (backend multiplex_opts agrees).
    const stored = firstNonEmpty(settings, S("multiplexOpts"));

    if (stored && typeof stored === "object") return recordOf(stored);
    const smuxRaw = firstNonEmpty(settings, S("multiplex"));

    if (smuxRaw && typeof smuxRaw === "object") {
      return recordOf(smuxRaw);
    }

    return {};
  })();
  const muxBrutal = recordOf(
    firstNonEmpty(muxOpts, ["brutal", "brutal-opts", "brutal_opts"]),
  );
  const muxBrutalPresent = Object.keys(muxBrutal).length > 0;
  // VLESS Encryption: either half present (and not "none") means on;
  // both halves are kept verbatim so a decryption-only or
  // encryption-only row is not silently re-keyed or cleared.
  const decryption = settingStr(settings, S("decryption"));
  const encryption = settingStr(settings, S("encryption"));
  const encHalfOn = vlessEncHalfOn;
  // Exact flow: the -udp443 variant (and case spellings of the
  // known values) must round-trip, an unknown value must surface
  // in validation instead of being cleared or rewritten.
  const flowStored = settingStr(settings, S("flow"));
  const flow = enumText(flowStored, [
    "xtls-rprx-vision",
    "xtls-rprx-vision-udp443",
  ]);
  const congestionStored = settingStr(settings, S("congestionControl"))
    .trim()
    .toLowerCase();
  const congestionControl =
    protocol === "tuic" && congestionStored === "reno"
      ? "new_reno"
      : protocol === "naive" && congestionStored === "new_reno"
        ? "reno"
        : congestionStored;
  const dnsStored = settingStr(settings, S("dnsStrategy")).trim();
  const dnsStrategy =
    protocol === "mieru"
      ? ((
          {
            USE_FIRST_IP: "USE_FIRST_IP",
            FIRST: "USE_FIRST_IP",
            PREFER_IPV4: "PREFER_IPv4",
            PREFER_IP_V4: "PREFER_IPv4",
            PREFER_IPV6: "PREFER_IPv6",
            PREFER_IP_V6: "PREFER_IPv6",
            ONLY_IPV4: "ONLY_IPv4",
            ONLY_IP_V4: "ONLY_IPv4",
            IPV4_ONLY: "ONLY_IPv4",
            ONLY_IPV6: "ONLY_IPv6",
            ONLY_IP_V6: "ONLY_IPv6",
            IPV6_ONLY: "ONLY_IPv6",
          } as Record<string, string>
        )[dnsStored.toUpperCase().replace(/[- ]/g, "_")] ?? dnsStored)
      : ((
          {
            prefer_ipv4: "prefer_ipv4",
            preferipv4: "prefer_ipv4",
            prefer_ip_v4: "prefer_ipv4",
            prefer_ipv6: "prefer_ipv6",
            preferipv6: "prefer_ipv6",
            prefer_ip_v6: "prefer_ipv6",
            ipv4_only: "ipv4_only",
            ipv4only: "ipv4_only",
            only_ipv4: "ipv4_only",
            ipv6_only: "ipv6_only",
            ipv6only: "ipv6_only",
            only_ipv6: "ipv6_only",
          } as Record<string, string>
        )[dnsStored.toLowerCase().replace(/[- ]/g, "_")] ?? dnsStored);
  const mieruMuxStored = settingStr(settings, S("mieruMultiplexing")).trim();
  const mieruHandshakeStored = settingStr(
    settings,
    S("mieruHandshakeMode"),
  ).trim();

  return {
    id: item.id,
    nodeId: scalarText(item.nodeId),
    kernelType,
    name: scalarText(item.name),
    protocol,
    listen: scalarText(item.listen),
    port: scalarText(item.port),
    uuid: settingStr(settings, S("uuid")),
    flowVision: flow !== "",
    flow,
    password: settingStr(settings, S("password")),
    method: enumText(
      protocol === "shadowsocks"
        ? settingStr(settings, S("method"))
        : settingStr(settings, ["method"]),
      [...SS2022_METHODS, ...SS_LEGACY_METHODS, "none"],
    ),
    // Absent flag = pre-switch inbound: SS-2022 multi-user was on,
    // legacy methods shared. Mirror the backend default so editing
    // does not silently flip the behaviour.
    ssSubscriptionUsers: settingBoolDefault(
      settings,
      S("ssSubscriptionUsers"),
      settingStr(settings, S("method")).startsWith("2022-"),
    ),
    snellVersion:
      protocol === "snell"
        ? intText(settingStr(settings, S("snellVersion")))
        : "",
    snellMode:
      protocol === "snell"
        ? enumText(settingStr(settings, S("snellMode")), ["unshaped"])
        : "",
    snellReuse: settingBool(settings, S("reuse")),
    snellUserkey: settingStr(settings, S("userkey")),
    // Snell's obfs is a plain string ("http"); the object form is
    // the Hysteria2/SS shape and is not Snell's.
    snellObfs:
      protocol === "snell"
        ? enumText(settingStr(settings, S("obfs")), ["http"])
        : "",
    snellObfsHost: settingStr(settings, S("obfsHost")),
    masquerade: settingStr(settings, S("masquerade")),
    obfsPassword:
      settingStr(settings, S("obfsPassword")) ||
      obfsObjStr([
        "password",
        "obfsPassword",
        "obfs-password",
        "obfs_password",
        "geckoPassword",
        "gecko-password",
        "gecko_password",
        "salamanderPassword",
        "salamander-password",
        "salamander_password",
      ]),
    obfsType: enumText(
      settingStr(settings, S("obfsType")) ||
        obfsObjStr(["type", "obfsType", "obfs_type", "obfs-type"]) ||
        "salamander",
      ["salamander", "gecko", "none"],
    ),
    geckoMinPacketSize:
      settingStr(settings, S("obfsMinPacketSize")) ||
      obfsObjStr([
        "min_packet_size",
        "minPacketSize",
        "min-packet-size",
        "obfsMinPacketSize",
        "geckoMinPacketSize",
        "obfs-min-packet-size",
        "gecko-min-packet-size",
        "obfs_min_packet_size",
        "gecko_min_packet_size",
      ]),
    geckoMaxPacketSize:
      settingStr(settings, S("obfsMaxPacketSize")) ||
      obfsObjStr([
        "max_packet_size",
        "maxPacketSize",
        "max-packet-size",
        "obfsMaxPacketSize",
        "geckoMaxPacketSize",
        "obfs-max-packet-size",
        "gecko-max-packet-size",
        "obfs_max_packet_size",
        "gecko_max_packet_size",
      ]),
    portHopping: firstListText(settings, S("portHopping")),
    username: settingStr(settings, S("username")),
    alterId: intText(settingStr(settings, S("alterId"))),
    cipher: enumText(settingStr(settings, S("cipher")), [
      "auto",
      "aes-128-gcm",
      "chacha20-poly1305",
      "none",
      "zero",
    ]),
    vmessGlobalPadding: settingBool(settings, S("globalPadding")),
    vmessAuthenticatedLength: settingBool(settings, S("authenticatedLength")),
    hy2Up: settingStr(settings, S("up")),
    hy2Down: settingStr(settings, S("down")),
    hy2IgnoreClientBandwidth: settingBool(settings, S("ignoreClientBandwidth")),
    hy2BbrProfile: enumText(settingStr(settings, S("bbrProfile")), [
      "conservative",
      "standard",
      "aggressive",
    ]),
    hy2HopInterval: settingStr(settings, S("hopInterval")),
    tuicAuthTimeout: secondsText(settingStr(settings, S("authTimeout"))),
    tuicZeroRtt: settingBool(settings, S("zeroRtt")),
    tuicHeartbeat: secondsText(settingStr(settings, S("heartbeat"))),
    tuicUdpOverStream: settingBool(settings, S("udpOverStream")),
    tuicUdpRelayMode: enumText(settingStr(settings, S("udpRelayMode")), [
      "native",
      "quic",
    ]),
    tuicDisableSni: settingBool(settings, S("disableSni")),
    naiveQuic: settingBool(settings, S("quic")),
    naiveUdpOverTcp: udpOverTcpOn,
    congestionControl,
    extraHeaders: extraHeadersText(firstNonEmpty(settings, S("extraHeaders"))),
    insecureConcurrency: settingStr(settings, S("insecureConcurrency")),
    vlessEnc: encHalfOn(decryption) || encHalfOn(encryption),
    decryption,
    encryption,
    packetEncoding: (() => {
      const raw = settingStr(settings, S("packetEncoding")).trim();
      const lower = raw.toLowerCase().replace(/[-_]/g, "");

      return lower === "packetaddr" || lower === "packet"
        ? "packetaddr"
        : enumText(raw, ["xudp", "packetaddr", "none"]);
    })(),
    // Absent = backend default true; only an explicit false is off.
    vlessSupportX25519Mlkem768: settingBoolDefault(
      settings,
      S("supportX25519Mlkem768"),
      true,
    ),
    udp: settingBoolDefault(settings, S("udp"), true),
    ssUdpOverTcp: udpOverTcpOn,
    ssUdpOverTcpVersion: intText(
      settingStr(settings, S("udpOverTcpVersion")) ||
        settingStr(recordOf(udpOverTcpRaw), ["version"]),
    ),
    ssMultiplex: enabledOf(multiplexRaw),
    ssMuxProtocol: settingStr(muxOpts, ["protocol"]),
    // Absent padding is the backend/client default (on).
    ssMuxPadding: settingBoolDefault(muxOpts, ["padding"], true),
    ssMuxMaxConnections: settingStr(muxOpts, [
      "maxConnections",
      "max-connections",
      "max_connections",
    ]),
    ssMuxMinStreams: settingStr(muxOpts, [
      "minStreams",
      "min-streams",
      "min_streams",
    ]),
    ssMuxMaxStreams: settingStr(muxOpts, [
      "maxStreams",
      "max-streams",
      "max_streams",
    ]),
    // A brutal object without `enabled` is on (backend default).
    ssMuxBrutalEnabled: settingBoolDefault(
      muxBrutal,
      ["enabled"],
      muxBrutalPresent,
    ),
    ssMuxBrutalUp: settingStr(muxBrutal, [
      "upMbps",
      "up_mbps",
      "up-mbps",
      "up",
    ]),
    ssMuxBrutalDown: settingStr(muxBrutal, [
      "downMbps",
      "down_mbps",
      "down-mbps",
      "down",
    ]),
    tcpFastOpen: settingBool(settings, S("tcpFastOpen")),
    wgPrivateKey: settingStr(settings, S("privateKey")),
    wgPeerPrivateKey: settingStr(settings, S("peerPrivateKey")),
    wgAddress: firstListText(settings, S("address")),
    wgPeerAddress: firstListText(settings, S("peerAddress")),
    // Numeric-string mtu loads as typed; a non-scalar mtu reads
    // blank here and is named by aliasConflicts instead of
    // "[object Object]" reaching Number() as NaN in the payload.
    wgMtu:
      protocol === "wireguard" ? intText(settingStr(settings, S("mtu"))) : "",
    mieruMtu:
      protocol === "mieru" ? intText(settingStr(settings, S("mtu"))) : "",
    wgPreSharedKey: settingStr(settings, S("preSharedKey")),
    wgReserved: settingListText(settings.reserved),
    wgKeepalive: intText(settingStr(settings, S("keepalive"))),
    wgDns: firstListText(settings, S("dns")),
    wgAllowedIps: firstListText(settings, S("allowedIps")),
    mieruPortRange: settingStr(settings, S("portRange")),
    mieruTrafficPattern: trafficPatternText(settings, S("trafficPattern")),
    dnsStrategy,
    mieruListen: settingStr(settings, S("listen")),
    mieruMultiplexing:
      (
        {
          MULTIPLEXING_OFF: "MULTIPLEXING_OFF",
          MULTIPLEXING_LOW: "MULTIPLEXING_LOW",
          MULTIPLEXING_MIDDLE: "MULTIPLEXING_MIDDLE",
          MULTIPLEXING_HIGH: "MULTIPLEXING_HIGH",
          OFF: "MULTIPLEXING_OFF",
          LOW: "MULTIPLEXING_LOW",
          MIDDLE: "MULTIPLEXING_MIDDLE",
          HIGH: "MULTIPLEXING_HIGH",
        } as Record<string, string>
      )[mieruMuxStored.toUpperCase()] ||
      mieruMuxStored ||
      "MULTIPLEXING_LOW",
    mieruHandshakeMode:
      (
        {
          HANDSHAKE_STANDARD: "HANDSHAKE_STANDARD",
          HANDSHAKE_NO_WAIT: "HANDSHAKE_NO_WAIT",
          STANDARD: "HANDSHAKE_STANDARD",
          NO_WAIT: "HANDSHAKE_NO_WAIT",
        } as Record<string, string>
      )[mieruHandshakeStored.toUpperCase().replace(/-/g, "_")] ||
      mieruHandshakeStored ||
      "HANDSHAKE_STANDARD",
    paddingScheme: firstListText(settings, S("paddingScheme"), "\n"),
    idleSessionCheckInterval: settingStr(
      settings,
      S("idleSessionCheckInterval"),
    ),
    idleSessionTimeout: settingStr(settings, S("idleSessionTimeout")),
    minIdleSession: settingStr(settings, S("minIdleSession")),
    transportType,
    path: settingStr(transport, T("path")),
    host: settingStr(transport, T("host")),
    wsHeaders: extraHeadersText(transport.headers),
    wsMaxEarlyData: settingStr(transport, T("maxEarlyData")),
    serviceName: settingStr(transport, T("serviceName")),
    grpcAuthority: settingStr(transport, T("authority")),
    grpcMultiMode: settingBool(transport, T("multiMode")),
    xhttpMode:
      enumText(settingStr(transport, T("mode")), [
        "auto",
        "packet-up",
        "stream-up",
        "stream-one",
      ]) || "auto",
    securityType,
    // serverNames (Reality) supplies the SNI when no direct
    // sni/serverName is stored; the full list is preserved by
    // toPayload while the SNI is unchanged.
    sni:
      // serverNames is a list: settingStr would take its string
      // form whole ("a,b") instead of the first name below.
      settingStr(
        security,
        SEC("sni").filter((k) => k !== "serverNames"),
      ) ||
      firstListText(security, SEC("serverNames")).split(",")[0]?.trim() ||
      "",
    // QUIC protocols negotiate h3 themselves; a stored h2/http1.1
    // leftover is dropped on the next save, not shown or resent.
    alpn:
      protocol === "hysteria2" || protocol === "tuic"
        ? ""
        : listText(security.alpn, ",")
            .split(",")
            .map((x) => enumText(x, ["h2", "http/1.1", "h3"]))
            .join(","),
    // QUIC (and Naïve) take no uTLS fingerprint; a stored leftover is
    // dropped on the next save, not shown or resent.
    fingerprint:
      protocol === "hysteria2" || protocol === "tuic" || protocol === "naive"
        ? ""
        : enumText(settingStr(security, SEC("fingerprint")), [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "none",
          ]),
    certFingerprint: settingStr(security, SEC("certFingerprint")),
    tlsInsecure: settingBoolDefault(security, SEC("insecure"), false),
    // Empty certMode with a cert/key pair is the legacy file
    // spelling (backend normalizes it to file); defaulting it
    // to self here would drop the pair on save.
    certMode:
      enumText(settingStr(security, SEC("certMode")), [
        "self",
        "file",
        "acme",
      ]) ||
      (settingStr(security, SEC("certFile")) &&
      settingStr(security, SEC("keyFile"))
        ? "file"
        : "self"),
    certFile: settingStr(security, SEC("certFile")),
    keyFile: settingStr(security, SEC("keyFile")),
    realityDest: settingStr(security, SEC("realityDest")),
    realityPrivateKey: settingStr(security, SEC("realityPrivateKey")),
    realityShortIds: firstListText(security, SEC("realityShortIds")),
    realityMinClientVer: settingStr(security, SEC("realityMinClientVer")),
    realityXver: intText(settingStr(security, SEC("realityXver"))) || "0",
    shadowTlsPassword:
      securityType === "shadowtls"
        ? settingStr(security, SEC("shadowTlsPassword"))
        : settingStr(security, ["shadowTlsPassword"]),
    // A stored 0/1/4 is an invalid version to surface in
    // validation, not an absent value that silently becomes
    // the v3 default on save.
    shadowTlsVersion: intText(settingStr(security, SEC("shadowTlsVersion"))),
    shadowTlsHandshakeHost: settingStr(security, SEC("shadowTlsHandshakeHost")),
    shadowTlsHandshakePort: settingStr(security, SEC("shadowTlsHandshakePort")),
    // The backend falls back to the generic fingerprint for
    // ShadowTLS; load its spellings here so gating the generic
    // field to TLS/Reality does not clear an imported value.
    shadowTlsFingerprint: enumText(
      settingStr(security, SEC("shadowTlsFingerprint")) ||
        (securityType === "shadowtls"
          ? settingStr(security, SEC("fingerprint"))
          : ""),
      [
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
        "none",
      ],
    ),
    shadowTlsStrictMode: settingBool(security, SEC("shadowTlsStrictMode")),
    shadowTlsWildcardSni: enumText(
      settingStr(security, SEC("shadowTlsWildcardSni")),
      ["off", "authed", "all"],
    ),
    shadowTlsHandshakeForServerName: (() => {
      const raw = firstPresent(
        security,
        SEC("shadowTlsHandshakeForServerName"),
      );

      if (raw && typeof raw === "object") return JSON.stringify(raw);
      if (typeof raw === "string") return raw.trim();

      return "";
    })(),
    acmeEmail: settingStr(security, SEC("acmeEmail")),
    acmeDns: enumText(settingStr(security, SEC("acmeDns")), [
      "cloudflare",
      "alidns",
    ]),
    acmeDnsKey: "",
    acmeDnsSecret: "",
    // "false" the string is truthy: top-level switches go
    // through boolValue like settings booleans.
    acmeDnsSet: boolValue(security.acmeDnsSet) ?? false,
    shareAddressMode: (["auto", "ipv4", "ipv6", "custom"] as const).includes(
      item.shareAddressMode as never,
    )
      ? (item.shareAddressMode as InboundForm["shareAddressMode"])
      : item.shareHost
        ? "custom"
        : "auto",
    shareHost: scalarText(item.shareHost),
    sharePort:
      item.sharePort && scalarText(item.sharePort) !== "0"
        ? scalarText(item.sharePort)
        : "",
    remark: scalarText(item.remark),
    extra: extraText(item.extra),
    relayOnly: boolValue(item.relayOnly) ?? false,
    acceptProxyProtocol: boolValue(item.acceptProxyProtocol) ?? false,
    relayWhitelist: boolValue(item.relayWhitelist) ?? false,
    whitelistExtra: scalarText(item.whitelistExtra),
    rateUpMbps:
      item.rateUpMbps && scalarText(item.rateUpMbps) !== "0"
        ? scalarText(item.rateUpMbps)
        : "",
    rateDownMbps:
      item.rateDownMbps && scalarText(item.rateDownMbps) !== "0"
        ? scalarText(item.rateDownMbps)
        : "",
    outboundId:
      item.outboundId && scalarText(item.outboundId) !== "0"
        ? scalarText(item.outboundId)
        : "",
    outboundIpStrategy: (
      ["auto", "ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"] as const
    ).includes(item.outboundIpStrategy as never)
      ? (item.outboundIpStrategy as InboundForm["outboundIpStrategy"])
      : "auto",
    splitRules: splitFormFromItem(item),
    enabled: boolValue(item.enabled) ?? true,
    malformedSections,
    aliasConflicts,
    preservedProtocol: protocol,
    preservedSettings: { ...settings },
    preservedSecurity: { ...security },
    preservedTransport: { ...transport },
  };
}

/** An inbound's 分流 rules as edited. */
export function splitFormFromItem(item: InboundApiItem): SplitRuleForm[] {
  return (Array.isArray(item.splitRules) ? item.splitRules : []).map((raw) => {
    // A null/non-object stock entry opens as an empty rule the
    // user can delete, instead of throwing on `.categories`.
    const r = (raw && typeof raw === "object" ? raw : {}) as Record<
      string,
      unknown
    > & {
      categories?: unknown;
      domains?: unknown;
      ips?: unknown;
      action?: string;
      outboundId?: unknown;
    };

    return {
      // Legacy rows may carry categories as a comma string; the
      // editor maps over it, so it must always be an array here.
      categories: Array.isArray(r.categories)
        ? r.categories.map(String)
        : splitList(listText(r.categories, ",")),
      domains: listText(r.domains, ", "),
      ips: listText(r.ips, ", "),
      action: (["direct", "block", "proxy"].includes(scalarText(r.action))
        ? scalarText(r.action)
        : "direct") as SplitRuleForm["action"],
      outboundId: r.outboundId ? String(r.outboundId) : "",
    };
  });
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

/**
 * Settings credential keys the payload still carries so a stock /
 * imported value round-trips untouched. On a LOCAL inbound none of
 * these authenticate anybody — the rendered users are always the
 * per-subscription/admin credentials — so the form hides the
 * inputs and labels the protocols instead (see
 * subscriptionCredentialProtocols). Only Shadowsocks (serverPSK)
 * and Snell (shared PSK) render their settings password.
 */
export const uuidProtocols = ["vless", "vmess", "tuic"];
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

/**
 * Local inbounds whose login credential comes from the
 * subscription, not from a form field: 本地入站不生效，实际凭据
 * 见订阅 (each subscription gets its own UUID/password, the
 * admin/global clients theirs).
 */
export const subscriptionCredentialProtocols = [
  "vless",
  "vmess",
  "tuic",
  "trojan",
  "hysteria2",
  "anytls",
  "socks",
  "http",
];

/**
 * Self-signed TLS on these protocols may leave SNI blank:
 * toPayload stores the promised default (www.bing.com)
 * explicitly, so the backend SNI requirement and the
 * generated certificate agree with the placeholder text.
 * File/ACME modes still need a real domain.
 */
export const sniOptionalProtocols = ["hysteria2", "tuic", "anytls"];
export const SELF_SIGNED_DEFAULT_SNI = "www.bing.com";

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
  // Mirrors the backend's vless_flow_allowed: raw TCP directly
  // under TLS/Reality only. ShadowTLS / none+Encryption carrying
  // a flow is rejected at save, so the switch must not offer it
  // (a stock flow there stays visible via form.flow instead).
  return (
    form.protocol === "vless" &&
    form.transportType === "tcp" &&
    (form.securityType === "tls" || form.securityType === "reality")
  );
}

/** A VLESS Encryption half counts only when present and not "none". */
export function vlessEncHalfOn(v: string): boolean {
  const t = v.trim().toLowerCase();

  return t !== "" && t !== "none";
}

/** VLESS Encryption is an Xray feature. */
export function vlessEncAllowed(form: InboundForm): boolean {
  return form.protocol === "vless" && form.kernelType === "xray";
}

/**
 * PROXY protocol acceptance renders into Xray streamSettings
 * sockopt only; Xray WireGuard has no streamSettings, so the
 * switch must not offer it there (the backend rejects
 * xray+wireguard+acceptProxyProtocol at save/render/precheck).
 */
export function acceptProxyProtocolAllowed(
  form: Pick<InboundForm, "kernelType" | "protocol">,
): boolean {
  return form.kernelType === "xray" && form.protocol !== "wireguard";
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

function mergePreserved<T extends Record<string, unknown>>(
  preserved: Record<string, unknown> | undefined,
  modeled: T,
  modeledKeys: Set<string>,
  derivedKeys: Set<string>,
): T {
  const out: Record<string, unknown> = {};

  for (const [k, v] of Object.entries(preserved ?? {})) {
    // A key toPayload itself sends is modeled by construction:
    // even if the MODELED table ever misses it, a cleared value
    // (undefined in the modeled object) must not resurrect from
    // the preserved copy. The table's job is the alias keys.
    if (modeledKeys.has(k) || k in modeled || derivedKeys.has(k)) continue;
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
  // A modeled boolean whose default is implicit (udp on, tcpFastOpen
  // off) is only sent when it differs from the default or the stored
  // row already carried the key: an explicit stored false/true
  // survives an edit, and a row that never had the key does not gain
  // a noisy explicit default on every save.
  const preservedHas = (key: string) =>
    form.preservedProtocol === form.protocol &&
    form.preservedSettings !== undefined &&
    key in form.preservedSettings;
  // An explicitly stored modeled key on a protocol the form does
  // not normally send it for (mlkem/packetEncoding on Trojan,
  // gecko sizes without a password, ...) must ride back out:
  // omitting it strips the modeled key and silently clears the
  // stock value, while sending it lets the backend accept it or
  // reject it visibly. A fresh form has no preserved copy, so
  // nothing new is invented for other protocols.
  const preservedSettingsHasAny = (keys: readonly string[]) =>
    form.preservedProtocol === form.protocol &&
    form.preservedSettings !== undefined &&
    keys.some((k) => k in (form.preservedSettings as object));
  const preservedSecurityHasAny = (keys: readonly string[]) =>
    form.preservedSecurity !== undefined &&
    String(form.preservedSecurity.type || "none").toLowerCase() ===
      form.securityType &&
    keys.some((k) => k in (form.preservedSecurity as object));
  // Self-signed Hy2/TUIC/AnyTLS with a blank SNI: store the
  // promised default explicitly instead of sending no SNI for
  // the backend to reject.
  const effectiveSni =
    form.sni.trim() ||
    (form.securityType === "tls" &&
    form.certMode === "self" &&
    sniOptionalProtocols.includes(form.protocol)
      ? SELF_SIGNED_DEFAULT_SNI
      : "");
  const vlessEncOn = vlessEncAllowed(form) && form.vlessEnc;
  const decryptionOn = vlessEncHalfOn(form.decryption);
  const encryptionOn = vlessEncHalfOn(form.encryption);
  // Multiplex options travel only with multiplex on; turning it off
  // clears the stored options (modeled key, absent from payload).
  const multiplexOpts =
    form.protocol === "shadowsocks" && form.ssMultiplex
      ? {
          ...(form.ssMuxProtocol.trim()
            ? { protocol: form.ssMuxProtocol.trim() }
            : {}),
          padding: form.ssMuxPadding,
          ...(form.ssMuxMaxConnections.trim()
            ? { maxConnections: Number(form.ssMuxMaxConnections) }
            : {}),
          ...(form.ssMuxMinStreams.trim()
            ? { minStreams: Number(form.ssMuxMinStreams) }
            : {}),
          ...(form.ssMuxMaxStreams.trim()
            ? { maxStreams: Number(form.ssMuxMaxStreams) }
            : {}),
          ...(form.ssMuxBrutalEnabled ||
          form.ssMuxBrutalUp.trim() ||
          form.ssMuxBrutalDown.trim()
            ? {
                brutal: {
                  enabled: form.ssMuxBrutalEnabled,
                  ...(form.ssMuxBrutalUp.trim()
                    ? { upMbps: Number(form.ssMuxBrutalUp) }
                    : {}),
                  ...(form.ssMuxBrutalDown.trim()
                    ? { downMbps: Number(form.ssMuxBrutalDown) }
                    : {}),
                },
              }
            : {}),
        }
      : undefined;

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
        // Exact stored flow: -udp443 round-trips, an unknown
        // value or an illegal combo reaches the backend (which
        // rejects it visibly) instead of being silently cleared
        // or rewritten to xtls-rprx-vision. Toggling the switch
        // off is the explicit clear.
        flow:
          form.protocol === "vless" && form.flowVision
            ? form.flow.trim() || "xtls-rprx-vision"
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
        // Cleared masquerade is omitted, never sent as "".
        masquerade:
          form.protocol === "hysteria2"
            ? form.masquerade.trim() || undefined
            : undefined,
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
        // Both halves keep their stored values: a decryption-only
        // row sends no encryption, an encryption-only row sends no
        // invented decryption. Only a fresh enable (neither half)
        // asks the backend to generate via "auto".
        decryption: vlessEncOn
          ? decryptionOn
            ? form.decryption.trim()
            : encryptionOn
              ? undefined
              : "auto"
          : undefined,
        encryption:
          vlessEncOn && encryptionOn ? form.encryption.trim() : undefined,
        // VLESS and VMess both carry packetEncoding; sending it
        // only for VLESS silently cleared a VMess value on edit.
        packetEncoding:
          form.protocol === "vless" ||
          form.protocol === "vmess" ||
          preservedSettingsHasAny(SETTINGS_FIELDS.packetEncoding)
            ? form.packetEncoding || undefined
            : undefined,
        supportX25519Mlkem768:
          ["vless", "vmess", "trojan"].includes(form.protocol) ||
          preservedSettingsHasAny(SETTINGS_FIELDS.supportX25519Mlkem768)
            ? form.vlessSupportX25519Mlkem768
            : undefined,
        // udp is consumed for every protocol (firewall network,
        // render reject rules, subscription claim); sending it only
        // for VLESS/SS turned a stored udp=false on Trojan/AnyTLS/
        // VMess/Snell back into true on edit.
        udp: !form.udp || preservedHas("udp") ? form.udp : undefined,
        udpOverTcp:
          form.protocol === "shadowsocks" && form.ssUdpOverTcp
            ? true
            : form.protocol === "naive" && form.naiveUdpOverTcp
              ? true
              : undefined,
        udpOverTcpVersion:
          form.protocol === "shadowsocks" &&
          form.ssUdpOverTcp &&
          form.ssUdpOverTcpVersion
            ? Number(form.ssUdpOverTcpVersion)
            : undefined,
        multiplex:
          form.protocol === "shadowsocks" && form.ssMultiplex
            ? true
            : undefined,
        multiplexOpts,
        // tcpFastOpen is a generic inbound/client knob (Xray
        // sockopt, sing-box tcp_fast_open, mihomo tfo), not SS-only.
        tcpFastOpen: form.tcpFastOpen ? true : undefined,
        privateKey:
          form.protocol === "wireguard"
            ? form.wgPrivateKey || undefined
            : undefined,
        peerPrivateKey:
          form.protocol === "wireguard"
            ? form.wgPeerPrivateKey || undefined
            : undefined,
        // Server tunnel address(es); peerAddress below is the
        // client tunnel address, allowedIps the client networks.
        address:
          form.protocol === "wireguard" && form.wgAddress.trim()
            ? splitList(form.wgAddress)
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
        // An explicit type (incl. "none") or gecko sizes stored
        // without an obfsPassword must not vanish on edit: the
        // backend errors visibly ("needs obfsPassword" / "sizes
        // only for gecko") and the form prompts first. The fresh
        // form's salamander default with no password still sends
        // nothing (no preserved copy).
        obfsType:
          form.protocol === "hysteria2" &&
          (form.obfsPassword.trim() ||
            form.obfsType === "gecko" ||
            form.obfsType === "none" ||
            preservedSettingsHasAny([
              ...SETTINGS_FIELDS.obfsType,
              ...SETTINGS_FIELDS.obfsMinPacketSize,
              ...SETTINGS_FIELDS.obfsMaxPacketSize,
            ]))
            ? form.obfsType || "salamander"
            : undefined,
        obfsMinPacketSize:
          form.protocol === "hysteria2" && form.geckoMinPacketSize.trim()
            ? Number(form.geckoMinPacketSize)
            : undefined,
        obfsMaxPacketSize:
          form.protocol === "hysteria2" && form.geckoMaxPacketSize.trim()
            ? Number(form.geckoMaxPacketSize)
            : undefined,
        // Default-off optional booleans: omit when false so fresh inbounds
        // stay clean and turning a switch off clears it via mergePreserved.
        quic:
          form.protocol === "naive" && form.naiveQuic ? true : undefined,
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
        // Snell obfs (http) + handshake Host: modeled, so they are
        // sent back instead of being stripped as preserved aliases.
        obfs:
          form.protocol === "snell"
            ? form.snellObfs.trim() || undefined
            : undefined,
        obfsHost:
          form.protocol === "snell"
            ? form.snellObfsHost.trim() || undefined
            : undefined,
        reuse: form.protocol === "snell" ? form.snellReuse : undefined,
        userkey:
          form.protocol === "snell"
            ? form.snellUserkey.trim() || undefined
            : undefined,
        globalPadding:
          form.protocol === "vmess" && form.vmessGlobalPadding
            ? true
            : undefined,
        authenticatedLength:
          form.protocol === "vmess" && form.vmessAuthenticatedLength
            ? true
            : undefined,
        up:
          form.protocol === "hysteria2"
            ? form.hy2Up.trim() || undefined
            : undefined,
        down:
          form.protocol === "hysteria2"
            ? form.hy2Down.trim() || undefined
            : undefined,
        ignoreClientBandwidth:
          form.protocol === "hysteria2" && form.hy2IgnoreClientBandwidth
            ? true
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
          form.protocol === "tuic" &&
          form.tuicAuthTimeout.trim() &&
          Number(form.tuicAuthTimeout) !== 0
            ? Number(form.tuicAuthTimeout)
            : undefined,
        zeroRtt:
          form.protocol === "tuic" && form.tuicZeroRtt ? true : undefined,
        heartbeat:
          form.protocol === "tuic" &&
          form.tuicHeartbeat.trim() &&
          Number(form.tuicHeartbeat) !== 0
            ? Number(form.tuicHeartbeat)
            : undefined,
        udpOverStream:
          form.protocol === "tuic" && form.tuicUdpOverStream
            ? true
            : undefined,
        udpRelayMode:
          form.protocol === "tuic"
            ? form.tuicUdpRelayMode.trim() || undefined
            : undefined,
        disableSni:
          form.protocol === "tuic" && form.tuicDisableSni ? true : undefined,
        portRange:
          form.protocol === "mieru"
            ? form.mieruPortRange.trim() || undefined
            : undefined,
        trafficPattern:
          form.protocol === "mieru"
            ? trafficPatternPayload(form.mieruTrafficPattern)
            : undefined,
        // dnsStrategy is modeled for every protocol (Mieru dualStack,
        // other protocols' client ip-version); sending it only for
        // Mieru silently cleared it elsewhere on edit.
        dnsStrategy: form.dnsStrategy.trim() || undefined,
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
      } satisfies Record<keyof typeof SETTINGS_FIELDS, unknown>,
      MODELED_SETTINGS_KEYS,
      DERIVED_SETTINGS_KEYS,
    ),
    transport: mergePreserved(
      // Unmodeled transport keys only apply to the same transport.
      String(form.preservedTransport?.type || "")
        .trim()
        .toLowerCase()
        .replace(/^raw$/, "tcp") === form.transportType
        ? form.preservedTransport
        : undefined,
      {
        type: form.transportType,
        // Path/Host belong to WS/XHTTP/HTTPUpgrade, serviceName
        // to gRPC: a leftover from another transport must not
        // ride along. (http/h2 is not offered by the caps, but a
        // stock row carrying one must not lose path/host to the
        // gate if it is ever saved with that transport intact.)
        path:
          form.transportType === "ws" ||
          form.transportType === "xhttp" ||
          form.transportType === "httpupgrade" ||
          form.transportType === "http"
            ? form.path.trim() || undefined
            : undefined,
        host:
          form.transportType === "ws" ||
          form.transportType === "xhttp" ||
          form.transportType === "httpupgrade" ||
          form.transportType === "http"
            ? form.host.trim() || undefined
            : undefined,
        headers:
          form.transportType === "ws"
            ? (parseExtraHeaders(form.wsHeaders) ?? undefined)
            : undefined,
        maxEarlyData:
          form.transportType === "ws" && form.wsMaxEarlyData.trim()
            ? Number(form.wsMaxEarlyData)
            : undefined,
        serviceName:
          form.transportType === "grpc"
            ? form.serviceName.trim() || undefined
            : undefined,
        authority:
          form.transportType === "grpc"
            ? form.grpcAuthority.trim() || undefined
            : undefined,
        multiMode:
          form.transportType === "grpc" ? form.grpcMultiMode : undefined,
        mode: form.transportType === "xhttp" ? form.xhttpMode : undefined,
      } satisfies Record<keyof typeof TRANSPORT_FIELDS, unknown>,
      MODELED_TRANSPORT_KEYS,
      new Set(),
    ),
    security: mergePreserved(
      // Unmodeled security keys only apply to the same security
      // type; switching type starts from modeled fields only.
      String(form.preservedSecurity?.type || "none")
        .trim()
        .toLowerCase()
        .replace(/^shadow-tls$/, "shadowtls") === form.securityType
        ? form.preservedSecurity
        : undefined,
      {
        type: form.securityType,
        sni: effectiveSni || undefined,
        // Reality serverNames: keep the full stored list while
        // the SNI is unchanged (the form edits one name); a
        // changed SNI replaces the list with just itself.
        serverNames: (() => {
          // Reality always carries the list; another security
          // only when the stock row explicitly stored one (a
          // TLS row's list must not clear on edit).
          // Every serverNames spelling contributes its list
          // (serverNames / server-names / server_names, the
          // backend union): reading only the canonical key
          // dropped the rest of an alias-stored list on edit.
          const preservedSec = form.preservedSecurity ?? {};
          const storedList: string[] = [
            ...new Set(
              SECURITY_FIELDS.serverNames.flatMap((key) => {
                const stored = preservedSec[key];

                return (
                  Array.isArray(stored)
                    ? stored.map((x) =>
                        typeof x === "string" || typeof x === "number"
                          ? String(x).trim()
                          : "",
                      )
                    : typeof stored === "string"
                      ? stored.split(",").map((x) => x.trim())
                      : []
                ).filter(Boolean);
              }),
            ),
          ];
          const hasStored =
            storedList.length > 0 &&
            preservedSecurityHasAny(SECURITY_FIELDS.serverNames);

          if (form.securityType !== "reality" && !hasStored) return undefined;
          if (!effectiveSni) return hasStored ? storedList : undefined;
          if (!hasStored) return [effectiveSni];
          // The loaded SNI is whichever alias supplied it
          // (sni/serverName/servername/tlsHost, else the first
          // serverName): comparing only sni/serverName made an
          // unchanged tlsHost row replace the whole list with
          // one name. Unchanged keeps the full list (string form
          // included); an edited SNI replaces its own entry and
          // keeps the rest instead of dropping them silently.
          const preserved = form.preservedSecurity ?? {};
          const loadedSni =
            settingStr(
              preserved,
              fieldKeys(SECURITY_FIELDS, "sni").filter(
                (k) => k !== "serverNames",
              ),
            ) ||
            storedList[0] ||
            "";

          if (loadedSni === effectiveSni) return storedList;
          const next = [...storedList];
          const at = next.indexOf(loadedSni);

          if (at >= 0) next[at] = effectiveSni;
          else next.unshift(effectiveSni);

          return [...new Set(next)];
        })(),
        // ALPN / fingerprint / cert pin are TLS/Reality client
        // knobs, shown for exactly those securities (see the form).
        // Hysteria2/TUIC negotiate h3 themselves and take no uTLS
        // fingerprint; Naïve likewise takes no fingerprint. Other
        // securities (none/ShadowTLS) do not consume these keys —
        // ShadowTLS has its own fingerprint field — so a leftover
        // is gated off here instead of riding along invisibly.
        alpn:
          (form.securityType === "tls" || form.securityType === "reality") &&
          form.protocol !== "hysteria2" &&
          form.protocol !== "tuic" &&
          form.alpn.trim()
            ? splitList(form.alpn)
            : undefined,
        fingerprint:
          (form.securityType === "tls" || form.securityType === "reality") &&
          form.protocol !== "hysteria2" &&
          form.protocol !== "tuic" &&
          form.protocol !== "naive"
            ? form.fingerprint.trim() || undefined
            : undefined,
        // The pin is validated/read regardless of security type;
        // gating it to TLS/Reality silently cleared a pin stored
        // under none/ShadowTLS on edit.
        certFingerprint: form.certFingerprint.trim() || undefined,
        // Explicit true, or a stored flag being turned off;
        // absent stays absent (self-signed implies it anyway).
        insecure:
          form.tlsInsecure || preservedSecurityHasAny(SECURITY_FIELDS.insecure)
            ? form.tlsInsecure
            : undefined,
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
        // Reality keys only travel with Reality security; a
        // leftover from a previous Reality setup must not be stored
        // under TLS/none/ShadowTLS.
        realityDest:
          form.securityType === "reality"
            ? form.realityDest.trim() || undefined
            : undefined,
        realityPrivateKey:
          form.securityType === "reality"
            ? form.realityPrivateKey.trim() || undefined
            : undefined,
        realityShortIds:
          form.securityType === "reality" && form.realityShortIds.trim()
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
        shadowTlsHandshakePort:
          form.securityType === "shadowtls" &&
          form.shadowTlsHandshakePort.trim()
            ? Number(form.shadowTlsHandshakePort)
            : undefined,
        shadowTlsFingerprint:
          form.securityType === "shadowtls"
            ? form.shadowTlsFingerprint.trim() || undefined
            : undefined,
        shadowTlsStrictMode:
          form.securityType === "shadowtls" && form.shadowTlsStrictMode
            ? true
            : undefined,
        shadowTlsWildcardSni:
          form.securityType === "shadowtls" &&
          form.shadowTlsWildcardSni.trim() &&
          form.shadowTlsWildcardSni.trim() !== "off"
            ? form.shadowTlsWildcardSni.trim()
            : undefined,
        shadowTlsHandshakeForServerName: (() => {
          if (form.securityType !== "shadowtls") return undefined;
          const text = form.shadowTlsHandshakeForServerName.trim();

          if (!text) return undefined;
          try {
            const parsed: unknown = JSON.parse(text);

            return parsed && typeof parsed === "object"
              ? parsed
              : text;
          } catch {
            // Malformed JSON rides along as text so the backend
            // (and modal validation) names it instead of the
            // payload silently dropping the field.
            return text;
          }
        })(),
        // ACME fields only travel in ACME mode; undefined is
        // omitted by mergePreserved and the preserved copy is
        // modeled-stripped, exactly like an absent key.
        acmeEmail:
          form.securityType === "tls" && form.certMode === "acme"
            ? form.acmeEmail.trim() || undefined
            : undefined,
        // Explicit "" = HTTP validation (clears stored DNS
        // credentials); omitting the field would mean "keep
        // the stored provider" to the backend.
        acmeDns:
          form.securityType === "tls" && form.certMode === "acme"
            ? form.acmeDns
            : undefined,
        // Empty keeps the stored credentials when editing.
        acmeDnsKey:
          form.securityType === "tls" && form.certMode === "acme"
            ? form.acmeDnsKey.trim() || undefined
            : undefined,
        acmeDnsSecret:
          form.securityType === "tls" && form.certMode === "acme"
            ? form.acmeDnsSecret.trim() || undefined
            : undefined,
      } satisfies Record<keyof typeof SECURITY_FIELDS, unknown>,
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
  const snellVersion = storedText(
    item.settings,
    fieldKeys(SETTINGS_FIELDS, "snellVersion"),
  );

  if (item.protocol === "snell" && snellVersion) {
    parts[0] = `Snell v${snellVersion}`;
  }
  if (item.security.type && item.security.type !== "none") {
    parts.push(SECURITY_LABELS[item.security.type] ?? item.security.type);
  }
  if (
    vlessEncHalfOn(item.settings.decryption ?? "") ||
    vlessEncHalfOn(item.settings.encryption ?? "")
  ) {
    parts.push("Encryption");
  }
  if (item.settings.flow) {
    parts.push("Vision");
  }
  if (
    storedText(item.security, fieldKeys(SECURITY_FIELDS, "certMode")) === "acme"
  ) {
    parts.push("ACME");
  }
  const obfsObj =
    item.settings.obfs && typeof item.settings.obfs === "object"
      ? (item.settings.obfs as Record<string, unknown>)
      : {};
  const obfsPassword =
    storedText(item.settings, fieldKeys(SETTINGS_FIELDS, "obfsPassword")) ||
    storedText(obfsObj, ["password"]);

  if (obfsPassword) {
    const obfsType =
      // "obfs" itself is Snell's string form, not a Hysteria2 type.
      storedText(
        item.settings,
        fieldKeys(SETTINGS_FIELDS, "obfsType").filter((k) => k !== "obfs"),
      ) || storedText(obfsObj, ["type"]);

    parts.push(obfsType === "gecko" ? "Gecko" : "Salamander");
  }
  if (
    storedListText(item.settings, fieldKeys(SETTINGS_FIELDS, "portHopping"))
  ) {
    parts.push("端口跳跃");
  }

  return parts.join(" + ");
}

/** A typed speed limit as whole Mbit/s; blank or invalid is 0 (no limit). */
export function rateMbps(v: string): number {
  const n = Math.round(Number(v.trim()));

  return Number.isFinite(n) && n > 0 ? n : 0;
}
