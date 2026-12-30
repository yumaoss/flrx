import type {
  InboundApiItem,
  KernelApiItem,
  KernelCapabilitiesApiData,
  NodeApiItem,
} from "@/api/types";

import { ChevronDown, ChevronRight } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import toast from "react-hot-toast";

import {
  ACME_DNS_LABELS,
  CERT_MODE_LABELS,
  CONGESTION_CONTROLS,
  MIERU_HANDSHAKE_LABELS,
  MIERU_MUX_LABELS,
  PROTOCOL_LABELS,
  SECURITY_LABELS,
  TRANSPORT_LABELS,
  type InboundForm,
  acceptProxyProtocolAllowed,
  isSS2022Method,
  ssSubscriptionUsersAllowed,
  applyPreset,
  isAutoName,
  parseExtraHeaders,
  presetsFor,
  protocolCap,
  sniOptionalProtocols,
  subscriptionCredentialProtocols,
  toPayload,
  visionAllowed,
  vlessEncAllowed,
  vlessEncHalfOn,
} from "./presets";
import { DROP_NOTICE, savedDespiteDrop } from "./save-recovery";
import { OutboundIPSelect } from "./outbound-ip-select";

import { createInbound, updateInbound } from "@/api";
import { isAmbiguousFailure } from "@/api/error-message";
import { Button } from "@/shadcn-bridge/heroui/button";
import { Input, Textarea } from "@/shadcn-bridge/heroui/input";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";
import { Switch } from "@/shadcn-bridge/heroui/switch";

interface Props {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  caps: KernelCapabilitiesApiData | null;
  nodes: NodeApiItem[];
  kernels: KernelApiItem[];
  /** All inbounds, to confirm a save whose answer was lost. */
  inbounds: InboundApiItem[];
  initial: InboundForm;
  onSaved: () => void;
  onInstallKernel: (nodeId: number, kernelType: string) => void;
}

const XHTTP_MODES = ["auto", "packet-up", "stream-up", "stream-one"];

/** Strict IPv4 / IPv6 address (no hostnames, no partial forms). */
function isIpAddress(raw: string): boolean {
  const v = raw.trim();

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v))
    return v.split(".").every((o) => Number(o) <= 255);
  if (!v.includes(":")) return false;
  try {
    // The URL parser rejects malformed IPv6 literals.
    new URL(`http://[${v}]/`);

    return true;
  } catch {
    return false;
  }
}

/** An IP, optionally with an in-range CIDR prefix length. */
function isIpOrCidr(raw: string): boolean {
  const v = raw.trim();
  const slash = v.lastIndexOf("/");

  if (slash < 0) return isIpAddress(v);
  const ip = v.slice(0, slash);
  const prefix = v.slice(slash + 1);

  if (!/^\d+$/.test(prefix) || !isIpAddress(ip)) return false;

  return Number(prefix) <= (ip.includes(":") ? 128 : 32);
}

function ipListValid(text: string): boolean {
  const parts = text
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

  return parts.length > 0 && parts.every(isIpOrCidr);
}

export function eligibleNodes(nodes: NodeApiItem[]): NodeApiItem[] {
  // Agentless external entry nodes cannot host proxy inbounds.
  return nodes.filter((n) => !n.external);
}

/**
 * The node's IPv4 or IPv6 address for the share address: its own field,
 * else its server IP when that is of the family (as the panel resolves it).
 */
function nodeFamilyIP(node: NodeApiItem | undefined, v6: boolean): string {
  for (const raw of [
    v6 ? node?.serverIpV6 : node?.serverIpV4,
    node?.serverIp,
  ]) {
    const host = String(raw ?? "")
      .trim()
      .replace(/^\[|\]$/g, "");

    if (v6 ? host.includes(":") : /^\d{1,3}(\.\d{1,3}){3}$/.test(host))
      return host;
  }

  return "";
}

function isPortInRangeSpec(port: number, spec: string): boolean {
  const trimmed = spec.trim();

  if (!trimmed) return true;
  let hasValid = false;

  for (const raw of trimmed.split(",")) {
    const part = raw.trim();

    if (!part) continue;
    if (part.includes("-")) {
      const bounds = part.split("-", 2).map((s) => Number(s.trim()));

      if (bounds.length !== 2) continue;
      const [a, b] = bounds;

      if (
        !Number.isInteger(a) ||
        !Number.isInteger(b) ||
        a < 1 ||
        b < 1 ||
        a > 65535 ||
        b > 65535
      ) {
        continue;
      }
      hasValid = true;
      const lo = Math.min(a, b);
      const hi = Math.max(a, b);

      if (port >= lo && port <= hi) return true;
    } else {
      const p = Number(part);

      if (!Number.isInteger(p) || p < 1 || p > 65535) continue;
      hasValid = true;
      if (port === p) return true;
    }
  }

  return !hasValid;
}

/** Templates shown before "更多模板". */
const PRESETS_SHOWN = 3;

export function InboundFormModal({
  isOpen,
  onOpenChange,
  caps,
  nodes,
  kernels,
  inbounds,
  initial,
  onSaved,
  onInstallKernel,
}: Props) {
  const [form, setForm] = useState<InboundForm>(initial);
  const [initialKey, setInitialKey] = useState(initial);
  const [saving, setSaving] = useState(false);
  // Synchronous in-flight guard: isLoading only disables the
  // button after a render, so a fast double press (or Enter
  // repeat) could otherwise create the inbound twice.
  const savingRef = useRef(false);
  // New inbounds show only the essentials; editing opens the details.
  const advancedOpen = (f: InboundForm) =>
    Boolean(f.id) || f.outboundIpStrategy !== "auto";
  const [showAdvanced, setShowAdvanced] = useState(() => advancedOpen(initial));
  const [showAllPresets, setShowAllPresets] = useState(false);
  const isEdit = Boolean(initial.id);
  const selectedNode = nodes.find((node) => String(node.id) === form.nodeId);
  const selectedNodePortRange = String(selectedNode?.port ?? "").trim();
  const enteredPort = form.port.trim() ? Number(form.port) : NaN;
  const portOutsideServerRange =
    Boolean(selectedNodePortRange) &&
    Number.isInteger(enteredPort) &&
    enteredPort >= 1 &&
    enteredPort <= 65535 &&
    !isPortInRangeSpec(enteredPort, selectedNodePortRange);
  const shareV4 = nodeFamilyIP(selectedNode, false);
  const shareV6 = nodeFamilyIP(selectedNode, true);

  // Reset when the parent opens the modal with a different item.
  if (initialKey !== initial) {
    setInitialKey(initial);
    setForm(initial);
    setShowAdvanced(advancedOpen(initial));
    setShowAllPresets(false);
  }

  const set = <K extends keyof InboundForm>(key: K, value: InboundForm[K]) =>
    setForm((prev) => ({ ...prev, [key]: value }));

  const implementedKernels = useMemo(
    () => (caps?.kernels ?? []).filter((k) => k.implemented && !k.relay),
    [caps],
  );
  const kernelInfo = caps?.kernels.find((k) => k.type === form.kernelType);
  const installedKernel = kernels.find(
    (k) => String(k.nodeId) === form.nodeId && k.kernelType === form.kernelType,
  );
  // snell-server 6.x only serves v6 clients, so new inbounds default to it.
  const defaultSnellVersion =
    form.kernelType === "snell" && installedKernel?.version?.startsWith("6.")
      ? "6"
      : "5";
  // NaïveProxy needs a certificate clients trust, so no self-signed option.
  const certModes = (kernelInfo?.certModes ?? ["self", "file"]).filter(
    (m) => !(form.protocol === "naive" && m === "self"),
  );
  const certMode = certModes.includes(form.certMode)
    ? form.certMode
    : (certModes[0] ?? "self");
  const pCap = protocolCap(caps, form.kernelType, form.protocol);
  const transports = pCap?.transports ?? [];
  const securities =
    transports.find((t) => t.type === form.transportType)?.securities ?? [];
  const ss2022 = form.protocol === "shadowsocks" && isSS2022Method(form.method);
  const ssUsersAllowed = ssSubscriptionUsersAllowed(form);
  const ssUsersOn = ssUsersAllowed && form.ssSubscriptionUsers;

  // Reality / ShadowTLS borrow a public site's name; it must never leak into
  // a TLS SNI (a self-signed cert would be issued for it), and vice versa.
  const borrowed = (t: string) => t === "reality" || t === "shadowtls";
  const nextSni = (prevSecurity: string, prevSni: string, security: string) => {
    if (borrowed(security)) {
      return borrowed(prevSecurity) && prevSni
        ? prevSni
        : (caps?.defaults.realitySni ?? "");
    }

    return borrowed(prevSecurity) ? "" : prevSni;
  };

  /**
   * Keep the current security when the new transport offers it; when it
   * does not, fall back to the closest supported one instead of the
   * first listed — in particular never silently drop Reality/TLS/
   * ShadowTLS down to "none" while a real security is available.
   */
  const pickSecurity = (secs: string[], current: string) => {
    if (secs.includes(current)) return current;
    const preference = borrowed(current)
      ? ["reality", "shadowtls", "tls"]
      : ["tls", "reality", "shadowtls"];

    return preference.find((s) => secs.includes(s)) ?? secs[0] ?? "none";
  };

  const changeKernel = (kernelType: string) => {
    if (kernelType === form.kernelType) return;
    const info = caps?.kernels.find((k) => k.type === kernelType);
    const kernelName = info?.name ?? kernelType;
    const notices: string[] = [];
    let next: InboundForm = {
      ...form,
      kernelType,
      outboundIpStrategy:
        kernelType === "xray" ||
        kernelType === "singbox" ||
        kernelType === "mieru"
          ? form.outboundIpStrategy
          : "auto",
      // Xray-only features must not ride along to another kernel and
      // then vanish silently at save time.
      vlessEnc: kernelType === "xray" && form.vlessEnc,
      acceptProxyProtocol:
        acceptProxyProtocolAllowed({ kernelType, protocol: form.protocol }) &&
        form.acceptProxyProtocol,
      certMode:
        info?.certModes && !info.certModes.includes(form.certMode)
          ? (info.certModes[0] ?? "self")
          : form.certMode,
    };

    if (form.vlessEnc && !next.vlessEnc) {
      notices.push("VLESS Encryption 仅 Xray 支持，已关闭");
    }
    if (form.acceptProxyProtocol && !next.acceptProxyProtocol) {
      notices.push(
        form.protocol === "wireguard"
          ? "PROXY protocol 不支持 WireGuard 入站，已关闭"
          : "PROXY protocol 仅 Xray 支持，已关闭",
      );
    }
    if (form.certMode !== next.certMode) {
      notices.push(
        `${kernelName} 不支持证书方式「${CERT_MODE_LABELS[form.certMode] ?? form.certMode}」，已改为「${CERT_MODE_LABELS[next.certMode] ?? next.certMode}」`,
      );
    }

    const cap = protocolCap(caps, kernelType, form.protocol);

    if (cap) {
      // Same protocol, but the transport/security combination may not
      // exist on the new kernel (e.g. VLESS+XHTTP on sing-box, or
      // Shadowsocks+ShadowTLS on Xray): fix it up now, in the open.
      const transportType = cap.transports.some(
        (t) => t.type === form.transportType,
      )
        ? form.transportType
        : cap.transports.some((t) => t.type === "tcp")
          ? "tcp"
          : (cap.transports[0]?.type ?? "tcp");
      const secs =
        cap.transports.find((t) => t.type === transportType)?.securities ?? [];
      const securityType = pickSecurity(secs, form.securityType);

      if (
        transportType !== form.transportType ||
        securityType !== form.securityType
      ) {
        notices.push(
          `${kernelName} 不支持 ${PROTOCOL_LABELS[form.protocol] ?? form.protocol} + ${TRANSPORT_LABELS[form.transportType] ?? form.transportType} + ${SECURITY_LABELS[form.securityType] ?? form.securityType}，已调整为 ${TRANSPORT_LABELS[transportType] ?? transportType} + ${SECURITY_LABELS[securityType] ?? securityType}，请确认后再保存`,
        );
      }
      next = {
        ...next,
        transportType,
        securityType,
        sni: nextSni(form.securityType, form.sni, securityType),
      };
    } else if (info) {
      // Protocol not served by the new kernel at all: fall back to its
      // first template (or first catalog protocol) and say so, rather
      // than leaving a combination the backend would reject or drop.
      const first = presetsFor(caps, kernelType)[0];

      if (first) {
        next = applyPreset(next, first, caps);
        notices.push(
          `${kernelName} 不支持 ${PROTOCOL_LABELS[form.protocol] ?? form.protocol}，已切换为模板「${first.label}」，请确认后再保存`,
        );
      } else {
        const proto = info.protocols?.[0];
        const transportType = proto?.transports.some((t) => t.type === "tcp")
          ? "tcp"
          : (proto?.transports[0]?.type ?? "tcp");
        const secs =
          proto?.transports.find((t) => t.type === transportType)?.securities ??
          [];
        const securityType = secs[0] ?? "none";
        const protocol = proto?.protocol ?? form.protocol;

        next = {
          ...next,
          protocol,
          transportType,
          securityType,
          sni: nextSni(form.securityType, form.sni, securityType),
          name: isAutoName(form.name)
            ? (PROTOCOL_LABELS[protocol] ?? protocol)
            : form.name,
        };
        notices.push(
          `${kernelName} 不支持 ${PROTOCOL_LABELS[form.protocol] ?? form.protocol}，已切换为 ${PROTOCOL_LABELS[protocol] ?? protocol} + ${TRANSPORT_LABELS[transportType] ?? transportType} + ${SECURITY_LABELS[securityType] ?? securityType}，请确认后再保存`,
        );
      }
    }

    // Re-gate the switches that depend on the final combination.
    const ssUsers =
      ssSubscriptionUsersAllowed(next) && form.ssSubscriptionUsers;

    if (
      form.ssSubscriptionUsers &&
      !ssUsers &&
      next.protocol === "shadowsocks"
    ) {
      notices.push(
        "当前内核与加密方式不支持订阅多用户（sing-box 仅 SS-2022 方法支持），已关闭该开关，改为共享密码",
      );
    }
    if (next.flowVision && !visionAllowed(next)) {
      notices.push("XTLS Vision 仅支持 TCP + TLS/Reality，已关闭 flow");
    }
    if (next.acceptProxyProtocol && !acceptProxyProtocolAllowed(next)) {
      next = { ...next, acceptProxyProtocol: false };
      notices.push("PROXY protocol 不支持当前内核与协议组合，已关闭");
    }
    next = {
      ...next,
      ssSubscriptionUsers: ssUsers,
      flowVision: next.flowVision && visionAllowed(next),
      flow: next.flowVision && visionAllowed(next) ? next.flow : "",
    };
    setForm(next);
    if (notices.length > 0) {
      toast(notices.join("；"), { icon: "⚠️", duration: 8000 });
    }
  };

  const changeProtocol = (protocol: string) => {
    if (
      form.acceptProxyProtocol &&
      !acceptProxyProtocolAllowed({ kernelType: form.kernelType, protocol })
    ) {
      toast("PROXY protocol 不支持 WireGuard 入站，已关闭", {
        icon: "⚠️",
        duration: 8000,
      });
    }
    const cap = protocolCap(caps, form.kernelType, protocol);
    const transport = cap?.transports.some((t) => t.type === form.transportType)
      ? form.transportType
      : cap?.transports.some((t) => t.type === "tcp")
        ? "tcp"
        : (cap?.transports[0]?.type ?? "tcp");
    const secs =
      cap?.transports.find((t) => t.type === transport)?.securities ?? [];

    setForm((prev) => {
      const security = pickSecurity(secs, prev.securityType);
      // Switching to Shadowsocks must not resurrect the removed
      // "none" method left over from an earlier selection.
      const methodReset =
        protocol === "shadowsocks" && (!prev.method || prev.method === "none");
      const method = methodReset
        ? (caps?.defaults.ssMethod ?? "2022-blake3-aes-128-gcm")
        : prev.method;

      return {
        ...prev,
        protocol,
        // QUIC protocols negotiate h3; drop any h2,http/1.1 leftover.
        alpn: protocol === "hysteria2" || protocol === "tuic" ? "" : prev.alpn,
        // Only Reality needs a uTLS fingerprint by default; QUIC/Naïve take
        // none, and switching away from Reality clears the Reality default
        // instead of leaking "chrome" onto AnyTLS/standard TLS.
        fingerprint:
          protocol === "hysteria2" ||
          protocol === "tuic" ||
          protocol === "naive"
            ? ""
            : security === "reality"
              ? prev.fingerprint || (caps?.defaults.fingerprint ?? "chrome")
              : prev.securityType === "reality"
                ? ""
                : prev.fingerprint,
        // NaïveProxy cannot use a self-signed certificate.
        certMode:
          protocol === "naive" && prev.certMode === "self"
            ? certModes.includes("acme")
              ? "acme"
              : "file"
            : prev.certMode,
        method,
        password: methodReset ? "" : prev.password,
        ssSubscriptionUsers:
          ssSubscriptionUsersAllowed({ ...prev, protocol, method }) &&
          prev.ssSubscriptionUsers,
        transportType: transport,
        securityType: security,
        // VLESS/VMess-only knobs must not ride into a protocol
        // where validation would then block the save.
        packetEncoding:
          protocol === "vless" || protocol === "vmess"
            ? prev.packetEncoding
            : "",
        flowVision: protocol === "vless" ? prev.flowVision : false,
        flow: protocol === "vless" ? prev.flow : "",
        acceptProxyProtocol:
          acceptProxyProtocolAllowed({
            kernelType: prev.kernelType,
            protocol,
          }) && prev.acceptProxyProtocol,
        sni: nextSni(prev.securityType, prev.sni, security),
        name:
          prev.name.trim() && isAutoName(prev.name)
            ? (PROTOCOL_LABELS[protocol] ?? protocol)
            : prev.name,
      };
    });
  };

  const changeTransport = (transportType: string) => {
    const secs =
      transports.find((t) => t.type === transportType)?.securities ?? [];
    const security = pickSecurity(secs, form.securityType);
    const next = { ...form, transportType, securityType: security };
    const dropFlow = form.flowVision && !visionAllowed(next);

    if (dropFlow)
      toast("XTLS Vision 仅支持 TCP + TLS/Reality，已关闭 flow", {
        icon: "⚠️",
        duration: 8000,
      });
    setForm((prev) => ({
      ...prev,
      transportType,
      securityType: security,
      sni: nextSni(prev.securityType, prev.sni, security),
      flowVision: dropFlow ? false : prev.flowVision,
      flow: dropFlow ? "" : prev.flow,
    }));
  };

  const changeSecurity = (securityType: string) => {
    const next = { ...form, securityType };
    const dropFlow = form.flowVision && !visionAllowed(next);

    if (dropFlow)
      toast("XTLS Vision 仅支持 TCP + TLS/Reality，已关闭 flow", {
        icon: "⚠️",
        duration: 8000,
      });
    setForm((prev) => ({
      ...prev,
      securityType,
      sni: nextSni(prev.securityType, prev.sni, securityType),
      flowVision: dropFlow ? false : prev.flowVision,
      flow: dropFlow ? "" : prev.flow,
    }));
  };

  /** Applying a form state that drops SS subscription users says so. */
  const applyForm = (next: InboundForm) => {
    if (
      form.ssSubscriptionUsers &&
      !next.ssSubscriptionUsers &&
      next.protocol === "shadowsocks"
    ) {
      toast(
        "当前内核与加密方式不支持订阅多用户（sing-box 仅 SS-2022 方法支持），已关闭该开关，改为共享密码",
        { icon: "⚠️", duration: 8000 },
      );
    }
    setForm(next);
  };

  const validate = (): string | null => {
    // A stored section that is not a JSON object cannot be shown
    // or edited here; saving the blank form over it would clear
    // it silently, so block naming the section(s) instead.
    if (form.malformedSections?.length)
      return `存量 ${form.malformedSections.join("、")} 不是合法的 JSON 对象，表单无法显示其内容；为避免保存时清空，请先修复该入站的存量数据`;
    if (!form.nodeId) return "请选择服务器";
    // Editing a stock row whose kernel was uninstalled must not
    // be blocked from a rename-only save by the frontend; the
    // backend decides (and reports) on save.
    const unchangedCombo =
      isEdit &&
      form.nodeId === initial.nodeId &&
      form.kernelType === initial.kernelType &&
      form.protocol === initial.protocol &&
      form.transportType === initial.transportType &&
      form.securityType === initial.securityType;

    if (!installedKernel && !unchangedCombo)
      return "该服务器还没有安装所选内核";
    if (!form.name.trim()) return "请输入名称";
    if (form.shareAddressMode === "custom" && !form.shareHost.trim())
      return "请输入自定义分享地址";
    if (
      form.shareAddressMode === "ipv4" &&
      !shareV4 &&
      !(isEdit && initial.shareAddressMode === "ipv4")
    )
      return "请先在服务器设置 IPv4 地址";
    if (
      form.shareAddressMode === "ipv6" &&
      !shareV6 &&
      !(isEdit && initial.shareAddressMode === "ipv6")
    )
      return "请先在服务器设置 IPv6 地址";
    if (form.port.trim()) {
      const port = Number(form.port);

      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return "端口必须在 1-65535 之间";
      }
    }
    if (form.sharePort.trim()) {
      const sp = Number(form.sharePort);

      if (!Number.isInteger(sp) || sp < 1 || sp > 65535) {
        return "分享端口必须在 1-65535 之间";
      }
    }
    // Never save a *new* combination the selected kernel does not
    // serve. An unchanged stock combo (legacy transport/security
    // the caps no longer list) is not the frontend's to block:
    // a rename-only save goes to the backend, which accepts or
    // rejects it visibly.
    if (caps && kernelInfo && !unchangedCombo) {
      if (!pCap) {
        return `${kernelInfo.name} 不支持 ${PROTOCOL_LABELS[form.protocol] ?? form.protocol}，请重新选择协议或内核`;
      }
      if (!transports.some((t) => t.type === form.transportType)) {
        return `${kernelInfo.name} 的 ${PROTOCOL_LABELS[form.protocol] ?? form.protocol} 不支持 ${TRANSPORT_LABELS[form.transportType] ?? form.transportType} 传输，请重新选择`;
      }
      if (!securities.includes(form.securityType)) {
        return `${kernelInfo.name} 的 ${PROTOCOL_LABELS[form.protocol] ?? form.protocol} + ${TRANSPORT_LABELS[form.transportType] ?? form.transportType} 不支持 ${SECURITY_LABELS[form.securityType] ?? form.securityType}，请重新选择`;
      }
    }
    if (form.acceptProxyProtocol && !acceptProxyProtocolAllowed(form)) {
      return form.protocol === "wireguard"
        ? "PROXY protocol 不支持 WireGuard 入站（Xray WireGuard 无 streamSettings），请关闭该选项"
        : "PROXY protocol 仅 Xray 内核支持，请关闭该选项或改用 Xray 内核";
    }
    if (
      form.protocol === "shadowsocks" &&
      (!form.method || form.method === "none")
    ) {
      return "请选择 Shadowsocks 加密方式（none 无加密，已移除）";
    }
    if (form.protocol === "vless" && form.flowVision) {
      if (
        !["xtls-rprx-vision", "xtls-rprx-vision-udp443"].includes(
          form.flow.trim() || "xtls-rprx-vision",
        )
      )
        return `VLESS flow「${form.flow}」不受支持，请改选 xtls-rprx-vision / xtls-rprx-vision-udp443 或关闭 Vision`;
      if (!visionAllowed(form))
        return "XTLS Vision 仅支持 TCP + TLS/Reality，请改传输/安全或关闭 Vision";
    }
    if (
      form.packetEncoding &&
      !["xudp", "packetaddr", "none"].includes(form.packetEncoding)
    )
      return `packetEncoding「${form.packetEncoding}」不受支持，请改选 xudp / packetaddr / none 或留空`;
    if (
      form.packetEncoding &&
      form.protocol !== "vless" &&
      form.protocol !== "vmess"
    )
      return "packetEncoding 仅适用于 VLESS/VMess，请在高级设置中清空该字段";
    if (form.certFingerprint.trim()) {
      const pin = form.certFingerprint.trim().replace(/[:\s-]/g, "");

      if (!/^[0-9a-fA-F]{64}$/.test(pin))
        return "certFingerprint 必须是 64 位 SHA-256 十六进制（可带冒号分隔），或留空不钉扎";
    }
    if (
      form.securityType === "tls" &&
      !form.sni.trim() &&
      !(
        sniOptionalProtocols.includes(form.protocol) && certMode === "self"
      )
    ) {
      return sniOptionalProtocols.includes(form.protocol)
        ? "TLS 需要填写域名 (SNI)：仅自签证书可留空（默认 www.bing.com），文件/ACME 证书需填证书对应域名"
        : "TLS 需要填写域名 (SNI)";
    }
    if (form.listen.trim() && !isIpAddress(form.listen)) {
      return "监听地址不是合法 IP（填 :: / 0.0.0.0 / 127.0.0.1 等，不要带端口或域名）";
    }
    if (form.securityType === "shadowtls") {
      const version = form.shadowTlsVersion.trim() || "3";

      if (form.shadowTlsStrictMode && version !== "3")
        return "ShadowTLS strictMode（strict_mode）仅 v3 支持，请改选 v3 或关闭";
      if (
        form.shadowTlsWildcardSni.trim() &&
        form.shadowTlsWildcardSni.trim() !== "off" &&
        version !== "3"
      )
        return "ShadowTLS wildcardSni（wildcard_sni）仅 v3 支持，请改选 v3 或改为 off";
      const handshakeFor = form.shadowTlsHandshakeForServerName.trim();

      if (handshakeFor) {
        try {
          const parsed: unknown = JSON.parse(handshakeFor);

          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
            return 'ShadowTLS handshakeForServerName 必须是 JSON 对象，如 {"example.com":{"server":"cdn.example.com","server_port":443}}';
        } catch {
          return 'ShadowTLS handshakeForServerName 不是合法 JSON，格式如 {"example.com":{"server":"cdn.example.com","server_port":443}}';
        }
      }
    }
    if (form.securityType === "tls" && form.sni.trim()) {
      const sni = form.sni.trim();

      // Same shape the backend accepts: a bare host name (or IP for
      // self/file certs), never a URL or host:port.
      if (/[\s/:]/.test(sni.replace(/^\[|\]$/g, "")) && !sni.includes("::")) {
        return "SNI 只填域名或 IP，不要带协议、路径或端口";
      }
    }
    if (form.securityType === "tls" && certMode === "acme") {
      if (!form.sni.trim()) return "自动申请证书需要填写解析到该服务器的域名";
      if (
        /^\d{1,3}(\.\d{1,3}){3}$/.test(form.sni.trim()) ||
        form.sni.includes(":")
      ) {
        return "自动申请证书需要填写解析到该服务器的域名 (SNI)，不能是 IP";
      }
      const needKey = !(isEdit && form.acmeDnsSet);

      if (form.acmeDns === "cloudflare" && needKey && !form.acmeDnsKey.trim()) {
        return "请填写 Cloudflare API Token";
      }
      if (
        form.acmeDns === "alidns" &&
        needKey &&
        (!form.acmeDnsKey.trim() || !form.acmeDnsSecret.trim())
      ) {
        return "请填写阿里云 AccessKey ID 和 Secret";
      }
    }
    if (form.protocol === "hysteria2" && form.portHopping.trim()) {
      const m = form.portHopping.trim().match(/^(\d+)\s*[-:]\s*(\d+)$/);

      if (
        !m ||
        Number(m[1]) < 1 ||
        Number(m[2]) > 65535 ||
        Number(m[1]) >= Number(m[2])
      ) {
        return "端口跳跃格式为 起始-结束（1-65535），例如 20000-30000";
      }
    }
    if (form.protocol === "hysteria2" && form.obfsPassword.trim()) {
      const pw = form.obfsPassword.trim();

      if (pw.length > 128 || /[\s,"]/.test(pw)) {
        return "混淆密码不能包含空白、逗号或引号，且长度不超过 128";
      }
    }
    if (form.protocol === "mieru" && form.mieruMtu.trim()) {
      const mtu = Number(form.mieruMtu);

      if (mtu !== 0 && (!Number.isInteger(mtu) || mtu < 1280 || mtu > 1500)) {
        return "Mieru MTU 应在 1280-1500 之间（0/留空用默认）";
      }
    }
    if (form.securityType === "tls" && certMode === "file") {
      // Certificate and key are a pair: one without the other is
      // rejected by the backend instead of silently self-signing.
      if (!form.certFile.trim() && !form.keyFile.trim()) {
        return "请填写证书和私钥在服务器上的路径（两者必须成对填写）";
      }
      if (!form.certFile.trim())
        return "已填私钥路径，还需填写证书路径（成对）";
      if (!form.keyFile.trim()) return "已填证书路径，还需填写私钥路径（成对）";
      if (
        !form.certFile.trim().startsWith("/") ||
        !form.keyFile.trim().startsWith("/")
      ) {
        return "证书和私钥路径应为服务器上的绝对路径（以 / 开头）";
      }
    }
    if (
      form.protocol === "naive" &&
      form.securityType === "tls" &&
      certMode === "self"
    ) {
      return "NaïveProxy 不能使用自签证书，请改用自动申请证书（ACME）或服务器上的证书文件";
    }
    if (form.protocol === "vmess" && form.alterId.trim()) {
      const aid = Number(form.alterId);

      if (!Number.isInteger(aid) || aid < 0 || aid > 65535) {
        return "VMess alterId 应在 0-65535 之间（现代客户端填 0）";
      }
    }
    if (form.protocol === "hysteria2") {
      const hasSizes =
        Boolean(form.geckoMinPacketSize.trim()) ||
        Boolean(form.geckoMaxPacketSize.trim());

      if (hasSizes && form.obfsType !== "gecko")
        return "Gecko 包大小仅混淆类型为 Gecko 时可用，请清空包大小或改选 Gecko";
      if (form.obfsType === "gecko" && !form.obfsPassword.trim())
        return "混淆类型为 Gecko 时需要填写混淆密码，或改回 Salamander 并留空密码表示不启用";
      if (
        form.obfsType === "salamander" &&
        !form.obfsPassword.trim() &&
        form.preservedSettings &&
        ["obfsType", "obfs_type", "obfs-type", "obfs"].some(
          (k) => k in (form.preservedSettings as object),
        )
      )
        return "存量混淆类型为 Salamander 但没有混淆密码，请填写混淆密码，或清空后改选 Gecko/无混淆";
      if (form.obfsType === "gecko") {
        const min = form.geckoMinPacketSize.trim()
          ? Number(form.geckoMinPacketSize)
          : null;
        const max = form.geckoMaxPacketSize.trim()
          ? Number(form.geckoMaxPacketSize)
          : null;
        // Backend bounds and kernel-default cross-check (512/1200).
        const effMin = min ?? 512;
        const effMax = max ?? 1200;

        if (
          (min !== null && (!Number.isInteger(min) || min < 1 || min > 2048)) ||
          (max !== null && (!Number.isInteger(max) || max < 1 || max > 2048)) ||
          effMin > effMax
        ) {
          return "Gecko 包大小应在 1-2048 之间，且最小值不大于最大值（留空默认 512/1200）";
        }
      }
    }
    if (
      (form.protocol === "naive" || form.protocol === "tuic") &&
      form.congestionControl &&
      !(CONGESTION_CONTROLS[form.protocol] ?? []).includes(
        form.congestionControl,
      )
    ) {
      return form.protocol === "naive"
        ? "NaïveProxy congestionControl 支持 bbr / cubic / reno"
        : "TUIC congestionControl 支持 bbr / cubic / new_reno";
    }
    if (form.protocol === "naive") {
      if (parseExtraHeaders(form.extraHeaders) === null) {
        return "额外请求头每行一条，格式为 名称: 值，且名称不能重复";
      }
      if (form.insecureConcurrency.trim()) {
        const n = Number(form.insecureConcurrency);

        if (!Number.isInteger(n) || n < 0 || n > 128) {
          return "insecureConcurrency 应在 0-128 之间";
        }
      }
    }
    if (form.transportType === "ws") {
      if (parseExtraHeaders(form.wsHeaders) === null) {
        return "WS 请求头每行一条，格式为 名称: 值，且名称不能重复";
      }
      if (form.wsMaxEarlyData.trim()) {
        const n = Number(form.wsMaxEarlyData);

        if (!Number.isInteger(n) || n < 0 || n > 1048576) {
          return "maxEarlyData 应在 0-1048576 之间";
        }
      }
    }
    if (form.protocol === "hysteria2") {
      for (const [label, v] of [
        ["上行带宽 (up)", form.hy2Up],
        ["下行带宽 (down)", form.hy2Down],
      ] as const) {
        if (v.trim() && !/^\d+(\.\d+)?\s*(mbps|gbps|kbps)?$/i.test(v.trim())) {
          return `${label} 填数字（Mbps），例如 100 或 100 Mbps`;
        }
      }
      if (
        form.hy2HopInterval.trim() &&
        !/^\d+\s*(s|m)?$/i.test(form.hy2HopInterval.trim())
      ) {
        return "端口跳跃间隔 (hopInterval) 格式为 30s 这类时长";
      }
    }
    if (form.protocol === "tuic") {
      for (const [label, v] of [
        ["authTimeout", form.tuicAuthTimeout],
        ["heartbeat", form.tuicHeartbeat],
      ] as const) {
        if (v.trim()) {
          const n = Number(v);

          if (!Number.isInteger(n) || n < 0 || n > 3600) {
            return `${label} 应在 0-3600 秒之间（0 表示不设置）`;
          }
        }
      }
    }
    if (
      form.protocol === "tuic" &&
      form.tuicUdpOverStream &&
      form.tuicUdpRelayMode.trim()
    ) {
      return "TUIC udpOverStream 与 udpRelayMode 不能同时设置，请只保留一处";
    }
    if (
      form.protocol === "snell" &&
      (form.snellVersion || defaultSnellVersion) === "6" &&
      form.snellObfs.trim()
    ) {
      return "Snell v6 不支持 obfs，请清空混淆或改用 v4/v5";
    }
    if (
      form.securityType === "shadowtls" &&
      !["", "2", "3"].includes(form.shadowTlsVersion.trim())
    ) {
      // A stored 0/1/4 is invalid (v1 has no password auth);
      // it must be fixed explicitly, never silently saved as
      // the v3 default.
      return `ShadowTLS 协议版本 ${form.shadowTlsVersion} 不受支持，请选择默认（v3）或 v2`;
    }
    if (
      form.securityType === "shadowtls" &&
      form.shadowTlsHandshakePort.trim()
    ) {
      const hp = Number(form.shadowTlsHandshakePort);

      if (!Number.isInteger(hp) || hp < 1 || hp > 65535) {
        return "ShadowTLS 握手端口应在 1-65535 之间";
      }
    }
    if (form.protocol === "wireguard") {
      if (form.wgAddress.trim() && !ipListValid(form.wgAddress)) {
        return "服务端隧道地址 (address) 应为 IP 或 CIDR，多个逗号分隔，例如 10.0.0.1/32, fd00::1/128";
      }
      if (form.wgPeerAddress.trim() && !ipListValid(form.wgPeerAddress)) {
        return "客户端隧道地址 (peerAddress) 应为 IP 或 CIDR，多个逗号分隔，例如 10.0.0.2 或 10.0.0.2/32";
      }
      if (form.wgAllowedIps.trim() && !ipListValid(form.wgAllowedIps)) {
        return "客户端允许网段 (allowedIps) 应为 CIDR，多个逗号分隔，例如 0.0.0.0/0, ::/0";
      }
    }
    if (form.protocol === "mieru" && form.mieruPortRange.trim()) {
      const m = form.mieruPortRange.trim().match(/^(\d+)\s*[-:]\s*(\d+)$/);

      if (
        !m ||
        Number(m[1]) < 1 ||
        Number(m[2]) > 65535 ||
        Number(m[1]) > Number(m[2])
      ) {
        return "Mieru 端口范围 (portRange) 格式为 起始-结束，例如 9998-9999";
      }
    }
    if (form.protocol === "mieru" && form.mieruTrafficPattern.trim()) {
      const text = form.mieruTrafficPattern.trim();

      // A stored non-string/object pattern loads as its JSON
      // text ("42", "[1,2]"): name it here instead of sending
      // it back as a pattern string with changed meaning.
      if (
        /^-?\d+(\.\d+)?$/.test(text) ||
        ["true", "false", "null"].includes(text)
      )
        return "trafficPattern 应为 base64 模式串或 JSON 对象，当前存量值类型异常，请清空或改填";
      if (text.startsWith("{") || text.startsWith("[")) {
        // Object form typed/loaded as JSON text; a broken edit
        // must fail here, not be sent as a pattern string.
        try {
          const parsed = JSON.parse(text);

          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
            return 'trafficPattern 对象形式应为 JSON 对象，例如 {"seed":42}';
        } catch {
          return "trafficPattern 对象形式不是合法的 JSON";
        }
      }
    }
    if (form.protocol === "wireguard") {
      if (form.wgReserved.trim()) {
        const parts = form.wgReserved.split(/[,，\s]+/).filter(Boolean);

        if (
          parts.length !== 3 ||
          parts.some((x) => !/^\d+$/.test(x) || Number(x) > 255)
        ) {
          return "reserved 应为 3 个 0-255 的数字，逗号分隔，例如 1,2,3";
        }
      }
      if (form.wgKeepalive.trim()) {
        const n = Number(form.wgKeepalive);

        if (!Number.isInteger(n) || n < 1 || n > 3600) {
          return "keepalive 应在 1-3600 秒之间";
        }
      }
    }
    if (form.protocol === "shadowsocks" && form.ssMultiplex) {
      if (
        form.ssMuxProtocol &&
        !["smux", "yamux", "h2mux"].includes(form.ssMuxProtocol)
      ) {
        return "multiplexOpts.protocol 支持 smux / yamux / h2mux";
      }
      for (const [label, v] of [
        ["maxConnections", form.ssMuxMaxConnections],
        ["minStreams", form.ssMuxMinStreams],
        ["maxStreams", form.ssMuxMaxStreams],
      ] as const) {
        if (v.trim()) {
          const n = Number(v);

          if (!Number.isInteger(n) || n < 1 || n > 65535) {
            return `multiplexOpts.${label} 应在 1-65535 之间`;
          }
        }
      }
      for (const [label, v] of [
        ["brutal.upMbps", form.ssMuxBrutalUp],
        ["brutal.downMbps", form.ssMuxBrutalDown],
      ] as const) {
        if (v.trim()) {
          const n = Number(v);

          if (!Number.isInteger(n) || n < 1 || n > 100000) {
            return `multiplexOpts.${label} 应在 1-100000 Mbps 之间`;
          }
        }
      }
    }
    if (form.protocol === "anytls") {
      for (const [label, v, lo, hi] of [
        ["idleSessionCheckInterval", form.idleSessionCheckInterval, 5, 3600],
        ["idleSessionTimeout", form.idleSessionTimeout, 5, 86400],
        ["minIdleSession", form.minIdleSession, 0, 16],
      ] as const) {
        if (v.trim()) {
          const n = Number(v);

          if (!Number.isInteger(n) || n < lo || n > hi)
            return `AnyTLS ${label} 应在 ${lo}-${hi} 之间`;
        }
      }
    }
    if (form.protocol === "wireguard" && form.wgMtu.trim()) {
      const n = Number(form.wgMtu);

      if (!Number.isInteger(n) || n < 0)
        return "WireGuard MTU 应为非负整数（0/留空用默认）";
    }
    if (form.protocol === "mieru" && form.mieruMtu.trim()) {
      const n = Number(form.mieruMtu);

      if (n !== 0 && (!Number.isInteger(n) || n < 1280 || n > 1500))
        return "Mieru MTU 应在 1280-1500 之间（0/留空用默认）";
    }
    if (
      form.securityType === "reality" &&
      form.realityXver.trim() &&
      !["0", "1", "2"].includes(form.realityXver.trim())
    )
      return "Reality xver 应为 0 / 1 / 2";
    if (
      form.protocol === "shadowsocks" &&
      form.ssUdpOverTcpVersion.trim() &&
      !["1", "2"].includes(form.ssUdpOverTcpVersion.trim())
    )
      return "udpOverTcpVersion 应为 1 或 2";
    if (form.extra.trim()) {
      try {
        const parsed = JSON.parse(form.extra);

        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return "高级配置必须是 JSON 对象";
        }
      } catch {
        return "高级配置不是合法的 JSON";
      }
    }

    return null;
  };

  const submit = async () => {
    if (savingRef.current) return;
    const err = validate();

    if (err) {
      toast.error(err);
      // The field may be in the folded section.
      setShowAdvanced(true);

      return;
    }
    savingRef.current = true;
    setSaving(true);
    try {
      const payload = toPayload({
        ...form,
        certMode,
        snellVersion: form.snellVersion || defaultSnellVersion,
      });
      const res = isEdit
        ? await updateInbound(payload)
        : await createInbound(payload);

      if (res.code !== 0) {
        const prev = inbounds.find((i) => i.id === form.id);

        if (
          isEdit &&
          prev &&
          (await savedDespiteDrop(res, prev.id, prev.updatedTime))
        ) {
          toast.success(DROP_NOTICE, { duration: 6000 });
          onOpenChange(false);
          onSaved();

          return;
        }
        if (!isEdit && isAmbiguousFailure(res)) {
          // No id to verify against: the inbound may already
          // exist, and resubmitting would create a duplicate.
          // Refresh the list behind the modal first.
          onSaved();
          toast.error(
            "请求超时，结果未知：入站可能已创建，已刷新列表，请先确认再决定是否重试，避免重复创建",
            { duration: 8000 },
          );

          return;
        }
        toast.error(res.msg || "保存失败");

        return;
      }
      if (res.msg && res.msg !== "操作成功") {
        toast(res.msg, { icon: "⚠️", duration: 10000 });
      } else {
        toast.success(isEdit ? "已保存并下发" : "已创建并下发");
      }
      onOpenChange(false);
      onSaved();
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const nodeOptions = eligibleNodes(nodes);
  // TUIC / NaïveProxy congestion control; a stored value outside the
  // known list stays selectable so editing does not silently drop it.
  const congestionBase = CONGESTION_CONTROLS[form.protocol] ?? [];
  const congestionOptions = congestionBase.includes(form.congestionControl)
    ? congestionBase
    : form.congestionControl
      ? [...congestionBase, form.congestionControl]
      : congestionBase;
  const congestionSelect = (
    <Select
      description="随分享与订阅下发给客户端；留空用客户端默认"
      label="拥塞控制 (congestionControl)"
      selectedKeys={[form.congestionControl || "default"]}
      onSelectionChange={(keys) => {
        const v = String(Array.from(keys)[0] ?? "default");

        set("congestionControl", v === "default" ? "" : v);
      }}
    >
      <SelectItem key="default" textValue="默认（不下发）">
        默认（不下发，用客户端默认）
      </SelectItem>
      {congestionOptions.map((c) => (
        <SelectItem key={c} textValue={c}>
          {c}
        </SelectItem>
      ))}
    </Select>
  );

  // VLESS/VMess packet encoding; a stored value outside the known
  // list stays selectable so editing does not silently drop it.
  const packetEncodingOptions = [
    "xudp",
    "packetaddr",
    "none",
    ...(form.packetEncoding &&
    !["xudp", "packetaddr", "none"].includes(form.packetEncoding)
      ? [form.packetEncoding]
      : []),
  ];
  const packetEncodingSelect = (
    <Select
      description="客户端 UDP 包编码方式，随分享与订阅下发；packetaddr 需客户端支持，none 为不做编码封装"
      label="UDP 包编码 (packet-encoding)"
      selectedKeys={[form.packetEncoding || "default"]}
      onSelectionChange={(keys) => {
        const v = String(Array.from(keys)[0] ?? "default");

        set("packetEncoding", v === "default" ? "" : v);
      }}
    >
      <SelectItem key="default" textValue="默认（不下发）">
        默认（不下发，用客户端默认）
      </SelectItem>
      {packetEncodingOptions.map((o) => (
        <SelectItem key={o} textValue={o}>
          {o}
        </SelectItem>
      ))}
    </Select>
  );
  const udpSwitch = (
    <div className="flex items-start gap-2">
      <Switch
        isSelected={form.udp}
        size="sm"
        onValueChange={(v) => set("udp", v)}
      />
      <div>
        <p className="text-sm">UDP 转发</p>
        <p className="text-xs text-default-500">
          允许经此节点转发 UDP，随分享与订阅下发；关闭后客户端只走
          TCP，防火墙也不放行该端口的 UDP
        </p>
      </div>
    </div>
  );
  // Reality hybrid key exchange: backend/subscription honour it
  // for VLESS/VMess/Trojan Reality alike, so the switch shows for
  // all three (it was VLESS-only, leaving VMess/Trojan stuck on).
  const mlkemSwitch = (
    <div className="flex items-start gap-2">
      <Switch
        isSelected={form.vlessSupportX25519Mlkem768}
        size="sm"
        onValueChange={(v) => set("vlessSupportX25519Mlkem768", v)}
      />
      <div>
        <p className="text-sm">
          支持 X25519MLKEM768（support-x25519mlkem768）
        </p>
        <p className="text-xs text-default-500">
          Reality 混合密钥交换，需内核与客户端都支持；默认开启，不支持的客户端会自动回退
        </p>
      </div>
    </div>
  );
  const tcpFastOpenSwitch = (
    <div className="flex items-start gap-2">
      <Switch
        isSelected={form.tcpFastOpen}
        size="sm"
        onValueChange={(v) => set("tcpFastOpen", v)}
      />
      <div>
        <p className="text-sm">TCP Fast Open (tcp-fast-open)</p>
        <p className="text-xs text-default-500">
          服务端开启 TFO
          降低建连延迟，需服务器系统内核支持；随分享与订阅下发给客户端
        </p>
      </div>
    </div>
  );
  // Generic dnsStrategy (non-Mieru): client IP-version strategy.
  // A stored value outside the known list stays selectable.
  const dnsStrategyOptions = [
    "prefer_ipv4",
    "prefer_ipv6",
    "ipv4_only",
    "ipv6_only",
    ...(form.dnsStrategy &&
    !["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"].includes(
      form.dnsStrategy,
    )
      ? [form.dnsStrategy]
      : []),
  ];
  const dnsStrategySelect = (
    <Select
      description="客户端 DNS/IP 版本策略，随分享与订阅下发；留空用客户端默认"
      label="dnsStrategy（可选）"
      selectedKeys={[form.dnsStrategy || "default"]}
      onSelectionChange={(keys) => {
        const v = String(Array.from(keys)[0] ?? "default");

        set("dnsStrategy", v === "default" ? "" : v);
      }}
    >
      <SelectItem key="default" textValue="默认（不下发）">
        默认（不下发，用客户端默认）
      </SelectItem>
      {dnsStrategyOptions.map((o) => (
        <SelectItem key={o} textValue={o}>
          {o}
        </SelectItem>
      ))}
    </Select>
  );

  return (
    <Modal
      classNames={{
        base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
      }}
      isOpen={isOpen}
      placement="center"
      scrollBehavior="inside"
      size="2xl"
      onOpenChange={onOpenChange}
    >
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader>
              <h2 className="text-base font-semibold">
                {isEdit ? "编辑入站" : "新建入站"}
              </h2>
            </ModalHeader>
            <ModalBody>
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <Select
                    isDisabled={isEdit}
                    label="服务器"
                    placeholder="选择服务器"
                    selectedKeys={form.nodeId ? [form.nodeId] : []}
                    onSelectionChange={(keys) =>
                      set("nodeId", String(Array.from(keys)[0] ?? ""))
                    }
                  >
                    {nodeOptions.map((n) => (
                      <SelectItem
                        key={String(n.id)}
                        textValue={
                          n.status === 1 ? n.name : `${n.name}（离线）`
                        }
                      >
                        {n.status === 1 ? n.name : `${n.name}（离线）`}
                      </SelectItem>
                    ))}
                  </Select>
                  <Select
                    isDisabled={isEdit}
                    label="内核"
                    selectedKeys={[form.kernelType]}
                    onSelectionChange={(keys) =>
                      changeKernel(String(Array.from(keys)[0] ?? "xray"))
                    }
                  >
                    {form.kernelType &&
                      !implementedKernels.some(
                        (k) => k.type === form.kernelType,
                      ) && (
                        <SelectItem
                          key={form.kernelType}
                          textValue={`当前值 ${form.kernelType}`}
                        >
                          {`当前值 ${form.kernelType}`}
                        </SelectItem>
                      )}
                    {implementedKernels.map((k) => (
                      <SelectItem key={k.type} textValue={k.name}>
                        {k.name}
                      </SelectItem>
                    ))}
                  </Select>
                </div>

                {form.nodeId && !installedKernel && (
                  <div className="flex items-center justify-between gap-3 rounded-lg bg-warning/10 px-3 py-2 text-sm">
                    <span className="text-warning-700 dark:text-warning-400">
                      该服务器还没有安装 {kernelInfo?.name ?? form.kernelType}
                    </span>
                    <Button
                      color="warning"
                      size="sm"
                      variant="flat"
                      onPress={() =>
                        onInstallKernel(Number(form.nodeId), form.kernelType)
                      }
                    >
                      去安装
                    </Button>
                  </div>
                )}

                {form.malformedSections?.length ||
                form.aliasConflicts?.length ? (
                  <div className="space-y-1 rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-xs text-warning-700 dark:text-warning">
                    {form.malformedSections?.map((m) => (
                      <p key={m}>
                        存量 {m} 不是合法的 JSON
                        对象，表单无法显示其内容，保存会被阻止以免清空，请先修复存量数据。
                      </p>
                    ))}
                    {form.aliasConflicts?.map((c, i) => (
                      <p key={`${i}-${c}`}>{c}。</p>
                    ))}
                  </div>
                ) : null}

                {!isEdit && (
                  <div>
                    <p className="mb-1.5 text-sm text-default-600">模板</p>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {(() => {
                        const all = presetsFor(caps, form.kernelType);
                        const isActive = (p: (typeof all)[number]) =>
                          form.protocol === p.protocol &&
                          form.transportType === p.transport &&
                          form.securityType === p.security;
                        // Keep a chosen template in view even when folded.
                        const folded =
                          !showAllPresets &&
                          all.length > PRESETS_SHOWN + 1 &&
                          !all.slice(PRESETS_SHOWN).some(isActive);
                        const shown = folded
                          ? all.slice(0, PRESETS_SHOWN)
                          : all;

                        return (
                          <>
                            {shown.map((p) => (
                              <button
                                key={p.key}
                                className={`rounded-lg border px-3 py-2 text-left transition-colors ${
                                  isActive(p)
                                    ? "border-foreground"
                                    : "border-divider hover:bg-default-50"
                                }`}
                                type="button"
                                onClick={() =>
                                  applyForm(applyPreset(form, p, caps))
                                }
                              >
                                <div className="text-sm">{p.label}</div>
                                <div className="truncate text-xs text-default-400">
                                  {p.description}
                                </div>
                              </button>
                            ))}
                            {folded && (
                              <button
                                className="flex items-center gap-1 rounded-lg border border-dashed border-divider px-3 py-2 text-left text-sm text-default-500 transition-colors hover:bg-default-50 hover:text-foreground"
                                type="button"
                                onClick={() => setShowAllPresets(true)}
                              >
                                更多模板（{all.length - PRESETS_SHOWN}）
                                <ChevronDown className="h-4 w-4" />
                              </button>
                            )}
                          </>
                        );
                      })()}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <Input
                    label="名称"
                    placeholder="例如：东京-Reality"
                    value={form.name}
                    variant="bordered"
                    onChange={(e) => set("name", e.target.value)}
                  />
                  <Input
                    label="端口"
                    placeholder={
                      isEdit
                        ? "留空保留原端口"
                        : selectedNodePortRange
                          ? `留空在 ${selectedNodePortRange} 内自动分配`
                          : "留空自动分配"
                    }
                    type="number"
                    value={form.port}
                    variant="bordered"
                    onChange={(e) => set("port", e.target.value)}
                  />
                </div>
                {portOutsideServerRange && (
                  <p className="text-xs text-warning">
                    端口 {enteredPort} 不在服务器可用端口范围（
                    {selectedNodePortRange}）内，请确认防火墙或 NAT 已放行
                  </p>
                )}

                {(form.protocol === "socks" || form.protocol === "http") && (
                  <p className="text-xs text-warning">
                    {PROTOCOL_LABELS[form.protocol]}
                    不加密，流量和密码都是明文，适合内网或经加密线路中转后使用
                  </p>
                )}
                {form.securityType === "tls" && (
                  <div className="space-y-3 rounded-lg border border-divider p-3">
                    <p className="text-sm font-medium">TLS</p>
                    {form.protocol === "naive" && (
                      <p className="text-xs text-warning">
                        NaïveProxy 伪装成正常 HTTPS，客户端只信任公共 CA
                        签发的证书，不能使用自签证书；请用自动申请证书（ACME）或服务器上的证书文件。
                      </p>
                    )}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <Input
                        label="域名 (SNI)"
                        placeholder={
                          sniOptionalProtocols.includes(form.protocol) &&
                          certMode === "self"
                            ? "留空使用 www.bing.com（自签）"
                            : "node.example.com"
                        }
                        value={form.sni}
                        variant="bordered"
                        onChange={(e) => set("sni", e.target.value)}
                      />
                      <Select
                        label="证书"
                        selectedKeys={[certMode]}
                        onSelectionChange={(keys) =>
                          set(
                            "certMode",
                            String(Array.from(keys)[0] ?? certMode),
                          )
                        }
                      >
                        {certModes.map((m) => (
                          <SelectItem
                            key={m}
                            textValue={CERT_MODE_LABELS[m] ?? m}
                          >
                            {CERT_MODE_LABELS[m] ?? m}
                          </SelectItem>
                        ))}
                      </Select>
                    </div>
                    {certMode === "acme" && (
                      <div className="space-y-3">
                        <p className="text-xs text-default-500">
                          由 sing-box 向 Let&apos;s Encrypt
                          申请并自动续期，域名需要解析到该服务器。 HTTP
                          验证要求服务器 80 端口可从公网访问；用 DNS
                          验证则不需要。
                        </p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <Input
                            label="邮箱（可选）"
                            placeholder="用于证书到期提醒"
                            value={form.acmeEmail}
                            variant="bordered"
                            onChange={(e) => set("acmeEmail", e.target.value)}
                          />
                          <Select
                            label="验证方式"
                            selectedKeys={[form.acmeDns || "http"]}
                            onSelectionChange={(keys) => {
                              const v = String(Array.from(keys)[0] ?? "http");

                              setForm((prev) => ({
                                ...prev,
                                acmeDns: v === "http" ? "" : v,
                                acmeDnsKey: "",
                                acmeDnsSecret: "",
                                acmeDnsSet: false,
                              }));
                            }}
                          >
                            {Object.entries(ACME_DNS_LABELS).map(
                              ([k, label]) => (
                                <SelectItem key={k || "http"} textValue={label}>
                                  {label}
                                </SelectItem>
                              ),
                            )}
                          </Select>
                        </div>
                        {form.acmeDns && (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <Input
                              label={
                                form.acmeDns === "cloudflare"
                                  ? "API Token"
                                  : "AccessKey ID"
                              }
                              placeholder={
                                form.acmeDnsSet
                                  ? "已保存，留空不修改"
                                  : undefined
                              }
                              type="password"
                              value={form.acmeDnsKey}
                              variant="bordered"
                              onChange={(e) =>
                                set("acmeDnsKey", e.target.value)
                              }
                            />
                            {form.acmeDns === "alidns" && (
                              <Input
                                label="AccessKey Secret"
                                placeholder={
                                  form.acmeDnsSet
                                    ? "已保存，留空不修改"
                                    : undefined
                                }
                                type="password"
                                value={form.acmeDnsSecret}
                                variant="bordered"
                                onChange={(e) =>
                                  set("acmeDnsSecret", e.target.value)
                                }
                              />
                            )}
                          </div>
                        )}
                      </div>
                    )}
                    {certMode === "file" && (
                      <div className="space-y-2">
                        <p className="text-xs text-default-500">
                          证书与私钥必须成对填写，都是服务器上的绝对路径；只填一个会被拒绝保存。SNI
                          应与证书覆盖的域名一致。
                        </p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <Input
                            label="证书路径"
                            placeholder="/etc/ssl/fullchain.pem"
                            value={form.certFile}
                            variant="bordered"
                            onChange={(e) => set("certFile", e.target.value)}
                          />
                          <Input
                            label="私钥路径"
                            placeholder="/etc/ssl/privkey.pem"
                            value={form.keyFile}
                            variant="bordered"
                            onChange={(e) => set("keyFile", e.target.value)}
                          />
                        </div>
                      </div>
                    )}
                    {form.protocol !== "hysteria2" &&
                      form.protocol !== "tuic" && (
                        <Input
                          label="ALPN（可选）"
                          placeholder="h2,http/1.1"
                          value={form.alpn}
                          variant="bordered"
                          onChange={(e) => set("alpn", e.target.value)}
                        />
                      )}
                  </div>
                )}

                <button
                  aria-expanded={showAdvanced}
                  className="flex items-center gap-1 whitespace-nowrap text-sm text-default-500 hover:text-foreground"
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                >
                  <ChevronRight
                    className={`h-4 w-4 transition-transform ${showAdvanced ? "rotate-90" : ""}`}
                  />
                  高级设置
                  {!showAdvanced && (
                    <span className="hidden text-xs text-default-400 sm:inline">
                      （协议、传输、UUID、密钥、监听、中转与限速；留空自动生成）
                    </span>
                  )}
                </button>
                {showAdvanced && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <Select
                        isDisabled={isEdit}
                        label="协议"
                        selectedKeys={[form.protocol]}
                        onSelectionChange={(keys) =>
                          changeProtocol(String(Array.from(keys)[0] ?? "vless"))
                        }
                      >
                        {form.protocol &&
                          !(kernelInfo?.protocols ?? []).some(
                            (p) => p.protocol === form.protocol,
                          ) && (
                            <SelectItem
                              key={form.protocol}
                              textValue={`当前值 ${form.protocol}`}
                            >
                              {`当前值 ${form.protocol}`}
                            </SelectItem>
                          )}
                        {(kernelInfo?.protocols ?? []).map((p) => (
                          <SelectItem
                            key={p.protocol}
                            textValue={
                              PROTOCOL_LABELS[p.protocol] ?? p.protocol
                            }
                          >
                            {PROTOCOL_LABELS[p.protocol] ?? p.protocol}
                          </SelectItem>
                        ))}
                      </Select>
                      <Select
                        isDisabled={transports.length <= 1}
                        label="传输"
                        selectedKeys={[form.transportType]}
                        onSelectionChange={(keys) =>
                          changeTransport(String(Array.from(keys)[0] ?? "tcp"))
                        }
                      >
                        {form.transportType &&
                          !transports.some(
                            (t) => t.type === form.transportType,
                          ) && (
                            <SelectItem
                              key={form.transportType}
                              textValue={`当前值 ${form.transportType}`}
                            >
                              {`当前值 ${form.transportType}`}
                            </SelectItem>
                          )}
                        {transports.map((t) => (
                          <SelectItem
                            key={t.type}
                            textValue={TRANSPORT_LABELS[t.type] ?? t.type}
                          >
                            {TRANSPORT_LABELS[t.type] ?? t.type}
                          </SelectItem>
                        ))}
                      </Select>
                      <Select
                        isDisabled={securities.length <= 1}
                        label="安全"
                        selectedKeys={[form.securityType]}
                        onSelectionChange={(keys) =>
                          changeSecurity(String(Array.from(keys)[0] ?? "none"))
                        }
                      >
                        {form.securityType &&
                          !securities.includes(form.securityType) && (
                            <SelectItem
                              key={form.securityType}
                              textValue={`当前值 ${form.securityType}`}
                            >
                              {`当前值 ${form.securityType}`}
                            </SelectItem>
                          )}
                        {securities.map((s) => (
                          <SelectItem
                            key={s}
                            textValue={SECURITY_LABELS[s] ?? s}
                          >
                            {SECURITY_LABELS[s] ?? s}
                          </SelectItem>
                        ))}
                      </Select>
                    </div>

                    {subscriptionCredentialProtocols.includes(
                      form.protocol,
                    ) && (
                      <p className="text-xs text-default-500">
                        登录凭据（UUID / 密码 / 用户名）本地入站不生效，实际凭据见订阅：每个订阅有独立凭据，管理员客户端用其专属凭据，此处无需填写。
                      </p>
                    )}
                    {(form.securityType === "tls" ||
                      form.securityType === "reality") &&
                      form.protocol !== "hysteria2" &&
                      form.protocol !== "tuic" &&
                      form.protocol !== "naive" && (
                        <Input
                          description="客户端 uTLS 指纹，随分享与订阅下发；留空不下发，用客户端默认。导入节点原有的值会原样保留，保存不会丢失"
                          label="TLS 指纹 (fingerprint)"
                          placeholder="chrome"
                          value={form.fingerprint}
                          variant="bordered"
                          onChange={(e) => set("fingerprint", e.target.value)}
                        />
                      )}
                    {(form.securityType === "tls" ||
                      form.securityType === "reality" ||
                      form.certFingerprint) && (
                      <Input
                        description="客户端钉扎校验服务端证书指纹（pinSHA256），自签证书时防中间人；所有 TLS 协议都可填，留空不钉扎"
                        label="证书指纹钉扎 (certFingerprint)"
                        placeholder="证书 SHA256 指纹，留空不钉扎"
                        value={form.certFingerprint}
                        variant="bordered"
                        onChange={(e) => set("certFingerprint", e.target.value)}
                      />
                    )}
                    {(form.securityType === "tls" ||
                      form.securityType === "reality" ||
                      form.securityType === "shadowtls" ||
                      form.tlsInsecure) && (
                      <div className="flex items-start gap-2">
                        <Switch
                          isSelected={form.tlsInsecure}
                          size="sm"
                          onValueChange={(v) => set("tlsInsecure", v)}
                        />
                        <div>
                          <p className="text-sm">跳过证书校验 (insecure)</p>
                          <p className="text-xs text-default-500">
                            客户端不验证服务端证书；自签证书时服务端会自动下发跳过校验，此开关用于证书域名不匹配等场景。
                          </p>
                        </div>
                      </div>
                    )}
                    {vlessEncAllowed(form) && (
                      <div className="flex items-start gap-2">
                        <Switch
                          isSelected={form.vlessEnc}
                          size="sm"
                          onValueChange={(v) => set("vlessEnc", v)}
                        />
                        <div>
                          <p className="text-sm">
                            VLESS Encryption（抗量子加密）
                          </p>
                          <p className="text-xs text-default-500">
                            {vlessEncHalfOn(form.decryption) ||
                            vlessEncHalfOn(form.encryption)
                              ? "已保存密钥串，关闭开关即停用。客户端需要 Xray 25.9+、Mihomo 或 Surge 6+"
                              : "保存时由节点上的 Xray 自动生成 ML-KEM-768 密钥（random + 0-RTT），需节点在线且已安装 Xray。客户端需要 Xray 25.9+、Mihomo 或 Surge 6+"}
                          </p>
                        </div>
                      </div>
                    )}
                    {(visionAllowed(form) || form.flow) && (
                      <div className="space-y-2">
                        <div className="flex items-center gap-2">
                          <Switch
                            isSelected={form.flowVision}
                            size="sm"
                            onValueChange={(v) =>
                              setForm((prev) => ({
                                ...prev,
                                flowVision: v,
                                flow: v ? prev.flow || "xtls-rprx-vision" : "",
                              }))
                            }
                          />
                          <span className="text-sm">启用 XTLS Vision 流控</span>
                        </div>
                        {form.flowVision && (
                          <Select
                            description={
                              visionAllowed(form)
                                ? "udp443 变体让 UDP/443 也走 Vision，需客户端支持"
                                : "当前传输/安全不支持 Vision，请改 TCP + TLS/Reality 或关闭上方开关"
                            }
                            label="flow"
                            selectedKeys={[form.flow || "xtls-rprx-vision"]}
                            onSelectionChange={(keys) =>
                              set(
                                "flow",
                                String(
                                  Array.from(keys)[0] ?? "xtls-rprx-vision",
                                ),
                              )
                            }
                          >
                            <SelectItem
                              key="xtls-rprx-vision"
                              textValue="xtls-rprx-vision"
                            >
                              xtls-rprx-vision
                            </SelectItem>
                            <SelectItem
                              key="xtls-rprx-vision-udp443"
                              textValue="xtls-rprx-vision-udp443"
                            >
                              xtls-rprx-vision-udp443
                            </SelectItem>
                            {form.flow &&
                              ![
                                "xtls-rprx-vision",
                                "xtls-rprx-vision-udp443",
                              ].includes(form.flow) && (
                                <SelectItem
                                  key={form.flow}
                                  textValue={`当前值 ${form.flow}（不受支持，请改选）`}
                                >
                                  {`当前值 ${form.flow}（不受支持，请改选）`}
                                </SelectItem>
                              )}
                          </Select>
                        )}
                      </div>
                    )}
                    {form.protocol === "vless" && (
                      <div className="space-y-3">
                        {packetEncodingSelect}
                        {udpSwitch}
                        {mlkemSwitch}
                      </div>
                    )}
                    {(form.protocol === "vmess" ||
                      form.protocol === "trojan") && (
                      <div className="space-y-3">{mlkemSwitch}</div>
                    )}
                    {form.protocol !== "vless" &&
                      form.protocol !== "vmess" &&
                      form.packetEncoding && (
                        <div className="space-y-1">
                          {packetEncodingSelect}
                          <p className="text-xs text-warning">
                            packetEncoding 仅适用于
                            VLESS/VMess，当前存量值保存会被拒绝，请改选「默认」清空。
                          </p>
                        </div>
                      )}
                    {!["vless", "vmess", "trojan"].includes(form.protocol) &&
                      form.preservedSettings &&
                      [
                        "supportX25519Mlkem768",
                        "support-x25519mlkem768",
                        "supportX25519MLKEM768",
                        "support_x25519_mlkem768",
                      ].some(
                        (k) => k in (form.preservedSettings as object),
                      ) && (
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.vlessSupportX25519Mlkem768}
                            size="sm"
                            onValueChange={(v) =>
                              set("vlessSupportX25519Mlkem768", v)
                            }
                          />
                          <div>
                            <p className="text-sm">
                              支持
                              X25519MLKEM768（support-x25519mlkem768，存量值）
                            </p>
                            <p className="text-xs text-default-500">
                              该开关通常只用于 VLESS/VMess/Trojan
                              Reality；存量值会原样保留发送，不会因编辑被清空。
                            </p>
                          </div>
                        </div>
                      )}
                    {form.protocol === "shadowsocks" && (
                      <Select
                        description={
                          form.method === "none"
                            ? "当前是 none（无加密），已移除该选项，请改选一种加密方式后再保存"
                            : undefined
                        }
                        label="加密方式"
                        selectedKeys={[form.method]}
                        onSelectionChange={(keys) => {
                          const next = {
                            ...form,
                            method: String(Array.from(keys)[0] ?? form.method),
                            password: "",
                          };

                          applyForm({
                            ...next,
                            ssSubscriptionUsers:
                              ssSubscriptionUsersAllowed(next) &&
                              form.ssSubscriptionUsers,
                          });
                        }}
                      >
                        {form.method &&
                          !(caps?.ssMethods ?? []).includes(form.method) && (
                            <SelectItem
                              key={form.method}
                              textValue={`当前值 ${form.method}`}
                            >
                              {`当前值 ${form.method}`}
                            </SelectItem>
                          )}
                        {(caps?.ssMethods ?? [])
                          .filter((m) => m !== "none")
                          .map((m) => (
                            <SelectItem key={m} textValue={m}>
                              {m}
                            </SelectItem>
                          ))}
                      </Select>
                    )}
                    {(ssUsersAllowed ||
                      (form.protocol === "shadowsocks" &&
                        form.ssSubscriptionUsers)) && (
                      <div className="space-y-1.5">
                        <Switch
                          isSelected={form.ssSubscriptionUsers}
                          size="sm"
                          onValueChange={(v) => set("ssSubscriptionUsers", v)}
                        >
                          每个订阅使用独立密码
                        </Switch>
                        <p className="text-xs text-default-500">
                          {!ssUsersAllowed
                            ? "当前内核与加密方式不支持订阅多用户（sing-box 仅 SS-2022 方法支持），请关闭此开关，改为共享密码。"
                            : ss2022
                              ? "同一端口按分发订阅统计流量、执行额度。订阅里的密码是 serverPSK:userPSK，每个订阅的用户 PSK 由面板自动派生，不要把 serverPSK 当用户密码分发；客户端必须支持 SS2022 多用户密钥。切换此开关时面板会自动轮换 serverPSK（若你未手动修改），客户端需刷新订阅。"
                              : "同一端口按分发订阅统计流量、执行额度。开启后旧共享密码失效，客户端需刷新订阅。"}
                        </p>
                      </div>
                    )}
                    {form.protocol === "shadowsocks" && (
                      <div className="space-y-3">
                        {udpSwitch}
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.ssUdpOverTcp}
                            size="sm"
                            onValueChange={(v) => set("ssUdpOverTcp", v)}
                          />
                          <div>
                            <p className="text-sm">
                              UDP over TCP（udp-over-tcp）
                            </p>
                            <p className="text-xs text-default-500">
                              UDP 流量封装在 TCP 连接内，需客户端支持（如
                              sing-box / Mihomo）
                            </p>
                          </div>
                        </div>
                        {form.ssUdpOverTcp && (
                          <Select
                            description="与客户端的 udp-over-tcp-version 保持一致"
                            label="UDP over TCP 版本"
                            selectedKeys={[
                              form.ssUdpOverTcpVersion || "default",
                            ]}
                            onSelectionChange={(keys) => {
                              const v = String(
                                Array.from(keys)[0] ?? "default",
                              );

                              set(
                                "ssUdpOverTcpVersion",
                                v === "default" ? "" : v,
                              );
                            }}
                          >
                            <SelectItem
                              key="default"
                              textValue="默认（不下发）"
                            >
                              默认（不下发，用客户端默认）
                            </SelectItem>
                            <SelectItem key="1" textValue="1">
                              1
                            </SelectItem>
                            <SelectItem key="2" textValue="2">
                              2
                            </SelectItem>
                          </Select>
                        )}
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.ssMultiplex}
                            size="sm"
                            onValueChange={(v) =>
                              // Turning multiplex off clears its options
                              // so they cannot ride along invisibly.
                              setForm((prev) =>
                                v
                                  ? { ...prev, ssMultiplex: true }
                                  : {
                                      ...prev,
                                      ssMultiplex: false,
                                      ssMuxProtocol: "",
                                      ssMuxPadding: true,
                                      ssMuxMaxConnections: "",
                                      ssMuxMinStreams: "",
                                      ssMuxMaxStreams: "",
                                      ssMuxBrutalEnabled: false,
                                      ssMuxBrutalUp: "",
                                      ssMuxBrutalDown: "",
                                    },
                              )
                            }
                          />
                          <div>
                            <p className="text-sm">多路复用 (multiplex)</p>
                            <p className="text-xs text-default-500">
                              一条连接承载多路流量（smux），需客户端开启同样的多路复用
                            </p>
                          </div>
                        </div>
                        {form.ssMultiplex && (
                          <div className="space-y-3 rounded-lg border border-divider p-3">
                            <p className="text-sm font-medium">
                              多路复用选项 (multiplexOpts)
                            </p>
                            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                              <Select
                                description="留空用客户端默认（smux）"
                                label="协议 (protocol)"
                                selectedKeys={[form.ssMuxProtocol || "default"]}
                                onSelectionChange={(keys) => {
                                  const v = String(
                                    Array.from(keys)[0] ?? "default",
                                  );

                                  set(
                                    "ssMuxProtocol",
                                    v === "default" ? "" : v,
                                  );
                                }}
                              >
                                <SelectItem
                                  key="default"
                                  textValue="默认（不下发）"
                                >
                                  默认（不下发，用客户端默认）
                                </SelectItem>
                                {[
                                  "smux",
                                  "yamux",
                                  "h2mux",
                                  ...(form.ssMuxProtocol &&
                                  !["smux", "yamux", "h2mux"].includes(
                                    form.ssMuxProtocol,
                                  )
                                    ? [form.ssMuxProtocol]
                                    : []),
                                ].map((o) => (
                                  <SelectItem key={o} textValue={o}>
                                    {o}
                                  </SelectItem>
                                ))}
                              </Select>
                              <div className="flex items-start gap-2">
                                <Switch
                                  isSelected={form.ssMuxPadding}
                                  size="sm"
                                  onValueChange={(v) => set("ssMuxPadding", v)}
                                />
                                <div>
                                  <p className="text-sm">填充 (padding)</p>
                                  <p className="text-xs text-default-500">
                                    对多路复用帧做填充混淆，默认开启
                                  </p>
                                </div>
                              </div>
                            </div>
                            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                              <Input
                                description="留空用客户端默认"
                                inputMode="numeric"
                                label="maxConnections（可选）"
                                placeholder="留空默认"
                                value={form.ssMuxMaxConnections}
                                variant="bordered"
                                onChange={(e) =>
                                  set(
                                    "ssMuxMaxConnections",
                                    e.target.value.replace(/[^\d]/g, ""),
                                  )
                                }
                              />
                              <Input
                                description="留空用客户端默认"
                                inputMode="numeric"
                                label="minStreams（可选）"
                                placeholder="留空默认"
                                value={form.ssMuxMinStreams}
                                variant="bordered"
                                onChange={(e) =>
                                  set(
                                    "ssMuxMinStreams",
                                    e.target.value.replace(/[^\d]/g, ""),
                                  )
                                }
                              />
                              <Input
                                description="留空用客户端默认"
                                inputMode="numeric"
                                label="maxStreams（可选）"
                                placeholder="留空默认"
                                value={form.ssMuxMaxStreams}
                                variant="bordered"
                                onChange={(e) =>
                                  set(
                                    "ssMuxMaxStreams",
                                    e.target.value.replace(/[^\d]/g, ""),
                                  )
                                }
                              />
                            </div>
                            <div className="flex items-start gap-2">
                              <Switch
                                isSelected={form.ssMuxBrutalEnabled}
                                size="sm"
                                onValueChange={(v) =>
                                  set("ssMuxBrutalEnabled", v)
                                }
                              />
                              <div>
                                <p className="text-sm">
                                  Brutal 拥塞控制 (brutal)
                                </p>
                                <p className="text-xs text-default-500">
                                  按下方带宽激进发包，需客户端支持
                                </p>
                              </div>
                            </div>
                            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                              <Input
                                description="Mbps，留空不下发"
                                inputMode="numeric"
                                label="brutal 上行 (upMbps，可选)"
                                placeholder="留空不下发"
                                value={form.ssMuxBrutalUp}
                                variant="bordered"
                                onChange={(e) =>
                                  set(
                                    "ssMuxBrutalUp",
                                    e.target.value.replace(/[^\d]/g, ""),
                                  )
                                }
                              />
                              <Input
                                description="Mbps，留空不下发"
                                inputMode="numeric"
                                label="brutal 下行 (downMbps，可选)"
                                placeholder="留空不下发"
                                value={form.ssMuxBrutalDown}
                                variant="bordered"
                                onChange={(e) =>
                                  set(
                                    "ssMuxBrutalDown",
                                    e.target.value.replace(/[^\d]/g, ""),
                                  )
                                }
                              />
                            </div>
                          </div>
                        )}
                        {tcpFastOpenSwitch}
                      </div>
                    )}
                    {(form.protocol === "shadowsocks" ||
                      form.protocol === "snell") &&
                      (!ssUsersOn || ss2022) && (
                        <Input
                          description={
                            ss2022
                              ? ssUsersOn
                                ? `${isEdit ? "这是" : "新建时这里填的是"} serverPSK，不是订阅用户密码；每个订阅的用户 PSK 由面板自动派生。需 base64 密钥（aes-128 为 16 字节、其余 32 字节），建议留空自动生成；清空或重新生成后保存即轮换，旧订阅需刷新`
                                : "SS2022 的 serverPSK，关闭多用户时它就是所有人共用的密码。需 base64 密钥（aes-128 为 16 字节、其余 32 字节），建议留空自动生成；清空或重新生成后保存即轮换"
                              : undefined
                          }
                          endContent={
                            ss2022 ? (
                              <button
                                className="whitespace-nowrap text-xs text-primary hover:underline"
                                type="button"
                                onClick={() => {
                                  const bytes = new Uint8Array(
                                    form.method === "2022-blake3-aes-128-gcm"
                                      ? 16
                                      : 32,
                                  );

                                  crypto.getRandomValues(bytes);
                                  set(
                                    "password",
                                    btoa(String.fromCharCode(...bytes)),
                                  );
                                }}
                              >
                                重新生成
                              </button>
                            ) : undefined
                          }
                          label={
                            ss2022
                              ? "服务器 PSK (serverPSK)"
                              : form.protocol === "snell"
                                ? "PSK"
                                : "密码"
                          }
                          placeholder={
                            ss2022 && isEdit
                              ? "清空保存将重新生成（轮换）"
                              : "留空自动生成"
                          }
                          value={form.password}
                          variant="bordered"
                          onChange={(e) => set("password", e.target.value)}
                        />
                      )}

                    {form.protocol === "snell" && (
                      <Select
                        description={
                          form.kernelType === "singbox"
                            ? "客户端使用的协议版本；sing-box 内置 Snell 需要 1.14 及以上，v6 的 PSK 至少 12 位"
                            : "客户端使用的协议版本，要和服务器上的 Snell 一致：v4 / v5 用 5.x（也可 4.x 跑 v4），v6 用 6.0.0（只接受 v6 客户端）"
                        }
                        label="Snell 版本"
                        selectedKeys={[
                          form.snellVersion || defaultSnellVersion,
                        ]}
                        onSelectionChange={(keys) =>
                          set(
                            "snellVersion",
                            String(Array.from(keys)[0] ?? "5"),
                          )
                        }
                      >
                        {form.snellVersion &&
                          !["6", "5", "4"].includes(form.snellVersion) && (
                            <SelectItem
                              key={form.snellVersion}
                              textValue={`当前值 v${form.snellVersion}（不受支持，请改选）`}
                            >
                              {`当前值 v${form.snellVersion}（不受支持，请改选）`}
                            </SelectItem>
                          )}
                        {["6", "5", "4"].map((v) => (
                          <SelectItem key={v} textValue={`v${v}`}>
                            {`v${v}`}
                          </SelectItem>
                        ))}
                      </Select>
                    )}
                    {form.protocol === "snell" && form.snellVersion === "6" && (
                      <Select
                        description="客户端要选同样的模式；unshaped 不做流量整形，更快但更容易被识别"
                        label="流量整形"
                        selectedKeys={[form.snellMode || "default"]}
                        onSelectionChange={(keys) => {
                          const v = String(Array.from(keys)[0] ?? "default");

                          set("snellMode", v === "default" ? "" : v);
                        }}
                      >
                        <SelectItem key="default" textValue="默认">
                          默认
                        </SelectItem>
                        <SelectItem key="unshaped" textValue="unshaped">
                          unshaped
                        </SelectItem>
                      </Select>
                    )}
                    {form.protocol === "snell" && (
                      <div className="space-y-3">
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.snellReuse}
                            size="sm"
                            onValueChange={(v) => set("snellReuse", v)}
                          />
                          <div>
                            <p className="text-sm">连接复用 (reuse)</p>
                            <p className="text-xs text-default-500">
                              客户端复用已有连接（Surge
                              reuse），随分享与订阅下发
                            </p>
                          </div>
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Select
                            description="v4/v5 支持 http 混淆，v6 不支持 obfs；客户端需选同样的混淆"
                            label="混淆 (obfs)"
                            selectedKeys={[form.snellObfs || "default"]}
                            onSelectionChange={(keys) => {
                              const v = String(
                                Array.from(keys)[0] ?? "default",
                              );

                              set("snellObfs", v === "default" ? "" : v);
                            }}
                          >
                            <SelectItem key="default" textValue="不启用">
                              不启用
                            </SelectItem>
                            <SelectItem key="http" textValue="http">
                              http
                            </SelectItem>
                            {form.snellObfs && form.snellObfs !== "http" && (
                              <SelectItem
                                key={form.snellObfs}
                                textValue={form.snellObfs}
                              >
                                {form.snellObfs}
                              </SelectItem>
                            )}
                          </Select>
                          <Input
                            description="obfs 握手用的 Host，随分享与订阅下发；留空用客户端默认"
                            label="混淆 Host (obfs-host，可选)"
                            placeholder="留空默认"
                            value={form.snellObfsHost}
                            variant="bordered"
                            onChange={(e) =>
                              set("snellObfsHost", e.target.value)
                            }
                          />
                        </div>
                        <Input
                          description="多用户场景下区分用户的密钥，随分享与订阅下发；留空不用"
                          label="userkey（可选）"
                          placeholder="留空不用"
                          value={form.snellUserkey}
                          variant="bordered"
                          onChange={(e) => set("snellUserkey", e.target.value)}
                        />
                      </div>
                    )}
                    {form.protocol === "wireguard" && (
                      <div className="space-y-2">
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            description="服务端在隧道里的地址（address），多个逗号分隔；留空默认 10.0.0.1/32, fd00::1/128"
                            label="服务端隧道地址 (address，可选)"
                            placeholder="10.0.0.1/32, fd00::1/128"
                            value={form.wgAddress}
                            variant="bordered"
                            onChange={(e) => set("wgAddress", e.target.value)}
                          />
                          <Input
                            description="客户端在隧道里的地址（peerAddress），应与服务端隧道地址同网段，可带 /32 前缀"
                            label="客户端隧道地址 (peerAddress)"
                            placeholder="10.0.0.2"
                            value={form.wgPeerAddress}
                            variant="bordered"
                            onChange={(e) =>
                              set("wgPeerAddress", e.target.value)
                            }
                          />
                          <Input
                            label="MTU"
                            placeholder="1420"
                            value={form.wgMtu}
                            variant="bordered"
                            onChange={(e) => set("wgMtu", e.target.value)}
                          />
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            description="预共享密钥，留空不用；填写后客户端配置同步带上"
                            label="preSharedKey（可选）"
                            placeholder="留空不用"
                            value={form.wgPreSharedKey}
                            variant="bordered"
                            onChange={(e) =>
                              set("wgPreSharedKey", e.target.value)
                            }
                          />
                          <Input
                            description="3 个 0-255 的数字，逗号分隔；留空不用"
                            label="reserved（可选）"
                            placeholder="1,2,3"
                            value={form.wgReserved}
                            variant="bordered"
                            onChange={(e) => set("wgReserved", e.target.value)}
                          />
                          <Input
                            description="秒，留空用客户端默认"
                            inputMode="numeric"
                            label="keepalive（可选）"
                            placeholder="25"
                            value={form.wgKeepalive}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "wgKeepalive",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                          <Input
                            description="客户端 DNS，多个逗号分隔；留空用默认"
                            label="DNS（可选）"
                            placeholder="1.1.1.1, 8.8.8.8"
                            value={form.wgDns}
                            variant="bordered"
                            onChange={(e) => set("wgDns", e.target.value)}
                          />
                        </div>
                        <Input
                          description="客户端允许走隧道的网段（allowedIps），多个逗号分隔；留空默认全部（0.0.0.0/0, ::/0）"
                          label="客户端允许网段 (allowedIps，可选)"
                          placeholder="0.0.0.0/0, ::/0"
                          value={form.wgAllowedIps}
                          variant="bordered"
                          onChange={(e) => set("wgAllowedIps", e.target.value)}
                        />
                        <p className="text-xs text-default-500">
                          密钥自动生成，所有人共用一份客户端配置（在“分享”里）；需要更换时用“换密钥”
                        </p>
                      </div>
                    )}
                    {form.protocol === "mieru" && (
                      <div className="space-y-3">
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <Input
                            description="范围 1280-1500（仅 UDP 生效）"
                            label="MTU"
                            placeholder="1400"
                            type="number"
                            value={form.mieruMtu}
                            variant="bordered"
                            onChange={(e) => set("mieruMtu", e.target.value)}
                          />
                          <Select
                            description="写入分享链接与 Clash 配置"
                            label="多路复用"
                            selectedKeys={[
                              form.mieruMultiplexing || "MULTIPLEXING_LOW",
                            ]}
                            onSelectionChange={(keys) =>
                              set(
                                "mieruMultiplexing",
                                String(
                                  Array.from(keys)[0] ?? "MULTIPLEXING_LOW",
                                ),
                              )
                            }
                          >
                            {form.mieruMultiplexing &&
                              !(form.mieruMultiplexing in MIERU_MUX_LABELS) && (
                                <SelectItem
                                  key={form.mieruMultiplexing}
                                  textValue={`当前值 ${form.mieruMultiplexing}`}
                                >
                                  {`当前值 ${form.mieruMultiplexing}`}
                                </SelectItem>
                              )}
                            {Object.entries(MIERU_MUX_LABELS).map(
                              ([k, label]) => (
                                <SelectItem key={k} textValue={label}>
                                  {label}
                                </SelectItem>
                              ),
                            )}
                          </Select>
                          <Select
                            description="客户端握手模式"
                            label="握手模式"
                            selectedKeys={[
                              form.mieruHandshakeMode || "HANDSHAKE_STANDARD",
                            ]}
                            onSelectionChange={(keys) =>
                              set(
                                "mieruHandshakeMode",
                                String(
                                  Array.from(keys)[0] ?? "HANDSHAKE_STANDARD",
                                ),
                              )
                            }
                          >
                            {form.mieruHandshakeMode &&
                              !(
                                form.mieruHandshakeMode in
                                MIERU_HANDSHAKE_LABELS
                              ) && (
                                <SelectItem
                                  key={form.mieruHandshakeMode}
                                  textValue={`当前值 ${form.mieruHandshakeMode}`}
                                >
                                  {`当前值 ${form.mieruHandshakeMode}`}
                                </SelectItem>
                              )}
                            {Object.entries(MIERU_HANDSHAKE_LABELS).map(
                              ([k, label]) => (
                                <SelectItem key={k} textValue={label}>
                                  {label}
                                </SelectItem>
                              ),
                            )}
                          </Select>
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            description="服务端监听的端口段，客户端在段内选端口；留空只用上方单端口"
                            label="端口范围 (portRange，可选)"
                            placeholder="9998-9999"
                            value={form.mieruPortRange}
                            variant="bordered"
                            onChange={(e) =>
                              set("mieruPortRange", e.target.value)
                            }
                          />
                          <Input
                            description="监听地址覆盖，留空用入站的监听地址"
                            label="监听 (listen，可选)"
                            placeholder="留空默认"
                            value={form.mieruListen}
                            variant="bordered"
                            onChange={(e) => set("mieruListen", e.target.value)}
                          />
                          <Input
                            description="流量模式：base64 模式串或对象 JSON（如 seed 为 42 的对象），随分享与订阅下发；留空不用"
                            label="trafficPattern（可选）"
                            placeholder="留空不用"
                            value={form.mieruTrafficPattern}
                            variant="bordered"
                            onChange={(e) =>
                              set("mieruTrafficPattern", e.target.value)
                            }
                          />
                          <Input
                            description="Mieru DNS 策略：USE_FIRST_IP / PREFER_IPv4 / PREFER_IPv6 / ONLY_IPv4 / ONLY_IPv6；留空用默认"
                            label="dnsStrategy（可选）"
                            placeholder="留空默认，如 PREFER_IPv4"
                            value={form.dnsStrategy}
                            variant="bordered"
                            onChange={(e) => set("dnsStrategy", e.target.value)}
                          />
                        </div>
                        <p className="text-xs text-default-500">
                          账号密码按订阅自动生成，这里无需填写。无需域名与证书；分享链接使用
                          mierus:// 方案，支持 Mihomo / Stash / Mieru
                          官方客户端，sing-box / Surge / Shadowrocket / Loon
                          订阅会自动跳过。服务端与客户端系统时钟误差需在 1
                          分钟内。
                        </p>
                      </div>
                    )}
                    {form.protocol === "vmess" && (
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <Input
                          description="现代客户端填 0（AEAD）；老客户端/导入节点可能为 64，留空不下发"
                          inputMode="numeric"
                          label="alterId"
                          placeholder="0"
                          value={form.alterId}
                          variant="bordered"
                          onChange={(e) =>
                            set("alterId", e.target.value.replace(/[^\d]/g, ""))
                          }
                        />
                        <Select
                          description="随分享与订阅下发；留空用客户端默认（auto）"
                          label="加密方式 (cipher)"
                          selectedKeys={[form.cipher || "default"]}
                          onSelectionChange={(keys) => {
                            const v = String(Array.from(keys)[0] ?? "default");

                            set("cipher", v === "default" ? "" : v);
                          }}
                        >
                          <SelectItem key="default" textValue="默认（不下发）">
                            默认（不下发）
                          </SelectItem>
                          {[
                            "auto",
                            "aes-128-gcm",
                            "chacha20-poly1305",
                            "none",
                            "zero",
                            ...(form.cipher &&
                            ![
                              "auto",
                              "aes-128-gcm",
                              "chacha20-poly1305",
                              "none",
                              "zero",
                            ].includes(form.cipher)
                              ? [form.cipher]
                              : []),
                          ].map((c) => (
                            <SelectItem key={c} textValue={c}>
                              {c}
                            </SelectItem>
                          ))}
                        </Select>
                      </div>
                    )}
                    {form.protocol === "vmess" && (
                      <div className="space-y-3">
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.vmessGlobalPadding}
                            size="sm"
                            onValueChange={(v) => set("vmessGlobalPadding", v)}
                          />
                          <div>
                            <p className="text-sm">全局填充 (globalPadding)</p>
                            <p className="text-xs text-default-500">
                              对流量做全局填充混淆，需客户端同样开启
                            </p>
                          </div>
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.vmessAuthenticatedLength}
                            size="sm"
                            onValueChange={(v) =>
                              set("vmessAuthenticatedLength", v)
                            }
                          />
                          <div>
                            <p className="text-sm">
                              长度认证 (authenticatedLength)
                            </p>
                            <p className="text-xs text-default-500">
                              对包长度做认证，需客户端同样开启
                            </p>
                          </div>
                        </div>
                        {packetEncodingSelect}
                      </div>
                    )}
                    {form.protocol === "tuic" && (
                      <div className="space-y-3">
                        {congestionSelect}
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            description="秒，留空用默认"
                            inputMode="numeric"
                            label="authTimeout（可选）"
                            placeholder="留空默认"
                            value={form.tuicAuthTimeout}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "tuicAuthTimeout",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                          <Input
                            description="秒，留空用默认"
                            inputMode="numeric"
                            label="heartbeat（可选）"
                            placeholder="留空默认"
                            value={form.tuicHeartbeat}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "tuicHeartbeat",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.tuicZeroRtt}
                            size="sm"
                            onValueChange={(v) => set("tuicZeroRtt", v)}
                          />
                          <div>
                            <p className="text-sm">0-RTT (zeroRtt)</p>
                            <p className="text-xs text-default-500">
                              允许 0-RTT 握手降低首包延迟，有重放风险，慎开
                            </p>
                          </div>
                        </div>
                        <Select
                          description="UDP 中继模式，随分享与订阅下发；与下方 UDP over Stream 互斥，只能选一处"
                          label="UDP 中继模式 (udpRelayMode，可选)"
                          selectedKeys={[form.tuicUdpRelayMode || "default"]}
                          onSelectionChange={(keys) => {
                            const v = String(Array.from(keys)[0] ?? "default");

                            set("tuicUdpRelayMode", v === "default" ? "" : v);
                          }}
                        >
                          <SelectItem key="default" textValue="默认（不下发）">
                            默认（不下发，用客户端默认）
                          </SelectItem>
                          <SelectItem key="native" textValue="native">
                            native
                          </SelectItem>
                          <SelectItem key="quic" textValue="quic">
                            quic
                          </SelectItem>
                          {form.tuicUdpRelayMode &&
                            !["native", "quic"].includes(
                              form.tuicUdpRelayMode,
                            ) && (
                              <SelectItem
                                key={form.tuicUdpRelayMode}
                                textValue={form.tuicUdpRelayMode}
                              >
                                {form.tuicUdpRelayMode}
                              </SelectItem>
                            )}
                        </Select>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.tuicDisableSni}
                            size="sm"
                            onValueChange={(v) => set("tuicDisableSni", v)}
                          />
                          <div>
                            <p className="text-sm">不发送 SNI (disableSni)</p>
                            <p className="text-xs text-default-500">
                              客户端 TLS 握手不带
                              SNI，随分享与订阅下发；服务端证书需能被客户端接受
                            </p>
                          </div>
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.tuicUdpOverStream}
                            size="sm"
                            onValueChange={(v) => set("tuicUdpOverStream", v)}
                          />
                          <div>
                            <p className="text-sm">
                              UDP over Stream (udpOverStream)
                            </p>
                            <p className="text-xs text-default-500">
                              UDP 流量走 QUIC 流而非数据报，需客户端支持
                            </p>
                          </div>
                        </div>
                      </div>
                    )}
                    {form.protocol === "naive" && (
                      <div className="space-y-3">
                        <p className="text-xs text-default-500">
                          账号密码按订阅自动生成，这里无需填写。
                        </p>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.naiveQuic}
                            size="sm"
                            onValueChange={(v) => set("naiveQuic", v)}
                          />
                          <div>
                            <p className="text-sm">QUIC（HTTP/3）</p>
                            <p className="text-xs text-default-500">
                              开启后客户端用 QUIC 连接（需放行同端口
                              UDP），关闭为 HTTP/2 over TCP
                            </p>
                          </div>
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.naiveUdpOverTcp}
                            size="sm"
                            onValueChange={(v) => set("naiveUdpOverTcp", v)}
                          />
                          <div>
                            <p className="text-sm">
                              UDP over TCP（udpOverTcp）
                            </p>
                            <p className="text-xs text-default-500">
                              UDP 流量封装在连接内转发，需客户端支持
                            </p>
                          </div>
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          {congestionSelect}
                          <Input
                            description="并行连接数，留空用客户端默认"
                            inputMode="numeric"
                            label="insecureConcurrency"
                            placeholder="留空默认"
                            value={form.insecureConcurrency}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "insecureConcurrency",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                        </div>
                        <Textarea
                          description="每行一条，格式 名称: 值；随分享与订阅下发，留空不下发"
                          label="额外请求头 (extraHeaders)"
                          minRows={2}
                          placeholder={"X-Custom-Header: value"}
                          value={form.extraHeaders}
                          variant="bordered"
                          onChange={(e) => set("extraHeaders", e.target.value)}
                        />
                      </div>
                    )}
                    {form.protocol === "hysteria2" && (
                      <Input
                        description="非客户端访问时返回此网站内容，留空不伪装"
                        label="伪装网站（可选）"
                        placeholder="https://www.bing.com"
                        value={form.masquerade}
                        variant="bordered"
                        onChange={(e) => set("masquerade", e.target.value)}
                      />
                    )}
                    {form.protocol === "hysteria2" && (
                      <Select
                        description="填写下方混淆密码后生效；Gecko 需较新的客户端支持"
                        label="混淆类型 (obfsType)"
                        selectedKeys={[form.obfsType || "salamander"]}
                        onSelectionChange={(keys) =>
                          set(
                            "obfsType",
                            String(Array.from(keys)[0] ?? "salamander"),
                          )
                        }
                      >
                        <SelectItem key="salamander" textValue="Salamander">
                          Salamander
                        </SelectItem>
                        <SelectItem key="gecko" textValue="Gecko">
                          Gecko
                        </SelectItem>
                        {form.obfsType &&
                          !["salamander", "gecko"].includes(form.obfsType) && (
                            <SelectItem
                              key={form.obfsType}
                              textValue={form.obfsType}
                            >
                              {form.obfsType}
                            </SelectItem>
                          )}
                      </Select>
                    )}
                    {form.protocol === "hysteria2" && (
                      <Input
                        description="留空不启用；启用后流量经所选类型混淆，需客户端支持（启用后上方网页伪装将失效）"
                        endContent={
                          <button
                            className="whitespace-nowrap text-xs text-primary hover:underline"
                            type="button"
                            onClick={() => {
                              const chars =
                                "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
                              const bytes = new Uint8Array(16);

                              crypto.getRandomValues(bytes);
                              set(
                                "obfsPassword",
                                Array.from(
                                  bytes,
                                  (b) => chars[b % chars.length],
                                ).join(""),
                              );
                            }}
                          >
                            随机生成
                          </button>
                        }
                        label="混淆密码（可选）"
                        placeholder="留空不启用"
                        value={form.obfsPassword}
                        variant="bordered"
                        onChange={(e) => set("obfsPassword", e.target.value)}
                      />
                    )}
                    {form.protocol === "hysteria2" &&
                      (form.obfsType === "gecko" ||
                        form.geckoMinPacketSize ||
                        form.geckoMaxPacketSize) && (
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            description="字节，留空用默认值"
                            inputMode="numeric"
                            label="Gecko 最小包大小 (obfsMinPacketSize)"
                            placeholder="留空默认"
                            value={form.geckoMinPacketSize}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "geckoMinPacketSize",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                          <Input
                            description="字节，留空用默认值"
                            inputMode="numeric"
                            label="Gecko 最大包大小 (obfsMaxPacketSize)"
                            placeholder="留空默认"
                            value={form.geckoMaxPacketSize}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "geckoMaxPacketSize",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                        </div>
                      )}
                    {form.protocol === "hysteria2" && (
                      <Input
                        description="客户端在这段 UDP 端口间随机切换，缓解运营商对单端口 UDP 的限速；服务器上由 nftables 转到入站端口。经中转连接时不跳跃"
                        label="端口跳跃（可选）"
                        placeholder="例如 20000-30000"
                        value={form.portHopping}
                        variant="bordered"
                        onChange={(e) => set("portHopping", e.target.value)}
                      />
                    )}

                    {form.protocol === "hysteria2" && (
                      <div className="space-y-3">
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            description="Mbps，留空不限制/用客户端声明"
                            label="上行带宽 (up，可选)"
                            placeholder="100"
                            value={form.hy2Up}
                            variant="bordered"
                            onChange={(e) => set("hy2Up", e.target.value)}
                          />
                          <Input
                            description="Mbps，留空不限制/用客户端声明"
                            label="下行带宽 (down，可选)"
                            placeholder="100"
                            value={form.hy2Down}
                            variant="bordered"
                            onChange={(e) => set("hy2Down", e.target.value)}
                          />
                          <Select
                            description="BBR 拥塞控制档位，留空用默认"
                            label="bbrProfile（可选）"
                            selectedKeys={[form.hy2BbrProfile || "default"]}
                            onSelectionChange={(keys) => {
                              const v = String(
                                Array.from(keys)[0] ?? "default",
                              );

                              set("hy2BbrProfile", v === "default" ? "" : v);
                            }}
                          >
                            <SelectItem
                              key="default"
                              textValue="默认（不下发）"
                            >
                              默认（不下发）
                            </SelectItem>
                            {[
                              "conservative",
                              "standard",
                              "aggressive",
                              ...(form.hy2BbrProfile &&
                              ![
                                "conservative",
                                "standard",
                                "aggressive",
                              ].includes(form.hy2BbrProfile)
                                ? [form.hy2BbrProfile]
                                : []),
                            ].map((b) => (
                              <SelectItem key={b} textValue={b}>
                                {b}
                              </SelectItem>
                            ))}
                          </Select>
                          <Input
                            description="配合端口跳跃的切换间隔，留空用默认"
                            label="hopInterval（可选）"
                            placeholder="30s"
                            value={form.hy2HopInterval}
                            variant="bordered"
                            onChange={(e) =>
                              set("hy2HopInterval", e.target.value)
                            }
                          />
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.hy2IgnoreClientBandwidth}
                            size="sm"
                            onValueChange={(v) =>
                              set("hy2IgnoreClientBandwidth", v)
                            }
                          />
                          <div>
                            <p className="text-sm">
                              忽略客户端带宽声明 (ignoreClientBandwidth)
                            </p>
                            <p className="text-xs text-default-500">
                              不采用客户端声明的带宽，改用上方 up/down
                              或服务端默认
                            </p>
                          </div>
                        </div>
                      </div>
                    )}
                    {form.protocol === "anytls" && (
                      <div className="flex flex-col gap-3">
                        <Textarea
                          description="每行一条：stop=N 与序号=min-max（段间可用 c 做检查点）；留空不下发，使用 sing-box 官方默认；只写 stop=0 关闭填充"
                          label="Padding 方案（可选）"
                          minRows={4}
                          placeholder={"留空使用 sing-box 官方默认"}
                          value={form.paddingScheme}
                          variant="bordered"
                          onChange={(e) => set("paddingScheme", e.target.value)}
                        />
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <Input
                            description="秒，留空不下发（官方默认 30）"
                            label="空闲检查间隔"
                            placeholder="30"
                            type="number"
                            value={form.idleSessionCheckInterval}
                            variant="bordered"
                            onChange={(e) =>
                              set("idleSessionCheckInterval", e.target.value)
                            }
                          />
                          <Input
                            description="秒，留空不下发（官方默认 30）"
                            label="空闲会话超时"
                            placeholder="30"
                            type="number"
                            value={form.idleSessionTimeout}
                            variant="bordered"
                            onChange={(e) =>
                              set("idleSessionTimeout", e.target.value)
                            }
                          />
                          <Input
                            description="留空不下发（官方默认 0）"
                            label="最少空闲会话"
                            placeholder="0"
                            type="number"
                            value={form.minIdleSession}
                            variant="bordered"
                            onChange={(e) =>
                              set("minIdleSession", e.target.value)
                            }
                          />
                        </div>
                      </div>
                    )}
                    {/* Generic modeled knobs the protocol blocks above
                        do not already show: udp / tcpFastOpen /
                        dnsStrategy are sent for every protocol, so
                        they must be visible and clearable everywhere
                        they apply instead of silently riding along. */}
                    {form.protocol !== "wireguard" && (
                      <div className="space-y-3">
                        {[
                          "vmess",
                          "trojan",
                          "anytls",
                          "snell",
                          "socks",
                          "http",
                          "hysteria2",
                          "tuic",
                          "naive",
                          "mieru",
                        ].includes(form.protocol) && udpSwitch}
                        {form.protocol !== "shadowsocks" && tcpFastOpenSwitch}
                        {form.protocol !== "mieru" && dnsStrategySelect}
                      </div>
                    )}
                    {form.protocol === "wireguard" && (
                      <div className="space-y-3">
                        {udpSwitch}
                        {tcpFastOpenSwitch}
                        {dnsStrategySelect}
                      </div>
                    )}
                    {(form.transportType === "ws" ||
                      form.transportType === "xhttp" ||
                      form.transportType === "httpupgrade") && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <Input
                          label="路径"
                          placeholder="留空随机"
                          value={form.path}
                          variant="bordered"
                          onChange={(e) => set("path", e.target.value)}
                        />
                        <Input
                          label="Host（可选）"
                          value={form.host}
                          variant="bordered"
                          onChange={(e) => set("host", e.target.value)}
                        />
                      </div>
                    )}
                    {form.transportType === "ws" && (
                      <div className="space-y-3">
                        <Textarea
                          description="每行一条，格式 名称: 值；随分享与订阅下发，留空不下发"
                          label="WS 请求头 (headers，可选)"
                          minRows={2}
                          placeholder={"X-Custom-Header: value"}
                          value={form.wsHeaders}
                          variant="bordered"
                          onChange={(e) => set("wsHeaders", e.target.value)}
                        />
                        <Input
                          description="0-RTT 早期数据字节数，留空用默认"
                          inputMode="numeric"
                          label="maxEarlyData（可选）"
                          placeholder="留空默认"
                          value={form.wsMaxEarlyData}
                          variant="bordered"
                          onChange={(e) =>
                            set(
                              "wsMaxEarlyData",
                              e.target.value.replace(/[^\d]/g, ""),
                            )
                          }
                        />
                      </div>
                    )}
                    {form.transportType === "xhttp" && (
                      <Select
                        label="XHTTP 模式"
                        selectedKeys={[form.xhttpMode]}
                        onSelectionChange={(keys) =>
                          set(
                            "xhttpMode",
                            String(Array.from(keys)[0] ?? "auto"),
                          )
                        }
                      >
                        {form.xhttpMode &&
                          !XHTTP_MODES.includes(form.xhttpMode) && (
                            <SelectItem
                              key={form.xhttpMode}
                              textValue={`当前值 ${form.xhttpMode}`}
                            >
                              {`当前值 ${form.xhttpMode}`}
                            </SelectItem>
                          )}
                        {XHTTP_MODES.map((m) => (
                          <SelectItem key={m} textValue={m}>
                            {m}
                          </SelectItem>
                        ))}
                      </Select>
                    )}
                    {form.transportType === "grpc" && (
                      <div className="space-y-3">
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Input
                            label="gRPC serviceName"
                            placeholder="grpc"
                            value={form.serviceName}
                            variant="bordered"
                            onChange={(e) => set("serviceName", e.target.value)}
                          />
                          <Input
                            description=":authority 伪头，留空用 SNI/地址"
                            label="authority（可选）"
                            placeholder="留空默认"
                            value={form.grpcAuthority}
                            variant="bordered"
                            onChange={(e) =>
                              set("grpcAuthority", e.target.value)
                            }
                          />
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.grpcMultiMode}
                            size="sm"
                            onValueChange={(v) => set("grpcMultiMode", v)}
                          />
                          <div>
                            <p className="text-sm">多路模式 (multiMode)</p>
                            <p className="text-xs text-default-500">
                              gRPC 多连接模式，需客户端同样开启
                            </p>
                          </div>
                        </div>
                      </div>
                    )}

                    {form.securityType === "reality" && (
                      <div className="space-y-3 rounded-lg border border-divider p-3">
                        <p className="text-sm font-medium">Reality</p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <Input
                            description="客户端使用的 SNI，需是支持 TLS1.3 的大站"
                            label="伪装域名"
                            value={form.sni}
                            variant="bordered"
                            onChange={(e) => set("sni", e.target.value)}
                          />
                          <Input
                            description="留空则为 伪装域名:443"
                            label="目标地址 (dest)"
                            placeholder="www.example.com:443"
                            value={form.realityDest}
                            variant="bordered"
                            onChange={(e) => set("realityDest", e.target.value)}
                          />
                        </div>
                        <Input
                          label="ALPN（可选）"
                          placeholder="h2,http/1.1"
                          value={form.alpn}
                          variant="bordered"
                          onChange={(e) => set("alpn", e.target.value)}
                        />
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <Input
                            label="私钥"
                            placeholder={
                              isEdit
                                ? "留空不修改（保留原私钥）"
                                : "留空自动生成"
                            }
                            value={form.realityPrivateKey}
                            variant="bordered"
                            onChange={(e) =>
                              set("realityPrivateKey", e.target.value)
                            }
                          />
                          <Input
                            label="shortId"
                            placeholder={
                              isEdit
                                ? "留空不修改（保留原 shortId），多个用逗号分隔"
                                : "留空自动生成，多个用逗号分隔"
                            }
                            value={form.realityShortIds}
                            variant="bordered"
                            onChange={(e) =>
                              set("realityShortIds", e.target.value)
                            }
                          />
                        </div>
                        {form.kernelType === "xray" && (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <Input
                              description="低于此版本的客户端会被拒绝。保持 1.0.0 即可兼容 Mihomo / Clash 等客户端"
                              label="最低客户端版本"
                              placeholder="1.0.0"
                              value={form.realityMinClientVer}
                              variant="bordered"
                              onChange={(e) =>
                                set("realityMinClientVer", e.target.value)
                              }
                            />
                            <Select
                              description="向本机回落目标（如 Caddy/Nginx）发送 PROXY protocol 头版本，普通伪装保持 0"
                              label="回落 PROXY protocol (xver)"
                              selectedKeys={[form.realityXver || "0"]}
                              onSelectionChange={(keys) =>
                                set(
                                  "realityXver",
                                  String(Array.from(keys)[0] ?? "0"),
                                )
                              }
                            >
                              <SelectItem key="0" textValue="0（关闭，默认）">
                                0（关闭，默认）
                              </SelectItem>
                              <SelectItem key="1" textValue="1（PROXY v1）">
                                1（PROXY v1）
                              </SelectItem>
                              <SelectItem key="2" textValue="2（PROXY v2）">
                                2（PROXY v2）
                              </SelectItem>
                            </Select>
                          </div>
                        )}
                      </div>
                    )}

                    {form.securityType === "shadowtls" && (
                      <div className="space-y-3 rounded-lg border border-divider p-3">
                        <p className="text-sm font-medium">ShadowTLS</p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <Input
                            description="握手转发到该网站（端口见下方握手端口，默认 443），需支持 TLS1.3"
                            label="伪装网站"
                            value={form.sni}
                            variant="bordered"
                            onChange={(e) => set("sni", e.target.value)}
                          />
                          <Input
                            label="ShadowTLS 密码"
                            placeholder={
                              isEdit
                                ? "留空不修改（保留原密码）"
                                : "留空自动生成"
                            }
                            value={form.shadowTlsPassword}
                            variant="bordered"
                            onChange={(e) =>
                              set("shadowTlsPassword", e.target.value)
                            }
                          />
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <Select
                            description="客户端需选相同版本；v3 带密码认证，推荐保持默认"
                            label="协议版本"
                            selectedKeys={[form.shadowTlsVersion || "default"]}
                            onSelectionChange={(keys) => {
                              const v = String(
                                Array.from(keys)[0] ?? "default",
                              );

                              set("shadowTlsVersion", v === "default" ? "" : v);
                            }}
                          >
                            <SelectItem key="default" textValue="默认（v3）">
                              默认（v3）
                            </SelectItem>
                            {form.shadowTlsVersion &&
                              !["2", "3"].includes(form.shadowTlsVersion) && (
                                <SelectItem
                                  key={form.shadowTlsVersion}
                                  textValue={`当前值 ${form.shadowTlsVersion}（不受支持，请改选）`}
                                >
                                  {`当前值 ${form.shadowTlsVersion}（不受支持，请改选）`}
                                </SelectItem>
                              )}
                            <SelectItem key="3" textValue="v3">
                              v3
                            </SelectItem>
                            <SelectItem key="2" textValue="v2">
                              v2
                            </SelectItem>
                          </Select>
                          <Input
                            description="握手转发目标域名，留空与伪装网站相同"
                            label="握手域名 (handshake host)"
                            placeholder="留空与伪装网站相同"
                            value={form.shadowTlsHandshakeHost}
                            variant="bordered"
                            onChange={(e) =>
                              set("shadowTlsHandshakeHost", e.target.value)
                            }
                          />
                        </div>
                        <Input
                          description="握手转发目标端口，留空默认 443"
                          inputMode="numeric"
                          label="握手端口 (handshake port，可选)"
                          placeholder="443"
                          value={form.shadowTlsHandshakePort}
                          variant="bordered"
                          onChange={(e) =>
                            set(
                              "shadowTlsHandshakePort",
                              e.target.value.replace(/[^\d]/g, ""),
                            )
                          }
                        />
                        <Input
                          description="客户端 uTLS 指纹，随分享与订阅下发；留空不下发，用客户端默认"
                          label="TLS 指纹 (fingerprint)"
                          placeholder="chrome"
                          value={form.shadowTlsFingerprint}
                          variant="bordered"
                          onChange={(e) =>
                            set("shadowTlsFingerprint", e.target.value)
                          }
                        />
                        <div className="flex items-start gap-2">
                          <Switch
                            isSelected={form.shadowTlsStrictMode}
                            size="sm"
                            onValueChange={(v) =>
                              set("shadowTlsStrictMode", v)
                            }
                          >
                            strictMode 严格模式（仅 v3）
                          </Switch>
                        </div>
                        <Select
                          description="通配 SNI 处理（wildcard_sni，仅 v3、需 sing-box ≥ 1.12）：off 拒绝未匹配 SNI，authed 仅已认证放行，all 全部放行"
                          label="wildcardSni（可选）"
                          selectedKeys={[
                            form.shadowTlsWildcardSni || "default",
                          ]}
                          onSelectionChange={(keys) => {
                            const v = String(
                              Array.from(keys)[0] ?? "default",
                            );

                            set(
                              "shadowTlsWildcardSni",
                              v === "default" ? "" : v,
                            );
                          }}
                        >
                          <SelectItem key="default" textValue="默认（off）">
                            默认（off）
                          </SelectItem>
                          {form.shadowTlsWildcardSni &&
                            !["off", "authed", "all"].includes(
                              form.shadowTlsWildcardSni,
                            ) && (
                              <SelectItem
                                key={form.shadowTlsWildcardSni}
                                textValue={`当前值 ${form.shadowTlsWildcardSni}（不受支持，请改选）`}
                              >
                                {`当前值 ${form.shadowTlsWildcardSni}（不受支持，请改选）`}
                              </SelectItem>
                            )}
                          <SelectItem key="off" textValue="off">
                            off
                          </SelectItem>
                          <SelectItem key="authed" textValue="authed">
                            authed
                          </SelectItem>
                          <SelectItem key="all" textValue="all">
                            all
                          </SelectItem>
                        </Select>
                        <Textarea
                          description='按 SNI 分发握手目标（handshake_for_server_name，v2/v3），JSON 对象；留空全部 SNI 都用上方握手域名'
                          label="handshakeForServerName（可选）"
                          minRows={2}
                          placeholder={
                            '{"example.com":{"server":"cdn.example.com","server_port":443}}'
                          }
                          value={form.shadowTlsHandshakeForServerName}
                          variant="bordered"
                          onChange={(e) =>
                            set(
                              "shadowTlsHandshakeForServerName",
                              e.target.value,
                            )
                          }
                        />
                      </div>
                    )}

                    <div className="space-y-3 border-t border-divider pt-4">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div className="space-y-3">
                          <Input
                            description="默认 :: 监听所有地址；127.0.0.1 仅本机（配合隧道中转或外部反代）"
                            label="监听地址"
                            value={form.listen}
                            variant="bordered"
                            onChange={(e) => set("listen", e.target.value)}
                          />
                          <Input
                            description="留空则与监听端口一致；配合外部 443 反代/CDN 时可填 443"
                            inputMode="numeric"
                            label="分享端口（可选）"
                            placeholder={form.port || "与监听端口一致"}
                            value={form.sharePort}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "sharePort",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                        </div>
                        <div className="space-y-2">
                          <Select
                            disabledKeys={[
                              ...(shareV4 ? [] : ["ipv4"]),
                              ...(shareV6 ? [] : ["ipv6"]),
                            ]}
                            label="分享地址"
                            selectedKeys={[form.shareAddressMode]}
                            onSelectionChange={(keys) =>
                              set(
                                "shareAddressMode",
                                String(
                                  Array.from(keys)[0] ?? "auto",
                                ) as InboundForm["shareAddressMode"],
                              )
                            }
                          >
                            <SelectItem
                              key="auto"
                              textValue="自动（服务器默认地址）"
                            >
                              自动（服务器默认地址）
                            </SelectItem>
                            <SelectItem
                              key="ipv4"
                              textValue={`服务器 IPv4${shareV4 ? ` · ${shareV4}` : "（未设置）"}`}
                            >
                              服务器 IPv4
                              {shareV4 ? ` · ${shareV4}` : "（未设置）"}
                            </SelectItem>
                            <SelectItem
                              key="ipv6"
                              textValue={`服务器 IPv6${shareV6 ? ` · ${shareV6}` : "（未设置）"}`}
                            >
                              服务器 IPv6
                              {shareV6 ? ` · ${shareV6}` : "（未设置）"}
                            </SelectItem>
                            <SelectItem
                              key="custom"
                              textValue="自定义域名 / IP"
                            >
                              自定义域名 / IP
                            </SelectItem>
                          </Select>
                          {form.shareAddressMode === "custom" && (
                            <Input
                              aria-label="自定义分享地址"
                              placeholder="域名或 IP，不含端口"
                              value={form.shareHost}
                              variant="bordered"
                              onChange={(e) => set("shareHost", e.target.value)}
                            />
                          )}
                          <p className="text-xs text-default-500">
                            决定分享和订阅中的入口地址，与出站策略独立。IPv4 /
                            IPv6 随服务器设置更新；监听地址需支持对应类型。
                          </p>
                        </div>
                      </div>
                      <OutboundIPSelect
                        kernelType={form.kernelType}
                        value={form.outboundIpStrategy}
                        onChange={(value) => set("outboundIpStrategy", value)}
                      />
                      <div className="space-y-3 rounded-lg border border-divider p-3">
                        <p className="text-sm font-medium">中转相关</p>
                        <div className="flex items-start gap-2">
                          <Switch
                            isDisabled={form.acceptProxyProtocol}
                            isSelected={
                              form.relayOnly || form.acceptProxyProtocol
                            }
                            size="sm"
                            onValueChange={(v) =>
                              setForm((prev) => ({
                                ...prev,
                                relayOnly: v,
                                // Turning relay-only ON defaults the
                                // relay whitelist ON too (user action
                                // only; stock inbounds are never
                                // silently changed): otherwise the
                                // landing port stays reachable from
                                // any source and the relay can be
                                // bypassed by anyone who learns it.
                                relayWhitelist:
                                  v && !selectedNode?.nftError
                                    ? true
                                    : prev.relayWhitelist,
                              }))
                            }
                          />
                          <div>
                            <p className="text-sm">仅通过中转提供</p>
                            <p className="text-xs text-default-500">
                              订阅和分享中不再给出这个节点的直连地址；开启时默认同时开启下方中转白名单
                            </p>
                            {(form.relayOnly || form.acceptProxyProtocol) &&
                              !form.relayWhitelist && (
                                <p className="text-xs text-danger mt-0.5">
                                  警告：仅中转但未开中转白名单，落地端口对任意来源开放，知道地址即可绕过中转直连。请开启下方「仅允许中转机访问」，或确认直连可接受。
                                </p>
                              )}
                          </div>
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isDisabled={
                              !acceptProxyProtocolAllowed(form) &&
                              !form.acceptProxyProtocol
                            }
                            isSelected={form.acceptProxyProtocol}
                            size="sm"
                            onValueChange={(v) =>
                              setForm((prev) => ({
                                ...prev,
                                acceptProxyProtocol: v,
                                relayWhitelist:
                                  v && !selectedNode?.nftError
                                    ? true
                                    : prev.relayWhitelist,
                              }))
                            }
                          />
                          <div>
                            <p className="text-sm">
                              获取真实客户端 IP（PROXY protocol）
                            </p>
                            <p className="text-xs text-default-500">
                              {acceptProxyProtocolAllowed(form)
                                ? "中转转发会附带客户端地址，节点的内核日志可见真实 IP。开启后直连将无法使用，自动变为仅中转"
                                : form.protocol === "wireguard"
                                  ? "WireGuard 入站不支持 PROXY protocol（无 streamSettings）"
                                  : "目前只有 Xray 内核支持"}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-start gap-2">
                          <Switch
                            isDisabled={
                              !!selectedNode?.nftError && !form.relayWhitelist
                            }
                            isSelected={form.relayWhitelist}
                            size="sm"
                            onValueChange={(v) => set("relayWhitelist", v)}
                          />
                          <div>
                            <p className="text-sm">
                              仅允许中转机访问（防火墙白名单）
                            </p>
                            <p className="text-xs text-default-500">
                              只放行已对接中转的入口服务器 IP
                              和本机，其他来源访问该端口一律丢弃；需要服务器安装
                              nftables
                            </p>
                            {selectedNode?.nftError ? (
                              <p className="text-xs text-danger mt-0.5">
                                该服务器无法使用：{selectedNode.nftError}
                                {form.relayWhitelist ? "。请关闭后再保存" : ""}
                              </p>
                            ) : null}
                          </div>
                        </div>
                        {form.relayWhitelist && (
                          <Input
                            description="中转机出口 IP 与服务器地址不同时，在此补充；支持 IP 和网段，逗号分隔"
                            label="额外放行"
                            placeholder="203.0.113.9, 10.0.0.0/8"
                            value={form.whitelistExtra}
                            variant="bordered"
                            onChange={(e) =>
                              set("whitelistExtra", e.target.value)
                            }
                          />
                        )}
                      </div>
                      <div className="space-y-2">
                        <div className="grid grid-cols-2 gap-3">
                          <Input
                            endContent={
                              <span className="text-xs text-default-400">
                                Mbps
                              </span>
                            }
                            inputMode="numeric"
                            label="下载限速"
                            placeholder="不限"
                            value={form.rateDownMbps}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "rateDownMbps",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                          <Input
                            endContent={
                              <span className="text-xs text-default-400">
                                Mbps
                              </span>
                            }
                            inputMode="numeric"
                            label="上传限速"
                            placeholder="不限"
                            value={form.rateUpMbps}
                            variant="bordered"
                            onChange={(e) =>
                              set(
                                "rateUpMbps",
                                e.target.value.replace(/[^\d]/g, ""),
                              )
                            }
                          />
                        </div>
                        <p className="text-xs text-default-500">
                          这个节点所有设备共用的总带宽，留空不限。在服务器上按端口限流，任何协议、经中转的连接都有效；需要服务器安装
                          nftables，agent 3.9.4 及以上
                        </p>
                        {selectedNode?.nftError &&
                        (form.rateUpMbps || form.rateDownMbps) ? (
                          <p className="text-xs text-danger">
                            该服务器无法使用：{selectedNode.nftError}
                          </p>
                        ) : null}
                      </div>
                      <Input
                        label="备注"
                        value={form.remark}
                        variant="bordered"
                        onChange={(e) => set("remark", e.target.value)}
                      />
                      <Textarea
                        description="内核原生字段，深度合并到该入站的服务端配置中（例如 sniffing、sockopt）。只影响服务端，不会下发到分享链接与订阅，客户端参数请用上方表单字段。未知键会被服务端警告、可能被内核忽略或拒绝，请只填写当前内核支持的键"
                        label="高级配置 (JSON)"
                        minRows={3}
                        placeholder='{"streamSettings":{"sockopt":{"tcpFastOpen":true}}}'
                        value={form.extra}
                        variant="bordered"
                        onChange={(e) => set("extra", e.target.value)}
                      />
                    </div>
                  </div>
                )}
              </div>
            </ModalBody>
            <ModalFooter>
              <Button variant="light" onPress={onClose}>
                取消
              </Button>
              <Button color="primary" isLoading={saving} onPress={submit}>
                {isEdit ? "保存并下发" : "创建并下发"}
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}
