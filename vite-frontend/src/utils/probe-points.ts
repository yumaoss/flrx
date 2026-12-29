/**
 * A probe point (测点) entity: a fixed ingress reference
 * (kind "reference", e.g. a carrier point in a region) or an
 * ordinary health point (kind "health"). Identity is `id`; `name`
 * is display-only. `enabled` gates probing; `isDefault` points
 * are measured by nodes without their own selection.
 */
export interface ProbePoint {
  /** 0 = not saved yet. */
  id: number;
  name: string;
  region: string;
  provider: string;
  /** ISO country code for the flag, "" = unknown. */
  countryCode: string;
  host: string;
  port: number;
  kind: "reference" | "health";
  /** Optional linked agent server. */
  nodeId: number | null;
  enabled: boolean;
  isDefault: boolean;
}

/** Flag emoji for a country code, e.g. "CN" -> 🇨🇳. */
export function probePointFlag(countryCode: string): string {
  const code = (countryCode || "").trim().toUpperCase();

  if (!/^[A-Z]{2}$/.test(code)) return "";

  return String.fromCodePoint(
    ...[...code].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65),
  );
}

/** "🇨🇳 广东电信" — flag (when known) plus the display name. */
export function probePointLabel(point: {
  name: string;
  countryCode?: string;
}): string {
  const flag = probePointFlag(point.countryCode || "");

  return flag ? `${flag} ${point.name}` : point.name;
}

export function emptyProbePoint(): ProbePoint {
  return {
    id: 0,
    name: "",
    region: "",
    provider: "",
    countryCode: "",
    host: "",
    port: 80,
    kind: "reference",
    nodeId: null,
    enabled: true,
    isDefault: true,
  };
}
