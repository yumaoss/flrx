import type { InboundApiItem } from "@/api/types";

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  SECURITY_ALIAS_KEYS,
  SECURITY_FIELDS,
  SECURITY_PAYLOAD_KEYS,
  SETTINGS_ALIAS_KEYS,
  SETTINGS_FIELDS,
  SETTINGS_PAYLOAD_KEYS,
  TRANSPORT_ALIAS_KEYS,
  TRANSPORT_FIELDS,
  TRANSPORT_PAYLOAD_KEYS,
  acceptProxyProtocolAllowed,
  emptyForm,
  formFromItem,
  toPayload,
  type InboundForm,
} from "./presets.ts";
import {
  classifyImportWarnings,
  importIssues,
  issueTotals,
  parseImportFailureMsg,
  sourceLastErrorKind,
  syncText,
  warningCount,
  warningTotal,
} from "./import-issues.ts";

/**
 * Consistency self-check for the single field/alias table per
 * section (payload keys, stored aliases, loader, and the backend
 * MODELED mirror) and the import-warning contract. Run with
 * `node --test src/pages/inbound/presets.test.ts` from
 * vite-frontend/. A payload key toPayload cannot send (or sends
 * without a table entry) means a cleared field could resurrect
 * from the preserved copy; an alias key formFromItem does not
 * load means an edit save strips it silently; a backend MODELED
 * key the frontend does not model means the backend strips what
 * the form never showed. All must fail here, not in production.
 */

function item(patch: Record<string, unknown>): InboundApiItem {
  return {
    id: 1,
    kernelId: 1,
    kernelType: "xray",
    kernelStatus: "running",
    external: false,
    nodeId: 1,
    nodeName: "n",
    nodeServerIp: "",
    name: "x",
    protocol: "vless",
    listen: "::",
    port: 443,
    network: "tcp",
    settings: {},
    transport: { type: "tcp" },
    security: { type: "none" },
    extra: "",
    shareHost: "",
    remark: "",
    relayOnly: false,
    relayCount: 0,
    acceptProxyProtocol: false,
    relayWhitelist: false,
    whitelistExtra: "",
    enabled: true,
    uploadBytes: 0,
    downloadBytes: 0,
    createdTime: 0,
    updatedTime: 0,
    outboundId: 0,
    splitRules: [],
    ...patch,
  } as InboundApiItem;
}

const PROTOCOLS = [
  "vless",
  "vmess",
  "trojan",
  "shadowsocks",
  "hysteria2",
  "tuic",
  "anytls",
  "snell",
  "mieru",
  "naive",
  "socks",
  "http",
  "wireguard",
];
const TRANSPORTS = [
  "tcp",
  "ws",
  "grpc",
  "xhttp",
  "httpupgrade",
  "http",
  "quic",
  "udp",
];
const SECURITIES = ["none", "tls", "reality", "shadowtls"];

function payloadKeySets(): {
  settings: Set<string>;
  transport: Set<string>;
  security: Set<string>;
} {
  const sets = {
    settings: new Set<string>(),
    transport: new Set<string>(),
    security: new Set<string>(),
  };

  for (const protocol of PROTOCOLS) {
    for (const transportType of TRANSPORTS) {
      for (const securityType of SECURITIES) {
        for (const certMode of ["self", "file", "acme"]) {
          // Fill every field: mergePreserved omits undefined
          // modeled keys, so a blank form would not surface the
          // full sendable key set.
          const filled = Object.fromEntries(
            Object.entries(emptyForm(null, "1")).map(([k, v]) => [
              k,
              typeof v === "boolean" ? true : typeof v === "string" ? "1" : v,
            ]),
          ) as unknown as InboundForm;
          const form: InboundForm = {
            ...filled,
            kernelType: "xray",
            protocol,
            transportType,
            securityType,
            certMode,
            name: "x",
            port: "443",
            method: "2022-blake3-aes-128-gcm",
            snellVersion: "6",
            obfsType: "gecko",
            extraHeaders: "X-Test: y",
            wsHeaders: "X-Test: y",
            paddingScheme: "stop=8",
            wgReserved: "1,2,3",
            alpn: "h2",
            fingerprint: "chrome",
            sni: "a.example.com",
            decryption: "mlkem768x25519plus.native.600s.x",
            encryption: "mlkem768x25519plus.native.0rtt.y",
            udp: false,
            splitRules: [],
            shareAddressMode: "custom",
            outboundIpStrategy: "auto",
          };
          const payload = toPayload(form);

          for (const k of Object.keys(payload.settings)) sets.settings.add(k);
          for (const k of Object.keys(payload.transport)) sets.transport.add(k);
          for (const k of Object.keys(payload.security)) sets.security.add(k);
        }
      }
    }
  }

  return sets;
}

test("MODELED payload tables match exactly what toPayload can send", () => {
  const sets = payloadKeySets();

  assert.deepEqual(
    [...sets.settings].sort(),
    [...SETTINGS_PAYLOAD_KEYS].sort(),
  );
  assert.deepEqual(
    [...sets.transport].sort(),
    [...TRANSPORT_PAYLOAD_KEYS].sort(),
  );
  assert.deepEqual(
    [...sets.security].sort(),
    [...SECURITY_PAYLOAD_KEYS].sort(),
  );
});

test("alias tables are disjoint from payload tables, no duplicates", () => {
  for (const [payload, alias] of [
    [SETTINGS_PAYLOAD_KEYS, SETTINGS_ALIAS_KEYS],
    [SECURITY_PAYLOAD_KEYS, SECURITY_ALIAS_KEYS],
    [TRANSPORT_PAYLOAD_KEYS, TRANSPORT_ALIAS_KEYS],
  ] as const) {
    assert.equal(new Set(payload).size, payload.length);
    assert.equal(new Set(alias).size, alias.length);
    for (const k of alias) assert.ok(!payload.includes(k as never), k);
  }
});

test("cleared modeled/alias fields do not resurrect; unmodeled survive", () => {
  const form = formFromItem(
    item({
      protocol: "snell",
      kernelType: "snell",
      settings: {
        snellVersion: 6,
        mode: "unshaped",
        password: "psk",
        fallbacks: [{ dest: "example.com" }],
      },
    }),
  );

  assert.equal(form.snellMode, "unshaped");
  const cleared = toPayload({ ...form, snellMode: "" });

  assert.equal(cleared.settings.snellMode, undefined);
  assert.ok(!("mode" in cleared.settings), "alias mode must not resurrect");
  assert.deepEqual(cleared.settings.fallbacks, [{ dest: "example.com" }]);

  const socks = formFromItem(
    item({
      protocol: "socks",
      settings: { user: "alice", password: "pw" },
    }),
  );

  assert.equal(socks.username, "alice");
  const socksCleared = toPayload({ ...socks, username: "" });

  assert.ok(!("user" in socksCleared.settings));
  assert.ok(!("username" in socksCleared.settings));
});

test("alias-only stock rows load and round-trip canonically", () => {
  const tuic = formFromItem(
    item({ protocol: "tuic", settings: { "zero-rtt": true, uuid: "u" } }),
  );

  assert.equal(tuic.tuicZeroRtt, true);
  assert.equal(toPayload(tuic).settings.zeroRtt, true);
  assert.ok(!("zero-rtt" in toPayload(tuic).settings));

  const wg = formFromItem(
    item({
      protocol: "wireguard",
      settings: { psk: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
    }),
  );

  assert.equal(
    wg.wgPreSharedKey,
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  );
  assert.equal(
    toPayload(wg).settings.preSharedKey,
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  );

  const snell = formFromItem(
    item({
      protocol: "snell",
      kernelType: "snell",
      settings: { version: 5, user_key: "uk", password: "p" },
    }),
  );

  assert.equal(snell.snellVersion, "5");
  assert.equal(snell.snellUserkey, "uk");
  const snellPayload = toPayload({ ...snell, snellUserkey: "" });

  assert.ok(!("user_key" in snellPayload.settings));
  assert.ok(!("version" in snellPayload.settings));
});

test("mieru trafficPattern object form opens and round-trips", () => {
  // Object form (API/clash import): settingStr showed "" and the
  // save stripped the modeled key, deleting the pattern.
  const obj = {
    seed: 42,
    unlockAll: true,
    padding: { maxMiddlePaddingLen: 64 },
  };
  const form = formFromItem(
    item({ protocol: "mieru", settings: { trafficPattern: obj } }),
  );

  assert.deepEqual(JSON.parse(form.mieruTrafficPattern), obj);
  assert.deepEqual(toPayload(form).settings.trafficPattern, obj);
  // Edited JSON saves as the edited object; clearing removes it.
  const edited = toPayload({
    ...form,
    mieruTrafficPattern: '{"seed": 7}',
  });

  assert.deepEqual(edited.settings.trafficPattern, { seed: 7 });
  assert.equal(
    toPayload({ ...form, mieruTrafficPattern: "" }).settings.trafficPattern,
    undefined,
  );
  // Alias spellings load the object too, canonical key out only.
  for (const alias of ["traffic-pattern", "traffic_pattern"]) {
    const aliased = formFromItem(
      item({ protocol: "mieru", settings: { [alias]: obj } }),
    );
    const payload = toPayload(aliased);

    assert.deepEqual(payload.settings.trafficPattern, obj, alias);
    assert.ok(!(alias in payload.settings), alias);
  }
  // String form stays a string; empty string/object is unset and
  // does not shadow a later alias (backend precedence).
  const str = formFromItem(
    item({ protocol: "mieru", settings: { trafficPattern: "CCo=" } }),
  );

  assert.equal(str.mieruTrafficPattern, "CCo=");
  assert.equal(toPayload(str).settings.trafficPattern, "CCo=");
  const shadowed = formFromItem(
    item({
      protocol: "mieru",
      settings: { trafficPattern: {}, traffic_pattern: obj },
    }),
  );

  assert.deepEqual(toPayload(shadowed).settings.trafficPattern, obj);
  // A non-string/object stock value surfaces instead of vanishing.
  const invalid = formFromItem(
    item({ protocol: "mieru", settings: { trafficPattern: 42 } }),
  );

  assert.equal(invalid.mieruTrafficPattern, "42");
  // Object-internal alias conflict is named, not silently
  // resolved to one spelling; agreeing spellings are not.
  const conflict = formFromItem(
    item({
      protocol: "mieru",
      settings: {
        trafficPattern: { unlockAll: true, unlock_all: false },
      },
    }),
  );

  assert.ok(
    conflict.aliasConflicts?.some((c) => c.includes("unlockAll")),
    JSON.stringify(conflict.aliasConflicts),
  );
  const agreeing = formFromItem(
    item({
      protocol: "mieru",
      settings: {
        trafficPattern: { unlockAll: true },
        traffic_pattern: { unlock_all: true },
      },
    }),
  );

  assert.ok(
    !agreeing.aliasConflicts?.some((c) => c.includes("trafficPattern")),
    JSON.stringify(agreeing.aliasConflicts),
  );
  // dual_stack / dual-stack spellings load as dnsStrategy.
  for (const alias of ["dual_stack", "dual-stack", "dualStack"]) {
    const form = formFromItem(
      item({ protocol: "mieru", settings: { [alias]: "PREFER_IPv4" } }),
    );

    assert.equal(form.dnsStrategy, "PREFER_IPv4", alias);
    const payload = toPayload(form);

    assert.equal(payload.settings.dnsStrategy, "PREFER_IPv4", alias);
    assert.ok(!(alias in payload.settings) || alias === "dnsStrategy", alias);
  }
});

test("grpcAuthority / WG allowedIPs / mlkem aliases load and round-trip", () => {
  const grpc = formFromItem(
    item({
      transport: { type: "grpc", grpcAuthority: "auth.example.com" },
    }),
  );

  assert.equal(grpc.grpcAuthority, "auth.example.com");
  assert.equal(toPayload(grpc).transport.authority, "auth.example.com");
  assert.ok(!("grpcAuthority" in toPayload(grpc).transport));
  assert.equal(
    toPayload({ ...grpc, grpcAuthority: "" }).transport.authority,
    undefined,
  );

  for (const alias of [
    "allowedIPs",
    "allowed_ips",
    "allowed-ips",
    "allowedips",
  ]) {
    const wg = formFromItem(
      item({
        protocol: "wireguard",
        settings: { [alias]: ["10.0.0.0/8", "fd00::/8"] },
      }),
    );

    assert.equal(wg.wgAllowedIps, "10.0.0.0/8,fd00::/8", alias);
    const payload = toPayload(wg);

    assert.deepEqual(payload.settings.allowedIps, ["10.0.0.0/8", "fd00::/8"]);
    assert.ok(!(alias in payload.settings), alias);
    assert.equal(
      toPayload({ ...wg, wgAllowedIps: "" }).settings.allowedIps,
      undefined,
    );
  }
  // String form of allowedIPs opens too.
  const wgStr = formFromItem(
    item({
      protocol: "wireguard",
      settings: { allowedIPs: "10.0.0.0/8, fd00::/8" },
    }),
  );

  assert.deepEqual(toPayload(wgStr).settings.allowedIps, [
    "10.0.0.0/8",
    "fd00::/8",
  ]);

  for (const alias of [
    "support-x25519mlkem768",
    "supportX25519MLKEM768",
    "support_x25519_mlkem768",
  ]) {
    const vl = formFromItem(
      item({ protocol: "vless", settings: { [alias]: false } }),
    );

    assert.equal(vl.vlessSupportX25519Mlkem768, false, alias);
    const payload = toPayload(vl);

    assert.equal(payload.settings.supportX25519Mlkem768, false, alias);
    assert.ok(!(alias in payload.settings), alias);
  }
});

test("string-form list settings open instead of throwing", () => {
  const form = formFromItem(
    item({
      protocol: "anytls",
      settings: { paddingScheme: "stop=8\n0=30-30", password: "p" },
      security: { type: "tls", alpn: "h2,http/1.1", sni: "a.example.com" },
      splitRules: [
        {
          categories: "ads,cn" as unknown as string[],
          domains: "example.com" as unknown as string[],
          ips: "" as unknown as string[],
          action: "direct",
        },
      ],
    }),
  );

  assert.equal(form.paddingScheme, "stop=8\n0=30-30");
  assert.equal(form.alpn, "h2,http/1.1");
  assert.deepEqual(form.splitRules[0].categories, ["ads", "cn"]);
  assert.equal(form.splitRules[0].domains, "example.com");

  const reality = formFromItem(
    item({
      security: { type: "reality", serverNames: "a.example.com,b.example.com" },
    }),
  );

  assert.equal(reality.sni, "a.example.com");
});

test("import warnings: disjoint lists, duplicates kept, ×N counted", () => {
  const issues = importIssues(
    [
      "[skipped] line skipped (unrecognized) ×3",
      "[skipped] a: bad, node skipped",
    ],
    ["[degraded] b: unknown key x ignored on import ×2"],
  );

  assert.equal(warningTotal(issues.skipped), 4);
  assert.equal(warningTotal(issues.notes), 2);
  // Identical warnings from distinct nodes are not deduped away.
  const dup = importIssues(["[skipped] same", "[skipped] same"], []);

  assert.equal(dup.skipped.length, 2);
  // Legacy mirrored pair counts once.
  const mirrored = importIssues(["[skipped] same"], ["[skipped] same"]);

  assert.equal(mirrored.skipped.length, 1);
  // Untagged degraded with a collapse suffix stays degraded.
  const legacy = classifyImportWarnings([
    "b: unknown key x ignored on import ×2",
    "ignored on import: empty node line skipped",
  ]);

  assert.equal(legacy.notes.length, 1);
  assert.equal(legacy.skipped.length, 1);
});

test("all-skipped failure msg parses both sections", () => {
  const parsed = parseImportFailureMsg(
    "未识别到有效的代理节点（2 个跳过: [skipped] line skipped (unrecognized) ×2; [skipped] node; name: bad, node skipped；1 条降级提示: [degraded] b: key x ignored on import）",
  );

  assert.ok(parsed);
  assert.equal(parsed.skipped.length, 2);
  assert.equal(warningTotal(parsed.skipped), 3);
  assert.equal(parsed.notes.length, 1);
  assert.equal(parseImportFailureMsg("未识别到有效的代理节点"), null);
  assert.equal(parseImportFailureMsg("数据库错误"), null);
  const legacy = parseImportFailureMsg(
    "未识别到有效的代理节点（1 个跳过）: [skipped] line skipped (unrecognized)",
  );

  assert.equal(legacy?.skipped.length, 1);
});

test("every alias key is actually loaded by formFromItem somewhere", () => {
  // An alias in the table but never loaded is stripped on edit
  // save while the form shows the default: silent data loss.
  // Probe each alias with several value shapes across protocols
  // and securities; at least one must change the loaded form
  // (preserved copies excluded).
  const sentinels: unknown[] = [
    true,
    false,
    "x",
    5,
    ["x"],
    { enabled: true, protocol: "yamux", padding: false, maxConnections: 3 },
  ];
  const strip = (form: InboundForm): string =>
    JSON.stringify(form, (k, v) =>
      k.startsWith("preserved") ||
      k === "aliasConflicts" ||
      k === "malformedSections"
        ? undefined
        : v,
    );
  const probe = (
    section: "settings" | "security" | "transport",
    alias: string,
  ): boolean => {
    for (const protocol of PROTOCOLS) {
      for (const securityType of SECURITIES) {
        const base = {
          protocol,
          kernelType: protocol === "snell" ? "snell" : "xray",
          security: { type: securityType },
        };
        const baseline = strip(formFromItem(item(base)));

        for (const value of sentinels) {
          const patch =
            section === "settings"
              ? { ...base, settings: { [alias]: value } }
              : section === "security"
                ? { ...base, security: { type: securityType, [alias]: value } }
                : { ...base, transport: { type: "ws", [alias]: value } };

          if (strip(formFromItem(item(patch))) !== baseline) return true;
        }
      }
    }

    return false;
  };

  for (const alias of SETTINGS_ALIAS_KEYS)
    assert.ok(probe("settings", alias), `settings alias not loaded: ${alias}`);
  for (const alias of SECURITY_ALIAS_KEYS)
    assert.ok(probe("security", alias), `security alias not loaded: ${alias}`);
  for (const alias of TRANSPORT_ALIAS_KEYS)
    assert.ok(
      probe("transport", alias),
      `transport alias not loaded: ${alias}`,
    );
});

test("field tables: canonical spelled once, only psk is a shared alias", () => {
  for (const table of [SETTINGS_FIELDS, SECURITY_FIELDS, TRANSPORT_FIELDS]) {
    const seen = new Map<string, number>();

    for (const [field, keys] of Object.entries(table)) {
      assert.equal(
        keys.filter((k: string) => k === field).length,
        1,
        `${field} must list its canonical spelling exactly once`,
      );
      assert.equal(new Set(keys).size, keys.length, field);
      for (const k of keys) seen.set(k, (seen.get(k) ?? 0) + 1);
    }
    // A spelling claimed by two fields loads into both and is
    // stripped for both; only psk (password + WireGuard PSK) is
    // deliberately shared. Canonical keys reused as another
    // field's alias (cipher, obfs, serverNames) count here too.
    const shared = [...seen].filter(([, n]) => n > 1).map(([k]) => k);

    if (table === SETTINGS_FIELDS)
      assert.deepEqual(shared.sort(), ["cipher", "obfs", "psk"]);
    else if (table === SECURITY_FIELDS)
      assert.deepEqual(shared.sort(), ["serverNames"]);
    else assert.deepEqual(shared, []);
  }
});

test("backend MODELED mirror: no backend-only keys, FE-only gap is exact", () => {
  // The backend merge strips its MODELED keys from the stored
  // object on update. A backend-only key would be stripped
  // without the form ever loading it (silent loss); a
  // frontend-only key resurrects through the backend merge
  // after the form cleared it. The FE-only lists below are the
  // known gap the backend table still has to close: adding a
  // frontend alias without the backend entry (or the backend
  // catching up) must update this list consciously.
  const rust = readFileSync(
    new URL(
      "../../../../crates/flyx-panel/src/routes/kernel.rs",
      import.meta.url,
    ),
    "utf8",
  );
  const backendKeys = (name: string): string[] => {
    const m = new RegExp(
      `const ${name}: &\\[&str\\] = &\\[([\\s\\S]*?)\\];`,
    ).exec(rust);

    assert.ok(m, `backend ${name} not found`);
    // Strip line comments so quoted words in prose don't count.
    const body = m[1].replace(/\/\/.*$/gm, "");

    return [...body.matchAll(/"([^"]+)"/g)].map((x) => x[1]);
  };
  const expectedFeOnly: Record<string, string[]> = {
    SETTINGS: [],
    SECURITY: [],
    TRANSPORT: [],
  };
  // The one deliberate backend-only group: SPKI pin spellings
  // (share.rs CERT_PUBLIC_KEY_FINGERPRINT_KEYS). The form has
  // no SPKI field, so the backend modeled table strips the
  // spellings from the stored copy and merged_security
  // re-inserts the stored pin normalized to
  // certPublicKeyFingerprint when the payload does not carry
  // the group — preserved, never silently lost, and an
  // explicit payload clear removes every spelling.
  const expectedBeOnly: Record<string, string[]> = {
    SETTINGS: [],
    SECURITY: [
      "cert-public-key-fingerprint",
      "certPublicKeyFingerprint",
      "cert_public_key_fingerprint",
      "certificate-public-key-sha256",
      "certificatePublicKeyFingerprint",
      "certificate_public_key_sha256",
      "tls-pubkey-sha256",
    ],
    TRANSPORT: [],
  };
  const frontend: Record<string, string[]> = {
    SETTINGS: [...SETTINGS_PAYLOAD_KEYS, ...SETTINGS_ALIAS_KEYS],
    SECURITY: [...SECURITY_PAYLOAD_KEYS, ...SECURITY_ALIAS_KEYS],
    TRANSPORT: [...TRANSPORT_PAYLOAD_KEYS, ...TRANSPORT_ALIAS_KEYS],
  };

  for (const section of ["SETTINGS", "SECURITY", "TRANSPORT"]) {
    const backend = backendKeys(`MODELED_${section}_KEYS`);
    const fe = new Set(frontend[section]);
    const be = new Set(backend);

    assert.equal(be.size, backend.length, `${section} backend duplicates`);
    assert.deepEqual(
      backend.filter((k) => !fe.has(k)).sort(),
      expectedBeOnly[section],
      `${section}: backend strips keys the form does not model`,
    );
    assert.deepEqual(
      [...fe].filter((k) => !be.has(k)).sort(),
      expectedFeOnly[section],
      `${section}: FE-only MODELED gap changed (sync backend table)`,
    );
  }
  // Derived keys are stripped on both sides and never modeled.
  assert.deepEqual(backendKeys("DERIVED_SETTINGS_KEYS").sort(), [
    "peerPublicKey",
    "publicKey",
  ]);
  assert.deepEqual(backendKeys("DERIVED_SECURITY_KEYS").sort(), [
    "acmeDnsSet",
    "publicKey",
    "realityPublicKey",
  ]);
});

test("alias-only rows round-trip without the alias key in the payload", () => {
  // Loading an alias is not enough: the save payload must carry
  // the canonical key only, or the stored alias survives next to
  // it and can resurrect a later clear.
  const sentinels: unknown[] = [
    true,
    "x",
    5,
    ["x"],
    { enabled: true, protocol: "yamux", padding: false, maxConnections: 3 },
  ];
  const check = (
    section: "settings" | "security" | "transport",
    alias: string,
  ): boolean => {
    for (const protocol of PROTOCOLS) {
      for (const securityType of SECURITIES) {
        for (const value of sentinels) {
          const base = {
            protocol,
            kernelType: protocol === "snell" ? "snell" : "xray",
            security: { type: securityType },
          };
          const patch =
            section === "settings"
              ? { ...base, settings: { [alias]: value } }
              : section === "security"
                ? { ...base, security: { type: securityType, [alias]: value } }
                : { ...base, transport: { type: "ws", [alias]: value } };
          const payload = toPayload(formFromItem(item(patch)));

          if (alias in payload[section]) return false;
        }
      }
    }

    return true;
  };

  for (const alias of SETTINGS_ALIAS_KEYS)
    assert.ok(check("settings", alias), `settings alias in payload: ${alias}`);
  for (const alias of SECURITY_ALIAS_KEYS)
    assert.ok(check("security", alias), `security alias in payload: ${alias}`);
  for (const alias of TRANSPORT_ALIAS_KEYS)
    assert.ok(
      check("transport", alias),
      `transport alias in payload: ${alias}`,
    );
});

test("import warnings: counts, degraded-only failure, source lastError kind", () => {
  // A trailing ×1/×0 is literal text, not a collapse count.
  assert.equal(warningCount("node ×1"), 1);
  assert.equal(warningCount("node ×0"), 1);
  assert.equal(warningCount("node ×12"), 12);
  // Same entry in both disjoint lists counts in both when the
  // lists are not an exact mirror pair.
  const both = importIssues(
    ["[skipped] same", "[skipped] other"],
    ["[degraded] same"],
  );

  assert.equal(both.skipped.length, 2);
  assert.equal(both.notes.length, 1);
  // Degraded-only all-skipped failure keeps its notes section.
  const degradedOnly = parseImportFailureMsg(
    "未识别到有效的代理节点（1 条降级提示: [degraded] b: key x ignored on import）",
  );

  assert.equal(degradedOnly?.skipped.length, 0);
  assert.equal(degradedOnly?.notes.length, 1);
  // A successful refresh's warning summary in lastError is not a
  // failure; fetch/guard failures are.
  assert.equal(sourceLastErrorKind(""), "");
  assert.equal(sourceLastErrorKind(null), "");
  assert.equal(sourceLastErrorKind("降级提示 2 个（节点已导入）"), "degraded");
  assert.equal(
    sourceLastErrorKind(
      "导入跳过 3 个（无法识别 2，其他无效 1）；降级提示 1 个（节点已导入）",
    ),
    "skipped",
  );
  assert.equal(
    sourceLastErrorKind(
      "远程源节点已限制: 解析 9000 个, 入库 8000 个, 丢弃/截断 1000 个 (单源上限 8000)；降级提示 1 个（节点已导入）",
    ),
    "skipped",
  );
  assert.equal(sourceLastErrorKind("[degraded] b: key ignored"), "degraded");
  assert.equal(sourceLastErrorKind("[skipped] a: bad"), "skipped");
  assert.equal(
    sourceLastErrorKind(
      "远程源刷新解析到 0 个可用节点（解析 5 个），已保留原有 10 个节点，未做删除；导入跳过 5 个（无法识别 5）",
    ),
    "error",
  );
  assert.equal(sourceLastErrorKind("拉取订阅失败: HTTP 502"), "error");
  // Server-authoritative counts win over the bounded lists;
  // absent/invalid counts fall back to deriving from the lists.
  const counted = importIssues(["[skipped] a ×3"], ["[degraded] b"], {
    skippedCount: 120,
    degradedCount: 7,
  });

  assert.deepEqual(issueTotals(counted), { skipped: 120, notes: 7 });
  assert.deepEqual(
    issueTotals(
      importIssues(["[skipped] a ×3"], ["[degraded] b"], {
        skippedCount: -1,
        degradedCount: undefined,
      }),
    ),
    { skipped: 3, notes: 1 },
  );
  // A mirrored legacy pair drops the counts with the duplicate.
  assert.deepEqual(
    issueTotals(
      importIssues(["[skipped] same"], ["[skipped] same"], {
        skippedCount: 9,
        degradedCount: 9,
      }),
    ),
    { skipped: 1, notes: 0 },
  );
  assert.equal(
    syncText({
      added: 1,
      updated: 2,
      removed: 0,
      errors: ["[skipped] a"],
      skippedCount: 5,
      warnings: [],
      degradedCount: 0,
    }),
    "新增 1，更新 2，移除 0，跳过 5 条",
  );
  // All-skipped msg headers are the authoritative totals even
  // when the entry list after them is bounded.
  const fromMsg = parseImportFailureMsg(
    "未识别到有效的代理节点（120 个跳过: [skipped] a；7 条降级提示: [degraded] b: key x ignored on import）",
  );

  assert.deepEqual(fromMsg && issueTotals(fromMsg), {
    skipped: 120,
    notes: 7,
  });
});

test("malformed sections: no crash, no index-key junk, named for save block", () => {
  for (const bad of ["{bad json", "[1,2]", "42", 42, [1, 2], true]) {
    const form = formFromItem(item({ settings: bad as never }));

    assert.deepEqual(form.malformedSections, ["settings"], String(bad));
    const payload = toPayload(form);

    assert.ok(!("0" in payload.settings), "string indices must not ride");
  }
  // Null/absent sections are empty, not malformed.
  const empty = formFromItem(
    item({ settings: null, transport: null, security: null } as never),
  );

  assert.deepEqual(empty.malformedSections, []);
  assert.equal(empty.transportType, "tcp");
  assert.equal(empty.securityType, "none");
  // A valid JSON-string section parses and edits normally.
  const parsed = formFromItem(
    item({
      settings: '{"uuid":"u1","flow":"xtls-rprx-vision-udp443"}',
      transport: '{"type":"ws","path":"/ws"}',
      security: '{"type":"tls","sni":"a.example.com"}',
    } as never),
  );

  assert.deepEqual(parsed.malformedSections, []);
  assert.equal(parsed.uuid, "u1");
  assert.equal(parsed.flow, "xtls-rprx-vision-udp443");
  assert.equal(parsed.path, "/ws");
  assert.equal(parsed.sni, "a.example.com");
  const badTransport = formFromItem(
    item({ transport: "{bad", security: [1] } as never),
  );

  assert.deepEqual(badTransport.malformedSections, ["transport", "security"]);
  // extra: object round-trips as editable JSON, other JSON values
  // surface as text instead of throwing on .trim.
  const extraObj = formFromItem(item({ extra: { a: 1 } as never }));

  assert.deepEqual(JSON.parse(toPayload(extraObj).extra), { a: 1 });
  assert.equal(formFromItem(item({ extra: null as never })).extra, "");
  assert.equal(formFromItem(item({ extra: 42 as never })).extra, "42");
  assert.equal(
    formFromItem(item({ extra: "{bad" })).extra,
    "{bad",
    "malformed extra stays visible for validation, not cleared",
  );
  // Null split-rule entries and non-string scalars do not crash.
  const scalars = formFromItem(
    item({
      name: 42,
      listen: null,
      port: "8443",
      enabled: "false",
      relayOnly: "false",
      splitRules: [null, { categories: "ads", action: "bogus" }],
    } as never),
  );

  assert.equal(scalars.name, "42");
  assert.equal(scalars.enabled, false);
  assert.equal(scalars.relayOnly, false);
  assert.equal(scalars.splitRules.length, 2);
  assert.equal(scalars.splitRules[1].action, "direct");
});

test("flow udp443 / case / unknown round-trip exactly", () => {
  const udp443 = formFromItem(
    item({
      settings: { uuid: "u", flow: "xtls-rprx-vision-udp443" },
      security: { type: "reality", sni: "a.example.com" },
    }),
  );

  assert.equal(udp443.flowVision, true);
  assert.equal(toPayload(udp443).settings.flow, "xtls-rprx-vision-udp443");
  // Toggling off is the explicit clear.
  assert.equal(
    toPayload({ ...udp443, flowVision: false, flow: "" }).settings.flow,
    undefined,
  );
  const cased = formFromItem(
    item({
      settings: { uuid: "u", flow: "XTLS-RPRX-VISION-UDP443" },
      security: { type: "reality", sni: "a.example.com" },
    }),
  );

  assert.equal(toPayload(cased).settings.flow, "xtls-rprx-vision-udp443");
  // Unknown flow is kept verbatim (backend/validation rejects it
  // visibly) instead of being cleared or rewritten.
  const unknown = formFromItem(
    item({
      settings: { uuid: "u", flow: "xtls-rprx-direct" },
      security: { type: "reality", sni: "a.example.com" },
    }),
  );

  assert.equal(unknown.flow, "xtls-rprx-direct");
  assert.equal(toPayload(unknown).settings.flow, "xtls-rprx-direct");
  // Stock flow on an illegal combo is not silently cleared.
  const illegal = formFromItem(
    item({
      settings: { uuid: "u", flow: "xtls-rprx-vision" },
      transport: { type: "ws", path: "/ws" },
      security: { type: "tls", sni: "a.example.com" },
    }),
  );

  assert.equal(toPayload(illegal).settings.flow, "xtls-rprx-vision");
});

test("mlkem / packetEncoding / certFingerprint stock values survive any protocol/security", () => {
  for (const protocol of ["vmess", "trojan", "shadowsocks", "anytls"]) {
    const form = formFromItem(
      item({
        protocol,
        settings: {
          uuid: "u",
          password: "p",
          method: "aes-128-gcm",
          supportX25519Mlkem768: false,
          packetEncoding: "packetaddr",
        },
        security: { type: "none", certFingerprint: "AA" },
      }),
    );
    const payload = toPayload(form);

    assert.equal(payload.settings.supportX25519Mlkem768, false, protocol);
    assert.equal(payload.settings.packetEncoding, "packetaddr", protocol);
    assert.equal(payload.security.certFingerprint, "AA", protocol);
  }
  // A fresh VMess/Trojan form sends the mlkem switch default
  // (the switch now shows for all three Reality protocols);
  // packetEncoding is still not invented.
  const fresh = toPayload({
    ...emptyForm(null, "1"),
    protocol: "trojan",
    name: "x",
    port: "443",
  });

  assert.equal(fresh.settings.supportX25519Mlkem768, true);
  assert.equal(fresh.settings.packetEncoding, undefined);
  // certFingerprint aliases load; packetEncoding case spellings fold.
  const aliased = formFromItem(
    item({
      settings: { uuid: "u", "packet-encoding": "packet" },
      security: { type: "tls", sni: "a.example.com", pinSHA256: "BB" },
    }),
  );

  assert.equal(aliased.packetEncoding, "packetaddr");
  assert.equal(aliased.certFingerprint, "BB");
  assert.equal(toPayload(aliased).security.certFingerprint, "BB");
  assert.ok(!("pinSHA256" in toPayload(aliased).security));
});

test("pin/SNI/ShadowTLS alias spellings load, round-trip and clear", () => {
  // All 12 whole-certificate pin spellings (backend
  // CERT_FINGERPRINT_KEYS) load into the form, save back as
  // the canonical key only, and clear without residue.
  const pinKeys = [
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
  ];

  assert.deepEqual([...SECURITY_FIELDS.certFingerprint], pinKeys);
  for (const key of pinKeys) {
    const form = formFromItem(
      item({
        security: { type: "tls", sni: "a.example.com", [key]: "CC" },
      }),
    );

    assert.equal(form.certFingerprint, "CC", key);
    const payload = toPayload(form);

    assert.equal(payload.security.certFingerprint, "CC", key);
    for (const k of pinKeys.slice(1))
      assert.ok(!(k in payload.security), `${key} -> ${k} residue`);
    const cleared = toPayload({ ...form, certFingerprint: "" });

    for (const k of pinKeys)
      assert.ok(!(k in cleared.security), `${key} clear -> ${k}`);
  }
  // SNI scalar aliases and serverNames list aliases.
  for (const key of ["server-name", "tls-host"]) {
    const form = formFromItem(
      item({ security: { type: "tls", [key]: "cdn.example.com" } }),
    );

    assert.equal(form.sni, "cdn.example.com", key);
    assert.equal(toPayload(form).security.sni, "cdn.example.com", key);
    assert.ok(!(key in toPayload(form).security), key);
  }
  for (const key of ["server-names", "server_names"]) {
    const form = formFromItem(
      item({
        security: {
          type: "reality",
          [key]: ["a.example.com", "b.example.com"],
        },
      }),
    );

    assert.equal(form.sni, "a.example.com", key);
    assert.deepEqual(toPayload(form).security.serverNames, [
      "a.example.com",
      "b.example.com",
    ], key);
    assert.ok(!(key in toPayload(form).security), key);
  }
  // ShadowTLS password / handshake-host aliases.
  for (const key of ["shadowTlsPass", "shadow-tls-pass"]) {
    const form = formFromItem(
      item({
        protocol: "shadowsocks",
        settings: { method: "aes-128-gcm", password: "pw" },
        security: { type: "shadowtls", [key]: "st-pw" },
      }),
    );

    assert.equal(form.shadowTlsPassword, "st-pw", key);
    assert.equal(toPayload(form).security.shadowTlsPassword, "st-pw", key);
    assert.ok(!(key in toPayload(form).security), key);
  }
  for (const key of ["shadowTlsSni", "shadow-tls-sni", "handshakeHost", "handshake-host"]) {
    const form = formFromItem(
      item({
        protocol: "shadowsocks",
        settings: { method: "aes-128-gcm", password: "pw" },
        security: {
          type: "shadowtls",
          shadowTlsPassword: "st-pw",
          [key]: "hs.example.com",
        },
      }),
    );

    assert.equal(form.shadowTlsHandshakeHost, "hs.example.com", key);
    assert.equal(
      toPayload(form).security.shadowTlsHandshakeHost,
      "hs.example.com",
      key,
    );
    assert.ok(!(key in toPayload(form).security), key);
  }
});

test("gecko aliases: object inner spellings, case, no-password stock", () => {
  for (const inner of [
    { min_packet_size: 100, max_packet_size: 1200 },
    { minPacketSize: 100, maxPacketSize: 1200 },
    { "min-packet-size": 100, "max-packet-size": 1200 },
    { geckoMinPacketSize: 100, gecko_max_packet_size: 1200 },
  ]) {
    const form = formFromItem(
      item({
        protocol: "hysteria2",
        settings: {
          password: "p",
          obfs: { type: "Gecko", password: "op", ...inner },
        },
        security: { type: "tls", sni: "a.example.com" },
      }),
    );
    const payload = toPayload(form);

    assert.equal(form.obfsType, "gecko");
    assert.equal(payload.settings.obfsMinPacketSize, 100);
    assert.equal(payload.settings.obfsMaxPacketSize, 1200);
  }
  // Type/sizes without a password are preserved for the backend
  // (and form validation) to reject visibly, not dropped.
  const noPw = formFromItem(
    item({
      protocol: "hysteria2",
      settings: { password: "p", obfsType: "gecko", obfsMinPacketSize: 100 },
      security: { type: "tls", sni: "a.example.com" },
    }),
  );

  assert.equal(toPayload(noPw).settings.obfsType, "gecko");
  assert.equal(toPayload(noPw).settings.obfsMinPacketSize, 100);
  // Explicit none survives; salamander sizes survive for validation.
  const none = formFromItem(
    item({
      protocol: "hysteria2",
      settings: { password: "p", obfsType: "none", obfsPassword: "op" },
      security: { type: "tls", sni: "a.example.com" },
    }),
  );

  assert.equal(toPayload(none).settings.obfsType, "none");
  const salamanderSizes = formFromItem(
    item({
      protocol: "hysteria2",
      settings: {
        password: "p",
        obfsType: "salamander",
        obfsPassword: "op",
        obfsMinPacketSize: 100,
      },
      security: { type: "tls", sni: "a.example.com" },
    }),
  );

  assert.equal(toPayload(salamanderSizes).settings.obfsMinPacketSize, 100);
});

test("serverNames: string form, alias SNI, edited SNI keeps the rest", () => {
  const stringForm = formFromItem(
    item({
      security: {
        type: "reality",
        serverNames: "a.example.com,b.example.com",
        realityPrivateKey: "k",
      },
    }),
  );

  assert.equal(stringForm.sni, "a.example.com");
  assert.deepEqual(toPayload(stringForm).security.serverNames, [
    "a.example.com",
    "b.example.com",
  ]);
  const aliasSni = formFromItem(
    item({
      security: {
        type: "reality",
        tlsHost: "x.example.com",
        serverNames: ["a.example.com", "b.example.com"],
      },
    }),
  );

  assert.deepEqual(toPayload(aliasSni).security.serverNames, [
    "a.example.com",
    "b.example.com",
  ]);
  // Editing the SNI replaces its entry, keeps the other names.
  const edited = toPayload({ ...stringForm, sni: "c.example.com" });

  assert.deepEqual(edited.security.serverNames, [
    "c.example.com",
    "b.example.com",
  ]);
  // A list stored under TLS is preserved too.
  const tls = formFromItem(
    item({
      security: {
        type: "tls",
        sni: "a.example.com",
        serverNames: ["a.example.com", "b.example.com"],
      },
    }),
  );

  assert.deepEqual(toPayload(tls).security.serverNames, [
    "a.example.com",
    "b.example.com",
  ]);
});

test("alias conflicts and bad types are named, equal aliases are not", () => {
  const conflict = formFromItem(
    item({
      protocol: "trojan",
      settings: { password: "canon", psk: "alias" },
      security: { type: "tls", sni: "a.example.com" },
    }),
  );

  assert.ok(
    conflict.aliasConflicts?.some((c) => c.includes("settings.password")),
    JSON.stringify(conflict.aliasConflicts),
  );
  assert.ok(
    !conflict.aliasConflicts?.join().includes("canon"),
    "conflict list must not carry credential values",
  );
  const equal = formFromItem(
    item({
      protocol: "snell",
      kernelType: "snell",
      settings: { snellVersion: 6, version: "v6", password: "p" },
      security: { type: "shadowtls", shadowTlsVersion: 3, version: "03" },
    }),
  );

  assert.deepEqual(equal.aliasConflicts, []);
  const badType = formFromItem(
    item({ settings: { uuid: { x: 1 }, udp: "maybe" } as never }),
  );

  assert.ok(badType.aliasConflicts?.some((c) => c.includes("settings.uuid")));
  assert.ok(badType.aliasConflicts?.some((c) => c.includes("settings.udp")));
  const nested = formFromItem(
    item({
      protocol: "hysteria2",
      settings: {
        password: "p",
        obfsType: "gecko",
        obfs: { type: "salamander", password: "op", bogusKey: 1 },
      },
      security: { type: "tls", sni: "a.example.com" },
    }),
  );

  assert.ok(nested.aliasConflicts?.some((c) => c.includes("settings.obfs")));
  // WG dns set aliases: comma-list array entry, reordered and
  // duplicated entries are the same set, not a conflict; the
  // ShadowTLS fingerprint snake alias loads into the form.
  const wg = formFromItem(
    item({
      protocol: "wireguard",
      settings: {
        dns: ["1.1.1.1, 8.8.8.8", "1.1.1.1"],
        dnsServers: "8.8.8.8,1.1.1.1",
        allowedIps: ["0.0.0.0/0", "::/0", "0.0.0.0/0"],
        allowed_ips: "::/0,0.0.0.0/0",
      },
      security: {
        type: "shadowtls",
        shadowTlsPassword: "sp",
        shadow_tls_fingerprint: "safari",
      },
    }),
  );

  assert.deepEqual(wg.aliasConflicts, []);
  assert.equal(wg.shadowTlsFingerprint, "safari");
});

test("boolean strings, numeric strings, case forms load canonically", () => {
  const form = formFromItem(
    item({
      protocol: "VLESS",
      kernelType: "Xray",
      settings: {
        uuid: "u",
        flow: "xtls-rprx-vision",
        udp: "False",
        tcpFastOpen: "TRUE",
        supportX25519Mlkem768: "no",
      },
      transport: { type: "RAW" },
      security: {
        type: "Reality",
        sni: "a.example.com",
        fingerprint: "Chrome",
        alpn: "H2,HTTP/1.1",
      },
    } as never),
  );
  const payload = toPayload(form);

  assert.equal(form.protocol, "vless");
  assert.equal(form.transportType, "tcp");
  assert.equal(form.securityType, "reality");
  assert.equal(payload.settings.uuid, "u");
  assert.equal(payload.settings.flow, "xtls-rprx-vision");
  assert.equal(payload.settings.udp, false);
  assert.equal(payload.settings.tcpFastOpen, true);
  assert.equal(payload.settings.supportX25519Mlkem768, false);
  assert.equal(payload.security.fingerprint, "chrome");
  assert.deepEqual(payload.security.alpn, ["h2", "http/1.1"]);

  const tuic = formFromItem(
    item({
      protocol: "tuic",
      kernelType: "sing-box",
      settings: {
        uuid: "u",
        password: "p",
        zeroRtt: "yes",
        udpOverStream: "on",
        authTimeout: "1m",
        heartbeat: "0",
        congestionControl: "reno",
        udpRelayMode: "Native",
        dnsStrategy: "PreferIPv4",
      },
      security: { type: "TLS", sni: "a.example.com", certMode: "ACME" },
    } as never),
  );
  const tuicPayload = toPayload(tuic);

  assert.equal(tuic.kernelType, "singbox");
  assert.equal(tuic.tuicAuthTimeout, "60");
  assert.equal(tuicPayload.settings.authTimeout, 60);
  assert.equal(tuicPayload.settings.heartbeat, undefined, "0 = unset");
  assert.equal(tuicPayload.settings.zeroRtt, true);
  assert.equal(tuicPayload.settings.congestionControl, "new_reno");
  assert.equal(tuicPayload.settings.udpRelayMode, "native");
  assert.equal(tuicPayload.settings.dnsStrategy, "prefer_ipv4");
  assert.equal(tuicPayload.security.certMode, "acme");

  const versions = formFromItem(
    item({
      protocol: "snell",
      kernelType: "snell",
      settings: { snellVersion: "6.0", snellMode: "UNSHAPED", password: "p" },
      security: {
        type: "shadow-tls",
        password: "sp",
        shadowTlsVersion: "03",
        shadowTlsHandshakePort: "8443",
      },
    } as never),
  );
  const versionsPayload = toPayload(versions);

  assert.equal(versions.securityType, "shadowtls");
  assert.equal(versionsPayload.settings.snellVersion, 6);
  assert.equal(versionsPayload.settings.snellMode, "unshaped");
  assert.equal(versionsPayload.security.shadowTlsPassword, "sp");
  assert.equal(versionsPayload.security.shadowTlsVersion, 3);
  assert.equal(versionsPayload.security.shadowTlsHandshakePort, 8443);
});

test("import warnings: non-string entries, tag variants, totals never hide entries", () => {
  const issues = importIssues(
    [null, 42, "[Skipped] a"] as never,
    ["[degraded]b", " [DEGRADED] c"] as never,
  );

  assert.deepEqual(issues.skipped, ["42", "a"]);
  assert.deepEqual(issues.notes, ["b", "c"]);
  // A server total below the listed entries does not hide them.
  assert.deepEqual(
    issueTotals(
      importIssues(["[skipped] a ×3"], ["[degraded] b"], {
        skippedCount: 0,
        degradedCount: 0,
      }),
    ),
    { skipped: 3, notes: 1 },
  );
  assert.equal(warningCount("a ×2 "), 2);
  assert.equal(
    sourceLastErrorKind(
      "导入跳过 0 个（无法识别 0）；降级提示 1 个（节点已导入）",
    ),
    "degraded",
  );
  assert.equal(sourceLastErrorKind("导入跳过 0 个（无法识别 0）"), "");
});

test("per-protocol stock rows round-trip their key fields", () => {
  const rows: [
    string,
    Record<string, unknown>,
    Record<string, unknown>,
    Record<string, unknown>,
  ][] = [
    // [protocol, item patch, expected settings, expected security]
    [
      "vless",
      {
        settings: {
          uuid: "u1",
          flow: "xtls-rprx-vision-udp443",
          packetEncoding: "packetaddr",
          supportX25519Mlkem768: false,
          udp: false,
        },
        security: {
          type: "reality",
          sni: "a.example.com",
          serverNames: ["a.example.com", "b.example.com"],
          realityPrivateKey: "rk",
          realityShortIds: ["abcd"],
          fingerprint: "firefox",
          certFingerprint: "AA",
        },
      },
      {
        uuid: "u1",
        flow: "xtls-rprx-vision-udp443",
        packetEncoding: "packetaddr",
        supportX25519Mlkem768: false,
        udp: false,
      },
      {
        sni: "a.example.com",
        serverNames: ["a.example.com", "b.example.com"],
        realityPrivateKey: "rk",
        realityShortIds: ["abcd"],
        fingerprint: "firefox",
        certFingerprint: "AA",
      },
    ],
    [
      "vmess",
      {
        settings: {
          uuid: "u2",
          alterId: "64",
          cipher: "AES-128-GCM",
          packetEncoding: "none",
          globalPadding: "true",
        },
        transport: { type: "ws", path: "/ws", host: "h.example.com" },
        security: { type: "tls", sni: "a.example.com", alpn: ["h2"] },
      },
      {
        uuid: "u2",
        alterId: 64,
        cipher: "aes-128-gcm",
        packetEncoding: "none",
        globalPadding: true,
      },
      { sni: "a.example.com", alpn: ["h2"] },
    ],
    [
      "trojan",
      {
        settings: { password: "tp", udp: false },
        security: {
          type: "tls",
          sni: "a.example.com",
          certMode: "file",
          certFile: "/c.pem",
          keyFile: "/k.pem",
        },
      },
      { password: "tp", udp: false },
      { certMode: "file", certFile: "/c.pem", keyFile: "/k.pem" },
    ],
    [
      "shadowsocks",
      {
        kernelType: "singbox",
        settings: {
          method: "2022-blake3-aes-128-gcm",
          password: "AAAAAAAAAAAAAAAAAAAAAA==",
          ssSubscriptionUsers: true,
          udpOverTcp: true,
          udpOverTcpVersion: "2",
          multiplex: true,
          multiplexOpts: {
            protocol: "yamux",
            padding: false,
            maxConnections: 4,
          },
        },
        security: {
          type: "shadowtls",
          shadowTlsPassword: "sp",
          shadowTlsVersion: 2,
          shadowTlsHandshakeHost: "hs.example.com",
          shadowTlsHandshakePort: 8443,
        },
      },
      {
        method: "2022-blake3-aes-128-gcm",
        ssSubscriptionUsers: true,
        udpOverTcp: true,
        udpOverTcpVersion: 2,
        multiplex: true,
      },
      {
        shadowTlsPassword: "sp",
        shadowTlsVersion: 2,
        shadowTlsHandshakeHost: "hs.example.com",
        shadowTlsHandshakePort: 8443,
      },
    ],
    [
      "hysteria2",
      {
        kernelType: "singbox",
        settings: {
          password: "hp",
          obfsType: "gecko",
          obfsPassword: "op",
          obfsMinPacketSize: 100,
          obfsMaxPacketSize: 1200,
          up: "100",
          down: "200",
          portHopping: "20000-30000",
          hopInterval: "30s",
          masquerade: "https://www.bing.com",
        },
        transport: { type: "quic" },
        security: { type: "tls", sni: "a.example.com" },
      },
      {
        password: "hp",
        obfsType: "gecko",
        obfsPassword: "op",
        obfsMinPacketSize: 100,
        obfsMaxPacketSize: 1200,
        portHopping: "20000-30000",
        hopInterval: "30s",
      },
      { sni: "a.example.com" },
    ],
    [
      "tuic",
      {
        kernelType: "singbox",
        settings: {
          uuid: "u3",
          password: "tp2",
          congestionControl: "bbr",
          zeroRtt: true,
          authTimeout: 5,
          heartbeat: 10,
          udpRelayMode: "quic",
          disableSni: true,
        },
        transport: { type: "quic" },
        security: { type: "tls", sni: "a.example.com" },
      },
      {
        uuid: "u3",
        password: "tp2",
        congestionControl: "bbr",
        zeroRtt: true,
        authTimeout: 5,
        heartbeat: 10,
        udpRelayMode: "quic",
        disableSni: true,
      },
      { sni: "a.example.com" },
    ],
    [
      "anytls",
      {
        kernelType: "singbox",
        settings: {
          password: "ap",
          paddingScheme: ["stop=8", "0=30-30"],
          idleSessionCheckInterval: 30,
          idleSessionTimeout: 60,
          minIdleSession: 2,
        },
        security: { type: "tls", sni: "a.example.com" },
      },
      {
        password: "ap",
        paddingScheme: ["stop=8", "0=30-30"],
        idleSessionCheckInterval: 30,
        idleSessionTimeout: 60,
        minIdleSession: 2,
      },
      { sni: "a.example.com" },
    ],
    [
      "snell",
      {
        kernelType: "snell",
        settings: {
          snellVersion: 5,
          password: "sp2",
          obfs: "http",
          obfsHost: "h.example.com",
          reuse: true,
          userkey: "uk",
        },
        security: { type: "shadowtls", password: "stp", version: 3 },
      },
      {
        snellVersion: 5,
        password: "sp2",
        obfs: "http",
        obfsHost: "h.example.com",
        reuse: true,
        userkey: "uk",
      },
      { shadowTlsPassword: "stp", shadowTlsVersion: 3 },
    ],
    [
      "mieru",
      {
        kernelType: "mieru",
        settings: {
          mtu: 1400,
          portRange: "9998-9999",
          trafficPattern: { seed: 42 },
          mieruMultiplexing: "MULTIPLEXING_HIGH",
          mieruHandshakeMode: "HANDSHAKE_NO_WAIT",
          dnsStrategy: "PREFER_IPv4",
        },
        transport: { type: "udp" },
      },
      {
        mtu: 1400,
        portRange: "9998-9999",
        trafficPattern: { seed: 42 },
        mieruMultiplexing: "MULTIPLEXING_HIGH",
        mieruHandshakeMode: "HANDSHAKE_NO_WAIT",
        dnsStrategy: "PREFER_IPv4",
      },
      {},
    ],
    [
      "naive",
      {
        kernelType: "singbox",
        settings: {
          quic: true,
          congestionControl: "reno",
          extraHeaders: { "X-Test": "y" },
          insecureConcurrency: 2,
          udpOverTcp: true,
        },
        security: {
          type: "tls",
          sni: "a.example.com",
          certMode: "acme",
          acmeEmail: "a@b.c",
        },
      },
      {
        quic: true,
        congestionControl: "reno",
        extraHeaders: { "X-Test": "y" },
        insecureConcurrency: 2,
        udpOverTcp: true,
      },
      { sni: "a.example.com", certMode: "acme", acmeEmail: "a@b.c" },
    ],
    [
      "socks",
      {
        settings: { username: "alice", password: "pw", udp: false },
      },
      { username: "alice", password: "pw", udp: false },
      {},
    ],
    [
      "http",
      {
        settings: { user: "bob", password: "pw2" },
      },
      { username: "bob", password: "pw2" },
      {},
    ],
    [
      "wireguard",
      {
        settings: {
          privateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          peerPrivateKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
          address: ["10.66.66.1/32"],
          peerAddress: "10.66.66.2",
          mtu: "1420",
          preSharedKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
          reserved: [1, 2, 3],
          keepalive: "25",
          dns: "1.1.1.1",
          allowedIps: ["0.0.0.0/0", "::/0"],
        },
        transport: { type: "udp" },
      },
      {
        privateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        peerPrivateKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        address: ["10.66.66.1/32"],
        peerAddress: "10.66.66.2",
        mtu: 1420,
        preSharedKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
        reserved: [1, 2, 3],
        keepalive: 25,
        dns: "1.1.1.1",
        allowedIps: ["0.0.0.0/0", "::/0"],
      },
      {},
    ],
  ];

  for (const [protocol, patch, wantSettings, wantSecurity] of rows) {
    const form = formFromItem(item({ protocol, ...patch }));
    const payload = toPayload(form);

    assert.deepEqual(form.malformedSections, [], protocol);
    assert.deepEqual(form.aliasConflicts, [], protocol);
    for (const [k, v] of Object.entries(wantSettings))
      assert.deepEqual(payload.settings[k], v, `${protocol}.settings.${k}`);
    for (const [k, v] of Object.entries(wantSecurity))
      assert.deepEqual(payload.security[k], v, `${protocol}.security.${k}`);
  }
});

test("self-signed Hy2/TUIC/AnyTLS blank SNI stores www.bing.com", async () => {
  const { PRESETS } = await import("./presets.ts");

  for (const protocol of ["hysteria2", "tuic", "anytls"]) {
    const form = {
      ...emptyForm(null),
      protocol,
      securityType: "tls",
      certMode: "self",
      sni: "",
    };
    const payload = toPayload(form);

    assert.equal(payload.security.sni, "www.bing.com", protocol);
    // TLS rows carry the scalar sni only (serverNames is the
    // Reality list, preserved on TLS rows only when stored).
    assert.equal(payload.security.serverNames, undefined, protocol);
  }
  // File/ACME modes never invent a domain.
  for (const certMode of ["file", "acme"]) {
    const payload = toPayload({
      ...emptyForm(null),
      protocol: "hysteria2",
      securityType: "tls",
      certMode,
      sni: "",
    });

    assert.equal(payload.security.sni, undefined, certMode);
  }
  // A filled SNI is stored as-is.
  const payload = toPayload({
    ...emptyForm(null),
    protocol: "tuic",
    securityType: "tls",
    certMode: "self",
    sni: "cdn.example.com",
  });

  assert.equal(payload.security.sni, "cdn.example.com");
  // The dead snell-shadowtls preset is gone (no catalog combo).
  assert.ok(!PRESETS.some((p) => p.key === "snell-shadowtls"));
  assert.ok(
    !PRESETS.some(
      (p) => p.protocol === "snell" && p.security === "shadowtls",
    ),
  );
});

test("empty certMode with cert pair loads as file; shadowtls wrapper round-trips", () => {
  const form = formFromItem(
    item({
      protocol: "trojan",
      security: {
        type: "tls",
        sni: "t.example.com",
        certFile: "/etc/ssl/cert.pem",
        keyFile: "/etc/ssl/key.pem",
      },
    }),
  );

  assert.equal(form.certMode, "file");
  assert.equal(toPayload(form).security.certMode, "file");

  const st = formFromItem(
    item({
      protocol: "shadowsocks",
      kernelType: "singbox",
      settings: { method: "aes-256-gcm", password: "pw" },
      security: {
        type: "shadowtls",
        shadowTlsPassword: "st-pw",
        strict_mode: true,
        wildcard_sni: "authed",
        handshake_for_server_name: {
          "cdn.example.com": {
            server: "origin.example.com",
            server_port: 8443,
          },
        },
      },
    }),
  );

  assert.equal(st.shadowTlsStrictMode, true);
  assert.equal(st.shadowTlsWildcardSni, "authed");
  const payload = toPayload(st);

  assert.equal(payload.security.shadowTlsStrictMode, true);
  assert.equal(payload.security.shadowTlsWildcardSni, "authed");
  assert.deepEqual(payload.security.shadowTlsHandshakeForServerName, {
    "cdn.example.com": { server: "origin.example.com", server_port: 8443 },
  });
  // Aliases do not ride along next to the canonical keys.
  assert.equal(payload.security.strict_mode, undefined);
  assert.equal(payload.security.wildcard_sni, undefined);
  assert.equal(payload.security.handshake_for_server_name, undefined);
});

test("acceptProxyProtocol only on xray non-wireguard", () => {
  // Xray WireGuard has no streamSettings: the switch must not
  // offer PROXY protocol there (backend rejects the combo).
  assert.equal(
    acceptProxyProtocolAllowed({ kernelType: "xray", protocol: "vless" }),
    true,
  );
  assert.equal(
    acceptProxyProtocolAllowed({ kernelType: "xray", protocol: "wireguard" }),
    false,
  );
  assert.equal(
    acceptProxyProtocolAllowed({ kernelType: "singbox", protocol: "vless" }),
    false,
  );
});
