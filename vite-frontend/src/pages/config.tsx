import type {
  SystemUpgradeCapabilityApiData,
  SystemUpgradeCheckApiData,
  SystemUpgradeReleaseApiItem,
  SystemUpgradeState,
  SystemUpgradeStatusApiData,
  SystemUpgradeVersionApiData,
} from "@/api/types";

import { useState, useEffect, useLayoutEffect, useRef } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import {
  Activity,
  Archive,
  Bell,
  Gauge,
  Palette,
  RefreshCw,
  Server,
  Settings2,
  Shield,
} from "lucide-react";
import toast from "react-hot-toast";

import { Button } from "@/shadcn-bridge/heroui/button";
import { Input } from "@/shadcn-bridge/heroui/input";
import { Spinner } from "@/shadcn-bridge/heroui/spinner";
import { Switch } from "@/shadcn-bridge/heroui/switch";
import { Select, SelectItem } from "@/shadcn-bridge/heroui/select";
import { Checkbox } from "@/shadcn-bridge/heroui/checkbox";
import {
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
} from "@/shadcn-bridge/heroui/modal";
import {
  updateConfigs,
  listProbePoints,
  saveProbePoints,
  exportBackup,
  importBackup,
  getStorageSummary,
  getSystemUpgradeVersion,
  checkSystemUpgrade,
  startSystemUpgrade,
  getSystemUpgradeStatus,
  getGithubInfo,
  listPasskeys,
} from "@/api";
import { showSyncResult } from "@/api/sync-warning";
import { AnimatedPage } from "@/components/animated-page";
import { PageHeader } from "@/components/page-kit";
import { LanguageToggle } from "@/components/language-toggle";
import { ThemeSettings } from "@/components/theme-settings";
import { useI18n } from "@/i18n";
import { useH5Mode } from "@/hooks/useH5Mode";
import {
  consumeInAppBack,
  historyIndex,
  isBrowserBack,
  markInAppBack,
} from "@/hooks/useRouteTransition";
import { NotifySettings, notifySummary } from "@/pages/config/notify-card";
import {
  StatusPageSettings,
  statusPageSummary,
} from "@/pages/config/status-page-card";
import {
  LatencySettings,
  latencySummary,
} from "@/pages/config/latency-card";
import type { ProbePoint } from "@/utils/probe-points";
import {
  type ConfigSearchHit,
  ConfigCard,
  ConfigCardGrid,
  ConfigIndex,
  ConfigLayoutContext,
  ConfigSearchBox,
  ConfigSearchResults,
  ConfigSection,
  ConfigTopNav,
  Field,
} from "@/pages/config/section";
import { GistBackup } from "@/pages/config/gist-backup";
import {
  normalizeImportErrors,
  type NormalizedImportErrors,
} from "@/pages/config/import-errors";
import { ImportErrorsList } from "@/pages/config/import-errors.tsx";
import { AuditLogCard } from "@/pages/config/audit-card";
import { isAdmin } from "@/utils/auth";
import { getCachedConfigs, configCache, updateSiteConfig } from "@/config/site";
import { githubCallbackUrl } from "@/utils/github-login";
import { forceHardRefresh } from "@/utils/hard-refresh";
import {
  DEFAULT_TUNNEL_QUALITY_INTERVAL_SEC,
  MAX_TUNNEL_QUALITY_INTERVAL_SEC,
  MIN_TUNNEL_QUALITY_INTERVAL_SEC,
  parseTunnelQualityIntervalSeconds,
  TUNNEL_QUALITY_INTERVAL_CONFIG_KEY,
  validateTunnelQualityInterval,
} from "@/config/tunnel-quality";
import {
  type UpdateReleaseChannel,
  compareVersions,
  getSavedUpdateReleaseChannel,
  getUpdateReleaseChannel,
  inferChannelFromVersion,
  setUpdateReleaseChannel,
} from "@/utils/version-update";
import {
  convertBrandAssetToPngDataURL,
  isPngDataURL,
  type BrandAssetKind,
} from "@/utils/brand-asset";
import { storageGet } from "@/utils/identity-storage";

interface ConfigItem {
  key: string;
  label: string;
  placeholder?: string;
  description?: string;
  type: "input" | "switch" | "select" | "bg_image";
  options?: { label: string; value: string; description?: string }[];
  dependsOn?: string; // 依赖的配置项key
  dependsValue?: string; // 依赖的配置项值
}

type BgImageKey = "app_bg_image" | "app_bg_image_light" | "app_bg_image_dark";

const BRAND_PREVIEW_KEYS = ["app_logo", "app_favicon"] as const;

type BrandPreviewKey = (typeof BRAND_PREVIEW_KEYS)[number];

const isBrandPreviewKey = (key: string): key is BrandPreviewKey =>
  BRAND_PREVIEW_KEYS.includes(key as BrandPreviewKey);

const BRAND_FILE_ACCEPT = "image/png,image/jpeg,image/webp,image/svg+xml";

const toBrandAssetKind = (key: BrandPreviewKey): BrandAssetKind => {
  return key === "app_logo" ? "logo" : "favicon";
};

// 网站配置项定义
const CONFIG_ITEMS: ConfigItem[] = [
  {
    key: "app_bg_image",
    label: "背景壁纸",
    description: "亮色、暗色可各设一张，没设的用默认背景；保存后随外观模式切换",
    type: "bg_image",
  },
  {
    key: "ip",
    label: "面板后端地址",
    placeholder: "请输入面板后端IP:PORT",
    description:
      "服务器连接面板用，格式 ip:port 或 域名:port；可套 CDN / HTTPS，通讯已加密",
    type: "input",
  },
  {
    key: "app_name",
    label: "应用名称",
    placeholder: "请输入应用名称",
    description: "显示在浏览器标签页和导航栏",
    type: "input",
  },
  {
    key: "app_logo",
    label: "导航栏图标",
    description: "页面左上角的图标，建议方形图片，自动转为 96×96 PNG",
    type: "input",
  },
  {
    key: "app_favicon",
    label: "浏览器标签图标",
    description: "浏览器标签页上的小图标，建议方形图片，自动转为 64×64 PNG",
    type: "input",
  },
  {
    key: "hide_footer_brand",
    label: "隐藏底部 FLYX 版权",
    description: "开启后页面底部不再显示 Powered by FLYX",
    type: "switch",
  },
  {
    key: "forward_compact_mode",
    label: "规则页面精简模式",
    description: "规则列表使用 2.1.6-alpha8 的样式，对所有用户生效",
    type: "switch",
  },
  {
    key: "monitor_tunnel_quality_enabled",
    label: "实时隧道质量检测",
    description: "关闭后前端停止自动刷新，后端停止探测，对所有用户生效",
    type: "switch",
  },
  {
    key: "region_detect_enabled",
    label: "节点地区自动识别",
    description:
      "默认关闭。开启后会把节点的公网 IP 发送给第三方 ipapi.co 查询国家代码；如不希望通过外部服务查询，请保持关闭并在节点上手动选择地区",
    type: "switch",
  },
  {
    key: TUNNEL_QUALITY_INTERVAL_CONFIG_KEY,
    label: "隧道质量探测间隔",
    placeholder: String(DEFAULT_TUNNEL_QUALITY_INTERVAL_SEC),
    description: "多久探测一次，1–3600 秒，默认 1 秒",
    type: "input",
    dependsOn: "monitor_tunnel_quality_enabled",
    dependsValue: "true",
  },
  {
    key: "monitor_retention_days",
    label: "监控数据保留天数",
    placeholder: "7",
    description: "服务器指标、隧道流量、服务监控和隧道质量历史，默认 7 天",
    type: "input",
  },
  {
    key: "captcha_enabled",
    label: "启用验证码",
    description: "登录时需要通过 Cloudflare Turnstile 验证",
    type: "switch",
  },
  {
    key: "cloudflare_site_key",
    label: "Turnstile 站点密钥（Site Key）",
    placeholder: "请输入站点密钥",
    description: "在 Cloudflare Turnstile 后台获取",
    type: "input",
    dependsOn: "captcha_enabled",
    dependsValue: "true",
  },
  {
    key: "cloudflare_secret_key",
    label: "Turnstile 私钥（Secret Key）",
    placeholder: "请输入私钥",
    description: "与站点密钥成对使用",
    type: "input",
    dependsOn: "captcha_enabled",
    dependsValue: "true",
  },
  {
    key: "github_login_enabled",
    label: "启用 GitHub 登录",
    description:
      "在个人资料页绑定 GitHub 账号后，可在登录页用 GitHub 登录；没绑定过的 GitHub 账号无法登录",
    type: "switch",
  },
  {
    key: "github_oauth_client_id",
    label: "GitHub OAuth App Client ID",
    placeholder: "Ov23li...",
    description: `在 GitHub → Settings → Developer settings → OAuth Apps 新建，Authorization callback URL 只填这一个：${githubCallbackUrl()}`,
    type: "input",
    dependsOn: "github_login_enabled",
    dependsValue: "true",
  },
  {
    key: "github_oauth_secret",
    label: "GitHub OAuth App Client Secret",
    placeholder: "请输入 Client Secret",
    description: "与 Client ID 成对使用，只有管理员可见",
    type: "input",
    dependsOn: "github_login_enabled",
    dependsValue: "true",
  },
  {
    key: "admin_password_login_disabled",
    label: "禁止密码登录",
    description:
      "登录页不再显示账号密码，只能用 GitHub 或通行证密钥登录，密码泄露也进不来。需先在个人资料页绑定 GitHub 或注册通行证密钥。被锁在外面时，在面板服务环境变量设置 FLYX_ALLOW_PASSWORD_LOGIN=1 后重启面板恢复",
    type: "switch",
    // Visibility is bound-state driven (GitHub bound OR a passkey
    // registered), not tied to the GitHub login switch: see
    // shouldShowItem.
  },
  {
    key: "cf_access_enabled",
    label: "启用 Cloudflare Zero Trust 登录保护",
    description:
      "面板经 cloudflared 域名访问时，在 Cloudflare Zero Trust 给 域名/login 建 Access 应用后开启：登录 API 必须带有效的 Cloudflare Access JWT（面板本地验签），绕过页面直打登录 API、或直连面板 IP:端口登录都会被拒绝。订阅、agent 通道和已登录会话不受影响。被锁在外面时，在面板服务环境变量设置 FLYX_DISABLE_CF_ACCESS=1 后重启面板恢复",
    type: "switch",
  },
  {
    key: "cf_access_team_domain",
    label: "Cloudflare Access 团队域名",
    placeholder: "myteam.cloudflareaccess.com",
    description:
      "Zero Trust 团队域名（只填团队名也可以）。CF 侧配置：Zero Trust → Access → Applications → Add an application → Self-hosted，域名填面板域名、Path 填 login，策略选邮箱/IdP 登录；面板从该域名拉取 JWKS 验签",
    type: "input",
    dependsOn: "cf_access_enabled",
    dependsValue: "true",
  },
  {
    key: "cf_access_aud",
    label: "Cloudflare Access AUD Tag",
    placeholder: "请输入 Audience (AUD) Tag",
    description:
      "Access 应用详情页的 Application Audience (AUD) Tag，把令牌绑定到这个应用；不是密钥",
    type: "input",
    dependsOn: "cf_access_enabled",
    dependsValue: "true",
  },
  {
    key: "panel_direct_url",
    label: "面板直连地址",
    placeholder: "http://面板IP:6365",
    description:
      "开启「下载走面板通道」的节点（多为封 443 的国内机器）经此地址从面板拉取 agent 升级/安装包、内核与 geodata，不用直连 GitHub；面板会先从 GitHub 下载、校验后缓存再直供。填面板的直连 IP:端口（不要套 CDN），防火墙只放行 agent 的 IP",
    type: "input",
  },
  {
    key: "fetch_allow_local",
    label: "拉取订阅可访问内网地址",
    description:
      "订阅源、网址模板和图标库可从 127.0.0.1、10.x、192.168.x 等内网地址下载，例如同机或局域网里的 Sub-Store；默认关闭，避免面板被用来读取内网服务",
    type: "switch",
  },
];

const BACKUP_TYPE_OPTIONS = [
  { value: "users", label: "管理员账号", importedKey: "usersImported" },
  { value: "nodes", label: "服务器", importedKey: "nodesImported" },
  { value: "tunnels", label: "隧道", importedKey: "tunnelsImported" },
  { value: "forwards", label: "规则", importedKey: "forwardsImported" },
  { value: "configs", label: "系统配置", importedKey: "configsImported" },
  { value: "inbounds", label: "内核与入站", importedKey: "inboundsImported" },
] as const;

const BACKUP_TYPE_VALUES = BACKUP_TYPE_OPTIONS.map((option) => option.value);

// 初始化时从缓存读取配置，避免闪烁
const getInitialConfigs = (): Record<string, string> => {
  if (typeof window === "undefined") return {};

  const configKeys = [
    "app_name",
    "captcha_enabled",
    "cloudflare_site_key",
    "cloudflare_secret_key",
    "github_login_enabled",
    "github_oauth_client_id",
    "forward_compact_mode",
    "monitor_tunnel_quality_enabled",
    "region_detect_enabled",
    TUNNEL_QUALITY_INTERVAL_CONFIG_KEY,
    "monitor_retention_days",
    "ip",
    "app_logo",
    "app_favicon",
    "app_bg_image",
    "app_bg_image_light",
    "app_bg_image_dark",
    "panel_direct_url",
    "cf_access_enabled",
    "cf_access_team_domain",
    "cf_access_aud",
    "fetch_allow_local",
    "hide_footer_brand",
  ];
  const initialConfigs: Record<string, string> = {};

  try {
    configKeys.forEach((key) => {
      const cachedValue = storageGet("local", "vite_config_" + key);

      if (cachedValue) {
        initialConfigs[key] = cachedValue;
      }
    });
  } catch {}

  return initialConfigs;
};

type SectionKey =
  | "basic"
  | "appearance"
  | "security"
  | "network"
  | "latency"
  | "notify"
  | "statuspage"
  | "backup"
  | "system";

// The groups in page order: desktop tabs, the phone's list.
const SECTIONS: Array<[SectionKey, string]> = [
  ["basic", "基本"],
  ["appearance", "外观"],
  ["security", "安全与登录"],
  ["network", "服务器与监控"],
  ["latency", "延迟测试点"],
  ["notify", "通知"],
  ["statuspage", "状态页"],
  ["backup", "备份与恢复"],
  ["system", "系统与升级"],
];

const SECTION_ICONS: Record<SectionKey, React.ReactNode> = {
  basic: <Settings2 />,
  appearance: <Palette />,
  security: <Shield />,
  network: <Server />,
  latency: <Gauge />,
  notify: <Bell />,
  statuspage: <Activity />,
  backup: <Archive />,
  system: <RefreshCw />,
};

const isSectionKey = (v: string | null): v is SectionKey =>
  SECTIONS.some(([key]) => key === v);

// Settings the search finds besides CONFIG_ITEMS: the fields of the groups
// drawn by their own components, by the label they show.
const SEARCH_EXTRA: Array<[SectionKey, string, string?]> = [
  ["appearance", "主题", "配色、浅色 / 深色"],
  ["latency", "预设测试点", "名称、地址、端口"],
  ["latency", "延迟阈值"],
  ["latency", "丢包阈值"],
  ["notify", "启用通知"],
  ["notify", "Telegram", "机器人令牌、会话 ID"],
  ["notify", "机器人令牌（Bot Token）"],
  ["notify", "会话 ID（Chat ID）"],
  ["notify", "Webhook", "Webhook 地址"],
  ["notify", "通知哪些事件（全局默认）"],
  ["notify", "每日汇总发送时间"],
  ["statuspage", "状态页", "开启公开状态页"],
  ["statuspage", "标题"],
  ["statuspage", "显示哪些服务器"],
  ["statuspage", "显示价格", "价格和付款周期"],
  ["statuspage", "分组方式", "按分组或按地区"],
  ["statuspage", "主题", "状态页主题"],
  ["backup", "导出数据", "JSON 备份"],
  ["backup", "导入数据"],
  ["backup", "数据库占用"],
  ["backup", "上传到 GitHub Gist", "自动上传、加密密码"],
  ["system", "检查更新", "最新版本、在线升级"],
  ["system", "审计日志", "操作记录"],
];

// 每个分组包含的配置项，用于判断分组是否有未保存的修改
const SECTION_CONFIG_KEYS: Partial<Record<SectionKey, string[]>> = {
  latency: [],
  basic: [
    "app_name",
    "ip",
    "app_logo",
    "app_favicon",
    "hide_footer_brand",
  ],
  appearance: [
    "app_bg_image",
    "app_bg_image_light",
    "app_bg_image_dark",
    "forward_compact_mode",
  ],
  security: [
    "captcha_enabled",
    "cloudflare_site_key",
    "cloudflare_secret_key",
    "github_login_enabled",
    "github_oauth_client_id",
    "github_oauth_secret",
    "admin_password_login_disabled",
    "cf_access_enabled",
    "cf_access_team_domain",
    "cf_access_aud",
    "fetch_allow_local",
  ],
  network: [
    "monitor_tunnel_quality_enabled",
    "region_detect_enabled",
    TUNNEL_QUALITY_INTERVAL_CONFIG_KEY,
    "monitor_retention_days",
    "panel_direct_url",
  ],
};

const describeBackground = (value?: string) => {
  if (!value || value === "wallpaper") return "默认纯色背景";
  if (value === "theme") return "自适应纯色";
  if (/^(https?:|data:|\/|blob:)/.test(value)) return "自定义图片";

  return `纯色 ${value}`;
};

// In-panel self-upgrade progress (backend: POST /system/upgrade[/status]).
const SYSTEM_UPGRADE_STATE_LABELS: Record<SystemUpgradeState, string> = {
  idle: "未在升级",
  downloading: "正在下载新版发布包…",
  verifying: "正在校验发布包…",
  applying: "正在应用升级…",
  restarting: "正在重启面板…",
  success: "升级成功",
  failed: "升级失败",
  rolled_back: "升级失败，已自动回滚",
};

const SYSTEM_UPGRADE_ACTIVE_STATES: SystemUpgradeState[] = [
  "downloading",
  "verifying",
  "applying",
  "restarting",
];

const SYSTEM_UPGRADE_POLL_INTERVAL_MS = 3000;
// Polling gives up after ~3 minutes; the panel restart mid-upgrade makes
// status requests fail for a while, which must not stop the polling.
const SYSTEM_UPGRADE_POLL_TIMEOUT_MS = 3 * 60 * 1000;
// A finished upgrade found on page load is only shown while it is recent.
const SYSTEM_UPGRADE_RECENT_MS = 30 * 60 * 1000;

const stripVersionPrefix = (version: string) =>
  version.trim().replace(/^v/i, "");

/** updatedAt may be unix seconds, unix ms or an ISO string; null if unknown. */
const parseUpgradeUpdatedAt = (
  updatedAt: number | string | undefined,
): number | null => {
  if (typeof updatedAt === "number" && updatedAt > 0) {
    return updatedAt < 1e12 ? updatedAt * 1000 : updatedAt;
  }
  if (typeof updatedAt === "string" && updatedAt) {
    const numeric = Number(updatedAt);

    if (Number.isFinite(numeric) && numeric > 0) {
      return numeric < 1e12 ? numeric * 1000 : numeric;
    }
    const parsed = Date.parse(updatedAt);

    return Number.isNaN(parsed) ? null : parsed;
  }

  return null;
};

export default function ConfigPage() {
  const { t: tr } = useI18n();
  const navigate = useNavigate();
  const location = useLocation();
  const isH5 = useH5Mode();
  // The open group is in the address (?section=), so the browser's back and
  // the phone's swipe back return to the list instead of leaving the page.
  // Desktop shows one group under the tabs; a phone lists the groups and
  // opens one at a time.
  const [searchParams, setSearchParams] = useSearchParams();
  const sectionParam = searchParams.get("section");
  const active: SectionKey | null = isSectionKey(sectionParam)
    ? sectionParam
    : null;
  const shown: SectionKey | null = active ?? (isH5 ? null : "basic");
  const [visited, setVisited] = useState<ReadonlySet<string>>(new Set());
  const [transition, setTransition] = useState<"push" | "pop" | null>(null);
  const [query, setQuery] = useState("");
  const prevShown = useRef(shown);
  const prevIndex = useRef(historyIndex());

  useLayoutEffect(() => {
    if (shown && !visited.has(shown)) {
      setVisited((v) => new Set(v).add(shown));
    }
    if (prevShown.current === shown) return;
    // A browser back (iOS swipe back) is animated by the browser already.
    const browserBack = isBrowserBack(prevIndex.current, historyIndex());

    consumeInAppBack();
    prevIndex.current = historyIndex();
    if (isH5 && !browserBack) setTransition(shown ? "push" : "pop");
    prevShown.current = shown;
    // The phone scrolls the document, the desktop layout its <main>.
    window.scrollTo({ top: 0 });
    document.querySelector("main")?.scrollTo({ top: 0 });
  }, [shown, isH5, visited]);

  const openSection = (key: SectionKey, replace = false) =>
    setSearchParams(
      { section: key },
      // Opened from the list: a history entry, so back returns to it.
      { replace, state: replace ? undefined : { fromIndex: true } },
    );
  const backToIndex = () => {
    if ((location.state as { fromIndex?: boolean } | null)?.fromIndex) {
      markInAppBack();
      navigate(-1);
    } else {
      setSearchParams({}, { replace: true });
    }
  };
  const layout = {
    mode: isH5 ? ("stack" as const) : ("split" as const),
    active: shown,
    visited,
    transition,
    onTransitionEnd: () => setTransition(null),
    back: backToIndex,
  };

  // A search result: open its group, then bring the setting into view.
  const pickSearchHit = (hit: ConfigSearchHit) => {
    setQuery("");
    openSection(hit.section as SectionKey, !isH5);
    window.setTimeout(() => {
      const root = document.getElementById(`config-${hit.section}`);
      const label = Array.from(
        root?.querySelectorAll<HTMLElement>("p, h3, label, span") ?? [],
      ).find((el) => el.textContent?.trim().startsWith(hit.label));
      const target =
        label?.closest<HTMLElement>("[data-field]") ?? label ?? null;

      if (!target) return;
      target.scrollIntoView({ block: "center", behavior: "smooth" });
      target.classList.remove("config-field-flash");
      void target.offsetWidth;
      target.classList.add("config-field-flash");
    }, 320);
  };
  const initialConfigs = getInitialConfigs();
  const [configs, setConfigs] =
    useState<Record<string, string>>(initialConfigs);
  const [loading, setLoading] = useState(
    Object.keys(initialConfigs).length === 0,
  );
  const [saving, setSaving] = useState(false);
  const [hasChanges, setHasChanges] = useState(false);
  const [originalConfigs, setOriginalConfigs] =
    useState<Record<string, string>>(initialConfigs);
  // Probe points are entities (probe_point), not a config key:
  // loaded/saved through their own API alongside the page save.
  // null = not loaded (or load failed); saving is then blocked for
  // points so a failed load can never wipe the stored list.
  const [probePoints, setProbePoints] = useState<ProbePoint[] | null>(null);
  const [originalProbePoints, setOriginalProbePoints] =
    useState<ProbePoint[] | null>(null);
  const probePointsChanged =
    probePoints !== null &&
    originalProbePoints !== null &&
    JSON.stringify(probePoints) !== JSON.stringify(originalProbePoints);

  const [exportTypes, setExportTypes] = useState<string[]>([]);
  const [importTypes, setImportTypes] = useState<string[]>([]);
  const [exporting, setExporting] = useState(false);
  const [importing, setImporting] = useState(false);
  const [exportSelectorOpen, setExportSelectorOpen] = useState(false);
  const [importSelectorOpen, setImportSelectorOpen] = useState(false);
  const [importFileName, setImportFileName] = useState("");
  const [exportPassword, setExportPassword] = useState("");
  const [importPassword, setImportPassword] = useState("");
  const [pendingImport, setPendingImport] = useState<Record<
    string,
    unknown
  > | null>(null);
  const [skippedSensitive, setSkippedSensitive] = useState<
    Array<{ category?: string; identifier?: string; reason?: string }>
  >([]);
  // Server-authoritative total for the (capped) list above and
  // whether it was truncated; null on older backends, where the
  // list length is all there is.
  const [skippedSensitiveMeta, setSkippedSensitiveMeta] = useState<{
    count: number;
    truncated: boolean;
  } | null>(null);
  const [importPreview, setImportPreview] = useState(false);
  // Partial-import failures: preview stage (would fail, nothing
  // written) vs the last completed import (rows not written).
  const [previewImportErrors, setPreviewImportErrors] =
    useState<NormalizedImportErrors | null>(null);
  const [lastImportErrors, setLastImportErrors] =
    useState<NormalizedImportErrors | null>(null);
  // Probe-point triple merges from the last completed import
  // (backup id merged onto a stock id); listed in the backup
  // card like the partial-import failures.
  const [lastProbePointsMerged, setLastProbePointsMerged] = useState<
    string[] | null
  >(null);
  const backupFileInputRef = useRef<HTMLInputElement>(null);
  // One backup import at a time, including the file-read phase
  // before runImport sets the loading state.
  const importingRef = useRef(false);
  const readingImportRef = useRef(false);

  const logoFileInputRef = useRef<HTMLInputElement>(null);
  const faviconFileInputRef = useRef<HTMLInputElement>(null);
  const bgImageFileInputRefs = useRef<
    Partial<Record<BgImageKey, HTMLInputElement>>
  >({});
  const [bgImageUploading, setBgImageUploading] = useState<BgImageKey | null>(
    null,
  );

  const [updateChannel, setUpdateChannelState] = useState<UpdateReleaseChannel>(
    () => getUpdateReleaseChannel(),
  );
  const [systemUpgradeInfo, setSystemUpgradeInfo] =
    useState<SystemUpgradeVersionApiData | null>(null);
  const [systemUpgradeChecking, setSystemUpgradeChecking] = useState(false);
  const [systemUpgradeLoading, setSystemUpgradeLoading] = useState(true);
  const [systemUpgradeReleases, setSystemUpgradeReleases] = useState<
    SystemUpgradeReleaseApiItem[]
  >([]);
  const [systemUpgradeCheckedChannel, setSystemUpgradeCheckedChannel] =
    useState<UpdateReleaseChannel | null>(null);
  const [systemUpgradeStatus, setSystemUpgradeStatus] =
    useState<SystemUpgradeStatusApiData | null>(null);
  // Single source of truth for upgrade capability: only the
  // /system/upgrade/status payload (and the start-upgrade response,
  // which is the same status shape) may set this. The version and
  // check-updates payloads also carry a capability field for older
  // frontends, but reading it here let the left card, the banner and
  // the release buttons disagree when requests raced or a stale PWA
  // bundle talked to a newer backend. Null = not known yet, which
  // must render as "checking", never as "manual upgrade".
  const [systemUpgradeCapability, setSystemUpgradeCapability] =
    useState<SystemUpgradeCapabilityApiData | null>(null);
  // Status endpoint unreachable: capability stays unknown, but the UI
  // must settle on one consistent verdict instead of spinning forever.
  const [systemUpgradeCapabilityFailed, setSystemUpgradeCapabilityFailed] =
    useState(false);
  // Target version of the upgrade request currently being sent, if any.
  const [systemUpgradeStartingVersion, setSystemUpgradeStartingVersion] =
    useState<string | null>(null);
  // Status polls keep failing (panel restarting mid-upgrade).
  const [systemUpgradeUnreachable, setSystemUpgradeUnreachable] =
    useState(false);
  const [systemUpgradePollTimedOut, setSystemUpgradePollTimedOut] =
    useState(false);
  const systemUpgradePollTimerRef = useRef<ReturnType<
    typeof setTimeout
  > | null>(null);
  const systemUpgradePollDeadlineRef = useRef(0);
  const systemUpgradePollFailuresRef = useRef(0);
  const systemUpgradeUnmountedRef = useRef(false);
  const [previewLoadFailed, setPreviewLoadFailed] = useState<
    Partial<Record<BrandPreviewKey, boolean>>
  >({});
  const [brandUploading, setBrandUploading] = useState<
    Partial<Record<BrandPreviewKey, boolean>>
  >({});
  const [storageSummary, setStorageSummary] = useState("加载中...");
  // Whether an alternative admin login exists (GitHub bound or a
  // passkey registered); null while loading. Gates the
  // "禁止密码登录" switch visibility.
  const [altLoginBound, setAltLoginBound] = useState<boolean | null>(null);
  const systemUpgradeReleasesMatchChannel =
    systemUpgradeCheckedChannel === updateChannel;
  const systemUpgradeCapable = systemUpgradeCapability?.capable === true;
  const systemUpgradeActive =
    systemUpgradeStatus !== null &&
    SYSTEM_UPGRADE_ACTIVE_STATES.includes(systemUpgradeStatus.state);
  const systemUpgradeInProgress =
    systemUpgradeStartingVersion !== null || systemUpgradeActive;
  const showSystemUpgradeButton =
    systemUpgradeCapable &&
    Boolean(systemUpgradeInfo?.hasUpdate && systemUpgradeInfo.latestVersion);

  // 权限检查
  useEffect(() => {
    if (!isAdmin()) {
      toast.error("权限不足，只有管理员可以访问此页面");
      navigate("/dashboard", { replace: true });

      return;
    }
  }, [navigate]);

  // 加载测点（实体表，非配置键）
  useEffect(() => {
    if (!isAdmin()) return;
    listProbePoints()
      .then((res) => {
        if (res.code === 0 && Array.isArray(res.data?.points)) {
          setProbePoints(res.data.points);
          setOriginalProbePoints(res.data.points);
        } else {
          toast.error("加载测试点失败: " + (res.msg || "未知错误"));
        }
      })
      .catch(() => toast.error("加载测试点失败，请重试"));
  }, []);

  // 加载配置数据（优先从缓存）
  const loadConfigs = async (currentConfigs?: Record<string, string>) => {
    const configsToCompare = currentConfigs || configs;
    const hasInitialData = Object.keys(configsToCompare).length > 0;

    // 如果已有缓存数据，不显示loading，静默更新
    if (!hasInitialData) {
      setLoading(true);
    }

    try {
      const configData = await getCachedConfigs();

      // 只有在数据有变化时才更新
      const hasDataChanged =
        JSON.stringify(configData) !== JSON.stringify(configsToCompare);

      if (hasDataChanged) {
        setConfigs(configData);
        setOriginalConfigs({ ...configData });
        setHasChanges(false);
      } else {
      }
    } catch {
      // 只有在没有缓存数据时才显示错误
      if (!hasInitialData) {
        toast.error("加载配置出错，请重试");
      }
    } finally {
      setLoading(false);
    }
  };

  const loadStorageSummary = async () => {
    try {
      const response = await getStorageSummary();

      if (response.code === 0 && response.data?.databaseSizeText) {
        setStorageSummary(response.data.databaseSizeText);

        return;
      }
      setStorageSummary("获取失败");
    } catch {
      setStorageSummary("获取失败");
    }
  };

  const loadSystemUpgradeInfo = async (channel = updateChannel) => {
    setSystemUpgradeLoading(true);
    try {
      const response = await getSystemUpgradeVersion(channel);

      if (response.code === 0 && response.data) {
        const inferred =
          !getSavedUpdateReleaseChannel() && response.data.currentVersion
            ? inferChannelFromVersion(response.data.currentVersion)
            : channel;

        if (inferred !== channel) {
          setUpdateChannelState(inferred);
          const inferredResp = await getSystemUpgradeVersion(inferred);

          if (inferredResp.code === 0 && inferredResp.data) {
            setSystemUpgradeInfo({
              ...inferredResp.data,
              channel: inferred,
              hasUpdate:
                inferredResp.data.channel === inferred
                  ? inferredResp.data.hasUpdate
                  : false,
              latestVersion:
                inferredResp.data.channel === inferred
                  ? inferredResp.data.latestVersion
                  : "",
            });
            return;
          }
        }
        setSystemUpgradeInfo({
          ...response.data,
          channel,
          hasUpdate:
            response.data.channel === channel ? response.data.hasUpdate : false,
          latestVersion:
            response.data.channel === channel
              ? response.data.latestVersion
              : "",
        });
      } else {
        setSystemUpgradeInfo(null);
      }
    } catch {
      setSystemUpgradeInfo(null);
    } finally {
      setSystemUpgradeLoading(false);
    }
  };

  const stopSystemUpgradePolling = () => {
    if (systemUpgradePollTimerRef.current !== null) {
      clearTimeout(systemUpgradePollTimerRef.current);
      systemUpgradePollTimerRef.current = null;
    }
  };

  // Stop upgrade polling when the page unmounts.
  useEffect(() => {
    systemUpgradeUnmountedRef.current = false;

    return () => {
      systemUpgradeUnmountedRef.current = true;
      if (systemUpgradePollTimerRef.current !== null) {
        clearTimeout(systemUpgradePollTimerRef.current);
        systemUpgradePollTimerRef.current = null;
      }
    };
  }, []);

  const syncSystemUpgradeCapability = (
    capability: SystemUpgradeStatusApiData["capability"] | undefined,
  ) => {
    if (!capability) return;
    setSystemUpgradeCapabilityFailed(false);
    setSystemUpgradeCapability(capability);
  };

  const applySystemUpgradeStatus = (status: SystemUpgradeStatusApiData) => {
    setSystemUpgradeStatus(status);
    syncSystemUpgradeCapability(status.capability);
  };

  const pollSystemUpgradeStatus = async (): Promise<void> => {
    let status: SystemUpgradeStatusApiData | null = null;

    try {
      const response = await getSystemUpgradeStatus();

      if (response.code === 0 && response.data?.state) {
        status = response.data;
      }
    } catch {
      status = null;
    }
    if (systemUpgradeUnmountedRef.current) return;

    const scheduleNextPoll = () => {
      stopSystemUpgradePolling();
      systemUpgradePollTimerRef.current = setTimeout(() => {
        systemUpgradePollTimerRef.current = null;
        void pollSystemUpgradeStatus();
      }, SYSTEM_UPGRADE_POLL_INTERVAL_MS);
    };

    if (status) {
      systemUpgradePollFailuresRef.current = 0;
      setSystemUpgradeUnreachable(false);
      applySystemUpgradeStatus(status);
      if (SYSTEM_UPGRADE_ACTIVE_STATES.includes(status.state)) {
        if (Date.now() < systemUpgradePollDeadlineRef.current) {
          scheduleNextPoll();
        } else {
          setSystemUpgradePollTimedOut(true);
        }
      } else {
        stopSystemUpgradePolling();
        if (status.state === "success") {
          toast.success(tr("升级成功，请刷新页面"));
        } else if (
          status.state === "failed" ||
          status.state === "rolled_back"
        ) {
          toast.error(tr(SYSTEM_UPGRADE_STATE_LABELS[status.state]));
        }
      }

      return;
    }

    // The panel restarts mid-upgrade, so failed polls are expected for a
    // while: keep retrying until the deadline instead of giving up.
    systemUpgradePollFailuresRef.current += 1;
    if (systemUpgradePollFailuresRef.current >= 2) {
      setSystemUpgradeUnreachable(true);
    }
    if (Date.now() < systemUpgradePollDeadlineRef.current) {
      scheduleNextPoll();
    } else {
      setSystemUpgradeUnreachable(false);
      setSystemUpgradePollTimedOut(true);
    }
  };

  const startSystemUpgradePolling = () => {
    if (systemUpgradeUnmountedRef.current) return;
    stopSystemUpgradePolling();
    systemUpgradePollFailuresRef.current = 0;
    setSystemUpgradeUnreachable(false);
    setSystemUpgradePollTimedOut(false);
    systemUpgradePollDeadlineRef.current =
      Date.now() + SYSTEM_UPGRADE_POLL_TIMEOUT_MS;
    systemUpgradePollTimerRef.current = setTimeout(() => {
      systemUpgradePollTimerRef.current = null;
      void pollSystemUpgradeStatus();
    }, SYSTEM_UPGRADE_POLL_INTERVAL_MS);
  };

  // On page load, surface an upgrade that is still running (and resume
  // polling it) or one that finished recently.
  const loadSystemUpgradeStatus = async () => {
    try {
      const response = await getSystemUpgradeStatus();

      if (response.code !== 0 || !response.data?.state) {
        setSystemUpgradeCapabilityFailed(true);

        return;
      }
      const status = response.data;

      if (SYSTEM_UPGRADE_ACTIVE_STATES.includes(status.state)) {
        applySystemUpgradeStatus(status);
        startSystemUpgradePolling();
      } else if (status.state !== "idle") {
        const updatedAt = parseUpgradeUpdatedAt(status.updatedAt);

        if (
          updatedAt === null ||
          Date.now() - updatedAt <= SYSTEM_UPGRADE_RECENT_MS
        ) {
          applySystemUpgradeStatus(status);
        } else {
          syncSystemUpgradeCapability(status.capability);
        }
      } else {
        syncSystemUpgradeCapability(status.capability);
      }
    } catch {
      // Version info still shows; capability verdict settles as
      // unavailable (with the reason below) instead of spinning.
      setSystemUpgradeCapabilityFailed(true);
    }
  };

  const handleStartSystemUpgrade = async (targetVersion: string) => {
    if (!targetVersion || systemUpgradeInProgress) return;
    const currentVersion = systemUpgradeInfo?.currentVersion || "";
    const comparison = currentVersion
      ? compareVersions(targetVersion, currentVersion)
      : 1;
    const isDowngrade = comparison < 0;
    const displayTarget = `v${stripVersionPrefix(targetVersion)}`;
    const confirmMessage = isDowngrade
      ? tr(
          "目标版本 {target} 低于当前版本 v{current}，降级可能重新引入已修复的问题，也可能与现有数据不兼容。确定要降级吗？",
          {
            target: displayTarget,
            current: stripVersionPrefix(currentVersion),
          },
        )
      : comparison === 0
        ? tr(
            "确定重新安装当前版本 {target} 吗？升级前会自动备份，过程中面板会短暂重启。",
            { target: displayTarget },
          )
        : tr(
            "确定升级到 {target} 吗？升级前会自动备份，健康检查失败会自动回滚，过程中面板会短暂重启。",
            { target: displayTarget },
          );

    if (!window.confirm(confirmMessage)) return;

    setSystemUpgradeStartingVersion(targetVersion);
    setSystemUpgradePollTimedOut(false);
    setSystemUpgradeUnreachable(false);
    try {
      const response = await startSystemUpgrade(targetVersion, isDowngrade);

      if (response.code === 0) {
        toast.success(tr("已开始升级到 {target}", { target: displayTarget }));
        if (response.data?.state && response.data.state !== "idle") {
          applySystemUpgradeStatus(response.data);
        } else {
          // Seed the progress display until the first status poll lands.
          setSystemUpgradeStatus((prev) => ({
            state: "downloading",
            version: targetVersion,
            message: "",
            updatedAt: Date.now(),
            capability: systemUpgradeCapability ??
              prev?.capability ?? {
                capable: true,
                reasons: [],
                deployDir: "",
                backendContainer: "",
              },
          }));
        }
        startSystemUpgradePolling();
      } else {
        toast.error(response.msg || tr("启动升级失败"));
        // An upgrade may already be running; show and follow it instead.
        void loadSystemUpgradeStatus();
      }
    } catch {
      toast.error(tr("启动升级失败，请重试"));
    } finally {
      setSystemUpgradeStartingVersion(null);
    }
  };

  useEffect(() => {
    const timer = setTimeout(() => {
      loadConfigs(initialConfigs);
      loadStorageSummary();
      void loadSystemUpgradeInfo();
      void loadSystemUpgradeStatus();
      void Promise.allSettled([getGithubInfo(), listPasskeys()]).then(
        ([gh, pk]) => {
          const githubBound =
            gh.status === "fulfilled" && gh.value.data?.bound === true;
          const passkeyBound =
            pk.status === "fulfilled" && (pk.value.data?.length ?? 0) > 0;

          setAltLoginBound(githubBound || passkeyBound);
        },
      );
    }, 100);

    return () => clearTimeout(timer);
  }, []);

  const handleSwitchUpdateChannel = (nextChannel: UpdateReleaseChannel) => {
    if (nextChannel === updateChannel || systemUpgradeInProgress) return;
    setUpdateReleaseChannel(nextChannel);
    setUpdateChannelState(nextChannel);
    setSystemUpgradeReleases([]);
    setSystemUpgradeCheckedChannel(null);
    void loadSystemUpgradeInfo(nextChannel);
  };

  const handleCheckSystemUpgrade = async () => {
    const channel = updateChannel;

    setSystemUpgradeChecking(true);
    try {
      const response = await checkSystemUpgrade(channel);

      if (response.code === 0 && response.data) {
        const data = response.data as SystemUpgradeCheckApiData;

        setSystemUpgradeInfo(data);
        // Capability comes from the status endpoint only; refresh it
        // so the banner/buttons reflect the current install layout.
        void loadSystemUpgradeStatus();
        setSystemUpgradeReleases(data.releases || []);
        setSystemUpgradeCheckedChannel(channel);
        if (data.latestVersion && !data.hasUpdate) {
          toast.success("当前已是最新版本");

          return false;
        }
        toast.success(
          data.latestVersion
            ? `已检查到最新版本 ${data.latestVersion}`
            : "未获取到可用版本",
        );

        return Boolean(data.hasUpdate && data.releases?.length);
      } else {
        setSystemUpgradeReleases([]);
        setSystemUpgradeCheckedChannel(null);
        toast.error(response.msg || "检查更新失败");
      }
    } catch {
      setSystemUpgradeReleases([]);
      setSystemUpgradeCheckedChannel(null);
      toast.error("检查更新失败，请重试");
    } finally {
      setSystemUpgradeChecking(false);
    }

    return false;
  };

  const handleConfigChange = (key: string, value: string) => {
    const newConfigs = { ...configs, [key]: value };

    setConfigs(newConfigs);

    if (isBrandPreviewKey(key)) {
      setPreviewLoadFailed((prev) => ({ ...prev, [key]: false }));
    }

    const hasChangesNow =
      Object.keys(newConfigs).some(
        (k) => newConfigs[k] !== originalConfigs[k],
      ) ||
      Object.keys(originalConfigs).some(
        (k) => originalConfigs[k] !== newConfigs[k],
      );

    setHasChanges(hasChangesNow);
  };

  // 保存配置
  const handleSave = async () => {
    const intervalValue = configs[TUNNEL_QUALITY_INTERVAL_CONFIG_KEY];
    const intervalChanged =
      intervalValue !== originalConfigs[TUNNEL_QUALITY_INTERVAL_CONFIG_KEY];
    const intervalError = intervalChanged
      ? validateTunnelQualityInterval(intervalValue || "")
      : null;

    if (intervalError) {
      toast.error(intervalError);
      openSection("network", shown !== null);

      return;
    }

    setSaving(true);
    try {
      const changedKeys = Object.keys(configs).filter(
        (key) => configs[key] !== originalConfigs[key],
      );

      if (changedKeys.length === 0 && !probePointsChanged) {
        setHasChanges(false);

        return;
      }

      // Probe points save first: a validation error (e.g. SSRF
      // host) must not leave the rest of the page half-saved
      // behind a success toast.
      if (probePointsChanged && probePoints) {
        const pointsRes = await saveProbePoints(probePoints);

        if (pointsRes.code !== 0) {
          toast.error("保存测试点失败: " + pointsRes.msg);
          openSection("latency", shown !== null);

          return;
        }
        const savedPoints = pointsRes.data?.points ?? probePoints;

        setProbePoints(savedPoints);
        setOriginalProbePoints(savedPoints);
        if (changedKeys.length === 0) {
          setHasChanges(false);
          toast.success("配置保存成功");

          return;
        }
      }

      const changedPayload: Record<string, string> = {};

      changedKeys.forEach((key) => {
        changedPayload[key] = configs[key] || "";
      });

      const response = await updateConfigs(changedPayload);

      if (response.code === 0) {
        showSyncResult(response, "配置保存成功");

        Object.entries(configs).forEach(([key, value]) => {
          configCache.set(key, value);
        });

        setOriginalConfigs({ ...configs });
        setHasChanges(false);

        if (
          changedKeys.some((key) =>
            [
              "app_name",
              "app_logo",
              "app_favicon",
              "app_bg_image",
              "app_bg_image_light",
              "app_bg_image_dark",
            ].includes(key),
          )
        ) {
          await updateSiteConfig(configs);
        }

        // 触发配置更新事件，通知其他组件
        window.dispatchEvent(
          new CustomEvent("configUpdated", {
            detail: { changedKeys },
          }),
        );

        // 如果隧道质量检测配置变更，通知 tunnel-monitor-view
        if (
          changedKeys.some((key) =>
            [
              "monitor_tunnel_quality_enabled",
              TUNNEL_QUALITY_INTERVAL_CONFIG_KEY,
            ].includes(key),
          )
        ) {
          window.dispatchEvent(
            new CustomEvent("monitorTunnelQualityEnabledChanged", {
              detail: {
                enabled: configs["monitor_tunnel_quality_enabled"] === "true",
                intervalSec: parseTunnelQualityIntervalSeconds(
                  configs[TUNNEL_QUALITY_INTERVAL_CONFIG_KEY],
                ),
              },
            }),
          );
        }
      } else {
        toast.error("保存配置失败: " + response.msg);
      }
    } catch {
      toast.error("保存配置出错，请重试");
    } finally {
      setSaving(false);
    }
  };

  // 检查配置项是否应该显示（依赖检查）
  const shouldShowItem = (item: ConfigItem): boolean => {
    if (item.key === "admin_password_login_disabled") {
      // Visible once GitHub is bound OR a passkey is registered,
      // regardless of the GitHub login switch; always visible while
      // already enabled so it can be turned back off.
      return configs[item.key] === "true" || altLoginBound === true;
    }
    if (!item.dependsOn || !item.dependsValue) {
      return true;
    }

    return configs[item.dependsOn] === item.dependsValue;
  };

  const getBrandInputRef = (key: BrandPreviewKey) => {
    return key === "app_logo" ? logoFileInputRef : faviconFileInputRef;
  };

  const triggerBrandFilePicker = (key: BrandPreviewKey) => {
    if (brandUploading[key]) {
      return;
    }

    getBrandInputRef(key).current?.click();
  };

  const clearBrandAsset = (key: BrandPreviewKey) => {
    handleConfigChange(key, "");
    setPreviewLoadFailed((prev) => ({ ...prev, [key]: false }));
  };

  const handleBrandFileChange = async (
    key: BrandPreviewKey,
    event: React.ChangeEvent<HTMLInputElement>,
  ) => {
    const file = event.target.files?.[0];

    if (!file) {
      return;
    }

    setBrandUploading((prev) => ({ ...prev, [key]: true }));

    try {
      const pngDataURL = await convertBrandAssetToPngDataURL(
        file,
        toBrandAssetKind(key),
      );

      handleConfigChange(key, pngDataURL);
      toast.success(
        key === "app_logo" ? "导航栏图标上传成功" : "浏览器标签图标上传成功",
      );
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "图片处理失败，请重试";

      toast.error(message);
    } finally {
      setBrandUploading((prev) => ({ ...prev, [key]: false }));
      event.target.value = "";
    }
  };

  const handleBgImageUpload = async (
    e: React.ChangeEvent<HTMLInputElement>,
    key: BgImageKey,
  ) => {
    const file = e.target.files?.[0];

    if (!file) return;

    if (!file.type.startsWith("image/")) {
      toast.error("只能上传图片文件");

      return;
    }

    setBgImageUploading(key);
    try {
      const compressedImage = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();

        reader.onload = (event) => {
          const img = new Image();

          img.onload = () => {
            const canvas = document.createElement("canvas");
            let width = img.width;
            let height = img.height;
            const MAX_WIDTH = 1920;
            const MAX_HEIGHT = 1080;

            if (width > height) {
              if (width > MAX_WIDTH) {
                height = Math.round((height * MAX_WIDTH) / width);
                width = MAX_WIDTH;
              }
            } else {
              if (height > MAX_HEIGHT) {
                width = Math.round((width * MAX_HEIGHT) / height);
                height = MAX_HEIGHT;
              }
            }

            canvas.width = width;
            canvas.height = height;
            const ctx = canvas.getContext("2d");

            if (!ctx) {
              reject(new Error("Canvas context is null"));

              return;
            }
            ctx.drawImage(img, 0, 0, width, height);

            // Output as webp for better compression
            const dataUrl = canvas.toDataURL("image/webp", 0.8);

            resolve(dataUrl);
          };
          img.onerror = () => reject(new Error("图片加载失败"));
          img.src = event.target?.result as string;
        };
        reader.onerror = () => reject(new Error("文件读取失败"));
        reader.readAsDataURL(file);
      });

      handleConfigChange(key, compressedImage);
      toast.success("壁纸上传成功，保存配置后生效");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "图片处理失败");
    } finally {
      setBgImageUploading(null);
      e.target.value = "";
    }
  };

  const renderBgImageUploader = (key: BgImageKey, label: string) => {
    const bgImage = configs[key] || "";
    const isDefault = key === "app_bg_image";
    const isImage =
      bgImage.startsWith("http") ||
      bgImage.startsWith("data:") ||
      bgImage.startsWith("/") ||
      bgImage.startsWith("blob:");
    const isTheme = bgImage === "theme";
    // "wallpaper" was the built-in picture, since removed: shown as default.
    const isSolidColor =
      bgImage && !isImage && !isTheme && bgImage !== "wallpaper";
    const isChanged = configs[key] !== originalConfigs[key];

    return (
      <div
        className={`flex flex-col gap-2 rounded-lg border p-3 ${
          isChanged ? "border-warning-300" : "border-divider"
        }`}
      >
        <div className="flex items-baseline justify-between gap-2">
          <p className="text-sm font-medium">{label}</p>
          <p className="truncate text-xs text-default-500">
            {!isDefault && !bgImage
              ? "未单独设置，使用默认背景"
              : describeBackground(bgImage)}
          </p>
        </div>

        {bgImage && isImage && (
          <img
            alt={`${label}预览`}
            className="h-20 w-full rounded-md border border-divider object-cover"
            src={bgImage}
          />
        )}

        {bgImage && isSolidColor && (
          <div
            className="h-10 rounded-md border border-divider"
            style={{ backgroundColor: bgImage }}
          />
        )}

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={(node) => {
              if (node) bgImageFileInputRefs.current[key] = node;
            }}
            accept="image/*"
            className="hidden"
            type="file"
            onChange={(event) => void handleBgImageUpload(event, key)}
          />
          <Button
            isDisabled={bgImageUploading !== null && bgImageUploading !== key}
            isLoading={bgImageUploading === key}
            size="sm"
            variant="flat"
            onPress={() => bgImageFileInputRefs.current[key]?.click()}
          >
            上传图片
          </Button>
          {isDefault && (
            <Button
              isDisabled={bgImageUploading !== null || bgImage === "#ffffff"}
              size="sm"
              variant="flat"
              onPress={() => handleConfigChange(key, "#ffffff")}
            >
              白色纯色
            </Button>
          )}
          {bgImage && (
            <Button
              color="danger"
              isDisabled={bgImageUploading !== null}
              size="sm"
              variant="flat"
              onPress={() => handleConfigChange(key, "")}
            >
              {isDefault ? "恢复默认纯色" : "清除"}
            </Button>
          )}
        </div>
      </div>
    );
  };

  const renderBrandPreview = (key: BrandPreviewKey) => {
    const previewUrl = (configs[key] || "").trim();
    const appNamePreview = (configs.app_name || "").trim() || "应用名称";
    const failed = previewLoadFailed[key] === true;
    const showImage = previewUrl.length > 0 && !failed;

    return (
      <div className="flex min-w-0 flex-1 items-center rounded-md border border-divider bg-background px-2 py-1.5">
        {key === "app_logo" ? (
          <div className="flex min-w-0 items-center gap-2">
            {showImage ? (
              <img
                alt="导航栏图标预览"
                className="h-6 w-6 shrink-0 rounded-sm border border-divider object-cover"
                src={previewUrl}
                onError={() =>
                  setPreviewLoadFailed((prev) => ({ ...prev, [key]: true }))
                }
                onLoad={() =>
                  setPreviewLoadFailed((prev) => ({ ...prev, [key]: false }))
                }
              />
            ) : (
              <div className="h-6 w-6 shrink-0 rounded-sm bg-default-200" />
            )}
            <span className="truncate text-sm font-semibold">
              {appNamePreview}
            </span>
          </div>
        ) : (
          <div className="flex min-w-0 items-center gap-2 rounded bg-default-100 px-2 py-0.5">
            {showImage ? (
              <img
                alt="浏览器标签图标预览"
                className="h-4 w-4 shrink-0 rounded-sm object-contain"
                src={previewUrl}
                onError={() =>
                  setPreviewLoadFailed((prev) => ({ ...prev, [key]: true }))
                }
                onLoad={() =>
                  setPreviewLoadFailed((prev) => ({ ...prev, [key]: false }))
                }
              />
            ) : (
              <div className="h-4 w-4 shrink-0 rounded-sm bg-default-300" />
            )}
            <span className="truncate text-xs text-default-600">
              {appNamePreview}
            </span>
          </div>
        )}
      </div>
    );
  };

  const renderBrandAssetUploader = (
    key: BrandPreviewKey,
    isChanged: boolean,
  ) => {
    const value = (configs[key] || "").trim();
    const uploading = brandUploading[key] === true;
    const failed = previewLoadFailed[key] === true;

    return (
      <div
        className={`space-y-1.5 rounded-lg border p-2 ${
          isChanged ? "border-warning-300" : "border-divider"
        }`}
      >
        <input
          ref={getBrandInputRef(key)}
          accept={BRAND_FILE_ACCEPT}
          className="hidden"
          disabled={uploading}
          type="file"
          onChange={(event) => {
            void handleBrandFileChange(key, event);
          }}
        />

        <div className="flex items-center gap-2">
          {renderBrandPreview(key)}
          <Button
            className="shrink-0"
            isLoading={uploading}
            size="sm"
            variant="flat"
            onPress={() => triggerBrandFilePicker(key)}
          >
            {value.length > 0 ? "替换" : "上传"}
          </Button>
          <Button
            className="shrink-0"
            color="danger"
            isDisabled={value.length === 0 || uploading}
            size="sm"
            variant="flat"
            onPress={() => clearBrandAsset(key)}
          >
            清除
          </Button>
        </div>

        {value.length > 0 && failed ? (
          <p className="text-xs text-danger">图片加载失败，请重新上传</p>
        ) : null}

        {value.length > 0 && !isPngDataURL(value) ? (
          <p className="text-xs text-warning-600 dark:text-warning-400">
            当前是旧版 URL 配置，建议重新上传图片以启用无闪烁加载
          </p>
        ) : null}
      </div>
    );
  };

  // 渲染不同类型的配置项
  const renderConfigItem = (item: ConfigItem) => {
    const isChanged =
      hasChanges && configs[item.key] !== originalConfigs[item.key];

    switch (item.type) {
      case "bg_image":
        return (
          <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
            <div className="lg:col-span-2">
              {renderBgImageUploader("app_bg_image", "默认背景")}
            </div>
            {renderBgImageUploader("app_bg_image_light", "亮色模式壁纸")}
            {renderBgImageUploader("app_bg_image_dark", "暗色模式壁纸")}
          </div>
        );

      case "input": {
        if (isBrandPreviewKey(item.key)) {
          return renderBrandAssetUploader(item.key, isChanged);
        }

        const isTunnelQualityInterval =
          item.key === TUNNEL_QUALITY_INTERVAL_CONFIG_KEY;
        const intervalValue = isTunnelQualityInterval
          ? (configs[item.key] ?? String(DEFAULT_TUNNEL_QUALITY_INTERVAL_SEC))
          : (configs[item.key] ?? "");
        const intervalError =
          isTunnelQualityInterval && configs[item.key] !== undefined
            ? validateTunnelQualityInterval(intervalValue)
            : null;

        return (
          <Input
            aria-label={item.label}
            classNames={{
              input: "text-sm",
              inputWrapper: isChanged
                ? "border-warning-300 data-[hover=true]:border-warning-400"
                : "",
            }}
            endContent={isTunnelQualityInterval ? "秒" : undefined}
            errorMessage={intervalError || undefined}
            isInvalid={Boolean(intervalError)}
            max={
              isTunnelQualityInterval
                ? MAX_TUNNEL_QUALITY_INTERVAL_SEC
                : undefined
            }
            min={
              isTunnelQualityInterval
                ? MIN_TUNNEL_QUALITY_INTERVAL_SEC
                : undefined
            }
            placeholder={item.placeholder}
            size="sm"
            step={isTunnelQualityInterval ? 1 : undefined}
            type={isTunnelQualityInterval ? "number" : "text"}
            value={intervalValue}
            variant="bordered"
            onChange={(e) => handleConfigChange(item.key, e.target.value)}
          />
        );
      }

      case "switch":
        return (
          <Switch
            aria-label={item.label}
            className={isChanged ? "ring-2 ring-warning-300" : undefined}
            isSelected={configs[item.key] === "true"}
            size="sm"
            onValueChange={(checked) =>
              handleConfigChange(item.key, checked ? "true" : "false")
            }
          />
        );

      case "select":
        return (
          <Select
            aria-label={item.label}
            classNames={{
              trigger: isChanged
                ? "border-warning-300 data-[hover=true]:border-warning-400"
                : "",
            }}
            placeholder="请选择验证码类型"
            selectedKeys={configs[item.key] ? [configs[item.key]] : []}
            size="sm"
            variant="bordered"
            onSelectionChange={(keys) => {
              const selectedKey = Array.from(keys)[0] as string;

              if (selectedKey) {
                handleConfigChange(item.key, selectedKey);
              }
            }}
          >
            {item.options?.map((option) => (
              <SelectItem key={option.value} description={option.description}>
                {option.label}
              </SelectItem>
            )) || []}
          </Select>
        );

      default:
        return null;
    }
  };

  // 一个配置项：标题、控件、简短说明；开关放在右侧
  const renderItem = (key: string) => {
    const item = CONFIG_ITEMS.find((i) => i.key === key);

    if (!item || !shouldShowItem(item)) return null;

    return (
      <Field
        key={item.key}
        help={item.description}
        inline={item.type === "switch"}
        label={tr(item.label)}
      >
        {renderConfigItem(item)}
      </Field>
    );
  };

  const handleExport = async () => {
    if (exportTypes.length === 0) {
      toast.error("请至少选择一种数据类型");

      return;
    }
    if (exportPassword && exportPassword.length < 8) {
      toast.error("备份密码至少 8 位");
      return;
    }
    setExporting(true);
    try {
      await exportBackup(exportTypes, exportPassword);
      setExportPassword("");
      toast.success("导出成功");
      setExportSelectorOpen(false);
    } catch {
      toast.error("导出失败，请重试");
    } finally {
      setExporting(false);
    }
  };

  const triggerImportFilePicker = () => {
    if (importTypes.length === 0) {
      toast.error("请先选择要导入的数据类型");

      return;
    }

    setImportSelectorOpen(false);
    requestAnimationFrame(() => backupFileInputRef.current?.click());
  };

  const runImport = async (
    data: Record<string, unknown>,
    password: string,
    confirmSensitive: boolean,
  ) => {
    if (importingRef.current) return;
    importingRef.current = true;
    setImporting(true);
    try {
      const response = await importBackup({
        types: importTypes,
        ...data,
        ...(password ? { password } : {}),
        ...(confirmSensitive ? { confirmSensitive: true } : {}),
      });
      if (response.code === 0) {
        const skipped = response.data?.skippedSensitive ?? [];
        const skippedCountRaw = response.data?.skippedSensitiveCount;
        const skippedCount =
          typeof skippedCountRaw === "number" &&
          Number.isInteger(skippedCountRaw) &&
          skippedCountRaw >= 0
            ? skippedCountRaw
            : skipped.length;
        const skippedTruncated =
          response.data?.skippedSensitiveTruncated ??
          skippedCount > skipped.length;
        const importErrors = normalizeImportErrors(
          response.data?.importErrors,
          response.data?.importErrorCount,
        );
        const probePointsMerged = (
          response.data?.probePointsMerged ?? []
        ).filter(
          (note): note is string =>
            typeof note === "string" && note.trim().length > 0,
        );
        if (!confirmSensitive && response.data?.preview) {
          // True preview: nothing was written yet.
          setPendingImport(data);
          setSkippedSensitive(skipped);
          setSkippedSensitiveMeta({
            count: skippedCount,
            truncated: skippedTruncated,
          });
          setPreviewImportErrors(importErrors.total > 0 ? importErrors : null);
          setImportPreview(true);
          toast("预览完成，未写入任何数据，请确认后导入", { icon: "⚠️" });
          return;
        }
        const summary = BACKUP_TYPE_OPTIONS.filter((option) =>
          importTypes.includes(option.value),
        )
          .flatMap((option) => {
            const count = response.data?.[option.importedKey];
            if (
              typeof count !== "number" ||
              !Number.isInteger(count) ||
              count < 0
            )
              return [];
            const label = tr(
              option.value === "inbounds" ? "入站" : option.label,
            );
            return [tr("{label} {count}", { label, count })];
          })
          .join(tr("、"));
        setLastImportErrors(importErrors.total > 0 ? importErrors : null);
        setLastProbePointsMerged(
          probePointsMerged.length > 0 ? probePointsMerged : null,
        );
        if (importErrors.total > 0) {
          // Partial import: never a clean success toast. The
          // failed rows stay listed in the backup card.
          toast.error(
            tr("导入完成，但有 {n} 项失败，未写入", {
              n: importErrors.total,
            }),
            { duration: 10000 },
          );
        } else {
          toast.success(
            summary ? tr("导入成功：{summary}", { summary }) : tr("导入成功"),
          );
        }
        const adminSkipped = response.data?.adminUsersSkipped ?? 0;
        const extras = [
          skippedCount > 0
            ? tr("跳过敏感项 {n} 项", { n: skippedCount })
            : "",
          adminSkipped > 0
            ? tr("跳过管理员账号 {n} 个（不从备份恢复）", {
                n: adminSkipped,
              })
            : "",
          probePointsMerged.length > 0
            ? tr("测点合并 {n} 项（详见备份卡合并报告）", {
                n: probePointsMerged.length,
              })
            : "",
        ]
          .filter(Boolean)
          .join(tr("、"));
        if (extras) toast(extras, { icon: "⚠️", duration: 8000 });
        if (response.data?.needsSync) {
          toast(
            response.data.notice ||
              tr("导入未自动同步，请手动重新下发/同步节点配置"),
            { icon: "⚠️", duration: 10000 },
          );
        }
        setImportTypes([]);
        setImportFileName("");
        setPendingImport(null);
        setSkippedSensitive([]);
        setSkippedSensitiveMeta(null);
        setPreviewImportErrors(null);
        setImportPreview(false);
        setImportPassword("");
      } else {
        toast.error("导入失败: " + response.msg);
      }
    } catch {
      toast.error("导入失败，请检查文件格式");
    } finally {
      importingRef.current = false;
      setImporting(false);
      if (backupFileInputRef.current) {
        backupFileInputRef.current.value = "";
      }
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];

    if (!file || readingImportRef.current || importingRef.current) return;
    readingImportRef.current = true;
    if (importTypes.length === 0) {
      readingImportRef.current = false;
      toast.error("请先选择要导入的数据类型");
      return;
    }
    setImportFileName(file.name);
    try {
      const data = JSON.parse(await file.text());
      const encrypted =
        data?.encrypted === true ||
        (typeof data?.format === "string" && data.format.includes("backup"));
      if (encrypted && !importPassword) {
        setPendingImport(data);
        setSkippedSensitive([]);
        setSkippedSensitiveMeta(null);
        setPreviewImportErrors(null);
        toast("这是加密备份，请输入备份密码", { icon: "🔐" });
        return;
      }
      await runImport(data, importPassword, false);
    } catch {
      toast.error("导入失败，请检查文件格式");
    } finally {
      readingImportRef.current = false;
    }
  };

  const toggleTypeSelection = (
    type: string,
    setTypes: React.Dispatch<React.SetStateAction<string[]>>,
  ) => {
    setTypes((prev) =>
      prev.includes(type)
        ? prev.filter((item) => item !== type)
        : [...prev, type],
    );
  };

  const isAllTypesSelected = (types: string[]) =>
    BACKUP_TYPE_VALUES.every((type) => types.includes(type));

  const renderTypeSelection = (
    label: string,
    selectedTypes: string[],
    setTypes: React.Dispatch<React.SetStateAction<string[]>>,
  ) => {
    const allSelected = isAllTypesSelected(selectedTypes);

    return (
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm font-medium text-default-700">{label}</span>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="flat"
              onPress={() =>
                setTypes(allSelected ? [] : [...BACKUP_TYPE_VALUES])
              }
            >
              {allSelected ? tr("取消全选") : tr("全选")}
            </Button>
            <Button size="sm" variant="light" onPress={() => setTypes([])}>
              {tr("清空")}
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {BACKUP_TYPE_OPTIONS.map((option) => {
            const isSelected = selectedTypes.includes(option.value);

            return (
              <button
                key={option.value}
                aria-pressed={isSelected}
                className={`w-full cursor-pointer rounded-md border px-3 py-2 text-left transition-colors ${
                  isSelected
                    ? "border-foreground"
                    : "border-divider hover:bg-default-50"
                }`}
                type="button"
                onClick={() => toggleTypeSelection(option.value, setTypes)}
              >
                <div className="flex items-center gap-3">
                  <Checkbox
                    classNames={{
                      base: "pointer-events-none",
                    }}
                    color="primary"
                    isSelected={isSelected}
                    size="md"
                  />
                  <span
                    className={`font-medium ${
                      isSelected
                        ? "text-default-900 dark:text-default-100"
                        : "text-default-700 dark:text-default-500"
                    }`}
                  >
                    {tr(option.label)}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    );
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <Spinner label={tr("加载配置中...")} size="lg" />
      </div>
    );
  }

  const sectionChanged = (key: SectionKey) =>
    key === "latency"
      ? probePointsChanged
      : (key === "notify" || key === "statuspage"
      ? Object.keys({ ...configs, ...originalConfigs }).filter((k) =>
          k.startsWith(key === "notify" ? "notify_" : "status_page_"),
        )
      : (SECTION_CONFIG_KEYS[key] ?? [])
    ).some((k) => configs[k] !== originalConfigs[k]);

  const sectionProps = (key: SectionKey) => ({
    id: key,
    changed: sectionChanged(key),
  });

  const onOff = (key: string, on = tr("开"), off = tr("关")) =>
    configs[key] === "true" ? on : off;

  const tunnelQualitySummary =
    configs.monitor_tunnel_quality_enabled === "true"
      ? `隧道质量每 ${
          configs[TUNNEL_QUALITY_INTERVAL_CONFIG_KEY] ||
          DEFAULT_TUNNEL_QUALITY_INTERVAL_SEC
        } 秒检测`
      : "隧道质量检测关";

  const systemSummary = [
    systemUpgradeInfo?.currentVersion
      ? `v${systemUpgradeInfo.currentVersion}`
      : systemUpgradeLoading
        ? tr("正在加载升级状态...")
        : "",
    systemUpgradeInfo?.hasUpdate && systemUpgradeInfo.latestVersion
      ? tr("可升级 {version}", { version: systemUpgradeInfo.latestVersion })
      : "",
    `${tr("数据库占用")} ${storageSummary}`,
  ]
    .filter(Boolean)
    .join(" · ");

  const summaries: Record<SectionKey, React.ReactNode> = {
    basic: `${configs.app_name || tr("未设置")} · ${
      configs.ip || tr("未设置")
    }`,
    appearance: `${tr(describeBackground(configs.app_bg_image))} · ${tr("规则页面精简模式")} ${onOff(
      "forward_compact_mode",
    )}`,
    security: `${tr("启用验证码")} ${onOff("captcha_enabled")} · ${tr("GitHub 登录")} ${onOff(
      "github_login_enabled",
    )} · Zero Trust ${onOff("cf_access_enabled")} · ${tr("拉取订阅可访问内网地址")} ${onOff("fetch_allow_local", tr("允许"), tr("禁止"))}`,
    network: `${tunnelQualitySummary} · ${tr("监控数据保留天数")} ${
      configs.monitor_retention_days || 7
    }`,
    latency: latencySummary(probePoints),
    notify: notifySummary(configs),
    statuspage: statusPageSummary(configs),
    backup: importing
      ? tr("导入中...")
      : exporting
        ? tr("导出中...")
        : tr("导出或导入 JSON 备份"),
    system: systemSummary,
  };

  const searchText = query.trim().toLowerCase();
  const searchHits: ConfigSearchHit[] = !searchText
    ? []
    : [
        ...SECTIONS.flatMap(([key, title]) =>
          (SECTION_CONFIG_KEYS[key] ?? [])
            .flatMap((k) => {
              const item = CONFIG_ITEMS.find((i) => i.key === k);

              return item
                ? [[key, tr(item.label), item.description] as const]
                : [];
            })
            .map(([key, label, help]) => ({
              section: key,
              sectionTitle: tr(title),
              icon: SECTION_ICONS[key],
              label,
              help,
            })),
        ),
        {
          section: "appearance",
          sectionTitle: tr("外观"),
          icon: SECTION_ICONS.appearance,
          label: tr("界面语言"),
          help: "中文 / English · Language",
        },
        ...SEARCH_EXTRA.map(([key, label, help]) => ({
          section: key,
          sectionTitle: tr(SECTIONS.find(([k]) => k === key)?.[1] ?? key),
          icon: SECTION_ICONS[key],
          label: tr(label),
          help,
        })),
        // A group's own name finds the group.
        ...SECTIONS.map(([key, title]) => ({
          section: key,
          sectionTitle: tr("分组"),
          icon: SECTION_ICONS[key],
          label: tr(title),
          help: undefined,
        })),
      ].filter((hit) =>
        `${hit.label} ${hit.help ?? ""} ${hit.sectionTitle}`
          .toLowerCase()
          .includes(searchText),
      );

  const sectionCategory: Record<SectionKey, string> = {
    basic: tr("常规"),
    appearance: tr("常规"),
    security: tr("安全与网络"),
    network: tr("安全与网络"),
    latency: tr("安全与网络"),
    notify: tr("通知与展示"),
    statuspage: tr("通知与展示"),
    backup: tr("运维"),
    system: tr("运维"),
  };

  const navItems = SECTIONS.map(([key, title]) => ({
    id: key,
    title: tr(title),
    icon: SECTION_ICONS[key],
    summary: summaries[key],
    changed: sectionChanged(key),
    category: sectionCategory[key],
  }));

  const changedCount =
    Object.keys({ ...configs, ...originalConfigs }).filter(
      (k) => configs[k] !== originalConfigs[k],
    ).length + (probePointsChanged ? 1 : 0);

  const handleDiscard = () => {
    setConfigs({ ...originalConfigs });
    if (originalProbePoints) setProbePoints(originalProbePoints);
    setHasChanges(false);
    toast(tr("已放弃未保存的修改"));
  };

  const sectionsBody = (
    <div hidden={!!searchText}>
      <ConfigSection
        {...sectionProps("basic")}
        summary={summaries.basic}
        title={tr("基本")}
      >
        <ConfigCardGrid>
          <ConfigCard title={tr("面板信息")}>
            {renderItem("app_name")}
            {renderItem("ip")}
          </ConfigCard>
          <ConfigCard title={tr("品牌与图标")}>
            {renderItem("app_logo")}
            {renderItem("app_favicon")}
            <div className="border-t border-divider/70 pt-3">
              {renderItem("hide_footer_brand")}
            </div>
          </ConfigCard>
        </ConfigCardGrid>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("appearance")}
        summary={summaries.appearance}
        title={tr("外观")}
      >
        <ConfigCardGrid>
          <ConfigCard
            description={tr("切换即生效，不需要保存")}
            title={tr("语言与主题")}
          >
            <Field
              inline
              help={tr("切换面板显示语言，立即生效")}
              label={tr("界面语言")}
            >
              <LanguageToggle variant="segmented" />
            </Field>
            <div className="border-t border-divider/70 pt-3 [&_[data-slot=card-content]]:p-0! [&_h2]:hidden [&>[data-slot=card]]:rounded-none! [&>[data-slot=card]]:border-0! [&>[data-slot=card]]:bg-none! [&>[data-slot=card]]:shadow-none! [&>[data-slot=card]]:backdrop-blur-none!">
              <ThemeSettings />
            </div>
          </ConfigCard>
          <ConfigCard title={tr("背景与界面偏好")}>
            {renderItem("app_bg_image")}
            <div className="border-t border-divider/70 pt-3">
              {renderItem("forward_compact_mode")}
            </div>
          </ConfigCard>
        </ConfigCardGrid>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("security")}
        summary={summaries.security}
        title={tr("安全与登录")}
      >
        <ConfigCardGrid>
          <ConfigCard title={tr("登录方式与访问限制")}>
            {renderItem("github_login_enabled")}
            {renderItem("github_oauth_client_id")}
            {renderItem("github_oauth_secret")}
            {renderItem("admin_password_login_disabled")}
            <div className="border-t border-divider/70 pt-3">
              {renderItem("fetch_allow_local")}
            </div>
          </ConfigCard>
          <ConfigCard title={tr("Cloudflare Zero Trust")}>
            {renderItem("cf_access_enabled")}
            {renderItem("cf_access_team_domain")}
            {renderItem("cf_access_aud")}
          </ConfigCard>
          <ConfigCard title={tr("人机验证")}>
            {renderItem("captcha_enabled")}
            {renderItem("cloudflare_site_key")}
            {renderItem("cloudflare_secret_key")}
          </ConfigCard>
        </ConfigCardGrid>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("network")}
        summary={summaries.network}
        title={tr("服务器与监控")}
      >
        <ConfigCardGrid>
          <ConfigCard title={tr("监控采集")}>
            {renderItem("monitor_tunnel_quality_enabled")}
            {renderItem(TUNNEL_QUALITY_INTERVAL_CONFIG_KEY)}
            {renderItem("monitor_retention_days")}
            {renderItem("region_detect_enabled")}
          </ConfigCard>
          <ConfigCard title={tr("面板下载通道")}>
            {renderItem("panel_direct_url")}
          </ConfigCard>
        </ConfigCardGrid>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("latency")}
        summary={summaries.latency}
        title={tr("延迟测试点")}
      >
        <ConfigCard description={summaries.latency} title={tr("延迟测试点")}>
          {probePoints ? (
            <LatencySettings points={probePoints} onChange={setProbePoints} />
          ) : (
            <p className="text-sm text-default-500">测试点加载中…</p>
          )}
        </ConfigCard>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("notify")}
        summary={summaries.notify}
        title={tr("通知")}
      >
        <ConfigCard description={summaries.notify} title={tr("通知")}>
          <NotifySettings
            configs={configs}
            originalConfigs={originalConfigs}
            onChange={handleConfigChange}
          />
        </ConfigCard>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("statuspage")}
        summary={summaries.statuspage}
        title={tr("状态页")}
      >
        <ConfigCard description={summaries.statuspage} title={tr("状态页")}>
          <StatusPageSettings
            configs={configs}
            originalConfigs={originalConfigs}
            onChange={handleConfigChange}
          />
        </ConfigCard>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("backup")}
        summary={summaries.backup}
        title={tr("备份与恢复")}
      >
        <ConfigCardGrid>
          <ConfigCard title={tr("本地 JSON 备份")}>
            <Field
              inline
              help={`${exportTypes.length} / ${BACKUP_TYPE_VALUES.length}`}
              label={tr("导出数据")}
            >
              <Button
                isLoading={exporting}
                size="sm"
                variant="flat"
                onPress={() => setExportSelectorOpen(true)}
              >
                {exporting ? tr("导出中...") : tr("选择并导出")}
              </Button>
            </Field>

            <input
              ref={backupFileInputRef}
              accept=".json"
              className="hidden"
              type="file"
              onChange={handleFileChange}
            />
            <div className="border-t border-divider/70 pt-3">
              <Field
                inline
                help={
                  importFileName
                    ? importFileName
                    : `${importTypes.length} / ${BACKUP_TYPE_VALUES.length}`
                }
                label={tr("导入数据")}
              >
                <Button
                  isLoading={importing}
                  size="sm"
                  variant="flat"
                  onPress={() => setImportSelectorOpen(true)}
                >
                  {importing ? tr("导入中...") : tr("选择并导入")}
                </Button>
              </Field>
            </div>
            {lastImportErrors && (
              <div className="border-t border-divider/70 pt-3">
                <ImportErrorsList errors={lastImportErrors} />
                <div className="mt-2 flex justify-end">
                  <Button
                    size="sm"
                    variant="light"
                    onPress={() => setLastImportErrors(null)}
                  >
                    {tr("关闭")}
                  </Button>
                </div>
              </div>
            )}
            {lastProbePointsMerged && (
              <div className="border-t border-divider/70 pt-3">
                <div className="space-y-1.5 rounded-lg border border-warning/40 bg-warning/5 p-3 text-xs">
                  <p className="font-medium text-warning-600 dark:text-warning-400">
                    {tr("测点合并报告：{n} 项测点已合并到存量 id（节点选择/绑定已跟随）", {
                      n: lastProbePointsMerged.length,
                    })}
                  </p>
                  <ul className="max-h-48 list-disc space-y-1 overflow-auto pl-5">
                    {lastProbePointsMerged.map((note, i) => (
                      <li key={i} className="break-all">
                        {note}
                      </li>
                    ))}
                  </ul>
                </div>
                <div className="mt-2 flex justify-end">
                  <Button
                    size="sm"
                    variant="light"
                    onPress={() => setLastProbePointsMerged(null)}
                  >
                    {tr("关闭")}
                  </Button>
                </div>
              </div>
            )}
          </ConfigCard>
          <ConfigCard title={tr("上传到 GitHub Gist")}>
            <GistBackup hideHeading />
          </ConfigCard>
        </ConfigCardGrid>
      </ConfigSection>

      <ConfigSection
        {...sectionProps("system")}
        summary={summaries.system}
        title={tr("系统与升级")}
      >
        <ConfigCardGrid>
          <ConfigCard title={tr("存储与版本信息")}>
            <Field
              inline
              help={tr("后端数据库占用空间，仅供参考")}
              label={tr("数据库占用")}
            >
              <span className="text-sm font-medium tabular-nums">
                {storageSummary}
              </span>
            </Field>

            {systemUpgradeLoading ? (
              <div className="flex items-center gap-2 text-sm text-default-500">
                <Spinner size="sm" />
                {tr("正在加载升级状态...")}
              </div>
            ) : (
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 rounded-lg bg-default-50/80 p-3.5 text-sm dark:bg-default-100/30">
                <dt className="text-default-500">{tr("当前版本")}</dt>
                <dd className="font-mono">
                  {systemUpgradeInfo?.currentVersion || tr("未知")}
                </dd>
                <dt className="text-default-500">{tr("最新版本")}</dt>
                <dd className="font-mono">
                  {systemUpgradeInfo?.latestVersion || tr("未知")}
                  {!systemUpgradeInfo?.latestVersion &&
                    systemUpgradeInfo?.reason && (
                      <p className="break-all font-sans text-xs text-default-500">
                        {systemUpgradeInfo.reason}
                      </p>
                    )}
                </dd>
                <dt className="text-default-500">{tr("升级能力")}</dt>
                <dd>
                  {!systemUpgradeCapability && !systemUpgradeCapabilityFailed
                    ? tr("正在检测...")
                    : systemUpgradeCapability?.capable
                      ? tr("可升级")
                      : tr("当前不可升级")}
                </dd>
                <dt className="text-default-500">{tr("部署目录")}</dt>
                <dd className="break-all font-mono text-xs leading-5">
                  {systemUpgradeCapability?.deployDir || "-"}
                </dd>
                <dt className="text-default-500">{tr("后端容器")}</dt>
                <dd className="break-all font-mono text-xs leading-5">
                  {systemUpgradeCapability?.backendContainer || "-"}
                </dd>
              </dl>
            )}
          </ConfigCard>

          <ConfigCard title={tr("检查更新")}>
            {systemUpgradeLoading ? (
              <div className="flex items-center gap-2 text-sm text-default-500">
                <Spinner size="sm" />
                {tr("正在加载升级状态...")}
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-divider/80 bg-default-50/60 dark:bg-default-100/30 px-3 py-2">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-foreground">
                      {tr("更新通道")}
                    </p>
                    <p className="text-[11px] text-default-500">
                      {updateChannel === "dev"
                        ? tr(
                            "当前跟踪 RC 预发布版本（含拓扑等实验特性），与正式版独立",
                          )
                        : tr("当前跟踪正式稳定版本，不包含 RC 预发布版本")}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1 rounded-lg border border-divider bg-content1 p-0.5">
                    <Button
                      color={updateChannel === "stable" ? "primary" : "default"}
                      isDisabled={systemUpgradeInProgress}
                      size="sm"
                      variant={updateChannel === "stable" ? "solid" : "light"}
                      onPress={() => handleSwitchUpdateChannel("stable")}
                    >
                      {tr("正式版")}
                    </Button>
                    <Button
                      color={updateChannel === "dev" ? "warning" : "default"}
                      isDisabled={systemUpgradeInProgress}
                      size="sm"
                      variant={updateChannel === "dev" ? "solid" : "light"}
                      onPress={() => handleSwitchUpdateChannel("dev")}
                    >
                      {tr("RC 预发布")}
                    </Button>
                  </div>
                </div>

                {!systemUpgradeCapability &&
                !systemUpgradeCapabilityFailed ? (
                  <div className="flex items-center gap-2 rounded-lg border border-divider px-3 py-2 text-xs text-default-500">
                    <Spinner size="sm" />
                    {tr("正在检测升级能力...")}
                  </div>
                ) : systemUpgradeCapable ? (
                  <div className="rounded-lg border border-primary/30 bg-primary/5 px-3 py-2">
                    <p className="text-xs font-medium">{tr("在线升级")}</p>
                    <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-default-600">
                      <li>
                        {tr(
                          "下载新版发布包并校验完整性，校验失败不会继续升级",
                        )}
                      </li>
                      <li>
                        {tr(
                          "升级前自动备份当前版本，健康检查失败时自动回滚",
                        )}
                      </li>
                      <li>
                        {tr(
                          "升级过程中面板会短暂重启，期间页面可能暂时无法访问",
                        )}
                      </li>
                    </ul>
                  </div>
                ) : (
                  <div className="rounded-lg border border-warning-200 bg-warning-50 px-3 py-2 text-warning-800 dark:border-warning-900/40 dark:bg-warning-950/30 dark:text-warning-200">
                    <p className="text-xs font-medium">{tr("手动升级")}</p>
                    <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                      {(systemUpgradeCapability?.reasons?.length
                        ? systemUpgradeCapability.reasons
                        : systemUpgradeCapabilityFailed
                          ? [
                              tr(
                                "升级状态查询失败，无法确认在线升级能力，请刷新页面重试",
                              ),
                            ]
                          : [
                            tr(
                              "不支持面板内在线自升级：请下载新版发布包，校验 checksums.txt 后手动替换二进制与前端文件并重启服务",
                            ),
                            ]
                      ).map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {systemUpgradeStatus &&
                  systemUpgradeStatus.state !== "idle" && (
                    <div
                      className={`rounded-lg border px-3 py-2 ${
                        systemUpgradeStatus.state === "success"
                          ? "border-success/40 bg-success/5"
                          : systemUpgradeStatus.state === "failed"
                            ? "border-danger/40 bg-danger/5"
                            : systemUpgradeStatus.state === "rolled_back"
                              ? "border-warning-200 bg-warning-50 dark:border-warning-900/40 dark:bg-warning-950/30"
                              : "border-primary/30 bg-primary/5"
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        {systemUpgradeActive && <Spinner size="sm" />}
                        <p className="min-w-0 flex-1 text-xs font-medium">
                          {systemUpgradeUnreachable
                            ? tr("面板重启中…")
                            : tr(
                                SYSTEM_UPGRADE_STATE_LABELS[
                                  systemUpgradeStatus.state
                                ],
                              )}
                          {systemUpgradeStatus.version && (
                            <span className="ml-1 font-mono font-normal text-default-500">
                              v{stripVersionPrefix(systemUpgradeStatus.version)}
                            </span>
                          )}
                        </p>
                        {systemUpgradeStatus.state === "success" && (
                          <Button
                            className="shrink-0"
                            color="success"
                            size="sm"
                            variant="flat"
                            onPress={() =>
                              void forceHardRefresh(
                                systemUpgradeStatus.version,
                              )
                            }
                          >
                            {tr("刷新页面")}
                          </Button>
                        )}
                      </div>
                      {systemUpgradeStatus.message && (
                        <p className="mt-1 break-all text-xs text-default-600">
                          {systemUpgradeStatus.message}
                        </p>
                      )}
                      {systemUpgradeStatus.state === "success" && (
                        <p className="mt-1 text-xs text-default-600">
                          {tr("新版已生效，刷新页面后即可使用新版界面")}
                        </p>
                      )}
                      {systemUpgradePollTimedOut && systemUpgradeActive && (
                        <p className="mt-1 text-xs text-default-600">
                          {tr("升级状态查询超时，请稍后刷新页面查看结果")}{" "}
                          <button
                            className="text-primary hover:underline"
                            type="button"
                            onClick={() => startSystemUpgradePolling()}
                          >
                            {tr("继续查询")}
                          </button>
                        </p>
                      )}
                    </div>
                  )}

                {systemUpgradeInfo?.hasUpdate &&
                  systemUpgradeInfo.latestVersion && (
                    <p className="text-sm">
                      {tr("可升级 {version}", {
                        version: systemUpgradeInfo.latestVersion,
                      })}
                    </p>
                  )}
                {systemUpgradeInfo &&
                  systemUpgradeInfo.updateKnown === false && (
                    <p className="text-xs text-default-500">
                      {tr("尚未检查更新，点击“检查更新”获取最新版本")}
                    </p>
                  )}

                {systemUpgradeReleasesMatchChannel &&
                  systemUpgradeReleases.length > 0 && (
                    <ul className="space-y-1 text-sm">
                      {systemUpgradeReleases.slice(0, 5).map((release) => (
                        <li
                          key={release.version}
                          className="flex items-center justify-between gap-3"
                        >
                          <span className="min-w-0 truncate">
                            {release.releaseUrl &&
                            /^https:\/\/github\.com\/yumaoss\/flrx\//i.test(
                              release.releaseUrl,
                            ) ? (
                              <a
                                className="text-primary hover:underline"
                                href={release.releaseUrl}
                                rel="noreferrer"
                                target="_blank"
                              >
                                {release.name || release.version}
                              </a>
                            ) : (
                              release.name || release.version
                            )}
                          </span>
                          <span className="flex shrink-0 items-center gap-2">
                            <span className="text-xs text-default-500">
                              {release.publishedAt
                                ? release.publishedAt.slice(0, 10)
                                : "-"}
                            </span>
                            {systemUpgradeCapable && (
                              <Button
                                color="primary"
                                isDisabled={systemUpgradeInProgress}
                                isLoading={
                                  systemUpgradeStartingVersion ===
                                    release.version ||
                                  (systemUpgradeActive &&
                                    stripVersionPrefix(
                                      systemUpgradeStatus?.version || "",
                                    ) ===
                                      stripVersionPrefix(release.version))
                                }
                                size="sm"
                                variant="flat"
                                onPress={() =>
                                  void handleStartSystemUpgrade(
                                    release.version,
                                  )
                                }
                              >
                                {tr("升级")}
                              </Button>
                            )}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
              </>
            )}

            <div className="flex flex-wrap justify-end gap-2 border-t border-divider/70 pt-3">
              {systemUpgradeInfo?.releaseUrl &&
                /^https:\/\/github\.com\/yumaoss\/flrx\//i.test(
                  systemUpgradeInfo.releaseUrl,
                ) && (
                <Button
                  size="sm"
                  variant="flat"
                  onPress={() =>
                    window.open(
                      systemUpgradeInfo.releaseUrl,
                      "_blank",
                      "noopener,noreferrer",
                    )
                  }
                >
                  {tr("打开发布页")}
                </Button>
              )}
              <Button
                color="primary"
                isDisabled={systemUpgradeInProgress}
                isLoading={systemUpgradeChecking}
                size="sm"
                variant={showSystemUpgradeButton ? "flat" : undefined}
                onPress={handleCheckSystemUpgrade}
              >
                {tr("检查更新")}
              </Button>
              {showSystemUpgradeButton &&
                systemUpgradeInfo?.latestVersion && (
                  <Button
                    color="primary"
                    isDisabled={systemUpgradeInProgress}
                    isLoading={
                      systemUpgradeStartingVersion ===
                        systemUpgradeInfo.latestVersion ||
                      (systemUpgradeActive &&
                        stripVersionPrefix(
                          systemUpgradeStatus?.version || "",
                        ) ===
                          stripVersionPrefix(
                            systemUpgradeInfo.latestVersion,
                          ))
                    }
                    size="sm"
                    onPress={() =>
                      void handleStartSystemUpgrade(
                        systemUpgradeInfo.latestVersion,
                      )
                    }
                  >
                    {tr("升级到 v{version}", {
                      version: stripVersionPrefix(
                        systemUpgradeInfo.latestVersion,
                      ),
                    })}
                  </Button>
                )}
            </div>
          </ConfigCard>
        </ConfigCardGrid>
        <ConfigCard title={tr("审计日志")}>
          <AuditLogCard />
        </ConfigCard>
      </ConfigSection>
    </div>
  );

  const unsavedBar = (hasChanges || probePointsChanged) && (
    <div
      className={`sticky z-20 mt-4 flex items-center gap-2 rounded-xl border border-warning-200 bg-background/95 px-3.5 py-2.5 shadow-sm backdrop-blur dark:border-warning-900/50 ${
        isH5 ? "bottom-[calc(5rem+var(--safe-area-bottom))]" : "bottom-4"
      }`}
    >
      <span className="min-w-0 flex-1 truncate text-xs font-medium text-warning-700 dark:text-warning-300">
        {tr("有 {count} 项修改尚未保存", { count: Math.max(1, changedCount) })}
      </span>
      <Button
        className="shrink-0"
        isDisabled={saving}
        size="sm"
        variant="light"
        onPress={handleDiscard}
      >
        {tr("放弃")}
      </Button>
      <Button
        className="shrink-0"
        color="primary"
        isLoading={saving}
        size="sm"
        onPress={handleSave}
      >
        {saving ? tr("保存中...") : tr("保存")}
      </Button>
    </div>
  );

  return (
    <AnimatedPage
      className={
        isH5
          ? // The phone layout supplies the grey page.
            "overflow-x-clip px-4 pb-6 pt-2"
          : "px-4 py-6 lg:px-10 lg:py-8"
      }
    >
      {isH5 ? (
        !shown && (
          <PageHeader
            description={tr("面板名称、登录安全、通知、备份与升级")}
            title={tr("网站配置")}
          />
        )
      ) : (
        <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0">
            <h1 className="page-title text-xl font-semibold tracking-tight">
              {tr("网站配置")}
            </h1>
            <p className="mt-1 truncate text-xs text-default-400">
              {tr("面板名称、登录安全、通知、备份与升级")}
            </p>
          </div>
          <div className="w-full sm:w-64">
            <ConfigSearchBox value={query} onChange={setQuery} />
          </div>
        </div>
      )}

      <ConfigLayoutContext.Provider value={layout}>
        {isH5 ? (
          <>
            {!shown && (
              <div className="mb-4">
                <ConfigSearchBox value={query} onChange={setQuery} />
              </div>
            )}
            {searchText && (
              <ConfigSearchResults hits={searchHits} onPick={pickSearchHit} />
            )}
            {shown === null && !searchText && (
              <ConfigIndex
                items={navItems}
                onOpen={(id) => openSection(id as SectionKey)}
              />
            )}
            {sectionsBody}
            {unsavedBar}
          </>
        ) : (
          <div>
            {!searchText && (
              <ConfigTopNav
                active={shown ?? "basic"}
                items={navItems}
                onOpen={(id) => {
                  setQuery("");
                  openSection(id as SectionKey, true);
                }}
              />
            )}
            {searchText && (
              <div className="overflow-hidden rounded-xl border border-divider bg-content1">
                <ConfigSearchResults hits={searchHits} onPick={pickSearchHit} />
              </div>
            )}
            {sectionsBody}
            {unsavedBar}
          </div>
        )}
      </ConfigLayoutContext.Provider>

      <Modal
        classNames={{
          base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
        }}
        isOpen={exportSelectorOpen}
        onOpenChange={setExportSelectorOpen}
      >
        <ModalContent>
          {(onClose) => (
            <>
              <ModalHeader>{tr("选择导出内容")}</ModalHeader>
              <ModalBody>
                {renderTypeSelection(
                  tr("导出内容"),
                  exportTypes,
                  setExportTypes,
                )}
                <Input
                  label={tr("备份密码（可选）")}
                  placeholder={tr("留空为明文导出；填写后加密，至少 8 位")}
                  type="password"
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
                />
                <p className="text-xs text-default-500">
                  {tr("备份包含节点密钥、订阅凭据等敏感信息，建议设置密码加密导出。")}
                </p>
              </ModalBody>
              <ModalFooter>
                <Button variant="light" onPress={onClose}>
                  {tr("取消")}
                </Button>
                <Button
                  color="primary"
                  isLoading={exporting}
                  onPress={handleExport}
                >
                  {exporting ? tr("导出中...") : tr("导出")}
                </Button>
              </ModalFooter>
            </>
          )}
        </ModalContent>
      </Modal>

      <Modal
        classNames={{
          base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
        }}
        isOpen={importSelectorOpen}
        onOpenChange={setImportSelectorOpen}
      >
        <ModalContent>
          {(onClose) => (
            <>
              <ModalHeader>{tr("选择导入内容")}</ModalHeader>
              <ModalBody>
                {renderTypeSelection(
                  tr("导入内容"),
                  importTypes,
                  setImportTypes,
                )}
              </ModalBody>
              <ModalFooter>
                <Button variant="light" onPress={onClose}>
                  {tr("取消")}
                </Button>
                <Button
                  color="primary"
                  isDisabled={importTypes.length === 0}
                  onPress={triggerImportFilePicker}
                >
                  {tr("下一步选择文件")}
                </Button>
              </ModalFooter>
            </>
          )}
        </ModalContent>
      </Modal>

      <Modal
        classNames={{
          base: "!w-[calc(100%-32px)] !mx-auto sm:!w-full overflow-hidden",
        }}
        isOpen={pendingImport !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPendingImport(null);
            setSkippedSensitive([]);
            setSkippedSensitiveMeta(null);
            setPreviewImportErrors(null);
            setImportPreview(false);
          }
        }}
      >
        <ModalContent>
          {(onClose) => (
            <>
              <ModalHeader>
                {importPreview
                  ? tr("确认导入")
                  : tr("输入备份密码")}
              </ModalHeader>
              <ModalBody>
                {importPreview ? (
                  <div className="space-y-2 text-sm">
                    <p>
                      {tr("预览未写入任何数据。确认后将导入并覆盖现有实体与凭据；以下敏感/危险项将一并处理：")}
                    </p>
                    {(() => {
                      // Authoritative total vs the capped list:
                      // never present the listed subset as all.
                      const total =
                        skippedSensitiveMeta?.count ?? skippedSensitive.length;
                      const truncated =
                        skippedSensitiveMeta?.truncated ??
                        total > skippedSensitive.length;

                      if (total === 0)
                        return (
                          <p className="text-xs text-default-500">
                            {tr("无敏感/危险项。")}
                          </p>
                        );

                      return (
                        <p className="text-xs text-default-500">
                          {tr("敏感/危险项共 {n} 项", { n: total })}
                          {truncated || total > skippedSensitive.length
                            ? tr("（列表已截断，仅列出前 {listed} 项）", {
                                listed: skippedSensitive.length,
                              })
                            : ""}
                        </p>
                      );
                    })()}
                    <ul className="max-h-48 list-disc space-y-1 overflow-auto pl-5 text-xs">
                      {skippedSensitive.map((item, i) => (
                        <li key={i}>
                          {[item.category, item.identifier, item.reason]
                            .filter(Boolean)
                            .join(" · ")}
                        </li>
                      ))}
                    </ul>
                    {previewImportErrors && (
                      <ImportErrorsList preview errors={previewImportErrors} />
                    )}
                  </div>
                ) : (
                  <Input
                    label={tr("备份密码")}
                    placeholder={tr("导出时设置的密码")}
                    type="password"
                    value={importPassword}
                    onChange={(e) => setImportPassword(e.target.value)}
                  />
                )}
              </ModalBody>
              <ModalFooter>
                <Button variant="light" onPress={onClose}>
                  {tr("取消")}
                </Button>
                <Button
                  color="primary"
                  isLoading={importing}
                  onPress={() =>
                    pendingImport &&
                    runImport(pendingImport, importPassword, importPreview)
                  }
                >
                  {importPreview ? tr("确认导入") : tr("解密导入")}
                </Button>
              </ModalFooter>
            </>
          )}
        </ModalContent>
      </Modal>

    </AnimatedPage>
  );
}
