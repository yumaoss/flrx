import { getPublicVersion } from "@/api";
import { siteConfig } from "@/config/site";
import { forceHardRefresh } from "@/utils/hard-refresh";
import { storageGet, storageSet } from "./identity-storage";

/**
 * Backend runtime version, shared by every footer instance.
 *
 * The build-time VITE_APP_VERSION is baked into the JS bundle, so a
 * stale PWA shell keeps showing the previous release after a panel
 * upgrade. The public version endpoint needs no session (login page,
 * ordinary users, expired token all work), so the footer can always
 * show the real backend version.
 */
let pending: Promise<string | null> | null = null;

export function fetchRuntimeVersion(): Promise<string | null> {
  if (!pending) {
    pending = getPublicVersion()
      .then((response) => {
        const current = response.data?.currentVersion?.trim();

        if (response.code !== 0 || !current) return null;
        const normalized = current.replace(/^v/i, "");

        siteConfig.version = normalized;

        return normalized;
      })
      .catch(() => null)
      .then((version) => {
        // A failed probe (panel mid-restart) must not stick for the
        // whole session: allow the next caller to retry.
        if (!version) pending = null;

        return version;
      });
  }

  return pending;
}

const AUTO_REFRESH_KEY = "flyx:stale-shell-refresh";

/**
 * Self-heal a stale shell: if the backend runs a different version
 * than this bundle was built for, the service worker served the old
 * frontend after an upgrade. Hard-refresh once per backend version
 * (sessionStorage guard) so a genuinely mismatched deployment cannot
 * loop; the footer still shows the runtime version either way.
 */
export async function healStaleShell(): Promise<void> {
  const buildVersion = (import.meta.env.VITE_APP_VERSION || "").replace(
    /^v/i,
    "",
  );

  if (!buildVersion || buildVersion === "dev") return;
  const runtimeVersion = await fetchRuntimeVersion();

  if (!runtimeVersion || runtimeVersion === buildVersion) return;
  if (storageGet("session", AUTO_REFRESH_KEY) === runtimeVersion) return;
  // Without the guard a refresh could loop; skip auto-heal.
  if (!storageSet("session", AUTO_REFRESH_KEY, runtimeVersion)) return;
  await forceHardRefresh(runtimeVersion);
}
