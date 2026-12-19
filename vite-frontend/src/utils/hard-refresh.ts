/**
 * Hard refresh after a panel upgrade.
 *
 * A plain location.reload() is served by the old service worker from
 * Cache Storage, so the previous frontend (and its build-time version
 * string) survives the upgrade. Unregister every service worker and
 * drop every cache first, then navigate with a cache-busting parameter
 * so the document itself also bypasses the HTTP cache. The parameter
 * is stripped on startup (see stripHardRefreshParam, called from
 * main.tsx) so it never lingers in the address bar or bookmarks.
 */
const REFRESH_PARAM = "_refresh";

export async function forceHardRefresh(version?: string): Promise<void> {
  try {
    if ("serviceWorker" in navigator) {
      const registrations = await navigator.serviceWorker.getRegistrations();

      await Promise.all(
        registrations.map((registration) =>
          registration.unregister().catch(() => false),
        ),
      );
    }
  } catch {
    // A stuck service worker must not block the refresh itself.
  }
  try {
    if ("caches" in window) {
      const keys = await caches.keys();

      await Promise.all(keys.map((key) => caches.delete(key).catch(() => false)));
    }
  } catch {
    // Same: fall through to the cache-busted navigation.
  }
  const url = new URL(window.location.href);

  url.searchParams.set(
    REFRESH_PARAM,
    version?.trim() || String(Date.now()),
  );
  window.location.replace(url.toString());
}

/** Remove the cache-busting parameter forceHardRefresh added. */
export function stripHardRefreshParam(): void {
  try {
    const url = new URL(window.location.href);

    if (!url.searchParams.has(REFRESH_PARAM)) return;
    url.searchParams.delete(REFRESH_PARAM);
    window.history.replaceState(
      window.history.state,
      "",
      `${url.pathname}${url.search}${url.hash}`,
    );
  } catch {
    // Non-fatal: the parameter is harmless if it stays.
  }
}
