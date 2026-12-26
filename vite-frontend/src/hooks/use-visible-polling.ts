import { useEffect, useRef } from "react";

/**
 * Pull cached results while visible; resume immediately after returning
 * online, or after being hidden/focused away for at least one interval.
 * A quick focus/visibility flap does not tick right away — the next tick
 * is scheduled for the remainder of the interval, so page switches and
 * focus changes don't pile a burst of requests on top of the page's own
 * initial load. Probe results change every few minutes (or after a
 * reconnect), so 15 seconds keeps them current without loading the panel.
 */
export function useVisiblePolling(
  refresh: () => Promise<void>,
  interval = 15_000,
  enabled = true,
) {
  const refreshRef = useRef(refresh);

  useEffect(() => {
    refreshRef.current = refresh;
  }, [refresh]);

  useEffect(() => {
    if (!enabled) return;
    let stopped = false;
    let running = false;
    let timer: ReturnType<typeof setTimeout>;
    // Mounting counts as fresh: the page loads itself on mount, so a
    // focus event moments later must not fire a second load.
    let lastTickAt = Date.now();
    const visible = () =>
      document.visibilityState !== "hidden" && navigator.onLine !== false;
    const schedule = (delay = interval) => {
      clearTimeout(timer);
      if (!stopped && visible()) timer = setTimeout(tick, delay);
    };
    const tick = async () => {
      if (stopped || running || !visible()) return;
      running = true;
      try {
        await refreshRef.current();
      } finally {
        running = false;
        lastTickAt = Date.now();
        schedule();
      }
    };
    // Brief settle delay with small jitter when waking from background
    // / OS sleep / reconnect so concurrent polling hooks don't stampede
    // waking proxy keep-alive connections at t=0ms.
    const wakeDelay = () => 300 + Math.floor(Math.random() * 200);
    const resume = () => {
      clearTimeout(timer);
      if (stopped || !visible()) return;
      const elapsed = Date.now() - lastTickAt;

      if (elapsed >= interval) {
        schedule(wakeDelay());
      } else {
        schedule(interval - elapsed);
      }
    };
    const resumeOnline = () => {
      clearTimeout(timer);
      if (visible()) schedule(wakeDelay());
    };

    schedule();
    document.addEventListener("visibilitychange", resume);
    window.addEventListener("focus", resume);
    window.addEventListener("online", resumeOnline);

    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", resume);
      window.removeEventListener("focus", resume);
      window.removeEventListener("online", resumeOnline);
    };
  }, [interval, enabled]);
}
