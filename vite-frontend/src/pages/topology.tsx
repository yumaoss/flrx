import { useEffect, useRef, useState } from "react";
import { ExternalLink, Maximize, Minimize } from "lucide-react";

import { AnimatedPage } from "@/components/animated-page";

/*
 * Topology monitoring uses the original linkscope frontend
 * (Karal23/linkscope, MIT) embedded as a standalone page under
 * /linkscope/, fed by the panel's /api/v1/topology/ls/* endpoints.
 * Assets live in public/linkscope/ and are copied to dist/linkscope/
 * by the Vite build.
 *
 * The frame fills the whole content area (admin layout drops its
 * max-width cap and scrolling for /topology). On phones the H5 layout
 * has a 3.5rem header and a 5rem bottom-nav spacer, so the frame is
 * sized to the space between them; the floating buttons then sit
 * above the bottom nav instead of behind it.
 */
export default function TopologyPage() {
  const frameWrapRef = useRef<HTMLDivElement>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);

  useEffect(() => {
    const onFullscreenChange = () =>
      setIsFullscreen(Boolean(document.fullscreenElement));

    document.addEventListener("fullscreenchange", onFullscreenChange);

    return () =>
      document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, []);

  const toggleFullscreen = () => {
    if (document.fullscreenElement) {
      void document.exitFullscreen().catch(() => undefined);

      return;
    }
    const wrap = frameWrapRef.current;

    // Fullscreen the wrapper (not the iframe alone) so the floating
    // buttons stay visible for exiting, e.g. on touch devices.
    if (wrap?.requestFullscreen) {
      void wrap.requestFullscreen().catch(() => undefined);
    } else {
      // iPhone Safari has no element fullscreen; open the page itself.
      window.open("/linkscope/index.html", "_blank", "noopener,noreferrer");
    }
  };

  const buttonClass =
    "flex h-9 w-9 items-center justify-center rounded-full text-foreground/80 transition-[color,background-color,transform] duration-150 hover:bg-background/80 hover:text-foreground active:scale-95";

  return (
    <AnimatedPage className="h-full w-full">
      <div
        ref={frameWrapRef}
        className="relative h-[calc(100dvh-8.5rem-var(--safe-area-bottom,0px))] w-full bg-background min-[769px]:h-full [&:fullscreen]:!h-full [&:fullscreen]:!w-full"
      >
        <iframe
          allowFullScreen
          className="block h-full w-full border-0 bg-transparent"
          src="/linkscope/index.html"
          title="拓扑监控"
        />
        <div className="absolute bottom-4 right-4 z-10 flex items-center gap-1 rounded-full border border-divider bg-background/60 p-1 shadow-[0_4px_16px_rgba(0,0,0,0.10)] backdrop-blur-md">
          <button
            aria-label={isFullscreen ? "退出全屏" : "全屏"}
            className={buttonClass}
            title={isFullscreen ? "退出全屏" : "全屏"}
            type="button"
            onClick={toggleFullscreen}
          >
            {isFullscreen ? (
              <Minimize className="h-4 w-4" strokeWidth={1.75} />
            ) : (
              <Maximize className="h-4 w-4" strokeWidth={1.75} />
            )}
          </button>
          <a
            aria-label="在新窗口打开"
            className={buttonClass}
            href="/linkscope/index.html"
            rel="noreferrer"
            target="_blank"
            title="在新窗口打开"
          >
            <ExternalLink className="h-4 w-4" strokeWidth={1.75} />
          </a>
        </div>
      </div>
    </AnimatedPage>
  );
}
