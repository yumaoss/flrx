import { AnimatedPage } from "@/components/animated-page";

/*
 * Topology monitoring uses the original linkscope frontend
 * (Karal23/linkscope, MIT) embedded as a standalone page under
 * /linkscope/, fed by the panel's /api/v1/topology/ls/* endpoints.
 * Assets live in public/linkscope/ and are copied to dist/linkscope/
 * by the Vite build.
 */
export default function TopologyPage() {
  return (
    <AnimatedPage>
      <iframe
        className="block h-[calc(100dvh-7rem)] w-full rounded-2xl border-0 bg-transparent"
        src="/linkscope/index.html"
        title="拓扑监控"
      />
    </AnimatedPage>
  );
}
