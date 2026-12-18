/*
 * Topology monitoring uses the original linkscope frontend
 * (Karal23/linkscope, MIT) embedded as a standalone page under
 * /linkscope/, fed by the panel's /api/v1/topology/ls/* endpoints.
 * Assets live in public/linkscope/ and are copied to dist/linkscope/
 * by the Vite build.
 *
 * This is the admin landing page after login: the frame fills the
 * whole viewport with no panel chrome around it. The linkscope page's
 * own top-right "进入面板" button navigates back into the panel.
 */
export default function TopologyPage() {
  return (
    <iframe
      allowFullScreen
      className="block h-[100dvh] w-[100vw] border-0"
      src="/linkscope/index.html"
      title="拓扑监控"
    />
  );
}
