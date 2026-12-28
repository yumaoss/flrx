import path from "path";

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { VitePWA } from "vite-plugin-pwa";

export default defineConfig({
  plugins: [
    react(),
    VitePWA({
      // No service worker for the online demo.
      disable: process.env.VITE_DEMO === "true",
      // autoUpdate: a new SW skipWaiting+clientsClaim and the page reloads
      // itself. With "prompt" the old SW kept serving the previous shell
      // after a panel upgrade until the user accepted a toast, so the
      // footer still showed the old version.
      registerType: "autoUpdate",
      injectRegister: "auto",
      includeAssets: ["favicon.ico", "apple-touch-icon.png"],
      manifest: {
        name: "FLYX",
        short_name: "FLYX",
        description: "FLYX forwarding management panel",
        theme_color: "#0a0a0a",
        background_color: "#ffffff",
        display: "standalone",
        start_url: "/",
        scope: "/",
        icons: [
          {
            src: "pwa-192x192.png",
            sizes: "192x192",
            type: "image/png",
          },
          {
            src: "pwa-512x512.png",
            sizes: "512x512",
            type: "image/png",
          },
          {
            src: "pwa-maskable-512x512.png",
            sizes: "512x512",
            type: "image/png",
            purpose: "maskable",
          },
        ],
      },
      workbox: {
        navigateFallback: "/index.html",
        // Backend routes, status pages, embedded linkscope, and /login + /cdn-cgi
        // must bypass the SPA offline shell so Cloudflare Zero Trust and the
        // panel's GET /login bridge-cookie handler always run on navigation.
        navigateFallbackDenylist: [
          /^\/login(\/|$)/,
          /^\/cdn-cgi(\/|$)/,
          /^\/status(\/|$)/,
          /^\/status-preview(\/|$)/,
          /^\/linkscope(\/|$)/,
          /^\/api(\/|$)/,
          /^\/flow(\/|$)/,
          /^\/system-info(\/|$)/,
        ],
        cleanupOutdatedCaches: true,
        maximumFileSizeToCacheInBytes: 5 * 1024 * 1024,
      },
    }),
  ],
  // The online demo is served from the docs site (VITE_BASE=/flyx/demo/).
  base: process.env.VITE_BASE || "/",
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  server: {
    port: 3000,
    host: "0.0.0.0",
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
