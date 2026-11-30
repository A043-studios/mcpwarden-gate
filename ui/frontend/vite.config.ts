import { fileURLToPath, URL } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The page must run under this CSP (no inline script, no inline style, no eval, own files only):
//   default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
//   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
// So: nothing is inlined (assetsInlineLimit 0), one CSS file, no module-preload polyfill (it is an inline-able
// helper), no source maps, fixed target. The build writes manifest.json (see scripts/finalize-build.mjs).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  server: { host: "127.0.0.1", port: 5173, strictPort: true },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    sourcemap: false,
    minify: "esbuild",
    reportCompressedSize: false,
    modulePreload: { polyfill: false },
    manifest: "vite-manifest.json",
    rollupOptions: {
      output: {
        entryFileNames: "assets/[name]-[hash].js",
        chunkFileNames: "assets/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
        manualChunks(id: string) {
          if (!id.includes("node_modules")) return undefined;
          if (/node_modules\/(react|react-dom|scheduler|react-is)\//.test(id)) return "react";
          if (/node_modules\/(recharts|d3-|victory-vendor|@reduxjs|redux|react-redux|immer|reselect|es-toolkit|decimal\.js-light|eventemitter3|use-sync-external-store|internmap|tiny-invariant)/.test(id)) return "charts";
          return undefined;
        },
      },
    },
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
