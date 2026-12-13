import { defineConfig } from "vite";

// The binary embeds dist/ (src/dashboard.rs, include_str!): fixed file names, one script,
// one stylesheet, no inline script (the dashboard's CSP forbids it).
// `npm run dev`: this page with hot reload, API from a running `netbirdbuddy dashboard`.
export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    rolldownOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "app-[name].js",
        assetFileNames: "[name][extname]",
      },
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://127.0.0.1:7979", changeOrigin: true },
    },
  },
});
