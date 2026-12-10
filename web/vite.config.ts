/// <reference types="vitest/config" />
import { fileURLToPath, URL } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The Go server embeds web/dist (internal/webui). In development run
// `go run ./cmd/dingodocs serve` on :3000 and `pnpm --filter web dev`
// (:5173); Vite proxies API calls to Go so cookies stay same-origin.
const goOrigin = process.env.DINGODOCS_DEV_API ?? "http://127.0.0.1:3000";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  // Repo-level public/ (brand, fonts) is served at / exactly like Next did.
  publicDir: fileURLToPath(new URL("../public", import.meta.url)),
  server: {
    port: 5173,
    proxy: {
      "/api": { target: goOrigin, changeOrigin: false },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    assetsDir: "assets",
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/test/setup.ts"],
  },
});
