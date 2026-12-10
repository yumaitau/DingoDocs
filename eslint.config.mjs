import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  globalIgnores([
    ".next/**",
    "dist/**",
    "src/db/migrations/**",
    // Go rewrite: the SPA has its own toolchain (web/), Go embeds its build.
    "web/**",
    "internal/webui/static/**",
  ]),
]);
