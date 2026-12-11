import { defineConfig } from "vitest/config";

// Unit tests for the e2e harness helpers (they used to live in src/test).
export default defineConfig({
  test: {
    environment: "node",
    root: new URL(".", import.meta.url).pathname,
    include: ["*.vitest.ts"],
  },
});
