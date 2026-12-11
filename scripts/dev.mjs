#!/usr/bin/env node
// `pnpm dev`: the Go server (go run ./cmd/dingodocs serve) on PORT (3000)
// plus the Vite dev server for the SPA on 5173, which proxies /api to Go
// (web/vite.config.ts) so cookies stay same-origin. Open
// http://127.0.0.1:5173. The Go server reads only its process environment,
// so .env files are loaded here with the same precedence `next dev` used
// (tests/e2e/support/go-server.ts): the first file that sets a key wins and
// the real environment wins over every file.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";

const files = [
  ".env.development.local",
  ".env.local",
  ".env.development",
  ".env",
];
const env = { ...process.env };
const fromFiles = {};
for (const file of files) {
  let contents;
  try {
    contents = readFileSync(file, "utf8");
  } catch {
    continue;
  }
  for (const [key, value] of Object.entries(parseEnv(contents)))
    if (value !== undefined && !(key in fromFiles) && !(key in process.env))
      fromFiles[key] = value;
}
Object.assign(env, fromFiles);
env.PORT ??= "3000";
env.HOSTNAME ??= "127.0.0.1";
env.DINGODOCS_DEV_API ??= `http://127.0.0.1:${env.PORT}`;

const children = [
  spawn("go", ["run", "./cmd/dingodocs", "serve"], { env, stdio: "inherit" }),
  spawn("pnpm", ["--filter", "web", "dev", "--host", "127.0.0.1"], {
    env,
    stdio: "inherit",
  }),
];

let exiting = false;
function stop(code) {
  if (exiting) return;
  exiting = true;
  for (const child of children) child.kill("SIGTERM");
  process.exitCode = code;
}
for (const child of children)
  child.on("exit", (code, signal) => stop(code ?? (signal ? 1 : 0)));
process.on("SIGINT", () => stop(130));
process.on("SIGTERM", () => stop(143));
