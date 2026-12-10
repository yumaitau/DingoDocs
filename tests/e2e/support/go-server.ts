// Playwright webServer settings for the Go binary (cmd/dingodocs), shared by
// playwright.config.ts and playwright.lightpanda.config.ts.
//
// Builds the SPA into the binary, builds bin/dingodocs, applies migrations
// and serves on 127.0.0.1:<port>. Seed the database first with
// `bin/dingodocs seed` (the demo owner admin@dingodocs.local). Set
// DINGODOCS_E2E_REUSE_BUILD=1 to skip the web + Go build.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseEnv } from "node:util";

// `pnpm dev` (next dev) loaded these files before the server started; the Go
// binary reads only its process environment. Same order and precedence as
// @next/env in development: the first file that sets a key wins, and the
// real process environment always wins over every file. Variable expansion
// (dotenv-expand's ${VAR}) is not applied.
export const nextDevEnvFiles = [
  ".env.development.local",
  ".env.local",
  ".env.development",
  ".env",
];

export function dotenvForGoServer(
  root: string = process.cwd(),
  processEnv: Record<string, string | undefined> = process.env,
  read: (path: string) => string = (path) => readFileSync(path, "utf8"),
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const file of nextDevEnvFiles) {
    let contents: string;
    try {
      contents = read(join(root, file));
    } catch {
      continue;
    }
    for (const [key, value] of Object.entries(parseEnv(contents))) {
      if (value === undefined || key in env || key in processEnv) continue;
      env[key] = value;
    }
  }
  return env;
}

export function goWebServer(port: string, baseURL: string) {
  const build =
    process.env.DINGODOCS_E2E_REUSE_BUILD === "1"
      ? ""
      : "sh scripts/build-web.sh && go build -o bin/dingodocs ./cmd/dingodocs && ";
  return {
    command: `${build}bin/dingodocs migrate && bin/dingodocs serve`,
    url: `${baseURL}/api/health`,
    reuseExistingServer: !process.env.CI,
    timeout: 300_000,
    // Playwright spreads process.env first, then this object, so the .env
    // values only fill keys the shell did not export.
    env: { ...dotenvForGoServer(), HOSTNAME: "127.0.0.1", PORT: port },
  };
}
