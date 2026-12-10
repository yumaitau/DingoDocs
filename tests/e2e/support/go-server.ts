// Playwright webServer settings for the Go binary (cmd/dingodocs), shared by
// playwright.config.ts and playwright.lightpanda.config.ts.
//
// Builds the SPA into the binary, builds bin/dingodocs, applies migrations
// and serves on 127.0.0.1:<port>. Seed the database first with
// `bin/dingodocs seed` (the demo owner admin@dingodocs.local). Set
// DINGODOCS_E2E_REUSE_BUILD=1 to skip the web + Go build.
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
    env: { HOSTNAME: "127.0.0.1", PORT: port },
  };
}
