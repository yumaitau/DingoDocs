# Browser testing

DingoDocs uses two explicit Playwright partitions. Chromium desktop and mobile cover the complete suite, including keyboard interaction, file uploads, one-time credentials, and report workflows. Lightpanda covers compatible DOM, navigation, cookie, authentication, and REST journeys. It does not replace Chromium for screenshots, video, uploads, passkeys, or other browser-specific APIs.

CI runs the Go and web unit suites, not the browser suites. Run the Playwright and Tester Army suites locally before pushing changes to pages or workflows they cover.

## Local application

- **Unit & PostgreSQL integration tests:** `pnpm test` runs the Go suite (`go test ./...`), the web SPA Vitest suite (`pnpm --filter web test`), and E2E support unit tests. Set `TEST_DATABASE_URL` to a migrated disposable local PostgreSQL database whose name ends in `_e2e` to run the database-backed Go integration suites (without `TEST_DATABASE_URL`, database-backed integration suites are skipped).
- **Playwright (Chromium):** `pnpm test:e2e` builds the SPA and `bin/dingodocs`, starts the Go server (`bin/dingodocs serve`) and runs the desktop and mobile Chromium projects.
- **Playwright (Lightpanda):** `pnpm test:e2e:lightpanda` downloads the official Lightpanda 0.4.0 binary for the current macOS or Linux architecture, verifies its pinned SHA-256 digest, disables telemetry and core dumps, starts a loopback-only CDP server (with `--http-timeout 60000`, overridable via `LIGHTPANDA_HTTP_TIMEOUT_MS`), and runs one test worker. The verified binary is cached under `.cache/lightpanda`.
- **Tester Army browser coverage:** `pnpm test:e2e:army` runs full-surface desktop/mobile journeys against the Go server with the SPA embedded. It requires a disposable loopback `TEST_DATABASE_URL` whose database name ends in `_e2e` (for example `postgres://dingodocs:dingodocs@127.0.0.1:5432/dingodocs_e2e`).

Set `LIGHTPANDA_EXECUTABLE_PATH` to use an already installed binary. Set `LIGHTPANDA_CDP_URL` to use an already running loopback or SSH-forwarded CDP endpoint. The runner never falls back to Chromium.

## Container image

`scripts/container-e2e.sh` runs the same suites against the built image instead of `bin/dingodocs`. It creates a dedicated Docker network, a PostgreSQL container and a Mailpit container, migrates and seeds a fresh `_e2e` database with the image itself, then runs the image hardened (`--read-only`, `--cap-drop ALL`, uid 1001) on a loopback port:

```sh
docker --context colima build -t dingodocs:ctrverify .
DOCKER_CONTEXT=colima IMAGE=dingodocs:ctrverify sh scripts/container-e2e.sh army         # Tester Army on :3107
DOCKER_CONTEXT=colima IMAGE=dingodocs:ctrverify sh scripts/container-e2e.sh playwright   # Playwright + Lightpanda on :3000
DOCKER_CONTEXT=colima sh scripts/container-e2e.sh down                                   # remove what it created
```

Tester Army uses `TESTERARMY_EXTERNAL_APP=1`, which tells `scripts/run-testerarmy-tests.mjs` and `e2e.config.ts` to test the app already serving on `TESTERARMY_PORT` without building, seeding or starting anything. Results from the last recorded run are in `docs/rewrite/container-verification.md`.

## Homelab or deployed host

Set `PLAYWRIGHT_BASE_URL` to skip Playwright's local web server and test the supplied deployment. Supply deployment-specific test credentials through environment variables; do not place them in shell history, source control, test output, screenshots, or traces.

```sh
PLAYWRIGHT_BASE_URL=https://dingodocs-test.example.com \
E2E_ADMIN_EMAIL=admin@dingodocs.local \
E2E_ADMIN_PASSWORD='replace-with-test-password' \
pnpm test:e2e

PLAYWRIGHT_BASE_URL=https://dingodocs-test.example.com \
E2E_ADMIN_EMAIL=admin@dingodocs.local \
E2E_ADMIN_PASSWORD='replace-with-test-password' \
pnpm test:e2e:lightpanda
```

Use a dedicated synthetic tenant. The Chromium suite creates scoped API credentials and uploads synthetic evidence, then revokes credentials it creates. Never target a production tenant containing real client data.

Deployed-host URLs must use HTTPS. Plain HTTP is accepted only for loopback URLs such as an SSH-forwarded `http://127.0.0.1:3000`; this prevents test credentials crossing the network unencrypted.
