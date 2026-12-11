# Final verification: Go + React rewrite

Run on 2026-12-11 (local time) against `rewrite/go-react` at `a3b7138`, with a clean tree apart from the untracked
`.claude/`. No app or test code changed in this pass; this file is the only change. Every browser suite ran against a
container image built fresh for this pass (`--no-cache --pull`), not against `bin/dingodocs`. The comparison is
against [baseline.md](./baseline.md), the Next.js app at `176036f`.

## Verdict

**At parity. There are no parity failures.**

- Tester Army: 384/384. All 384 baseline rows are present by name and pass, with no new rows. That includes the 4
  rows that failed on the baseline.
- Playwright: 40 passed and 6 skipped, the same as the baseline. The skips are the baseline's intentional
  `mobile-chrome` guards.
- Go tests: 813 passed, 0 failed, 8 skipped. Web vitest: 113/113. Harness unit tests: 11/11.
- The test diff against `main` changes only harness and porting code. No assertion was removed, and no skip or
  retry was added.
- The app has no Next.js, Better Auth or Drizzle dependency, and the runtime image has no Node.js binary.

The only failures were 3 Lightpanda tests under the image's default `NODE_ENV=production`. They fail for a known
environmental reason (Secure cookies over plain HTTP; see below), and the baseline never ran Lightpanda. With
`NODE_ENV` unset, the same image passes 5/5.

## Image

| Item              | Value                                                                                                                                                          |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Build             | `docker --context colima build --no-cache --pull --build-arg APP_VERSION=1.0.0-finalverify --build-arg COMMIT_SHA=a3b7138 -t dingodocs:finalverify .` → exit 0 |
| ID / arch         | `sha256:52ab89b671bc…` / arm64                                                                                                                                 |
| Content size      | 26,968,639 B (27.0 MB)                                                                                                                                         |
| Root fs in use    | 49.7 MB (`du -sh /`); `/app/dingodocs` 39,583,904 B                                                                                                            |
| User / entrypoint | `dingodocs` (uid 1001) / `dingodocs-entrypoint`, CMD `serve`                                                                                                   |

## Results

| Suite                                                    | Target / env                          | Database (fresh)                       | Passed | Failed | Skipped | Total | Baseline (Next)    |
| -------------------------------------------------------- | ------------------------------------- | -------------------------------------- | ------ | ------ | ------- | ----- | ------------------ |
| Tester Army (desktop + mobile), container                | `NODE_ENV=production` (image default) | `dingodocs_finalverify_army_e2e`       | 384    | 0      | 0       | 384   | 380 / 4 failed / 0 |
| Playwright (chromium + mobile-chrome), container         | `NODE_ENV=production`                 | `dingodocs_finalverify_playwright_e2e` | 40     | 0      | 6       | 46    | 40 / 0 / 6         |
| Lightpanda, container                                    | `NODE_ENV=production`                 | `dingodocs_finalverify_playwright_e2e` | 2      | 3      | 0       | 5     | not run            |
| Lightpanda, container                                    | `NODE_ENV` unset                      | `dingodocs_finalverify_lightpanda_e2e` | 5      | 0      | 0       | 5     | not run            |
| Container smoke (`scripts/container-smoke.mjs`)          | `NODE_ENV=production`                 | `dingodocs_finalverify_smoke_e2e`      | 20     | 0      | 0       | 20    | n/a                |
| `go vet ./...`                                           | host                                  | none                                   | clean  |        |         |       | n/a                |
| `go test -count=1 -json ./...` (subtests counted)        | host, `TEST_DATABASE_URL` set         | `dingodocs_finalverify_go_e2e`         | 813    | 0      | 8       | 821   | not run            |
| Web unit (`pnpm --filter web test`)                      | host                                  | none                                   | 113    | 0      | 0       | 113   | n/a (new)          |
| Harness unit (`vitest run --config tests/e2e/support/…`) | host                                  | none                                   | 11     | 0      | 0       | 11    | n/a                |

The baseline's vitest suite (650 cases in `src/`) no longer exists, because `src/` was removed. Its replacements are the
Go tests and the web unit tests above.

### Tester Army versus baseline

I parsed `.e2e/junit.xml` and matched each row to the 384 baseline per-test rows by file and test name. All 384
matched and passed; 0 were missing and 0 were new. The 4 baseline failures passed: `imports.e2e.ts > selective
import …` on desktop and mobile, and `workflows.e2e.ts > task persists normal/high priority …`. There were 26
file/target runs, taking 4m01s. The container log has no `"level":"error"` lines. The only warnings are 2
`email.authentication.disabled` lines, expected with `EMAIL_PROVIDER=none`.

### Playwright versus baseline

The JSON reporter shows 40 expected, 0 unexpected, 0 flaky and 6 skipped. The skips are the baseline's own
`mobile-chrome` guards: `account-security.spec.ts:19`, `mfa.spec.ts:55`, and `platform.spec.ts:20`, `:41`, `:122`
and `:155`. As on the baseline, `auth.spec.ts:41` on mobile-chrome took 61s because it waits out the IP sign-in
`Retry-After` cooldown. The Playwright suite took 1.9m, and the container log has no error lines.

### Lightpanda under `NODE_ENV=production`

Three tests fail: `smoke.spec.ts:30`, `:42` and `:81`. These are the 3 tests that need a signed-in session.

- The image sets the session cookie `Secure`.
- Lightpanda does not send `Secure` cookies to `http://127.0.0.1`, so the session never reaches the server.
- In `:81`, the in-page `fetch` calls came back as HTTP 407, and the server logged no request for them. The 407
  comes from the browser or proxy side, not from the app; the Go code has no 407 path. This differs from the earlier
  container pass, which recorded the same 3 failures; there, `HTTPS_PROXY`/`HTTP_PROXY` were unset. In this pass,
  `NO_PROXY` and `NODE_USE_ENV_PROXY` were still set in the shell.

This is not a regression. The baseline did not run Lightpanda, and CI ran it against `next dev` for the same cookie
reason. With `CONTAINER_NODE_ENV=` (unset), the same image passed 5/5 in 1.8s.

### Smoke (20/20)

All 20 checks passed:

- Health and ready.
- Sign-in, returning the `better-auth.session_token` cookie.
- API key creation.
- MCP `tools/list`: 29 tools with a key, 401 without one.
- `/api/v1` engagement list.
- Evidence upload and download (byte-identical, RFC 6266 disposition).
- Report creation, and PDF (17,218 B) and DOCX (45,834 B) export.
- SCIM: token, 401, 403 for an unverified domain, then create, filter, PATCH deactivate and DELETE.
- Magic-link email delivered to Mailpit.

The server log has no error lines.

## Tests not weakened

I ran `git diff main -- tests/ playwright.config.ts playwright.lightpanda.config.ts e2e.config.ts`. It touches 13
files (+352/−182); under `tests/` alone, 10 files (+314/−134). I scanned the saved diff:

- **Removed `expect(` lines: none.** 13 `expect(` lines were added, all in the moved harness helpers and their unit
  tests.
- No `.skip`, `.only`, `fixme`, `test.fail` or `.todo` was added. No retries changed.
- Three timeouts were added, all for harness lifecycle, not assertions:
  - `startupTimeout: 180_000`, the existing Tester Army app start, re-indented.
  - `timeout: 300_000`, the Playwright `webServer` start for the Go build.
  - `sql.end({ timeout: 1 })`, harness cleanup.
- I read every spec change in full:
  - `tests/e2e/platform.spec.ts`: the time zone test now waits on the SPA action endpoint
    (`/api/app/platform/update-time-zone`) instead of the Next server-action POST to `/account/preferences`. The
    `response.ok()` assertion is unchanged.
  - `tests/testerarmy/routes.e2e.ts`: discovers routes from `web/src/routes/*.tsx` instead of `src/app/**/page.tsx`.
    Both assertions are kept: every discovered route is covered, and more than 30 routes are discovered.
  - `tests/testerarmy/support/seed.ts`: Drizzle calls became raw SQL with the same rows and upserts. Better Auth's
    `hashPassword` became the same scrypt format, implemented inline with `node:crypto`. No `throw` or guard was
    removed.
  - `tests/e2e/support/auth.ts`: import paths only.
  - The configs (`playwright*.config.ts`, `e2e.config.ts`): the dev-server command now starts the Go server, and the
    external-app mode is opt-in.
  - `README.md`: text only.
- `git diff 3fb9689 -- <same paths>` (the diff reviewed in parity runs 1 to 3) changes only `e2e.config.ts`, which
  adds the opt-in `TESTERARMY_EXTERNAL_APP` mode.

## No Next.js / Better Auth / Drizzle runtime dependency

- **`package.json` (root and `web/`):** neither lists `next`, `better-auth`, `@better-auth/*`, `drizzle-orm`,
  `drizzle-kit` or `next-*`. `pnpm-lock.yaml` has no package entries for any of them.
  - The root `dependencies` contain only `postgres`. The raw-SQL Tester Army seed helper
    (`tests/testerarmy/support/seed.ts`) uses it; the server does not.
  - `web/` depends only on React 19, react-router, TanStack Query, Radix, Tiptap, craft.js, dnd-kit, recharts,
    lucide, cmdk and Fontsource.
- **Source:** `src/` does not exist. No file under `web/`, `cmd/`, `internal/`, `scripts/` or `tests/` imports
  `next`, `better-auth` or `drizzle-orm`. No `next.config.*`, `drizzle.config.*` or `next-env.d.ts` is tracked.
  `go.mod` names none of them. "better-auth" and "drizzle" do appear in `.go` files, but only in compatibility
  comments and identifiers (wire- and data-compatible auth; Drizzle journal compatibility in migrate).
- **Runtime image:**
  - The Alpine packages are only `alpine-baselayout*`, `alpine-keys`, `alpine-release`, `apk-tools`, `busybox*`,
    `ca-certificates*`, `libapk`, `libcrypto3`, `libssl3`, `musl*`, `scanelf`, `ssl_client`, `tzdata` and `zlib`.
  - A search of the image found no `node_modules`, `.js`/`.cjs`/`.mjs` files, `libnode*`, `npm` or `.next`.
  - There is no `node`, `nodejs`, `npm`, `npx`, `pnpm`, `bun` or `deno` in `/bin`, `/usr/bin` or `/usr/local/bin`,
    except `/usr/local/bin/node`. That is a symlink to the POSIX `sh` entrypoint shim, not a runtime.
    `docker run dingodocs:finalverify node -e …` exits 127 with "this image has no Node.js runtime".
  - `/app` contains only the static `dingodocs` binary, `public/fonts` and the `storage` volume mount point.
  - Node is used only in the **build** stage, `node:26.15.0-alpine` (`--platform=$BUILDPLATFORM`), to build the SPA.

## Cleanup

`scripts/container-e2e.sh down` removed every container this pass started: `dingodocs-finalverify-app`,
`dingodocs-finalverify-pg`, `dingodocs-finalverify-mailpit`, the network `dingodocs-finalverify-net` and the
storage volume. I dropped `dingodocs_finalverify_go_e2e` from `dingodocs-rewrite-pg`. The other
`dingodocs_finalverify_*_e2e` databases lived in the removed PostgreSQL container. No other container was touched.
The image `dingodocs:finalverify` is kept.

## Not done / not verified

- **Only the arm64 image was tested.** The amd64 image was not rebuilt or exercised in this pass.
- **Each suite ran once.** No flake rates were measured in this pass. Parity run 3 has the multi-run evidence.
- **The baseline's 650 vitest cases were not checked one by one** against their Go or web ports. This was also not
  done in earlier runs.
- **Eight Go tests skip**, all unchanged from parity run 3:
  - `TestSymmetricEncryptRoundTripAndJS` needs the removed `better-auth`.
  - `TestEmbeddedMatchesDrizzleFolder`, `TestRunIsNoopOnDrizzleMigratedDatabase` and `TestRunFreshDatabaseThenNoop`
    need `TEST_MIGRATE_ADMIN_URL`.
  - `TestSMTPDeliveryLive`, `TestNotificationSMTPLive`, `TestMinIOPutGetDestroyLive` and
    `TestAzuritePutGetDownloadURLLive` need live services.
  - Run 3 also listed `TestMCPTrailingSlashRedirect` as a skip. It did not skip here: 813 passed and 8 skipped.
- **These gaps from [container-verification.md](./container-verification.md) still stand:**
  - `notFound()` for unknown record IDs on known routes returns HTTP 200; the SPA renders NotFound.
  - Not verified: portal export as `client_user`, S3/Azure signed-URL redirects, MCP stdio and `tools/call` for all
    29 tools, OIDC/Entra/SAML and passkey sign-in beyond what the browser suites cover, and the Marketplace licence
    success path.
- **Other checks not run:**
  - `pnpm typecheck`, `pnpm lint` (only `go vet`) and `pnpm format`.
  - A Trivy scan.
  - The CI and release workflows.
- **Lightpanda gave a 407 under `NODE_ENV=production` in this shell.** The tests fail without that, for the cookie
  reason, so I did not diagnose the 407 further.
