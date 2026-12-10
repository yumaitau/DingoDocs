# Parity run 1: Go + React app

Run on 2026-12-11 (local time) against `rewrite/go-react` at `b015898`. Only tests were run and diagnosed; no app code
was changed. The comparison is against [baseline.md](./baseline.md).

## Verdict

**Not all green.** All browser acceptance suites match or beat the baseline. One Go integration test fails every time
under the default `go test ./...`. It passed on `main`. A second Go integration test is flaky. Both are test-isolation
races between packages that share one database. Neither is a confirmed product regression, but `go test ./...` (the
CI command) is red. No test was weakened.

## Environment

- Mac Studio (Darwin 27.2.0, arm64), Go 1.27.4, Node v26.13.1 (below the `engines` floor `>=26.15.0`; pnpm warns
  only), pnpm 10.33.0, Playwright 1.65.1, Tester Army `e2e` 0.21.2, Lightpanda 0.4.0 (cached in `.cache/lightpanda`).
- PostgreSQL: `dingodocs-rewrite-pg` (docker context `colima`), 127.0.0.1:55433. Fresh databases for this run:
  `dingodocs_parity1a_e2e` (Tester Army), `dingodocs_parity1b_e2e` (Playwright + Lightpanda),
  `dingodocs_parity1c_e2e` (Go tests).
- `HTTPS_PROXY`/`HTTP_PROXY` were unset for builds and browser runs (`env -u`), as in the baseline.
- One build was used for every suite: `sh scripts/build-web.sh` then `go build -o bin/dingodocs ./cmd/dingodocs`.
  Both succeeded. The SPA build needed no network access (fonts are self-hosted).

## Totals

| Suite                                                                       | Database                 | Passed | Failed | Skipped | Total | Baseline                                |
| --------------------------------------------------------------------------- | ------------------------ | ------ | ------ | ------- | ----- | --------------------------------------- |
| Tester Army (`pnpm test:e2e:army --reuse-build`, desktop + mobile)          | `dingodocs_parity1a_e2e` | 384    | 0      | 0       | 384   | 380 / 4 failed                          |
| Playwright (`pnpm exec playwright test`, chromium + mobile-chrome)          | `dingodocs_parity1b_e2e` | 40     | 0      | 6       | 46    | 40 / 0 / 6                              |
| Lightpanda (`node scripts/run-lightpanda-tests.mjs`)                        | `dingodocs_parity1b_e2e` | 5      | 0      | 0       | 5     | not run on baseline                     |
| Go (`go test -count=1 ./...`, default package parallelism)                  | `dingodocs_parity1c_e2e` | 798    | 1      | 9       | 808   | not run on baseline (`main`: 3 pkgs ok) |
| Go (`go test -p 1 -count=1 ./...`, packages one at a time)                  | `dingodocs_parity1c_e2e` | 799    | 0      | 9       | 808   | n/a                                     |
| Web unit (`pnpm --filter web exec vitest run`)                              | none                     | 112    | 0      | 0       | 112   | n/a (new)                               |
| E2E harness unit (`vitest run --config tests/e2e/support/vitest.config.ts`) | none                     | 11     | 0      | 0       | 11    | n/a (moved from `src/test`)             |

### Tester Army versus baseline

I compared each test by file, title and target against the per-test table in `baseline.md`. All 384 baseline rows
are present and none are new. **0 regressions.** All 4 baseline failures now pass:

- `imports.e2e.ts > selective import persists chosen finding and prevents duplicate import` [desktop, mobile]
- `workflows.e2e.ts > task persists normal priority, …` [desktop]
- `workflows.e2e.ts > task persists high priority, …` [mobile]

The baseline put these failures down to a race between a server action and the next navigation. One run does not
prove the race is gone, but in this run they passed.

### Playwright versus baseline

40 passed and 6 skipped, the same as the baseline. The 6 skips are the same intentional `test.skip` guards on
`mobile-chrome`: account-security password change, MFA TOTP enrolment, platform health/readiness/API docs, platform
unauthenticated tenant resources, time zone preference and runbook publishing. `auth.spec.ts:41` on mobile-chrome took
1.0m because it waited out the IP sign-in `Retry-After` cooldown. The baseline did the same, so `Retry-After`
behaviour matches.

### Lightpanda

5/5 passed against the same Go server (`tests/e2e/lightpanda/smoke.spec.ts`). The baseline did not run this suite.

## Failure clusters

### Cluster 1: Go cross-package DB race, retention enqueue foreign key (fails every time under `go test ./...`)

- Failing test: `dingodocs/internal/jobs TestEnqueueScheduledRetentionIsIdempotent`.
- Error: `insert or update on table "background_jobs" violates foreign key constraint
"background_jobs_organisation_id_organisations_id_fk" (SQLSTATE 23503)`.
- Repro: it failed in 4 of 4 full `go test ./...` runs. It passed in 3/3 runs of `go test ./internal/jobs/` alone and
  in the `go test -p 1 ./...` run. On `main` (4 Go packages, checked in a temporary worktree against the same DB),
  `internal/jobs` passes, so this counts as **passed before, fails now**.
- Diagnosis: `EnqueueScheduledRetention` (`internal/jobs/dispatcher.go`, unchanged from `main`) runs
  `insert into background_jobs … select … from organisations`. That covers **every** organisation in the database,
  not only the fixture's. The branch now has about 40 Go packages, and many of their DB fixtures create and then
  `delete from organisations where id = any(...)` concurrently: authcore, authfederation, engagements, findings,
  importsexchange, integrationsops, platform, portal, reports, db. When another package deletes an organisation
  between the `select` snapshot and the FK check, the whole insert fails. This is mainly a test-isolation defect. It
  also exposes a minor production robustness issue: deleting an organisation while scheduled retention runs aborts
  that tick for every organisation. The query is unchanged from `main`, so the behaviour is not new.
- Likely files: `internal/jobs/integration_test.go` (test isolation), `internal/jobs/dispatcher.go`
  (`EnqueueScheduledRetention`; consider tolerating concurrently deleted organisations), and
  `.github/workflows/ci.yml` (`go test ./...` at line 68 runs packages in parallel against one `TEST_DATABASE_URL`).

### Cluster 2: Go cross-package DB race, SAML replay reservation deleted by authcore cleanup (flaky)

- Failing test (1 of 5 full runs; 0 of 8 when run alone with `-count=8 -run TestSAMLSSOIntegration`):
  `dingodocs/internal/app/authfederation TestSAMLSSOIntegration/rejects_a_replayed_assertion_even_when_IdP-initiated_sign-in_is_allowed`
  (`saml_integration_test.go:230`: the replayed assertion redirected to `/dashboard` instead of
  `/sign-in?error=sso_failed`).
- Diagnosis: replay protection (`ReserveSAMLAssertionID`, `internal/app/authfederation/saml_cache.go`) stores a
  `verification_tokens` row `saml-assertion:<org>:<id>`. The authcore integration harness cleanup
  (`internal/app/authcore/integration_test.go:129`) runs `delete from verification_tokens where created_at >= $1`.
  That deletes **every** token created since the authcore test started, including the SAML reservation that a
  concurrently running authfederation package just wrote. The replay check then finds no row and accepts the replay.
  This is a test-isolation defect. The production replay logic passed every isolated run.
- Likely files: `internal/app/authcore/integration_test.go` (scope the cleanup to its own identifiers),
  `internal/app/authfederation/saml_integration_test.go` and `.github/workflows/ci.yml`.

## Weakened or modified tests

`git diff main -- tests/` changes 10 files. I reviewed every hunk. **No assertion was weakened, and no
`test.skip`/`.only`/`.fixme`, retry or timeout was added.**

- `tests/e2e/platform.spec.ts`: the time zone test now waits for `POST /api/app/platform/update-time-zone` (the SPA
  JSON action endpoint, ARCHITECTURE.md §8) instead of `POST /account/preferences` (the Next server action). It still
  asserts `response.ok()`, reloads and checks the persisted value three times. This is a transport change, not a
  weaker check.
- `tests/testerarmy/routes.e2e.ts`: route discovery now reads `path: "…"` entries from `web/src/routes/*.tsx` instead
  of walking `src/app/**/page.tsx`. Its assertions are unchanged: every discovered route must be covered, and there
  must be more than 30. I checked independently that the SPA route set exactly equals the 39 Next page routes on
  `main` (none missing, none extra), so the inventory has not shrunk.
- `tests/testerarmy/support/seed.ts`: Drizzle inserts became equivalent raw SQL, with the same rows and conflict
  handling. Better Auth's `hashPassword` became a local scrypt implementation with the same format.
- `tests/e2e/support/{auth.ts,e2e-origin.ts,rate-limit.ts,go-server.ts,harness.vitest.ts,vitest.config.ts}`:
  import moves out of `src/`, plus the Go `webServer` launcher and its unit tests.
- `tests/testerarmy/README.md`: docs only.
- Outside `tests/`: `e2e.config.ts`, `playwright.config.ts` and `playwright.lightpanda.config.ts` only swap the
  server command for `bin/dingodocs serve`. Workers, retries (0) and test, assertion and launch timeouts are unchanged.

## Known gaps seen in this run (no baseline test covers them)

- `internal/app/tooling TestMCPTrailingSlashRedirect` is self-skipped with
  `TODO(foundation): /api/mcp/ is a JSON 404; Next sent 308 -> /api/mcp`. I confirmed it live:
  `POST /api/mcp/` returns 404. Next's server-wide `trailingSlash: false` 308 redirect is not implemented. For example,
  `GET /dashboard/` returns a 307 to `/sign-in?next=%2Fdashboard%2F` without first normalising the path. This is a
  parity gap, but no baseline test exercises it, so it is not counted as a parity failure here. Likely file:
  `internal/server` (foundation).
- Go skips (9). Each says why:
  - `internal/app/authcore TestSymmetricEncryptRoundTripAndJS` (JS cross-check needs `node_modules/better-auth`,
    which was removed).
  - `internal/db/migrate TestEmbeddedMatchesDrizzleFolder` (`src/db/migrations` was removed).
  - `internal/db/migrate TestRunIsNoopOnDrizzleMigratedDatabase`.
  - `internal/db/migrate TestRunFreshDatabaseThenNoop`, which needs `TEST_MIGRATE_ADMIN_URL`. I reran it with that
    set and it **passed**.
  - Live-service tests: `TestSMTPDeliveryLive`, `TestNotificationSMTPLive`, `TestMinIOPutGetDestroyLive` and
    `TestAzuritePutGetDownloadURLLive`.
  - `TestMCPTrailingSlashRedirect` (above).

## Not done / not verified

- The baseline's 650 vitest cases (`src/**`) can no longer run because `src/` was removed. I checked only that all 85
  baseline vitest files are referenced by `docs/rewrite/parity/*.md` or Go/web ports. I did **not** check case by case
  that every vitest case has a Go test with equivalent assertions.
- Each browser suite ran once, so flakiness rates were not measured. The Go suite ran 5 times with default
  parallelism and once with `-p 1`.
- Live SMTP, MinIO and Azurite tests and the JS crypto cross-check were not run.
- `pnpm typecheck`, `pnpm lint` and `pnpm format` were not run.
- No email delivery (Mailpit) was exercised. No browser test depends on it.
