# Parity run 3: Go + React app

Run on 2026-12-11 (local time) against `rewrite/go-react` at `418be75`. This run includes the fix made since
[run 2](./parity-run-2.md): `3e6ea03`, "survive reload right after submit". It sends action POSTs with `keepalive` and
adds a per-session write barrier for `/api/app/*` GETs. Only tests were run and diagnosed; no app or test code was
changed. The comparison is against [baseline.md](./baseline.md).

## Verdict

**All green.** No test that passed on the baseline failed in any run. The 4 baseline failures (selective import on
both targets, plus the `task persists …` status race) passed in every run. Run 2's cluster 1 (a write lost when the test
navigates before the response) did not recur in 3 full Tester Army runs or 3 `workflows.e2e.ts` reruns. No test was
weakened: the test diff against `main` is byte-identical to the one reviewed in runs 1 and 2.

## Environment

- Mac Studio (Darwin 27.2.0, arm64), Go 1.27.4, Node v26.13.1 (below the `engines` floor; pnpm warns only),
  pnpm 10.33.0, Playwright 1.65.1, Tester Army `e2e` 0.21.2, Lightpanda (cached in `.cache/lightpanda`).
- PostgreSQL: `dingodocs-rewrite-pg` (docker context `colima`), 127.0.0.1:55433. Fresh databases for this run:
  - `dingodocs_parity3a_e2e`: Tester Army full run A, plus 3 `workflows.e2e.ts` reruns.
  - `dingodocs_parity3b_e2e`: Playwright + Lightpanda (`scripts/ci-e2e-go.sh`).
  - `dingodocs_parity3c_e2e`: Go tests. I ran `bin/dingodocs migrate` first, as CI does.
  - `dingodocs_parity3d_e2e`: Tester Army full run B.
  - `dingodocs_parity3e_e2e`: Tester Army full run C.
- `HTTPS_PROXY`/`HTTP_PROXY` were unset (`env -u`) for the builds and browser runs.
- Build: `sh scripts/build-web.sh && go build -o bin/dingodocs ./cmd/dingodocs` (succeeded). Tester Army used
  `--reuse-build` with that binary. `scripts/ci-e2e-go.sh` rebuilt the same tree before Playwright ran.

## Totals

| Suite                                                                       | Database                 | Passed | Failed | Skipped | Total | Baseline            |
| --------------------------------------------------------------------------- | ------------------------ | ------ | ------ | ------- | ----- | ------------------- |
| Tester Army full run A (`pnpm test:e2e:army --reuse-build`, desktop+mobile) | `dingodocs_parity3a_e2e` | 384    | 0      | 0       | 384   | 380 / 4 failed      |
| Tester Army full run B                                                      | `dingodocs_parity3d_e2e` | 384    | 0      | 0       | 384   | 380 / 4 failed      |
| Tester Army full run C                                                      | `dingodocs_parity3e_e2e` | 384    | 0      | 0       | 384   | 380 / 4 failed      |
| Tester Army `workflows.e2e.ts` reruns (3 runs, 70 tests each)               | `dingodocs_parity3a_e2e` | 210    | 0      | 0       | 210   | n/a                 |
| Playwright (`scripts/ci-e2e-go.sh`, chromium + mobile-chrome)               | `dingodocs_parity3b_e2e` | 40     | 0      | 6       | 46    | 40 / 0 / 6          |
| Lightpanda (same script, same Go server)                                    | `dingodocs_parity3b_e2e` | 5      | 0      | 0       | 5     | not run on baseline |
| Go (`go test -count=1 -json ./...`, default package parallelism, 3 runs)    | `dingodocs_parity3c_e2e` | 804    | 0      | 9       | 813   | not run on baseline |
| Go (`go test -p 1 -count=1 -json ./...`)                                    | `dingodocs_parity3c_e2e` | 804    | 0      | 9       | 813   | n/a                 |
| Web unit (`pnpm --filter web exec vitest run`)                              | none                     | 113    | 0      | 0       | 113   | n/a (new)           |
| E2E harness unit (`vitest run --config tests/e2e/support/vitest.config.ts`) | none                     | 11     | 0      | 0       | 11    | n/a                 |

The Go counts include subtests. Run 2 counted 809 Go tests; this run counts 813 because `3e6ea03` added 4 tests in
`internal/httpx/barrier_test.go` (`TestWriteBarrierReadWaitsForInFlightWrite`, `…Scope`, `…Bounded`,
`…DoneIsIdempotent`). The web unit count went from 112 to 113 because of the new `keepalive` case in
`web/src/lib/api.test.ts`. The harness unit tests also ran a second time inside `scripts/ci-e2e-go.sh` (11/11).

### Playwright versus baseline

40 passed and 6 skipped, the same as the baseline. The skips are the same intentional `test.skip` guards on
`mobile-chrome`: `account-security.spec.ts:19`, `mfa.spec.ts:55`, and `platform.spec.ts:20`, `:41`, `:122` and `:155`.
As on the baseline, `auth.spec.ts:41` on mobile-chrome took 1.0m waiting out the IP sign-in `Retry-After` cooldown.

### Tester Army versus baseline

Every run produced all 384 baseline rows (26 file/target runs) and no new rows. In all 3 full runs and all 3 reruns,
these passed: the 4 baseline failures (`imports.e2e.ts > selective import …` on desktop and mobile, and
`workflows.e2e.ts > task persists normal/high priority …`), and the 3 rows that failed once in run 2 (task `high` on
desktop, asset `critical` on mobile, note `private` on mobile).

### Run-2 cluster: not reproduced

Run 2's cluster 1 (an action lost when the test reloads or navigates before the response) did not recur in 6 runs of
`workflows.e2e.ts` per target: 3 full runs plus 3 reruns. Run 2 saw 3 failures in 9 such runs. Six clean runs show
the fix behaves as intended, but cannot prove the race is gone. The Go server's stdout is not written to the Tester Army
runner log (`scripts/run-testerarmy-tests.mjs` only pipes the migrate/seed/runner children), so this run has no
`action.failed` log evidence either way.

## Failure clusters

None. There are no parity failures, and no baseline-failing test failed here.

## Weakened or modified tests

`git diff main -- tests/ playwright.config.ts playwright.lightpanda.config.ts e2e.config.ts` touches the same 13 files
as runs 1 and 2, and `git diff 3fb9689 -- <same paths>` is empty. The changes are harness/launch (`go-server.ts`,
`e2e.config.ts`, the Playwright configs), helper moves out of `src/` (`auth.ts`, `e2e-origin.ts`, `rate-limit.ts`,
`harness.vitest.ts`, `vitest.config.ts`), the seed port (`tests/testerarmy/support/seed.ts`), the SPA route discovery
in `tests/testerarmy/routes.e2e.ts`, the action endpoint path the time zone test waits on in
`tests/e2e/platform.spec.ts` (the `response.ok()` assertion is unchanged), and README text. I re-scanned the diff:

- No `.skip`, `.only`, `fixme` or `test.fail` was added.
- The only added timeouts are the `webServer` start timeout (`300_000`) and a `sql.end({ timeout: 1 })` in harness
  cleanup.
- No `expect(` line was removed. Retries stay at 0.
- `routes.e2e.ts` keeps both assertions (every discovered route is covered, and more than 30 routes are discovered).

Unit-test changes since run 2 only add tests: `internal/httpx/barrier_test.go` (new) and `web/src/lib/api.test.ts`
(28 lines added, 1 removed; the removed line is the import list, widened).

## Known gaps (no baseline test covers them; carried from runs 1 and 2)

- `internal/app/tooling TestMCPTrailingSlashRedirect` still skips: `/api/mcp/` returns a JSON 404, where Next sent a
  308 to `/api/mcp`.
- The other 8 Go skips are the same as run 2:
  - `TestSymmetricEncryptRoundTripAndJS` needs the removed `better-auth`.
  - `TestEmbeddedMatchesDrizzleFolder`, `TestRunIsNoopOnDrizzleMigratedDatabase` and `TestRunFreshDatabaseThenNoop`
    need `TEST_MIGRATE_ADMIN_URL`.
  - `TestSMTPDeliveryLive`, `TestNotificationSMTPLive`, `TestMinIOPutGetDestroyLive` and
    `TestAzuritePutGetDownloadURLLive` need live services.
- `action.failed` now logs `errorType` (`3e6ea03`). This run did not exercise that line.

## Not done / not verified

- The baseline's 650 vitest cases cannot run because `src/` was removed. I did not check case by case that each one
  has a Go or web port with equivalent assertions.
- Flake rates are still rough: 6 `workflows.e2e.ts` runs per target here, against 1 full run plus 1 targeted rerun on
  baseline.
- These were not run: the `TEST_MIGRATE_ADMIN_URL` migration tests, the live SMTP/MinIO/Azurite tests, and the JS
  crypto cross-check.
- `pnpm typecheck`, `pnpm lint` and `pnpm format` were not run, and no email delivery (Mailpit) was exercised.
- Server-side logs from the Tester Army runs were not captured (see above).
