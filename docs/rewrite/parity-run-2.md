# Parity run 2: Go + React app

Run on 2026-12-11 (local time) against `rewrite/go-react` at `b3b962e`. This run includes the two fixes made since
[run 1](./parity-run-1.md): `56652d9` (retention enqueue `FOR KEY SHARE`) and `b3b962e` (authcore harness cleanup
scoped to its own rows). Only tests were run and diagnosed; no app or test code was changed. The comparison is against
[baseline.md](./baseline.md).

## Verdict

**Not all green, under a strict per-test reading.** Both run-1 Go clusters are fixed: `go test ./...` passed in 6 of 6
full runs and in a `-p 1` run. Playwright, Lightpanda, the web unit tests and the harness unit tests all match or beat
the baseline. Tester Army ran in full 3 times. One run was 384/384. The other two had 1 and 2 failures, each in a
`workflows.e2e.ts` test that **passed in the single baseline run**, so under the task's rule they count as parity
failures. All three share one cause: the test clicks submit, then reloads or navigates without waiting for the action
response. When the browser aborts the request partway through the body upload, the write is lost. The baseline
recorded the same race class for 4 rows (`task persists …`, selective import). This looks like a flaky harness race
present on both stacks, not a deterministic product regression. It is still reported below as cluster 1. No test was
weakened.

## Environment

- Mac Studio (Darwin 27.2.0, arm64), Go 1.27.4, Node v26.13.1 (below the `engines` floor; pnpm warns only),
  pnpm 10.33.0, Playwright 1.65.1, Tester Army `e2e` 0.21.2, Lightpanda (cached in `.cache/lightpanda`).
- PostgreSQL: `dingodocs-rewrite-pg` (docker context `colima`), 127.0.0.1:55433. Fresh databases for this run:
  - `dingodocs_parity2a_e2e`: Tester Army full run A, plus 3 `workflows.e2e.ts` reruns.
  - `dingodocs_parity2b_e2e`: Playwright + Lightpanda (`scripts/ci-e2e-go.sh`).
  - `dingodocs_parity2c_e2e`: Go tests.
  - `dingodocs_parity2d_e2e`: Tester Army full run B, plus 3 `workflows.e2e.ts` reruns and the abort probe below.
  - `dingodocs_parity2e_e2e`: Tester Army full run C.
- `HTTPS_PROXY`/`HTTP_PROXY` were unset (`env -u`) for the builds and browser runs.
- One build was used for every suite: `sh scripts/build-web.sh && go build -o bin/dingodocs ./cmd/dingodocs` (both
  succeeded). `scripts/ci-e2e-go.sh` rebuilt the same tree before Playwright ran.

## Totals

| Suite                                                                       | Database                 | Passed | Failed | Skipped | Total | Baseline            |
| --------------------------------------------------------------------------- | ------------------------ | ------ | ------ | ------- | ----- | ------------------- |
| Tester Army full run A (`pnpm test:e2e:army --reuse-build`, desktop+mobile) | `dingodocs_parity2a_e2e` | 383    | 1      | 0       | 384   | 380 / 4 failed      |
| Tester Army full run B                                                      | `dingodocs_parity2d_e2e` | 382    | 2      | 0       | 384   | 380 / 4 failed      |
| Tester Army full run C                                                      | `dingodocs_parity2e_e2e` | 384    | 0      | 0       | 384   | 380 / 4 failed      |
| Tester Army `workflows.e2e.ts` reruns (6 runs, 70 tests each)               | 2a ×3, 2d ×3             | 420    | 0      | 0       | 420   | n/a                 |
| Playwright (`scripts/ci-e2e-go.sh`, chromium + mobile-chrome)               | `dingodocs_parity2b_e2e` | 40     | 0      | 6       | 46    | 40 / 0 / 6          |
| Lightpanda (same script, same Go server)                                    | `dingodocs_parity2b_e2e` | 5      | 0      | 0       | 5     | not run on baseline |
| Go (`go test -count=1 ./...`, default package parallelism, 6 runs)          | `dingodocs_parity2c_e2e` | 800    | 0      | 9       | 809   | not run on baseline |
| Go (`go test -p 1 -count=1 ./...`)                                          | `dingodocs_parity2c_e2e` | 800    | 0      | 9       | 809   | n/a                 |
| Web unit (`pnpm --filter web exec vitest run`)                              | none                     | 112    | 0      | 0       | 112   | n/a (new)           |
| E2E harness unit (`vitest run --config tests/e2e/support/vitest.config.ts`) | none                     | 11     | 0      | 0       | 11    | n/a                 |

Go counts include subtests (`go test -json`). Run 1 counted 808; this run counts 809 because `b3b962e` added
`TestHarnessCleanupKeepsOtherPackagesRows`.

**Operator note.** My first `go test ./...` ran against an empty database (I had not yet run `bin/dingodocs migrate`)
and failed 137 tests with `relation "users" does not exist`. CI runs `go run ./cmd/dingodocs migrate` before
`go test ./...` (`.github/workflows/ci.yml`). After migrating, every run passed. That first run is excluded from the
totals because the harness was misconfigured; it does not show a product failure.

### Run-1 clusters: resolved

- `internal/jobs TestEnqueueScheduledRetentionIsIdempotent` (run-1 cluster 1, failed 4/4) passed in 7/7 full runs.
- `internal/app/authfederation TestSAMLSSOIntegration/rejects_a_replayed_assertion_even_when_IdP-initiated_sign-in_is_allowed`
  (run-1 cluster 2, flaky) passed in 7/7 full runs.

### Playwright versus baseline

40 passed and 6 skipped, the same as the baseline. The skips are the same intentional `test.skip` guards on
`mobile-chrome`: `account-security.spec.ts:19`, `mfa.spec.ts:55`, and `platform.spec.ts:20`, `:41`, `:122` and `:155`.
`auth.spec.ts:41` on mobile-chrome took 1.0m waiting out the IP sign-in `Retry-After` cooldown, as in the baseline.

### Tester Army versus baseline

Every run produced all 384 baseline rows (26 file/target runs) and no new rows. The 4 baseline failures passed in all 3
full runs and all 6 `workflows.e2e.ts` reruns. The failing rows are listed in cluster 1.

## Failure clusters

### Cluster 1: action lost when the test navigates before the response (Tester Army, intermittent)

| Test                                                                                  | Target  | Runs failed         | Baseline |
| ------------------------------------------------------------------------------------- | ------- | ------------------- | -------- |
| workflows.e2e.ts > task persists high priority, active workflow states and completion | desktop | 1 of 9 (full run A) | pass\*   |
| workflows.e2e.ts > asset persists critical criticality                                | mobile  | 1 of 9 (full run B) | pass     |
| workflows.e2e.ts > note persists with private visibility                              | mobile  | 1 of 9 (full run B) | pass     |

\* On baseline, the same test failed on **mobile** (`Status expected in_progress, observed todo`), `normal` failed on
desktop, and `low` failed on desktop in the baseline rerun. Desktop `high` happened to pass in that one baseline run.

"9" means 3 full runs plus 6 `workflows.e2e.ts` reruns. No row failed twice.

**What the tests do.** `tests/testerarmy/workflows.e2e.ts:117-119` (asset) and `:143-145` (note) click the submit
button and call `browser.reload()` straight away. `:179-180` (task) changes the Status `<select>` and calls
`app.open("/tasks")` straight away. None of them waits for the action's response before reading back the persisted
value.

**Evidence.**

- Task (run A): the trace shows the select disabled (`pending`) at the moment of navigation. After the reload it shows
  `in_progress`, and the assertion waits 15s for `blocked`. SQL on `dingodocs_parity2a_e2e` afterwards shows the row
  as `blocked`. So the write committed, but after the reloaded `/tasks` page had already read the old value. The
  test's read raced the commit (the `update-task-status` route is `detached`, so it keeps running after a client
  disconnect). This is the same signature the baseline recorded.
- Asset and note (run B): neither row exists in `dingodocs_parity2d_e2e` (`select … where name = 'Asset aef71edb…'`
  returns 0 rows; `notes` likewise). The Go server logged exactly two `action.failed` warnings in the run, at
  `00:27:49.434Z` and `00:28:05.147Z`. The asset tap began at `00:27:49.384Z`, with the reload about 40ms later; the
  note tap began at `00:28:05.084Z`, with the reload at `00:28:05.140Z`. Both warnings land in those windows.
- Reproduction: a raw socket that sends the headers and the first 20 bytes of a valid `create-asset` JSON body, then
  closes, makes the server log the same `action.failed` warning (422 `action_failed`), and no row is written. The same
  body sent in full returns `{"ok":true}` and writes the row. So when the browser aborts the upload on reload, the
  handler's `httpx.ReadBody` gets a truncated body. `WriteActionError` turns the decode error into a generic 422, and
  nothing is persisted. `detached()` only protects work that runs after the body has been read.

**Assessment.** This is a timing race in tests that do not wait for their own submit. Next server actions have the
same exposure: an aborted fetch whose body never fully arrived does not run the action. That is why the baseline
reported the same race class as failures. The rewrite is not deterministically worse. It is faster on most actions,
and the 4 baseline failures passed in every run here. But these three rows passed in the single baseline run and
failed once here, so strictly they are parity failures. One run per stack cannot tell whether the failure rate
differs. Making these rows pass reliably would need either a test change (waiting for the response, which is outside
this run's remit and would be a harness change) or product behaviour that survives a reload mid-upload. Next did not
offer the latter either.

**Minor observability gap found while diagnosing:** `action.failed` logs only the request id, with no error class. A
truncated body, a validation error and a database error cannot be told apart from the log.

**Likely files:** `tests/testerarmy/workflows.e2e.ts` (lines 117-119, 143-145, 179-180; the race lives here),
`web/src/domains/engagements/ui.tsx` (`ActionForm`), `web/src/domains/engagements/task-board.tsx` (`TaskStatusSelect`),
`internal/app/engagements/register.go` (`detached`), `internal/httpx/httpx.go` (`ReadBody`, `WriteActionError`
logging).

## Weakened or modified tests

`git diff main -- tests/ playwright.config.ts playwright.lightpanda.config.ts e2e.config.ts` is **identical to run 1**
(`git diff 1f99f95 -- …` is empty). It touches the same 13 files: harness/launch changes (`go-server.ts`,
`e2e.config.ts`, the Playwright configs), helper moves out of `src/` (`auth.ts`, `e2e-origin.ts`, `rate-limit.ts`,
`harness.vitest.ts`, `vitest.config.ts`), the seed port (`tests/testerarmy/support/seed.ts`), the SPA route discovery
in `tests/testerarmy/routes.e2e.ts`, the endpoint path the time zone test waits on in `tests/e2e/platform.spec.ts`,
and README text. Run 1 reviewed every hunk. I re-scanned the diff for `.skip`, `.only`, `fixme`, retries and
timeouts. The only added timeout is the `webServer` start timeout (`300_000`). No assertion was removed or loosened,
and retries stay at 0.

Go test changes since run 1 (`git diff 1f99f95 -- '*_test.go'`): only `internal/app/authcore/integration_test.go`.
Its cleanup is now scoped to rows the harness wrote, and the new `TestHarnessCleanupKeepsOtherPackagesRows` covers
that. It removes no assertion. The only product change is one line, `for key share`, in
`internal/jobs/dispatcher.go`.

## Known gaps (no baseline test covers them; carried from run 1)

- `internal/app/tooling TestMCPTrailingSlashRedirect` still skips (`/api/mcp/` returns a JSON 404, where Next sent a
  308 to `/api/mcp`).
- Go skips (9): `TestSymmetricEncryptRoundTripAndJS` (needs the removed `better-auth`), `TestEmbeddedMatchesDrizzleFolder`,
  `TestRunIsNoopOnDrizzleMigratedDatabase`, `TestRunFreshDatabaseThenNoop` (needs `TEST_MIGRATE_ADMIN_URL`; not rerun
  this time), `TestSMTPDeliveryLive`, `TestNotificationSMTPLive`, `TestMinIOPutGetDestroyLive`,
  `TestAzuritePutGetDownloadURLLive` and `TestMCPTrailingSlashRedirect`.

## Not done / not verified

- The baseline's 650 vitest cases cannot run because `src/` was removed. I did not check case by case that each has a
  Go or web port with equivalent assertions.
- Failure rates for cluster 1 are rough: 9 runs here, 1 full run plus 1 targeted rerun on baseline. No statistical
  comparison is possible.
- `TestRunFreshDatabaseThenNoop` (needs `TEST_MIGRATE_ADMIN_URL`), the live SMTP, MinIO and Azurite tests and the JS
  crypto cross-check were not run.
- `pnpm typecheck`, `pnpm lint` and `pnpm format` (beyond formatting this file) were not run.
- No email delivery (Mailpit) was exercised.
