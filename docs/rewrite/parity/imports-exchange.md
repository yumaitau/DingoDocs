# Parity inventory: imports-exchange

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the domain-notes marker comment; keep your
checklist progress and notes BELOW it. (De-duplicated by hand: ownership.py
takes the notes from the FIRST occurrence of the marker, which is inside the
header it writes, so each regeneration nests one more skeleton copy. Fix
needed in the foundation-owned generator: match the marker on a line of
its own.)

- Go package: `internal/app/importsexchange`
- Web: `web/src/routes/importsexchange.tsx, web/src/domains/importsexchange/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/imports/:id` | `src/app/(app)/imports/[id]/page.tsx` |  |
| `/imports` | `src/app/(app)/imports/page.tsx` | Imports and exports |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/exports/organisation` | `src/app/api/exports/organisation/route.ts` |
| POST | `/api/v1/engagements/:id/imports` | `src/app/api/v1/engagements/[id]/imports/route.ts` |
| GET | `/api/v1/imports/:id` | `src/app/api/v1/imports/[id]/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/data-exchange.ts`
  - [x] `OrganisationImportState`
  - [x] `importOrganisationBundleAction`
  - [x] `previewScannerImportAction`
  - [x] `applyScannerImportAction`

## Services and libraries (exports)

- `src/lib/imports/adapters.ts`: `importAdapterNames`, `ImportAdapterName`, `maxScannerImportBytes`, `NormalizedImportItem`, `parseScannerImport`, `cleanHost`
- `src/lib/imports/diff.ts`: `ImportDiffItem`, `diffImports`
- `src/lib/imports/ingest-summary.ts`: `IngestSummaryItem`, `summariseScannerIngest`
- `src/server/services/data-exchange.ts`: `ExchangeActor`, `ExchangeScopeError`, `previewScannerImport`, `applyScannerImport`, `getImportPreview`, `ingestScannerImport`, `mediaTypeForImport`, `exportOrganisation`, `importOrganisationBundle`

## UI components

- `src/app/(app)/imports/organisation-import-form.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/exports/organisation/route.test.ts` (0 cases)
- `src/lib/imports/adapters.test.ts` (14 cases)
  - [x] normalizes ${adapter}
  - [x] rejects active XML entities
  - [x] maps the leading severity token and ignores parenthetical confidence
  - [x] reads ZAP JSON riskdesc and riskcode without dropping legacy risk
  - [x] unwraps CDATA before stripping XML tags
  - [x] normalizes nuclei JSONL hosts and keeps informational-safe severity mapping
  - [x] maps SARIF levels error/warning/note/none
  - [x] parses trivy misconfigurations alongside vulnerabilities
  - [x] treats bloodhound nodes as informational assets
  - [x] scans unclosed tags in linear time
  - [x] strips unclosed CDATA and tag openers in linear time
  - [x] matches tags case-insensitively without matching longer names
  - [x] parses OpenVAS port/protocol strings into the fingerprint
  - [x] keeps the same ZAP plugin on two sites distinct
- `src/lib/imports/diff.test.ts` (2 cases)
  - [x] compares fingerprint sets into added, removed, and unchanged
  - [x] returns empty buckets for identical sets
- `src/lib/imports/ingest-summary.test.ts` (1 cases)
  - [x] records draft-only language and duplicate counts
- `src/server/services/data-exchange-safety.integration.test.ts` (6 cases)
  - [x] treats a soft-deleted imported finding as a duplicate on re-import
  - [x] skips an identifier taken between two previews instead of aborting
  - [x] serialises concurrent applies of the same import run
  - [x] applies a large import in bulk, past the bind-parameter limit
  - [x] imports bundle findings as drafts and never overwrites reviewed work
  - [x] exports without secrets, private notes/comments, or soft-deleted rows
- `src/server/services/data-exchange.integration.test.ts` (5 cases)
  - [x] preserves, validates, previews, selectively applies, maps assets, and detects duplicates
  - [x] ingests scanner output as draft findings with a testing-journal note
  - [x] stages 10,000 accepted records and reuses source evidence for the same attempt
  - [x] exports required organisation domains and a migration-safe superset without storage locators
  - [x] uses PostgreSQL full-text search while enforcing publication and tenant restrictions

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/imports.e2e.ts` (3 tests)
  - [x] scanner ${adapter} uploads and previews normalized records
  - [x] selective import persists chosen finding and prevents duplicate import
  - [x] organisation ${mode} export downloads nonempty JSON

<!-- domain notes -->

## Notes and progress

Branch `rewrite/imports-exchange`. Go: `internal/app/importsexchange`
(+ `scanner/` sub-package). Web: `web/src/routes/importsexchange.tsx`,
`web/src/domains/importsexchange/`.

Ticks mean "implemented and exercised by a test or a manual request". The
generated checkboxes above are ticked only for items exercised by a Go test,
a web vitest or a real acceptance-suite run (see "Acceptance runs").
"Go test" = `go test ./internal/app/importsexchange/...` with
`TEST_DATABASE_URL` pointing at `dingodocs_importsexchange_e2e`.
"Manual" = the Go binary served the embedded SPA against the TS-seeded
`_e2e` database and a Playwright script replayed the steps of
`tests/testerarmy/imports.e2e.ts`, `tests/e2e/auth.spec.ts` (imports test)
and `tests/e2e/platform.spec.ts` (heading). Only `GET /api/app/session`
(auth-core, not on this branch) was stubbed in the browser; the session
cookie was minted with `internal/auth/session`.

### Scanner adapters (`scanner/adapters.go`, port of `src/lib/imports/*`)

- [x] All 21 adapters, in UI order: nmap, nessus, openvas, zap (JSON and XML
      `alertitem`), burp, nuclei (JSON / results / findings / JSONL), sarif,
      trivy (vulnerabilities + misconfigurations), grype, nikto, wpscan
      (interesting findings, top-level/version/plugin/theme vulns, refs),
      testssl, prowler (PASS/INFO skipped, remediation text), scoutsuite,
      bloodhound, plextrac/dradis/ghostwriter/sysreptor, csv (quotes, CRLF,
      blank rows), json. Go test + golden test.
- [x] Severity mapping uses the leading token only (`Medium (High)` →
      medium, `very high` → critical, numeric 0–4). Go test.
- [x] ZAP JSON reads `riskdesc`/`riskcode`/legacy `risk`; site `@name`/
      `@host`/`@port` are carried into each alert so one plugin on two sites
      stays distinct. Go test.
- [x] CDATA unwrapped before tag stripping; case-insensitive tag matching
      without matching longer names; linear-time scan of unclosed tags and
      CDATA (80k/100k hostile inputs < 1s). Go test.
- [x] `<!DOCTYPE`/`<!ENTITY` rejected; empty source; invalid UTF-8;
      > 10,000 records; "No supported X records were found". Go test.
- [x] `cleanHost` (scheme URLs, host:port, IPv6 bare/bracketed). Go test.
- [x] OpenVAS `443/tcp` → port 443, `general/tcp` → none. Go test.
- [x] Fingerprints = sha256 of `JSON.stringify([adapter, externalId ?? "",
      assetIdentifier ?? "", port ?? "", title.toLowerCase()])`.
- [x] **Byte parity with the TS adapters**: `scanner/testdata/golden.json`
      (52 cases: every fixture plus edge cases) is produced by running the
      real `src/lib/imports/adapters.ts` (`tools/adapter-golden.ts`); Go
      output must equal it item-for-item, including absent vs empty-string
      fields, numbers, references and fingerprints, and error messages.
      JavaScript semantics needed for this (ordered `JSON.parse`, `String()`,
      `Number()`, `trim`, `JSON.stringify`) live in `scanner/js.go`.
- [x] `diffImports`, `summariseScannerIngest`. Go test.
- [x] `maxScannerImportBytes` 2,000,000 (UI action: "Scanner import must be
      2 MB or smaller"; API: zod max on `content`).

### Services (`imports.go`, `exchange.go`, `evidence.go`)

- [x] previewScannerImport: engagement must exist in org (404
      ExchangeScopeError), actor engagement access, engagement writable
      (409 read-only); source stored as immutable **internal** evidence
      (allowDuplicate) with `evidence.scan` job + `evidence.uploaded` audit,
      in the same transaction as the run; duplicate = live finding with the
      same fingerprint or any finding (even soft-deleted) holding the
      `IMP-<fp[0:10]>` identifier; summary {total,new,duplicate,selected};
      `import.previewed` audit. Go test.
- [x] Retry idempotency: run id = uuidv5(JSON.stringify([org,user,
      serviceAccount,engagement,mode]), attemptId) (verified equal to the
      `uuid` package); same attempt returns the staged run and source
      evidence; a different source → "Import attempt already used for a
      different source"; concurrent staging loser re-reads the winner. Go test.
- [x] applyScannerImport: run locked `for update`, status must be
      `previewed` (else 404), engagement re-checked writable, selected ids
      must all be `create` items of the run (else 404); identifiers already
      taken (incl. soft-deleted / other preview) are skipped and marked
      duplicate; assets reused by identifier or created as `scanner_target`
      with provenance; findings inserted as **draft** with SLA due date and
      client retention (`findingScheduleDefaults` copy), cvss `toFixed(1)`,
      provenance {importRunId, adapter, externalId?, sourceEvidenceId,
      sourceSha256}; `on conflict do nothing`; finding_assets links; items
      updated in bulk; unselected creates set `selected=false`; run →
      applied with summary.selected; `import.applied` audit; domain event
      `import.applied` "Scanner import applied (N findings)" →
      `/engagements/<id>?view=findings` after commit. Go test (5,000-item
      bulk apply in ~0.4s, concurrent apply serialised, raced identifier
      skipped, soft-deleted duplicate, cross-tenant 404).
- [x] getImportPreview: org scoped, engagement access, items ordered by
      title, id. Go test.
- [x] ingestScannerImport: preview (mode ingest / ingest_without_apply) then,
      under the run lock, apply creates unless an `import.ingested` receipt
      exists; writes a `testing_journal` team note "Scanner ingest
      (<adapter>)" and a non-client-visible `testing` timeline entry, then the
      receipt audit; replays return the same note/timeline. Go test
      (two concurrent identical ingests return identical JSON).
- [x] exportOrganisation (both modes): Drizzle-shaped rows (camelCase keys in
      schema order, JS timestamps, numerics/dates as strings, jsonb raw) built
      by `rowJSON` from `tables_gen.go` (generated from `src/db/schema` +
      drizzle snapshot); `JSON.stringify(payload, null, 2)` reproduced;
      `sha256` checksum; evidence without storage locators; report versions
      without storage keys; SSO `clientSecretEncrypted` removed; soft-deleted
      rows and children of deleted parents dropped; migration adds notes
      (non-private), findingTemplates, members, contacts, engagement members,
      comments (non-private, live targets), finding versions/transitions,
      evidence links, report transitions/reviews, remediation updates,
      retests; `organisation.<mode>_exported` audit with counts. Go test +
      `TestRowJSONMatchesDrizzle` (opt-in `DRIZZLE_PARITY=1`, compares with
      real Drizzle selects via `tools/drizzle-rows.mts`; passed).
- [x] importOrganisationBundle: checksum check over JSON.stringify(rest);
      organisation id must equal active org; clients/engagements/templates/
      runbooks/risk matrices upserted (existing ids of this org reused,
      foreign ids remapped); findings imported as unpublished drafts, existing
      findings updated only in draft/in_progress/changes_requested with a
      `finding_versions` snapshot and optimistic version check, else counted
      in findingsSkipped; `finding.imported` / `finding.import_updated`
      audits; `organisation.imported` audit; `import.applied` event
      "Organisation bundle imported (N findings)" → `/imports`; evidence
      binaries counted and skipped. Go test + manual round trip.

### HTTP routes

- [x] `POST /api/v1/engagements/{id}/imports` — `apiWriteContext("imports:write",
      "finding:create", {engagementId})`; id uuid (400); JSON body capped at
      2×2,000,000+65,536 (413) or multipart (`file` | `content`, `adapter`,
      `attemptId`, `filename`, `mode`); zod-equivalent validation (400
      validation_error); no attributable owner → 500; `mode=preview` →
      201 `{data:{run,items,publication:"draft"},requestId}`; default
      `ingest` → 201 `{data:{run,items,applied,noteId,timelineId,
      publication,summary},requestId}`; requestId is the raw header or null.
      Go test (preview, ingest, multipart, 400/401/403/404/500, invalid_json,
      WWW-Authenticate).
- [x] `GET /api/v1/imports/{id}` — `apiReadContext("findings:read")`, tenant
      transaction, 200 `{data:{run,items},requestId}`; 400 / 404. Go test.
- [x] `POST /api/exports/organisation?mode=data|migration` —
      `requirePermission("organisation:export")`; any other mode = data;
      headers `content-type: application/json`, `content-disposition:
      attachment; filename="dingodocs-<mode>-<orgId>.json"`,
      `x-content-sha256`, `cache-control: private, no-store`. Port of
      `route.test.ts`: denied for client_user, client_administrator,
      read_only, consultant, reviewer, engagement_manager (403, export not
      run), allowed for organisation_owner/administrator. Go test + manual.
- [n/a] `GET /api/exports/audit` is owned by **platform** in OWNERSHIP.md,
      not ported here.

### Server actions → `/api/app/importsexchange/*`

- [x] `GET  /imports` page data: engagements visible to the actor (ordered
      by name), adapter list, `canExport` (internal context; clients 403).
      Go test.
- [x] `GET  /imports/{id}` page data `{run, items}`; 404 for unknown runs.
      Go test.
- [x] `POST /preview-scanner-import` (multipart engagementId, adapter,
      attemptId, file) = previewScannerImportAction:
      `requirePermission("finding:create", {engagementId})`, 2 MB cap, media
      type derived from the bytes, `{ok:true, redirect:"/imports/<runId>"}`;
      parse errors → 422 action_failed with the adapter message. Go test.
- [x] `POST /imports/{id}/apply` (`{itemIds: string|string[]}`) =
      applyScannerImportAction: internal context, getImportPreview, then
      `requirePermission("finding:create", {engagementId})`. Go test.
- [x] `POST /import-organisation-bundle` (multipart `file`) =
      importOrganisationBundleAction: always 200 with
      `data: {message}` or `data: {error}` (userFacingError, fallback
      "Organisation import failed"). Go test.
- [x] CSRF: App routes require Origin + `X-DingoDocs-Action` (403 without).
      Manual.

### Pages

- [x] `/imports`: heading "Imports and exports" + description; "Scanner
      import" section text; labels "Engagement" (placeholder option "Select
      engagement", options "<reference> · <name>"), "Source format" (options
      upper-case), "Scanner file" (same `accept`); button "Validate and
      preview"; "Organisation exports" with native form POSTs "Download data
      export" / "Download migration export" (only with organisation:export);
      "Organisation import" section + form (label "Organisation export JSON",
      button "Import organisation bundle"/"Importing…", status/alert
      message). Web vitest + manual (auth.spec + platform.spec assertions).
- [x] `/imports/:id`: heading "Import preview · <ADAPTER>", description
      "<file> · SHA-256 <sha>", breadcrumbs Imports › Preview, "<n> records",
      "<new> new · <dup> duplicates", "Import selected" only while previewed,
      checkboxes `name=itemIds` with aria-label "Import <title>", disabled for
      duplicates or applied runs, "<asset|No asset> · <severity> · <action>";
      unknown run → NotFound page. Web vitest + manual.
- [x] Tester Army `imports.e2e.ts`: first replayed manually; now run for
      real (see "Acceptance runs").

### Review fixes (adversarial review, round 2)

Each fix has a Go test that fails without it (checked by reverting the fix
where noted).

- [x] **Client abort no longer rolls back writes.** Every mutating route runs
      `detached` (`context.WithoutCancel`): `POST /api/v1/engagements/{id}/imports`,
      `POST /api/exports/organisation`, and the preview, apply and bundle-import
      actions. Next keeps server actions and route handlers running after the
      browser drops the fetch, so the selective-import test (which navigates
      right after "Import selected") committed in TS. Go test
      `TestClientAbortDoesNotRollBackApplyOrIngest` cancels the request
      context once the body is read, and fails without `detached`;
      `TestDetachedIgnoresClientCancellation`. Reads (`GET`) still honour
      cancellation.
- [x] **Storage fails closed.** `storage()` mirrors `src/lib/storage/index.ts`:
      `d.Storage` (integrations-ops) when installed. Otherwise
      `STORAGE_PROVIDER` local (or unset) uses the local provider,
      s3/minio/r2/azure/azure-blob fail with "Storage provider X is not
      available", and anything else fails with "Unknown storage provider X".
      Nothing is diverted to `LOCAL_STORAGE_ROOT`. The provider is resolved
      before validation, like the default argument of `uploadEvidenceWith`.
      Go test `TestStorageFallbackFailsClosedForRemoteProviders` (no evidence
      row written).
- [x] **Evidence port.** `uploadSource` delegates to the findings
      `Evidence.UploadWith` port (structural interface, as documented in
      rewrite/findings `port.go`) when installed: internal classification,
      allowDuplicate, canViewRestricted, onStored in the evidence
      transaction. The local copy remains only as the fallback while the port
      is nil (TODO(findings): delete at integration). A missing engagement
      in the fallback is now a plain `Error` (500, the TS
      `EvidenceScopeError` is unmapped by `apiError`) instead of 404. Go test
      `TestSourceUploadUsesEvidencePortWhenInstalled`.
- [x] **Ingest note/timeline access check.** The fallback now runs
      `requireEngagement` exactly as `engagement-workspace.ts` does:
      `assertEngagementAccess(actor.userId)`, which for a service-account key
      is the key creator, then the engagement must exist (404
      `WorkspaceScopeError`) and be writable (409), all inside the ingest
      transaction, so a refusal rolls back the applied findings. Go tests
      `TestServiceAccountIngestRechecksKeyCreatorAccess` (404 + rollback,
      then 201 once the creator is a member; fails without the fix) and
      `TestNoteFallbackRechecksWritableEngagement`.
- [x] **Schedule defaults via the Findings port.** `scheduleDefaults` calls
      `Findings.ScheduleDefaults` per distinct severity on the apply
      transaction (`Q(ctx)`) when the port is installed, else a cited local
      copy of `finding-schedule.ts`. `positiveDays` is now JS
      `Number()` (`scanner.ToNumber`): `" 30 "`, `[30]`, `"0x1e"` give 30
      days, `"30abc"` none. Go tests `TestApplyUsesFindingsSchedulePort`,
      `TestLocalScheduleDefaultsFollowJavaScriptNumber` (client SLA beats the
      org row), `TestPositiveDaysIsJavaScriptNumber`. Note: the findings
      branch's own `positiveDays` uses `ParseFloat` and has the same
      divergence for `[30]` and `"0x1e"`. Not fixed here (findings owns it);
      reported.
- [x] **Multipart edges** (`request.go`). The route uses an undici
      `Response.formData()` port: missing or wrong boundary and garbage
      bodies give a plain `TypeError` (500 `internal_error`, as in TS);
      `filename=""` is a File whose name falls back to the `filename` field;
      names keep directories (`dir/scan.csv` stored as `dir-scan.csv`);
      quoted values are not unescaped (`%0A`/`%0D`/`%22` decoded); `filename*`
      wins. Server actions use busboy semantics (directories stripped,
      `filename=""` is a field, `application/octet-stream` parts are files).
      Go tests `TestMultipartEdgeCasesMatchUndici`, `TestParseFormDataFlavours`.
- [x] **JSON BOM.** The imports route decodes like `jsonWithLimit` (fatal
      UTF-8 TextDecoder drops a leading BOM, then `JSON.parse`). Fixed
      locally (`decodeJSONBody`). `httpx.DecodeJSON` (foundation) still
      rejects a BOM for other routes; reported. Go test
      `TestJSONBodyWithBOMIsAccepted`.
- [x] **Bundle import wording and dates.** Values bound to integer columns
      (`progress`, `version`) that Postgres rejected in TS (fractional, NaN,
      `1e+21`, out of int32) now surface as database errors, so
      `userFacingError` shows "Organisation import failed" like TS.
      `retainUntil` uses a port of V8's date parser (`jsdate.go`: ES5 ISO
      and the legacy grammar, zone-less date-times in the server's local
      zone with V8's DST choice, date-only ISO as UTC). Invalid dates give
      "Invalid time value"; years outside 1..9999 give a database error. Go
      tests `TestJSDateParseMatchesV8` (115 inputs × 4 time zones from real
      Node, `tools/jsdate-golden.mjs`) and `TestBundleImportErrorWordingAndDates`.
- [x] **JSON.parse messages.** `scanner.ParseJSON` reports V8's SyntaxError
      messages (position, line and column in UTF-16 units, "Unexpected
      token 'x', ..."... context ellipses, "Expected ',' or '}' after
      property value", ...). Go test `TestParseJSONMatchesV8` (71 inputs from
      real Node, `tools/jsonparse-golden.mjs`; lone surrogates excepted
      because Go strings cannot hold them).
- [x] **zod 4 details.** Validation issues are now zod 4 issue objects with
      zod's key order and extra fields (`expected`, `values`, `origin`,
      `minimum`/`maximum`, `inclusive`, `format`, `pattern`) and messages,
      including `received File`/`received undefined`. Go test
      `TestScannerImportValidationMatchesZod` compares with output captured
      from zod 4.6.7 (JSON-equal and same key order; `httpx.WriteJSON`
      escapes `<`/`>` as `\u003c`, which clients decode identically).
- [x] **SPA attempt id lifecycle.** A web vitest checks that a failed preview
      keeps the same `attemptId` (retry reuses the run) and a successful one
      rotates it on the next form, matching `randomUUID()` per server render.
- [x] **Unported global-search case**: ported by platform as
      `internal/app/platform/gaps_integration_test.go`
      `TestGlobalSearchRulesWithPostgres` / "full-text search enforces
      publication and tenant restrictions" (same fixtures and assertions as
      the TS case). Ran it on the merged tree: PASS.

### Acceptance runs (2026-12-11)

Run against `bin/dingodocs serve` built from a **throwaway, uncommitted**
local merge in `/tmp/ie_integ`: this branch +
`rewrite/{platform,auth-core,findings,engagements,portal,reports,tooling,integrations-ops,auth-federation}`
(go.mod union + `go mod tidy`, web/package.json union), with tooling's real
runner (`scripts/run-testerarmy-tests.mjs`: builds the SPA + binary,
migrates, seeds, `seed-testerarmy`) and disposable `_e2e` databases on
`dingodocs-rewrite-pg`. The merge tree and databases were deleted afterwards.

- [x] Tester Army `imports.e2e.ts`: **24/24 desktop + 24/24 mobile** (all 21
      scanner previews, selective import + duplicate prevention, both
      exports). Run twice.
- [x] Tester Army `screens.e2e.ts` 72/72 per target (incl. `/imports`
      heading and the client redirect), `routes.e2e.ts` passed (incl.
      `/imports/[id]`), `shell.e2e.ts` 5/6 per target: "Imports & Exports"
      navigation passed; the failure is "portal sign-out revokes its own
      fresh session" (expects `/sign-in`, gets `/sign-in?next=%2Fportal`:
      auth-core/portal, not this domain).
- [x] Playwright `tests/e2e/auth.spec.ts` "scanner exchange workspace
      exposes staged imports and checksummed exports" and
      `tests/e2e/platform.spec.ts` "owner can reach every workspace" (incl.
      `/imports`): 2/2 passed (chromium).
- Server log during those runs: the only 500-level `api.error` lines were
  `context canceled` on GET reads (`/api/app/session`,
  `/api/app/platform/dashboard`, `/api/app/importsexchange/imports/{id}`)
  aborted by navigation. They are harmless, but noisy: the foundation's
  `WriteError` logs a cancelled read as an error.

### Gaps / deviations (not done or not verified)

- The acceptance runs above were on a local throwaway merge, not the real
  integrated branch. Re-run `pnpm test:e2e:army` and `pnpm test:e2e` after
  integration. Only the suites listed were run (not the full Tester Army or
  Playwright suites).
- TODO(findings): delete the local `uploadEvidenceWith` copy and the local
  schedule copy once the findings ports are installed on the integrated
  branch (the delegation is already in place and tested with fakes, not with
  the real findings implementation).
- TODO(integrations-ops): the local storage fallback stays until
  `integrationsops.Provide` installs `d.Storage`.
- TODO(engagements): drop the note/timeline fallback once
  `EngagementWorkspace` is installed.
- Foundation follow-ups (not edited here; foundation-owned):
  `httpx.DecodeJSON` rejects a UTF-8 BOM; `httpx.WriteError` logs cancelled
  requests as `api.error`; `tools/rewrite/ownership.py` takes the notes
  from the first occurrence of the marker, and its own generated header
  quotes the marker, so every regeneration nests one more skeleton copy
  (platform, findings, portal, auth-core, reports and integrations-ops
  parity files already show it). This file was de-duplicated by hand; it
  will nest again on the next regeneration until the generator matches the
  marker on a line of its own.
- Lone UTF-16 surrogates in bundle JSON decode to U+FFFD (Go strings), where
  JS keeps them.
- `/api/exports/audit` is owned by platform (ported there).
- MCP tools `ingest_scanner_results` / `preview_scanner_import` are owned by
  tooling (its MCP client calls `POST /api/v1/engagements/{id}/imports`).
- "Batch apply (existing Go job)": neither `internal/jobs` nor the TS code
  has an import job type (apply is synchronous and set-based in both).
  Covered by the 5,000-item bulk apply test.
