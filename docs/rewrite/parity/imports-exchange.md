# Parity inventory: imports-exchange

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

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
  - [ ] `OrganisationImportState`
  - [ ] `importOrganisationBundleAction`
  - [ ] `previewScannerImportAction`
  - [ ] `applyScannerImportAction`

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
  - [ ] normalizes ${adapter}
  - [ ] rejects active XML entities
  - [ ] maps the leading severity token and ignores parenthetical confidence
  - [ ] reads ZAP JSON riskdesc and riskcode without dropping legacy risk
  - [ ] unwraps CDATA before stripping XML tags
  - [ ] normalizes nuclei JSONL hosts and keeps informational-safe severity mapping
  - [ ] maps SARIF levels error/warning/note/none
  - [ ] parses trivy misconfigurations alongside vulnerabilities
  - [ ] treats bloodhound nodes as informational assets
  - [ ] scans unclosed tags in linear time
  - [ ] strips unclosed CDATA and tag openers in linear time
  - [ ] matches tags case-insensitively without matching longer names
  - [ ] parses OpenVAS port/protocol strings into the fingerprint
  - [ ] keeps the same ZAP plugin on two sites distinct
- `src/lib/imports/diff.test.ts` (2 cases)
  - [ ] compares fingerprint sets into added, removed, and unchanged
  - [ ] returns empty buckets for identical sets
- `src/lib/imports/ingest-summary.test.ts` (1 cases)
  - [ ] records draft-only language and duplicate counts
- `src/server/services/data-exchange-safety.integration.test.ts` (6 cases)
  - [ ] treats a soft-deleted imported finding as a duplicate on re-import
  - [ ] skips an identifier taken between two previews instead of aborting
  - [ ] serialises concurrent applies of the same import run
  - [ ] applies a large import in bulk, past the bind-parameter limit
  - [ ] imports bundle findings as drafts and never overwrites reviewed work
  - [ ] exports without secrets, private notes/comments, or soft-deleted rows
- `src/server/services/data-exchange.integration.test.ts` (5 cases)
  - [ ] preserves, validates, previews, selectively applies, maps assets, and detects duplicates
  - [ ] ingests scanner output as draft findings with a testing-journal note
  - [ ] stages 10,000 accepted records and reuses source evidence for the same attempt
  - [ ] exports required organisation domains and a migration-safe superset without storage locators
  - [ ] uses PostgreSQL full-text search while enforcing publication and tenant restrictions

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/imports.e2e.ts` (3 tests)
  - [ ] scanner ${adapter} uploads and previews normalized records
  - [ ] selective import persists chosen finding and prevents duplicate import
  - [ ] organisation ${mode} export downloads nonempty JSON

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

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
  - [ ] `OrganisationImportState`
  - [ ] `importOrganisationBundleAction`
  - [ ] `previewScannerImportAction`
  - [ ] `applyScannerImportAction`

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
  - [ ] normalizes ${adapter}
  - [ ] rejects active XML entities
  - [ ] maps the leading severity token and ignores parenthetical confidence
  - [ ] reads ZAP JSON riskdesc and riskcode without dropping legacy risk
  - [ ] unwraps CDATA before stripping XML tags
  - [ ] normalizes nuclei JSONL hosts and keeps informational-safe severity mapping
  - [ ] maps SARIF levels error/warning/note/none
  - [ ] parses trivy misconfigurations alongside vulnerabilities
  - [ ] treats bloodhound nodes as informational assets
  - [ ] scans unclosed tags in linear time
  - [ ] strips unclosed CDATA and tag openers in linear time
  - [ ] matches tags case-insensitively without matching longer names
  - [ ] parses OpenVAS port/protocol strings into the fingerprint
  - [ ] keeps the same ZAP plugin on two sites distinct
- `src/lib/imports/diff.test.ts` (2 cases)
  - [ ] compares fingerprint sets into added, removed, and unchanged
  - [ ] returns empty buckets for identical sets
- `src/lib/imports/ingest-summary.test.ts` (1 cases)
  - [ ] records draft-only language and duplicate counts
- `src/server/services/data-exchange-safety.integration.test.ts` (6 cases)
  - [ ] treats a soft-deleted imported finding as a duplicate on re-import
  - [ ] skips an identifier taken between two previews instead of aborting
  - [ ] serialises concurrent applies of the same import run
  - [ ] applies a large import in bulk, past the bind-parameter limit
  - [ ] imports bundle findings as drafts and never overwrites reviewed work
  - [ ] exports without secrets, private notes/comments, or soft-deleted rows
- `src/server/services/data-exchange.integration.test.ts` (5 cases)
  - [ ] preserves, validates, previews, selectively applies, maps assets, and detects duplicates
  - [ ] ingests scanner output as draft findings with a testing-journal note
  - [ ] stages 10,000 accepted records and reuses source evidence for the same attempt
  - [ ] exports required organisation domains and a migration-safe superset without storage locators
  - [ ] uses PostgreSQL full-text search while enforcing publication and tenant restrictions

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/imports.e2e.ts` (3 tests)
  - [ ] scanner ${adapter} uploads and previews normalized records
  - [ ] selective import persists chosen finding and prevents duplicate import
  - [ ] organisation ${mode} export downloads nonempty JSON

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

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
  - [ ] `OrganisationImportState`
  - [ ] `importOrganisationBundleAction`
  - [ ] `previewScannerImportAction`
  - [ ] `applyScannerImportAction`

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
  - [ ] normalizes ${adapter}
  - [ ] rejects active XML entities
  - [ ] maps the leading severity token and ignores parenthetical confidence
  - [ ] reads ZAP JSON riskdesc and riskcode without dropping legacy risk
  - [ ] unwraps CDATA before stripping XML tags
  - [ ] normalizes nuclei JSONL hosts and keeps informational-safe severity mapping
  - [ ] maps SARIF levels error/warning/note/none
  - [ ] parses trivy misconfigurations alongside vulnerabilities
  - [ ] treats bloodhound nodes as informational assets
  - [ ] scans unclosed tags in linear time
  - [ ] strips unclosed CDATA and tag openers in linear time
  - [ ] matches tags case-insensitively without matching longer names
  - [ ] parses OpenVAS port/protocol strings into the fingerprint
  - [ ] keeps the same ZAP plugin on two sites distinct
- `src/lib/imports/diff.test.ts` (2 cases)
  - [ ] compares fingerprint sets into added, removed, and unchanged
  - [ ] returns empty buckets for identical sets
- `src/lib/imports/ingest-summary.test.ts` (1 cases)
  - [ ] records draft-only language and duplicate counts
- `src/server/services/data-exchange-safety.integration.test.ts` (6 cases)
  - [ ] treats a soft-deleted imported finding as a duplicate on re-import
  - [ ] skips an identifier taken between two previews instead of aborting
  - [ ] serialises concurrent applies of the same import run
  - [ ] applies a large import in bulk, past the bind-parameter limit
  - [ ] imports bundle findings as drafts and never overwrites reviewed work
  - [ ] exports without secrets, private notes/comments, or soft-deleted rows
- `src/server/services/data-exchange.integration.test.ts` (5 cases)
  - [ ] preserves, validates, previews, selectively applies, maps assets, and detects duplicates
  - [ ] ingests scanner output as draft findings with a testing-journal note
  - [ ] stages 10,000 accepted records and reuses source evidence for the same attempt
  - [ ] exports required organisation domains and a migration-safe superset without storage locators
  - [ ] uses PostgreSQL full-text search while enforcing publication and tenant restrictions

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/imports.e2e.ts` (3 tests)
  - [ ] scanner ${adapter} uploads and previews normalized records
  - [ ] selective import persists chosen finding and prevents duplicate import
  - [ ] organisation ${mode} export downloads nonempty JSON

<!-- domain notes -->

## Notes and progress

Branch `rewrite/imports-exchange`. Go: `internal/app/importsexchange`
(+ `scanner/` sub-package). Web: `web/src/routes/importsexchange.tsx`,
`web/src/domains/importsexchange/`.

Ticks mean "implemented and exercised by a test or a manual request".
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
- [x] Tester Army `imports.e2e.ts` steps replayed manually in Chromium
      against the Go server: all 21 "scanner X uploads and previews" cases,
      "selective import persists chosen finding and prevents duplicate
      import" (preview → uncheck → apply → re-preview shows the marker
      disabled, exactly one disabled checkbox), and both "organisation X
      export downloads nonempty JSON". The suite itself was **not** run via
      `pnpm test:e2e:army` (see gaps).

### Gaps / deviations (not done or not verified)

- The real acceptance suites (`tests/testerarmy/imports.e2e.ts`, the
  imports test in `tests/e2e/auth.spec.ts`, `/imports` in
  `platform.spec.ts`, `screens.e2e.ts`, `routes.e2e.ts`) were not run: they
  need auth-core sign-in, `/api/app/session`, the platform shells and the
  tooling e2e wiring, none of which are on this branch. The selective-import
  test also opens `/engagements/<id>?view=findings` (engagements/findings).
- TODO(findings): scanner sources are stored by a local copy of
  `uploadEvidenceWith` (`evidence.go`) because the `app.Evidence` port has
  no `onStored` hook (the run must commit with the evidence row). Replace
  with an `UploadWith` port method at integration.
- TODO(integrations-ops): when `d.Storage` is nil a local provider writes to
  `LOCAL_STORAGE_ROOT` with the same key layout; S3/Azure need the real
  provider.
- TODO(engagements): `createWorkspaceNote`/`createTimelineEntry` use the
  `EngagementWorkspace` port when installed, else a faithful local insert +
  audit (access already checked by the import path).
- TODO(findings): `findingScheduleDefaults` is a local copy run inside the
  apply transaction (the port method takes no transaction).
- "Batch apply (existing Go job)": no import job type exists in
  `internal/jobs` or the TS code (apply is synchronous and set-based in
  both); nothing to port. Bulk apply is covered by the 5,000-item test.
- MCP tools `ingest_scanner_results` / `preview_scanner_import` are owned by
  tooling; they can call the same service. `/api/openapi` (platform) still
  lists the imports routes unchanged.
- Validation `details` follow zod 4 messages approximately; tests only check
  codes and status.
- Untyped JavaScript TypeErrors in the TS bundle import (e.g. malformed
  rows) map to user-facing messages that may differ in wording.
