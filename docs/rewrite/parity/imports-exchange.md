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

_Domain agent: record decisions, deviations and verification here._
