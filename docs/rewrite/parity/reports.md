# Parity inventory: reports

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/reports`
- Web: `web/src/routes/reports.tsx, web/src/domains/reports/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/reports/:id/edit` | `src/app/(app)/reports/[id]/edit/page.tsx` |  |
| `/reports/:id` | `src/app/(app)/reports/[id]/page.tsx` |  |
| `/reports` | `src/app/(app)/reports/page.tsx` | Reports |
| `/templates/:id` | `src/app/(app)/templates/[id]/page.tsx` |  |
| `/templates/new` | `src/app/(app)/templates/new/page.tsx` | Create report template |
| `/templates` | `src/app/(app)/templates/page.tsx` | Templates |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/v1/reports/:id/export` | `src/app/api/v1/reports/[id]/export/route.ts` |
| POST | `/api/v1/reports/:id/exports/:format` | `src/app/api/v1/reports/[id]/exports/[format]/route.ts` |
| GET | `/api/v1/reports/:id/preview` | `src/app/api/v1/reports/[id]/preview/route.ts` |
| POST | `/api/v1/reports/:id/transition` | `src/app/api/v1/reports/[id]/transition/route.ts` |
| GET, POST | `/api/v1/reports` | `src/app/api/v1/reports/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/reports.ts`
  - [ ] `createReportTemplateAction`
  - [ ] `reviseReportTemplateAction`
  - [ ] `createReportAction`
  - [ ] `refreshReportFindingsAction`
  - [ ] `transitionReportAction`
  - [ ] `queueReportGenerationAction`
  - [ ] `createReportRevisionAction`
  - [ ] `saveReportDraftAction`

## Services and libraries (exports)

- `src/lib/reports/branding.ts`: `safeLogoDataUri`, `logoBytes`
- `src/lib/reports/disclosure-templates.ts`: `cveAdvisoryTemplate`, `pocExploitTemplate`
- `src/lib/reports/document-blocks.ts`: `DocumentBlock`, `findingFieldBlocks`, `buildReportBlocks`, `blocksForSection`, `severityChartRows`, `riskMatrixTable`
- `src/lib/reports/layout.ts`: `sectionTypes`, `MAX_LAYOUT_LENGTH`, `MAX_IMAGE_LENGTH`, `safeReportImage`, `examSchema`, `parseReportSections`, `osaiFileStem`, `osaiReadiness`
- `src/lib/reports/model-layout.ts`: `layoutFromReport`
- `src/lib/reports/office-zip.ts`: `ZipEntry`, `createStoredZip`
- `src/lib/reports/osai-template.ts`: `OSAI_GUIDE_URL`, `osaiReportTemplate`
- `src/lib/reports/professional-template.ts`: `DEFAULT_PENTEST_GLOSSARY`, `DEFAULT_SEVERITY_RATINGS`, `DEFAULT_CONFIDENTIALITY_NOTICE`, `DEFAULT_METHODOLOGY`, `professionalPentestTemplate`
- `src/lib/reports/redact.ts`: `redactReportText`, `parseRedactionTerms`
- `src/lib/reports/transition-permission.ts`: `reportTransitionPermission`
- `src/server/services/fixtures/starter-report.golden.txt`
- `src/server/services/report-client-view.ts`: `reportableFindingStatuses`, `defaultExecutiveSummary`, `filterClientReportModel`, `presentClientReport`
- `src/server/services/report-diff.ts`: `ReportVersionDiff`, `diffReportVersions`
- `src/server/services/report-renderers.ts`: `ReportFindingModel`, `ReportDocumentModel`, `reportMediaTypes`, `renderReport`, `renderReportHtml`, `renderReportMarkdown`
- `src/server/services/reports.ts`: `ReportKind`, `ReportActor`, `ReportStatus`, `ReportScopeError`, `validateReportTemplate`, `createReportTemplate`, `reviseReportTemplate`, `createReport`, `saveReportDraft`, `createReportRevision`, `transitionReport`, `queueReportGeneration`, `generateReportJob`, `getReportWorkspace`, `getReportExport`, `refreshReportFindings`, `reportFormats`, `reportStatuses`, `diffReportVersions`

## UI components

- `src/components/reports/layout-editor.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/reports/branding.test.ts` (1 cases)
  - [ ] accepts compact PNG data URIs and rejects remote URLs
- `src/lib/reports/disclosure-templates.test.ts` (3 cases)
  - [ ] passes the server
  - [ ] does not pull engagement findings into a standalone write-up
  - [ ] advisory covers the fields a CNA needs for a CVE record
- `src/lib/reports/layout.test.ts` (3 cases)
  - [ ] includes both chains, one shared controller, standalone host and an appendix
  - [ ] uses the required filename without allowing path or header injection
  - [ ] rejects remote images, executable markup, oversized images and unknown blocks
- `src/lib/reports/professional-template.test.ts` (1 cases)
  - [ ] covers the sections a client-ready penetration test report needs
- `src/lib/reports/redact.test.ts` (3 cases)
  - [ ] replaces case-insensitive whole phrases
  - [ ] does not redact partial word matches
  - [ ] parses comma-separated terms
- `src/server/services/report-client-view.test.ts` (5 cases)
  - [ ] drops draft identifiers that are not in the allow-set
  - [ ] keeps a published identifier that is in the allow-set
  - [ ] drops restricted and internal evidence
  - [ ] keeps client_visible evidence whose sha256 is allowed
  - [ ] recomputes severityCounts and recommendations from kept findings only
- `src/server/services/report-diff.test.ts` (1 cases)
  - [ ] reports added, removed, changed findings and section titles
- `src/server/services/report-renderers.test.ts` (4 cases)
  - [ ] matches the representative starter-template golden Markdown
  - [ ] uses one model for safe HTML, JSON, PDF, and DOCX output
  - [ ] keeps commands literal and embeds screenshots in exam exports
  - [ ] renders a white-label pentest report without product branding
- `src/server/services/reports.integration.test.ts` (8 cases)
  - [ ] checks caption permissions before reading the selected evidence
  - [ ] versions templates and snapshots the complete live-preview model
  - [ ] generates and stores all formats through the background-job handler
  - [ ] enforces review separation, publication, immutability, and revisions
  - [ ] saves authored drafts, rejects stale or inaccessible edits, and invalidates exports
  - [ ] audits export/download history and rejects cross-tenant records
  - [ ] freezes every report mutation once the engagement is archived
  - [ ] keeps client redactions and updates only generated summaries across refresh and revision

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/report-builder.spec.ts` (2 tests)
  - [ ] visual templates persist reordered code and screenshots and can be reused in a report
  - [ ] OSAI starter supplies target structure and candidate identity
- `tests/testerarmy/reports.e2e.ts` (3 tests)
  - [ ] template ${starter} starter persists and opens a copy
  - [ ] report editor adds every palette block, edits all types, reorders, duplicates, deletes, undoes and saves
  - [ ] template becomes independent report draft and generates all seven download formats

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/reports`
- Web: `web/src/routes/reports.tsx, web/src/domains/reports/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/reports/:id/edit` | `src/app/(app)/reports/[id]/edit/page.tsx` |  |
| `/reports/:id` | `src/app/(app)/reports/[id]/page.tsx` |  |
| `/reports` | `src/app/(app)/reports/page.tsx` | Reports |
| `/templates/:id` | `src/app/(app)/templates/[id]/page.tsx` |  |
| `/templates/new` | `src/app/(app)/templates/new/page.tsx` | Create report template |
| `/templates` | `src/app/(app)/templates/page.tsx` | Templates |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/v1/reports/:id/export` | `src/app/api/v1/reports/[id]/export/route.ts` |
| POST | `/api/v1/reports/:id/exports/:format` | `src/app/api/v1/reports/[id]/exports/[format]/route.ts` |
| GET | `/api/v1/reports/:id/preview` | `src/app/api/v1/reports/[id]/preview/route.ts` |
| POST | `/api/v1/reports/:id/transition` | `src/app/api/v1/reports/[id]/transition/route.ts` |
| GET, POST | `/api/v1/reports` | `src/app/api/v1/reports/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/reports.ts`
  - [ ] `createReportTemplateAction`
  - [ ] `reviseReportTemplateAction`
  - [ ] `createReportAction`
  - [ ] `refreshReportFindingsAction`
  - [ ] `transitionReportAction`
  - [ ] `queueReportGenerationAction`
  - [ ] `createReportRevisionAction`
  - [ ] `saveReportDraftAction`

## Services and libraries (exports)

- `src/lib/reports/branding.ts`: `safeLogoDataUri`, `logoBytes`
- `src/lib/reports/disclosure-templates.ts`: `cveAdvisoryTemplate`, `pocExploitTemplate`
- `src/lib/reports/document-blocks.ts`: `DocumentBlock`, `findingFieldBlocks`, `buildReportBlocks`, `blocksForSection`, `severityChartRows`, `riskMatrixTable`
- `src/lib/reports/layout.ts`: `sectionTypes`, `MAX_LAYOUT_LENGTH`, `MAX_IMAGE_LENGTH`, `safeReportImage`, `examSchema`, `parseReportSections`, `osaiFileStem`, `osaiReadiness`
- `src/lib/reports/model-layout.ts`: `layoutFromReport`
- `src/lib/reports/office-zip.ts`: `ZipEntry`, `createStoredZip`
- `src/lib/reports/osai-template.ts`: `OSAI_GUIDE_URL`, `osaiReportTemplate`
- `src/lib/reports/professional-template.ts`: `DEFAULT_PENTEST_GLOSSARY`, `DEFAULT_SEVERITY_RATINGS`, `DEFAULT_CONFIDENTIALITY_NOTICE`, `DEFAULT_METHODOLOGY`, `professionalPentestTemplate`
- `src/lib/reports/redact.ts`: `redactReportText`, `parseRedactionTerms`
- `src/lib/reports/transition-permission.ts`: `reportTransitionPermission`
- `src/server/services/fixtures/starter-report.golden.txt`
- `src/server/services/report-client-view.ts`: `reportableFindingStatuses`, `defaultExecutiveSummary`, `filterClientReportModel`, `presentClientReport`
- `src/server/services/report-diff.ts`: `ReportVersionDiff`, `diffReportVersions`
- `src/server/services/report-renderers.ts`: `ReportFindingModel`, `ReportDocumentModel`, `reportMediaTypes`, `renderReport`, `renderReportHtml`, `renderReportMarkdown`
- `src/server/services/reports.ts`: `ReportKind`, `ReportActor`, `ReportStatus`, `ReportScopeError`, `validateReportTemplate`, `createReportTemplate`, `reviseReportTemplate`, `createReport`, `saveReportDraft`, `createReportRevision`, `transitionReport`, `queueReportGeneration`, `generateReportJob`, `getReportWorkspace`, `getReportExport`, `refreshReportFindings`, `reportFormats`, `reportStatuses`, `diffReportVersions`

## UI components

- `src/components/reports/layout-editor.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/reports/branding.test.ts` (1 cases)
  - [ ] accepts compact PNG data URIs and rejects remote URLs
- `src/lib/reports/disclosure-templates.test.ts` (3 cases)
  - [ ] passes the server
  - [ ] does not pull engagement findings into a standalone write-up
  - [ ] advisory covers the fields a CNA needs for a CVE record
- `src/lib/reports/layout.test.ts` (3 cases)
  - [ ] includes both chains, one shared controller, standalone host and an appendix
  - [ ] uses the required filename without allowing path or header injection
  - [ ] rejects remote images, executable markup, oversized images and unknown blocks
- `src/lib/reports/professional-template.test.ts` (1 cases)
  - [ ] covers the sections a client-ready penetration test report needs
- `src/lib/reports/redact.test.ts` (3 cases)
  - [ ] replaces case-insensitive whole phrases
  - [ ] does not redact partial word matches
  - [ ] parses comma-separated terms
- `src/server/services/report-client-view.test.ts` (5 cases)
  - [ ] drops draft identifiers that are not in the allow-set
  - [ ] keeps a published identifier that is in the allow-set
  - [ ] drops restricted and internal evidence
  - [ ] keeps client_visible evidence whose sha256 is allowed
  - [ ] recomputes severityCounts and recommendations from kept findings only
- `src/server/services/report-diff.test.ts` (1 cases)
  - [ ] reports added, removed, changed findings and section titles
- `src/server/services/report-renderers.test.ts` (4 cases)
  - [ ] matches the representative starter-template golden Markdown
  - [ ] uses one model for safe HTML, JSON, PDF, and DOCX output
  - [ ] keeps commands literal and embeds screenshots in exam exports
  - [ ] renders a white-label pentest report without product branding
- `src/server/services/reports.integration.test.ts` (8 cases)
  - [ ] checks caption permissions before reading the selected evidence
  - [ ] versions templates and snapshots the complete live-preview model
  - [ ] generates and stores all formats through the background-job handler
  - [ ] enforces review separation, publication, immutability, and revisions
  - [ ] saves authored drafts, rejects stale or inaccessible edits, and invalidates exports
  - [ ] audits export/download history and rejects cross-tenant records
  - [ ] freezes every report mutation once the engagement is archived
  - [ ] keeps client redactions and updates only generated summaries across refresh and revision

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/report-builder.spec.ts` (2 tests)
  - [ ] visual templates persist reordered code and screenshots and can be reused in a report
  - [ ] OSAI starter supplies target structure and candidate identity
- `tests/testerarmy/reports.e2e.ts` (3 tests)
  - [ ] template ${starter} starter persists and opens a copy
  - [ ] report editor adds every palette block, edits all types, reorders, duplicates, deletes, undoes and saves
  - [ ] template becomes independent report draft and generates all seven download formats

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/reports`
- Web: `web/src/routes/reports.tsx, web/src/domains/reports/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/reports/:id/edit` | `src/app/(app)/reports/[id]/edit/page.tsx` |  |
| `/reports/:id` | `src/app/(app)/reports/[id]/page.tsx` |  |
| `/reports` | `src/app/(app)/reports/page.tsx` | Reports |
| `/templates/:id` | `src/app/(app)/templates/[id]/page.tsx` |  |
| `/templates/new` | `src/app/(app)/templates/new/page.tsx` | Create report template |
| `/templates` | `src/app/(app)/templates/page.tsx` | Templates |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/v1/reports/:id/export` | `src/app/api/v1/reports/[id]/export/route.ts` |
| POST | `/api/v1/reports/:id/exports/:format` | `src/app/api/v1/reports/[id]/exports/[format]/route.ts` |
| GET | `/api/v1/reports/:id/preview` | `src/app/api/v1/reports/[id]/preview/route.ts` |
| POST | `/api/v1/reports/:id/transition` | `src/app/api/v1/reports/[id]/transition/route.ts` |
| GET, POST | `/api/v1/reports` | `src/app/api/v1/reports/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/reports.ts`
  - [ ] `createReportTemplateAction`
  - [ ] `reviseReportTemplateAction`
  - [ ] `createReportAction`
  - [ ] `refreshReportFindingsAction`
  - [ ] `transitionReportAction`
  - [ ] `queueReportGenerationAction`
  - [ ] `createReportRevisionAction`
  - [ ] `saveReportDraftAction`

## Services and libraries (exports)

- `src/lib/reports/branding.ts`: `safeLogoDataUri`, `logoBytes`
- `src/lib/reports/disclosure-templates.ts`: `cveAdvisoryTemplate`, `pocExploitTemplate`
- `src/lib/reports/document-blocks.ts`: `DocumentBlock`, `findingFieldBlocks`, `buildReportBlocks`, `blocksForSection`, `severityChartRows`, `riskMatrixTable`
- `src/lib/reports/layout.ts`: `sectionTypes`, `MAX_LAYOUT_LENGTH`, `MAX_IMAGE_LENGTH`, `safeReportImage`, `examSchema`, `parseReportSections`, `osaiFileStem`, `osaiReadiness`
- `src/lib/reports/model-layout.ts`: `layoutFromReport`
- `src/lib/reports/office-zip.ts`: `ZipEntry`, `createStoredZip`
- `src/lib/reports/osai-template.ts`: `OSAI_GUIDE_URL`, `osaiReportTemplate`
- `src/lib/reports/professional-template.ts`: `DEFAULT_PENTEST_GLOSSARY`, `DEFAULT_SEVERITY_RATINGS`, `DEFAULT_CONFIDENTIALITY_NOTICE`, `DEFAULT_METHODOLOGY`, `professionalPentestTemplate`
- `src/lib/reports/redact.ts`: `redactReportText`, `parseRedactionTerms`
- `src/lib/reports/transition-permission.ts`: `reportTransitionPermission`
- `src/server/services/fixtures/starter-report.golden.txt`
- `src/server/services/report-client-view.ts`: `reportableFindingStatuses`, `defaultExecutiveSummary`, `filterClientReportModel`, `presentClientReport`
- `src/server/services/report-diff.ts`: `ReportVersionDiff`, `diffReportVersions`
- `src/server/services/report-renderers.ts`: `ReportFindingModel`, `ReportDocumentModel`, `reportMediaTypes`, `renderReport`, `renderReportHtml`, `renderReportMarkdown`
- `src/server/services/reports.ts`: `ReportKind`, `ReportActor`, `ReportStatus`, `ReportScopeError`, `validateReportTemplate`, `createReportTemplate`, `reviseReportTemplate`, `createReport`, `saveReportDraft`, `createReportRevision`, `transitionReport`, `queueReportGeneration`, `generateReportJob`, `getReportWorkspace`, `getReportExport`, `refreshReportFindings`, `reportFormats`, `reportStatuses`, `diffReportVersions`

## UI components

- `src/components/reports/layout-editor.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/lib/reports/branding.test.ts` (1 cases)
  - [ ] accepts compact PNG data URIs and rejects remote URLs
- `src/lib/reports/disclosure-templates.test.ts` (3 cases)
  - [ ] passes the server
  - [ ] does not pull engagement findings into a standalone write-up
  - [ ] advisory covers the fields a CNA needs for a CVE record
- `src/lib/reports/layout.test.ts` (3 cases)
  - [ ] includes both chains, one shared controller, standalone host and an appendix
  - [ ] uses the required filename without allowing path or header injection
  - [ ] rejects remote images, executable markup, oversized images and unknown blocks
- `src/lib/reports/professional-template.test.ts` (1 cases)
  - [ ] covers the sections a client-ready penetration test report needs
- `src/lib/reports/redact.test.ts` (3 cases)
  - [ ] replaces case-insensitive whole phrases
  - [ ] does not redact partial word matches
  - [ ] parses comma-separated terms
- `src/server/services/report-client-view.test.ts` (5 cases)
  - [ ] drops draft identifiers that are not in the allow-set
  - [ ] keeps a published identifier that is in the allow-set
  - [ ] drops restricted and internal evidence
  - [ ] keeps client_visible evidence whose sha256 is allowed
  - [ ] recomputes severityCounts and recommendations from kept findings only
- `src/server/services/report-diff.test.ts` (1 cases)
  - [ ] reports added, removed, changed findings and section titles
- `src/server/services/report-renderers.test.ts` (4 cases)
  - [ ] matches the representative starter-template golden Markdown
  - [ ] uses one model for safe HTML, JSON, PDF, and DOCX output
  - [ ] keeps commands literal and embeds screenshots in exam exports
  - [ ] renders a white-label pentest report without product branding
- `src/server/services/reports.integration.test.ts` (8 cases)
  - [ ] checks caption permissions before reading the selected evidence
  - [ ] versions templates and snapshots the complete live-preview model
  - [ ] generates and stores all formats through the background-job handler
  - [ ] enforces review separation, publication, immutability, and revisions
  - [ ] saves authored drafts, rejects stale or inaccessible edits, and invalidates exports
  - [ ] audits export/download history and rejects cross-tenant records
  - [ ] freezes every report mutation once the engagement is archived
  - [ ] keeps client redactions and updates only generated summaries across refresh and revision

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/report-builder.spec.ts` (2 tests)
  - [ ] visual templates persist reordered code and screenshots and can be reused in a report
  - [ ] OSAI starter supplies target structure and candidate identity
- `tests/testerarmy/reports.e2e.ts` (3 tests)
  - [ ] template ${starter} starter persists and opens a copy
  - [ ] report editor adds every palette block, edits all types, reorders, duplicates, deletes, undoes and saves
  - [ ] template becomes independent report draft and generates all seven download formats

<!-- domain notes -->

## Notes and progress

Branch `rewrite/reports`. Go package `internal/app/reports`, web
`web/src/domains/reports/**` + `web/src/routes/reports.tsx`.
Legend: [x] implemented **and** exercised by a test or a real request;
[~] implemented, not exercised end to end; [ ] not done.

Verification (local, 2026-12-11):

- `go build ./...`, `go vet ./...`, `go test ./internal/...` pass (DB tests
  skip without `TEST_DATABASE_URL`).
- `TEST_DATABASE_URL=…/dingodocs_reports_e2e go test ./internal/app/reports`
  passes: `TestReportEngine` (7 ported integration cases + client view),
  `TestReportsHTTP` (routes, envelopes, CSP, CSRF, downloads of 7 formats).
- `pnpm --filter web build` passes; `vitest run src/domains/reports` 4/4.
- Playwright against a Go binary serving the reports domain plus an
  uncommitted stand-in for auth-core (email sign-in + `/api/app/session`,
  auth-core not on this branch), TS-seeded `_e2e` DB:
  `report-builder.spec.ts` chromium 2/2 passed; mobile-chrome 2/2 passed
  (OSAI case failed once on a first run, passed on rerun — not
  root-caused); `auth.spec.ts › report workspace and live preview` passed.
  A temporary Playwright transliteration of `tests/testerarmy/reports.e2e.ts`
  passed 10/12; the 2 "seven download formats" runs failed once (selector
  strictness in my transliteration, then one queue click that never
  reached the server) and passed 1/2 on rerun. The real Tester Army runner
  was NOT run (its `e2e.config.ts` still launches Next; tooling owns it).

### HTTP routes (`/api/v1/reports/**`)

- [x] `GET /api/v1/reports`: `apiReadContext(reports:read)`; `page`(≥1),
  `pageSize`(1..100), `engagementId`(uuid), `status`(enum) → 400
  `validation_error`; engagement visibility; tenant scope;
  `{data, pagination:{page,pageSize,total}, requestId(raw|null)}`.
- [x] `POST /api/v1/reports`: auth before body; `{engagementId, title
  2..240, templateId, kind? 1..80}`; `apiWriteContext(findings:write,
  finding:create)`; no owner → 500; `assertActorEngagementAccess`;
  optional kind update; 201 `{data:{report, version (no redactionTerms),
  model}, requestId}`.
- [x] `POST /api/v1/reports/{id}/transition`: visibility 404 "Report was not
  found"; `{status}`; permission via `reportTransitionPermission`;
  workflow violations are plain Errors → 500 envelope (TS parity).
- [x] `POST /api/v1/reports/{id}/export`: visibility 404; `data:export`;
  queue (`renderStatus:"queued"`, `mediaType:null`) or record download;
  scope error → 404 envelope.
- [x] `GET /api/v1/reports/{id}/preview`: internal session; workspace +
  `assertEngagementAccess` in tenant scope, then `data:export`; HTML with
  the TS headers/CSP; scope error → bare `{"error":"Report was not found"}`.
- [x] `POST /api/v1/reports/{id}/exports/{format}`: OSAI PDF filename and
  422 `{"error":"Enter a valid OSID…"}`; `<safeName>-v<n>.<ext>`; 303 to a
  presigned URL when the provider supports it (not tested: no presigning
  provider on this branch); scope error → bare
  `{"error":"Report export was not found"}`.
- [x] Mutating handlers use `context.WithoutCancel` so a client reload
  right after submit does not abort the transaction (found via e2e: the
  suites reload immediately after "Queue generation").

### Server actions → `/api/app/reports/*`

- [x] `createReportTemplateAction` → `POST create-report-template`
- [x] `reviseReportTemplateAction` → `POST templates/{id}/revise`
- [x] `createReportAction` → `POST create-report`
- [x] `refreshReportFindingsAction` → `POST reports/{id}/refresh-findings`
  (service tested; UI wired)
- [x] `transitionReportAction` → `POST reports/{id}/transition`
- [x] `queueReportGenerationAction` → `POST reports/{id}/queue-generation`
- [~] `createReportRevisionAction` → `POST reports/{id}/create-revision`
  (service tested; HTTP endpoint not hit by a test)
- [x] `saveReportDraftAction` → `POST reports/{id}/save-draft`
- Layout-carrying actions accept 16 MiB (Next `bodySizeLimit`), others 1 MiB.
  Zod-shaped failures → 400; domain errors → 422 `action_failed` with the
  message (editor shows it); DB errors → fallback text.

### Page data (`GET /api/app/reports/...`)

- [x] `reports`, `reports/{id}` (storage keys never sent; export formats
  only), `reports/{id}/edit`, `templates`, `templates/new?copy=` (includes
  starter catalogue from Go), `templates/{id}`, `engagements/{id}/reports`.

### Pages (SPA)

- [x] `/reports`, `/reports/:id`, `/reports/:id/edit`, `/templates`,
  `/templates/new`, `/templates/:id` with identical texts, labels, roles
  and test ids; craftjs 0.2.12 editor (same version as Next).
- Deviation: action errors on `/reports/:id` render in `role=alert` instead
  of the Next error boundary.
- [x] `EngagementReportsSection` in `workspace.tsx` (not rendered by an
  engagements page on this branch).

### Renderers

- [x] HTML/Markdown byte-compatible (golden fixture; stored HTML == preview).
  JSON export re-indents the stored jsonb. XLSX/PPTX identical OOXML parts.
- [~] PDF via go-pdf/fpdf: same geometry/sections/tables/chart/findings/
  signatures/header/footer/watermark/"Page N of M"; code blocks use the
  embedded Noto Sans Mono (UTF-8). Non-code text uses core Helvetica with
  cp1252 translation (non-Latin-1 glyphs become "."). Not pixel-identical.
- [~] DOCX written directly as WordprocessingML; validated structurally
  only (zip parts, media), not opened in Word/LibreOffice.

### Tests ported

- [x] branding 1, disclosure-templates 3, layout 3, professional-template 1,
  redact 3, report-client-view 5, report-diff 1, report-renderers 4,
  reports.integration 7/8.
- [ ] "checks caption permissions before reading the selected evidence" is
  AI/evidence code (`services/ai.ts`) → findings / integrations-ops.

### Stop-gaps (TODO(integrations-ops))

- `fallback.go`: local storage provider when `d.Storage` is nil and
  `STORAGE_PROVIDER=local`; direct `background_jobs` insert + inline
  goroutine worker when the `Jobs` port is nil. With the port present,
  `RegisterHandler("report.generate")` is used instead. Delete at
  integration.
- `PageHeader`/`formatDateTime` copied locally (platform owns originals).
