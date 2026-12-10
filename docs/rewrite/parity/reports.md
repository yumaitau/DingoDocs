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

_Domain agent: record decisions, deviations and verification here._
