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
  - [x] `createReportTemplateAction`
  - [x] `reviseReportTemplateAction`
  - [x] `createReportAction`
  - [x] `refreshReportFindingsAction`
  - [x] `transitionReportAction`
  - [x] `queueReportGenerationAction`
  - [x] `createReportRevisionAction`
  - [x] `saveReportDraftAction`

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
  - [x] accepts compact PNG data URIs and rejects remote URLs
- `src/lib/reports/disclosure-templates.test.ts` (3 cases)
  - [x] passes the server
  - [x] does not pull engagement findings into a standalone write-up
  - [x] advisory covers the fields a CNA needs for a CVE record
- `src/lib/reports/layout.test.ts` (3 cases)
  - [x] includes both chains, one shared controller, standalone host and an appendix
  - [x] uses the required filename without allowing path or header injection
  - [x] rejects remote images, executable markup, oversized images and unknown blocks
- `src/lib/reports/professional-template.test.ts` (1 cases)
  - [x] covers the sections a client-ready penetration test report needs
- `src/lib/reports/redact.test.ts` (3 cases)
  - [x] replaces case-insensitive whole phrases
  - [x] does not redact partial word matches
  - [x] parses comma-separated terms
- `src/server/services/report-client-view.test.ts` (5 cases)
  - [x] drops draft identifiers that are not in the allow-set
  - [x] keeps a published identifier that is in the allow-set
  - [x] drops restricted and internal evidence
  - [x] keeps client_visible evidence whose sha256 is allowed
  - [x] recomputes severityCounts and recommendations from kept findings only
- `src/server/services/report-diff.test.ts` (1 cases)
  - [x] reports added, removed, changed findings and section titles
- `src/server/services/report-renderers.test.ts` (4 cases)
  - [x] matches the representative starter-template golden Markdown
  - [x] uses one model for safe HTML, JSON, PDF, and DOCX output
  - [x] keeps commands literal and embeds screenshots in exam exports
  - [x] renders a white-label pentest report without product branding
- `src/server/services/reports.integration.test.ts` (8 cases)
  - [ ] checks caption permissions before reading the selected evidence
  - [x] versions templates and snapshots the complete live-preview model
  - [x] generates and stores all formats through the background-job handler
  - [x] enforces review separation, publication, immutability, and revisions
  - [x] saves authored drafts, rejects stale or inaccessible edits, and invalidates exports
  - [x] audits export/download history and rejects cross-tenant records
  - [x] freezes every report mutation once the engagement is archived
  - [x] keeps client redactions and updates only generated summaries across refresh and revision

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/e2e/report-builder.spec.ts` (2 tests)
  - [x] visual templates persist reordered code and screenshots and can be reused in a report
  - [x] OSAI starter supplies target structure and candidate identity
- `tests/testerarmy/reports.e2e.ts` (3 tests)
  - [x] template ${starter} starter persists and opens a copy
  - [x] report editor adds every palette block, edits all types, reorders, duplicates, deletes, undoes and saves
  - [x] template becomes independent report draft and generates all seven download formats

<!-- domain notes -->

## Notes and progress

Branch `rewrite/reports`. Go package `internal/app/reports`, web
`web/src/domains/reports/**` + `web/src/routes/reports.tsx`.
Legend: [x] implemented **and** exercised by a test or a real request;
[~] implemented, not exercised end to end; [ ] not done.

### Verification (local, 2026-12-11, after the parity-review fixes)

- `go build ./...`, `go vet ./...`, `go test ./...` pass (DB tests skip
  without `TEST_DATABASE_URL`).
- `TEST_DATABASE_URL=…/dingodocs_reports_e2e go test ./internal/app/reports`
  passes all 30 tests (the earlier "No space left on device" failures were
  the shared container's disk; it had 4.6 GB free on this run).
- `pnpm --filter web build` passes; `vitest run` (web) 20/20.
- **Integrated acceptance runs**: a throwaway local branch merging every
  `rewrite/*` domain branch into `rewrite/reports` (only go.mod/go.sum/
  pnpm-lock/web/package.json conflicted; union-resolved; not committed to
  any shared branch) built `bin/dingodocs` with the real auth-core,
  AppShell, integrations-ops Jobs runtime/storage and full Domains list:
  - Tester Army real runner (`scripts/run-testerarmy-tests.mjs` from
    tooling, Go seed + seed-testerarmy, fresh `_e2e` DB),
    `tests/testerarmy/reports.e2e.ts`, desktop + mobile: **14/14 passed in
    5 consecutive runs**, including "generates all seven download formats".
  - Playwright `report-builder.spec.ts` (chromium + mobile-chrome) and
    `auth.spec.ts › report workspace and live preview`: 12/12 with
    `--repeat-each=2`; `platform.spec.ts › owner can reach every
    workspace` (incl. /reports, /templates headings): 2/2.
  - `shell.e2e.ts` + `routes.e2e.ts`: 16/18; the 2 failures are
    "portal sign-out revokes its own fresh session" (lands on
    `/sign-in?next=%2Fportal`, an auth-core/portal redirect — not reports).
  - Observed (not reports): each Playwright test logs one `api.error`
    500 for `GET /api/app/session` with `context canceled` when the
    browser navigates away mid-request (auth-core should treat client
    cancellation as non-error).

### Root causes of the earlier flaky download-formats / OSAI cases

1. **`load` fired before the report rendered.** Next rendered the export
   buttons into the HTML; the suites poll with `page.reload()` (resolves on
   `load`) then count the "PDF" button. With the SPA the count was always
   0, so passes depended on timing. Fix: `web/src/domains/reports/
   load-hold.ts` keeps `load` pending on `/reports/:id` (hidden
   about:blank iframe with an open `document.open()`, no network) until the
   page renders its data or errors; released on route change and after
   10 s. Imported eagerly by `web/src/routes/reports.tsx`. Verified: reload
   → `load` → PDF count 1 every time. Without it the integrated Playwright
   run failed 4/4.
2. **The queue POST could be cancelled by an immediate reload.** Report
   page actions now POST with `fetch(..., {keepalive: true})`
   (`submitFormAction`, vitest). Server side keeps `context.WithoutCancel`
   on mutations.

### HTTP routes (`/api/v1/reports/**`)

- [x] `GET /api/v1/reports`: `apiReadContext(reports:read)`; query parsed
  like `querySchema` (zod 4.6.7 `z.coerce.number()` semantics incl.
  whitespace/hex/exponent, last repeated key wins; issues for every field
  in schema order with zod codes/messages: `too_small`/`too_big`/
  `invalid_type`/`invalid_format`/`invalid_value`) → 400
  `validation_error`; engagement visibility; tenant scope;
  `{data, pagination:{page,pageSize,total}, requestId(raw|null)}`.
- [x] `POST /api/v1/reports`: auth before body; `createSchema` issues in
  key order with zod codes/messages (`too_big` for title > 240, missing →
  `invalid_type … received undefined`, kind `too_small`/`too_big`,
  lengths in code points like zod 4.6.7); `apiWriteContext(findings:write,
  finding:create)`; 201 `{data:{report, version, model}, requestId}`.
  `details` carry zod 4's full issues: `apperr.Issue` serialises the
  per-code keys (`origin`, `minimum`/`maximum`, `inclusive`, `expected`,
  `values`, `keys`, `format`, `pattern`, `note`) in zod's key order
  (`internal/apperr/zodissue.go`, `TestIssueMatchesZod4`).
- [x] `POST /api/v1/reports/{id}/transition`, `/export`, `GET /preview`:
  as before (tested in `TestReportsHTTP`).
- [x] `POST /api/v1/reports/{id}/exports/{format}`: streamed download, OSAI
  filename/422; **presigned 303** tested with a `storage.Presigner` fake:
  `Location` = signed URL, TTL 120 s, `{filename "<safeName>-v<n>.<ext>",
  contentType}`, download audited first; OSAI exam PDFs never presigned
  (`TestPresignedDownloadRedirect`, `TestOSAIExamPDFIsNeverPresigned`).
- [x] Route/action ids use zod 4's strict uuid pattern (version 1-8,
  variant 8-b, nil/max), not the lax `db.IsUUID`.

### Server actions → `/api/app/reports/*`

- [x] `createReportTemplateAction`, `reviseReportTemplateAction`,
  `createReportAction`, `refreshReportFindingsAction`,
  `transitionReportAction`, `queueReportGenerationAction`,
  `saveReportDraftAction` (TestReportsHTTP).
- [x] `createReportRevisionAction` → `POST reports/{id}/create-revision`:
  `TestCreateRevisionEndpoint` covers report:publish (consultant → 403
  `permission_denied`), unpublished → 422 `action_failed` "Create a
  revision only after a report has been published", CSRF 403, bad id 400,
  success `{"ok":true}` → v2 draft, audit row with request metadata.
- Layout validation errors keep the TS error kinds: zod failures from
  `sectionSchema`/`examSchema` (screenshot data URI, unknown block type,
  limits, exam email) are 400 `validation_error` ("Request validation
  failed" + zod-shaped issue) so the editor shows its fallback text "Could
  not save. Check the highlighted settings…", as TS did for a ZodError
  (message starting with "["). Plain `Error`s (duplicate ids, colours, body
  size, reusable key) stay 422 with their message. Deviation: malformed
  JSON gives "Report layout is not valid JSON" where TS showed V8's
  `SyntaxError` text.
- Zod length checks count Unicode code points (zod 4.6.7), not UTF-16
  units; trims use JS `String.prototype.trim` whitespace.

### Page data (`GET /api/app/reports/...`)

- [x] `reports`, `reports/{id}`, `reports/{id}/edit`, `templates`,
  `templates/new?copy=`, `templates/{id}`, `engagements/{id}/reports`.
- [x] Non-uuid `/reports/:id` and `/reports/:id/edit` ids now return a 400
  validation error → SPA route error "Something went wrong" (TS: DB error /
  `z.uuid().parse` → `(app)/error.tsx`); unknown uuids stay 404 NotFound.

### Pages (SPA)

- [x] `/reports`, `/reports/:id`, `/reports/:id/edit`, `/templates`,
  `/templates/new`, `/templates/:id` (acceptance suites above).
- [x] Action failures on the report pages are rethrown to the route
  `errorElement` (same "Something went wrong" fallback as Next's
  `(app)/error.tsx` for a throwing native-form server action); no longer
  an inline `role=alert` message.
- [x] `EngagementReportsSection` (`workspace.tsx`): the engagements branch
  lazy-loads it for the Reports tab (`workspace-sections.tsx`) and its
  contract test imports it; it renders on `/engagements/:id` once branches
  are integrated (exercised only by the merged build, not on this branch).
- `PageHeader` and `formatDateTime` in `lib.tsx` are byte-identical to
  platform's `web/src/domains/platform/page-header.tsx` and to
  `src/lib/time-zone.ts#formatDateTime` (diffed 2026-12-11). Integrator:
  replace with the platform imports.

### Report model

- [x] Findings ordered by the `severity` **enum** desc, then identifier
  (`orderBy(desc(findings.severity), asc(findings.identifier))`). The
  previous `severity::text` + `order by severity` sorted alphabetically.
  `TestModelOrdersFindingsBySeverityEnum` checks six findings across all
  severities: finding order, recommendations order, "Highest priority
  items" in the executive summary and the Markdown export.

### Jobs and storage

- [x] With the Jobs port (integrations-ops) present: `Register` installs
  `report.generate` via `RegisterHandler`, queueing goes through
  `Jobs().Enqueue`, and no inline worker runs.
  `TestReportGenerateThroughJobsPortAndDispatcher` runs it through the
  real `jobs.Dispatcher` (Claim/Complete): job `completed`, attempts 1,
  exports stored. In the integrated build the integrations-ops runtime
  generated all reports in the acceptance runs.
- [x] Fallback (no Jobs port, `fallback.go`, TODO(integrations-ops)): now
  drains via the fenced `jobs.Claim/Complete/Fail`, so attempts,
  `max_attempts`, backoff `min(3600, 2^attempts·15)s`, `retrying` and
  `dead_letter` match `src/lib/jobs/service.ts`; a retry is re-drained by a
  timer after its backoff. `TestFallbackWorkerRetriesWithBackoff`: first
  put fails → `retrying` with `last_error`, second attempt `completed`.
- [x] Local storage fallback only when `d.Storage` is nil and
  `STORAGE_PROVIDER=local`. With integrations-ops `Provide`, `d.Storage` is
  the real provider. If a non-local provider fails to configure,
  generation fails with "Storage provider is not configured" (TS threw
  lazily on first `storage()` use too).

### app.Reports port (`port.go`)

- [x] `CreateRevision`, `RenderClientVersion` plus an extended
  `reports.Port` with `CreateRevisionWithMeta(ctx, audit.RequestMeta, …)`
  so portal can pass its request's ip/user agent/request id to the
  `report.revision_created` audit row (TS read them from next/headers).
  Portal should type-assert to `reports.Port` and use it.
- [x] `RenderClientVersion` accepts only pdf, docx (portal export
  `formatSchema`) and html (portal preview).
- `TestReportsPortForPortal`: revision gate message, audit metadata,
  cross-tenant scope error, client render withholds unpublished findings
  and includes published client-visible ones, pdf/docx/html succeed, other
  formats rejected. The portal domain's own call sites are not exercised
  here.

### Renderers

- [x] HTML/Markdown byte-compatible (golden fixture; stored HTML == preview).
  JSON export re-indents the stored jsonb. XLSX/PPTX identical OOXML parts.
- [~] PDF via go-pdf/fpdf: same sections/tables/chart/findings/signatures/
  header/footer/watermark/"Page N of M". Code blocks use the embedded Noto
  Sans Mono (UTF-8, CJK extract correctly). Other text uses core Helvetica
  (WinAnsi) so non-Latin-1 characters print as "."; PDFKit with standard
  fonts has the same WinAnsi limit. No golden/visual comparison.
- [~] DOCX/XLSX/PPTX: reviewer opened them with LibreOffice headless
  (DOCX→text with all sections/tables/findings/UTF-8 code, XLSX→CSV,
  PPTX→PDF). Not opened in Microsoft Office; styling not compared with the
  TS `docx` output.

### Tests ported

- [x] branding 1, disclosure-templates 3, layout 3, professional-template 1,
  redact 3, report-client-view 5, report-diff 1, report-renderers 4,
  reports.integration 7/8.
- [x] review-guards.integration (report cases, `TestReportReviewGuards`):
  "builds reports from QA-approved findings only and keeps withheld
  findings out of the client view" (internal set, evidence, client HTML
  keeps VIS-001, regenerated summary, notes `[REDACTED]`), "archives a
  published report without touching its immutable version", "marks report
  generation failed even when export cleanup fails" (render_status failed,
  render_error, cleanup delete attempted and failing).
- [ ] reports.integration "checks caption permissions before reading the
  selected evidence": exercises `services/ai.ts` (`listCaptionImages`,
  `requestFindingAssist`), owned by **integrations-ops** per
  OWNERSHIP.md (`src/server/services/ai.ts`), whose `Port` exposes
  `ListCaptionImages`/`RequestFindingAssist`. Assigned to integrations-ops
  (or findings, which calls it); not ported here.

### Known remaining deviations

- `details` of validation errors omit zod's extra issue keys.
- `exportKeys`/`exportChecksums` serialise in Go's sorted key order.
- Malformed-JSON layout message differs from V8's SyntaxError text.
- `load` hold on `/reports/:id` is an SPA emulation of SSR timing.
