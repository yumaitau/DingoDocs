# Parity inventory: findings

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/findings`
- Web: `web/src/routes/findings.tsx, web/src/domains/findings/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/findings-library` | `src/app/(app)/findings-library/page.tsx` | Findings Library |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/v1/engagements/:id/evidence` | `src/app/api/v1/engagements/[id]/evidence/route.ts` |
| POST | `/api/v1/evidence/:id/download` | `src/app/api/v1/evidence/[id]/download/route.ts` |
| GET | `/api/v1/evidence/:id/preview` | `src/app/api/v1/evidence/[id]/preview/route.ts` |
| POST | `/api/v1/findings/:id/evidence` | `src/app/api/v1/findings/[id]/evidence/route.ts` |
| POST | `/api/v1/findings/:id/retest` | `src/app/api/v1/findings/[id]/retest/route.ts` |
| GET, PATCH | `/api/v1/findings/:id` | `src/app/api/v1/findings/[id]/route.ts` |
| POST | `/api/v1/findings/:id/transition` | `src/app/api/v1/findings/[id]/transition/route.ts` |
| POST | `/api/v1/findings/from-template` | `src/app/api/v1/findings/from-template/route.ts` |
| GET, POST | `/api/v1/findings` | `src/app/api/v1/findings/route.ts` |
| GET, POST | `/api/v1/templates/:id` | `src/app/api/v1/templates/[id]/route.ts` |
| GET, POST | `/api/v1/templates` | `src/app/api/v1/templates/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/evidence.ts`
  - [ ] `createEvidenceAnnotationAction`
- `src/server/actions/finding-assist.ts`
  - [ ] `FindingAssistState`
  - [ ] `requestFindingAssistAction`
  - [ ] `acceptFindingAssistAction`
- `src/server/actions/findings.ts`
  - [ ] `createFindingTemplateAction`
  - [ ] `reviseFindingTemplateAction`
  - [ ] `transitionTemplateReviewAction`
  - [ ] `createEngagementFindingAction`
  - [ ] `updateFindingNarrativeAction`
  - [ ] `bulkUpdateFindingsAction`
  - [ ] `enrichFindingIntelAction`
  - [ ] `runFindingQaLintAction`
  - [ ] `transitionFindingAction`
  - [ ] `addFindingCommentAction`
  - [ ] `linkFindingEvidenceAction`
  - [ ] `updateFindingFromTemplateAction`
  - [ ] `createRiskMatrixAction`

## Services and libraries (exports)

- `src/db/seeds/finding-library.ts`: `FindingLibraryTemplate`, `FINDING_LIBRARY`, `seedFindingLibrary`
- `src/lib/api/finding-input.ts`: `createFindingInput`, `patchFindingInput`, `linkFindingEvidenceInput`
- `src/lib/findings/cvss.ts`: `CvssVersion`, `CvssScoreResult`, `scoreCvss`
- `src/lib/findings/qa-lint.ts`: `QaFindingInput`, `QaLintIssue`, `lintFindings`
- `src/lib/findings/risk-matrix.ts`: `MatrixSeverity`, `severityFromMatrix`
- `src/lib/findings/sla.ts`: `SlaPolicyRow`, `dueAtFromSla`
- `src/lib/intel/exploit.ts`: `cvePattern`, `kevUrl`, `epssUrl`, `exploitDbUrl`, `normaliseCve`, `EpssResponse`, `KevFeed`, `parseEpssScore`, `cveInKev`
- `src/lib/security/upload.ts`: `maxUploadBytes`, `safeUploadFilename`, `validateUpload`, `validateContentSignature`, `detectMediaType`, `previewContentType`
- `src/server/services/evidence.ts`: `EvidenceActor`, `AnnotationOperation`, `EvidenceScopeError`, `EvidenceDuplicateError`, `uploadEvidence`, `uploadEvidenceWith`, `getEvidenceForAccess`, `blockedMalwareScanStatuses`, `evidenceAccessCondition`, `scopedEvidenceActor`, `getEvidenceLocator`, `auditEvidenceDownload`, `createEvidenceAnnotation`, `applyAnnotationOperations`, `scanEvidenceJob`, `listEngagementEvidence`, `streamToBytes`
- `src/server/services/finding-schedule.ts`: `findingScheduleDefaults`
- `src/server/services/findings.ts`: `FindingActor`, `FindingNarrativeInput`, `FindingTemplateInput`, `FindingScopeError`, `createFindingTemplate`, `reviseFindingTemplate`, `transitionTemplateReview`, `searchFindingTemplates`, `createFindingFromTemplate`, `createFindingDraft`, `compareFindingTemplate`, `updateFindingFromLatestTemplate`, `updateFindingNarrative`, `patchFindingNarrative`, `findingTransitionPermission`, `bulkFindingUpdatePermission`, `bulkUpdateFindings`, `enrichFindingIntel`, `transitionFinding`, `addFindingComment`, `linkFindingEvidence`, `createRiskMatrix`, `getEngagementFindings`, `assertFindingEngagement`
- `src/server/services/retest-api.ts`: `requestRetestForApi`

## UI components

- `src/components/markdown-field.tsx`
- `src/features/evidence/evidence-section.tsx`
- `src/features/evidence/evidence-upload-zone.tsx`
- `src/features/findings/finding-assist-panel.tsx`
- `src/features/findings/findings-section.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/v1/engagements/[id]/evidence/route.test.ts` (3 cases)
  - [ ] returns 413 for an oversized streamed body without content-length
  - [ ] accepts a body exactly at the aggregate cap
  - [ ] rejects an oversized content-length before reading the body
- `src/app/api/v1/findings/route.test.ts` (1 cases)
  - [ ] rejects a bad credential before reading the body
- `src/components/markdown-field.test.tsx` (5 cases)
  - [ ] keeps screenshots through the Tiptap editor round trip
  - [ ] inserts a screenshot with setImage
  - [ ] registers Link only once
  - [ ] drops non-http image sources
  - [ ] parses HTML inertly in htmlToMarkdown without executing inline handlers
- `src/features/findings/workflow.test.ts` (3 cases)
  - [ ] allows the formal review path
  - [ ] blocks unapproved publication
  - [ ] requires a recorded reason for an authorised override
- `src/lib/findings/cvss.test.ts` (3 cases)
  - [ ] scores the known CVSS 3.1 critical vector as 9.8
  - [ ] returns a 0–10 approximation for a CVSS 4.0 vector
  - [ ] rejects unknown prefixes and metrics
- `src/lib/findings/risk-matrix.test.ts` (2 cases)
  - [ ] returns the matching cell severity
  - [ ] returns null when axes or cell are missing
- `src/lib/findings/sla.test.ts` (3 cases)
  - [ ] prefers the client policy over the organisation default
  - [ ] falls back to the organisation policy
  - [ ] returns undefined when no policy matches
- `src/lib/intel/exploit.test.ts` (6 cases)
  - [ ] validates CVE identifiers
  - [ ] CVE-2024-1234
  - [ ] CVE-2024-12345
  - [ ] cve-2024-1234
  - [ ] builds enrichment URLs
  - [ ] parses EPSS and KEV payloads
- `src/lib/security/upload.test.ts` (6 cases)
  - [ ] normalises filenames and creates an opaque key
  - [ ] rejects a non-numeric MAX_UPLOAD_BYTES override
  - [ ] rejects executable and oversized content
  - [ ] rejects a file whose signature does not match its media type
  - [ ] accepts JSON and common image signatures
  - [ ] keeps passive media types and renders everything else as text
- `src/server/services/evidence.integration.test.ts` (5 cases)
  - [ ] validates, hashes, classifies, restricts, retains, links, and detects duplicates
  - [ ] enforces tenant, engagement, and named-user restrictions
  - [ ] preserves the source while creating annotated evidence versions
  - [ ] withholds evidence awaiting a configured scan but not when no scanner exists
  - [ ] quarantines infected evidence through the scan hook
- `src/server/services/findings.integration.test.ts` (6 cases)
  - [ ] authors, maps, reviews, versions, and searches templates
  - [ ] snapshots templates, compares explicit revisions, and versions authoring
  - [ ] rejects a late edit after concurrent review submission
  - [ ] shows private finding comments only to their author
  - [ ] enforces independent peer review, QA, approval versions, and audited overrides
  - [ ] validates accessible organisation/client risk matrices and tenant isolation
- `src/server/services/review-guards.integration.test.ts` (9 cases)
  - [ ] builds reports from QA-approved findings only and keeps withheld findings out of the client view
  - [ ] archives a published report without touching its immutable version
  - [ ] marks report generation failed even when export cleanup fails
  - [ ] denies service-account keys approval and publication
  - [ ] stops authors approving or publishing their own findings
  - [ ] gates bulk updates by permission, editable status and rolls back on failure
  - [ ] authorises retest work against the attempt
  - [ ] rejects API retests for unpublished, closed or already open findings
  - [ ] keeps client remediation updates inside the finding workflow

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/findings.e2e.ts` (1 tests)
  - [ ] finding snapshots template and persists ${severity} severity and narrative

## Other files

- `src/features/findings/workflow.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/findings`
- Web: `web/src/routes/findings.tsx, web/src/domains/findings/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/findings-library` | `src/app/(app)/findings-library/page.tsx` | Findings Library |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/v1/engagements/:id/evidence` | `src/app/api/v1/engagements/[id]/evidence/route.ts` |
| POST | `/api/v1/evidence/:id/download` | `src/app/api/v1/evidence/[id]/download/route.ts` |
| GET | `/api/v1/evidence/:id/preview` | `src/app/api/v1/evidence/[id]/preview/route.ts` |
| POST | `/api/v1/findings/:id/evidence` | `src/app/api/v1/findings/[id]/evidence/route.ts` |
| POST | `/api/v1/findings/:id/retest` | `src/app/api/v1/findings/[id]/retest/route.ts` |
| GET, PATCH | `/api/v1/findings/:id` | `src/app/api/v1/findings/[id]/route.ts` |
| POST | `/api/v1/findings/:id/transition` | `src/app/api/v1/findings/[id]/transition/route.ts` |
| POST | `/api/v1/findings/from-template` | `src/app/api/v1/findings/from-template/route.ts` |
| GET, POST | `/api/v1/findings` | `src/app/api/v1/findings/route.ts` |
| GET, POST | `/api/v1/templates/:id` | `src/app/api/v1/templates/[id]/route.ts` |
| GET, POST | `/api/v1/templates` | `src/app/api/v1/templates/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/evidence.ts`
  - [ ] `createEvidenceAnnotationAction`
- `src/server/actions/finding-assist.ts`
  - [ ] `FindingAssistState`
  - [ ] `requestFindingAssistAction`
  - [ ] `acceptFindingAssistAction`
- `src/server/actions/findings.ts`
  - [ ] `createFindingTemplateAction`
  - [ ] `reviseFindingTemplateAction`
  - [ ] `transitionTemplateReviewAction`
  - [ ] `createEngagementFindingAction`
  - [ ] `updateFindingNarrativeAction`
  - [ ] `bulkUpdateFindingsAction`
  - [ ] `enrichFindingIntelAction`
  - [ ] `runFindingQaLintAction`
  - [ ] `transitionFindingAction`
  - [ ] `addFindingCommentAction`
  - [ ] `linkFindingEvidenceAction`
  - [ ] `updateFindingFromTemplateAction`
  - [ ] `createRiskMatrixAction`

## Services and libraries (exports)

- `src/db/seeds/finding-library.ts`: `FindingLibraryTemplate`, `FINDING_LIBRARY`, `seedFindingLibrary`
- `src/lib/api/finding-input.ts`: `createFindingInput`, `patchFindingInput`, `linkFindingEvidenceInput`
- `src/lib/findings/cvss.ts`: `CvssVersion`, `CvssScoreResult`, `scoreCvss`
- `src/lib/findings/qa-lint.ts`: `QaFindingInput`, `QaLintIssue`, `lintFindings`
- `src/lib/findings/risk-matrix.ts`: `MatrixSeverity`, `severityFromMatrix`
- `src/lib/findings/sla.ts`: `SlaPolicyRow`, `dueAtFromSla`
- `src/lib/intel/exploit.ts`: `cvePattern`, `kevUrl`, `epssUrl`, `exploitDbUrl`, `normaliseCve`, `EpssResponse`, `KevFeed`, `parseEpssScore`, `cveInKev`
- `src/lib/security/upload.ts`: `maxUploadBytes`, `safeUploadFilename`, `validateUpload`, `validateContentSignature`, `detectMediaType`, `previewContentType`
- `src/server/services/evidence.ts`: `EvidenceActor`, `AnnotationOperation`, `EvidenceScopeError`, `EvidenceDuplicateError`, `uploadEvidence`, `uploadEvidenceWith`, `getEvidenceForAccess`, `blockedMalwareScanStatuses`, `evidenceAccessCondition`, `scopedEvidenceActor`, `getEvidenceLocator`, `auditEvidenceDownload`, `createEvidenceAnnotation`, `applyAnnotationOperations`, `scanEvidenceJob`, `listEngagementEvidence`, `streamToBytes`
- `src/server/services/finding-schedule.ts`: `findingScheduleDefaults`
- `src/server/services/findings.ts`: `FindingActor`, `FindingNarrativeInput`, `FindingTemplateInput`, `FindingScopeError`, `createFindingTemplate`, `reviseFindingTemplate`, `transitionTemplateReview`, `searchFindingTemplates`, `createFindingFromTemplate`, `createFindingDraft`, `compareFindingTemplate`, `updateFindingFromLatestTemplate`, `updateFindingNarrative`, `patchFindingNarrative`, `findingTransitionPermission`, `bulkFindingUpdatePermission`, `bulkUpdateFindings`, `enrichFindingIntel`, `transitionFinding`, `addFindingComment`, `linkFindingEvidence`, `createRiskMatrix`, `getEngagementFindings`, `assertFindingEngagement`
- `src/server/services/retest-api.ts`: `requestRetestForApi`

## UI components

- `src/components/markdown-field.tsx`
- `src/features/evidence/evidence-section.tsx`
- `src/features/evidence/evidence-upload-zone.tsx`
- `src/features/findings/finding-assist-panel.tsx`
- `src/features/findings/findings-section.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/v1/engagements/[id]/evidence/route.test.ts` (3 cases)
  - [ ] returns 413 for an oversized streamed body without content-length
  - [ ] accepts a body exactly at the aggregate cap
  - [ ] rejects an oversized content-length before reading the body
- `src/app/api/v1/findings/route.test.ts` (1 cases)
  - [ ] rejects a bad credential before reading the body
- `src/components/markdown-field.test.tsx` (5 cases)
  - [ ] keeps screenshots through the Tiptap editor round trip
  - [ ] inserts a screenshot with setImage
  - [ ] registers Link only once
  - [ ] drops non-http image sources
  - [ ] parses HTML inertly in htmlToMarkdown without executing inline handlers
- `src/features/findings/workflow.test.ts` (3 cases)
  - [ ] allows the formal review path
  - [ ] blocks unapproved publication
  - [ ] requires a recorded reason for an authorised override
- `src/lib/findings/cvss.test.ts` (3 cases)
  - [ ] scores the known CVSS 3.1 critical vector as 9.8
  - [ ] returns a 0–10 approximation for a CVSS 4.0 vector
  - [ ] rejects unknown prefixes and metrics
- `src/lib/findings/risk-matrix.test.ts` (2 cases)
  - [ ] returns the matching cell severity
  - [ ] returns null when axes or cell are missing
- `src/lib/findings/sla.test.ts` (3 cases)
  - [ ] prefers the client policy over the organisation default
  - [ ] falls back to the organisation policy
  - [ ] returns undefined when no policy matches
- `src/lib/intel/exploit.test.ts` (6 cases)
  - [ ] validates CVE identifiers
  - [ ] CVE-2024-1234
  - [ ] CVE-2024-12345
  - [ ] cve-2024-1234
  - [ ] builds enrichment URLs
  - [ ] parses EPSS and KEV payloads
- `src/lib/security/upload.test.ts` (6 cases)
  - [ ] normalises filenames and creates an opaque key
  - [ ] rejects a non-numeric MAX_UPLOAD_BYTES override
  - [ ] rejects executable and oversized content
  - [ ] rejects a file whose signature does not match its media type
  - [ ] accepts JSON and common image signatures
  - [ ] keeps passive media types and renders everything else as text
- `src/server/services/evidence.integration.test.ts` (5 cases)
  - [ ] validates, hashes, classifies, restricts, retains, links, and detects duplicates
  - [ ] enforces tenant, engagement, and named-user restrictions
  - [ ] preserves the source while creating annotated evidence versions
  - [ ] withholds evidence awaiting a configured scan but not when no scanner exists
  - [ ] quarantines infected evidence through the scan hook
- `src/server/services/findings.integration.test.ts` (6 cases)
  - [ ] authors, maps, reviews, versions, and searches templates
  - [ ] snapshots templates, compares explicit revisions, and versions authoring
  - [ ] rejects a late edit after concurrent review submission
  - [ ] shows private finding comments only to their author
  - [ ] enforces independent peer review, QA, approval versions, and audited overrides
  - [ ] validates accessible organisation/client risk matrices and tenant isolation
- `src/server/services/review-guards.integration.test.ts` (9 cases)
  - [ ] builds reports from QA-approved findings only and keeps withheld findings out of the client view
  - [ ] archives a published report without touching its immutable version
  - [ ] marks report generation failed even when export cleanup fails
  - [ ] denies service-account keys approval and publication
  - [ ] stops authors approving or publishing their own findings
  - [ ] gates bulk updates by permission, editable status and rolls back on failure
  - [ ] authorises retest work against the attempt
  - [ ] rejects API retests for unpublished, closed or already open findings
  - [ ] keeps client remediation updates inside the finding workflow

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/findings.e2e.ts` (1 tests)
  - [ ] finding snapshots template and persists ${severity} severity and narrative

## Other files

- `src/features/findings/workflow.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/findings`
- Web: `web/src/routes/findings.tsx, web/src/domains/findings/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## Pages

| Route | Source | Title/heading hint |
| --- | --- | --- |
| `/findings-library` | `src/app/(app)/findings-library/page.tsx` | Findings Library |

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| POST | `/api/v1/engagements/:id/evidence` | `src/app/api/v1/engagements/[id]/evidence/route.ts` |
| POST | `/api/v1/evidence/:id/download` | `src/app/api/v1/evidence/[id]/download/route.ts` |
| GET | `/api/v1/evidence/:id/preview` | `src/app/api/v1/evidence/[id]/preview/route.ts` |
| POST | `/api/v1/findings/:id/evidence` | `src/app/api/v1/findings/[id]/evidence/route.ts` |
| POST | `/api/v1/findings/:id/retest` | `src/app/api/v1/findings/[id]/retest/route.ts` |
| GET, PATCH | `/api/v1/findings/:id` | `src/app/api/v1/findings/[id]/route.ts` |
| POST | `/api/v1/findings/:id/transition` | `src/app/api/v1/findings/[id]/transition/route.ts` |
| POST | `/api/v1/findings/from-template` | `src/app/api/v1/findings/from-template/route.ts` |
| GET, POST | `/api/v1/findings` | `src/app/api/v1/findings/route.ts` |
| GET, POST | `/api/v1/templates/:id` | `src/app/api/v1/templates/[id]/route.ts` |
| GET, POST | `/api/v1/templates` | `src/app/api/v1/templates/route.ts` |

## Server actions (→ `/api/app/<domain>/...` JSON endpoints)

- `src/server/actions/evidence.ts`
  - [ ] `createEvidenceAnnotationAction`
- `src/server/actions/finding-assist.ts`
  - [ ] `FindingAssistState`
  - [ ] `requestFindingAssistAction`
  - [ ] `acceptFindingAssistAction`
- `src/server/actions/findings.ts`
  - [ ] `createFindingTemplateAction`
  - [ ] `reviseFindingTemplateAction`
  - [ ] `transitionTemplateReviewAction`
  - [ ] `createEngagementFindingAction`
  - [ ] `updateFindingNarrativeAction`
  - [ ] `bulkUpdateFindingsAction`
  - [ ] `enrichFindingIntelAction`
  - [ ] `runFindingQaLintAction`
  - [ ] `transitionFindingAction`
  - [ ] `addFindingCommentAction`
  - [ ] `linkFindingEvidenceAction`
  - [ ] `updateFindingFromTemplateAction`
  - [ ] `createRiskMatrixAction`

## Services and libraries (exports)

- `src/db/seeds/finding-library.ts`: `FindingLibraryTemplate`, `FINDING_LIBRARY`, `seedFindingLibrary`
- `src/lib/api/finding-input.ts`: `createFindingInput`, `patchFindingInput`, `linkFindingEvidenceInput`
- `src/lib/findings/cvss.ts`: `CvssVersion`, `CvssScoreResult`, `scoreCvss`
- `src/lib/findings/qa-lint.ts`: `QaFindingInput`, `QaLintIssue`, `lintFindings`
- `src/lib/findings/risk-matrix.ts`: `MatrixSeverity`, `severityFromMatrix`
- `src/lib/findings/sla.ts`: `SlaPolicyRow`, `dueAtFromSla`
- `src/lib/intel/exploit.ts`: `cvePattern`, `kevUrl`, `epssUrl`, `exploitDbUrl`, `normaliseCve`, `EpssResponse`, `KevFeed`, `parseEpssScore`, `cveInKev`
- `src/lib/security/upload.ts`: `maxUploadBytes`, `safeUploadFilename`, `validateUpload`, `validateContentSignature`, `detectMediaType`, `previewContentType`
- `src/server/services/evidence.ts`: `EvidenceActor`, `AnnotationOperation`, `EvidenceScopeError`, `EvidenceDuplicateError`, `uploadEvidence`, `uploadEvidenceWith`, `getEvidenceForAccess`, `blockedMalwareScanStatuses`, `evidenceAccessCondition`, `scopedEvidenceActor`, `getEvidenceLocator`, `auditEvidenceDownload`, `createEvidenceAnnotation`, `applyAnnotationOperations`, `scanEvidenceJob`, `listEngagementEvidence`, `streamToBytes`
- `src/server/services/finding-schedule.ts`: `findingScheduleDefaults`
- `src/server/services/findings.ts`: `FindingActor`, `FindingNarrativeInput`, `FindingTemplateInput`, `FindingScopeError`, `createFindingTemplate`, `reviseFindingTemplate`, `transitionTemplateReview`, `searchFindingTemplates`, `createFindingFromTemplate`, `createFindingDraft`, `compareFindingTemplate`, `updateFindingFromLatestTemplate`, `updateFindingNarrative`, `patchFindingNarrative`, `findingTransitionPermission`, `bulkFindingUpdatePermission`, `bulkUpdateFindings`, `enrichFindingIntel`, `transitionFinding`, `addFindingComment`, `linkFindingEvidence`, `createRiskMatrix`, `getEngagementFindings`, `assertFindingEngagement`
- `src/server/services/retest-api.ts`: `requestRetestForApi`

## UI components

- `src/components/markdown-field.tsx`
- `src/features/evidence/evidence-section.tsx`
- `src/features/evidence/evidence-upload-zone.tsx`
- `src/features/findings/finding-assist-panel.tsx`
- `src/features/findings/findings-section.tsx`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/v1/engagements/[id]/evidence/route.test.ts` (3 cases)
  - [ ] returns 413 for an oversized streamed body without content-length
  - [ ] accepts a body exactly at the aggregate cap
  - [ ] rejects an oversized content-length before reading the body
- `src/app/api/v1/findings/route.test.ts` (1 cases)
  - [ ] rejects a bad credential before reading the body
- `src/components/markdown-field.test.tsx` (5 cases)
  - [ ] keeps screenshots through the Tiptap editor round trip
  - [ ] inserts a screenshot with setImage
  - [ ] registers Link only once
  - [ ] drops non-http image sources
  - [ ] parses HTML inertly in htmlToMarkdown without executing inline handlers
- `src/features/findings/workflow.test.ts` (3 cases)
  - [ ] allows the formal review path
  - [ ] blocks unapproved publication
  - [ ] requires a recorded reason for an authorised override
- `src/lib/findings/cvss.test.ts` (3 cases)
  - [ ] scores the known CVSS 3.1 critical vector as 9.8
  - [ ] returns a 0–10 approximation for a CVSS 4.0 vector
  - [ ] rejects unknown prefixes and metrics
- `src/lib/findings/risk-matrix.test.ts` (2 cases)
  - [ ] returns the matching cell severity
  - [ ] returns null when axes or cell are missing
- `src/lib/findings/sla.test.ts` (3 cases)
  - [ ] prefers the client policy over the organisation default
  - [ ] falls back to the organisation policy
  - [ ] returns undefined when no policy matches
- `src/lib/intel/exploit.test.ts` (6 cases)
  - [ ] validates CVE identifiers
  - [ ] CVE-2024-1234
  - [ ] CVE-2024-12345
  - [ ] cve-2024-1234
  - [ ] builds enrichment URLs
  - [ ] parses EPSS and KEV payloads
- `src/lib/security/upload.test.ts` (6 cases)
  - [ ] normalises filenames and creates an opaque key
  - [ ] rejects a non-numeric MAX_UPLOAD_BYTES override
  - [ ] rejects executable and oversized content
  - [ ] rejects a file whose signature does not match its media type
  - [ ] accepts JSON and common image signatures
  - [ ] keeps passive media types and renders everything else as text
- `src/server/services/evidence.integration.test.ts` (5 cases)
  - [ ] validates, hashes, classifies, restricts, retains, links, and detects duplicates
  - [ ] enforces tenant, engagement, and named-user restrictions
  - [ ] preserves the source while creating annotated evidence versions
  - [ ] withholds evidence awaiting a configured scan but not when no scanner exists
  - [ ] quarantines infected evidence through the scan hook
- `src/server/services/findings.integration.test.ts` (6 cases)
  - [ ] authors, maps, reviews, versions, and searches templates
  - [ ] snapshots templates, compares explicit revisions, and versions authoring
  - [ ] rejects a late edit after concurrent review submission
  - [ ] shows private finding comments only to their author
  - [ ] enforces independent peer review, QA, approval versions, and audited overrides
  - [ ] validates accessible organisation/client risk matrices and tenant isolation
- `src/server/services/review-guards.integration.test.ts` (9 cases)
  - [ ] builds reports from QA-approved findings only and keeps withheld findings out of the client view
  - [ ] archives a published report without touching its immutable version
  - [ ] marks report generation failed even when export cleanup fails
  - [ ] denies service-account keys approval and publication
  - [ ] stops authors approving or publishing their own findings
  - [ ] gates bulk updates by permission, editable status and rolls back on failure
  - [ ] authorises retest work against the attempt
  - [ ] rejects API retests for unpublished, closed or already open findings
  - [ ] keeps client remediation updates inside the finding workflow

## Acceptance suites primarily exercising this domain

(ALL suites must pass against the Go server; these are the ones to watch.)

- `tests/testerarmy/findings.e2e.ts` (1 tests)
  - [ ] finding snapshots template and persists ${severity} severity and narrative

## Other files

- `src/features/findings/workflow.ts`

<!-- domain notes -->

## Notes and progress (findings agent, branch `rewrite/findings`)

Legend: `[x]` implemented AND exercised by a Go test, web vitest, or a manual
request against the running Go server (`S` = smoke against
`dingodocs serve` + TS-seeded DB `dingodocs_findings_smoke_e2e`).
`[~]` implemented, not exercised. `[ ]` not done.

Note: the generated skeleton above the marker is duplicated three times
(ownership.py marker-matching bug: the header prose contains the marker
string). Foundation should fix the generator; not edited here.

### Go package layout (`internal/app/findings`)

- `workflow.go` workflow.ts · `cvss.go` cvss.ts · `lib.go` risk-matrix, sla,
  qa-lint, intel/exploit, `positiveDays` (cited copy) · `upload.go`
  security/upload.ts + request-body upload caps + s3 `formatDisposition`
- `models.go` row structs in Drizzle key order · `service.go` findings.ts,
  finding-schedule.ts, retest-api.ts, engagement-panels `listEngagementQaFindings`
- `evidence.go` evidence.ts (+ `app.Evidence` port) · `annotate.go`
  applyAnnotationOperations (stdlib + x/image, replaces sharp)
- `assist.go` finding-assist parts of ai.ts (cited copy; ai.ts owned by
  integrations-ops) · `api.go` /api/v1 handlers · `actions.go` /api/app
  endpoints · `register.go` routes, ports, `evidence.scan` handler
- `localstore.go` TEMPORARY local storage fallback (cited copy of
  src/lib/storage/local.ts) used only while `d.Storage` is nil.

### HTTP routes (/api/v1)

| Route | Status | Notes |
| --- | --- | --- |
| GET `/api/v1/findings` | [x] | query zod parity (page/pageSize/engagementId/status/severity/sort/order), engagementVisibility, `{data,pagination,requestId}`; 400 on pageSize>100 |
| POST `/api/v1/findings` | [x] | auth before body (bad bearer → 401, body unread), createFindingInput, `x-dingodocs-source: mcp` provenance, dueAt `T23:59:59.999Z`, 201 |
| GET `/api/v1/findings/{id}` | [x] | 404 "Finding was not found", invisible to unassigned consultant |
| PATCH `/api/v1/findings/{id}` | [x] | patchFindingInput (changeSummary required), version bump |
| POST `/api/v1/findings/{id}/transition` | [x] | permission by target status; service key → 403 `service_account_forbidden`; invalid transition = plain Error → 500 (TS parity) |
| POST `/api/v1/findings/{id}/retest` | [x] | optional JSON body, 409 for non-retestable / open attempt, 201 attempt row, `api.retest_requested` audit, `retest.requested` event |
| POST `/api/v1/findings/{id}/evidence` | [x] | evidenceIds min1/max100, `{data:[{id}]}` |
| POST `/api/v1/findings/from-template` | [x] | unapproved template → 500 (plain Error, TS parity) |
| GET/POST `/api/v1/templates` | [x] | q/approvedOnly; create 201, stableKey slug, 400 validation |
| GET/POST `/api/v1/templates/{id}` | [x] | 404 "Template was not found", bad uuid 400, revise 201 v2, empty body 400 "Provide at least one field to revise" |
| POST `/api/v1/engagements/{id}/evidence` | [x] S | multipart, 201/207/400, duplicateId, 413 streamed + declared + exact-cap cases, service key client_visible refused |
| POST `/api/v1/evidence/{id}/download` | [x] S | bytes match, attachment disposition, `private, no-store`, audit; 303 to presigned URL when the provider implements `storage.Presigner` [~] |
| GET `/api/v1/evidence/{id}/preview` | [x] S | previewContentType, inline disposition, global preview CSP, 404 `{"error":"Evidence was not found"}` |

### Server actions → `/api/app/findings/*` (SameOrigin)

Bound `engagementId` travels in the JSON body; the record id is `{id}`.

- [x] S `createEngagementFindingAction` → POST `engagements/{id}/findings`
- [x] S `updateFindingNarrativeAction` → POST `findings/{id}/narrative` (severityLocked "on", complianceTags filter, list/mappings parsing)
- [x] S `transitionFindingAction` → POST `findings/{id}/transition` (override → finding:approve)
- [x] (Go tests) `bulkUpdateFindingsAction` service + permission; [~] HTTP endpoint `engagements/{id}/bulk-update`
- [~] `addFindingCommentAction` → `findings/{id}/comments` (service tested)
- [~] `linkFindingEvidenceAction` → `findings/{id}/evidence-links` (service tested)
- [~] `updateFindingFromTemplateAction` → `findings/{id}/apply-template` (service tested)
- [~] `enrichFindingIntelAction` → `findings/{id}/enrich-intel` returns `data:{error?}` (helpers tested; no network test)
- [~] `runFindingQaLintAction` → `engagements/{id}/qa-lint` returns `data:{issues}` (lint tested; LanguageTool path untested; no UI caller in TS either)
- [~] `createFindingTemplateAction` / `reviseFindingTemplateAction` / `transitionTemplateReviewAction` / `createRiskMatrixAction` (services tested; HTTP not)
- [~] `requestFindingAssistAction` → `findings/{id}/assist` (always 200 with FindingAssistState) / `acceptFindingAssistAction` → `findings/{id}/assist/accept`
- [x] (unit) `createEvidenceAnnotationAction` form parsing → `evidence/{id}/annotations`; annotation service [x] Go test
- CSRF: [x] S missing `X-DingoDocs-Action` → 403.

Page data: [x] S `GET library`, [x] S `GET engagements/{id}/findings`,
[x] S `GET engagements/{id}/evidence`, [~] `GET engagements/{id}/qa`.

### Pages / UI

- [~] `/findings-library` (heading "Findings Library", all forms, labels,
  search filters, review controls, risk matrices). SPA route serves 200 (S);
  not driven in a browser.
- [~] `FindingsSection`, `EvidenceSection`, `EngagementQaSection` exported from
  `web/src/domains/findings/workspace.tsx`; visible text/labels/button names
  copied verbatim from the TS components. Not browser-tested (the engagement
  page that mounts them belongs to engagements and is not on this branch).
- [x] `markdown-field` + its 5 vitest cases (web vitest).

### Ported tests (Go, against `dingodocs_findings_e2e`)

- [x] workflow.test.ts (3), cvss.test.ts (3), risk-matrix.test.ts (2),
  sla.test.ts (3), exploit.test.ts (all), upload.test.ts (6)
- [x] findings.integration.test.ts (6/6) incl. concurrent late-edit lock test
- [x] evidence.integration.test.ts (5/5)
- [x] review-guards: service-account approval denial, author self-approval,
  bulk gates + rollback, API retest rejections. NOT ported (owned by
  reports/portal): report build/archive/generation, retest attempt
  authorisation (`scheduleRetest`/`addRetestNote`), client remediation
  updates.
- [x] findings/route.test.ts (bad bearer before body), engagements/[id]/evidence
  route.test.ts (3 body-limit cases) — as HTTP tests.

### Acceptance suites

- [ ] `tests/testerarmy/findings.e2e.ts` NOT run in a browser (needs auth-core
  sign-in + engagements pages). Equivalent request-level flow for the `high`
  case passed against the Go server (S): create from template, narrative
  save with all fields + 7 compliance tags + due date persisted, 15
  transitions through publish → closed with reviewer/QA identities, author
  peer-review refused.
- [ ] `tests/e2e/auth.spec.ts` evidence/finding test, `integrations-evidence.e2e.ts`:
  request-level equivalents passed (S); browser not run.

### Deviations / known gaps

- Annotation rendering uses Go drawing (no sharp/librsvg): same geometry and
  colours, not pixel-identical; text uses a scaled 7x13 bitmap font.
- `ScopeError`/`EvidenceScopeError`/`FindingScopeError` stay unmapped (500 on
  /api/v1) exactly like TS.
- Domain events go through `d.Events` (Noop until integrations-ops).
- `evidence.scan` handler registers only if `Services.Jobs()` is set at
  findings Register time (integrations-ops installs it in Provide).
- Storage: falls back to local provider when `d.Storage` is nil.
- AI assist provider calls (OpenAI/Anthropic/Ollama) are untested.
- Comments port (`app.Comments`, owned by portal) is not used: finding
  comments insert directly as findings.ts did.
- No migration needed.
