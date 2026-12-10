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

## Notes and progress

_Domain agent: record decisions, deviations and verification here._
