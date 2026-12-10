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

Legend: `[x]` implemented AND exercised by a committed Go test or web vitest
(DB tests against a migrated `_e2e` database), `[x] B` additionally driven
in a browser by an acceptance suite (see "Acceptance suites"). `[~]`
implemented, not exercised. `[ ]` not done. Manual smoke results from the
first pass are no longer used as evidence: every endpoint below has a
committed, reproducible test.

Note: the generated skeleton above the marker is duplicated three times
(ownership.py marker-matching bug: the header prose contains the marker
string). Foundation should fix the generator; not edited here.

### Go package layout (`internal/app/findings`)

- `workflow.go` workflow.ts · `cvss.go` cvss.ts · `lib.go` risk-matrix, sla,
  qa-lint, intel/exploit, `positiveDays` (cited copy) · `upload.go`
  security/upload.ts + request-body upload caps + s3 `formatDisposition`
- `models.go` row structs in Drizzle key order · `service.go` findings.ts,
  finding-schedule.ts, retest-api.ts, engagement-panels `listEngagementQaFindings`
- `evidence.go` evidence.ts · `port.go` the `app.Evidence` port + its
  extension `EvidencePort.UploadWith` · `annotate.go` applyAnnotationOperations
  (stdlib + x/image, replaces sharp)
- `finding_library.go` + `finding_library.json` src/db/seeds/finding-library.ts
  (`FINDING_LIBRARY`, `seedFindingLibrary`); JSON dumped from TS by
  `testdata/dump-finding-library.ts`
- `jsparse.go` V8-identical `JSON.parse` SyntaxError text and the JS-semantics
  `validateRiskMatrix` (TypeError text), fixture `testdata/v8-json-errors.json`
  generated by node (`testdata/gen-v8-json-errors.mjs`)
- `assist.go` finding-assist parts of ai.ts (cited copy; ai.ts owned by
  integrations-ops) · `api.go` /api/v1 handlers · `actions.go` /api/app
  endpoints · `register.go` routes, ports, `evidence.scan` handler
- `localstore.go` local storage fallback (cited copy of
  src/lib/storage/local.ts) used only when `d.Storage` is nil, i.e. never once
  integrations-ops is merged (its `Provide` installs local/s3/minio/r2/azure).

### HTTP routes (/api/v1)

| Route | Status | Notes |
| --- | --- | --- |
| GET `/api/v1/findings` | [x] | query zod parity (page/pageSize/engagementId/status/severity/sort/order), engagementVisibility, `{data,pagination,requestId}`; 400 on pageSize>100 |
| POST `/api/v1/findings` | [x] | auth before body (bad bearer → 401, body unread), createFindingInput, `x-dingodocs-source: mcp` provenance, dueAt `T23:59:59.999Z`, 201 |
| GET `/api/v1/findings/{id}` | [x] | 404 "Finding was not found", invisible to unassigned consultant |
| PATCH `/api/v1/findings/{id}` | [x] | patchFindingInput (changeSummary required), version bump |
| POST `/api/v1/findings/{id}/transition` | [x] | permission by target status; service key → 403 `service_account_forbidden`; invalid transition = plain Error → 500 (TS parity) |
| POST `/api/v1/findings/{id}/retest` | [x] | optional JSON body, 409 for non-retestable / open attempt, 201 attempt row, `api.retest_requested` audit, `retest.requested` event (payload/title/actionUrl asserted; not emitted on 409) |
| POST `/api/v1/findings/{id}/evidence` | [x] | evidenceIds min1/max100, `{data:[{id}]}` |
| POST `/api/v1/findings/from-template` | [x] | unapproved template → 500 (plain Error, TS parity) |
| GET/POST `/api/v1/templates` | [x] | q/approvedOnly; create 201, stableKey slug, 400 validation |
| GET/POST `/api/v1/templates/{id}` | [x] | 404 "Template was not found", bad uuid 400, revise 201 v2, empty body 400 "Provide at least one field to revise" |
| POST `/api/v1/engagements/{id}/evidence` | [x] B | multipart, 201/207/400, duplicateId, 413 streamed + declared + exact-cap cases, service key client_visible refused |
| POST `/api/v1/evidence/{id}/download` | [x] B | bytes match, attachment disposition, `private, no-store`, audit; **303 to the presigned URL** when the provider implements `storage.Presigner` (120s, filename + content type passed; audited; `TestRetestAndDownloadPorts`) |
| GET `/api/v1/evidence/{id}/preview` | [x] B | previewContentType, inline disposition, global preview CSP, 404 `{"error":"Evidence was not found"}`; streams even on presigning stores (TS parity) |

### Server actions → `/api/app/findings/*` (SameOrigin)

Bound `engagementId` travels in the JSON body; the record id is `{id}`.
All covered by `actions_http_test.go` (`TestFindingActionsHTTP`), which
mounts the routes behind the same `httpx.SameOrigin` as `server.New` and
asserts status, error code and exact message for the guard order (auth →
bound-id zod → permission → assertFindingEngagement → body zod), the
`422 action_failed` mapping and the DB-error fallback.

- [x] B `createEngagementFindingAction` → POST `engagements/{id}/findings` (401/400/403 order, assets, duplicate identifier → fallback "Finding could not be created", foreign template/asset scope errors)
- [x] B `updateFindingNarrativeAction` → POST `findings/{id}/narrative` (severityLocked "on", cvssScore regex, complianceTags filter, list/mappings parsing, due date, other-engagement scope error)
- [x] B `transitionFindingAction` → POST `findings/{id}/transition` (permission by target status, override → finding:approve, workflow error text, `finding.transitioned` event + audit)
- [x] `bulkUpdateFindingsAction` → POST `engagements/{id}/bulk-update` (enum zod, permission from update, per-id assert, non-UUID → "Bulk update failed")
- [x] `addFindingCommentAction` → `findings/{id}/comments` (zod; team comment emits `comment.created` with TS title/actionUrl/payload; private emits nothing)
- [x] `linkFindingEvidenceAction` → `findings/{id}/evidence-links` (idempotent, scope error, non-UUID fallback)
- [x] `updateFindingFromTemplateAction` → `findings/{id}/apply-template` ("No newer approved template is available")
- [x] `enrichFindingIntelAction` → `findings/{id}/enrich-intel` returns `data:{}` / `data:{error}`: EPSS and KEV are fetched **in parallel** (Promise.all; asserted by a stub that only answers once both requests are in flight), shared 8s budget, `Intel providers returned HTTP n` with the EPSS status winning, `response.json()` SyntaxError text, exploit-db reference appended once, `finding.intel_enriched` audit metadata
- [x] `runFindingQaLintAction` → `engagements/{id}/qa-lint` returns `data:{issues}` incl. the LanguageTool path (stub server)
- [x] `createFindingTemplateAction` / `reviseFindingTemplateAction` / `transitionTemplateReviewAction` / `createRiskMatrixAction` (template:manage, stable-key conflict text, review transitions, V8 `JSON.parse` message, `validateRiskMatrix` TypeError text, foreign client, versioning)
- [x] `requestFindingAssistAction` → `findings/{id}/assist` (always 200; success `{draft,field,message}`, failure `{error}` only) incl. **OpenAI / Anthropic / Ollama provider calls** against a stub (request bodies/headers, `output_text` `??` semantics, first-item semantics, HTTP and invalid-JSON errors, zod provider enum message, `ai_assist_runs` + `ai.draft.generated` audit) / `acceptFindingAssistAction` → `findings/{id}/assist/accept`
- [x] `createEvidenceAnnotationAction` → `evidence/{id}/annotations` (zod, staff-only evidence:upload, sharp-equivalent errors, version 2 + `evidence_annotations` row)
- [x] CSRF: missing `X-DingoDocs-Action`, cross origin, no origin → 403 `csrf_failed`; `Sec-Fetch-Site: same-origin` accepted; GETs not gated.

Page data (all [x]): `GET library` (ordered struct, org-scoped clients),
`GET engagements/{id}/findings`, `GET engagements/{id}/evidence` (**trimmed**
to the eight fields EvidenceSection rendered: no storage key/provider,
restrictions, encryption metadata or scanner result), `GET engagements/{id}/qa`.
Unknown, invalid or soft-deleted engagement ids are 404 (getEngagementWorkspace
returned null even for org-wide roles); unauthenticated 401.

Response shapes: the action success body is the ordered struct
`{"ok":true,"data"?}` and all page data are structs (contract key order).

### Cross-domain ports (owner: findings)

- `app.Evidence` (`Upload`, `AccessCondition`, `ScopedActor`) plus the
  extension **`EvidencePort.UploadWith(ctx, actor, app.EvidenceUpload,
  onStored func(ctx, app.EvidenceRecord) error)`** in `port.go`. Only `app.*`
  types, so imports-exchange declares the method set locally and
  type-asserts `d.Services.Evidence()` without importing this package. It is
  uploadEvidenceWith: the evidence row, asset links, `evidence.scan` job and
  `evidence.uploaded` audit plus `onStored` commit in one tenant transaction;
  on any failure the transaction rolls back and the stored object is
  destroyed/deleted (`TestEvidencePortUploadWith`). **imports-exchange still
  carries its own copy (`importsexchange/evidence.go`, TODO(findings)); the
  integrator should switch `uploadSource` to this port.**
- `app.Findings` (`Transition`, `ScheduleDefaults`).
- `evidence.scan` job handler: registered in `Register` when the Jobs port is
  installed (integrations-ops `Provide` runs first in `serve`), otherwise
  lazily on the next upload; logs `evidence.scan_handler_unavailable` when a
  scanner is configured without a handler (`TestEvidenceScanHandlerRegistration`).

### Pages / UI

- [x] B `/findings-library`: heading "Findings Library" (platform.spec "owner can
  reach every workspace", Tester Army shell/screens). Document title is now
  the root default "DingoDocs" (the Next page had no metadata).
- [x] B `FindingsSection`, `EvidenceSection`, `EngagementQaSection` exported from
  `web/src/domains/findings/workspace.tsx`, rendered by the engagements page
  on the integrated tree. Query failures are thrown to the route error
  boundary (`RouteError`, like error.tsx) instead of rendering an empty tab;
  actions and uploads refresh `["findings"]` **and** `["engagements"]` queries
  (revalidatePath re-rendered the whole engagement page). Web vitest:
  `workspace.test.tsx`.
- [x] `markdown-field` + its 5 vitest cases (web vitest).

### Ported tests (Go)

- [x] workflow.test.ts (3), cvss.test.ts (3), risk-matrix.test.ts (2),
  sla.test.ts (3), exploit.test.ts (all), upload.test.ts (6)
- [x] findings.integration.test.ts (6/6) incl. concurrent late-edit lock test
- [x] evidence.integration.test.ts (5/5)
- [x] review-guards.integration.test.ts, **all 9 cases ported** (OWNERSHIP
  assigns the file to findings; the cases that exercise other domains'
  services live with those services, since findings cannot import them):
  - findings (`TestReviewGuards`): service-account approval denial, author
    self-approval, bulk gates + rollback, API retest rejections;
  - reports (`rewrite/reports`, `internal/app/reports/gaps_db_test.go`
    `TestReportReviewGuards`): "builds reports from QA-approved findings
    only…", "archives a published report…", "marks report generation failed
    even when export cleanup fails";
  - portal (`rewrite/portal`, `internal/app/portal/portal_db_test.go`
    `TestReviewGuards`): "authorises retest work against the attempt's
    engagement", "keeps client remediation updates inside the finding
    workflow".
  All 9 verified passing on a local merge of every rewrite/* branch.
- [x] findings/route.test.ts (bad bearer before body), engagements/[id]/evidence
  route.test.ts (3 body-limit cases): HTTP tests.
- [x] finding-library seed: 130 templates (the review's "133" counted
  `stableKey:` text occurrences; `FINDING_LIBRARY.length` is 130 under tsx),
  approved v1 rows, existing stable keys skipped, idempotent
  (`TestSeedFindingLibrary`). tooling's seed also embeds its own dump of the
  same JSON (`internal/app/tooling/seed`); the integrator should call
  `findings.SeedFindingLibrary` from there or keep one copy.

### Acceptance suites (run 2026-12-11 against `bin/dingodocs serve` built from a local merge of every rewrite/* branch; disposable `_e2e` DBs on a host Postgres 17)

- [x] B Playwright `tests/e2e/auth.spec.ts` "evidence and finding workspaces
  expose their secure core flows": **passed** (chromium + mobile-chrome).
- [x] B Playwright `tests/e2e/platform.spec.ts` "owner can reach every workspace…"
  (incl. `/findings-library` heading): passed (both projects). The same file's
  "user time zone preference persists" failed (POST `/account/preferences`
  never seen; platform/auth-core area, not findings).
- [x] B Tester Army `integrations-evidence.e2e.ts`: 5/5 passed (desktop + mobile).
- [x] B Tester Army `screens.e2e.ts`: 72/72 passed per target (Findings, Evidence
  and QA tabs, checkSelectOptions).
- [x] B Tester Army `shell.e2e.ts`: Findings Library navigation passed; "portal
  sign-out revokes its own fresh session" failed (lands on
  `/sign-in?next=%2Fportal` instead of `/sign-in`; auth-core/portal sign-out,
  not findings).
- [x] B Tester Army `imports`, `reports`, `portal`, `routes`: passed (desktop).
- [ ] **Tester Army `findings.e2e.ts` as written: 0/5.** It reads
  `select[name="templateId"] option` with `browser.evaluate` immediately after
  `app.open` (which only waits for `load`). Under SSR the select was in the
  initial HTML; in the SPA the page is still showing `status "Loading"` 11ms
  later, so the value is `undefined`. With one inserted
  `await expect(screen.getByLabel("Approved template")).toBeVisible()` before
  that line (a local, uncommitted copy), **all 5 severities pass on desktop
  and mobile**, i.e. the whole flow (snapshot, narrative, compliance tags,
  due date, review/QA/publish/remediation/retest/close) works. Fixing it
  needs either that one-line test change (acceptance tests are not ours to
  edit; documented for the integrator) or the SPA blocking `load` until the
  first data render, which a client-rendered app cannot do. Classified as an
  unavoidable SSR → SPA behaviour difference.

### Deviations / known gaps

- Annotation rendering uses Go drawing (no sharp/librsvg): same geometry,
  colours, opacity and stroke widths; text now uses Go Medium 24px / Go Bold
  20px TrueType faces (anti-aliased) instead of librsvg's sans-serif 600/700.
  Not pixel-identical, so annotated evidence in reports looks slightly
  different from TS output.
- Annotation resource limits: images over sharp's `limitInputPixels`
  (268,402,689 px) are rejected from the header ("Input image exceeds pixel
  limit") before any pixel buffer is allocated; annotation work is serialised
  (one decoded image per process); blurs with radius > 24 use a three-pass box
  approximation (O(w·h), sigma-independent). Below that limit a large
  image still costs w·h·4 bytes (up to ~1 GiB at the limit), as it did
  under sharp.
- Error text parity fixes: non-UUID ids behave like the Postgres 22P02 error
  TS hit (500 on /api/v1, fallback message in actions); duplicate finding
  identifier → fallback; risk-matrix JSON/shape errors use V8's exact
  messages.
- `ScopeError`/`EvidenceScopeError`/`FindingScopeError` stay unmapped (500 on
  /api/v1) exactly like TS.
- Domain events (`finding.transitioned`, `comment.created`,
  `retest.requested`) are emitted to `d.Events` with TS payloads, asserted in
  tests with a recorder. Delivery (notifications/webhooks) is integrations-ops'
  `Emitter`, installed by its `Provide`. On the merged tree the server runs it;
  findings does not test delivery itself.
- Storage: S3/MinIO/R2/Azure come from integrations-ops `Provide`
  (`objstore`); the 303 presign path is tested here with a fake Presigner.
  On the findings branch alone (integrations-ops `Provide` is a stub) only
  `STORAGE_PROVIDER=local` works.
- AI assist: assist.go remains a cited copy of ai.ts's finding-assist parts
  (integrations-ops also exposes `RequestFindingAssist` on its Port).
  Behaviour now matches TS for output parsing and errors and is tested; the
  integrator should dedupe onto integrations-ops' implementation.
- Comments port (`app.Comments`, owned by portal) is not used: finding
  comments insert directly as findings.ts did (findings.ts never called
  comments.ts, so no mentions/notifications were lost). The contract's port
  table lists findings as a consumer; switching would change behaviour.
- `/templates` pages belong to reports (OWNERSHIP.md).
- Context7 had no quota; x/image (opentype, gofont), TanStack Query
  `throwOnError` and pgx APIs were used from existing knowledge and verified
  only by compiling and running the tests.
- No migration needed.
