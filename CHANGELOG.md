# Changelog

All notable user-facing, operational, and security changes to DingoDocs are recorded here.

## Unreleased (late December 2026)

### Added

- **Red-team, purple-team, and Essential Eight / ASD ISM report starters:** Added built-in report template starters for red-team operations, purple-team exercises, and Essential Eight / ASD ISM maturity assessments, plus a live **Compliance mapping** report section and standard `ASD ISM` and `Essential Eight ML1/ML2/ML3` finding tags.
- **Red-team oplog and purple-team timeline CSV import/export:** Added oplog and detection columns (`ended_at`, `operator`, `source_host`, `destination_host`, `tool`, `command_output`, `detection_status`, `detection_notes`, `time_to_detect_seconds`, migration `0019`), Rules of Engagement unlisted-source flagging, spreadsheet-safe **Download oplog CSV**, and **Import oplog CSV** supporting DingoDocs and Ghostwriter CSV exports (up to 5 MiB and 2,000 rows).
- **Yearly recurrence and follow-up open-finding carry-over:** Added `yearly` engagement recurrence on **Schedule** and an optional **Carry over open findings** toggle on **Create next**, copying open findings (excluding `resolved`, `risk_accepted`, and `closed`) as unshared drafts with `retest_status = pending_retest`, remapped affected assets, SLA due dates, `findingDays` retention deadlines, and initial v1 snapshots.
- **Applied scanner import undo and clean re-import:** Added **Remove draft findings from this import** (`POST /api/app/importsexchange/imports/{id}/undo`) to soft-delete unpublished findings created exclusively by an applied import and clear their import-run suppression so re-uploading the same file brings them back cleanly, while preserving published findings, findings referenced in reports, findings joined by another import, and manually removed false positives.
- **Blank finding creation without a template:** Added an inline **Or create a blank finding without a template** form (`POST /api/app/findings/engagements/{id}/custom-finding`) on the engagement **Findings** tab so testers can author bespoke findings directly.
- **Optimistic concurrency for finding narratives:** Added `expectedVersion` checking to finding narrative saves in the web UI and `PATCH /api/v1/findings/{id}` so concurrent edits from two browser tabs or REST callers supplying `expectedVersion` no longer silently overwrite earlier work.
- **Unsaved-changes guards and non-destructive session recovery:** Added `beforeunload` warnings and **Unsaved changes** indicators across long-form authoring editors (report drafts, report templates, finding narratives, engagement rules, notes, timeline events, and tasks), and preserved typed edits on `401` session expiry or MFA step-up with an inline sign-in recovery link.
- **Organisation-named invitation emails and safe re-invitations:** Invitation emails now include the organisation name in the subject and body (with control characters normalised to spaces). Re-inviting an address uses two-phase delivery so a failed email send leaves existing working links intact and overlapping sends cannot leave an invitee with no working link.
- **Local clean-checkout verification script:** Added `scripts/verify-ci.sh` to run the full CI and Trivy filesystem checks against a clean detached checkout of a single commit using a disposable local PostgreSQL 16 instance.
- **MCP and API additions:** Added the `update_engagement` MCP tool (`PATCH /api/v1/engagements/{id}`), manual finding severity locking (`severity_locked`, migration `0018`), report draft/revision discard, draft report title editing, retest cancellation, and bulk false-positive removal.

### Security

- **Cross-origin session-cookie CSRF protection on `/api/v1` and non-`/api/app` routes:** Mutating requests authenticated with a browser session cookie outside `/api/app` now refuse cross-origin `Origin` or `Sec-Fetch-Site` headers. Bearer API keys are unaffected.
- **Page-identity verification:** Mutating SPA actions now send `X-DingoDocs-User` and `X-DingoDocs-Organisation` so an open editor tab cannot save edits under a different signed-in account or organisation after switching accounts in another tab.
- **Application-clock session revocation:** Removing an organisation member stamps session revocation with the application clock so sessions created immediately before removal cannot survive a later re-invitation.
- **Complete report metadata redaction:** `redactionTerms` now scrubs cover branding (`organisationName`, `tagline`, `preparedBy`, `contactEmail`, `contactPhone`, `website`), `classification`, `documentControl`, `contacts`, `signatures`, `exam` candidate details, and finding classification/mapping fields (`cwe`, `owasp`, `cve`, `attackTechniques`, `complianceTags`, `mappings`) in addition to report sections, findings prose, scope, assets, evidence filenames, and running headers/footers across all seven export formats.
- **Organisation export secret hygiene:** Organisation data and migration exports now strip `securityPolicy.scimDomains[*].token` DNS verification tokens alongside `securityPolicy.sso.clientSecretEncrypted`.
- **Report screenshot validation and normalisation:** Embedded PNG and JPEG screenshots in report templates and drafts are fully decoded on save (rejecting truncated or corrupt images early), and valid 16-bit or Adam7 interlaced PNGs are normalised to standard 8-bit non-interlaced PNGs during export so PDF and DOCX generation succeed reliably.
- **Production startup hardening:** Enforced startup refusal for placeholder or duplicate secrets and `dingodocs seed` in `NODE_ENV=production`, added HTTP 500 panic recovery without double-writes, writable local storage checks on `/api/ready`, PostgreSQL RLS startup probing, and custom OIDC ID token and OAuth proxy state/origin verification.

### Fixed

- **Client portal feedback and notifications:** Remediation evidence uploads now show immediate inline feedback near the upload control, notify the engagement team when a client submits proof of a fix, and hide Jira issue-creation controls when no Jira integration is configured.
- **Team and former-member history:** Removing a member automatically withdraws pending invitations for their address and preserves their display name across tasks, notes, timeline entries, time entries, and runbook steps.
- **Report templates and revisions:** Superseded duplicate template names cleanly, prevented export generation on archived drafts, synchronised report classification updates with document control and headers, and cleared stale approvals when report drafts are refreshed or edited.
