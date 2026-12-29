# Upgrade and rollback runbook

## Standard upgrade procedure

1. Read the release notes and inspect any new SQL files in `internal/db/migrations/`. Confirm supported Go (1.26+), PostgreSQL (16+), and Node.js (if building the SPA from source) versions.
2. Inspect pending migrations before touching production:

```bash
DATABASE_URL="$DATABASE_URL" dingodocs migrate status
```

3. Take a coordinated database and storage backup following [Backup and restore](backup-restore.md) and record the current image digest or binary commit.
4. Rehearse the upgrade on a restored staging copy: run `dingodocs migrate`, start the new release, and verify `/api/ready`, sign-in, tenant isolation, evidence download, and a representative report export.
5. During the maintenance window:
   - Drain or stop the old application instances so background workers are not mid-job during schema changes.
   - Run the one-shot migration once (`dingodocs migrate`, or `docker compose run --rm migrate`).
   - Start the new pinned image digest or binary (`dingodocs serve`).
6. Verify after cutover:
   - Startup logs confirm `db.tenant_rls.active` and `server.listening` with no unexpected `config.*` warnings.
   - `GET /api/health` returns `200` and `GET /api/ready` returns `200` with `deadLetter: 0` (or no new dead-letter growth).
   - Sign-in, MFA/SSO, client portal visibility, evidence downloads, report checksums, and SMTP delivery work.
   - Watch structured logs (`api.error`, `http.panic`, `readiness.failed`) through the observation window.

## Rollback procedure

Database migrations are forward-only; DingoDocs does not run down-migrations against production data.

- **When the new release added only backward-compatible nullable columns or indexes** (for example `0018_finding_severity_locked`, `0019_oplog_timeline`, `0020_report_template_switch_undo`, and `0021_report_review_baseline`) and no irreversible data transformation occurred:
  1. Stop the new application instances.
  2. If the release applied `0021_report_review_baseline`, clear transient draft baselines (after rehearsing on a restored copy) so rolling back to an older binary that does not maintain `review_baseline` cannot leave stale snapshots behind on later re-upgrade: `UPDATE report_versions SET review_baseline = NULL WHERE review_baseline IS NOT NULL;`
  3. Redeploy the previous pinned image digest or binary.
  4. Verify `GET /api/ready`, sign-in, evidence downloads, and report exports.
- **When a migration modified constraints, backfilled semantics, or is not backward-compatible**:
  1. Stop all application instances to halt writes.
  2. Restore the coordinated PostgreSQL dump and object-storage snapshot taken before the upgrade, following [Backup and restore](backup-restore.md#restore-onto-a-fresh-server) (including ensuring the `dingodocs_tenant` role exists before `pg_restore`).
  3. Start the previous pinned image digest or binary and confirm `dingodocs migrate status`, `/api/ready`, and checksums before reopening traffic.

Never edit `drizzle.__drizzle_migrations` or run hand-written rollback SQL against production data without testing it on a restored copy first.

## Release-specific migration notes

### Evidence custody and report revisions (migration 0017)

Drain the old web and worker processes before resuming writes. Apply migration 0017, then start all processes from the same release. An older retention worker can still record destruction before storage succeeds. On versioned S3-compatible buckets, the worker needs permission to list bucket versions and delete object versions for the evidence prefix. Object Lock or missing permissions leave evidence pending. Inspect and retry dead-lettered `retention.delete` jobs after resolving the provider error.

For historical destruction records, run this read-only inventory on the restored database. Compare each exact storage key against the matching local object root or bucket, including all object versions and delete markers. Confirm bucket identity and listing permissions before treating an absent key as destroyed.

```sql
SELECT e.organisation_id, e.id, e.storage_provider, e.storage_key,
       e.retention_status, e.deleted_at,
       EXISTS (SELECT 1 FROM evidence_legal_holds h
               WHERE h.evidence_id = e.id AND h.released_at IS NULL) AS active_hold
FROM evidence e
WHERE e.retention_status IN ('destroyed', 'deletion_pending')
ORDER BY e.organisation_id, e.id;
```

Preserve remaining objects with active holds. Reconcile mismatches with the records owner and retain the original audit history. Archived reports disappear from portal views after this upgrade. Existing sign-offs and delivered exports require separate review where the approved version, summary, or redaction is in doubt.

Migration 0017 snapshots the currently configured redaction terms for each report's current version (reading `report_templates.definition->'variables'->>'redactionTerms'` or `clients.report_preferences->>'redactionTerms'`). Earlier releases did not record terms removed before the upgrade. Restore any such terms to the effective report configuration before refreshing or creating revisions. Each new snapshot carries its effective terms forward, including terms later removed from the defaults. An already delivered copy keeps its original contents.

### Finding severity lock, oplog timeline, draft template switching, and review diff baseline (migrations 0018 to 0021)

- **Migration 0018 (`0018_finding_severity_locked.sql`)** adds `severity_locked boolean NOT NULL DEFAULT false` to `findings`. Existing findings keep their severity with `severity_locked = false`.
- **Migration 0019 (`0019_oplog_timeline.sql`)** adds nine nullable oplog and purple-team detection columns (`ended_at`, `operator`, `source_host`, `destination_host`, `tool`, `command_output`, `detection_status`, `detection_notes`, `time_to_detect_seconds`) to `timeline_events`. Existing timeline events are preserved unchanged with `NULL` in the new fields.
- **Migration 0020 (`0020_report_template_switch_undo.sql`)** adds nullable `template_id` (`uuid REFERENCES report_templates(id) ON DELETE SET NULL`), `template_version` (`integer`), and `template_switch_undo` (`jsonb`) columns to `report_versions`, backfilling `template_id` and `template_version` from `reports` for existing versions so discarding a switched draft revision restores the previous version's template. Rollback metadata is never included in report exports or client portal responses and is cleared automatically on publication or archive.
- **Migration 0021 (`0021_report_review_baseline.sql`)** adds nullable `review_baseline jsonb` to `report_versions`. Existing report versions default to `NULL` with zero downtime; the column stores a pre-edit snapshot when a reviewer transitions a draft to `changes_requested` so the UI can show **Changes since last review request**, and is cleared automatically when the version is published, archived, or discarded. It is never emitted in exports or client portal responses.

### Security hardening notes (late December 2026)

Deployments upgrading from builds before late December 2026 should review these behavioural changes before cutover:

- **Live engagement and portal access checks on notification inbox:** `GET /api/notifications` and `POST /api/notifications` now re-verify current engagement membership (for staff) and active portal grants plus client-visible non-archived report versions (for client contacts) on every read and mark-read request, hiding notifications for engagements, reports, or clients the actor can no longer access. No database migration is required.

- **Cross-origin session-cookie CSRF checks on `/api/v1` and non-`/api/app` routes:** Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated via browser session cookies outside `/api/app` (including `/api/v1/*`, `/api/exports/organisation`, and `/api/notifications`) now refuse cross-origin requests where `Origin` or `Sec-Fetch-Site` does not match the application origin. Requests using `Authorization: Bearer <token>` API keys are unaffected. Confirm that `BETTER_AUTH_URL` and `TRUSTED_ORIGINS` match the exact public `https://` origin terminated by your reverse proxy so legitimate same-origin browser calls are not rejected.
- **Page-identity verification (`X-DingoDocs-User` and `X-DingoDocs-Organisation`):** The SPA sends the active user and organisation IDs loaded by the page on mutating actions. If someone signs out and signs in as another account (or switches organisations) in another tab, saving from the stale tab is refused rather than writing under the new account. Reload the tab to continue under the current account.
- **Application-clock session revocation on member removal:** Removing a member now records session revocation using the application clock so sessions created immediately before removal cannot remain valid if the member is later re-invited. No database migration is required.
- **Report screenshot decoding and metadata redaction:** Saving a report template or draft now validates embedded PNG/JPEG data URIs (rejecting truncated or corrupt images and templates exceeding the 64 MP aggregate pixel cap immediately) and normalises 16-bit or interlaced PNGs on export. Report redaction terms (`redactionTerms`) now also scrub cover branding, classification, document control, contacts, signatures, exam candidate fields, and finding CWE/OWASP/CVE/ATT&CK/mapping fields across all seven export formats.
- **Organisation exports strip SCIM domain verification tokens:** `POST /api/exports/organisation` (`mode=data` and `mode=migration`) now removes `securityPolicy.scimDomains[*].token` alongside `securityPolicy.sso.clientSecretEncrypted`. Domain names and verification timestamps are preserved.
- **Sandboxed evidence preview and attachment enforcement for PDFs, DOCX, MP4, and binary archives:** `GET /api/v1/evidence/{id}/preview` now sends `Content-Security-Policy` with the `sandbox` directive and forces `Content-Disposition: attachment` (preserving the real `Content-Type`) for `application/pdf`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document` (DOCX), `video/mp4`, `application/zip`, `application/vnd.tcpdump.pcap`, and `application/octet-stream` files, while rendering safe image and text formats (`PNG`, `JPEG`, `WebP`, `TXT`, `CSV`, `JSON`, `XML`, `YAML`) inline. Both the staff Evidence register and the client portal hide the inline **Preview** link on attachment-only media types while keeping **Download**.
- **Evidence upload default classification for non-restricted accounts and MCP:** Uploading evidence via `POST /api/v1/engagements/{id}/evidence` without a `classification` field now defaults to `internal` for callers without `evidence:view_restricted` (such as consultants and service accounts) when neither a non-empty `restrictionReason` (after trimming whitespace) nor `restrictedUserIds` is supplied, defaults to `restricted` whenever a non-empty `restrictionReason` or `restrictedUserIds` is supplied without a classification, and explicitly refuses `restricted` uploads without `evidence:view_restricted`. MCP `capture_evidence` now treats `classification` as optional, defaulting to `internal` (or `restricted` if a non-empty `restrictionReason` is set). Existing automation using a personal key owned by an admin or lead consultant that expects `restricted` via MCP without a `restrictionReason` should pass `classification: "restricted"` explicitly.
