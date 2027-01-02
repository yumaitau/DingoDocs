# Upgrade and rollback runbook

## Official CVSS scores (no migration)

No database migration and no new environment variables are required.

- **CVSS 4.0 scores follow the official calculation.** Earlier versions calculated their own approximation when the score was left empty. It was often too low: a vector with the official score 9.3 got 8.5. CVSS 3.1 base scores were right and stay the same. Threat, temporal, environmental and supplemental metrics are accepted now.
- **Stored scores and issued reports do not change by themselves.** To see which findings are affected, run this read-only command after the upgrade and **keep the list before anybody accepts a score**. It looks at findings, not at issued reports: once a score is accepted, the command no longer names that finding, although an issued report may still print the old score.

  ```bash
  DATABASE_URL="$DATABASE_URL" dingodocs check-cvss-scores > cvss-scores-before.txt
  ```

  It lists every finding whose stored score differs from its vector, also where somebody entered another score on purpose. Each of these findings shows **Check the CVSS score** with the official score. Somebody who may edit the finding decides. A report that is about to be issued names such scores under **Findings in this report**. For an issued report, follow [Correcting an issued assessment](user-guide.md#correcting-an-issued-assessment).

- **New vectors are checked more strictly.** CVSS 4.0 prescribes the order of the metrics, and the message gives the vector in the right order. Scripts that send vectors through the API or MCP can get `422` where a wrongly ordered vector was accepted before. Vectors already stored stay editable.
- **A new vector calculates the score again.** An API or MCP request that also sends a score keeps that score, even if it is the old one. In the web form, the score is calculated unless you change the number too.
- **Rollback:** start the previous binary. Scores accepted in the meantime stay, and the previous version refuses vectors with threat or environmental metrics when such a finding is saved.

## A4 reports, and runbooks for red and purple teams (no migration)

No database migration and no new environment variables are required.

- **A4 default paper size for new reports:** Newly created reports whose template and client do not specify a page size now default to **A4** (210 × 297 mm). Existing stored report versions (including legacy versions without an explicit `theme.pageSize` field), new revisions of existing US Letter reports, drafts that move to another template or template version naming no size, saved templates pinned to **Letter**, and clients with **Default page size** set to **Letter** keep US Letter unchanged. If the template and the client both name a size, the template comes first. To switch an existing draft to A4 (or pin a new template to US Letter), use **Page size** under **Branding and page text** in the layout editor.
- **Printing the HTML export:** HTML reports now name their page size (`@page`), A4 or US Letter as in the PDF. A browser prints them in that size rather than in its own default.
- **Red team and purple team runbooks:** Two runbooks (**Red Team Exercise (ATT&CK Operations & Governance)** and **Purple Team Exercise (Detection Validation & Coverage)**) were added to the runbook library that `dingodocs seed` writes (`runbook-library.json`, 14 templates / 149 steps total). Existing production organisations are not modified automatically (`dingodocs seed` refuses to run when `NODE_ENV=production` and organisation creation does not auto-seed runbooks). Non-production or demo environments can re-run `dingodocs seed` to insert only missing library templates by name without duplicating existing runbooks. **Do not export a migration bundle from a `dingodocs seed` demo organisation into production**—organisation migration bundles export the entire source organisation (including demo clients, engagements, findings, and existing library templates, which would duplicate records in your live organisation). Existing production organisations that want the two new runbooks should either create them directly under **Runbooks**, or export a migration bundle from an otherwise empty staging organisation containing only those two runbooks and import it via **Imports & Exports → Organisation import** (with cross-organisation handover enabled).
- **Rollback:** These two changes need no migration. Stop the new binary and start the previous binary against the same database; no rollback SQL is needed. Reports already stored with `theme.pageSize = "A4"` continue rendering as A4 on the previous binary, while newly created reports without an explicit template or client page size revert to US Letter.

## Sessions, second factors and the sign-in secret (migrations 0027 to 0029)

Migration `0027_session_limits_and_mfa` adds the singleton `installation_settings` table and nullable columns: `auth_method`, `auth_provider_id`, `auth_issuer`, `auth_client_id`, `auth_tenant` and `idle_limit_seconds` on `sessions`, and `user_verified` on `passkeys`. Migration `0028_siem_content_refusals` adds one counter to `siem_deliveries`, and `0029_siem_fair_queue` an index. It also lets `dingodocs_app`, if that role exists, delete from `siem_deliveries`. An application role with another name needs `GRANT DELETE ON TABLE siem_deliveries TO <role>;`. Without it the server logs `audit.siem.cleanup_failed` once an hour and everything else works.

- **Existing installations keep their current session limits:** When the migration runs against a database that already has rows in `users`, `organisations`, or `audit_events`, it records `legacy_preserved` (`8 hours` idle, `12 hours` absolute) so active users are not surprised by a shorter timeout. **Settings → Security and operations → Session limits** highlights this difference and offers a one-click action (or `SESSION_IDLE_MINUTES=15` / `SESSION_ABSOLUTE_HOURS=12`) to adopt the 15-minute idle / 12-hour absolute default when ready. Brand-new empty databases start with `15 minutes` idle and `12 hours` absolute (`new_install_default`).
- **Database privileges when migrations run as a separate owner role:** Migration `0027` revokes `PUBLIC` access and tenant write privileges on `installation_settings`, grants read-only `SELECT` to `dingodocs_tenant`, and grants `SELECT, UPDATE` to `dingodocs_app` when those roles exist. If your runtime connects as another non-owner role or you create `dingodocs_app` after migrating, grant it read and update access on `installation_settings` so startup reads and **Settings → Security and operations → Session limits** adoption work cleanly:
  ```sql
  GRANT SELECT, UPDATE ON TABLE installation_settings TO dingodocs_app;
  ```
- **Session limits and existing sessions:** Lower limits (from Settings or the environment) shorten existing sessions too, both the idle and the total time, and end those that were inactive for longer. Open pages follow within about three minutes. Higher limits apply to new sessions only. On an installation that keeps its earlier limits, a sign-in with **Remember me** switched off still lasts 12 hours. If `installation_settings` can't be read at start-up, the server logs `session.limits.load_failed`, uses the longer limits of earlier versions, and tries again every 30 seconds.
- **What satisfies an MFA requirement:** an enrolled authenticator app, a sign-in with a passkey that checked a PIN, fingerprint or face, or a sign-in through an identity provider the organisation trusts for MFA. A passkey without that check still signs people in, but doesn't count. They are told to set a PIN or biometrics, or to enrol an authenticator app. Sessions from before the upgrade don't record how they were signed in, so people who rely on a passkey or identity provider sign in once more. A SAML sign-in counts only for the organisation that trusts that provider. People who belong to a second organisation with an MFA requirement sign in there with password and code.
- **IdP enforces MFA with OIDC takes effect only after saving it again:** Earlier versions let you switch the option on for OIDC, but it did nothing. A stored setting still does nothing after the upgrade. To use it, open **Settings → Security and operations → Single sign-on** and save it. Google sign-ins then count only for accounts of a Google Workspace domain you have verified under **SCIM domains**, and Microsoft sign-ins only for the directory named in the issuer. SAML is unchanged.
- **Changing sign-in methods needs the second factor:** People who have a passkey or authenticator app can add, replace or remove one only after signing in with it. Entering the code on a trusted device counts. First-time enrolment works as before. For a lost passkey there is a [reset by a platform administrator](admin/admin-sops.md#a-lost-passkey-or-authenticator). Have at least two platform administrators.
- **Changing `BETTER_AUTH_SECRET` without lockouts:** two rollouts with `BETTER_AUTH_PREVIOUS_SECRET`, then `dingodocs reencrypt-auth-secrets`. Follow [SOP-02](admin/admin-sops.md#changing-the-sign-in-secret), and finish this upgrade on every server first. The server refuses to start if `BETTER_AUTH_PREVIOUS_SECRET` equals `INTEGRATION_ENCRYPTION_KEY`.
- **Rollback:** Migration `0027` adds only a standalone table and nullable columns. If you must roll back to the previous binary on the same database, stop the new binary and start the previous binary; no rollback SQL is needed and existing sessions and MFA enrolments continue working (ensure `BETTER_AUTH_SECRET` matches the secret currently used to encrypt stored rows).

## Unified audit pipeline, durable SIEM queue, audit table hardening and service-key attribution (migration 0026)

Migration `0026_audit_siem_and_hardening` creates the `siem_deliveries` table and partial indexes, adds a `BEFORE TRUNCATE` trigger (`audit_events_no_truncate`) to `audit_events`, revokes `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_events` from `PUBLIC` and `dingodocs_tenant`, revokes all privileges on `siem_deliveries` from `PUBLIC` and `SELECT`/`UPDATE`/`DELETE`/`TRUNCATE` from `dingodocs_tenant`, and grants `SELECT, INSERT` on `audit_events` and `INSERT` only on `siem_deliveries` to `dingodocs_tenant`.

- **SIEM forwarding (`SIEM_WEBHOOK_URL`):** Every audit event across all domains now queues transactionally into `siem_deliveries` and is delivered by a durable background worker (honouring `JOB_RUNTIME=disabled`) with retries for more than 7 days. `/api/ready` (`siem` field) and **Audit Log** show the state, and `dingodocs siem-resend` queues events again that were given up. Production deployments require `https://` for `SIEM_WEBHOOK_URL` and now permit operator-configured internal/private endpoints (such as `https://siem.corp.internal/ingest`). Verify `SIEM_WEBHOOK_URL` uses `https://` before starting production instances.
- **Audit CSV exports:** `GET /api/exports/audit?format=csv` now records an `audit.exported` event, sends `X-Audit-Export-Truncated`, `X-Audit-Export-Limit`, `X-Audit-Export-Row-Count`, and `X-Audit-Export-Total-Count` response headers, expands columns after the original six (`action,targetType,targetId,actorId,createdAt,requestId`) with `actorName,actorEmail,ipAddress,apiKeyId,apiKeyKind,serviceAccountName,details`, and appends a final `audit.export.truncated` marker row when matching events exceed 10,000. Update any CSV parser that expects strictly six columns.
- **Non-owner runtime database role (`MIGRATION_DATABASE_URL`):** `dingodocs migrate` (and `DINGODOCS_MIGRATE_ON_SERVE=true`) now checks `MIGRATION_DATABASE_URL` before falling back to `DATABASE_URL`. Production startups emit a non-fatal `db.audit_table_owner_warning` when `DATABASE_URL` connects as a superuser or owner of `audit_events`. An installation that connects as a superuser or as the owner needs no change and starts as before. To separate the roles, follow [Separate the roles](deployment.md#separate-the-roles) in a maintenance window. Creating the roles is not enough on an existing database: its tables have to be handed over to `dingodocs_migrator` before this role can migrate. The file `deploy/postgres/separate-roles.sql` does that, and [Go back](deployment.md#go-back) describes the way back. If `dingodocs serve` already uses a role of its own that does not own the tables, take the same steps, so that the role gets its rights on the new table `siem_deliveries`.
- **Compose files:** both bundled files still connect as the superuser of the bundled PostgreSQL. The new setting `DINGODOCS_DATABASE_URL` gives the application another role. Without it, the new files connect exactly as the previous ones.
- **Service-key attribution:** Actions authenticated with `dd_svc_` service keys now record `apiKeyId`, `apiKeyKind`, `apiKeyPrefix`, `serviceAccountId`, and `serviceAccountName` alongside the creator's `actor_id`, and are searchable and displayed in **Audit Log** and engagement **Audit History**.
- **Rollback:** Migration `0026` is additive and backward-compatible with older binaries. Stopping the new binary and starting the previous binary on the same database leaves `audit_events` readable and writable (the older binary ignores `siem_deliveries`, and existing rows remain intact for the next upgrade).

## Platform administration auditing, session revocation and organisation creation (no migration)

No database migration and no new environment variables are required.

- **Sessions end on role, password and second-factor changes:** Updating a member's organisation role (via **Settings → Security and operations** or SCIM group mapping), platform role, administrator-set password, or administrator-updated second-factor state now ends that person's active sessions in the same step so they sign in again with the updated permissions. Multi-organisation members keep their sessions in other organisations when one organisation changes their role. Users changing their own password in **Account security** end their other browser sessions when **Sign out my other devices** is ticked (ticked by default). Plan bulk role or SCIM group updates outside active authoring hours so testers do not lose unsaved browser work.
- **Organisation creation on `SIGN_UP_MODE=invite` and `closed` servers:** Only platform administrators (`BETTER_AUTH_ADMIN_USER_IDS` or `users.role` containing `admin`) can create new organisations once `SIGN_UP_MODE` is `invite` or `closed`. Confirm that every operator who needs to provision new organisations is listed in `BETTER_AUTH_ADMIN_USER_IDS` before upgrading.
- **Platform administrator audit events and alerts:** Every completed `/api/auth/admin/*` action now records a `platform_admin.*` audit event, impersonation records both the administrator and the impersonated account across audit logs, and state-changing or impersonation actions send best-effort alerts to other active platform administrators in-app (for active organisation memberships) and by email (when SMTP/SES is configured). Notifications are capped at 16 concurrent in-flight tasks (excess alerts are dropped with `auth.admin.notify_dropped` and delivery failures are logged without retries), so treat `audit_events` as the complete record. Review `BETTER_AUTH_ADMIN_USER_IDS` and `users.role` so alerts reach the intended administrators.
- **Rollback:** This release uses the same database schema. Stop the new binary and start the previous binary against the same database; no rollback SQL is needed.

## Reports after a retest (no migration)

New exports and the client's preview print the status of a finding once it has moved on since publication, for example **Resolved** or **Risk accepted**. The files staff download were generated earlier and do not change. The portal makes the client's PDF and Word files at each download, so a report that is already published shows the status there after the upgrade. It can therefore differ from a copy the client saved before.

If you sent your client the staff files of an updated report after a retest, those do not say which findings were fixed. Create a new revision, check the statuses and publish it again, or ask the client to download the report from the portal. For a finding that was retested and not resolved, older reports say only **Retested**. A new revision names the outcome: not fixed, partly fixed, or retest could not be completed.

The date of issue on new and refreshed drafts follows the time zone of the person making them. Check the time zone under **Preferences**.

## Complete lists, and settings in Compose (no migration)

- **MCP clients:** `list_engagements`, `list_findings`, `list_tasks`, `list_notes`, `list_assets` and `list_templates` now return `{ data, pagination }` instead of the bare list. Change scripts that read the answer as a list. Agents that read the tool descriptions need no change. If `dingodocs mcp` is newer than the server, the three lists without a total carry a `notice` that entries may be missing. In the REST API, `pagination` is added to assets, notes and templates, and `data` stays as it was.
- **Compose:** replace `compose.yaml` (or the root `docker-compose.yml`) with the new file to have single sign-on, job and other settings passed on. First look through `.env`: values that had no effect until now will take effect, for example a second sign-in method. The hardened stack also needs the `certs` folder beside the file. It may be empty.
- **Hosts where Docker itself has a proxy** (`proxies` in `~/.docker/config.json`): Docker gives that proxy to the containers, and the new Compose files replace its `noProxy` list with their own. Copy the list into `DINGODOCS_NO_PROXY` in `.env`. Otherwise internal services such as Ollama or a trace collector are called through the proxy. `docker compose config` doesn't show what Docker adds.
- **Deleting an account:** `POST /api/auth/admin/remove-user` answers `409` with `USER_HAS_RECORDS` when the account appears in the audit history or in records that need it. It was a `500`. Nothing is changed in either case; ban the account instead.

## Operation log: files, comparison and handover (migration 0024)

Migration `0024_operation_log_record` adds a `version` column to `timeline_events` (existing entries start at 1) and the table `timeline_event_evidence` with the same tenant isolation as other engagement records. It rewrites no existing text and needs no new setting. Follow the standard procedure below. Save open timeline edits before the cutover and reload afterwards.

Check after the upgrade:

1. Open **Timeline** on a current engagement and choose **Deconfliction**. Expect many entries under **Not checked** if permitted times were written as free text. To have them compared, create and approve a new rules version in the [form DingoDocs can read](user-guide.md#compare-the-log-with-the-rules-of-engagement). It applies to activity from its approval onwards.
2. The **unlisted RoE source** mark now accepts networks and address ranges, and uses the version of the rules approved at the time. Some marks will disappear or appear for that reason. Rules that were never approved no longer count.
3. Scripts that import oplog CSV files must supply a start time in every row. Earlier releases silently used the time of the import. Look for earlier imports whose entries all carry the same time, and correct them.
4. `GET /api/v1/engagements/{id}/timeline` now also returns `pagination`. The default page still holds 100 entries.
5. Organisation exports now contain the operation log. Exports made before this upgrade don't. Take a new one if an export is part of your records.

To go back, stop the new process and start the previous binary on the same database. It ignores the new column and table, and entries stay readable. While it runs, file links are not shown, and corrections do not raise `version`. Nothing needs to be cleared. An organisation export from the new release can be imported by the older one, which leaves the log out.

## Staff and portal handovers

The move from `7b97bae` to `2953153` and the handover fixes use the same schema. No new settings or migration are required. Follow the standard procedure below. Save open edits, record saved view names and the report version and formats for each queued export. A tab left open still runs the earlier interface. Reload after saving to pick up the new editor and account warnings.

After cutover, check the saved filters, finding version, authorised contacts and worker queue. Review contacts whose sign-in account was changed before upgrading. The upgrade cannot reconstruct prior account links or revoke earlier grants automatically. Revoke any unintended grants. Check existing report drafts for empty screenshot blocks before generation or client review. Already issued files are unchanged.

Also inspect reports already in **Client review**. The portal now refuses approval if a screenshot block lacks an accepted image. Return the report for changes, upload the image or remove the block, regenerate the exports and repeat review. Previously removed grants are not backfilled into audit history. For earlier departures also check membership removal and SCIM deactivation records. Confirm linked logins outside the first 100 choices appear as **Current account** before editing a contact.

Before closing a tab that shows **Load saved version**, load and confirm the new finding version. If the connection is still down, keep a copy of any other unsaved work and verify the saved version after cutover.

For this same-schema rollback, stop the newer process, start the pinned previous binary with the same database and storage, and repeat the checks. Keep the review and render tokens intact. Do not apply the older migration-specific cleanup below. A rollback retains saved changes and revocations but brings back the old account-link and export behaviour. Revoke grants explicitly before changing any link on older builds.

## Client erasure review

Upgrade the server and CLI together. No migration or automatic removal runs. See [Client erasure on local storage](client-erasure.md) for the owner preview, offline confirmation, recovery markers and backup exclusions.

## Container build toolchain

The production builder and development image use Go 1.27.5 on Alpine 3.24. The production runtime stays on Alpine 3.23. Operators using a private registry mirror need `golang:1.27.5-alpine3.24`. If the build cannot resolve the tag, check the mirror before rebuilding. The production `GO_VERSION` build argument defaults to `1.27.5`. Remove any older override. `ALPINE_VERSION` now selects only the runtime and still defaults to `3.23`. Rebuild to pick up the standard library fixes. Existing binaries do not change in place. No database or application settings change.

## Evidence queues and report revisions

No migration, new setting or permission change is required. Finish pending browser uploads before reloading the application. The new queue is held only on the open Evidence page. The existing defaults remain 10 GiB per organisation and 60 upload attempts per account per minute. At or above the storage limit, existing objects remain available and new uploads need [additional capacity](admin-guide.md#evidence-storage-quotas-and-upload-rate-limits). Check capacity before upgrading a populated installation.

Temporary background refresh failures now leave pending files in the open tab. Use **Refresh engagement** or **Refresh evidence** to retry the failed request. Reloading the browser still clears the queue.

Newly rendered exports include a report version label and omit bars for zero findings. Stored exports are not rewritten. A fresh client rendering can therefore look different from a previously downloaded copy. Use the portal's publication state and version number to identify the current issue. Preserve prior copies according to your records policy.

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

- **When the new release added only backward-compatible columns, tables or indexes** (for example `0018_finding_severity_locked`, `0019_oplog_timeline`, `0020_report_template_switch_undo`, `0021_report_review_baseline`, `0022_report_render_fencing`, `0024_operation_log_record`, `0026_audit_siem_and_hardening`, `0027_session_limits_and_mfa`, `0028_siem_content_refusals` and `0029_siem_fair_queue`) and no irreversible data transformation occurred:
  1. Stop the new application instances.
  2. Before redeploying an older binary that does not maintain transient review/render columns, clear the columns added by any applied migrations (after rehearsing on a restored copy):
     - If `0021_report_review_baseline` was applied: `UPDATE report_versions SET review_baseline = NULL WHERE review_baseline IS NOT NULL;`
     - If `0022_report_render_fencing` was applied: `UPDATE report_versions SET render_token = NULL, render_attempt_token = NULL WHERE render_token IS NOT NULL OR render_attempt_token IS NOT NULL;`
  3. Redeploy the previous pinned image digest or binary.
  4. Verify `GET /api/ready`, sign-in, evidence downloads, and report exports.
- **When the new release added only new tables** (`0025_cleanup_items`): redeploy the previous binary as above and leave the tables in place. The older binary ignores them, so the records are still there after the next upgrade. In the meantime:
  - Cleanup items cannot be seen or changed, and organisation exports leave them out. Keep a separate list of anything still in place at a client.
  - Client erasure still deletes the items with their engagement but does not count them.
  - Reports with a cleanup block print the heading and text without the table, and templates or drafts that contain the block cannot be saved. Refreshing findings on such a draft drops its copied items. Files already generated do not change. After upgrading again, use **Refresh findings** on open drafts.
- **When drafts or templates already use the detection block** (no migration): the older binary opens the draft and prints the heading and text without the figures. It refuses to save a draft or template that contains the block. **Refresh findings** in the older binary drops the copied figures from the draft. The operation log keeps everything they were made from. Files already generated do not change. After upgrading again, use **Refresh findings** on open drafts.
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

### Finding severity lock, oplog timeline, draft template switching, review diff baseline, and render fencing (migrations 0018 to 0023)

- **Migration 0018 (`0018_finding_severity_locked.sql`)** adds `severity_locked boolean NOT NULL DEFAULT false` to `findings`. Existing findings keep their severity with `severity_locked = false`.
- **Migration 0019 (`0019_oplog_timeline.sql`)** adds nine nullable oplog and purple-team detection columns (`ended_at`, `operator`, `source_host`, `destination_host`, `tool`, `command_output`, `detection_status`, `detection_notes`, `time_to_detect_seconds`) to `timeline_events`. Existing timeline events are preserved unchanged with `NULL` in the new fields.
- **Migration 0020 (`0020_report_template_switch_undo.sql`)** adds nullable `template_id` (`uuid REFERENCES report_templates(id) ON DELETE SET NULL`), `template_version` (`integer`), and `template_switch_undo` (`jsonb`) columns to `report_versions`, backfilling `template_id` and `template_version` from `reports` for existing versions so discarding a switched draft revision restores the previous version's template. Rollback metadata is never included in report exports or client portal responses and is cleared automatically on publication or archive.
- **Migration 0021 (`0021_report_review_baseline.sql`)** adds nullable `review_baseline jsonb` to `report_versions`. Existing report versions default to `NULL` with zero downtime; the column stores a pre-edit snapshot when a reviewer transitions a draft to `changes_requested` so the UI can show **Changes since last review request**, and is cleared automatically when the version is published, archived, or discarded. It is never emitted in exports or client portal responses.
- **Migration 0022 (`0022_report_render_fencing.sql`) and Migration 0023 (`0023_cancel_superseded_legacy_report_jobs.sql`)** add nullable `render_token text` and `render_attempt_token text` to `report_versions` and cancel superseded or stale pre-0022 tokenless `queued`/`retrying` `report.generate` jobs (keeping only the newest tokenless job per report version when that version is still awaiting a render, so an older failed `html` retry cannot finish ahead of a newer `pdf`/`docx` request and fence it out). Existing report versions default to `NULL` with zero downtime; new `report.generate` jobs carry a `renderToken` in their payload and fence claims, failure writes, and completion writes against both tokens so retrying jobs from superseded drafts or slow workers whose job lease expired cannot overwrite a newer draft, approved report, or another worker's exports. **Drain or stop all pre-0022 workers before starting the new release:** older workers ignore `render_token` and `render_attempt_token`, so running old and new binaries side by side during cutover lets an old worker overwrite an updated version. Once only the new release is running, any remaining newest tokenless `report.generate` job queued before the upgrade is allowed only when `render_token IS NULL` and `render_status IN ('queued', 'running', 'failed')`.

### Cleanup items (migration 0025)

**Migration 0025 (`0025_cleanup_items.sql`)** creates two empty tables, `cleanup_items` and `cleanup_item_evidence`, with row-level security like the other engagement tables. It changes no existing table or row, and existing templates and report versions stay as they are. Deleting an engagement deletes its items. Deleting an operation log entry only clears the link. The migration gives `dingodocs_tenant` access to both tables if that role exists. If a database administrator creates the role later, grant it these tables too.

### Detection figures (no migration)

The **Detection** view and the detection report block read fields the operation log has had since migration 0019. There is no migration, no new setting and nothing to backfill. Existing reports, saved templates and their exports stay as they are. Only new templates made from the purple team starter contain the block.

Before you use the block, look at which operation log entries are marked **Client visible**. Until now that mark did not put anything in a report. With the block, the ATT&CK IDs, outcomes and detection times of those entries reach the client. For going back to an older binary, see [Rollback procedure](#rollback-procedure).

### Security hardening notes (late December 2026)

Deployments upgrading from builds before late December 2026 should review these behavioural changes before cutover:

- **Role demotion and SCIM deactivation access cascade:** Lowering a member's organisation role to `read_only` (via **Settings -> Security and operations** or SCIM group role mapping) now downgrades all of that member's active `engagement_members` roles in the organisation to `read_only` in the same transaction; moving a member to `client_user` or `client_administrator` ends active `engagement_members` assignments and revokes active personal `dd_pat_` API/MCP keys; and SCIM user deactivation ends active `engagement_members`, removes `engagement_contacts` portal grants, and revokes active personal API/MCP keys alongside sessions and pending invitations (later SCIM reactivation restores only the organisation membership). Because raising a member's role back (or restoring a SCIM group after a brief accidental flip) does not automatically restore earlier engagement roles or revoked API keys, **Settings -> Security and operations** now shows a confirmation dialog before lowering a staff member to `read_only` or switching them to a client role. Pre-upgrade role demotions and pre-upgrade SCIM deactivations are not altered automatically because a `read_only` organisation member with a specific engagement role can be deliberate: after upgrading, run the read-only SQL checks under [Auditing pre-upgrade demoted or SCIM-deactivated members](#auditing-pre-upgrade-demoted-or-scim-deactivated-members) to confirm no unintended engagement roles or personal API keys remain. No database migration is required.
- **Client portal revision status isolation, latest-approved scope search, and closed-finding analytics:** `GET /api/app/portal/engagements/{id}` no longer leaks an unshared draft revision's workflow status in `reportStatus` on an already-published version; client search (`/api/search` and `/api/app/portal/engagements?q=`) now searches only the latest approved `scope_version` per engagement; and portal analytics plus CSV/XLSX exports report `closed`, `resolved`, and `risk_accepted` findings under their terminal status rather than under `open`, `in_progress`, `not_remediated`, or `partially_remediated` remediation states. **Note for comparisons against earlier spreadsheets:** newly exported portal CSV/XLSX files will show `closed`, `resolved`, or `risk_accepted` in the `remediationStatus` column for terminal findings that previously appeared as `open` or `in_progress`, whereas previously issued PDF, DOCX, and HTML reports remain byte-for-byte unchanged. Newly built or refreshed report `recommendations` sections also exclude `resolved`, `closed`, and `risk_accepted` findings (previously issued reports keep their stored recommendations unchanged for clients), and `remediation_letter` titles its findings section **Findings and remediation status**.
- **Per-organisation evidence storage quota and upload rate limits:** Evidence uploads now default to a 10 GiB active storage quota per organisation (`MAX_EVIDENCE_BYTES_PER_ORG=10737418240`; `0` disables) and 60 uploaded files per 60-second fixed window per actor per organisation (`MAX_EVIDENCE_UPLOADS_PER_MINUTE=60`; `0` disables), enforced across staff UI/REST uploads, MCP `capture_evidence`, and client portal remediation uploads. Client portal uploads return HTTP `413` (`storage_quota_exceeded`) or HTTP `429` (`upload_rate_limited` with `Retry-After`); direct staff REST uploads return HTTP `429` (`upload_rate_limited` with `Retry-After`) before body buffering when rate-limited (or HTTP `400` if a single batch exceeds the limit), and for quota refusals return `results` entries with `ok: false` and `error` (HTTP `413` when every file failed due to quota, HTTP `207` on mixed results, or HTTP `400` when all files failed with at least one non-quota error); MCP `capture_evidence` reads its JSON-RPC payload before calling REST and returns quota or rate-limit rejections as MCP tool errors. Deployments already holding more than 10 GiB of active (non-destroyed) evidence in one organisation, or running high-volume automated uploads above 60 files/minute per account, should set `MAX_EVIDENCE_BYTES_PER_ORG` and/or `MAX_EVIDENCE_UPLOADS_PER_MINUTE` before upgrading. No database migration is required.
- **Live engagement and portal access checks on notification inbox:** `GET /api/notifications` and `POST /api/notifications` now re-verify current engagement membership (for staff) and active portal grants plus client-visible non-archived report versions (for client contacts) on every read and mark-read request, hiding notifications for engagements, reports, or clients the actor can no longer access. No database migration is required.

- **Cross-origin session-cookie CSRF checks on `/api/v1` and non-`/api/app` routes:** Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated via browser session cookies outside `/api/app` (including `/api/v1/*`, `/api/exports/organisation`, and `/api/notifications`) now refuse cross-origin requests where `Origin` or `Sec-Fetch-Site` does not match the application origin. Requests using `Authorization: Bearer <token>` API keys are unaffected. Confirm that `BETTER_AUTH_URL` and `TRUSTED_ORIGINS` match the exact public `https://` origin terminated by your reverse proxy so legitimate same-origin browser calls are not rejected.
- **Page-identity verification (`X-DingoDocs-User` and `X-DingoDocs-Organisation`):** The SPA sends the active user and organisation IDs loaded by the page on mutating actions. If someone signs out and signs in as another account (or switches organisations) in another tab, saving from the stale tab is refused rather than writing under the new account. Reload the tab to continue under the current account.
- **Application-clock session revocation on member removal:** Removing a member now records session revocation using the application clock so sessions created immediately before removal cannot remain valid if the member is later re-invited. No database migration is required.
- **Report screenshot decoding and metadata redaction:** Saving a report template or draft now validates embedded PNG/JPEG data URIs (rejecting truncated or corrupt images and templates exceeding the 64 MP aggregate pixel cap immediately) and normalises 16-bit or interlaced PNGs on export. Report redaction terms (`redactionTerms`) now also scrub cover branding, classification, document control, contacts, signatures, exam candidate fields, and finding CWE/OWASP/CVE/ATT&CK/mapping fields across all seven export formats.
- **Organisation exports strip SCIM domain verification tokens:** `POST /api/exports/organisation` (`mode=data` and `mode=migration`) now removes `securityPolicy.scimDomains[*].token` alongside `securityPolicy.sso.clientSecretEncrypted`. Domain names and verification timestamps are preserved.
- **Sandboxed evidence preview and attachment enforcement for PDFs, DOCX, MP4, and binary archives:** `GET /api/v1/evidence/{id}/preview` now sends `Content-Security-Policy` with the `sandbox` directive and forces `Content-Disposition: attachment` (preserving the real `Content-Type`) for `application/pdf`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document` (DOCX), `video/mp4`, `application/zip`, `application/vnd.tcpdump.pcap`, and `application/octet-stream` files, while rendering safe image and text formats (`PNG`, `JPEG`, `WebP`, `TXT`, `CSV`, `JSON`, `XML`, `YAML`) inline. Both the staff Evidence register and the client portal hide the inline **Preview** link on attachment-only media types while keeping **Download**.
- **Evidence upload default classification for non-restricted accounts and MCP:** Uploading evidence via `POST /api/v1/engagements/{id}/evidence` without a `classification` field now defaults to `internal` for callers without `evidence:view_restricted` (such as consultants and service accounts) when neither a non-empty `restrictionReason` (after trimming whitespace) nor `restrictedUserIds` is supplied, defaults to `restricted` whenever a non-empty `restrictionReason` or `restrictedUserIds` is supplied without a classification, and explicitly refuses `restricted` uploads without `evidence:view_restricted`. MCP `capture_evidence` now treats `classification` as optional, defaulting to `internal` (or `restricted` if a non-empty `restrictionReason` is set). Existing automation using a personal key owned by an admin or lead consultant that expects `restricted` via MCP without a `restrictionReason` should pass `classification: "restricted"` explicitly.
- **Force logout now revokes personal API and MCP keys:** Clicking **Force logout** under **Settings -> Security and operations** (`POST /api/app/platform/revoke-user-sessions`) revokes both the member's browser sessions and their active personal `dd_pat_` API/MCP keys for that organisation (preserving service-account keys and other organisations), sends the affected member an in-app notification stating how many personal API/MCP keys were revoked (linking to `/integrations` when keys were revoked), and records `apiAccessEnded` in `authentication.sessions.admin_revoked`. Platform-admin revocation (`POST /api/auth/admin/revoke-user-sessions`) revokes the target user's sessions and personal `dd_pat_` API/MCP keys globally across all organisations (preserving service-account keys) and records `apiAccessEnded` per affected organisation. Members must generate new personal API keys after a forced logout, and administrators should separately rotate any shared service-account keys the member had access to.
- **Export concurrency protection and crash recovery:** `POST /api/exports/organisation` allows at most one in-flight full organisation export per organisation at a time (returning HTTP `429` with code `export_in_progress` and `Retry-After: 15` if another run is active; disconnecting cancels the export and releases the lock immediately), and report generation queueing caps active (`queued`, `running`, or `retrying`) report versions at 4 per organisation (excluding the requested version itself so retrying a failed version is not self-blocked; returning HTTP `429` with code `report_generation_limit` and `Retry-After: 15`). If a worker crash dead-letters a `report.generate` job, loading the report displays the reconciled `failed` state immediately and the next write action persists `render_status = 'failed'` so the report version is never permanently stuck. Automation that queues many reports in parallel should honour `Retry-After`.
- **Cross-engagement client portal security posture:** `GET /api/app/portal/engagements` now includes a cross-engagement `posture` summary and per-engagement `findingSummary` counts strictly scoped to the signed-in client contact's authorised engagements and client-visible published findings, alongside `GET /api/portal/posture/export` for a spreadsheet-safe CSV download. No database migration is required.
- **Portal immutability after closure/acceptance and export verification headers:** Client contacts can no longer edit or remove comments on unshared, `closed`, or `resolved` findings, upload remediation evidence to `closed` or `resolved` findings, add/edit/remove comments on reports that have left `client_review` (`approved` or `published`), or edit/remove comments from an earlier accepted/published report version after a newer revision enters `client_review`. Organisation exports, streamed staff report downloads (local storage and exam PDFs), and client portal exports now send `Content-Length` (plus `X-Content-Sha256` on organisation exports and streamed report exports); standard S3 and Azure staff downloads continue returning `303 See Other` presigned URLs where the storage provider supplies `Content-Length`.

#### Recovering pre-Round-6 default-restricted evidence files

Deployments upgrading from builds before late December 2026 may have historical evidence files uploaded by consultants or service accounts that were stored as `restricted` only because of the old default, leaving those files invisible to their own uploaders even after upgrading.

To audit and reclassify candidate default-restricted rows to `internal`:

1. Inspect candidate rows first with the built-in dry-run command (read-only; makes no database changes):

```bash
DATABASE_URL="$DATABASE_URL" dingodocs fix-restricted-evidence
# Or restrict to one organisation:
DATABASE_URL="$DATABASE_URL" dingodocs fix-restricted-evidence --org <organisation-uuid>
```

2. Inspect exact filenames and uploaders with this equivalent read-only SQL query before applying changes (especially if a consultant may have intentionally uploaded a `restricted` file without a restriction reason before Round 6, which cannot be distinguished from the old default without reviewing filenames):

```sql
SELECT e.organisation_id, e.engagement_id, e.id, e.original_filename, e.uploaded_by, e.created_at
FROM evidence e
JOIN organisations o ON o.id = e.organisation_id AND o.deleted_at IS NULL
WHERE e.classification = 'restricted'
  AND e.deleted_at IS NULL
  AND coalesce(btrim(e.restrictions->>'reason'), '') = ''
  AND (
    e.restrictions->'userIds' IS NULL
    OR jsonb_typeof(e.restrictions->'userIds') <> 'array'
    OR jsonb_array_length(e.restrictions->'userIds') = 0
  )
  AND NOT EXISTS (
    SELECT 1 FROM audit_events ae
    WHERE ae.organisation_id = e.organisation_id
      AND ae.action = 'evidence.reclassified'
      AND ae.target_id = e.id::text
      AND ae.metadata->>'to' = 'restricted'
  )
  AND e.uploaded_by IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM organisation_members om_act
    WHERE om_act.organisation_id = e.organisation_id
      AND om_act.user_id = e.uploaded_by
      AND om_act.deleted_at IS NULL
  )
  AND NOT EXISTS (
    SELECT 1 FROM organisation_members om
    WHERE om.organisation_id = e.organisation_id
      AND om.user_id = e.uploaded_by
      AND om.deleted_at IS NULL
      AND om.role::text IN (
        'platform_administrator', 'organisation_owner',
        'organisation_administrator', 'engagement_manager',
        'lead_consultant', 'reviewer'
      )
  )
  AND NOT EXISTS (
    SELECT 1 FROM engagement_members em
    WHERE em.organisation_id = e.organisation_id
      AND em.engagement_id = e.engagement_id
      AND em.user_id = e.uploaded_by
      AND em.role::text IN (
        'platform_administrator', 'organisation_owner',
        'organisation_administrator', 'engagement_manager',
        'lead_consultant', 'reviewer'
      )
  )
ORDER BY e.organisation_id, e.created_at, e.id;
```

3. When you have confirmed the candidate set, run the command with `--apply`:

```bash
DATABASE_URL="$DATABASE_URL" dingodocs fix-restricted-evidence --apply
# Or for one organisation:
DATABASE_URL="$DATABASE_URL" dingodocs fix-restricted-evidence --org <organisation-uuid> --apply
# Only after inspecting NULL-uploader rows (service accounts vs deleted users):
DATABASE_URL="$DATABASE_URL" dingodocs fix-restricted-evidence --include-null-uploader --apply
```

The command runs inside a per-organisation tenant transaction, prints each organisation as it commits, updates only active `restricted` files that have no `restrictions.reason`, no `restrictions.userIds`, no `evidence.reclassified` audit event moving them to `restricted`, and an active (non-deleted) uploader lacking `evidence:view_restricted` on both the organisation and the engagement, and records an `evidence.bulk_reclassified` audit event per affected organisation. Files with a restriction reason, a named viewer list, a manual reclassification to `restricted`, a privileged uploader, or a removed uploader are skipped automatically. Files with `uploaded_by IS NULL` (which can come from either a service-account upload or a deleted user via `ON DELETE SET NULL`) are also skipped by default and reported separately; inspect them with SQL and pass `--include-null-uploader` only after confirming none came from a deleted privileged user. Because pre-Round-6 uploads by a consultant who explicitly selected `restricted` without a reason cannot be distinguished automatically from the old default, always inspect the dry-run inventory before running `--apply`. Re-running the command after applying reports zero matches.

#### Auditing pre-0022 report exports (`dingodocs verify-report-exports`)

If an installation ran before migration `0022` (or experienced worker crashes or storage faults while generating reports), a stale retrying `report.generate` job could have left an `approved` or `published` report version with partial formats (for example only `html` without `pdf` or `docx`), missing storage objects, checksum mismatches, or stored export files whose contents diverge from `report_versions.content`.

Run the read-only verification CLI after upgrading (using the same `DATABASE_URL` and `STORAGE_PROVIDER` / `LOCAL_STORAGE_ROOT` / `S3_*` / `AZURE_*` environment variables as `dingodocs serve`):

```bash
# Audit all approved, published, and client_review versions (default):
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-report-exports

# Scope to one organisation or emit machine-readable JSON:
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-report-exports --org <organisation-uuid> --json

# Check every report version status (including draft/superseded):
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-report-exports --all
```

The command never modifies the database or object storage, checks storage health first so a storage outage fails fast instead of looking like data loss, audits historical superseded versions that have `published_at` set whenever `published` is in `--statuses`, and paginates report versions in batches. It exits `0` when all checked versions pass and `1` when any discrepancy is reported (`render_not_completed`, `render_failed`, `missing_exports`, `missing_standard_format`, `rendered_after_publish`, `legacy_key_mismatch`, `invalid_content`, `missing_object`, `storage_error`, `read_error`, `missing_checksum`, `checksum_mismatch`, `legacy_checksum_mismatch`, `corrupt_format`, or `stale_content`).

**Verification limits by format:** `json` exports are compared in full against `report_versions.content`; `html`, `markdown`, and `docx` check the report title plus (when a `findings` or `recommendations` section is present) finding identifiers, titles, and severities and recommendation identifiers and titles; `pdf`, `xlsx`, and `pptx` verify object existence, SHA-256 checksums, and container/header integrity (`%PDF-`/`%%EOF` or valid ZIP) without parsing rendered body text. A clean result on a PDF-only version therefore confirms storage integrity and checksums, not that the rendered PDF prose still matches later edits to `report_versions.content`; inspect or regenerate any pre-0022 PDF-only report where stale retries are suspected.

How to remediate any flagged report version:

1. **Flagged `approved` or `client_review` version (not yet published):** Open the report in DingoDocs, verify the draft content matches the approved text, and click **Queue generation** to regenerate fresh PDF, DOCX, and companion exports under migration `0022` render fencing before publishing.
2. **Flagged `published` (immutable) version:** Do not edit `report_versions` in place. Inspect the stored object and compare it against what was delivered to the client; if a corrupted or stale copy was issued, use **Create new revision** in DingoDocs to issue a clean numbered revision (`v2`, `v3`, ...) with freshly generated exports, publish it, and notify the client contact through the portal. If a storage object is missing because of a storage outage, restore the object from your storage backup first and re-run `dingodocs verify-report-exports` to confirm checksums match.

#### Auditing pre-upgrade demoted or SCIM-deactivated members

Deployments upgrading from builds before the role-demotion cascade should run these two read-only SQL queries after upgrading to check whether any member demoted or deactivated before the upgrade still retains elevated engagement write roles or active personal API keys:

```sql
-- 1. Active read_only or client organisation members who still hold elevated engagement_members roles
SELECT o.name AS organisation, u.email, om.role AS org_role,
       e.reference AS engagement, em.role AS engagement_role
FROM organisation_members om
JOIN organisations o ON o.id = om.organisation_id AND o.deleted_at IS NULL
JOIN users u ON u.id = om.user_id
JOIN engagement_members em ON em.organisation_id = om.organisation_id
  AND em.user_id = om.user_id AND em.deleted_at IS NULL
JOIN engagements e ON e.id = em.engagement_id AND e.deleted_at IS NULL
WHERE om.deleted_at IS NULL
  AND (
    (om.role = 'read_only' AND em.role <> 'read_only')
    OR om.role IN ('client_user', 'client_administrator')
  )
ORDER BY o.name, u.email, e.reference;

-- 2. Soft-deleted organisation members (for example pre-upgrade SCIM deactivations)
--    or client-role members who still hold active engagement memberships or personal API keys
SELECT o.name AS organisation, u.email, om.role AS org_role, om.deleted_at,
       (SELECT count(*) FROM engagement_members em
        WHERE em.organisation_id = om.organisation_id AND em.user_id = om.user_id AND em.deleted_at IS NULL) AS active_engagements,
       (SELECT count(*) FROM api_keys k
        WHERE k.organisation_id = om.organisation_id AND k.user_id = om.user_id
          AND k.kind = 'personal' AND k.revoked_at IS NULL
          AND (k.expires_at IS NULL OR k.expires_at > now())) AS active_personal_keys
FROM organisation_members om
JOIN organisations o ON o.id = om.organisation_id AND o.deleted_at IS NULL
JOIN users u ON u.id = om.user_id
WHERE (om.deleted_at IS NOT NULL OR om.role IN ('client_user', 'client_administrator'))
  AND (
    EXISTS (SELECT 1 FROM engagement_members em WHERE em.organisation_id = om.organisation_id AND em.user_id = om.user_id AND em.deleted_at IS NULL)
    OR EXISTS (SELECT 1 FROM api_keys k WHERE k.organisation_id = om.organisation_id AND k.user_id = om.user_id AND k.kind = 'personal' AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()))
  )
ORDER BY o.name, u.email;
```

For any unintended rows returned:

- **Active `read_only` or client-role members (query 1, or query 2 with `deleted_at IS NULL`):** Lower the member's role on each engagement's **Team** tab, or re-apply their organisation role change under the new release so the cascade cleans up the remaining access and records an audit event. Use **Force logout** under **Settings -> Security and operations** only to end active sessions and personal API/MCP keys; it does not change engagement roles. Re-run query 1 afterwards to confirm no unintended rows remain.
- **Soft-deleted pre-upgrade members (query 2 with `deleted_at IS NOT NULL`, for example pre-upgrade SCIM deactivations):** **Remove** and **Force logout** in the UI apply only to active members, so either run a direct database cleanup for the confirmed `organisation_id` and `user_id` (`UPDATE engagement_members SET deleted_at = now() WHERE organisation_id = $1 AND user_id = $2 AND deleted_at IS NULL;` and `UPDATE api_keys SET revoked_at = now() WHERE organisation_id = $1 AND user_id = $2 AND kind = 'personal' AND revoked_at IS NULL;`), or temporarily reactivate and remove the member if you prefer an audited UI action.

#### Verifying stored evidence files (`dingodocs verify-evidence`)

After an upgrade, backup restore, or storage migration, run the read-only `dingodocs verify-evidence` command alongside `dingodocs verify-report-exports` to confirm every active (non-destroyed) evidence file exists in storage and matches its recorded `size_bytes` and `sha256`:

```bash
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-evidence
```

Pass `--org <uuid>` to scope to one organisation, `--include-deleted` to also check soft-deleted rows that are not `destroyed` or `deletion_pending` (rows already claimed for retention purge in `deletion_pending` remain excluded even with `--include-deleted`), or `--json` for machine-readable output. It exits `0` when clean and `1` when any object is missing, unreadable, or checksum-mismatched.
