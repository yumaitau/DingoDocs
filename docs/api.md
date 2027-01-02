# API and automation

The REST API is versioned under `/api/v1`; the OpenAPI 3.1 document at `/api/openapi` is the source of truth for paths, query parameters, bodies, errors, and authentication. Clients, engagements, findings, reports, tasks, timeline events, assets, notes and templates are paginated with `page` and `pageSize`, documented filtering/sorting, and a `{ data, pagination, requestId }` envelope. `pagination.total` counts every match, so compare it with what you received and ask for the next `page`. The default `pageSize` is 25 and the maximum 100, except for timeline events and notes (default 100), assets (default and maximum 500) and templates (always 200). Other JSON responses use `{ data, requestId }` without pagination. Cleanup items come as one complete list. Evidence upload (`POST /api/v1/engagements/{id}/evidence`) returns `{ results }` with one entry per file. If `classification` is omitted, callers holding `evidence:view_restricted` (or any caller supplying `restrictionReason` or `restrictedUserIds`) default to `restricted`, while callers without `evidence:view_restricted` (including consultants and service-account keys) who do not supply restriction fields default to `internal` so uploaded files remain visible to the caller and SHA-256 duplicate detection works as expected. Requesting `restricted` or `client_visible` (explicitly or via restriction fields) without `evidence:view_restricted` is refused. Errors use `{ error: { code, message, details? }, requestId }`. A well-formed request that a business rule refuses returns 422 `action_failed` with the reason in `message`; 500 `internal_error` is reserved for faults on the server. The evidence and report file routes instead return `{ error: "message" }` when the file is not found. Those four routes (evidence download and preview, report preview and export download) accept a browser session only, not an API key. `GET /api/v1/evidence/{id}/preview` sets a sandboxed `Content-Security-Policy` (`sandbox`) and renders only safe inline image and text media types (`image/png`, `image/jpeg`, `image/webp`, `text/plain`, `text/csv`, `application/json`, `application/xml`, `application/yaml`) with `Content-Disposition: inline`; active document formats (`application/pdf`, `application/vnd.openxmlformats-officedocument.wordprocessingml.document`), video (`video/mp4`), and binary archives (`application/zip`, `application/vnd.tcpdump.pcap`, `application/octet-stream`) always return `Content-Disposition: attachment` with their actual `Content-Type`.

JSON request bodies are limited to 1 MiB (scanner imports to about 4 MB, for up to 2,000,000 bytes of scanner output). A larger body returns `413 payload_too_large`.

Create personal access tokens or service-account keys under **Integrations and automation**. Select the minimum scopes and an expiry (90 days by default, 365 days at most). A scope is not enough on its own: a personal key also needs its owner's role permissions, and service-account keys are limited as described in [Agent workflows](agent-workflows.md). Plaintext beginning `dd_pat_` or `dd_svc_` is displayed once; only its prefix and SHA-256 hash are stored. Send it as `Authorization: Bearer <token>`. Personal keys stop working immediately when their owner leaves the organisation, is disabled, or has an administrator run **Force logout** (`POST /api/app/platform/revoke-user-sessions`), and revoked/expired credentials are rejected. Resource queries always derive the organisation from the credential and ignore client-supplied tenant identifiers. Mutating requests to `/api/v1` authenticated with a browser session cookie instead of a Bearer key require a matching same-origin request (`Origin` or `Sec-Fetch-Site`); cross-origin browser requests are refused.

Live-testing scopes include `notes:write` (testing-journal notes, timeline events and cleanup items) and `imports:write` (scanner ingest). Scanner ingest always creates **draft** findings; send `combine: true` to make one finding for records with the same title and severity. There is no API to publish a finding from MCP.

```bash
curl -H "Authorization: Bearer $DINGODOCS_API_KEY" \
  'https://dingodocs.example/api/v1/findings?page=1&pageSize=25&severity=high'
```

`PATCH /api/v1/engagements/{id}` (MCP `update_engagement`, scope `engagements:write`) changes an engagement's name, reference, type, classification, dates, reporting deadline, objectives, assumptions, constraints and dependencies. Omitted fields are unchanged and `null` clears a date or a text. Send the `version` you read to refuse the change if someone else edited it first. Requires a personal key whose owner holds `engagement:edit`; service-account keys are refused.

`PATCH /api/v1/findings/{id}` (MCP `update_finding_write_up`, scope `findings:write`) accepts an optional integer `expectedVersion` (`>= 1`). When supplied by a REST or MCP caller, the server refuses the write (`422 action_failed`) if the finding was modified since that version (`This finding changed in another window. Reload before saving.`), preventing silent overwrites between concurrent human editors and automated tools.

### Cleanup items

`GET /api/v1/engagements/{id}/cleanup-items` (`engagements:read`) returns what the test left in the client's systems and whether it has been removed, items still in place first. An empty list means nothing was recorded. It does not mean nothing was left behind. Linked evidence that the caller may not see is omitted.

`POST` to the same path (`notes:write`) records an item:

```bash
curl -X POST -H "Authorization: Bearer $DINGODOCS_API_KEY" -H 'Content-Type: application/json' \
  'https://dingodocs.example/api/v1/engagements/<engagement-id>/cleanup-items' \
  -d '{"kind":"account","host":"dc01.example.test","description":"Local account svc-test","placedAt":"2027-01-04T02:00:00Z"}'
```

- `kind` is `file`, `account`, `persistence`, `configuration_change` or `other`. `host` and `description` are required. `placedAt` defaults to now, so send it when you record something later.
- `status` is `left_in_place` (the default), `removed` or `verified_removed`. `verified_removed` needs `verifiedBy` and `verifiedAt`. `removedBy` and `removedAt` are optional. People are names, not user IDs. Dates in an impossible order return 409 `conflict`.
- `timelineEventId` and up to 50 `evidenceIds` must belong to the same engagement. Anything else returns 404, including evidence the caller may not see.
- `clientVisible: true` needs `finding:approve` and is refused for service-account keys.

Changing the status, editing and deleting are done in the workspace. There is no MCP tool for cleanup items.

### Optimistic concurrency policy (omitting vs supplying version guards)

Browser edit forms always send the version or timestamp they loaded (`version` on engagement details, `expectedVersion` on finding narratives, `expectedUpdatedAt` on engagement assets and organisation settings, and `expectedRevision` on report drafts and template switches) and refuse stale saves with a reload notice (`409` or `422`). REST (`/api/v1`) and MCP callers (`update_engagement`, `update_finding_write_up`) may **omit** `version` / `expectedVersion` for backwards-compatible last-write-wins automation, or **pass** the version returned by `GET` (`get_engagement` / `get_finding`) to guarantee they never overwrite a newer human or agent edit. Callers sharing an engagement with live testers should always pass `expectedVersion`.

`GET /api/v1/engagements/{id}/timeline` (MCP `list_timeline`, scope `engagements:read`) returns the operation log, newest first. Filter with `operator`, `sourceHost`, `destinationHost` and `tool`, which match whole values and ignore case. `pagination.total` counts every match, so a client can tell when it holds only part of the log. The MCP tool returns `{ data, pagination }` for the same reason, as do `list_engagements`, `list_findings`, `list_tasks`, `list_notes`, `list_assets` and `list_templates`. Each of them takes `page`. Up to January 2027 they returned the bare list and left out everything after the first page without saying so. Each entry carries `evidence` (linked files the caller may open), `unavailableEvidence` (how many more are linked) and `rulesCheck` (`result` is `outside`, `not_checked` or `within`). Never treat `not_checked` as a pass.

`POST` to the same path (MCP `add_timeline_entry`, scope `notes:write`) accepts every field of the web form, including `evidenceIds`. Entries are internal unless `clientVisible` is `true`, which needs a personal key whose owner may approve findings. A file from another engagement, or one the caller may not open, refuses the whole request with `400`. An entry can be corrected only in the web application.

Tasks can be created and progressed with `tasks:write`. `PATCH /api/v1/tasks/{id}` (MCP `update_task`) accepts any of `status`, `priority`, `title`, `description`, `dueAt`, and `assigneeId`. Omitted fields are unchanged, `null` clears `description`, `dueAt`, or `assigneeId`, and an empty patch is a validation error. A task's assignee can change its status; every other change needs `scope:manage` on the engagement. Service-account keys follow the same rules as task creation. Tasks you cannot see return `404`, and tasks on archived or cancelled engagements return `409`.

```bash
curl -X PATCH -H "Authorization: Bearer $DINGODOCS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"status":"done"}' \
  https://dingodocs.example/api/v1/tasks/<uuid>
```

### Report template switching (app endpoints)

Editable draft reports (`draft` or `changes_requested`, not immutable or client-visible, and not currently rendering) expose three session-authenticated app endpoints requiring `finding:create` on the engagement:

- `GET /api/app/reports/reports/{id}/template-switch-preview?templateId=<uuid>` returns a non-destructive `TemplateSwitchPreview` listing kept, added, preserved custom, and removed empty/untouched sections, preserved word counts, layout/branding differences, added redaction terms, and the current `expectedRevision`.
- `POST /api/app/reports/reports/{id}/switch-template` (`{ templateId, expectedRevision }`) applies the target template while preserving authored prose, renamed section headings, uploaded screenshots, and the current findings/scope/evidence snapshot (updating untouched boilerplate to the target template's wording and applying any target `redactionTerms`), validating merged block and pixel caps, storing a reversible server-side rollback snapshot in `report_versions.template_switch_undo` (never emitted in exports and cleared on draft edit, finding refresh, publication, or archive), and auditing `report.template_switched`. Refuses superseded templates, other clients' templates, stale revisions, and locked/in-review/published reports (`422` or `404`).
- `POST /api/app/reports/reports/{id}/undo-template-switch` (`{ expectedRevision }`) restores the exact pre-switch template, content, and redaction terms while no subsequent draft edit, finding refresh, or publication has occurred, auditing `report.template_switch_undone`.

`GET /api/app/reports/reports/{id}` also returns `reviewDiff` (`{ added, removed, changed, changedSections }`) whenever the current editable version has a `review_baseline` snapshot captured during a `changes_requested` transition, comparing findings, section text/options/screenshots/conditions, section order, and document-level details (report metadata, scope and assets, evidence register, and exam details) against the rejected snapshot. The baseline refreshes on each subsequent `changes_requested` transition and is cleared automatically when the version is published, archived, or discarded.

### Export concurrency limits and client portal posture export

- `POST /api/exports/organisation` allows at most one in-flight full organisation export per organisation at a time via a non-blocking PostgreSQL advisory lock (`pg_try_advisory_xact_lock`). Concurrent requests return HTTP `429` (`code: "export_in_progress"`, `Retry-After: 15`).
- Report export generation (`POST /api/app/reports/reports/{id}/queue-generation` and `POST /api/v1/reports/{id}/export`) caps active (`queued` or `running`) report versions at 4 per organisation. Requests above the cap return HTTP `429` (`code: "report_generation_limit"`, `Retry-After: 15`).
- `GET /api/app/portal/engagements` returns a client-scoped `posture` rollup across the contact's authorised engagements (open count by severity, plain-English definition, returned/recurring findings, risk-accepted register, and per-engagement `findingSummary` counts). `GET /api/portal/posture/export` downloads the same posture summary as a formula-neutralised CSV (`text/csv`, `Cache-Control: private, no-store`, audited as `portal.posture.exported`); non-client accounts are refused.

### Notification inbox access scoping

`GET /api/notifications` and `POST /api/notifications` enforce live access on every request. Engagement, report, and client-scoped notifications are filtered against the actor's current engagement membership (`authz.EngagementVisibility` / `authz.ClientVisibility` for staff) or active portal grant (`engagement_contacts`) and client-visible non-archived report version (`client_visible = true` in a portal-visible status) for client users, so removing a tester from an engagement, revoking a portal grant, or unsharing/archiving a report hides historical notifications and excludes them from `unreadCount` and mark-all-read operations immediately.

MCP is a first-class facade over the same REST API. Stdio (`pnpm mcp`) and HTTP JSON-RPC (`POST /api/mcp`) expose the same tool catalogue. HTTP MCP requires a Bearer API key; `filePath` arguments are rejected there so scanners cannot read the application host's filesystem. Use `ingest_scanner_results` with any of the 21 formats (Nmap, Nessus, OpenVAS, OWASP ZAP, Burp Suite, Nuclei, SARIF, Trivy, Grype, Nikto, WPScan, testssl.sh, Prowler, ScoutSuite, BloodHound, CSV, and JSON; `plextrac`, `dradis`, `ghostwriter` and `sysreptor` take JSON with a `findings` list and have not been tested with real files from those products). The call stores the original output as internal evidence, creates draft findings and assets for new fingerprints, and writes a team-only testing-journal note plus a testing timeline event.

Webhook deliveries are JSON `POST` requests with the body `{ id, type, createdAt, data }`. They carry an `X-DingoDocs-Event-Id`, a Unix `X-DingoDocs-Timestamp` in seconds, and `X-DingoDocs-Signature: v1=<hex HMAC-SHA256>`. Retries keep the event ID but have a new timestamp and signature, and every webhook subscribed to an event receives the same event ID. Verify the signature over `<timestamp>.<raw body>` with constant-time comparison, reject timestamps more than five minutes old, and persist event IDs to reject replay. During the 24-hour rotation window the previous secret signature is also sent as `X-DingoDocs-Signature-Previous`. Failed and non-2xx deliveries are attempted up to five times with exponential backoff and appear in the failure count on the Integrations and automation page.

Notification channels support in-app, SMTP, Teams, Slack, Discord, and generic webhooks. Their encrypted configuration and background deliveries use a restricted template containing only event type, short title, recipient, and relative DingoDocs link, never finding detail, evidence, credentials, or report content.

AI providers are disabled by default at deployment and organisation levels. Enabling Ollama, OpenAI, or Anthropic stores credentials encrypted with `INTEGRATION_ENCRYPTION_KEY`; every request also requires the exact data-transfer confirmation. Prompts are hashed for audit, outputs are marked `untrusted_draft`, and no draft is applied automatically. The OpenAI adapter uses the server-side [Responses API create endpoint](https://developers.openai.com/api/reference/resources/responses/methods/create) with `store: false`.
