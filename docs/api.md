# API and automation

The REST API is versioned under `/api/v1`; the OpenAPI 3.1 document at `/api/openapi` is the source of truth for paths, query parameters, bodies, errors, and authentication. Clients, engagements, findings, reports, and tasks are paginated with `page` and `pageSize` (default 25, maximum 100), documented filtering/sorting, and a `{ data, pagination, requestId }` envelope. Other JSON responses use `{ data, requestId }` without pagination, and some lists are limited: templates come 200 per `page`, 500 assets, and the latest 100 notes or timeline events per engagement. Evidence upload returns `{ results }` with one entry per file. Errors use `{ error: { code, message, details? }, requestId }`. A well-formed request that a business rule refuses returns 422 `action_failed` with the reason in `message`; 500 `internal_error` is reserved for faults on the server. The evidence and report file routes instead return `{ error: "message" }` when the file is not found. Those four routes (evidence download and preview, report preview and export download) accept a browser session only, not an API key.

JSON request bodies are limited to 1 MiB (scanner imports to about 4 MB, for up to 2,000,000 bytes of scanner output). A larger body returns `413 payload_too_large`.

Create personal access tokens or service-account keys under **Integrations and automation**. Select the minimum scopes and an expiry (90 days by default, 365 days at most). A scope is not enough on its own: a personal key also needs its owner's role permissions, and service-account keys are limited as described in [Agent workflows](agent-workflows.md). Plaintext beginning `dd_pat_` or `dd_svc_` is displayed once; only its prefix and SHA-256 hash are stored. Send it as `Authorization: Bearer <token>`. Personal keys stop working when their owner leaves the organisation or is disabled, and revoked/expired credentials are rejected. Resource queries always derive the organisation from the credential and ignore client-supplied tenant identifiers. Mutating requests to `/api/v1` authenticated with a browser session cookie instead of a Bearer key require a matching same-origin request (`Origin` or `Sec-Fetch-Site`); cross-origin browser requests are refused.

Live-testing scopes include `notes:write` (testing-journal notes and timeline events) and `imports:write` (scanner ingest). Scanner ingest always creates **draft** findings; send `combine: true` to make one finding for records with the same title and severity. There is no API to publish a finding from MCP.

```bash
curl -H "Authorization: Bearer $DINGODOCS_API_KEY" \
  'https://dingodocs.example/api/v1/findings?page=1&pageSize=25&severity=high'
```

`PATCH /api/v1/engagements/{id}` (MCP `update_engagement`, scope `engagements:write`) changes an engagement's name, reference, type, classification, dates, reporting deadline, objectives, assumptions, constraints and dependencies. Omitted fields are unchanged and `null` clears a date or a text. Send the `version` you read to refuse the change if someone else edited it first. Requires a personal key whose owner holds `engagement:edit`; service-account keys are refused.

`PATCH /api/v1/findings/{id}` (MCP `update_finding_write_up`, scope `findings:write`) accepts an optional integer `expectedVersion` (`>= 1`). When supplied by a REST or MCP caller, the server refuses the write (`422 action_failed`) if the finding was modified since that version (`This finding changed in another window. Reload before saving.`), preventing silent overwrites between concurrent human editors and automated tools.

### Optimistic concurrency policy (omitting vs supplying version guards)

Browser edit forms always send the version or timestamp they loaded (`version` on engagement details, `expectedVersion` on finding narratives, `expectedUpdatedAt` on engagement assets and organisation settings, and `expectedRevision` on report drafts and template switches) and refuse stale saves with a reload notice (`409` or `422`). REST (`/api/v1`) and MCP callers (`update_engagement`, `update_finding_write_up`) may **omit** `version` / `expectedVersion` for backwards-compatible last-write-wins automation, or **pass** the version returned by `GET` (`get_engagement` / `get_finding`) to guarantee they never overwrite a newer human or agent edit. Callers sharing an engagement with live testers should always pass `expectedVersion`.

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

### Notification inbox access scoping

`GET /api/notifications` and `POST /api/notifications` enforce live access on every request. Engagement, report, and client-scoped notifications are filtered against the actor's current engagement membership (`authz.EngagementVisibility` / `authz.ClientVisibility` for staff) or active portal grant (`engagement_contacts`) and client-visible non-archived report version (`client_visible = true` in a portal-visible status) for client users, so removing a tester from an engagement, revoking a portal grant, or unsharing/archiving a report hides historical notifications and excludes them from `unreadCount` and mark-all-read operations immediately.

MCP is a first-class facade over the same REST API. Stdio (`pnpm mcp`) and HTTP JSON-RPC (`POST /api/mcp`) expose the same tool catalogue. HTTP MCP requires a Bearer API key; `filePath` arguments are rejected there so scanners cannot read the application host's filesystem. Use `ingest_scanner_results` with any of the 21 supported scanner and platform formats (Nmap, Nessus, OpenVAS, OWASP ZAP, Burp Suite, Nuclei, SARIF, Trivy, Grype, Nikto, WPScan, testssl.sh, Prowler, ScoutSuite, BloodHound, PlexTrac, Dradis, Ghostwriter, SysReptor, CSV, and JSON). The call stores the original output as internal evidence, creates draft findings and assets for new fingerprints, and writes a team-only testing-journal note plus a testing timeline event.

Webhook deliveries are JSON `POST` requests with the body `{ id, type, createdAt, data }`. They carry an `X-DingoDocs-Event-Id`, a Unix `X-DingoDocs-Timestamp` in seconds, and `X-DingoDocs-Signature: v1=<hex HMAC-SHA256>`. Retries keep the event ID but have a new timestamp and signature, and every webhook subscribed to an event receives the same event ID. Verify the signature over `<timestamp>.<raw body>` with constant-time comparison, reject timestamps more than five minutes old, and persist event IDs to reject replay. During the 24-hour rotation window the previous secret signature is also sent as `X-DingoDocs-Signature-Previous`. Failed and non-2xx deliveries are attempted up to five times with exponential backoff and appear in the failure count on the Integrations and automation page.

Notification channels support in-app, SMTP, Teams, Slack, Discord, and generic webhooks. Their encrypted configuration and background deliveries use a restricted template containing only event type, short title, recipient, and relative DingoDocs link, never finding detail, evidence, credentials, or report content.

AI providers are disabled by default at deployment and organisation levels. Enabling Ollama, OpenAI, or Anthropic stores credentials encrypted with `INTEGRATION_ENCRYPTION_KEY`; every request also requires the exact data-transfer confirmation. Prompts are hashed for audit, outputs are marked `untrusted_draft`, and no draft is applied automatically. The OpenAI adapter uses the server-side [Responses API create endpoint](https://developers.openai.com/api/reference/resources/responses/methods/create) with `store: false`.
