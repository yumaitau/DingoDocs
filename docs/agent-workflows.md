# Agent workflows

DingoDocs treats automated scanners and CLI agents as first-class authors of **draft** findings. Humans keep review, approval, and publish. Nothing is auto-published to the client.

## Scanner → draft → review → publish

1. **Ingest.** An agent or scanner calls `ingest_scanner_results` (or `preview_scanner_import` first). MCP, the REST API and the UI support the same 21 formats, including Nmap, Nessus, OpenVAS, ZAP, Burp, Nuclei, SARIF, Trivy, CSV, and JSON. Set `combine` to `true` to make one finding for a weakness that repeats across hosts, linked to every affected asset, and to add new hosts to the matching finding from an earlier ingest if it is still being written; without it, each record becomes its own finding. Ingest creates draft findings, a testing-journal note, and a timeline entry.
2. **Draft write-up.** The agent enriches or creates findings with `create_finding_write_up` / `update_finding_write_up` (or `create_finding_from_template`), attaches evidence (`capture_evidence`, `attach_evidence_to_finding`), tracks work (`create_task`, `update_task`, `complete_runbook_step`, `log_time`), and records activity (`add_testing_note`, `add_timeline_entry`). `capture_evidence` defaults `classification` to `internal` when omitted (or `restricted` when `restrictionReason` is supplied without a classification) so consultants and service accounts can capture and immediately attach evidence to findings without manual escalation while restricted-intent uploads never silently downgrade to `internal`; uploading `restricted` or `client_visible` evidence requires a personal key whose owner holds `evidence:view_restricted` (service-account keys can upload `internal` evidence only). Pass `expectedVersion` from `get_finding` when calling `update_finding_write_up` (and `version` from `get_engagement` when calling `update_engagement`) so the server refuses stale edits if a teammate edited the record first; omitting `expectedVersion` performs a backwards-compatible last-write-wins update.
3. **Human review.** Reviewers move findings through the status machine in the UI (or via REST `POST /api/v1/findings/{id}/transition` with a personal `dd_pat_` key). MCP `transition_finding` intentionally refuses review, approval, and publish states for every key type. Peer review, QA approval, and publication stay separate from the author.
4. **Publish.** Only after approval do findings become client-visible and land in reports (`create_report`, `transition_report`, `export_report`). Retest (`request_retest`) and remediation continue in the client portal.

## Service-account keys cannot approve, publish, or administer

Service-account (`dd_svc_`) keys are restricted to an explicit two-permission allow-list (`finding:create` and `evidence:upload`), whatever API scopes they hold. They are refused `finding:approve`, `report:publish`, `data:export`, `scope:manage`, `template:manage`, `engagement:create`, `engagement:edit`, and `integration:configure` with `403 service_account_forbidden`. That covers moving a finding to `changes_requested`, `peer_reviewed`, `qa_approved`, `published`, `retested`, `resolved`, `risk_accepted`, or `closed`, as well as report approval/publication/export, asset creation, runbook steps, time entries, and administrative writes. Agents can move drafts across `draft`, `in_progress`, `ready_for_review`, `remediation_in_progress`, and `ready_for_retest`.

## MCP tools

All 31 tools are live over stdio (`pnpm mcp` + `DINGODOCS_URL` or `DINGODOCS_API_URL`, and `DINGODOCS_API_KEY`) and HTTP JSON-RPC (`POST /api/mcp`):

- **Engagements, scope & delivery:** `list_engagements`, `get_engagement`, `update_engagement`, `list_scope`, `list_assets`, `create_asset`, `list_tasks`, `create_task`, `update_task`, `complete_runbook_step`, `log_time`
- **Findings & templates:** `list_findings`, `get_finding`, `create_finding_write_up`, `update_finding_write_up`, `transition_finding`, `request_retest`, `list_templates`, `get_template`, `create_finding_from_template`
- **Evidence & scanner imports:** `ingest_scanner_results`, `preview_scanner_import`, `capture_evidence`, `attach_evidence_to_finding`
- **Notes & timeline:** `add_testing_note`, `list_notes`, `add_timeline_entry`, `list_timeline`
- **Reports:** `create_report`, `transition_report`, `export_report`

`list_engagements`, `list_findings`, `list_tasks`, `list_notes`, `list_assets`, `list_templates` and `list_timeline` return one page as `{ data, pagination }`. When `pagination.total` is larger than the number of entries received, call the tool again with the next `page` before drawing a conclusion from the list.

## Logging operations as they happen

An agent can keep the operation log while an authorised engagement runs. It records what has been done. DingoDocs carries nothing out and gives no instructions.

Use a key with `engagements:read` and `notes:write` (add `evidence:write` to upload files). Before logging, read the scope with `list_scope` and work only on targets in it.

1. Log one entry per action, straight after it. Set `occurredAt` and `endedAt` in UTC. Without `occurredAt` the entry gets the current time.
2. Fill `operator` with the person responsible, not the name of the agent. Add `sourceHost`, `destinationHost` and `tool`: without a source, the entry can't be compared with the rules of engagement.
3. Keep passwords, tokens and personal data out of `commands` and `commandOutput`. Shorten output to what proves the result. Everyone on the engagement can read the log, and the audit log keeps earlier versions.
4. Upload screenshots or terminal output with `capture_evidence` and pass the returned IDs as `evidenceIds`.
5. Set `detectionStatus` only from what the defenders reported. Leave it out if nobody has said.
6. Leave `clientVisible` out. A person decides what the client sees.

A command on a host in scope, with its ATT&CK technique:

```json
{
  "name": "add_timeline_entry",
  "arguments": {
    "engagementId": "<engagement uuid>",
    "phase": "Discovery",
    "description": "Listed the open ports of the file server agreed for this test.",
    "occurredAt": "2026-08-03T01:10:00Z",
    "endedAt": "2026-08-03T01:14:00Z",
    "operator": "Alex Chen",
    "sourceHost": "203.0.113.10",
    "destinationHost": "files01.client.example",
    "tool": "nmap",
    "commands": "nmap -sT files01.client.example",
    "attackMappings": "T1046",
    "evidenceIds": ["<evidence uuid from capture_evidence>"]
  }
}
```

An agreed detection test, after the defenders confirmed what they saw:

```json
{
  "name": "add_timeline_entry",
  "arguments": {
    "engagementId": "<engagement uuid>",
    "phase": "Detection exercise",
    "description": "Signed in to the test account outside its usual hours, as agreed with the client.",
    "occurredAt": "2026-08-04T10:00:00Z",
    "operator": "Alex Chen",
    "sourceHost": "203.0.113.10",
    "destinationHost": "vpn.client.example",
    "attackMappings": "T1078",
    "detectionStatus": "alerted",
    "timeToDetectSeconds": 540,
    "detectionNotes": "The client's operations centre raised a ticket after nine minutes."
  }
}
```

To read the log back, call `list_timeline` with the same engagement, for example with `"operator": "Alex Chen"`. Compare `pagination.total` with the number of entries received and ask for the next `page` when there are more. `rulesCheck.result` says `outside`, `not_checked` or `within`. Report `outside` to a person at once, and never describe `not_checked` as within the rules.

## CLI and CI gate

Export or import findings and templates as a YAML document stream and fail CI pipelines when severity exceeds a threshold:

```bash
pnpm dingodocs export-findings --engagement <uuid> --out findings.yaml
pnpm dingodocs import-findings --file findings.yaml
pnpm dingodocs export-templates --out templates.yaml
pnpm dingodocs gate --file findings.yaml --max-severity high
```

Set `DINGODOCS_API_URL` (or `DINGODOCS_URL`) and `DINGODOCS_API_KEY` for `/api/v1` access. `export-findings` and `export-templates` also accept `DATABASE_URL` for a direct local export; `import-findings` requires HTTP `/api/v1` so drafts go through RBAC and audit logging. Prefer HTTP when both are available.

## Free tier (Apache-2.0)

The free, self-hosted tier includes review separation of duties, SSO, audit log, multi-org, client portal, and retest. Local AI via Ollama is supported alongside optional cloud providers, so you can keep assessment data on your own hardware when you need it.
