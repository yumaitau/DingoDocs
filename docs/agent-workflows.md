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
