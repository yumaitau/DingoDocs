<!-- BEGIN:nextjs-agent-rules -->

# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

## DingoDocs agent pack

1. Scanners and CLI agents author **draft** findings only — never auto-publish.
2. Flow: ingest scanner results → draft write-up → human review → publish.
3. MCP exposes 29 tools across engagements, findings (`create_finding_write_up`,
   `update_finding_write_up`, `transition_finding`, `request_retest`), templates
   (`list_templates`, `get_template`, `create_finding_from_template`), evidence
   (`capture_evidence`, `attach_evidence_to_finding`), scanner imports
   (`ingest_scanner_results`, `preview_scanner_import`), notes & timeline
   (`add_testing_note`, `list_notes`, `add_timeline_entry`, `list_timeline`),
   tasks (`list_tasks`, `create_task`), runbooks (`complete_runbook_step`),
   time (`log_time`), and reports (`create_report`, `transition_report`, `export_report`).
4. Humans own peer review, QA, and client visibility; MCP transition tools refuse
   approval/publication states for every key type.
5. CI: `pnpm dingodocs export-findings --engagement <uuid> --out findings.yaml`
   then `pnpm dingodocs gate --file findings.yaml --max-severity high`.
6. Prefer `DINGODOCS_URL` / `DINGODOCS_API_URL` + `DINGODOCS_API_KEY` against `/api/v1`;
   `pnpm dingodocs export-*` also accepts `DATABASE_URL`.
7. Free tier (Apache-2.0): SoD review, SSO, audit log, multi-org, portal, retest.
8. Local AI via Ollama is supported for on-prem write-up assistance.
9. See `docs/agent-workflows.md` for the full scanner → publish path.
