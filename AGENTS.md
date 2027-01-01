# DingoDocs: Go server + React SPA

DingoDocs is one Go binary (`cmd/dingodocs`) that serves the JSON APIs, Better Auth–compatible
`/api/auth/*`, the background job dispatcher and the embedded React SPA (`web/`). It runs against
PostgreSQL and is deployed as a single container. The Next.js app it replaced has been removed.

## Layout

- `cmd/dingodocs`: `serve | migrate [status] | seed | seed-testerarmy | mcp | healthcheck |
export-findings | import-findings | export-templates | gate`.
- `internal/config`, `logx`, `apperr`, `httpx`, `db` (pgx + tenant scoping/RLS), `db/migrations`
  (embedded SQL, Drizzle-compatible journal), `db/migrate`, `auth/session` (Better Auth cookie,
  password and session core), `authz` (permissions, principals, MFA policy, API keys), `audit`,
  `events`, `storage`, `email`, `server` (router assembly, route ownership), `webui` (embedded SPA).
- `internal/app/<domain>`: one package per domain (`authcore`, `authfederation`, `engagements`,
  `findings`, `reports`, `portal`, `importsexchange`, `platform`, `integrationsops`, `tooling`).
  Domains never import each other; shared behaviour goes through the ports in
  `internal/app/services.go`.
- `internal/jobs`, `internal/outbound`, `internal/integrationcrypto`: job queue/dispatcher,
  SSRF-safe outbound HTTP, integration secret encryption.
- `web/`: Vite + React 19 + React Router + TanStack Query SPA. `web/src/routes/<domain>.tsx` are the
  route tables, `web/src/domains/<domain>/` the pages. `scripts/build-web.sh` builds it into
  `internal/webui/static` for `go:embed`.
- `tests/e2e` (Playwright, Lightpanda) and `tests/testerarmy` (Tester Army) are the acceptance
  suites; they run against `bin/dingodocs serve`.
- `docs/rewrite/ARCHITECTURE.md` is the binding contract (API envelope, server-action → JSON
  endpoint conventions, tenant scoping, SPA conventions). Read it before changing code.

## Working rules

- Go: chi v5, pgx v5 with hand-written SQL (`$n` placeholders), `apperr` errors, `logx` events.
  `go build ./... && go vet ./... && go test ./...`; DB tests need `TEST_DATABASE_URL` pointing at a
  migrated disposable database whose name ends in `_e2e`.
- Web: `pnpm --filter web typecheck`, `pnpm --filter web test`. Keep visible text, roles and
  accessible names stable: the acceptance suites select by them.
- Schema changes are new SQL files in `internal/db/migrations` plus a `meta/_journal.json` entry.
- `pnpm dev` runs Go on :3000 and Vite on :5173 (proxying `/api` to Go). `pnpm build` produces
  `bin/dingodocs` with the SPA embedded.

## DingoDocs agent pack

1. Scanners and CLI agents author **draft** findings only — never auto-publish.
2. Flow: ingest scanner results → draft write-up → human review → publish.
3. MCP exposes 31 tools across engagements (`list_engagements`, `get_engagement`,
   `update_engagement`, `list_scope`, `list_assets`, `create_asset`), findings (`list_findings`,
   `get_finding`, `create_finding_write_up`, `update_finding_write_up`, `transition_finding`,
   `request_retest`), templates (`list_templates`, `get_template`, `create_finding_from_template`), evidence
   (`capture_evidence`, `attach_evidence_to_finding`), scanner imports
   (`ingest_scanner_results`, `preview_scanner_import`), notes & timeline
   (`add_testing_note`, `list_notes`, `add_timeline_entry`, `list_timeline`),
   tasks (`list_tasks`, `create_task`, `update_task`), runbooks (`complete_runbook_step`),
   time (`log_time`), and reports (`create_report`, `transition_report`, `export_report`).
   Stdio: `dingodocs mcp` (`pnpm mcp`); HTTP JSON-RPC: `POST /api/mcp`.
   Operation log: `add_timeline_entry` takes operator, source and destination host, tool, output,
   times, detection outcome and `evidenceIds`; `list_timeline` filters by operator, host and tool.
   Log authorised work after it happened, name the responsible person as operator, keep secrets
   out, leave `clientVisible` to a person, and never report `rulesCheck` `not_checked` as a pass.
   Example 1: after a port scan of a host in scope, log `phase` "Discovery", `tool` "nmap",
   `sourceHost`, `destinationHost`, `attackMappings` "T1046", start and end in UTC.
   Example 2: after an agreed detection test, log the same fields plus `detectionStatus`
   "alerted" and `timeToDetectSeconds`, once the defenders have confirmed them.
   Full calls: `docs/agent-workflows.md` ("Logging operations as they happen").
4. Humans own peer review, QA, and client visibility; MCP transition tools refuse
   approval/publication states for every key type.
5. CI: `dingodocs export-findings --engagement <uuid> --out findings.yaml`
   then `dingodocs gate --file findings.yaml --max-severity high`
   (`pnpm dingodocs <command>` runs the same CLI via `go run`).
6. Prefer `DINGODOCS_URL` / `DINGODOCS_API_URL` + `DINGODOCS_API_KEY` against `/api/v1`;
   `dingodocs export-*` also accepts `DATABASE_URL`.
7. Free tier (Apache-2.0): SoD review, SSO, audit log, multi-org, portal, retest.
8. Local AI via Ollama is supported for on-prem write-up assistance.
9. See `docs/agent-workflows.md` for the full scanner → publish path.
