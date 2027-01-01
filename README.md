<p align="center">
  <img src="docs/assets/dingodocs-banner.png" alt="DingoDocs penetration testing engagement tracker" width="100%">
</p>

# DingoDocs

DingoDocs is an open source, self-hosted penetration testing engagement and reporting platform. It keeps scope, assets, evidence, findings, review, reporting, client remediation, and retesting inside one auditable organisation boundary.

The game-changing workflow is the built-in MCP server: pen testers and automated scanners can stay in the CLI and send terminal output, files, testing-journal notes, timeline events, finding write-ups, and evidence into DingoDocs as the engagement happens. Stdio MCP (`pnpm mcp`) and HTTP MCP (`POST /api/mcp`) are facades over the tenant-scoped REST API. Scanner ingest creates **draft** findings only; nothing is auto-published to the client.

The platform also provides the complete assessment workflow: a Go server with an embedded React SPA, Better Auth–compatible authentication, PostgreSQL with row-level security, organisation-aware RBAC, tenant-scoped repositories, append-only audit events, local/S3-compatible storage, background jobs, engagement delivery, white-label professional reporting, and a restricted client remediation and retesting portal.

## MCP for pen testers and scanners

Connect any MCP-capable CLI agent to DingoDocs in seconds. Create a personal or service credential in **Integrations and automation** with `engagements:read`, `engagements:write`, `findings:read`, `findings:write`, `evidence:write`, `notes:write`, `imports:write`, `tasks:read`, and `tasks:write`, then add this server to your MCP client:

```json
{
  "mcpServers": {
    "dingodocs": {
      "command": "pnpm",
      "args": ["mcp"],
      "env": {
        "DINGODOCS_URL": "http://localhost:3000",
        "DINGODOCS_API_KEY": "dd_pat_replace-with-your-one-time-secret"
      }
    }
  }
}
```

Unattended scanners can call the same tools over HTTP JSON-RPC:

```bash
curl -H "Authorization: Bearer $DINGODOCS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ingest_scanner_results","arguments":{"engagementId":"<uuid>","adapter":"nuclei","filename":"nuclei.jsonl","content":"<scanner output>"}}}' \
  https://dingodocs.example/api/mcp
```

From the terminal, the server exposes 31 tools covering engagements (`list_engagements`, `get_engagement`, `update_engagement`, `list_scope`, `list_assets`, `create_asset`, `log_time`, `complete_runbook_step`), findings & templates (`list_findings`, `get_finding`, `create_finding_write_up`, `update_finding_write_up`, `transition_finding`, `request_retest`, `list_templates`, `get_template`, `create_finding_from_template`), evidence & scanner imports (`ingest_scanner_results`, `preview_scanner_import`, `capture_evidence`, `attach_evidence_to_finding`), notes & timeline (`add_testing_note`, `list_notes`, `add_timeline_entry`, `list_timeline`), tasks (`list_tasks`, `create_task`, `update_task`), and reports (`create_report`, `transition_report`, `export_report`). Scanner outputs land as draft findings plus a testing-journal note while the test is still running; human review and publication stay in DingoDocs.

## White-label penetration test reports

Report templates ship with a full pentest structure: cover, document control, confidentiality notice, table of contents, executive summary, severity classification, scope, methodology, technical findings, prioritised recommendations, assessed assets, evidence register, glossary, and contacts. Set `branding.whiteLabel`, consultancy colours, and PNG/JPEG logo data URIs so client-facing PDF, DOCX, HTML, and Markdown exports carry your brand, not a product mark. Logos are accepted as data URIs only; remote URLs are rejected.

## Interface preview

![DingoDocs sign-in screen](docs/screenshots/sign-in.png)

<details>
<summary>View the product tour</summary>

| SOC-style dashboard                                    | Engagement workflow                                        |
| ------------------------------------------------------ | ---------------------------------------------------------- |
| ![DingoDocs dashboard](docs/screenshots/dashboard.png) | ![DingoDocs engagements](docs/screenshots/engagements.png) |

| Finding workflow                                             | Report workspace                                   |
| ------------------------------------------------------------ | -------------------------------------------------- |
| ![DingoDocs finding workflow](docs/screenshots/findings.png) | ![DingoDocs reports](docs/screenshots/reports.png) |

| Integrations and automation                                  |
| ------------------------------------------------------------ |
| ![DingoDocs integrations](docs/screenshots/integrations.png) |

</details>

## Quick start

Requirements: Go 1.26+ (see `go.mod`; the Docker image builds with Go 1.27), Node.js (`^22.23.4`, `^24.22.1`, or `>=26.15.1`; see `.nvmrc`) and pnpm 10 for the web UI and test tooling, and Docker.

```bash
cp .env.example .env
docker compose up -d postgres mailpit
pnpm install
pnpm db:migrate   # go run ./cmd/dingodocs migrate
pnpm db:seed      # go run ./cmd/dingodocs seed
pnpm dev          # Go server on :3000 + Vite on :5173 (proxies /api to Go)
```

Open `http://localhost:5173` (or `http://localhost:3000` after `pnpm build && pnpm start`) and sign in with the seeded local account:

- Email: `admin@dingodocs.local`
- Password: `DingoDocs-Demo-2026!`

Change or remove demo credentials before using any non-development deployment. Mailpit is available at `http://localhost:8025`.

For a production-style local deployment, replace both `BETTER_AUTH_SECRET` and `INTEGRATION_ENCRYPTION_KEY` in `.env` with unique 32+ byte random values (placeholder values are rejected in production) and run:

```bash
docker compose up -d
```

The Compose migration service applies PostgreSQL migrations before the application starts. MinIO is optional and starts with `docker compose --profile s3 up -d` (set `STORAGE_PROVIDER=minio`, `S3_ENDPOINT=http://minio:9000`, and `S3_BUCKET=dingodocs` in `.env`). For Kubernetes deployments, a Helm chart is provided under `charts/dingodocs/`.

## Agent workflow

Agents and scanners create draft findings only; humans review and publish. See [Agent workflows](docs/agent-workflows.md) for the scanner → draft → review → publish path, MCP tool catalogue (including `list_timeline`), and CI severity gates via `dingodocs gate --file findings.yaml --max-severity high` (`pnpm dingodocs gate ...` runs the same CLI through `go run`).

## Commands

```text
pnpm dev                  Go server (:3000) + Vite dev server (:5173, proxies /api to Go)
pnpm build                Build the SPA and bin/dingodocs with the SPA embedded
pnpm start                Run bin/dingodocs serve
pnpm lint                 go vet + web typecheck
pnpm format               Check Prettier and gofmt formatting
pnpm format:write         Apply Prettier and gofmt formatting
pnpm typecheck            Typecheck the web app and the TypeScript test tooling
pnpm test                 Go tests, web tests and e2e harness tests (DB tests need TEST_DATABASE_URL)
pnpm test:e2e             Run Chromium desktop and mobile Playwright tests against the Go server
pnpm test:e2e:lightpanda  Run the Lightpanda-compatible Playwright suite
pnpm test:e2e:army        Run Tester Army browser coverage (requires loopback *_e2e DB)
pnpm mcp                  Start the DingoDocs MCP server over stdio (dingodocs mcp)
pnpm dingodocs            Findings YAML export/import and severity gate CLI (dingodocs <command>)
pnpm db:migrate           Apply migrations (dingodocs migrate; `dingodocs migrate status` lists pending)
pnpm db:seed              Load local demonstration data (dingodocs seed)
pnpm docker:up            Start Compose services
pnpm docker:down          Stop Compose services
```

New migrations are SQL files in `internal/db/migrations` with an entry in `meta/_journal.json`.

## Architecture

DingoDocs is a single Go binary (`cmd/dingodocs`) serving the REST API, Better Auth–compatible authentication, background jobs and an embedded React SPA (`web/`). Protected operations resolve the authenticated user and revalidate active organisation membership on the server. Tenant-scoped queries run inside a transaction that sets the PostgreSQL RLS role and organisation. UI visibility is never treated as authorisation.

See [Architecture](docs/architecture.md), [Deployment](docs/deployment.md), [Production readiness evidence](docs/production-readiness.md), [AWS Marketplace](docs/aws-marketplace.md), [Testing](docs/testing.md), [Administrator guide](docs/admin-guide.md), [User guide](docs/user-guide.md), [Client portal guide](docs/client-portal-guide.md), [Backup/restore](docs/backup-restore.md), [Upgrade](docs/upgrade.md), [Threat model](docs/threat-model.md), [Data flow](docs/data-flow.md), [Security model](docs/security.md), [API](docs/api.md), and [Integration operations](docs/integrations.md).

## Project status

DingoDocs is under active development. The engagement workspace, secure evidence lifecycle, formal finding workflow, report rendering, authentication hardening, retention operations, audit model, client remediation and retesting, scanner exchange, checksummed organisation exports, PostgreSQL global search, and local/S3-compatible storage are implemented.

## Licence

The source and community distribution use the Apache License 2.0. Community images contain no telemetry, licence keys, proprietary cloud dependency, or paid feature gating. By default, new passwords are checked against `api.pwnedpasswords.com` (five characters of a hash are sent), and looking up a CVE contacts `api.first.org` and `www.cisa.gov`. See [Outgoing connections](docs/deployment.md#outgoing-connections). Images published through AWS Marketplace validate the buyer's AWS entitlement as described in the [Marketplace deployment guide](docs/aws-marketplace.md).
