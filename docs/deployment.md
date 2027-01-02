# Deployment and operations

DingoDocs runs as a single Go binary (`dingodocs`) with the React SPA embedded, backed by PostgreSQL 16+ and private file or object storage (local disk, S3, MinIO/Silo, Cloudflare R2, or Azure Blob Storage). It supports **Docker Compose**, standalone single-binary hosting, **Microsoft Azure** (Azure Container Apps via Bicep and Azure Kubernetes Service via Helm), **On-Premises and Air-Gapped** hosting (RHEL 9/10 Rootless Podman Quadlets, VMware Tanzu TKG/vSphere, Red Hat OpenShift), and **AWS Marketplace**.

## Comprehensive branded manuals (Markdown, PDF and editable Word)

| Guide                                                        | Markdown source                                                  | Branded PDF                                                                      | Editable Word                                                                      |
| ------------------------------------------------------------ | ---------------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| **Deployment Prerequisites and Pre-Flight**                  | [deployment-prerequisites.md](admin/deployment-prerequisites.md) | [DingoDocs-Deployment-Prerequisites.pdf](DingoDocs-Deployment-Prerequisites.pdf) | [DingoDocs-Deployment-Prerequisites.docx](DingoDocs-Deployment-Prerequisites.docx) |
| **Azure Deployment Guide (ACA and AKS)**                     | [azure-deployment-guide.md](admin/azure-deployment-guide.md)     | [DingoDocs-Azure-Deployment-Guide.pdf](DingoDocs-Azure-Deployment-Guide.pdf)     | [DingoDocs-Azure-Deployment-Guide.docx](DingoDocs-Azure-Deployment-Guide.docx)     |
| **On-Premises Guide (RHEL Podman, VMware Tanzu, OpenShift)** | [on-prem-deployment-guide.md](admin/on-prem-deployment-guide.md) | [DingoDocs-On-Prem-Deployment-Guide.pdf](DingoDocs-On-Prem-Deployment-Guide.pdf) | [DingoDocs-On-Prem-Deployment-Guide.docx](DingoDocs-On-Prem-Deployment-Guide.docx) |
| **Administrator SOPs (SOP-01 to SOP-12)**                    | [admin-sops.md](admin/admin-sops.md)                             | [DingoDocs-Admin-SOPs.pdf](DingoDocs-Admin-SOPs.pdf)                             | [DingoDocs-Admin-SOPs.docx](DingoDocs-Admin-SOPs.docx)                             |

Rebuild all diagrams (SVG, 2x PNG, `.drawio`) and branded PDF/DOCX manuals deterministically with `tools/docs/build-all.sh`.

## Architecture diagrams

- **Azure Container Apps (Restricted Private VNet):** [`docs/diagrams/export/dingodocs-azure-aca-architecture.png`](diagrams/export/dingodocs-azure-aca-architecture.png) (`.svg`, `.drawio`)
- **Azure Kubernetes Service (AKS + Entra Workload Identity):** [`docs/diagrams/export/dingodocs-azure-aks-architecture.png`](diagrams/export/dingodocs-azure-aks-architecture.png) (`.svg`, `.drawio`)
- **On-Premises RHEL 9/10 Rootless Podman Quadlets:** [`docs/diagrams/export/dingodocs-onprem-rhel-architecture.png`](diagrams/export/dingodocs-onprem-rhel-architecture.png) (`.svg`, `.drawio`)
- **On-Premises VMware Tanzu (TKG / vSphere with Tanzu):** [`docs/diagrams/export/dingodocs-onprem-tanzu-architecture.png`](diagrams/export/dingodocs-onprem-tanzu-architecture.png) (`.svg`, `.drawio`)
- **Security Trust Boundaries and Tenant RLS:** [`docs/diagrams/export/dingodocs-security-trust-boundaries.png`](diagrams/export/dingodocs-security-trust-boundaries.png) (`.svg`, `.drawio`)

## Step-by-step installation

### Option A: Docker Compose (recommended for single-host deployments)

1. Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

2. Generate two distinct 32+ byte random secrets and set them in `.env` (in `NODE_ENV=production`, the server refuses placeholder, shorter-than-32-character, or identical values):

```bash
openssl rand -hex 32   # use as BETTER_AUTH_SECRET
openssl rand -hex 32   # use as INTEGRATION_ENCRYPTION_KEY
```

3. Set production values in `.env`:
   - `POSTGRES_PASSWORD`: strong random password (never leave `dingodocs` or `replace-with-random-password`).
   - `BETTER_AUTH_URL` and `TRUSTED_ORIGINS`: your public `https://` origin terminated at a reverse proxy (for example `https://dingodocs.example.com`).
   - `SIGN_UP_MODE`: `invite` (recommended once the first organisation owner is onboarded) or `closed`.
   - `EMAIL_PROVIDER` (`smtp` or `ses`), `EMAIL_FROM`, and SMTP relay settings (`COMPOSE_SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_SECURE`, `SMTP_REQUIRE_TLS=true`), with `REQUIRE_EMAIL_VERIFICATION=true`. Note: `docker-compose.yml` defaults `SMTP_REQUIRE_TLS=false` only so the bundled local Mailpit container (port `1025`, no STARTTLS) works out of the box; set `SMTP_REQUIRE_TLS=true` whenever you point `COMPOSE_SMTP_HOST` at an external SMTP relay.
   - Air-gapped networks without egress to `api.pwnedpasswords.com`: set `PASSWORD_BREACH_CHECK=false` in `.env` so user sign-up and password changes do not fail closed with HTTP `500` (emits a startup warning `config.password_breach_check_disabled` in production).
   - Optional S3/MinIO: set `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`, `STORAGE_PROVIDER=minio`, `S3_ENDPOINT=http://minio:9000`, `S3_BUCKET=dingodocs`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_FORCE_PATH_STYLE=true`, start with `--profile s3`, and ensure the target bucket exists in MinIO/Silo (the on-prem Compose file's `minio-init` service creates `/data/${S3_BUCKET:-dingodocs-evidence}` automatically; in root `docker-compose.yml --profile s3`, create the bucket via the MinIO console on `:9001` or `mkdir -p /data/dingodocs` inside the `minio` container before expecting `/api/ready` HTTP `200`).
4. Start the stack (PostgreSQL becomes healthy, the one-shot `migrate` service applies embedded SQL migrations, and `app` starts bound to `127.0.0.1:3000` by default with a read-only root filesystem, dropped Linux capabilities, and `no-new-privileges`):

```bash
docker compose up -d
```

5. Terminate TLS at a reverse proxy (Caddy, Nginx, Envoy, or cloud load balancer) forwarding to `127.0.0.1:3000` and passing `X-Forwarded-Proto: https`, `X-Forwarded-For`, and `Host`. Do not expose ports `5432`, `9000`, `9001`, `1025`, or `8025` publicly.
6. Confirm startup health:

```bash
curl -fsS http://127.0.0.1:3000/api/health
curl -fsS http://127.0.0.1:3000/api/ready
docker compose logs app | grep -E "server\.listening|tenant_rls|config\."
```

Expect `db.tenant_rls.active`, `server.listening`, and `/api/ready` returning HTTP `200` with `database: "ok"` and `storage: "ok"`.

### Option B: Standalone binary on a Linux/macOS host

1. Build the single binary with embedded SPA (Go 1.26+ and Node.js + pnpm 10):

```bash
pnpm install
pnpm build   # produces bin/dingodocs
```

2. Provision PostgreSQL 16+ (prefer a dedicated non-superuser user as shown under [PostgreSQL roles and row-level security](#postgresql-roles-and-row-level-security)) and a private storage directory (`chmod 0700`).
3. Inspect and apply migrations:

```bash
DATABASE_URL="$DATABASE_URL" ./bin/dingodocs migrate status
DATABASE_URL="$DATABASE_URL" ./bin/dingodocs migrate
```

4. Put the settings in a private file (`chmod 600`), one per line, for example `/etc/dingodocs/dingodocs.env`. Name it as `EnvironmentFile=` in your systemd unit, or load it in a shell as shown in step 5. The binary does not read `.env` by itself. Use distinct 32+ byte values for the two secrets (`openssl rand -hex 32` makes one) and keep a copy of both outside the server, because a [restore](backup-restore.md) needs them:

```bash
NODE_ENV=production
PORT=3000
HOSTNAME=127.0.0.1
DATABASE_URL='postgres://dingodocs_app:<password>@db.example.com:5432/dingodocs?sslmode=require'
BETTER_AUTH_SECRET='<first random value>'
INTEGRATION_ENCRYPTION_KEY='<second random value>'
BETTER_AUTH_URL=https://dingodocs.example.com
TRUSTED_ORIGINS=https://dingodocs.example.com
STORAGE_PROVIDER=local
LOCAL_STORAGE_ROOT=/var/lib/dingodocs
EMAIL_PROVIDER=smtp
SMTP_HOST=mail.example.com
SMTP_PORT=587
EMAIL_FROM='Your Firm <noreply@example.com>'
SMTP_FROM='Your Firm <noreply@example.com>'
# Only until the first owner exists, see below.
SIGN_UP_MODE=open
```

5. Start the server and check `/api/ready` as in step 6 of Option A:

```bash
set -a; . /etc/dingodocs/dingodocs.env; set +a
./bin/dingodocs serve
```

### Create the first owner

A production installation starts without any account, and `dingodocs seed` is refused.

1. Start with `SIGN_UP_MODE=open`. Keep the address private until step 3 is done, because anybody who can reach it can sign up.
2. Open `/sign-up`, create your account and follow the link in the verification email. The next page asks for the name of your organisation. Whoever creates the organisation is its owner.
3. Set `SIGN_UP_MODE=invite` and restart. Everybody else joins through an invitation from **Settings**. See the [Administrator guide](admin-guide.md#roles-for-a-small-firm) for the roles to choose.

If the verification email does not arrive, look for `auth.email.failed` in the log. Correct the mail settings and restart, then try to sign in. That sends a new link.

### Kubernetes (Helm chart)

A Helm chart lives under `charts/dingodocs/` with production and AWS Marketplace value overrides. Before installing into production, supply real secrets for `BETTER_AUTH_SECRET` and `INTEGRATION_ENCRYPTION_KEY` (the chart fails rendering if `BETTER_AUTH_SECRET` is omitted and `existingSecret` is empty), and override the local-friendly defaults (`REQUIRE_EMAIL_VERIFICATION: "true"`, a real `EMAIL_PROVIDER`, and `SIGN_UP_MODE: invite` or `closed`).

## Configuration reference (every setting)

All runtime configuration is supplied via environment variables. Secrets must never be committed to source control or exposed to client build variables.

### Core and HTTP

| Variable          | Default                 | Production rule / Notes                                                                                                                                                                          |
| ----------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `NODE_ENV`        | unset                   | Set to `production` for all live deployments. Enables strict secret validation, `Secure` session cookies, larger DB pool (20 vs 5), strict CSP (no `unsafe-eval`), and refuses `dingodocs seed`. |
| `PORT`            | `3000`                  | TCP port `dingodocs serve` listens on.                                                                                                                                                           |
| `HOSTNAME`        | `0.0.0.0`               | Listen address inside the process (Compose maps `${APP_BIND_ADDRESS:-127.0.0.1}:3000:3000`).                                                                                                     |
| `BETTER_AUTH_URL` | `http://localhost:3000` | Canonical external URL of the app. Must be `https://` in production so browsers accept `Secure` cookies on non-localhost hosts and cookies carry the `__Secure-` prefix.                         |
| `TRUSTED_ORIGINS` | `http://localhost:3000` | Comma-separated allowed origins for CSRF/same-origin checks on `/api/app/*` and auth routes (`BETTER_AUTH_TRUSTED_ORIGINS` is also respected where set).                                         |
| `CRON_TIMEZONE`   | `Australia/Sydney`      | IANA timezone for scheduled daily tasks (for example retention processing at 02:15 and task reminders).                                                                                          |
| `SSL_CERT_FILE`   | unset                   | Optional path to a custom corporate CA bundle for outbound HTTPS calls (Go standard TLS roots). In the hardened Compose stack, set `DINGODOCS_SSL_CERT_FILE` instead.                            |

### Database and migrations

| Variable                     | Default  | Production rule / Notes                                                                                                                                                                        |
| ---------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`               | required | PostgreSQL connection URI. Production refuses the on-prem placeholder password (`replace-with-random-password`) and warns on `dingodocs:dingodocs` or `sslmode=disable` against a remote host. |
| `DINGODOCS_MIGRATE_ON_SERVE` | `false`  | When exact string `true`, `dingodocs serve` runs embedded migrations before listening. Leave `false` in multi-replica deployments and run `dingodocs migrate` as a one-shot job instead.       |

### Authentication, sessions, and identity providers

| Variable                                                                                                               | Default                                          | Production rule / Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BETTER_AUTH_SECRET`                                                                                                   | dev fallback outside prod                        | **Required in production.** Must be at least 32 characters, non-placeholder, and distinct from `INTEGRATION_ENCRYPTION_KEY`. Signs session cookies and auth tokens, and encrypts authenticator secrets and backup codes. Do not change it without [SOP-02](admin/admin-sops.md#changing-the-sign-in-secret).                                                                                                                                                                                                                                                  |
| `INTEGRATION_ENCRYPTION_KEY`                                                                                           | dev fallback outside prod                        | **Required in production.** Must be at least 32 characters, non-placeholder, and distinct from `BETTER_AUTH_SECRET`. Encrypts stored integration/webhook/provider secrets with AES-256-GCM.                                                                                                                                                                                                                                                                                                                                                                   |
| `REQUIRE_EMAIL_VERIFICATION`                                                                                           | `true`                                           | Set to `false` only when intentionally disabling email verification (emits a startup warning in production; required if `EMAIL_PROVIDER=none`).                                                                                                                                                                                                                                                                                                                                                                                                               |
| `PASSWORD_BREACH_CHECK`                                                                                                | `true`                                           | Checks new and changed passwords against `api.pwnedpasswords.com` using k-anonymity (fail-closed HTTP `500` on outage). Set to `false` for air-gapped deployments without internet egress (emits `config.password_breach_check_disabled` in production).                                                                                                                                                                                                                                                                                                      |
| `SIGN_UP_MODE`                                                                                                         | `open`                                           | `open`, `invite` (invitation link required), or `closed` (no self-service sign-up; SAML JIT and admin-created accounts still work). In `invite` and `closed` modes, creating a new organisation (`POST /api/app/authcore/create-organisation`) is also restricted to platform administrators. Any other value stops startup.                                                                                                                                                                                                                                  |
| `BETTER_AUTH_ADMIN_USER_IDS`                                                                                           | unset                                            | Comma-separated user UUIDs granted platform-admin endpoints and organisation creation in `invite`/`closed` modes. Completed platform-admin actions are audited (`platform_admin.*`), impersonation records both people, and state-changing/impersonation actions send best-effort alerts to other active platform administrators (up to 16 concurrent notification tasks; excess alerts are dropped with `auth.admin.notify_dropped`, and delivery failures are logged without retries—use `audit_events` as the complete record). Leave empty unless needed. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`                                                                             | unset                                            | Optional deployment-wide Google OAuth provider (active only when both are set).                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`                                                                             | unset                                            | Optional deployment-wide GitHub OAuth provider (active only when both are set).                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, `ENTRA_TENANT_ID`                                                            | unset                                            | Optional deployment-wide Microsoft Entra ID OAuth provider (active only when all three are set).                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `OIDC_PROVIDER_ID`, `OIDC_PROVIDER_LABEL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_DISCOVERY_URL`, `OIDC_SCOPES` | `oidc`, `Single sign-on`, `openid profile email` | Optional deployment-wide generic OpenID Connect provider. `OIDC_DISCOVERY_URL` must be HTTPS; ID tokens are verified against discovery JWKS and issuer.                                                                                                                                                                                                                                                                                                                                                                                                       |

### Object storage

| Variable                                                                                 | Default          | Production rule / Notes                                                                                                                                                                                                     |
| ---------------------------------------------------------------------------------------- | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `STORAGE_PROVIDER`                                                                       | `local`          | `local`, `s3`, `minio`, `r2`, `azure`, or `azure-blob`.                                                                                                                                                                     |
| `LOCAL_STORAGE_ROOT`                                                                     | `./storage/data` | Local filesystem root for `STORAGE_PROVIDER=local` (directories `0700`, files `0600`). Must be writable by the `dingodocs` user (`uid 1001` in the container).                                                              |
| `S3_BUCKET`                                                                              | unset            | Required for `s3`, `minio`, and `r2`.                                                                                                                                                                                       |
| `S3_REGION`                                                                              | `us-east-1`      | Bucket region (`AWS_REGION` / `AWS_DEFAULT_REGION` used by the AWS SDK chain when appropriate).                                                                                                                             |
| `S3_ENDPOINT`                                                                            | unset            | Custom endpoint URL for MinIO, R2, or S3-compatible stores.                                                                                                                                                                 |
| `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`                                               | unset            | Static S3 credentials. Omit on AWS to use the IAM task/pod role chain. Production refuses placeholder secrets (`replace-with-random-minio-password`, `changeme`) and refuses `dingodocs-local-only` on non-local endpoints. |
| `S3_FORCE_PATH_STYLE`                                                                    | `false`          | Exact string `true` forces path-style S3 URLs (always enabled for `minio`).                                                                                                                                                 |
| `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_CONTAINER`                                       | unset            | Required for `azure` / `azure-blob`.                                                                                                                                                                                        |
| `AZURE_CLIENT_ID`                                                                        | unset            | Optional user-assigned Managed Identity client ID for Azure Blob auth.                                                                                                                                                      |
| `AZURE_STORAGE_ACCOUNT_KEY`, `AZURE_STORAGE_CONNECTION_STRING`, `AZURE_STORAGE_ENDPOINT` | unset            | Optional explicit shared-key, connection string, or custom Azurite/private endpoint auth for Azure Blob Storage.                                                                                                            |

### Email and notifications

| Variable                     | Default                                                                        | Production rule / Notes                                                                                                                                                                                                                                                                                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EMAIL_PROVIDER`             | `smtp` (or `preview` in dev without `SMTP_HOST`)                               | `smtp`, `ses` (Amazon SES using IAM role credentials), or `none` (requires `REQUIRE_EMAIL_VERIFICATION=false`). Outside `NODE_ENV=production` with `SMTP_HOST` unset, defaults to `preview`.                                                                                                                                                                                                   |
| `EMAIL_FROM`                 | `DingoDocs <noreply@localhost>`                                                | Default `From` address (takes precedence over `SMTP_FROM` for authentication emails).                                                                                                                                                                                                                                                                                                          |
| `SMTP_HOST`, `SMTP_PORT`     | unset, `587` (`.env.example`: `localhost`, `1025`; Compose: `mailpit`, `1025`) | SMTP relay host (required for `smtp`) and port (`587` default in Go). Compose passes `COMPOSE_SMTP_HOST` into `SMTP_HOST`.                                                                                                                                                                                                                                                                     |
| `SMTP_FROM`                  | falls back to `EMAIL_FROM`                                                     | SMTP `From` address (takes precedence over `EMAIL_FROM` for background notification jobs; set `EMAIL_FROM` and `SMTP_FROM` to the same address).                                                                                                                                                                                                                                               |
| `SMTP_USER`, `SMTP_PASSWORD` | unset                                                                          | Optional SMTP authentication credentials.                                                                                                                                                                                                                                                                                                                                                      |
| `SMTP_SECURE`                | `false`                                                                        | Set `true` for implicit TLS (port 465).                                                                                                                                                                                                                                                                                                                                                        |
| `SMTP_REQUIRE_TLS`           | `true` (root `docker-compose.yml`: `false`)                                    | Requires STARTTLS when `SMTP_SECURE=false`. Set `false` only for trusted air-gapped internal relays or local Mailpit. **Upgrade note:** if you use root `docker-compose.yml` with `COMPOSE_SMTP_HOST` pointing at an external relay and relied on the old Compose default, set `SMTP_REQUIRE_TLS=true` in `.env` (`deploy/on-prem/docker-compose/compose.yaml` keeps `SMTP_REQUIRE_TLS=true`). |
| `SES_REGION`, `AWS_REGION`   | unset                                                                          | AWS region for native Amazon SES delivery (and AWS Marketplace entitlement checks in Marketplace builds).                                                                                                                                                                                                                                                                                      |

### Background jobs, upload limits, and integrations

| Variable                          | Default                    | Production rule / Notes                                                                                                                                                                                                                                                                                                                                          |
| --------------------------------- | -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `JOB_RUNTIME`                     | enabled                    | Set to `disabled` to stop the in-process background job dispatcher (for dedicated web/worker splits).                                                                                                                                                                                                                                                            |
| `JOB_LEASE_SECONDS`               | `1800`                     | Job lease duration in seconds (clamped to `60` through `86400`).                                                                                                                                                                                                                                                                                                 |
| `JOB_POLL_MS`                     | `2000`                     | Polling interval in milliseconds for claiming queued jobs.                                                                                                                                                                                                                                                                                                       |
| `JOB_DELIVERY_CONCURRENCY`        | `16`                       | Concurrent delivery workers for webhooks, email, and notifications.                                                                                                                                                                                                                                                                                              |
| `JOB_NODE_CONCURRENCY`            | `2`                        | Concurrent heavy workers (report generation, retention processing).                                                                                                                                                                                                                                                                                              |
| `INTERNAL_APP_ORIGIN`             | unset                      | Compatibility restriction for external job supervisors calling `/api/internal/jobs/*`. When unset, any loopback `http`/`https` origin is accepted; when set, only that exact origin is accepted.                                                                                                                                                                 |
| `MAX_UPLOAD_BYTES`                | `104857600` (100 MiB)      | Maximum byte size per uploaded evidence file.                                                                                                                                                                                                                                                                                                                    |
| `MAX_UPLOAD_REQUEST_BYTES`        | `MAX_UPLOAD_BYTES + 1 MiB` | Maximum aggregate multipart request size for evidence uploads.                                                                                                                                                                                                                                                                                                   |
| `MAX_EVIDENCE_BYTES_PER_ORG`      | `10737418240` (10 GiB)     | Per-organisation active (non-destroyed) evidence storage quota in bytes across staff, MCP, scanner import archives, derived annotations, and client portal uploads (`0` disables the quota).                                                                                                                                                                     |
| `MAX_EVIDENCE_UPLOADS_PER_MINUTE` | `60`                       | Maximum evidence files uploaded per 60-second fixed window per actor (user or service account) per organisation across staff REST/MCP and client portal uploads (`0` disables rate limiting).                                                                                                                                                                    |
| `AI_ENABLED`                      | `false`                    | Enables opt-in AI write-up assistance. Disabled by default; generated output stays draft-only.                                                                                                                                                                                                                                                                   |
| `OLLAMA_BASE_URL`                 | unset                      | Operator-trusted Ollama origin (the only HTTP/private Ollama URL tenants may select in production).                                                                                                                                                                                                                                                              |
| `MALWARE_SCAN_URL`                | unset                      | Optional ClamAV/REST malware scan endpoint (`POST` raw evidence bytes; JSON response must include boolean `"clean"`). Unset marks uploads `unavailable`; malformed or failed responses retry while keeping files withheld (`pending`).                                                                                                                           |
| `LANGUAGE_TOOL_URL`               | unset                      | Optional LanguageTool endpoint for grammar checks of finding write-ups. Only `POST /api/app/findings/engagements/{id}/qa-lint` uses it; no screen does yet. Every finding that was not checked, or only in part, gets an issue that says so. Text after the first 20,000 characters of a finding is not checked. Production accepts public HTTPS addresses only. |
| `SIEM_WEBHOOK_URL`                | unset                      | Optional HTTPS address that receives some audit events, with at most one attempt each. Sign-ins, evidence uploads and downloads, findings and integration events are not sent, and failed deliveries are not shown. Do not rely on it as the only copy: collect `audit_events` from PostgreSQL. Public HTTPS addresses only.                                     |
| `OTEL_EXPORTER_OTLP_ENDPOINT`     | unset                      | Optional OTLP/HTTP collector base URL (`http://` or `https://`). When set, DingoDocs exports OpenTelemetry spans as OTLP/HTTP JSON to `<endpoint>/v1/traces` with graceful flush on shutdown. Unset keeps the zero-overhead no-op tracer provider.                                                                                                               |
| `OTEL_EXPORTER_OTLP_HEADERS`      | unset                      | Optional comma-separated `key=value` headers sent with OTLP/HTTP exports (percent-decoded per OTLP spec, for example `Authorization=Bearer%20<token>`). Never logged.                                                                                                                                                                                            |
| `OTEL_SERVICE_NAME`               | `dingodocs`                | OpenTelemetry `service.name` resource attribute attached to exported spans when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.                                                                                                                                                                                                                                            |

### CLI, MCP, and test-only variables

| Variable                                                  | Default | Notes                                                                                                                          |
| --------------------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `DINGODOCS_URL`, `DINGODOCS_API_URL`, `DINGODOCS_API_KEY` | unset   | Target URL and bearer API key for `dingodocs mcp` and CLI commands (`export-findings`, `import-findings`, `export-templates`). |
| `TEST_DATABASE_URL`                                       | unset   | Disposable PostgreSQL URI for Go integration tests and Tester Army (database name must end in `_e2e`; never used by `serve`).  |

## PostgreSQL roles and row-level security

Tenant isolation uses PostgreSQL row-level security (RLS) alongside explicit `organisation_id` predicates (see [Security model](security.md#tenant-row-level-security)). Request work switches to the `NOLOGIN` role `dingodocs_tenant`, which is subject to `tenant_isolation` policies.

- **Self-hosted or Docker Compose:** Migration 0016 creates `dingodocs_tenant` and grants it to the migrating user automatically.
- **Least-privilege non-superuser connecting user (recommended for production):** Run as a DBA/superuser before the first migration, then apply the table/sequence grants as `dingodocs_app` right after `dingodocs migrate`:

```sql
-- 1. As DBA / superuser (before first migration). In psql, \c connects to the new database:
CREATE DATABASE dingodocs;
\c dingodocs
CREATE ROLE dingodocs_app LOGIN PASSWORD '<strong-random-password>' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER DATABASE dingodocs OWNER TO dingodocs_app;
ALTER SCHEMA public OWNER TO dingodocs_app;
CREATE ROLE dingodocs_tenant NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT dingodocs_tenant TO dingodocs_app;
GRANT USAGE ON SCHEMA public TO dingodocs_tenant;
```

Run `DATABASE_URL="postgres://dingodocs_app:...@host:5432/dingodocs?sslmode=require" dingodocs migrate`, then as `dingodocs_app`:

```sql
-- 2. As dingodocs_app (after migration):
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO dingodocs_tenant;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dingodocs_tenant;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO dingodocs_tenant;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO dingodocs_tenant;
```

- **Managed PostgreSQL (RDS, Cloud SQL, Azure) without `CREATEROLE`:** If migration 0016 cannot create the role, it prints a warning and continues; the server logs `db.tenant_rls.inactive` and runs with application predicates only until a DBA creates `dingodocs_tenant` and grants it to the connecting user as above.
- **Verify RLS is active:** Confirm `db.tenant_rls.active` in startup logs, or run `SELECT current_user, usesuper, pg_has_role(current_user, 'dingodocs_tenant', 'SET') FROM pg_user WHERE usename = current_user;` as the application user (PostgreSQL 16+; use `'MEMBER'` on PostgreSQL 15).

## Health, monitoring, and logging

- `GET /api/health` (and `HEAD /api/health`): process liveness check; does not touch PostgreSQL or storage. Always returns HTTP `200` while the HTTP listener is responsive, even during database or storage outages.
- `GET /api/ready`: checks PostgreSQL connectivity (`SELECT 1`), active storage-provider health (including a writeability probe on `LOCAL_STORAGE_ROOT`), and aggregate `background_jobs` counts (`queued`, `running`, `retrying`, `deadLetter`). Returns HTTP `200` (`{"status":"ready",...}`) or HTTP `503` (`{"status":"not_ready"}`) without exposing credentials or raw error text.

Structured JSON logs are written to stdout/stderr. Key operational events to collect and alert on:

| Event                                                                                                                                                                                                                | Level   | Meaning / Alert action                                                                                                                     |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `server.listening`                                                                                                                                                                                                   | `info`  | Process bound to configured `HOSTNAME:PORT`.                                                                                               |
| `server.shutdown`                                                                                                                                                                                                    | `info`  | Graceful shutdown started on SIGINT/SIGTERM (20s drain timeout).                                                                           |
| `db.tenant_rls.active`                                                                                                                                                                                               | `info`  | Confirmed `SET LOCAL ROLE dingodocs_tenant` is active at boot.                                                                             |
| `db.tenant_rls.inactive`                                                                                                                                                                                             | `warn`  | Tenant RLS role unavailable; **alert** and have DBA create/grant `dingodocs_tenant`.                                                       |
| `config.insecure_auth_url`, `config.example_database_credential`, `config.database_tls_disabled`, `config.example_storage_credential`, `config.email_verification_disabled`, `config.password_breach_check_disabled` | `warn`  | Non-fatal production hardening warnings emitted at startup. Resolve (or confirm intentional air-gapped policy) before exposing to clients. |
| `telemetry.otlp.enabled`                                                                                                                                                                                             | `info`  | OTLP/HTTP JSON trace export enabled (logs collector host and service name only; never logs header credentials).                            |
| `readiness.failed`                                                                                                                                                                                                   | `error` | `/api/ready` failed; inspect the `dependency` field (`database`, `storage`, or `jobs`) and `errorType`.                                    |
| `http.panic`                                                                                                                                                                                                         | `error` | Unhandled panic recovered; returns HTTP `500` `internal_error` with request ID. **Alert immediately.**                                     |
| `api.error`                                                                                                                                                                                                          | `error` | Unexpected HTTP 500 error with `requestId` and `errorType`.                                                                                |

Alert on sustained `/api/ready` `503` responses, rising `jobs.deadLetter` counts, any `http.panic` or `db.tenant_rls.inactive`, and repeated authentication failures or lockouts in the audit log.

`x-request-id` is accepted (validated as printable ASCII up to 128 chars) or generated at the edge and echoed on responses, logs, and audit events. Passwords, session tokens, API keys, database DSNs, raw evidence bytes, and report content are never logged.

## Troubleshooting

- **Server refuses to start in production:** Read stderr for the exact `ValidateForServe` reason. Common causes are `BETTER_AUTH_SECRET` or `INTEGRATION_ENCRYPTION_KEY` missing, shorter than 32 characters, set to a placeholder, or set to identical values; `DATABASE_URL` containing `replace-with-random-password`; `S3_SECRET_ACCESS_KEY` containing a placeholder; or an invalid `SIGN_UP_MODE`.
- **Sign-in returns `200` but the next page redirects back to `/sign-in`:** In `NODE_ENV=production`, session cookies always carry `; Secure`. If you access DingoDocs over plain `http://` on a non-localhost hostname or IP, browsers discard the cookie. Terminate TLS in front of DingoDocs and set `BETTER_AUTH_URL` and `TRUSTED_ORIGINS` to `https://<host>`.
- **`/api/ready` returns `503 not_ready`:** Check logs for `readiness.failed` and its `dependency` field:
  - `dependency: "storage"`: verify `LOCAL_STORAGE_ROOT` exists, is owned by `uid 1001` (`dingodocs` in the container), is mounted read-write, and has free disk space; for S3/Azure, check bucket/container reachability and credentials.
  - `dependency: "database"`: check PostgreSQL reachability, TLS (`sslmode`), credentials, and connection limits. Once PostgreSQL recovers, `/api/ready` recovers automatically without restarting DingoDocs.
- **`pg_restore` fails on a fresh server with `role "dingodocs_tenant" does not exist`:** Pre-create `dingodocs_tenant` and grant it to the application user before running `pg_restore` (see [Backup and restore](backup-restore.md#restore-onto-a-fresh-server)).
- **Sign-up or sign-in returns `429 Too many requests`:** The per-IP auth rate limiter triggered. Ensure your reverse proxy sends a single trusted client IP in `X-Forwarded-For` (multi-hop untrusted lists fall back to a shared bucket in production).
- **`EMAIL_PROVIDER=none` fails to send verification mail:** Setting `EMAIL_PROVIDER=none` requires `REQUIRE_EMAIL_VERIFICATION=false`. For production, configure `smtp` or `ses` with `REQUIRE_EMAIL_VERIFICATION=true`.

## Outgoing connections

DingoDocs sends no telemetry and checks for no updates. It contacts these services:

| Connection                                                     | When                                      | How to switch it off                                                                                     |
| -------------------------------------------------------------- | ----------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `api.pwnedpasswords.com`                                       | Somebody sets a password. On by default   | `PASSWORD_BREACH_CHECK=false`. Five characters of a SHA-1 hash are sent                                  |
| `api.first.org`, `www.cisa.gov`                                | Somebody looks up a CVE on a finding      | No setting. The CVE number goes to `api.first.org`. Block the addresses on the network instead           |
| OpenAI, Anthropic or Ollama                                    | Somebody asks for AI help                 | Off unless `AI_ENABLED` and the organisation's setting are on                                            |
| Jira, Azure DevOps, GitHub, ServiceNow, webhooks, chat         | An organisation has connected the service | Remove webhooks and channels under **Integrations**. Untick **Enabled** for Jira under **Settings**      |
| Mail, object storage, identity providers, DNS for SCIM domains | As configured                             | Leave the service unconfigured                                                                           |
| SIEM, traces, malware scanner, LanguageTool                    | The matching variable is set              | Leave `SIEM_WEBHOOK_URL`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `MALWARE_SCAN_URL` or `LANGUAGE_TOOL_URL` unset |
| AWS licence check                                              | AWS Marketplace images only               | Use the community build                                                                                  |

The breach check, identity providers, malware scanner, traces and the Ollama address you set follow `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. CVE lookups, webhooks, chat, Jira, OpenAI, Anthropic, LanguageTool and the SIEM always connect directly. With either Compose file, set `DINGODOCS_HTTPS_PROXY`, `DINGODOCS_HTTP_PROXY` and `DINGODOCS_NO_PROXY` in `.env` instead. Without internet access, set `PASSWORD_BREACH_CHECK=false`, otherwise sign-up and password changes fail.

## Known limits

- **Scanner imports:** Limited to `2,000,000` bytes and `10,000` records per upload across 21 supported formats. XML files with entity declarations (`<!ENTITY`) are rejected.
- **Oplog CSV imports:** Limited to `5 MiB` and `2,000` rows per upload; imported events are always created internal-only (`client_visible = false`). Every row needs a start time, otherwise nothing is imported.
- **Operation log:** Up to `50` linked evidence files per entry. Permitted test times are compared only when the whole text can be read; see [Compare the log with the rules of engagement](user-guide.md#compare-the-log-with-the-rules-of-engagement).
- **Evidence uploads:** Default `100 MiB` per file (`MAX_UPLOAD_BYTES`), `MAX_UPLOAD_BYTES + 1 MiB` per request (`MAX_UPLOAD_REQUEST_BYTES`), `10 GiB` active evidence storage per organisation (`MAX_EVIDENCE_BYTES_PER_ORG`, `0` disables; includes scanner import archives and derived annotations), and `60` uploaded files per 60-second fixed window per actor per organisation (`MAX_EVIDENCE_UPLOADS_PER_MINUTE`, `0` disables; stored in process memory per replica, capped at 50,000 keys; reserves a slot before request-body buffering on direct REST and client portal uploads, while MCP `capture_evidence` reads its JSON-RPC call first and surfaces rejections as tool errors), restricted to allowed media types verified against file content. Client portal remediation uploads are also capped at `16 MiB` per request.
- **Report templates:** Up to `400` blocks per template, `16 MiB` per save request, and `2 MB` per inline PNG/JPEG screenshot.
- **Auth rate limiter:** Stored in process memory (per replica, capped at 200,000 keys). In multi-replica deployments, pair with edge/WAF rate limiting.
- **Federation scope:** Per-organisation SAML 2.0 supports SP-initiated (and optional IdP-initiated) SSO, JIT provisioning, and group-to-role mapping. SAML Single Logout, signed AuthnRequests, encrypted assertions, and per-organisation OIDC sign-in are not implemented (deployment-wide OIDC is supported via `OIDC_*`).
- **Migrations:** Forward-only SQL migrations; rollback across non-backward-compatible schema changes requires restoring the coordinated backup.
- **OpenTelemetry OTLP export scope:** `OTEL_EXPORTER_OTLP_ENDPOINT` exports OTLP/HTTP JSON spans for background job execution (`job.process`); inbound HTTP request spans are not yet instrumented, so pair OTLP traces with structured JSON logs and `/api/ready` for full operational visibility.

## Related runbooks and evidence

- [Backup and restore runbook](backup-restore.md)
- [Upgrade and rollback runbook](upgrade.md)
- [Security model](security.md)
- [Production readiness evidence](production-readiness.md)
- [AWS Marketplace container distribution](aws-marketplace.md)
