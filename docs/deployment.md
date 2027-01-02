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

2. Provision PostgreSQL 16+ and, for production, [separate roles](#separate-the-roles) (those steps include the migration in step 3), and a private storage directory (`chmod 0700`).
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

### Changing the sign-in secret

Never replace `BETTER_AUTH_SECRET` in one step: everybody with an authenticator app would be locked out. Use two rollouts.

1. Keep `BETTER_AUTH_SECRET`. Set `BETTER_AUTH_PREVIOUS_SECRET` to the **new** secret on every server and restart all of them.
2. When no server runs without that setting, swap the two values and restart all of them.
3. When every server runs with the swapped values, run `dingodocs reencrypt-auth-secrets`. Remove `BETTER_AUTH_PREVIOUS_SECRET` after 12 hours.

With several servers the order matters: a server that only knows the old secret can't read what a server with the new one writes. [SOP-02](admin/admin-sops.md#changing-the-sign-in-secret) has every step, what to do about failed rows, and how to go back.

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

| Variable                     | Default  | Production rule / Notes                                                                                                                                                                                                                                                                                                                                                                                                |
| ---------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`               | required | PostgreSQL connection URI for the runtime server. Production refuses the on-prem placeholder password (`replace-with-random-password`) and warns on `dingodocs:dingodocs`, `sslmode=disable` against a remote host, or connecting as a superuser or owner of `audit_events` (`db.audit_table_owner_warning`).                                                                                                          |
| `MIGRATION_DATABASE_URL`     | unset    | Optional PostgreSQL connection URI used by `dingodocs migrate` (and `DINGODOCS_MIGRATE_ON_SERVE=true`). Falls back to `DATABASE_URL` when unset. Set this to the table-owning `dingodocs_migrator` role when `DATABASE_URL` connects as a non-owner `dingodocs_app` runtime role. In the Compose files, `DINGODOCS_DATABASE_URL` in `.env` is the application's connection ([steps](#with-the-bundled-compose-files)). |
| `DINGODOCS_MIGRATE_ON_SERVE` | `false`  | When exact string `true`, `dingodocs serve` runs embedded migrations before listening. Leave `false` in multi-replica deployments and run `dingodocs migrate` as a one-shot job instead.                                                                                                                                                                                                                               |

### Authentication, sessions, and identity providers

| Variable                                                                                                               | Default                                          | Production rule / Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BETTER_AUTH_SECRET`                                                                                                   | dev fallback outside prod                        | **Required in production.** Must be at least 32 characters, non-placeholder, and distinct from `INTEGRATION_ENCRYPTION_KEY`. Signs session cookies and auth tokens, and encrypts authenticator secrets, backup codes, and OAuth tokens. Follow [SOP-02](admin/admin-sops.md#changing-the-sign-in-secret) for zero-lockout rotation.                                                                                                                                                                                                                                                                                                    |
| `BETTER_AUTH_PREVIOUS_SECRET`                                                                                          | unset                                            | Optional second sign-in secret, only while `BETTER_AUTH_SECRET` is being changed. It is accepted for reading; new values always use `BETTER_AUTH_SECRET`. The change takes two rollouts: first set it to the **new** secret on every server, then swap the two values ([SOP-02](admin/admin-sops.md#changing-the-sign-in-secret)). In production at least 32 characters and no placeholder; always different from `BETTER_AUTH_SECRET`. Emits `config.previous_auth_secret_configured` at start-up. Outside production without `INTEGRATION_ENCRYPTION_KEY`, changing the secret also makes stored integration credentials unreadable. |
| `SESSION_IDLE_MINUTES`                                                                                                 | `15` (new installs) / `480` (upgraded installs)  | Optional integer (`1`–`1440`): minutes without activity after which a browser session ends. Must not exceed `SESSION_ABSOLUTE_HOURS`. New installations use 15 minutes; upgraded ones keep 8 hours until somebody changes it in Settings or here. A lower value also shortens the sessions that exist, when a server starts. A higher one applies to new sessions only.                                                                                                                                                                                                                                                                |
| `SESSION_ABSOLUTE_HOURS`                                                                                               | `12`                                             | Optional integer (`1`–`24`): hours after which a browser session ends at the latest. Lower and higher values apply to existing sessions in the same way as `SESSION_IDLE_MINUTES`. Set both to the same values on every server.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `INTEGRATION_ENCRYPTION_KEY`                                                                                           | dev fallback outside prod                        | **Required in production.** Must be at least 32 characters, non-placeholder, and distinct from `BETTER_AUTH_SECRET`. Encrypts stored integration/webhook/provider secrets with AES-256-GCM.                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `REQUIRE_EMAIL_VERIFICATION`                                                                                           | `true`                                           | Set to `false` only when intentionally disabling email verification (emits a startup warning in production; required if `EMAIL_PROVIDER=none`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `PASSWORD_BREACH_CHECK`                                                                                                | `true`                                           | Checks new and changed passwords against `api.pwnedpasswords.com` using k-anonymity (fail-closed HTTP `500` on outage). Set to `false` for air-gapped deployments without internet egress (emits `config.password_breach_check_disabled` in production).                                                                                                                                                                                                                                                                                                                                                                               |
| `SIGN_UP_MODE`                                                                                                         | `open`                                           | `open`, `invite` (invitation link required), or `closed` (no self-service sign-up; SAML JIT and admin-created accounts still work). In `invite` and `closed` modes, creating a new organisation (`POST /api/app/authcore/create-organisation`) is also restricted to platform administrators. Any other value stops startup.                                                                                                                                                                                                                                                                                                           |
| `BETTER_AUTH_ADMIN_USER_IDS`                                                                                           | unset                                            | Comma-separated user UUIDs granted platform-admin endpoints and organisation creation in `invite`/`closed` modes. Completed platform-admin actions are audited (`platform_admin.*`), impersonation records both people, and state-changing/impersonation actions send best-effort alerts to other active platform administrators (up to 16 concurrent notification tasks; excess alerts are dropped with `auth.admin.notify_dropped`, and delivery failures are logged without retries—use `audit_events` as the complete record). Leave empty unless needed.                                                                          |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`                                                                             | unset                                            | Optional deployment-wide Google OAuth provider (active only when both are set).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`                                                                             | unset                                            | Optional deployment-wide GitHub OAuth provider (active only when both are set).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, `ENTRA_TENANT_ID`                                                            | unset                                            | Optional deployment-wide Microsoft Entra ID OAuth provider (active only when all three are set).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `OIDC_PROVIDER_ID`, `OIDC_PROVIDER_LABEL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_DISCOVERY_URL`, `OIDC_SCOPES` | `oidc`, `Single sign-on`, `openid profile email` | Optional deployment-wide generic OpenID Connect provider. `OIDC_DISCOVERY_URL` must be HTTPS; ID tokens are verified against discovery JWKS and issuer.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |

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

| Variable                          | Default                    | Production rule / Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --------------------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `JOB_RUNTIME`                     | enabled                    | Set to `disabled` to stop the in-process background job dispatcher (for dedicated web/worker splits).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `JOB_LEASE_SECONDS`               | `1800`                     | Job lease duration in seconds (clamped to `60` through `86400`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `JOB_POLL_MS`                     | `2000`                     | Polling interval in milliseconds for claiming queued jobs.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `JOB_DELIVERY_CONCURRENCY`        | `16`                       | Concurrent delivery workers for webhooks, email, and notifications.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `JOB_NODE_CONCURRENCY`            | `2`                        | Concurrent heavy workers (report generation, retention processing).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `INTERNAL_APP_ORIGIN`             | unset                      | Compatibility restriction for external job supervisors calling `/api/internal/jobs/*`. When unset, any loopback `http`/`https` origin is accepted; when set, only that exact origin is accepted.                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `MAX_UPLOAD_BYTES`                | `104857600` (100 MiB)      | Maximum byte size per uploaded evidence file.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `MAX_UPLOAD_REQUEST_BYTES`        | `MAX_UPLOAD_BYTES + 1 MiB` | Maximum aggregate multipart request size for evidence uploads.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `MAX_EVIDENCE_BYTES_PER_ORG`      | `10737418240` (10 GiB)     | Per-organisation active (non-destroyed) evidence storage quota in bytes across staff, MCP, scanner import archives, derived annotations, and client portal uploads (`0` disables the quota).                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `MAX_EVIDENCE_UPLOADS_PER_MINUTE` | `60`                       | Maximum evidence files uploaded per 60-second fixed window per actor (user or service account) per organisation across staff REST/MCP and client portal uploads (`0` disables rate limiting).                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `AI_ENABLED`                      | `false`                    | Enables opt-in AI write-up assistance. Disabled by default; generated output stays draft-only.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `OLLAMA_BASE_URL`                 | unset                      | Operator-trusted Ollama origin (the only HTTP/private Ollama URL tenants may select in production).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `MALWARE_SCAN_URL`                | unset                      | Optional ClamAV/REST malware scan endpoint (`POST` raw evidence bytes; JSON response must include boolean `"clean"`). Unset marks uploads `unavailable`; malformed or failed responses retry while keeping files withheld (`pending`).                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `LANGUAGE_TOOL_URL`               | unset                      | Optional LanguageTool endpoint for grammar checks of finding write-ups. Only `POST /api/app/findings/engagements/{id}/qa-lint` uses it; no screen does yet. Every finding that was not checked, or only in part, gets an issue that says so. Text after the first 20,000 characters of a finding is not checked. Production accepts public HTTPS addresses only.                                                                                                                                                                                                                                                                                                |
| `SIEM_WEBHOOK_URL`                | unset                      | Optional operator-configured SIEM ingest endpoint. Audit events wait in the table `siem_deliveries` until the endpoint confirms them, for more than 7 days of attempts while it is away. Confirmed ones are removed from this table after 30 days and stay in `audit_events`. `dingodocs siem-resend` queues events again that were given up ([SOP-10](admin/admin-sops.md#10-sop-10-audit-log-verification-siemsentinel-forwarding-and-forensics)). Production requires `https://`, permits internal/private operator addresses, refuses redirects, honours process proxy and `SSL_CERT_FILE`, and surfaces delivery health on `/api/ready` and **Audit Log**. |
| `OTEL_EXPORTER_OTLP_ENDPOINT`     | unset                      | Optional OTLP/HTTP collector base URL (`http://` or `https://`). When set, DingoDocs exports OpenTelemetry spans as OTLP/HTTP JSON to `<endpoint>/v1/traces` with graceful flush on shutdown. Unset keeps the zero-overhead no-op tracer provider.                                                                                                                                                                                                                                                                                                                                                                                                              |
| `OTEL_EXPORTER_OTLP_HEADERS`      | unset                      | Optional comma-separated `key=value` headers sent with OTLP/HTTP exports (percent-decoded per OTLP spec, for example `Authorization=Bearer%20<token>`). Never logged.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `OTEL_SERVICE_NAME`               | `dingodocs`                | OpenTelemetry `service.name` resource attribute attached to exported spans when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |

### CLI, MCP, and test-only variables

| Variable                                                  | Default | Notes                                                                                                                          |
| --------------------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `DINGODOCS_URL`, `DINGODOCS_API_URL`, `DINGODOCS_API_KEY` | unset   | Target URL and bearer API key for `dingodocs mcp` and CLI commands (`export-findings`, `import-findings`, `export-templates`). |
| `TEST_DATABASE_URL`                                       | unset   | Disposable PostgreSQL URI for Go integration tests and Tester Army (database name must end in `_e2e`; never used by `serve`).  |

## PostgreSQL roles and row-level security

Tenant isolation uses PostgreSQL row-level security (RLS) alongside explicit `organisation_id` predicates (see [Security model](security.md#tenant-row-level-security)). Request work switches to the `NOLOGIN` role `dingodocs_tenant`, which is subject to `tenant_isolation` policies. Migration 0016 creates this role if it may.

**The bundled Compose files connect as a superuser.** In `docker-compose.yml` and `deploy/on-prem/docker-compose/compose.yaml`, the application and the migrations both sign in as `dingodocs`, the superuser of the bundled PostgreSQL. RLS still applies to request work. Table privileges do not restrict a superuser, so the append-only audit log rests on its triggers and on the application. The server logs `db.audit_table_owner_warning` at startup in production. This connection works, and nothing changes until you take the steps below. They are recommended for production.

Three roles separate the work:

| Role                 | Used by                                | Rights                                                                                                          |
| -------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `dingodocs_migrator` | `dingodocs migrate`                    | Owns the tables, types, functions and the schemas `public` and `drizzle`                                        |
| `dingodocs_app`      | `dingodocs serve`                      | Reads and writes rows, owns nothing. Only `SELECT` and `INSERT` on `audit_events`                               |
| `dingodocs_tenant`   | Work inside an organisation (no login) | As `dingodocs_app`, limited to one organisation by RLS. Only `INSERT` on `siem_deliveries`, without `BYPASSRLS` |

`dingodocs_app` has `BYPASSRLS`, because sign-in, API keys, SCIM and background jobs work before or across organisations. Without it, reads outside an organisation return no rows and no error.

### Separate the roles

The steps are the same for a new database and for one in use. One file does the database part: [`deploy/postgres/separate-roles.sql`](../deploy/postgres/separate-roles.sql). It creates the roles, hands over everything that exists, and sets the rights. It changes no rows, runs in one transaction and can be run again at any time.

- **Who:** a PostgreSQL superuser runs the file. For a service without one, read [Managed PostgreSQL](#managed-postgresql) first.
- **When:** in a short maintenance window. DingoDocs has to be stopped from the first step to the last. The file needs a lock on every table and gives up after 15 seconds if something still uses them.
- **What:** the database must belong to DingoDocs alone, because everything in `public` and `drizzle` is handed over. Objects of extensions stay as they are.
- **Before:** make a [backup](backup-restore.md), and have the new version's binary or image ready.

Use different random passwords for the two roles. They become part of a URL, so letters and digits only: `openssl rand -hex 32`.

#### With your own PostgreSQL server

For a new installation, first create the database: `CREATE DATABASE dingodocs;`

1. Stop every DingoDocs process. Then put the superuser's connection into a variable and run the file:

```bash
ADMIN_URL='postgres://postgres:<superuser-password>@db.example.com:5432/dingodocs?sslmode=require'
psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -f deploy/postgres/separate-roles.sql
```

2. Set the two passwords. `psql` asks for each one, so it appears in no file or log:

```bash
psql "$ADMIN_URL" -c '\password dingodocs_migrator'
psql "$ADMIN_URL" -c '\password dingodocs_app'
```

3. Migrate as the owner:

```bash
MIGRATION_DATABASE_URL='postgres://dingodocs_migrator:<migrator-password>@db.example.com:5432/dingodocs?sslmode=require' ./bin/dingodocs migrate
```

4. Run the file again. It sets the narrower rights on tables that the migration has just created:

```bash
psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -f deploy/postgres/separate-roles.sql
```

5. Change `DATABASE_URL` in the server's settings to the application role:

```bash
DATABASE_URL='postgres://dingodocs_app:<app-password>@db.example.com:5432/dingodocs?sslmode=require'
```

Keep `MIGRATION_DATABASE_URL` out of the server's settings and give it only to `dingodocs migrate`. The exception is `DINGODOCS_MIGRATE_ON_SERVE=true`, which needs it there.

6. Start the server and [check the result](#check-the-roles).

#### With the bundled Compose files

Run these commands in the folder of the Compose file. For the hardened stack, copy `separate-roles.sql` into that folder and use its name without the path.

1. Stop the application, and run the file in the database container:

```bash
docker compose stop app
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U dingodocs -d dingodocs -v ON_ERROR_STOP=1 < deploy/postgres/separate-roles.sql
```

2. Set the two passwords:

```bash
docker compose exec postgres psql -U dingodocs -d dingodocs -c '\password dingodocs_migrator'
docker compose exec postgres psql -U dingodocs -d dingodocs -c '\password dingodocs_app'
```

3. Add both connections to `.env`. The host is `postgres`. Leave `POSTGRES_PASSWORD` as it is:

```bash
MIGRATION_DATABASE_URL=postgres://dingodocs_migrator:<migrator-password>@postgres:5432/dingodocs
DINGODOCS_DATABASE_URL=postgres://dingodocs_app:<app-password>@postgres:5432/dingodocs
```

4. Migrate as the owner, then run the file again:

```bash
docker compose run --rm migrate
docker compose exec -T postgres psql -U dingodocs -d dingodocs -v ON_ERROR_STOP=1 < deploy/postgres/separate-roles.sql
```

5. Start everything and [check the result](#check-the-roles):

```bash
docker compose up -d
```

The Compose files do not take these steps for you. PostgreSQL runs its setup scripts only on an empty volume, and a changed default connection would stop installations whose database does not have the roles.

### Check the roles

The startup log shows `db.tenant_rls.active` and no `db.audit_table_owner_warning`. In the database, connect as `dingodocs_app`:

```bash
psql 'postgres://dingodocs_app:<app-password>@db.example.com:5432/dingodocs?sslmode=require'
docker compose exec postgres psql -U dingodocs_app -d dingodocs   # bundled Compose files
```

```sql
SELECT current_user,
       (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS superuser,
       (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user) AS bypass_rls,
       pg_has_role(current_user, 'dingodocs_tenant', 'SET') AS can_use_tenant_role,
       has_table_privilege(current_user, 'audit_events', 'UPDATE, DELETE, TRUNCATE') AS can_change_audit_log,
       (SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'audit_events') AS table_owner;
```

Expect `dingodocs_app`, `f`, `t`, `t`, `f` and `dingodocs_migrator`. On PostgreSQL 15, write `'MEMBER'` instead of `'SET'`.

Later upgrades need only `dingodocs migrate` with `MIGRATION_DATABASE_URL`. Run the file again, with DingoDocs stopped, if a migration has run as another role, or after you have restored a dump.

### Managed PostgreSQL

Services such as Amazon RDS, Cloud SQL and Azure Database for PostgreSQL give you an administrator that is not a superuser. The same file works if that administrator:

- owns the database and the DingoDocs tables, or can grant itself the role that owns them;
- has `CREATEROLE`; and
- may create a role with `BYPASSRLS`. In PostgreSQL 16 and later, it needs `BYPASSRLS` itself. In earlier versions PostgreSQL reserves this for superusers, and the provider decides whether there is another way.

Look at the administrator's attributes:

```sql
SELECT current_user, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user;
```

Use the administrator's connection as `ADMIN_URL` and follow the steps for your own PostgreSQL server. The file makes the administrator a member of `dingodocs_migrator`, which it needs to run the file again. Do not run `dingodocs serve` as the administrator afterwards.

If the file stops with `permission denied`, nothing has changed. Ask the provider, or keep one role that owns the tables and runs both `migrate` and `serve`. Do not use a `dingodocs_app` without `BYPASSRLS` that does not own the tables. With a single role:

- The owner of a table can change its rights and triggers. Forward audit events to a SIEM (`SIEM_WEBHOOK_URL`).
- RLS still needs `dingodocs_tenant`. If migration 0016 may not create it, the migration continues and the server logs `db.tenant_rls.inactive`. Application predicates still apply. An administrator can add the role:

```sql
CREATE ROLE dingodocs_tenant NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT dingodocs_tenant TO <your-role>;
```

Then connect as your role, after `dingodocs migrate`, and restart DingoDocs afterwards:

```sql
GRANT USAGE ON SCHEMA public TO dingodocs_tenant;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO dingodocs_tenant;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dingodocs_tenant;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_events FROM dingodocs_tenant;
REVOKE SELECT, UPDATE, DELETE, TRUNCATE ON TABLE siem_deliveries FROM dingodocs_tenant;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO dingodocs_tenant;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO dingodocs_tenant;
```

Separate roles do not replace an external copy either. Forward audit events and keep off-host backups in both cases.

### Go back

Usually the connection is enough. Set `DATABASE_URL` to the role you used before, or remove `DINGODOCS_DATABASE_URL` from `.env`. Remove `MIGRATION_DATABASE_URL` and start DingoDocs again. A superuser can use the tables whoever owns them, and so can the administrator of a managed service that ran the file. Before you return to separate roles, run the file again.

To undo the hand-over as well, stop DingoDocs, connect to its database as the role that should own everything again, and run:

```sql
REASSIGN OWNED BY dingodocs_migrator TO CURRENT_USER;
DROP OWNED BY dingodocs_app;
DROP OWNED BY dingodocs_migrator;
DROP ROLE dingodocs_app;
DROP ROLE dingodocs_migrator;
```

Keep this order: `DROP OWNED` deletes what a role still owns. Leave out the `DROP ROLE` lines if the roles serve another database on the same server. On managed PostgreSQL, run `GRANT dingodocs_app, dingodocs_migrator TO CURRENT_USER;` first. If `dingodocs_app` existed before the hand-over, run only the first line, and name the previous owner instead of `CURRENT_USER`.

## Health, monitoring, and logging

- `GET /api/health` (and `HEAD /api/health`): process liveness check; does not touch PostgreSQL or storage. Always returns HTTP `200` while the HTTP listener is responsive, even during database or storage outages.
- `GET /api/ready`: checks PostgreSQL connectivity (`SELECT 1`), active storage-provider health (including a writeability probe on `LOCAL_STORAGE_ROOT`), aggregate `background_jobs` counts (`queued`, `running`, `retrying`, `deadLetter`), and SIEM delivery queue status (`siem`: `configured`, `waiting`, `deadLetter`, `lastConfirmedDeliveryAt`, `lastFailureAt`, `lastError`). Returns HTTP `200` (`{"status":"ready",...}`) or HTTP `503` (`{"status":"not_ready"}`) without exposing credentials or raw error text. SIEM delivery backlogs or dead-letters are surfaced in the `siem` object while keeping `/api/ready` HTTP `200` so an external SIEM outage does not take DingoDocs out of service.

Structured JSON logs are written to stdout/stderr. Key operational events to collect and alert on:

| Event                                                                                                                                                                                                                | Level            | Meaning / Alert action                                                                                                                                                                             |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `server.listening`                                                                                                                                                                                                   | `info`           | Process bound to configured `HOSTNAME:PORT`.                                                                                                                                                       |
| `server.shutdown`                                                                                                                                                                                                    | `info`           | Graceful shutdown started on SIGINT/SIGTERM (20s drain timeout).                                                                                                                                   |
| `db.tenant_rls.active`                                                                                                                                                                                               | `info`           | Confirmed `SET LOCAL ROLE dingodocs_tenant` is active at boot.                                                                                                                                     |
| `db.tenant_rls.inactive`                                                                                                                                                                                             | `warn`           | Tenant RLS role unavailable; **alert** and have DBA create/grant `dingodocs_tenant`.                                                                                                               |
| `db.audit_table_owner_warning`                                                                                                                                                                                       | `warn`           | Production `DATABASE_URL` connects as a superuser or owner of `audit_events`; switch runtime traffic to a non-owner role such as `dingodocs_app` and run migrations with `MIGRATION_DATABASE_URL`. |
| `audit.siem.retry`, `audit.siem.dead_letter`, `audit.siem.invalid_url`                                                                                                                                               | `warn` / `error` | SIEM delivery is tried again, was given up, or `SIEM_WEBHOOK_URL` is invalid. **Alert on `dead_letter` or rising `siem.waiting`**, and follow SOP-10.                                              |
| `http.refused`                                                                                                                                                                                                       | `warn`           | Refused API request (`401`, `403`, or `404`) with request ID, path, status, client IP, and authenticated principal when known.                                                                     |
| `config.insecure_auth_url`, `config.example_database_credential`, `config.database_tls_disabled`, `config.example_storage_credential`, `config.email_verification_disabled`, `config.password_breach_check_disabled` | `warn`           | Non-fatal production hardening warnings emitted at startup. Resolve (or confirm intentional air-gapped policy) before exposing to clients.                                                         |
| `telemetry.otlp.enabled`                                                                                                                                                                                             | `info`           | OTLP/HTTP JSON trace export enabled (logs collector host and service name only; never logs header credentials).                                                                                    |
| `readiness.failed`                                                                                                                                                                                                   | `error`          | `/api/ready` failed; inspect the `dependency` field (`database`, `storage`, or `jobs`) and `errorType`.                                                                                            |
| `http.panic`                                                                                                                                                                                                         | `error`          | Unhandled panic recovered; returns HTTP `500` `internal_error` with request ID. **Alert immediately.**                                                                                             |
| `api.error`                                                                                                                                                                                                          | `error`          | Unexpected HTTP 500 error with `requestId` and `errorType`.                                                                                                                                        |

Alert on sustained `/api/ready` `503` responses, rising `jobs.deadLetter` counts, any `http.panic` or `db.tenant_rls.inactive`, and repeated authentication failures or lockouts in the audit log.

`x-request-id` is accepted (validated as printable ASCII up to 128 chars) or generated at the edge and echoed on responses, logs, and audit events. Passwords, session tokens, API keys, database DSNs, raw evidence bytes, and report content are never logged.

## Troubleshooting

- **Server refuses to start in production:** Read stderr for the exact `ValidateForServe` reason. Common causes are `BETTER_AUTH_SECRET` or `INTEGRATION_ENCRYPTION_KEY` missing, shorter than 32 characters, set to a placeholder, or set to identical values; `DATABASE_URL` containing `replace-with-random-password`; `S3_SECRET_ACCESS_KEY` containing a placeholder; or an invalid `SIGN_UP_MODE`.
- **Sign-in returns `200` but the next page redirects back to `/sign-in`:** In `NODE_ENV=production`, session cookies always carry `; Secure`. If you access DingoDocs over plain `http://` on a non-localhost hostname or IP, browsers discard the cookie. Terminate TLS in front of DingoDocs and set `BETTER_AUTH_URL` and `TRUSTED_ORIGINS` to `https://<host>`.
- **`/api/ready` returns `503 not_ready`:** Check logs for `readiness.failed` and its `dependency` field:
  - `dependency: "storage"`: verify `LOCAL_STORAGE_ROOT` exists, is owned by `uid 1001` (`dingodocs` in the container), is mounted read-write, and has free disk space; for S3/Azure, check bucket/container reachability and credentials.
  - `dependency: "database"`: check PostgreSQL reachability, TLS (`sslmode`), credentials, and connection limits. Once PostgreSQL recovers, `/api/ready` recovers automatically without restarting DingoDocs.
- **`dingodocs migrate` stops with `permission denied for schema drizzle`, `permission denied for database` or `must be owner of table`:** The migration does not connect as the role that owns the tables. Set `MIGRATION_DATABASE_URL` to `dingodocs_migrator`. If the tables have not been handed over to it yet, [separate the roles](#separate-the-roles).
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
| Jira, webhooks, chat                                           | An organisation has connected the service | Remove webhooks and channels under **Integrations**. Untick **Enabled** for Jira under **Settings**      |
| Mail, object storage, identity providers, DNS for SCIM domains | As configured                             | Leave the service unconfigured                                                                           |
| SIEM, traces, malware scanner, LanguageTool                    | The matching variable is set              | Leave `SIEM_WEBHOOK_URL`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `MALWARE_SCAN_URL` or `LANGUAGE_TOOL_URL` unset |
| AWS licence check                                              | AWS Marketplace images only               | Use the community build                                                                                  |

The breach check, identity providers, malware scanner, traces, the SIEM endpoint (`SIEM_WEBHOOK_URL`), and the Ollama address you set follow `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (and honour `SSL_CERT_FILE`). CVE lookups, webhooks, chat, Jira, OpenAI, Anthropic and LanguageTool always connect directly. With either Compose file, set `DINGODOCS_HTTPS_PROXY`, `DINGODOCS_HTTP_PROXY` and `DINGODOCS_NO_PROXY` in `.env` instead. Without internet access, set `PASSWORD_BREACH_CHECK=false`, otherwise sign-up and password changes fail.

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
