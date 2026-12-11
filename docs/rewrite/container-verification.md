# Container verification: Go + React image

Run on 2026-12-11 (local time) on `rewrite/go-react` at `e736ca3`, plus the uncommitted changes listed under
[Changes in this pass](#changes-in-this-pass). Every suite here ran against the **built container image**: the
browsers talked to the image's published loopback port, not to `bin/dingodocs`. The comparison is against
[baseline.md](./baseline.md) (Next.js) and [parity-run-3.md](./parity-run-3.md) (Go binary on the host).

## Verdict

The image is at parity with both the baseline and run 3. Tester Army passed 384/384 and Playwright passed 40 with
6 skipped (the same skips as the baseline). Lightpanda passed 5/5 with `NODE_ENV` unset; with the image default
(`NODE_ENV=production`) its 3 cookie-session tests fail, for a known reason explained below. A 20-check API smoke
(PDF/DOCX export, evidence round trip, MCP over HTTP, SCIM, SMTP to Mailpit) passed 20/20. The server logs from every
suite contain no `level=error` lines.

## Re-run after the final audit fixes (`2587ff9`)

Run on 2026-12-11 against image `dingodocs:ctrverify` `sha256:05be6f5f2512…` (arm64, 26,968,605 B), built from
`2587ff9`. `3245eba` after it changes only a Go test file. Each suite again used a fresh `dingodocs_ctr_<suite>_e2e`
database, with the same hardened `docker run` as below.

| Suite                                           | Container env                 | Passed | Failed | Skipped | Total |
| ----------------------------------------------- | ----------------------------- | ------ | ------ | ------- | ----- |
| Tester Army (desktop + mobile)                  | `NODE_ENV=production` (image) | 384    | 0      | 0       | 384   |
| Playwright (chromium + mobile-chrome)           | `NODE_ENV=production` (image) | 40     | 0      | 6       | 46    |
| Lightpanda                                      | `NODE_ENV=production` (image) | 2      | 3      | 0       | 5     |
| Lightpanda                                      | `NODE_ENV` unset              | 5      | 0      | 0       | 5     |
| Container smoke (`scripts/container-smoke.mjs`) | `NODE_ENV=production` (image) | 20     | 0      | 0       | 20    |

These match the earlier pass. Tester Army took 3m59s. The 6 Playwright skips are the same `mobile-chrome` guards,
and the 3 Lightpanda failures under production are the same `Secure`-cookie tests (`smoke.spec.ts:30`, `:42`, `:81`)
explained below. No server log from any suite has a `level=error` line. On the host, `go test -count=1 ./...` (fresh
`dingodocs_finalgaps_e2e`) gave 813 passed, 0 failed, 8 skipped, and web vitest gave 113/113.

What changed in the image:

- **Client IP:** `X-Forwarded-For` now defaults to the TCP peer address when the header is absent
  (`httpx.ForwardedFor`), as `next start` did (`base-server.js`: `x-forwarded-for ??= socket.remoteAddress`). I checked
  this against a production-mode binary on a fresh database with no proxy. 30 failed sign-ins from one client filled
  that client's `127.0.0.1|/sign-in/email` bucket, and the 31st got 429. A sign-in from another address
  (`X-Forwarded-For: 198.51.100.44`) was not throttled and got 401. All 31 `login_attempts` rows have `ip_address`
  set, and so do the `authentication.*` audit events. Before the fix, every client shared one `no-trusted-ip` bucket
  and these columns were NULL. A spoofed single-value `X-Forwarded-For` is still trusted, as Better Auth trusted it;
  deployments behind a proxy must let the proxy set or overwrite the header.
- **Next routing rules** (`internal/server/nextroutes.go`): a 308 for a trailing slash or repeated slashes on any path.
  On existing `/api` routes: automatic HEAD and OPTIONS (204 with a sorted `Allow`), a 405 with an empty body for
  methods the route does not implement, and a 400 for methods outside Next's `HTTP_METHODS`. Unknown `/api` paths
  still get the JSON 404.
- **Unknown pages** return 404 (with the SPA shell, which renders NotFound) instead of 200.
- **Validation `details`** now carry zod 4's full issues (`origin`, `maximum`, `inclusive`, `values`, `keys`,
  `expected`, `format`, `pattern`, `note`).
- **Report preview CSP:** a 200 preview keeps `frame-ancestors 'none'`.

Still not matched after this pass:

- `notFound()` for a record on a known route (e.g. `/engagements/<unknown id>`) still returns 200. The SPA renders
  NotFound after its data call gets 404, but the HTML status cannot depend on a lookup the server does not make.
  Only paths that match no page return 404.
- The audit's unverified areas were not checked here either: portal export/preview success as `client_user`,
  S3/Azure signed-URL 303 redirects, MCP stdio and `tools/call` for all 29 tools, and Better Auth endpoint bodies
  beyond reachability.

## Image

| Item                      | Value                                                                                                                 |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Tag / ID (arm64, final)   | `dingodocs:ctrverify` / `sha256:b371ad232c4d…`                                                                        |
| Compressed (content) size | **27.0 MB** arm64 (26,957,261 B); **27.4 MB** amd64 (27,361,828 B)                                                    |
| Uncompressed (disk) size  | 86.9 MB arm64 (`docker image ls`; includes the unpacked layers + attestation manifest)                                |
| Root filesystem in use    | 49.2 MB (`du -sh /`), of which `/app/dingodocs` is 37.8 MB (arm64; 40.2 MB amd64)                                     |
| Base                      | `alpine:3.23` + `ca-certificates`, `tzdata` (`apk upgrade` at build)                                                  |
| Binary                    | Static, `CGO_ENABLED=0`, `-trimpath -s -w`; SPA and migrations embedded; `public/fonts` copied to `/app/public/fonts` |
| Node.js in runtime image  | None. `/usr/local/bin/node` is the entrypoint shim (see below), not a runtime                                         |
| User                      | `dingodocs` uid/gid 1001                                                                                              |
| Port / env                | `EXPOSE 3000`; `PORT` (default 3000) and `HOSTNAME` (default `0.0.0.0`) honoured                                      |
| Healthcheck               | `dingodocs healthcheck` → `GET 127.0.0.1:$PORT/api/health`; interval 30s, start 180s                                  |
| Entrypoint / CMD          | `dingodocs-entrypoint` / `serve`                                                                                      |
| Labels                    | `org.opencontainers.image.{title,description,version,revision}`, `com.dingodocs.distribution`                         |

**Why `CGO_ENABLED=0`:** no dependency needs cgo. With cgo enabled, `go list -deps ./cmd/dingodocs` shows only the
standard library's optional cgo users (`runtime/cgo`, `net`, `os/user`); all have pure-Go fallbacks. The module
list (pgx, chi, go-webauthn, goxmldsig, AWS/Azure SDKs, fpdf, x/image) is pure Go.

**Why Alpine, not distroless:** `docker-entrypoint.sh` is a POSIX `sh` shim. It keeps deployments written for the
Node image working: `node server.js` → `serve`, `node dist/migrate.cjs` → `migrate`, and a
`node -e "fetch('…/api/ready')"` probe → `healthcheck /api/ready`. Distroless static has no shell. The cost is about
8 MB of Alpine userland.

## What was verified

| Check                                                                                                  | Result                                                                                                        |
| ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| `docker --context colima build .` (linux/arm64)                                                        | pass (twice; the second build followed the `.dockerignore` change: context 19.27 MB → 35.8 kB)                |
| `docker buildx build --platform linux/amd64 --load .` (colima builder, QEMU)                           | pass; the image starts under emulation, `/api/ready` is `ready`, the SPA serves `/sign-in` 200                |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/dingodocs` (host cross-compile)                  | pass: statically linked x86-64 ELF, 42 MB, 17s                                                                |
| Marketplace build (`--target runner` + all five `AWS_MARKETPLACE_*`/distribution args)                 | pass: `distribution aws-marketplace verified`                                                                 |
| Marketplace build with blank args                                                                      | fails the build as intended: "Marketplace image builds require product code, SKU, dimension, and fingerprint" |
| Marketplace image `migrate` with no AWS credentials                                                    | exit 1, `marketplace.license.invalid reason=credentials_missing` (licence enforced before migrate)            |
| `migrate` + `seed` inside the image (fresh `_e2e` DBs, dedicated network)                              | pass: 18 migrations applied, demo data seeded; `seed-testerarmy` also ran from the image                      |
| Hardened run: `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges`               | pass for every suite below (writable: `/tmp` and the `/app/storage/data` volume only)                         |
| Docker `HEALTHCHECK` with `PORT=8080`                                                                  | `healthy`; server logged `0.0.0.0:8080`                                                                       |
| `docker stop` (SIGTERM)                                                                                | exit 0 (graceful)                                                                                             |
| `serve` without `DATABASE_URL` / with a placeholder `BETTER_AUTH_SECRET` (production)                  | exit 1 with the expected message                                                                              |
| `node -e '<other>'`, `node foo.js`                                                                     | exit 127, "this image has no Node.js runtime"                                                                 |
| `node dist/migrate.cjs`                                                                                | mapped to `migrate`                                                                                           |
| `helm lint charts/dingodocs` + `helm template` with each `values-*.yaml`                               | pass                                                                                                          |
| `docker compose config` (root compose with required secrets; on-prem compose needs `DINGODOCS_DOMAIN`) | pass / fails only on the documented required variables                                                        |
| `actionlint` on `ci.yml` and `release.yml`                                                             | pass                                                                                                          |

## Test results (final image `b371ad232c4d`)

| Suite                                           | Container env                 | Passed | Failed | Skipped | Total | Baseline (Next) | Run 3 (Go binary) |
| ----------------------------------------------- | ----------------------------- | ------ | ------ | ------- | ----- | --------------- | ----------------- |
| Tester Army (desktop + mobile)                  | `NODE_ENV=production` (image) | 384    | 0      | 0       | 384   | 380 / 4 failed  | 384 / 0           |
| Playwright (chromium + mobile-chrome)           | `NODE_ENV=production` (image) | 40     | 0      | 6       | 46    | 40 / 0 / 6      | 40 / 0 / 6        |
| Lightpanda                                      | `NODE_ENV=production` (image) | 2      | 3      | 0       | 5     | not run         | 5 / 0 (unset)     |
| Lightpanda                                      | `NODE_ENV` unset              | 5      | 0      | 0       | 5     | not run         | 5 / 0             |
| Container smoke (`scripts/container-smoke.mjs`) | `NODE_ENV=production` (image) | 20     | 0      | 0       | 20    | n/a             | n/a               |

An earlier pass on the first arm64 build (`c4843a16a681`, same code, larger build context) gave the same numbers:
Tester Army 384/384 (4m05s), Playwright 40/0/6, Lightpanda 2/3 under production and 5/5 unset, smoke 20/20.
The final Tester Army run took 3m57s.

- **Tester Army:** all 384 baseline rows, 26 file/target runs, no new rows. The 4 baseline failures (selective
  import on both targets, `task persists normal/high priority`) passed.
- **Playwright:** the 6 skips are the baseline's intentional `mobile-chrome` guards: `account-security.spec.ts:19`,
  `mfa.spec.ts:55`, `platform.spec.ts:20`, `:41`, `:122`, `:155`. As on the baseline, `auth.spec.ts:41` on
  mobile-chrome took 1.0m waiting out the IP sign-in `Retry-After` cooldown.
- **Lightpanda under `NODE_ENV=production`:** the 3 failures are `smoke.spec.ts:30`, `:42` and `:81`, the three
  that need a signed-in session. Sign-in succeeds, but the session cookie is `Secure` because the image sets
  `NODE_ENV=production`, and Lightpanda does not send `Secure` cookies to `http://127.0.0.1`. Chromium does, which is
  why Playwright passes. This is not a regression: CI ran Lightpanda against `next dev` for the same reason (see
  `scripts/ci-e2e-go.sh`), and the baseline did not run it. With `NODE_ENV` unset (`CONTAINER_NODE_ENV=`), the same
  image passes 5/5. Real deployments serve HTTPS, where `Secure` is correct.

### Smoke checks (20/20)

Against a fresh database, with SMTP pointed at the Mailpit container:

| Check                                              | Observed                                                                          |
| -------------------------------------------------- | --------------------------------------------------------------------------------- |
| health + ready                                     | 200 / 200; ready reports `database ok`, `storage ok`, job counts                  |
| sign-in                                            | 200, cookie `better-auth.session_token`                                           |
| create API key (app action)                        | 200, all 13 scopes                                                                |
| MCP `tools/list` (Bearer key)                      | 200, **29 tools**; without a key: 401                                             |
| list engagements (`/api/v1`)                       | 200                                                                               |
| evidence upload                                    | 201 `{"results":[{ok,id,sha256…}]}` (multipart field `files`)                     |
| evidence download                                  | 200, bytes identical to the upload, `text/plain`, RFC 6266 `Content-Disposition`  |
| report create (`/api/v1`)                          | 201                                                                               |
| PDF export                                         | queued 200, download 200 `application/pdf`, starts `%PDF`, 17,209 B               |
| DOCX export                                        | queued 200, download 200 OOXML wordprocessing type, starts `PK\x03\x04`, 45,834 B |
| SCIM token (app action)                            | 200                                                                               |
| SCIM without bearer                                | 401 `application/scim+json` `{"detail":"Bearer token required"}`                  |
| SCIM create, unverified domain                     | 403 "userName domain is not verified for this organisation"                       |
| SCIM create / filter / PATCH active=false / DELETE | 201 / `totalResults` 1 / 200 `active:false` / 204, then GET 200 `active:false`    |
| Magic-link email via Mailpit                       | 200, message "Your DingoDocs sign-in link" delivered to `admin@dingodocs.local`   |

The SCIM create path needs a DNS-verified domain, and there is no DNS here. The smoke adds `scim-smoke.invalid`
through the app action (`add-scim-domain`), then sets its `verifiedAt` with one SQL `UPDATE` on the disposable
database. Domain verification itself (the TXT lookup) was not exercised.

Mailpit offers no STARTTLS. The SMTP client refuses that by default (`SMTP_SECURE=false` implies required STARTTLS,
as in `smtpTransportOptions`), so the first smoke attempt got a 500 for the magic link, with
`auth.email.failed "SMTP server does not support STARTTLS"` in the log. The harness now sets
`SMTP_REQUIRE_TLS=false` for Mailpit, the documented setting for a trusted private relay.

## How to reproduce

```sh
# Build (arm64 locally) and cross-build amd64
docker --context colima build --build-arg APP_VERSION=1.0.0-ctrverify --build-arg COMMIT_SHA=$(git rev-parse --short HEAD) -t dingodocs:ctrverify .
docker --context colima buildx build --builder colima --platform linux/amd64 -t dingodocs:ctrverify-amd64 --load .

# Suites against the image. Each one creates a fresh <prefix>_<suite>_e2e database in the dingodocs-rewrite-ctr-pg
# container on network dingodocs-ctrverify-net (with Mailpit), migrates/seeds it with the image, runs the image
# hardened on 127.0.0.1, and removes the app container afterwards. Proxies unset as in the baseline.
export DOCKER_CONTEXT=colima IMAGE=dingodocs:ctrverify
env -u HTTPS_PROXY -u HTTP_PROXY sh scripts/container-e2e.sh army          # Tester Army, :3107
env -u HTTPS_PROXY -u HTTP_PROXY sh scripts/container-e2e.sh playwright    # Playwright + Lightpanda, :3000
env -u HTTPS_PROXY -u HTTP_PROXY CONTAINER_NODE_ENV= sh scripts/container-e2e.sh lightpanda
env -u HTTPS_PROXY -u HTTP_PROXY sh scripts/container-e2e.sh smoke
sh scripts/container-e2e.sh down    # removes app, Mailpit, PostgreSQL containers and the network
```

Secrets (`BETTER_AUTH_SECRET`, `INTEGRATION_ENCRYPTION_KEY`, `TESTERARMY_PASSWORD`) are random for each run and are
passed to `docker run` by name (`-e NAME`), so they never appear in argv or logs. `seed-testerarmy` refuses a
non-loopback `DATABASE_URL`, so the harness runs it inside the PostgreSQL container's network namespace
(`--network container:<pg>`), where `127.0.0.1:5432` is that database. `seed` refuses `NODE_ENV=production` (as
`pnpm db:seed` did), so seeding runs with `NODE_ENV` empty. `serve` keeps the image default.

## Changes in this pass

Most of part (1) was already in place: the multi-stage Dockerfile, the entrypoint shim, the chart, compose and
Azure/on-prem manifests (`85d367e`, `055bac7`, `b015898`). This pass verified that work and changed:

- `.dockerignore`: excludes `dist`, `tmp`, `.cache`, `storage`, `tests`, `charts`, `deploy`, `marketplace`, and
  `docs/*` except `docs/assets` and `docs/screenshots`, the only docs files the SPA build reads. Build context went
  from 19.27 MB to 35.8 kB.
- `charts/dingodocs/values*.yaml`: removed `NPM_CONFIG_CACHE` / `NPM_CONFIG_UPDATE_NOTIFIER` (no npm in the image).
  The CA comments now describe the Go runtime.
- Docs (`docs/admin/deployment-prerequisites.md`, `on-prem-deployment-guide.md`, `admin-sops.md`, `docs/testing.md`,
  `.env.example`, `deploy/on-prem/rhel-podman/dingodocs.env.example`): the image is now described as a single
  static Go binary with no Node.js, user `dingodocs` (not `nextjs`), and the healthcheck/PORT/HOSTNAME behaviour.
  **Corporate CA trust is `SSL_CERT_FILE`, which replaces the system roots, so it must be a full bundle.**
  `NODE_EXTRA_CA_CERTS` is still honoured only by the Pwned Passwords client. `JOB_RUNTIME=node` (Node poller
  fallback, which no longer exists) is replaced by `JOB_RUNTIME=disabled`.
- `.github/workflows/release.yml`: publishes `linux/amd64,linux/arm64` (adds `docker/setup-qemu-action` pinned to
  v4.4.0 `9901266…`). `ci.yml` `container` job: adds an arm64 build (not loaded) and a small image smoke (user is
  `dingodocs`, `help` lists `serve, migrate`, `node -e` is refused). All GitHub-hosted `ubuntu-24.04` runners; no
  CodeBuild.
- Test harness: `TESTERARMY_EXTERNAL_APP=1` in `e2e.config.ts` and `scripts/run-testerarmy-tests.mjs` tests an app
  that is already running and starts/builds/seeds nothing. It is off by default, so the normal `pnpm test:e2e:army`
  path is unchanged. New: `scripts/container-e2e.sh` and `scripts/container-smoke.mjs`. No test file under
  `tests/` was changed.

## Not done / not verified

- **The CI and release workflow changes were not run.** They were only linted (actionlint). In particular, the
  QEMU arm64 build on `ubuntu-24.04` and the multi-arch push are untested on GitHub runners.
- Only the arm64 image ran the full suites. The amd64 image was built and started under QEMU (ready + SPA), but no
  suite ran against it.
- The Trivy scan of the image was not run locally.
- Azure Bicep was not compiled (`bicep` is not installed). The Podman quadlets and Tanzu manifests were reviewed by
  reading only; none was deployed. Helm was rendered, not installed.
- S3/MinIO and Azure Blob storage were not exercised in the container; every run used `STORAGE_PROVIDER=local` on a
  volume.
- The AWS Marketplace licence success path (a real `CheckoutLicense`) was not exercised. Only the failure path
  (no credentials → exit 1) and the build-time identity check were.
- OIDC/Entra/SAML sign-in, passkeys and SCIM domain DNS verification were not exercised beyond what the browser
  suites cover.
- `DINGODOCS_MIGRATE_ON_SERVE=true` was not exercised; migration always ran as a separate `migrate` container.
- The Go unit/integration tests and web vitest were not re-run in this pass (they were run in run 3 against the same
  code). This pass changed no Go or web source.
- Each suite ran twice (first and final image), so flake rates are not measured.
