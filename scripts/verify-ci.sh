#!/usr/bin/env bash
# Runs the steps of .github/workflows/ci.yml and .github/workflows/trivy.yml
# locally against a clean detached checkout of a single commit (default: HEAD),
# using a disposable local PostgreSQL 16 cluster.
#
# Usage:
#   scripts/verify-ci.sh [commit-ish] [--with-container]
#
# By default this runs the full verify, API/MCP/SCIM smoke (scripts/container-smoke.mjs
# against a freshly built local binary on a disposable PostgreSQL 16 database),
# security (gitleaks + pnpm audit), and Trivy filesystem checks. Pass --with-container
# to also run the Docker build, linux/arm64 build check, container image smoke test,
# and Trivy image scan locally.
# Exit status is non-zero if any enabled check fails. Temporary checkouts,
# build artefacts, and the disposable PostgreSQL cluster are always cleaned up.
set -euo pipefail

REF="HEAD"
WITH_CONTAINER=0

for arg in "$@"; do
  case "$arg" in
    --with-container)
      WITH_CONTAINER=1
      ;;
    -h|--help)
      sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      REF="$arg"
      ;;
  esac
done

REPO_ROOT="$(git rev-parse --show-toplevel)"
COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${REF}^{commit}")"
SHORT_SHA="$(git -C "$REPO_ROOT" rev-parse --short "$COMMIT")"

echo "==> Verifying clean checkout of commit ${SHORT_SHA} (${COMMIT})"
if [ "$REF" = "HEAD" ] && [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
  echo "WARNING: working tree has uncommitted changes; verifying committed ${SHORT_SHA} only."
fi

for cmd in git go pnpm node python3 curl openssl gitleaks trivy; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool '$cmd' not found in PATH." >&2
    exit 1
  fi
done

PG_BIN=""
for dir in \
  /opt/homebrew/opt/postgresql@16/bin \
  /opt/homebrew/Cellar/postgresql@16/*/bin \
  /usr/local/opt/postgresql@16/bin \
  /usr/lib/postgresql/16/bin \
  "$(dirname "$(command -v pg_ctl 2>/dev/null || true)")"; do
  if [ -n "$dir" ] && [ -x "$dir/initdb" ] && [ -x "$dir/pg_ctl" ] && [ -x "$dir/postgres" ] && [ -x "$dir/psql" ]; then
    if "$dir/postgres" --version 2>/dev/null | grep -q 'PostgreSQL) 16\.'; then
      PG_BIN="$dir"
      break
    fi
  fi
done

# Use /tmp directly so PostgreSQL's Unix socket path stays well below macOS's
# 104-byte sun_path limit (macOS $TMPDIR under /var/folders/... can exceed it).
TMP_ROOT="$(mktemp -d "/tmp/dd-ci-${SHORT_SHA}-XXXXXX")"
WORKTREE_DIR="${TMP_ROOT}/src"
PG_DATA="${TMP_ROOT}/pgdata"
PG_SOCK="${TMP_ROOT}/pgsock"
PG_LOG="${TMP_ROOT}/postgres.log"
PG_INIT_DONE=0
IMAGE_BUILT=0
SMOKE_PID=""
CONTAINER_IMAGE="dingodocs:ci-local-${SHORT_SHA}-$$"

cleanup() {
  local status=$?
  set +e
  if [ -n "${SMOKE_PID:-}" ]; then
    kill "$SMOKE_PID" >/dev/null 2>&1 || true
    wait "$SMOKE_PID" >/dev/null 2>&1 || true
  fi
  if [ "$PG_INIT_DONE" -eq 1 ] && [ -n "$PG_BIN" ] && [ -d "$PG_DATA" ]; then
    LC_ALL=C "$PG_BIN/pg_ctl" -D "$PG_DATA" -m immediate stop >/dev/null 2>&1 || true
  fi
  if [ "$IMAGE_BUILT" -eq 1 ]; then
    docker rmi -f "$CONTAINER_IMAGE" >/dev/null 2>&1 || true
  fi
  if [ -d "$WORKTREE_DIR" ]; then
    git -C "$REPO_ROOT" worktree remove --force "$WORKTREE_DIR" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_ROOT"
  exit "$status"
}
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

echo "==> Creating clean detached worktree at ${WORKTREE_DIR}"
git -C "$REPO_ROOT" worktree add --detach "$WORKTREE_DIR" "$COMMIT" >/dev/null

# Start a disposable local PostgreSQL 16 cluster unless TEST_DATABASE_URL was supplied.
if [ -n "${TEST_DATABASE_URL:-}" ]; then
  DB_NAME="$(python3 - "$TEST_DATABASE_URL" <<'PY'
import sys, urllib.parse
raw = sys.argv[1]
u = urllib.parse.urlparse(raw)
if u.scheme not in ("postgres", "postgresql"):
    sys.stderr.write("ERROR: TEST_DATABASE_URL must be a postgres:// or postgresql:// URI.\n")
    sys.exit(1)
params = urllib.parse.parse_qs(u.query, keep_blank_values=True)
for forbidden in ("dbname", "database", "service"):
    if any(k.lower() == forbidden for k in params):
        sys.stderr.write(f"ERROR: TEST_DATABASE_URL must not override the database target via '{forbidden}' query parameter.\n")
        sys.exit(1)
print(urllib.parse.unquote(u.path.lstrip("/")))
PY
)"
  case "$DB_NAME" in
    *_e2e) ;;
    *)
      echo "ERROR: TEST_DATABASE_URL database name '${DB_NAME}' must end in _e2e to protect non-disposable databases." >&2
      exit 1
      ;;
  esac
  # Always pin DATABASE_URL to TEST_DATABASE_URL so dingodocs migrate never
  # touches an unrelated DATABASE_URL exported in the caller's shell.
  export DATABASE_URL="$TEST_DATABASE_URL"
  echo "==> Using caller-supplied disposable TEST_DATABASE_URL (database: ${DB_NAME})"
else
  if [ -z "$PG_BIN" ]; then
    echo "ERROR: PostgreSQL 16 binaries (initdb/pg_ctl/postgres) not found and TEST_DATABASE_URL is unset." >&2
    exit 1
  fi
  PG_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  mkdir -p "$PG_SOCK"
  echo "==> Starting disposable PostgreSQL 16 on 127.0.0.1:${PG_PORT}"
  LC_ALL=C "$PG_BIN/initdb" -D "$PG_DATA" -U dingodocs --auth=trust --encoding=UTF8 --locale=C >/dev/null
  PG_INIT_DONE=1
  if ! LC_ALL=C "$PG_BIN/pg_ctl" -D "$PG_DATA" -l "$PG_LOG" \
    -o "-h 127.0.0.1 -p ${PG_PORT} -k ${PG_SOCK} -c fsync=off -c synchronous_commit=off -c full_page_writes=off" \
    start >/dev/null; then
    echo "ERROR: PostgreSQL failed to start; log output:" >&2
    cat "$PG_LOG" >&2 || true
    exit 1
  fi
  "$PG_BIN/psql" -h 127.0.0.1 -p "$PG_PORT" -U dingodocs -d postgres -v ON_ERROR_STOP=1 \
    -c "ALTER USER dingodocs WITH PASSWORD 'dingodocs';" \
    -c "CREATE DATABASE dingodocs_test_e2e OWNER dingodocs;" >/dev/null
  export DATABASE_URL="postgres://dingodocs:dingodocs@127.0.0.1:${PG_PORT}/dingodocs_test_e2e?sslmode=disable"
  export TEST_DATABASE_URL="$DATABASE_URL"
fi

export BETTER_AUTH_SECRET="ci-only-secret-at-least-32-characters"
export BETTER_AUTH_URL="http://127.0.0.1:3000"

cd "$WORKTREE_DIR"

echo "==> [ci.yml:verify] pnpm install --frozen-lockfile"
pnpm install --frozen-lockfile

echo "==> [ci.yml:verify] go mod download"
go mod download

echo "==> [ci.yml:verify] go vet ./..."
go vet ./...

echo "==> [ci.yml:verify] go run ./cmd/dingodocs migrate"
go run ./cmd/dingodocs migrate

echo "==> [ci.yml:verify] pnpm typecheck"
pnpm typecheck

echo "==> [ci.yml:verify] pnpm format"
pnpm format

echo "==> [ci.yml:verify] go test ./..."
go test ./...

echo "==> [ci.yml:verify] pnpm --filter web test"
if [ -n "${VITEST_MAX_WORKERS:-}" ]; then
  pnpm --filter web test -- --maxWorkers="$VITEST_MAX_WORKERS"
else
  pnpm --filter web test
fi

echo "==> [local:smoke] building local binary and running scripts/container-smoke.mjs"
SMOKE_BIN="${TMP_ROOT}/dingodocs"
SMOKE_STORAGE="${TMP_ROOT}/smoke-storage"
SMOKE_LOG="${TMP_ROOT}/smoke-server.log"
mkdir -p "$SMOKE_STORAGE"
go build -o "$SMOKE_BIN" ./cmd/dingodocs

SMOKE_PSQL_BIN=""
if [ "$PG_INIT_DONE" -eq 1 ]; then
  "$PG_BIN/psql" -X -h 127.0.0.1 -p "$PG_PORT" -U dingodocs -d postgres -v ON_ERROR_STOP=1 \
    -c "DROP DATABASE IF EXISTS dingodocs_smoke_e2e;" \
    -c "CREATE DATABASE dingodocs_smoke_e2e OWNER dingodocs;" >/dev/null
  SMOKE_DB_URL="postgres://dingodocs:dingodocs@127.0.0.1:${PG_PORT}/dingodocs_smoke_e2e?sslmode=disable"
  SMOKE_PSQL_BIN="${PG_BIN}/psql"
else
  SMOKE_DB_URL="$TEST_DATABASE_URL"
  if [ -n "$PG_BIN" ] && [ -x "${PG_BIN}/psql" ]; then
    SMOKE_PSQL_BIN="${PG_BIN}/psql"
  elif command -v psql >/dev/null 2>&1; then
    SMOKE_PSQL_BIN="$(command -v psql)"
  else
    echo "ERROR: psql is required to run the SCIM checks in scripts/container-smoke.mjs." >&2
    exit 1
  fi
fi

DATABASE_URL="$SMOKE_DB_URL" "$SMOKE_BIN" migrate
DATABASE_URL="$SMOKE_DB_URL" NODE_ENV= "$SMOKE_BIN" seed

if [ "$PG_INIT_DONE" -ne 1 ]; then
  # Reset any leftover scim-smoke.invalid entry from an earlier smoke run on a
  # reused caller-supplied _e2e database so scim-domain-unverified-403 stays
  # repeatable.
  "$SMOKE_PSQL_BIN" -X -v ON_ERROR_STOP=1 "$SMOKE_DB_URL" >/dev/null <<'SQL'
UPDATE organisations
SET security_policy = jsonb_set(
  security_policy,
  '{scimDomains}',
  coalesce(
    (SELECT jsonb_agg(d) FROM jsonb_array_elements(security_policy->'scimDomains') d WHERE d->>'domain' <> 'scim-smoke.invalid'),
    '[]'::jsonb
  )
)
WHERE security_policy ? 'scimDomains'
  AND security_policy->'scimDomains' @> '[{"domain":"scim-smoke.invalid"}]';
SQL
fi

SMOKE_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
SMOKE_AUTH_SECRET="$(openssl rand -hex 32)"
SMOKE_ENC_KEY="$(openssl rand -hex 32)"
SMOKE_BASE_URL="http://127.0.0.1:${SMOKE_PORT}"

NODE_ENV=production \
HOSTNAME=127.0.0.1 \
PORT="$SMOKE_PORT" \
DATABASE_URL="$SMOKE_DB_URL" \
BETTER_AUTH_SECRET="$SMOKE_AUTH_SECRET" \
INTEGRATION_ENCRYPTION_KEY="$SMOKE_ENC_KEY" \
BETTER_AUTH_URL="$SMOKE_BASE_URL" \
TRUSTED_ORIGINS="$SMOKE_BASE_URL" \
STORAGE_PROVIDER=local \
LOCAL_STORAGE_ROOT="$SMOKE_STORAGE" \
EMAIL_PROVIDER=none \
REQUIRE_EMAIL_VERIFICATION=false \
PASSWORD_BREACH_CHECK=false \
  "$SMOKE_BIN" serve >"$SMOKE_LOG" 2>&1 &
SMOKE_PID=$!

SMOKE_READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "$SMOKE_PID" >/dev/null 2>&1; then
    echo "ERROR: smoke server exited before becoming ready; log output:" >&2
    cat "$SMOKE_LOG" >&2 || true
    exit 1
  fi
  if curl -fsS "${SMOKE_BASE_URL}/api/ready" >/dev/null 2>&1; then
    SMOKE_READY=1
    break
  fi
  sleep 0.5
done
if [ "$SMOKE_READY" -ne 1 ]; then
  echo "ERROR: smoke server did not become ready within 30s; log output:" >&2
  cat "$SMOKE_LOG" >&2 || true
  exit 1
fi

set +e
# Clear caller smoke overrides so an exported MAILPIT_URL, E2E_ADMIN_* or
# SMOKE_SCIM_DOMAIN_SQL cannot interfere with the isolated smoke run or wipe an
# unrelated Mailpit inbox.
env \
  -u MAILPIT_URL \
  -u E2E_ADMIN_EMAIL \
  -u E2E_ADMIN_PASSWORD \
  -u SMOKE_SCIM_DOMAIN_SQL \
  SMOKE_BASE_URL="$SMOKE_BASE_URL" \
  SMOKE_SCIM_DB_URL="$SMOKE_DB_URL" \
  SMOKE_SCIM_DOMAIN_SQL="\"${SMOKE_PSQL_BIN}\" -X -v ON_ERROR_STOP=1 \"\$SMOKE_SCIM_DB_URL\"" \
    node scripts/container-smoke.mjs
SMOKE_RC=$?
set -e

kill "$SMOKE_PID" >/dev/null 2>&1 || true
wait "$SMOKE_PID" >/dev/null 2>&1 || true
SMOKE_PID=""
if [ "$SMOKE_RC" -ne 0 ]; then
  echo "ERROR: scripts/container-smoke.mjs failed (rc=${SMOKE_RC}); server log tail:" >&2
  tail -n 60 "$SMOKE_LOG" >&2 || true
  exit "$SMOKE_RC"
fi

echo "==> [ci.yml:security] gitleaks git . --log-opts=${COMMIT} --redact --verbose"
gitleaks git . --log-opts="$COMMIT" --redact --verbose

echo "==> [ci.yml:security] pnpm audit --audit-level high"
pnpm audit --audit-level high

echo "==> [trivy.yml:trivy] trivy fs . --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1"
trivy fs . --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1

if [ "$WITH_CONTAINER" -eq 1 ]; then
  echo "==> [ci.yml:container] docker build, arm64 check, smoke test, and Trivy image scan"
  docker build -t "$CONTAINER_IMAGE" .
  IMAGE_BUILT=1
  docker buildx build --platform linux/arm64 .
  test "$(docker image inspect "$CONTAINER_IMAGE" --format '{{.Config.User}}')" = dingodocs
  set +e
  HELP_OUT="$(docker run --rm "$CONTAINER_IMAGE" help 2>&1)"
  HELP_RC=$?
  set -e
  if [ "$HELP_RC" -ne 1 ] || ! printf '%s\n' "$HELP_OUT" | grep -q '^commands: serve, migrate'; then
    echo "ERROR: unexpected container help output (rc=${HELP_RC}):" >&2
    printf '%s\n' "$HELP_OUT" >&2
    exit 1
  fi
  if docker run --rm "$CONTAINER_IMAGE" node -e 'console.log(1)' >/dev/null 2>&1; then
    echo "ERROR: container image unexpectedly contains Node runtime" >&2
    exit 1
  fi
  trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$CONTAINER_IMAGE"
  echo "==> ALL LOCAL CI (verify, smoke, security, container) AND TRIVY CHECKS PASSED for ${SHORT_SHA}"
else
  echo "==> LOCAL VERIFY, SMOKE, SECURITY, AND TRIVY FS CHECKS PASSED for ${SHORT_SHA}"
  echo "    (Container build/smoke and SBOM generation run in GitHub PR checks; pass --with-container to run the container job locally.)"
fi
