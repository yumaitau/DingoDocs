#!/usr/bin/env bash
# Runs every step of .github/workflows/ci.yml and .github/workflows/trivy.yml
# locally against a clean detached checkout of a single commit (default: HEAD),
# using a disposable local PostgreSQL 16 cluster.
#
# Usage:
#   scripts/verify-ci.sh [commit-ish] [--with-container]
#
# Exit status is non-zero if any CI or Trivy check fails. Temporary checkouts,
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
      sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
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

for cmd in git go pnpm gitleaks trivy; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool '$cmd' not found in PATH." >&2
    exit 1
  fi
done

PG_BIN=""
for dir in \
  "$(dirname "$(command -v pg_ctl 2>/dev/null || true)")" \
  /opt/homebrew/opt/postgresql@16/bin \
  /opt/homebrew/Cellar/postgresql@16/*/bin \
  /usr/local/opt/postgresql@16/bin \
  /usr/lib/postgresql/16/bin; do
  if [ -n "$dir" ] && [ -x "$dir/initdb" ] && [ -x "$dir/pg_ctl" ] && [ -x "$dir/createdb" ]; then
    PG_BIN="$dir"
    break
  fi
done

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/dingodocs-ci-${SHORT_SHA}-XXXXXX")"
WORKTREE_DIR="${TMP_ROOT}/src"
PG_DATA="${TMP_ROOT}/pgdata"
PG_SOCK="${TMP_ROOT}/pgsock"
PG_LOG="${TMP_ROOT}/postgres.log"
PG_STARTED=0
CONTAINER_IMAGE="dingodocs:ci-local-${SHORT_SHA}"

cleanup() {
  local status=$?
  set +e
  if [ "$PG_STARTED" -eq 1 ] && [ -n "$PG_BIN" ]; then
    "$PG_BIN/pg_ctl" -D "$PG_DATA" -m immediate stop >/dev/null 2>&1 || true
  fi
  if [ "$WITH_CONTAINER" -eq 1 ]; then
    docker rmi -f "$CONTAINER_IMAGE" >/dev/null 2>&1 || true
  fi
  if [ -d "$WORKTREE_DIR" ]; then
    git -C "$REPO_ROOT" worktree remove --force "$WORKTREE_DIR" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_ROOT"
  exit "$status"
}
trap cleanup EXIT INT TERM

echo "==> Creating clean detached worktree at ${WORKTREE_DIR}"
git -C "$REPO_ROOT" worktree add --detach "$WORKTREE_DIR" "$COMMIT" >/dev/null

# Start a disposable local PostgreSQL 16 cluster unless TEST_DATABASE_URL was supplied.
if [ -n "${TEST_DATABASE_URL:-}" ]; then
  export DATABASE_URL="${DATABASE_URL:-$TEST_DATABASE_URL}"
  echo "==> Using caller-supplied TEST_DATABASE_URL"
else
  if [ -z "$PG_BIN" ]; then
    echo "ERROR: PostgreSQL 16 binaries (initdb/pg_ctl) not found and TEST_DATABASE_URL is unset." >&2
    exit 1
  fi
  PG_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  mkdir -p "$PG_SOCK"
  echo "==> Starting disposable PostgreSQL 16 on 127.0.0.1:${PG_PORT}"
  "$PG_BIN/initdb" -D "$PG_DATA" -U dingodocs --auth=trust --encoding=UTF8 --locale=C >/dev/null
  "$PG_BIN/pg_ctl" -D "$PG_DATA" -l "$PG_LOG" \
    -o "-h 127.0.0.1 -p ${PG_PORT} -k ${PG_SOCK} -c fsync=off -c synchronous_commit=off -c full_page_writes=off" \
    start >/dev/null
  PG_STARTED=1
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

echo "==> [ci.yml:verify] go mod download && go vet ./..."
go mod download && go vet ./...

echo "==> [ci.yml:verify] go run ./cmd/dingodocs migrate"
go run ./cmd/dingodocs migrate

echo "==> [ci.yml:verify] pnpm typecheck"
pnpm typecheck

echo "==> [ci.yml:verify] pnpm format"
pnpm format

echo "==> [ci.yml:verify] go test ./..."
go test ./...

echo "==> [ci.yml:verify] pnpm --filter web test"
pnpm --filter web test

echo "==> [ci.yml:security] gitleaks git . --redact --verbose"
gitleaks git . --redact --verbose

echo "==> [ci.yml:security] pnpm audit --audit-level high"
pnpm audit --audit-level high

echo "==> [trivy.yml:trivy] trivy fs . --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1"
trivy fs . --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1

if [ "$WITH_CONTAINER" -eq 1 ]; then
  echo "==> [ci.yml:container] docker build and smoke test"
  docker build -t "$CONTAINER_IMAGE" .
  test "$(docker image inspect "$CONTAINER_IMAGE" --format '{{.Config.User}}')" = dingodocs
  docker run --rm "$CONTAINER_IMAGE" help 2>&1 | grep -q '^commands: serve, migrate'
  if docker run --rm "$CONTAINER_IMAGE" node -e 'console.log(1)' >/dev/null 2>&1; then
    echo "ERROR: container image unexpectedly contains Node runtime" >&2
    exit 1
  fi
  trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$CONTAINER_IMAGE"
fi

echo "==> ALL CI AND TRIVY CHECKS PASSED for ${SHORT_SHA}"
