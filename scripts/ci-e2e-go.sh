#!/bin/sh
# Browser acceptance suites against the Go server: the replacement for the
# Next-based steps in .github/workflows/ci.yml (`pnpm db:migrate`,
# `pnpm db:seed`, `pnpm build`, `next start`, `pnpm test:e2e`,
# `pnpm test:e2e:lightpanda`). .github is not tooling-owned, so CI keeps
# its Next steps until the integrator replaces them with:
#
#   - run: sh scripts/ci-e2e-go.sh
#
# Needs DATABASE_URL (a disposable database), BETTER_AUTH_SECRET and
# BETTER_AUTH_URL=http://127.0.0.1:$PORT in the environment, Go, pnpm and a
# Playwright Chromium. Extra arguments go to the Chromium Playwright run (e.g.
# `sh scripts/ci-e2e-go.sh tests/e2e/landing.spec.ts`).
set -eu
cd "$(dirname "$0")/.."
port="${PLAYWRIGHT_PORT:-3000}"
base="http://127.0.0.1:$port"
# serve and `dingodocs healthcheck` both read PORT.
export PORT="$port"

# The harness helpers' unit tests (ported src/test/e2e-origin.test.ts);
# the root vitest config only includes src/**.
pnpm exec vitest run --config tests/e2e/support/vitest.config.ts

sh scripts/build-web.sh
go build -o bin/dingodocs ./cmd/dingodocs
bin/dingodocs migrate
bin/dingodocs seed

log="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/dingodocs-serve.log"
HOSTNAME=127.0.0.1 bin/dingodocs serve >"$log" 2>&1 &
server=$!
stop() {
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
}
trap stop EXIT INT TERM
ready=""
for _ in $(seq 120); do
  if bin/dingodocs healthcheck >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$server" 2>/dev/null; then
    break
  fi
  sleep 1
done
if [ -z "$ready" ]; then
  cat "$log" >&2
  echo "dingodocs serve did not become healthy on $base" >&2
  exit 1
fi

status=0
PLAYWRIGHT_BASE_URL="$base" pnpm exec playwright test "$@" || status=$?
# Lightpanda reuses the same Go server. CI needed `next dev` for it because
# `next start` forced NODE_ENV=production (Secure cookies, dropped over
# plain HTTP); the Go server marks cookies Secure only when NODE_ENV is
# production or BETTER_AUTH_URL is https, and neither is set here.
PLAYWRIGHT_BASE_URL="$base" node scripts/run-lightpanda-tests.mjs || status=$?
exit "$status"
