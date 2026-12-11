#!/bin/sh
# Browser acceptance suites against the CONTAINER IMAGE (not bin/dingodocs):
# migrate and seed with the image, serve it hardened (read-only root,
# no capabilities, uid 1001, healthcheck), then point Tester Army or
# Playwright at the published loopback port.
#
#   DOCKER_CONTEXT=colima IMAGE=dingodocs:ctrverify \
#     sh scripts/container-e2e.sh army        [e2e run args...]
#   DOCKER_CONTEXT=colima sh scripts/container-e2e.sh playwright [playwright args...]
#   DOCKER_CONTEXT=colima CONTAINER_NODE_ENV= sh scripts/container-e2e.sh lightpanda
#   DOCKER_CONTEXT=colima sh scripts/container-e2e.sh smoke   # scripts/container-smoke.mjs
#   DOCKER_CONTEXT=colima sh scripts/container-e2e.sh down     # remove everything it created
#
# It creates (and `down` removes) the network $NET, a PostgreSQL container
# $PG and a Mailpit container $MAIL; databases are $DB_PREFIX_<suite>_e2e
# (created fresh, dropped first if they exist). The app container ($APP) is
# removed when the suite ends; set KEEP_APP=1 to keep it (smoke tests). It
# never touches containers it did not name.
#
# The app runs with the image default NODE_ENV=production (Secure cookies)
# unless CONTAINER_NODE_ENV is set; CONTAINER_NODE_ENV= (empty) runs it like
# bin/dingodocs in scripts/ci-e2e-go.sh. Lightpanda drops Secure cookies on
# plain http://127.0.0.1 (Chromium keeps them), so its session tests need
# the empty value; `playwright` runs Lightpanda too and reports that.
set -eu
cd "$(dirname "$0")/.."

suite="${1:?usage: container-e2e.sh army|playwright|down [args...]}"
shift
ctx="${DOCKER_CONTEXT:?set DOCKER_CONTEXT to the docker context to use (e.g. colima)}"
image="${IMAGE:-dingodocs:ctrverify}"
net="${NET:-dingodocs-ctrverify-net}"
pg="${PG:-dingodocs-rewrite-ctr-pg}"
pg_port="${PG_PORT:-55434}"
mail="${MAIL:-dingodocs-ctrverify-mailpit}"
app="${APP:-dingodocs-ctrverify-app}"
prefix="${DB_PREFIX:-dingodocs_ctr}"
d() { docker --context "$ctx" "$@"; }

if [ "$suite" = down ]; then
  d rm -f "$app" "$mail" "$pg" >/dev/null 2>&1 || true
  d volume rm "$app-storage" >/dev/null 2>&1 || true
  d network rm "$net" >/dev/null 2>&1 || true
  exit 0
fi

case "$suite" in
  army) port="${TESTERARMY_PORT:-3107}" ;;
  playwright | lightpanda | smoke) port="${PLAYWRIGHT_PORT:-3000}" ;;
  *) echo "unknown suite: $suite" >&2; exit 2 ;;
esac
db="${prefix}_${suite}_e2e"
base="http://127.0.0.1:$port"

d network inspect "$net" >/dev/null 2>&1 || d network create "$net" >/dev/null
if ! d container inspect "$pg" >/dev/null 2>&1; then
  d run -d --name "$pg" --network "$net" -e POSTGRES_PASSWORD=postgres \
    -p "127.0.0.1:$pg_port:5432" postgres:18-alpine >/dev/null
fi
if ! d container inspect "$mail" >/dev/null 2>&1; then
  d run -d --name "$mail" --network "$net" -p 127.0.0.1:58026:8025 axllent/mailpit:latest >/dev/null
fi
for _ in $(seq 60); do
  d exec "$pg" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break
  sleep 1
done
d exec "$pg" dropdb -U postgres --if-exists "$db"
d exec "$pg" createdb -U postgres "$db"

# Throwaway per-run secrets, passed by name (-e NAME) so values never reach
# argv or the log.
BETTER_AUTH_SECRET="$(openssl rand -hex 32)"
INTEGRATION_ENCRYPTION_KEY="$(openssl rand -hex 32)"
TESTERARMY_PASSWORD="$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=')"
export BETTER_AUTH_SECRET INTEGRATION_ENCRYPTION_KEY TESTERARMY_PASSWORD

in_net_url="postgres://postgres:postgres@$pg:5432/$db"
# migrate runs with the image's NODE_ENV=production; seed refuses production
# (as `pnpm db:seed` did), so it runs with NODE_ENV unset.
d run --rm --network "$net" -e DATABASE_URL="$in_net_url" "$image" migrate
d run --rm --network "$net" -e DATABASE_URL="$in_net_url" -e NODE_ENV= "$image" seed
if [ "$suite" = army ]; then
  # seed-testerarmy only accepts a loopback _e2e DATABASE_URL, so it joins
  # the PostgreSQL container's network namespace where 127.0.0.1 is the
  # database itself.
  d run --rm --network "container:$pg" -e NODE_ENV= -e TESTERARMY_PASSWORD \
    -e DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/$db" "$image" seed-testerarmy
fi

if [ "$suite" = army ]; then
  # Same settings scripts/run-testerarmy-tests.mjs gives bin/dingodocs.
  app_env="-e EMAIL_PROVIDER=none -e REQUIRE_EMAIL_VERIFICATION=false -e SMTP_HOST= -e AI_ENABLED=false -e STORAGE_PROVIDER=local"
else
  # CI's Playwright env plus real SMTP delivery to Mailpit, which offers no
  # STARTTLS (SMTP_REQUIRE_TLS=false, as for a trusted private relay).
  app_env="-e EMAIL_PROVIDER=smtp -e SMTP_HOST=$mail -e SMTP_PORT=1025 -e SMTP_SECURE=false -e SMTP_REQUIRE_TLS=false"
fi
d rm -f "$app" >/dev/null 2>&1 || true
d volume rm "$app-storage" >/dev/null 2>&1 || true
# shellcheck disable=SC2086 # app_env is a list of -e flags
d run -d --name "$app" --network "$net" -p "127.0.0.1:$port:3000" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v "$app-storage:/app/storage/data" \
  -e DATABASE_URL="$in_net_url" -e BETTER_AUTH_SECRET -e INTEGRATION_ENCRYPTION_KEY \
  -e BETTER_AUTH_URL="$base" -e APP_URL="$base" -e TRUSTED_ORIGINS="$base" \
  -e NODE_ENV="${CONTAINER_NODE_ENV-production}" \
  $app_env "$image" >/dev/null

stop() {
  status=$?
  d logs "$app" >"${TMPDIR:-/tmp}/dingodocs-ctr-$suite.log" 2>&1 || true
  if [ "${KEEP_APP:-0}" != 1 ]; then
    d rm -f "$app" >/dev/null 2>&1 || true
    d volume rm "$app-storage" >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap stop EXIT INT TERM

ready=""
for _ in $(seq 120); do
  if curl -fsS -o /dev/null "$base/api/ready"; then
    ready=1
    break
  fi
  [ "$(d inspect -f '{{.State.Running}}' "$app")" = true ] || break
  sleep 1
done
if [ -z "$ready" ]; then
  d logs "$app" >&2 || true
  echo "container did not become ready on $base" >&2
  exit 1
fi
echo "container $app ($image) ready on $base, database $db"

if [ "$suite" = army ]; then
  TESTERARMY_EXTERNAL_APP=1 TESTERARMY_PORT="$port" \
    TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:$pg_port/$db" \
    node scripts/run-testerarmy-tests.mjs "$@"
elif [ "$suite" = smoke ]; then
  SMOKE_BASE_URL="$base" MAILPIT_URL=http://127.0.0.1:58026 \
    SMOKE_SCIM_DOMAIN_SQL="docker --context $ctx exec -i $pg psql -v ON_ERROR_STOP=1 -U postgres -d $db" \
    node scripts/container-smoke.mjs
elif [ "$suite" = lightpanda ]; then
  PLAYWRIGHT_BASE_URL="$base" node scripts/run-lightpanda-tests.mjs "$@"
else
  status=0
  PLAYWRIGHT_BASE_URL="$base" pnpm exec playwright test "$@" || status=$?
  PLAYWRIGHT_BASE_URL="$base" node scripts/run-lightpanda-tests.mjs || status=$?
  exit "$status"
fi
