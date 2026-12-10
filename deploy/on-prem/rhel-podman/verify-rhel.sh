#!/usr/bin/env bash
# Verification script for DingoDocs RHEL 9/10 rootless Podman Quadlet deployment.
set -euo pipefail

PASS=0
FAIL=0
ok()   { printf "[PASS] %s\n" "$1"; PASS=$((PASS + 1)); }
fail() { printf "[FAIL] %s\n" "$1"; FAIL=$((FAIL + 1)); }

echo "==> Verifying DingoDocs RHEL rootless Podman deployment..."

if command -v getenforce >/dev/null 2>&1; then
  SE="$(getenforce)"
  [[ "$SE" == "Enforcing" ]] && ok "SELinux mode is Enforcing" || fail "SELinux mode is $SE (expected Enforcing)"
fi

for svc in dingodocs-postgres.service dingodocs-minio.service dingodocs-app.service dingodocs-caddy.service; do
  if systemctl --user is-active --quiet "$svc"; then
    ok "systemd user unit active: $svc"
  else
    fail "systemd user unit inactive: $svc"
  fi
done

if curl -fsS --max-time 10 http://127.0.0.1:3000/api/health >/dev/null 2>&1; then
  ok "GET http://127.0.0.1:3000/api/health returned HTTP 200"
else
  fail "GET http://127.0.0.1:3000/api/health failed"
fi

READY="$(curl -fsS --max-time 10 http://127.0.0.1:3000/api/ready 2>/dev/null || echo '')"
if printf '%s' "$READY" | grep -q '"status":"ready"'; then
  ok "GET http://127.0.0.1:3000/api/ready returned status=ready"
else
  fail "GET http://127.0.0.1:3000/api/ready failed: $READY"
fi

RLS_OK="$(podman exec dingodocs-postgres psql -U dingodocs -d dingodocs -tAc "SELECT pg_has_role(current_user, 'dingodocs_tenant', 'SET');" 2>/dev/null || echo f)"
if [[ "$RLS_OK" == "t" ]]; then
  ok "PostgreSQL tenant RLS role dingodocs_tenant is active and assumable"
else
  fail "PostgreSQL tenant RLS role check returned '$RLS_OK' (expected t)"
fi

if ss -tln 2>/dev/null | grep -qE '0\.0\.0\.0:(5432|9000|9001)\b'; then
  fail "Database or MinIO port is bound to 0.0.0.0"
else
  ok "PostgreSQL (5432) and MinIO (9000/9001) are not exposed on public interfaces"
fi

echo "==> Summary: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
