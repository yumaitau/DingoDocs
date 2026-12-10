#!/usr/bin/env bash
# Verification script for DingoDocs on VMware Tanzu (TKG / vSphere with Tanzu).
set -euo pipefail

NAMESPACE="${NAMESPACE:-dingodocs}"
PASS=0
FAIL=0
ok()   { printf "[PASS] %s\n" "$1"; PASS=$((PASS + 1)); }
fail() { printf "[FAIL] %s\n" "$1"; FAIL=$((FAIL + 1)); }

echo "==> Verifying DingoDocs deployment in Tanzu namespace $NAMESPACE..."

PSS="$(kubectl get ns "$NAMESPACE" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' 2>/dev/null || echo '')"
[[ "$PSS" == "restricted" ]] && ok "Namespace $NAMESPACE enforces PodSecurityStandard=restricted" || fail "Namespace PSS label is '$PSS' (expected restricted)"

READY_REPLICAS="$(kubectl -n "$NAMESPACE" get deploy -l app.kubernetes.io/name=dingodocs -o jsonpath='{.items[0].status.readyReplicas}' 2>/dev/null || echo 0)"
if [[ "${READY_REPLICAS:-0}" -ge 1 ]]; then
  ok "DingoDocs deployment has $READY_REPLICAS ready replica(s)"
else
  fail "DingoDocs deployment has 0 ready replicas"
fi

if kubectl -n "$NAMESPACE" get httpproxy dingodocs >/dev/null 2>&1; then
  HP_STATUS="$(kubectl -n "$NAMESPACE" get httpproxy dingodocs -o jsonpath='{.status.currentStatus}' 2>/dev/null || echo unknown)"
  [[ "$HP_STATUS" == "valid" ]] && ok "Contour HTTPProxy status=valid" || fail "Contour HTTPProxy status=$HP_STATUS"
else
  echo "[INFO] Contour HTTPProxy dingodocs not present (check standard Ingress if used)"
fi

if kubectl -n "$NAMESPACE" get networkpolicy -l app.kubernetes.io/name=dingodocs --no-headers 2>/dev/null | grep -q .; then
  ok "NetworkPolicy present in namespace $NAMESPACE"
else
  fail "No DingoDocs NetworkPolicy found in namespace $NAMESPACE"
fi

POD="$(kubectl -n "$NAMESPACE" get pod -l app.kubernetes.io/name=dingodocs,app.kubernetes.io/component=web -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || echo '')"
if [[ -n "$POD" ]]; then
  READY_JSON="$(kubectl -n "$NAMESPACE" exec "$POD" -- node -e "fetch('http://127.0.0.1:3000/api/ready').then(r=>r.text()).then(t=>console.log(t))" 2>/dev/null || echo '')"
  if printf '%s' "$READY_JSON" | grep -q '"status":"ready"'; then
    ok "In-pod GET /api/ready returned status=ready (DB + Storage + Jobs healthy)"
  else
    fail "In-pod GET /api/ready failed: $READY_JSON"
  fi
fi

echo "==> Summary: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
