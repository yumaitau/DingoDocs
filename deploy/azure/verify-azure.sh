#!/usr/bin/env bash
# Post-deployment security & readiness verification for DingoDocs on Azure.
# Exit codes: 0 = all checks passed, 1 = one or more checks failed, 2 = invalid usage.
set -euo pipefail

RESOURCE_GROUP=""
APP_NAME=""
BASE_URL=""
PASS=0
FAIL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) RESOURCE_GROUP="$2"; shift 2 ;;
    --app-name|-a) APP_NAME="$2"; shift 2 ;;
    --url|-u) BASE_URL="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$RESOURCE_GROUP" && -n "$APP_NAME" ]] || {
  echo "Usage: $0 --resource-group <rg> --app-name <ca-name> [--url https://dingodocs.example.com]" >&2
  exit 2
}

ok()   { printf "[PASS] %s\n" "$1"; PASS=$((PASS + 1)); }
fail() { printf "[FAIL] %s\n" "$1"; FAIL=$((FAIL + 1)); }

echo "==> Verifying DingoDocs Azure deployment in $RESOURCE_GROUP..."

PROV_STATE="$(az containerapp show -g "$RESOURCE_GROUP" -n "$APP_NAME" --query properties.provisioningState -o tsv)"
if [[ "$PROV_STATE" == "Succeeded" ]]; then
  ok "Container App provisioningState=Succeeded"
else
  fail "Container App provisioningState=$PROV_STATE (expected Succeeded)"
fi

FQDN="$(az containerapp show -g "$RESOURCE_GROUP" -n "$APP_NAME" --query properties.configuration.ingress.fqdn -o tsv)"
EXTERNAL="$(az containerapp show -g "$RESOURCE_GROUP" -n "$APP_NAME" --query properties.configuration.ingress.external -o tsv)"
ALLOW_INSECURE="$(az containerapp show -g "$RESOURCE_GROUP" -n "$APP_NAME" --query properties.configuration.ingress.allowInsecure -o tsv)"
if [[ "$ALLOW_INSECURE" == "false" ]]; then
  ok "Container App HTTPS-only enforced (allowInsecure=false)"
else
  fail "Container App allowInsecure=$ALLOW_INSECURE (expected false)"
fi

STORAGE_ACCT="$(az storage account list -g "$RESOURCE_GROUP" --query '[0].name' -o tsv)"
if [[ -n "$STORAGE_ACCT" ]]; then
  PUB_ACCESS="$(az storage account show -g "$RESOURCE_GROUP" -n "$STORAGE_ACCT" --query allowBlobPublicAccess -o tsv)"
  SHARED_KEY="$(az storage account show -g "$RESOURCE_GROUP" -n "$STORAGE_ACCT" --query allowSharedKeyAccess -o tsv)"
  TLS_MIN="$(az storage account show -g "$RESOURCE_GROUP" -n "$STORAGE_ACCT" --query minimumTlsVersion -o tsv)"
  VERSIONING="$(az storage account blob-service-properties show -g "$RESOURCE_GROUP" --account-name "$STORAGE_ACCT" --query isVersioningEnabled -o tsv)"
  [[ "$PUB_ACCESS" == "false" ]] && ok "Storage $STORAGE_ACCT allowBlobPublicAccess=false" || fail "Storage allowBlobPublicAccess=$PUB_ACCESS"
  [[ "$SHARED_KEY" == "false" ]] && ok "Storage $STORAGE_ACCT allowSharedKeyAccess=false (Managed Identity only)" || fail "Storage allowSharedKeyAccess=$SHARED_KEY"
  [[ "$TLS_MIN" == "TLS1_2" ]] && ok "Storage $STORAGE_ACCT minimumTlsVersion=TLS1_2" || fail "Storage minimumTlsVersion=$TLS_MIN"
  [[ "$VERSIONING" == "true" ]] && ok "Storage $STORAGE_ACCT Blob Versioning enabled" || fail "Storage Blob Versioning disabled"
else
  fail "No Storage Account found in $RESOURCE_GROUP"
fi

KV_NAME="$(az keyvault list -g "$RESOURCE_GROUP" --query '[0].name' -o tsv)"
if [[ -n "$KV_NAME" ]]; then
  RBAC="$(az keyvault show -g "$RESOURCE_GROUP" -n "$KV_NAME" --query properties.enableRbacAuthorization -o tsv)"
  PURGE="$(az keyvault show -g "$RESOURCE_GROUP" -n "$KV_NAME" --query properties.enablePurgeProtection -o tsv)"
  [[ "$RBAC" == "true" ]] && ok "Key Vault $KV_NAME RBAC authorization enabled" || fail "Key Vault RBAC disabled"
  [[ "$PURGE" == "true" ]] && ok "Key Vault $KV_NAME purge protection enabled" || fail "Key Vault purge protection disabled"
else
  fail "No Key Vault found in $RESOURCE_GROUP"
fi

PG_NAME="$(az postgres flexible-server list -g "$RESOURCE_GROUP" --query '[0].name' -o tsv)"
if [[ -n "$PG_NAME" ]]; then
  PG_PUB="$(az postgres flexible-server show -g "$RESOURCE_GROUP" -n "$PG_NAME" --query network.publicNetworkAccess -o tsv)"
  [[ "$PG_PUB" == "Disabled" ]] && ok "PostgreSQL $PG_NAME publicNetworkAccess=Disabled (private VNet)" || fail "PostgreSQL publicNetworkAccess=$PG_PUB"
else
  fail "No PostgreSQL Flexible Server found in $RESOURCE_GROUP"
fi

TARGET_URL="${BASE_URL:-https://$FQDN}"
if [[ "$EXTERNAL" == "true" || -n "$BASE_URL" ]]; then
  if curl -fsS --max-time 10 "$TARGET_URL/api/health" >/dev/null 2>&1; then
    ok "GET $TARGET_URL/api/health returned HTTP 200"
  else
    fail "GET $TARGET_URL/api/health failed"
  fi
  READY_JSON="$(curl -fsS --max-time 10 "$TARGET_URL/api/ready" 2>/dev/null || echo '')"
  if printf '%s' "$READY_JSON" | grep -q '"status":"ready"'; then
    ok "GET $TARGET_URL/api/ready returned status=ready (DB + Azure Blob + Jobs healthy)"
  else
    fail "GET $TARGET_URL/api/ready did not return ready: $READY_JSON"
  fi
else
  echo "[INFO] Container App ingress is internal (Restricted mode); run HTTP probe from VNet/App Gateway with --url."
fi

echo "==> Summary: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
