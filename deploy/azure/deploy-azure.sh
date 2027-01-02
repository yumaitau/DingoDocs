#!/usr/bin/env bash
# Azure deployment runner for DingoDocs (Azure Container Apps + PostgreSQL Flexible Server + Blob Storage + Key Vault).
# Never echoes secret values. Supports --what-if dry run.
#
# The first run creates the secrets. A repeat run needs the current ones in DINGODOCS_PG_ADMIN_PASSWORD,
# DINGODOCS_BETTER_AUTH_SECRET and DINGODOCS_INTEGRATION_ENCRYPTION_KEY, and stops without them.
# While the sign-in secret is being changed, put the second one in DINGODOCS_BETTER_AUTH_PREVIOUS_SECRET.
#
# Usage:
#   ./deploy/azure/deploy-azure.sh \
#     --resource-group rg-dingodocs-prod \
#     --location australiaeast \
#     --prefix dingo \
#     --env prod \
#     --network-mode Restricted \
#     --image ghcr.io/yumaitau/dingodocs:1.0.0 \
#     [--public-origin https://dingodocs.example.com] \
#     [--session-idle-minutes 15] [--session-absolute-hours 12] \
#     [--what-if]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BICEP_FILE="$SCRIPT_DIR/bicep/main.bicep"

RESOURCE_GROUP=""
LOCATION="australiaeast"
PREFIX="dingo"
ENVIRONMENT="prod"
NETWORK_MODE="Restricted"
IMAGE="ghcr.io/yumaitau/dingodocs:1.0.0"
PUBLIC_ORIGIN=""
SIGN_UP_MODE="invite"
EMAIL_PROVIDER="none"
REQUIRE_EMAIL_VERIFICATION="false"
SMTP_HOST=""
SMTP_PORT="587"
EMAIL_FROM="DingoDocs <noreply@example.com>"
SESSION_IDLE_MINUTES=""
SESSION_ABSOLUTE_HOURS=""
WHAT_IF=0
SKIP_MIGRATE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) RESOURCE_GROUP="$2"; shift 2 ;;
    --location|-l) LOCATION="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --env) ENVIRONMENT="$2"; shift 2 ;;
    --network-mode) NETWORK_MODE="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --public-origin) PUBLIC_ORIGIN="$2"; shift 2 ;;
    --sign-up-mode) SIGN_UP_MODE="$2"; shift 2 ;;
    --email-provider) EMAIL_PROVIDER="$2"; shift 2 ;;
    --require-email-verification) REQUIRE_EMAIL_VERIFICATION="$2"; shift 2 ;;
    --smtp-host) SMTP_HOST="$2"; shift 2 ;;
    --smtp-port) SMTP_PORT="$2"; shift 2 ;;
    --email-from) EMAIL_FROM="$2"; shift 2 ;;
    --session-idle-minutes) SESSION_IDLE_MINUTES="$2"; shift 2 ;;
    --session-absolute-hours) SESSION_ABSOLUTE_HOURS="$2"; shift 2 ;;
    --what-if) WHAT_IF=1; shift ;;
    --skip-migrate) SKIP_MIGRATE=1; shift ;;
    -h|--help)
      sed -n '2,22p' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$RESOURCE_GROUP" ]] || { echo "Error: --resource-group is required" >&2; exit 2; }
command -v az >/dev/null || { echo "Error: Azure CLI (az) is required" >&2; exit 1; }
command -v openssl >/dev/null || { echo "Error: openssl is required" >&2; exit 1; }

echo "==> Checking Azure CLI session and required resource providers..."
az account show --query "{subscription:name, id:id, tenant:tenantId}" -o table

REQUIRED_PROVIDERS=(
  Microsoft.App
  Microsoft.ContainerRegistry
  Microsoft.DBforPostgreSQL
  Microsoft.Insights
  Microsoft.KeyVault
  Microsoft.ManagedIdentity
  Microsoft.Network
  Microsoft.OperationalInsights
  Microsoft.Storage
)

for ns in "${REQUIRED_PROVIDERS[@]}"; do
  state="$(az provider show --namespace "$ns" --query registrationState -o tsv 2>/dev/null || echo NotRegistered)"
  if [[ "$state" != "Registered" ]]; then
    echo "    Registering resource provider: $ns (was: $state)"
    az provider register --namespace "$ns" --wait >/dev/null
  fi
done

echo "==> Ensuring resource group $RESOURCE_GROUP in $LOCATION..."
az group create --name "$RESOURCE_GROUP" --location "$LOCATION" \
  --tags application=DingoDocs environment="$ENVIRONMENT" managedBy=bicep >/dev/null

# New secrets on an existing installation would lock out everybody with an authenticator app and make stored
# integration credentials unreadable. Generate them only when this resource group has no Key Vault yet. If that
# cannot be found out, stop as well.
if [[ "$WHAT_IF" -eq 0 ]]; then
  missing=""
  for name in DINGODOCS_PG_ADMIN_PASSWORD DINGODOCS_BETTER_AUTH_SECRET DINGODOCS_INTEGRATION_ENCRYPTION_KEY; do
    [[ -n "${!name:-}" ]] || missing="$missing $name"
  done
  if [[ -n "$missing" ]]; then
    vaults="$(az keyvault list --resource-group "$RESOURCE_GROUP" --query 'length(@)' -o tsv)" \
      || { echo "Error: could not check whether $RESOURCE_GROUP already has a Key Vault. Nothing was deployed." >&2; exit 1; }
    if [[ "$vaults" != "0" ]]; then
      echo "Error: $RESOURCE_GROUP already has a Key Vault, so DingoDocs is probably installed. Nothing was deployed." >&2
      echo "Set the current values of:$missing" >&2
      echo "To change only the image, use: az containerapp update" >&2
      exit 1
    fi
  fi
fi

# First run: generate the secrets in memory.
POSTGRES_ADMIN_PASSWORD="${DINGODOCS_PG_ADMIN_PASSWORD:-$(openssl rand -base64 24 | tr -d '/+=')}"
BETTER_AUTH_SECRET="${DINGODOCS_BETTER_AUTH_SECRET:-$(openssl rand -hex 32)}"
INTEGRATION_ENCRYPTION_KEY="${DINGODOCS_INTEGRATION_ENCRYPTION_KEY:-$(openssl rand -hex 32)}"

PARAMS=(
  namePrefix="$PREFIX"
  environment="$ENVIRONMENT"
  location="$LOCATION"
  networkMode="$NETWORK_MODE"
  containerImage="$IMAGE"
  publicOrigin="$PUBLIC_ORIGIN"
  signUpMode="$SIGN_UP_MODE"
  emailProvider="$EMAIL_PROVIDER"
  requireEmailVerification="$REQUIRE_EMAIL_VERIFICATION"
  smtpHost="$SMTP_HOST"
  smtpPort="$SMTP_PORT"
  emailFrom="$EMAIL_FROM"
  postgresAdminPassword="$POSTGRES_ADMIN_PASSWORD"
  betterAuthSecret="$BETTER_AUTH_SECRET"
  integrationEncryptionKey="$INTEGRATION_ENCRYPTION_KEY"
  sessionIdleMinutes="$SESSION_IDLE_MINUTES"
  sessionAbsoluteHours="$SESSION_ABSOLUTE_HOURS"
)
# Optional: only while the sign-in secret is being changed.
if [[ -n "${DINGODOCS_BETTER_AUTH_PREVIOUS_SECRET:-}" ]]; then
  PARAMS+=(betterAuthPreviousSecret="$DINGODOCS_BETTER_AUTH_PREVIOUS_SECRET")
fi

if [[ "$WHAT_IF" -eq 1 ]]; then
  echo "==> Running Bicep what-if preview (no changes applied)..."
  az deployment group what-if \
    --resource-group "$RESOURCE_GROUP" \
    --template-file "$BICEP_FILE" \
    --parameters "${PARAMS[@]}"
  exit 0
fi

echo "==> Deploying DingoDocs Azure infrastructure (Bicep)..."
DEPLOY_NAME="dingodocs-${ENVIRONMENT}-$(date -u +%Y%m%d%H%M%S)"
OUTPUTS="$(az deployment group create \
  --name "$DEPLOY_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --template-file "$BICEP_FILE" \
  --parameters "${PARAMS[@]}" \
  --query properties.outputs -o json)"

APP_NAME="$(printf '%s' "$OUTPUTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["containerAppName"]["value"])')"
MIGRATE_JOB="$(printf '%s' "$OUTPUTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["migrationJobName"]["value"])')"
APP_FQDN="$(printf '%s' "$OUTPUTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["containerAppFqdn"]["value"])')"
PG_FQDN="$(printf '%s' "$OUTPUTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["postgresFqdn"]["value"])')"
STORAGE_ACCT="$(printf '%s' "$OUTPUTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["storageAccountName"]["value"])')"
KV_NAME="$(printf '%s' "$OUTPUTS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["keyVaultName"]["value"])')"

echo "    Container App : $APP_NAME ($APP_FQDN)"
echo "    Migrate Job   : $MIGRATE_JOB"
echo "    PostgreSQL    : $PG_FQDN"
echo "    Blob Storage  : $STORAGE_ACCT"
echo "    Key Vault     : $KV_NAME"

if [[ "$SKIP_MIGRATE" -eq 0 ]]; then
  echo "==> Executing one-shot database migration job ($MIGRATE_JOB)..."
  EXEC_NAME="$(az containerapp job start \
    --resource-group "$RESOURCE_GROUP" \
    --name "$MIGRATE_JOB" \
    --query name -o tsv)"
  echo "    Execution started: $EXEC_NAME — waiting for completion..."
  for _ in $(seq 1 60); do
    STATUS="$(az containerapp job execution show \
      --resource-group "$RESOURCE_GROUP" \
      --name "$MIGRATE_JOB" \
      --job-execution-name "$EXEC_NAME" \
      --query properties.status -o tsv 2>/dev/null || echo Running)"
    if [[ "$STATUS" == "Succeeded" ]]; then
      echo "    Migration job succeeded."
      break
    elif [[ "$STATUS" == "Failed" ]]; then
      echo "Error: Migration job failed. Inspect Log Analytics ContainerAppConsoleLogs_CL." >&2
      exit 1
    fi
    sleep 5
  done
fi

echo "==> Deployment complete. Run ./deploy/azure/verify-azure.sh --resource-group $RESOURCE_GROUP --app-name $APP_NAME to verify."
