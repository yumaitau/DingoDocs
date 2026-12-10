#!/usr/bin/env bash
# Deploys DingoDocs onto VMware Tanzu (TKG / vSphere with Tanzu) using Helm + Contour HTTPProxy.
# Enforces PodSecurityStandard "restricted" on the target namespace.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
NAMESPACE="${NAMESPACE:-dingodocs}"
RELEASE="${RELEASE:-dingodocs}"
VALUES_FILE="${VALUES_FILE:-$REPO_ROOT/charts/dingodocs/values-onprem-tanzu.yaml}"
CA_BUNDLE_FILE="${CA_BUNDLE_FILE:-}"

command -v kubectl >/dev/null || { echo "Error: kubectl is required" >&2; exit 1; }
command -v helm >/dev/null || { echo "Error: helm is required" >&2; exit 1; }

echo "==> Ensuring namespace $NAMESPACE with PodSecurityStandard=restricted..."
kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "$NAMESPACE" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted \
  --overwrite

if [[ -n "$CA_BUNDLE_FILE" && -f "$CA_BUNDLE_FILE" ]]; then
  echo "==> Syncing corporate CA trust bundle ConfigMap corp-ca-bundle..."
  kubectl -n "$NAMESPACE" create configmap corp-ca-bundle \
    --from-file=ca-bundle.pem="$CA_BUNDLE_FILE" \
    --dry-run=client -o yaml | kubectl apply -f -
fi

echo "==> Verifying runtime secret dingodocs-runtime-secrets exists..."
if ! kubectl -n "$NAMESPACE" get secret dingodocs-runtime-secrets >/dev/null 2>&1; then
  echo "Error: Secret dingodocs-runtime-secrets not found in namespace $NAMESPACE." >&2
  echo "Create it with DATABASE_URL, BETTER_AUTH_SECRET, INTEGRATION_ENCRYPTION_KEY, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY." >&2
  exit 1
fi

echo "==> Installing/upgrading DingoDocs Helm release ($RELEASE)..."
helm upgrade --install "$RELEASE" "$REPO_ROOT/charts/dingodocs" \
  --namespace "$NAMESPACE" \
  -f "$VALUES_FILE" \
  --wait --timeout 5m

echo "==> Applying Project Contour HTTPProxy..."
kubectl apply -f "$SCRIPT_DIR/httpproxy.yaml"

echo "==> Done. Run ./deploy/on-prem/vmware-tanzu/verify-tanzu.sh to verify."
