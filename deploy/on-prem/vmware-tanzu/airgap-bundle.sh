#!/usr/bin/env bash
# Relocates DingoDocs container images into an air-gapped VMware Harbor registry
# using skopeo (connected jump host) or offline OCI tarballs (strict air-gap).
#
# Usage:
#   # Mode 1: Direct mirror from jump host to internal Harbor
#   ./deploy/on-prem/vmware-tanzu/airgap-bundle.sh mirror \
#     --harbor harbor.corp.internal/dingodocs --tag 1.0.0
#
#   # Mode 2: Export OCI archive on internet-connected station, then import inside air-gap
#   ./deploy/on-prem/vmware-tanzu/airgap-bundle.sh export --out ./dingodocs-airgap-1.0.0 --tag 1.0.0
#   ./deploy/on-prem/vmware-tanzu/airgap-bundle.sh import --in ./dingodocs-airgap-1.0.0 --harbor harbor.corp.internal/dingodocs --tag 1.0.0
set -euo pipefail

MODE="${1:-}"
shift || true

HARBOR=""
TAG="1.0.0"
BUNDLE_DIR="./dingodocs-airgap"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --harbor) HARBOR="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --out|--in) BUNDLE_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

command -v skopeo >/dev/null || { echo "Error: skopeo is required (brew install skopeo / dnf install skopeo)" >&2; exit 1; }

IMAGES=(
  "dingodocs|ghcr.io/yumaitau/dingodocs:${TAG}"
  "postgres|docker.io/library/postgres:16-alpine"
  "minio|cgr.dev/chainguard/minio:latest@sha256:cee9a8e35885e93f14b3cb32960e5017aff74e2adfb52ba87c65003b0163886b"
)

case "$MODE" in
  mirror)
    [[ -n "$HARBOR" ]] || { echo "Error: --harbor is required" >&2; exit 2; }
    for entry in "${IMAGES[@]}"; do
      name="${entry%%|*}"
      src="${entry#*|}"
      dst="${HARBOR}/${name}:${TAG}"
      echo "==> Mirroring $src -> $dst"
      skopeo copy --all "docker://${src}" "docker://${dst}"
    done
    ;;
  export)
    mkdir -p "$BUNDLE_DIR"
    for entry in "${IMAGES[@]}"; do
      name="${entry%%|*}"
      src="${entry#*|}"
      echo "==> Exporting $src -> $BUNDLE_DIR/${name}.oci.tar"
      skopeo copy --all "docker://${src}" "oci-archive:${BUNDLE_DIR}/${name}.oci.tar:${TAG}"
    done
    (cd "$BUNDLE_DIR" && sha256sum *.oci.tar > SHA256SUMS.txt)
    echo "Air-gap bundle exported to $BUNDLE_DIR"
    ;;
  import)
    [[ -n "$HARBOR" ]] || { echo "Error: --harbor is required" >&2; exit 2; }
    (cd "$BUNDLE_DIR" && sha256sum -c SHA256SUMS.txt)
    for entry in "${IMAGES[@]}"; do
      name="${entry%%|*}"
      dst="${HARBOR}/${name}:${TAG}"
      echo "==> Importing $BUNDLE_DIR/${name}.oci.tar -> $dst"
      skopeo copy --all "oci-archive:${BUNDLE_DIR}/${name}.oci.tar:${TAG}" "docker://${dst}"
    done
    ;;
  *)
    echo "Usage: $0 {mirror|export|import} [--harbor <host/project>] [--tag <ver>] [--out|--in <dir>]" >&2
    exit 2
    ;;
esac
