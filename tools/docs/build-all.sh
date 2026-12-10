#!/usr/bin/env bash
# Rebuilds all DingoDocs architecture diagrams (SVG, 2x PNG, draw.io) and branded PDF/Word manuals.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"

echo "==> [1/2] Regenerating architecture diagrams (official Azure icons + On-Prem RHEL/Tanzu + Trust Boundaries)..."
python3 "$repo/docs/diagrams/build_azure_architecture.py"
python3 "$repo/docs/diagrams/build_onprem_architecture.py"

echo "==> [2/2] Building DingoDocs branded PDF and editable Word manuals..."
python3 "$repo/tools/docs/build-admin-docs.py"

echo "==> All diagrams and branded documents built successfully."
