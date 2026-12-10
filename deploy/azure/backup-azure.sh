#!/usr/bin/env bash
# Coordinated DingoDocs backup on Azure:
# 1. Logical PostgreSQL dump (pg_dump -Fc) with SHA-256 digest
# 2. Azure Blob Storage inventory manifest + version list (complements Azure Backup / PITR & Blob Versioning)
#
# Run from a jump host / private VNet runner with pg_dump and Azure CLI (Entra / Managed Identity auth).
set -euo pipefail

BACKUP_DIR="${1:-./dingodocs-azure-backup-$(date -u +%Y%m%dT%H%M%SZ)}"
: "${DATABASE_URL:?Set DATABASE_URL (with sslmode=require)}"
: "${AZURE_STORAGE_ACCOUNT:?Set AZURE_STORAGE_ACCOUNT}"
AZURE_STORAGE_CONTAINER="${AZURE_STORAGE_CONTAINER:-dingodocs-evidence}"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

echo "==> [1/3] Dumping PostgreSQL database..."
pg_dump "$DATABASE_URL" -Fc --no-owner --no-privileges -f "$BACKUP_DIR/dingodocs.dump"

echo "==> [2/3] Recording Azure Blob Storage object & version manifest..."
az storage blob list \
  --account-name "$AZURE_STORAGE_ACCOUNT" \
  --container-name "$AZURE_STORAGE_CONTAINER" \
  --auth-mode login \
  --include v \
  --query "[].{name:name, versionId:versionId, size:properties.contentLength, etag:properties.etag, lastModified:properties.lastModified}" \
  -o json > "$BACKUP_DIR/blob-manifest.json"

echo "==> [3/3] Generating SHA-256 checksums..."
(cd "$BACKUP_DIR" && sha256sum dingodocs.dump blob-manifest.json > SHA256SUMS.txt)
echo "Backup written to $BACKUP_DIR"
