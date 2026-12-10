#!/usr/bin/env bash
# Coordinated backup of PostgreSQL + MinIO data for RHEL rootless Podman.
# Wire into a systemd user timer (~/.config/systemd/user/dingodocs-backup.timer).
set -euo pipefail

BACKUP_ROOT="${1:-$HOME/dingodocs/backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="$BACKUP_ROOT/$STAMP"
mkdir -p "$DEST"
chmod 700 "$DEST"

echo "==> [1/3] Dumping PostgreSQL (custom format)..."
podman exec dingodocs-postgres pg_dump -U dingodocs -Fc dingodocs > "$DEST/dingodocs.dump"

echo "==> [2/3] Archiving MinIO evidence store..."
tar -czf "$DEST/dingodocs-minio.tgz" -C "$HOME/dingodocs/data/minio" .

echo "==> [3/3] Writing SHA-256 manifest..."
(cd "$DEST" && sha256sum dingodocs.dump dingodocs-minio.tgz > SHA256SUMS.txt)
echo "Coordinated backup written to $DEST"
