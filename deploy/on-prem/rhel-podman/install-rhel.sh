#!/usr/bin/env bash
# Installs DingoDocs rootless Podman systemd Quadlets on RHEL 9 / RHEL 10 (SELinux enforcing).
# Run as the dedicated non-root service user (e.g. `dingodocs`) after the sysadmin has run:
#   sudo useradd -m -s /bin/bash dingodocs
#   sudo loginctl enable-linger dingodocs
#   sudo firewall-cmd --permanent --add-port=8443/tcp && sudo firewall-cmd --reload
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$HOME/dingodocs"
QUADLET_DIR="$HOME/.config/containers/systemd"

command -v podman >/dev/null || { echo "Error: podman is required (dnf install -y podman)" >&2; exit 1; }
command -v openssl >/dev/null || { echo "Error: openssl is required" >&2; exit 1; }

if [[ "$(id -u)" -eq 0 ]]; then
  echo "Error: Run this script as the dedicated non-root user (e.g. dingodocs), not root." >&2
  exit 1
fi

echo "==> Creating data, config, cert, and Quadlet directories under $BASE_DIR..."
mkdir -p "$BASE_DIR"/{data/postgres,data/minio,data/caddy,data/ollama,config,certs,backups} "$QUADLET_DIR"
chmod 700 "$BASE_DIR"/data "$BASE_DIR"/certs "$BASE_DIR"/backups
# The MinIO (silo) container runs as uid 65532 inside the user namespace.
podman unshare chown 65532:65532 "$BASE_DIR"/data/minio

if [[ ! -f "$BASE_DIR/config/dingodocs.env" ]]; then
  cp "$SCRIPT_DIR/dingodocs.env.example" "$BASE_DIR/config/dingodocs.env"
  chmod 640 "$BASE_DIR/config/dingodocs.env"
  echo "    Created $BASE_DIR/config/dingodocs.env (edit APP_URL, SMTP_HOST, and OIDC settings before production use)"
fi

if [[ ! -f "$BASE_DIR/config/Caddyfile" ]]; then
  cp "$SCRIPT_DIR/Caddyfile" "$BASE_DIR/config/Caddyfile"
  chmod 644 "$BASE_DIR/config/Caddyfile"
fi

ensure_secret() {
  local name="$1"
  local value="$2"
  if ! podman secret inspect "$name" >/dev/null 2>&1; then
    printf '%s' "$value" | podman secret create "$name" - >/dev/null
    echo "    Created podman secret: $name"
  else
    echo "    Podman secret already exists: $name (preserved)"
  fi
}

echo "==> Bootstrapping Podman secrets (never echoed)..."
PG_PASS="$(openssl rand -base64 24 | tr -d '/+=')"
MINIO_USER="dingodocs"
MINIO_PASS="$(openssl rand -base64 24 | tr -d '/+=')"
AUTH_SECRET="$(openssl rand -hex 32)"
ENC_KEY="$(openssl rand -hex 32)"

ensure_secret "dingodocs_postgres_password" "$PG_PASS"
ensure_secret "dingodocs_database_url" "postgres://dingodocs:${PG_PASS}@dingodocs-postgres:5432/dingodocs"
ensure_secret "dingodocs_better_auth_secret" "$AUTH_SECRET"
ensure_secret "dingodocs_integration_key" "$ENC_KEY"
ensure_secret "dingodocs_minio_user" "$MINIO_USER"
ensure_secret "dingodocs_minio_password" "$MINIO_PASS"

echo "==> Installing systemd Quadlet units into $QUADLET_DIR..."
cp "$SCRIPT_DIR"/quadlets/dingodocs.network "$QUADLET_DIR/"
cp "$SCRIPT_DIR"/quadlets/dingodocs-postgres.container "$QUADLET_DIR/"
cp "$SCRIPT_DIR"/quadlets/dingodocs-minio.container "$QUADLET_DIR/"
cp "$SCRIPT_DIR"/quadlets/dingodocs-migrate.container "$QUADLET_DIR/"
cp "$SCRIPT_DIR"/quadlets/dingodocs-app.container "$QUADLET_DIR/"
cp "$SCRIPT_DIR"/quadlets/dingodocs-caddy.container "$QUADLET_DIR/"

echo "==> Reloading user systemd daemon and starting services..."
systemctl --user daemon-reload
systemctl --user start dingodocs-postgres.service dingodocs-minio.service
systemctl --user start dingodocs-migrate.service
systemctl --user start dingodocs-app.service dingodocs-caddy.service

echo "==> Creating MinIO bucket dingodocs-evidence if absent..."
echo "    (Ensure the bucket exists via mc or MinIO console before uploading evidence.)"
echo "==> Done. Run ./deploy/on-prem/rhel-podman/verify-rhel.sh to verify."
