# DingoDocs on RHEL 9 / RHEL 10 (Rootless Podman + Systemd Quadlets)

Enterprise Linux on-premises deployment using **rootless Podman**, **systemd Quadlets**, **SELinux enforcing (`:Z`)**, **Podman secrets**, and **RHEL system CA trust** (`/etc/pki/ca-trust`).

## Contents

- `quadlets/`: Systemd Quadlet units for isolated bridge networking, PostgreSQL 16, patched MinIO (`pgsty/silo`), one-shot database migration (`dingodocs migrate`), DingoDocs app (`ReadOnly=true`, `DropCapability=ALL`), Caddy TLS, and optional air-gapped Ollama AI
- `Caddyfile`: TLS 1.2/1.3 reverse proxy config with 110 MiB evidence upload limit and 180s PDF rendering timeout
- `dingodocs.env.example`: Non-secret environment template (all secrets stored via `podman secret`)
- `install-rhel.sh`: Installs units, creates Podman secrets, reloads user systemd, and starts the stack
- `verify-rhel.sh`: Validates SELinux enforcing, active Quadlet units, `/api/health`, `/api/ready`, PostgreSQL RLS (`dingodocs_tenant`), and port isolation
- `backup-rhel.sh`: Coordinated PostgreSQL + MinIO backup with SHA-256 manifest

## Full Documentation

See [`docs/admin/on-prem-deployment-guide.md`](../../../docs/admin/on-prem-deployment-guide.md) (or `docs/DingoDocs-On-Prem-Deployment-Guide.pdf` and `.docx`).
