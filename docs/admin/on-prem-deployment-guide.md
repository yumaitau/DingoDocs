# DingoDocs on-premises and air-gapped deployment guide

This guide provides complete, production-ready deployment procedures for hosting **DingoDocs** on customer-owned **on-premises and air-gapped infrastructure** with zero external cloud dependency. Three enterprise paths are documented to the same operational depth: **Red Hat Enterprise Linux 9/10 Rootless Podman with systemd Quadlets**, **VMware Tanzu (TKG / vSphere with Tanzu / TAP) with Harbor, Contour, and Antrea**, and **Red Hat OpenShift (OCP 4.14+)**, plus a **hardened single-host Docker Compose + Caddy** stack for smaller teams.

## Document control

| Item       | Value                                                                                                                                                                                              |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Version    | 1.1                                                                                                                                                                                                |
| Date       | 01-01-2027                                                                                                                                                                                         |
| Owner      | DingoDocs on-premises platform administrator                                                                                                                                                       |
| Applies to | `deploy/on-prem/rhel-podman/`, `deploy/on-prem/vmware-tanzu/`, `deploy/on-prem/docker-compose/`, `charts/dingodocs/values-onprem-tanzu.yaml`, `charts/dingodocs/values-onprem-rhel-openshift.yaml` |
| Review     | Every 12 months, or after any RHEL, Podman, Tanzu, Harbor, or DingoDocs schema upgrade                                                                                                             |

## Contents

1. [On-premises architecture overview and platform matrix](#1-on-premises-architecture-overview-and-platform-matrix)
2. [Air-gapped and sovereign environment preparation](#2-air-gapped-and-sovereign-environment-preparation)
3. [Path A: Red Hat Enterprise Linux 9/10 (Rootless Podman & Systemd Quadlets)](#3-path-a-red-hat-enterprise-linux-910-rootless-podman--systemd-quadlets)
4. [Path B: VMware Tanzu (TKG / vSphere with Tanzu / TAP)](#4-path-b-vmware-tanzu-tkg--vsphere-with-tanzu--tap)
5. [Path C: Red Hat OpenShift Container Platform (OCP 4.14+)](#5-path-c-red-hat-openshift-container-platform-ocp-414)
6. [Path D: Hardened single-host Docker Compose + Caddy TLS](#6-path-d-hardened-single-host-docker-compose--caddy-tls)
7. [Corporate PKI CA trust](#7-corporate-pki-ca-trust)
8. [On-premises local AI (Ollama) and ClamAV malware scanning](#8-on-premises-local-ai-ollama-and-clamav-malware-scanning)
9. [Corporate SSO (Keycloak, Red Hat SSO, ADFS, Entra ID, SAML 2.0)](#9-corporate-sso-keycloak-red-hat-sso-adfs-entra-id-saml-20)
10. [Coordinated backups, systemd timers, Velero, and disaster recovery](#10-coordinated-backups-systemd-timers-velero-and-disaster-recovery)
11. [Post-deployment verification checks](#11-post-deployment-verification-checks)
12. [Troubleshooting matrix](#12-troubleshooting-matrix)

---

## 1. On-premises architecture overview and platform matrix

DingoDocs is designed from the ground up for sovereign and disconnected security assessment labs:

- **No required external service once the password breach check is off** (`PASSWORD_BREACH_CHECK=false`): No Redis, no external telemetry, no licence phone-home, and optional fully local AI via Ollama.
- **Hardened container contract:** Every deployment runs non-root (`UID 1001`, or arbitrary namespace UID on OpenShift `restricted-v2`), drops all Linux capabilities (`ALL`), mounts a read-only root filesystem with writable mounts only for `/tmp` and `/app/storage/data`, and enforces PostgreSQL Row-Level Security (`dingodocs_tenant`).

| Capability                   | RHEL 9/10 Rootless Podman                     | VMware Tanzu (TKG / vSphere)                                  | Red Hat OpenShift (OCP)            | Single-Host Docker Compose           |
| ---------------------------- | --------------------------------------------- | ------------------------------------------------------------- | ---------------------------------- | ------------------------------------ |
| **Orchestration**            | `systemd --user` Quadlets                     | Kubernetes + Helm 3                                           | OpenShift + Helm 3                 | Docker Compose v2                    |
| **Root daemon required?**    | **No** (100% rootless user)                   | No (PSS `restricted`)                                         | No (`restricted-v2` SCC)           | Docker Engine daemon                 |
| **Mandatory Access Control** | SELinux `Enforcing` (`:Z` labels)             | PodSecurityStandard `restricted` + Antrea `NetworkPolicy`     | SELinux + `restricted-v2` SCC      | AppArmor / SELinux + `cap_drop: ALL` |
| **Secrets store**            | `podman secret` (zero `.env` secrets)         | K8s Secret / HashiCorp Vault ESO                              | OpenShift Secret / Vault ESO       | `chmod 600 .env`                     |
| **TLS Edge**                 | Caddy / HAProxy / NGINX                       | Project Contour `HTTPProxy` + cert-manager                    | OpenShift `Route` (Edge TLS)       | Caddy automatic or PKI TLS           |
| **Object Storage**           | Bundled MinIO (`pgsty/silo`) or Enterprise S3 | Enterprise S3 (MinIO / Ceph / NetApp) or vSphere File RWX PVC | Ceph RGW / NooBaa / MinIO          | Bundled MinIO (`pgsty/silo`)         |
| **Horizontal HA**            | Active/Passive host + external HA PG          | Multi-ESXi HPA (`2–4+` pods) + PDB                            | Multi-node HPA (`2–4+` pods) + PDB | Single host                          |

---

## 2. Air-gapped and sovereign environment preparation

For networks without internet access, prepare an immutable, SHA-256 verified OCI bundle on an internet-connected staging host and transfer it across your media guard or jump host.

### 2.1 Export and verify the air-gap OCI bundle (`skopeo`)

`deploy/on-prem/vmware-tanzu/airgap-bundle.sh` packages the DingoDocs app image, PostgreSQL 16, and the patched MinIO server (`pgsty/silo` RELEASE.2026-12-16T00-00-00Z digest, fixed for CVE-2026-156782 and CVE-2026-122267) into standard OCI archives:

```bash
# On an internet-connected staging workstation:
./deploy/on-prem/vmware-tanzu/airgap-bundle.sh export \
  --out ./dingodocs-airgap-1.0.0 \
  --tag 1.0.0

ls -lh ./dingodocs-airgap-1.0.0
# dingodocs.oci.tar
# postgres.oci.tar
# minio.oci.tar
# SHA256SUMS.txt
```

Transfer `./dingodocs-airgap-1.0.0/` (plus the DingoDocs Git archive or `deploy/` + `charts/` tarball) into the air-gapped enclave.

### 2.2 Import into private Harbor, Quay, or local RHEL Podman

- **VMware Harbor / Red Hat Quay:**
  ```bash
  skopeo login harbor.corp.internal
  ./deploy/on-prem/vmware-tanzu/airgap-bundle.sh import \
    --in ./dingodocs-airgap-1.0.0 \
    --harbor harbor.corp.internal/dingodocs \
    --tag 1.0.0
  ```
- **Direct RHEL Podman host (no internal registry):**
  ```bash
  cd ./dingodocs-airgap-1.0.0
  sha256sum -c SHA256SUMS.txt
  podman load -i dingodocs.oci.tar
  podman load -i postgres.oci.tar
  podman load -i minio.oci.tar
  ```

---

## 3. Path A: Red Hat Enterprise Linux 9/10 (Rootless Podman & Systemd Quadlets)

RHEL 9 and RHEL 10 ship with native **Podman Quadlets** (`podman-systemd-unit`), allowing systemd to manage rootless containers with automatic dependency ordering, restart policies, SELinux MCS isolation, and `podman secret` injection, with zero root container daemon.

::: landscape
![DingoDocs On-Premises Reference Architecture: RHEL 9/10 Rootless Podman, Systemd Quadlets, SELinux Enforcing, Corporate PKI, and Air-Gapped Local AI](../diagrams/export/dingodocs-onprem-rhel-architecture.png)
:::

### 3.1 Step 1: Host preparation (one-time `sudo` tasks)

Run these commands once as an administrator on the RHEL 9/10 server:

```bash
# 1. Verify SELinux is Enforcing (never disable SELinux)
getenforce   # Must output: Enforcing

# 2. Install Podman and operational utilities
sudo dnf install -y podman skopeo openssl curl firewalld policycoreutils-python-utils

# 3. Install corporate root & intermediate CA certificates into RHEL system trust
sudo cp corp-root-ca.crt corp-intermediate-ca.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust extract

# 4. Create dedicated unprivileged service user and enable systemd lingering
sudo useradd -m -s /bin/bash dingodocs
sudo loginctl enable-linger dingodocs

# 5. Open HTTPS ingress port in firewalld (8443 for rootless Caddy, or 443 if using unprivileged port sysctl)
sudo firewall-cmd --permanent --add-port=8443/tcp
sudo firewall-cmd --reload

# Optional: allow rootless Caddy to bind port 443 directly instead of 8443:
# echo "net.ipv4.ip_unprivileged_port_start=443" | sudo tee /etc/sysctl.d/90-dingodocs-ports.conf
# sudo sysctl --system
# sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload
```

::: important
**Encrypted host storage:** Place `/home/dingodocs/dingodocs/data` on a **LUKS-encrypted XFS/ext4 volume** (or encrypted SAN LUN) with at least 100 GiB free space. Do **not** place rootless Podman overlay storage on NFS.
:::

### 3.2 Step 2: Place corporate TLS certificates and install Quadlets

Switch to the `dingodocs` service user (use `machinectl shell dingodocs@` or SSH directly as `dingodocs` so `XDG_RUNTIME_DIR` and the user systemd bus are properly initialised; avoid plain `su -`):

```bash
# Verify systemd --user bus works
systemctl --user status --no-pager | head -n 5

# Copy corporate TLS leaf chain & key for Caddy
mkdir -p ~/dingodocs/certs && chmod 700 ~/dingodocs/certs
cp /path/to/fullchain.pem ~/dingodocs/certs/fullchain.pem
cp /path/to/privkey.pem   ~/dingodocs/certs/privkey.pem
chmod 600 ~/dingodocs/certs/privkey.pem

# Run the automated installer (bootstraps podman secrets & installs Quadlets)
cd /opt/dingodocs-release
./deploy/on-prem/rhel-podman/install-rhel.sh
```

### 3.3 Step 3: Customise non-secret runtime config and create MinIO bucket

Edit `~/dingodocs/config/dingodocs.env` (never add secrets to this file; secrets are already stored in `podman secret ls`):

- Set `APP_URL`, `BETTER_AUTH_URL`, and `TRUSTED_ORIGINS` to your corporate FQDN (for example `https://dingodocs.corp.internal`).
- Configure `SMTP_HOST`, `SMTP_PORT`, and `EMAIL_FROM` (or set `EMAIL_PROVIDER=none` and `REQUIRE_EMAIL_VERIFICATION=false` for SSO-only air-gapped enclaves).
- Update `~/dingodocs/config/Caddyfile` with your exact hostname.
- If pulling from an internal registry (Quay/Harbor), update `Image=` in `~/.config/containers/systemd/dingodocs-app.container` and `dingodocs-migrate.container`.

Create the `dingodocs-evidence` bucket in MinIO once:

```bash
podman run --rm --network dingodocs-net \
  --secret dingodocs_minio_user,type=env,target=MC_USER \
  --secret dingodocs_minio_password,type=env,target=MC_PASS \
  docker.io/minio/mc:latest sh -c '
    mc alias set local http://dingodocs-minio:9000 "$MC_USER" "$MC_PASS" &&
    mc mb --ignore-existing local/dingodocs-evidence &&
    mc version enable local/dingodocs-evidence
  '
```

Reload and restart the app unit after editing `dingodocs.env`:

```bash
systemctl --user daemon-reload
systemctl --user restart dingodocs-app.service dingodocs-caddy.service
./deploy/on-prem/rhel-podman/verify-rhel.sh
```

### 3.4 Quadlet unit inventory

| Quadlet file                   | Generated systemd unit       | Purpose & hardening                                                                        |
| ------------------------------ | ---------------------------- | ------------------------------------------------------------------------------------------ |
| `dingodocs.network`            | `dingodocs-network.service`  | Isolated `10.89.40.0/24` bridge network with container DNS                                 |
| `dingodocs-postgres.container` | `dingodocs-postgres.service` | PostgreSQL 16, `:Z` SELinux label, `podman secret` password, zero host ports               |
| `dingodocs-minio.container`    | `dingodocs-minio.service`    | Patched MinIO (`pgsty/silo`) pinned digest, uid 65532, `:Z` SELinux label, zero host ports |
| `dingodocs-migrate.container`  | `dingodocs-migrate.service`  | `Type=oneshot`, `ReadOnly=true`, runs `dingodocs migrate` after Postgres                   |
| `dingodocs-app.container`      | `dingodocs-app.service`      | `ReadOnly=true`, `DropCapability=ALL`, `tmpfs`, corporate CA mount, bound `127.0.0.1:3000` |
| `dingodocs-caddy.container`    | `dingodocs-caddy.service`    | TLS 1.2/1.3 reverse proxy, 110 MiB body limit, 180s timeout, HSTS                          |
| `dingodocs-ollama.container`   | `dingodocs-ollama.service`   | Optional air-gapped local AI (`OLLAMA_BASE_URL=http://dingodocs-ollama:11434`)             |

The application and the migration share one connection, the secret `dingodocs_database_url`. It signs in as the superuser of the bundled PostgreSQL. To use [separate roles](../deployment.md#postgresql-roles-and-row-level-security), the migration unit first needs a secret of its own for `MIGRATION_DATABASE_URL`. The supplied units do not have one.

---

## 4. Path B: VMware Tanzu (TKG / vSphere with Tanzu / TAP)

VMware Tanzu deployments use DingoDocs's official Helm chart with the **`values-onprem-tanzu.yaml`** overlay plus Project Contour `HTTPProxy` and cert-manager corporate CA manifests in `deploy/on-prem/vmware-tanzu/`.

::: landscape
![DingoDocs On-Premises Enterprise Architecture: VMware Tanzu (TKG / vSphere with Tanzu), VMware Harbor Private Registry, Project Contour HTTPProxy, Antrea NetworkPolicy, and vSphere CSI](../diagrams/export/dingodocs-onprem-tanzu-architecture.png)
:::

### 4.1 Step 1: Mirror images into VMware Harbor and configure pull secret

1. Create a private Harbor project named `dingodocs` with **Vulnerability Scanning (Trivy) on push** and **Prevent vulnerable images from running (Critical)** enabled.
2. Mirror or import the OCI bundle (`airgap-bundle.sh mirror` or `import`; see Section 2).
3. Create a Harbor robot account (`robot$dingodocs+puller`) with read-only `Pull` permission and create the Kubernetes image pull secret:

```bash
kubectl create namespace dingodocs --dry-run=client -o yaml | kubectl apply -f -
kubectl -n dingodocs create secret docker-registry harbor-pull-secret \
  --docker-server=harbor.corp.internal \
  --docker-username='robot$dingodocs+puller' \
  --docker-password='<robot-token>'
```

### 4.2 Step 2: Provision PostgreSQL 16 and Object Storage (S3 or vSphere File RWX)

- **Database (Recommended: VMware Tanzu for Postgres or external HA Patroni PostgreSQL 16):**
  Provision a TLS-enabled PostgreSQL 16 database `dingodocs` backed by an encrypted vSphere CSI `StorageClass` (`vsphere-block-encrypted`). Follow [Separate the roles](../deployment.md#separate-the-roles) so that tenant RLS is active and the application owns no tables from day one. Add `MIGRATION_DATABASE_URL` with the connection of `dingodocs_migrator` to the secret in the next step: the chart runs `dingodocs migrate` before every start. The web container receives the same secret but does not use this value.
- **Object Storage:**
  - _Option 1 (Recommended for HA):_ On-premises S3-compatible store (MinIO operator, Ceph RGW, NetApp StorageGRID, or Dell ECS) with bucket `dingodocs-evidence`, versioning enabled, and TLS signed by your corporate CA.
  - _Option 2 (vSphere File Service RWX):_ Set `env.STORAGE_PROVIDER=local` and `persistence.enabled=true` with `persistence.storageClassName=vsphere-file-rwx` and `accessModes: [ReadWriteMany]` in your values override.

### 4.3 Step 3: Create runtime secrets and TLS certificate

Never place passwords or keys in Helm values files committed to Git. Create `dingodocs-runtime-secrets` directly (or sync via External Secrets Operator from HashiCorp Vault):

```bash
kubectl -n dingodocs create secret generic dingodocs-runtime-secrets \
  --from-literal=DATABASE_URL="postgres://dingodocs_app:<pass>@pg.corp.internal:5432/dingodocs?sslmode=verify-full" \
  --from-literal=BETTER_AUTH_SECRET="$(openssl rand -hex 32)" \
  --from-literal=INTEGRATION_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  --from-literal=S3_ACCESS_KEY_ID="<s3-access-key>" \
  --from-literal=S3_SECRET_ACCESS_KEY="<s3-secret-key>" \
  --from-literal=SMTP_USER="<smtp-user>" \
  --from-literal=SMTP_PASSWORD="<smtp-password>"
```

Provision TLS for Project Contour using your corporate CA `ClusterIssuer` (`deploy/on-prem/vmware-tanzu/clusterissuer-internal-ca.yaml`) or a pre-issued TLS secret `dingodocs-tls`:

```bash
kubectl apply -f deploy/on-prem/vmware-tanzu/clusterissuer-internal-ca.yaml
kubectl -n dingodocs wait --for=condition=Ready certificate/dingodocs-tls --timeout=120s
```

### 4.4 Step 4: Deploy with Helm + Project Contour `HTTPProxy`

Customise `charts/dingodocs/values-onprem-tanzu.yaml` (domain, Harbor repository, PostgreSQL/S3 egress CIDRs in `networkPolicy.egressRules`) and `deploy/on-prem/vmware-tanzu/httpproxy.yaml` (`fqdn`), then deploy:

```bash
CA_BUNDLE_FILE=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem \
  ./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh
```

`deploy-tanzu.sh` automatically labels namespace `dingodocs` with **PodSecurityStandard `restricted` (`enforce`, `audit`, `warn`)**, syncs the `corp-ca-bundle` ConfigMap, installs the Helm chart (waiting for the migration `initContainer` and readiness probes), and applies the Contour `HTTPProxy`.

Verify the deployment:

```bash
./deploy/on-prem/vmware-tanzu/verify-tanzu.sh
```

---

## 5. Path C: Red Hat OpenShift Container Platform (OCP 4.14+)

OpenShift's default `restricted-v2` SecurityContextConstraint (SCC) assigns an arbitrary UID from the project's allocated range and rejects pods that pin `runAsUser: 1001`. Use `charts/dingodocs/values-onprem-rhel-openshift.yaml`, which leaves `runAsUser`/`fsGroup` unset while preserving `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, and `drop: [ALL]`.

```bash
oc new-project dingodocs

# Inject the cluster's trusted corporate CA bundle automatically via OpenShift Network Operator:
oc create configmap dingodocs-trusted-ca -n dingodocs
oc label configmap dingodocs-trusted-ca -n dingodocs config.openshift.io/inject-trusted-cabundle=true

# Create dingodocs-runtime-secrets and quay-pull-secret, then install via Helm:
helm upgrade --install dingodocs ./charts/dingodocs \
  -n dingodocs \
  -f charts/dingodocs/values-onprem-rhel-openshift.yaml \
  --wait --timeout 5m

# Expose with an Edge TLS OpenShift Route (180s timeout for PDF exports):
oc create route edge dingodocs -n dingodocs \
  --service=dingodocs-web --port=http \
  --hostname=dingodocs.apps.ocp.corp.internal \
  --insecure-policy=Redirect
oc annotate route dingodocs -n dingodocs \
  haproxy.router.openshift.io/timeout=180s
```

---

## 6. Path D: Hardened single-host Docker Compose + Caddy TLS

For standard Ubuntu/Debian/RHEL virtual machines running Docker Engine v25+:

```bash
mkdir -p /srv/dingodocs && cp -r deploy/on-prem/docker-compose/* /srv/dingodocs/
cd /srv/dingodocs
cp .env.example .env && chmod 600 .env
# Edit .env with unique 32-byte secrets (openssl rand -hex 32) and DINGODOCS_DOMAIN

docker compose -f compose.yaml up -d
docker compose -f compose.yaml ps
curl -fsS https://<DINGODOCS_DOMAIN>/api/ready
```

PostgreSQL (`5432`) and MinIO (`9000`/`9001`) are kept strictly on the internal Compose network and are never published on host interfaces.

The application connects to the bundled PostgreSQL as its superuser until you separate the roles. Copy `deploy/postgres/separate-roles.sql` beside `compose.yaml` and follow [With the bundled Compose files](../deployment.md#with-the-bundled-compose-files). An existing installation keeps its connection when you replace `compose.yaml`.

Settings from the [configuration reference](../deployment.md#configuration-reference-every-setting) go into `.env` under their own names, including single sign-on, `SIEM_WEBHOOK_URL`, `MALWARE_SCAN_URL` and `JOB_*`. File storage is fixed to the bundled MinIO. Four settings have another name here, because the same variable in the shell that runs `docker compose` would win over `.env`:

| In `.env`                                       | Meaning                                                                                                                            |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `DINGODOCS_SSL_CERT_FILE`                       | `/certs/ca-bundle.pem`, after you have put the bundle in the `certs` folder (section 7)                                            |
| `DINGODOCS_HTTPS_PROXY`, `DINGODOCS_HTTP_PROXY` | Your proxy. See [Outgoing connections](../deployment.md#outgoing-connections) for what uses it                                     |
| `DINGODOCS_NO_PROXY`                            | Hosts to reach directly, for example an internal identity provider or Ollama. The bundled storage and database are always included |

To see what the container will get, run `docker compose -f compose.yaml config`. The output contains your secrets, so don't share it.

---

## 7. Corporate PKI CA trust

The container runs one runtime: the statically linked **Go 1.27** binary (`dingodocs serve`), which handles the web UI, API, OIDC/SAML, S3/Azure storage, SMTP and webhook delivery. There is no Node.js in the image. When connecting to internal IdPs, internal S3/MinIO, or corporate SMTP relays signed by a private Certificate Authority, set `SSL_CERT_FILE` to the mounted PEM trust bundle. Go uses that file **instead of** the image's system roots, so it must be a full bundle (the host's `update-ca-trust` output or equivalent), not the corporate CA alone. `NODE_EXTRA_CA_CERTS` is still read by the Pwned Passwords client and can stay set for templates written for the Node image:

```text
NODE_EXTRA_CA_CERTS=/etc/ssl/certs/corp-ca-bundle.pem
SSL_CERT_FILE=/etc/ssl/certs/corp-ca-bundle.pem
```

- **Docker Compose:** Put the bundle in the `certs` folder beside `compose.yaml` and set `DINGODOCS_SSL_CERT_FILE=/certs/ca-bundle.pem`. The file must be readable for everyone (`chmod 644`).
- **RHEL Podman:** Mounts `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem:ro,z` directly from the host's `update-ca-trust` store.
- **VMware Tanzu:** Mounts ConfigMap `corp-ca-bundle` (`ca-bundle.pem`) via `extraVolumes` and `extraVolumeMounts` in `values-onprem-tanzu.yaml`.
- **OpenShift:** Uses the `config.openshift.io/inject-trusted-cabundle=true` ConfigMap mounted at `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`.

---

## 8. On-premises local AI (Ollama) and ClamAV malware scanning

Both optional services run inside your own network:

1. **Local AI Write-Up Assistance (Ollama):**
   - Set `AI_ENABLED=true` and `OLLAMA_BASE_URL=http://dingodocs-ollama:11434` (RHEL) or `http://ollama.ai-services.svc.cluster.local:11434` (Tanzu).
   - `OLLAMA_BASE_URL` is the **only** private/HTTP AI origin DingoDocs permits in production; tenant-supplied private URLs remain blocked by the SSRF guard.
   - For air-gapped hosts, pre-pull GGUF model files (for example `qwen2.5:14b-instruct` or `llama3.1:8b-instruct`) into the Ollama data volume on a staging host and copy the volume archive inside the enclave.
   - On RHEL with NVIDIA GPUs, install `nvidia-container-toolkit`, generate the CDI spec (`sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml`), and uncomment `AddDevice=nvidia.com/gpu=all` in `dingodocs-ollama.container`.
2. **Evidence Malware Scanning (ClamAV):**
   - Deploy an internal ClamAV REST service (updated via an air-gapped `cvdupdate` mirror) and set `MALWARE_SCAN_URL=http://clamav-rest:8080/scan`.

LanguageTool is not available this way: in production DingoDocs refuses private and plain HTTP addresses for `LANGUAGE_TOOL_URL`.

---

## 9. Corporate SSO (Keycloak, Red Hat SSO, ADFS, Entra ID, SAML 2.0)

| Provider                                 | Environment variables / UI                                                                                                                                                                      | Callback URL (Better Auth 1.7)                         |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| **Keycloak / Red Hat SSO / ADFS (OIDC)** | `OIDC_PROVIDER_ID=corp-sso`, `OIDC_PROVIDER_LABEL="Corporate SSO"`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_DISCOVERY_URL=https://sso.corp.internal/.../.well-known/openid-configuration` | `https://<FQDN>/api/auth/callback/corp-sso`            |
| **Hybrid Microsoft Entra ID (OIDC)**     | `ENTRA_TENANT_ID=<guid>`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`                                                                                                                              | `https://<FQDN>/api/auth/callback/microsoft-entra-id`  |
| **Per-Organisation SAML 2.0**            | Configured per org in **Settings → Security & SSO** (zero container restarts)                                                                                                                   | ACS: `https://<FQDN>/api/auth/sso/saml/<org-slug>/acs` |

Once SSO is verified for at least two platform administrators, set `SIGN_UP_MODE=closed` (for SSO/SCIM-only provisioning) or `SIGN_UP_MODE=invite`.

---

## 10. Coordinated backups, systemd timers, Velero, and disaster recovery

### 10.1 RHEL Podman automated daily backup (`systemd.timer`)

`deploy/on-prem/rhel-podman/backup-rhel.sh` creates a coordinated, SHA-256 verified snapshot of both PostgreSQL (`pg_dump -Fc`) and MinIO evidence files. Schedule it nightly at `02:30` via a user systemd timer:

```ini
# ~/.config/systemd/user/dingodocs-backup.service
[Unit]
Description=DingoDocs coordinated PostgreSQL + MinIO backup

[Service]
Type=oneshot
ExecStart=/opt/dingodocs-release/deploy/on-prem/rhel-podman/backup-rhel.sh /home/dingodocs/dingodocs/backups

# ~/.config/systemd/user/dingodocs-backup.timer
[Unit]
Description=Nightly DingoDocs coordinated backup

[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable with `systemctl --user enable --now dingodocs-backup.timer` and replicate `/home/dingodocs/dingodocs/backups` off-host to encrypted SAN/NAS or immutable tape/object storage.

### 10.2 VMware Tanzu (Velero + pgBackRest)

Coordinate **pgBackRest** (continuous PostgreSQL WAL archiving to an off-site S3 vault) with **Velero + vSphere Plugin** schedules for the `dingodocs` namespace (`ConfigMap`, `HTTPProxy`, `NetworkPolicy`, and optional RWX PVCs) plus bucket replication on your on-premises S3 store. Rehearse a full restore quarterly per **Admin SOP-05**.

---

## 11. Post-deployment verification checks

- **RHEL 9/10 Rootless Podman:**

  ```bash
  ./deploy/on-prem/rhel-podman/verify-rhel.sh
  ```

  Confirms SELinux `Enforcing`, all four Quadlet units `active`, `/api/health` HTTP 200, `/api/ready` `status=ready`, PostgreSQL `pg_has_role(current_user, 'dingodocs_tenant', 'SET') = t`, and zero public listeners on ports `5432`/`9000`/`9001`.

- **VMware Tanzu:**
  ```bash
  ./deploy/on-prem/vmware-tanzu/verify-tanzu.sh
  ```
  Confirms namespace PSS `restricted`, ready replica count >= 1, Project Contour `HTTPProxy` status `valid`, `NetworkPolicy` present, and in-pod `/api/ready` `status=ready`.

---

## 12. Troubleshooting matrix

| Symptom                                                                                 | Platform                 | Likely root cause                                                                               | Resolution                                                                                                                                                 |
| --------------------------------------------------------------------------------------- | ------------------------ | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Permission denied` on PostgreSQL or MinIO container startup                            | RHEL Podman              | SELinux blocked access to host bind mount (missing `:Z` label)                                  | Ensure volume lines end with `:Z` (private) or `:ro,z` (shared read-only CA); never set `SELinux=permissive`                                               |
| `Failed to connect to bus: No such file or directory` when running `systemctl --user`   | RHEL Podman              | Switched user via `su - dingodocs` without PAM/systemd session                                  | Log in directly via SSH (`ssh dingodocs@host`) or `sudo machinectl shell dingodocs@` and confirm `loginctl enable-linger dingodocs`                        |
| Pod rejected with `violates PodSecurity "restricted:latest"`                            | VMware Tanzu / OpenShift | Custom values override set `runAsUser: 0` or omitted `drop: [ALL]` (or pinned UID on OpenShift) | Use `values-onprem-tanzu.yaml` (or `values-onprem-rhel-openshift.yaml` on OCP which leaves UID unassigned)                                                 |
| `UNABLE_TO_VERIFY_LEAF_SIGNATURE` or Go `x509: certificate signed by unknown authority` | RHEL / Tanzu / OCP       | Corporate internal CA not trusted by the Go server                                              | Mount a full PEM bundle (system roots plus corporate root+intermediate) and set `SSL_CERT_FILE` to it                                                      |
| Contour `HTTPProxy` shows `status: invalid`                                             | VMware Tanzu             | Missing `dingodocs-tls` secret or mismatched service name (`dingodocs-web`)                     | Check `kubectl -n dingodocs describe httpproxy dingodocs`; verify cert-manager `Certificate` is `Ready` and service matches `kubectl get svc -n dingodocs` |
| Air-gapped SMTP relay fails with `STARTTLS required`                                    | RHEL / Tanzu             | Internal port-25 Postfix relay does not advertise STARTTLS                                      | Set `SMTP_SECURE=false` and `SMTP_REQUIRE_TLS=false` only for trusted private-VLAN relays                                                                  |
| Evidence upload fails with `NoSuchBucket`                                               | RHEL / Compose / Tanzu   | `dingodocs-evidence` bucket not created in MinIO/S3 yet                                         | Create bucket with `mc mb` / S3 CLI and enable versioning before first upload                                                                              |
| `ImagePullBackOff` in air-gapped cluster                                                | Tanzu / OCP              | Image tag not mirrored to Harbor/Quay or `harbor-pull-secret` missing                           | Run `airgap-bundle.sh import`, confirm digest in Harbor, and verify `imagePullSecrets`                                                                     |
