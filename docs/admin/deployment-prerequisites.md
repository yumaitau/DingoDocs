# DingoDocs deployment prerequisites and pre-flight guide

This guide gives platform engineers, security architects, and client IT teams everything they need **before** deploying **DingoDocs** into **Microsoft Azure** (Azure Container Apps or Azure Kubernetes Service) or **On-Premises / Air-Gapped** infrastructure (Red Hat Enterprise Linux 9/10 Rootless Podman, VMware Tanzu Kubernetes Grid / vSphere with Tanzu, Red Hat OpenShift, or single-host Docker Compose). Complete the values worksheet and tick every item in the pre-flight checklist before running a first deployment.

## Document control

| Item       | Value                                                                                                        |
| ---------- | ------------------------------------------------------------------------------------------------------------ |
| Version    | 1.1                                                                                                          |
| Date       | 01-01-2027                                                                                                   |
| Owner      | DingoDocs platform administrator                                                                             |
| Applies to | `deploy/azure/`, `deploy/on-prem/`, `charts/dingodocs/`, `Dockerfile`, `.env.example`                        |
| Review     | Every 12 months, or before any major runtime upgrade (Go, PostgreSQL, the Better Auth-compatible auth layer) |

## Contents

1. [What you are deploying and platform selection](#1-what-you-are-deploying-and-platform-selection)
2. [Deployment boundary and tenancy model](#2-deployment-boundary-and-tenancy-model)
3. [Licences, subscriptions, and infrastructure capacity](#3-licences-subscriptions-and-infrastructure-capacity)
4. [Access and administrative roles needed](#4-access-and-administrative-roles-needed)
5. [Workstation software and minimum versions](#5-workstation-software-and-minimum-versions)
6. [Network, firewall, DNS, and air-gap prerequisites](#6-network-firewall-dns-and-air-gap-prerequisites)
7. [Hardware, compute, and storage sizing matrix](#7-hardware-compute-and-storage-sizing-matrix)
8. [Values to collect before you start](#8-values-to-collect-before-you-start)
9. [Common gotchas before, during, and after deployment](#9-common-gotchas-before-during-and-after-deployment)
10. [Pre-flight checklist](#10-pre-flight-checklist)

---

## 1. What you are deploying and platform selection

DingoDocs ships as a single hardened, multi-architecture (`linux/amd64` and `linux/arm64`) OCI container image built on **Alpine 3.23** with one statically linked **Go 1.27** binary (`/app/dingodocs`, `CGO_ENABLED=0`) that embeds the React UI and the SQL migrations. The image contains no Node.js runtime. The container runs as the unprivileged user `dingodocs` (`UID 1001`, `GID 1001`), works with a read-only root filesystem (only `/tmp` and `/app/storage/data` need to be writable) and needs zero Linux capabilities. The image `HEALTHCHECK` is `dingodocs healthcheck` (`GET 127.0.0.1:$PORT/api/health`); `PORT` (default `3000`) and `HOSTNAME` (default `0.0.0.0`) set the listen address.

One container image executes both runtime roles:

| Runtime role                                | Command                                                                    | Network / Health                                                         | Responsibility                                                                                                                                                                                                                                        |
| ------------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Web & Background Worker (`app` / `web`)** | `dingodocs serve` (image default; legacy `node server.js` is mapped to it) | HTTP port `3000`; liveness `GET /api/health`; readiness `GET /api/ready` | Single Go binary serving the embedded React UI, Client Portal (`/portal`), SPA JSON endpoints (`/api/app/*`), Better Auth 1.7 / OIDC / Per-Org SAML 2.0 / SCIM 2.0, REST API (`/api/v1`), HTTP MCP (`/api/mcp`), and the in-process Go job dispatcher |
| **Database Migration (`migrate`)**          | `dingodocs migrate` (legacy `node dist/migrate.cjs` is mapped to it)       | One-shot job; no inbound port; must exit `0` before web starts           | Applies the embedded, Drizzle-compatible SQL migrations and creates the PostgreSQL row-level security role `dingodocs_tenant`                                                                                                                         |

DingoDocs **never requires Redis** (background job queues use PostgreSQL `FOR UPDATE SKIP LOCKED` with fenced leases), **never phones home** to a vendor control plane, and can run without internet access with the settings in [section 6.2](#62-outbound-egress-allowlist-connected-vs-air-gapped).

### Choosing your target platform

| Target platform                           | Best suited for                                                                                                       | Primary automation                                          | Object storage                                                           | Identity & Secrets                                                   |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------- |
| **Azure Container Apps (ACA)**            | Fastest enterprise Azure deployment without managing Kubernetes nodes; supports full Private Link (`Restricted` mode) | `deploy/azure/bicep/main.bicep` + `deploy-azure.sh`         | Native Azure Blob (`STORAGE_PROVIDER=azure`) via Managed Identity        | Azure Key Vault RBAC + User-Assigned Managed Identity                |
| **Azure Kubernetes Service (AKS)**        | Existing Azure platform teams standardising on Kubernetes, GitOps (Argo CD / Flux), and multi-AZ pod autoscaling      | `charts/dingodocs/values-azure-aks.yaml`                    | Native Azure Blob (`STORAGE_PROVIDER=azure`) via Entra Workload Identity | External Secrets Operator / Key Vault CSI + Entra Workload Identity  |
| **On-Prem RHEL 9/10 (Rootless Podman)**   | Linux estates that require SELinux enforcing and no root container daemon                                             | `deploy/on-prem/rhel-podman/` (systemd Quadlets)            | MinIO (`pgsty/silo`) S3 (`STORAGE_PROVIDER=minio`) or enterprise S3/SAN  | `podman secret` store + RHEL `/etc/pki/ca-trust`                     |
| **On-Prem VMware Tanzu (TKG / vSphere)**  | Enterprise private-cloud Kubernetes running on vSphere with Harbor, Project Contour, Antrea, and vSphere CSI          | `deploy/on-prem/vmware-tanzu/` + `values-onprem-tanzu.yaml` | On-prem S3 (MinIO / Ceph RGW / NetApp) or vSphere File Service RWX PVC   | Kubernetes Secrets / HashiCorp Vault ESO + Harbor `imagePullSecrets` |
| **On-Prem Red Hat OpenShift (OCP 4.14+)** | Regulated organisations running OpenShift `restricted-v2` SCC with Quay private registries                            | `charts/dingodocs/values-onprem-rhel-openshift.yaml`        | On-prem S3 / Ceph RGW / NooBaa                                           | OpenShift Secrets / Vault + Cluster CA injection                     |
| **On-Prem Linux (Docker Compose)**        | Small security consultancies, lab evaluations, or single-VM production with automatic Caddy TLS                       | `deploy/on-prem/docker-compose/compose.yaml`                | Bundled MinIO (`pgsty/silo`, `STORAGE_PROVIDER=minio`)                   | Restricted `.env` (`chmod 600`)                                      |

---

## 2. Deployment boundary and tenancy model

One DingoDocs deployment serves one isolated PostgreSQL database and one backing object storage container/bucket, and natively supports **multiple organisations** inside that instance (each organisation has its own clients, engagements, findings, evidence, branding, SAML 2.0 policy, and audit log).

- **Separate environments get separate stacks.** Never share a PostgreSQL database, Key Vault, or Storage container between non-production (`dev`/`test`) and production (`prod`). Use distinct Azure resource groups (for example `rg-dingodocs-test` and `rg-dingodocs-prod`) or distinct Kubernetes namespaces and databases.
- **Database-level Row-Level Security (RLS).** Every organisation-owned table carries `organisation_id` and enforces a PostgreSQL `tenant_isolation` policy via the `NOLOGIN NOBYPASSRLS` role `dingodocs_tenant`. On managed PostgreSQL services where the application login lacks `CREATEROLE`, a DBA must create the roles before cutover (see [PostgreSQL roles](../deployment.md#postgresql-roles-and-row-level-security)).
- **Client portal isolation.** Client contacts authenticate into the separate `/portal` route group and are rejected from internal layouts and organisation-wide `/api/v1` endpoints.

::: landscape
![DingoDocs security trust boundaries, multi-tenant PostgreSQL RLS, and egress controls across Azure and On-Premises](../diagrams/export/dingodocs-security-trust-boundaries.png)
:::

---

## 3. Licences, subscriptions, and infrastructure capacity

### 3.1 Microsoft Azure deployments

| Requirement                      | Detail                                                                                                                                                                                                                          | Notes & gotchas                                                                                                                                                                                                                             |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Azure subscription**           | Pay-As-You-Go, Enterprise Agreement (EA), MCA, or eligible Sponsored subscription in the customer's Microsoft Entra tenant                                                                                                      | Free Trial subscriptions frequently lack vCPU quota for Zone-Redundant PostgreSQL Flexible Server (`Standard_D2ds_v4`) or Private Link ACR (`Premium`). Confirm subscription quota in `australiaeast` (or target region) before deployment. |
| **Azure Resource Providers**     | `Microsoft.App`, `Microsoft.ContainerRegistry`, `Microsoft.DBforPostgreSQL`, `Microsoft.Insights`, `Microsoft.KeyVault`, `Microsoft.ManagedIdentity`, `Microsoft.Network`, `Microsoft.OperationalInsights`, `Microsoft.Storage` | First deployment into a fresh subscription registers these providers automatically if the operator holds Subscription Contributor/Owner; otherwise ask a subscription owner to pre-register them.                                           |
| **Microsoft Entra ID**           | Included with Azure subscription (Entra ID Free supports OIDC app registrations; Entra ID P1/P2 recommended for Conditional Access & SAML group claims)                                                                         | Per-organisation SAML 2.0 and OIDC are free in DingoDocs (Apache-2.0).                                                                                                                                                                      |
| **Transactional Email**          | Azure Communication Services (Email + SMTP auth) **or** Microsoft 365 / Exchange Online SMTP relay                                                                                                                              | Required when `REQUIRE_EMAIL_VERIFICATION=true` (recommended for production).                                                                                                                                                               |
| **Optional: Microsoft Sentinel** | Existing or new Log Analytics workspace with Sentinel enabled                                                                                                                                                                   | Pass `existingLogAnalyticsWorkspaceId` in Bicep to send DingoDocs diagnostics directly into an agency's central Sentinel workspace.                                                                                                         |
| **Optional: Azure OpenAI**       | Regional Azure OpenAI deployment (for example `australiaeast`)                                                                                                                                                                  | Optional. Off by default (`AI_ENABLED=false`).                                                                                                                                                                                              |

### 3.2 On-Premises & Air-Gapped deployments

| Requirement                                 | Detail                                                                                                                                                                 | Notes & gotchas                                                                                                                                                                                                                               |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **RHEL 9 / RHEL 10 host**                   | Valid Red Hat subscription (or Satellite/offline RPM mirror) providing `podman` 4.9+, `systemd` 252+, `skopeo`, `openssl`, `firewalld`, `policycoreutils-python-utils` | SELinux must remain in `Enforcing` mode. Rootless Podman requires `/etc/subuid` and `/etc/subgid` ranges for the `dingodocs` service user (configured automatically by `useradd` on RHEL 9/10).                                               |
| **VMware Tanzu (TKG / vSphere with Tanzu)** | Kubernetes 1.28+, Antrea or Calico CNI, vSphere CSI driver, Project Contour, cert-manager, and VMware Harbor (or internal OCI registry)                                | Target namespace enforces PodSecurityStandard `restricted`. Ensure vSphere File Service is enabled only if choosing RWX PVC instead of S3/MinIO.                                                                                              |
| **External PostgreSQL (if not bundled)**    | PostgreSQL 16+ with TLS enabled (`ssl=on`), UTF-8 encoding, and DBA access for one-time `dingodocs_tenant` RLS role creation                                           | PostgreSQL 15 works but requires `'MEMBER'` instead of `'SET'` in `pg_has_role` checks; PostgreSQL 16+ is strongly recommended.                                                                                                               |
| **Internal PKI / TLS certificate**          | Leaf certificate + full chain signed by corporate CA (or Let's Encrypt / cert-manager ACME)                                                                            | Must include the DingoDocs FQDN in Subject Alternative Names (`SAN`). Provide a full CA PEM bundle (system roots plus corporate root/intermediates) and set `SSL_CERT_FILE` to it so the Go server trusts internal IdPs, S3, and SMTP relays. |

---

## 4. Access and administrative roles needed

Cloud infrastructure, identity providers, databases, and corporate networks are separate permission domains. Activate any Privileged Identity Management (PIM) roles **before** signing in and keep them active for the full deployment window (~45 minutes).

### 4.1 Azure deployment roles

| Domain                                  | Required Role                                                                                        | Scope                                                                          | Purpose                                                                                                                                                        |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Azure Resource Manager**              | **Contributor**                                                                                      | Subscription (if creating RG / registering providers) or target Resource Group | Creates VNet, Private DNS, PostgreSQL Flexible Server, Storage Account, Key Vault, ACR, Container Apps / AKS, Log Analytics                                    |
| **Azure RBAC**                          | **Role Based Access Control Administrator** or **User Access Administrator** _(Owner includes both)_ | Target Resource Group                                                          | Grants the User-Assigned Managed Identity (`dingo-prod-mi`) `AcrPull`, `Key Vault Secrets User`, `Storage Blob Data Contributor`, and `Storage Blob Delegator` |
| **Azure Key Vault**                     | **Key Vault Secrets Officer** (operator during bootstrap)                                            | Target Key Vault                                                               | Seeds or rotates runtime secrets when managing secrets outside Bicep                                                                                           |
| **Microsoft Entra ID** _(optional SSO)_ | **Application Administrator** or **Cloud Application Administrator**                                 | Entra Tenant                                                                   | Creates the DingoDocs OIDC app registration or Enterprise Application (SAML 2.0) and registers `/api/auth/callback/microsoft-entra-id`                         |
| **PostgreSQL DBA**                      | Server Administrator / `azure_pg_admin`                                                              | PostgreSQL Flexible Server                                                     | Creates the separate roles and hands the tables over (see Azure Guide section 6)                                                                               |

### 4.2 On-Premises deployment roles

| Platform                     | Required Privilege                                                                               | Purpose                                                                                                                                                      |
| ---------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **RHEL 9/10 Podman**         | One-time `sudo` / root access for host prep; ongoing operations as unprivileged `dingodocs` user | Install RPMs, create `dingodocs` service user, run `loginctl enable-linger`, open `firewalld` port 443/8443, install corporate root CA via `update-ca-trust` |
| **VMware Tanzu**             | Cluster/namespace admin (`kubectl` + `helm`) + Harbor Project Admin + cert-manager Issuer admin  | Label namespace PSS `restricted`, push air-gapped OCI images to Harbor, create `dingodocs-runtime-secrets`, install Helm chart, apply Contour `HTTPProxy`    |
| **Enterprise IdP & Network** | IdP admin (ADFS/Keycloak/Entra), DNS admin, Firewall/Proxy admin                                 | Create DNS A/AAAA/CNAME record, register OIDC/SAML callbacks, issue TLS certificate, permit SMTP relay                                                       |

---

## 5. Workstation software and minimum versions

Install these tools on the administrator workstation (macOS, Linux, or Windows WSL2 / PowerShell 7):

| Tool                 | Minimum version        | Azure ACA | Azure AKS | RHEL Podman | VMware Tanzu | Purpose                                                                 |
| -------------------- | ---------------------- | --------- | --------- | ----------- | ------------ | ----------------------------------------------------------------------- |
| **Azure CLI (`az`)** | 2.65+ (with Bicep CLI) | Required  | Required  | N/A         | N/A          | Bicep `what-if`/deploy, ACR import, migration job trigger, verification |
| **kubectl**          | 1.29+                  | N/A       | Required  | N/A         | Required     | Namespace PSS labels, Secrets, `HTTPProxy`, pod probes                  |
| **Helm**             | 3.14+                  | N/A       | Required  | N/A         | Required     | Chart lint, template, install, and zero-downtime upgrade                |
| **skopeo**           | 1.14+                  | Optional  | Optional  | Air-gap     | Air-gap      | Mirror or export/import multi-arch OCI bundles without Docker daemon    |
| **psql / pg_dump**   | 16+                    | Required  | Required  | Optional    | Required     | RLS DBA bootstrap, coordinated backups, and restore verification        |
| **openssl**          | 3.0+                   | Required  | Required  | Required    | Required     | High-entropy secret generation and TLS certificate chain checks         |
| **curl**             | 8.0+                   | Required  | Required  | Required    | Required     | `/api/health` and `/api/ready` readiness verification                   |

---

## 6. Network, firewall, DNS, and air-gap prerequisites

### 6.1 Inbound ports

| Endpoint                         | Port                            | Protocol              | Exposure                                                   | Notes                                                                                                                                                      |
| -------------------------------- | ------------------------------- | --------------------- | ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **DingoDocs Web / API / Portal** | `443` (or `8443` rootless RHEL) | HTTPS (TLS 1.2 / 1.3) | Corporate LAN / VPN or Public WAF                          | Reverse proxy must allow **110 MiB** request body (`MAX_UPLOAD_BYTES=104857600` + multipart overhead) and **180s** read timeout for large PDF/DOCX reports |
| **PostgreSQL**                   | `5432`                          | TCP (TLS required)    | **Never public** (private VNet / internal bridge only)     | App and Migration jobs only                                                                                                                                |
| **Object Storage (MinIO / S3)**  | `443` or `9000`                 | HTTPS / HTTP internal | **Never public** (private endpoint / internal bridge only) | Presigned downloads in browser need client access to S3/Blob HTTPS endpoint if presigned downloads are used                                                |
| **App Container**                | `3000`                          | HTTP                  | Loopback / internal cluster only                           | Never expose port `3000` directly to end users                                                                                                             |

### 6.2 Outbound egress allowlist (connected vs air-gapped)

| Destination                                     | Port            | Required?                                               | Air-gapped alternative                                                                                                                     |
| ----------------------------------------------- | --------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `ghcr.io` / `docker.io` / `cgr.dev`             | `443`           | Only during image pull                                  | Pre-mirror via `skopeo` (`deploy/on-prem/vmware-tanzu/airgap-bundle.sh`) into Azure ACR, VMware Harbor, or Red Hat Quay                    |
| `login.microsoftonline.com`                     | `443`           | Only if using Microsoft Entra ID SSO / Managed Identity | Use on-prem Keycloak, ADFS, or local email/password + TOTP MFA                                                                             |
| `*.blob.core.windows.net` / `*.vault.azure.net` | `443`           | Azure only                                              | Resolved internally over Private Endpoints (`privatelink.*`) in `Restricted` mode                                                          |
| `smtp.azurecomm.net` or corporate SMTP relay    | `587` (or `25`) | Recommended (`REQUIRE_EMAIL_VERIFICATION=true`)         | Internal corporate Postfix/Exchange relay (or `EMAIL_PROVIDER=none` + `REQUIRE_EMAIL_VERIFICATION=false` for SSO-only air-gapped enclaves) |
| External Webhook / Slack / Teams targets        | `443`           | Optional                                                | All outbound webhook calls pass DingoDocs's connect-time SSRF guard (blocks RFC1918/IMDS/redirects)                                        |
| SIEM endpoint (`SIEM_WEBHOOK_URL`)              | `443`           | Optional                                                | HTTPS in production. Internal addresses are allowed; redirects are refused                                                                 |
| `api.pwnedpasswords.com`                        | `443`           | On by default when somebody sets a password             | Set `PASSWORD_BREACH_CHECK=false`. Without it, sign-up and password changes fail when the service cannot be reached                        |
| `api.first.org` and `www.cisa.gov`              | `443`           | Only when somebody looks up a CVE on a finding          | No switch. The CVE number is sent to `api.first.org`. Block both addresses if this is not wanted                                           |

::: important
**Running without internet access:** DingoDocs can run without outbound internet access when images are mirrored into an internal registry, `PASSWORD_BREACH_CHECK=false` is set, a corporate identity provider or local sign-in is used, mail goes to an internal relay (or is off with single sign-on only), and optional AI uses a local **Ollama** container (`OLLAMA_BASE_URL`). CVE lookups do not work there. A complete offline installation has not been rehearsed, so try yours on a test network first.
:::

---

## 7. Hardware, compute, and storage sizing matrix

| Tier                         | Concurrent users / engagements                      | App Compute (Go Server + Embedded SPA)                                                      | PostgreSQL 16                                                                               | Object Storage (Evidence & Reports)                                 |
| ---------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| **Evaluation / Small**       | Up to 15 staff · 10 active engagements              | 1 replica · 1 vCPU · 2 GiB RAM (Azure ACA Consumption / 1 RHEL VM: 4 vCPU, 8 GiB RAM total) | 2 vCPU · 4 GiB RAM · 32 GiB SSD (`Standard_B2s`)                                            | 50 GiB (Azure Blob LRS / MinIO)                                     |
| **Production Standard**      | 15–75 staff · 50 active engagements · Client Portal | 2–4 replicas · 1–2 vCPU · 2 GiB RAM each (Multi-AZ / 2+ ESXi hosts)                         | 2–4 vCPU · 8–16 GiB RAM · 128 GiB SSD Zone-Redundant HA (`Standard_D2ds_v4`)                | 250 GiB–1 TiB (Azure Blob ZRS with versioning / Enterprise S3)      |
| **Enterprise / Regulated**   | 75–300+ staff · High scanner ingest · Large PDFs    | 3–6 replicas · 2 vCPU · 4 GiB RAM each + HPA + PDB                                          | 4–8 vCPU · 16–32 GiB RAM · 512 GiB+ SSD Zone-Redundant HA + Geo-Backup (`Standard_D4ds_v4`) | 1–5 TiB+ (Azure Blob GZRS / Multi-site S3 + immutable backup vault) |
| **Optional Local Ollama AI** | On-prem write-up drafting (7B–14B model)            | Dedicated host/pod: 8 vCPU · 16–32 GiB RAM (CPU) **or** 1× NVIDIA L4/A10/RTX 24 GB VRAM GPU | Shared above                                                                                | +20 GiB for GGUF model weights                                      |

---

## 8. Values to collect before you start

Fill in this worksheet before beginning deployment so no values are improvised mid-change:

| Parameter                      | Description                                              | Example (Azure)                                        | Example (On-Prem RHEL / Tanzu)                                    |
| ------------------------------ | -------------------------------------------------------- | ------------------------------------------------------ | ----------------------------------------------------------------- |
| `PUBLIC_ORIGIN`                | Canonical HTTPS URL for browser, cookies & SSO callbacks | `https://dingodocs.contoso.gov.au`                     | `https://dingodocs.corp.internal`                                 |
| `ENVIRONMENT`                  | Logical environment name (`dev`, `test`, `prod`)         | `prod`                                                 | `prod`                                                            |
| `NETWORK_MODE`                 | Azure isolation level (`Restricted` or `Public`)         | `Restricted`                                           | N/A (internal LAN / air-gap)                                      |
| `AZURE_SUBSCRIPTION_ID`        | Target Azure subscription GUID                           | `11111111-...`                                         | N/A                                                               |
| `AZURE_TENANT_ID`              | Microsoft Entra ID tenant GUID                           | `22222222-...`                                         | Optional (hybrid Entra)                                           |
| `RESOURCE_GROUP` / `NAMESPACE` | Deployment boundary container                            | `rg-dingodocs-prod`                                    | `dingodocs`                                                       |
| `REGION`                       | Data residency region                                    | `australiaeast`                                        | Datacentre Site A                                                 |
| `IMAGE_REGISTRY`               | Private container registry host                          | `acrdingoprod.azurecr.io`                              | `harbor.corp.internal/dingodocs`                                  |
| `SIGN_UP_MODE`                 | Account creation policy (`invite` or `closed` for prod)  | `invite`                                               | `closed` (SAML/OIDC only)                                         |
| `SMTP_HOST` / `EMAIL_FROM`     | Outbound transactional mail relay & sender address       | `smtp.azurecomm.net`                                   | `relay.corp.internal`                                             |
| `IDP_CALLBACK_URL`             | Better Auth 1.7 callback URL registered at IdP           | `<PUBLIC_ORIGIN>/api/auth/callback/microsoft-entra-id` | `<PUBLIC_ORIGIN>/api/auth/callback/oidc`                          |
| `CRON_TIMEZONE`                | IANA time zone for daily 02:15 retention jobs            | `Australia/Sydney`                                     | `Australia/Sydney`                                                |
| `SIEM_WORKSPACE` / `SIEM_URL`  | Log Analytics / Sentinel Resource ID or SIEM webhook     | `/subscriptions/.../workspaces/law-sentinel`           | `https://siem.example.gov.au/ingest` (internal addresses allowed) |

---

## 9. Common gotchas before, during, and after deployment

::: warning
**Review these eight items before running your first production deployment.** Every item below has caused real-world cutover delays when skipped.
:::

1. **Placeholder secrets are rejected in production.** Both `BETTER_AUTH_SECRET` and `INTEGRATION_ENCRYPTION_KEY` must be distinct, cryptographically random values of at least 32 bytes (`openssl rand -hex 32`). Reusing sample values causes immediate startup failure when `NODE_ENV=production`.
2. **Better Auth 1.7 callback paths changed.** Register `/api/auth/callback/microsoft-entra-id` (Entra) and `/api/auth/callback/oidc` (or `/api/auth/callback/<OIDC_PROVIDER_ID>`), **not** the legacy `/api/auth/oauth2/callback/...` paths. Entra requires a concrete tenant GUID (`common` is rejected).
3. **Upload body limits default too low on proxies.** Nginx, Contour, Envoy, and Application Gateway often default to 1–32 MiB. DingoDocs defaults `MAX_UPLOAD_BYTES` to `104857600` (100 MiB); set reverse proxy body limits to **`110m` / `110MB`** and proxy read timeouts to **`180s`** for large evidence archives and PDF reports.
4. **Managed PostgreSQL RLS role (`dingodocs_tenant`).** If the connecting DB user lacks `CREATEROLE`, migration `0016` prints a warning and RLS remains inactive (`db.tenant_rls.inactive`). Have a DBA follow [Separate the roles](../deployment.md#separate-the-roles) and confirm `SELECT pg_has_role(current_user, 'dingodocs_tenant', 'SET');` returns `t`.
5. **Azure Blob Storage requires `Storage Blob Delegator` for Managed Identity downloads.** In addition to `Storage Blob Data Contributor`, DingoDocs's User Delegation SAS generator requires `Storage Blob Delegator` on the storage account (provisioned automatically by `deploy/azure/bicep/modules/storage.bicep`).
6. **Corporate PKI uses `SSL_CERT_FILE`.** Every outbound TLS connection (IdPs, S3/MinIO, SMTP, webhooks) is made by the Go binary, which reads `SSL_CERT_FILE`. That file **replaces** the image's system roots, so point it at a full bundle (public roots plus your corporate root and intermediates), not the corporate CA alone. `NODE_EXTRA_CA_CERTS` is still honoured for the Pwned Passwords client and may stay set, but it no longer covers anything else.
7. **RHEL SELinux volume relabelling (`:Z`).** Omitting `:Z` on rootless Podman bind mounts causes `Permission denied` on PostgreSQL and MinIO startup. Never disable SELinux (`setenforce 0`); use the provided Quadlet `:Z` and `:ro,z` flags.
8. **Back up PostgreSQL and object storage together.** A database-only backup leaves broken evidence and report references. Always execute coordinated backups (`backup-azure.sh` or `backup-rhel.sh`) before every upgrade.

---

## 10. Pre-flight checklist

Tick every item before executing deployment:

- [ ] Target platform chosen (Azure ACA, Azure AKS, RHEL Podman, VMware Tanzu, OpenShift, or Docker Compose).
- [ ] All values in Section 8 collected and approved (FQDN, DNS, region/site, IdP, SMTP, SIEM).
- [ ] Required administrative roles activated (Section 4) and workstation CLI versions verified (Section 5).
- [ ] TLS certificate and (for on-prem) corporate CA trust bundle PEM obtained and verified with `openssl x509 -noout -text`.
- [ ] Container image mirrored to private registry (Azure ACR, VMware Harbor, or Quay) or air-gap OCI tarball checksum verified.
- [ ] High-entropy secrets generated (`openssl rand -hex 32`) and stored only in Key Vault, Podman Secrets, or Kubernetes Secrets (never committed to Git).
- [ ] Reverse proxy / WAF body size set to `110 MiB` and read timeout to `180s`.
- [ ] Coordinated backup destination provisioned and tested before onboarding client engagements.
