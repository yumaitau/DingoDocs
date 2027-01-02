# DingoDocs Azure deployment guide

This guide gives platform engineers and cloud security administrators a complete, end-to-end procedure to deploy, harden, verify, upgrade, and operate **DingoDocs** in a customer-owned **Microsoft Azure** subscription. Two production paths are covered in full detail: **Path A: Azure Container Apps (ACA) via modular Bicep** (`deploy/azure/bicep/main.bicep`) and **Path B: Azure Kubernetes Service (AKS) via Helm** (`charts/dingodocs/values-azure-aks.yaml`). Both paths run with **zero static Azure storage or Key Vault keys** using Microsoft Entra Managed Identity / Workload Identity and DingoDocs's native **Azure Blob Storage** provider (`STORAGE_PROVIDER=azure`).

## Document control

| Item       | Value                                                                                                                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Version    | 1.1                                                                                                                                                                                            |
| Date       | 01-01-2027                                                                                                                                                                                     |
| Owner      | DingoDocs cloud platform administrator                                                                                                                                                         |
| Applies to | `deploy/azure/bicep/`, `deploy/azure/deploy-azure.sh`, `deploy/azure/verify-azure.sh`, `deploy/azure/backup-azure.sh`, `charts/dingodocs/values-azure-aks.yaml`, `internal/storage/storage.go` |
| Review     | Every 12 months, or after any Bicep module, Helm chart, Better Auth, or Azure SDK upgrade                                                                                                      |

## Contents

1. [What gets deployed and architecture](#1-what-gets-deployed-and-architecture)
2. [Estimated monthly Azure hosting cost](#2-estimated-monthly-azure-hosting-cost)
3. [Network modes: Public vs Restricted (Private Endpoints)](#3-network-modes-public-vs-restricted-private-endpoints)
4. [Path A: Azure Container Apps (Bicep) deployment](#4-path-a-azure-container-apps-bicep-deployment)
5. [Path B: Azure Kubernetes Service (AKS + Helm) deployment](#5-path-b-azure-kubernetes-service-aks--helm-deployment)
6. [PostgreSQL Flexible Server and Row-Level Security (RLS) DBA setup](#6-postgresql-flexible-server-and-row-level-security-rls-dba-setup)
7. [Native Azure Blob Storage and User Delegation SAS](#7-native-azure-blob-storage-and-user-delegation-sas)
8. [Microsoft Entra ID SSO (OIDC and Per-Organisation SAML 2.0)](#8-microsoft-entra-id-sso-oidc-and-per-organisation-saml-20)
9. [Email delivery, Log Analytics, and Microsoft Sentinel](#9-email-delivery-log-analytics-and-microsoft-sentinel)
10. [Post-deployment verification and exit codes](#10-post-deployment-verification-and-exit-codes)
11. [CI/CD promotion with GitHub OIDC and Azure DevOps](#11-cicd-promotion-with-github-oidc-and-azure-devops)
12. [Upgrades, coordinated backups, and disaster recovery](#12-upgrades-coordinated-backups-and-disaster-recovery)
13. [Complete Bicep, Helm, and environment parameter reference](#13-complete-bicep-helm-and-environment-parameter-reference)
14. [Troubleshooting matrix](#14-troubleshooting-matrix)

---

## 1. What gets deployed and architecture

Every component runs inside the customer's own Microsoft Entra tenant and Azure subscription (default region **`australiaeast`** for Australian data sovereignty). Application data stays in the subscription unless an integration, mail, AI, a lookup, SIEM forwarding, traces or an external identity provider is used. No vendor control plane is required.

| Azure area            | Resources created                                                                                                                                                                                                                                    | Bicep module / Helm template             | Security controls                                                                                                                                                     |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Identity**          | User-Assigned Managed Identity `dingo-<env>-mi`                                                                                                                                                                                                      | `main.bicep` / `serviceaccount.yaml`     | Holds `AcrPull`, `Key Vault Secrets User`, `Storage Blob Data Contributor`, and `Storage Blob Delegator`; zero static cloud credentials                               |
| **Networking**        | VNet `vnet-dingo-<env>` (`10.20.0.0/16`), 4 subnets (`snet-aca-infrastructure`, `snet-postgres-flexible`, `snet-private-endpoints`, `snet-app-gateway`), NSGs, Private DNS Zones (`privatelink.*`)                                                   | `modules/network.bicep`                  | Zero public IPs on PostgreSQL; in `Restricted` mode, public network access disabled on Blob, Key Vault, ACR, and Container Apps                                       |
| **Compute (Path A)**  | Container Apps Environment `cae-dingo-<env>` (VNet-integrated, zone-redundant in `prod`), Container App `ca-dingo-<env>` (`dingodocs serve`, Go binary with the UI embedded), one-shot Migration Job `caj-dingo-<env>-migrate` (`dingodocs migrate`) | `modules/container-apps.bicep`           | HTTPS-only (`allowInsecure: false`), non-root UID `1001`, Key Vault secret references, startup/readiness/liveness probes on `/api/health` & `/api/ready`              |
| **Compute (Path B)**  | AKS Deployment `dingodocs-web` (`2–6` pods via HPA), `initContainer` migration, PDB `minAvailable: 1`, `NetworkPolicy`, `ExternalSecret`                                                                                                             | `charts/dingodocs/values-azure-aks.yaml` | Entra Workload Identity (`azure.workload.identity/use: "true"`), `readOnlyRootFilesystem: true`, `drop: [ALL]`, multi-AZ topology spread                              |
| **Database**          | Azure Database for PostgreSQL Flexible Server 16 (`psql-dingo-<env>-<hash>`), database `dingodocs`                                                                                                                                                   | `modules/postgres.bicep`                 | Delegated private subnet only, `require_secure_transport=on`, `ssl_min_protocol_version=TLSv1.2`, `ZoneRedundant` HA & 35-day geo-backup in `prod`, `pgAudit` enabled |
| **Object Storage**    | Azure Storage Account (`st<prefix><hash>`, StorageV2, ZRS in `prod`), container `dingodocs-evidence`                                                                                                                                                 | `modules/storage.bicep`                  | `allowBlobPublicAccess=false`, `allowSharedKeyAccess=false`, `minimumTlsVersion=TLS1_2`, Blob Versioning + 30-day soft delete, User Delegation SAS                    |
| **Secrets**           | Azure Key Vault (`kv-<prefix>-<env>-<hash>`, Standard)                                                                                                                                                                                               | `modules/keyvault.bicep`                 | Azure RBAC authorization (`enableRbacAuthorization: true`), soft delete 90 days, purge protection enabled, audit logs to Log Analytics                                |
| **Registry**          | Azure Container Registry (`acr<prefix><hash>`)                                                                                                                                                                                                       | `modules/acr.bicep`                      | `adminUserEnabled: false`, `Premium` SKU + Private Endpoint in `Restricted` mode, 30-day untagged retention                                                           |
| **Monitoring & SIEM** | Log Analytics Workspace `law-dingo-<env>` (or existing Sentinel workspace) + workspace-based Application Insights                                                                                                                                    | `modules/monitoring.bicep`               | 90–730 day retention, `DisableLocalAuth: true` on App Insights, diagnostic settings wired from PostgreSQL, Key Vault, Blob, and ACR                                   |

::: landscape
![DingoDocs Azure Reference Solution Architecture: Azure Container Apps with Restricted Private VNet, Private Endpoints, PostgreSQL 16 Flexible Server, and Native Azure Blob Storage](../diagrams/export/dingodocs-azure-aca-architecture.png)
:::

::: landscape
![DingoDocs Azure Enterprise Architecture: Azure Kubernetes Service (AKS) with Microsoft Entra Workload Identity, External Secrets Operator, and Multi-AZ High Availability](../diagrams/export/dingodocs-azure-aks-architecture.png)
:::

---

## 2. Estimated monthly Azure hosting cost

Indicative pay-as-you-go estimates in **`australiaeast`** (USD / AUD approximate; exclude M365 user licences and optional Azure OpenAI token usage). Actual billing depends on storage volume, Log Analytics ingestion, and reserved capacity discounts (1-year or 3-year reservations reduce PostgreSQL and AKS compute by 30–50%).

| Profile                                                 | Compute                                                               | PostgreSQL 16                                                          | Storage, Key Vault & ACR                                          | Edge & Monitoring                                           | Estimated monthly total       |
| ------------------------------------------------------- | --------------------------------------------------------------------- | ---------------------------------------------------------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------- | ----------------------------- |
| **Evaluation / 6-Week Trial (`dev`, `Public`)**         | ACA Consumption (1 replica, 1 vCPU / 2 GiB): ~$55                     | `Standard_B2s` (32 GiB, no HA): ~$50                                   | Blob LRS (50 GiB) + KV Standard + ACR Standard: ~$26              | ACA built-in HTTPS + Log Analytics (30d): ~$15              | **~$145 USD / ~$220 AUD**     |
| **Production Standard (`prod`, ACA `Restricted` + HA)** | ACA Consumption (2 replicas min, 1 vCPU / 2 GiB): ~$115               | `Standard_D2ds_v4` Zone-Redundant HA (128 GiB + 35d geo-backup): ~$340 | Blob ZRS (250 GiB) + KV + ACR Premium + 3 Private Endpoints: ~$95 | Application Gateway WAF v2 + Log Analytics (90d): ~$290     | **~$840 USD / ~$1,280 AUD**   |
| **Enterprise AKS (`prod`, Multi-AZ AKS + HA)**          | AKS Standard control plane + 3× `Standard_D4s_v5` worker nodes: ~$490 | `Standard_D4ds_v4` Zone-Redundant HA (256 GiB + geo-backup): ~$620     | Blob GZRS (500 GiB) + KV + ACR Premium + Private Endpoints: ~$135 | App Gateway WAF v2 / AGC + Monitor + Sentinel ingest: ~$380 | **~$1,625 USD / ~$2,470 AUD** |

---

## 3. Network modes: Public vs Restricted (Private Endpoints)

Choose `networkMode` before deploying. Changing from `Public` to `Restricted` later recreates the Container Apps Environment ingress boundary and switches ACR from `Standard` to `Premium`.

| Aspect                         | `Public` mode (Evaluation / Low-cost)                                          | `Restricted` mode (production, default)                                                                               |
| ------------------------------ | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------- |
| **Container Apps ingress**     | External HTTPS FQDN (`*.australiaeast.azurecontainerapps.io` or custom domain) | Internal VNet-only FQDN; fronted by **Azure Application Gateway + WAF v2** (or Azure Front Door Premium Private Link) |
| **PostgreSQL Flexible Server** | Private VNet delegated subnet only (`publicNetworkAccess: Disabled`)           | Private VNet delegated subnet only (`publicNetworkAccess: Disabled`)                                                  |
| **Azure Blob Storage**         | HTTPS + Managed Identity RBAC (`allowBlobPublicAccess: false`)                 | `publicNetworkAccess: Disabled` + Private Endpoint (`privatelink.blob.core.windows.net`)                              |
| **Azure Key Vault**            | RBAC + Azure Services bypass                                                   | `publicNetworkAccess: Disabled` + Private Endpoint (`privatelink.vaultcore.azure.net`)                                |
| **Azure Container Registry**   | `Standard` SKU, `adminUserEnabled: false`                                      | `Premium` SKU, `publicNetworkAccess: Disabled` + Private Endpoint (`privatelink.azurecr.io`)                          |
| **Browser evidence downloads** | Presigned User Delegation SAS redirects directly to Blob HTTPS                 | Proxy evidence downloads through the app or expose Blob via Private Link / VPN DNS resolution (see Section 7.2)       |

---

## 4. Path A: Azure Container Apps (Bicep) deployment

### 4.1 Step 1: Authenticate and verify subscription

```bash
az login --tenant "<ENTRA_TENANT_GUID>"
az account set --subscription "<AZURE_SUBSCRIPTION_GUID>"
az account show --query "{name:name, id:id, tenantId:tenantId}" -o table
```

Verify Bicep compiles cleanly on your workstation:

```bash
az bicep version
az bicep build --file deploy/azure/bicep/main.bicep --outfile /tmp/dingodocs-check.json
rm -f /tmp/dingodocs-check.json
```

### 4.2 Step 2: Preview changes with `--what-if` (dry run)

`deploy/azure/deploy-azure.sh` generates high-entropy secrets in memory (never echoed to stdout), registers missing Azure resource providers, and runs `az deployment group what-if` before making any changes:

```bash
./deploy/azure/deploy-azure.sh \
  --resource-group rg-dingodocs-prod \
  --location australiaeast \
  --prefix dingo \
  --env prod \
  --network-mode Restricted \
  --image ghcr.io/yumaitau/dingodocs:1.0.0 \
  --public-origin https://dingodocs.example.com \
  --sign-up-mode invite \
  --email-provider smtp \
  --require-email-verification true \
  --smtp-host smtp.azurecomm.net \
  --smtp-port 587 \
  --email-from "DingoDocs <noreply@example.com>" \
  --what-if
```

Review the `what-if` plan carefully. Confirm the region (`australiaeast`), resource group, and `Restricted` Private Endpoint resources match your design.

### 4.3 Step 3: Execute deployment and database migration

Remove `--what-if` to deploy the full stack and automatically trigger the one-shot migration Container App Job (`caj-dingo-prod-migrate`, running `dingodocs migrate`):

```bash
./deploy/azure/deploy-azure.sh \
  --resource-group rg-dingodocs-prod \
  --location australiaeast \
  --prefix dingo \
  --env prod \
  --network-mode Restricted \
  --image ghcr.io/yumaitau/dingodocs:1.0.0 \
  --public-origin https://dingodocs.example.com \
  --sign-up-mode invite \
  --email-provider smtp \
  --require-email-verification true \
  --smtp-host smtp.azurecomm.net \
  --smtp-port 587 \
  --email-from "DingoDocs <noreply@example.com>"
```

::: important
**Importing the image into your private ACR (recommended for `Restricted` mode):** In `Restricted` mode, mirror the pinned DingoDocs release into the newly created Azure Container Registry so Container Apps never depends on external registry egress at scale-out time:

```bash
ACR_NAME="$(az acr list -g rg-dingodocs-prod --query '[0].name' -o tsv)"
az acr import --name "$ACR_NAME" \
  --source ghcr.io/yumaitau/dingodocs:1.0.0 \
  --image dingodocs:1.0.0
```

Then point the app and the migration job at `${ACR_NAME}.azurecr.io/dingodocs:1.0.0`. To change only the image, use `az containerapp update`. You can also run `deploy-azure.sh` again with `--image`. Before every repeat run, set `DINGODOCS_PG_ADMIN_PASSWORD`, `DINGODOCS_BETTER_AUTH_SECRET` and `DINGODOCS_INTEGRATION_ENCRYPTION_KEY` to the current values. New ones would lock out everybody with an authenticator app and make stored integration credentials unreadable. The script stops if they are missing and the resource group already has a Key Vault.
:::

### 4.4 Step 4: Front Restricted ACA with Azure Application Gateway WAF v2

In `Restricted` mode, `cae-dingo-prod` uses an internal load balancer inside `snet-aca-infrastructure`. Connect your corporate **Azure Application Gateway + WAF v2** (placed in `snet-app-gateway`, `10.20.4.0/24`) with the following mandatory settings:

| Application Gateway setting   | Required value                                                                                               | Why                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| **Backend target**            | Internal Container App FQDN (`ca-dingo-prod.<env-domain>`) over HTTPS `443`                                  | End-to-end TLS inside VNet                                                                   |
| **Custom health probe**       | `GET /api/health` (HTTP 200, interval 15s, timeout 5s)                                                       | Liveness probe without touching DB/Blob                                                      |
| **Request timeout**           | `180` seconds                                                                                                | Required for large multi-finding PDF/DOCX report rendering                                   |
| **WAF Max request body size** | `128` MiB (WAF v2 max is 128 MiB / `maxRequestBodySizeInKb: 131072`)                                         | Accommodates DingoDocs's 100 MiB `MAX_UPLOAD_BYTES` + multipart framing                      |
| **WAF policy**                | OWASP CRS 3.2 (`Prevention` mode) with file-upload inspection exclusion for `/api/v1/engagements/*/evidence` | Prevents false-positive SQLi/XSS blocks on pentest PoC evidence and scanner XML/JSON uploads |
| **TLS policy**                | `AppGwSslPolicy20220101S` (TLS 1.2+ / TLS 1.3)                                                               | Enforces strong cipher suites                                                                |

---

## 5. Path B: Azure Kubernetes Service (AKS + Helm) deployment

Use this path when your organisation operates an existing private AKS cluster with **OIDC Issuer** and **Microsoft Entra Workload Identity** enabled.

### 5.1 Step 1: Create Managed Identity and Federated Identity Credential

```bash
RG="rg-dingodocs-prod"
AKS_NAME="aks-platform-prod"
LOCATION="australiaeast"
MI_NAME="dingo-aks-mi"

# 1. Confirm AKS OIDC issuer URL
OIDC_ISSUER="$(az aks show -g "$RG" -n "$AKS_NAME" --query oidcIssuerProfile.issuerUrl -o tsv)"
[[ -n "$OIDC_ISSUER" ]] || { echo "Enable --enable-oidc-issuer --enable-workload-identity on AKS first"; exit 1; }

# 2. Create User-Assigned Managed Identity
az identity create -g "$RG" -n "$MI_NAME" -l "$LOCATION"
MI_CLIENT_ID="$(az identity show -g "$RG" -n "$MI_NAME" --query clientId -o tsv)"
MI_PRINCIPAL_ID="$(az identity show -g "$RG" -n "$MI_NAME" --query principalId -o tsv)"

# 3. Bind federated credential to namespace=dingodocs, serviceaccount=dingodocs
az identity federated-credential create \
  --name dingodocs-aks-fic \
  --identity-name "$MI_NAME" \
  --resource-group "$RG" \
  --issuer "$OIDC_ISSUER" \
  --subject "system:serviceaccount:dingodocs:dingodocs" \
  --audience "api://AzureADTokenExchange"
```

### 5.2 Step 2: Assign least-privilege Azure RBAC roles

Grant `MI_PRINCIPAL_ID` **only** the three scoped roles it requires (never Contributor/Owner):

```bash
STORAGE_ID="$(az storage account show -g "$RG" -n "$STORAGE_ACCT" --query id -o tsv)"
KV_ID="$(az keyvault show -g "$RG" -n "$KV_NAME" --query id -o tsv)"

az role assignment create --assignee-object-id "$MI_PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Data Contributor" --scope "$STORAGE_ID"
az role assignment create --assignee-object-id "$MI_PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
  --role "Storage Blob Delegator" --scope "$STORAGE_ID"
az role assignment create --assignee-object-id "$MI_PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
  --role "Key Vault Secrets User" --scope "$KV_ID"
```

### 5.3 Step 3: Deploy DingoDocs with Helm

1. Ensure External Secrets Operator (ESO) has a `ClusterSecretStore` named `azure-keyvault-store` authenticated via Workload Identity (or create `dingodocs-azure-kv-runtime` manually in namespace `dingodocs` and pass `--set externalSecret.enabled=false`).
2. Enforce PodSecurityStandard `restricted` on the namespace and install the chart:

   ```bash
   kubectl create namespace dingodocs --dry-run=client -o yaml | kubectl apply -f -
   kubectl label namespace dingodocs \
     pod-security.kubernetes.io/enforce=restricted \
     pod-security.kubernetes.io/audit=restricted \
     pod-security.kubernetes.io/warn=restricted --overwrite

   helm upgrade --install dingodocs ./charts/dingodocs \
     --namespace dingodocs \
     -f charts/dingodocs/values-azure-aks.yaml \
     --set image.repository="${ACR_NAME}.azurecr.io/dingodocs" \
     --set image.tag="1.0.0" \
     --set serviceAccount.annotations."azure\.workload\.identity/client-id"="$MI_CLIENT_ID" \
     --set env.APP_URL="https://dingodocs.example.com" \
     --set env.BETTER_AUTH_URL="https://dingodocs.example.com" \
     --set env.TRUSTED_ORIGINS="https://dingodocs.example.com" \
     --set env.AZURE_STORAGE_ACCOUNT="$STORAGE_ACCT" \
     --set ingress.hosts[0].host="dingodocs.example.com" \
     --set ingress.tls[0].hosts[0]="dingodocs.example.com" \
     --wait --timeout 5m
   ```

3. Verify the migration `initContainer` completed and both replicas are Ready:

   ```bash
   kubectl -n dingodocs get pods,hpa,pdb,networkpolicy,ingress
   kubectl -n dingodocs logs -l app.kubernetes.io/component=web -c migration --tail=50
   ```

---

## 6. PostgreSQL Flexible Server and Row-Level Security (RLS) DBA setup

DingoDocs isolates multi-tenant organisation data with **PostgreSQL Row-Level Security** in addition to application-level tenant predicates. Inside every `db.WithTenant()` transaction, DingoDocs executes `SET LOCAL ROLE dingodocs_tenant` and sets `app.organisation_id`.

On Azure Database for PostgreSQL Flexible Server, the server administrator (`azure_pg_admin`) holds `CREATEROLE`, so migration `0016` creates `dingodocs_tenant` automatically if the migration runs as the server administrator. For **strict least privilege in production**, use separate roles: `dingodocs_migrator` owns the tables and migrates, `dingodocs_app` runs the application.

Follow [Separate the roles](../deployment.md#separate-the-roles) from a jump host in the VNet, with the server administrator's connection as `ADMIN_URL`. The steps run `deploy/postgres/separate-roles.sql` before and after the migration. Stop the application first (`minReplicas=0`, or scale the AKS deployment to 0). The administrator must be allowed to create a role with `BYPASSRLS`. Check this first:

```sql
-- rolbypassrls must be 't' on PostgreSQL 16 and later:
SELECT current_user, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user;
```

If it is not, read [Managed PostgreSQL](../deployment.md#managed-postgresql) and keep one role for both tasks.

The templates hand one connection, the Key Vault secret `dingodocs-database-url`, to the application and to the migration. Before you change it to `dingodocs_app`, give the migration its own connection. Otherwise the next upgrade stops with `permission denied`.

- **Container Apps:** add a second Key Vault secret with the connection of `dingodocs_migrator`. In `deploy/azure/bicep/modules/container-apps.bicep`, add it to the `secrets` of the migration job and to its `env` as `MIGRATION_DATABASE_URL`.
- **AKS:** add `MIGRATION_DATABASE_URL` to `externalSecret.data` in `values-azure-aks.yaml`. The chart gives the same secret to the `initContainer` and to the web container, so the web pods can read this connection too. They do not use it.

Then change `dingodocs-database-url` to `dingodocs_app` (with `?sslmode=require`), start the application again, and verify:

```sql
-- Connect as dingodocs_app (must return 't', 't' and 'f' on PostgreSQL 16+):
SELECT pg_has_role(current_user, 'dingodocs_tenant', 'SET') AS rls_active,
       (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user) AS bypass_rls,
       has_table_privilege(current_user, 'audit_events', 'UPDATE, DELETE, TRUNCATE') AS can_change_audit_log;
```

Confirm `db.tenant_rls.inactive` does **not** appear in Log Analytics (`ContainerAppConsoleLogs_CL` or `ContainerLogV2`).

---

## 7. Native Azure Blob Storage and User Delegation SAS

DingoDocs includes a native Azure Blob Storage provider (`internal/storage/storage.go`) activated by setting `STORAGE_PROVIDER=azure` (or `azure-blob`).

### 7.1 Authentication precedence

1. **`AZURE_STORAGE_CONNECTION_STRING`**: Used only for local Azurite testing or legacy shared-key hosts. **Disabled in production Bicep** (`allowSharedKeyAccess: false`).
2. **`AZURE_STORAGE_ACCOUNT` + `AZURE_STORAGE_ACCOUNT_KEY`**: Explicit SharedKey credential. Not recommended for production.
3. **`AZURE_STORAGE_ACCOUNT` + `DefaultAzureCredential` (Recommended)**: Uses Azure Container Apps User-Assigned Managed Identity (`AZURE_CLIENT_ID`) or AKS Entra Workload Identity automatically. Zero static keys ever exist.

### 7.2 Security invariants of Azure Blob downloads and disposal

- **User Delegation SAS:** When generating time-limited evidence or report download links, DingoDocs requests a short-lived User Delegation Key from Azure Storage via Managed Identity and signs a read-only (`sp=r`), HTTPS-only (`spr=https`) SAS token clamped between **30 and 900 seconds**.
- **Anti-XSS header enforcement:** Every SAS URL sets `rscd` (`Content-Disposition: attachment` with RFC 5987 UTF-8 filename encoding) and `rsct` (`Content-Type`). Only passive image types (`image/png`, `image/jpeg`, `image/gif`, `image/webp`) keep their stored MIME type; **PDF, HTML, SVG, and XML are forced to `application/octet-stream`** so uploaded pentest evidence can never execute script on the `blob.core.windows.net` origin.
- **Deletion of every stored version (`destroy()`):** When evidence retention expires or an administrator permanently deletes evidence, DingoDocs enumerates every blob version and snapshot for that exact key (`includeVersions: true, includeSnapshots: true`) and purges each one before verifying zero versions remain. With the supplied Bicep templates, deleted versions stay recoverable through soft delete for 30 days.

---

## 8. Microsoft Entra ID SSO (OIDC and Per-Organisation SAML 2.0)

### 8.1 Platform-wide Microsoft Entra ID (OIDC with PKCE)

1. In the **Microsoft Entra admin centre**, open **App registrations → New registration**:
   - **Name:** `DingoDocs (<environment>)`
   - **Supported account types:** _Accounts in this organizational directory only (Single tenant)_
   - **Redirect URI (Web):** `https://<PUBLIC_ORIGIN>/api/auth/callback/microsoft-entra-id`
2. Under **Certificates & secrets**, create a client secret (record expiry in your rotation calendar; see Admin SOP-02) and store it in Azure Key Vault (`dingodocs-entra-client-secret`).
3. Under **Token configuration**, ensure `email`, `family_name`, `given_name`, and `upn` claims are available.
4. Set `ENTRA_TENANT_ID` (concrete tenant GUID), `ENTRA_CLIENT_ID`, and `ENTRA_CLIENT_SECRET` (Key Vault reference).
5. Enforce **Conditional Access** (require MFA and compliant/managed devices) on the corresponding Enterprise Application.

### 8.2 Per-Organisation SAML 2.0 (for multi-agency or client SSO)

Each organisation in DingoDocs can independently configure SAML 2.0 under **Settings → Security & SSO** without restarting containers:

| SAML field               | Value                                                                                 |
| ------------------------ | ------------------------------------------------------------------------------------- |
| **ACS (Reply) URL**      | `https://<PUBLIC_ORIGIN>/api/auth/saml2/callback/<org-slug>`                          |
| **Entity ID (Audience)** | `https://<PUBLIC_ORIGIN>/api/auth/saml2/metadata/<org-slug>`                          |
| **NameID format**        | `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`                              |
| **Signing**              | Signed SAML assertions required; IdP X.509 certificate stored encrypted in PostgreSQL |

---

## 9. Email delivery, Log Analytics, and Microsoft Sentinel

### 9.1 Transactional email via Azure Communication Services (ACS)

1. Provision an **Azure Communication Services** resource and **Email Communication Service** with a verified custom domain (SPF, DKIM, and DMARC configured).
2. Create an Entra App Registration assigned the **Communication and Email Service Owner** (or custom SMTP Send) role on the ACS resource and configure SMTP authentication (`smtp.azurecomm.net`, port `587`, `SMTP_SECURE=false` for STARTTLS).
3. Store the ACS SMTP credential in Key Vault (`dingodocs-smtp-password`) and configure `EMAIL_PROVIDER=smtp`, `SMTP_HOST=smtp.azurecomm.net`, `SMTP_PORT=587`, and `EMAIL_FROM="DingoDocs <noreply@yourdomain.com>"`.

### 9.2 Wiring logs into Microsoft Sentinel

Pass your agency's existing Sentinel Log Analytics Workspace Resource ID to `existingLogAnalyticsWorkspaceId` in `main.bicep`. Bicep automatically binds diagnostic settings from Container Apps, PostgreSQL Flexible Server, Key Vault, Storage Blob Services, and ACR to that workspace.

Verify ingestion in Microsoft Sentinel / Log Analytics with these KQL queries. They show application logs and Key Vault access, not DingoDocs audit events. Those are in the `audit_events` table and need their own export (SOP-10):

```kql
// 1. Confirm DingoDocs application logs and zero RLS warnings
ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(24h)
| where ContainerAppName_s startswith "ca-dingo-"
| extend parsed = parse_json(Log_s)
| where parsed.event in ("readiness.failed", "db.tenant_rls.inactive", "job.failed", "email.authentication.sent")
| project TimeGenerated, Level = tostring(parsed.level), Event = tostring(parsed.event), Log_s
| order by TimeGenerated desc

// 2. Audit Azure Key Vault secret reads by DingoDocs Managed Identity
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.KEYVAULT" and OperationName == "SecretGet"
| summarize Reads = count() by bin(TimeGenerated, 1h), CallerIPAddress, identity_claim_oid_g, ResultSignature
| order by TimeGenerated desc
```

---

## 10. Post-deployment verification and exit codes

Run the automated verifier after every initial deployment and upgrade:

```bash
./deploy/azure/verify-azure.sh \
  --resource-group rg-dingodocs-prod \
  --app-name ca-dingo-prod \
  --url https://dingodocs.example.com
```

### Verification checks performed

| Check                            | Expected state                                                                   | Exit behaviour             |
| -------------------------------- | -------------------------------------------------------------------------------- | -------------------------- |
| Container App provisioning state | `Succeeded`                                                                      | Fails (`exit 1`) otherwise |
| HTTPS-only ingress               | `allowInsecure=false`                                                            | Fails otherwise            |
| Storage Account public access    | `allowBlobPublicAccess=false`                                                    | Fails otherwise            |
| Storage Account static keys      | `allowSharedKeyAccess=false` (Managed Identity only)                             | Fails otherwise            |
| Storage Account TLS & Versioning | `minimumTlsVersion=TLS1_2` & `isVersioningEnabled=true`                          | Fails otherwise            |
| Key Vault governance             | `enableRbacAuthorization=true` & `enablePurgeProtection=true`                    | Fails otherwise            |
| PostgreSQL network isolation     | `publicNetworkAccess=Disabled`                                                   | Fails otherwise            |
| Liveness (`GET /api/health`)     | HTTP `200`                                                                       | Fails otherwise            |
| Readiness (`GET /api/ready`)     | HTTP `200` with `{"status":"ready","database":"ok","storage":"ok","jobs":{...}}` | Fails otherwise            |

**Exit codes:** `0` = all checks passed; `1` = one or more security or readiness checks failed; `2` = missing/invalid CLI flags.

---

## 11. CI/CD promotion with GitHub OIDC and Azure DevOps

Never store long-lived Azure service principal secrets in CI. Use **Workload Identity Federation (OIDC)**:

### 11.1 GitHub Actions (OIDC)

1. Create a deployment Managed Identity (`dingo-ci-deploy-mi`) with `Contributor` on `rg-dingodocs-prod` and `AcrPush` on your ACR.
2. Add a federated identity credential trusting `repo:<org>/<repo>:environment:production`.
3. Workflow sequence:
   - `az login` via `azure/login@v2` (OIDC, no client secret)
   - `az acr import` (or build & push immutable digest tag)
   - `az deployment group what-if` → manual approval gate → `az deployment group create`
   - Start `caj-dingo-prod-migrate` and wait for `Succeeded`
   - Run `./deploy/azure/verify-azure.sh` (fails pipeline if any check fails)

### 11.2 Azure DevOps Pipelines

Create an **Azure Resource Manager service connection using Workload Identity Federation** scoped to `rg-dingodocs-prod`. Invoke `deploy/azure/deploy-azure.sh` in an `AzureCLI@2` task with `addSpnToEnvironment: true` and gate the production stage behind an Azure DevOps Environment approval check. Before every repeat run, set `DINGODOCS_PG_ADMIN_PASSWORD`, `DINGODOCS_BETTER_AUTH_SECRET` and `DINGODOCS_INTEGRATION_ENCRYPTION_KEY` to the current values. New ones would lock out everybody with an authenticator app and make stored integration credentials unreadable. The script stops if they are missing and the resource group already has a Key Vault. Keep them as secret pipeline variables.

---

## 12. Upgrades, coordinated backups, and disaster recovery

### 12.1 Coordinated backup before every upgrade

Run `deploy/azure/backup-azure.sh` from a private VNet runner/bastion before any image or schema upgrade:

```bash
export DATABASE_URL="postgres://dingodocs_admin:<pass>@psql-dingo-prod-xxxx.postgres.database.azure.com:5432/dingodocs?sslmode=require"
export AZURE_STORAGE_ACCOUNT="stdingoxxxxxx"
export AZURE_STORAGE_CONTAINER="dingodocs-evidence"

./deploy/azure/backup-azure.sh ./backups/pre-upgrade-v1.1.0
```

This creates a verified bundle containing `dingodocs.dump` (`pg_dump -Fc`), `blob-manifest.json` (every blob + `versionId` + ETag), and `SHA256SUMS.txt`. In parallel, Azure PostgreSQL Flexible Server maintains continuous 35-day PITR + geo-redundant backups and Azure Storage maintains Blob Versioning + 30-day soft delete.

### 12.2 Upgrade procedure

1. Execute the coordinated backup above and record the currently running container image digest.
2. Import the new release image into your private ACR (`az acr import`).
3. Stage and verify the upgrade in `rg-dingodocs-test` first.
4. For **ACA**: update `containerImage` in Bicep/CLI, execute `caj-dingo-prod-migrate` and verify exit `Succeeded`, then let the new Container App revision pass `/api/ready` probes before shifting 100% traffic.
5. For **AKS**: run `helm upgrade dingodocs ./charts/dingodocs -f values-azure-aks.yaml --set image.tag=<new-tag> --wait`; the `initContainer` applies forward migrations before pods enter the Service endpoints.
6. Run `verify-azure.sh` and spot-check login, evidence download (User Delegation SAS), and report PDF export.

### 12.3 Rollback

- **No schema-breaking migration:** Re-activate the previous ACA revision (`az containerapp revision activate`) or run `helm rollback dingodocs <rev> -n dingodocs`.
- **Irreversible schema migration:** Stop app ingress (`minReplicas=0`), restore PostgreSQL via Azure PITR or `pg_restore` from the coordinated pre-upgrade dump, restore any deleted blob versions from `blob-manifest.json`, redeploy the prior image tag, and verify `/api/ready`.

---

## 13. Complete Bicep, Helm, and environment parameter reference

### 13.1 `deploy/azure/bicep/main.bicep` parameters

| Parameter                                               | Type                       | Default                            | Description                                                             |
| ------------------------------------------------------- | -------------------------- | ---------------------------------- | ----------------------------------------------------------------------- |
| `namePrefix`                                            | `string` (3–10 chars)      | `dingo`                            | Lowercase prefix for derived Azure resource names                       |
| `environment`                                           | `dev`, `test`, `prod`      | `prod`                             | Drives HA defaults, retention, and resource naming                      |
| `location`                                              | `string`                   | `resourceGroup().location`         | Azure region (recommended: `australiaeast`)                             |
| `networkMode`                                           | `Public` / `Restricted`    | `Restricted`                       | Enables Private Endpoints, internal ACA ingress, and Premium ACR        |
| `enableHighAvailability`                                | `bool`                     | `true` in `prod`                   | Zone-redundant PostgreSQL HA, geo-backup, Blob ZRS, ACA `minReplicas=2` |
| `containerImage`                                        | `string`                   | `ghcr.io/yumaitau/dingodocs:1.0.0` | OCI image reference (use ACR digest in production)                      |
| `publicOrigin`                                          | `string`                   | `""`                               | Canonical HTTPS URL (`APP_URL`, `BETTER_AUTH_URL`, `TRUSTED_ORIGINS`)   |
| `signUpMode`                                            | `open`, `invite`, `closed` | `invite`                           | Controls self-registration (`invite` or `closed` for production)        |
| `requireEmailVerification`                              | `bool`                     | `true`                             | Require verified email before first password sign-in                    |
| `postgresSkuName`                                       | `string`                   | `Standard_D2ds_v4` (`prod`)        | PostgreSQL Flexible Server compute SKU                                  |
| `postgresStorageSizeGb`                                 | `int`                      | `128` (`prod`)                     | Initial PostgreSQL storage GiB (auto-grow enabled)                      |
| `postgresBackupRetentionDays`                           | `int` (7–35)               | `35` (`prod`)                      | Automated PostgreSQL backup retention                                   |
| `logRetentionDays`                                      | `int` (30–730)             | `90` (`prod`)                      | Log Analytics workspace retention                                       |
| `existingLogAnalyticsWorkspaceId`                       | `string`                   | `""`                               | Optional existing Microsoft Sentinel workspace Resource ID              |
| `entraTenantId` / `entraClientId` / `entraClientSecret` | `string` / `@secure`       | `""`                               | Optional Microsoft Entra ID OIDC SSO configuration                      |
| `emailProvider` / `smtpHost` / `smtpPort` / `emailFrom` | `string`                   | `smtp` / `587`                     | Outbound transactional email configuration                              |
| `siemWebhookUrl`                                        | `string`                   | `""`                               | Optional HTTPS SIEM audit event sink                                    |
| `betterAuthPreviousSecret`                              | `@secure`                  | `""`                               | Second sign-in secret, only while it is being changed (SOP-02)          |
| `sessionIdleMinutes` / `sessionAbsoluteHours`           | `string`                   | `""`                               | Optional session limits; empty keeps the installation's own             |

### 13.2 Azure-specific DingoDocs environment variables

| Variable                                                      | Required?           | Example                                       | Description                                                                                                      |
| ------------------------------------------------------------- | ------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `STORAGE_PROVIDER`                                            | Yes                 | `azure`                                       | Activates `AzureBlobStorageProvider` (`azure` or `azure-blob`)                                                   |
| `AZURE_STORAGE_ACCOUNT`                                       | Yes (MI mode)       | `stdingoxxxxxx`                               | Storage account name used with `DefaultAzureCredential`                                                          |
| `AZURE_STORAGE_CONTAINER`                                     | Yes                 | `dingodocs-evidence`                          | Private Blob container holding evidence and rendered reports                                                     |
| `AZURE_CLIENT_ID`                                             | ACA UAMI only       | `<uami-client-id>`                            | Selects the User-Assigned Managed Identity for `DefaultAzureCredential` (auto-injected on AKS Workload Identity) |
| `AZURE_STORAGE_ENDPOINT`                                      | Sovereign / Azurite | `https://stdingo.blob.core.usgovcloudapi.net` | Optional custom Blob endpoint override                                                                           |
| `AZURE_STORAGE_CONNECTION_STRING`                             | Dev / Azurite only  | `UseDevelopmentStorage=true`                  | Shared-key connection string (avoid in production Azure)                                                         |
| `ENTRA_TENANT_ID` / `ENTRA_CLIENT_ID` / `ENTRA_CLIENT_SECRET` | Optional            | `<guid>`                                      | Enables native Microsoft Entra ID OIDC with PKCE                                                                 |
| `APPLICATIONINSIGHTS_CONNECTION_STRING`                       | Optional            | `InstrumentationKey=...`                      | Azure Monitor / Application Insights telemetry                                                                   |

---

## 14. Troubleshooting matrix

| Symptom                                                           | Likely root cause                                                                                                                   | Resolution                                                                                                                        |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `/api/ready` returns HTTP `503`                                   | PostgreSQL TLS/DNS unreachable, Blob container missing, or Managed Identity missing `Storage Blob Data Contributor`                 | Inspect Container App / pod logs for `readiness.failed`; verify Private DNS links and RBAC assignments (`verify-azure.sh`)        |
| Evidence download returns `403 AuthorizationPermissionMismatch`   | Managed Identity has `Storage Blob Data Contributor` but is missing **`Storage Blob Delegator`** needed to sign User Delegation SAS | Assign built-in role `Storage Blob Delegator` on the Storage Account to `dingo-prod-mi` and wait 2–5 minutes for RBAC propagation |
| Logs show `db.tenant_rls.inactive`                                | Application PostgreSQL user is not a member of `dingodocs_tenant` or lacks `SET` privilege on PostgreSQL 16                         | Follow Section 6 and restart app replicas                                                                                         |
| Entra ID login fails with `AADSTS50011: reply URL does not match` | Legacy Better Auth 1.6 callback URL (`/api/auth/oauth2/callback/...`) registered instead of 1.7 path                                | Update Entra App Registration Redirect URI to `https://<PUBLIC_ORIGIN>/api/auth/callback/microsoft-entra-id`                      |
| Evidence upload > 32 MiB fails with HTTP `413`                    | Application Gateway WAF or Ingress `proxy-body-size` below 110 MiB                                                                  | Increase WAF `maxRequestBodySizeInKb` to `131072` (128 MiB) or Ingress `proxy-body-size: 110m`                                    |
| Report PDF generation returns HTTP `504`                          | Proxy read timeout left at default 30–60s                                                                                           | Set Application Gateway backend timeout / Ingress `proxy-read-timeout` to `180` seconds                                           |
| Container App fails to pull image in `Restricted` mode            | Image still references public `ghcr.io` without egress, or UAMI lacks `AcrPull`                                                     | Import image into private ACR (`az acr import`) and confirm `AcrPull` RBAC + ACR Private Endpoint DNS resolution                  |
| Migration job fails with `SSL connection is required`             | `DATABASE_URL` omits `?sslmode=require`                                                                                             | Ensure Key Vault secret `dingodocs-database-url` ends with `?sslmode=require`                                                     |
