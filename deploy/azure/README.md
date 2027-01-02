# DingoDocs on Microsoft Azure

Production deployment assets for hosting **DingoDocs** inside a customer-owned Microsoft Azure subscription with zero static cloud credentials.

## Contents

- `bicep/main.bicep` and `bicep/modules/` — Modular Bicep templates deploying:
  - Dedicated Virtual Network (`10.20.0.0/16`) with delegated subnets for Azure Container Apps and PostgreSQL Flexible Server, Private Endpoints subnet, Application Gateway subnet, NSGs, and `privatelink.*` Private DNS Zones
  - Azure Container Apps (ACA) Environment + one-shot Migration Job (`dingodocs migrate`) + DingoDocs Container App (`dingodocs serve`, single Go binary with the SPA embedded)
  - Azure Database for PostgreSQL Flexible Server (PostgreSQL 16, Private VNet, TLS 1.2+, Zone-Redundant HA in `prod`)
  - Azure Storage Account (Blob Storage with `STORAGE_PROVIDER=azure`, `allowBlobPublicAccess=false`, `allowSharedKeyAccess=false`, Blob Versioning, 30-day soft delete, User Delegation SAS via Managed Identity)
  - Azure Key Vault (RBAC authorization, purge protection, 90-day soft delete)
  - Azure Container Registry (ACR, `adminUserEnabled=false`, `AcrPull` via Managed Identity)
  - Log Analytics Workspace (or existing Microsoft Sentinel workspace) + Application Insights
- `deploy-azure.sh`: deployment runner (`--what-if` dry run supported). Before every repeat run, set `DINGODOCS_PG_ADMIN_PASSWORD`, `DINGODOCS_BETTER_AUTH_SECRET` and `DINGODOCS_INTEGRATION_ENCRYPTION_KEY` to the current values. New ones would lock out everybody with an authenticator app and make stored integration credentials unreadable. The script stops if they are missing and the resource group already has a Key Vault. Optional: `DINGODOCS_BETTER_AUTH_PREVIOUS_SECRET` while the sign-in secret is being changed ([SOP-02](../../docs/admin/admin-sops.md#changing-the-sign-in-secret)), and `--session-idle-minutes` / `--session-absolute-hours`. A repeat run without them removes those settings from the app.
- `verify-azure.sh` — Post-deployment security & readiness verification script
- `backup-azure.sh` — Coordinated PostgreSQL dump + Azure Blob manifest backup script
- For **Azure Kubernetes Service (AKS)**, see [`charts/dingodocs/values-azure-aks.yaml`](../../charts/dingodocs/values-azure-aks.yaml).

## Full Documentation

See [`docs/admin/azure-deployment-guide.md`](../../docs/admin/azure-deployment-guide.md) (or the branded PDF/Word editions in `docs/DingoDocs-Azure-Deployment-Guide.pdf` and `.docx`).
