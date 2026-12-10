# DingoDocs Deployment Packages

Production-ready infrastructure templates, overlays, and operational scripts for hosting **DingoDocs** in **Microsoft Azure** and **On-Premises / Air-Gapped** environments.

| Target platform | Location | Highlights |
|---|---|---|
| **Azure Container Apps (ACA)** | [`deploy/azure/`](azure/README.md) | Modular Bicep, Private Endpoints (`Restricted` mode), PostgreSQL 16 Flexible Server, native Azure Blob Storage via Managed Identity (zero static keys), Key Vault RBAC, ACR, Log Analytics / Sentinel |
| **Azure Kubernetes Service (AKS)** | [`charts/dingodocs/values-azure-aks.yaml`](../charts/dingodocs/values-azure-aks.yaml) | Helm chart + Entra Workload Identity, External Secrets (Azure Key Vault), native Azure Blob Storage, multi-AZ topology spread, HPA, NetworkPolicy |
| **On-Prem RHEL 9/10 (Podman)** | [`deploy/on-prem/rhel-podman/`](on-prem/rhel-podman/README.md) | Rootless Podman + systemd Quadlets, SELinux enforcing (`:Z`), `podman secret`, RHEL system CA trust, Caddy TLS, optional air-gapped Ollama AI |
| **On-Prem VMware Tanzu (TKG / vSphere)** | [`deploy/on-prem/vmware-tanzu/`](on-prem/vmware-tanzu/README.md) + [`values-onprem-tanzu.yaml`](../charts/dingodocs/values-onprem-tanzu.yaml) | Harbor private registry + `skopeo` air-gap bundle, Project Contour `HTTPProxy`, Antrea `NetworkPolicy`, cert-manager internal CA, PodSecurityStandard `restricted` |
| **On-Prem Red Hat OpenShift (OCP)** | [`charts/dingodocs/values-onprem-rhel-openshift.yaml`](../charts/dingodocs/values-onprem-rhel-openshift.yaml) | `restricted-v2` SCC compatible (arbitrary UID), Quay registry, injected cluster CA bundle |
| **On-Prem Linux (Docker Compose)** | [`deploy/on-prem/docker-compose/`](on-prem/docker-compose/compose.yaml) | Hardened single-host Docker Compose + Caddy automatic TLS, read-only app rootfs, internal network isolation |

## Branded Manuals (PDF, Word & Markdown)

- **Deployment Prerequisites & Pre-Flight:** [`docs/admin/deployment-prerequisites.md`](../docs/admin/deployment-prerequisites.md) (`docs/DingoDocs-Deployment-Prerequisites.pdf` / `.docx`)
- **Azure Deployment Guide:** [`docs/admin/azure-deployment-guide.md`](../docs/admin/azure-deployment-guide.md) (`docs/DingoDocs-Azure-Deployment-Guide.pdf` / `.docx`)
- **On-Premises & Air-Gapped Deployment Guide:** [`docs/admin/on-prem-deployment-guide.md`](../docs/admin/on-prem-deployment-guide.md) (`docs/DingoDocs-On-Prem-Deployment-Guide.pdf` / `.docx`)
- **Administrator SOPs:** [`docs/admin/admin-sops.md`](../docs/admin/admin-sops.md) (`docs/DingoDocs-Admin-SOPs.pdf` / `.docx`)
