# DingoDocs on VMware Tanzu (TKG / vSphere with Tanzu / TAP)

Enterprise Kubernetes on-premises deployment tailored for **VMware Tanzu Kubernetes Grid (TKG)** and **vSphere with Tanzu**, supporting private **Harbor** registries, **Project Contour `HTTPProxy`**, **Antrea `NetworkPolicy`**, **cert-manager** corporate PKI certificates, **PodSecurityStandard `restricted`**, and air-gapped image relocation via `skopeo`.

## Contents

- [`charts/dingodocs/values-onprem-tanzu.yaml`](../../../charts/dingodocs/values-onprem-tanzu.yaml) — Helm values overlay for Tanzu + Harbor + corporate CA + NetworkPolicy
- `httpproxy.yaml` — Project Contour `HTTPProxy` with TLS 1.2+, 180s PDF timeout, WebSockets, and HSTS headers
- `clusterissuer-internal-ca.yaml` — cert-manager internal corporate CA `ClusterIssuer` and `Certificate`
- `airgap-bundle.sh` — Mirrors or exports/imports OCI archives into VMware Harbor with SHA-256 verification
- `deploy-tanzu.sh` — Enforces PSS `restricted`, mounts corporate CA ConfigMap, installs Helm chart, applies `HTTPProxy`
- `verify-tanzu.sh` — Verifies PSS, replicas, Contour `HTTPProxy`, `NetworkPolicy`, and `/api/ready`

## Full Documentation

See [`docs/admin/on-prem-deployment-guide.md`](../../../docs/admin/on-prem-deployment-guide.md) (or `docs/DingoDocs-On-Prem-Deployment-Guide.pdf` and `.docx`).
