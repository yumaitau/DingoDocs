# DingoDocs administrator standard operating procedures (SOPs)

This manual contains twelve repeatable **Standard Operating Procedures (SOPs)** for platform and security administrators operating **DingoDocs** in production on **Microsoft Azure** (Container Apps / AKS) and **On-Premises / Air-Gapped** infrastructure (RHEL 9/10 Rootless Podman, VMware Tanzu, Red Hat OpenShift, and Docker Compose). Every SOP defines its trigger, required roles, preconditions, step-by-step commands, verification criteria, and rollback path.

## Document control

| Item       | Value                                                                                                   |
| ---------- | ------------------------------------------------------------------------------------------------------- |
| Version    | 1.1                                                                                                     |
| Date       | 01-01-2027                                                                                              |
| Owner      | DingoDocs platform administrator                                                                        |
| Applies to | DingoDocs v1.0+ across Azure (`deploy/azure/`, `charts/dingodocs/`) and On-Premises (`deploy/on-prem/`) |
| Review     | Quarterly (SOP-05 DR drill, SOP-02 key review) and annually for full manual                             |

## Contents

1. [SOP-01: First-boot platform bootstrap and locking self-registration](#1-sop-01-first-boot-platform-bootstrap-and-locking-self-registration)
2. [SOP-02: Secret and encryption key rotation](#2-sop-02-secret-and-encryption-key-rotation)
3. [SOP-03: Enabling and verifying PostgreSQL Row-Level Security (RLS)](#3-sop-03-enabling-and-verifying-postgresql-row-level-security-rls)
4. [SOP-04: Configuring Microsoft Entra ID OIDC and Per-Organisation SAML 2.0](#4-sop-04-configuring-microsoft-entra-id-oidc-and-per-organisation-saml-20)
5. [SOP-05: Coordinated PostgreSQL + Object Storage backup and quarterly DR restore drill](#5-sop-05-coordinated-postgresql--object-storage-backup-and-quarterly-dr-restore-drill)
6. [SOP-06: Controlled application and database schema upgrade with rollback](#6-sop-06-controlled-application-and-database-schema-upgrade-with-rollback)
7. [SOP-07: Air-gapped image release and CVE patch import](#7-sop-07-air-gapped-image-release-and-cve-patch-import)
8. [SOP-08: Background job dispatcher health, lane tuning, and dead-letter triage](#8-sop-08-background-job-dispatcher-health-lane-tuning-and-dead-letter-triage)
9. [SOP-09: Evidence retention, legal hold, and deletion of every stored version](#9-sop-09-evidence-retention-legal-hold-and-deletion-of-every-stored-version)
10. [SOP-10: Audit log verification, SIEM/Sentinel forwarding, and forensics](#10-sop-10-audit-log-verification-siemsentinel-forwarding-and-forensics)
11. [SOP-11: TLS certificate and corporate PKI CA bundle rotation](#11-sop-11-tls-certificate-and-corporate-pki-ca-bundle-rotation)
12. [SOP-12: Scaling, capacity monitoring, and PostgreSQL maintenance](#12-sop-12-scaling-capacity-monitoring-and-postgresql-maintenance)

---

## 1. SOP-01: First-boot platform bootstrap and locking self-registration

- **Trigger:** Immediately after a fresh deployment passes `verify-azure.sh`, `verify-rhel.sh`, or `verify-tanzu.sh`.
- **Roles required:** Platform administrator + initial organisation owner.
- **Preconditions:** `/api/ready` returns HTTP `200` (`database: ok`, `storage: ok`).

### Procedure

1. Temporarily ensure `SIGN_UP_MODE=open` (or pre-configured Entra/OIDC SSO) only during the 15-minute bootstrap window.
2. Register **two** separate platform administrator accounts (for break-glass redundancy and separation of duties during peer review/QA) and enrol **TOTP MFA** on both immediately.
3. Capture both platform administrator user UUIDs from PostgreSQL (`SELECT id, email FROM users;`) and add them comma-separated to `BETTER_AUTH_ADMIN_USER_IDS`.
4. Have each administrator create or join an organisation so both hold an active organisation membership (in-app notifications are delivered to active organisation memberships; email alerts also require SMTP/SES).
5. Lock account creation by setting **`SIGN_UP_MODE=invite`** (for mixed internal + invited client portal users) or **`SIGN_UP_MODE=closed`** (for SSO/SCIM-only enclaves) and confirm `REQUIRE_EMAIL_VERIFICATION=true` (when SMTP is active).
6. Restart / roll out the updated configuration so all pods load the locked `SIGN_UP_MODE`.

### Verification

- Unauthenticated sign-up via `/sign-up` with a non-invited email is refused.
- A signed-in non-administrator account without an active organisation membership cannot create a new organisation on `/onboarding` once `SIGN_UP_MODE=invite` or `closed` is active.
- Both administrators can sign in with MFA, access organisation settings, and receive oversight alerts (in-app and by email when SMTP/SES is configured) whenever the other platform administrator performs a state-changing or impersonation action.

---

## 2. SOP-02: Secret and encryption key rotation

- **Trigger:** Scheduled 180-day rotation, staff departure, or suspected credential exposure. `BETTER_AUTH_SECRET` and `INTEGRATION_ENCRYPTION_KEY` are exceptions: change them only after a suspected exposure.
- **Roles required:** Azure Key Vault Secrets Officer / RHEL `dingodocs` admin / Kubernetes cluster admin + PostgreSQL DBA.

### Impact matrix by secret

| Secret                                       | Rotation impact                                                                                                                                                                                                           | Coordinated action required                                                                                                                                             |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BETTER_AUTH_SECRET`                         | **Ends all browser sessions and makes every stored authenticator secret and backup code unreadable. Everybody who signs in with an authenticator app is locked out, administrators included. Only a passkey still works** | **Do not rotate on a schedule.** After a suspected exposure, follow [Changing the sign-in secret](#changing-the-sign-in-secret)                                         |
| `DATABASE_URL` password                      | Brief connection reset unless dual-user or staggered                                                                                                                                                                      | Create new password on DB user, update secret store, trigger rolling restart, confirm `/api/ready`                                                                      |
| `ENTRA_CLIENT_SECRET` / `OIDC_CLIENT_SECRET` | Zero downtime if second Entra secret is added first                                                                                                                                                                       | Create new client secret in Entra ID → update DingoDocs secret → restart pods → verify SSO → delete old Entra secret                                                    |
| `SMTP_PASSWORD` / `S3_SECRET_ACCESS_KEY`     | Zero downtime with dual keypair                                                                                                                                                                                           | Provision new key → update secret → roll replicas → test email/evidence → revoke old key                                                                                |
| `INTEGRATION_ENCRYPTION_KEY`                 | **Stored integration credentials become unreadable (webhooks, notification channels, Jira, AI, organisation SSO)**                                                                                                        | **Do not change on a schedule.** There is no re-encryption tool. After a suspected exposure, back up PostgreSQL, change the key and enter every stored credential again |

::: warning
**Never print or commit secrets.** On RHEL Podman, rotate a secret by creating a versioned secret name (for example `dingodocs_smtp_password_v2`), updating the Quadlet `Secret=` line, running `systemctl --user daemon-reload && systemctl --user restart dingodocs-app.service`, and removing the old secret with `podman secret rm`. For `BETTER_AUTH_SECRET`, follow the steps below and keep the old secret until step 6.
:::

### Changing the sign-in secret

`BETTER_AUTH_SECRET` signs sessions and encrypts authenticator secrets and backup codes. There is no second key and no conversion. After a change, a correct authenticator code fails with an error, so everybody's second factor has to be cleared and set up again.

1. Announce a maintenance window. Close access for everybody except the administrators, for example at the reverse proxy. From step 4 until each person has enrolled again, a password alone opens their account.
2. Back up PostgreSQL, and keep the old secret in the secret store until step 6 has succeeded.
3. Replace the secret, restart every replica and check `/api/ready`. Wait until no replica with the old secret is running: `/api/ready` does not show which secret a replica uses.
4. Clear the second factors, which nobody can use any more:
   ```sql
   BEGIN;
   UPDATE users SET two_factor_enabled = false WHERE two_factor_enabled;
   DELETE FROM two_factor;
   COMMIT;
   ```
   Passkey sign-in keeps working, but an organisation that requires MFA still asks those people for an authenticator app.
5. Sign in with a password, open **Account security** and set up the authenticator again. Sign out and confirm that the next sign-in asks for the new code.
6. Open access in groups, ask people to enrol at once and check who still has to: `SELECT email FROM users WHERE NOT two_factor_enabled;`. Only an organisation whose MFA rule covers the person, with no grace period left, forces enrolment. If you need that, set the rule to all users with 0 days of grace before you open access. Delete the old secret when everybody has enrolled.

**Going back:** before step 4, put the old secret back and restart. The old authenticator codes work again. After step 4, going back means restoring the backup, which loses everything recorded since. Do it only before step 6. If you later restore a backup from before the change, repeat step 4.

**What was rehearsed:** these steps, on one development server with one account. Not rehearsed: several replicas, an organisation that requires MFA, passkeys, and restoring the backup after step 4. Rehearse them on a restored copy of your own installation first.

---

## 3. SOP-03: Enabling and verifying PostgreSQL Row-Level Security (RLS)

- **Trigger:** Every fresh deployment on managed PostgreSQL (Azure Flexible Server, RDS, Tanzu Postgres) and after any major PostgreSQL version upgrade.
- **Roles required:** PostgreSQL DBA (`azure_pg_admin` or cluster DBA) + Platform administrator.

### Procedure

1. Connect to PostgreSQL as the connecting application user (`dingodocs_app`) and test role membership:
   ```sql
   SELECT current_user,
          pg_has_role(current_user, 'dingodocs_tenant', 'SET') AS can_set_tenant_role,
          (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user) AS bypass_rls;
   ```
2. **Expected production output:** `can_set_tenant_role = t` and `bypass_rls = t`. The application role needs `BYPASSRLS` for sign-in, SCIM and background jobs, which work across organisations. Work inside an organisation switches to `dingodocs_tenant`, which does not have it. If one role owns the tables and runs the application, `bypass_rls = f` is correct, because an owner is not subject to the policies.
3. If `can_set_tenant_role = f` (or logs contain `db.tenant_rls.inactive`), follow [Separate the roles](../deployment.md#separate-the-roles) (on Azure, read **Azure Deployment Guide Section 6** first), and re-run the query above.
4. Confirm RLS policies are attached across tenant tables:
   ```sql
   SELECT schemaname, tablename, rowsecurity
   FROM pg_tables
   WHERE schemaname = 'public' AND rowsecurity = true
   ORDER BY tablename;
   ```

---

## 4. SOP-04: Configuring Microsoft Entra ID OIDC and Per-Organisation SAML 2.0

- **Trigger:** Onboarding a new corporate IdP or a client/agency organisation requiring SAML 2.0 SSO.
- **Roles required:** Entra Application Administrator (or IdP admin) + DingoDocs Organisation Owner.

### Procedure

1. Confirm the exact Better Auth 1.7 callback URL:
   - Entra OIDC: `https://<PUBLIC_ORIGIN>/api/auth/callback/microsoft-entra-id`
   - Generic OIDC: `https://<PUBLIC_ORIGIN>/api/auth/callback/<OIDC_PROVIDER_ID>`
   - Per-Org SAML 2.0 ACS: `https://<PUBLIC_ORIGIN>/api/auth/sso/saml/<org-slug>/acs`
2. Register the application at the IdP, enforce MFA via Conditional Access, and map `email` + display name claims.
3. For Entra/OIDC, inject `ENTRA_*` / `OIDC_*` credentials via Key Vault / Podman Secret / K8s Secret and roll pods.
4. For Per-Organisation SAML 2.0, upload the IdP metadata XML or Entity ID + SSO URL + X.509 signing certificate in **Organisation Settings → Security & SSO**.
5. Test sign-in in a private browser session with a standard user and verify the resulting `audit_events` entry.

---

## 5. SOP-05: Coordinated PostgreSQL + Object Storage backup and quarterly DR restore drill

- **Trigger:** Automated daily schedule (`backup-azure.sh`, `backup-rhel.sh`, or Velero+pgBackRest) plus mandatory **quarterly restore drill** into an isolated staging environment.
- **Roles required:** Platform administrator + Security observer (to sign off drill evidence).

### Coordinated Restore Drill Procedure

1. Provision a clean, empty staging environment (separate database and empty Blob container / MinIO bucket).
2. Verify backup archive integrity before touching anything:
   ```bash
   cd /path/to/backup-bundle
   sha256sum -c SHA256SUMS.txt
   ```
3. Ensure DingoDocs web replicas are stopped (`minReplicas=0` / `systemctl --user stop dingodocs-app.service`).
4. Restore PostgreSQL into the empty database:
   ```bash
   pg_restore --clean --if-exists --no-owner --no-privileges \
     -d "$STAGING_DATABASE_URL" dingodocs.dump
   ```
5. Restore object storage:
   - **RHEL / MinIO:** Extract `dingodocs-minio.tgz` into the staging MinIO volume (preserve `:Z` SELinux context with `restorecon -Rv` if needed).
   - **Azure Blob:** Restore point-in-time container state or copy versioned blobs referenced in `blob-manifest.json` using `azcopy`.
6. With separate roles, run `deploy/postgres/separate-roles.sql` in the restored database, because this dump carries no owners or grants. Re-verify `dingodocs_tenant` RLS grants (SOP-03), run `dingodocs migrate` (the image's migrate command; `node dist/migrate.cjs` is still accepted by the image entrypoint), and start the staging web service.
7. **Verification gates (all must pass):**
   - `GET /api/ready` returns HTTP `200` (`database: ok`, `storage: ok`).
   - Sign in as an assessor, download 3 historical evidence files, and verify their SHA-256 hashes match the stored metadata.
   - Download a published PDF report and verify its checksum and integrity.
   - Record RTO/RPO timestamps and archive the drill report.

---

## 6. SOP-06: Controlled application and database schema upgrade with rollback

- **Trigger:** New DingoDocs release or security patch.
- **Roles required:** Platform administrator.

### Procedure

1. Read release notes and `docs/upgrade.md` (note any one-time data migrations such as Better Auth 1.7 Entra `oid` mapping).
2. Execute **SOP-05** coordinated backup and verify `SHA256SUMS.txt`. Record the current running image digest.
3. Upgrade staging first; run smoke tests (login, scanner ingest, finding edit, evidence upload/download, PDF render).
4. **Azure ACA:** Import image to ACR → deploy Bicep/CLI update → run `caj-dingo-prod-migrate` → verify `Succeeded` → confirm new revision passes `/api/ready` → run `verify-azure.sh`.
5. **AKS / VMware Tanzu / OpenShift:** `helm upgrade dingodocs ./charts/dingodocs -f <values> --set image.tag=<new-tag> --wait --timeout 5m` → verify `initContainer` migration logs and run `verify-tanzu.sh`.
6. **RHEL Podman:** Load/pull image → update `Image=` in `dingodocs-migrate.container` and `dingodocs-app.container` → `systemctl --user daemon-reload` → `systemctl --user restart dingodocs-migrate.service` → verify exit `0` → `systemctl --user restart dingodocs-app.service` → run `verify-rhel.sh`.

### Rollback

- Forward-compatible schema: revert image tag / ACA revision / `helm rollback dingodocs <rev>`.
- Breaking schema migration: stop app, restore coordinated PostgreSQL + Storage backup from Step 2, and redeploy the recorded prior image digest.

---

## 7. SOP-07: Air-gapped image release and CVE patch import

- **Trigger:** Monthly base-image CVE patch or DingoDocs version release in disconnected enclaves.
- **Roles required:** Staging transfer officer + Enclave platform administrator.

### Procedure

1. On the connected staging machine, run `./deploy/on-prem/vmware-tanzu/airgap-bundle.sh export --out ./bundle-<ver> --tag <ver>`.
2. Run vulnerability scanning (Trivy / Grype) against the exported `.oci.tar` files and sign off CVE threshold compliance before media transfer.
3. Transfer the verified folder across the approved air-gap transfer guard.
4. Inside the enclave, verify `sha256sum -c SHA256SUMS.txt` and run `airgap-bundle.sh import --harbor harbor.corp.internal/dingodocs --tag <ver>` (or `podman load` on standalone RHEL).
5. Proceed to **SOP-06** to promote the newly imported image through staging into production.

---

## 8. SOP-08: Background job dispatcher health, lane tuning, and dead-letter triage

- **Trigger:** Alert indicating `jobs.deadLetter > 0`, delayed webhook/notification delivery, or slow PDF report exports.
- **Roles required:** Platform administrator.

### Diagnostic & Triage Procedure

1. Query readiness telemetry (aggregate counts only; never leaks payloads):
   ```bash
   curl -fsS https://<PUBLIC_ORIGIN>/api/ready | python3 -m json.tool
   ```
   Inspect `jobs.queued`, `jobs.running`, `jobs.retrying`, and `jobs.deadLetter`.
2. Inspect dead-lettered job metadata in PostgreSQL (read-only):
   ```sql
   SELECT id, organisation_id, type, status, attempts, last_error, updated_at
   FROM background_jobs
   WHERE status = 'dead_letter'
   ORDER BY updated_at DESC
   LIMIT 25;
   ```
3. **Common causes and fixes:**
   - `webhook.deliver` blocked by SSRF guard: target resolved to an RFC1918/private IP or returned an HTTP 3xx redirect (prohibited by security design). Correct the webhook destination URL.
   - `report.generate` timeout: increase `JOB_LEASE_SECONDS` (default `1800`) or pod memory (`2Gi`–`4Gi`).
   - High webhook burst: increase `JOB_DELIVERY_CONCURRENCY` (default `16`); slow report rendering uses the separate work lane (`JOB_NODE_CONCURRENCY`, default `2`; the name is kept from the Node image) and cannot block webhooks.
   - Pause background processing: set `JOB_RUNTIME=disabled` to stop the in-process dispatcher while diagnosing (queued jobs stay queued). The image has no Node poller to fall back to.
4. Once root cause is resolved, requeue failed jobs safely by resetting `status = 'queued'`, `attempts = 0`, `available_at = now()` for the verified job IDs.

---

## 9. SOP-09: Evidence retention, legal hold, and deletion of every stored version

- **Trigger:** Client contract closure, statutory retention expiry, or urgent data-spillage erasure request.
- **Roles required:** Organisation Owner / Security Manager + Platform administrator.

### Procedure

1. DingoDocs enqueues `retention.process` daily at `02:15` in `CRON_TIMEZONE` per organisation.
2. When retention permanently destroys an evidence object, the storage provider's `Destroy` operation deletes the current object **and** enumerates and purges **every underlying version and snapshot** in Azure Blob Storage (`includeVersions: true, includeSnapshots: true`) or S3/MinIO (`ListObjectVersions`), returning an error if any version remains.
3. For **Azure Blob Storage with 30-day soft delete**, note that deleted versions remain in soft-deleted state for the configured `deleteRetentionPolicy.days` window unless an authorised Azure Storage administrator permanently purges soft-deleted blobs for a court/spillage order.
4. For **legal hold**, configure engagement retention overrides in DingoDocs and enable Azure Blob immutable legal hold or S3 Object Lock on the relevant container/bucket.

---

## 10. SOP-10: Audit log verification, SIEM/Sentinel forwarding, and forensics

- **Trigger:** Security investigation, security review, or periodic SIEM pipeline verification.
- **Roles required:** Security Operations (SOC) analyst + Platform administrator.

### Procedure

1. Verify `audit_events` freshness and organisation attribution in PostgreSQL:
   ```sql
   SELECT action, count(*), max(created_at) AS latest
   FROM audit_events
   WHERE created_at > now() - interval '24 hours'
   GROUP BY action
   ORDER BY count(*) DESC;
   ```
2. Confirm SIEM forwarding and delivery queue health:
   - **Readiness endpoint and UI:** Check `GET /api/ready` (`siem.configured`, `siem.waiting`, `siem.deadLetter`, `siem.lastConfirmedDeliveryAt`, `siem.lastFailureAt`, `siem.lastError`) and the **SIEM delivery status** banner on **Audit Log** (`/audit`).
   - **SIEM queue in PostgreSQL (read-only):**
     ```sql
     SELECT status, count(*), max(delivered_at) AS last_delivered, max(failed_at) AS last_failed
     FROM siem_deliveries
     GROUP BY status;

     SELECT id, audit_event_id, attempts, last_error, failed_at
     FROM siem_deliveries
     WHERE status = 'dead_letter'
     ORDER BY failed_at DESC
     LIMIT 25;
     ```
   - **After an outage:** nothing has to be done. Events wait in the queue and are tried again, at first after seconds, later once an hour. They are kept for more than 7 days of attempts while the SIEM can't be reached or answers with an error. After its return, the last ones arrive within about an hour.
   - **Given up:** `siem.deadLetter` above 0 means that events were set aside: the SIEM was away for longer, or it refused an event for its content ten times (HTTP `400`, `413`, `415` or `422`). Look at `last_error` in the query above and correct the cause. Then run this where the server runs, with its settings:
     ```bash
     dingodocs siem-resend --dry-run                 # how many events there are
     dingodocs siem-resend                           # queue them again
     docker compose exec app dingodocs siem-resend   # bundled Compose files
     ```
     The running server sends them. `--organisation <uuid>` limits it to one organisation. The command adds a `siem.events_resent` entry to the audit log of each organisation concerned and never repeats events whose delivery was confirmed. If a connection breaks after the SIEM has stored an event but before it answers, this event can arrive twice. Its `id` is the same, so the SIEM can drop the copy.
   - **Application logs:** On Azure, run the KQL queries in **Azure Deployment Guide Section 9.2** in Microsoft Sentinel / Log Analytics; on-premises, verify Fluent Bit / rsyslog delivery from `journalctl --user -u dingodocs-app.service` (RHEL) or container stdout (Tanzu) to Splunk/QRadar. Application stdout logs carry operational and `http.refused` / `audit.siem.*` events; full audit events arrive via `SIEM_WEBHOOK_URL` (and remain stored in `audit_events`).
3. Confirm database role separation and redaction invariant:
   - Verify startup logs show `db.tenant_rls.active` and no `db.audit_table_owner_warning` (confirming `DATABASE_URL` connects as a non-owner role such as `dingodocs_app` with `SELECT, INSERT` only on `audit_events`).
   - Spot-check logs and SIEM deliveries to verify no passwords, session cookies, API keys (`dd_pat_` / `dd_svc_`), raw evidence bytes, or finding body content appear in stdout or SIEM payloads.

---

## 11. SOP-11: TLS certificate and corporate PKI CA bundle rotation

- **Trigger:** 30 days prior to leaf certificate expiry, or whenever corporate root/intermediate CAs roll over.
- **Roles required:** PKI administrator + Platform administrator.

### Procedure

- **Azure ACA / AKS (Application Gateway / Ingress):** Upload the new PFX/PEM certificate to Azure Key Vault (`Certificates`) or update `dingodocs-tls` via cert-manager; verify TLS chain with `openssl s_client -connect <host>:443 -servername <host> </dev/null | openssl x509 -noout -dates -issuer`.
- **RHEL Podman:**
  1. Replace `~/dingodocs/certs/fullchain.pem` and `privkey.pem` (`chmod 600`), then reload Caddy (`systemctl --user restart dingodocs-caddy.service`).
  2. For corporate CA rotation, copy the new CA `.crt` to `/etc/pki/ca-trust/source/anchors/`, run `sudo update-ca-trust extract`, and restart `dingodocs-app.service` so the Go server reloads `/etc/ssl/certs/corp-ca-bundle.pem`.
- **VMware Tanzu:** cert-manager renews `dingodocs-tls` automatically 30 days before expiry. For corporate CA rotation, update the `corp-ca-bundle` ConfigMap and perform a rolling restart (`kubectl -n dingodocs rollout restart deploy/dingodocs-web`).

---

## 12. SOP-12: Scaling, capacity monitoring, and PostgreSQL maintenance

- **Trigger:** Monthly capacity review or alert on CPU > 75%, memory > 80%, DB storage > 75%, or connection pool saturation.
- **Roles required:** Platform administrator + DBA.

### Key thresholds and scaling actions

| Metric                     | Warning threshold          | Action                                                                                                                                                                                                                                                                                                      |
| -------------------------- | -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **App CPU / Memory**       | > 75% sustained 15m        | ACA/AKS/Tanzu HPA auto-scales `2 -> 6` replicas; verify `web.resources.limits` (`2Gi`–`4Gi` for heavy PDF workloads)                                                                                                                                                                                        |
| **PostgreSQL connections** | > 70% of `max_connections` | Each replica opens up to `20` connections in production (`5` otherwise). Requests and background jobs share them, and the number is fixed. Size the PostgreSQL SKU or enable PgBouncer transaction pooling (add `default_query_exec_mode=simple_protocol` to `DATABASE_URL` when using transaction pooling) |
| **PostgreSQL storage**     | > 75% allocated            | Azure auto-grow expands automatically; on-prem expand vSphere CSI PVC or RHEL XFS volume before 85%                                                                                                                                                                                                         |
| **Slow queries / bloat**   | p95 API latency > 500ms    | Review `pg_stat_statements`, verify `autovacuum` is healthy on `background_jobs` and `audit_events`, and check missing index scans                                                                                                                                                                          |
| **Object Storage growth**  | > 80% quota / budget       | Review per-org evidence retention policies (SOP-09) and verify Blob/S3 lifecycle policies                                                                                                                                                                                                                   |
