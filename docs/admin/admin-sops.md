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
2. Register **two** separate platform administrator accounts (for break-glass redundancy and separation of duties during peer review/QA) and enrol a second factor on both immediately: an authenticator app, or a passkey with a PIN or biometrics. With only one administrator, a lost passkey means [working in the database](#a-lost-passkey-or-authenticator).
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

- **Trigger:** Scheduled 180-day rotation, staff departure, or suspected credential exposure. `INTEGRATION_ENCRYPTION_KEY` is an exception: change it only after a suspected exposure. `BETTER_AUTH_SECRET` supports zero-lockout dual-secret rotation with `BETTER_AUTH_PREVIOUS_SECRET` and `dingodocs reencrypt-auth-secrets`.
- **Roles required:** Azure Key Vault Secrets Officer / RHEL `dingodocs` admin / Kubernetes cluster admin + PostgreSQL DBA.

### Impact matrix by secret

| Secret                                       | Rotation impact                                                                                                                                                                                         | Coordinated action required                                                                                                                                                                     |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BETTER_AUTH_SECRET`                         | Zero-lockout when rotated with `BETTER_AUTH_PREVIOUS_SECRET` and `dingodocs reencrypt-auth-secrets`. Active sessions, TOTP codes, backup codes, and OAuth tokens keep working and upgrade transparently | Follow [Changing the sign-in secret](#changing-the-sign-in-secret) (new secret as second one everywhere → swap → run `dingodocs reencrypt-auth-secrets` → remove `BETTER_AUTH_PREVIOUS_SECRET`) |
| `DATABASE_URL` password                      | Brief connection reset unless dual-user or staggered                                                                                                                                                    | Create new password on DB user, update secret store, trigger rolling restart, confirm `/api/ready`                                                                                              |
| `ENTRA_CLIENT_SECRET` / `OIDC_CLIENT_SECRET` | Zero downtime if second Entra secret is added first                                                                                                                                                     | Create new client secret in Entra ID → update DingoDocs secret → restart pods → verify SSO → delete old Entra secret                                                                            |
| `SMTP_PASSWORD` / `S3_SECRET_ACCESS_KEY`     | Zero downtime with dual keypair                                                                                                                                                                         | Provision new key → update secret → roll replicas → test email/evidence → revoke old key                                                                                                        |
| `INTEGRATION_ENCRYPTION_KEY`                 | **Stored integration credentials become unreadable (webhooks, notification channels, Jira, AI, organisation SSO)**                                                                                      | **Do not change on a schedule.** There is no re-encryption tool. After a suspected exposure, back up PostgreSQL, change the key and enter every stored credential again                         |

::: warning
**Never print or commit secrets.** On RHEL Podman, rotate a secret by creating a versioned secret name (for example `dingodocs_smtp_password_v2`), updating the Quadlet `Secret=` line, running `systemctl --user daemon-reload && systemctl --user restart dingodocs-app.service`, and removing the old secret with `podman secret rm`. For `BETTER_AUTH_SECRET`, follow the two rollouts below.
:::

### Changing the sign-in secret

`BETTER_AUTH_SECRET` signs session cookies and authentication tokens, and encrypts stored authenticator secrets, backup codes, and OAuth provider tokens. DingoDocs accepts an optional `BETTER_AUTH_PREVIOUS_SECRET` alongside `BETTER_AUTH_SECRET`: every new cookie, token, and ciphertext is signed or encrypted with `BETTER_AUTH_SECRET`, while incoming cookies, verification tokens, authenticator secrets, backup codes, and OAuth tokens are verified or decrypted against `[BETTER_AUTH_SECRET, BETTER_AUTH_PREVIOUS_SECRET]` and upgraded to the primary secret automatically.

The change takes **two rollouts**. A server that already signs with the new secret writes cookies and authenticator secrets that a server knowing only the old one can't read. So first every server learns the new secret, and only then does any server use it. With a single server that you stop and start, the order is the same and just as quick.

Every server must already run a version that knows `BETTER_AUTH_PREVIOUS_SECRET`. Finish an upgrade before you start.

| Step                    | `BETTER_AUTH_SECRET` | `BETTER_AUTH_PREVIOUS_SECRET` |
| ----------------------- | -------------------- | ----------------------------- |
| Before                  | old                  | not set                       |
| First rollout           | old                  | **new**                       |
| Second rollout          | **new**              | **old**                       |
| After the re-encryption | new                  | not set                       |

`BETTER_AUTH_PREVIOUS_SECRET` simply means "the other secret that is also accepted". In the first rollout it holds the new one.

1. Back up PostgreSQL (SOP-05). Generate a new secret: `openssl rand -hex 32`.
2. **First rollout.** Leave `BETTER_AUTH_SECRET` as it is. Set `BETTER_AUTH_PREVIOUS_SECRET` to the **new** secret on every server and restart them. Nothing changes for anybody yet.
3. Wait until **no** server runs without the new setting. Each one logs `config.previous_auth_secret_configured` at start-up, and `/api/ready` returns `200`. Don't go on before that.
4. **Second rollout.** Swap the two values: `BETTER_AUTH_SECRET` is now the new secret and `BETTER_AUTH_PREVIOUS_SECRET` the old one. Restart the servers, one after the other if you like. Sessions, authenticator codes, recovery codes and links in emails keep working on both kinds of server.
5. Wait until every server runs with the swapped values. Then re-encrypt what is stored, with the same two settings:
   ```bash
   dingodocs reencrypt-auth-secrets --dry-run
   dingodocs reencrypt-auth-secrets
   ```
   Run it inside the running container, for example `podman exec dingodocs-app dingodocs reencrypt-auth-secrets`, `docker compose exec app dingodocs reencrypt-auth-secrets`, `kubectl exec deploy/<name> -- dingodocs reencrypt-auth-secrets` or `az containerapp exec`. It can run while people work, and can be repeated.
6. Check that the report says `"totalFailed": 0`. If not, `failedRows` names each row by table, column and ID, and `nextSteps` says what to do. Values are never printed. Failed rows were not changed. Keep `BETTER_AUTH_PREVIOUS_SECRET` until you have dealt with them:
   - `two_factor.secret`: this person's authenticator app works with neither secret. [Reset their sign-in methods](#a-lost-passkey-or-authenticator), and they enrol again.
   - `two_factor.backup_codes`: the person creates new recovery codes in **Account security**.
   - `accounts.access_token` or `accounts.refresh_token`: a stored identity provider token. Sign-in isn't affected, and the token is replaced at the next sign-in through that provider.
   - Everything failed: one of the two secrets is wrong. Correct it before doing anything else.
7. Run `dingodocs reencrypt-auth-secrets --dry-run` once more. It has to report `"reencrypted": 0` four times and `"totalFailed": 0`: nothing stored needs the old secret any more. Otherwise repeat step 5.
8. Wait 12 hours, or your `SESSION_ABSOLUTE_HOURS`. By then every session that still used the old secret has been renewed or has ended. After a suspected exposure, don't wait: people who weren't active since step 4 sign in again, and nothing else is lost.
9. Remove `BETTER_AUTH_PREVIOUS_SECRET` and restart every server. `config.previous_auth_secret_configured` no longer appears in the start-up log. Sign in once with an authenticator code.

**Going back:** up to step 8, swap the two values back and restart every server. If step 5 already ran, run it again after that. Both secrets stay accepted, so nobody loses a second factor in either direction. During steps 2 and 3, removing the setting is enough.

**Where to set it**

- **Docker Compose:** `BETTER_AUTH_PREVIOUS_SECRET` in `.env`.
- **RHEL Podman:** create the secret `dingodocs_better_auth_previous_secret`, then remove the `#` in front of its `Secret=` line in `dingodocs-app.container`.
- **Helm:** `secretEnv.BETTER_AUTH_PREVIOUS_SECRET`, or the same key in the secret you provide with `existingSecret` or `externalSecret`. With your own secret, restart the pods yourself: `kubectl rollout restart`.
- **Azure Container Apps:** `DINGODOCS_BETTER_AUTH_PREVIOUS_SECRET` for `deploy-azure.sh`, which stores it in Key Vault. New values in Key Vault don't restart the app by themselves. Restart the active revision after each rollout: `az containerapp revision restart`.

**Outside production**, a server without `INTEGRATION_ENCRYPTION_KEY` encrypts integration credentials (webhooks, Jira, AI, single sign-on client secrets) with `BETTER_AUTH_SECRET`. This procedure does not cover them: after the second rollout they can't be read. Set `INTEGRATION_ENCRYPTION_KEY` to the **old** `BETTER_AUTH_SECRET` before you start, or enter the credentials again. Production servers always have their own key and aren't affected.

### A lost passkey or authenticator

Somebody who has a second factor can only change their sign-in methods after signing in with it. Somebody who lost every one of them needs an administrator.

**Another platform administrator is available:** they call the reset. It removes all passkeys, the authenticator app, recovery codes and trusted devices of that account, and ends its sessions. Pending password reset links stop working too.

```bash
curl -fsS -X POST https://<PUBLIC_ORIGIN>/api/auth/admin/reset-second-factors \
  -H 'content-type: application/json' -H 'origin: https://<PUBLIC_ORIGIN>' \
  --cookie "$ADMIN_SESSION_COOKIE" --data '{"userId":"<USER_ID>"}'
```

- Check first that the request really comes from that person, by a route other than email.
- The administrator has to be signed in with their own second factor, if they have one. It isn't possible for one's own account or while impersonating.
- The action is recorded as `platform_admin.user.second_factors_reset`, and the other platform administrators are notified.
- The person then signs in with their password and enrols a new passkey or authenticator app under **Account security**. This works while an MFA requirement blocks everything else.

**The only administrator lost theirs:** use the database. Back it up first, and have a second person check the address. Replace `admin@example.com` in all places. The account keeps its password.

<!-- recovery-sql -->

```sql
BEGIN;
-- Has to show exactly one account, and the right one. Otherwise: ROLLBACK;
SELECT id, email, role FROM users WHERE email = 'admin@example.com';
INSERT INTO audit_events (organisation_id, action, target_type, target_id, metadata)
SELECT (SELECT m.organisation_id FROM organisation_members m
        WHERE m.user_id = u.id AND m.deleted_at IS NULL
        ORDER BY m.organisation_id LIMIT 1),
       'platform_admin.user.second_factors_reset', 'user', u.id::text,
       '{"via": "database"}'::jsonb
FROM users u WHERE u.email = 'admin@example.com';
DELETE FROM passkeys
WHERE user_id = (SELECT id FROM users WHERE email = 'admin@example.com');
DELETE FROM two_factor
WHERE user_id = (SELECT id FROM users WHERE email = 'admin@example.com');
DELETE FROM verification_tokens
WHERE value = (SELECT id::text FROM users WHERE email = 'admin@example.com');
DELETE FROM sessions
WHERE user_id = (SELECT id FROM users WHERE email = 'admin@example.com')
   OR lower(impersonated_by) = (SELECT id::text FROM users WHERE email = 'admin@example.com');
UPDATE users SET two_factor_enabled = false, updated_at = now()
WHERE email = 'admin@example.com';
COMMIT;
```

Then sign in with the password, enrol a new second factor straight away, and add a second platform administrator (SOP-01).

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
   - **Given up:** `siem.deadLetter` above 0 means that events were set aside: the SIEM was away for longer, or it refused an event for its content ten times, not counting the attempts of an outage (HTTP `400`, `413`, `415` or `422`). Look at `last_error` in the query above and correct the cause. Then run this where the server runs, with its settings:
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
