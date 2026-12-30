# Administrator guide

Organisation owners and administrators use **Security and operations** to invite members, choose least-privilege roles, filter members by name, email, or role, force logout, remove members, place or release evidence legal holds, preview retention, and confirm destruction. Platform and organisation permissions are enforced on the server; hiding a control is never an authorisation boundary.

When someone leaves, use **Remove** beside their name. They lose access to the organisation at once, on every engagement and in the portal, and their personal API keys for it are revoked. Any invitation still waiting for their address is withdrawn, as it is when SCIM deactivates someone. Their findings, comments and other work stay under their name, and engagement tasks, notes, timeline entries and time entries still show it, marked as a former member on tasks. Their unfinished tasks stay assigned to them, so reassign those from **Tasks**. You cannot remove yourself, someone more privileged than you, or the last owner. If the person is invited back later, they start with only the role in the new invitation. If your identity provider manages people through SCIM, deactivate them there as well, or it may add them again.

When you lower a member's organisation role under **Members** (or via SCIM group role mapping), privilege reductions take effect immediately across engagements too: changing an organisation member to `read_only` downgrades all of their active engagement memberships in that organisation to `read_only` atomically (recorded as `engagementRolesDowngraded` in `organisation.member.role_changed` or `scim.group.role_changed`), stopping write calls across both browser sessions and personal API/MCP keys. Changing a staff member to `client_user` or `client_administrator` ends their active staff engagement memberships and revokes their active personal `dd_pat_` API/MCP keys in the same transaction (`engagementsEnded`, `apiAccessEnded`); grant client portal access explicitly on the client contact and engagement **Client Portal** tab.

Manage client contacts directly from each client record (`/clients/<id>`). Linking a contact to an active `client_user` or `client_administrator` account makes that contact available for per-engagement portal grants on the engagement's **Client Portal** tab; unlinking a portal account or removing a contact revokes its engagement portal grants immediately. On **Risk analytics**, administrators and engagement managers can create, update, or remove organisation-wide and client-specific severity SLA policies.

Deployment-wide identity providers are configured only through server environment variables. Google and GitHub use their client ID and secret pairs. Microsoft Entra also requires a tenant ID. Generic OpenID Connect requires an HTTPS discovery URL (`OIDC_DISCOVERY_URL`, which supplies issuer validation), client credentials, and optional scopes. A provider is disabled when its complete configuration is absent. Secrets must be injected by the deployment secret manager, rotated after suspected exposure, and never exposed to the client SPA bundle (for example via `VITE_` environment variables).

## SAML single sign-on

Each organisation can sign its people in with its own SAML 2.0 identity provider (Entra ID, Okta, Google Workspace, Keycloak and similar). Set it up in **Settings → Security and operations**.

1. **Verify your email domain.** Under **SCIM 2.0 → Verified domains**, add and verify every email domain your people sign in with (DNS TXT record). SAML sign-in is refused for any address whose domain this organisation hasn't verified, including existing members.
2. **Create the app in your IdP.** Copy these from **Per-organisation SSO** (they are also listed as `https://<host>/api/auth/sso/saml/<organisation-slug>/…`):
   - **SP entity ID / audience** (Entra: Identifier, Okta: Audience URI): `…/metadata`
   - **ACS URL** (Reply URL, Single sign-on URL), HTTP-POST binding: `…/acs`
   - **SP metadata URL**, if your IdP imports metadata: `…/metadata`
   - **Sign-in URL**, for an IdP dashboard tile or bookmark: `…/login`
3. **Configure the IdP.** Sign the assertion (signing the whole response as well is fine) with SHA-256. Send the user's email as an attribute (default name `email`) or as an email-format NameID. Send group names in an attribute if you want group-to-role mapping. Prefer a persistent NameID: DingoDocs links it to the user on first sign-in.
4. **Fill in the DingoDocs form** with protocol **SAML**:
   - **Issuer**: the IdP entity ID. Assertions from any other issuer are rejected.
   - **SAML entry point**: the IdP's HTTP-Redirect SSO URL (`https://` only).
   - **SAML IdP certificate**: the IdP signing certificate (PEM or base64). Paste two PEM blocks while rotating certificates.
   - **SAML email attribute** and **SAML groups attribute**: attribute names, if they differ from `email` or you want group mapping.
   - **SSO group → role JSON**: for example `{"pentest-leads":"lead_consultant"}`. Owner and platform administrator can never be granted through SSO. Unmapped users get `read_only`.
5. Save, then test with **Sign in with SSO** on the sign-in page: enter a work email on a verified domain or the organisation's slug.

Options:

- **Just-in-time provisioning** (off by default). When on, a person on a verified domain who isn't a member yet becomes one at first SAML sign-in, with the mapped role. A new account is created if needed; an existing account is added only if its email is already verified. When off, add people by invitation or SCIM first.
- **Allow IdP-initiated sign-in** (off by default). When off, only sign-ins started from DingoDocs are accepted, and each response must answer that request in the same browser. Turn it on only if people must start from the IdP dashboard; the dashboard tile can point at the sign-in URL instead.
- **IdP enforces MFA** (off by default). People who enrolled an authenticator app in DingoDocs can't use SAML sign-in unless this is on; they are told to sign in with password and code instead. Turn it on only when your IdP requires MFA for this application, because DingoDocs then trusts the IdP's MFA instead of asking for its own code.

Members who are deactivated, banned, or force-logged-out (until that point in time) cannot sign in through SAML. Every SAML sign-in, rejection (with the reason), JIT user or membership creation and account link is in the audit log under `sso.saml.*`. Users see only a generic "Single sign-on didn't complete" message, so check the audit log when someone can't sign in.

The old shared endpoint `/api/auth/saml/acs` now returns `410 Gone`. Replace it in the IdP with the organisation's own ACS URL. SAML Single Logout is not supported: signing out of the IdP does not end DingoDocs sessions, so use force logout or SCIM deactivation to remove access.

## SCIM 2.0 provisioning

Create a bearer token under **Settings → Security and operations → SCIM 2.0** (shown once; SHA-256 hashed at rest; creating a new token revokes the previous one) and verify every managed email domain with the displayed DNS TXT record. DingoDocs exposes RFC 7644 endpoints under `/api/scim/v2/Users`, `/api/scim/v2/Users/{id}`, `/api/scim/v2/Groups`, and `/api/scim/v2/Groups/{id}` (supporting both `PATCH /api/scim/v2/Groups/{id}` for Entra ID / Okta and `PATCH /api/scim/v2/Groups` with `id` or `displayName` in the JSON body). SCIM can never grant or modify `organisation_owner` or `platform_administrator`, and cannot deactivate the last active organisation owner. Lowering a member to `read_only` via SCIM group mapping downgrades their active engagement memberships to `read_only`; moving them to a client role ends their active staff engagement memberships and revokes their personal API keys; and deactivating a user through SCIM immediately revokes their active sessions, active engagement memberships, client portal engagement grants, personal API keys, and pending invitations for that organisation.

Concurrent saves on **Settings → Security and operations** (MFA policy, data region, and per-organisation SSO/SCIM group mappings) send `expectedUpdatedAt`: if another administrator saved changes while your page was open, your save is refused with a reload notice rather than silently overwriting their policy.

## Air-gapped deployments

In environments without outbound internet access to `api.pwnedpasswords.com`, set `PASSWORD_BREACH_CHECK=false` in the server environment so account registration, password changes, and password resets do not fail closed with HTTP `500`. DingoDocs logs a startup warning (`config.password_breach_check_disabled`) in production when the check is disabled. Keep `PASSWORD_BREACH_CHECK=true` (the default) on internet-connected deployments.

## Invitations lifecycle

Organisation owners and administrators (`user:manage`) send and withdraw invitations from **Settings → Security and operations** (or **Team**).

1. **Sending:** Enter the recipient's email address and choose a role no higher than your own. Existing organisation members cannot be invited again; change their role under **Members** instead. Each invitation expires after 72 hours, stores only a SHA-256 hash of the single-use token, and names the organisation in both the invitation email subject/body and the acceptance page.
2. **Re-inviting:** Inviting an address that already has a pending invitation sends the replacement email first and withdraws the older link only after delivery succeeds. If SMTP or SES delivery fails, the undelivered replacement is revoked automatically and the earlier working link remains usable. An administrator cannot replace or withdraw a pending invitation for a higher role than their own (for example, an owner-role invitation must be withdrawn by an owner).
3. **Accepting:** The invitee signs in with the exact invited email address (creating an account first if `SIGN_UP_MODE=open` or `invite`), reviews the organisation name and role on `/invite/<token>`, and accepts once. A link that has expired, been replaced, been withdrawn, or already been used displays the specific reason instead of a generic form.
4. **Withdrawing:** Use **Revoke** beside a pending invitation to invalidate it immediately. Removing a member from the organisation or deactivating them through SCIM also withdraws any pending invitations for their address. Every invitation creation, delivery failure, acceptance, and revocation is recorded in the audit log (`invitation.*`).

## Organisation exports, handover imports, and retention

Organisation owners and administrators with `organisation:export` can download a JSON organisation export (`data` or `migration` mode) from **Imports & Exports** (`POST /api/exports/organisation`). Exports automatically exclude soft-deleted records, private notes and private comments, `securityPolicy.sso.clientSecretEncrypted`, and `securityPolicy.scimDomains[*].token` DNS verification tokens, while preserving non-secret metadata and audit history. Only one organisation export can run per organisation at a time (`429 export_in_progress` with `Retry-After: 15`); disconnecting cancels the query and releases the lock immediately.

Organisation exports (`POST /api/exports/organisation`), streamed staff report downloads (`POST /api/v1/reports/{id}/exports/{format}` for local storage and streamed exam PDFs), and client portal report exports (`GET /api/portal/reports/{versionId}/export`) send `Content-Length` (for local files, streamed S3 exam PDFs, and in-memory exports) and `X-Content-Sha256` so scripts, operators, and proxies can verify that a large transfer was not truncated mid-stream. When S3 or Azure object storage is configured, standard non-exam staff report downloads return a `303 See Other` redirect to a short-lived presigned storage URL (where the object store serves `Content-Length` directly and DingoDocs does not attach `X-Content-Sha256` to the redirect response). Because the Go server sets `ReadHeaderTimeout: 15s` and `IdleTimeout: 120s` with no artificial `WriteTimeout` on downloads, configure your reverse proxy's upstream read/write timeouts accordingly (for example, `proxy_read_timeout 300s` and `proxy_send_timeout 300s` in Nginx, or equivalent timeouts in Caddy/ALB/Ingress) if you expect slow client connections on large migration bundles or multi-hundred-finding PDFs.

### Importing an organisation bundle (same organisation or firm handover)

1. Open **Imports & Exports** as an organisation owner or administrator (`organisation:export`) and scroll to **Organisation import**.
2. Select the exported `.json` bundle (the 16 MiB limit applies to the entire multipart upload request, including form overhead, so leave room below 16 MiB for the JSON file itself). If the JSON carries a `checksum` field, its SHA-256 digest is verified before any writes run. Every import runs inside a single PostgreSQL tenant transaction, so any validation or constraint failure rolls back completely with no partial records left behind.
3. **Same-organisation restore/upsert (default):** Leave **Import a bundle from another organisation** unticked. Bundles whose `organisation.id` does not match the active organisation are rejected. Existing records owned by this organisation are upserted safely without modifying archived/cancelled engagements, reviewed/published findings, or already-approved scope versions. Note that importing an older same-organisation backup after newer edits will overwrite editable `draft` fields on matching IDs, so take a PostgreSQL snapshot before re-importing older backups into an active organisation.
4. **Handover to another firm or a fresh installation:** Tick **Import a bundle from another organisation (handover or fresh installation)** (`allowDifferentOrganisation=true` in multipart form data). Imported records receive fresh UUIDs in the target organisation (colliding client names, engagement references, template keys, runbook names, and matrix names receive a short suffix so imports into active organisations or repeated handovers do not fail, and imported risk matrices never take over as the target organisation's default) and the audit log records `organisation.imported` with `crossOrganisation: true` and `sourceOrganisationId`. Repeating a cross-organisation handover (or importing an older bundle after a newer one) creates a separate disambiguated copy rather than merging into the first import; if you imported the wrong handover bundle, restore from your pre-import database snapshot or archive/remove the imported client and engagements manually.
5. **What transfers vs what must be handed over separately:**
   - **Imported:** clients, engagements (including `start_date`, `end_date`, and `reporting_deadline`), assets, scope versions and scope items (new scope versions always arrive as `draft` and require normal two-person approval), and findings (always created as unpublished `draft` records with `client_visible = false` so the receiving team reviews and publishes them under its own SoD). Finding templates, runbook templates, and risk matrices are included only in a migration export; choose **Download migration export** when you need those records transferred as well.
   - **Not imported (must be transferred or recreated separately):** evidence binary files, rendered reports and report versions, and member role mappings (these three categories are counted as skipped in the import summary), plus user accounts, client portal contacts, finding-to-asset links, comments, tasks, notes, and workflow approvals (omitted without separate counters; the file cannot grant roles or bypass approval).

Retention previews exclude held data. Manual purge requires the displayed `PURGE n` confirmation. Daily scheduled processing runs at 02:15 in `CRON_TIMEZONE`; destroyed blobs are removed while non-sensitive metadata and audit events remain. Review dead-letter jobs through readiness/central monitoring before retrying operational work.

### Auditing stored report exports (`dingodocs verify-report-exports`)

Run the read-only `dingodocs verify-report-exports` command after upgrades, storage migrations, or restore drills to verify that every stored report export matches `report_versions` metadata, SHA-256 checksums, and stored report content:

```bash
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-report-exports
```

By default it checks `approved`, `published`, and `client_review` report versions across all active organisations (`--org <uuid>` scopes to one organisation, `--statuses <csv>` overrides the status filter, `--all` checks all statuses, and `--json` emits JSON). It never writes to the database or object storage, exits `0` when every checked version passes, and exits `1` when any missing object, checksum mismatch, missing PDF/DOCX format, corrupt file, or stale content mismatch is detected. See [Upgrade and rollback runbook](upgrade.md#auditing-pre-0022-report-exports-dingodocs-verify-report-exports) for remediation steps.

Before production, remove the demo account, enforce email verification, configure SMTP and TLS, verify provider callback URLs, test backup/restore, and alert on repeated lockouts, dead-letter jobs, or readiness failures.
