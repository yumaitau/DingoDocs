import { and, eq, isNull } from "drizzle-orm";
import Link from "next/link";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { db } from "@/db";
import {
  evidence,
  evidenceLegalHolds,
  integrationConnections,
  organisations,
  type SecurityPolicy,
} from "@/db/schema";
import { decryptIntegrationSecret } from "@/lib/integrations/crypto";
import { deploymentAuthBaseURL } from "@/lib/auth/saml-config";
import { samlServiceProviderUrls } from "@/lib/auth/saml-paths";
import { grantableRoles } from "@/lib/permissions/matrix";
import { requirePermission } from "@/lib/permissions/require";
import { formatDateTime } from "@/lib/time-zone";
import {
  createInvitationAction,
  placeLegalHoldAction,
  purgeRetentionAction,
  releaseLegalHoldAction,
  revokeInvitationAction,
  revokeUserSessionsAction,
  updateDataRegionAction,
  updateMemberRoleAction,
} from "@/server/actions/security";
import {
  listOrganisationUsers,
  listPendingInvitations,
} from "@/server/services/account-security";
import {
  scimDomainTxtName,
  scimDomainTxtValue,
} from "@/server/services/domain-verification";
import { previewRetention } from "@/server/services/retention";
import {
  JiraConnectionForm,
  MfaPolicyForm,
  ScimDomainsForm,
  SamlServiceProviderDetails,
  ScimTokenForm,
  SsoPolicyForm,
} from "./settings-forms";

const field = "h-10 rounded-md border bg-paper px-3 text-sm";

export default async function SettingsPage() {
  const context = await requirePermission("user:manage");
  const [
    members,
    pendingInvitations,
    retentionPreview,
    activeHolds,
    org,
    jiraDefaults,
  ] = await Promise.all([
    listOrganisationUsers(context.organisationId),
    listPendingInvitations(context.organisationId),
    previewRetention(context.organisationId),
    db
      .select({
        id: evidenceLegalHolds.id,
        evidenceId: evidenceLegalHolds.evidenceId,
        reason: evidenceLegalHolds.reason,
        filename: evidence.originalFilename,
      })
      .from(evidenceLegalHolds)
      .innerJoin(evidence, eq(evidence.id, evidenceLegalHolds.evidenceId))
      .where(
        and(
          eq(evidenceLegalHolds.organisationId, context.organisationId),
          isNull(evidenceLegalHolds.releasedAt),
        ),
      ),
    db
      .select({
        dataRegion: organisations.dataRegion,
        securityPolicy: organisations.securityPolicy,
      })
      .from(organisations)
      .where(eq(organisations.id, context.organisationId))
      .limit(1)
      .then((rows) => rows[0]),
    loadJiraFormDefaults(context.organisationId),
  ]);
  const bytes = retentionPreview.reduce((sum, item) => sum + item.sizeBytes, 0);
  const securityPolicy = (org?.securityPolicy ?? {}) as SecurityPolicy;

  return (
    <>
      <PageHeader
        title="Security and operations"
        description={`Authentication, sessions, invitations, and retention for ${context.name}.`}
      />
      <div className="grid gap-6 px-4 py-6 sm:px-6 xl:grid-cols-2 lg:px-8">
        <section id="invite" className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Invite a team member</h2>
          <p className="mt-1 text-sm text-slate-500">
            Email links are random, hashed at rest, single-use, and expire in 72
            hours.
          </p>
          <form
            action={createInvitationAction}
            className="mt-4 grid gap-3 sm:grid-cols-[1fr_220px_auto]"
          >
            <label className="block">
              <span className="sr-only">Invitee email address</span>
              <input
                className={`${field} w-full`}
                name="email"
                type="email"
                required
                placeholder="person@example.com"
              />
            </label>
            <label className="block">
              <span className="sr-only">Role</span>
              <select
                className={`${field} w-full`}
                name="role"
                defaultValue="consultant"
              >
                {grantableRoles(context.role).map((role) => (
                  <option key={role} value={role}>
                    {role.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </label>
            <Button>Send invite</Button>
          </form>
          <ul className="mt-5 divide-y border-t">
            {pendingInvitations.map((invitation) => (
              <li
                key={invitation.id}
                className="flex items-center gap-3 py-3 text-sm"
              >
                <span className="min-w-0 flex-1 truncate">
                  {invitation.email} · {invitation.role.replaceAll("_", " ")} ·
                  expires{" "}
                  {formatDateTime(invitation.expiresAt, context.timeZone)}
                </span>
                <form action={revokeInvitationAction}>
                  <input
                    type="hidden"
                    name="invitationId"
                    value={invitation.id}
                  />
                  <ConfirmButton
                    title="Revoke invitation?"
                    description={`The invitation link sent to ${invitation.email} will stop working.`}
                    confirmLabel="Revoke invitation"
                  >
                    Revoke
                  </ConfirmButton>
                </form>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Multi-factor authentication</h2>
          <p className="mt-1 text-sm text-slate-500">
            Require an authenticator app. Members in scope without one are sent
            to account security once the grace period ends; 0 days enforces
            immediately.
          </p>
          <div className="mt-4">
            <MfaPolicyForm
              mfaMode={securityPolicy.mfaMode}
              mfaGracePeriodDays={securityPolicy.mfaGracePeriodDays}
            />
          </div>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Personal account security</h2>
          <p className="mt-1 text-sm text-slate-500">
            Register passkeys, rotate MFA recovery codes, and revoke your
            devices.
          </p>
          <Button asChild variant="secondary" className="mt-4">
            <Link href="/account/security">Manage account security</Link>
          </Button>
        </section>

        <section className="rounded-xl border bg-paper xl:col-span-2">
          <div className="border-b p-5">
            <h2 className="font-semibold">Members, roles, and sessions</h2>
            <p className="mt-1 text-sm text-slate-500">
              Role changes cannot exceed your privilege. Force logout ends a
              member&apos;s current sessions for this organisation; they must
              sign in again.
            </p>
          </div>
          <ul className="divide-y">
            {members.map((member) => (
              <li
                key={member.userId}
                className="flex flex-wrap items-center gap-4 p-4"
              >
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium">
                    {member.name} · {member.email}
                  </p>
                  <p className="text-xs text-slate-500">
                    {member.role.replaceAll("_", " ")} · {member.activeSessions}{" "}
                    active session(s)
                  </p>
                </div>
                <form action={updateMemberRoleAction} className="flex gap-2">
                  <input type="hidden" name="userId" value={member.userId} />
                  <label className="block">
                    <span className="sr-only">Role for {member.email}</span>
                    <select
                      className={field}
                      name="role"
                      defaultValue={member.role}
                      disabled={member.userId === context.userId}
                    >
                      {grantableRoles(context.role).map((role) => (
                        <option key={role} value={role}>
                          {role.replaceAll("_", " ")}
                        </option>
                      ))}
                    </select>
                  </label>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={member.userId === context.userId}
                  >
                    Update role
                  </Button>
                </form>
                <form action={revokeUserSessionsAction}>
                  <input type="hidden" name="userId" value={member.userId} />
                  <ConfirmButton
                    disabled={!member.activeSessions}
                    title="Force logout?"
                    description={`Every active session for ${member.email} ends immediately. They will need to sign in again.`}
                    confirmLabel="Force logout"
                  >
                    Force logout
                  </ConfirmButton>
                </form>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Legal holds</h2>
          <p className="mt-1 text-sm text-slate-500">
            Held evidence is excluded from previews and scheduled destruction.
          </p>
          <form action={placeLegalHoldAction} className="mt-4 space-y-3">
            <label className="block">
              <span className="sr-only">Evidence UUID</span>
              <input
                className={`${field} w-full`}
                name="evidenceId"
                required
                placeholder="Evidence UUID"
              />
            </label>
            <label className="block">
              <span className="sr-only">Legal or regulatory reason</span>
              <input
                className={`${field} w-full`}
                name="reason"
                required
                placeholder="Legal or regulatory reason"
              />
            </label>
            <Button>Place hold</Button>
          </form>
          <ul className="mt-5 divide-y border-t">
            {activeHolds.map((hold) => (
              <li
                key={hold.id}
                className="flex items-center gap-3 py-3 text-sm"
              >
                <span className="min-w-0 flex-1 truncate">
                  {hold.filename} · {hold.reason}
                </span>
                <form action={releaseLegalHoldAction}>
                  <input type="hidden" name="holdId" value={hold.id} />
                  <ConfirmButton
                    title="Release legal hold?"
                    description={`Releasing the hold on ${hold.filename} allows scheduled retention and destruction rules to apply again.`}
                    confirmLabel="Release hold"
                  >
                    Release
                  </ConfirmButton>
                </form>
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Retention preview and purge</h2>
          <p className="mt-1 text-sm text-slate-500">
            {retentionPreview.length} object(s), {bytes.toLocaleString()} bytes
            are eligible now. Metadata and destruction audits remain after blobs
            are removed.
          </p>
          <ul className="mt-3 max-h-36 space-y-1 overflow-auto text-xs text-slate-600">
            {retentionPreview.map((item) => (
              <li key={item.id}>
                {item.filename} ·{" "}
                {formatDateTime(item.retentionUntil, context.timeZone)}
              </li>
            ))}
          </ul>
          <form action={purgeRetentionAction} className="mt-4 flex gap-2">
            <label className="min-w-0 flex-1">
              <span className="sr-only">Purge confirmation</span>
              <input
                className={`${field} w-full`}
                name="confirmation"
                required
                placeholder={`Type PURGE ${retentionPreview.length}`}
              />
            </label>
            <Button disabled={!retentionPreview.length}>
              Purge permanently
            </Button>
          </form>
          <p className="mt-3 text-xs text-slate-500">
            Scheduled retention processing runs daily at 02:15 in the configured
            cron time zone, soft-deleting expired findings and engagements and
            archiving expired reports.
          </p>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Data region</h2>
          <p className="mt-1 text-sm text-slate-500">
            Label for residency. Optional S3 client region uses this when a
            caller supplies it; buckets are not moved.
          </p>
          <form action={updateDataRegionAction} className="mt-4 flex gap-2">
            <label className="min-w-0 flex-1">
              <span className="sr-only">Data region</span>
              <input
                className={`${field} w-full`}
                name="dataRegion"
                defaultValue={org?.dataRegion ?? "ap-southeast-2"}
                required
              />
            </label>
            <Button>Save region</Button>
          </form>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Jira (one-way)</h2>
          <p className="mt-1 text-sm text-slate-500">
            Push findings to Jira issues. Status pull maps known names onto
            finding workflow transitions.
          </p>
          <div className="mt-4">
            <JiraConnectionForm {...jiraDefaults} />
          </div>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Slack and Teams</h2>
          <p className="mt-1 text-sm text-slate-500">
            Engagement events deliver through Slack and Microsoft Teams
            notification channels managed on the Integrations page.
          </p>
          <Button asChild variant="secondary" className="mt-4">
            <Link href="/integrations">Open notification channels</Link>
          </Button>
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">SCIM 2.0</h2>
          <p className="mt-1 text-sm text-slate-500">
            Bearer token is hashed at rest (SHA-256) and shown once. Endpoints
            live under /api/scim/v2/Users and /api/scim/v2/Groups.
          </p>
          <div className="mt-4">
            <ScimTokenForm />
          </div>
          <h3 className="mt-6 text-sm font-semibold">Verified domains</h3>
          <p className="mt-1 text-sm text-slate-500">
            SCIM only creates users whose email domain this organisation has
            verified with a DNS TXT record.
          </p>
          <div className="mt-3">
            <ScimDomainsForm
              domains={(securityPolicy.scimDomains ?? []).map((entry) => ({
                domain: entry.domain,
                verified: Boolean(entry.verifiedAt),
                txtName: scimDomainTxtName(entry.domain),
                txtValue: scimDomainTxtValue(entry.token),
              }))}
            />
          </div>
        </section>

        <section className="rounded-xl border bg-paper xl:col-span-2 p-5">
          <h2 className="font-semibold">Per-organisation SSO</h2>
          <p className="mt-1 text-sm text-slate-500">
            SAML 2.0 sign-in for this organisation. People sign in with SSO
            using an email on a verified domain (see Verified domains above),
            and only after a DingoDocs-started request unless IdP-initiated
            sign-in is allowed. Per-org OIDC settings are stored only;
            deployment-wide providers still come from environment variables.
          </p>
          <div className="mt-4">
            <SamlServiceProviderDetails
              urls={samlServiceProviderUrls(
                deploymentAuthBaseURL(),
                context.slug,
              )}
            />
          </div>
          <div className="mt-4">
            <SsoPolicyForm
              protocol={securityPolicy.sso?.protocol}
              issuer={securityPolicy.sso?.issuer}
              clientId={securityPolicy.sso?.clientId}
              entryPoint={securityPolicy.sso?.entryPoint}
              hasCertificate={Boolean(securityPolicy.sso?.certificate)}
              scimGroupRolesJson={
                securityPolicy.scimGroupRoles
                  ? JSON.stringify(securityPolicy.scimGroupRoles, null, 2)
                  : undefined
              }
              groupRolesJson={
                securityPolicy.sso?.groupRoles
                  ? JSON.stringify(securityPolicy.sso.groupRoles, null, 2)
                  : undefined
              }
              emailAttribute={securityPolicy.sso?.emailAttribute}
              groupsAttribute={securityPolicy.sso?.groupsAttribute}
              jitProvisioning={securityPolicy.sso?.jitProvisioning}
              allowIdpInitiated={securityPolicy.sso?.allowIdpInitiated}
              idpEnforcesMfa={securityPolicy.sso?.idpEnforcesMfa}
            />
          </div>
        </section>
      </div>
    </>
  );
}

/** Non-secret Jira settings for form defaults. The API token is never sent to the client. */
async function loadJiraFormDefaults(organisationId: string) {
  const [row] = await db
    .select({
      configurationEncrypted: integrationConnections.configurationEncrypted,
      enabled: integrationConnections.enabled,
    })
    .from(integrationConnections)
    .where(
      and(
        eq(integrationConnections.organisationId, organisationId),
        eq(integrationConnections.provider, "jira"),
      ),
    )
    .limit(1);
  if (!row) return { configured: false };
  let config: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(
      decryptIntegrationSecret(row.configurationEncrypted),
    );
    if (parsed && typeof parsed === "object")
      config = parsed as Record<string, unknown>;
  } catch {
    // Unreadable configuration (for example a rotated key): fall back to blanks.
  }
  const text = (value: unknown) =>
    typeof value === "string" && value ? value : undefined;
  return {
    configured: true,
    defaultEnabled: row.enabled,
    defaultBaseUrl: text(config.baseUrl),
    defaultEmail: text(config.email),
    defaultProjectKey: text(config.projectKey),
    defaultIssueType: text(config.issueType),
  };
}
