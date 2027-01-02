// Port of src/app/(app)/settings/page.tsx + settings-forms.tsx.
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { usePageTitle } from "@/lib/head";
import { sessionQueryKey } from "@/lib/session";
import { countLabel } from "@/lib/utils";
import { PageHeader } from "./page-header";
import {
  InlineError,
  PageLoading,
  Result,
  titleCase,
  useFormAction,
  usePageData,
  useStateAction,
} from "./ui";

const field = "h-10 rounded-md border bg-paper px-3 text-sm";
const formField = "h-10 w-full rounded-md border bg-paper px-3 text-sm";
const queryKey = ["platform", "settings"];
const A = (name: string) => `/api/app/platform/${name}`;

type SettingsData = {
  organisationName: string;
  organisationUpdatedAt?: string;
  userId: string;
  grantableRoles: string[];
  members: Array<{
    userId: string;
    name: string;
    email: string;
    role: string;
    activeSessions: number;
    activePersonalApiKeys?: number;
  }>;
  pendingInvitations: Array<{
    id: string;
    email: string;
    role: string;
    expiresAtLabel: string;
    expired?: boolean;
  }>;
  retentionPreview: Array<{
    id: string;
    filename: string;
    retentionUntilLabel: string;
  }>;
  retentionBytesLabel: string;
  activeHolds: Array<{ id: string; reason: string; filename: string }>;
  dataRegion: string;
  mfaMode: string | null;
  mfaGracePeriodDays: number | null;
  sessionPolicy?: {
    idleSeconds: number;
    absoluteSeconds: number;
    source: string;
    envOverride: boolean;
    defaultIdleSeconds: number;
    defaultAbsoluteSeconds: number;
    canAdoptDefaults: boolean;
  };
  jira: {
    configured: boolean;
    defaultEnabled?: boolean;
    defaultBaseUrl?: string;
    defaultEmail?: string;
    defaultProjectKey?: string;
    defaultIssueType?: string;
  };
  scimDomains: ScimDomainView[];
  saml: SamlServiceProviderView;
  sso: {
    protocol: "oidc" | "saml" | null;
    issuer: string | null;
    clientId: string | null;
    entryPoint: string | null;
    hasCertificate: boolean;
    scimGroupRolesJson: string | null;
    groupRolesJson: string | null;
    emailAttribute: string | null;
    groupsAttribute: string | null;
    jitProvisioning: boolean;
    allowIdpInitiated: boolean;
    idpEnforcesMfa: boolean;
    /** Set for OIDC by an earlier version, where it had no effect. */
    idpMfaNeedsSaving?: boolean;
  };
};

export default function SettingsPage() {
  usePageTitle(null);
  const { hash } = useLocation();
  const [memberQuery, setMemberQuery] = useState("");
  const [memberRoleFilter, setMemberRoleFilter] = useState("");
  const { data } = usePageData<SettingsData>(queryKey, A("settings"));
  useEffect(() => {
    if (!data || !hash) return;
    let targetId = hash.slice(1);
    try {
      targetId = decodeURIComponent(targetId);
    } catch {
      // Malformed percent-encoding: fall back to the raw fragment.
    }
    if (targetId) document.getElementById(targetId)?.scrollIntoView();
  }, [data, hash]);
  const teamKey = ["platform", "team"];
  const invite = useFormAction(A("create-invitation"), queryKey, {
    alsoInvalidate: [teamKey],
  });
  const revokeInvite = useFormAction(A("revoke-invitation"), queryKey, {
    alsoInvalidate: [teamKey],
  });
  const updateRole = useFormAction(A("update-member-role"), queryKey, {
    reset: false,
    alsoInvalidate: [teamKey],
  });
  const forceLogout = useFormAction(A("revoke-user-sessions"), queryKey);
  const removeMember = useFormAction(A("remove-member"), queryKey, {
    alsoInvalidate: [teamKey],
  });
  const placeHold = useFormAction(A("place-legal-hold"), queryKey);
  const releaseHold = useFormAction(A("release-legal-hold"), queryKey);
  const purge = useFormAction(A("purge-retention"), queryKey);
  const regionBaseline = useBaselineTimestamp(data?.organisationUpdatedAt);
  const region = useFormAction(A("update-data-region"), queryKey, {
    reset: false,
    onSuccess: regionBaseline.resetBaseline,
  });
  if (!data) return <PageLoading />;
  const roles = data.grantableRoles;
  const firstRole = roles[0] ?? "";
  const defaultRole = roles.includes("consultant") ? "consultant" : firstRole;
  const memberRoles = Array.from(
    new Set(data.members.map((member) => member.role)),
  ).sort();
  const memberNeedle = memberQuery.trim().toLowerCase();
  const hasMemberFilter = memberNeedle !== "" || memberRoleFilter !== "";
  const filteredMembers = hasMemberFilter
    ? data.members.filter((member) => {
        if (memberRoleFilter && member.role !== memberRoleFilter) return false;
        if (!memberNeedle) return true;
        return `${member.name} ${member.email}`
          .toLowerCase()
          .includes(memberNeedle);
      })
    : data.members;

  return (
    <>
      <PageHeader
        title="Security and operations"
        description={`Authentication, sessions, invitations, and retention for ${data.organisationName}.`}
      />
      <div className="grid grid-cols-1 items-start gap-6 px-4 py-6 sm:px-6 xl:grid-cols-2">
        <section id="invite" className="min-w-0 xl:rounded-xl xl:border xl:p-5">
          <h2 className="font-semibold">Invite a team member</h2>
          <p className="mt-1 text-sm text-slate-500">
            Email links are random, hashed at rest, single-use, and expire in 72
            hours.
          </p>
          <form
            onSubmit={invite.onSubmit}
            className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-[minmax(0,1fr)_auto]"
          >
            <label className="block sm:col-span-2">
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
                defaultValue={defaultRole}
                disabled={!roles.length}
              >
                {roles.map((role) => (
                  <option key={role} value={role}>
                    {role.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </label>
            <Button disabled={!roles.length || invite.pending}>
              Send invite
            </Button>
          </form>
          <InlineError message={invite.error} />
          {data.pendingInvitations.length ? (
            <ul className="mt-5 divide-y border-t">
              {data.pendingInvitations.map((invitation) => (
                <li
                  key={invitation.id}
                  className="flex items-center gap-3 py-3 text-sm"
                >
                  <span className="min-w-0 flex-1 wrap-anywhere">
                    {invitation.email} · {invitation.role.replaceAll("_", " ")}{" "}
                    · {invitation.expired ? "expired" : "expires"}{" "}
                    {invitation.expiresAtLabel}
                  </span>
                  <form onSubmit={revokeInvite.onSubmit}>
                    <input
                      type="hidden"
                      name="invitationId"
                      value={invitation.id}
                    />
                    <ConfirmButton
                      disabled={
                        !roles.includes(invitation.role) || revokeInvite.pending
                      }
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
          ) : (
            <p className="mt-5 border-t pt-3 text-sm text-slate-500">
              No pending invitations.
            </p>
          )}
          <InlineError message={revokeInvite.error} />
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Multi-factor authentication</h2>
          <p className="mt-1 text-sm text-slate-500">
            Require multi-factor authentication. Members in scope satisfy the
            rule with a registered passkey, an authenticator app, or a sign-in
            from a trusted identity provider with &ldquo;IdP enforces MFA&rdquo;
            enabled. Others are sent to account security once the grace period
            ends; 0 days enforces immediately.
          </p>
          <div className="mt-4">
            <MfaPolicyForm
              mfaMode={data.mfaMode ?? undefined}
              mfaGracePeriodDays={data.mfaGracePeriodDays ?? undefined}
              expectedUpdatedAt={data.organisationUpdatedAt}
            />
          </div>
        </section>

        {data.sessionPolicy ? (
          <SessionLimitsCard policy={data.sessionPolicy} />
        ) : null}

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Personal account security</h2>
          <p className="mt-1 text-sm text-slate-500">
            Register passkeys, rotate MFA recovery codes, and revoke your
            devices.
          </p>
          <Button asChild variant="secondary" className="mt-4">
            <Link to="/account/security">Manage account security</Link>
          </Button>
        </section>

        <section className="rounded-xl border bg-paper xl:col-span-2">
          <div className="border-b p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="font-semibold">Members, roles, and sessions</h2>
                <p className="mt-1 text-sm text-slate-500">
                  Role changes cannot exceed your privilege. Lowering a staff
                  member to read only downgrades their active engagement roles
                  immediately, and switching them to a client role ends their
                  staff engagement assignments and personal API and MCP keys;
                  raising the role later does not restore them automatically.
                  Force logout ends a member&apos;s active browser sessions and
                  revokes their personal API and MCP keys for this organisation;
                  they must sign in again and create new keys.
                </p>
              </div>
              {data.members.length ? (
                <p role="status" className="text-xs text-slate-500">
                  {hasMemberFilter
                    ? `Showing ${filteredMembers.length} of ${data.members.length} ${data.members.length === 1 ? "member" : "members"}`
                    : countLabel(data.members.length, "member")}
                </p>
              ) : null}
            </div>
            {data.members.length ? (
              <div className="mt-4 flex flex-wrap items-end gap-3">
                <label className="block min-w-52 flex-1">
                  <span className="mb-1 block text-xs font-medium text-slate-600">
                    Filter members
                  </span>
                  <input
                    type="search"
                    value={memberQuery}
                    onChange={(event) => setMemberQuery(event.target.value)}
                    placeholder="Name or email"
                    className={formField}
                  />
                </label>
                <label className="block w-full sm:w-52">
                  <span className="mb-1 block text-xs font-medium text-slate-600">
                    Filter member role
                  </span>
                  <select
                    value={memberRoleFilter}
                    onChange={(event) =>
                      setMemberRoleFilter(event.target.value)
                    }
                    className={formField}
                  >
                    <option value="">All roles</option>
                    {memberRoles.map((role) => (
                      <option key={role} value={role}>
                        {titleCase(role)}
                      </option>
                    ))}
                  </select>
                </label>
                {hasMemberFilter ? (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    className="h-10"
                    onClick={() => {
                      setMemberQuery("");
                      setMemberRoleFilter("");
                    }}
                  >
                    Reset
                  </Button>
                ) : null}
              </div>
            ) : null}
          </div>
          {filteredMembers.length ? (
            <ul className="divide-y">
              {filteredMembers.map((member) => (
                <li
                  key={member.userId}
                  className="flex flex-wrap items-center gap-4 p-4"
                >
                  <div className="min-w-0 basis-full sm:flex-1 sm:basis-0">
                    <p className="wrap-anywhere text-sm font-medium">
                      {member.name} · {member.email}
                    </p>
                    <p className="text-xs text-slate-500">
                      {member.role.replaceAll("_", " ")} ·{" "}
                      {countLabel(member.activeSessions, "active session")}
                      {(member.activePersonalApiKeys ?? 0) > 0
                        ? ` · ${countLabel(member.activePersonalApiKeys ?? 0, "personal API key")}`
                        : ""}
                    </p>
                  </div>
                  <MemberRoleForm
                    key={`${member.userId}:${member.role}`}
                    member={member}
                    currentUserId={data.userId}
                    organisationName={data.organisationName}
                    roles={roles}
                    pending={updateRole.pending}
                    onSubmit={updateRole.onSubmit}
                  />
                  <form onSubmit={forceLogout.onSubmit}>
                    <input type="hidden" name="userId" value={member.userId} />
                    <ConfirmButton
                      disabled={
                        (!member.activeSessions &&
                          !(member.activePersonalApiKeys ?? 0)) ||
                        !roles.includes(member.role) ||
                        forceLogout.pending
                      }
                      title="Force logout?"
                      description={`Every active session and personal API or MCP key for ${member.email} in this organisation ends immediately. They will need to sign in again and issue new keys.`}
                      confirmLabel="Force logout"
                    >
                      Force logout
                    </ConfirmButton>
                  </form>
                  <form onSubmit={removeMember.onSubmit}>
                    <input type="hidden" name="userId" value={member.userId} />
                    <ConfirmButton
                      disabled={
                        member.userId === data.userId ||
                        !roles.includes(member.role) ||
                        removeMember.pending
                      }
                      title={`Remove ${member.name}?`}
                      description={`${member.email} loses access to ${data.organisationName} immediately, including every engagement and their API keys. Their findings, comments and other work stay. Reassign their open tasks separately.`}
                      confirmLabel="Remove member"
                      aria-label={`Remove ${member.email}`}
                    >
                      Remove
                    </ConfirmButton>
                  </form>
                </li>
              ))}
            </ul>
          ) : data.members.length ? (
            <p className="p-8 text-center text-sm text-slate-500">
              No members match the active filter.
            </p>
          ) : null}
          <div className="px-4 pb-3">
            <InlineError message={updateRole.error} />
            <InlineError message={forceLogout.error} />
            <InlineError message={removeMember.error} />
          </div>
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Legal holds</h2>
          <p className="mt-1 text-sm text-slate-500">
            Held evidence is excluded from previews and scheduled destruction.
          </p>
          <form onSubmit={placeHold.onSubmit} className="mt-4 space-y-4">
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
                maxLength={500}
                required
                placeholder="Legal or regulatory reason"
              />
            </label>
            <Button variant="secondary" disabled={placeHold.pending}>
              Place hold
            </Button>
          </form>
          <InlineError message={placeHold.error} />
          {data.activeHolds.length ? (
            <ul className="mt-5 divide-y border-t">
              {data.activeHolds.map((hold) => (
                <li
                  key={hold.id}
                  className="flex items-center gap-3 py-3 text-sm"
                >
                  <span className="min-w-0 flex-1 wrap-anywhere">
                    {hold.filename} · {hold.reason}
                  </span>
                  <form onSubmit={releaseHold.onSubmit}>
                    <input type="hidden" name="holdId" value={hold.id} />
                    <ConfirmButton
                      disabled={releaseHold.pending}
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
          ) : (
            <p className="mt-5 border-t pt-3 text-sm text-slate-500">
              No active legal holds.
            </p>
          )}
          <InlineError message={releaseHold.error} />
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Retention preview and purge</h2>
          <p className="mt-1 text-sm text-slate-500">
            {countLabel(data.retentionPreview.length, "object")} (
            {data.retentionBytesLabel} bytes) eligible now. Metadata and
            destruction audits remain after blobs are removed.
          </p>
          <ul className="mt-3 max-h-36 space-y-1 overflow-auto text-xs text-slate-600">
            {data.retentionPreview.map((item) => (
              <li key={item.id}>
                {item.filename} · {item.retentionUntilLabel}
              </li>
            ))}
          </ul>
          <form onSubmit={purge.onSubmit} className="mt-4 flex flex-wrap gap-2">
            <label className="min-w-0 flex-1">
              <span className="sr-only">Purge confirmation</span>
              <input
                className={`${field} w-full`}
                name="confirmation"
                required
                placeholder={`Type PURGE ${data.retentionPreview.length}`}
              />
            </label>
            <Button
              variant="secondary"
              className="text-red-800"
              disabled={!data.retentionPreview.length || purge.pending}
            >
              Purge permanently
            </Button>
          </form>
          <InlineError message={purge.error} />
          <p className="mt-3 text-xs text-slate-500">
            Scheduled retention processing runs daily at 02:15 in the configured
            cron time zone, soft-deleting expired findings and engagements and
            archiving expired reports.
          </p>
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Data region</h2>
          <p className="mt-1 text-sm text-slate-500">
            Label for residency. Optional S3 client region uses this when a
            caller supplies it; buckets are not moved.
          </p>
          <form
            key={data.dataRegion}
            onInput={regionBaseline.markDirty}
            onChange={regionBaseline.markDirty}
            onSubmit={region.onSubmit}
            className="mt-4 flex flex-wrap gap-2"
          >
            {regionBaseline.baseline ? (
              <input
                type="hidden"
                name="expectedUpdatedAt"
                value={regionBaseline.baseline}
              />
            ) : null}
            <label className="min-w-0 flex-1">
              <span className="sr-only">Data region</span>
              <input
                className={`${field} w-full`}
                name="dataRegion"
                maxLength={64}
                defaultValue={data.dataRegion}
                required
              />
            </label>
            <Button variant="secondary" disabled={region.pending}>
              Save region
            </Button>
          </form>
          <InlineError message={region.error} />
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Jira (one-way)</h2>
          <p className="mt-1 text-sm text-slate-500">
            Client contacts can send a shared finding to Jira from the portal.
            Changes in Jira do not come back to DingoDocs.
          </p>
          <div className="mt-4">
            <JiraConnectionForm {...data.jira} />
          </div>
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
          <h2 className="font-semibold">Slack and Teams</h2>
          <p className="mt-1 text-sm text-slate-500">
            Engagement events deliver through Slack and Microsoft Teams
            notification channels managed on the Integrations page.
          </p>
          <Button asChild variant="secondary" className="mt-4">
            <Link to="/integrations">Open notification channels</Link>
          </Button>
        </section>

        <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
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
            <ScimDomainsForm domains={data.scimDomains} />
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
            <SamlServiceProviderDetails urls={data.saml} />
          </div>
          <div className="mt-4">
            <SsoPolicyForm
              protocol={data.sso.protocol ?? undefined}
              issuer={data.sso.issuer ?? undefined}
              clientId={data.sso.clientId ?? undefined}
              entryPoint={data.sso.entryPoint ?? undefined}
              hasCertificate={data.sso.hasCertificate}
              scimGroupRolesJson={data.sso.scimGroupRolesJson ?? undefined}
              groupRolesJson={data.sso.groupRolesJson ?? undefined}
              emailAttribute={data.sso.emailAttribute ?? undefined}
              groupsAttribute={data.sso.groupsAttribute ?? undefined}
              jitProvisioning={data.sso.jitProvisioning}
              allowIdpInitiated={data.sso.allowIdpInitiated}
              idpEnforcesMfa={data.sso.idpEnforcesMfa}
              idpMfaNeedsSaving={data.sso.idpMfaNeedsSaving}
              expectedUpdatedAt={data.organisationUpdatedAt}
            />
          </div>
        </section>
      </div>
    </>
  );
}

// ---- settings-forms.tsx ----

export function JiraConnectionForm({
  configured = false,
  defaultBaseUrl,
  defaultEmail,
  defaultProjectKey,
  defaultIssueType,
  defaultEnabled = true,
}: {
  configured?: boolean;
  defaultBaseUrl?: string;
  defaultEmail?: string;
  defaultProjectKey?: string;
  defaultIssueType?: string;
  defaultEnabled?: boolean;
}) {
  const save = useStateAction(A("save-jira-connection"), queryKey);
  const test = useStateAction(A("test-jira-connection"));
  const formKey = JSON.stringify({
    configured,
    defaultBaseUrl,
    defaultEmail,
    defaultProjectKey,
    defaultIssueType,
    defaultEnabled,
  });
  return (
    <div className="space-y-4">
      <form key={formKey} onSubmit={save.onSubmit} className="space-y-4">
        <label className="block text-sm font-medium">
          Base URL
          <input
            className={`${formField} mt-1`}
            name="baseUrl"
            type="url"
            required
            defaultValue={defaultBaseUrl}
            placeholder="https://example.atlassian.net"
          />
        </label>
        <label className="block text-sm font-medium">
          Email
          <input
            className={`${formField} mt-1`}
            name="email"
            type="email"
            required
            defaultValue={defaultEmail}
          />
        </label>
        <label className="block text-sm font-medium">
          API token
          <input
            className={`${formField} mt-1`}
            name="apiToken"
            type="password"
            maxLength={4096}
            required
            autoComplete="off"
            placeholder={
              configured ? "Re-enter the API token to save changes" : undefined
            }
          />
        </label>
        <label className="block text-sm font-medium">
          Project key
          <input
            className={`${formField} mt-1`}
            name="projectKey"
            maxLength={32}
            defaultValue={defaultProjectKey}
            placeholder="SEC"
          />
        </label>
        <label className="block text-sm font-medium">
          Issue type
          <input
            className={`${formField} mt-1`}
            name="issueType"
            maxLength={64}
            defaultValue={defaultIssueType}
            placeholder="Task"
          />
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            name="enabled"
            type="checkbox"
            defaultChecked={defaultEnabled}
          />{" "}
          Enabled
        </label>
        <Button variant="secondary" disabled={save.pending}>
          {save.pending ? "Saving…" : "Save Jira"}
        </Button>
      </form>
      <Result state={save.state} />
      <form
        onSubmit={(event: FormEvent<HTMLFormElement>) => {
          event.preventDefault();
          void test.run({});
        }}
      >
        <Button variant="secondary" disabled={test.pending}>
          {test.pending ? "Testing…" : "Test connection"}
        </Button>
        <Result state={test.state} />
      </form>
    </div>
  );
}

export function ScimTokenForm() {
  const create = useStateAction(A("create-scim-token"), queryKey);
  return (
    <form onSubmit={create.onSubmit}>
      <Button variant="secondary" disabled={create.pending}>
        {create.pending ? "Creating…" : "Create SCIM token"}
      </Button>
      <Result state={create.state} />
    </form>
  );
}

export type ScimDomainView = {
  domain: string;
  verified: boolean;
  txtName: string;
  txtValue: string;
};

function ScimDomainRow({ entry }: { entry: ScimDomainView }) {
  const verify = useStateAction(A("verify-scim-domain"), queryKey);
  const remove = useStateAction(A("remove-scim-domain"), queryKey);
  return (
    <li className="rounded-md border p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">{entry.domain}</span>
        <span
          className={`rounded px-2 py-0.5 text-xs ${entry.verified ? "bg-emerald-50 text-emerald-800" : "bg-amber-50 text-amber-800"}`}
        >
          {entry.verified ? "Verified" : "Pending verification"}
        </span>
      </div>
      {entry.verified ? null : (
        <dl className="mt-2 grid gap-1 text-xs">
          <dt className="text-slate-500">TXT record name</dt>
          <dd className="break-all font-mono">{entry.txtName}</dd>
          <dt className="text-slate-500">TXT record value</dt>
          <dd className="break-all font-mono">{entry.txtValue}</dd>
        </dl>
      )}
      <div className="mt-3 flex gap-2">
        {entry.verified ? null : (
          <form onSubmit={verify.onSubmit}>
            <input type="hidden" name="domain" value={entry.domain} />
            <Button size="sm" disabled={verify.pending}>
              {verify.pending ? "Verifying…" : "Verify"}
            </Button>
          </form>
        )}
        <form onSubmit={remove.onSubmit}>
          <input type="hidden" name="domain" value={entry.domain} />
          <ConfirmButton
            disabled={remove.pending}
            title={`Remove ${entry.domain}?`}
            description="SCIM provisioning stops trusting this domain. You will need to verify it again to re-add it."
            confirmLabel="Remove domain"
          >
            {remove.pending ? "Removing…" : "Remove"}
          </ConfirmButton>
        </form>
      </div>
      <Result state={verify.state} />
      <Result state={remove.state} />
    </li>
  );
}

export function ScimDomainsForm({ domains }: { domains: ScimDomainView[] }) {
  const add = useStateAction(A("add-scim-domain"), queryKey, { reset: true });
  return (
    <div className="space-y-4">
      {domains.length ? (
        <ul className="space-y-2">
          {domains.map((entry) => (
            <ScimDomainRow key={entry.domain} entry={entry} />
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500">
          No domains yet. SCIM can&apos;t create users until a domain is
          verified.
        </p>
      )}
      <form onSubmit={add.onSubmit} className="flex gap-2">
        <input
          className={`${formField} min-w-0 flex-1`}
          name="domain"
          maxLength={253}
          required
          placeholder="example.com"
          aria-label="Email domain"
        />
        <Button variant="secondary" disabled={add.pending}>
          {add.pending ? "Adding…" : "Add domain"}
        </Button>
      </form>
      <Result state={add.state} />
    </div>
  );
}

const MFA_MODES = ["optional", "admin_required", "all_users_required"] as const;
const mfaModeLabels: Record<(typeof MFA_MODES)[number], string> = {
  optional: "Optional",
  admin_required: "Required for administrators",
  all_users_required: "Required for everyone",
};

/**
 * Keeps a form's optimistic-concurrency baseline synced with refetched server
 * timestamps while the form is untouched, and freezes it once the user begins
 * editing so background refetches (for example from sibling saves or
 * concurrent credential rotations in another session) never silently advance
 * the draft's baseline or wipe unsaved inputs.
 */
function useBaselineTimestamp(expectedUpdatedAt?: string) {
  const [dirty, setDirty] = useState(false);
  const [baseline, setBaseline] = useState(expectedUpdatedAt);
  if (!dirty && baseline !== expectedUpdatedAt) {
    setBaseline(expectedUpdatedAt);
  }
  return {
    baseline,
    markDirty: () => {
      if (!dirty) setDirty(true);
    },
    resetBaseline: () => setDirty(false),
  };
}

export function MfaPolicyForm({
  mfaMode,
  mfaGracePeriodDays,
  expectedUpdatedAt,
}: {
  mfaMode?: string;
  mfaGracePeriodDays?: number;
  expectedUpdatedAt?: string;
}) {
  const { baseline, markDirty, resetBaseline } =
    useBaselineTimestamp(expectedUpdatedAt);
  const save = useStateAction(A("save-mfa-policy"), queryKey, {
    alsoInvalidate: [sessionQueryKey],
    onSuccess: resetBaseline,
  });
  const current = MFA_MODES.find((mode) => mode === mfaMode) ?? "optional";
  const graceDays = mfaGracePeriodDays ?? 0;
  return (
    <div>
      <form
        key={`${current}:${graceDays}`}
        onInput={markDirty}
        onChange={markDirty}
        onSubmit={save.onSubmit}
        className="space-y-4"
      >
        {baseline ? (
          <input type="hidden" name="expectedUpdatedAt" value={baseline} />
        ) : null}
        <label className="block text-sm font-medium">
          Requirement
          <select
            className={`${formField} mt-1`}
            name="mfaMode"
            defaultValue={current}
          >
            {MFA_MODES.map((mode) => (
              <option key={mode} value={mode}>
                {mfaModeLabels[mode]}
              </option>
            ))}
          </select>
        </label>
        <label className="block text-sm font-medium">
          Grace period (days)
          <input
            className={`${formField} mt-1`}
            name="mfaGracePeriodDays"
            type="number"
            min={0}
            max={30}
            step={1}
            required
            defaultValue={graceDays}
          />
        </label>
        <Button variant="secondary" disabled={save.pending}>
          {save.pending ? "Saving…" : "Save MFA requirement"}
        </Button>
      </form>
      <Result state={save.state} />
    </div>
  );
}

export type SamlServiceProviderView = {
  entityId: string;
  acsUrl: string;
  metadataUrl: string;
  loginUrl: string;
};

function CopyField({ label, value }: { label: string; value: string }) {
  return (
    <label className="block text-sm font-medium">
      {label}
      <input
        className={`${formField} mt-1 font-mono text-xs`}
        readOnly
        value={value}
        onFocus={(event) => event.currentTarget.select()}
      />
    </label>
  );
}

export function SamlServiceProviderDetails({
  urls,
}: {
  urls: SamlServiceProviderView;
}) {
  return (
    <div className="space-y-4 rounded-md border bg-muted/40 p-3">
      <p className="text-sm text-slate-600">
        Give these to your identity provider. The entity ID is also the audience
        your IdP must put in each assertion.
      </p>
      <CopyField label="SP entity ID (audience)" value={urls.entityId} />
      <CopyField label="ACS URL (HTTP-POST)" value={urls.acsUrl} />
      <CopyField label="SP metadata URL" value={urls.metadataUrl} />
      <CopyField
        label="Sign-in URL for this organisation"
        value={urls.loginUrl}
      />
    </div>
  );
}

function Toggle({
  name,
  defaultChecked,
  label,
  hint,
}: {
  name: string;
  defaultChecked?: boolean;
  label: string;
  hint: ReactNode;
}) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input
        className="mt-1"
        name={name}
        type="checkbox"
        defaultChecked={defaultChecked}
      />
      <span>
        <span className="font-medium">{label}</span>
        <span className="block text-slate-500">{hint}</span>
      </span>
    </label>
  );
}

export function SsoPolicyForm({
  protocol,
  issuer,
  clientId,
  entryPoint,
  hasCertificate,
  scimGroupRolesJson,
  groupRolesJson,
  emailAttribute,
  groupsAttribute,
  jitProvisioning,
  allowIdpInitiated,
  idpEnforcesMfa,
  idpMfaNeedsSaving,
  expectedUpdatedAt,
}: {
  protocol?: "oidc" | "saml";
  issuer?: string;
  clientId?: string;
  entryPoint?: string;
  hasCertificate?: boolean;
  scimGroupRolesJson?: string;
  groupRolesJson?: string;
  emailAttribute?: string;
  groupsAttribute?: string;
  jitProvisioning?: boolean;
  allowIdpInitiated?: boolean;
  idpEnforcesMfa?: boolean;
  idpMfaNeedsSaving?: boolean;
  expectedUpdatedAt?: string;
}) {
  const { baseline, markDirty, resetBaseline } =
    useBaselineTimestamp(expectedUpdatedAt);
  const save = useStateAction(A("save-sso-policy"), queryKey, {
    onSuccess: resetBaseline,
  });
  const formKey = JSON.stringify({
    protocol,
    issuer,
    clientId,
    entryPoint,
    hasCertificate,
    scimGroupRolesJson,
    groupRolesJson,
    emailAttribute,
    groupsAttribute,
    jitProvisioning,
    allowIdpInitiated,
    idpEnforcesMfa,
  });
  return (
    <div>
      <form
        key={formKey}
        onInput={markDirty}
        onChange={markDirty}
        onSubmit={save.onSubmit}
        className="space-y-4"
      >
        {baseline ? (
          <input type="hidden" name="expectedUpdatedAt" value={baseline} />
        ) : null}
        <label className="block text-sm font-medium">
          Protocol
          <select
            className={`${formField} mt-1`}
            name="protocol"
            defaultValue={protocol ?? "oidc"}
          >
            <option value="oidc">OIDC</option>
            <option value="saml">SAML</option>
          </select>
        </label>
        <label className="block text-sm font-medium">
          Issuer (SAML: IdP entity ID)
          <input
            className={`${formField} mt-1`}
            name="issuer"
            maxLength={500}
            required
            defaultValue={issuer}
          />
        </label>
        <label className="block text-sm font-medium">
          Client ID
          <input
            className={`${formField} mt-1`}
            name="clientId"
            maxLength={200}
            required
            defaultValue={clientId}
          />
        </label>
        <label className="block text-sm font-medium">
          Client secret (OIDC)
          <input
            className={`${formField} mt-1`}
            name="clientSecret"
            type="password"
            autoComplete="off"
          />
        </label>
        <label className="block text-sm font-medium">
          SAML entry point (IdP SSO URL)
          <input
            className={`${formField} mt-1`}
            name="entryPoint"
            type="url"
            defaultValue={entryPoint}
            placeholder="https://idp.example.com/saml/sso"
          />
        </label>
        <label className="block text-sm font-medium">
          SAML IdP certificate {hasCertificate ? "(configured)" : ""}
          <textarea
            className="mt-1 min-h-24 w-full rounded-md border bg-paper p-2 font-mono text-xs"
            name="certificate"
            placeholder="-----BEGIN CERTIFICATE-----"
          />
        </label>
        <label className="block text-sm font-medium">
          SAML email attribute
          <input
            className={`${formField} mt-1`}
            name="emailAttribute"
            maxLength={256}
            defaultValue={emailAttribute}
            placeholder="email"
          />
        </label>
        <label className="block text-sm font-medium">
          SAML groups attribute
          <input
            className={`${formField} mt-1`}
            name="groupsAttribute"
            maxLength={256}
            defaultValue={groupsAttribute}
            placeholder="groups"
          />
        </label>
        <Toggle
          name="jitProvisioning"
          defaultChecked={jitProvisioning}
          label="Just-in-time provisioning"
          hint="Add people on verified domains at their first SAML sign-in, with the role from the group mapping (read only by default)."
        />
        <Toggle
          name="allowIdpInitiated"
          defaultChecked={allowIdpInitiated}
          label="Allow IdP-initiated sign-in"
          hint="Accept unsolicited responses started from the IdP dashboard. Off is safer: only sign-ins started in DingoDocs are accepted."
        />
        <Toggle
          name="idpEnforcesMfa"
          defaultChecked={idpEnforcesMfa}
          label="IdP enforces MFA"
          hint="Count sign-ins from this identity provider as MFA-verified (and skip a second DingoDocs authenticator prompt during SAML sign-in). Turn on only if your IdP enforces MFA for this app."
        />
        {idpMfaNeedsSaving ? (
          <p className="text-sm text-amber-800">
            <strong>IdP enforces MFA</strong> has no effect for OIDC yet. Save
            these settings to switch it on.
          </p>
        ) : null}
        <label className="block text-sm font-medium">
          SCIM group → role JSON
          <textarea
            className="mt-1 min-h-20 w-full rounded-md border bg-paper p-2 font-mono text-xs"
            name="scimGroupRoles"
            defaultValue={scimGroupRolesJson}
            placeholder='{"Engineers":"consultant"}'
          />
        </label>
        <label className="block text-sm font-medium">
          SSO group → role JSON
          <textarea
            className="mt-1 min-h-20 w-full rounded-md border bg-paper p-2 font-mono text-xs"
            name="groupRoles"
            defaultValue={groupRolesJson}
            placeholder='{"admins":"organisation_administrator"}'
          />
        </label>
        <Button variant="secondary" disabled={save.pending}>
          {save.pending ? "Saving…" : "Save SSO policy"}
        </Button>
      </form>
      <Result state={save.state} />
    </div>
  );
}

function formatPolicyDuration(seconds: number): string {
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return hours === 1 ? "1 hour" : `${hours} hours`;
  }
  if (seconds % 60 === 0) {
    const minutes = seconds / 60;
    return minutes === 1 ? "1 minute" : `${minutes} minutes`;
  }
  return `${seconds} seconds`;
}

export function SessionLimitsCard({
  policy,
}: {
  policy: NonNullable<SettingsData["sessionPolicy"]>;
}) {
  const adopt = useStateAction(A("adopt-default-session-limits"), queryKey, {
    alsoInvalidate: [sessionQueryKey],
  });
  const idleLabel = formatPolicyDuration(policy.idleSeconds);
  const absLabel = formatPolicyDuration(policy.absoluteSeconds);
  const defaultIdleLabel = formatPolicyDuration(policy.defaultIdleSeconds);
  const defaultAbsLabel = formatPolicyDuration(policy.defaultAbsoluteSeconds);
  const sourceLabel = policy.envOverride
    ? "Configured via environment variables (SESSION_IDLE_MINUTES / SESSION_ABSOLUTE_HOURS)"
    : policy.source === "legacy_preserved"
      ? "Preserved from existing installation"
      : policy.source === "new_install_default"
        ? "New installation default"
        : "Configured for this installation";
  return (
    <section className="min-w-0 border-t pt-5 xl:border xl:rounded-xl xl:p-5">
      <h2 className="font-semibold">Session limits</h2>
      <p className="mt-1 text-sm text-slate-500">
        Browser sessions end after <strong>{idleLabel}</strong> without human
        activity and after <strong>{absLabel}</strong> at the latest.
      </p>
      <p className="mt-2 text-xs text-slate-500">Source: {sourceLabel}.</p>
      {policy.source === "legacy_preserved" ? (
        <div
          role="status"
          className="mt-4 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900"
        >
          <p className="font-medium">
            This installation kept the earlier {idleLabel} idle / {absLabel}{" "}
            maximum limits.
          </p>
          <p className="mt-1 text-xs text-amber-900">
            New installations default to {defaultIdleLabel} idle and{" "}
            {defaultAbsLabel} maximum.{" "}
            {policy.canAdoptDefaults
              ? "Switch below when ready, or set"
              : "A platform administrator can switch here, or the operator can set"}{" "}
            <code className="font-mono">SESSION_IDLE_MINUTES=15</code> and{" "}
            <code className="font-mono">SESSION_ABSOLUTE_HOURS=12</code> in the
            server environment.
          </p>
          {policy.canAdoptDefaults ? (
            <form onSubmit={adopt.onSubmit} className="mt-3">
              <ConfirmButton
                variant="secondary"
                size="sm"
                disabled={adopt.pending}
                title="Adopt 15-minute idle session limit?"
                description="Active browser sessions across this installation will lock and expire after 15 minutes without human activity (12 hours maximum). People currently signed in will keep working until they are idle for 15 minutes."
                confirmLabel="Switch to 15-minute idle limit"
              >
                {adopt.pending ? "Updating…" : "Switch to 15-minute idle limit"}
              </ConfirmButton>
            </form>
          ) : null}
        </div>
      ) : (
        <p className="mt-3 text-xs text-slate-500">
          To customise these values, set{" "}
          <code className="font-mono">SESSION_IDLE_MINUTES</code> and{" "}
          <code className="font-mono">SESSION_ABSOLUTE_HOURS</code> in the
          server environment.
        </p>
      )}
      {/* Outside the notice, which disappears after the change. */}
      <Result state={adopt.state} />
    </section>
  );
}

function isClientRole(role: string): boolean {
  return role === "client_user" || role === "client_administrator";
}

function MemberRoleForm({
  member,
  currentUserId,
  organisationName,
  roles,
  pending,
  onSubmit,
}: {
  member: SettingsData["members"][number];
  currentUserId: string;
  organisationName: string;
  roles: string[];
  pending: boolean;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const [selectedRole, setSelectedRole] = useState(member.role);
  const locked =
    member.userId === currentUserId || !roles.includes(member.role);
  const downgradeToReadOnly =
    selectedRole === "read_only" &&
    member.role !== "read_only" &&
    !isClientRole(member.role);
  const switchToClient =
    isClientRole(selectedRole) && !isClientRole(member.role);
  const confirm = downgradeToReadOnly
    ? {
        title: `Change ${member.name} to read only?`,
        description: `Every active engagement assignment for ${member.email} will be lowered to read only immediately. Raising their organisation role later will not restore their previous engagement roles automatically.`,
        confirmLabel: "Change to read only",
      }
    : switchToClient
      ? {
          title: `Change ${member.name} to ${selectedRole.replaceAll("_", " ")}?`,
          description: `${member.email} will lose all active staff engagement assignments and have every personal API and MCP key in ${organisationName} revoked immediately. Changing them back to a staff role later will not restore those assignments or keys automatically.`,
          confirmLabel: `Change to ${selectedRole.replaceAll("_", " ")}`,
        }
      : null;

  return (
    <form
      onSubmit={onSubmit}
      className="flex w-full flex-wrap items-center gap-2 sm:w-auto sm:flex-nowrap"
    >
      <input type="hidden" name="userId" value={member.userId} />
      <label className="block w-full sm:w-auto">
        <span className="sr-only">Role for {member.email}</span>
        <select
          className={`${field} w-full`}
          name="role"
          value={selectedRole}
          onChange={(event) => setSelectedRole(event.target.value)}
          disabled={locked}
        >
          {!roles.includes(member.role) ? (
            <option value={member.role} disabled>
              {member.role.replaceAll("_", " ")}
            </option>
          ) : null}
          {roles.map((role) => (
            <option key={role} value={role}>
              {role.replaceAll("_", " ")}
            </option>
          ))}
        </select>
      </label>
      {confirm ? (
        <ConfirmButton
          variant="secondary"
          size="sm"
          className="shrink-0"
          disabled={locked || pending}
          title={confirm.title}
          description={confirm.description}
          confirmLabel={confirm.confirmLabel}
        >
          Update role
        </ConfirmButton>
      ) : (
        <Button
          variant="secondary"
          size="sm"
          className="shrink-0"
          disabled={locked || pending}
        >
          Update role
        </Button>
      )}
    </form>
  );
}
