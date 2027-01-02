import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { sessionQueryKey } from "@/lib/session";
import SettingsPage from "./settings-page";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("settings page member roles", () => {
  it("displays non-grantable current roles accurately and syncs updated roles without snapping back", async () => {
    let consultantRole = "consultant";
    const removed: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          return json({
            organisationName: "Redbank Security",
            userId: "admin-1",
            grantableRoles: [
              "organisation_administrator",
              "lead_consultant",
              "consultant",
              "read_only",
            ],
            members: [
              {
                userId: "owner-1",
                name: "Olivia Owner",
                email: "owner@example.invalid",
                role: "organisation_owner",
                activeSessions: 1,
              },
              {
                userId: "admin-1",
                name: "Alex Admin",
                email: "admin@example.invalid",
                role: "organisation_administrator",
                activeSessions: 1,
              },
              {
                userId: "con-1",
                name: "Casey Consultant",
                email: "casey@example.invalid",
                role: consultantRole,
                activeSessions: 0,
              },
            ],
            pendingInvitations: [],
            retentionPreview: [],
            retentionBytesLabel: "0",
            activeHolds: [],
            dataRegion: "ap-southeast-2",
            mfaMode: "optional",
            mfaGracePeriodDays: 0,
            jira: { configured: false },
            scimDomains: [],
            saml: {
              entityId: "https://app.example.invalid/saml/redbank",
              acsUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/acs",
              metadataUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/metadata",
              loginUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/login",
            },
            sso: {
              protocol: null,
              issuer: null,
              clientId: null,
              entryPoint: null,
              hasCertificate: false,
              scimGroupRolesJson: null,
              groupRolesJson: null,
              emailAttribute: null,
              groupsAttribute: null,
              jitProvisioning: false,
              allowIdpInitiated: false,
              idpEnforcesMfa: false,
            },
          });
        }
        if (url === "/api/app/platform/update-member-role") {
          const body = JSON.parse(String(init?.body)) as {
            userId: string;
            role: string;
          };
          expect(body).toEqual({ userId: "con-1", role: "lead_consultant" });
          consultantRole = body.role;
          return json({ ok: true });
        }
        if (url === "/api/app/platform/remove-member") {
          removed.push(JSON.parse(String(init?.body)));
          return json({ ok: true });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/settings"]}>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const ownerSelect = (await screen.findByLabelText(
      "Role for owner@example.invalid",
    )) as HTMLSelectElement;
    expect(ownerSelect.value).toBe("organisation_owner");

    const caseySelect = screen.getByLabelText(
      "Role for casey@example.invalid",
    ) as HTMLSelectElement;
    expect(caseySelect.value).toBe("consultant");

    fireEvent.change(caseySelect, { target: { value: "lead_consultant" } });
    fireEvent.submit(caseySelect.closest("form")!);

    await waitFor(() => {
      const updatedSelect = screen.getByLabelText(
        "Role for casey@example.invalid",
      ) as HTMLSelectElement;
      expect(updatedSelect.value).toBe("lead_consultant");
    });

    // Not for yourself, or for someone more privileged.
    for (const email of ["admin@example.invalid", "owner@example.invalid"])
      expect(
        screen.getByRole("button", { name: `Remove ${email}` }),
      ).toBeDisabled();
    fireEvent.click(
      screen.getByRole("button", { name: "Remove casey@example.invalid" }),
    );
    expect(removed).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Remove member" }));
    await waitFor(() => expect(removed).toEqual([{ userId: "con-1" }]));
  });

  it("keeps the saved data region in the input while settings refetch is in flight", async () => {
    let dataRegion = "ap-southeast-2";
    let settingsCalls = 0;
    let releaseRefetch!: () => void;
    const basePayload = () => ({
      organisationName: "Redbank Security",
      userId: "admin-1",
      grantableRoles: ["organisation_administrator", "consultant"],
      members: [],
      pendingInvitations: [],
      retentionPreview: [],
      retentionBytesLabel: "0",
      activeHolds: [],
      dataRegion,
      mfaMode: "optional",
      mfaGracePeriodDays: 0,
      jira: { configured: false },
      scimDomains: [],
      saml: {
        entityId: "https://app.example.invalid/saml/redbank",
        acsUrl: "https://app.example.invalid/api/auth/sso/saml/redbank/acs",
        metadataUrl:
          "https://app.example.invalid/api/auth/sso/saml/redbank/metadata",
        loginUrl: "https://app.example.invalid/api/auth/sso/saml/redbank/login",
      },
      sso: {
        protocol: null,
        issuer: null,
        clientId: null,
        entryPoint: null,
        hasCertificate: false,
        scimGroupRolesJson: null,
        groupRolesJson: null,
        emailAttribute: null,
        groupsAttribute: null,
        jitProvisioning: false,
        allowIdpInitiated: false,
        idpEnforcesMfa: false,
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          settingsCalls += 1;
          if (settingsCalls === 1) return json(basePayload());
          return await new Promise<Response>((resolve) => {
            releaseRefetch = () => resolve(json(basePayload()));
          });
        }
        if (url === "/api/app/platform/update-data-region") {
          const body = JSON.parse(String(init?.body)) as { dataRegion: string };
          dataRegion = body.dataRegion;
          return json({ ok: true });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/settings"]}>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const input = (await screen.findByLabelText(
      "Data region",
    )) as HTMLInputElement;
    expect(input.value).toBe("ap-southeast-2");

    fireEvent.change(input, { target: { value: "ap-southeast-4" } });
    fireEvent.submit(input.closest("form")!);

    await waitFor(() => expect(settingsCalls).toBe(2));
    // Must not snap back to ap-southeast-2 while the refetch is pending.
    expect(
      (screen.getByLabelText("Data region") as HTMLInputElement).value,
    ).toBe("ap-southeast-4");

    releaseRefetch();
    await waitFor(() =>
      expect(
        (screen.getByLabelText("Data region") as HTMLInputElement).value,
      ).toBe("ap-southeast-4"),
    );
  });

  it("filters Members, roles, and sessions by search and role and resets cleanly", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/platform/settings") {
          return json({
            organisationName: "Dingo Security",
            userId: "u-owner",
            grantableRoles: ["consultant", "client_user"],
            members: [
              {
                userId: "u-owner",
                name: "Alex Owner",
                email: "owner@example.test",
                role: "organisation_owner",
                activeSessions: 1,
              },
              {
                userId: "u-client",
                name: "Priya Portal",
                email: "priya@client.test",
                role: "client_user",
                activeSessions: 2,
              },
            ],
            pendingInvitations: [],
            retentionPreview: [],
            retentionBytesLabel: "0 B",
            activeHolds: [],
            dataRegion: "ap-southeast-2",
            mfaMode: "off",
            mfaGracePeriodDays: 7,
            jira: { configured: false },
            scimDomains: [],
            saml: {
              metadataUrl: "https://example.test/metadata",
              acsUrl: "https://example.test/acs",
              loginUrl: "https://example.test/login",
              verifiedDomains: [],
            },
            sso: {
              protocol: null,
              issuer: null,
              clientId: null,
              entryPoint: null,
              hasCertificate: false,
              scimGroupRolesJson: null,
              groupRolesJson: null,
              emailAttribute: null,
              groupsAttribute: null,
              jitProvisioning: false,
              allowIdpInitiated: false,
              idpEnforcesMfa: false,
            },
          });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/settings"]}>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(
      await screen.findByText("Priya Portal · priya@client.test"),
    ).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter member role"), {
      target: { value: "client_user" },
    });
    expect(screen.queryByText("Alex Owner · owner@example.test")).toBeNull();
    expect(
      screen.getByText("Priya Portal · priya@client.test"),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Filter members"), {
      target: { value: "missing" },
    });
    expect(
      screen.getByText("No members match the active filter."),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(
      screen.getByText("Alex Owner · owner@example.test"),
    ).toBeInTheDocument();
  });

  it("disables higher-privileged member/invite controls and invalidates session cache on MFA policy save", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/platform/save-mfa-policy") {
          return json({
            ok: true,
            data: { message: "MFA requirement saved." },
          });
        }
        return json({
          organisationName: "Redbank Security",
          userId: "admin-1",
          grantableRoles: ["organisation_administrator", "consultant"],
          members: [
            {
              userId: "owner-1",
              name: "Alex Owner",
              email: "owner@example.test",
              role: "organisation_owner",
              activeSessions: 2,
            },
            {
              userId: "cons-1",
              name: "Casey Consultant",
              email: "casey@example.test",
              role: "consultant",
              activeSessions: 1,
            },
          ],
          pendingInvitations: [
            {
              id: "inv-owner",
              email: "new-owner@example.test",
              role: "organisation_owner",
              expiresAtLabel: "30 Dec",
            },
            {
              id: "inv-cons",
              email: "new-cons@example.test",
              role: "consultant",
              expiresAtLabel: "30 Dec",
            },
            {
              id: "inv-late",
              email: "late@example.test",
              role: "consultant",
              expiresAtLabel: "1 Dec",
              expired: true,
            },
          ],
          retentionPreview: [],
          retentionBytesLabel: "0 B",
          activeHolds: [],
          dataRegion: "ap-southeast-2",
          mfaMode: "optional",
          mfaGracePeriodDays: 0,
          jira: { configured: false },
          scimDomains: [],
          saml: {
            metadataUrl: "https://example.test/metadata",
            acsUrl: "https://example.test/acs",
            loginUrl: "https://example.test/login",
            verifiedDomains: [],
          },
          sso: {
            protocol: "saml",
            issuer: null,
            clientId: null,
            entryPoint: null,
            hasCertificate: false,
            scimGroupRolesJson: null,
            groupRolesJson: null,
            emailAttribute: null,
            groupsAttribute: null,
            jitProvisioning: false,
            allowIdpInitiated: false,
            idpEnforcesMfa: false,
          },
        });
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const invalidateSpy = vi.spyOn(client, "invalidateQueries");
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/settings"]}>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const ownerRow = (
      await screen.findByText("Alex Owner · owner@example.test")
    ).closest("li")!;
    expect(
      within(ownerRow).getByLabelText("Role for owner@example.test"),
    ).toBeDisabled();
    expect(
      within(ownerRow).getByRole("button", { name: "Update role" }),
    ).toBeDisabled();
    expect(
      within(ownerRow).getByRole("button", { name: "Force logout" }),
    ).toBeDisabled();

    const consRow = screen
      .getByText("Casey Consultant · casey@example.test")
      .closest("li")!;
    expect(
      within(consRow).getByRole("button", { name: "Update role" }),
    ).toBeEnabled();
    expect(
      within(consRow).getByRole("button", { name: "Force logout" }),
    ).toBeEnabled();

    const ownerInviteRow = screen
      .getByText(/new-owner@example\.test/)
      .closest("li")!;
    expect(
      within(ownerInviteRow).getByRole("button", { name: "Revoke" }),
    ).toBeDisabled();
    const consInviteRow = screen
      .getByText(/new-cons@example\.test/)
      .closest("li")!;
    expect(
      within(consInviteRow).getByRole("button", { name: "Revoke" }),
    ).toBeEnabled();

    fireEvent.click(
      screen.getByRole("button", { name: "Save MFA requirement" }),
    );
    expect(await screen.findByText("MFA requirement saved.")).toBeVisible();
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: sessionQueryKey });
    expect(
      await screen.findByText(
        /late@example\.test · consultant · expired 1 Dec/,
      ),
    ).toBeVisible();
    expect(
      screen.getByText(/new-cons@example\.test · consultant · expires 30 Dec/),
    ).toBeVisible();
  });

  it("keeps typed SSO edits and freezes its concurrency baseline across sibling saves while updating clean forms", async () => {
    let orgUpdatedAt = "2026-12-30T01:00:00.000Z";
    let dataRegion = "ap-southeast-2";
    let settingsCalls = 0;
    const ssoBodies: Array<Record<string, unknown>> = [];
    const mfaBodies: Array<Record<string, unknown>> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          settingsCalls += 1;
          return json({
            organisationName: "Redbank Security",
            organisationUpdatedAt: orgUpdatedAt,
            userId: "admin-1",
            grantableRoles: ["organisation_administrator", "consultant"],
            members: [],
            pendingInvitations: [],
            retentionPreview: [],
            retentionBytesLabel: "0",
            activeHolds: [],
            dataRegion,
            mfaMode: "optional",
            mfaGracePeriodDays: 0,
            jira: { configured: false },
            scimDomains: [],
            saml: {
              entityId: "https://app.example.invalid/saml/redbank",
              acsUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/acs",
              metadataUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/metadata",
              loginUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/login",
            },
            sso: {
              protocol: "saml",
              issuer: "https://old-idp.example.invalid",
              clientId: "old-client",
              entryPoint: "https://old-idp.example.invalid/sso",
              hasCertificate: true,
              scimGroupRolesJson: null,
              groupRolesJson: null,
              emailAttribute: null,
              groupsAttribute: null,
              jitProvisioning: false,
              allowIdpInitiated: false,
              idpEnforcesMfa: false,
            },
          });
        }
        if (url === "/api/app/platform/update-data-region") {
          const body = JSON.parse(String(init?.body)) as { dataRegion: string };
          dataRegion = body.dataRegion;
          orgUpdatedAt = "2026-12-30T01:05:00.000Z";
          return json({ ok: true });
        }
        if (url === "/api/app/platform/save-mfa-policy") {
          mfaBodies.push(
            JSON.parse(String(init?.body)) as Record<string, unknown>,
          );
          return json({
            ok: true,
            data: { message: "MFA requirement saved." },
          });
        }
        if (url === "/api/app/platform/save-sso-policy") {
          ssoBodies.push(
            JSON.parse(String(init?.body)) as Record<string, unknown>,
          );
          return json({
            ok: true,
            data: {
              error:
                "Organisation settings changed in another window. Reload before saving.",
            },
          });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/settings"]}>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const issuerInput = (await screen.findByLabelText(
      "Issuer (SAML: IdP entity ID)",
    )) as HTMLInputElement;
    expect(issuerInput.value).toBe("https://old-idp.example.invalid");

    // 1. Type unsaved SSO changes, then save sibling Data Region (which bumps organisationUpdatedAt).
    fireEvent.change(issuerInput, {
      target: { value: "https://new-idp.example.invalid" },
    });
    const regionInput = screen.getByLabelText(
      "Data region",
    ) as HTMLInputElement;
    fireEvent.change(regionInput, { target: { value: "ap-southeast-4" } });
    fireEvent.submit(regionInput.closest("form")!);

    await waitFor(() => expect(settingsCalls).toBe(2));
    // Unsaved SSO issuer must not be wiped by sibling save bumping organisationUpdatedAt.
    expect(
      (
        screen.getByLabelText(
          "Issuer (SAML: IdP entity ID)",
        ) as HTMLInputElement
      ).value,
    ).toBe("https://new-idp.example.invalid");

    // 2. Submitting the dirty SSO form sends its original baseline (T0) so concurrent
    // credential rotations cannot be silently overwritten, and preserves input on conflict.
    fireEvent.submit(issuerInput.closest("form")!);
    expect(
      await screen.findByText(
        "Organisation settings changed in another window. Reload before saving.",
      ),
    ).toBeVisible();
    expect(ssoBodies).toHaveLength(1);
    expect(ssoBodies[0]?.expectedUpdatedAt).toBe("2026-12-30T01:00:00.000Z");
    expect(settingsCalls).toBe(2);
    expect(
      (
        screen.getByLabelText(
          "Issuer (SAML: IdP entity ID)",
        ) as HTMLInputElement
      ).value,
    ).toBe("https://new-idp.example.invalid");

    // 3. Untouched MFA form cleanly adopts the refreshed timestamp (T1).
    fireEvent.click(
      screen.getByRole("button", { name: "Save MFA requirement" }),
    );
    expect(await screen.findByText("MFA requirement saved.")).toBeVisible();
    expect(mfaBodies).toHaveLength(1);
    expect(mfaBodies[0]?.expectedUpdatedAt).toBe("2026-12-30T01:05:00.000Z");
  });

  it("enables Force logout when a member has active personal API keys even with zero browser sessions", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          organisationName: "Redgum Security",
          organisationUpdatedAt: "2026-12-30T01:00:00.000Z",
          userId: "owner-1",
          mfaMode: "optional",
          mfaGracePeriodDays: 14,
          dataRegion: "AU",
          grantableRoles: ["consultant", "read_only"],
          members: [
            {
              userId: "tester-1",
              name: "Tessa Tester",
              email: "tessa@redgum.test",
              role: "consultant",
              activeSessions: 0,
              activePersonalApiKeys: 2,
            },
            {
              userId: "idle-1",
              name: "Ian Idle",
              email: "ian@redgum.test",
              role: "read_only",
              activeSessions: 0,
              activePersonalApiKeys: 0,
            },
          ],
          pendingInvitations: [],
          retentionPreview: [],
          retentionBytesLabel: "0",
          activeHolds: [],
          jira: { configured: false },
          scimDomains: [],
          saml: {
            entityId: "https://app.example.invalid/saml/redgum",
            acsUrl: "https://app.example.invalid/api/auth/sso/saml/redgum/acs",
            metadataUrl:
              "https://app.example.invalid/api/auth/sso/saml/redgum/metadata",
            loginUrl:
              "https://app.example.invalid/api/auth/sso/saml/redgum/login",
          },
          sso: {
            protocol: null,
            issuer: null,
            clientId: null,
            entryPoint: null,
            hasCertificate: false,
            scimGroupRolesJson: null,
            groupRolesJson: null,
            emailAttribute: null,
            groupsAttribute: null,
            jitProvisioning: false,
            allowIdpInitiated: false,
            idpEnforcesMfa: false,
          },
        }),
      ),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(/2 personal API keys/)).toBeInTheDocument();
    const forceButtons = screen.getAllByRole("button", {
      name: "Force logout",
    });
    expect(forceButtons[0]).toBeEnabled();
    expect(forceButtons[1]).toBeDisabled();
  });

  it("asks for confirmation before lowering a staff member to read only or switching them to a client role", async () => {
    const submitted: Array<{ userId: string; role: string }> = [];
    let rolesByUser: Record<string, string> = {
      "con-1": "consultant",
      "client-1": "client_user",
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === "/api/app/platform/settings") {
          return json({
            organisationName: "Redbank Security",
            userId: "admin-1",
            grantableRoles: [
              "organisation_administrator",
              "lead_consultant",
              "consultant",
              "read_only",
              "client_user",
              "client_administrator",
            ],
            members: [
              {
                userId: "admin-1",
                name: "Alex Admin",
                email: "admin@example.invalid",
                role: "organisation_administrator",
                activeSessions: 1,
              },
              {
                userId: "con-1",
                name: "Casey Consultant",
                email: "casey@example.invalid",
                role: rolesByUser["con-1"],
                activeSessions: 1,
              },
              {
                userId: "client-1",
                name: "Dana Client",
                email: "dana@example.invalid",
                role: rolesByUser["client-1"],
                activeSessions: 1,
              },
            ],
            pendingInvitations: [],
            retentionPreview: [],
            retentionBytesLabel: "0",
            activeHolds: [],
            dataRegion: "ap-southeast-2",
            mfaMode: "optional",
            mfaGracePeriodDays: 0,
            jira: { configured: false },
            scimDomains: [],
            saml: {
              entityId: "https://app.example.invalid/saml/redbank",
              acsUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/acs",
              metadataUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/metadata",
              loginUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/login",
            },
            sso: {
              protocol: null,
              issuer: null,
              clientId: null,
              entryPoint: null,
              hasCertificate: false,
              scimGroupRolesJson: null,
              groupRolesJson: null,
              emailAttribute: null,
              groupsAttribute: null,
              jitProvisioning: false,
              allowIdpInitiated: false,
              idpEnforcesMfa: false,
            },
          });
        }
        if (url === "/api/app/platform/update-member-role") {
          const body = JSON.parse(String(init?.body)) as {
            userId: string;
            role: string;
          };
          submitted.push(body);
          rolesByUser = { ...rolesByUser, [body.userId]: body.role };
          return json({ ok: true });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/settings"]}>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const caseySelect = (await screen.findByLabelText(
      "Role for casey@example.invalid",
    )) as HTMLSelectElement;
    const caseyForm = caseySelect.closest("form")!;

    // Lowering a consultant to read_only opens a confirmation dialog first.
    fireEvent.change(caseySelect, { target: { value: "read_only" } });
    fireEvent.click(
      within(caseyForm).getByRole("button", { name: "Update role" }),
    );
    expect(submitted).toEqual([]);
    expect(
      screen.getByText("Change Casey Consultant to read only?"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/will not restore their previous engagement roles/i),
    ).toBeInTheDocument();

    // Cancelling leaves the role unchanged and sends no request.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(submitted).toEqual([]);

    // Confirming submits the downgrade.
    fireEvent.click(
      within(caseyForm).getByRole("button", { name: "Update role" }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Change to read only" }),
    );
    await waitFor(() =>
      expect(submitted).toEqual([{ userId: "con-1", role: "read_only" }]),
    );

    // Switching a non-client member to client_user also asks for confirmation.
    const updatedCaseySelect = (await screen.findByLabelText(
      "Role for casey@example.invalid",
    )) as HTMLSelectElement;
    const updatedCaseyForm = updatedCaseySelect.closest("form")!;
    fireEvent.change(updatedCaseySelect, { target: { value: "client_user" } });
    fireEvent.click(
      within(updatedCaseyForm).getByRole("button", { name: "Update role" }),
    );
    expect(submitted).toHaveLength(1);
    expect(
      screen.getByText("Change Casey Consultant to client user?"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/personal API and MCP key in Redbank Security revoked/i),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Change to client user" }),
    );
    await waitFor(() =>
      expect(submitted).toEqual([
        { userId: "con-1", role: "read_only" },
        { userId: "con-1", role: "client_user" },
      ]),
    );

    // Switching between client roles does not show the staff-wipe confirmation.
    const danaSelect = screen.getByLabelText(
      "Role for dana@example.invalid",
    ) as HTMLSelectElement;
    const danaForm = danaSelect.closest("form")!;
    fireEvent.change(danaSelect, {
      target: { value: "client_administrator" },
    });
    fireEvent.click(
      within(danaForm).getByRole("button", { name: "Update role" }),
    );
    await waitFor(() =>
      expect(submitted).toEqual([
        { userId: "con-1", role: "read_only" },
        { userId: "con-1", role: "client_user" },
        { userId: "client-1", role: "client_administrator" },
      ]),
    );
  });

  it("renders Session limits warning for legacy_preserved installs and adopts 15-minute defaults", async () => {
    let adopted = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/app/platform/settings") {
          return json({
            organisationName: "Redbank Security",
            userId: "owner-1",
            grantableRoles: ["organisation_owner", "consultant"],
            members: [],
            pendingInvitations: [],
            retentionPreview: [],
            retentionBytesLabel: "0",
            activeHolds: [],
            dataRegion: "ap-southeast-2",
            mfaMode: "all_users_required",
            mfaGracePeriodDays: 0,
            sessionPolicy: adopted
              ? {
                  idleSeconds: 900,
                  absoluteSeconds: 43200,
                  source: "configured",
                  envOverride: false,
                  defaultIdleSeconds: 900,
                  defaultAbsoluteSeconds: 43200,
                  canAdoptDefaults: false,
                }
              : {
                  idleSeconds: 28800,
                  absoluteSeconds: 43200,
                  source: "legacy_preserved",
                  envOverride: false,
                  defaultIdleSeconds: 900,
                  defaultAbsoluteSeconds: 43200,
                  canAdoptDefaults: true,
                },
            jira: { configured: false },
            scimDomains: [],
            saml: {
              entityId: "https://app.example.invalid/saml/redbank",
              acsUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/acs",
              metadataUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/metadata",
              loginUrl:
                "https://app.example.invalid/api/auth/sso/saml/redbank/login",
            },
            sso: {
              protocol: null,
              issuer: null,
              clientId: null,
              entryPoint: null,
              hasCertificate: false,
              scimGroupRolesJson: null,
              groupRolesJson: null,
              emailAttribute: null,
              groupsAttribute: null,
              jitProvisioning: false,
              allowIdpInitiated: false,
              idpEnforcesMfa: true,
              idpMfaNeedsSaving: !adopted,
            },
          });
        }
        if (url === "/api/app/platform/adopt-default-session-limits") {
          adopted = true;
          return json({
            ok: true,
            data: {
              message:
                "Session limits updated to 15 minutes idle and 12 hours maximum.",
            },
          });
        }
        throw new Error(`unexpected ${url}`);
      }),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <SettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText("Session limits")).toBeInTheDocument();
    expect(
      screen.getByText(
        /This installation kept the earlier 8 hours idle \/ 12 hours maximum limits/,
      ),
    ).toBeInTheDocument();

    expect(screen.getByText(/has no effect for OIDC yet/)).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Switch to 15-minute idle limit" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Adopt 15-minute idle session limit?",
    });
    fireEvent.click(
      within(dialog).getByRole("button", {
        name: "Switch to 15-minute idle limit",
      }),
    );

    await waitFor(() => expect(adopted).toBe(true));
    // The notice is gone after the change, and the message stays.
    expect(
      await screen.findByText(/^Session limits updated to 15 minutes idle/),
    ).toBeVisible();
    await waitFor(() =>
      expect(screen.queryByText(/This installation kept/)).toBeNull(),
    );
    expect(screen.getByText(/^Session limits updated/)).toBeVisible();
  });
});
