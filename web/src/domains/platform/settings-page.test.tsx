import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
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
});
