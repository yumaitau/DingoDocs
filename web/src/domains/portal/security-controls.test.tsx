import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionProvider, type AppSession } from "@/lib/session";
import { SecurityControls } from "@/domains/authcore";
import {
  formatTotpSecret,
  normaliseOtpCode,
  totpSecretFromUri,
} from "@/domains/authcore/two-factor";
import PortalSecurityPage from "./security-page";

const session = (twoFactorEnabled: boolean): AppSession => ({
  user: {
    id: "u",
    name: "Portal",
    email: "portal@example.com",
    emailVerified: true,
    image: null,
    timeZone: "UTC",
    twoFactorEnabled,
    role: null,
  },
  session: { id: "s", expiresAt: "", createdAt: "" },
  organisation: {
    organisationId: "o",
    slug: "o",
    name: "Org",
    role: "client_user",
    timeZone: "UTC",
  },
  isClient: true,
  mfa: { inScope: true, satisfied: twoFactorEnabled, blocked: false },
});

type Reply = { status?: number; body: unknown };

function mockFetch(handler: (path: string, body: unknown) => Reply) {
  const calls: Array<{
    path: string;
    method: string;
    body: unknown;
    headers: Headers;
  }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = new URL(input, "http://localhost");
      const body = init.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({
        path: url.pathname + url.search,
        method: init.method ?? "GET",
        body,
        headers: new Headers(init.headers),
      });
      const reply = handler(url.pathname, body);
      return new Response(JSON.stringify(reply.body), {
        status: reply.status ?? 200,
      });
    }),
  );
  return calls;
}

function renderControls(node: React.ReactNode, twoFactorEnabled = false) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <SessionProvider value={session(twoFactorEnabled)}>
        {node}
      </SessionProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("two-factor helpers", () => {
  it("mirror src/lib/auth/two-factor.ts", () => {
    expect(
      totpSecretFromUri(
        "otpauth://totp/DingoDocs:a?secret=jbsw y3dp&issuer=DingoDocs",
      ),
    ).toBe("JBSWY3DP");
    expect(totpSecretFromUri("https://example.com/?secret=JBSW")).toBeNull();
    expect(totpSecretFromUri("otpauth://totp/x?secret=not-base32!")).toBeNull();
    expect(formatTotpSecret("JBSWY3DPEHPK3PXP")).toBe("JBSW Y3DP EHPK 3PXP");
    expect(normaliseOtpCode("123 45-6")).toBe("123456");
  });
});

describe("portal SecurityControls", () => {
  it("is rendered on the portal security page above the devices", async () => {
    mockFetch(() => ({ body: { devices: [], currentSessionId: "s" } }));
    renderControls(<PortalSecurityPage />);
    expect(
      await screen.findByRole("heading", { name: "Password" }),
    ).toBeVisible();
    expect(screen.getByRole("heading", { name: "Passkeys" })).toBeVisible();
    expect(
      screen.getByRole("heading", { name: "Multi-factor authentication" }),
    ).toBeVisible();
    expect(
      screen.getByRole("heading", { name: "Signed-in devices" }),
    ).toBeVisible();
  });

  it("changes the password through /api/auth/change-password", async () => {
    const calls = mockFetch(() => ({ body: { token: null } }));
    renderControls(<SecurityControls />);
    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "old-password-123" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "a-new-password-123" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "different-password" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The new passwords do not match.",
    );
    expect(calls).toHaveLength(0);
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "a-new-password-123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Password changed.",
    );
    const post = calls.find((c) => c.path === "/api/auth/change-password")!;
    expect(post.method).toBe("POST");
    expect(post.body).toEqual({
      currentPassword: "old-password-123",
      newPassword: "a-new-password-123",
      revokeOtherSessions: true,
    });
  });

  it("explains a missing credential account", async () => {
    mockFetch(() => ({
      status: 400,
      body: {
        code: "CREDENTIAL_ACCOUNT_NOT_FOUND",
        message: "Credential account not found",
      },
    }));
    renderControls(<SecurityControls />);
    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "x" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "a-new-password-123" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "a-new-password-123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This account has no password yet.",
    );
  });

  it("enrols TOTP, shows recovery codes and verifies the code", async () => {
    const calls = mockFetch((path) => {
      if (path === "/api/auth/two-factor/enable")
        return {
          body: {
            method: "totp",
            totpURI:
              "otpauth://totp/DingoDocs:p?secret=JBSWY3DPEHPK3PXP&issuer=DingoDocs",
            backupCodes: ["code-1", "code-2"],
          },
        };
      if (path === "/api/auth/two-factor/verify-totp")
        return { body: { token: "t" } };
      return { body: null };
    });
    renderControls(<SecurityControls />);
    fireEvent.change(screen.getByLabelText("Current password to enrol MFA"), {
      target: { value: "pw" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Enrol MFA" }));
    expect(
      await screen.findByRole("heading", {
        name: "Finish authenticator setup",
      }),
    ).toBeVisible();
    expect(screen.getByLabelText("Setup key")).toHaveValue(
      "JBSW Y3DP EHPK 3PXP",
    );
    expect(
      screen.getByRole("list", { name: "Recovery codes" }),
    ).toHaveTextContent("code-1code-2");
    expect(
      screen.getByRole("button", { name: "Restart enrolment" }),
    ).toBeVisible();

    // The secret is drawn in the page, never fetched as an image.
    expect(
      screen.getByRole("img", { name: "QR code for your authenticator app" })
        .tagName,
    ).toBe("svg");
    const uri =
      "otpauth://totp/DingoDocs:p?secret=JBSWY3DPEHPK3PXP&issuer=DingoDocs";
    expect(screen.getByRole("link", { name: "Open it here" })).toHaveAttribute(
      "href",
      uri,
    );
    const writeText = vi.fn(async () => {});
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    fireEvent.click(screen.getByRole("button", { name: "Copy all" }));
    expect(await screen.findByText("Recovery codes copied.")).toBeVisible();
    expect(writeText).toHaveBeenCalledWith("code-1\ncode-2");
    const download = screen.getByRole("link", { name: "Download" });
    expect(download).toHaveAttribute(
      "download",
      "dingodocs-recovery-codes.txt",
    );
    expect(decodeURIComponent(download.getAttribute("href")!)).toContain(
      "code-1\ncode-2\n",
    );
    fireEvent.change(screen.getByLabelText("Authenticator code"), {
      target: { value: "123 456" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify and enable" }));
    expect(
      await screen.findByText("Multi-factor authentication is now enabled."),
    ).toBeVisible();
    expect(
      calls.find((c) => c.path === "/api/auth/two-factor/enable")!.body,
    ).toEqual({ password: "pw" });
    expect(
      calls.find((c) => c.path === "/api/auth/two-factor/verify-totp")!.body,
    ).toEqual({ code: "123456" });
    expect(
      screen.queryByRole("heading", { name: "Finish authenticator setup" }),
    ).toBeNull();
  });

  it("surfaces Better Auth error messages for MFA enrolment", async () => {
    mockFetch(() => ({
      status: 400,
      body: { code: "INVALID_PASSWORD", message: "Invalid password" },
    }));
    renderControls(<SecurityControls />);
    fireEvent.change(screen.getByLabelText("Current password to enrol MFA"), {
      target: { value: "bad" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Enrol MFA" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Invalid password");
    // Beside the form it belongs to, not at the end of the page.
    expect(alert.closest("section")).toContainElement(
      screen.getByRole("heading", { name: "Multi-factor authentication" }),
    );
  });

  it("replaces recovery codes when MFA is enabled", async () => {
    const calls = mockFetch(() => ({
      body: { status: true, backupCodes: ["new-1"] },
    }));
    renderControls(<SecurityControls />, true);
    expect(screen.getByText("MFA enabled")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Enrol MFA" })).toBeNull();
    fireEvent.change(
      screen.getByLabelText("Current password to replace recovery codes"),
      { target: { value: "pw" } },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Replace recovery codes" }),
    );
    expect(
      await screen.findByText(
        "New recovery codes generated. Previous codes no longer work.",
      ),
    ).toBeVisible();
    expect(calls[0].path).toBe("/api/auth/two-factor/generate-backup-codes");
    expect(calls[0].body).toEqual({ password: "pw" });
    expect(
      screen.getByRole("list", { name: "Recovery codes" }),
    ).toHaveTextContent("new-1");
  });

  it("registers a passkey via the register options and WebAuthn", async () => {
    const calls = mockFetch((path) =>
      path === "/api/auth/passkey/generate-register-options"
        ? {
            body: {
              challenge: "Y2hhbGxlbmdl",
              rp: { name: "DingoDocs", id: "localhost" },
              user: { id: "dXNlcg", name: "p", displayName: "p" },
              pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            },
          }
        : { body: { id: "pk" } },
    );
    const buffer = (text: string) => new TextEncoder().encode(text).buffer;
    const create = vi.fn(async () => ({
      id: "cred",
      rawId: buffer("cred"),
      type: "public-key",
      authenticatorAttachment: "platform",
      getClientExtensionResults: () => ({}),
      response: {
        clientDataJSON: buffer("client"),
        attestationObject: buffer("attest"),
        getTransports: () => ["internal"],
        getPublicKeyAlgorithm: () => -7,
        getPublicKey: () => buffer("pub"),
        getAuthenticatorData: () => buffer("auth"),
      },
    }));
    vi.stubGlobal("navigator", { ...navigator, credentials: { create } });
    renderControls(<SecurityControls />);
    fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));
    expect(
      await screen.findByText("Passkey registered successfully."),
    ).toBeVisible();
    expect(calls[0]).toMatchObject({
      path: "/api/auth/passkey/generate-register-options?name=DingoDocs",
      method: "GET",
    });
    const verify = calls.find(
      (c) => c.path === "/api/auth/passkey/verify-registration",
    )!;
    expect(verify.body).toMatchObject({
      name: "DingoDocs",
      response: {
        id: "cred",
        rawId: "Y3JlZA",
        type: "public-key",
        response: {
          clientDataJSON: "Y2xpZW50",
          attestationObject: "YXR0ZXN0",
          transports: ["internal"],
        },
      },
    });
    const publicKey = (
      create.mock.calls[0] as unknown as [
        { publicKey: { challenge: Uint8Array } },
      ]
    )[0].publicKey;
    expect(new TextDecoder().decode(publicKey.challenge)).toBe("challenge");
  });

  it("says when the browser has no passkey support", async () => {
    mockFetch(() => ({
      body: {
        challenge: "YQ",
        user: { id: "YQ", name: "p", displayName: "p" },
      },
    }));
    vi.stubGlobal("navigator", { ...navigator, credentials: undefined });
    renderControls(<SecurityControls />);
    fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This browser does not support passkeys here.",
    );
  });

  it("maps a cancelled ceremony to Better Auth's message", async () => {
    mockFetch(() => ({
      body: {
        challenge: "YQ",
        user: { id: "YQ", name: "p", displayName: "p" },
      },
    }));
    vi.stubGlobal("navigator", {
      ...navigator,
      credentials: {
        create: vi.fn(async () => {
          throw new DOMException("cancelled", "NotAllowedError");
        }),
      },
    });
    renderControls(<SecurityControls />);
    fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Registration cancelled",
      ),
    );
  });
});
