// Ports src/lib/auth/two-factor.test.ts and src/lib/auth/client.test.ts,
// plus the sign-in page's error mapping.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  authClient,
  authNavigation,
  base64urlToBuffer,
  bufferToBase64url,
  isSafeAuthRedirect,
  signOut,
} from "./auth-client";
import { formatDateTime } from "./account-security-page";
import { initialSignInError } from "./sign-in-page";
import {
  formatTotpSecret,
  invitationTokenFromPath,
  normaliseOtpCode,
  totpSecretFromUri,
  twoFactorChallengePath,
} from "./two-factor";

describe("totpSecretFromUri", () => {
  it("extracts the base32 secret from an otpauth URI", () => {
    expect(
      totpSecretFromUri(
        "otpauth://totp/DingoDocs:admin%40dingodocs.local?secret=JBSWY3DPEHPK3PXP&issuer=DingoDocs&algorithm=SHA1&digits=6&period=30",
      ),
    ).toBe("JBSWY3DPEHPK3PXP");
  });

  it.each([
    null,
    "",
    "not a uri",
    "https://example.com/?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/DingoDocs?issuer=DingoDocs",
    "otpauth://totp/DingoDocs?secret=not-base32!",
  ])("returns null for %s", (value) => {
    expect(totpSecretFromUri(value)).toBeNull();
  });
});

describe("formatTotpSecret", () => {
  it("groups the secret into blocks of four", () => {
    expect(formatTotpSecret("JBSWY3DPEHPK3PXP")).toBe("JBSW Y3DP EHPK 3PXP");
  });
});

describe("normaliseOtpCode", () => {
  it("removes spaces and dashes", () => {
    expect(normaliseOtpCode(" 123 456 ")).toBe("123456");
    expect(normaliseOtpCode("abcde-12345")).toBe("abcde12345");
  });
});

describe("twoFactorChallengePath", () => {
  it("preserves a same-origin next path", () => {
    expect(twoFactorChallengePath("/engagements/abc?view=findings")).toBe(
      "/sign-in/two-factor?next=%2Fengagements%2Fabc%3Fview%3Dfindings",
    );
  });

  it.each([null, "https://evil.example", "//evil.example", "/\\evil.example"])(
    "falls back to the dashboard for %s",
    (value) => {
      expect(twoFactorChallengePath(value)).toBe(
        "/sign-in/two-factor?next=%2Fdashboard",
      );
    },
  );
});

describe("invitationTokenFromPath", () => {
  it("reads the token from an internal invite path", () => {
    expect(invitationTokenFromPath("/invite/abcdefghijklmnop1234")).toBe(
      "abcdefghijklmnop1234",
    );
    expect(invitationTokenFromPath("/invite/short")).toBeUndefined();
  });
});

describe("initialSignInError", () => {
  it("explains when an email link needs the second factor", () => {
    expect(
      initialSignInError(new URLSearchParams("error=two_factor_required")),
    ).toBe(
      "This account uses an authenticator app. Sign in with your password and code.",
    );
    expect(
      initialSignInError(new URLSearchParams("error=session_revoked")),
    ).toBe(
      "An administrator signed you out of this organisation. Sign in again to continue.",
    );
    expect(initialSignInError(new URLSearchParams("error=USER_DISABLED"))).toBe(
      "This account has been disabled. Contact an administrator.",
    );
    expect(initialSignInError(new URLSearchParams("error=BANNED_USER"))).toBe(
      "This account has been suspended. Contact an administrator.",
    );
    expect(initialSignInError(new URLSearchParams(""))).toBe("");
  });
});

describe("auth client", () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each(["google", "github", "microsoft-entra-id", "corporate-sso"])(
    "sends %s through the social endpoint",
    async (provider) => {
      const fetch = vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            url: "https://id.example/authorize",
            redirect: false,
          }),
          { headers: { "content-type": "application/json" } },
        ),
      );
      vi.stubGlobal("fetch", fetch);
      const result = await authClient.signIn.social({
        provider,
        callbackURL: "/dashboard",
      });
      expect(result.error).toBeNull();
      const [url, options] = fetch.mock.calls[0];
      expect(String(url)).toMatch(/\/api\/auth\/sign-in\/social$/);
      expect(JSON.parse(options.body)).toMatchObject({
        provider,
        callbackURL: "/dashboard",
      });
    },
  );

  it("returns Better Auth error bodies as { error } without throwing", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            message: "Invalid email or password",
            code: "INVALID_EMAIL_OR_PASSWORD",
          }),
          { status: 401, statusText: "Unauthorized" },
        ),
      ),
    );
    const result = await authClient.signIn.email({
      email: "a@b.co",
      password: "x",
    });
    expect(result.data).toBeNull();
    expect(result.error).toMatchObject({
      status: 401,
      code: "INVALID_EMAIL_OR_PASSWORD",
      message: "Invalid email or password",
    });
  });

  it("round trips base64url buffers", () => {
    const value = "AQIDBAUGBwgJ_-8";
    expect(bufferToBase64url(base64urlToBuffer(value))).toBe(value);
  });

  it("follows a provider logout URL returned by sign-out (redirectPlugin)", async () => {
    const fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          success: true,
          url: "https://idp.example/logout?id_token_hint=x",
          redirect: true,
        }),
      ),
    );
    vi.stubGlobal("fetch", fetch);
    const navigateSpy = vi
      .spyOn(authNavigation, "navigate")
      .mockImplementation(() => {});
    try {
      const result = await signOut({ callbackURL: "/sign-in" });
      expect(result.error).toBeNull();
      expect(navigateSpy).toHaveBeenCalledWith(
        "https://idp.example/logout?id_token_hint=x",
      );
      const [url, options] = fetch.mock.calls[0];
      expect(String(url)).toMatch(/\/api\/auth\/sign-out$/);
      expect(JSON.parse(options.body)).toEqual({ callbackURL: "/sign-in" });
    } finally {
      navigateSpy.mockRestore();
    }
  });

  it("does not navigate when sign-out returns no provider URL or an unsafe URL", async () => {
    const navigateSpy = vi
      .spyOn(authNavigation, "navigate")
      .mockImplementation(() => {});
    try {
      vi.stubGlobal(
        "fetch",
        vi
          .fn()
          .mockResolvedValue(new Response(JSON.stringify({ success: true }))),
      );
      const result = await signOut();
      expect(result.data).toEqual({ success: true });
      expect(navigateSpy).not.toHaveBeenCalled();

      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          new Response(
            JSON.stringify({
              success: true,
              url: "//evil.example/phish",
              redirect: true,
            }),
          ),
        ),
      );
      await signOut();
      expect(navigateSpy).not.toHaveBeenCalled();
    } finally {
      navigateSpy.mockRestore();
    }
  });

  it("rejects protocol-relative, malformed, and script auth redirects", () => {
    for (const safe of [
      "/dashboard",
      "/sign-in?next=%2Fclients",
      "https://idp.example/logout",
      "http://localhost:3000/callback",
    ])
      expect(isSafeAuthRedirect(safe)).toBe(true);
    for (const unsafe of [
      "",
      "//evil.example/phish",
      "https:evil.example",
      "https://",
      "https://user:pass@idp.example/logout",
      "javascript:alert(1)",
      "/ok\r\nSet-Cookie: x=1",
      "/ok\u0007bell",
      "/\\evil.example",
    ])
      expect(isSafeAuthRedirect(unsafe)).toBe(false);
  });

  it("handles missing or null WebAuthn credentials without throwing", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(
        async () =>
          new Response(
            JSON.stringify({
              challenge: "AQID",
              rp: { name: "DingoDocs", id: "localhost" },
              user: { id: "AQID", name: "a@b.co", displayName: "A" },
              pubKeyCredParams: [{ alg: -7, type: "public-key" }],
            }),
            { headers: { "content-type": "application/json" } },
          ),
      ),
    );
    const original = Object.getOwnPropertyDescriptor(navigator, "credentials");
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: {
        get: vi.fn().mockResolvedValue(null),
        create: vi.fn().mockResolvedValue(null),
      },
    });
    try {
      const signInRes = await authClient.signIn.passkey();
      expect(signInRes.data).toBeNull();
      expect(signInRes.error?.code).toBe("AUTH_CANCELLED");

      const addRes = await authClient.passkey.addPasskey({ name: "Key" });
      expect(addRes.data).toBeNull();
      expect(addRes.error?.code).toBe("ERROR_CEREMONY_ABORTED");

      Object.defineProperty(navigator, "credentials", {
        configurable: true,
        value: undefined,
      });
      const unsupportedSignIn = await authClient.signIn.passkey();
      expect(unsupportedSignIn.data).toBeNull();
      expect(unsupportedSignIn.error?.code).toBe("AUTH_CANCELLED");

      const unsupportedAdd = await authClient.passkey.addPasskey({
        name: "Key",
      });
      expect(unsupportedAdd.data).toBeNull();
      expect(unsupportedAdd.error?.code).toBe("ERROR_CEREMONY_ABORTED");
    } finally {
      if (original) Object.defineProperty(navigator, "credentials", original);
      else Reflect.deleteProperty(navigator, "credentials");
    }
  });

  it("formats account security timestamps safely on invalid dates or time zones", () => {
    expect(formatDateTime(null, "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime("not-a-date", "Australia/Sydney")).toBe("Not set");
    expect(formatDateTime("2026-07-01T00:00:00Z", "Invalid/Zone")).toBe(
      "2026-07-01T00:00:00.000Z",
    );
  });
});
