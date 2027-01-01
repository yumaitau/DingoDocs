import { describe, expect, it } from "vitest";
import type { AppSession } from "@/lib/session";
import { guardDecision } from "./guards";

const base: AppSession = {
  user: {
    id: "u",
    name: "U",
    email: "u@example.com",
    emailVerified: true,
    image: null,
    timeZone: "Australia/Sydney",
    twoFactorEnabled: false,
    role: "user",
  },
  session: { id: "s", expiresAt: "", createdAt: "" },
  organisation: {
    organisationId: "o",
    slug: "o",
    name: "Org",
    role: "consultant",
    timeZone: "Australia/Sydney",
  },
  isClient: false,
  mfa: { inScope: false, satisfied: false, blocked: false },
};
const at = (pathname: string, search = "") => ({ pathname, search });

describe("guardDecision (Next layout parity)", () => {
  it("sends anonymous users to sign-in with next", () => {
    expect(guardDecision("app", null, at("/engagements", "?q=1"))).toBe(
      "/sign-in?next=%2Fengagements%3Fq%3D1",
    );
  });
  it("leaves public and auth routes alone", () => {
    expect(guardDecision("public", null, at("/"))).toBeNull();
    expect(guardDecision("auth", null, at("/sign-in"))).toBeNull();
  });
  it("sends users without an organisation to onboarding", () => {
    expect(
      guardDecision("app", { ...base, organisation: null }, at("/dashboard")),
    ).toBe("/onboarding");
  });
  it("sends client roles to the portal and internal roles out of it", () => {
    expect(
      guardDecision("app", { ...base, isClient: true }, at("/dashboard")),
    ).toBe("/portal");
    expect(guardDecision("portal", base, at("/portal"))).toBe("/dashboard");
    expect(
      guardDecision("portal", { ...base, isClient: true }, at("/portal")),
    ).toBeNull();
  });
  it("forces MFA enrolment but lets the security page render", () => {
    const blocked = {
      ...base,
      mfa: { inScope: true, satisfied: false, blocked: true },
    };
    expect(guardDecision("app", blocked, at("/dashboard"))).toBe(
      "/account/security",
    );
    expect(guardDecision("app", blocked, at("/account/security"))).toBeNull();
    expect(
      guardDecision(
        "app",
        { ...blocked, isClient: true },
        at("/account/security"),
      ),
    ).toBeNull();
  });
  it("keeps a client on the security page once MFA is set up, so the recovery codes stay readable", () => {
    const enrolled = {
      ...base,
      isClient: true,
      mfa: { inScope: true, satisfied: true, blocked: false },
    };
    expect(guardDecision("app", enrolled, at("/account/security"))).toBeNull();
    expect(guardDecision("app", enrolled, at("/clients"))).toBe("/portal");
  });
  it("handles revoked sessions", () => {
    expect(
      guardDecision("app", { ...base, revoked: true }, at("/dashboard")),
    ).toBe("/sign-in?error=session_revoked");
  });
});
