import { describe, expect, it } from "vitest";
import {
  federationErrorMessage,
  samlServiceProviderUrls,
  SSO_FAILED_MESSAGE,
  SSO_TWO_FACTOR_MESSAGE,
  SECOND_FACTOR_REQUIRED_MESSAGE,
  ssoTarget,
} from "./saml-paths";

describe("federation sign-in helpers", () => {
  it("builds per-organisation SP URLs with the metadata URL as entity ID", () => {
    expect(
      samlServiceProviderUrls("https://app.example/api/auth/", "acme-1"),
    ).toEqual({
      entityId: "https://app.example/api/auth/sso/saml/acme-1/metadata",
      metadataUrl: "https://app.example/api/auth/sso/saml/acme-1/metadata",
      acsUrl: "https://app.example/api/auth/sso/saml/acme-1/acs",
      loginUrl: "https://app.example/api/auth/sso/saml/acme-1/login",
    });
  });

  it("maps SSO error codes to the sign-in messages", () => {
    expect(
      federationErrorMessage(new URLSearchParams("error=sso_failed")),
    ).toBe(SSO_FAILED_MESSAGE);
    expect(
      federationErrorMessage(
        new URLSearchParams("error=two_factor_required&method=sso"),
      ),
    ).toBe(SSO_TWO_FACTOR_MESSAGE);
    expect(
      federationErrorMessage(new URLSearchParams("error=two_factor_required")),
    ).toBe(SECOND_FACTOR_REQUIRED_MESSAGE);
    expect(
      federationErrorMessage(new URLSearchParams("error=session_revoked")),
    ).toBe("");
  });

  it("routes emails to discovery and slugs to their login URL", () => {
    expect(ssoTarget(" Me@Corp.Example ", "/x", "http://localhost")).toEqual({
      kind: "discover",
      email: "me@corp.example",
    });
    expect(ssoTarget("Acme-1", "/findings?a=1", "http://localhost")).toEqual({
      kind: "login",
      url: "http://localhost/api/auth/sso/saml/acme-1/login?callbackURL=%2Ffindings%3Fa%3D1",
    });
    expect(ssoTarget("not a slug!", "/", "http://localhost")).toEqual({
      kind: "invalid",
      message: "Enter your work email or your organisation's SSO name.",
    });
  });
});
