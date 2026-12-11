// auth-core routes. OWNED BY auth-core: only that agent edits this file and
// web/src/domains/authcore/**.
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [
  {
    path: "/sign-in",
    group: "auth",
    lazy: () =>
      import("@/domains/authcore/sign-in-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/sign-in/two-factor",
    group: "auth",
    lazy: () =>
      import("@/domains/authcore/two-factor-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/sign-up",
    group: "auth",
    lazy: () =>
      import("@/domains/authcore/sign-up-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/forgot-password",
    group: "auth",
    lazy: () =>
      import("@/domains/authcore/password-pages").then((m) => ({
        Component: m.ForgotPasswordPage,
      })),
  },
  {
    path: "/reset-password",
    group: "auth",
    lazy: () =>
      import("@/domains/authcore/password-pages").then((m) => ({
        Component: m.ResetPasswordPage,
      })),
  },
  {
    path: "/account/security",
    group: "app",
    lazy: () =>
      import("@/domains/authcore/account-security-page").then((m) => ({
        Component: m.default,
      })),
  },
  {
    path: "/onboarding",
    group: "bare",
    lazy: () =>
      import("@/domains/authcore/onboarding-invite").then((m) => ({
        Component: m.OnboardingPage,
      })),
  },
  {
    // The Next page redirected to sign-in itself (no layout guard), so it is
    // public here and InvitationPage redirects on 401.
    path: "/invite/:token",
    group: "public",
    lazy: () =>
      import("@/domains/authcore/onboarding-invite").then((m) => ({
        Component: m.InvitationPage,
      })),
  },
];
