// auth-core routes. OWNED BY auth-core: only that agent edits this file and
// web/src/domains/authcore/**.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "auth-core";

export const routes: DomainRoutes = [
  { path: "/sign-in", group: "auth", lazy: placeholder("Sign in", owner) },
  {
    path: "/sign-in/two-factor",
    group: "auth",
    lazy: placeholder("Two-factor verification", owner),
  },
  {
    path: "/sign-up",
    group: "auth",
    lazy: placeholder("Create account", owner),
  },
  {
    path: "/forgot-password",
    group: "auth",
    lazy: placeholder("Forgot password", owner),
  },
  {
    path: "/reset-password",
    group: "auth",
    lazy: placeholder("Reset password", owner),
  },
  {
    path: "/account/security",
    group: "app",
    lazy: placeholder("Account security", owner),
  },
  {
    path: "/onboarding",
    group: "bare",
    lazy: placeholder("Create an organisation", owner),
  },
  {
    path: "/invite/:token",
    group: "public",
    lazy: placeholder("Organisation invitation", owner),
  },
];
