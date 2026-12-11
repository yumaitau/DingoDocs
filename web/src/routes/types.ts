import type { RouteObject } from "react-router";

/**
 * Which shell/guard wraps a route (mirrors the Next route groups):
 *  - "public": no session needed (landing, sign-in/up, reset, invite shell)
 *  - "auth":   (auth) group layout — split artwork panel, public
 *  - "app":    (app) group — session + organisation + MFA guard, AppShell;
 *              client roles are redirected to /portal (except blocked MFA
 *              on /account/security)
 *  - "portal": (portal) group — client roles only, ClientPortalShell
 *  - "bare":   needs a session but renders its own chrome (onboarding,
 *              /account/preferences which picks the shell by role, invite)
 */
export type RouteGroup = "public" | "auth" | "app" | "portal" | "bare";

/**
 * A domain route. `path` is the exact Next.js path with [param] → :param.
 * `lazy` returns `{ Component }` (react-router lazy route contract).
 * Keep paths identical to the Next app: tests navigate to them directly.
 */
export type DomainRoute = {
  path: string;
  group: RouteGroup;
  lazy: NonNullable<RouteObject["lazy"]>;
};

export type DomainRoutes = DomainRoute[];
