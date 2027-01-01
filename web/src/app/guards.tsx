/**
 * Route-group guards: the client-side equivalent of the server layouts
 * src/app/(app)/layout.tsx, (portal)/portal/layout.tsx and the per-page
 * requirePageSession() calls. The Go server already redirected cookie-less
 * requests for protected paths (src/proxy.ts parity); these guards handle
 * the rest using GET /api/app/session.
 *
 * Redirect rules (must stay identical to the Next layouts):
 *  app:    no session -> /sign-in?next=<path>; revoked -> /sign-in?error=session_revoked;
 *          no organisation -> /onboarding; MFA blocked and not
 *          /account/security -> /account/security; client role (except on
 *          /account/security, where finishing MFA enrolment must leave the new
 *          recovery codes on screen) -> /portal
 *  portal: no session -> /sign-in?next=<path>; no organisation -> /onboarding;
 *          internal role -> /dashboard; MFA blocked -> /account/security
 *  bare:   no session -> /sign-in?next=<path>
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { Navigate, Outlet, useLocation } from "react-router";
import { Loading } from "@/components/ui/loading";
import { AppShell, ClientPortalShell } from "@/domains/platform/shells";
import {
  fetchSession,
  isSigningOut,
  markSigningOut,
  SessionProvider,
  sessionQueryKey,
  type AppSession,
} from "@/lib/session";
import type { RouteGroup } from "@/routes/types";

const ACCOUNT_SECURITY = "/account/security";

function isAccountSecurityPath(pathname: string) {
  return (
    pathname === ACCOUNT_SECURITY || pathname.startsWith(`${ACCOUNT_SECURITY}/`)
  );
}

export function guardDecision(
  group: RouteGroup,
  session: AppSession | null,
  location: { pathname: string; search: string },
): string | null {
  if (group === "public" || group === "auth") return null;
  if (!session)
    return `/sign-in?next=${encodeURIComponent(location.pathname + location.search)}`;
  if (session.revoked) return "/sign-in?error=session_revoked";
  if (group === "bare") return null;
  if (!session.organisation) return "/onboarding";
  const onSecurity = isAccountSecurityPath(location.pathname);
  if (group === "app") {
    if (session.mfa.blocked && !onSecurity) return ACCOUNT_SECURITY;
    if (session.isClient && !onSecurity) return "/portal";
    return null;
  }
  // portal
  if (!session.isClient) return "/dashboard";
  if (session.mfa.blocked) return ACCOUNT_SECURITY;
  return null;
}

export function GroupGuard({
  group,
}: {
  group: Exclude<RouteGroup, "public" | "auth">;
}) {
  const location = useLocation();
  const client = useQueryClient();
  useEffect(() => () => markSigningOut(client, false), [client]);
  const query = useQuery({
    queryKey: sessionQueryKey,
    queryFn: fetchSession,
    // The findings workspace handles expired sessions inline on reconnect.
    // A simultaneous session redirect would unmount its unsaved editors.
    refetchOnReconnect: !(
      group === "app" &&
      location.pathname.startsWith("/engagements/") &&
      new URLSearchParams(location.search).get("view") === "findings"
    ),
    staleTime: 30_000,
  });
  if (isSigningOut(client)) return <Loading />;
  if (query.isPending) return <Loading />;
  if (query.isError) throw query.error;
  const session = query.data ?? null;
  const redirect = guardDecision(group, session, location);
  if (redirect) return <Navigate to={redirect} replace />;
  const content = (
    <SessionProvider value={session}>
      <Outlet />
    </SessionProvider>
  );
  if (group === "bare" || !session?.organisation) return content;
  const props = {
    organisationName: session.organisation.name,
    userName: session.user.name || session.user.email,
  };
  return group === "portal" || session.isClient ? (
    <ClientPortalShell {...props}>{content}</ClientPortalShell>
  ) : (
    <AppShell {...props}>{content}</AppShell>
  );
}
