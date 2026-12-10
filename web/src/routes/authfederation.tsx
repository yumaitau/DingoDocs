// auth-federation routes. OWNED BY auth-federation. SSO/OAuth flows are
// server redirects (/api/auth/*); the sign-in page (auth-core) renders the
// provider buttons from GET /api/app/authfederation/providers. Add SPA
// routes here only if a federation flow needs its own page.
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [];
