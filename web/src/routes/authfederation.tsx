// auth-federation routes. OWNED BY auth-federation. SSO/OAuth flows are
// server redirects (/api/auth/*); the Next app had no federation pages.
// The sign-in page (auth-core) renders FederatedSignIn and the settings
// page (platform) renders ScimSettingsSection / SamlServiceProviderSection
// from @/domains/authfederation, so this table is intentionally empty.
import type { DomainRoutes } from "./types";

export const routes: DomainRoutes = [];
