// Package authfederation is the auth-federation domain. Social + generic OAuth/OIDC (Google, GitHub, Entra ID, custom OIDC), oAuthProxy, per-organisation SAML SSO (login, ACS, metadata, discover/continue), SSO policy, SCIM 2.0 (Users, Groups, tokens, domain verification).
//
// OWNERSHIP: only the auth-federation agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/auth-federation.md.
package authfederation

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/authfederation/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
