// Package authcore is the auth-core domain. Better Auth-compatible email/password, sessions, 2FA (TOTP/backup codes/OTP), passkeys (WebAuthn), magic links, email verification, password reset, admin plugin, rate limits, login lockout, revoked-session and second-factor guards, account security, invitations, onboarding, and GET /api/app/session.
//
// OWNERSHIP: only the auth-core agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/auth-core.md.
package authcore

import "dingodocs/internal/app"

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/authcore/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}
