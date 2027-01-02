// Package authcore is the auth-core domain. Better Auth-compatible email/password, sessions, 2FA (TOTP/backup codes/OTP), passkeys (WebAuthn), magic links, email verification, password reset, admin plugin, rate limits, login lockout, revoked-session and second-factor guards, account security, invitations, onboarding, and GET /api/app/session.
//
// OWNERSHIP: only the auth-core agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/auth-core.md.
package authcore

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/email"
	"dingodocs/internal/logx"
)

// NewEngine builds the Better Auth engine from deps (exported for tests).
func NewEngine(d *app.Deps) (*Engine, error) {
	mode, err := ParseSignUpMode(d.Config.Get("SIGN_UP_MODE"))
	if err != nil {
		return nil, err
	}
	providers, err := authProviderConfiguration(d.Config.Get)
	if err != nil {
		return nil, err
	}
	origin := d.Config.AuthOrigin()
	rpID := "localhost"
	if u, err := url.Parse(d.Config.AuthURL); err == nil && u.Hostname() != "" {
		rpID = u.Hostname()
	}
	// getTrustedOrigins: baseURL origin, options.trustedOrigins (auth.ts
	// trims TRUSTED_ORIGINS entries), then BETTER_AUTH_TRUSTED_ORIGINS split
	// on "," without trimming (better-auth does not trim them either), with
	// empty entries dropped. Entries may be wildcard patterns.
	trusted := []string{origin}
	trusted = append(trusted, d.Config.TrustedOrigins...)
	if extra := d.Config.Get("BETTER_AUTH_TRUSTED_ORIGINS"); extra != "" {
		for _, o := range strings.Split(extra, ",") {
			if o != "" {
				trusted = append(trusted, o)
			}
		}
	}
	admins := map[string]bool{}
	for _, id := range strings.Split(d.Config.Get("BETTER_AUTH_ADMIN_USER_IDS"), ",") {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			admins[id] = true
		}
	}
	httpClient := hibpClient(d.Config.Get("NODE_EXTRA_CA_CERTS"))
	passwordCheck := pwnedPasswordsWith(httpClient)
	if strings.EqualFold(strings.TrimSpace(d.Config.Get("PASSWORD_BREACH_CHECK")), "false") {
		passwordCheck = func(context.Context, string) (bool, error) { return false, nil }
	}
	env := d.Config.Env
	e := &Engine{
		d:                        d,
		secret:                   d.Config.AuthSecret,
		previousSecret:           d.Config.PreviousAuthSecret,
		names:                    d.Sessions.Names,
		production:               d.Config.Production,
		localIPFallback:          env == "development" || env == "dev" || env == "test" || d.Config.Get("TEST") == "true" || env == "",
		origin:                   origin,
		authBaseURL:              origin + "/api/auth",
		trustedOrigins:           trusted,
		requireEmailVerification: d.Config.Get("REQUIRE_EMAIL_VERIFICATION") != "false",
		signUpMode:               mode,
		adminUserIDs:             admins,
		rpID:                     rpID,
		limiter:                  newRateLimiter(),
		now:                      time.Now,
		isPasswordCompromised:    passwordCheck,
		providers:                providers,
		endSession:               newEndSessionResolver(httpClient),
		notifySem:                make(chan struct{}, maxAdminNotifyInflight),
		notifyTimeout:            defaultAdminNotifyTimeout,
		notifyEmailTimeout:       defaultAdminEmailTimeout,
	}
	e.registerEndpoints()
	return e, nil
}

func (e *Engine) add(path string, methods []string, h func(*rc) (any, error), opts ...func(*endpoint)) {
	ep := &endpoint{path: path, methods: methods, handle: h}
	for _, o := range opts {
		o(ep)
	}
	e.endpoints = append(e.endpoints, ep)
}

var (
	get     = []string{http.MethodGet}
	post    = []string{http.MethodPost}
	getPost = []string{http.MethodGet, http.MethodPost}
)

func formMedia(ep *endpoint) {
	ep.mediaTypes = []string{"application/x-www-form-urlencoded", "application/json"}
}
func noBody(ep *endpoint) { ep.disableBody = true }

func (e *Engine) registerEndpoints() {
	e.add("/sign-in/email", post, e.signInEmail, formMedia)
	e.add("/sign-up/email", post, e.signUpEmail, formMedia)
	e.add("/sign-out", post, e.signOut)
	e.add("/get-session", getPost, e.getSession, noBody)
	e.add("/list-sessions", get, e.listSessions)
	e.add("/revoke-session", post, e.revokeSession)
	e.add("/revoke-sessions", post, e.revokeSessions)
	e.add("/revoke-other-sessions", post, e.revokeOtherSessions)
	e.add("/update-session", post, e.updateSession)
	e.add("/update-user", post, e.updateUser)
	e.add("/change-password", post, e.changePassword)
	e.add("/verify-password", post, e.verifyPassword)
	e.add("/change-email", post, e.changeEmail)
	e.add("/delete-user", post, e.deleteUser)
	e.add("/delete-user/callback", get, e.deleteUserCallback)
	e.add("/request-password-reset", post, e.requestPasswordReset)
	e.add("/reset-password/:token", get, e.requestPasswordResetCallback)
	e.add("/reset-password", post, e.resetPassword)
	e.add("/send-verification-email", post, e.sendVerificationEmail)
	e.add("/verify-email", get, e.verifyEmail)
	e.add("/sign-in/magic-link", post, e.signInMagicLink)
	e.add("/magic-link/verify", get, e.magicLinkVerify)
	e.add("/ok", get, e.ok)
	e.add("/error", get, e.errorPage)
	// twoFactor plugin
	e.add("/two-factor/enable", post, e.twoFactorEnable)
	e.add("/two-factor/disable", post, e.twoFactorDisable)
	e.add("/two-factor/get-totp-uri", post, e.twoFactorGetTOTPURI)
	e.add("/two-factor/verify-totp", post, e.twoFactorVerifyTOTP)
	e.add("/two-factor/verify-backup-code", post, e.twoFactorVerifyBackupCode)
	e.add("/two-factor/generate-backup-codes", post, e.twoFactorGenerateBackupCodes)
	e.add("/two-factor/send-otp", post, e.twoFactorSendOTP)
	e.add("/two-factor/verify-otp", post, e.twoFactorVerifyOTP)
	// passkey plugin
	e.add("/passkey/generate-register-options", get, e.passkeyRegisterOptions)
	e.add("/passkey/generate-authenticate-options", get, e.passkeyAuthenticateOptions)
	e.add("/passkey/verify-registration", post, e.passkeyVerifyRegistration)
	e.add("/passkey/verify-authentication", post, e.passkeyVerifyAuthentication)
	e.add("/passkey/list-user-passkeys", get, e.passkeyList)
	e.add("/passkey/delete-passkey", post, e.passkeyDelete)
	e.add("/passkey/update-passkey", post, e.passkeyUpdate)
	// admin plugin
	e.add("/admin/set-role", post, e.adminSetRole)
	e.add("/admin/get-user", get, e.adminGetUser)
	e.add("/admin/create-user", post, e.adminCreateUser)
	e.add("/admin/update-user", post, e.adminUpdateUser)
	e.add("/admin/list-users", get, e.adminListUsers)
	e.add("/admin/list-user-sessions", post, e.adminListUserSessions)
	e.add("/admin/unban-user", post, e.adminUnbanUser)
	e.add("/admin/ban-user", post, e.adminBanUser)
	e.add("/admin/impersonate-user", post, e.adminImpersonate)
	e.add("/admin/stop-impersonating", post, e.adminStopImpersonating)
	e.add("/admin/revoke-user-session", post, e.adminRevokeUserSession)
	e.add("/admin/revoke-user-sessions", post, e.adminRevokeUserSessions)
	e.add("/admin/remove-user", post, e.adminRemoveUser)
	e.add("/admin/set-user-password", post, e.adminSetUserPassword)
	e.add("/admin/reset-second-factors", post, e.adminResetSecondFactors)
	e.add("/admin/has-permission", post, e.adminHasPermission)
}

// chiPattern converts a Better Auth route template to a chi pattern
// (":token" -> "{token}").
func chiPattern(tpl string) string {
	parts := strings.Split(tpl, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, ":") {
			parts[i] = "{" + p[1:] + "}"
		}
	}
	return strings.Join(parts, "/")
}

// engines maps Deps to the engine built for them (test hooks).
var engines sync.Map

func engineFor(d *app.Deps) *Engine {
	if v, ok := engines.Load(d); ok {
		return v.(*Engine)
	}
	return nil
}

// Register installs this domain's routes and cross-domain ports.
func Register(r app.Router, d *app.Deps) error {
	engine, err := NewEngine(d)
	if err != nil {
		return err
	}
	engines.Store(d, engine)
	if _, noop := d.Email.(email.Noop); noop && engine.requireEmailVerification {
		// integrations-ops.Provide installs the real sender before Register;
		// a Noop here means verification, reset, magic-link and invitation
		// mail is dropped while sign-in still requires a verified email.
		logx.Warn("auth.email.noop_sender", map[string]any{"requireEmailVerification": true})
	}
	security := &AccountSecurity{d: d}
	d.Services.SetAccountSecurity(security)
	d.Services.SetAuthSessions(authSessions{engine})
	seen := map[string]bool{}
	for _, ep := range engine.endpoints {
		p := "/api/auth" + chiPattern(ep.path)
		if seen[p] {
			continue
		}
		seen[p] = true
		// Every method: unsupported ones get Better Auth's bare 404.
		r.Root.Handle(p, engine)
		r.Root.Handle(p+"/", engine)
	}
	// Every other /api/auth/* path reaches the engine too, so it is rate
	// limited and answered with better-call's bare 404 (not the JSON 404
	// envelope). auth-federation's more specific routes still win in chi.
	r.Root.Handle("/api/auth/*", engine)
	a := &appAPI{d: d, engine: engine, security: security}
	r.App.Get("/api/app/session", a.session)
	r.App.Get("/api/app/authcore/account-security", a.accountSecurity)
	r.App.Post("/api/app/authcore/revoke-own-session", a.revokeOwnSession)
	r.App.Get("/api/app/authcore/onboarding", a.onboarding)
	r.App.Post("/api/app/authcore/create-organisation", a.createOrganisation)
	r.App.Get("/api/app/authcore/invite/{token}", a.invitation)
	r.App.Post("/api/app/authcore/invite/{token}/accept", a.acceptInvitation)
	r.App.Get("/api/app/authcore/auth-config", a.authConfig)
	return nil
}
