// Package authfederation is the auth-federation domain. Social + generic OAuth/OIDC (Google, GitHub, Entra ID, custom OIDC), oAuthProxy, per-organisation SAML SSO (login, ACS, metadata, discover/continue), SSO policy, SCIM 2.0 (Users, Groups, tokens, domain verification).
//
// OWNERSHIP: only the auth-federation agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/auth-federation.md.
package authfederation

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
)

type handler struct {
	db          *db.DB
	sessions    *session.Store
	auth        *authz.Resolver
	deps        *app.Deps
	jar         cookieJar
	secret      string
	appOrigin   string // origin of BETTER_AUTH_URL (ctx.context.baseURL origin)
	authBaseURL string // <origin>/api/auth (ctx.context.baseURL)
	cfgAuthURL  string // raw BETTER_AUTH_URL (deploymentAuthBaseURL)
	nodeEnv     string
	production  bool
	origins     *originPolicy
	limiter     *rateLimiter
	saml        *SAMLService
	scim        *ScimService
	domains     *DomainService
	users       *userCreator

	providerConfig *ProviderConfiguration
	providers      *providerRegistry
	clock          func() time.Time
}

func (h *handler) now() time.Time {
	if h.clock != nil {
		return h.clock()
	}
	return time.Now()
}

func (h *handler) sessionCreator(trusts func(context.Context) (bool, error)) *sessionCreator {
	return &sessionCreator{DB: h.db, Sessions: h.sessions, Audit: h.deps.Audit, NodeEnv: h.nodeEnv, AppOrigin: h.appOrigin, Now: h.clock, TrustsIdpMFA: trusts}
}

func (h *handler) internalError(w http.ResponseWriter, r *http.Request, err error) {
	logx.Error("auth.federation.error", map[string]any{"path": r.URL.Path, "error": err.Error(), "requestId": httpx.RequestID(r)})
	writeBAJSON(w, 500, baBody{Message: "Internal Server Error"})
}

// writeErr renders the Better Auth error shape for typed failures.
func (h *handler) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var be *baError
	if errors.As(err, &be) {
		writeBAError(w, be)
		return
	}
	var guard *errSecondFactorRedirect
	if errors.As(err, &guard) {
		redirect(w, guard.Location)
		return
	}
	if e, ok := apperr.As(err); ok && e.Status == 413 {
		writeBAJSON(w, 413, baBody{Message: e.Message})
		return
	}
	h.internalError(w, r, err)
}

func asErr[T error](err error, target *T) bool { return errors.As(err, target) }

// newHandler builds the domain from shared deps.
func newHandler(d *app.Deps) (*handler, error) {
	cfg := d.Config
	authURL := cfg.AuthURL
	appOrigin := cfg.AuthOrigin()
	providerConfig, err := AuthProviderConfiguration(cfg.Get)
	if err != nil {
		return nil, err
	}
	trusted := append([]string{appOrigin}, cfg.TrustedOrigins...)
	if extra := cfg.Get("BETTER_AUTH_TRUSTED_ORIGINS"); extra != "" {
		trusted = append(trusted, strings.Split(extra, ",")...)
	}
	h := &handler{
		db: d.DB, sessions: d.Sessions, auth: d.Auth, deps: d,
		jar:         cookieJar{names: d.Sessions.Names, production: cfg.Production, secret: cfg.AuthSecret},
		secret:      cfg.AuthSecret,
		appOrigin:   appOrigin,
		authBaseURL: appOrigin + "/api/auth",
		cfgAuthURL:  authURL,
		nodeEnv:     cfg.Env,
		production:  cfg.Production,
		origins:     &originPolicy{trusted: trusted, skipAll: cfg.Env == "test"},
		limiter:     newRateLimiter(),
		saml:        &SAMLService{DB: d.DB},
		scim:        &ScimService{DB: d.DB},
		domains:     &DomainService{DB: d.DB, Audit: d.Audit},
		users: &userCreator{DB: d.DB, SignUpMode: func() (string, error) {
			return signUpModeFrom(cfg.Get("SIGN_UP_MODE"))
		}},
		providerConfig: providerConfig,
		providers:      newProviderRegistry(providerConfig, nil),
	}
	return h, nil
}

// betterAuth wraps a /api/auth endpoint with the per-request pieces Better
// Auth applied before the handler: rate limit, then the revoked-session
// before-hook.
func (h *handler) betterAuth(path string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ok, retry := h.limiter.consume(clientIP(r, h.nodeEnv), rateKeyPath(r.URL.Path)); !ok {
			writeRateLimited(w, retry)
			return
		}
		if e, err := revokedSessionGuard(r.Context(), h.db, h.jar, r, path); err != nil {
			h.internalError(w, r, err)
			return
		} else if e != nil {
			writeBAError(w, e)
			return
		}
		next(w, r)
	}
}

// rateKeyPath is the request path below /api/auth (normalizePathname).
func rateKeyPath(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "/api/auth" {
		return "/"
	}
	return strings.TrimPrefix(p, "/api/auth")
}

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/authfederation/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	h, err := newHandler(d)
	if err != nil {
		return err
	}
	root := r.Root

	// Per-organisation SAML SSO (saml-plugin.ts).
	root.Get("/api/auth/sso/saml/{orgSlug}/login", h.betterAuth(SAMLLoginPath, h.samlLogin))
	root.Get("/api/auth/sso/saml/{orgSlug}/metadata", h.betterAuth(SAMLMetadata, h.samlMetadata))
	// The IdP posts cross-site: the SAML prefix is exempt from the origin
	// check (init skipOriginCheck), so no origin validation here.
	root.Post("/api/auth/sso/saml/{orgSlug}/acs", h.betterAuth(SAMLACSPath, h.samlAcs))
	root.Post("/api/auth/sso/discover", h.betterAuth(SSODiscoverPath, h.ssoDiscover))
	root.Get("/api/auth/sso/continue", h.betterAuth(SSOContinuePath, h.ssoContinue))
	// Retired shared ACS (410).
	root.Get("/api/auth/saml/acs", retiredACS)
	root.Post("/api/auth/saml/acs", retiredACS)

	// OAuth / OIDC (core social sign-in, genericOAuth, account linking).
	root.Post("/api/auth/sign-in/social", h.betterAuth("/sign-in/social", h.signInSocial))
	root.Get("/api/auth/callback/{id}", h.betterAuth("/callback/:id", h.callbackOAuth))
	root.Post("/api/auth/callback/{id}", h.betterAuth("/callback/:id", h.callbackOAuth))
	root.Get("/api/auth/callback/{id}/oauth-proxy", h.betterAuth("/callback/:id/oauth-proxy", h.oauthProxyCompletion))
	root.Get("/api/auth/oauth-proxy-callback", h.betterAuth("/oauth-proxy-callback", h.oauthProxyCompletion))
	root.Post("/api/auth/link-social", h.betterAuth("/link-social", h.linkSocial))
	root.Post("/api/auth/unlink-account", h.betterAuth("/unlink-account", h.unlinkAccount))
	root.Get("/api/auth/list-accounts", h.betterAuth("/list-accounts", h.listAccounts))
	root.Post("/api/auth/get-access-token", h.betterAuth("/get-access-token", h.getAccessToken))
	root.Post("/api/auth/refresh-token", h.betterAuth("/refresh-token", h.refreshToken))
	root.Get("/api/auth/account-info", h.betterAuth("/account-info", h.accountInfo))

	// SCIM 2.0.
	root.Get("/api/scim/v2/Users", h.scimListUsers)
	root.Post("/api/scim/v2/Users", h.scimCreateUser)
	root.Get("/api/scim/v2/Users/{id}", h.scimGetUser)
	root.Patch("/api/scim/v2/Users/{id}", h.scimPatchUser)
	root.Delete("/api/scim/v2/Users/{id}", h.scimDeleteUser)
	root.Get("/api/scim/v2/Groups", h.scimListGroups)
	root.Patch("/api/scim/v2/Groups", h.scimPatchGroup)

	// SPA data + server-action replacements.
	app := r.App
	app.Get("/api/app/authfederation/providers", h.publicProviders)
	app.Get("/api/app/authfederation/settings", h.settings)
	app.Post("/api/app/authfederation/create-scim-token", h.createScimToken)
	app.Post("/api/app/authfederation/add-scim-domain", h.addScimDomain)
	app.Post("/api/app/authfederation/verify-scim-domain", h.verifyScimDomain)
	app.Post("/api/app/authfederation/remove-scim-domain", h.removeScimDomain)
	return nil
}
