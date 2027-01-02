package authfederation

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/auth/session"
)

// Port of better-auth's oAuthProxy() plugin with no options: the proxy only
// engages when a sign-in arrives on an origin other than BETTER_AUTH_URL
// that is a trusted origin (preview deployments). On the production origin
// every hook is skipped (checkSkipProxy), which is the normal DingoDocs case.

const oauthProxyMaxAge = 60 * time.Second

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if forwardedProtoIsHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// skipProxy mirrors checkSkipProxy: only engage on a different, trusted origin.
func (h *handler) skipProxy(r *http.Request) bool {
	if r.Header.Get("X-Skip-Oauth-Proxy") != "" {
		return true
	}
	origin := requestOrigin(r)
	if strings.EqualFold(origin, h.appOrigin) {
		return true
	}
	return h.origins != nil && !h.origins.skipAll && !h.origins.isTrusted(origin, false)
}

// applyOAuthProxy is the before-hook on /sign-in/social and /link-social.
func (h *handler) applyOAuthProxy(r *http.Request, body map[string]any, providerID string) {
	if h.skipProxy(r) || providerID == "" {
		return
	}
	original, _ := str(body, "callbackURL")
	if original == "" {
		original = h.appOrigin
	}
	current := h.appOrigin
	if o := requestOrigin(r); h.origins.isTrusted(o, false) {
		current = o
	}
	body["callbackURL"] = strings.TrimRight(current, "/") + "/api/auth/callback/" + providerID + "/oauth-proxy?callbackURL=" + encodeURIComponent(original)
}

type proxyStatePackage struct {
	State        string `json:"state"`
	StateCookie  string `json:"stateCookie"`
	IsOAuthProxy bool   `json:"isOAuthProxy"`
}

// wrapOAuthProxyState is the after-hook: replace the provider URL's state
// with an encrypted package carrying the plaintext state data.
func (h *handler) wrapOAuthProxyState(r *http.Request, providerURL, state string) string {
	if h.skipProxy(r) {
		return providerURL
	}
	u, err := url.Parse(providerURL)
	if err != nil {
		return providerURL
	}
	var plain string
	if err := h.db.System().QueryRow(r.Context(), `select value from verification_tokens where identifier = $1 order by created_at desc, id desc limit 1`,
		HashedIdentifier("auth-state:"+state)).Scan(&plain); err != nil {
		return providerURL
	}
	stateCookie, err := SymmetricEncrypt(DerivePurposeKey(h.secret, "oauth-proxy-state"), plain)
	if err != nil {
		return providerURL
	}
	pkg, _ := jsonMarshal(proxyStatePackage{State: state, StateCookie: stateCookie, IsOAuthProxy: true})
	enc, err := SymmetricEncrypt(DerivePurposeKey(h.secret, "oauth-proxy-package"), string(pkg))
	if err != nil {
		return providerURL
	}
	sp := parseSearchParams(u.RawQuery)
	sp.Set("state", enc)
	return withSearchParams(u, sp)
}

type proxyPayload struct {
	UserInfo struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		Name          string `json:"name"`
		Image         string `json:"image,omitempty"`
		EmailVerified bool   `json:"emailVerified"`
	} `json:"userInfo"`
	Profile map[string]any `json:"profile,omitempty"`
	Scopes  []string       `json:"scopes,omitempty"`
	Account struct {
		ProviderID            string     `json:"providerId"`
		AccountID             string     `json:"accountId"`
		AuthMethod            string     `json:"authMethod,omitempty"`
		Issuer                string     `json:"issuer,omitempty"`
		ClientID              string     `json:"clientId,omitempty"`
		Tenant                string     `json:"tenant,omitempty"`
		AccessToken           string     `json:"accessToken,omitempty"`
		RefreshToken          string     `json:"refreshToken,omitempty"`
		IDToken               string     `json:"idToken,omitempty"`
		AccessTokenExpiresAt  *time.Time `json:"accessTokenExpiresAt,omitempty"`
		RefreshTokenExpiresAt *time.Time `json:"refreshTokenExpiresAt,omitempty"`
		Scope                 string     `json:"scope,omitempty"`
	} `json:"account"`
	State         string `json:"state"`
	CallbackURL   string `json:"callbackURL"`
	NewUserURL    string `json:"newUserURL,omitempty"`
	ErrorURL      string `json:"errorURL,omitempty"`
	DisableSignUp bool   `json:"disableSignUp,omitempty"`
	Timestamp     int64  `json:"timestamp"`
}

// oauthProxyCallback is the before-hook on /callback/:id. It returns true
// when it handled the request.
func (h *handler) oauthProxyCallback(w http.ResponseWriter, r *http.Request, providerID string, q url.Values) bool {
	state := q.Get("state")
	if state == "" {
		return false
	}
	plain, _, err := decryptPurposeAny(h.allSecrets(), "oauth-proxy-package", state)
	if err != nil {
		return false
	}
	var pkg proxyStatePackage
	if json.Unmarshal([]byte(plain), &pkg) != nil || !pkg.IsOAuthProxy || pkg.State == "" || pkg.StateCookie == "" {
		return false
	}
	rawState, _, err := decryptPurposeAny(h.allSecrets(), "oauth-proxy-state", pkg.StateCookie)
	if err != nil {
		return false
	}
	var data stateData
	if json.Unmarshal([]byte(rawState), &data) != nil {
		return false
	}
	errorURL := data.ErrorURL
	if errorURL == "" {
		errorURL = h.defaultErrorURL()
	}
	if data.OAuthState != "" && data.OAuthState != pkg.State {
		h.redirectError(w, errorURL, "state_mismatch", "")
		return true
	}
	if e := q.Get("error"); e != "" {
		h.redirectError(w, errorURL, e, "")
		return true
	}
	code := q.Get("code")
	if code == "" {
		h.redirectError(w, errorURL, "no_code", "")
		return true
	}
	provider := h.providers.get(r.Context(), providerID)
	if provider == nil {
		h.redirectError(w, errorURL, "oauth_provider_not_found", "")
		return true
	}
	tokens, info, accountID, ecode := h.exchange(r.Context(), provider, code, data.CodeVerifier, q.Get("iss"), data.IDTokenNonce)
	if ecode != "" {
		h.redirectError(w, errorURL, ecode, "")
		return true
	}
	if info.User.Email == "" {
		h.redirectError(w, errorURL, "email_not_found", "")
		return true
	}
	proxyURL, err := url.Parse(data.CallbackURL)
	if err != nil {
		h.redirectError(w, errorURL, "invalid_callback_request", "")
		return true
	}
	final := proxyURL.Query().Get("callbackURL")
	if final == "" {
		final = data.CallbackURL
	}
	var p proxyPayload
	p.UserInfo.ID, p.UserInfo.Email, p.UserInfo.Name, p.UserInfo.Image, p.UserInfo.EmailVerified = accountID, info.User.Email, info.User.Name, info.User.Image, info.User.EmailVerified
	p.Profile, p.Scopes = info.Data, tokens.Scopes
	p.Account.ProviderID, p.Account.AccountID = provider.ID(), accountID
	prov := sessionProvenance(provider, tokens.IDToken)
	p.Account.AuthMethod, p.Account.Issuer, p.Account.ClientID, p.Account.Tenant = prov.Method, prov.Issuer, prov.ClientID, prov.Tenant
	p.Account.AccessToken, p.Account.RefreshToken, p.Account.IDToken = tokens.AccessToken, tokens.RefreshToken, tokens.IDToken
	p.Account.AccessTokenExpiresAt, p.Account.RefreshTokenExpiresAt = tokens.AccessTokenExpiresAt, tokens.RefreshTokenExpiresAt
	p.Account.Scope = strings.Join(tokens.Scopes, ",")
	p.State, p.CallbackURL, p.NewUserURL, p.ErrorURL, p.Timestamp = pkg.State, final, data.NewUserURL, data.ErrorURL, h.now().UnixMilli()
	payload, _ := jsonMarshal(p)
	enc, err := SymmetricEncrypt(DerivePurposeKey(h.secret, "oauth-proxy-profile"), string(payload))
	if err != nil {
		h.internalError(w, r, err)
		return true
	}
	sp := parseSearchParams(proxyURL.RawQuery)
	sp.Set("profile", enc)
	redirect(w, withSearchParams(proxyURL, sp))
	return true
}

// proxyFinalLocation is the after-hook on /callback/:id: when the redirect
// is the production origin's own proxy URL, go straight to callbackURL if it
// is trusted (falling back to appOrigin rather than open-redirecting).
func (h *handler) proxyFinalLocation(location string) string {
	if !strings.HasPrefix(location, "http") || (!strings.Contains(location, "/oauth-proxy?callbackURL") && !strings.Contains(location, "/oauth-proxy-callback?callbackURL")) {
		return location
	}
	u, err := url.Parse(location)
	if err != nil || !strings.EqualFold(u.Scheme+"://"+u.Host, h.appOrigin) {
		return location
	}
	if cb := u.Query().Get("callbackURL"); cb != "" {
		if h.origins == nil || h.origins.skipAll || h.origins.isTrusted(cb, true) {
			return cb
		}
		return h.appOrigin
	}
	return location
}

// oauthProxyCompletion mirrors GET /callback/{id}/oauth-proxy and
// /oauth-proxy-callback (id "oauth-proxy").
func (h *handler) oauthProxyCompletion(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == "" {
		id = "oauth-proxy"
	}
	q := r.URL.Query()
	if !q.Has("callbackURL") {
		writeBAError(w, validationError("[query.callbackURL] Invalid input: expected string, received undefined"))
		return
	}
	callbackURL := q.Get("callbackURL")
	if !h.origins.skipAll && !h.origins.isTrusted(callbackURL, true) {
		writeBAError(w, errInvalidCallbackURL)
		return
	}
	defaultErrorURL := strings.TrimRight(h.appOrigin, "/") + "/api/auth/error"
	profile := q.Get("profile")
	if profile == "" {
		h.redirectError(w, defaultErrorURL, "missing_profile", "")
		return
	}
	plain, _, err := decryptPurposeAny(h.allSecrets(), "oauth-proxy-profile", profile)
	if err != nil {
		h.redirectError(w, defaultErrorURL, "invalid_profile", "")
		return
	}
	var p proxyPayload
	if json.Unmarshal([]byte(plain), &p) != nil || p.State == "" || p.CallbackURL == "" || p.Account.ProviderID == "" {
		h.redirectError(w, defaultErrorURL, "invalid_payload", "")
		return
	}
	errorURL := p.ErrorURL
	if errorURL == "" {
		errorURL = defaultErrorURL
	}
	if strings.HasPrefix(r.URL.Path, "/api/auth/callback/") && id != p.Account.ProviderID {
		h.redirectError(w, errorURL, "provider_mismatch", "")
		return
	}
	age := float64(h.now().UnixMilli()-p.Timestamp) / 1000
	if age > oauthProxyMaxAge.Seconds() || age < -10 {
		h.redirectError(w, errorURL, "payload_expired", "")
		return
	}
	data, se := h.parseState(r.Context(), w, r, p.State, false)
	if se != nil {
		h.redirectError(w, errorURL, "state_mismatch", "")
		return
	}
	tokens := &OAuthTokens{AccessToken: p.Account.AccessToken, RefreshToken: p.Account.RefreshToken, IDToken: p.Account.IDToken,
		AccessTokenExpiresAt: p.Account.AccessTokenExpiresAt, RefreshTokenExpiresAt: p.Account.RefreshTokenExpiresAt, Scopes: p.Scopes}
	if tokens.Scopes == nil && p.Account.Scope != "" {
		tokens.Scopes = strings.Split(p.Account.Scope, ",")
	}
	user := OAuthUser{Name: p.UserInfo.Name, Email: p.UserInfo.Email, Image: p.UserInfo.Image, EmailVerified: p.UserInfo.EmailVerified}
	if data.Link != nil {
		if code, msg := h.linkOAuthAccount(r.Context(), data.Link, user, p.Account.ProviderID, p.Account.AccountID, tokens); code != "" {
			h.redirectError(w, errorURL, code, msg)
			return
		}
		redirect(w, p.CallbackURL)
		return
	}
	prov := session.AuthProvenance{
		Method:     p.Account.AuthMethod,
		ProviderID: p.Account.ProviderID,
		Issuer:     p.Account.Issuer,
		ClientID:   p.Account.ClientID,
		Tenant:     p.Account.Tenant,
	}
	if prov.Method == "" {
		if provider := h.providers.get(r.Context(), p.Account.ProviderID); provider != nil {
			prov.Method = provider.AuthMethod()
			if prov.Issuer == "" {
				prov.Issuer = provider.SessionIssuer()
			}
			if prov.ClientID == "" {
				prov.ClientID = provider.ClientID()
			}
		} else {
			prov.Method = "oauth"
		}
	}
	res, err := h.handleOAuthUserInfo(r.Context(), r, user, p.Account.ProviderID, p.Account.AccountID, tokens, p.CallbackURL, p.DisableSignUp, "/callback/:id/oauth-proxy", prov)
	if err != nil {
		var be *baError
		var guard *errSecondFactorRedirect
		switch {
		case asErr(err, &guard):
			redirect(w, guard.Location)
		case asErr(err, &be) && be.Code != "":
			h.redirectError(w, errorURL, be.Code, be.Message)
		default:
			h.internalError(w, r, err)
		}
		return
	}
	if res.errCode != "" {
		h.redirectError(w, errorURL, strings.ReplaceAll(res.errCode, " ", "_"), "")
		return
	}
	h.jar.setSessionCookie(w, r, res.session.Token)
	to := p.CallbackURL
	if res.isRegister && p.NewUserURL != "" {
		to = p.NewUserURL
	}
	redirect(w, to)
}
