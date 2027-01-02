package authfederation

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/logx"
)

// OAuth state (better-auth state.mjs, database strategy): a signed
// "state" cookie (5 min) plus a verification row identifier
// "auth-state:<state>" (stored hashed: verification.storeIdentifier) whose
// value is the JSON state data.

type linkData struct {
	Email                 string `json:"email"`
	UserID                string `json:"userId"`
	EncryptedSessionToken string `json:"encryptedSessionToken,omitempty"`
}

type stateData struct {
	CallbackURL   string         `json:"callbackURL"`
	CodeVerifier  string         `json:"codeVerifier"`
	ErrorURL      string         `json:"errorURL,omitempty"`
	NewUserURL    string         `json:"newUserURL,omitempty"`
	Link          *linkData      `json:"link,omitempty"`
	ExpiresAt     int64          `json:"expiresAt"`
	RequestSignUp *bool          `json:"requestSignUp,omitempty"`
	IDTokenNonce  string         `json:"idTokenNonce,omitempty"`
	OAuthState    string         `json:"oauthState,omitempty"`
	Additional    map[string]any `json:"-"`
}

// MarshalJSON keeps additionalData keys first, like the TS spread.
func (s stateData) MarshalJSON() ([]byte, error) {
	type plain stateData
	base, err := jsonMarshal(plain(s))
	if err != nil || len(s.Additional) == 0 {
		return base, err
	}
	extra, err := jsonMarshal(s.Additional)
	if err != nil {
		return nil, err
	}
	return append(append(extra[:len(extra)-1], ','), base[1:]...), nil
}

func (h *handler) stateCookieName() string { return h.jar.prefixed("state") }

func (h *handler) cookieAttrs(maxAge int) session.CookieOptions {
	return session.CookieOptions{MaxAge: &maxAge, Path: "/", HTTPOnly: true, Secure: h.jar.names.Secure, SameSite: "lax"}
}

// generateState mirrors generateState + generateGenericState (database).
func (h *handler) generateState(ctx context.Context, w http.ResponseWriter, body map[string]any, link *linkData, nonce string) (state, verifier string, err error) {
	callbackURL, _ := str(body, "callbackURL")
	if callbackURL == "" {
		callbackURL = h.appOrigin
	}
	errorURL, _ := str(body, "errorCallbackURL")
	newUserURL, _ := str(body, "newUserCallbackURL")
	verifier = session.GenerateRandomString(128)
	data := stateData{CallbackURL: callbackURL, CodeVerifier: verifier, ErrorURL: errorURL, NewUserURL: newUserURL, Link: link,
		ExpiresAt: h.now().Add(10 * time.Minute).UnixMilli(), IDTokenNonce: nonce}
	if rs, ok := body["requestSignUp"].(bool); ok {
		data.RequestSignUp = &rs
	}
	if add, ok := body["additionalData"].(map[string]any); ok {
		data.Additional = add
	}
	state = session.GenerateRandomString(32)
	data.OAuthState = state
	value, err := jsonMarshal(data)
	if err != nil {
		return "", "", err
	}
	if _, err = h.db.System().Exec(ctx, `insert into verification_tokens (identifier, value, expires_at) values ($1, $2, $3)`,
		HashedIdentifier("auth-state:"+state), string(value), h.now().Add(10*time.Minute)); err != nil {
		return "", "", err
	}
	h.jar.setSigned(w, h.stateCookieName(), state, h.cookieAttrs(300))
	return state, verifier, nil
}

type stateError struct {
	code     string
	errorURL string
}

// parseState mirrors parseGenericState (database strategy) and consumes the
// verification row atomically so concurrent callbacks cannot replay one state.
func (h *handler) parseState(ctx context.Context, w http.ResponseWriter, r *http.Request, state string, skipCookieCheck bool) (*stateData, *stateError) {
	if state == "" {
		return nil, &stateError{code: "state_not_found"}
	}
	identifier := HashedIdentifier("auth-state:" + state)
	if !skipCookieCheck {
		if v, ok := h.jar.getSigned(r, h.stateCookieName()); !ok || subtle.ConstantTimeCompare([]byte(v), []byte(state)) != 1 {
			// Read-only lookup preserves errorURL without deleting a valid user's state.
			var raw string
			if err := h.db.System().QueryRow(ctx, `select value from verification_tokens where identifier = $1 or identifier = $2 order by created_at desc, id desc limit 1`,
				identifier, "auth-state:"+state).Scan(&raw); err == nil {
				var data stateData
				if json.Unmarshal([]byte(raw), &data) == nil && data.CodeVerifier != "" {
					return nil, &stateError{code: "state_mismatch", errorURL: data.ErrorURL}
				}
			}
			return nil, &stateError{code: "state_mismatch"}
		}
	}
	var raw string
	err := h.db.System().QueryRow(ctx, `delete from verification_tokens
where id = (
  select id from verification_tokens
  where identifier = $1 or identifier = $2
  order by created_at desc, id desc
  limit 1
  for update skip locked
)
returning value`, identifier, "auth-state:"+state).Scan(&raw)
	if err != nil {
		return nil, &stateError{code: "state_mismatch"}
	}
	var data stateData
	if err := json.Unmarshal([]byte(raw), &data); err != nil || data.CodeVerifier == "" {
		return nil, &stateError{code: "internal_server_error"}
	}
	session.ExpireCookie(w, h.stateCookieName(), h.cookieAttrs(0))
	if data.OAuthState != "" && subtle.ConstantTimeCompare([]byte(data.OAuthState), []byte(state)) != 1 {
		return nil, &stateError{code: "state_mismatch", errorURL: data.ErrorURL}
	}
	if data.ExpiresAt < h.now().UnixMilli() {
		return nil, &stateError{code: "state_mismatch", errorURL: data.ErrorURL}
	}
	return &data, nil
}

func (h *handler) defaultErrorURL() string { return h.authBaseURL + "/error" }

func (h *handler) redirectError(w http.ResponseWriter, base, code, description string) {
	sp := &searchParams{}
	sp.Set("error", code)
	if description != "" {
		sp.Set("error_description", description)
	}
	redirect(w, appendQueryParams(base, sp))
}

func (h *handler) callbackPath(id string) string { return h.authBaseURL + "/callback/" + id }

// ---------------------------------------------------------------------------
// POST /sign-in/social

func (h *handler) signInSocial(w http.ResponseWriter, r *http.Request) {
	body, err := decodeBody(r, 1<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	providerID, ok := str(body, "provider")
	if !ok {
		writeBAError(w, validationError("[body.provider] Invalid input"))
		return
	}
	cb, _ := str(body, "callbackURL")
	ecb, _ := str(body, "errorCallbackURL")
	ncb, _ := str(body, "newUserCallbackURL")
	if e := h.origins.checkPost(r, false, cb, ecb, ncb); e != nil {
		writeBAError(w, e)
		return
	}
	provider := h.providers.get(r.Context(), providerID)
	if provider == nil {
		writeBAError(w, errProviderNotFound)
		return
	}
	if idt, ok := body["idToken"].(map[string]any); ok {
		h.signInWithIDToken(w, r, provider, body, idt)
		return
	}
	h.applyOAuthProxy(r, body, providerID)
	nonce := ""
	if provider.RequiresIDTokenNonce() {
		nonce = session.GenerateRandomString(32)
	}
	state, verifier, err := h.generateState(r.Context(), w, body, nil, nonce)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	target, err := provider.AuthorizationURL(r.Context(), authParams(body, state, verifier, nonce, h.callbackPath(provider.ID())))
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	target = h.wrapOAuthProxyState(r, target, state)
	disable, _ := body["disableRedirect"].(bool)
	if !disable {
		w.Header().Set("Location", target)
	}
	writeBAJSON(w, 200, struct {
		URL      string `json:"url"`
		Redirect bool   `json:"redirect"`
	}{target, !disable})
}

func authParams(body map[string]any, state, verifier, nonce, redirectURI string) AuthURLParams {
	p := AuthURLParams{State: state, CodeVerifier: verifier, Nonce: nonce, RedirectURI: redirectURI}
	p.LoginHint, _ = str(body, "loginHint")
	if s, ok := body["scopes"].([]any); ok {
		for _, v := range s {
			if str, ok := v.(string); ok {
				p.Scopes = append(p.Scopes, str)
			}
		}
	}
	if add, ok := body["additionalParams"].(map[string]any); ok {
		p.AdditionalParams = map[string]string{}
		for k, v := range add {
			if s, ok := v.(string); ok {
				p.AdditionalParams[k] = s
			}
		}
	}
	return p
}

// sessionProvenance records which identity provider signed the person in. The
// tenant comes only from the ID token: it was checked against the provider's
// keys, or received from its token endpoint directly.
func sessionProvenance(provider OAuthProvider, idToken string) session.AuthProvenance {
	return session.AuthProvenance{
		Method:     provider.AuthMethod(),
		ProviderID: provider.ID(),
		Issuer:     provider.SessionIssuer(),
		ClientID:   provider.ClientID(),
		Tenant:     idTokenTenant(provider.SessionIssuer(), idToken),
	}
}

// idTokenTenant is Google's hd (Workspace domain) or Microsoft's tid
// (directory); "" for every other issuer and for personal accounts.
func idTokenTenant(issuer, idToken string) string {
	if idToken == "" || issuer == "" {
		return ""
	}
	claims := decodeJWTClaims(idToken)
	switch kind, _ := authz.ClassifyOIDCIssuer(issuer); kind {
	case authz.OIDCIssuerGoogle:
		return strings.ToLower(strings.TrimSpace(strOf(claims["hd"])))
	case authz.OIDCIssuerMicrosoft:
		return strings.ToLower(strings.TrimSpace(strOf(claims["tid"])))
	}
	return ""
}

func (h *handler) signInWithIDToken(w http.ResponseWriter, r *http.Request, provider OAuthProvider, body, idt map[string]any) {
	if !provider.SupportsIDToken() {
		writeBAError(w, &baError{Status: 404, Code: "ID_TOKEN_NOT_SUPPORTED", Message: "id_token not supported"})
		return
	}
	token, _ := str(idt, "token")
	nonce, _ := str(idt, "nonce")
	if !provider.VerifyIDToken(r.Context(), token, nonce) {
		writeBAError(w, &baError{Status: 401, Code: "INVALID_TOKEN", Message: "Invalid token"})
		return
	}
	info, _ := provider.UserInfoFromIDToken(r.Context(), token)
	if info == nil {
		writeBAError(w, &baError{Status: 401, Code: "FAILED_TO_GET_USER_INFO", Message: "Failed to get user info"})
		return
	}
	if info.User.Email == "" {
		writeBAError(w, &baError{Status: 401, Code: "USER_EMAIL_NOT_FOUND", Message: "User email not found"})
		return
	}
	accessToken, _ := str(idt, "accessToken")
	refreshToken, _ := str(idt, "refreshToken")
	tokens := &OAuthTokens{IDToken: token, AccessToken: accessToken, RefreshToken: refreshToken}
	accountID := provider.AccountSubject(tokens, info.Data)
	if strings.TrimSpace(accountID) == "" {
		writeBAError(w, &baError{Status: 401, Code: "FAILED_TO_GET_USER_INFO", Message: "Failed to get user info"})
		return
	}
	cb, _ := str(body, "callbackURL")
	prov := sessionProvenance(provider, token)
	res, err := h.handleOAuthUserInfo(r.Context(), r, info.User, provider.ID(), accountID, &OAuthTokens{IDToken: token, AccessToken: accessToken}, cb, false, "/sign-in/social", prov)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if res.errCode != "" {
		writeBAError(w, &baError{Status: 401, Code: "OAUTH_LINK_ERROR", Message: res.errCode})
		return
	}
	user, err := h.loadUserOutput(r.Context(), res.userID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	h.jar.setSessionCookie(w, r, res.session.Token)
	writeBAJSON(w, 200, struct {
		Redirect bool            `json:"redirect"`
		Token    string          `json:"token"`
		User     json.RawMessage `json:"user"`
	}{false, res.session.Token, user})
}

// ---------------------------------------------------------------------------
// handleOAuthUserInfo (link-account.mjs) with DingoDocs settings:
// accountLinking enabled, no trusted providers, requireLocalEmailVerified,
// updateAccountOnSignIn, encryptOAuthTokens.

type oauthResult struct {
	session    *session.Session
	userID     string
	isRegister bool
	errCode    string // "account not linked", "signup disabled", ...
}

type accountRow struct {
	ID         string
	UserID     string
	ProviderID string
	AccountID  string
	Scope      *string
}

func (h *handler) findAccountByKey(ctx context.Context, providerID, accountID string) (*accountRow, error) {
	var a accountRow
	err := h.db.System().QueryRow(ctx, `select id, user_id, provider_id, account_id, scope from accounts where provider_id = $1 and account_id = $2 limit 1`,
		providerID, accountID).Scan(&a.ID, &a.UserID, &a.ProviderID, &a.AccountID, &a.Scope)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (h *handler) handleOAuthUserInfo(ctx context.Context, r *http.Request, user OAuthUser, providerID, accountID string, tokens *OAuthTokens, callbackURL string, disableSignUp bool, path string, prov session.AuthProvenance) (*oauthResult, error) {
	email := strings.ToLower(user.Email)
	owned, err := h.findAccountByKey(ctx, providerID, accountID)
	if err != nil {
		return nil, err
	}
	var userID string
	var localVerified, twoFactorEnabled, banned bool
	var disabledAt, banExpires *time.Time
	if owned != nil {
		var exists bool
		err := h.db.System().QueryRow(ctx, `select true, email_verified, two_factor_enabled, disabled_at, banned, ban_expires from users where id = $1`, owned.UserID).
			Scan(&exists, &localVerified, &twoFactorEnabled, &disabledAt, &banned, &banExpires)
		if db.IsNoRows(err) {
			return &oauthResult{errCode: "unable to link account"}, nil
		}
		if err != nil {
			return nil, err
		}
		userID = owned.UserID
	} else {
		err := h.db.System().QueryRow(ctx, `select id, email_verified, two_factor_enabled, disabled_at, banned, ban_expires from users where email = $1 limit 1`, email).
			Scan(&userID, &localVerified, &twoFactorEnabled, &disabledAt, &banned, &banExpires)
		if err != nil && !db.IsNoRows(err) {
			return nil, err
		}
	}
	isRegister := userID == ""
	accessToken, err := encryptToken(h.secret, tokens.AccessToken)
	if err != nil {
		return nil, err
	}
	refreshToken, err := encryptToken(h.secret, tokens.RefreshToken)
	if err != nil {
		return nil, err
	}
	scope := strings.Join(tokens.Scopes, ",")
	now := h.now()
	var earlySess *session.Session
	if !isRegister {
		if owned == nil && (!user.EmailVerified || !localVerified) {
			// Implicit linking: untrusted provider must assert a verified email
			// and the local account must be verified.
			return &oauthResult{errCode: "account not linked"}, nil
		}
		// Reject disabled, actively banned, or 2FA-protected accounts BEFORE
		// linking a new OAuth provider or mutating stored account tokens.
		activeBan := banned && (banExpires == nil || !banExpires.Before(now))
		if disabledAt != nil || activeBan || (twoFactorEnabled && path != "") {
			sess, err := h.createSession(ctx, r, userID, path, nil, prov)
			if err != nil {
				return nil, err
			}
			earlySess = sess
		}
		if owned == nil {
			_, err := h.db.System().Exec(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token, id_token, access_token_expires_at, refresh_token_expires_at, scope, created_at, updated_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`, userID, providerID, accountID, nullable(accessToken), nullable(refreshToken), nullable(tokens.IDToken),
				tokens.AccessTokenExpiresAt, tokens.RefreshTokenExpiresAt, nullable(scope), now)
			if err != nil {
				logx.Error("oauth.link_account_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
				return &oauthResult{errCode: "unable to link account"}, nil
			}
		} else {
			// updateAccountOnSignIn: fresh tokens, scope untouched.
			sets := []string{"updated_at = $3"}
			args := []any{owned.ID, userID, now}
			add := func(col string, v any) {
				args = append(args, v)
				sets = append(sets, col+" = $"+strconv.Itoa(len(args)))
			}
			if tokens.IDToken != "" {
				add("id_token", tokens.IDToken)
			}
			if accessToken != "" {
				add("access_token", accessToken)
			}
			if refreshToken != "" {
				add("refresh_token", refreshToken)
			}
			if tokens.AccessTokenExpiresAt != nil {
				add("access_token_expires_at", *tokens.AccessTokenExpiresAt)
			}
			if tokens.RefreshTokenExpiresAt != nil {
				add("refresh_token_expires_at", *tokens.RefreshTokenExpiresAt)
			}
			if _, err := h.db.System().Exec(ctx, `update accounts set `+strings.Join(sets, ", ")+` where id = $1 and user_id = $2`, args...); err != nil {
				return nil, err
			}
		}
		if user.EmailVerified && !localVerified {
			var dbEmail string
			_ = h.db.System().QueryRow(ctx, `select email from users where id = $1`, userID).Scan(&dbEmail)
			if email == dbEmail {
				if _, err := h.db.System().Exec(ctx, `update users set email_verified = true, updated_at = $2 where id = $1`, userID, now); err != nil {
					return nil, err
				}
			}
		}
	} else {
		if disableSignUp {
			return &oauthResult{errCode: "signup disabled"}, nil
		}
		err := h.db.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
			id, err := h.createUser(ctx, r, path, email, user.Name, user.EmailVerified, user.Image)
			if err != nil {
				return err
			}
			userID = id
			_, err = h.db.Q(ctx).Exec(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token, id_token, access_token_expires_at, refresh_token_expires_at, scope, created_at, updated_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`, userID, providerID, accountID, nullable(accessToken), nullable(refreshToken), nullable(tokens.IDToken),
				tokens.AccessTokenExpiresAt, tokens.RefreshTokenExpiresAt, nullable(scope), now)
			return err
		})
		if err != nil {
			var be *baError
			if errors.As(err, &be) {
				return nil, be
			}
			logx.Error("oauth.create_user_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
			return &oauthResult{errCode: "unable to create user"}, nil
		}
		if !user.EmailVerified {
			// emailVerification.sendOnSignUp (dispatchVerificationEmail):
			// auth-core signs the verify-email JWT and sends the message.
			if p, err := h.authSessions(); err == nil {
				p.SendVerificationEmail(ctx, r, userID, email, callbackURL)
			}
		}
	}
	sess := earlySess
	if sess == nil {
		var err error
		sess, err = h.createSession(ctx, r, userID, path, nil, prov)
		if err != nil {
			return nil, err
		}
	}
	return &oauthResult{session: sess, userID: userID, isRegister: isRegister}, nil
}

// loadUserOutput returns the Better Auth user JSON (parseUserOutput).
func (h *handler) loadUserOutput(ctx context.Context, userID string) (json.RawMessage, error) {
	var u session.User
	err := h.db.System().QueryRow(ctx, `select id, name, email, email_verified, image, time_zone, two_factor_enabled, role, banned, ban_reason, ban_expires, created_at, updated_at
from users where id = $1`, userID).Scan(&u.ID, &u.Name, &u.Email, &u.EmailVerified, &u.Image, &u.TimeZone, &u.TwoFactorEnabled, &u.Role, &u.Banned, &u.BanReason, &u.BanExpires, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return json.Marshal(userJSON(u))
}

type userOut struct {
	Name             string  `json:"name"`
	Email            string  `json:"email"`
	EmailVerified    bool    `json:"emailVerified"`
	Image            *string `json:"image"`
	CreatedAt        string  `json:"createdAt"`
	UpdatedAt        string  `json:"updatedAt"`
	TwoFactorEnabled bool    `json:"twoFactorEnabled"`
	Role             *string `json:"role"`
	Banned           bool    `json:"banned"`
	BanReason        *string `json:"banReason"`
	BanExpires       *string `json:"banExpires"`
	TimeZone         string  `json:"timeZone"`
	ID               string  `json:"id"`
}

func userJSON(u session.User) userOut {
	var be *string
	if u.BanExpires != nil {
		s := db.JSTime(*u.BanExpires)
		be = &s
	}
	return userOut{Name: u.Name, Email: u.Email, EmailVerified: u.EmailVerified, Image: u.Image, CreatedAt: db.JSTime(u.CreatedAt), UpdatedAt: db.JSTime(u.UpdatedAt),
		TwoFactorEnabled: u.TwoFactorEnabled, Role: u.Role, Banned: u.Banned, BanReason: u.BanReason, BanExpires: be, TimeZone: u.TimeZone, ID: u.ID}
}

// ---------------------------------------------------------------------------
// GET|POST /callback/{id}

var callbackKeys = []string{"code", "error", "device_id", "error_description", "state", "user", "iss"}

func (h *handler) callbackOAuth(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if r.Method == http.MethodPost {
		body, err := decodeBody(r, 1<<20)
		if err != nil {
			h.writeErr(w, r, err)
			return
		}
		merged := map[string]string{}
		for _, k := range callbackKeys {
			if v, ok := str(body, k); ok {
				merged[k] = v
			}
		}
		for _, k := range callbackKeys {
			if v := r.URL.Query().Get(k); r.URL.Query().Has(k) {
				merged[k] = v
			}
		}
		sp := &searchParams{}
		for _, k := range callbackKeys {
			if v, ok := merged[k]; ok {
				sp.Set(k, v)
			}
		}
		redirect(w, h.authBaseURL+"/callback/"+encodeURIComponent(id)+"?"+sp.Encode())
		return
	}
	q := r.URL.Query()
	if h.oauthProxyCallback(w, r, id, q) {
		return
	}
	state, code, oauthErr := q.Get("state"), q.Get("code"), q.Get("error")
	if state == "" {
		h.redirectError(w, h.defaultErrorURL(), "state_not_found", "")
		return
	}
	data, se := h.parseState(r.Context(), w, r, state, false)
	if se != nil {
		base := h.defaultErrorURL()
		if se.errorURL != "" {
			base = se.errorURL
		}
		h.redirectError(w, base, se.code, "")
		return
	}
	errorURL := data.ErrorURL
	if errorURL == "" {
		errorURL = h.defaultErrorURL()
	}
	if oauthErr != "" {
		h.redirectError(w, errorURL, oauthErr, q.Get("error_description"))
		return
	}
	if code == "" {
		h.redirectError(w, errorURL, "no_code", "")
		return
	}
	provider := h.providers.get(r.Context(), id)
	if provider == nil {
		h.redirectError(w, errorURL, "oauth_provider_not_found", "")
		return
	}
	tokens, info, accountID, ecode := h.exchange(r.Context(), provider, code, data.CodeVerifier, q.Get("iss"), data.IDTokenNonce)
	if ecode != "" {
		h.redirectError(w, errorURL, ecode, "")
		return
	}
	if data.CallbackURL == "" {
		h.redirectError(w, errorURL, "no_callback_url", "")
		return
	}
	if data.Link != nil {
		if code, msg := h.linkOAuthAccount(r.Context(), data.Link, info.User, provider.ID(), accountID, tokens); code != "" {
			h.redirectError(w, errorURL, code, msg)
			return
		}
		redirect(w, h.proxyFinalLocation(data.CallbackURL))
		return
	}
	if info.User.Email == "" {
		h.redirectError(w, errorURL, "email_not_found", "")
		return
	}
	prov := sessionProvenance(provider, tokens.IDToken)
	res, err := h.handleOAuthUserInfo(r.Context(), r, info.User, provider.ID(), accountID, tokens, data.CallbackURL, false, "/callback/:id", prov)
	if err != nil {
		var guard *errSecondFactorRedirect
		var be *baError
		switch {
		case errors.As(err, &guard):
			redirect(w, guard.Location)
		case errors.As(err, &be) && be.Code != "":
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
	to := data.CallbackURL
	if res.isRegister && data.NewUserURL != "" {
		to = data.NewUserURL
	}
	redirect(w, h.proxyFinalLocation(to))
}

// exchange mirrors exchangeOAuthCallback.
func (h *handler) exchange(ctx context.Context, p OAuthProvider, code, verifier, iss, nonce string) (*OAuthTokens, *OAuthUserInfo, string, string) {
	if iss != "" && p.Issuer() != "" && iss != p.Issuer() {
		return nil, nil, "", "issuer_mismatch"
	}
	if p.RequiresIDTokenNonce() && nonce == "" {
		return nil, nil, "", "nonce_binding_missing"
	}
	tokens, err := p.ExchangeCode(ctx, code, verifier, h.callbackPath(p.ID()))
	if err != nil || tokens == nil {
		return nil, nil, "", "invalid_code"
	}
	info, _ := p.UserInfo(ctx, tokens, nonce)
	if info == nil {
		return nil, nil, "", "unable_to_get_user_info"
	}
	accountID := p.AccountSubject(tokens, info.Data)
	if strings.TrimSpace(accountID) == "" || accountID == "undefined" || accountID == "null" {
		return nil, nil, "", "unable_to_get_user_info"
	}
	return tokens, info, accountID, ""
}

func linkSessionValid(res *session.Result, userID string, now time.Time) bool {
	if res == nil || res.Session.UserID != userID {
		return false
	}
	if res.Session.ImpersonatedBy != nil && *res.Session.ImpersonatedBy != "" {
		return false
	}
	if !res.Session.ExpiresAt.After(now) {
		return false
	}
	if !res.Session.AbsoluteExpiresAt.IsZero() && !res.Session.AbsoluteExpiresAt.After(now) {
		return false
	}
	if res.User.DisabledAt != nil {
		return false
	}
	if res.User.Banned && (res.User.BanExpires == nil || !res.User.BanExpires.Before(now)) {
		return false
	}
	return true
}

// linkOAuthAccount mirrors linkOAuthAccount; returns an error code.
func (h *handler) linkOAuthAccount(ctx context.Context, link *linkData, user OAuthUser, providerID, accountID string, tokens *OAuthTokens) (string, string) {
	if link.EncryptedSessionToken == "" {
		return "unable_to_link_account", ""
	}
	token, _, err := decryptPurposeAny(h.allSecrets(), "oauth-link-session-token", link.EncryptedSessionToken)
	if err != nil {
		return "unable_to_link_account", ""
	}
	res, err := h.sessions.FindByToken(ctx, token)
	if err != nil || !linkSessionValid(res, link.UserID, h.now()) {
		return "unable_to_link_account", ""
	}
	if !user.EmailVerified {
		return "unable_to_link_account", ""
	}
	if !strings.EqualFold(user.Email, link.Email) {
		return "email_does_not_match", ""
	}
	existing, err := h.findAccountByKey(ctx, providerID, accountID)
	if err != nil {
		return "unable_to_link_account", ""
	}
	access, err := encryptToken(h.secret, tokens.AccessToken)
	if err != nil {
		return "unable_to_link_account", ""
	}
	refresh, err := encryptToken(h.secret, tokens.RefreshToken)
	if err != nil {
		return "unable_to_link_account", ""
	}
	now := h.now()
	if existing != nil {
		if existing.UserID != link.UserID {
			return "account_already_linked_to_different_user", ""
		}
		merged := mergeScopes(existing.Scope, tokens.Scopes)
		_, err := h.db.System().Exec(ctx, `update accounts set access_token = coalesce($2, access_token), refresh_token = coalesce($3, refresh_token),
id_token = coalesce($4, id_token), access_token_expires_at = coalesce($5, access_token_expires_at), refresh_token_expires_at = coalesce($6, refresh_token_expires_at),
scope = coalesce($7, scope), updated_at = $8 where id = $1 and user_id = $9`, existing.ID, nullable(access), nullable(refresh), nullable(tokens.IDToken),
			tokens.AccessTokenExpiresAt, tokens.RefreshTokenExpiresAt, nullable(merged), now, link.UserID)
		if err != nil {
			return "unable_to_link_account", ""
		}
		return "", ""
	}
	_, err = h.db.System().Exec(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token, id_token, access_token_expires_at, refresh_token_expires_at, scope, created_at, updated_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`, link.UserID, providerID, accountID, nullable(access), nullable(refresh), nullable(tokens.IDToken),
		tokens.AccessTokenExpiresAt, tokens.RefreshTokenExpiresAt, nullable(strings.Join(tokens.Scopes, ",")), now)
	if err != nil {
		return "unable_to_link_account", ""
	}
	return "", ""
}

func mergeScopes(stored *string, incoming []string) string {
	seen := map[string]bool{}
	var out []string
	if stored != nil {
		for _, s := range strings.Split(*stored, ",") {
			if s = strings.TrimSpace(s); s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	for _, s := range incoming {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, ",")
}

// ---------------------------------------------------------------------------
// Session-bound endpoints.

func (h *handler) requireSession(w http.ResponseWriter, r *http.Request) *session.Result {
	res, err := h.sessions.Get(r.Context(), w, r, session.Options{DisableRefresh: session.IsBackgroundRequest(r)})
	if err != nil {
		h.internalError(w, r, err)
		return nil
	}
	if res == nil {
		writeBAError(w, errUnauthorized)
		return nil
	}
	audit.SetPrincipal(r.Context(), audit.Principal{ActorID: res.User.ID})
	if res.Session.ImpersonatedBy != nil && *res.Session.ImpersonatedBy != "" {
		audit.SetImpersonation(r.Context(), audit.Impersonation{
			ImpersonatedBy:     *res.Session.ImpersonatedBy,
			ImpersonatedUserID: res.User.ID,
		})
	}
	return res
}

type listedAccount struct {
	AccountID  string   `json:"accountId"`
	ProviderID string   `json:"providerId"`
	UserID     string   `json:"userId"`
	CreatedAt  string   `json:"createdAt"`
	UpdatedAt  string   `json:"updatedAt"`
	ID         string   `json:"id"`
	Scopes     []string `json:"scopes"`
}

// listAccounts mirrors GET /list-accounts.
func (h *handler) listAccounts(w http.ResponseWriter, r *http.Request) {
	s := h.requireSession(w, r)
	if s == nil {
		return
	}
	rows, err := h.db.System().Query(r.Context(), `select id, account_id, provider_id, user_id, scope, created_at, updated_at from accounts where user_id = $1 order by created_at asc, id asc`, s.User.ID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	defer rows.Close()
	out := []listedAccount{}
	for rows.Next() {
		var a listedAccount
		var scope *string
		var created, updated time.Time
		if err := rows.Scan(&a.ID, &a.AccountID, &a.ProviderID, &a.UserID, &scope, &created, &updated); err != nil {
			h.internalError(w, r, err)
			return
		}
		a.CreatedAt, a.UpdatedAt = db.JSTime(created), db.JSTime(updated)
		a.Scopes = []string{}
		if scope != nil {
			for _, sc := range strings.Split(*scope, ",") {
				if sc = strings.TrimSpace(sc); sc != "" {
					a.Scopes = append(a.Scopes, sc)
				}
			}
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		h.internalError(w, r, err)
		return
	}
	writeBAJSON(w, 200, out)
}

func refuseIfImpersonating(w http.ResponseWriter, s *session.Result, action string) bool {
	if s != nil && s.Session.ImpersonatedBy != nil && *s.Session.ImpersonatedBy != "" {
		writeBAError(w, &baError{
			Status:  403,
			Code:    "IMPERSONATION_NOT_ALLOWED",
			Message: audit.ImpersonationRefusalMessage(action),
		})
		return true
	}
	return false
}

// unlinkAccount mirrors POST /unlink-account (freshSessionMiddleware,
// freshAge default 1 day; allowUnlinkingAll false).
func (h *handler) unlinkAccount(w http.ResponseWriter, r *http.Request) {
	body, err := decodeBody(r, 1<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	accountID, ok := str(body, "accountId")
	if !ok {
		writeBAError(w, validationError("[body.accountId] Invalid input: expected string, received undefined"))
		return
	}
	if e := h.origins.checkPost(r, false, "", "", ""); e != nil {
		writeBAError(w, e)
		return
	}
	s := h.requireSession(w, r)
	if s == nil {
		return
	}
	if refuseIfImpersonating(w, s, "unlink an external sign-in account") {
		return
	}
	if h.now().Sub(s.Session.CreatedAt) >= 24*time.Hour {
		writeBAError(w, errSessionNotFresh)
		return
	}
	var baErr *baError
	err = h.db.Tx(db.WithoutScope(r.Context()), func(ctx context.Context) error {
		q := h.db.Q(ctx)
		rows, err := q.Query(ctx, `select id from accounts where user_id = $1 order by id asc for update`, s.User.ID)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ids) == 1 {
			baErr = errUnlinkLast
			return nil
		}
		found := false
		for _, id := range ids {
			if id == accountID {
				found = true
			}
		}
		if !found {
			baErr = errAccountNotFound
			return nil
		}
		_, err = q.Exec(ctx, `delete from accounts where id = $1 and user_id = $2`, accountID, s.User.ID)
		return err
	})
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	if baErr != nil {
		writeBAError(w, baErr)
		return
	}
	writeBAJSON(w, 200, map[string]bool{"status": true})
}

// linkSocial mirrors POST /link-social (redirect flow and idToken flow).
func (h *handler) linkSocial(w http.ResponseWriter, r *http.Request) {
	body, err := decodeBody(r, 1<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	providerID, ok := str(body, "provider")
	if !ok {
		writeBAError(w, validationError("[body.provider] Invalid input"))
		return
	}
	cb, _ := str(body, "callbackURL")
	ecb, _ := str(body, "errorCallbackURL")
	if e := h.origins.checkPost(r, false, cb, ecb, ""); e != nil {
		writeBAError(w, e)
		return
	}
	s := h.requireSession(w, r)
	if s == nil {
		return
	}
	if refuseIfImpersonating(w, s, "link an external sign-in account") {
		return
	}
	provider := h.providers.get(r.Context(), providerID)
	if provider == nil {
		writeBAError(w, errProviderNotFound)
		return
	}
	if idt, ok := body["idToken"].(map[string]any); ok {
		h.linkWithIDToken(w, r, s, provider, idt)
		return
	}
	h.applyOAuthProxy(r, body, providerID)
	enc, err := SymmetricEncrypt(DerivePurposeKey(h.secret, "oauth-link-session-token"), s.Session.Token)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	nonce := ""
	if provider.RequiresIDTokenNonce() {
		nonce = session.GenerateRandomString(32)
	}
	state, verifier, err := h.generateState(r.Context(), w, body, &linkData{Email: s.User.Email, UserID: s.User.ID, EncryptedSessionToken: enc}, nonce)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	target, err := provider.AuthorizationURL(r.Context(), authParams(body, state, verifier, nonce, h.callbackPath(provider.ID())))
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	target = h.wrapOAuthProxyState(r, target, state)
	disable, _ := body["disableRedirect"].(bool)
	if !disable {
		w.Header().Set("Location", target)
	}
	writeBAJSON(w, 200, struct {
		URL      string `json:"url"`
		Redirect bool   `json:"redirect"`
	}{target, !disable})
}

func (h *handler) linkWithIDToken(w http.ResponseWriter, r *http.Request, s *session.Result, provider OAuthProvider, idt map[string]any) {
	if !provider.SupportsIDToken() {
		writeBAError(w, &baError{Status: 404, Code: "ID_TOKEN_NOT_SUPPORTED", Message: "id_token not supported"})
		return
	}
	token, _ := str(idt, "token")
	nonce, _ := str(idt, "nonce")
	if !provider.VerifyIDToken(r.Context(), token, nonce) {
		writeBAError(w, &baError{Status: 401, Code: "INVALID_TOKEN", Message: "Invalid token"})
		return
	}
	info, _ := provider.UserInfoFromIDToken(r.Context(), token)
	if info == nil {
		writeBAError(w, &baError{Status: 401, Code: "FAILED_TO_GET_USER_INFO", Message: "Failed to get user info"})
		return
	}
	if info.User.Email == "" {
		writeBAError(w, &baError{Status: 401, Code: "USER_EMAIL_NOT_FOUND", Message: "User email not found"})
		return
	}
	accessToken, _ := str(idt, "accessToken")
	refreshToken, _ := str(idt, "refreshToken")
	accountID := provider.AccountSubject(&OAuthTokens{IDToken: token, AccessToken: accessToken, RefreshToken: refreshToken}, info.Data)
	if strings.TrimSpace(accountID) == "" {
		writeBAError(w, &baError{Status: 401, Code: "FAILED_TO_GET_USER_INFO", Message: "Failed to get user info"})
		return
	}
	ctx := r.Context()
	existing, err := h.findAccountByKey(ctx, provider.ID(), accountID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	access, err := encryptToken(h.secret, accessToken)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	refresh, err := encryptToken(h.secret, refreshToken)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	ok := struct {
		URL      string `json:"url"`
		Status   bool   `json:"status"`
		Redirect bool   `json:"redirect"`
	}{"", true, false}
	if existing != nil && existing.UserID == s.User.ID {
		_, err := h.db.System().Exec(ctx, `update accounts set access_token = coalesce($2, access_token), id_token = $3, refresh_token = coalesce($4, refresh_token), updated_at = $5 where id = $1 and user_id = $6`,
			existing.ID, nullable(access), token, nullable(refresh), h.now(), s.User.ID)
		if err != nil {
			h.internalError(w, r, err)
			return
		}
		writeBAJSON(w, 200, ok)
		return
	}
	if existing != nil {
		writeBAError(w, &baError{Status: 409, Code: "SOCIAL_ACCOUNT_ALREADY_LINKED", Message: "Social account already linked"})
		return
	}
	if !info.User.EmailVerified {
		writeBAError(w, &baError{Status: 401, Code: "LINKING_NOT_ALLOWED", Message: "Account not linked - linking not allowed"})
		return
	}
	if !strings.EqualFold(info.User.Email, s.User.Email) {
		writeBAError(w, &baError{Status: 401, Code: "LINKING_DIFFERENT_EMAILS_NOT_ALLOWED", Message: "Account not linked - different emails not allowed"})
		return
	}
	_, err = h.db.System().Exec(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, id_token, refresh_token) values ($1, $2, $3, $4, $5, $6)`,
		s.User.ID, provider.ID(), accountID, nullable(access), token, nullable(refresh))
	if err != nil {
		writeBAError(w, &baError{Status: 417, Code: "LINKING_FAILED", Message: "Account not linked - unable to create account"})
		return
	}
	writeBAJSON(w, 200, ok)
}

// ---------------------------------------------------------------------------
// Token endpoints.

type accountSelection struct {
	AccountID        string
	UseAccountCookie bool
}

func parseSelection(m map[string]any) (accountSelection, *baError) {
	allowed := map[string]bool{"accountId": true, "userId": true, "useAccountCookie": true}
	for k := range m {
		if !allowed[k] {
			return accountSelection{}, validationError("Invalid input")
		}
	}
	if id, ok := str(m, "accountId"); ok {
		if _, has := m["useAccountCookie"]; has {
			return accountSelection{}, validationError("Invalid input")
		}
		return accountSelection{AccountID: id}, nil
	}
	if v, ok := m["useAccountCookie"].(bool); ok && v {
		return accountSelection{UseAccountCookie: true}, nil
	}
	return accountSelection{}, validationError("Invalid input")
}

type fullAccount struct {
	ID, UserID, ProviderID, AccountID           string
	AccessToken, RefreshToken, IDToken, Scope   *string
	AccessTokenExpiresAt, RefreshTokenExpiresAt *time.Time
}

func (h *handler) resolveAccount(ctx context.Context, userID string, sel accountSelection) (*fullAccount, *baError) {
	if sel.UseAccountCookie {
		// storeAccountCookie is off in DingoDocs.
		return nil, errAccountNotFound
	}
	var a fullAccount
	a.UserID = userID
	err := h.db.System().QueryRow(ctx, `select id, provider_id, account_id, access_token, refresh_token, id_token, scope, access_token_expires_at, refresh_token_expires_at
from accounts where user_id = $1 and id::text = $2`, userID, sel.AccountID).Scan(&a.ID, &a.ProviderID, &a.AccountID, &a.AccessToken, &a.RefreshToken, &a.IDToken, &a.Scope, &a.AccessTokenExpiresAt, &a.RefreshTokenExpiresAt)
	if err != nil {
		return nil, errAccountNotFound
	}
	return &a, nil
}

func (h *handler) tokenSession(w http.ResponseWriter, r *http.Request) *session.Result {
	res, err := h.sessions.Get(r.Context(), w, r, session.Options{DisableRefresh: session.IsBackgroundRequest(r)})
	if err != nil {
		h.internalError(w, r, err)
		return nil
	}
	if res == nil {
		// resolveUserId: ctx.error("UNAUTHORIZED") for HTTP callers.
		writeBAError(w, errUnauthorizedBare)
		return nil
	}
	audit.SetPrincipal(r.Context(), audit.Principal{ActorID: res.User.ID})
	if res.Session.ImpersonatedBy != nil && *res.Session.ImpersonatedBy != "" {
		audit.SetImpersonation(r.Context(), audit.Impersonation{
			ImpersonatedBy:     *res.Session.ImpersonatedBy,
			ImpersonatedUserID: res.User.ID,
		})
	}
	return res
}

type accessTokenOut struct {
	AccessToken          string   `json:"accessToken"`
	AccessTokenExpiresAt *string  `json:"accessTokenExpiresAt,omitempty"`
	Scopes               []string `json:"scopes"`
	IDToken              *string  `json:"idToken,omitempty"`
}

func splitScopes(s *string) []string {
	out := []string{}
	if s == nil {
		return out
	}
	for _, sc := range strings.Split(*s, ",") {
		if sc = strings.TrimSpace(sc); sc != "" {
			out = append(out, sc)
		}
	}
	return out
}

// validAccessToken mirrors getValidAccessToken.
func (h *handler) validAccessToken(ctx context.Context, a *fullAccount) (*accessTokenOut, *baError) {
	provider := h.providers.get(ctx, a.ProviderID)
	if provider == nil {
		return nil, &baError{Status: 400, Code: "PROVIDER_NOT_SUPPORTED", Message: "Provider " + a.ProviderID + " is not supported."}
	}
	failed := &baError{Status: 400, Code: "FAILED_TO_GET_ACCESS_TOKEN", Message: "Failed to get a valid access token"}
	var fresh *OAuthTokens
	expired := a.AccessTokenExpiresAt != nil && a.AccessTokenExpiresAt.Sub(h.now()) < 5*time.Second
	if a.RefreshToken != nil && *a.RefreshToken != "" && expired {
		rt, rtIdx, _, err := decryptTokenAny(h.allSecrets(), *a.RefreshToken)
		if err != nil {
			return nil, failed
		}
		fresh, err = provider.Refresh(ctx, rt)
		if err != nil || fresh == nil {
			return nil, failed
		}
		access, err := encryptToken(h.secret, fresh.AccessToken)
		if err != nil {
			return nil, failed
		}
		refresh := a.RefreshToken
		if fresh.RefreshToken != "" {
			enc, err := encryptToken(h.secret, fresh.RefreshToken)
			if err != nil {
				return nil, failed
			}
			refresh = &enc
		} else if rtIdx > 0 || strings.HasPrefix(*a.RefreshToken, "$ba$") {
			// Upgrade preserved refresh token from previous secret or $ba$ envelope to primary.
			enc, err := encryptToken(h.secret, rt)
			if err != nil {
				return nil, failed
			}
			refresh = &enc
		}
		refreshExp := a.RefreshTokenExpiresAt
		if fresh.RefreshTokenExpiresAt != nil {
			refreshExp = fresh.RefreshTokenExpiresAt
		}
		idToken := a.IDToken
		if fresh.IDToken != "" {
			idToken = &fresh.IDToken
		}
		if _, err := h.db.System().Exec(ctx, `update accounts set access_token = $2, access_token_expires_at = $3, refresh_token = $4, refresh_token_expires_at = $5, id_token = $6, updated_at = $7 where id = $1 and user_id = $8`,
			a.ID, nullable(access), fresh.AccessTokenExpiresAt, refresh, refreshExp, idToken, h.now(), a.UserID); err != nil {
			return nil, failed
		}
	}
	out := &accessTokenOut{Scopes: splitScopes(a.Scope)}
	exp := a.AccessTokenExpiresAt
	if fresh != nil {
		out.AccessToken = fresh.AccessToken
		if fresh.AccessTokenExpiresAt != nil {
			exp = fresh.AccessTokenExpiresAt
		}
		if fresh.IDToken != "" {
			out.IDToken = &fresh.IDToken
		}
	} else {
		raw := ""
		if a.AccessToken != nil {
			raw = *a.AccessToken
		}
		dec, atIdx, _, err := decryptTokenAny(h.allSecrets(), raw)
		if err != nil {
			return nil, failed
		}
		if atIdx > 0 || strings.HasPrefix(raw, "$ba$") {
			if reenc, err := encryptToken(h.secret, dec); err == nil {
				_, _ = h.db.System().Exec(ctx, `update accounts set access_token = $3, updated_at = $4 where id = $1 and user_id = $2 and access_token = $5`,
					a.ID, a.UserID, reenc, h.now(), raw)
			}
		}
		out.AccessToken = dec
	}
	if out.IDToken == nil && a.IDToken != nil {
		out.IDToken = a.IDToken
	}
	if exp != nil {
		s := db.JSTime(*exp)
		out.AccessTokenExpiresAt = &s
	}
	return out, nil
}

func (h *handler) getAccessToken(w http.ResponseWriter, r *http.Request) {
	body, err := decodeBody(r, 1<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	sel, be := parseSelection(body)
	if be != nil {
		writeBAError(w, be)
		return
	}
	if e := h.origins.checkPost(r, false, "", "", ""); e != nil {
		writeBAError(w, e)
		return
	}
	s := h.tokenSession(w, r)
	if s == nil {
		return
	}
	if refuseIfImpersonating(w, s, "read OAuth tokens") {
		return
	}
	a, be := h.resolveAccount(r.Context(), s.User.ID, sel)
	if be != nil {
		writeBAError(w, be)
		return
	}
	out, be := h.validAccessToken(r.Context(), a)
	if be != nil {
		writeBAError(w, be)
		return
	}
	writeBAJSON(w, 200, out)
}

type refreshOut struct {
	AccessToken           string  `json:"accessToken,omitempty"`
	RefreshToken          string  `json:"refreshToken"`
	AccessTokenExpiresAt  *string `json:"accessTokenExpiresAt,omitempty"`
	RefreshTokenExpiresAt *string `json:"refreshTokenExpiresAt,omitempty"`
	Scope                 *string `json:"scope"`
	IDToken               *string `json:"idToken,omitempty"`
	ProviderID            string  `json:"providerId"`
	AccountID             string  `json:"accountId"`
}

func (h *handler) refreshToken(w http.ResponseWriter, r *http.Request) {
	body, err := decodeBody(r, 1<<20)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	sel, be := parseSelection(body)
	if be != nil {
		writeBAError(w, be)
		return
	}
	if e := h.origins.checkPost(r, false, "", "", ""); e != nil {
		writeBAError(w, e)
		return
	}
	s := h.tokenSession(w, r)
	if s == nil {
		return
	}
	if refuseIfImpersonating(w, s, "refresh OAuth tokens") {
		return
	}
	ctx := r.Context()
	a, be := h.resolveAccount(ctx, s.User.ID, sel)
	if be != nil {
		writeBAError(w, be)
		return
	}
	provider := h.providers.get(ctx, a.ProviderID)
	if provider == nil {
		writeBAError(w, &baError{Status: 400, Code: "PROVIDER_NOT_SUPPORTED", Message: "Provider " + a.ProviderID + " is not supported."})
		return
	}
	if a.RefreshToken == nil || *a.RefreshToken == "" {
		writeBAError(w, &baError{Status: 400, Code: "REFRESH_TOKEN_NOT_FOUND", Message: "Refresh token not found"})
		return
	}
	failed := &baError{Status: 400, Code: "FAILED_TO_REFRESH_ACCESS_TOKEN", Message: "Failed to refresh access token"}
	rt, rtIdx, _, err := decryptTokenAny(h.allSecrets(), *a.RefreshToken)
	if err != nil {
		writeBAError(w, failed)
		return
	}
	tokens, err := provider.Refresh(ctx, rt)
	if err != nil || tokens == nil {
		writeBAError(w, failed)
		return
	}
	access, err := encryptToken(h.secret, tokens.AccessToken)
	if err != nil {
		writeBAError(w, failed)
		return
	}
	storedRefresh := *a.RefreshToken
	if tokens.RefreshToken != "" {
		enc, err := encryptToken(h.secret, tokens.RefreshToken)
		if err != nil {
			writeBAError(w, failed)
			return
		}
		storedRefresh = enc
	} else if rtIdx > 0 || strings.HasPrefix(*a.RefreshToken, "$ba$") {
		// Upgrade preserved refresh token from previous secret or $ba$ envelope to primary.
		enc, err := encryptToken(h.secret, rt)
		if err != nil {
			writeBAError(w, failed)
			return
		}
		storedRefresh = enc
	}
	refreshExp := a.RefreshTokenExpiresAt
	if tokens.RefreshTokenExpiresAt != nil {
		refreshExp = tokens.RefreshTokenExpiresAt
	}
	idToken := a.IDToken
	if tokens.IDToken != "" {
		idToken = &tokens.IDToken
	}
	if _, err := h.db.System().Exec(ctx, `update accounts set access_token = $2, refresh_token = $3, access_token_expires_at = $4, refresh_token_expires_at = $5, id_token = $6, updated_at = $7 where id = $1 and user_id = $8`,
		a.ID, nullable(access), storedRefresh, tokens.AccessTokenExpiresAt, refreshExp, idToken, h.now(), a.UserID); err != nil {
		writeBAError(w, failed)
		return
	}
	out := refreshOut{AccessToken: tokens.AccessToken, RefreshToken: rt, Scope: a.Scope, IDToken: idToken, ProviderID: a.ProviderID, AccountID: a.ID}
	if tokens.RefreshToken != "" {
		out.RefreshToken = tokens.RefreshToken
	}
	if tokens.AccessTokenExpiresAt != nil {
		v := db.JSTime(*tokens.AccessTokenExpiresAt)
		out.AccessTokenExpiresAt = &v
	}
	if refreshExp != nil {
		v := db.JSTime(*refreshExp)
		out.RefreshTokenExpiresAt = &v
	}
	writeBAJSON(w, 200, out)
}

func (h *handler) accountInfo(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	m := map[string]any{}
	for k := range q {
		m[k] = q.Get(k)
	}
	if v, ok := m["useAccountCookie"]; ok {
		m["useAccountCookie"] = v == "true"
	}
	sel, be := parseSelection(m)
	if be != nil {
		writeBAError(w, be)
		return
	}
	s := h.tokenSession(w, r)
	if s == nil {
		return
	}
	if refuseIfImpersonating(w, s, "access external OAuth credentials") {
		return
	}
	ctx := r.Context()
	a, be := h.resolveAccount(ctx, s.User.ID, sel)
	if be != nil {
		writeBAError(w, be)
		return
	}
	provider := h.providers.get(ctx, a.ProviderID)
	if provider == nil {
		writeBAError(w, &baError{Status: 400, Code: "PROVIDER_NOT_CONFIGURED", Message: "Account is not associated with a configured social provider."})
		return
	}
	tokens, be := h.validAccessToken(ctx, a)
	if be != nil {
		writeBAError(w, be)
		return
	}
	if tokens.AccessToken == "" {
		writeBAError(w, &baError{Status: 400, Code: "ACCESS_TOKEN_NOT_FOUND", Message: "Access token not found"})
		return
	}
	t := &OAuthTokens{AccessToken: tokens.AccessToken}
	if tokens.IDToken != nil {
		t.IDToken = *tokens.IDToken
	}
	info, _ := provider.UserInfo(ctx, t, "")
	if info == nil {
		writeBAError(w, &baError{Status: 401, Code: "FAILED_TO_GET_USER_INFO", Message: "Failed to get user info"})
		return
	}
	writeBAJSON(w, 200, struct {
		User    OAuthUser      `json:"user"`
		Data    map[string]any `json:"data"`
		Account struct {
			ID         string `json:"id"`
			ProviderID string `json:"providerId"`
			AccountID  string `json:"accountId"`
		} `json:"account"`
	}{User: info.User, Data: info.Data, Account: struct {
		ID         string `json:"id"`
		ProviderID string `json:"providerId"`
		AccountID  string `json:"accountId"`
	}{a.ID, a.ProviderID, a.AccountID}})
}
