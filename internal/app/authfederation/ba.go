package authfederation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/httpx"
)

// Better Auth (1.7.25 / better-call 1.4.5) wire compatibility for the
// federation endpoints: error bodies, redirects, cookies, client IP, the
// in-memory rate limiter, the origin check and the global revoked-session
// guard. The limiter, guard, session/user hooks and origin matcher are
// auth-core's, reached through app.AuthSessions.

// baError is APIError.from(status, {code, message}): body {message, code}.
type baError struct {
	Status  int
	Code    string
	Message string
	Headers map[string]string
}

func (e *baError) Error() string { return e.Message }

type baBody struct {
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

func writeBAError(w http.ResponseWriter, e *baError) {
	httpx.NoStore(w)
	for k, v := range e.Headers {
		w.Header().Set(k, v)
	}
	if e.Message == "" && e.Code == "" {
		// ctx.error("UNAUTHORIZED"): no body.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.Status)
		return
	}
	writeBAJSON(w, e.Status, baBody{Message: e.Message, Code: e.Code})
}

func writeBAJSON(w http.ResponseWriter, status int, v any) {
	httpx.NoStore(w)
	b, err := jsonMarshal(v)
	if err != nil {
		status, b = 500, []byte(`{"message":"Internal Server Error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// redirect mirrors ctx.redirect: 302 with Location and no body.
func redirect(w http.ResponseWriter, location string) {
	httpx.NoStore(w)
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// Base error codes used here (@better-auth/core error/codes.mjs).
var (
	errUnauthorized       = &baError{Status: 401, Code: "UNAUTHORIZED", Message: "Unauthorized"}
	errProviderNotFound   = &baError{Status: 404, Code: "PROVIDER_NOT_FOUND", Message: "Provider not found"}
	errAccountNotFound    = &baError{Status: 400, Code: "ACCOUNT_NOT_FOUND", Message: "Account not found"}
	errUnlinkLast         = &baError{Status: 400, Code: "FAILED_TO_UNLINK_LAST_ACCOUNT", Message: "You can't unlink your last account"}
	errSessionNotFresh    = &baError{Status: 403, Code: "SESSION_NOT_FRESH", Message: "Session is not fresh"}
	errInvalidOrigin      = &baError{Status: 403, Code: "INVALID_ORIGIN", Message: "Invalid origin"}
	errMissingOrigin      = &baError{Status: 403, Code: "MISSING_OR_NULL_ORIGIN", Message: "Missing or null Origin"}
	errInvalidCallbackURL = &baError{Status: 403, Code: "INVALID_CALLBACK_URL", Message: "Invalid callbackURL"}
	errInvalidErrorCB     = &baError{Status: 403, Code: "INVALID_ERROR_CALLBACK_URL", Message: "Invalid errorCallbackURL"}
	errInvalidNewUserCB   = &baError{Status: 403, Code: "INVALID_NEW_USER_CALLBACK_URL", Message: "Invalid newUserCallbackURL"}
	errSessionRevoked     = &baError{Status: 401, Code: "SESSION_REVOKED", Message: "This session was revoked by an organisation. Sign in again to continue."}
	errUnauthorizedBare   = &baError{Status: 401}
)

func validationError(message string) *baError {
	return &baError{Status: 400, Code: "VALIDATION_ERROR", Message: message}
}

// ---------------------------------------------------------------------------
// Client IP (getIP with default x-forwarded-for, no trusted proxies).

func clientIP(r *http.Request, nodeEnv string) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		var ips []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				ips = append(ips, p)
			}
		}
		if len(ips) == 1 {
			if ip := net.ParseIP(ips[0]); ip != nil {
				return normalizeIP(ip)
			}
		}
	}
	if nodeEnv == "test" || nodeEnv == "development" || nodeEnv == "dev" {
		return "127.0.0.1"
	}
	return ""
}

func normalizeIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	// IPv6 /64 subnet, expanded lowercase groups (normalizeIPv6).
	masked := ip.Mask(net.CIDRMask(64, 128))
	parts := make([]string, 8)
	for i := 0; i < 8; i++ {
		parts[i] = fmt.Sprintf("%04x", int(masked[i*2])<<8|int(masked[i*2+1]))
	}
	return strings.Join(parts, ":")
}

// ---------------------------------------------------------------------------
// Rate limiting, the revoked-session guard, session/user creation hooks and
// the trusted-origin matcher are auth-core's (app.AuthSessions), so every
// /api/auth/* endpoint shares one limiter and one hook order.

func writeRateLimited(w http.ResponseWriter, retryAfter int) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("X-Retry-After", strconv.Itoa(retryAfter))
	// withStandardRetryAfter in src/app/api/auth/[...all]/route.ts.
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	writeBAJSON(w, 429, baBody{Message: "Too many requests. Please try again later."})
}

// ---------------------------------------------------------------------------
// Trusted origins and the origin check (origin-check.mjs).

type originPolicy struct {
	// trusted is ctx.context.isTrustedOrigin (auth-core's matcher, wildcard
	// trustedOrigins patterns included).
	trusted func(url string, allowRelative bool) bool
	skipAll bool // NODE_ENV=test: Better Auth skips origin checks
}

func (o *originPolicy) isTrusted(raw string, allowRelative bool) bool {
	if o.trusted == nil {
		return false
	}
	return o.trusted(raw, allowRelative)
}

func forwardedProtoIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	xfp := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(xfp, "https")
}

// validateOrigin mirrors validateOrigin(ctx, forceValidate).
func (o *originPolicy) validateOrigin(r *http.Request, force bool) *baError {
	if o.skipAll {
		return nil
	}
	if !force && session.CookieHeader(r) == "" {
		return nil
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "null" && r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		scheme := "http"
		if forwardedProtoIsHTTPS(r) {
			scheme = "https"
		}
		origin = scheme + "://" + r.Host
	}
	if origin == "" || origin == "null" {
		return errMissingOrigin
	}
	if !o.isTrusted(origin, false) {
		return errInvalidOrigin
	}
	return nil
}

// checkPost mirrors originCheckMiddleware for a non-GET request, with the
// callback URL fields Better Auth validates.
func (o *originPolicy) checkPost(r *http.Request, skipPath bool, callbackURL, errorCallbackURL, newUserCallbackURL string) *baError {
	if o.skipAll || skipPath {
		return nil
	}
	if e := o.validateOrigin(r, false); e != nil {
		return e
	}
	if callbackURL != "" && !o.isTrusted(callbackURL, true) {
		return errInvalidCallbackURL
	}
	if errorCallbackURL != "" && !o.isTrusted(errorCallbackURL, true) {
		return errInvalidErrorCB
	}
	if newUserCallbackURL != "" && !o.isTrusted(newUserCallbackURL, true) {
		return errInvalidNewUserCB
	}
	return nil
}

// ---------------------------------------------------------------------------
// Cookies.

type cookieJar struct {
	names      session.CookieNames
	production bool
	secret     string
	secrets    []string
	sessions   *session.Store
}

func (c cookieJar) allSecrets() []string {
	if len(c.secrets) > 0 {
		return c.secrets
	}
	if c.secret != "" {
		return []string{c.secret}
	}
	return nil
}

func (c cookieJar) idleSeconds() int {
	if c.sessions != nil {
		return int(c.sessions.Idle() / time.Second)
	}
	return int(session.ExpiresIn / time.Second)
}

// prefixed is createAuthCookie(name): "<__Secure->better-auth.<name>".
func (c cookieJar) prefixed(name string) string {
	p := ""
	if c.names.Secure {
		p = session.SecurePrefix
	}
	return p + session.CookiePrefix + "." + name
}

func (c cookieJar) setSigned(w http.ResponseWriter, name, value string, o session.CookieOptions) {
	w.Header().Add("Set-Cookie", session.Serialize(name, session.SignCookieValue(value, c.secret), o))
}

func (c cookieJar) getSigned(r *http.Request, name string) (string, bool) {
	raw := session.ParseCookieHeader(session.CookieHeader(r))[name]
	if raw == "" {
		return "", false
	}
	v, _, ok := session.VerifySignedValueAny(raw, c.allSecrets())
	return v, ok
}

// setSessionCookie mirrors better-auth setSessionCookie (cookie cache off).
func (c cookieJar) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	_, dontRemember := c.getSigned(r, c.names.DontRemember)
	if dontRemember {
		session.SetSessionCookie(w, c.names, c.production, c.secret, token, nil)
		c.setSigned(w, c.names.DontRemember, "true", session.CookieOptions{Path: "/", HTTPOnly: true, Secure: c.names.Secure || c.production, SameSite: "lax"})
		return
	}
	maxAge := c.idleSeconds()
	session.SetSessionCookie(w, c.names, c.production, c.secret, token, &maxAge)
}

// ---------------------------------------------------------------------------
// Session and user creation via auth-core's hooks (app.AuthSessions):
// admin ban check, second-factor guard (SAML ACS IdP-MFA exception), insert,
// authentication.session.created audit; SIGN_UP_MODE + invitation header.

// errSecondFactorRedirect is the guard's ctx.redirect(sign-in?error=...).
type errSecondFactorRedirect struct{ Location string }

func (e *errSecondFactorRedirect) Error() string { return "second factor required" }

// fromHookError maps an *app.AuthHookError onto this package's error types.
func fromHookError(err error) error {
	var he *app.AuthHookError
	if !errors.As(err, &he) {
		return err
	}
	if he.Location != "" {
		return &errSecondFactorRedirect{Location: he.Location}
	}
	return &baError{Status: he.Status, Code: he.Code, Message: he.Message}
}

func (h *handler) authSessions() (app.AuthSessions, error) {
	if p := h.deps.Services.AuthSessions(); p != nil {
		return p, nil
	}
	return nil, errors.New("auth-core AuthSessions port is not available")
}

// createSession runs auth-core's session.create hooks around the insert.
func (h *handler) createSession(ctx context.Context, r *http.Request, userID, path string, trusts func(context.Context) (bool, error), prov session.AuthProvenance) (*session.Session, error) {
	p, err := h.authSessions()
	if err != nil {
		return nil, err
	}
	sess, err := p.CreateSession(ctx, r, app.AuthSessionCreate{
		UserID: userID, Path: path, TrustsIdPMFA: trusts,
		AuthMethod: prov.Method, AuthProviderID: prov.ProviderID,
		AuthIssuer: prov.Issuer, AuthClientID: prov.ClientID, AuthTenant: prov.Tenant,
	})
	if err != nil {
		return nil, fromHookError(err)
	}
	return sess, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// createUser mirrors internalAdapter.createUser with
// databaseHooks.user.create (auth-core's SIGN_UP_MODE guard; the SAML ACS
// is exempt) and role "user".
func (h *handler) createUser(ctx context.Context, r *http.Request, path, email, name string, emailVerified bool, image string) (string, error) {
	email = strings.ToLower(email)
	p, err := h.authSessions()
	if err != nil {
		return "", err
	}
	if err := p.CheckSignUp(ctx, r, path, email); err != nil {
		return "", fromHookError(err)
	}
	var id string
	err = h.db.Q(ctx).QueryRow(ctx, `insert into users (name, email, email_verified, image, role) values ($1, $2, $3, $4, 'user') returning id`,
		name, email, emailVerified, nullable(image)).Scan(&id)
	return id, err
}

// decodeBody reads a JSON or form body into fields (better-call getBody).
func decodeBody(r *http.Request, limit int64) (map[string]any, error) {
	body, err := httpx.ReadBody(r, limit)
	if err != nil {
		return nil, err
	}
	mt := httpx.MediaType(r)
	out := map[string]any{}
	if len(body) == 0 {
		return out, nil
	}
	switch {
	case strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "json"):
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, validationError("[body] Invalid input: expected object, received string")
		}
	case mt == "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, validationError("Invalid form body")
		}
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
	case mt == "multipart/form-data":
		r.Body = http.NoBody
		if err := parseMultipart(r, body, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseMultipart(r *http.Request, body []byte, out map[string]any) error {
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return validationError("Invalid form body")
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return validationError("Invalid form body")
		}
		if part.FileName() != "" {
			_ = part.Close()
			continue
		}
		b, err := io.ReadAll(part)
		_ = part.Close()
		if err != nil {
			return validationError("Invalid form body")
		}
		if _, seen := out[part.FormName()]; !seen {
			out[part.FormName()] = string(b)
		}
	}
}

func str(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
