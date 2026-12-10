package authfederation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Better Auth (1.7.25 / better-call 1.4.5) wire compatibility for the
// federation endpoints: error bodies, redirects, cookies, client IP, the
// in-memory rate limiter, the origin check and the global revoked-session
// guard. auth-core ports the same pieces for its own endpoints; the
// behaviour is per path, so the two copies never interact.
// TODO(auth-core): dedupe with authcore at integration.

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
// Rate limiter: memory storage keyed "<ip>|<path>" (createRateLimitKey).

type rateEntry struct {
	count       int
	lastRequest int64
	expiresAt   int64
}

type rateLimiter struct {
	mu    sync.Mutex
	store map[string]rateEntry
	now   func() time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{store: map[string]rateEntry{}, now: time.Now}
}

// ruleFor resolves the window/max for a Better Auth path (after basePath):
// defaults 30/60 (auth.ts), special rules, plugin rules (/sso/* 60/60),
// then customRules (/sign-in/* 30/60).
func ruleFor(path string) (window, max int) {
	window, max = 60, 30
	if strings.HasPrefix(path, "/sign-in") || strings.HasPrefix(path, "/sign-up") || strings.HasPrefix(path, "/change-password") || strings.HasPrefix(path, "/change-email") {
		window, max = 10, 3
	}
	if strings.HasPrefix(path, "/sso/") {
		window, max = 60, 60
	}
	if matched, _ := regexp.MatchString(`^/sign-in/[^/]*$`, path); matched {
		window, max = 60, 30
	}
	return
}

// consume returns retryAfter seconds when the request is refused.
func (l *rateLimiter) consume(ip, path string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UnixMilli()
	for k, e := range l.store {
		if now >= e.expiresAt {
			delete(l.store, k)
		}
	}
	if ip == "" {
		ip = "no-trusted-ip"
	}
	key := ip + "|" + path
	window, max := ruleFor(path)
	windowMs := int64(window) * 1000
	e, ok := l.store[key]
	switch {
	case !ok:
		e = rateEntry{count: 1, lastRequest: now}
	case now-e.lastRequest >= windowMs:
		e.count, e.lastRequest = 1, now
	case e.count >= max:
		retry := int((e.lastRequest + windowMs - now + 999) / 1000)
		return false, retry
	default:
		e.count++
		e.lastRequest = now
	}
	e.expiresAt = now + windowMs
	l.store[key] = e
	return true, 0
}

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
	trusted  []string
	skipAll  bool // NODE_ENV=test: Better Auth skips origin checks
	basePath string
}

func (o *originPolicy) isTrusted(raw string, allowRelative bool) bool {
	if strings.HasPrefix(raw, "/") {
		return allowRelative && isSafeRelativeURL(raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, t := range o.trusted {
		if strings.EqualFold(strings.TrimRight(t, "/"), origin) {
			return true
		}
	}
	return false
}

var encodedSeparator = regexp.MustCompile(`%2[fF]|%5[cC]`)

func isSafeRelativeURL(v string) bool {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.Contains(v, `\`) {
		return false
	}
	for _, c := range v {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) {
			return false
		}
	}
	path := v
	if i := strings.IndexAny(v, "?#"); i >= 0 {
		path = v[:i]
	}
	if encodedSeparator.MatchString(path) {
		return false
	}
	_, err := url.Parse(v)
	return err == nil
}

// validateOrigin mirrors validateOrigin(ctx, forceValidate).
func (o *originPolicy) validateOrigin(r *http.Request, force bool) *baError {
	if o.skipAll {
		return nil
	}
	if !force && r.Header.Get("Cookie") == "" {
		return nil
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "null" && r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		scheme := "http"
		if r.TLS != nil {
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
	raw := session.ParseCookieHeader(r.Header.Get("Cookie"))[name]
	if raw == "" {
		return "", false
	}
	return session.VerifySignedValue(raw, c.secret)
}

// setSessionCookie mirrors better-auth setSessionCookie (cookie cache off).
func (c cookieJar) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	_, dontRemember := c.getSigned(r, c.names.DontRemember)
	if dontRemember {
		session.SetSessionCookie(w, c.names, c.production, c.secret, token, nil)
		c.setSigned(w, c.names.DontRemember, "true", session.CookieOptions{Path: "/", HTTPOnly: true, Secure: c.names.Secure, SameSite: "lax"})
		return
	}
	maxAge := int(session.ExpiresIn / time.Second)
	session.SetSessionCookie(w, c.names, c.production, c.secret, token, &maxAge)
}

// ---------------------------------------------------------------------------
// Revoked-session guard (createRevokedSessionGuard): endpoints outside the
// allow-list refuse a session token any membership revoked.

func revokedPathAllowed(path string) bool {
	switch path {
	case "/oauth-proxy-callback":
		return true
	}
	for _, p := range []string{"/sign-in/", "/sign-up/", "/callback/", "/reset-password", "/sso/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func revokedSessionGuard(ctx context.Context, d *db.DB, jar cookieJar, r *http.Request, path string) (*baError, error) {
	if revokedPathAllowed(path) {
		return nil, nil
	}
	token, ok := session.ReadSignedToken(r, jar.names, jar.secret)
	if !ok {
		return nil, nil
	}
	var id string
	// sessions/organisation_members have no RLS (system path).
	err := d.System().QueryRow(ctx, `select m.id from sessions s join organisation_members m on m.user_id = s.user_id
where s.token = $1 and m.sessions_revoked_at >= s.created_at limit 1`, token).Scan(&id)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return errSessionRevoked, nil
}

// ---------------------------------------------------------------------------
// Session creation with the DingoDocs database hooks
// (src/lib/auth/auth.ts databaseHooks.session.create + admin plugin).
// TODO(auth-core): replace with auth-core's session-creation helper once
// ARCHITECTURE.md exposes one; keep the hook order identical.

type sessionCreator struct {
	DB        *db.DB
	Sessions  *session.Store
	Audit     *audit.Logger
	NodeEnv   string
	AppOrigin string
	Now       func() time.Time
	// TrustsIdpMFA decides the SAML ACS exception of the second-factor guard.
	TrustsIdpMFA func(ctx context.Context) (bool, error)
}

// errSecondFactorRedirect is the guard's ctx.redirect(sign-in?error=...).
type errSecondFactorRedirect struct{ Location string }

func (e *errSecondFactorRedirect) Error() string { return "second factor required" }

// create runs: admin ban check, second-factor guard for `path`, insert,
// authentication.session.created audit.
func (s *sessionCreator) create(ctx context.Context, r *http.Request, userID, path string) (*session.Session, error) {
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	var banned, twoFactor bool
	var banExpires *time.Time
	err := s.DB.System().QueryRow(ctx, `select banned, ban_expires, two_factor_enabled from users where id = $1`, userID).Scan(&banned, &banExpires, &twoFactor)
	if err != nil && !db.IsNoRows(err) {
		return nil, err
	}
	// Better Auth runs plugin hooks after the user's own hook: the
	// second-factor guard (auth.ts) first, then the admin ban check.
	if twoFactor {
		allowed := false
		if path == SAMLACSPath && s.TrustsIdpMFA != nil {
			if allowed, err = s.TrustsIdpMFA(ctx); err != nil {
				return nil, err
			}
		}
		if !allowed {
			return nil, &errSecondFactorRedirect{Location: s.AppOrigin + "/sign-in?error=" + SecondFactorRequiredError}
		}
	}
	if banned {
		if banExpires != nil && banExpires.Before(now) {
			if _, err := s.DB.System().Exec(ctx, `update users set banned = false, ban_reason = null, ban_expires = null, updated_at = $2 where id = $1`, userID, now); err != nil {
				return nil, err
			}
		} else {
			return nil, &baError{Status: 403, Code: "BANNED_USER", Message: "You have been banned from this application. Please contact support if you believe this is an error."}
		}
	}
	sess, err := s.Sessions.Create(ctx, userID, clientIP(r, s.NodeEnv), r.UserAgent(), false)
	if err != nil {
		return nil, err
	}
	err = s.Audit.RecordAuthentication(db.WithoutScope(ctx), audit.RequestMeta{
		IPAddress: deref(sess.IPAddress), UserAgent: deref(sess.UserAgent), RequestID: r.Header.Get("X-Request-Id"),
	}, userID, audit.Event{ActorID: userID, Action: "authentication.session.created", TargetType: "session", TargetID: sess.ID})
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ---------------------------------------------------------------------------
// User creation (internalAdapter.createUser with databaseHooks.user.create:
// the SIGN_UP_MODE guard, role "user"). The SAML ACS is exempt from the
// sign-up mode.

const invitationTokenHeader = "x-dingodocs-invitation"

type userCreator struct {
	DB         *db.DB
	SignUpMode func() (string, error)
}

func hashInvitationToken(token string) string { return HashScimToken(token) }

func (u *userCreator) create(ctx context.Context, r *http.Request, path, email, name string, emailVerified bool, image string) (string, error) {
	email = strings.ToLower(email)
	if path != SAMLACSPath {
		mode, err := u.SignUpMode()
		if err != nil {
			return "", err
		}
		if mode != "open" {
			allowed := false
			if mode == "invite" {
				if token := strings.TrimSpace(r.Header.Get(invitationTokenHeader)); token != "" {
					var id string
					err := u.DB.System().QueryRow(ctx, `select id from organisation_invitations where email = $1 and token_hash = $2
and accepted_at is null and revoked_at is null and expires_at > now() limit 1`, strings.ToLower(strings.TrimSpace(email)), hashInvitationToken(token)).Scan(&id)
					if err != nil && !db.IsNoRows(err) {
						return "", err
					}
					allowed = id != ""
				}
			}
			if !allowed {
				return "", &baError{Status: 403, Code: "SIGN_UP_DISABLED", Message: "Self-service sign-up is disabled. Ask an administrator for an invitation."}
			}
		}
	}
	var id string
	err := u.DB.Q(ctx).QueryRow(ctx, `insert into users (name, email, email_verified, image, role) values ($1, $2, $3, $4, 'user') returning id`,
		name, email, emailVerified, nullable(image)).Scan(&id)
	return id, err
}

// signUpMode mirrors signUpMode(env).
func signUpModeFrom(value string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		v = "open"
	}
	switch v {
	case "open", "invite", "closed":
		return v, nil
	}
	return "", fmt.Errorf("SIGN_UP_MODE must be open, invite or closed")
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
			continue
		}
		b, err := io.ReadAll(part)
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
