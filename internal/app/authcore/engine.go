package authcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
)

// Engine is the Go-native Better Auth equivalent configured like
// src/lib/auth/auth.ts.
type Engine struct {
	d *app.Deps

	secret         string
	previousSecret string
	names          session.CookieNames
	production     bool
	// localIPFallback mirrors isDevelopment()||isTest() (getIP falls back to
	// 127.0.0.1 when no trusted header is present).
	localIPFallback          bool
	origin                   string // BETTER_AUTH_URL origin
	authBaseURL              string // origin + "/api/auth" (ctx.context.baseURL)
	trustedOrigins           []string
	requireEmailVerification bool
	signUpMode               SignUpMode
	adminUserIDs             map[string]bool
	rpID                     string

	limiter *rateLimiter
	now     func() time.Time

	// providers mirrors authProviderConfiguration; endSession resolves the
	// genericOAuth end_session_endpoint for RP-initiated logout.
	providers  providerConfiguration
	endSession *endSessionResolver

	// isPasswordCompromised is the HIBP check (injectable for tests).
	isPasswordCompromised func(ctx context.Context, password string) (bool, error)

	// Asynchronous platform-administrator notification controls.
	notifyMu           sync.RWMutex
	notifySem          chan struct{}
	notifyWG           sync.WaitGroup
	notifyTimeout      time.Duration
	notifyEmailTimeout time.Duration

	endpoints []*endpoint
}

// endpoint is one Better Auth route.
type endpoint struct {
	path    string // route template, e.g. "/reset-password/:token"
	methods []string
	// mediaTypes: allowed request media types (nil = application/json).
	mediaTypes  []string
	disableBody bool
	handle      func(c *rc) (any, error)
}

// rc is the per-request endpoint context.
type rc struct {
	e       *Engine
	w       http.ResponseWriter
	r       *http.Request
	ctx     context.Context
	path    string // route template
	params  map[string]string
	query   url.Values
	rawBody []byte
	body    map[string]any // parsed object body (nil if absent / not object)
	bodyAny any
	headers http.Header // buffered response headers
	status  int

	sessionLoaded bool
	session       *session.Result

	afterResponse []func()
}

func (c *rc) after(fn func()) {
	if fn != nil {
		c.afterResponse = append(c.afterResponse, fn)
	}
}

// ---- response header buffer used for session.Store cookie writes ----

type headerSink struct{ h http.Header }

func (s headerSink) Header() http.Header         { return s.h }
func (s headerSink) Write(b []byte) (int, error) { return len(b), nil }
func (s headerSink) WriteHeader(int)             {}

func (c *rc) sink() http.ResponseWriter { return headerSink{c.headers} }

// ---- cookies ----

func (c *rc) cookies() map[string]string {
	return session.ParseCookieHeader(session.CookieHeader(c.r))
}

func (e *Engine) secrets() []string {
	var out []string
	if e.secret != "" {
		out = append(out, e.secret)
	}
	if e.previousSecret != "" && e.previousSecret != e.secret {
		out = append(out, e.previousSecret)
	}
	return out
}

func (c *rc) signedCookie(name string) (string, bool) {
	raw, ok := c.cookies()[name]
	if !ok || raw == "" {
		return "", false
	}
	v, _, ok := session.VerifySignedValueAny(raw, c.e.secrets())
	return v, ok
}

func (e *Engine) cookieName(name string) string {
	p := ""
	if e.names.Secure {
		p = session.SecurePrefix
	}
	return p + session.CookiePrefix + "." + name
}

// authCookieOptions mirrors createCookie attributes for non-session cookies.
func (e *Engine) authCookieOptions(maxAge *int) session.CookieOptions {
	return session.CookieOptions{MaxAge: maxAge, Path: "/", HTTPOnly: true, Secure: e.names.Secure || e.production, SameSite: "lax"}
}

func (c *rc) setSignedCookie(name, value string, o session.CookieOptions) {
	c.headers.Add("Set-Cookie", session.Serialize(name, session.SignCookieValue(value, c.e.secret), o))
}

// removeSetCookie mirrors removeSetCookieEntries.
func (c *rc) removeSetCookie(name string) {
	existing := c.headers.Values("Set-Cookie")
	if len(existing) == 0 {
		return
	}
	var keep []string
	for _, v := range existing {
		if strings.HasPrefix(v, name+"=") || strings.HasPrefix(v, name+".") {
			continue
		}
		keep = append(keep, v)
	}
	c.headers.Del("Set-Cookie")
	for _, v := range keep {
		c.headers.Add("Set-Cookie", v)
	}
}

// expireCookie mirrors expireCookie(ctx, cookie).
func (c *rc) expireCookie(name string, o session.CookieOptions) {
	c.removeSetCookie(name)
	session.ExpireCookie(c.sink(), name, o)
}

func (c *rc) sessionTokenOptions() session.CookieOptions {
	return session.SessionCookieOptions(c.e.names, c.e.production, nil)
}

// deleteSessionCookie mirrors deleteSessionCookie(ctx, skipDontRemember).
func (c *rc) deleteSessionCookie(skipDontRemember bool) {
	o := c.sessionTokenOptions()
	c.expireCookie(c.e.names.SessionToken, o)
	c.expireCookie(c.e.names.SessionData, c.e.authCookieOptions(nil))
	if !skipDontRemember {
		c.expireCookie(c.e.names.DontRemember, c.e.authCookieOptions(nil))
	}
}

// setSessionCookie mirrors setSessionCookie(ctx, session, dontRememberMe).
// dontRemember nil = keep whatever the dont_remember cookie says.
func (c *rc) setSessionCookie(token string, dontRemember *bool) {
	c.setSessionCookieFor(token, time.Time{}, dontRemember)
}

// setSessionCookieFor writes the signed session cookie, capping Max-Age to
// expiresAt when non-zero so replacement sessions near absolute_expires_at do
// not advertise a longer browser cookie lifetime than the server session.
func (c *rc) setSessionCookieFor(token string, expiresAt time.Time, dontRemember *bool) {
	_, hasDontRemember := c.signedCookie(c.e.names.DontRemember)
	dr := hasDontRemember
	if dontRemember != nil {
		dr = *dontRemember
	}
	var maxAge *int
	if !dr {
		v := int(c.e.d.Sessions.Idle() / time.Second)
		if !expiresAt.IsZero() {
			rem := max(1, int(expiresAt.Sub(c.e.now())/time.Second))
			if rem < v {
				v = rem
			}
		}
		maxAge = &v
	}
	c.removeSetCookie(c.e.names.SessionToken)
	session.SetSessionCookie(c.sink(), c.e.names, c.e.production, c.e.secret, token, maxAge)
	if dr {
		c.removeSetCookie(c.e.names.DontRemember)
		c.setSignedCookie(c.e.names.DontRemember, "true", c.e.authCookieOptions(nil))
	} else if hasDontRemember {
		c.expireCookie(c.e.names.DontRemember, c.e.authCookieOptions(nil))
	}
}

// ---- session lookup (getSessionFromCtx) ----

// currentSession mirrors getSessionFromCtx (memoised per request). It uses
// the foundation session store, so DingoDocs' absolute-expiry and
// inactive-user rules also apply on /api/auth/*.
func (c *rc) currentSession() (*session.Result, error) {
	if c.sessionLoaded {
		return c.session, nil
	}
	res, err := c.e.d.Sessions.Get(c.ctx, c.sink(), c.r, session.Options{DisableRefresh: session.IsBackgroundRequest(c.r)})
	if err != nil {
		return nil, err
	}
	if res != nil {
		audit.SetPrincipal(c.ctx, audit.Principal{ActorID: res.User.ID})
		if res.Session.ImpersonatedBy != nil && *res.Session.ImpersonatedBy != "" {
			audit.SetImpersonation(c.ctx, audit.Impersonation{
				ImpersonatedBy:     *res.Session.ImpersonatedBy,
				ImpersonatedUserID: res.User.ID,
			})
		}
	}
	c.sessionLoaded, c.session = true, res
	return res, nil
}

// requireSession mirrors sessionMiddleware / sensitiveSessionMiddleware.
func (c *rc) requireSession() (*session.Result, error) {
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errUnauthorized()
	}
	return s, nil
}

// requireFreshSession mirrors freshSessionMiddleware (freshAge 1 day).
func (c *rc) requireFreshSession() (*session.Result, error) {
	s, err := c.requireSession()
	if err != nil {
		return nil, err
	}
	if c.e.now().Sub(s.Session.CreatedAt) >= 24*time.Hour {
		return nil, errSessionNotFresh()
	}
	return s, nil
}

// ---- body helpers (zod-ish validation; VALIDATION_ERROR on failure) ----

func validationError(path, message string) *baError {
	return apiErr(400, "VALIDATION_ERROR", "[body."+path+"] "+message)
}

func describe(v any) string {
	switch v.(type) {
	case nil:
		return "undefined"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case []any:
		return "array"
	default:
		return "object"
	}
}

func (c *rc) requireObject() error {
	if c.body == nil {
		return apiErr(400, "VALIDATION_ERROR", "[body] Invalid input: expected object, received "+describe(c.bodyAny))
	}
	return nil
}

func (c *rc) str(key string, required bool) (string, bool, error) {
	v, ok := c.body[key]
	if !ok || v == nil {
		if required {
			return "", false, validationError(key, "Invalid input: expected string, received undefined")
		}
		return "", false, nil
	}
	s, isStr := v.(string)
	if !isStr {
		return "", false, validationError(key, "Invalid input: expected string, received "+describe(v))
	}
	return s, true, nil
}

func (c *rc) boolean(key string) (bool, bool, error) {
	v, ok := c.body[key]
	if !ok || v == nil {
		return false, false, nil
	}
	b, isBool := v.(bool)
	if !isBool {
		return false, false, validationError(key, "Invalid input: expected boolean, received "+describe(v))
	}
	return b, true, nil
}

func (c *rc) json(v any) (any, error) { return v, nil }

// ---- Engine HTTP entry point ----

func (e *Engine) find(method, path string) (*endpoint, map[string]string, bool) {
	pathMatched := false
	for _, ep := range e.endpoints {
		params, ok := matchTemplate(ep.path, path)
		if !ok {
			continue
		}
		pathMatched = true
		for _, m := range ep.methods {
			if m == method {
				return ep, params, true
			}
		}
	}
	_ = pathMatched
	return nil, nil, false
}

func matchTemplate(tpl, path string) (map[string]string, bool) {
	ts := strings.Split(strings.Trim(tpl, "/"), "/")
	ps := strings.Split(strings.Trim(path, "/"), "/")
	if len(ts) != len(ps) {
		return nil, false
	}
	params := map[string]string{}
	for i, t := range ts {
		if strings.HasPrefix(t, ":") {
			if ps[i] == "" {
				return nil, false
			}
			v, err := url.PathUnescape(ps[i])
			if err != nil {
				v = ps[i]
			}
			params[t[1:]] = v
			continue
		}
		if t != ps[i] {
			return nil, false
		}
	}
	return params, true
}

// ServeHTTP handles /api/auth/* (route.ts GET/POST wrappers around the
// Better Auth router).
func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		e.servePost(w, r)
	default:
		status, h, body, after := e.route(r, nil)
		WithStandardRetryAfter(status, h)
		writeResponse(w, status, h, body)
		runAfterResponse(w, after)
	}
}

func runAfterResponse(w http.ResponseWriter, after []func()) {
	if len(after) == 0 {
		return
	}
	_ = http.NewResponseController(w).Flush()
	for _, fn := range after {
		fn()
	}
}

func writeResponse(w http.ResponseWriter, status int, h http.Header, body []byte) {
	for k, vs := range h {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}

const lockoutWindow = 15 * time.Minute
const maximumFailures = 5

func isMFAPath(p string) bool {
	return strings.Contains(p, "two-factor") || strings.Contains(p, "backup-code")
}

func (e *Engine) servePost(w http.ResponseWriter, r *http.Request) {
	raw, err := readLimited(r)
	if err != nil {
		writeResponse(w, http.StatusRequestEntityTooLarge, http.Header{"Cache-Control": {"no-store"}}, nil)
		return
	}
	ctx := r.Context()
	idr := EmailIdentifier(r.URL.Path, r.Header.Get("Content-Type"), raw)
	if idr.Invalid {
		httpx.NoStore(w)
		httpx.WriteJSON(w, 400, struct {
			Message string `json:"message"`
		}{"Send the sign-in email as JSON or form data."})
		return
	}
	identifier := idr.Value
	identHash := ""
	attemptID := ""
	if identifier != "" {
		identHash = sha256Hex(identifier)
		var locked bool
		attemptID, locked, err = e.claimLoginAttempt(ctx, identHash, nullableString(httpx.ClientIP(r)))
		if err != nil {
			e.internalError(w, r, err)
			return
		}
		if locked {
			e.auditAuthentication(ctx, r, "authentication.locked_out", identifier, "", 429)
			httpx.NoStore(w)
			w.Header().Set("retry-after", "900")
			httpx.WriteJSON(w, 429, struct {
				Message string `json:"message"`
			}{"Too many sign-in attempts. Try again in 15 minutes."})
			return
		}
	}
	pathname := r.URL.Path
	mfaUserID := ""
	if identifier == "" && isMFAPath(pathname) {
		if res, err := e.d.Sessions.Get(ctx, nil, r, session.Options{DisableRefresh: true}); err == nil && res != nil {
			mfaUserID = res.User.ID
		}
	}
	status, h, body, after := e.route(r, raw)
	WithStandardRetryAfter(status, h)
	if identifier != "" {
		succeeded := status < 400
		credentialFailure := status == 400 || status == 401
		if attemptID != "" {
			if succeeded {
				settleCtx, settleCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				if _, err := e.d.DB.System().Exec(settleCtx, `update login_attempts set succeeded = true, occurred_at = greatest(occurred_at, $2) where id = $1`, attemptID, e.now()); err != nil {
					logx.Error("auth.login_attempt.failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
				}
				settleCancel()
			} else if !credentialFailure {
				// Non-credential rejections (CSRF/origin, IP rate limit, email
				// not verified after valid password, banned/disabled, 5xx) did
				// not fail password verification and must not consume a lockout slot.
				settleCtx, settleCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				if _, err := e.d.DB.System().Exec(settleCtx, `delete from login_attempts where id = $1`, attemptID); err != nil {
					logx.Error("auth.login_attempt.failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
				}
				settleCancel()
			}
		}
		action := "authentication.rejected"
		if succeeded {
			action = "authentication.succeeded"
		} else if credentialFailure {
			action = "authentication.failed"
		}
		e.auditAuthentication(ctx, r, action, identifier, "", status)
	} else if status >= 200 && status < 300 && isMFAPath(pathname) {
		segs := strings.Split(pathname, "/")
		last := segs[len(segs)-1]
		if last == "" {
			last = "changed"
		}
		e.auditAuthentication(ctx, r, "authentication.mfa."+last, "", mfaUserID, status)
	}
	writeResponse(w, status, h, body)
	runAfterResponse(w, after)
}

// authBodyLimit bounds /api/auth POST bodies. route.ts set no cap of its
// own; 16 MiB matches the deployment's Next body limits
// (proxyClientMaxBodySize / serverActions.bodySizeLimit in next.config.ts)
// and keeps a memory guard. Better Auth bodies are a few hundred bytes.
const authBodyLimit = 16 << 20

func readLimited(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, authBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > authBodyLimit {
		return nil, errors.New("body too large")
	}
	return b, nil
}

func (e *Engine) internalError(w http.ResponseWriter, r *http.Request, err error) {
	logx.Error("auth.error", map[string]any{"requestId": httpx.RequestID(r), "errorType": fmt.Sprintf("%T", err)})
	httpx.NoStore(w)
	w.WriteHeader(http.StatusInternalServerError)
}

// claimLoginAttempt serialises lockout checks per identifier in a single
// database transaction and inserts the pending failure row BEFORE password
// verification runs, so concurrent attempts cannot race past the 5-attempt cap.
func (e *Engine) claimLoginAttempt(ctx context.Context, identHash string, ip any) (string, bool, error) {
	now := e.now()
	var attemptID string
	var locked bool
	err := e.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := e.d.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended('login-lockout:' || $1, 0))`, identHash); err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select succeeded from login_attempts
where identifier = $1 and occurred_at >= $2
order by occurred_at desc, id desc limit $3`, identHash, now.Add(-lockoutWindow), maximumFailures)
		if err != nil {
			return err
		}
		consecutiveFailures := 0
		for rows.Next() {
			var ok bool
			if err := rows.Scan(&ok); err != nil {
				rows.Close()
				return err
			}
			if ok {
				break
			}
			consecutiveFailures++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if consecutiveFailures >= maximumFailures {
			locked = true
			return nil
		}
		return q.QueryRow(ctx, `insert into login_attempts (identifier, ip_address, succeeded, occurred_at) values ($1, $2, false, $3) returning id::text`,
			identHash, ip, now).Scan(&attemptID)
	})
	return attemptID, locked, err
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// route runs the Better Auth router for r: rate limit, route lookup, body
// parsing, origin check, before hooks, endpoint and after hooks. It returns
// the buffered response and any post-response hooks queued on success.
func (e *Engine) route(r *http.Request, raw []byte) (int, http.Header, []byte, []func()) {
	h := http.Header{"Cache-Control": {"no-store"}}
	full := r.URL.Path
	if !strings.HasPrefix(full, "/api/auth/") {
		return 404, h, nil, nil
	}
	path := strings.TrimPrefix(full, "/api/auth")
	if path == "" || strings.Contains(path, "//") {
		return 404, h, nil, nil
	}
	// onRequest: rate limit (normalised path without trailing slash).
	if ok, retry := e.rateLimit(r, path); !ok {
		h.Set("Content-Type", "application/json")
		h.Set("X-Retry-After", strconv.Itoa(retry))
		return 429, h, []byte(`{"message":"Too many requests. Please try again later."}`), nil
	}
	ep, params, ok := e.find(r.Method, path)
	if !ok || strings.HasSuffix(path, "/") != strings.HasSuffix(ep.path, "/") {
		return 404, h, nil, nil
	}
	c := &rc{e: e, w: nil, r: r, ctx: r.Context(), path: ep.path, params: params, query: r.URL.Query(), rawBody: raw, headers: h, status: 200}
	value, err := e.run(c, ep)
	if err != nil {
		var be *baError
		if errors.As(err, &be) {
			for k, v := range be.Header {
				c.headers.Set(k, v)
			}
			if be.noBody {
				return be.Status, c.headers, nil, nil
			}
			rec := &bufferWriter{h: http.Header{}}
			be.write(rec)
			for k, vs := range rec.h {
				for _, v := range vs {
					c.headers.Add(k, v)
				}
			}
			return be.Status, c.headers, rec.buf.Bytes(), nil
		}
		logx.Error("auth.endpoint.error", map[string]any{"path": ep.path, "requestId": httpx.RequestID(r), "errorType": fmt.Sprintf("%T", err)})
		return 500, http.Header{"Cache-Control": {"no-store"}}, nil, nil
	}
	if v, ok := value.(rawResponse); ok {
		for k, vs := range v.header {
			for _, x := range vs {
				c.headers.Add(k, x)
			}
		}
		return v.status, c.headers, v.body, c.afterResponse
	}
	body, _ := json.Marshal(value)
	c.headers.Set("Content-Type", "application/json")
	return c.status, c.headers, body, c.afterResponse
}

// rawResponse lets an endpoint return a non-JSON response (the /error page).
type rawResponse struct {
	status int
	header http.Header
	body   []byte
}

type bufferWriter struct {
	h   http.Header
	buf bytes.Buffer
	st  int
}

func (b *bufferWriter) Header() http.Header         { return b.h }
func (b *bufferWriter) Write(p []byte) (int, error) { return b.buf.Write(p) }
func (b *bufferWriter) WriteHeader(s int)           { b.st = s }

// run parses the body, runs originCheckMiddleware, the revoked-session
// before hook and the endpoint.
func (e *Engine) run(c *rc, ep *endpoint) (any, error) {
	if !ep.disableBody && len(c.rawBody) > 0 {
		if err := c.parseBody(ep.mediaTypes); err != nil {
			return nil, err
		}
	}
	if err := e.originCheckMiddleware(c); err != nil {
		return nil, err
	}
	if err := e.revokedSessionGuard(c); err != nil {
		return nil, err
	}
	return ep.handle(c)
}

func (c *rc) parseBody(allowed []string) error {
	ct := c.r.Header.Get("Content-Type")
	lower := strings.ToLower(ct)
	if allowed == nil {
		allowed = []string{"application/json"}
	}
	base := strings.TrimSpace(strings.Split(lower, ";")[0])
	match := false
	for _, a := range allowed {
		if base == a {
			match = true
		}
	}
	if !match {
		if lower == "" {
			return apiErr(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type is required. Allowed types: "+strings.Join(allowed, ", "))
		}
		return apiErr(415, "UNSUPPORTED_MEDIA_TYPE", `Content-Type "`+ct+`" is not allowed. Allowed types: `+strings.Join(allowed, ", "))
	}
	switch {
	case jsonContentType.MatchString(lower):
		var v any
		if err := json.Unmarshal(c.rawBody, &v); err != nil {
			return apiErr(400, "BAD_REQUEST", "Invalid JSON in request body")
		}
		c.bodyAny = v
		if m, ok := v.(map[string]any); ok {
			c.body = m
		}
	case strings.Contains(lower, "application/x-www-form-urlencoded"):
		values, err := url.ParseQuery(string(c.rawBody))
		if err != nil {
			return apiErr(400, "BAD_REQUEST", "Invalid form body")
		}
		m := map[string]any{}
		for k, vs := range values {
			m[k] = vs[len(vs)-1]
		}
		c.body, c.bodyAny = m, m
	case strings.Contains(lower, "multipart/form-data"):
		_, params, err := mime.ParseMediaType(ct)
		if err != nil {
			return apiErr(400, "BAD_REQUEST", "Invalid form body")
		}
		form, err := multipart.NewReader(bytes.NewReader(c.rawBody), params["boundary"]).ReadForm(1 << 20)
		if err != nil {
			return apiErr(400, "BAD_REQUEST", "Invalid form body")
		}
		defer form.RemoveAll()
		m := map[string]any{}
		for k, vs := range form.Value {
			m[k] = vs[len(vs)-1]
		}
		c.body, c.bodyAny = m, m
	}
	return nil
}

// ---- origin checks (api/middlewares/origin-check.ts) ----

func (e *Engine) isTrustedOrigin(u string, allowRelative bool) bool {
	for _, t := range e.trustedOrigins {
		if matchesOriginPattern(u, t, allowRelative) {
			return true
		}
	}
	return false
}

func isSafeRelativeURL(v string) bool {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.Contains(v, `\`) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	p := v
	if i := strings.IndexAny(v, "?#"); i >= 0 {
		p = v[:i]
	}
	lp := strings.ToLower(p)
	if strings.Contains(lp, "%2f") || strings.Contains(lp, "%5c") {
		return false
	}
	u, err := url.Parse("https://better-auth.invalid" + v)
	return err == nil && u.Host == "better-auth.invalid"
}

// validateOrigin mirrors validateOrigin(ctx, forceValidate).
func (e *Engine) validateOrigin(c *rc, force bool) error {
	h := c.r.Header
	origin := h.Get("Origin")
	originHeader := origin
	if originHeader == "" {
		originHeader = h.Get("Referer")
	}
	useCookies := session.CookieHeader(c.r) != ""
	if !force && !useCookies {
		return nil
	}
	toValidate := originHeader
	if origin == "null" && h.Get("Sec-Fetch-Site") == "same-origin" {
		toValidate = e.origin
	}
	if toValidate == "" || toValidate == "null" {
		return errMissingOrigin()
	}
	for _, t := range e.trustedOrigins {
		if matchesOriginPattern(toValidate, t, false) {
			return nil
		}
	}
	return errInvalidOrigin()
}

func (e *Engine) originCheckMiddleware(c *rc) error {
	m := c.r.Method
	if m == http.MethodGet || m == http.MethodOptions || m == http.MethodHead {
		return nil
	}
	if err := e.validateOrigin(c, false); err != nil {
		return err
	}
	check := func(key string, mk func() *baError) error {
		var v any
		if c.body != nil {
			v = c.body[key]
		}
		if key == "callbackURL" && (v == nil || v == "") {
			if q := c.query.Get("callbackURL"); q != "" {
				v = q
			}
		}
		if v == nil || v == "" {
			return nil
		}
		s, ok := v.(string)
		if !ok {
			return messageOnly(400, "Invalid "+key+": expected a string")
		}
		if !e.isTrustedOrigin(s, true) {
			return mk()
		}
		return nil
	}
	for _, x := range []struct {
		key string
		mk  func() *baError
	}{{"callbackURL", errInvalidCallback}, {"redirectTo", errInvalidRedirect}, {"errorCallbackURL", errInvalidErrCB}, {"newUserCallbackURL", errInvalidNewUserCB}} {
		if err := check(x.key, x.mk); err != nil {
			return err
		}
	}
	return nil
}

// formCsrf mirrors formCsrfMiddleware (sign-in/email, sign-up/email,
// sign-in/magic-link).
func (e *Engine) formCsrf(c *rc) error {
	h := c.r.Header
	if session.CookieHeader(c.r) != "" {
		return e.validateOrigin(c, false)
	}
	site, mode, dest := h.Get("Sec-Fetch-Site"), h.Get("Sec-Fetch-Mode"), h.Get("Sec-Fetch-Dest")
	if strings.TrimSpace(site) != "" || strings.TrimSpace(mode) != "" || strings.TrimSpace(dest) != "" {
		if site == "cross-site" && mode == "navigate" {
			return errCrossSiteNav()
		}
		return e.validateOrigin(c, true)
	}
	if h.Get("Origin") != "" || h.Get("Referer") != "" {
		return e.validateOrigin(c, true)
	}
	return nil
}

// originCheckValue mirrors originCheck(getValue) for GET endpoints.
func (e *Engine) originCheckValue(v string) error {
	if v == "" {
		return nil
	}
	if !e.isTrustedOrigin(v, true) {
		return errInvalidCallback()
	}
	return nil
}

// revokedSessionGuard mirrors createRevokedSessionGuard.
func (e *Engine) revokedSessionGuard(c *rc) error {
	if IsAllowedForRevokedSession(c.path) {
		return nil
	}
	token, ok := c.signedCookie(e.names.SessionToken)
	if !ok {
		return nil
	}
	revoked, err := e.isSessionTokenRevoked(c.ctx, token)
	if err != nil {
		return err
	}
	if revoked {
		return apiErr(401, SessionRevokedCode, SessionRevokedMessage)
	}
	return nil
}

func (e *Engine) isSessionTokenRevoked(ctx context.Context, token string) (bool, error) {
	// sessions/organisation_members: no RLS (system path).
	var exists bool
	err := e.d.DB.System().QueryRow(ctx, `select exists (
  select 1 from sessions s join organisation_members m on m.user_id = s.user_id
  where s.token = $1 and m.sessions_revoked_at >= s.created_at)`, token).Scan(&exists)
	return exists, err
}
