package authcore

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/config"
)

type fixtures struct {
	Secret               string `json:"secret"`
	TotpSecret           string `json:"totpSecret"`
	EncryptedTotpSecret  string `json:"encryptedTotpSecret"`
	EncryptedBackupCodes string `json:"encryptedBackupCodes"`
	TotpURI              string `json:"totpURI"`
	Hotp                 []struct {
		Counter uint64 `json:"counter"`
		Code    string `json:"code"`
	} `json:"hotp"`
	TrustHmac   string `json:"trustHmac"`
	VerifyToken string `json:"verifyToken"`
}

func loadFixtures(t *testing.T) fixtures {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f fixtures
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// Go decrypts better-auth symmetricEncrypt output (TOTP secret + backup codes).
func TestSymmetricDecryptBetterAuthFixtures(t *testing.T) {
	f := loadFixtures(t)
	plain, err := symmetricDecrypt(f.Secret, f.EncryptedTotpSecret)
	if err != nil || plain != f.TotpSecret {
		t.Fatalf("totp secret: %q %v", plain, err)
	}
	codes, err := symmetricDecrypt(f.Secret, f.EncryptedBackupCodes)
	if err != nil || codes != `["abcde-12345","ZYXWV-98765"]` {
		t.Fatalf("backup codes: %q %v", codes, err)
	}
	if _, err := symmetricDecrypt("other-secret", f.EncryptedTotpSecret); err == nil {
		t.Fatal("wrong key must fail")
	}
}

// Go round trip, and JS decrypts a Go ciphertext when node_modules exists.
func TestSymmetricEncryptRoundTripAndJS(t *testing.T) {
	f := loadFixtures(t)
	enc, err := symmetricEncrypt(f.Secret, "hello totp")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := symmetricDecrypt(f.Secret, enc); err != nil || got != "hello totp" {
		t.Fatal(got, err)
	}
	root, _ := filepath.Abs("../../..")
	modules := os.Getenv("AUTHCORE_NODE_ROOT")
	if modules == "" {
		modules = root
	}
	if _, err := os.Stat(filepath.Join(modules, "node_modules/better-auth")); err != nil {
		t.Skip("node_modules/better-auth not available; JS cross-check skipped")
	}
	cmd := exec.Command("node", filepath.Join(root, "internal/app/authcore/testdata/gen-fixtures.mjs"))
	cmd.Dir = modules
	cmd.Env = append(os.Environ(), "GO_CIPHERTEXT="+enc)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("node unavailable: %v", err)
	}
	var res struct {
		GoDecrypted string `json:"goDecrypted"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.GoDecrypted != "hello totp" {
		t.Fatalf("JS could not decrypt Go ciphertext: %q %v", res.GoDecrypted, err)
	}
}

func TestTOTPMatchesBetterAuth(t *testing.T) {
	f := loadFixtures(t)
	for _, h := range f.Hotp {
		if got := hotp([]byte(f.TotpSecret), h.Counter, 6); got != h.Code {
			t.Fatalf("counter %d: %s want %s", h.Counter, got, h.Code)
		}
	}
	if got := totpURI([]byte(f.TotpSecret), "DingoDocs", "admin@dingodocs.local"); got != f.TotpURI {
		t.Fatalf("uri\n got %s\nwant %s", got, f.TotpURI)
	}
	if got := hmacBase64URL(f.Secret, "user-1!trust-device-abc"); got != f.TrustHmac {
		t.Fatalf("trust hmac %s want %s", got, f.TrustHmac)
	}
	now := time.Unix(1_800_000_000, 0)
	code := totpAt([]byte(f.TotpSecret), now.Add(-30*time.Second), 30, 6)
	if !verifyTOTP([]byte(f.TotpSecret), code, now) {
		t.Fatal("window -1 must verify")
	}
	if verifyTOTP([]byte(f.TotpSecret), totpAt([]byte(f.TotpSecret), now.Add(-90*time.Second), 30, 6), now) {
		t.Fatal("outside window must fail")
	}
}

func TestEmailVerificationJWT(t *testing.T) {
	f := loadFixtures(t)
	var claims verifyEmailClaims
	// The fixture was signed with a 1h expiry at generation time, so only
	// check signature handling with a "now" inside its lifetime.
	if err := verifyJWT(f.Secret, f.VerifyToken, time.Unix(0, 0), &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Email != "person@example.com" || claims.UserID != "u1" {
		t.Fatal(claims)
	}
	if err := verifyJWT("wrong", f.VerifyToken, time.Unix(0, 0), &claims); err == nil {
		t.Fatal("bad secret must fail")
	}
	token, _ := createEmailVerificationToken(f.Secret, "A@B.co", "u2", time.Hour, time.Unix(100, 0))
	if err := verifyJWT(f.Secret, token, time.Unix(100+3601, 0), &claims); err != errJWTExpired {
		t.Fatalf("expected expiry, got %v", err)
	}
}

// ---- src/lib/auth/rate-limit-headers.test.ts ----

func TestWithStandardRetryAfter(t *testing.T) {
	h := http.Header{"X-Retry-After": {"42"}}
	WithStandardRetryAfter(429, h)
	if h.Get("Retry-After") != "42" {
		t.Fatal("copies X-Retry-After into standard Retry-After on 429 responses")
	}
	h = http.Header{"X-Retry-After": {"0"}}
	WithStandardRetryAfter(429, h)
	if h.Get("Retry-After") != "1" {
		t.Fatal("clamps a zero X-Retry-After value to 1 second")
	}
	h = http.Header{"Retry-After": {"900"}, "X-Retry-After": {"5"}}
	WithStandardRetryAfter(429, h)
	if h.Get("Retry-After") != "900" {
		t.Fatal("preserves an existing Retry-After header such as the 900s account lockout")
	}
	h = http.Header{"X-Retry-After": {"5"}}
	WithStandardRetryAfter(400, h)
	h2 := http.Header{"X-Retry-After": {"soon"}}
	WithStandardRetryAfter(429, h2)
	if h.Get("Retry-After") != "" || h2.Get("Retry-After") != "" {
		t.Fatal("leaves non-429 responses and malformed headers untouched")
	}
}

// ---- src/lib/auth/revoked-session-guard.test.ts ----

func TestIsAllowedForRevokedSession(t *testing.T) {
	for _, p := range []string{"/sign-out", "/get-session", "/sign-in/email", "/reset-password/:token", "/sso/saml/:orgSlug/acs", "/callback/:id"} {
		if !IsAllowedForRevokedSession(p) {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"", "/change-password", "/two-factor/enable", "/passkey/generate-register-options", "/admin/impersonate-user"} {
		if IsAllowedForRevokedSession(p) {
			t.Fatal(p)
		}
	}
}

// ---- src/lib/auth/second-factor-session-guard.test.ts ----

func TestSecondFactorGuard(t *testing.T) {
	enabled := func(v bool) func() (bool, error) { return func() (bool, error) { return v, nil } }
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{Path: "/magic-link/verify"}, enabled(false)); d != SecondFactorAllow {
		t.Fatal("allows email-only sign-in for users without a second factor")
	}
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{Path: "/callback/:id"}, enabled(false)); d != SecondFactorAllow {
		t.Fatal("allows OAuth callbacks for users without a second factor")
	}
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{}, enabled(true)); d != SecondFactorBlock {
		t.Fatal("blocks an endpoint context with no path for a TOTP-enrolled user")
	}
	if d, _ := DecideSecondFactorSession(nil, enabled(true)); d != SecondFactorAllow {
		t.Fatal("does not block sessions created outside an endpoint")
	}
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{Path: SAMLACSPath}, enabled(true)); d != SecondFactorBlock {
		t.Fatal("blocks the SAML ACS for a TOTP-enrolled user by default")
	}
	trust := func(v bool) func() (bool, error) { return func() (bool, error) { return v, nil } }
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{Path: SAMLACSPath, TrustsIdPMFA: trust(false)}, enabled(true)); d != SecondFactorBlock {
		t.Fatal("untrusted IdP MFA stays blocked")
	}
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{Path: SAMLACSPath, TrustsIdPMFA: trust(true)}, enabled(true)); d != SecondFactorAllow {
		t.Fatal("allows the SAML ACS only when the organisation trusts IdP MFA")
	}
	if d, _ := DecideSecondFactorSession(&SessionCreateContext{Path: "/sign-in/email"}, enabled(true)); d != SecondFactorAllow {
		t.Fatal("password sign-in is allow-listed")
	}
	if got := SecondFactorRequiredURL("http://localhost:3000"); got != "http://localhost:3000/sign-in?error=two_factor_required" {
		t.Fatal(got)
	}
	if got := SecondFactorRequiredURL(""); got != "/sign-in?error=two_factor_required" {
		t.Fatal(got)
	}
}

// ---- src/lib/auth/sign-in-identifier.test.ts ----

func TestEmailIdentifier(t *testing.T) {
	if r := EmailIdentifier("/api/auth/sign-in/magic-link", "application/json", []byte(`{"email":"a@b.co"}`)); !r.NotSignIn {
		t.Fatal("ignores endpoints other than email sign-in")
	}
	if !IsEmailSignInPath("/api/auth/sign-in/email/") {
		t.Fatal("trailing slash")
	}
	if r := EmailIdentifier("/api/auth/sign-in/email", "application/json; charset=utf-8", []byte(`{"email":" Person@Example.COM "}`)); r.Value != "person@example.com" {
		t.Fatal("reads a JSON body", r)
	}
	if r := EmailIdentifier("/api/auth/sign-in/email", "application/x-www-form-urlencoded", []byte(`email=Form%40Example.com&password=x`)); r.Value != "form@example.com" {
		t.Fatal("reads a form-encoded body so the lockout cannot be bypassed", r)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("email", "Multi@Example.com")
	_ = mw.Close()
	if r := EmailIdentifier("/api/auth/sign-in/email", mw.FormDataContentType(), buf.Bytes()); r.Value != "multi@example.com" {
		t.Fatal("reads a multipart body", r)
	}
	// "leaves the original body readable": EmailIdentifier takes a copy of
	// the bytes; the server forwards the same buffer to the endpoint.
	body := []byte(`{"email":"x@y.co"}`)
	_ = EmailIdentifier("/api/auth/sign-in/email", "application/json", body)
	if string(body) != `{"email":"x@y.co"}` {
		t.Fatal("body mutated")
	}
	for _, tc := range []struct{ ct, body string }{
		{"text/plain", "email=x"}, {"application/json", "{"}, {"application/json", `{"email":5}`}, {"application/json", `{"email":"  "}`}, {"", ""},
	} {
		if r := EmailIdentifier("/api/auth/sign-in/email", tc.ct, []byte(tc.body)); !r.Invalid {
			t.Fatal("returns null when the identifier cannot be extracted", tc)
		}
	}
}

// ---- src/lib/auth/sign-up-policy.test.ts ----

func TestSignUpPolicy(t *testing.T) {
	if m, _ := ParseSignUpMode(""); m != SignUpOpen {
		t.Fatal("defaults to open")
	}
	if _, err := ParseSignUpMode("maybe"); err == nil {
		t.Fatal("rejects unknown values instead of failing open")
	}
	none := func(string, string) (bool, error) { return false, nil }
	if CheckSignUp(SignUpOpen, "a@b.co", &UserCreateContext{Path: "/sign-up/email"}, none) != nil {
		t.Fatal("allows every path when open")
	}
	if CheckSignUp(SignUpClosed, "a@b.co", nil, none) != nil {
		t.Fatal("allows server-side creation without an endpoint context")
	}
	pending := func(email, token string) (bool, error) {
		return email == "invited@b.co" && token == "tok-1234567890abcdef", nil
	}
	if CheckSignUp(SignUpInvite, "Invited@B.co", &UserCreateContext{Path: "/sign-up/email", InvitationToken: "tok-1234567890abcdef"}, pending) != nil {
		t.Fatal("allows an invited email with its token in invite mode")
	}
	for _, tc := range []UserCreateContext{
		{Path: "/sign-up/email"},
		{Path: "/sign-up/email", InvitationToken: "other-token-xxxxxxxx"},
	} {
		err := CheckSignUp(SignUpInvite, "invited@b.co", &tc, pending)
		if be, ok := err.(*baError); !ok || be.Code != SignUpDisabledCode || be.Status != 403 {
			t.Fatal("refuses an invited email without the token / with a mismatching token", err)
		}
	}
	if CheckSignUp(SignUpInvite, "stranger@b.co", &UserCreateContext{Path: "/sign-up/email", InvitationToken: "tok-1234567890abcdef"}, pending) == nil {
		t.Fatal("refuses an email without a pending invitation in invite mode")
	}
	if CheckSignUp(SignUpClosed, "x@b.co", &UserCreateContext{Path: "/admin/create-user"}, none) != nil {
		t.Fatal("admin creation is exempt")
	}
	if InvitationTokenFromPath("/invite/abcdefghijklmnop1234?x=1") != "abcdefghijklmnop1234" || InvitationTokenFromPath("/invite/short") != "" {
		t.Fatal("invitationTokenFromPath")
	}
}

// ---- src/lib/auth/two-factor.test.ts (server-side helpers) ----

func TestTwoFactorHelpers(t *testing.T) {
	if got := TOTPSecretFromURI("otpauth://totp/DingoDocs:a%40b.co?secret=jbsw%20y3dp&issuer=DingoDocs"); got != "JBSWY3DP" {
		t.Fatal("extracts the base32 secret from an otpauth URI", got)
	}
	if TOTPSecretFromURI("https://x?secret=ABC") != "" {
		t.Fatal("non-otpauth")
	}
	if NormaliseOTPCode(" 123-456 ") != "123456" {
		t.Fatal("removes spaces and dashes")
	}
}

// ---- rate limiter rules (auth.ts rateLimit + plugin rules) ----

func TestRateLimitRules(t *testing.T) {
	cases := map[string]rateRule{
		"/sign-in/email":           {60, 30},
		"/sign-in/magic-link":      {60, 30},
		"/sign-up/email":           {10, 3},
		"/two-factor/disable":      {10, 3},
		"/request-password-reset":  {300, 5},
		"/send-verification-email": {300, 5},
		"/magic-link/verify":       {60, 5},
		"/get-session":             {60, 30},
		"/change-password":         {10, 3},
		"/sso/discover":            {60, 60},
	}
	for p, want := range cases {
		if got := ruleFor(p); got != want {
			t.Fatalf("%s: %+v want %+v", p, got, want)
		}
	}
	l := newRateLimiter()
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := l.consume("k", rateRule{10, 3}); !ok {
			t.Fatal("within limit")
		}
	}
	ok, retry := l.consume("k", rateRule{10, 3})
	if ok || retry != 10 {
		t.Fatalf("4th request must be limited with retry 10, got %v %d", ok, retry)
	}
	now = now.Add(10 * time.Second)
	if ok, _ := l.consume("k", rateRule{10, 3}); !ok {
		t.Fatal("window reset")
	}
	if rateLimitIP("203.0.113.5", true) != "203.0.113.5" || rateLimitIP("1.1.1.1, 2.2.2.2", true) != "no-trusted-ip" || rateLimitIP("", false) != "127.0.0.1" {
		t.Fatal("ip resolution")
	}
	// IPv6 addresses are normalised to their /64 prefix so a caller cannot rotate
	// interface identifiers within one allocation to bypass rate limits.
	if got := rateLimitIP("2001:db8:abcd:12::beef", true); got != "2001:0db8:abcd:0012:0000:0000:0000:0000" {
		t.Fatalf("ipv6 /64 normalisation = %q", got)
	}
	if rateLimitIP("2001:db8:abcd:12::1", true) != rateLimitIP("2001:db8:abcd:12::ffff", true) {
		t.Fatal("same /64 should map to the same rate-limit bucket")
	}
	if rateLimitIP("::ffff:198.51.100.7", true) != "198.51.100.7" {
		t.Fatalf("ipv4-mapped ipv6 = %q", rateLimitIP("::ffff:198.51.100.7", true))
	}
}

func TestOrganisationSlug(t *testing.T) {
	// Expected value computed with the TS expression in node (createOrganisation).
	got := OrganisationSlug("Ünïcode & Co. Security!!", "0197f30f-122c-7000-8000-000000000001")
	if got != "u-ni-code-co-security-72dfca" {
		t.Fatal(got)
	}
	if OrganisationSlug("!!!", "x")[:13] != "organisation-" {
		t.Fatal("fallback")
	}
}

func TestEmailValidation(t *testing.T) {
	for _, ok := range []string{"admin@dingodocs.local", "a.b+c@example.co.uk", "lockout-1-0.5@test.invalid"} {
		if !isEmail(ok) {
			t.Fatal(ok)
		}
	}
	for _, bad := range []string{"", "a", "a@", "@b.co", "a@b", "a..b@c.co", "a b@c.co"} {
		if isEmail(bad) {
			t.Fatal(bad)
		}
	}
}

func TestParseBanDurationAndAuthNoStore(t *testing.T) {
	if d, set, err := parseBanDuration(0.0); err != nil || set || d != 0 {
		t.Fatalf("zero duration = %v %v %v", d, set, err)
	}
	if d, set, err := parseBanDuration(3600.0); err != nil || !set || d != time.Hour {
		t.Fatalf("valid duration = %v %v %v", d, set, err)
	}
	for _, bad := range []any{-10.0, math.NaN(), math.Inf(1), 1e15, "3600"} {
		if _, _, err := parseBanDuration(bad); err == nil {
			t.Fatalf("expected rejection for banExpiresIn=%v", bad)
		}
	}

	e := &Engine{limiter: newRateLimiter(), now: time.Now}
	e.registerEndpoints()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/ok", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/api/auth/ok status=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// Early servePost error responses must also carry Cache-Control: no-store.
	badSignIn := httptest.NewRequest(http.MethodPost, "/api/auth/sign-in/email", strings.NewReader("{bad"))
	badSignIn.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, badSignIn)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bad sign-in status=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// SecondFactorRequiredURL rejects non-HTTP(S) / schemeless bases.
	for _, bad := range []string{"not-a-url", "javascript:alert(1)", "ftp://example.com"} {
		if got := SecondFactorRequiredURL(bad); got != "/sign-in?error=two_factor_required" {
			t.Fatalf("SecondFactorRequiredURL(%q) = %q", bad, got)
		}
	}
	if got := SecondFactorRequiredURL("HTTPS://APP.EXAMPLE.COM/sub"); got != "https://APP.EXAMPLE.COM/sign-in?error=two_factor_required" {
		t.Fatalf("SecondFactorRequiredURL(HTTPS) = %q", got)
	}

	if randomFrom(0, alphaDefault) != "" || randomFrom(8, "") != "" {
		t.Fatal("randomFrom must handle zero size or empty alphabet")
	}

	// Rate limiter bounds map size and prunes expired entries under pressure.
	rl := newRateLimiter()
	rl.maxEntries = 2
	now := time.Unix(2000, 0)
	rl.now = func() time.Time { return now }
	if ok, _ := rl.consume("ip1|/a", rateRule{10, 3}); !ok {
		t.Fatal("ip1 allowed")
	}
	if ok, _ := rl.consume("ip2|/a", rateRule{10, 3}); !ok {
		t.Fatal("ip2 allowed")
	}
	if ok, retry := rl.consume("ip3|/a", rateRule{10, 3}); ok || retry != 10 {
		t.Fatalf("ip3 over cap = (%v, %d), want (false, 10)", ok, retry)
	}
	now = now.Add(11 * time.Second)
	if ok, _ := rl.consume("ip3|/a", rateRule{10, 3}); !ok {
		t.Fatal("ip3 allowed after expired entries pruned")
	}

	if clampAdminListLimit("") != 0 || clampAdminListLimit("-5") != 0 || clampAdminListLimit("50") != 50 || clampAdminListLimit("999999") != maxAdminListLimit {
		t.Fatal("clampAdminListLimit bounds failed")
	}
}

func TestOriginCheckAndCookieSecurity(t *testing.T) {
	e := &Engine{
		origin:         "https://app.example.com",
		trustedOrigins: []string{"https://app.example.com"},
		production:     true,
		limiter:        newRateLimiter(),
		now:            time.Now,
	}
	// An empty first Cookie header followed by a second Cookie header must still
	// trigger origin checks on both validateOrigin and formCsrf.
	req := httptest.NewRequest(http.MethodPost, "/api/auth/sign-in/email", nil)
	req.Header.Add("Cookie", "")
	req.Header.Add("Cookie", "better-auth.session_token=abc")
	c := &rc{e: e, r: req}
	if err := e.validateOrigin(c, false); err == nil {
		t.Fatal("validateOrigin bypassed when first Cookie header was empty")
	}
	if err := e.formCsrf(c); err == nil {
		t.Fatal("formCsrf bypassed when first Cookie header was empty")
	}
	if !e.authCookieOptions(nil).Secure {
		t.Fatal("authCookieOptions must set Secure in production")
	}
}

type stubRoundTripper func(*http.Request) (*http.Response, error)

func (f stubRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHIBPClientRefusesRedirectsAndNon200Statuses(t *testing.T) {
	c := hibpClient("")
	if c.CheckRedirect == nil {
		t.Fatal("hibpClient must set CheckRedirect")
	}
	if err := c.CheckRedirect(httptest.NewRequest("GET", "https://evil.example", nil), nil); err != http.ErrUseLastResponse {
		t.Fatalf("hibpClient CheckRedirect = %v, want ErrUseLastResponse", err)
	}
	for _, code := range []int{http.StatusFound, http.StatusNoContent, http.StatusInternalServerError} {
		stub := &http.Client{
			Transport: stubRoundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: code,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     http.Header{"Location": []string{"https://evil.example"}},
				}, nil
			}),
		}
		if compromised, err := pwnedPasswords(context.Background(), stub, "Test-Password-2026!"); err == nil || compromised {
			t.Fatalf("status %d: expected fail-closed error, got compromised=%v err=%v", code, compromised, err)
		}
	}
}

func TestEscapeLikePattern(t *testing.T) {
	if got := escapeLikePattern(`alice_100%\admin`); got != `alice\_100\%\\admin` {
		t.Fatalf("escapeLikePattern = %q", got)
	}
	if got := escapeLikePattern("plain@example.test"); got != "plain@example.test" {
		t.Fatalf("escapeLikePattern = %q", got)
	}
}

func TestPasswordBreachCheckOptOut(t *testing.T) {
	cfg, err := config.FromEnv(func(k string) string {
		if k == "PASSWORD_BREACH_CHECK" {
			return "false"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(&app.Deps{Config: cfg, Sessions: &session.Store{Secret: cfg.AuthSecret, Names: session.Names(cfg.SecureCookies)}})
	if err != nil {
		t.Fatal(err)
	}
	compromised, err := e.isPasswordCompromised(context.Background(), "password123")
	if err != nil || compromised {
		t.Fatalf("expected breach check opt-out to bypass external HIBP lookup, got compromised=%v err=%v", compromised, err)
	}
}
