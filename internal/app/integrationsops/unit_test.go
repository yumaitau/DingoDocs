package integrationsops

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/jobs"
	"dingodocs/internal/outbound"
)

// key-lifetime.test.ts
func TestAPIKeyLifetime(t *testing.T) {
	now := time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)
	if got, _ := APIKeyExpiryFromDate("", now); !got.Equal(now.Add(90 * day)) {
		t.Fatalf("default %v", got)
	}
	if got, _ := APIKeyExpiryFromDate("2026-12-01", now); got.UTC().Format("2006-01-02T15:04:05.000Z") != "2026-12-01T23:59:59.999Z" {
		t.Fatalf("end of day %v", got)
	}
	_, maxDate, _ := APIKeyDateBounds(now)
	if maxDate != "2027-11-04" {
		t.Fatalf("max %s", maxDate)
	}
	if got, err := APIKeyExpiryFromDate(maxDate, now); err != nil || !got.Equal(now.Add(365*day)) {
		t.Fatalf("capped %v %v", got, err)
	}
	if _, err := APIKeyExpiryFromDate("2027-11-05", now); err == nil || !strings.Contains(err.Error(), "within 365 days") {
		t.Fatalf("beyond max: %v", err)
	}
	if _, err := APIKeyExpiryFromDate("2026-11-03", now); err == nil || !strings.Contains(err.Error(), "in the future") {
		t.Fatalf("past: %v", err)
	}
	if err := AssertAPIKeyExpiry(now.Add(366*day), now); err == nil || !strings.Contains(err.Error(), "within 365 days") {
		t.Fatalf("assert: %v", err)
	}
	for _, bad := range []string{"not-a-date", "2026-02-30", "2026-13-40", "9999-99-99", "2026-12-01 extra"} {
		if _, err := APIKeyExpiryFromDate(bad, now); err == nil || !strings.Contains(err.Error(), "not a valid date") {
			t.Fatalf("malformed date %q: %v", bad, err)
		}
	}
}

func serviceWithEnv(env map[string]string) *Service {
	cfg, _ := config.FromEnv(func(k string) string { return env[k] })
	s := NewService(&app.Deps{Config: cfg})
	s.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	return s
}

// ai-base-url.test.ts
func TestProviderBaseURL(t *testing.T) {
	ctx := context.Background()
	expect := func(s *Service, provider, configured, want string) {
		t.Helper()
		got, err := s.ProviderBaseURL(ctx, provider, configured)
		if err != nil || got != want {
			t.Fatalf("%s %q -> %q %v (want %q)", provider, configured, got, err, want)
		}
	}
	reject := func(s *Service, provider, configured, contains string) {
		t.Helper()
		if _, err := s.ProviderBaseURL(ctx, provider, configured); err == nil || !strings.Contains(err.Error(), contains) {
			t.Fatalf("%q: %v (want %q)", configured, err, contains)
		}
	}
	dev := serviceWithEnv(map[string]string{"NODE_ENV": "development"})
	expect(dev, "ollama", "http://127.0.0.1:11434/", "http://127.0.0.1:11434")

	prod := serviceWithEnv(map[string]string{"NODE_ENV": "production"})
	reject(prod, "ollama", "http://127.0.0.1:6379", "")
	expect(prod, "ollama", "http://127.0.0.1:11434/?x=1", "http://127.0.0.1:11434")
	reject(prod, "ollama", "http://1.1.1.1", "HTTPS")
	reject(prod, "ollama", "https://10.0.0.5:11434", "private network")

	operator := serviceWithEnv(map[string]string{"NODE_ENV": "production", "OLLAMA_BASE_URL": "http://10.0.0.5:11434"})
	expect(operator, "ollama", "http://10.0.0.5:11434/", "http://10.0.0.5:11434")
	expect(operator, "ollama", "", "http://10.0.0.5:11434")
	reject(operator, "ollama", "http://10.0.0.6:11434", "")

	expect(prod, "ollama", "", "http://127.0.0.1:11434")
	expect(prod, "ollama", "http://localhost:11434", "http://localhost:11434")
	expect(prod, "ollama", "https://1.1.1.1/", "https://1.1.1.1")
	expect(prod, "openai", "", "https://api.openai.com/v1")
	expect(prod, "anthropic", "", "https://api.anthropic.com/v1")
}

func TestZodCompatibleValidationMessages(t *testing.T) {
	cases := []struct {
		v       any
		present bool
		rule    strRule
		want    string
	}{
		{nil, true, strRule{trim: true, min: 2}, "Invalid input: expected string, received null"},
		{nil, false, strRule{}, "Invalid input: expected string, received undefined"},
		{" a ", true, strRule{trim: true, min: 2, max: 100}, "Too small: expected string to have >=2 characters"},
		{strings.Repeat("x", 101), true, strRule{max: 100}, "Too big: expected string to have <=100 characters"},
		{"not a url", true, strRule{format: "url"}, "Invalid URL"},
		{"nope", true, strRule{format: "email"}, "Invalid email address"},
		{"123", true, strRule{format: "uuid"}, "Invalid UUID"},
		{"2026-02-30", true, strRule{format: "date"}, "Invalid ISO date"},
	}
	for _, c := range cases {
		_, err := checkString([]any{}, c.v, c.present, c.rule)
		if got := userFacingError(err, "fallback"); got != c.want {
			t.Fatalf("%v: %q want %q", c.v, got, c.want)
		}
	}
	if _, err := checkEnum([]any{}, "x", true, []string{"personal", "service"}); userFacingError(err, "") != `Invalid option: expected one of "personal"|"service"` {
		t.Fatalf("enum: %v", err)
	}
	if _, err := checkEnum([]any{}, "yes", true, []string{AIConfirmation}); userFacingError(err, "") != `Invalid input: expected "`+AIConfirmation+`"` {
		t.Fatalf("literal: %v", err)
	}
	for _, ok := range []string{"https://example.com", "http://localhost:3000/x", "mailto:a@b.c"} {
		if !canParseURL(ok) {
			t.Fatalf("%q rejected", ok)
		}
	}
}

func TestSafeInternalPath(t *testing.T) {
	for _, ok := range []string{"/reports/1", "/engagements/x?view=Scope#f"} {
		if !IsSafeInternalPath(ok) {
			t.Fatalf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"https://x", "//evil", "/a\\b", "reports", "/x\nY", "/redirect?u=https://x"} {
		if IsSafeInternalPath(bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestJiraStatusMapping(t *testing.T) {
	for remote, want := range map[string]string{"Done": "resolved", "In Progress": "in_progress", "Ready  for Retest": "ready_for_retest", "CLOSE": "closed"} {
		if got, ok := MapJiraStatus(remote); !ok || got != want {
			t.Fatalf("%q -> %q", remote, got)
		}
	}
	if _, ok := MapJiraStatus("Backlog"); ok {
		t.Fatal("unknown status mapped")
	}
}

// Values from Node's encodeURIComponent (jira/ado/github/servicenow path
// segments).
func TestEncodeURIComponentMatchesJavaScript(t *testing.T) {
	for in, want := range map[string]string{
		"A-1:b@c+d$e&f=g,h;i/j k!~*()'": "A-1%3Ab%40c%2Bd%24e%26f%3Dg%2Ch%3Bi%2Fj%20k!~*()'",
		"ü€😀":                           "%C3%BC%E2%82%AC%F0%9F%98%80",
		"a%b?c#d[e]":                    "a%25b%3Fc%23d%5Be%5D",
	} {
		if got := encodeURIComponent(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

// Messages captured from Node 26 JSON.parse / Response.json() (the TS AI
// providers called response.json(); userFacingError showed the message).
func TestJSONParseErrorMatchesV8(t *testing.T) {
	for in, want := range map[string]string{
		"":                      "Unexpected end of JSON input",
		"\t":                    "Unexpected end of JSON input",
		"nul":                   "Unexpected end of JSON input",
		"<html>x</html>":        `Unexpected token '<', "<html>x</html>" is not valid JSON`,
		"Bad Gateway":           `Unexpected token 'B', "Bad Gateway" is not valid JSON`,
		"<aaaaaaaaaaaaaaaaaaa":  `Unexpected token '<', "<aaaaaaaaaaaaaaaaaaa" is not valid JSON`,
		"<aaaaaaaaaaaaaaaaaaaa": `Unexpected token '<', "<aaaaaaaaa"... is not valid JSON`,
		"<ü€😀abcdefghijklmnop":  `Unexpected token '<', "<ü€😀abcde"... is not valid JSON`,
		"  <h1>Error</h1>  ":    `Unexpected token '<', "  <h1>Error</h1>  " is not valid JSON`,
		"{\"a\":1} x":           "Unexpected non-whitespace character after JSON at position 8 (line 1 column 9)",
		"123abc":                "Unexpected non-whitespace character after JSON at position 3 (line 1 column 4)",
	} {
		var v any
		if got := userFacingError(responseJSON([]byte(in), &v), "fallback"); got != want {
			t.Errorf("%q:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestFetchErrorsUseUndiciMessages(t *testing.T) {
	if got := userFacingError(fetchError(errors.New("dial tcp 10.0.0.1:443: connect: connection refused")), "fb"); got != "fetch failed" {
		t.Fatalf("network: %q", got)
	}
	if got := userFacingError(fetchError(context.DeadlineExceeded), "fb"); got != "The operation was aborted due to timeout" {
		t.Fatalf("timeout: %q", got)
	}
	blocked := &outbound.URLError{Message: "Redirects are not permitted"}
	if got := userFacingError(fetchError(fmt.Errorf("Post: %w", blocked)), "fb"); got != "Redirects are not permitted" {
		t.Fatalf("blocked: %q", got)
	}
}

func TestResponseJSONStripsBOMLikeResponseJSON(t *testing.T) {
	var v map[string]any
	if err := responseJSON([]byte("\ufeff{\"a\":1}"), &v); err != nil || v["a"] != float64(1) {
		t.Fatalf("%v %v", v, err)
	}
}

func TestTicketingConfigValidationAndSaveSSRFGuards(t *testing.T) {
	ctx := context.Background()
	svc := serviceWithEnv(map[string]string{"NODE_ENV": "production"})
	actor := authz.Actor{OrganisationID: "org-1", UserID: "user-1"}

	// Azure DevOps save rejects private and non-HTTPS custom base URLs before DB access.
	for _, bad := range []string{"http://ado.example.com", "https://127.0.0.1/tfs", "https://169.254.169.254/latest"} {
		err := svc.SaveAzureDevOpsConnection(ctx, actor, AzureDevOpsConfig{
			Organisation: "acme", Project: "app", PAT: "pat-12345678", BaseURL: bad,
		}, nil)
		if err == nil {
			t.Fatalf("ADO accepted unsafe base URL %q", bad)
		}
	}

	// GitHub Issues save rejects private and non-HTTPS custom API base URLs before DB access.
	for _, bad := range []string{"http://github.example.com/api/v3", "https://10.0.0.5/api/v3", "https://[::1]/api/v3"} {
		err := svc.SaveGitHubIssuesConnection(ctx, actor, GitHubConfig{
			Owner: "acme", Repo: "app", Token: "test-token-placeholder", APIBaseURL: bad,
		}, nil)
		if err == nil {
			t.Fatalf("GitHub accepted unsafe apiBaseUrl %q", bad)
		}
	}

	// ServiceNow defaults table to "incident" and rejects blank credentials.
	sn, err := validateServiceNow(ServiceNowConfig{InstanceURL: "https://acme.service-now.com", Username: " svc ", Password: "secret"})
	if err != nil || sn.Table != "incident" || sn.Username != "svc" {
		t.Fatalf("servicenow valid: %+v %v", sn, err)
	}
	if _, err := validateServiceNow(ServiceNowConfig{InstanceURL: "https://acme.service-now.com", Username: "   ", Password: "secret"}); err == nil {
		t.Fatal("expected blank username rejection")
	}
}

func TestInternalJobRunValidationAndUTF8Truncation(t *testing.T) {
	multi := "err:" + strings.Repeat("é", 1200)
	cut := truncateUTF8(multi, 2000)
	if len(cut) > 2000 || !utf8.ValidString(cut) {
		t.Fatalf("truncateUTF8 produced invalid string of length %d", len(cut))
	}

	svc := serviceWithEnv(map[string]string{"BETTER_AUTH_SECRET": "test-internal-job-secret-1234567890"})
	h := internalHandlers{s: svc, reg: jobs.NewRegistry()}
	token := jobs.InternalJobToken(svc.D.Config.AuthSecret)

	// Overflowing attempt value must be rejected as 400 and carry Cache-Control: no-store.
	req := httptest.NewRequest(http.MethodPost, "/api/internal/jobs/run",
		strings.NewReader(`{"id":"11111111-1111-4111-8111-111111111111","type":"health.noop","payload":{},"attempt":1e20}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.run(rec, req)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d cc=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	// Stop is safe to call on nil deps or when no job runtime was started.
	Stop(nil, time.Second)
	Stop(svc.D, time.Second)

	// Dual-secret rotation: internal job token signed with BETTER_AUTH_PREVIOUS_SECRET is accepted.
	rotSvc := serviceWithEnv(map[string]string{
		"BETTER_AUTH_SECRET":          "new-internal-job-secret-1234567890",
		"BETTER_AUTH_PREVIOUS_SECRET": "old-internal-job-secret-1234567890",
	})
	if !rotSvc.verifyInternalToken("Bearer " + jobs.InternalJobToken("new-internal-job-secret-1234567890")) {
		t.Fatal("primary secret internal job token must verify")
	}
	if !rotSvc.verifyInternalToken("Bearer " + jobs.InternalJobToken("old-internal-job-secret-1234567890")) {
		t.Fatal("previous secret internal job token must verify during rotation")
	}
	if rotSvc.verifyInternalToken("Bearer " + jobs.InternalJobToken("unrelated-secret-12345678901234567")) {
		t.Fatal("unrelated secret internal job token must be refused")
	}
}

func TestVerifyWebhookSignatureOverflowSafe(t *testing.T) {
	secret := "whsec_test_secret"
	body := `{"event":"finding.published"}`
	now := int64(1700000000)

	sigNow := SignWebhookPayload(secret, now, body)
	if !VerifyWebhookSignature(secret, now, body, sigNow, now, 300) {
		t.Fatal("valid signature rejected")
	}
	if !VerifyWebhookSignature(secret, now+300, body, SignWebhookPayload(secret, now+300, body), now, 300) {
		t.Fatal("boundary future timestamp rejected")
	}
	if VerifyWebhookSignature(secret, now+301, body, SignWebhookPayload(secret, now+301, body), now, 300) {
		t.Fatal("outside tolerance accepted")
	}
	// Extreme int64 values that previously overflowed signed subtraction must fail closed.
	for _, ts := range []int64{math.MinInt64, math.MaxInt64, math.MinInt64 + 1} {
		sig := SignWebhookPayload(secret, ts, body)
		if VerifyWebhookSignature(secret, ts, body, sig, now, 300) {
			t.Fatalf("extreme timestamp %d accepted", ts)
		}
		if VerifyWebhookSignature(secret, now, body, sigNow, ts, 300) {
			t.Fatalf("extreme now %d accepted", ts)
		}
	}
}

func TestWhatwgOriginIPv6AndAppHandlerNoStore(t *testing.T) {
	u, err := url.Parse("http://[::1]:11434/api")
	if err != nil {
		t.Fatal(err)
	}
	if got := whatwgOrigin(u); got != "http://[::1]:11434" {
		t.Fatalf("whatwgOrigin IPv6 = %q, want http://[::1]:11434", got)
	}
	u80, _ := url.Parse("HTTP://[::1]:80/api")
	if got := whatwgOrigin(u80); got != "http://[::1]" {
		t.Fatalf("whatwgOrigin default port IPv6 = %q, want http://[::1]", got)
	}

	svc := serviceWithEnv(map[string]string{})
	svc.D.Auth = &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}}
	h := appHandlers{s: svc}
	req := httptest.NewRequest(http.MethodPost, "/api/app/integrationsops/revoke-api-key", strings.NewReader("{bad json"))
	rec := httptest.NewRecorder()
	h.revokeAPIKey(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revokeAPIKey unauthenticated: status=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
}

func TestOperatorOllamaOriginRejectsNonHTTPSchemesAndTimeoutSet(t *testing.T) {
	if defaultOllamaHTTPClient.Timeout != 60*time.Second {
		t.Fatalf("defaultOllamaHTTPClient.Timeout = %v, want 60s", defaultOllamaHTTPClient.Timeout)
	}
	for _, bad := range []string{"file:///etc/passwd", "ftp://ollama.internal:21", "gopher://127.0.0.1:11434", "http://user:pass@ollama.internal:11434"} {
		svc := serviceWithEnv(map[string]string{"NODE_ENV": "production", "OLLAMA_BASE_URL": bad})
		if svc.isOperatorOllamaOrigin(bad) {
			t.Fatalf("accepted unsafe operator origin %q", bad)
		}
	}
}

func TestAppActionsAuthenticateBeforeReadingBody(t *testing.T) {
	svc := NewService(&app.Deps{
		Auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}},
	})
	h := appHandlers{s: svc}
	for name, fn := range map[string]http.HandlerFunc{
		"create-api-key":   h.stateAction(authz.IntegrationConfigure, "Could not create API key", h.createAPIKey),
		"request-ai-draft": h.stateAction("", "Could not generate AI draft", h.requestAIDraft),
		"revoke-api-key":   h.revokeAPIKey,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/app/integrationsops/"+name, strings.NewReader("{malformed"))
			rec := httptest.NewRecorder()
			fn(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 before body decode, got %d: %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestRotateWebhookAuthenticatesBeforeUUIDCheck(t *testing.T) {
	svc := NewService(&app.Deps{
		Auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}},
	})
	h := v1Handlers{s: svc}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/not-a-uuid/rotate", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "not-a-uuid")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	rec := httptest.NewRecorder()
	h.rotateWebhook(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before UUID check, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
	}
}

func TestOllamaHTTPClientEnforcesTLS12(t *testing.T) {
	tr, ok := defaultOllamaHTTPClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected explicit TLS 1.2 min version on Ollama HTTP client transport")
	}
}

func TestCreateAPICredentialRejectsInvalidKind(t *testing.T) {
	svc := NewService(&app.Deps{})
	_, err := svc.CreateAPICredential(context.Background(), authz.Actor{OrganisationID: "org-1", UserID: "user-1"}, CredentialInput{
		Name:      "Test",
		Kind:      "admin",
		Scopes:    []string{"findings:read"},
		ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	if err == nil || !strings.Contains(err.Error(), "personal or service") {
		t.Fatalf("expected invalid kind error, got %v", err)
	}
}

func TestIsSafeInternalPathRejectsControlCharacters(t *testing.T) {
	for _, bad := range []string{"/reports\v/1", "/reports\f/1", "/reports\x1b/1", "/reports\x7f/1"} {
		if IsSafeInternalPath(bad) {
			t.Fatalf("IsSafeInternalPath(%q) = true, want false", bad)
		}
	}
	if !IsSafeInternalPath("/reports/123?tab=summary") {
		t.Fatal("expected normal relative path to be accepted")
	}
}

func TestCallProviderWrapsOutboundURLErrorAsDomain(t *testing.T) {
	cfg, _ := config.FromEnv(func(k string) string {
		if k == "NODE_ENV" {
			return "production"
		}
		return ""
	})
	svc := NewService(&app.Deps{Config: cfg})
	for _, provider := range AIProviders {
		_, err := svc.callProvider(context.Background(), provider, "https://127.0.0.1:9999", "test-model", "test-key", "hello", nil)
		if err == nil {
			t.Fatalf("%s: expected outbound URL rejection, got nil", provider)
		}
		appErr, ok := apperr.As(err)
		if !ok || appErr.Message == "" {
			t.Fatalf("%s: expected apperr.Error wrapping outbound.URLError, got %T: %v", provider, err, err)
		}
		var urlErr *outbound.URLError
		if !errors.As(err, &urlErr) {
			t.Fatalf("%s: expected wrapped *outbound.URLError cause, got %v", provider, err)
		}
	}
}
