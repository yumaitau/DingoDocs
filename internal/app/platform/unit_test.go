package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/outbound"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// ---- src/lib/time-zone.test.ts ----

func TestFormatsOneInstantPerUserTimeZone(t *testing.T) {
	instant := mustTime(t, "2026-09-02T00:15:00.000Z")
	if got := FormatDateTime(&instant, "Australia/Sydney"); !strings.Contains(got, "10:15 am") {
		t.Fatal(got)
	}
	if got := FormatDateTime(&instant, "America/New_York"); !strings.Contains(got, "8:15 pm") {
		t.Fatal(got)
	}
	// Exact Intl en-AU output (verified with node).
	for zone, want := range map[string]string{
		"Australia/Sydney":    "2 Sept 2026, 10:15 am AEST",
		"America/New_York":    "1 Sept 2026, 8:15 pm GMT-4",
		"UTC":                 "2 Sept 2026, 12:15 am UTC",
		"Europe/London":       "2 Sept 2026, 1:15 am GMT+1",
		"Pacific/Auckland":    "2 Sept 2026, 12:15 pm NZST",
		"Asia/Kolkata":        "2 Sept 2026, 5:45 am GMT+5:30",
		"Australia/Adelaide":  "2 Sept 2026, 9:45 am ACST",
		"Asia/Tokyo":          "2 Sept 2026, 9:15 am GMT+9",
		"Australia/Lord_Howe": "2 Sept 2026, 10:45 am LHST",
	} {
		if got := FormatDateTime(&instant, zone); got != want {
			t.Errorf("%s: %q, want %q", zone, got, want)
		}
	}
	winter := mustTime(t, "2026-01-02T13:05:00Z")
	for zone, want := range map[string]string{
		"Australia/Sydney": "3 Jan 2026, 12:05 am AEDT",
		"Europe/London":    "2 Jan 2026, 1:05 pm GMT+0",
		"America/New_York": "2 Jan 2026, 8:05 am GMT-5",
	} {
		if got := FormatDateTime(&winter, zone); got != want {
			t.Errorf("%s: %q, want %q", zone, got, want)
		}
	}
	if FormatDateTime(nil, "UTC") != "Not set" {
		t.Fatal("nil must be Not set")
	}
}

func TestConvertsWallTimeToUTC(t *testing.T) {
	got, err := ParseDateTimeInTimeZone("2026-09-02T08:30", "Australia/Sydney")
	if err != nil {
		t.Fatal(err)
	}
	if s := got.UTC().Format("2006-01-02T15:04:05.000Z"); s != "2026-09-01T22:30:00.000Z" {
		t.Fatal(s)
	}
}

func TestRejectsWallTimeSkippedByDST(t *testing.T) {
	_, err := ParseDateTimeInTimeZone("2026-10-04T02:30", "Australia/Sydney")
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatal(err)
	}
}

func TestAcceptsIANAZonesAndRejectsOffsets(t *testing.T) {
	if !IsSupportedTimeZone("Australia/Perth") || IsSupportedTimeZone("+10:00") {
		t.Fatal("zone support mismatch")
	}
	if !IsSupportedTimeZone("UTC") || len(ListSupportedTimeZones()) < 400 {
		t.Fatal("list too small")
	}
}

func TestGreetingByUsersZone(t *testing.T) {
	for _, c := range []struct{ instant, want string }{
		{"2026-11-05T19:00:00.000Z", "Good morning"},
		{"2026-11-06T00:59:00.000Z", "Good morning"},
		{"2026-11-06T01:00:00.000Z", "Good afternoon"},
		{"2026-11-06T05:30:00.000Z", "Good afternoon"},
		{"2026-11-06T07:00:00.000Z", "Good evening"},
		{"2026-11-06T15:00:00.000Z", "Good evening"},
	} {
		if got := Greeting("Australia/Sydney", mustTime(t, c.instant)); got != c.want {
			t.Errorf("%s: %s", c.instant, got)
		}
	}
	instant := mustTime(t, "2026-11-06T05:30:00.000Z")
	if Greeting("Australia/Sydney", instant) != "Good afternoon" || Greeting("Europe/London", instant) != "Good morning" {
		t.Fatal("greeting must follow the user's zone")
	}
}

// ---- src/server/services/analytics.test.ts ----

func TestStartOfUTCMonthsAgo(t *testing.T) {
	if got := StartOfUTCMonthsAgo(mustTime(t, "2026-07-31T15:30:00.000Z"), 5); got.Format(time.RFC3339) != "2026-02-01T00:00:00Z" {
		t.Fatal(got)
	}
	if got := StartOfUTCMonthsAgo(mustTime(t, "2026-03-31T00:00:00.000Z"), 5); got.Format(time.RFC3339) != "2025-10-01T00:00:00Z" {
		t.Fatal(got)
	}
}

// analytics.integration.test.ts "normalizes untrusted URL filters".
func TestParseRiskAnalyticsFiltersNormalises(t *testing.T) {
	got := ParseRiskAnalyticsFilters(url.Values{"period": {"forever"}, "severity": {"urgent"}, "status": {"deleted"}, "clientId": {"not-a-uuid"}})
	if got != (RiskAnalyticsFilters{Period: "all", Severity: "all", Status: "open"}) {
		t.Fatal(got)
	}
	b, _ := json.Marshal(got)
	if string(b) != `{"period":"all","severity":"all","status":"open"}` {
		t.Fatal(string(b))
	}
	got = ParseRiskAnalyticsFilters(url.Values{"period": {"180", "30"}, "severity": {"high"}, "status": {"all"}, "clientId": {"0197f30f-122c-7000-8000-000000000003"}})
	if got.Period != "180" || got.Severity != "high" || got.Status != "all" || got.ClientID == "" {
		t.Fatal(got)
	}
}

func TestMonthLabelMatchesIntl(t *testing.T) {
	for in, want := range map[string]string{"2026-09": "Sept ’26", "2026-01": "Jan ’26", "2025-12": "Dec ’25"} {
		if got := monthLabel(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestCSVCellGuardsFormulasAndQuotes(t *testing.T) {
	for in, want := range map[string]string{
		"invitation.created": "invitation.created",
		"=cmd()":             "'=cmd()",
		" =cmd()":            "' =cmd()",
		"\n+1+1":             "\"'\n+1+1\"",
		"-1":                 "'-1",
		`a,"b"`:              `"a,""b"""`,
		"@x,y":               `"'@x,y"`,
	} {
		if got := CSVCell(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestAuditCSVHref(t *testing.T) {
	if got := AuditCSVHref(AuditListFilters{Q: "a b", TargetType: "user"}); got != "/api/exports/audit?q=a+b&targetType=user&format=csv" {
		t.Fatal(got)
	}
}

func TestViewQueryMatchesURLSearchParams(t *testing.T) {
	raw := json.RawMessage(`{"period":"90","severity":"high","status":"open","clientId":"","x":null,"n":3}`)
	if got := viewQuery(raw); got != "period=90&severity=high&status=open&n=3" {
		t.Fatal(got)
	}
}

func TestOpenAPIDocument(t *testing.T) {
	type op struct {
		Security   []map[string][]string `json:"security"`
		Parameters []struct {
			Name   string `json:"name"`
			Schema struct {
				Enum []string `json:"enum"`
			} `json:"schema"`
		} `json:"parameters"`
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			Title string `json:"title"`
		} `json:"info"`
		Paths map[string]map[string]op `json:"paths"`
	}
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.") || !strings.Contains(doc.Info.Title, "DingoDocs") || doc.Paths["/clients"] == nil {
		t.Fatal(doc.OpenAPI, doc.Info.Title)
	}
	hasScope := func(path, method, scope string) bool {
		for _, sec := range doc.Paths[path][method].Security {
			for _, s := range sec["bearerAuth"] {
				if s == scope {
					return true
				}
			}
		}
		return false
	}
	if !hasScope("/imports/{id}", "get", "findings:read") {
		t.Fatal("/imports/{id} GET must document findings:read scope")
	}
	if !hasScope("/notification-channels", "get", "notifications:manage") || !hasScope("/notification-channels", "post", "notifications:manage") {
		t.Fatal("/notification-channels must document notifications:manage scope")
	}
	if !hasScope("/tasks/{id}", "patch", "tasks:write") {
		t.Fatal("/tasks/{id} PATCH must document tasks:write scope")
	}
	var formats []string
	for _, p := range doc.Paths["/reports/{id}/exports/{format}"]["post"].Parameters {
		if p.Name == "format" {
			formats = p.Schema.Enum
		}
	}
	if strings.Join(formats, ",") != "pdf,docx,html,markdown,json,xlsx,pptx" {
		t.Fatalf("unexpected export format enum: %v", formats)
	}
}

func TestParseScimGroupRoles(t *testing.T) {
	if _, err := parseScimGroupRoles(`{"Engineers":"consultant"}`, "organisation_administrator"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseScimGroupRoles(`[1]`, "organisation_owner"); err == nil || err.Error() != scimGroupRolesError {
		t.Fatal(err)
	}
	if _, err := parseScimGroupRoles(`{"Owners":"organisation_owner"}`, "organisation_owner"); err == nil || err.Error() != `SCIM group "Owners" cannot be mapped to role "organisation_owner"` {
		t.Fatal(err)
	}
}

func TestCoerceGraceDays(t *testing.T) {
	cases := []struct {
		in      string
		wantVal int
		wantMsg string
	}{
		{"", 0, ""},
		{"0", 0, ""},
		{"-0", 0, ""},
		{"30", 30, ""},
		{"0x10", 16, ""},
		{"0x1f", 0, "Grace period must be between 0 and 30 days"},
		{"31", 0, "Grace period must be between 0 and 30 days"},
		{"-1", 0, "Grace period must be between 0 and 30 days"},
		{"1.5", 0, "Grace period must be a whole number of days"},
		{"1e309", 0, "Grace period must be a number of days"},
		{"Infinity", 0, "Grace period must be a number of days"},
		{"NaN", 0, "Grace period must be a number of days"},
		{"abc", 0, "Grace period must be a number of days"},
	}
	for _, tc := range cases {
		got, msg := coerceGraceDays(tc.in)
		if msg != tc.wantMsg || (tc.wantMsg == "" && got != tc.wantVal) {
			t.Errorf("%q: got (%d, %q), want (%d, %q)", tc.in, got, msg, tc.wantVal, tc.wantMsg)
		}
	}
}

func TestSamlURLsAndGrouping(t *testing.T) {
	urls := samlServiceProviderURLs(deploymentAuthBaseURL("https://app.example.com/"), "acme")
	if urls.ACSURL != "https://app.example.com/api/auth/sso/saml/acme/acs" || urls.EntityID != "https://app.example.com/api/auth/sso/saml/acme/metadata" {
		t.Fatal(urls)
	}
	if groupDigits(1234567) != "1,234,567" || groupDigits(0) != "0" || groupDigits(999) != "999" {
		t.Fatal(groupDigits(1234567))
	}
	if prettyJSON([]byte(`{"a": "b", "c": "d"}`)) != "{\n  \"a\": \"b\",\n  \"c\": \"d\"\n}" {
		t.Fatal(prettyJSON([]byte(`{"a": "b"}`)))
	}
}

func TestMarkBodyValidation(t *testing.T) {
	parse := func(s string) error {
		var raw map[string]json.RawMessage
		_ = json.Unmarshal([]byte(s), &raw)
		_, err := parseMarkBody(raw)
		return err
	}
	if parse(`{"all":true}`) != nil || parse(`{"id":"0197f30f-122c-7000-8000-000000000106"}`) != nil {
		t.Fatal("valid bodies rejected")
	}
	for _, bad := range []string{`{}`, `{"all":false}`, `{"id":"x"}`, `{"all":true,"extra":1}`} {
		if parse(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestJSONParseErrorEdgeCases(t *testing.T) {
	if err := jsonParseError([]byte(`{"ok":true}`)); err != nil {
		t.Fatalf("valid json failed: %v", err)
	}
	if err := jsonParseError([]byte("   ")); err == nil || err.Error() != "Unexpected end of JSON input" {
		t.Fatalf("empty = %v", err)
	}
	if err := jsonParseError([]byte(`{"a":1} trailing`)); err == nil || !strings.Contains(err.Error(), "Unexpected non-whitespace character") {
		t.Fatalf("trailing = %v", err)
	}
	if err := jsonParseError([]byte(`<html>oops</html>`)); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("html = %v", err)
	}
}

func TestJiraRequestErrorRedactsTransportDetails(t *testing.T) {
	const fallback = "Jira connection test failed"
	if got := jiraRequestError(&outbound.URLError{Message: "Redirects are not permitted"}, fallback); got != "Redirects are not permitted" {
		t.Fatalf("URLError = %q", got)
	}
	if got := jiraRequestError(context.DeadlineExceeded, fallback); got != "Jira connection test failed (Request timed out)" {
		t.Fatalf("timeout = %q", got)
	}
	got := jiraRequestError(errors.New(`Get "https://internal.corp:8443/secret": dial tcp 10.0.0.5:8443: connect: connection refused`), fallback)
	if got != "Jira connection test failed (Connection failed)" || strings.Contains(got, "10.0.0.5") {
		t.Fatalf("transport error leaked: %q", got)
	}
}

func TestRetentionJobsRejectCrossOrganisationPayload(t *testing.T) {
	jobs := &fakeJobs{handlers: map[string]app.JobHandler{}}
	d := &app.Deps{Services: &app.Services{}}
	d.Services.SetJobs(jobs)
	registerRetentionJobs(d)

	if err := jobs.handlers["retention.delete"](context.Background(), "org-a", map[string]any{
		"organisationId": "org-b",
		"evidenceId":     "ev-1",
	}); err == nil || err.Error() != "Invalid evidence deletion job" {
		t.Fatalf("retention.delete cross-org = %v", err)
	}
	if err := jobs.handlers["retention.process"](context.Background(), "org-a", map[string]any{
		"organisationId": "org-b",
		"asOf":           time.Now().UTC().Format(time.RFC3339Nano),
	}); err == nil || err.Error() != "Retention job payload is invalid" {
		t.Fatalf("retention.process cross-org = %v", err)
	}
	validOrg := "00000000-0000-4000-8000-000000000001"
	validEv := "00000000-0000-4000-8000-000000000002"
	if err := jobs.handlers["retention.delete"](context.Background(), validOrg, map[string]any{
		"organisationId": validOrg,
		"evidenceId":     "not-a-uuid",
	}); err == nil || err.Error() != "Invalid evidence deletion job" {
		t.Fatalf("retention.delete malformed evidenceId = %v", err)
	}
	if err := jobs.handlers["retention.delete"](context.Background(), validOrg, map[string]any{
		"organisationId": validOrg,
		"evidenceId":     validEv,
		"actorId":        "not-a-uuid",
	}); err == nil || err.Error() != "Invalid evidence deletion job" {
		t.Fatalf("retention.delete malformed actorId = %v", err)
	}
	if err := jobs.handlers["retention.process"](context.Background(), "", map[string]any{
		"organisationId": "not-a-uuid",
		"asOf":           time.Now().UTC().Format(time.RFC3339Nano),
	}); err == nil || err.Error() != "Retention job payload is invalid" {
		t.Fatalf("retention.process malformed org = %v", err)
	}
}

type stubUserFacingErr string

func (e stubUserFacingErr) Error() string      { return string(e) }
func (e stubUserFacingErr) UserFacing() string { return string(e) }

func TestUserFacingRedactsUnexpectedErrors(t *testing.T) {
	const fallback = "Could not complete request"
	if got := userFacing(apperr.Domain("Safe domain message"), fallback); got != "Safe domain message" {
		t.Fatalf("domain error = %q", got)
	}
	if got := userFacing(apperr.ValidationField("field", "Field invalid"), fallback); got != "Field invalid" {
		t.Fatalf("validation error = %q", got)
	}
	if got := userFacing(&outbound.URLError{Message: "URL cannot target a private network"}, fallback); got != "URL cannot target a private network" {
		t.Fatalf("url error = %q", got)
	}
	if got := userFacing(stubUserFacingErr("Domain already verified"), fallback); got != "Domain already verified" {
		t.Fatalf("userFacing interface error = %q", got)
	}
	if got := userFacing(&pgconn.PgError{Code: "23505", Message: "duplicate key secret_idx"}, fallback); got != fallback {
		t.Fatalf("database error leaked: %q", got)
	}
	if got := userFacing(errors.New("open /etc/shadow: permission denied"), fallback); got != fallback {
		t.Fatalf("internal error leaked: %q", got)
	}
}

func TestPlatformHandlersNoStoreOnErrors(t *testing.T) {
	h := &handler{d: &app.Deps{Auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}}}}
	cases := []struct {
		name         string
		method, path string
		fn           http.HandlerFunc
	}{
		{"dashboard", http.MethodGet, "/api/app/platform/dashboard", h.dashboard},
		{"analytics", http.MethodGet, "/api/app/platform/analytics", h.analytics},
		{"auditPage", http.MethodGet, "/api/app/platform/audit", h.auditPage},
		{"exportAudit", http.MethodGet, "/api/exports/audit?format=csv", h.exportAudit},
		{"engagementAudit", http.MethodGet, "/api/app/platform/engagements/not-a-uuid/audit", h.engagementAudit},
		{"team", http.MethodGet, "/api/app/platform/team", h.team},
		{"settings", http.MethodGet, "/api/app/platform/settings", h.settings},
		{"preferences", http.MethodGet, "/api/app/platform/preferences", h.preferences},
		{"search", http.MethodGet, "/api/search?q=test", h.search},
		{"listNotifications", http.MethodGet, "/api/notifications", h.listNotifications},
		{"markNotifications", http.MethodPost, "/api/notifications", h.markNotifications},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad"))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "not-a-uuid")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
			tc.fn(rec, req)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("got status=%d Cache-Control=%q, want 401 no-store", rec.Code, rec.Header().Get("Cache-Control"))
			}
		})
	}
}
