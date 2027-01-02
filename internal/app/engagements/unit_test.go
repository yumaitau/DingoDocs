package engagements

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
)

// Port of src/server/services/engagement-health.test.ts.

var healthNow = time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)

func score(mod func(*HealthInput)) HealthScore {
	in := HealthInput{Status: "testing", EndDate: "2026-10-20", Now: healthNow}
	if mod != nil {
		mod(&in)
	}
	return ScoreEngagementHealth(in)
}

func tp(s string) *time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return &t
}

func TestHealthZeroProgressWhenEveryDenominatorIsEmpty(t *testing.T) {
	if got := score(nil); got != (HealthScore{Progress: 0, Health: "on_track"}) {
		t.Fatal(got)
	}
}

func TestHealthAveragesOnlyRatiosWithDenominator(t *testing.T) {
	got := score(func(in *HealthInput) {
		in.Tasks = []HealthTask{{Status: "done"}, {Status: "cancelled"}, {Status: "todo"}}
		in.Steps = []HealthStep{{"completed"}, {"not_applicable"}, {"blocked"}}
		in.Findings = []HealthFinding{
			{Status: "published", Severity: "low"},
			{Status: "draft", Severity: "low"},
			{Status: "draft", Severity: "critical", DeletedAt: tp("2026-10-01T00:00:00Z")},
		}
	})
	if got.Progress != 61 || got.Health != "on_track" {
		t.Fatal(got)
	}
}

func TestHealthIgnoresDeletedFindings(t *testing.T) {
	got := score(func(in *HealthInput) {
		in.Findings = []HealthFinding{
			{Status: "published", Severity: "low"},
			{Status: "draft", Severity: "critical", DeletedAt: tp("2026-10-01T00:00:00Z")},
		}
	})
	if got.Progress != 100 {
		t.Fatal(got)
	}
}

func TestHealthRoundsOneThird(t *testing.T) {
	got := score(func(in *HealthInput) {
		in.Tasks = []HealthTask{{Status: "done"}, {Status: "todo"}, {Status: "in_progress"}}
	})
	if got.Progress != 33 {
		t.Fatal(got)
	}
}

func TestHealthPastEndDateAtRisk(t *testing.T) {
	for end, want := range map[string]string{"2026-10-08": "at_risk", "2026-10-09": "on_track", "": "on_track"} {
		if got := score(func(in *HealthInput) { in.EndDate = end }).Health; got != want {
			t.Fatalf("end %q: %s", end, got)
		}
	}
}

func TestHealthTerminalNotLate(t *testing.T) {
	for _, status := range []string{"complete", "archived", "cancelled"} {
		if got := score(func(in *HealthInput) { in.EndDate, in.Status = "2026-10-01", status }).Health; got != "on_track" {
			t.Fatal(status, got)
		}
	}
}

func TestHealthOverdueTask(t *testing.T) {
	due := tp("2026-10-09T11:59:00Z")
	cases := []struct {
		task HealthTask
		want string
	}{
		{HealthTask{"blocked", due}, "at_risk"},
		{HealthTask{"done", due}, "on_track"},
		{HealthTask{"cancelled", due}, "on_track"},
		{HealthTask{"todo", tp("2026-10-09T12:00:00Z")}, "on_track"},
	}
	for _, c := range cases {
		if got := score(func(in *HealthInput) { in.Tasks = []HealthTask{c.task} }).Health; got != c.want {
			t.Fatal(c, got)
		}
	}
}

func TestHealthOpenHighFindingsOnlyAfterEndDate(t *testing.T) {
	open := HealthFinding{Status: "qa_approved", Severity: "high"}
	cases := []struct {
		end string
		f   HealthFinding
		w   string
	}{
		{"2026-10-08", open, "at_risk"},
		{"2026-10-20", open, "on_track"},
		{"2026-10-08", HealthFinding{Status: "qa_approved", Severity: "medium"}, "on_track"},
		{"2026-10-08", HealthFinding{Status: "published", Severity: "high"}, "on_track"},
		{"2026-10-08", HealthFinding{Status: "qa_approved", Severity: "critical", DeletedAt: &healthNow}, "on_track"},
	}
	for _, c := range cases {
		got := score(func(in *HealthInput) {
			in.Status, in.EndDate, in.Findings = "complete", c.end, []HealthFinding{c.f}
		}).Health
		if got != c.w {
			t.Fatal(c, got)
		}
	}
}

// Port of src/lib/clients/policy.test.ts (positiveDays). The template
// half (applyClientReportPreferences) is consumed by reports and lives with
// the report template definition; see parity notes.
func TestPositiveDaysRejectsZeroBlankAndNonNumeric(t *testing.T) {
	if _, ok := PositiveDays(float64(0)); ok {
		t.Fatal("0")
	}
	if _, ok := PositiveDays(""); ok {
		t.Fatal("blank")
	}
	if d, ok := PositiveDays("14"); !ok || d != 14 {
		t.Fatal(d, ok)
	}
	if _, ok := PositiveDays("abc"); ok {
		t.Fatal("abc")
	}
	if _, ok := PositiveDays("36501"); ok {
		t.Fatal("too big")
	}
	if d, ok := PositiveDays("2.9"); !ok || d != 2 {
		t.Fatal(d)
	}
}

func TestApplyClientReportPreferences(t *testing.T) {
	def := json.RawMessage(`{"sections":[],"typography":{"bodyFont":"Helvetica"}}`)
	next, changed := ApplyClientReportPreferences(def, map[string]any{"pageSize": "A4", "redactionTerms": "secret-host"})
	var parsed struct {
		Typography struct {
			PageSize string `json:"pageSize"`
		} `json:"typography"`
		Variables map[string]string `json:"variables"`
	}
	_ = json.Unmarshal(next, &parsed)
	if !changed || parsed.Typography.PageSize != "A4" || parsed.Variables["redactionTerms"] != "secret-host" {
		t.Fatal(string(next))
	}
	pinned := json.RawMessage(`{"typography":{"pageSize":"LETTER"}}`)
	out, _ := ApplyClientReportPreferences(pinned, map[string]any{"pageSize": "A4"})
	_ = json.Unmarshal(out, &parsed)
	if parsed.Typography.PageSize != "LETTER" {
		t.Fatal(string(out))
	}
	emptySize := json.RawMessage(`{"typography":{"pageSize":""}}`)
	out, changed = ApplyClientReportPreferences(emptySize, map[string]any{"pageSize": "LETTER"})
	parsed.Typography.PageSize = "" // not the one of the case before
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if !changed || parsed.Typography.PageSize != "LETTER" {
		t.Fatalf("empty-string pageSize: changed=%v out=%s", changed, string(out))
	}
}

func TestParseAttackMappings(t *testing.T) {
	got := ParseAttackMappings("T1566, T1566.001 t1000 T1566\nT12345 T1190")
	want := []string{"T1566", "T1566.001", "T1190"}
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	if got := ParseAttackMappings(""); len(got) != 0 || got == nil {
		t.Fatal(got)
	}
	many := ""
	for i := 1000; i < 1030; i++ {
		many += "T" + itoa(i) + " "
	}
	if got := ParseAttackMappings(many); len(got) != 20 {
		t.Fatal(len(got))
	}
}

func TestSafeOffsetAndEscapeLike(t *testing.T) {
	if got := safeOffset(1, 25); got != 0 {
		t.Fatalf("page 1 offset = %d", got)
	}
	if got := safeOffset(3, 25); got != 50 {
		t.Fatalf("page 3 offset = %d", got)
	}
	if got := safeOffset(math.MaxInt, 100); got != math.MaxInt64 {
		t.Fatalf("overflow offset = %d, want MaxInt64", got)
	}
	if got := escapeLike(`100%_test\path`); got != `100\%\_test\\path` {
		t.Fatalf("escapeLike = %q", got)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestParseDateTimeInTimeZone(t *testing.T) {
	got, err := ParseDateTimeInTimeZone("2026-10-18T09:00", "Australia/Sydney")
	if err != nil || got.Format(time.RFC3339) != "2026-10-17T22:00:00Z" {
		t.Fatal(got, err)
	}
	if _, err := ParseDateTimeInTimeZone("2026-10-18 09:00", "UTC"); err == nil || err.Error() != "Date and time must use YYYY-MM-DDTHH:mm" {
		t.Fatal(err)
	}
	if _, err := ParseDateTimeInTimeZone("2026-10-18T09:00", "Mars/Base"); err == nil || err.Error() != "Unsupported time zone" {
		t.Fatal(err)
	}
	// Sydney DST gap 2026-10-04 02:00 -> 03:00.
	if _, err := ParseDateTimeInTimeZone("2026-10-04T02:30", "Australia/Sydney"); err == nil {
		t.Fatal("expected nonexistent local time")
	}
}

func TestAddPeriod(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"2026-01-31", "monthly"}:   "2026-02-28",
		{"2028-01-31", "monthly"}:   "2028-02-29",
		{"2026-03-31", "monthly"}:   "2026-04-30",
		{"2026-02-28", "monthly"}:   "2026-03-28",
		{"2026-11-30", "quarterly"}: "2027-02-28",
		{"2026-12-31", "monthly"}:   "2027-01-31",
		{"2026-01-01", "weekly"}:    "2026-01-08",
		{"2026-11-15", "quarterly"}: "2027-02-15",
		{"2026-12-14", "yearly"}:    "2027-12-14",
		{"2028-02-29", "yearly"}:    "2029-02-28",
	} {
		if got := addPeriod(in[0], in[1]); got != want {
			t.Fatal(in, got)
		}
	}
}

func TestUUIDV7(t *testing.T) {
	a, b := uuidV7(), uuidV7()
	if !isZodUUID(a) || a[14] != '7' || !(a < b) {
		t.Fatal(a, b)
	}
	// A burst far above 4096 ids (the 12-bit sequence) inside the same few
	// milliseconds must stay strictly increasing: the sequence overflow
	// carries into the timestamp instead of wrapping.
	prev := uuidV7()
	for i := 0; i < 20_000; i++ {
		next := uuidV7()
		if next <= prev || next[14] != '7' || !strings.ContainsAny(next[19:20], "89ab") {
			t.Fatalf("id %d not monotonic or not v7/RFC variant: %s after %s", i, next, prev)
		}
		prev = next
	}
}

func TestValidationIssues(t *testing.T) {
	in := input{m: map[string]any{"name": " x", "id": "nope", "kind": "z", "hours": "1.234", "at": "2026-10-18T09:00"}, form: true}
	var val v
	val.str(in, "name", strSpec{trim: true, min: 2})
	val.str(in, "id", strSpec{uuid: true})
	val.str(in, "kind", strSpec{enum: []string{"a", "b"}})
	val.str(in, "hours", strSpec{pattern: hoursPattern})
	if s := val.str(in, "at", strSpec{local: true}); s == nil {
		t.Fatal("local datetime rejected")
	}
	val.str(in, "missing", strSpec{})
	err := val.err()
	e, ok := apperr.As(err)
	if !ok || e.Status != 400 || e.Code != "validation_error" {
		t.Fatal(err)
	}
	issues := e.Details.([]apperr.Issue)
	msgs := []string{}
	for _, i := range issues {
		msgs = append(msgs, i.Message)
	}
	want := []string{
		"Too small: expected string to have >=2 characters",
		"Invalid UUID",
		`Invalid option: expected one of "a"|"b"`,
		`Invalid string: must match pattern /^\d{1,2}(\.\d{1,2})?$/`,
		"Invalid input: expected string, received undefined",
	}
	if !reflect.DeepEqual(msgs, want) {
		t.Fatal(msgs)
	}
	// Repeated FormData fields: Object.fromEntries keeps the last value.
	rep := input{m: map[string]any{"k": []any{"a", "b"}}, form: true}
	if got := rep.formValue("k"); got == nil || *got != "b" {
		t.Fatal(got)
	}
	if got := rep.all("k"); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatal(got)
	}
}

func TestErrorMapping(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{errScope(""), 404, "not_found"},
		{errTransition("x"), 409, "conflict"},
		{apperr.EngagementReadOnly(), 409, "conflict"},
		{errRunbookScope(""), 500, "internal_error"},
	} {
		var e *apperr.Error
		if !errors.As(c.err, &e) || e.Status != c.status || e.Code != c.code {
			t.Fatal(c.err)
		}
	}
	if errScope("").Message != "Record is not available in the active organisation" {
		t.Fatal()
	}
}

func TestEngagementWritable(t *testing.T) {
	now := time.Now()
	if !IsEngagementWritable("testing", nil) || IsEngagementWritable("archived", nil) ||
		IsEngagementWritable("cancelled", nil) || IsEngagementWritable("testing", &now) {
		t.Fatal()
	}
}

func TestJSONKeyOrder(t *testing.T) {
	b, _ := json.Marshal(Task{})
	want := `{"id":"","organisationId":"","engagementId":null,"findingId":null,"title":"","description":null,"status":"","priority":"","assigneeId":null,"dueAt":null,"clientVisible":false,"createdBy":null,"createdAt":"0001-01-01T00:00:00.000Z","updatedAt":"0001-01-01T00:00:00.000Z"}`
	if string(b) != want {
		t.Fatal(string(b))
	}
}

func TestCoerceIntPaginationBounds(t *testing.T) {
	t.Run("accepts valid page and pageSize", func(t *testing.T) {
		var val v
		in := input{m: map[string]any{"page": "3", "pageSize": "50"}}
		if got := val.coerceInt(in, "page", 1, 1, 0); got != 3 {
			t.Fatalf("page=%d", got)
		}
		if got := val.coerceInt(in, "pageSize", 25, 1, 100); got != 50 {
			t.Fatalf("pageSize=%d", got)
		}
		if err := val.err(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	cases := []struct {
		name     string
		raw      string
		max      int
		wantCode string
	}{
		{"overflow int64 offset", "100000000000000000", 0, "too_big"},
		{"above max safe int", "9007199254740993", 0, "too_big"},
		{"positive infinity", "Infinity", 0, "invalid_type"},
		{"negative infinity", "-Infinity", 0, "invalid_type"},
		{"nan", "abc", 0, "invalid_type"},
		{"fraction", "1.5", 0, "invalid_type"},
		{"below min", "0", 100, "too_small"},
		{"above pageSize max", "500", 100, "too_big"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var val v
			in := input{m: map[string]any{"page": tc.raw}}
			_ = val.coerceInt(in, "page", 1, 1, tc.max)
			e, ok := apperr.As(val.err())
			if !ok || e.Status != 400 || e.Code != "validation_error" {
				t.Fatalf("expected 400 validation_error, got %v", val.err())
			}
			issues := e.Details.([]apperr.Issue)
			if len(issues) != 1 || issues[0].Code != tc.wantCode {
				t.Fatalf("got issues %+v, want code %s", issues, tc.wantCode)
			}
		})
	}
}

func TestRetentionUntilBoundsOverflow(t *testing.T) {
	from := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, bad := range []any{float64(0), float64(-1), float64(36501), float64(1e20), math.NaN(), math.Inf(1)} {
		if got := RetentionUntilFromPolicy(map[string]any{"evidenceDays": bad}, from); got != nil {
			t.Fatalf("RetentionUntilFromPolicy(%v) = %v, want nil", bad, got)
		}
	}
	if got := RetentionUntilFromPolicy(map[string]any{"evidenceDays": float64(36500)}, from); got == nil || !got.Equal(from.Add(36500*24*time.Hour)) {
		t.Fatalf("max retention = %v", got)
	}
	for _, days := range []int{0, -5, 36501, 200000} {
		if got := RetainUntilFromDays(days, true, from); got != nil {
			t.Fatalf("RetainUntilFromDays(%d) = %v, want nil", days, got)
		}
	}
	if got := RetainUntilFromDays(30, true, from); got == nil || !got.Equal(from.Add(30*24*time.Hour)) {
		t.Fatalf("RetainUntilFromDays(30) = %v", got)
	}
}

func TestActionResponsesSetNoStore(t *testing.T) {
	rec := httptest.NewRecorder()
	ok(rec, "/clients/123")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ok() cache-control = %q", rec.Header().Get("Cache-Control"))
	}
	rec = httptest.NewRecorder()
	(&handlers{}).fail(rec, httptest.NewRequest("POST", "/api/app/engagements/create-client", nil), apperr.Domain("bad"))
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("fail() cache-control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestTransitionEngagementAuthenticatesBeforeDecodingBody(t *testing.T) {
	h := &handlers{
		d: &app.Deps{
			Auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}},
		},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/app/engagements/engagements/00000000-0000-4000-8000-000000000001/transition-engagement", strings.NewReader("{malformed"))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "00000000-0000-4000-8000-000000000001")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	rec := httptest.NewRecorder()
	h.transitionEngagement(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before body decode, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
	}
}

func TestHandlersAuthenticateBeforeUUIDValidation(t *testing.T) {
	h := &handlers{
		d: &app.Deps{
			Auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}},
		},
	}
	cases := []struct {
		name   string
		method string
		path   string
		fn     http.HandlerFunc
	}{
		{"v1 get engagement", http.MethodGet, "/api/v1/engagements/not-a-uuid", h.getEngagementV1},
		{"v1 list assets", http.MethodGet, "/api/v1/engagements/not-a-uuid/assets", h.listAssetsV1},
		{"v1 create asset", http.MethodPost, "/api/v1/engagements/not-a-uuid/assets", h.createAssetV1},
		{"v1 list notes", http.MethodGet, "/api/v1/engagements/not-a-uuid/notes", h.listNotesV1},
		{"v1 create note", http.MethodPost, "/api/v1/engagements/not-a-uuid/notes", h.createNoteV1},
		{"v1 get scope", http.MethodGet, "/api/v1/engagements/not-a-uuid/scope", h.getScopeV1},
		{"v1 log time", http.MethodPost, "/api/v1/engagements/not-a-uuid/time", h.logTimeV1},
		{"v1 list timeline", http.MethodGet, "/api/v1/engagements/not-a-uuid/timeline", h.listTimelineV1},
		{"v1 create timeline", http.MethodPost, "/api/v1/engagements/not-a-uuid/timeline", h.createTimelineV1},
		{"v1 runbook step", http.MethodPost, "/api/v1/engagements/not-a-uuid/runbook-steps/also-bad", h.updateRunbookStepV1},
		{"app update scope item", http.MethodPost, "/api/app/engagements/engagements/not-a-uuid/update-scope-item", h.updateScopeItem},
		{"app transition engagement", http.MethodPost, "/api/app/engagements/engagements/not-a-uuid/transition-engagement", h.transitionEngagement},
		{"app update runbook step", http.MethodPost, "/api/app/engagements/engagements/not-a-uuid/runbook-steps/also-bad/update", h.updateEngagementRunbookStep},
		{"app set engagement recurrence", http.MethodPost, "/api/app/engagements/set-engagement-recurrence", h.setEngagementRecurrence},
		{"app assign engagement program", http.MethodPost, "/api/app/engagements/assign-engagement-program", h.assignEngagementProgram},
		{"app update opportunity stage", http.MethodPost, "/api/app/engagements/update-opportunity-stage", h.updateOpportunityStage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad"))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "not-a-uuid")
			rctx.URLParams.Add("stepId", "also-bad")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 before UUID check, got %d: %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
			}
		})
	}
}
