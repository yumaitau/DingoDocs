package portal

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Port of src/lib/reports/portal-sheet.test.ts.
func firstDataRow(mod func(*SheetRow)) string {
	row := SheetRow{Identifier: "F-1", Title: "Safe title", Severity: "high", Status: "open"}
	mod(&row)
	return strings.Split(FindingsToCSV([]SheetRow{row}), "\n")[1]
}

func TestFindingsToCSVNeutralisesFormulas(t *testing.T) {
	for _, title := range []string{"=HYPERLINK(1)", "+1", "-1", "@SUM(A1)", "\tcmd", " =SUM(A1)", "  +1", "\n=1"} {
		if got := firstDataRow(func(r *SheetRow) { r.Title = title }); !strings.Contains(got, "'"+strings.Split(title, "\n")[0]) {
			t.Fatalf("%q -> %q", title, got)
		}
	}
	out := FindingsToCSV([]SheetRow{{Identifier: "F-1", Title: "\n=1", Severity: "high", Status: "open"}})
	if !strings.Contains(out, "\"'\n=1\"") {
		t.Fatalf("leading newline formula not neutralised: %q", out)
	}
}

func TestFindingsToCSVLeadingCarriageReturn(t *testing.T) {
	// "neutralises a leading carriage return and still quotes it". The CSV
	// row split on \n keeps the \r inside the quoted cell.
	out := FindingsToCSV([]SheetRow{{Identifier: "F-1", Title: "\r=1", Severity: "high", Status: "open"}})
	if !strings.Contains(out, "\"'\r=1\"") {
		t.Fatalf("%q", out)
	}
}

func TestFindingsToCSVQuotesAfterNeutralising(t *testing.T) {
	if got := firstDataRow(func(r *SheetRow) { r.Title = `=a,"b"` }); !strings.Contains(got, `"'=a,""b"""`) {
		t.Fatal(got)
	}
	if got := firstDataRow(func(r *SheetRow) { r.Title = "Plain, text" }); !strings.Contains(got, `"Plain, text"`) {
		t.Fatal(got)
	}
}

func TestFindingsToCSVHeaderAndTrailingNewline(t *testing.T) {
	out := FindingsToCSV(nil)
	if out != "identifier,title,severity,status,clientOwner,dueAt,retestStatus,remediationStatus,affectedAssets\n" {
		t.Fatalf("%q", out)
	}
}

func TestFindingsToXLSXIsReadableZip(t *testing.T) {
	data := FindingsToXLSX([]SheetRow{{Identifier: "F-1", Title: "A & <B>", Severity: "high", Status: "published", RemediationStatus: "open"}})
	if string(data[:2]) != "PK" {
		t.Fatal("not a zip")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var sheet string
	for _, f := range zr.File {
		names = append(names, f.Name)
		if f.Name == "xl/worksheets/sheet1.xml" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			sheet = string(b)
		}
	}
	if strings.Join(names, ",") != "[Content_Types].xml,_rels/.rels,xl/workbook.xml,xl/_rels/workbook.xml.rels,xl/worksheets/sheet1.xml" {
		t.Fatal(names)
	}
	if !strings.Contains(sheet, `<c r="B2" t="inlineStr"><is><t>A &amp; &lt;B&gt;</t></is></c>`) || !strings.Contains(sheet, `<c r="H1"`) {
		t.Fatal(sheet)
	}
}

func TestFindingsToXLSXStripsInvalidXMLControlChars(t *testing.T) {
	data := FindingsToXLSX([]SheetRow{{
		Identifier:        "F-2",
		Title:             "Null\x00and\x0bbell\x07chars\x1f",
		Severity:          "medium",
		Status:            "published",
		ClientOwner:       "Owner\x0cName",
		RemediationStatus: "open",
	}})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		dec := xml.NewDecoder(bytes.NewReader(b))
		for {
			if _, err := dec.Token(); err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("invalid XML in %s: %v", f.Name, err)
			}
		}
		if f.Name == "xl/worksheets/sheet1.xml" && !strings.Contains(string(b), "Nullandbellchars") {
			t.Fatalf("expected stripped title in sheet XML, got %s", b)
		}
	}
}

func TestFindingsToXLSXNeutralisesFormulas(t *testing.T) {
	data := FindingsToXLSX([]SheetRow{{
		Identifier:        "F-3",
		Title:             "=HYPERLINK(\"http://evil.invalid\")",
		Severity:          "high",
		Status:            "published",
		ClientOwner:       "  +SUM(A1:A2)",
		RemediationStatus: "open",
	}})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name != "xl/worksheets/sheet1.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		sheet := string(b)
		if !strings.Contains(sheet, `&apos;=HYPERLINK(&quot;http://evil.invalid&quot;)`) {
			t.Fatalf("formula title not guarded in XLSX: %s", sheet)
		}
		if !strings.Contains(sheet, `&apos;  +SUM(A1:A2)`) {
			t.Fatalf("leading-space formula owner not guarded in XLSX: %s", sheet)
		}
	}
}

func TestParseJiraConfigRejectsControlCharsAndOversizedToken(t *testing.T) {
	if _, err := parseJiraConfig(`{"baseUrl":"https://acme.atlassian.net","email":"jira@example.com","apiToken":"bad-token\r\nX-Injected: 1","projectKey":"SEC"}`); err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("expected control char rejection, got %v", err)
	}
	if _, err := parseJiraConfig(`{"baseUrl":"https://acme.atlassian.net","email":"jira@example.com","apiToken":"bad\u0000token123","projectKey":"SEC"}`); err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("expected NUL rejection, got %v", err)
	}
	oversized := strings.Repeat("a", 4097)
	if _, err := parseJiraConfig(`{"baseUrl":"https://acme.atlassian.net","email":"jira@example.com","apiToken":"` + oversized + `","projectKey":"SEC"}`); err == nil || !strings.Contains(err.Error(), "<=4096") {
		t.Fatalf("expected oversized token rejection, got %v", err)
	}
}

func TestRedactJiraTextLongestFirst(t *testing.T) {
	got := redactJiraText("Host acme.internal and acme secret", map[string]any{"redactionTerms": "acme, acme.internal\nSECRET"})
	if got != "Host [REDACTED] and [REDACTED] [REDACTED]" {
		t.Fatalf("redactJiraText(string) = %q", got)
	}
	gotArr := redactJiraText("AlphaCorp portal", map[string]any{"redactionTerms": []any{"alphacorp"}})
	if gotArr != "[REDACTED] portal" {
		t.Fatalf("redactJiraText(array) = %q", gotArr)
	}
}

func TestColumnName(t *testing.T) {
	for i, want := range map[int]string{0: "A", 25: "Z", 26: "AA", 27: "AB", 701: "ZZ", 702: "AAA"} {
		if got := columnName(i); got != want {
			t.Fatalf("%d -> %s", i, got)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestBuildAnalytics(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	past := &db.Time{Time: now.Add(-time.Hour)}
	findings := []PortalFinding{
		{ID: "a", Severity: "high", Status: "published", DueAt: past},
		{ID: "b", Severity: "high", Status: "remediation_in_progress"},
		{ID: "c", Severity: "low", Status: "resolved", DueAt: past},
		{ID: "d", Severity: "critical", Status: "ready_for_retest"},
	}
	updates := []PortalRemediationUpdate{
		{FindingID: "a", Status: "remediated", CreatedAt: db.Time{Time: now.Add(-time.Minute)}},
		{FindingID: "a", Status: "in_progress", CreatedAt: db.Time{Time: now.Add(-2 * time.Minute)}},
		{FindingID: "b", Status: "in_progress", CreatedAt: db.Time{Time: now}},
	}
	attempts := []PortalRetestAttempt{{FindingID: "c", Outcome: ptr("fixed")}, {FindingID: "d"}}
	got := BuildAnalytics(findings, updates, attempts, now)
	b, _ := json.Marshal(got)
	want := `{"openBySeverity":{"high":2,"critical":1},"remediationStatusCounts":{"remediated":1,"in_progress":1,"resolved":1,"open":1},"retestOutcomeCounts":{"fixed":1},"overdueCount":1,"openCount":3}`
	if string(b) != want {
		t.Fatalf("\n got %s\nwant %s", b, want)
	}

	// Closed, resolved, and risk_accepted findings must not be counted as open
	// or in_progress even if they have no updates or an earlier open/in_progress update.
	closedFindings := []PortalFinding{
		{ID: "x", Severity: "medium", Status: "closed"},
		{ID: "y", Severity: "low", Status: "resolved"},
		{ID: "z", Severity: "high", Status: "risk_accepted"},
	}
	closedUpdates := []PortalRemediationUpdate{
		{FindingID: "x", Status: "in_progress", CreatedAt: db.Time{Time: now.Add(-time.Hour)}},
		{FindingID: "z", Status: "open", CreatedAt: db.Time{Time: now.Add(-30 * time.Minute)}},
	}
	gotClosed := BuildAnalytics(closedFindings, closedUpdates, nil, now)
	if gotClosed.OpenCount != 0 {
		t.Fatalf("closed OpenCount = %d, want 0", gotClosed.OpenCount)
	}
	cb, _ := json.Marshal(gotClosed.RemediationStatusCounts)
	if string(cb) != `{"closed":1,"resolved":1,"risk_accepted":1}` {
		t.Fatalf("closed RemediationStatusCounts = %s, want closed/resolved/risk_accepted", cb)
	}
}

func TestRetestTransitionPath(t *testing.T) {
	cases := []struct {
		from, to string
		want     string
		err      bool
	}{
		{"published", "retested", "ready_for_retest,retested", false},
		{"ready_for_retest", "resolved", "retested,resolved", false},
		{"retested", "risk_accepted", "remediation_in_progress,ready_for_retest,retested,risk_accepted", false},
		{"resolved", "resolved", "ready_for_retest,retested,resolved", false},
		{"remediation_in_progress", "retested", "ready_for_retest,retested", false},
		{"closed", "retested", "", true},
	}
	for _, c := range cases {
		path, err := RetestTransitionPath(c.from, c.to)
		if c.err {
			var e *apperr.Error
			if !errors.As(err, &e) || e.Status != 409 || e.Message != "Finding cannot transition from closed to ready_for_retest" {
				t.Fatalf("%s: %v", c.from, err)
			}
			continue
		}
		if err != nil || strings.Join(path, ",") != c.want {
			t.Fatalf("%s->%s = %v %v", c.from, c.to, path, err)
		}
	}
}

func TestParseMentionEmails(t *testing.T) {
	got := ParseMentionEmails("hi @Alice@Example.com and @bob@test.io, again @alice@example.com; not @bad@x")
	if strings.Join(got, ",") != "alice@example.com,bob@test.io" {
		t.Fatal(got)
	}
}

func TestZodUUID(t *testing.T) {
	for v, want := range map[string]bool{
		"0197f30f-122c-7000-8000-000000000004": true,
		"0197F30F-122C-7000-8000-000000000004": true,
		"00000000-0000-0000-0000-000000000000": true,
		"ffffffff-ffff-ffff-ffff-ffffffffffff": true,
		"00000000-0000-0000-0000-000000000001": false,
		"0197f30f-122c-9000-8000-000000000004": false,
		"0197f30f-122c-7000-c000-000000000004": false,
		"x":                                    false,
	} {
		if IsZodUUID(v) != want {
			t.Fatalf("%s", v)
		}
	}
}

func TestFormValidation(t *testing.T) {
	f := form{"body": "   ", "status": "bogus", "owner": "", "note": strings.Repeat("x", 5001), "list": []any{"a", "b"}}
	if _, err := f.text("body", 5000); err == nil {
		t.Fatal("blank body accepted")
	}
	if _, err := f.enum("status", RemediationStatuses); err == nil {
		t.Fatal("bad enum accepted")
	}
	if v, err := f.optionalText("owner", 200); err != nil || v != "" {
		t.Fatal(v, err)
	}
	if _, err := f.optionalText("note", 5000); err == nil {
		t.Fatal("over-long note accepted")
	}
	if v, ok := f.str("list"); !ok || v != "a" {
		t.Fatal(v)
	}
	if _, err := f.uuid("missing"); err == nil {
		t.Fatal("missing uuid accepted")
	}
	var e *apperr.Error
	_, err := form{"status": nil}.enum("status", []string{"a", "b"})
	if !errors.As(err, &e) || e.Status != 400 || e.Code != "validation_error" {
		t.Fatal(err)
	}
	if issues := e.Details.([]apperr.Issue); issues[0].Message != `Invalid option: expected one of "a"|"b"` {
		t.Fatal(issues)
	}
}

func TestParseDateTimeInTimeZone(t *testing.T) {
	got, err := ParseDateTimeInTimeZone("2026-08-01T11:00", "Australia/Sydney")
	if err != nil || !got.Equal(time.Date(2026, 8, 1, 1, 0, 0, 0, time.UTC)) {
		t.Fatal(got, err)
	}
	if _, err := ParseDateTimeInTimeZone("2026-10-04T02:30", "Australia/Sydney"); err == nil || err.Error() != "That local time does not exist in the selected time zone" {
		t.Fatal("DST gap accepted", err)
	}
	if _, err := ParseDateTimeInTimeZone("2026-08-01 11:00", "UTC"); err == nil || err.Error() != "Date and time must use YYYY-MM-DDTHH:mm" {
		t.Fatal(err)
	}
	if _, err := ParseDateTimeInTimeZone("2026-08-01T11:00", "Mars/Base"); err == nil || err.Error() != "Unsupported time zone" {
		t.Fatal(err)
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"  Northstar Customer Portal Assessment ": "northstar-customer-portal-assessment",
		"--Ünïcode!!":           "n-code",
		"!!!":                   "report",
		strings.Repeat("a", 90): strings.Repeat("a", 80),
	} {
		if got := SafeName(in); got != want {
			t.Fatalf("%q -> %q", in, got)
		}
	}
}

func TestCountsKeepInsertionOrder(t *testing.T) {
	c := newCounts()
	c.inc("zeta")
	c.inc("alpha")
	c.inc("zeta")
	b, _ := json.Marshal(c)
	if string(b) != `{"zeta":2,"alpha":1}` {
		t.Fatal(string(b))
	}
	b, _ = json.Marshal(newCounts())
	if string(b) != `{}` {
		t.Fatal(string(b))
	}
}

type fakeTimeoutNetErr struct{}

func (fakeTimeoutNetErr) Error() string   { return "i/o timeout" }
func (fakeTimeoutNetErr) Timeout() bool   { return true }
func (fakeTimeoutNetErr) Temporary() bool { return true }

var _ net.Error = fakeTimeoutNetErr{}

func TestPortalNotFoundNoStoreAndOutboundTimeout(t *testing.T) {
	rec := httptest.NewRecorder()
	writePortalNotFound(rec, "Report was not found")
	if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("status=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if err := outboundError(fakeTimeoutNetErr{}); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("net timeout error = %v", err)
	}
}

func TestCheckReplyVisibilityGuards(t *testing.T) {
	author := "user-1"
	internalRoot := CommentRecord{ID: "c1", Visibility: "internal", AuthorID: &author}
	privateRoot := CommentRecord{ID: "c2", Visibility: "private", AuthorID: &author}
	clientRoot := CommentRecord{ID: "c3", Visibility: "client", AuthorID: &author}

	if err := checkReplyVisibility(clientRoot, "user-2", "client"); err != nil {
		t.Fatalf("client reply to client root rejected: %v", err)
	}
	if err := checkReplyVisibility(internalRoot, "user-2", "client"); err == nil {
		t.Fatal("client reply to internal root must be rejected")
	}
	if err := checkReplyVisibility(privateRoot, "user-2", "client"); err == nil {
		t.Fatal("client reply to private root must be rejected")
	}
	if err := checkReplyVisibility(privateRoot, "user-2", "internal"); err == nil {
		t.Fatal("non-author reply to private root must be rejected")
	}
	if err := checkReplyVisibility(privateRoot, "user-1", "private"); err != nil {
		t.Fatalf("author reply to own private root rejected: %v", err)
	}
}

func TestPortalHandlersAuthenticateBeforeUUIDAndSetNoStore(t *testing.T) {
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
		{"export findings", http.MethodGet, "/api/portal/engagements/not-a-uuid/findings/export?format=bad", h.exportFindings},
		{"export report", http.MethodGet, "/api/portal/reports/not-a-uuid/export?format=bad", h.exportReport},
		{"preview report", http.MethodGet, "/api/portal/reports/not-a-uuid/preview", h.previewReport},
		{"grant access", http.MethodPost, "/api/app/portal/engagements/not-a-uuid/grant-access", h.grantAccess},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad"))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "not-a-uuid")
			rctx.URLParams.Add("versionId", "not-a-uuid")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 before UUID/format check, got %d: %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestSheetListsAffectedAssets(t *testing.T) {
	if got := firstDataRow(func(r *SheetRow) { r.AffectedAssets = []string{"a.test", "b, c"} }); !strings.HasSuffix(got, `,"a.test; b, c"`) {
		t.Fatal(got)
	}
	if got := firstDataRow(func(r *SheetRow) { r.AffectedAssets = []string{"=cmd()"} }); !strings.HasSuffix(got, ",'=cmd()") {
		t.Fatal(got)
	}
	// A spreadsheet cell holds at most 32,767 characters.
	names := make([]string, 2_000)
	for i := range names {
		names[i] = strings.Repeat("n", 100)
	}
	if got := assetCell(names); len(got) > 32_767 || !strings.HasSuffix(got, " more") {
		t.Fatal(len(got))
	}
}
