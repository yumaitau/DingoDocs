package reports

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"dingodocs/internal/apperr"
)

// Expected issues were captured from zod 4.6.7 (the repo's pinned
// version) running the TS schemas; only code/path/message are carried.

func issuesOf(t *testing.T, err error) []apperr.Issue {
	t.Helper()
	e, ok := apperr.As(err)
	if !ok || e.Status != 400 || e.Code != "validation_error" {
		t.Fatalf("not a validation error: %v", err)
	}
	return e.Details.([]apperr.Issue)
}

func issueKey(issues []apperr.Issue) string {
	var parts []string
	for _, i := range issues {
		b, _ := json.Marshal(i.Path)
		parts = append(parts, i.Code+"|"+string(b)+"|"+i.Message)
	}
	return strings.Join(parts, "\n")
}

func TestListQueryMatchesZod(t *testing.T) {
	cases := []struct {
		query string
		want  string // "" = ok
		page  int
	}{
		{"page=0", `too_small|["page"]|Too small: expected number to be >=1`, 0},
		{"page=abc", `invalid_type|["page"]|Invalid input: expected number, received NaN`, 0},
		{"page=1.5", `invalid_type|["page"]|Invalid input: expected int, received number`, 0},
		{"pageSize=101", `too_big|["pageSize"]|Too big: expected number to be <=100`, 0},
		{"pageSize=0", `too_small|["pageSize"]|Too small: expected number to be >=1`, 0},
		{"page=", `too_small|["page"]|Too small: expected number to be >=1`, 0},
		{"page=Infinity", `invalid_type|["page"]|Invalid input: expected number, received Infinity`, 0},
		{"page=9007199254740993", `too_big|["page"]|Too big: expected int to be <=9007199254740991`, 0},
		{"page=-0", `too_small|["page"]|Too small: expected number to be >=1`, 0},
		{"page=%20%092%0A", "", 2},
		{"page=1e1", "", 10},
		{"page=0x10", "", 16},
		{"page=0b11", "", 3},
		{"page=.5e1", "", 5},
		{"page=+5", "", 5},
		{"page=1&page=4", "", 4},
		{"engagementId=x", `invalid_format|["engagementId"]|Invalid UUID`, 0},
		{"status=nope", `invalid_value|["status"]|Invalid option: expected one of "draft"|"internal_review"|"changes_requested"|"qa_approved"|"client_review"|"approved"|"published"|"superseded"|"archived"`, 0},
		{"page=abc&pageSize=0&engagementId=x", "invalid_type|[\"page\"]|Invalid input: expected number, received NaN\ntoo_small|[\"pageSize\"]|Too small: expected number to be >=1\ninvalid_format|[\"engagementId\"]|Invalid UUID", 0},
	}
	for _, c := range cases {
		page, _, _, _, err := listQuery(httptest.NewRequest("GET", "/api/v1/reports?"+c.query, nil))
		if c.want == "" {
			if err != nil || page != c.page {
				t.Fatalf("%s: page=%d err=%v", c.query, page, err)
			}
			continue
		}
		if got := issueKey(issuesOf(t, err)); got != c.want {
			t.Fatalf("%s:\n got %s\nwant %s", c.query, got, c.want)
		}
	}
}

func TestCreateBodyMatchesZod(t *testing.T) {
	const u = "00000000-0000-4000-8000-000000000000"
	cases := []struct {
		body string
		want string
	}{
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":"` + strings.Repeat("x", 241) + `"}`, `too_big|["title"]|Too big: expected string to have <=240 characters`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":"a"}`, `too_small|["title"]|Too small: expected string to have >=2 characters`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `"}`, `invalid_type|["title"]|Invalid input: expected string, received undefined`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":5}`, `invalid_type|["title"]|Invalid input: expected string, received number`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":"ab","kind":" "}`, `too_small|["kind"]|Too small: expected string to have >=1 characters`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":"ab","kind":"` + strings.Repeat("k", 81) + `"}`, `too_big|["kind"]|Too big: expected string to have <=80 characters`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":"ab","kind":null}`, `invalid_type|["kind"]|Invalid input: expected string, received null`},
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":[]}`, "invalid_type|[\"title\"]|Invalid input: expected string, received array\ntoo_small|[\"title\"]|Too small: expected array to have >=2 items"},
		// zod 4.6.7 counts code points: one emoji is 1 character.
		{`{"engagementId":"` + u + `","templateId":"` + u + `","title":"😀"}`, `too_small|["title"]|Too small: expected string to have >=2 characters`},
		{`{}`, "invalid_type|[\"engagementId\"]|Invalid input: expected string, received undefined\ninvalid_type|[\"title\"]|Invalid input: expected string, received undefined\ninvalid_type|[\"templateId\"]|Invalid input: expected string, received undefined"},
		{`{"engagementId":5,"title":null,"templateId":"x"}`, "invalid_type|[\"engagementId\"]|Invalid input: expected string, received number\ninvalid_type|[\"title\"]|Invalid input: expected string, received null\ninvalid_format|[\"templateId\"]|Invalid UUID"},
	}
	for _, c := range cases {
		var raw map[string]json.RawMessage
		if err := json.NewDecoder(bytes.NewReader([]byte(c.body))).Decode(&raw); err != nil {
			t.Fatal(err)
		}
		var issues []apperr.Issue
		_, bad := zodUUIDField(raw, "engagementId")
		issues = append(issues, bad...)
		_, _, bad = zodString(raw, "title", 2, 240, false)
		issues = append(issues, bad...)
		_, bad = zodUUIDField(raw, "templateId")
		issues = append(issues, bad...)
		_, _, bad = zodString(raw, "kind", 1, 80, true)
		issues = append(issues, bad...)
		if got := issueKey(issues); got != c.want {
			t.Fatalf("%s:\n got %s\nwant %s", c.body, got, c.want)
		}
	}
	// Two astral characters reach the minimum (TS .length would be 4, zod
	// counts 2) and 240 emoji fit the maximum.
	raw := map[string]json.RawMessage{"title": json.RawMessage(`"😀😀"`)}
	if _, _, bad := zodString(raw, "title", 2, 240, false); bad != nil {
		t.Fatalf("two emoji rejected: %v", bad)
	}
	raw["title"] = json.RawMessage(`"` + strings.Repeat("😀", 240) + `"`)
	if _, _, bad := zodString(raw, "title", 2, 240, false); bad != nil {
		t.Fatalf("240 emoji rejected: %v", bad)
	}
}

func TestZodUUIDPatternIsStrict(t *testing.T) {
	// db.IsUUID accepts any hex; zod 4 requires version 1-8 and variant 8-b.
	for _, v := range []string{"12345678-1234-0234-8234-123456789012", "12345678-1234-4234-7234-123456789012"} {
		if zodUUIDPattern.MatchString(v) {
			t.Fatalf("accepted %s", v)
		}
	}
	for _, v := range []string{"00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff", "0197f30f-122c-7000-8000-000000000001"} {
		if !zodUUIDPattern.MatchString(v) {
			t.Fatalf("rejected %s", v)
		}
	}
}

// TS: zod failures from sectionSchema/examSchema were ZodErrors whose
// message is a JSON array, so the editor showed its fallback text; plain
// Errors (duplicate ids, colours) kept their message.
func TestLayoutErrorsKeepTSErrorKinds(t *testing.T) {
	validation := []TemplateDefinition{}
	img := BlankTemplate()
	img.Sections = []SectionDefinition{{ID: "one", Type: "image", Options: map[string]any{"imageDataUri": "https://internal"}}}
	validation = append(validation, img)
	unknown := BlankTemplate()
	unknown.Sections = []SectionDefinition{{ID: "one", Type: "script"}}
	validation = append(validation, unknown)
	exam := OSAIReportTemplate()
	exam.Exam.CandidateEmail = "not-an-email"
	validation = append(validation, exam)
	empty := BlankTemplate()
	empty.Sections = []SectionDefinition{}
	validation = append(validation, empty)
	for _, def := range validation {
		_, err := ValidateTemplate(mustJSON(def))
		e, ok := apperr.As(err)
		if !ok || e.Status != 400 || e.Message != "Request validation failed" {
			t.Fatalf("expected a ZodError-equivalent, got %v", err)
		}
	}
	issues := issuesOf(t, func() error { _, err := ValidateTemplate(mustJSON(img)); return err }())
	if issueKey(issues) != `custom|[0,"options","imageDataUri"]|Screenshots must be PNG or JPEG images under 8 MB` {
		t.Fatalf("image issue %s", issueKey(issues))
	}
	if _, err := ValidateTemplate([]byte(`{"sections": 5}`)); err == nil {
		t.Fatal("wrong shape accepted")
	} else if e, _ := apperr.As(err); e.Status != 400 {
		t.Fatalf("wrong shape %v", err)
	}

	domain := []TemplateDefinition{}
	dup := BlankTemplate()
	dup.Sections = []SectionDefinition{{ID: "same", Type: "prose"}, {ID: "same", Type: "prose"}}
	domain = append(domain, dup)
	colour := BlankTemplate()
	colour.Branding.PrimaryColour = "red"
	domain = append(domain, colour)
	for _, def := range domain {
		_, err := ValidateTemplate(mustJSON(def))
		e, ok := apperr.As(err)
		if !ok || e.Status != 500 || e.Message == "" {
			t.Fatalf("expected a plain Error, got %v", err)
		}
	}
	// JSON.parse SyntaxError: shown verbatim in TS (V8 wording differs).
	_, err := ValidateTemplate([]byte(`{x`))
	if e, ok := apperr.As(err); !ok || e.Status != 500 || e.Message != "Report layout is not valid JSON" {
		t.Fatalf("syntax %v", err)
	}
}

func TestWriteBareErrorAndRedirectURLSafety(t *testing.T) {
	rec := httptest.NewRecorder()
	writeBareError(rec, 404, "Report was not found")
	if rec.Code != 404 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("writeBareError = %d Cache-Control=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	okRec := httptest.NewRecorder()
	writeOK(okRec, "/reports", nil)
	if okRec.Code != 200 || okRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("writeOK = %d Cache-Control=%q", okRec.Code, okRec.Header().Get("Cache-Control"))
	}

	for _, good := range []string{"https://storage.example/report.pdf?sig=1", "http://127.0.0.1:9000/bucket/report.pdf"} {
		if !isSafeRedirectURL(good) {
			t.Fatalf("expected safe redirect URL: %q", good)
		}
	}
	for _, bad := range []string{"", "javascript:alert(1)", "file:///etc/passwd", "//evil.example/a", "https://storage.example/a\r\nX-Injected: 1", "https:///no-host"} {
		if isSafeRedirectURL(bad) {
			t.Fatalf("expected unsafe redirect URL to be rejected: %q", bad)
		}
	}
}
