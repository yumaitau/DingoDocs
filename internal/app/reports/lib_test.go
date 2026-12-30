package reports

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/storage"
)

// Ports of src/lib/reports/*.test.ts, report-client-view.test.ts and
// report-diff.test.ts.

func TestBrandingLogos(t *testing.T) {
	png := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
	if got := SafeLogoDataURI(&png); got == nil || *got != png {
		t.Fatal("png rejected")
	}
	jpeg := "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q=="
	if got := SafeLogoDataURI(&jpeg); got == nil || *got != jpeg {
		t.Fatal("jpeg rejected")
	}
	if b := LogoBytes(&png); !bytes.Equal(b[:8], []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}) {
		t.Fatal("png bytes")
	}
	for _, bad := range []string{
		"https://evil.example/logo.png",
		"data:image/svg+xml;base64,PHN2Zz4=",
		"data:image/png;base64,PHNjcmlwdD4=",
		"data:image/jpeg;base64,iVBORw0KGgoAAAANSUhEUg==",
		"data:image/png;base64,/9j/4AAQSkZJRg==",
	} {
		if SafeLogoDataURI(&bad) != nil {
			t.Fatalf("accepted %s", bad)
		}
		if SafeReportImage(bad) != "" {
			t.Fatalf("SafeReportImage accepted %s", bad)
		}
	}
}

func TestDisclosureStarters(t *testing.T) {
	for name, tpl := range map[string]TemplateDefinition{"cve": CVEAdvisoryTemplate(), "poc": PoCExploitTemplate()} {
		if _, err := ParseReportSections(tpl.Sections); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		types := map[string]bool{}
		for _, s := range tpl.Sections {
			types[s.Type] = true
		}
		if types["findings"] || types["recommendations"] || !types["cover"] || !types["code"] || !types["image"] {
			t.Fatalf("%s types %v", name, types)
		}
		if len(tpl.Sections) != 13 {
			t.Fatalf("%s has %d sections, the e2e expects 13", name, len(tpl.Sections))
		}
	}
	titles := map[string]bool{}
	for _, s := range CVEAdvisoryTemplate().Sections {
		titles[deref(s.Title)] = true
	}
	for _, want := range []string{"Identifiers and severity", "Affected products and versions", "Disclosure timeline", "Credits", "References"} {
		if !titles[want] {
			t.Fatalf("missing %s", want)
		}
	}
}

func TestOSAILayout(t *testing.T) {
	tpl := OSAIReportTemplate()
	sections, err := ParseReportSections(tpl.Sections)
	if err != nil || len(sections) != 46 {
		t.Fatalf("%v %d", err, len(sections))
	}
	ids := map[string]bool{}
	for _, s := range tpl.Sections {
		ids[s.ID] = true
	}
	for _, id := range []string{"chain-1-host-3", "chain-2-host-3", "domain-controller", "standalone", "appendix"} {
		if !ids[id] {
			t.Fatalf("missing %s", id)
		}
	}
	if issues := OSAIReadiness(tpl.Sections, ""); len(issues) != 3 {
		t.Fatalf("issues %v", issues)
	}
	// The e2e asserts this exact sentence after OSID entry.
	issues := OSAIReadiness(tpl.Sections, "OS-123456")
	found := false
	for _, i := range issues {
		found = found || i == "8 screenshot blocks need evidence images."
	}
	if !found {
		t.Fatalf("issues %v", issues)
	}
}

func TestOSAIFileStem(t *testing.T) {
	if got, _ := OSAIFileStem(" os-123456 "); got != "OSAI-OS-123456-Exam-Report" {
		t.Fatal(got)
	}
	for _, v := range []string{"../123", "OS-12345\r\nattachment", "OS-XXXXX"} {
		if _, err := OSAIFileStem(v); err == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}

func TestLayoutSafety(t *testing.T) {
	for _, uri := range []string{"https://internal/image.png", "data:image/svg+xml;base64,PHN2Zz4=", "javascript:alert(1)", "data:image/png;base64,iVBORw0KGgo" + strings.Repeat("A", 9_000_000)} {
		if SafeReportImage(uri) != "" {
			t.Fatal("unsafe image accepted")
		}
	}
	bad := [][]SectionDefinition{
		{{ID: "one", Type: "script"}},
		{{ID: "one", Type: "image", Options: map[string]any{"imageDataUri": "https://internal"}}},
		{{ID: "same", Type: "prose"}, {ID: "same", Type: "prose"}},
	}
	for _, s := range bad {
		if _, err := ParseReportSections(s); err == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
}

func TestProfessionalTemplate(t *testing.T) {
	tpl := ProfessionalPentestTemplate()
	types := map[string]bool{}
	ids := map[string]bool{}
	for _, s := range tpl.Sections {
		types[s.Type] = true
		if ids[s.ID] {
			t.Fatal("duplicate id")
		}
		ids[s.ID] = true
	}
	for _, want := range []string{"cover", "document_control", "confidentiality", "table_of_contents", "executive_summary", "severity_ratings", "scope", "methodology", "findings", "recommendations", "glossary", "contacts"} {
		if !types[want] {
			t.Fatalf("missing %s", want)
		}
	}
	if !strings.Contains(tpl.ReusableContent["methodology"], "Rules of Engagement") || tpl.Branding.WhiteLabel == nil || !*tpl.Branding.WhiteLabel {
		t.Fatal("methodology/whiteLabel")
	}
	if n := len(BlankTemplate().Sections); n != 1 {
		t.Fatal(n)
	}

	// Red team, purple team, and Essential Eight / ISM starter templates all pass
	// section validation, have unique IDs, and contain zero em dashes.
	starters := Starters()
	for _, key := range []string{"red-team", "purple-team", "essential-eight"} {
		tpl, ok := starters[key]
		if !ok {
			t.Fatalf("missing starter %q", key)
		}
		if _, err := ParseReportSections(tpl.Sections); err != nil {
			t.Fatalf("starter %q invalid sections: %v", key, err)
		}
		raw, _ := json.Marshal(tpl)
		if strings.Contains(string(raw), "—") {
			t.Fatalf("starter %q contains em dash", key)
		}
	}

	// Compliance structured section aggregates ComplianceTags and Mappings, orders
	// by highest severity, and filters out withheld findings in client portal mode.
	m := &DocumentModel{
		Title:          "Assurance Test",
		Classification: "OFFICIAL: Sensitive",
		Sections: []ModelSection{
			{Definition: sec("compliance", "compliance", "ASD ISM and Essential Eight control mapping")},
		},
		Findings: []FindingModel{
			{
				Identifier:     "F-001",
				Title:          "Unrestricted PowerShell",
				Severity:       "high",
				ComplianceTags: []string{"Essential Eight ML1", "ASD ISM"},
				Mappings:       []json.RawMessage{json.RawMessage(`{"framework":"ASD ISM","reference":"ISM-1621","title":"Restrict PowerShell"}`)},
			},
			{
				Identifier:     "F-002",
				Title:          "Missing MFA on VPN",
				Severity:       "critical",
				ComplianceTags: []string{"Essential Eight ML2", "ASD ISM"},
			},
		},
	}
	html := RenderHTML(m)
	for _, want := range []string{"ASD ISM: ISM-1621", "Essential Eight ML1", "Essential Eight ML2", "F-001, F-002"} {
		if !strings.Contains(html, want) {
			t.Fatalf("compliance section HTML missing %q", want)
		}
	}
	filtered := FilterClientReportModel(m, map[string]bool{"F-001": true}, map[string]bool{})
	filteredHTML := RenderHTML(filtered)
	if strings.Contains(filteredHTML, "F-002") || strings.Contains(filteredHTML, "Essential Eight ML2") {
		t.Fatalf("client-filtered compliance table leaked withheld finding F-002")
	}
}

func TestRedaction(t *testing.T) {
	cases := []struct{ in, term, want string }{
		{"Host ACME-DC01 leaked secrets", "ACME-DC01", "Host [REDACTED] leaked secrets"},
		{"acme-dc01 and ACME-DC01", "acme-dc01", "[REDACTED] and [REDACTED]"},
		{"classified classification", "class", "classified classification"},
		{"Observed on ALPHA-HOST", "ALPHA-HOST", "Observed on [REDACTED]"},
		{"café ACME-DC01 café", "ACME-DC01", "café [REDACTED] café"},
		{"§ACME-DC01§", "ACME-DC01", "§[REDACTED]§"},
		{"prefix\xffACME-DC01\xffsuffix", "ACME-DC01", "prefix\xff[REDACTED]\xffsuffix"},
	}
	for _, c := range cases {
		if got := RedactReportText(c.in, []string{c.term}); got != c.want {
			t.Fatalf("%q -> %q", c.in, got)
		}
	}
	// Large report with many matches must complete in linear time.
	large := strings.Repeat("Host ACME-DC01 and acme-dc01x in log.\n", 4000)
	redacted := RedactReportText(large, []string{"ACME-DC01"})
	if strings.Count(redacted, "[REDACTED]") != 4000 || strings.Count(redacted, "acme-dc01x") != 4000 {
		t.Fatalf("unexpected redaction counts on large input")
	}
	if got := ParseRedactionTerms(" alpha, beta , ,gamma "); !reflect.DeepEqual(got, []string{"alpha", "beta", "gamma"}) {
		t.Fatal(got)
	}
	if got := ParseRedactionTerms("alpha\nbeta\r\ngamma, delta"); !reflect.DeepEqual(got, []string{"alpha", "beta", "gamma", "delta"}) {
		t.Fatalf("newline-separated ParseRedactionTerms = %v", got)
	}
	// applyClientPreferences must merge template and client redaction terms rather than letting template terms drop client terms.
	def := TemplateDefinition{Variables: map[string]string{"redactionTerms": "TEMPLATE-SECRET"}}
	applyClientPreferences(&def, map[string]any{"redactionTerms": "CLIENT-SECRET\nSECOND-SECRET"})
	if got := ParseRedactionTerms(def.Variables["redactionTerms"]); !reflect.DeepEqual(got, []string{"TEMPLATE-SECRET", "CLIENT-SECRET", "SECOND-SECRET"}) {
		t.Fatalf("merged redactionTerms = %v", got)
	}
	// Longer overlapping phrases must be redacted before shorter prefixes so
	// partial remainders cannot leak.
	if got := RedactReportText("Exploited SQL injection in admin billing today.", []string{"SQL injection", "SQL injection in admin billing"}); got != "Exploited [REDACTED] today." {
		t.Fatalf("overlapping redaction leaked remainder: %q", got)
	}
}

func TestFallbackLocalStoreRejectsDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := newLocalStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(context.Background(), "subdir"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist for directory Get, got %v", err)
	}
	exists, err := store.Exists(context.Background(), "subdir")
	if err != nil || exists {
		t.Fatalf("expected Exists=false for directory, got exists=%v err=%v", exists, err)
	}
}

func clientModel() *DocumentModel {
	cond := sec("findings", "findings", "Detailed findings")
	cond.Condition = &ReportCondition{Field: "hasFindings", Operator: "truthy"}
	return &DocumentModel{
		ReportID: "r", ReportVersionID: "v", Version: 1, Title: "Portal assessment",
		Theme:    Theme{PrimaryColour: "#174b6b", AccentColour: "#d59b2d", BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11, ShowPageNumbers: true},
		Sections: []ModelSection{{Definition: cond}},
		Findings: []FindingModel{
			{Identifier: "DRAFT-001", Title: "Unpublished issue", Severity: "critical", Status: "draft", Remediation: ptr("Do not show this draft remediation.")},
			{Identifier: "PUB-001", Title: "Published issue", Severity: "high", Status: "published", Remediation: ptr("Patch the published issue.")},
			{Identifier: "LOW-001", Title: "Published note", Severity: "low", Status: "published"},
		},
		Evidence: []EvidenceRow{
			{"restricted.png", "image/png", "restricted", strings.Repeat("a", 64)},
			{"internal.txt", "text/plain", "internal", strings.Repeat("c", 64)},
			{"removed.png", "image/png", "client_visible", strings.Repeat("b", 64)},
			{"proof.png", "image/png", "client_visible", strings.Repeat("a", 64)},
		},
		SeverityCounts:  Counts{{"critical", 9}, {"high", 9}, {"medium", 9}, {"low", 9}, {"informational", 9}},
		Recommendations: []Recommendation{{"DRAFT-001", "Unpublished issue", "critical", "Do not show this draft remediation."}},
	}
}

func TestFilterClientReportModel(t *testing.T) {
	src := clientModel()
	res := FilterClientReportModel(src, map[string]bool{"PUB-001": true, "LOW-001": true}, map[string]bool{strings.Repeat("a", 64): true, strings.Repeat("c", 64): true})
	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.Identifier)
	}
	if !reflect.DeepEqual(ids, []string{"PUB-001", "LOW-001"}) || len(src.Findings) != 3 {
		t.Fatal(ids)
	}
	if !reflect.DeepEqual(res.Sections, src.Sections) {
		t.Fatal("sections changed")
	}
	if len(res.Evidence) != 1 || res.Evidence[0].Filename != "proof.png" {
		t.Fatal(res.Evidence)
	}
	want := Counts{{"critical", 0}, {"high", 1}, {"medium", 0}, {"low", 1}, {"informational", 0}}
	if !reflect.DeepEqual(res.SeverityCounts, want) {
		t.Fatal(res.SeverityCounts)
	}
	if !reflect.DeepEqual(res.Recommendations, []Recommendation{{"PUB-001", "Published issue", "high", "Patch the published issue."}}) {
		t.Fatal(res.Recommendations)
	}

	// Already-issued reports must preserve stored recommendations for allowed
	// resolved/closed findings so clients do not see issued copies silently change.
	issued := clientModel()
	issued.Findings = append(issued.Findings, FindingModel{
		Identifier: "RES-001", Title: "Historical resolved issue", Severity: "medium", Status: "resolved", Remediation: ptr("Historical advice."),
	})
	issued.Recommendations = []Recommendation{
		{"DRAFT-001", "Unpublished issue", "critical", "Do not show this draft remediation."},
		{"RES-001", "Historical resolved issue", "medium", "Historical advice."},
	}
	issuedFiltered := FilterClientReportModel(issued, map[string]bool{"RES-001": true}, map[string]bool{})
	if !reflect.DeepEqual(issuedFiltered.Recommendations, []Recommendation{{"RES-001", "Historical resolved issue", "medium", "Historical advice."}}) {
		t.Fatalf("issued report dropped historical recommendation: %+v", issuedFiltered.Recommendations)
	}

	// Withheld finding identifiers and titles must also be redacted from
	// section titles and the generated Table of Contents.
	withTitled := clientModel()
	withTitled.Sections = append(withTitled.Sections,
		ModelSection{Definition: sec("toc", "table_of_contents", "Contents")},
		ModelSection{
			Definition: sec("notes", "prose", "Deep dive on DRAFT-001: Unpublished issue"),
			Content:    ptr("Summary referencing DRAFT-001 and PUB-001."),
		},
	)
	filtered := FilterClientReportModel(withTitled, map[string]bool{"PUB-001": true}, map[string]bool{})
	html := RenderHTML(filtered)
	md := RenderMarkdown(filtered)
	for _, out := range []string{html, md} {
		if strings.Contains(out, "DRAFT-001") || strings.Contains(out, "Unpublished issue") {
			t.Fatalf("withheld finding leaked into client view:\n%s", out)
		}
		if !strings.Contains(out, "Deep dive on [REDACTED]: [REDACTED]") || !strings.Contains(out, "PUB-001") {
			t.Fatalf("expected redacted heading and visible finding in client view:\n%s", out)
		}
	}
}

func TestDiffReportVersions(t *testing.T) {
	base := func() *DocumentModel {
		return &DocumentModel{
			Sections: []ModelSection{
				{Definition: sec("summary", "executive_summary", "Summary"), Content: ptr("One finding.")},
				{Definition: sec("findings", "findings", "Findings")},
			},
			Findings: []FindingModel{{Identifier: "WEB-001", Title: "Broken auth", Severity: "high", Status: "published", Remediation: ptr("Fix it")}},
		}
	}
	left, right := base(), base()
	right.Findings = []FindingModel{
		{Identifier: "WEB-001", Title: "Broken auth", Severity: "critical", Status: "published", Remediation: ptr("Fix it now")},
		{Identifier: "WEB-002", Title: "XSS", Severity: "medium", Status: "published"},
	}
	right.Sections[0].Content = ptr("Two findings.")
	left.Findings = append(left.Findings, FindingModel{Identifier: "NET-001", Title: "Open port", Severity: "low", Status: "published"})
	d := DiffReportVersions(left, right)
	if !reflect.DeepEqual(d.Added, []string{"WEB-002"}) || !reflect.DeepEqual(d.Removed, []string{"NET-001"}) || !reflect.DeepEqual(d.Changed, []string{"WEB-001"}) {
		t.Fatalf("%+v", d)
	}
	if !reflect.DeepEqual(d.ChangedSections, []string{"Summary"}) {
		t.Fatal(d.ChangedSections)
	}
	// A section with an empty title pointer falls back to its humanised type instead of emitting "".
	left2 := &DocumentModel{Sections: []ModelSection{{Definition: SectionDefinition{ID: "cover", Type: "cover", Title: ptr("")}, Content: ptr("a")}}}
	right2 := &DocumentModel{Sections: []ModelSection{{Definition: SectionDefinition{ID: "cover", Type: "cover", Title: ptr("")}, Content: ptr("b")}}}
	if d2 := DiffReportVersions(left2, right2); !reflect.DeepEqual(d2.ChangedSections, []string{"cover"}) {
		t.Fatalf("empty title diff sections = %v, want [cover]", d2.ChangedSections)
	}

	// Replacing a screenshot in options.imageDataUri, changing condition, reordering sections,
	// or editing document metadata/scope/evidence/exam must all register as changes.
	imgBase := func() *DocumentModel {
		return &DocumentModel{
			Title:          "Q4 Report",
			Classification: "CONFIDENTIAL",
			Sections: []ModelSection{
				{Definition: SectionDefinition{ID: "s1", Type: "image", Title: ptr("Proof"), Options: map[string]any{"imageDataUri": "data:image/png;base64,AAA"}}},
				{Definition: SectionDefinition{ID: "s2", Type: "prose", Title: ptr("Notes"), Condition: &ReportCondition{Field: "hasCritical", Operator: "truthy"}}, Content: ptr("Text")},
			},
			Scope:    []ScopeRow{{Name: "Web", Value: "app.example", Status: "in_scope"}},
			Evidence: []EvidenceRow{{Filename: "proof.png"}},
			Exam:     &ReportExam{OSID: "OS-12345"},
		}
	}
	imgRight := imgBase()
	imgRight.Sections[0].Definition.Options = map[string]any{"imageDataUri": "data:image/png;base64,BBB"}
	if dImg := DiffReportVersions(imgBase(), imgRight); !reflect.DeepEqual(dImg.ChangedSections, []string{"Proof"}) {
		t.Fatalf("screenshot replacement diff = %v, want [Proof]", dImg.ChangedSections)
	}

	condRight := imgBase()
	condRight.Sections[1].Definition.Condition = &ReportCondition{Field: "hasHigh", Operator: "truthy"}
	if dCond := DiffReportVersions(imgBase(), condRight); !reflect.DeepEqual(dCond.ChangedSections, []string{"Notes"}) {
		t.Fatalf("condition edit diff = %v, want [Notes]", dCond.ChangedSections)
	}

	orderRight := imgBase()
	orderRight.Sections[0], orderRight.Sections[1] = orderRight.Sections[1], orderRight.Sections[0]
	if dOrd := DiffReportVersions(imgBase(), orderRight); !reflect.DeepEqual(dOrd.ChangedSections, []string{"Section order"}) {
		t.Fatalf("section reorder diff = %v, want [Section order]", dOrd.ChangedSections)
	}

	metaRight := imgBase()
	metaRight.Title = "Q4 Final Report"
	metaRight.Scope = append(metaRight.Scope, ScopeRow{Name: "API", Value: "api.example", Status: "in_scope"})
	metaRight.Evidence = append(metaRight.Evidence, EvidenceRow{Filename: "extra.txt"})
	metaRight.Exam = &ReportExam{OSID: "OS-99999"}
	if dMeta := DiffReportVersions(imgBase(), metaRight); !reflect.DeepEqual(dMeta.ChangedSections, []string{"Report details", "Scope and assets", "Evidence register", "Exam details"}) {
		t.Fatalf("document-level diff = %v", dMeta.ChangedSections)
	}
}

func TestTransitionPermission(t *testing.T) {
	for status, want := range map[string]string{"published": "report:publish", "archived": "report:publish", "qa_approved": "finding:approve", "internal_review": "finding:create", "draft": "finding:create"} {
		if got := string(TransitionPermission(status)); got != want {
			t.Fatalf("%s -> %s", status, got)
		}
	}
}

func TestCountsPreserveOrder(t *testing.T) {
	var c Counts
	if err := c.UnmarshalJSON([]byte(`{"high":1,"critical":2}`)); err != nil {
		t.Fatal(err)
	}
	b, _ := c.MarshalJSON()
	if string(b) != `{"high":1,"critical":2}` {
		t.Fatal(string(b))
	}
}

func TestReportsHandlersAuthenticateBeforeUUIDAndSetNoStore(t *testing.T) {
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
		{"v1 transition", http.MethodPost, "/api/v1/reports/not-a-uuid/transition", h.transition},
		{"v1 export", http.MethodPost, "/api/v1/reports/not-a-uuid/export", h.export},
		{"v1 preview", http.MethodGet, "/api/v1/reports/not-a-uuid/preview", h.preview},
		{"v1 download", http.MethodPost, "/api/v1/reports/not-a-uuid/exports/invalid", h.download},
		{"app revise template", http.MethodPost, "/api/app/reports/templates/not-a-uuid/revise", h.reviseTemplateAction},
		{"app create revision", http.MethodPost, "/api/app/reports/reports/not-a-uuid/create-revision", h.createRevisionAction},
		{"app edit page data", http.MethodGet, "/api/app/reports/reports/not-a-uuid/edit", h.editPageData},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad"))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "not-a-uuid")
			rctx.URLParams.Add("format", "invalid")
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

func TestHandleJobForOrgValidatesPayloadAndOrganisation(t *testing.T) {
	svc := &Service{}
	if err := svc.HandleJobForOrg(context.Background(), "not-a-uuid", map[string]any{
		"reportVersionId": "00000000-0000-4000-8000-000000000001",
		"formats":         []any{"pdf"},
	}); err == nil {
		t.Fatal("non-UUID organisationID must be rejected")
	}
	if err := svc.HandleJobForOrg(context.Background(), "00000000-0000-4000-8000-000000000002", map[string]any{
		"reportVersionId": "00000000-0000-4000-8000-000000000001",
		"formats":         []any{"exe"},
	}); err == nil {
		t.Fatal("invalid report format must be rejected")
	}
	if err := svc.GenerateJobForOrg(context.Background(), "00000000-0000-4000-8000-000000000002", "not-a-uuid", []string{"pdf"}); err != nil {
		t.Fatalf("non-UUID reportVersionId should no-op cleanly, got %v", err)
	}
}

type oversizedReader struct {
	remaining int
	read      int
}

func (o *oversizedReader) Read(p []byte) (int, error) {
	if o.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > o.remaining {
		n = o.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 'r'
	}
	o.remaining -= n
	o.read += n
	return n, nil
}

func TestLocalStoreRejectsSymlinksAndCapsOversizedUploads(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.pdf")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	store, err := newLocalStore(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := store.Get(ctx, "escape/secret.pdf"); err == nil {
		t.Fatal("Get through symlinked directory must fail")
	}
	if _, err := store.Put(ctx, storage.PutInput{
		Key:          "escape/injected.pdf",
		Body:         bytes.NewReader([]byte("x")),
		MediaType:    "application/pdf",
		ExpectedSize: 1,
	}); err == nil {
		t.Fatal("Put through symlinked directory must fail")
	}
	if err := store.Delete(ctx, "escape/secret.pdf"); err == nil {
		t.Fatal("Delete through symlinked directory must fail")
	}
	if exists, err := store.Exists(ctx, "escape/secret.pdf"); err != nil || exists {
		t.Fatalf("Exists through symlink = (%v, %v), want (false, nil)", exists, err)
	}

	r := &oversizedReader{remaining: 1 << 20}
	if _, err := store.Put(ctx, storage.PutInput{
		Key:          "org/oversized.pdf",
		Body:         r,
		MediaType:    "application/pdf",
		ExpectedSize: 16,
	}); err == nil {
		t.Fatal("oversized stream must fail")
	}
	if r.read > 64 {
		t.Fatalf("oversized stream read %d bytes, expected bounded read", r.read)
	}
}

func TestTablesPadShortRowsToHeaderWidth(t *testing.T) {
	headers := []string{"Col A", "Col B", "Col C"}
	rows := [][]string{{"only-one"}}
	html := htmlTable(headers, rows)
	if strings.Count(html, "<td>") != 3 {
		t.Fatalf("htmlTable did not pad short row: %s", html)
	}
	md := markdownTable(headers, rows)
	if len(md) < 3 || md[2] != "| only-one |  |  |" {
		t.Fatalf("markdownTable did not pad short row: %#v", md)
	}
}

func TestIsSafeRedirectURL(t *testing.T) {
	for _, good := range []string{
		"https://s3.ap-southeast-2.amazonaws.com/bucket/report.pdf?X-Amz-Signature=abc",
		"http://minio.internal:9000/bucket/report.pdf",
	} {
		if !isSafeRedirectURL(good) {
			t.Fatalf("expected safe redirect URL %q", good)
		}
	}
	for _, bad := range []string{
		"",
		"javascript:alert(1)",
		"https://",
		"https://user:pass@storage.example/report.pdf",
		"https://storage.example/report.pdf\r\nX-Injected: 1",
		"https://storage.example/report.pdf\x00",
		"https://storage.example/report.pdf\x7f",
	} {
		if isSafeRedirectURL(bad) {
			t.Fatalf("accepted unsafe redirect URL %q", bad)
		}
	}
}

func TestPermittedNextStatuses(t *testing.T) {
	for _, tc := range []struct {
		from string
		role authz.Role
		want []string
	}{
		{"draft", authz.Consultant, []string{"internal_review"}},
		{"internal_review", authz.Consultant, []string{}},
		{"internal_review", authz.OrganisationOwner, []string{"changes_requested", "qa_approved"}},
		{"published", authz.OrganisationOwner, []string{"superseded", "archived"}},
		{"published", authz.Consultant, []string{}},
		{"archived", authz.OrganisationOwner, []string{}},
		{"unknown", authz.OrganisationOwner, []string{}},
	} {
		if got := permittedNextStatuses(tc.from, []authz.Role{tc.role}); !slices.Equal(got, tc.want) {
			t.Errorf("%s from %s: %v, want %v", tc.role, tc.from, got, tc.want)
		}
	}
	if got := permittedNextStatuses("draft", nil); got == nil || len(got) != 0 {
		t.Errorf("no roles: %#v, want an empty list", got)
	}
}

func TestPermittedNextStatusesForActor(t *testing.T) {
	author := "user-author"
	qa := "user-qa"
	owner := []authz.Role{authz.OrganisationOwner}

	// Author cannot QA-approve their own version.
	moves, notes := permittedNextStatusesForActor("internal_review", owner, author, &VersionRow{CreatedBy: &author})
	if !slices.Equal(moves, []string{"changes_requested"}) {
		t.Fatalf("author internal_review moves = %v, want [changes_requested]", moves)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "QA approval") {
		t.Fatalf("author internal_review notes = %v", notes)
	}

	// Different reviewer can QA-approve.
	moves, notes = permittedNextStatusesForActor("internal_review", owner, qa, &VersionRow{CreatedBy: &author})
	if !slices.Equal(moves, []string{"changes_requested", "qa_approved"}) || len(notes) != 0 {
		t.Fatalf("reviewer internal_review = %v / %v", moves, notes)
	}

	// QA approver cannot give final approval.
	moves, notes = permittedNextStatusesForActor("qa_approved", owner, qa, &VersionRow{ApprovedBy: &qa})
	if !slices.Equal(moves, []string{"client_review", "changes_requested"}) {
		t.Fatalf("qa approver qa_approved moves = %v, want [client_review changes_requested]", moves)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "final approval") {
		t.Fatalf("qa approver qa_approved notes = %v", notes)
	}

	// Approved version without rendered exports keeps publish selectable and explains prerequisite.
	moves, notes = permittedNextStatusesForActor("approved", owner, author, &VersionRow{RenderStatus: "not_requested"})
	if !slices.Equal(moves, []string{"published", "changes_requested"}) {
		t.Fatalf("approved unrendered moves = %v", moves)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "Generate exports") {
		t.Fatalf("approved unrendered notes = %v", notes)
	}

	// Rendered version has no prerequisite note.
	moves, notes = permittedNextStatusesForActor("approved", owner, author, &VersionRow{RenderStatus: "completed"})
	if !slices.Equal(moves, []string{"published", "changes_requested"}) || len(notes) != 0 {
		t.Fatalf("approved rendered = %v / %v", moves, notes)
	}
}
