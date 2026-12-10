package reports

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Ports of src/server/services/report-renderers.test.ts.

func fixtureModel() *DocumentModel {
	return &DocumentModel{
		ReportID:            "00000000-0000-4000-8000-000000000001",
		ReportVersionID:     "00000000-0000-4000-8000-000000000002",
		Version:             1,
		Title:               "Customer Portal Assessment",
		OrganisationName:    "Dingo Security",
		ClientName:          "Northstar Systems",
		EngagementName:      "Customer portal",
		EngagementReference: "ENG-001",
		Classification:      "Confidential",
		GeneratedAt:         "2026-07-11T00:00:00.000Z",
		Theme: Theme{
			PrimaryColour: "#174b6b", AccentColour: "#d59b2d", BodyFont: "Arial", HeadingFont: "Arial",
			BodySize: 11, CustomCSS: ptr("</style><script>alert(1)</script>"), HeaderLeft: ptr("Dingo Security"),
			HeaderRight: ptr("Confidential"), FooterLeft: ptr("ENG-001"), ShowPageNumbers: true, Watermark: ptr("CONFIDENTIAL"),
		},
		Sections: []ModelSection{
			{Definition: sec("cover", "cover", "")},
			{Definition: sec("summary", "executive_summary", "Executive summary"), Content: ptr("One high-severity finding requires remediation.")},
			{Definition: sec("chart", "chart", "Finding severity overview")},
			{Definition: sec("scope", "scope", "Assessment scope")},
			{Definition: sec("assets", "assets", "Assessed assets")},
			{Definition: sec("findings", "findings", "Detailed findings")},
			{Definition: sec("evidence", "evidence", "Evidence register")},
		},
		Findings: []FindingModel{{
			Identifier: "WEB-001", Title: "Missing object authorisation", Severity: "high", Status: "ready_for_review",
			ExecutiveSummary: ptr("Users can access another account's invoice."),
			TechnicalDetail:  ptr("The invoice lookup is not tenant scoped."),
			BusinessImpact:   ptr("Invoice data can be disclosed."),
			Remediation:      ptr("Scope every lookup to the active account."),
			CVSSScore:        ptr("8.7"), CVSSVector: ptr("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H"),
		}},
		Scope:          []ScopeRow{{"Customer portal", "portal.northstar.test", "in_scope"}},
		Assets:         []AssetRow{{"Portal", "application", "portal.northstar.test", ptr("high")}},
		Evidence:       []EvidenceRow{{"proof.png", "image/png", "restricted", strings.Repeat("a", 64)}},
		SeverityCounts: Counts{{"critical", 0}, {"high", 1}, {"medium", 0}, {"low", 0}, {"informational", 0}},
		Signatures:     []Signature{{"Prepared by", "Lead consultant"}, {"Approved by", "Quality assurance"}},
	}
}

const onePixelPNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a3ioAAAAASUVORK5CYII="

func TestGoldenMarkdown(t *testing.T) {
	want, err := os.ReadFile("testdata/starter-report.golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimRight(RenderMarkdown(fixtureModel()), " \n")
	if got != strings.TrimRight(string(want), " \n") {
		t.Fatalf("markdown mismatch:\n%s", got)
	}
}

func TestOneModelForAllFormats(t *testing.T) {
	m := fixtureModel()
	html := RenderHTML(m)
	for _, s := range []string{"Customer Portal Assessment", "Finding severity overview"} {
		if !strings.Contains(html, s) {
			t.Fatalf("html missing %q", s)
		}
	}
	if strings.Contains(html, "<script>") {
		t.Fatal("html contains script")
	}
	j, _ := Render(m, "json")
	var parsed map[string]any
	if err := json.Unmarshal(j, &parsed); err != nil || parsed["reportId"] != m.ReportID || parsed["version"].(float64) != 1 {
		t.Fatalf("json: %v %v", err, parsed["reportId"])
	}
	pdf, err := Render(m, "pdf")
	if err != nil || string(pdf[:4]) != "%PDF" || len(pdf) < 2000 {
		t.Fatalf("pdf: %v %d", err, len(pdf))
	}
	docx, err := Render(m, "docx")
	if err != nil || string(docx[:2]) != "PK" || len(docx) < 2000 || !bytes.Contains(docx, []byte("word/document.xml")) {
		t.Fatalf("docx: %v %d", err, len(docx))
	}
	xlsx, _ := Render(m, "xlsx")
	if string(xlsx[:2]) != "PK" || !bytes.Contains(xlsx, []byte("Findings")) || !bytes.Contains(xlsx, []byte("xl/workbook.xml")) {
		t.Fatal("xlsx")
	}
	pptx, _ := Render(m, "pptx")
	if string(pptx[:2]) != "PK" || !bytes.Contains(pptx, []byte("high findings")) || !bytes.Contains(pptx, []byte("ppt/presentation.xml")) {
		t.Fatal("pptx")
	}
}

var pageObject = regexp.MustCompile(`/Type /Page\b`)

func TestCommandsLiteralAndScreenshotsEmbedded(t *testing.T) {
	m := fixtureModel()
	m.Exam = &ReportExam{Type: "osai", OSID: "OS-123456", CandidateName: "Exam Demo", CandidateEmail: "demo@example.test"}
	code := "printf \"{{literal}} <script> & value\\n\"\n  whoami\n```"
	img := sec("image", "image", "Proof")
	img.Options = map[string]any{"imageDataUri": onePixelPNG}
	m.Sections = []ModelSection{
		m.Sections[0],
		{Definition: sec("code", "code", "Commands"), Content: ptr(code)},
		{Definition: img, Content: ptr("Test screenshot")},
	}
	html := RenderHTML(m)
	if !strings.Contains(html, "OS-123456") || !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, onePixelPNG) || strings.Contains(html, "<script>") {
		t.Fatal("html exam/code/image")
	}
	md := RenderMarkdown(m)
	if !strings.Contains(md, code) || !strings.Contains(md, "````") {
		t.Fatal("markdown code fence")
	}
	m.Signatures = nil
	m.Sections = m.Sections[1:]
	pdf, err := Render(m, "pdf")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(pageObject.FindAll(pdf, -1)); n != 1 {
		t.Fatalf("expected 1 page, got %d", n)
	}
	if !bytes.Contains(pdf, []byte("/Subtype /Image")) {
		t.Fatal("pdf missing image")
	}
	docx, err := Render(m, "docx")
	if err != nil || !bytes.Contains(docx, []byte("word/media/")) {
		t.Fatalf("docx media: %v", err)
	}
}

func TestWhiteLabel(t *testing.T) {
	m := fixtureModel()
	m.WhiteLabel = ptr(true)
	m.Tagline = ptr("Confidential security assessment")
	m.OrganisationName = "Harbour Advisory"
	m.DocumentControl = []ControlRow{{"Client", "Northstar Systems"}, {"Version", "1"}}
	m.SeverityRatings = []RatingRow{{"High", "7.0 – 8.9", "Serious weakness."}}
	m.Glossary = []GlossaryRow{{"CVSS", "Severity score."}}
	m.Contacts = []ContactRow{{Role: "Prepared by", Name: "Lead consultant", Email: ptr("lead@harbour.test")}}
	m.Recommendations = []Recommendation{{"WEB-001", "Missing object authorisation", "high", "Scope every lookup to the active account."}}
	extra := []ModelSection{
		{Definition: sec("confidentiality", "confidentiality", "Confidentiality and distribution"), Content: ptr("This report is confidential.")},
		{Definition: sec("toc", "table_of_contents", "Table of contents")},
		{Definition: sec("ratings", "severity_ratings", "Severity classification")},
		{Definition: sec("recommendations", "recommendations", "Prioritised recommendations")},
		{Definition: sec("glossary", "glossary", "Glossary")},
		{Definition: sec("contacts", "contacts", "Contacts")},
	}
	m.Sections = append(append(append([]ModelSection{}, m.Sections[:2]...), extra...), m.Sections[2:]...)
	html, md := RenderHTML(m), RenderMarkdown(m)
	for _, s := range []string{"Confidential security assessment", "Harbour Advisory", "Table of contents", "Prioritised recommendations"} {
		if !strings.Contains(html, s) {
			t.Fatalf("html missing %q", s)
		}
	}
	dingo := regexp.MustCompile(`(?i)DingoDocs`)
	if dingo.MatchString(html) || dingo.MatchString(md) || !strings.Contains(md, "Severity classification") {
		t.Fatal("white label branding")
	}
	pdf, err := Render(m, "pdf")
	if err != nil || string(pdf[:4]) != "%PDF" {
		t.Fatal(err)
	}
}

// The HTML of a model round-tripped through JSON (as stored in jsonb) must
// equal the HTML of the original (generateReportJob test asserted equality).
func TestHTMLStableAcrossJSONRoundTrip(t *testing.T) {
	m := fixtureModel()
	raw, _ := json.Marshal(m)
	back, err := parseModel(raw)
	if err != nil {
		t.Fatal(err)
	}
	if RenderHTML(m) != RenderHTML(back) {
		t.Fatal("html differs after round trip")
	}
}
