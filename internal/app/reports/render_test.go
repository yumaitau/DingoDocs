package reports

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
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
	if dingo.Match(pdf) {
		t.Fatal("white-labelled PDF leaked DingoDocs branding in metadata")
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

func makePNGDataURI(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 23, G: 75, B: 107, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func assertValidZipXML(t *testing.T, data []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		files[f.Name] = string(b)
		if strings.HasSuffix(f.Name, ".xml") || strings.HasSuffix(f.Name, ".rels") {
			dec := xml.NewDecoder(bytes.NewReader(b))
			for {
				if _, err := dec.Token(); err != nil {
					if err == io.EOF {
						break
					}
					t.Fatalf("invalid XML in %s: %v", f.Name, err)
				}
			}
		}
	}
	return files
}

func TestHTMLRejectsUnsafeCoverLogo(t *testing.T) {
	for _, unsafe := range []string{
		"https://evil.example.test/logo.png",
		"data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+",
		"javascript:alert(1)",
		"data:text/html;base64,PHNjcmlwdD48L3NjcmlwdD4=",
	} {
		m := fixtureModel()
		m.LogoDataURI = ptr(unsafe)
		html := RenderHTML(m)
		if strings.Contains(html, `<img class="logo"`) || strings.Contains(html, unsafe) {
			t.Fatalf("unsafe logo %q rendered in HTML", unsafe)
		}
	}
	m := fixtureModel()
	m.LogoDataURI = ptr(onePixelPNG)
	html := RenderHTML(m)
	if !strings.Contains(html, `<img class="logo" alt="" src="`+onePixelPNG+`">`) {
		t.Fatal("valid PNG cover logo missing from HTML")
	}
}

func TestSanitiseCSSDefeatsNestedAndImageSetBypasses(t *testing.T) {
	cases := []struct {
		name      string
		css       string
		forbidden []string
	}{
		{"nested expression", "body{width:expressexpressionion(alert(1))}", []string{"expression"}},
		{"nested javascript", "body{a:javajavascript:script:alert(1)}", []string{"javascript:"}},
		{"comment split expression", "body{width:ex/**/pression(1)}", []string{"expression", "/*"}},
		{"comment split url", `body{background:ur/**/l("https://evil.test/x")}`, []string{"url("}},
		{"image-set", `body{background:image-set("https://evil.test/x.png" 1x)}`, []string{"image-set("}},
		{"webkit-image-set", `body{background:-webkit-image-set("https://evil.test/x.png" 1x)}`, []string{"image-set("}},
		{"nested behavior", "body{behavbehaviorior:url(x.htc)}", []string{"behavior", "url("}},
		{"8-deep expression smuggling url", "body{background:u" + strings.Repeat("e", 8) + strings.Repeat("xpression", 8) + "rl(https://evil.test)}", []string{"url(", "expression"}},
		{"70-deep non-converging nesting fails closed", "body{background:u" + strings.Repeat("e", 70) + strings.Repeat("xpression", 70) + "rl(https://evil.test)}", []string{"url(", "expression", "background"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.ToLower(sanitiseCSS(tc.css))
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("sanitiseCSS(%q) = %q still contains %q", tc.css, got, bad)
				}
			}
		})
	}
	if got := safeFont("Arial'"); got != "Arial" {
		t.Fatalf("expected unbalanced quote font to fall back to Arial, got %q", got)
	}
	if got := safeFont("'Helvetica Neue', sans-serif"); got != "'Helvetica Neue', sans-serif" {
		t.Fatalf("expected balanced quoted font to be accepted, got %q", got)
	}
}

func TestCoverLogoTestingWindowAndOfficeXMLValidity(t *testing.T) {
	m := fixtureModel()
	m.LogoDataURI = ptr(makePNGDataURI(t, 600, 40))
	m.StartDate = ptr("2026-07-01")
	m.EndDate = ptr("2026-07-10")
	m.Findings[0].Title = "Control\x00char\x0btitle"

	pdf, err := Render(m, "pdf")
	if err != nil || string(pdf[:4]) != "%PDF" {
		t.Fatalf("pdf render failed: %v", err)
	}
	if !bytes.Contains(pdf, []byte("/Subtype /Image")) {
		t.Fatal("pdf missing cover logo image")
	}

	docx, err := Render(m, "docx")
	if err != nil {
		t.Fatalf("docx render failed: %v", err)
	}
	docxFiles := assertValidZipXML(t, docx)
	if _, ok := docxFiles["word/media/image1.png"]; !ok {
		t.Fatal("docx missing cover logo media entry")
	}
	if !strings.Contains(docxFiles["word/document.xml"], "Testing window: 2026-07-01 - 2026-07-10") {
		t.Fatal("docx cover missing testing window")
	}

	xlsx, err := Render(m, "xlsx")
	if err != nil {
		t.Fatalf("xlsx render failed: %v", err)
	}
	assertValidZipXML(t, xlsx)

	pptx, err := Render(m, "pptx")
	if err != nil {
		t.Fatalf("pptx render failed: %v", err)
	}
	assertValidZipXML(t, pptx)
}

func TestPDFMultiPageTableAndEmptyGuards(t *testing.T) {
	m := fixtureModel()
	m.SeverityCounts = nil
	for i := range 50 {
		m.Scope = append(m.Scope, ScopeRow{
			Name:   "Target host entry",
			Value:  "service.northstar.test/" + strings.Repeat("a", i%10+1),
			Status: "in_scope",
		})
	}
	pdf, err := Render(m, "pdf")
	if err != nil || string(pdf[:4]) != "%PDF" {
		t.Fatalf("pdf render failed: %v", err)
	}
	if n := len(pageObject.FindAll(pdf, -1)); n < 3 {
		t.Fatalf("expected multi-page PDF, got %d page(s)", n)
	}

	// Empty headers must not divide by zero in DOCX or PDF table helpers.
	var w docxWriter
	w.table(nil, [][]string{{"a"}}, "174B6B")
	if w.body.Len() != 0 {
		t.Fatal("expected empty docx table for nil headers")
	}
}

func TestPDFBodySizeBoundsAndLongHeaderClipping(t *testing.T) {
	cases := []struct {
		size       float64
		wantHalfPt string
		wantCSS    string
	}{
		{math.NaN(), "22", "font-size:11px"},
		{math.Inf(1), "22", "font-size:11px"},
		{-5, "22", "font-size:11px"},
		{0, "22", "font-size:11px"},
		{500, "144", "font-size:72px"},
	}
	for _, tc := range cases {
		m := fixtureModel()
		m.Theme.BodySize = tc.size
		m.Theme.HeaderLeft = ptr(strings.Repeat("Very Long Organisation Header ", 200))
		m.Theme.FooterLeft = ptr(strings.Repeat("Very Long Footer Reference ", 200))
		pdf, err := Render(m, "pdf")
		if err != nil || string(pdf[:4]) != "%PDF" {
			t.Fatalf("pdf render failed for BodySize=%v: %v", tc.size, err)
		}
		docx, err := Render(m, "docx")
		if err != nil {
			t.Fatalf("docx render failed for BodySize=%v: %v", tc.size, err)
		}
		docxFiles := assertValidZipXML(t, docx)
		if !strings.Contains(docxFiles["word/styles.xml"], `<w:sz w:val="`+tc.wantHalfPt+`"/>`) {
			t.Fatalf("expected DOCX font size %s for BodySize=%v", tc.wantHalfPt, tc.size)
		}
		html := RenderHTML(m)
		if !strings.Contains(html, tc.wantCSS) {
			t.Fatalf("expected HTML %s for BodySize=%v", tc.wantCSS, tc.size)
		}
	}
}

func TestRenderEdgeCasesWhitespaceLogoWideTableAndMultilineMarkdown(t *testing.T) {
	m := fixtureModel()
	m.LogoDataURI = ptr("  " + onePixelPNG + "\n")
	impacts := make([]RiskAxis, 42)
	for i := range impacts {
		impacts[i] = RiskAxis{Key: "i" + strings.Repeat("x", i%3+1), Label: "Impact", Order: float64(i)}
	}
	m.RiskMatrix = &RiskMatrix{
		Likelihood: []RiskAxis{{Key: "low", Label: "Low", Order: 1}},
		Impact:     impacts,
	}
	m.Recommendations = []Recommendation{{
		Identifier:  "WEB-001",
		Title:       "Title | with pipe",
		Severity:    "high",
		Remediation: "Line 1\nLine 2\r\nLine 3",
	}}
	m.Sections = append(m.Sections,
		ModelSection{Definition: sec("matrix", "risk_matrix", "Risk matrix")},
		ModelSection{Definition: sec("recs", "recommendations", "Recommendations")},
	)

	pdf, err := Render(m, "pdf")
	if err != nil || string(pdf[:4]) != "%PDF" {
		t.Fatalf("pdf render failed: %v", err)
	}
	if !bytes.Contains(pdf, []byte("/Subtype /Image")) {
		t.Fatal("pdf dropped cover logo with surrounding whitespace")
	}

	md := RenderMarkdown(m)
	if !strings.Contains(md, `| WEB-001 | Title \| with pipe | high | Line 1<br>Line 2<br>Line 3 |`) {
		t.Fatalf("markdown table did not neutralise newlines/pipes:\n%s", md)
	}

	xlsx, err := Render(m, "xlsx")
	if err != nil {
		t.Fatalf("xlsx render failed: %v", err)
	}
	files := assertValidZipXML(t, xlsx)
	if !strings.Contains(files["xl/worksheets/sheet1.xml"], `<t xml:space="preserve">`) {
		t.Fatal("xlsx missing xml:space=preserve on inline strings")
	}

	docx, err := Render(m, "docx")
	if err != nil {
		t.Fatalf("docx render failed: %v", err)
	}
	docxFiles := assertValidZipXML(t, docx)
	if !strings.Contains(docxFiles["word/document.xml"], "Line 1</w:t></w:r><w:r><w:br/></w:r>") {
		t.Fatal("docx table cell did not preserve line breaks with <w:br/>")
	}

	mCode := fixtureModel()
	mCode.Sections = []ModelSection{
		{Definition: sec("code", "code", "Console output"), Content: ptr("echo hi\r\nnull\x00byte\r\nwhoami")},
	}
	pdfCode, err := Render(mCode, "pdf")
	if err != nil || string(pdfCode[:4]) != "%PDF" {
		t.Fatalf("pdf render with NUL/CRLF in code block failed: %v", err)
	}
}

func TestOfficeEmptySeverityBarsAndCRLFNormalisation(t *testing.T) {
	m := fixtureModel()
	m.SeverityCounts = nil
	m.Findings[0].Title = "CRLF\r\nTitle\rLine"
	m.Sections = []ModelSection{
		{Definition: sec("chart", "chart", "Empty severity overview")},
		{Definition: sec("code", "code", "Code"), Content: ptr("line1\r\nline2\rline3")},
		{Definition: sec("findings", "findings", "Findings")},
	}

	docx, err := Render(m, "docx")
	if err != nil {
		t.Fatalf("docx render failed: %v", err)
	}
	docxFiles := assertValidZipXML(t, docx)
	docXML := docxFiles["word/document.xml"]
	if strings.Contains(docXML, "</w:tblGrid></w:tbl>") {
		t.Fatalf("docx emitted schema-invalid empty table without rows: %s", docXML)
	}
	if strings.Contains(docXML, "\r") {
		t.Fatalf("docx still contains raw CR byte: %q", docXML)
	}
	if !strings.Contains(docXML, "<w:t xml:space=\"preserve\">line1</w:t>") || !strings.Contains(docXML, "<w:t xml:space=\"preserve\">line2</w:t>") || !strings.Contains(docXML, "<w:t xml:space=\"preserve\">line3</w:t>") {
		t.Fatalf("docx code block did not split CRLF/CR lines cleanly: %s", docXML)
	}

	mPPT := fixtureModel()
	mPPT.Findings[0].Title = "Slide\r\nFinding\rDetail"
	pptx, err := Render(mPPT, "pptx")
	if err != nil {
		t.Fatalf("pptx render failed: %v", err)
	}
	pptxFiles := assertValidZipXML(t, pptx)
	for name, content := range pptxFiles {
		if strings.HasPrefix(name, "ppt/slides/") && strings.Contains(content, "\r") {
			t.Fatalf("pptx slide %s contains raw CR byte", name)
		}
	}
}

func TestXLSXFormulaInjectionGuardAndDOCXSafeFont(t *testing.T) {
	m := fixtureModel()
	m.Theme.HeadingFont = "BadFont'\"<script>"
	m.Theme.BodyFont = strings.Repeat("A", 120)
	m.Findings[0].Title = `=HYPERLINK("https://evil.test","click")`
	m.Findings[0].ExecutiveSummary = ptr(" =cmd|' /C calc'!A0")
	m.Findings[0].TechnicalDetail = ptr("+1+1")
	m.Findings[0].Remediation = ptr("-2+3")
	m.Findings[0].ProofOfConcept = ptr("@SUM(A1:A2)")

	xlsx, err := Render(m, "xlsx")
	if err != nil {
		t.Fatalf("xlsx render failed: %v", err)
	}
	xlsxFiles := assertValidZipXML(t, xlsx)
	sheet := xlsxFiles["xl/worksheets/sheet1.xml"]
	for _, want := range []string{
		`&apos;=HYPERLINK(&quot;https://evil.test&quot;,&quot;click&quot;)`,
		`&apos; =cmd|&apos; /C calc&apos;!A0`,
		`&apos;+1+1`,
		`&apos;-2+3`,
		`&apos;@SUM(A1:A2)`,
	} {
		if !strings.Contains(sheet, want) {
			t.Fatalf("xlsx sheet did not guard formula cell %q:\n%s", want, sheet)
		}
	}

	docx, err := Render(m, "docx")
	if err != nil {
		t.Fatalf("docx render failed: %v", err)
	}
	docxFiles := assertValidZipXML(t, docx)
	if strings.Contains(docxFiles["word/styles.xml"], "BadFont") || !strings.Contains(docxFiles["word/styles.xml"], `w:ascii="Arial"`) {
		t.Fatalf("docx did not sanitise unsafe font family:\n%s", docxFiles["word/styles.xml"])
	}
}
