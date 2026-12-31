package reports

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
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

func TestExportReportVersion(t *testing.T) {
	m := fixtureModel()
	m.Version = 12
	m.Theme.ShowPageNumbers = false
	for _, cover := range []bool{true, false} {
		if !cover {
			m.Sections = m.Sections[1:]
		}
		docx := assertValidZipXML(t, mustRender(t, m, "docx"))
		texts := map[string]string{
			"PDF":         pdfText(pdfRuns(t, mustRender(t, m, "pdf"))),
			"Word footer": docx["word/footer1.xml"],
			"HTML":        RenderHTML(m),
			"Markdown":    RenderMarkdown(m),
			"PowerPoint":  assertValidZipXML(t, mustRender(t, m, "pptx"))["ppt/slides/slide1.xml"],
			"Excel":       assertValidZipXML(t, mustRender(t, m, "xlsx"))["xl/worksheets/sheet1.xml"],
		}
		if cover {
			texts["Word cover"] = docx["word/document.xml"]
		}
		for format, content := range texts {
			if !strings.Contains(content, "Report version 12") {
				t.Errorf("%s missing report version (cover=%t)", format, cover)
			}
		}
	}
}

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
	if string(pptx[:2]) != "PK" || !bytes.Contains(pptx, []byte("High findings")) || !bytes.Contains(pptx, []byte("ppt/presentation.xml")) {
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
	if !strings.Contains(md, `| WEB-001 | Title \| with pipe | High | Line 1<br>Line 2<br>Line 3 |`) {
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

// ---- rendered layout -----------------------------------------------------

// pdfRun is one drawn string; y is measured up from the bottom of the page.
type pdfRun struct {
	page       int
	x, y, size float64
	font, text string
}

var (
	pdfStreamPattern = regexp.MustCompile(`(?s)stream\n(.*?)\nendstream`)
	pdfFontRef       = regexp.MustCompile(`/F([0-9a-f]+) (\d+) 0 R`)
	pdfTextOp        = regexp.MustCompile(`(?s)BT /F([0-9a-f]+) ([\d.]+) Tf ET|BT ([\d.-]+) ([\d.-]+) Td \(((?:\\.|[^\\)])*)\)Tj ET`)
	pdfEscape        = regexp.MustCompile(`(?s)\\(.)`)
)

// pdfRuns extracts every drawn string with its page, position and font.
func pdfRuns(t *testing.T, pdf []byte) []pdfRun {
	t.Helper()
	fonts := map[string]string{}
	for _, ref := range pdfFontRef.FindAllSubmatch(pdf, -1) {
		object := regexp.MustCompile(`(?s)\n` + string(ref[2]) + ` 0 obj.*?/BaseFont /([\w-]+)`).FindSubmatch(pdf)
		if object != nil {
			fonts[string(ref[1])] = string(object[1])
		}
	}
	var runs []pdfRun
	page := 0
	for _, stream := range pdfStreamPattern.FindAllSubmatch(pdf, -1) {
		zr, err := zlib.NewReader(bytes.NewReader(stream[1]))
		if err != nil {
			continue
		}
		content, err := io.ReadAll(zr)
		if err != nil || !bytes.Contains(content, []byte(" Td (")) {
			continue
		}
		page++
		font, size := "", 0.0
		for _, op := range pdfTextOp.FindAllSubmatch(content, -1) {
			if len(op[1]) > 0 {
				font = fonts[string(op[1])]
				size, _ = strconv.ParseFloat(string(op[2]), 64)
				continue
			}
			raw := pdfEscape.ReplaceAllFunc(op[5], func(m []byte) []byte {
				if m[1] == 'r' {
					return []byte{'\r'}
				}
				return m[1:]
			})
			text := ""
			if strings.HasPrefix(font, "Helvetica") {
				decoded, err := charmap.Windows1252.NewDecoder().Bytes(raw)
				if err != nil {
					t.Fatal(err)
				}
				text = string(decoded)
			} else {
				units := make([]uint16, len(raw)/2)
				for i := range units {
					units[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
				}
				text = string(utf16.Decode(units))
			}
			x, _ := strconv.ParseFloat(string(op[3]), 64)
			y, _ := strconv.ParseFloat(string(op[4]), 64)
			runs = append(runs, pdfRun{page, x, y, size, font, text})
		}
	}
	if page == 0 {
		t.Fatal("no text extracted from PDF")
	}
	return runs
}

// pdfLines joins runs that share a baseline, in drawing order.
func pdfLines(runs []pdfRun) []pdfRun {
	var lines []pdfRun
	for _, r := range runs {
		if n := len(lines); n > 0 && lines[n-1].page == r.page && math.Abs(lines[n-1].y-r.y) < 0.01 && r.x > lines[n-1].x {
			lines[n-1].text += r.text
			continue
		}
		lines = append(lines, r)
	}
	return lines
}

func mustRender(t *testing.T, m *DocumentModel, format string) []byte {
	t.Helper()
	out, err := Render(m, format)
	if err != nil {
		t.Fatalf("render %s: %v", format, err)
	}
	return out
}

func pdfText(runs []pdfRun) string {
	var b strings.Builder
	for _, line := range pdfLines(runs) {
		b.WriteString(line.text + "\n")
	}
	return b.String()
}

func TestPDFDrawsCharactersOutsideLatin1(t *testing.T) {
	m := fixtureModel()
	m.Title = "Whānau portal"
	m.ClientName = "Tāmaki Makaurau Trust"
	m.Theme.HeaderLeft = ptr("Ōrākei Advisory")
	m.Findings[0].ExecutiveSummary = ptr("Zoë Łukasiewicz said “yes” 🔥")
	m.Findings[0].TechnicalDetail = ptr("Decomposed: Ma\u0304ori")
	// An emoji in a code block used to fail the whole export.
	m.Sections = append(m.Sections, ModelSection{Definition: sec("code", "code", "Output"), Content: ptr("\tname: Hēmi 🔥")})
	runs := pdfRuns(t, mustRender(t, m, "pdf"))
	text := pdfText(runs)
	for _, want := range []string{"Whānau portal", "Tāmaki Makaurau Trust", "Ōrākei Advisory", "Zoë Łukasiewicz said “yes” [U+1F525]", "Decomposed: Māori", "    name: Hēmi [U+1F525]"} {
		if !strings.Contains(text, want) {
			t.Errorf("PDF text is missing %q", want)
		}
	}
	for _, r := range runs {
		if strings.ContainsRune(r.text, '\t') {
			t.Errorf("tab drawn as a glyph in %q", r.text)
		}
	}
}

func TestPDFKeepsTextOfRowsTallerThanAPage(t *testing.T) {
	m := fixtureModel()
	m.Recommendations = []Recommendation{
		{"WEB-001", "Tall row", "high", strings.Repeat("Rotate the affected credentials and rebuild the image. ", 160) + "LASTWORD"},
		{"WEB-002", "Row after", "low", "Short."},
	}
	m.Sections = []ModelSection{{Definition: sec("recs", "recommendations", "Recommendations")}}
	runs := pdfRuns(t, mustRender(t, m, "pdf"))
	words, last := 0, false
	for _, r := range runs {
		words += strings.Count(r.text, "Rotate")
		last = last || strings.Contains(r.text, "LASTWORD")
		if r.size == 8.5 && r.y < 90 {
			t.Fatalf("table text %q runs into the footer (y=%.1f)", r.text, r.y)
		}
	}
	if words != 160 || !last {
		t.Fatalf("remediation text lost: %d of 160 sentences, last word present: %v", words, last)
	}
}

func TestPDFKeepsHeadingsWithTheirContent(t *testing.T) {
	// Push the headings down the page a little at a time so that every
	// position near the bottom edge is covered.
	for filler := range 45 {
		m := fixtureModel()
		img := sec("shot", "image", "Proof screenshot")
		img.Options = map[string]any{"imageDataUri": makePNGDataURI(t, 40, 160)}
		m.Sections = []ModelSection{
			{Definition: sec("intro", "prose", "Introduction"), Content: ptr(strings.Repeat("line\n", filler) + "end")},
			{Definition: sec("scope", "scope", "Project scope")},
			{Definition: sec("intro2", "prose", "Filler"), Content: ptr(strings.Repeat("line\n", filler) + "end")},
			{Definition: img, Content: ptr("Caption under the screenshot")},
		}
		page := map[string]int{}
		for _, r := range pdfLines(pdfRuns(t, mustRender(t, m, "pdf"))) {
			for _, key := range []string{"Project scope", "NameValueStatus", "Customer portal", "Proof screenshot", "Caption under"} {
				if strings.HasPrefix(r.text, key) {
					page[key] = r.page
				}
			}
		}
		if page["Project scope"] == 0 || page["Project scope"] != page["NameValueStatus"] || page["NameValueStatus"] != page["Customer portal"] {
			t.Fatalf("filler %d: scope heading, table header and first row are on different pages: %v", filler, page)
		}
		if page["Proof screenshot"] == 0 || page["Proof screenshot"] != page["Caption under"] {
			t.Fatalf("filler %d: screenshot heading and caption are on different pages: %v", filler, page)
		}
	}
}

func TestContentsListPageNumbersAndSignatures(t *testing.T) {
	m := fixtureModel()
	for i := range 40 {
		m.Scope = append(m.Scope, ScopeRow{fmt.Sprintf("Host %02d", i), "host.example.test", "in_scope"})
	}
	m.Sections = append([]ModelSection{m.Sections[0], {Definition: sec("toc", "table_of_contents", "Table of contents")}}, m.Sections[1:]...)
	entry := regexp.MustCompile(`^\d+\. (.*?)$`)
	runs := pdfRuns(t, mustRender(t, m, "pdf"))
	headings, listed := map[string]int{}, map[string]int{}
	for _, r := range runs {
		if r.size == 19 {
			headings[r.text] = r.page
		}
	}
	for _, r := range runs {
		match := entry.FindStringSubmatch(r.text)
		if r.size != pdfContentsSize || match == nil {
			continue
		}
		for _, number := range runs {
			if number.page == r.page && number.x > 400 && math.Abs(number.y-r.y) < 0.01 {
				listed[match[1]], _ = strconv.Atoi(number.text)
			}
		}
	}
	delete(headings, "Table of contents")
	if len(headings) != 7 || len(listed) != len(headings) {
		t.Fatalf("contents entries %v do not cover headings %v", listed, headings)
	}
	for title, page := range headings {
		if listed[title] != page {
			t.Errorf("contents says %q is on page %d, it is on page %d", title, listed[title], page)
		}
	}
	for _, format := range []string{"html", "markdown"} {
		if out := string(mustRender(t, m, format)); !strings.Contains(out, "7. Approvals and signatures") {
			t.Errorf("%s contents omit the signatures section", format)
		}
	}
	if !strings.Contains(RenderHTML(m), ".toc{list-style:none") {
		t.Error("HTML contents number each entry twice")
	}
}

func TestDocumentsOmitUnrecordedFindingFields(t *testing.T) {
	m := fixtureModel()
	m.Findings[0].CVSSScore, m.Findings[0].CVSSVector = nil, ptr("")
	m.Findings[0].TechnicalImpact = ptr("  \n")
	documents := map[string]string{
		"pdf":  pdfText(pdfRuns(t, mustRender(t, m, "pdf"))),
		"docx": assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"],
		"html": RenderHTML(m),
	}
	for format, text := range documents {
		for _, label := range []string{"Reproduction steps", "Proof of concept", "Technical impact", "EPSS score", "Compliance tags", "CVSS"} {
			if strings.Contains(text, label) {
				t.Errorf("%s shows the empty field %q", format, label)
			}
		}
		for _, label := range []string{"Technical detail", "Business impact", "Remediation"} {
			if !strings.Contains(text, label) {
				t.Errorf("%s lost the recorded field %q", format, label)
			}
		}
	}
}

func TestFencedCodeKeepsItsFormatting(t *testing.T) {
	m := fixtureModel()
	m.Findings[0].ProofOfConcept = ptr("Run this:\n\n```bash\nfor id in 1 2; do\n    curl <host>\ndone\n```\n\nThen compare.")
	pdf := pdfRuns(t, mustRender(t, m, "pdf"))
	found := false
	for _, r := range pdf {
		if r.text == "    curl <host>" {
			found = strings.Contains(strings.ToLower(r.font), "code")
		}
	}
	if !found {
		t.Error("PDF does not set fenced code, with its indent, in the code font")
	}
	docx := assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"]
	if !regexp.MustCompile(`Courier New[^>]*/><w:sz w:val="18"/></w:rPr><w:t xml:space="preserve">    curl &lt;host&gt;<`).MatchString(docx) {
		t.Error("DOCX does not set fenced code in the code font")
	}
	html := RenderHTML(m)
	if !regexp.MustCompile(`<pre [^>]*><code>for id in 1 2; do\n    curl &lt;host&gt;\ndone</code></pre><p>Then compare\.</p>`).MatchString(html) {
		t.Error("HTML does not set fenced code in a pre block")
	}
	for format, text := range map[string]string{"pdf": pdfText(pdf), "docx": docx, "html": html} {
		if strings.Contains(text, "```") {
			t.Errorf("%s prints the code fence", format)
		}
	}
}

func TestPaleBrandColoursStayReadableAsText(t *testing.T) {
	for _, pale := range []string{"#f2c14e", "#d59b2d", "#ffffff", "#7fffd4"} {
		r, g, b := hexRGB(readableOnWhite(pale))
		linear := func(v int) float64 {
			c := float64(v) / 255
			if c <= 0.04045 {
				return c / 12.92
			}
			return math.Pow((c+0.055)/1.055, 2.4)
		}
		if ratio := 1.05 / (0.2126*linear(r) + 0.7152*linear(g) + 0.0722*linear(b) + 0.05); ratio < 4.5 {
			t.Errorf("%s gives contrast %.2f:1 on white", pale, ratio)
		}
	}
	if got := readableOnWhite("#174b6b"); got != "#174b6b" {
		t.Errorf("a readable brand colour changed to %s", got)
	}
	m := fixtureModel()
	m.Theme.AccentColour = "#f2c14e"
	docx := assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"]
	if strings.Contains(docx, "F2C14E") {
		t.Error("DOCX sets text in the pale accent colour")
	}
	html := RenderHTML(m)
	if !strings.Contains(html, ".kicker{color:"+readableOnWhite("#f2c14e")) || !strings.Contains(html, "border-left:5px solid var(--accent)") {
		t.Error("HTML should darken accent text and keep the accent for borders")
	}
}

func TestZeroCountsDoNotDrawSeverityBars(t *testing.T) {
	m := fixtureModel()
	m.SeverityCounts = Counts{{"critical", 0}, {"high", 1}, {"medium", 100}}
	html := RenderHTML(m)
	if !strings.Contains(html, `width="44" height="0"`) || !strings.Contains(html, `width="44" height="4"`) {
		t.Error("expected no bar for zero and a visible bar for a small positive count")
	}
	word := assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"]
	if strings.Count(word, "█") != 21 {
		t.Error("expected Word bar lengths 0, 1 and 20")
	}
}

func TestPDFChartCountsClearTheHeading(t *testing.T) {
	m := fixtureModel()
	m.Sections = []ModelSection{{Definition: sec("chart", "chart", "Severity overview")}}
	heading, highest := 0.0, 0.0
	for _, r := range pdfRuns(t, mustRender(t, m, "pdf")) {
		if r.size == 19 && r.text == "Severity overview" {
			heading = r.y
		}
		if r.size == 9 {
			highest = max(highest, r.y)
		}
	}
	if gap := heading - highest; heading == 0 || highest == 0 || gap < 20 {
		t.Fatalf("tallest bar's count sits %.1fpt under the heading baseline", gap)
	}
}

func TestHTMLLogoChartAndLongStringsFit(t *testing.T) {
	html := RenderHTML(fixtureModel())
	if !regexp.MustCompile(`\.logo\{[^}]*align-self:flex-start`).MatchString(html) {
		t.Error("cover logo stretches to the page width")
	}
	if !regexp.MustCompile(`\.report\{[^}]*overflow-wrap:break-word`).MatchString(html) || !regexp.MustCompile(`td\{[^}]*overflow-wrap:anywhere`).MatchString(html) {
		t.Error("long unbroken strings run out of the page")
	}
	view := regexp.MustCompile(`viewBox="0 0 (\d+) `).FindStringSubmatch(html)
	bars := regexp.MustCompile(`<rect x="(\d+)" y="[^"]*" width="(\d+)"`).FindAllStringSubmatch(html, -1)
	if view == nil || len(bars) != 5 {
		t.Fatalf("chart not found: %v %d", view, len(bars))
	}
	width, _ := strconv.Atoi(view[1])
	x, _ := strconv.Atoi(bars[4][1])
	w, _ := strconv.Atoi(bars[4][2])
	// "informational" is about 70 units wide, centred under the last bar.
	if right := x + w/2 + 36; right > width {
		t.Fatalf("last chart label ends at %d, outside the %d wide chart", right, width)
	}
}

func TestDOCXTablesFitThePageAndKeepRowsWhole(t *testing.T) {
	for size, textWidth := range map[string]int{"A4": 11906 - 2880, "LETTER": 12240 - 2880} {
		m := fixtureModel()
		m.Theme.PageSize = ptr(size)
		m.RiskMatrix = &RiskMatrix{Likelihood: []RiskAxis{{"low", "Low", 1}}, Impact: []RiskAxis{{"low", "Low", 1}}}
		m.Sections = append(m.Sections, ModelSection{Definition: sec("matrix", "risk_matrix", "Risk matrix")})
		m.Scope = append(m.Scope, ScopeRow{"Tall", strings.Repeat("word ", 2000), "in_scope"})
		files := assertValidZipXML(t, mustRender(t, m, "docx"))
		doc := files["word/document.xml"]
		for _, grid := range regexp.MustCompile(`<w:tblGrid>.*?</w:tblGrid>`).FindAllString(doc, -1) {
			total := 0
			for _, col := range regexp.MustCompile(`w:w="(\d+)"`).FindAllStringSubmatch(grid, -1) {
				n, _ := strconv.Atoi(col[1])
				total += n
			}
			if total != textWidth {
				t.Errorf("%s table is %d twips wide, text area is %d", size, total, textWidth)
			}
		}
		if strings.Contains(doc, "</w:tbl><w:tbl>") {
			t.Error("adjacent tables merge into one in Word")
		}
		for _, row := range regexp.MustCompile(`(?s)<w:tr>.*?</w:tr>`).FindAllString(doc, -1) {
			// Only a row taller than a page may split.
			if whole := strings.Contains(row, "<w:cantSplit/>"); whole == strings.Contains(row, "word word") {
				t.Errorf("row split setting is wrong (cantSplit=%v): %.200s", whole, row)
			}
		}
		if !strings.Contains(doc, `<w:pPr><w:keepNext/></w:pPr><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Remediation</w:t>`) {
			t.Error("finding labels can be stranded at the foot of a page")
		}
		tab := fmt.Sprintf(`<w:tab w:val="right" w:pos="%d"/>`, textWidth)
		if !strings.Contains(files["word/header1.xml"], tab) || !strings.Contains(files["word/footer1.xml"], tab) || !strings.Contains(files["word/footer1.xml"], "NUMPAGES") {
			t.Error("header and footer do not match the PDF: right-aligned label and Page N of M")
		}
	}
}

func TestDOCXColumnsKeepIdentifiersOnOneLine(t *testing.T) {
	for _, size := range []float64{11, 14} {
		m := fixtureModel()
		m.Theme.BodySize = size
		m.Recommendations = []Recommendation{{"WEB-001", "Tall row", "high", strings.Repeat("Rotate the affected credentials. ", 60)}}
		m.Sections = []ModelSection{{Definition: sec("recs", "recommendations", "Recommendations")}}
		doc := assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"]
		first, _ := strconv.Atoi(regexp.MustCompile(`<w:gridCol w:w="(\d+)"/>`).FindStringSubmatch(doc)[1])
		// "WEB-001" is 4.28 em wide in Arial; cells pad 120 twips a side.
		if need := int(4.28*20*size) + 240; first < need {
			t.Errorf("body size %v: ID column is %d twips, WEB-001 needs %d", size, first, need)
		}
	}
}

func TestPPTXTextStaysOnTheSlide(t *testing.T) {
	m := fixtureModel()
	m.Title = strings.TrimSpace(strings.Repeat("Customer portal and payments gateway ", 5))
	m.Findings = nil
	for i := range 40 {
		m.Findings = append(m.Findings, FindingModel{Identifier: fmt.Sprintf("WEB-%03d", i+1), Title: "Missing object-level authorisation on the invoice export endpoint", Severity: "high"})
	}
	m.SeverityCounts = severityCountsFor(m.Findings)
	files := assertValidZipXML(t, mustRender(t, m, "pptx"))
	box := regexp.MustCompile(`<a:off x="\d+" y="(\d+)"/><a:ext cx="\d+" cy="(\d+)"/>`)
	listed := 0
	for name, slide := range files {
		if !strings.HasPrefix(name, "ppt/slides/slide") {
			continue
		}
		boxes := box.FindAllStringSubmatch(slide, -1)
		titleTop, _ := strconv.Atoi(boxes[0][1])
		titleHeight, _ := strconv.Atoi(boxes[0][2])
		bodyTop, _ := strconv.Atoi(boxes[1][1])
		bodyHeight, _ := strconv.Atoi(boxes[1][2])
		if titleTop+titleHeight > bodyTop || bodyTop+bodyHeight > 6858000 {
			t.Errorf("%s boxes overlap or leave the slide: %v", name, boxes)
		}
		n := strings.Count(slide, "<a:t>WEB-")
		if n > 8 { // each title wraps to two lines
			t.Errorf("%s lists %d findings, more than fit", name, n)
		}
		listed += n
	}
	if listed != 40 || !strings.Contains(files["ppt/slides/slide4.xml"], "High findings (continued)") {
		t.Fatalf("slides list %d of 40 findings", listed)
	}
	if title := files["ppt/slides/slide1.xml"]; strings.Contains(title, `sz="3200"`) {
		t.Error("a five-line title is not scaled down")
	}
}

func TestXLSXColumnsAreReadable(t *testing.T) {
	m := fixtureModel()
	files := assertValidZipXML(t, mustRender(t, m, "xlsx"))
	sheet := files["xl/worksheets/sheet1.xml"]
	cols := regexp.MustCompile(`<col min="\d+" max="\d+" width="(\d+)" customWidth="1"/>`).FindAllStringSubmatch(sheet, -1)
	if len(cols) != 23 {
		t.Fatalf("expected a width for all 23 columns, got %d", len(cols))
	}
	if width, _ := strconv.Atoi(cols[1][1]); width < len(m.Findings[0].Title) {
		t.Errorf("title column is %d characters wide, title needs %d", width, len(m.Findings[0].Title))
	}
	if !strings.Contains(sheet, `<c r="A1" s="2"`) || !strings.Contains(sheet, `<c r="A2" s="1"`) || !strings.Contains(files["xl/styles.xml"], `wrapText="1"`) {
		t.Error("cells are not wrapped")
	}
}

// ---- Markdown in finding and section text ---------------------------------

// mdNotation writes a parse in a compact form: [b:…] [i:…] [c:…] spans, one
// line per line, items as "level marker text", fences and tables labelled.
func mdNotation(blocks []mdBlock) string {
	spans := func(spans []mdSpan) string {
		out := ""
		for _, s := range spans {
			text := s.text
			for _, style := range []struct {
				on   bool
				name string
			}{{s.code, "c"}, {s.italic, "i"}, {s.bold, "b"}} {
				if style.on {
					text = "[" + style.name + ":" + text + "]"
				}
			}
			out += text
		}
		return out
	}
	var out []string
	for _, b := range blocks {
		switch b.kind {
		case mdCode:
			out = append(out, "CODE "+b.code)
		case mdTable:
			for _, row := range b.rows {
				var cells []string
				for _, c := range row {
					cells = append(cells, spans(c))
				}
				out = append(out, "ROW "+strings.Join(cells, " ¦ "))
			}
		default:
			for _, l := range b.lines {
				switch {
				case l.marker != "":
					out = append(out, fmt.Sprintf("%d %s %s", l.level, l.marker, spans(l.spans)))
				case l.list:
					out = append(out, "  … "+spans(l.spans))
				default:
					out = append(out, spans(l.spans))
				}
			}
		}
	}
	return strings.Join(out, "\n")
}

func TestMarkdownLeavesOtherTextAlone(t *testing.T) {
	for _, text := range []string{
		"snake_case and __init__ and _private_", "2 * 3 * 4", "2*3*4", "2 ** 3 ** 4", "a * b*", `C:\*.*`, `C:\temp\*foo*\x`,
		"*.log and *.bak", "/var/log/*.log", "src/**/*.go", "**/node_modules/**", "*/*", "*.*", "*foo[0-9]*", "*config.*", "*-prod-*",
		"*.example.com, *.example.net", "find / -name *secret*", `find / -name "*secret*" -o -name '*key*'`, "$ ls *foo* `date`",
		`C:\Windows> dir *foo* *bar*`, "f(*args, **kwargs)", "**kwargs", "f(**a, **b)", "char *argv, char *envp", "int *a, *b;",
		"SELECT *, count(*) FROM t WHERE a*b", "default-src *; script-src *", `{"Action": "*", "Resource": "s3:*"}`,
		"X-Frame-Options: DENY\nAccept: */*\nX-Debug: *\nCache-Control: no-store", "Accept: text/html,*/*;q=0.8",
		"* * * * * /usr/bin/job", "* 2 * * * /usr/bin/job", "* * *", "- - -", "---", "Password: ****", "pa**ss**word", "P*ssw*rd",
		"a | b", "|", "| a | b |", "id | name\n----+-----\n1 | bob", "true || false", "price* and cost*", "*Required",
		"/*\n * one\n * two\n */", "    ls **foo** *bar*", "\tls **foo**", "-v verbose", "-1", "2026.Q1",
		"was fixed in\n2026. The team", "array[0](x)", "[x](javascript:alert(1))", "[x](/relative)", "[](https://a.test)", "![shot](https://a.test/x.png)",
		"[a](https://a.test/x y)", "unclosed `code", "``", "**bold", "** spaced **", `\*escaped\*`, "https://a.test/*foo*?q=*bar*", "<b>not bold</b>",
	} {
		for _, b := range parseMarkdown(text) {
			if b.kind != mdFlow {
				t.Errorf("%q parsed as a block of kind %d", text, b.kind)
			}
		}
		if got := mdNotation(parseMarkdown(text)); got != text {
			t.Errorf("%q changed to %q", text, got)
		}
	}
}

func TestMarkdownParse(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"emphasis", "**Bold:** and *it* and ***both***, (**x**) *two words.*", "[b:Bold:] and [i:it] and [b:[i:both]], ([b:x]) [i:two words.]"},
		{"nested emphasis", "**bold *it*** *it **bold*** ***it* bold**", "[b:bold ][b:[i:it]] [i:it ][b:[i:bold]] [b:[i:it]][b: bold]"},
		{"glob in bold", "**Delete *.log files** in **/etc/passwd**", "[b:Delete *.log files] in [b:/etc/passwd]"},
		{"code is literal", "Run `a **b** * [x](https://a.test)` or ``x`y``", "Run [c:a **b** * [x](https://a.test)] or [c:x`y]"},
		{"links", "See [the **docs**](https://a.test/a_(b)?x=*1*). [https://a.test](https://a.test) [Mail](mailto:a@b.test)", "See the [b:docs] (https://a.test/a_(b)?x=*1*). https://a.test Mail (a@b.test)"},
		{"bold link keeps a plain address", "**[x](https://a.test)**", "[b:x] (https://a.test)"},
		{"redacted link text", "[[REDACTED]](https://a.test)", "[REDACTED] (https://a.test)"},
		{"lists", "Do:\n- one\n- two\n  - deep\n    more\n- three\nEnd", "Do:\n0 • one\n0 • two\n1 • deep\n  … more\n0 • three\nEnd"},
		{"editor puts blank lines between items", "1. a\n\n2. b\n\n   - c\n\nEnd", "0 1. a\n0 2. b\n1 • c\n\nEnd"},
		{"lazy numbering counts up", "1. a\n1. b\n   1. x\n   1. y\n1. c", "0 1. a\n0 2. b\n1 1. x\n1 2. y\n0 3. c"},
		{"typed numbers survive", "3. c\n4. d\n7. g", "0 3. c\n0 4. d\n0 7. g"},
		{"numbers continue after code", "1. a\n```sh\nls *x*\n```\n2. b", "0 1. a\nCODE ls *x*\n0 2. b"},
		{"fence under an item", "- a\n  ```\n  ls **x**\n    in\n  ```\n- b", "0 • a\nCODE ls **x**\n  in\n0 • b"},
		{"unclosed fence", "a\n```\n**b**", "a\nCODE **b**"},
		{"table", "Intro\n| A | B |\n|:--|--:|\n| **x** | `a|b` |\n| c \\| d |\nAfter", "Intro\nROW A ¦ B\nROW [b:x] ¦ [c:a|b]\nROW c | d ¦ \nAfter"},
		{"table never drops cells", "a | b\n--- | ---\n1 | 2 | 3", "ROW a ¦ b\nROW 1 ¦ 2 | 3"},
		{"CRLF", "- a\r\n- b\r\n", "0 • a\n0 • b"},
	} {
		if got := mdNotation(parseMarkdown(tc.text)); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

var (
	mdOwnTags = regexp.MustCompile(`</?(?:p|ul|ol|li|strong|em|code|pre|table|thead|tbody|tr|th|td)>|<br>|<li value="\d+">|<pre style="[^"<>]*">`)
	mdLetters = regexp.MustCompile(`[^\p{L}]+`)
)

func FuzzMarkdown(f *testing.F) {
	for _, seed := range []string{
		"**a** *b* `c` [d](https://e.test)\n\n- f\n  1. g\n\n| h | i |\n|---|---|\n| j | k |\n", "```\n**x**\n", "***a* b** *c **d***",
		"<script>alert(1)</script> **<img src=x onerror=alert(1)>** `</code><b>` [<i>](https://a.test/\"onclick=x)", "| <b> |\n| --- |\n| </td><script> |",
		"- a\n\t- b\n      - c\n  d\n1. e", "[[[a](https://b)](https://c)](https://d)", "\xff*\xfe*", "* **", "a\r\rb\r\n- c",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		blocks := parseMarkdown(text)
		html := htmlBlocks(blocks) + htmlCell(markdownCell(text))
		if rest := mdOwnTags.ReplaceAllString(html, ""); strings.ContainsAny(rest, `<>"'`) {
			t.Fatalf("%q put markup in the HTML: %q", text, rest)
		}
		if strings.Contains(text, "```") || strings.Contains(text, "](") || !utf8.ValidString(text) {
			return // the language of a fence and repeated addresses are left out
		}
		got := ""
		for _, l := range markdownCell(text) {
			got += spansText(l.spans)
		}
		if want := mdLetters.ReplaceAllString(text, ""); mdLetters.ReplaceAllString(got, "") != want {
			t.Fatalf("%q lost text: %q", text, got)
		}
	})
}

// A long line of unmatched markers must not take quadratic time.
// The finding editor saves headings and quotes as blocks of their own; the same
// markers inside pasted terminal output are not Markdown.
func TestMarkdownStandaloneHeadingsAndQuotes(t *testing.T) {
	blocks := parseMarkdown("## Root cause of `id`\n\nThe check is missing.\n\n> Vendor says *no fix*\n\n- item\n\n### After the list")
	if len(blocks) != 1 {
		t.Fatalf("blocks = %+v", blocks)
	}
	var got []mdLine
	for _, l := range blocks[0].lines {
		if len(l.spans) > 0 {
			got = append(got, l)
		}
	}
	want := [][]mdSpan{
		{{text: "Root cause of ", bold: true}, {text: "id", code: true}},
		{{text: "The check is missing."}},
		{{text: "Vendor says ", italic: true}, {text: "no fix", italic: true}},
		{{text: "item"}},
		{{text: "After the list", bold: true}},
	}
	if len(got) != len(want) {
		t.Fatalf("lines = %+v", got)
	}
	for i := range want {
		if !slices.Equal(got[i].spans, want[i]) {
			t.Errorf("line %d = %+v, want %+v", i, got[i].spans, want[i])
		}
	}
	if got[4].list {
		t.Error("a heading must end the list before it")
	}

	for _, typed := range []string{
		"# whoami\nroot",
		"Run as root:\n# id",
		"> GET / HTTP/1.1\n> Host: app.example.test\n< HTTP/1.1 200 OK",
		"#hashtag",
		"#### Four",
		">redirect",
		"#",
	} {
		var out []string
		for _, b := range parseMarkdown(typed) {
			for _, l := range b.lines {
				line := ""
				for _, s := range l.spans {
					if s.bold || s.italic || s.code {
						t.Errorf("%q was styled: %+v", typed, s)
					}
					line += s.text
				}
				out = append(out, line)
			}
		}
		if strings.Join(out, "\n") != typed {
			t.Errorf("%q printed as %q", typed, strings.Join(out, "\n"))
		}
	}
}

func TestMarkdownCoalescesLiteralTokens(t *testing.T) {
	literal := strings.Repeat("[", 4096)
	input := literal + " **bold** " + literal
	want := []mdSpan{{text: literal + " "}, {text: "bold", bold: true}, {text: " " + literal}}
	var got []mdSpan
	allocs := testing.AllocsPerRun(3, func() { got = mdInline(input) })
	if !slices.Equal(got, want) {
		t.Fatal("literal text or bold boundaries changed")
	}
	// Leave room for slice and buffer growth, but reject a copy per token.
	if allocs > 1000 {
		t.Errorf("coalescing literal tokens took %.0f allocations", allocs)
	}
}

func TestMarkdownHandlesHostileInput(t *testing.T) {
	for _, unit := range []string{"*a ", "**a ", "*a **b ", "x** ", "`", "[", "[a](https://b", "](https://a)[", "[[a](https://b)", "1. a\n", "|a", "- a\n  1. b\n", "`a``"} {
		t.Run(unit, func(t *testing.T) {
			t.Parallel()
			text := strings.Repeat(unit, 200_000/len(unit)) // the longest section allowed
			start := time.Now()
			htmlBlocks(parseMarkdown(text))
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("%q repeated took %v", unit, took)
			}
		})
	}
}

func markdownModel() *DocumentModel {
	m := fixtureModel()
	text := "Set **require owner** and *never* `trust_id`:\n\n1. First\n2. Second\n   - Nested point\n\n| Role | Result |\n| --- | --- |\n| Viewer | **Fail** |\n\nRead [the guide](https://docs.example.test/a?b=1&c=2). Keep snake_case and 2 * 3 * 4.\n\n```\nls **literal**\n```"
	m.Findings[0].TechnicalDetail = ptr(text)
	m.Findings[0].AffectedAssets = []string{"*wildcard* **asset**"}
	m.Recommendations = []Recommendation{{"WEB-001", "Title *kept*", "high", "Do **this**:\n- step one"}}
	m.Sections = []ModelSection{
		{Definition: sec("intro", "prose", "Introduction"), Content: ptr(text)},
		{Definition: sec("findings", "findings", "Findings")},
		{Definition: sec("recs", "recommendations", "Recommendations")},
	}
	m.Signatures = nil
	return m
}

func TestMarkdownRendersTheSameInEveryDocument(t *testing.T) {
	m := markdownModel()
	pdfRunsAll := pdfRuns(t, mustRender(t, m, "pdf"))
	pdf := pdfText(pdfRunsAll)
	docx := assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"]
	html := RenderHTML(m)
	stripped := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(docx, "")

	for format, text := range map[string]string{"pdf": pdf, "docx": stripped, "html": regexp.MustCompile(`<[^>]+>`).ReplaceAllString(html, "")} {
		for _, want := range []string{"Set require owner and never trust_id:", "snake_case and 2 * 3 * 4", "ls **literal**", "*wildcard* **asset**", "Title *kept*", "Do this:"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s is missing %q", format, want)
			}
		}
		if n := strings.Count(text, "the guide (https://docs.example.test/a?b=1"); n != 2 {
			t.Errorf("%s prints the link and its address %d times, want 2", format, n)
		}
		for _, raw := range []string{"**require", "*never*", "`trust_id`", "| --- |", "](https", "**this**", "- step one"} {
			if strings.Contains(text, raw) {
				t.Errorf("%s prints the Markdown %q", format, raw)
			}
		}
	}

	fonts := map[string]string{}
	left := map[string]float64{}
	for _, r := range pdfRunsAll {
		fonts[strings.TrimSpace(r.text)] = r.font
		left[strings.TrimSpace(r.text)] = r.x
	}
	if fonts["require owner"] != "Helvetica-Bold" || fonts["never"] != "Helvetica-Oblique" || !strings.Contains(strings.ToLower(fonts["trust_id"]), "code") {
		t.Errorf("PDF styles: %q %q %q", fonts["require owner"], fonts["never"], fonts["trust_id"])
	}
	if !(left["First"] > left["1."] && left["Second"] == left["First"] && left["Nested point"] > left["First"]) {
		t.Errorf("PDF list indents: %v %v %v", left["1."], left["First"], left["Nested point"])
	}
	for _, want := range []string{
		`<w:rPr><w:b/></w:rPr><w:t xml:space="preserve">require owner</w:t>`,
		`<w:rPr><w:i/></w:rPr><w:t xml:space="preserve">never</w:t>`,
		`w:cs="Courier New"/></w:rPr><w:t xml:space="preserve">trust_id</w:t>`,
		`<w:ind w:left="720" w:hanging="360"/></w:pPr><w:r><w:t xml:space="preserve">–</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t xml:space="preserve">Nested point</w:t>`,
		`<w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Fail</w:t></w:r></w:p></w:tc></w:tr></w:tbl>`,
	} {
		if !strings.Contains(docx, want) {
			t.Errorf("DOCX is missing %s", want)
		}
	}
	for _, want := range []string{
		"<strong>require owner</strong> and <em>never</em> <code>trust_id</code>:</p>",
		`<ol><li value="1">First</li><li value="2">Second<ul><li>Nested point</li></ul></li></ol>`,
		"<th>Role</th><th>Result</th></tr></thead><tbody><tr><td>Viewer</td><td><strong>Fail</strong></td>",
		"the guide (https://docs.example.test/a?b=1&amp;c=2)",
		"<td><p>Do <strong>this</strong>:</p><ul><li>step one</li></ul></td>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML is missing %s", want)
		}
	}
	if md := RenderMarkdown(m); strings.Count(md, *m.Findings[0].TechnicalDetail) != 2 {
		t.Error("the Markdown export does not keep the source text")
	}
}

func TestMarkdownNeverBecomesRawHTML(t *testing.T) {
	m := markdownModel()
	hostile := "**<script>alert(1)</script>** `<img src=x onerror=alert(1)>` [<b>x</b>](https://a.test/\"><script>)\n\n- <svg/onload=alert(1)>\n\n| <iframe> |\n| --- |\n| </td><script> |\n\n[y](javascript:alert(1))"
	m.Sections[0].Content = ptr(hostile)
	m.Findings[0].TechnicalDetail, m.Findings[0].ExecutiveSummary = ptr(hostile), ptr(hostile)
	m.Recommendations[0].Remediation = hostile
	html := RenderHTML(m)
	if found := regexp.MustCompile(`(?i)<(?:script|img|svg|iframe|b|a)[\s/>]`).FindString(html); found != "" {
		t.Fatalf("user text became the tag %q", found)
	}
	assertValidZipXML(t, mustRender(t, m, "docx"))
}

func TestStoredValuesAreShownAsLabels(t *testing.T) {
	for value, want := range map[string]string{
		"in_scope": "In scope", "out_of_scope": "Out of scope", "excluded": "Excluded", "client_visible": "Client visible", "informational": "Informational",
		"ready_for_retest": "Ready for retest", "qa_approved": "QA approved", "web_application": "Web application", "api": "API", "ip_range": "IP range",
		"iPhone 15": "iPhone 15", "Active Directory": "Active Directory", "image/png": "image/png", "10.0.0.0/8": "10.0.0.0/8", "TLP:AMBER": "TLP:AMBER", "": "",
	} {
		if got := displayLabel(value); got != want {
			t.Errorf("displayLabel(%q) = %q, want %q", value, got, want)
		}
	}

	m := fixtureModel()
	m.Scope = append(m.Scope, ScopeRow{"Billing", "in_scope.example.test", "out_of_scope"})
	m.Assets[0].Criticality = ptr("critical")
	m.Evidence[0].Classification = "client_visible"
	m.Recommendations = []Recommendation{{"WEB-001", "Title", "medium", "Fix."}}
	m.RiskMatrix = &RiskMatrix{Likelihood: []RiskAxis{{"rare", "Rare", 1}, {"likely", "Likely", 2}}, Impact: []RiskAxis{{"major", "Major", 1}},
		Ratings: []RiskRating{{"rare", "major", "low", "Low", ""}, {"likely", "major", "high", "Severe", ""}}}
	m.Findings[0].Status = "ready_for_retest"
	m.Sections = append(m.Sections, ModelSection{Definition: sec("recs", "recommendations", "Recommendations")}, ModelSection{Definition: sec("matrix", "risk_matrix", "Risk matrix")})
	stored, _ := json.Marshal(m)

	raw := regexp.MustCompile(`\bout_of_scope\b|\bin_scope\b[^.]|client_visible|ready_for_retest|\b(?:critical|high|medium|low|informational)\b[ |:]`)
	tags := regexp.MustCompile(`<[^>]+>`)
	office := func(format, prefix string) string {
		out := ""
		for name, body := range assertValidZipXML(t, mustRender(t, m, format)) {
			if strings.HasPrefix(name, prefix) {
				out += tags.ReplaceAllString(body, " ") + "\n"
			}
		}
		return out
	}
	html := RenderHTML(m)
	documents := map[string]string{
		"pdf": pdfText(pdfRuns(t, mustRender(t, m, "pdf"))), "docx": office("docx", "word/document"), "html": tags.ReplaceAllString(html[strings.Index(html, "<body>"):], " "),
		"markdown": RenderMarkdown(m), "xlsx": office("xlsx", "xl/worksheets/"), "pptx": office("pptx", "ppt/slides/slide"),
	}
	for format, text := range documents {
		text = strings.ReplaceAll(text, "high-severity", "")
		if found := raw.FindString(text); found != "" {
			t.Errorf("%s shows the stored value %q", format, found)
		}
		wants := []string{"In scope", "Out of scope", "Client visible", "Critical", "Medium", "Severe (High)", "Informational", "in_scope.example.test"}
		switch format {
		case "xlsx":
			wants = []string{"High", "Ready for retest"}
		case "pptx":
			wants = []string{"Critical findings", "High findings"}
		}
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s is missing the label %q", format, want)
			}
		}
		if strings.Contains(text, "Low (Low)") {
			t.Errorf("%s repeats the rating", format)
		}
	}
	if after, _ := json.Marshal(m); !bytes.Equal(stored, after) {
		t.Error("rendering changed the stored model")
	}
	if j := string(mustRender(t, m, "json")); !strings.Contains(j, `"status": "out_of_scope"`) || !strings.Contains(j, `"classification": "client_visible"`) {
		t.Error("the JSON export no longer holds the stored values")
	}
}

// assertPackageResolves checks an Office file the way Office does on opening:
// every relationship leads to a part, every r:id has a relationship and every
// part has a content type.
func assertPackageResolves(t *testing.T, files map[string]string) {
	t.Helper()
	attr := func(tag, name string) string {
		if found := regexp.MustCompile(`\b` + name + `="([^"]*)"`).FindStringSubmatch(tag); found != nil {
			return found[1]
		}
		return ""
	}
	defaults, overrides := map[string]string{}, map[string]string{}
	for _, tag := range regexp.MustCompile(`<(?:Default|Override) [^>]+>`).FindAllString(files["[Content_Types].xml"], -1) {
		if part := attr(tag, "PartName"); part != "" {
			overrides[strings.TrimPrefix(part, "/")] = attr(tag, "ContentType")
		} else {
			defaults[attr(tag, "Extension")] = attr(tag, "ContentType")
		}
	}
	for part := range overrides {
		if _, ok := files[part]; !ok {
			t.Errorf("content type for the missing part %s", part)
		}
	}
	reached := map[string]bool{"[Content_Types].xml": true}
	ids := map[string]map[string]bool{}
	for name, body := range files {
		if !strings.HasSuffix(name, ".rels") {
			if contentType := overrides[name]; name != "[Content_Types].xml" && (contentType == "" && defaults[strings.TrimPrefix(path.Ext(name), ".")] == "" || strings.HasSuffix(name, ".xml") && contentType == "") {
				t.Errorf("%s has no content type of its own", name)
			}
			continue
		}
		source := path.Join(path.Dir(path.Dir(name)), strings.TrimSuffix(path.Base(name), ".rels"))
		if _, ok := files[source]; !ok && name != "_rels/.rels" {
			t.Errorf("%s describes a missing part", name)
		}
		ids[source] = map[string]bool{}
		for _, tag := range regexp.MustCompile(`<Relationship [^>]+>`).FindAllString(body, -1) {
			target := path.Join(path.Dir(source), attr(tag, "Target"))
			if _, ok := files[target]; !ok {
				t.Errorf("%s points at the missing part %s", name, target)
			}
			if ids[source][attr(tag, "Id")] {
				t.Errorf("%s repeats %s", name, attr(tag, "Id"))
			}
			ids[source][attr(tag, "Id")] = true
			reached[target] = true
		}
	}
	for name, body := range files {
		if strings.HasSuffix(name, ".rels") {
			continue
		}
		if !reached[name] {
			t.Errorf("nothing refers to %s", name)
		}
		for _, id := range regexp.MustCompile(`r:(?:id|embed)="([^"]+)"`).FindAllStringSubmatch(body, -1) {
			if !ids[name][id[1]] {
				t.Errorf("%s uses the undefined relationship %s", name, id[1])
			}
		}
	}
}

func TestOfficePackagesResolve(t *testing.T) {
	m := fixtureModel()
	m.LogoDataURI = ptr(onePixelPNG)
	m.Theme.HeadingFont, m.Theme.PrimaryColour = `Bad"<Font`, "red"
	for _, format := range []string{"pptx", "docx", "xlsx"} {
		t.Run(format, func(t *testing.T) { assertPackageResolves(t, assertValidZipXML(t, mustRender(t, m, format))) })
	}
}

func TestPPTXHasMasterLayoutAndTheme(t *testing.T) {
	files := assertValidZipXML(t, mustRender(t, fixtureModel(), "pptx"))
	relType := func(part, kind, target string) {
		t.Helper()
		if !strings.Contains(files[part], `/relationships/`+kind+`" Target="`+target+`"`) {
			t.Errorf("%s has no %s relationship to %s", part, kind, target)
		}
	}
	relType("ppt/_rels/presentation.xml.rels", "slideMaster", "slideMasters/slideMaster1.xml")
	relType("ppt/slideMasters/_rels/slideMaster1.xml.rels", "theme", "../theme/theme1.xml")
	relType("ppt/slideMasters/_rels/slideMaster1.xml.rels", "slideLayout", "../slideLayouts/slideLayout1.xml")
	relType("ppt/slideLayouts/_rels/slideLayout1.xml.rels", "slideMaster", "../slideMasters/slideMaster1.xml")
	slides := 0
	for name, body := range files {
		if !strings.HasPrefix(name, "ppt/slides/slide") {
			continue
		}
		slides++
		relType("ppt/slides/_rels/"+path.Base(name)+".rels", "slideLayout", "../slideLayouts/slideLayout1.xml")
		if strings.Count(body, `<p:ph type="title"/>`) != 1 || strings.Count(body, `<p:ph type="body" idx="1"/>`) != 1 {
			t.Errorf("%s does not fill the layout's title and body", name)
		}
	}
	if slides != 6 {
		t.Errorf("got %d slides, want 6", slides)
	}
	order := regexp.MustCompile(`(?s)<p:sldMasterIdLst>.*<p:sldIdLst>.*<p:sldSz .*<p:notesSz `)
	if !order.MatchString(files["ppt/presentation.xml"]) {
		t.Error("presentation.xml is missing a required element or has them out of order")
	}
	theme := files["ppt/theme/theme1.xml"]
	for _, list := range []string{"fillStyleLst", "lnStyleLst", "effectStyleLst", "bgFillStyleLst"} {
		body := regexp.MustCompile(`<a:` + list + `>(.*?)</a:` + list + `>`).FindStringSubmatch(theme)
		if body == nil || len(regexp.MustCompile(`<a:(?:solidFill|ln |effectStyle)`).FindAllString(body[1], -1)) < 3 {
			t.Errorf("theme %s needs three entries", list)
		}
	}
}

func TestPDFTablesIncludeCriticalityAndHashes(t *testing.T) {
	hash := strings.Repeat("0123456789abcdef", 4)
	for _, size := range []string{"A4", "LETTER"} {
		m := fixtureModel()
		m.Theme.PageSize = ptr(size)
		m.Assets = []AssetRow{{"Payments gateway", "api", "arn:aws:apigateway:ap-southeast-2::/restapis/" + strings.Repeat("a1b2c3", 8), ptr("critical")}, {"Kiosk", "device", "10.20.30.40", nil}}
		m.Evidence = []EvidenceRow{{"2026-06-18_tenant-b_invoice_export_response_body_redacted_final.png", "application/vnd.ms-powerpoint", "client_visible", hash}}
		m.Sections = []ModelSection{{Definition: sec("assets", "assets", "Assets")}, {Definition: sec("evidence", "evidence", "Evidence")}}
		runs := pdfRuns(t, mustRender(t, m, "pdf"))
		right := pdfPageSizes[size][0] - pdfMarginSide
		text, hashColumn := pdfText(runs), 0.0
		for _, r := range runs {
			if r.text == "SHA-256" {
				hashColumn = r.x
			}
			if r.x > right {
				t.Errorf("%s: %q starts outside the margin", size, r.text)
			}
		}
		for _, want := range []string{"AssetTypeIdentifierCriticality", "FileTypeClassificationSHA-256", "Critical", "Client visible"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s is missing %q", size, want)
			}
		}
		// The whole digest has to be there, in lines long enough to compare.
		printed, lines := "", 0
		for _, r := range runs {
			if hashColumn > 0 && r.x == hashColumn && r.text != "SHA-256" {
				printed += r.text
				lines++
			}
		}
		if printed != hash || lines > 4 {
			t.Errorf("%s prints the hash as %q over %d lines", size, printed, lines)
		}
	}
}

func TestDocumentsOmitEmptySections(t *testing.T) {
	m := fixtureModel()
	m.Scope, m.Evidence, m.Recommendations = nil, nil, nil
	pageBreak := ModelSection{Definition: sec("break", "page_break", "")}
	broken := withBreak(sec("e6", "appendix", "Empty appendix"))
	m.Sections = []ModelSection{
		m.Sections[0],
		{Definition: sec("toc", "table_of_contents", "Table of contents")},
		{Definition: sec("e1", "prose", "Empty prose"), Content: ptr(" \n\t")},
		{Definition: sec("intro", "prose", "Introduction"), Content: ptr("Text.")},
		pageBreak,
		{Definition: sec("e2", "scope", "Empty scope")},
		pageBreak,
		{Definition: sec("chart", "chart", "Severity overview")},
		{Definition: sec("e3", "evidence", "Empty evidence")},
		{Definition: sec("e4", "code", "Empty code"), Content: ptr("\n")},
		{Definition: sec("e5", "image", "Empty screenshot")},
		{Definition: broken, Content: ptr("")},
		{Definition: sec("findings", "findings", "Findings")},
		{Definition: sec("e7", "recommendations", "Empty recommendations")},
		{Definition: sec("accept", "prose", "Client sign-off")},
		pageBreak,
		{Definition: sec("e8", "glossary", "Empty glossary")},
	}
	stored, _ := json.Marshal(m)
	runs := pdfRuns(t, mustRender(t, m, "pdf"))
	documents := map[string]string{
		"pdf": pdfText(runs), "html": RenderHTML(m), "markdown": RenderMarkdown(m),
		"docx": assertValidZipXML(t, mustRender(t, m, "docx"))["word/document.xml"],
	}
	for format, text := range documents {
		if found := regexp.MustCompile(`Empty \w+`).FindString(text); found != "" {
			t.Errorf("%s still announces %q", format, found)
		}
		for i, title := range []string{"Introduction", "Severity overview", "Findings", "Client sign-off", "Approvals and signatures"} {
			if entry := fmt.Sprintf("%d. %s", i+1, title); !strings.Contains(text, entry) {
				t.Errorf("%s contents are missing %q", format, entry)
			}
			if strings.Count(text, title) < 2 {
				t.Errorf("%s has no heading for %q", format, title)
			}
		}
	}
	if n := strings.Count(documents["docx"], `<w:br w:type="page"/>`); n != 2 { // after the cover and before the chart
		t.Errorf("DOCX has %d page breaks, want 2", n)
	}
	if n := strings.Count(documents["html"], `class="section page-break"`); n != 1 {
		t.Errorf("HTML has %d page breaks, want 1", n)
	}
	body := map[int]bool{} // pages with more than the header, footer and watermark
	for _, r := range runs {
		if r.y < 720 && r.y > 100 && r.size != 54 {
			body[r.page] = true
		}
	}
	if last := runs[len(runs)-1].page; last != len(body) {
		t.Errorf("PDF has %d pages but only %d with content", last, len(body))
	}
	if after, _ := json.Marshal(m); !bytes.Equal(stored, after) {
		t.Error("rendering changed the stored model")
	}
	if !strings.Contains(string(mustRender(t, m, "json")), "Empty glossary") {
		t.Error("the JSON export lost a section")
	}

	m.Sections, m.Signatures = []ModelSection{{Definition: sec("toc", "table_of_contents", "Table of contents")}, {Definition: sec("e1", "prose", "Empty prose")}}, nil
	if html := RenderHTML(m); strings.Contains(html, "<h2>") {
		t.Error("a contents list with no entries is still printed")
	}
	for _, format := range Formats {
		mustRender(t, m, format)
	}
}

func makeRawPNG(width, height uint32, bitDepth, colorType, interlace byte, truncateIDAT bool) []byte {
	chunk := func(ctype string, payload []byte) []byte {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(payload)))
		buf.WriteString(ctype)
		buf.Write(payload)
		crc := crc32.ChecksumIEEE(append([]byte(ctype), payload...))
		_ = binary.Write(&buf, binary.BigEndian, crc)
		return buf.Bytes()
	}
	var ihdr bytes.Buffer
	_ = binary.Write(&ihdr, binary.BigEndian, width)
	_ = binary.Write(&ihdr, binary.BigEndian, height)
	ihdr.Write([]byte{bitDepth, colorType, 0, 0, interlace})
	var idat []byte
	if truncateIDAT {
		idat = []byte{0x78, 0x9c, 0x01, 0x02}
	} else {
		bps := 3
		if colorType == 0 {
			bps = 1
		}
		if bitDepth == 16 {
			bps *= 2
		}
		var raw bytes.Buffer
		if interlace == 1 {
			// Valid 1x1 Adam7 interlaced PNG (only pass 1 contains the single pixel).
			raw.WriteByte(0)
			raw.Write(bytes.Repeat([]byte{0x40}, bps))
		} else {
			row := append([]byte{0}, bytes.Repeat([]byte{0x40}, int(width)*bps)...)
			for range int(height) {
				raw.Write(row)
			}
		}
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		_, _ = zw.Write(raw.Bytes())
		_ = zw.Close()
		idat = z.Bytes()
	}
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	out.Write(chunk("IHDR", ihdr.Bytes()))
	out.Write(chunk("IDAT", idat))
	out.Write(chunk("IEND", nil))
	return out.Bytes()
}

func TestLoadReportImageNormalisesInterlacedAnd16BitPNGAndRejectsCorruptData(t *testing.T) {
	interlacedURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(makeRawPNG(1, 1, 8, 2, 1, false))
	sixteenBitURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(makeRawPNG(4, 4, 16, 2, 0, false))
	corruptURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(makeRawPNG(10, 10, 8, 2, 0, true))

	for _, tc := range []struct {
		name string
		uri  string
	}{
		{"interlaced", interlacedURI},
		{"16bit", sixteenBitURI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img, err := loadReportImage(tc.uri)
			if err != nil {
				t.Fatalf("loadReportImage(%s) failed: %v", tc.name, err)
			}
			if img == nil || img.kind != "png" || len(img.bytes) < 29 || img.bytes[24] != 8 || img.bytes[28] != 0 {
				t.Fatalf("expected normalised 8-bit non-interlaced PNG for %s", tc.name)
			}
			m := fixtureModel()
			shot := sec("shot", "image", "Screenshot")
			shot.Options = map[string]any{"imageDataUri": tc.uri}
			m.Sections = []ModelSection{{Definition: sec("cover", "cover", "Cover")}, {Definition: shot, Content: ptr("Proof")}}
			if _, err := RenderPDF(m); err != nil {
				t.Fatalf("RenderPDF(%s) failed: %v", tc.name, err)
			}
			if _, err := RenderDOCX(m); err != nil {
				t.Fatalf("RenderDOCX(%s) failed: %v", tc.name, err)
			}
		})
	}

	if _, err := loadReportImage(corruptURI); err == nil || !strings.Contains(err.Error(), "corrupted") {
		t.Fatalf("expected corrupt PNG rejection from loadReportImage, got %v", err)
	}
	badSections := []SectionDefinition{{ID: "bad", Type: "image", Options: map[string]any{"imageDataUri": corruptURI}}}
	if _, err := ParseReportSections(badSections); err == nil {
		t.Fatal("expected ParseReportSections to reject corrupt PNG data URI")
	}
}
