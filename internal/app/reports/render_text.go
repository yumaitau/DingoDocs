package reports

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Byte-for-byte ports of renderReportHtml and renderReportMarkdown
// (src/server/services/report-renderers.ts). The live preview, the stored
// HTML/Markdown exports and the golden fixture all rely on identical output.

// MediaTypes mirrors reportMediaTypes.
var MediaTypes = map[string]string{
	"pdf":      "application/pdf",
	"docx":     "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"html":     "text/html; charset=utf-8",
	"markdown": "text/markdown; charset=utf-8",
	"json":     "application/json; charset=utf-8",
	"xlsx":     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"pptx":     "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}

// Formats mirrors reportFormats (order matters for the UI).
var Formats = []string{"pdf", "docx", "html", "markdown", "json", "xlsx", "pptx"}

// IsFormat reports a known export format.
func IsFormat(f string) bool {
	_, ok := MediaTypes[f]
	return ok
}

// Render mirrors renderReport.
func Render(m *DocumentModel, format string) ([]byte, error) {
	switch format {
	case "pdf":
		return RenderPDF(m)
	case "docx":
		return RenderDOCX(m)
	case "html":
		return []byte(RenderHTML(m)), nil
	case "markdown":
		return []byte(RenderMarkdown(m)), nil
	case "xlsx":
		return renderXLSX(m), nil
	case "pptx":
		return renderPPTX(m), nil
	}
	return jsonIndent(m)
}

// jsonIndent mirrors JSON.stringify(model, null, 2) (no HTML escaping).
func jsonIndent(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}

var (
	safeFontPattern = regexp.MustCompile(`^[a-zA-Z0-9 ,'-]{1,80}$`)
	cssAngle        = regexp.MustCompile(`[<>\\]`)
	cssComment      = regexp.MustCompile(`/\*[\s\S]*?\*/`)
	cssURL          = regexp.MustCompile(`(?i)url\s*\(`)
	cssImageSet     = regexp.MustCompile(`(?i)(?:-webkit-)?image-set\s*\(`)
	cssExpression   = regexp.MustCompile(`(?i)expression`)
	cssJavascript   = regexp.MustCompile(`(?i)javascript:`)
	cssBehavior     = regexp.MustCompile(`(?i)behavior`)
	cssMozBinding   = regexp.MustCompile(`(?i)-moz-binding`)
	backtickRuns    = regexp.MustCompile("`+")
)

func escapeHTML(v string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(v)
}

func safeColour(v, fallback string) string {
	if hexColour.MatchString(v) {
		return v
	}
	return fallback
}

// readableOnWhite darkens a brand colour until it reaches WCAG AA contrast
// (4.5:1) as text on white, keeping its hue. Colours that already pass are
// returned unchanged.
func readableOnWhite(hex string) string {
	r, g, b := hexRGB(hex)
	channel := func(v float64) float64 {
		v /= 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	for scale := 1.0; scale > 0; scale -= 0.02 {
		dr, dg, db := math.Floor(float64(r)*scale), math.Floor(float64(g)*scale), math.Floor(float64(b)*scale)
		luminance := 0.2126*channel(dr) + 0.7152*channel(dg) + 0.0722*channel(db)
		if 1.05/(luminance+0.05) >= 4.5 {
			if scale == 1 {
				return hex
			}
			return fmt.Sprintf("#%02x%02x%02x", int(dr), int(dg), int(db))
		}
	}
	return "#000000"
}

func safeHex(v, fallback string) string {
	return strings.ToUpper(safeColour(v, "#"+fallback)[1:])
}

func safeFont(v string) string {
	if safeFontPattern.MatchString(v) && utf16Len(v) <= 80 && strings.Count(v, "'")%2 == 0 {
		return v
	}
	return "Arial"
}

func sanitiseCSS(v string) string {
	converged := false
	for range 64 {
		prev := v
		v = cssAngle.ReplaceAllString(v, "")
		v = strings.ReplaceAll(v, "@", "")
		v = cssComment.ReplaceAllString(v, "")
		v = cssExpression.ReplaceAllString(v, "")
		v = cssJavascript.ReplaceAllString(v, "")
		v = cssBehavior.ReplaceAllString(v, "")
		v = cssMozBinding.ReplaceAllString(v, "")
		v = cssURL.ReplaceAllString(v, "blocked(")
		v = cssImageSet.ReplaceAllString(v, "blocked(")
		if v == prev {
			converged = true
			break
		}
	}
	if !converged {
		return ""
	}
	return sliceUTF16(v, 50_000)
}

// sliceUTF16 mirrors String.prototype.slice(0, n) on UTF-16 code units.
func sliceUTF16(v string, n int) string {
	units := 0
	for i, r := range v {
		w := 1
		if r >= 0x10000 {
			w = 2
		}
		if units+w > n {
			return v[:i]
		}
		units += w
	}
	return v
}

func safeBodySize(size float64) float64 {
	if math.IsNaN(size) || math.IsInf(size, 0) || size <= 0 {
		return 11
	}
	if size > 72 {
		return 72
	}
	return size
}

// jsNumber formats a float like JS Number#toString for ordinary magnitudes.
func jsNumber(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "0"
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// RenderHTML mirrors renderReportHtml.
func RenderHTML(m *DocumentModel) string {
	primary := safeColour(m.Theme.PrimaryColour, "#174b6b")
	accent := safeColour(m.Theme.AccentColour, "#d59b2d")
	var parts []string
	for _, s := range m.Sections {
		parts = append(parts, renderHTMLSection(m, s.Definition, s.Content))
	}
	sections := strings.Join(parts, "\n")
	customCSS := sanitiseCSS(deref(m.Theme.CustomCSS))
	heading := safeFont(m.Theme.HeadingFont)
	kicker := "var(--accent)"
	if readable := readableOnWhite(accent); readable != accent {
		kicker = readable
	}
	title := "var(--primary)"
	if readable := readableOnWhite(primary); readable != primary {
		title = readable
	}
	var b strings.Builder
	b.WriteString("<!doctype html>\n")
	b.WriteString(`<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` + "\n")
	b.WriteString("<title>" + escapeHTML(m.Title) + "</title><style>\n")
	b.WriteString(":root{--primary:" + primary + ";--accent:" + accent + "}*{box-sizing:border-box}body{margin:0;color:#17202a;background:#eef2f5;font-family:" + safeFont(m.Theme.BodyFont) + ",Arial,sans-serif;font-size:" + jsNumber(safeBodySize(m.Theme.BodySize)) + "px;line-height:1.55}.report{width:min(900px,100%);margin:0 auto;background:white;min-height:100vh;padding:64px 72px;overflow-wrap:break-word}.cover{min-height:780px;display:flex;flex-direction:column;justify-content:center;border-top:8px solid var(--primary)}.kicker{color:" + kicker + ";font-weight:700;text-transform:uppercase;letter-spacing:.12em}.cover h1{font:700 44px/1.12 " + heading + ",Arial,sans-serif;color:" + title + ";margin:16px 0}.meta{color:#53616d}.classification{margin-top:auto;border:1px solid #cbd5dc;padding:10px;text-align:center;font-weight:700}.logo{align-self:flex-start;max-width:100%;max-height:56px;object-fit:contain;margin-bottom:18px}.toc{list-style:none;padding-left:0}.section{padding:32px 0;border-top:1px solid #dce3e8}.section.page-break{break-before:page}.section h2{font:700 26px/1.2 " + heading + ",Arial,sans-serif;color:" + title + "}.finding{margin:24px 0;padding:20px;border-left:5px solid var(--accent);background:#f7f9fa}.severity{display:inline-block;border-radius:999px;padding:3px 9px;background:#e8eef2;font-size:12px;font-weight:700;text-transform:uppercase}table{border-collapse:collapse;width:100%;margin:16px 0}th,td{border:1px solid #cbd5dc;padding:10px;text-align:left;vertical-align:top}td{min-width:9em;overflow-wrap:anywhere}td>p,td>ul,td>ol{margin:0 0 .4em}ul,ol{padding-left:1.6em}th{background:#eef3f6;color:" + title + "}.chart{margin:16px 0}.chart svg{max-width:100%;height:auto}.watermark{position:fixed;inset:45% 0 auto;transform:rotate(-28deg);text-align:center;font-size:70px;font-weight:700;color:rgba(80,90,100,.08);pointer-events:none}.signatures{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:40px;margin-top:50px}.signature{border-top:1px solid #475569;padding-top:8px}@media print{body{background:white}.report{width:100%;padding:0}.cover,h2,h3,h4{break-inside:avoid}.cover{break-after:page}h2,h3,h4{break-after:avoid}tr,figure,.chart,.signature{break-inside:avoid}}" + customCSS + "\n")
	b.WriteString("</style></head><body>")
	if deref(m.Theme.Watermark) != "" {
		b.WriteString(`<div class="watermark">` + escapeHTML(*m.Theme.Watermark) + "</div>")
	}
	b.WriteString(`<main class="report">` + sections)
	if len(m.Signatures) > 0 {
		b.WriteString(`<section class="section"><h2>Approvals and signatures</h2><div class="signatures">`)
		for _, s := range m.Signatures {
			b.WriteString(`<div class="signature">` + escapeHTML(s.Label) + " - " + escapeHTML(s.Role) + "</div>")
		}
		b.WriteString("</div></section>")
	}
	b.WriteString("</main></body></html>")
	return b.String()
}

func pageBreakBefore(d SectionDefinition) bool {
	v, ok := d.Options["pageBreakBefore"].(bool)
	return ok && v
}

func renderHTMLSection(m *DocumentModel, d SectionDefinition, content *string) string {
	primary := safeColour(m.Theme.PrimaryColour, "#174b6b")
	if d.Type == "cover" {
		var b strings.Builder
		b.WriteString(`<section class="cover">`)
		if logo := SafeLogoDataURI(m.LogoDataURI); logo != nil {
			b.WriteString(`<img class="logo" alt="" src="` + escapeHTML(*logo) + `">`)
		}
		b.WriteString(`<p class="kicker">` + escapeHTML(m.OrganisationName) + "</p>")
		if deref(m.Tagline) != "" {
			b.WriteString(`<p class="meta">` + escapeHTML(*m.Tagline) + "</p>")
		}
		b.WriteString("<h1>" + escapeHTML(m.Title) + `</h1><p class="meta">` + escapeHTML(m.ClientName) + " | " + escapeHTML(m.EngagementReference) + "</p>")
		if deref(m.StartDate) != "" || deref(m.EndDate) != "" {
			b.WriteString(`<p class="meta">Testing window: ` + escapeHTML(or(m.StartDate, "not recorded")) + " – " + escapeHTML(or(m.EndDate, "not recorded")) + "</p>")
		}
		if m.Exam != nil {
			b.WriteString("<p>" + escapeHTML(m.Exam.CandidateName) + "<br>" + escapeHTML(m.Exam.CandidateEmail) + "<br>" + escapeHTML(m.Exam.OSID) + "</p>")
		}
		b.WriteString(`<p class="classification">` + escapeHTML(m.Classification) + "</p></section>")
		return b.String()
	}
	if d.Type == "page_break" {
		return `<div class="section page-break"></div>`
	}
	body := htmlBlocks(parseMarkdown(deref(content)))
	if d.Type == "code" {
		body = htmlCode(deref(content))
	}
	if d.Type == "image" {
		uri := SafeReportImage(d.Options["imageDataUri"])
		img := ""
		if uri != "" {
			alt := or(d.Title, "Screenshot")
			if content != nil {
				alt = markdownPlain(*content)
			}
			img = `<img alt="` + escapeHTML(alt) + `" src="` + uri + `" style="max-width:100%;height:auto">`
		}
		body = "<figure>" + img + "<figcaption>" + htmlCell(markdownCell(deref(content))) + "</figcaption></figure>"
	}
	if d.Type == "findings" {
		for _, f := range m.Findings {
			var fields strings.Builder
			for _, fb := range recordedFieldBlocks(f) {
				fields.WriteString("<h4>" + escapeHTML(fb.Label) + "</h4>" + htmlBlocks(fb.blocks()))
			}
			cvss := ""
			if deref(f.CVSSScore) != "" || deref(f.CVSSVector) != "" {
				cvss = "<p><strong>CVSS:</strong> " + escapeHTML(deref(f.CVSSScore)) + " " + escapeHTML(deref(f.CVSSVector)) + "</p>"
			}
			body += `<article class="finding"><span class="severity">` + escapeHTML(displayLabel(f.Severity)) + "</span><h3>" + escapeHTML(f.Identifier) + ": " + escapeHTML(f.Title) + "</h3>" + htmlBlocks(parseMarkdown(deref(f.ExecutiveSummary))) + fields.String() + cvss + "</article>"
		}
	}
	switch d.Type {
	case "scope":
		body += htmlTable([]string{"Name", "Value", "Status"}, scopeRows(m))
	case "assets":
		body += htmlTable([]string{"Asset", "Type", "Identifier", "Criticality"}, assetRows(m, true))
	case "evidence":
		body += htmlTable([]string{"File", "Type", "Classification", "SHA-256"}, evidenceRows(m, true))
	case "chart":
		body += htmlSeverityChart(m.SeverityCounts, primary)
	case "risk_matrix":
		body += htmlSeverityChart(m.SeverityCounts, primary)
		body += htmlTable([]string{"Severity", "Findings"}, SeverityChartRows(m.SeverityCounts))
		if m.RiskMatrix != nil {
			h, r := RiskMatrixTable(m.RiskMatrix)
			body += htmlTable(h, r)
		}
	}
	if extra := structuredSection(m, d.Type); extra != nil {
		if extra.kind == "table" {
			body += htmlCellTable(plainRow(extra.headers), extra.cells())
		} else {
			body += `<ol class="toc">`
			for _, item := range extra.items {
				body += "<li>" + escapeHTML(item) + "</li>"
			}
			body += "</ol>"
		}
	}
	class := "section"
	if pageBreakBefore(d) {
		class += " page-break"
	}
	return `<section class="` + class + `"><h2>` + escapeHTML(sectionTitle(d)) + "</h2>" + body + "</section>"
}

func scopeRows(m *DocumentModel) [][]string {
	rows := [][]string{}
	for _, s := range m.Scope {
		rows = append(rows, []string{s.Name, s.Value, displayLabel(s.Status)})
	}
	return rows
}

func assetRows(m *DocumentModel, criticality bool) [][]string {
	rows := [][]string{}
	for _, a := range m.Assets {
		row := []string{a.Name, displayLabel(a.Type), a.Identifier}
		if criticality {
			row = append(row, displayLabel(deref(a.Criticality)))
		}
		rows = append(rows, row)
	}
	return rows
}

func evidenceRows(m *DocumentModel, sha bool) [][]string {
	rows := [][]string{}
	for _, e := range m.Evidence {
		row := []string{e.Filename, e.MediaType, displayLabel(e.Classification)}
		if sha {
			row = append(row, e.SHA256)
		}
		rows = append(rows, row)
	}
	return rows
}

func htmlCode(code string) string {
	return `<pre style="white-space:pre-wrap;overflow-wrap:anywhere;padding:16px;background:#f1f5f9;font:12px/1.5 monospace"><code>` + escapeHTML(code) + "</code></pre>"
}

// htmlBlocks renders parsed Markdown. Every span is escaped; the only tags
// come from here.
func htmlBlocks(blocks []mdBlock) string {
	var b strings.Builder
	for _, block := range blocks {
		switch block.kind {
		case mdCode:
			b.WriteString(htmlCode(block.code))
		case mdTable:
			b.WriteString(htmlCellTable(block.tableRows()))
		default:
			b.WriteString(htmlFlow(block.lines))
		}
	}
	return b.String()
}

func htmlSpans(spans []mdSpan) string {
	var b strings.Builder
	for _, s := range spans {
		text := escapeHTML(s.text)
		if s.code {
			text = "<code>" + text + "</code>"
		}
		if s.italic {
			text = "<em>" + text + "</em>"
		}
		if s.bold {
			text = "<strong>" + text + "</strong>"
		}
		b.WriteString(text)
	}
	return b.String()
}

func htmlLines(lines []mdLine) string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = htmlSpans(l.spans)
	}
	return strings.Join(out, "<br>")
}

// htmlFlow renders text as paragraphs, line breaks kept, and lists.
func htmlFlow(lines []mdLine) string {
	var b strings.Builder
	for len(lines) > 0 {
		n := 1
		for n < len(lines) && lines[n].list == lines[0].list {
			n++
		}
		if part := lines[:n]; part[0].list {
			b.WriteString(htmlList(part))
		} else {
			for len(part) > 0 && len(part[0].spans) == 0 {
				part = part[1:]
			}
			for len(part) > 0 && len(part[len(part)-1].spans) == 0 {
				part = part[:len(part)-1]
			}
			if len(part) > 0 {
				b.WriteString("<p>" + htmlLines(part) + "</p>")
			}
		}
		lines = lines[n:]
	}
	return b.String()
}

// htmlList nests items by level, keeping the numbers they were given.
func htmlList(lines []mdLine) string {
	var b strings.Builder
	var open []string // innermost last
	end := func() {
		b.WriteString("</li></" + open[len(open)-1] + ">")
		open = open[:len(open)-1]
	}
	base := lines[0].level
	for _, l := range lines {
		if l.marker == "" {
			b.WriteString("<br>" + htmlSpans(l.spans))
			continue
		}
		tag, item := "ul", "<li>"
		if l.marker != mdBullet {
			tag, item = "ol", `<li value="`+strings.TrimSuffix(l.marker, ".")+`">`
		}
		depth := max(l.level-base, 0) + 1
		for len(open) > depth || len(open) == depth && open[depth-1] != tag {
			end()
		}
		if len(open) == depth {
			b.WriteString("</li>")
		} else {
			b.WriteString("<" + tag + ">")
			open = append(open, tag)
		}
		b.WriteString(item + htmlSpans(l.spans))
	}
	for len(open) > 0 {
		end()
	}
	return b.String()
}

func htmlCell(cell tableCell) string {
	for _, l := range cell {
		if l.list {
			return htmlFlow(cell)
		}
	}
	return htmlLines(cell)
}

func htmlTable(headers []string, rows [][]string) string {
	return htmlCellTable(plainRow(headers), plainRows(rows))
}

func htmlCellTable(headers []tableCell, rows [][]tableCell) string {
	var b strings.Builder
	b.WriteString("<table><thead><tr>")
	for _, h := range headers {
		b.WriteString("<th>" + htmlCell(h) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>")
	for _, row := range rows {
		b.WriteString("<tr>")
		for i := range headers {
			c := ""
			if i < len(row) {
				c = htmlCell(row[i])
			}
			b.WriteString("<td>" + c + "</td>")
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</tbody></table>")
	return b.String()
}

func htmlSeverityChart(c Counts, primary string) string {
	highest := 1
	for _, e := range c {
		highest = max(highest, e.Value)
	}
	// 40 units either side of the bars, so the last bar and label are not cut.
	width := max(320, len(c)*72+52)
	const chartHeight = 130.0
	var bars strings.Builder
	for i, e := range c {
		barHeight := math.Max(4, float64(e.Value)/float64(highest)*chartHeight)
		x := 40 + i*72
		y := 20 + chartHeight - barHeight
		fmt.Fprintf(&bars, `<rect x="%d" y="%s" width="44" height="%s" fill="%s"/><text x="%d" y="%s" text-anchor="middle" font-size="12" fill="#17202a">%d</text><text x="%d" y="%s" text-anchor="middle" font-size="11" fill="#53616d">%s</text>`,
			x, jsNumber(y), jsNumber(barHeight), escapeHTML(primary), x+22, jsNumber(y-6), e.Value, x+22, jsNumber(20+chartHeight+18), escapeHTML(displayLabel(e.Key)))
	}
	return fmt.Sprintf(`<div class="chart"><svg viewBox="0 0 %d 180" role="img" aria-label="Severity chart">%s</svg></div>`, width, bars.String())
}

// RenderMarkdown mirrors renderReportMarkdown.
func RenderMarkdown(m *DocumentModel) string {
	out := []string{
		"# " + m.Title, "",
		"**Client:** " + m.ClientName,
		"**Engagement:** " + m.EngagementName + " (" + m.EngagementReference + ")",
		"**Classification:** " + m.Classification, "",
	}
	if m.Exam != nil {
		out = append(out, "**Candidate:** "+m.Exam.CandidateName+" | "+m.Exam.CandidateEmail+" | "+m.Exam.OSID, "")
	}
	for _, s := range m.Sections {
		d, content := s.Definition, s.Content
		if d.Type == "page_break" {
			out = append(out, "---", "")
			continue
		}
		if d.Type == "cover" {
			continue
		}
		out = append(out, "## "+sectionTitle(d), "")
		if d.Type == "code" {
			n := 3
			for _, run := range backtickRuns.FindAllString(deref(content), -1) {
				if len(run)+1 > n {
					n = len(run) + 1
				}
			}
			fence := strings.Repeat("`", n)
			out = append(out, fence, deref(content), fence, "")
		} else if deref(content) != "" {
			out = append(out, *content, "")
		}
		if d.Type == "image" {
			if img := SafeReportImage(d.Options["imageDataUri"]); img != "" {
				out = append(out, "![Screenshot]("+img+")", "")
			}
		}
		if d.Type == "findings" {
			for _, f := range m.Findings {
				sev := "**Severity:** " + displayLabel(f.Severity)
				if deref(f.CVSSScore) != "" {
					sev += " | **CVSS:** " + *f.CVSSScore
				}
				if deref(f.CVSSVector) != "" {
					sev += " | " + *f.CVSSVector
				}
				out = append(out, "### "+f.Identifier+": "+f.Title, "", sev, "", deref(f.ExecutiveSummary), "")
				for _, fb := range FindingFieldBlocks(f) {
					out = append(out, "#### "+fb.Label, fb.Text, "")
				}
			}
		}
		switch d.Type {
		case "scope":
			out = append(out, markdownTable([]string{"Name", "Value", "Status"}, scopeRows(m))...)
		case "assets":
			out = append(out, markdownTable([]string{"Asset", "Type", "Identifier", "Criticality"}, assetRows(m, true))...)
		case "evidence":
			out = append(out, markdownTable([]string{"File", "Type", "Classification", "SHA-256"}, evidenceRows(m, true))...)
		case "chart", "risk_matrix":
			out = append(out, markdownTable([]string{"Severity", "Findings"}, SeverityChartRows(m.SeverityCounts))...)
			if d.Type == "risk_matrix" && m.RiskMatrix != nil {
				h, r := RiskMatrixTable(m.RiskMatrix)
				out = append(out, markdownTable(h, r)...)
			}
		}
		if extra := structuredSection(m, d.Type); extra != nil {
			if extra.kind == "table" {
				out = append(out, markdownTable(extra.headers, extra.rows)...)
			} else {
				out = append(out, extra.items...)
				out = append(out, "")
			}
		}
	}
	if len(m.Signatures) > 0 {
		out = append(out, "## Approvals and signatures", "")
		for _, s := range m.Signatures {
			out = append(out, "____________________  "+s.Label+" - "+s.Role, "")
		}
	}
	return strings.Join(out, "\n")
}

var markdownCellReplacer = strings.NewReplacer("|", `\|`, "\r\n", "<br>", "\r", "<br>", "\n", "<br>")

func markdownTable(headers []string, rows [][]string) []string {
	if len(headers) == 0 {
		return nil
	}
	headCells := make([]string, len(headers))
	sep := make([]string, len(headers))
	for i, h := range headers {
		headCells[i] = markdownCellReplacer.Replace(h)
		sep[i] = "---"
	}
	out := []string{"| " + strings.Join(headCells, " | ") + " |", "| " + strings.Join(sep, " | ") + " |"}
	for _, row := range rows {
		cells := make([]string, len(headers))
		for i := range headers {
			if i < len(row) {
				cells[i] = markdownCellReplacer.Replace(row[i])
			}
		}
		out = append(out, "| "+strings.Join(cells, " | ")+" |")
	}
	return append(out, "")
}
