package reports

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"dingodocs/internal/naturalsort"
)

// ---- stored zip (src/lib/reports/office-zip.ts) --------------------------

type zipEntry struct {
	path string
	data []byte
}

// createStoredZip mirrors createStoredZip: method 0 (no compression), zero
// timestamps, so text parts stay greppable in the package bytes.
func createStoredZip(entries []zipEntry) []byte {
	var locals, centrals bytes.Buffer
	offset := 0
	le := binary.LittleEndian
	u16 := func(b *bytes.Buffer, v int) { _ = binary.Write(b, le, uint16(v)) }
	u32 := func(b *bytes.Buffer, v uint32) { _ = binary.Write(b, le, v) }
	for _, e := range entries {
		name := []byte(strings.ReplaceAll(e.path, `\`, "/"))
		sum := crc32.ChecksumIEEE(e.data)
		var local bytes.Buffer
		u32(&local, 0x04034b50)
		u16(&local, 20)
		u16(&local, 0)
		u16(&local, 0)
		u16(&local, 0)
		u16(&local, 0)
		u32(&local, sum)
		u32(&local, uint32(len(e.data)))
		u32(&local, uint32(len(e.data)))
		u16(&local, len(name))
		u16(&local, 0)
		local.Write(name)
		local.Write(e.data)
		u32(&centrals, 0x02014b50)
		u16(&centrals, 20)
		u16(&centrals, 20)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u32(&centrals, sum)
		u32(&centrals, uint32(len(e.data)))
		u32(&centrals, uint32(len(e.data)))
		u16(&centrals, len(name))
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u16(&centrals, 0)
		u32(&centrals, 0)
		u32(&centrals, uint32(offset))
		centrals.Write(name)
		offset += local.Len()
		locals.Write(local.Bytes())
	}
	var end bytes.Buffer
	u32(&end, 0x06054b50)
	u16(&end, 0)
	u16(&end, 0)
	u16(&end, len(entries))
	u16(&end, len(entries))
	u32(&end, uint32(centrals.Len()))
	u32(&end, uint32(offset))
	u16(&end, 0)
	out := append(locals.Bytes(), centrals.Bytes()...)
	return append(out, end.Bytes()...)
}

func escapeXML(v string) string {
	v = strings.ReplaceAll(strings.ReplaceAll(v, "\r\n", "\n"), "\r", "\n")
	v = stripInvalidXML(v)
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(v)
}

// stripInvalidXML drops control characters XML 1.0 forbids (TS emitted them
// raw, producing unreadable packages; dropping them is strictly safer).
func stripInvalidXML(v string) string {
	return strings.Map(func(r rune) rune {
		if r == 0x9 || r == 0xA || r == 0xD || (r >= 0x20 && r <= 0xD7FF) || (r >= 0xE000 && r <= 0xFFFD) || r >= 0x10000 {
			return r
		}
		return -1
	}, v)
}

const xmlHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

// ---- XLSX ----------------------------------------------------------------

var xlsxFormulaPrefix = regexp.MustCompile(`^([=+\-@\t\r\n]|[ \t\r\n]+[=+\-@])`)

// guardSpreadsheetFormula neutralises formula injection in exported XLSX cells
// that may be edited in spreadsheet applications or re-exported to CSV.
func guardSpreadsheetFormula(value string) string {
	if xlsxFormulaPrefix.MatchString(value) {
		return "'" + value
	}
	return value
}

func xlsxColumn(index int) string {
	label := ""
	for v := index; v >= 0; v = v/26 - 1 {
		label = string(rune('A'+v%26)) + label
	}
	return label
}

// xlsxSheet is a worksheet whose first row is a frozen header.
func xlsxSheet(rows [][]string, footer string) []byte {
	var sheetRows strings.Builder
	for r, row := range rows {
		style := 1 // wrapped, top aligned
		if r == 0 {
			style = 2 // header
		}
		fmt.Fprintf(&sheetRows, `<row r="%d">`, r+1)
		for c, cell := range row {
			fmt.Fprintf(&sheetRows, `<c r="%s%d" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, xlsxColumn(c), r+1, style, escapeXML(guardSpreadsheetFormula(cell)))
		}
		sheetRows.WriteString("</row>")
	}
	var cols strings.Builder
	for c, header := range rows[0] {
		longest := 0
		for _, row := range rows[1:] {
			for _, line := range normaliseLines(row[c]) {
				longest = max(longest, utf8.RuneCountInString(line))
			}
		}
		fmt.Fprintf(&cols, `<col min="%d" max="%d" width="%d" customWidth="1"/>`, c+1, c+1, min(60, max(longest, len(header))+3))
	}
	return []byte(xmlHeader + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>` + cols.String() + `</cols><sheetData>` + sheetRows.String() + `</sheetData><headerFooter><oddFooter>&amp;C` + footer + `</oddFooter></headerFooter></worksheet>`)
}

func renderXLSX(m *DocumentModel) []byte {
	headers := []string{"Identifier", "Title", "Severity", "Status", "Executive summary", "Technical detail",
		"Reproduction steps", "Proof of concept", "Business impact", "Technical impact", "Remediation",
		"References", "Mappings", "Affected assets", "CWE", "OWASP", "Attack techniques", "CVE", "EPSS", "KEV",
		"Compliance tags", "CVSS score", "CVSS vector"}
	rows := [][]string{headers}
	for _, f := range m.Findings {
		fields := FindingFieldBlocks(f)
		mapping := []string{}
		if len(fields) > 7 {
			for _, line := range strings.Split(fields[7].Text, "\n") {
				if line != "" {
					mapping = append(mapping, strings.ReplaceAll(line, " — ", " "))
				}
			}
		}
		kev := ""
		if f.KEV != nil {
			kev = map[bool]string{true: "Yes", false: "No"}[*f.KEV]
		}
		rows = append(rows, []string{
			f.Identifier, f.Title, displayLabel(f.Severity), displayLabel(f.Status), deref(f.ExecutiveSummary), deref(f.TechnicalDetail),
			deref(f.ReproductionSteps), deref(f.ProofOfConcept), deref(f.BusinessImpact), deref(f.TechnicalImpact),
			deref(f.Remediation), strings.Join(f.References, "; "), strings.Join(mapping, "; "),
			strings.Join(slices.SortedFunc(slices.Values(f.AffectedAssets), naturalsort.Compare), "; "), deref(f.CWE), deref(f.OWASP), strings.Join(f.AttackTechniques, "; "),
			deref(f.CVE), deref(f.EPSSScore), kev, strings.Join(f.ComplianceTags, "; "), deref(f.CVSSScore), deref(f.CVSSVector),
		})
	}
	// Cleanup and detection sections get sheets of their own. Without them the
	// workbook is the same as before.
	var types, sheets, rels string
	extra := []zipEntry{}
	tables := []xlsxExtraSheet{}
	if hasCleanupSection(m) {
		cleanup := append([][]string{cleanupHeaders}, cleanupRows(m)...)
		if len(cleanup) == 1 {
			cleanup = append(cleanup, []string{"", "", noCleanupItems, "", "", ""})
		}
		tables = append(tables, xlsxExtraSheet{"Cleanup", cleanup})
	}
	for i, table := range append(tables, detectionSheets(m)...) {
		part := fmt.Sprintf("worksheets/sheet%d.xml", i+2)
		types += "\n" + `<Override PartName="/xl/` + part + `" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`
		sheets += fmt.Sprintf(`<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, table.name, i+2, i+3)
		rels += "\n" + fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="%s"/>`, i+3, part)
		extra = append(extra, zipEntry{"xl/" + part, xlsxSheet(table.rows, m.versionLabel())})
	}
	return createStoredZip(append([]zipEntry{
		{"[Content_Types].xml", []byte(xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` + types + `
</Types>`)},
		{"_rels/.rels", []byte(xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`)},
		{"xl/workbook.xml", []byte(xmlHeader + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<bookViews><workbookView/></bookViews><sheets><sheet name="Findings" sheetId="1" r:id="rId1"/>` + sheets + `</sheets>
</workbook>`)},
		{"xl/_rels/workbook.xml.rels", []byte(xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` + rels + `
</Relationships>`)},
		{"xl/styles.xml", []byte(xmlHeader + `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFEEF3F6"/></patternFill></fill></fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>
</styleSheet>`)},
		{"xl/worksheets/sheet1.xml", xlsxSheet(rows, m.versionLabel())},
	}, extra...))
}

// ---- PPTX ----------------------------------------------------------------

func normaliseLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

const (
	pptxSlideHeight = 6858000
	pptxPoint       = 12700 // EMU
	pptxBodyLines   = 15    // 18pt lines that fit under a one-line title
)

// pptxLines estimates how many lines text wraps to on a slide at size points.
func pptxLines(text string, size float64) int {
	perLine := int(633 / (size * 0.55)) // text box width over an average glyph
	total := 0
	for _, line := range normaliseLines(text) {
		used, lines := 0, 1
		for _, word := range strings.Fields(line) {
			n := utf8.RuneCountInString(word)
			if used > 0 && used+1+n > perLine {
				lines, used = lines+1, 0
			}
			if used > 0 {
				used++
			}
			used += n
			lines += (used - 1) / perLine
			used = (used-1)%perLine + 1
		}
		total += lines
	}
	return total
}

func pptxSlide(index int, title, body string) string {
	// PowerPoint does not shrink or move boxes when it opens a file, so size
	// long titles here and start the body underneath them.
	size := 32
	for size > 18 && pptxLines(title, float64(size)) > 4 {
		size -= 2
	}
	titleHeight := max(914400, (pptxLines(title, float64(size))*size*12/10+16)*pptxPoint)
	bodyTop := max(1371600, 274320+titleHeight+91440)
	bodyHeight := max(914400, pptxSlideHeight-bodyTop-457200)
	var paras strings.Builder
	for _, line := range normaliseLines(body) {
		if line == "" {
			line = " "
		}
		paras.WriteString(`<a:p><a:r><a:rPr lang="en-AU" sz="1800"/><a:t>` + escapeXML(line) + `</a:t></a:r></a:p>`)
	}
	heading := fmt.Sprintf(`<a:p><a:r><a:rPr lang="en-AU" sz="%d" b="1"/><a:t>%s</a:t></a:r></a:p>`, size*100, escapeXML(title))
	return xmlHeader + `<p:sld ` + pptxNamespaces + `><p:cSld><p:spTree>` + pptxGroup +
		pptxShape(2, fmt.Sprintf("Title %d", index), pptxTitlePh, 274320, titleHeight, heading) +
		pptxShape(3, fmt.Sprintf("Body %d", index), pptxBodyPh, bodyTop, bodyHeight, paras.String()) +
		`</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>`
}

func renderPPTX(m *DocumentModel) []byte {
	slides := []string{pptxSlide(1, m.Title, m.ClientName+" · "+m.EngagementReference+"\n"+m.versionLabel()+"\n"+m.Classification)}
	for _, c := range m.SeverityCounts.ordered() {
		title := displayLabel(c.Key) + " findings"
		body, used := fmt.Sprintf("%d finding(s)\n", c.Value), 2
		listed := false
		for _, f := range m.Findings {
			if f.Severity != c.Key {
				continue
			}
			line := strings.Join(normaliseLines(f.Identifier+": "+f.Title), " ")
			n := pptxLines(line, 18)
			if listed && used+n > pptxBodyLines { // carry on instead of running off the slide
				slides = append(slides, pptxSlide(len(slides)+1, title, body))
				title, body, used, listed = displayLabel(c.Key)+" findings (continued)", "", 0, false
			}
			if body != "" {
				body += "\n"
			}
			body += line
			used += n
			listed = true
		}
		if !listed {
			body += "\nNone"
		}
		slides = append(slides, pptxSlide(len(slides)+1, title, body))
	}
	slides = append(slides, cleanupSlides(m, len(slides)+1)...)
	slides = append(slides, detectionSlides(m, len(slides)+1)...)
	return pptxPackage(slides, m.Theme)
}

// ---- screenshots -------------------------------------------------------

type reportImage struct {
	bytes         []byte
	width, height int
	kind          string // png | jpg
}

// decodePNGStrict decodes PNG pixel data. If a real-world PNG has valid
// framing and pixel data but a non-matching chunk CRC, it verifies the chunks,
// recalculates CRCs on a temporary copy, and decodes that copy so truncated or
// corrupt streams are still rejected while minor encoder CRC bugs still work.
func decodePNGStrict(data []byte) (image.Image, error) {
	img, err := png.Decode(bytes.NewReader(data))
	if err == nil || !strings.Contains(err.Error(), "invalid checksum") {
		return img, err
	}
	if len(data) < 8 || string(data[:8]) != "\x89PNG\r\n\x1a\n" {
		return nil, err
	}
	fixed := slices.Clone(data)
	for pos := 8; pos+12 <= len(fixed); {
		n := int(binary.BigEndian.Uint32(fixed[pos : pos+4]))
		if n < 0 || pos+12+n > len(fixed) {
			return nil, err
		}
		crc := crc32.ChecksumIEEE(fixed[pos+4 : pos+8+n])
		binary.BigEndian.PutUint32(fixed[pos+8+n:pos+12+n], crc)
		pos += 12 + n
	}
	return png.Decode(bytes.NewReader(fixed))
}

// maxTotalReportImagePixels bounds aggregate decoded screenshot pixels across a
// single template or report save so many 16 MP images cannot exhaust CPU/RAM.
const maxTotalReportImagePixels int64 = 64_000_000

// validateReportImage verifies that an embedded screenshot data URI has valid
// PNG/JPEG dimensions (<= 16 MP) and decodable pixel data, without re-encoding.
func validateReportImage(value any) (int64, error) {
	uri := SafeReportImage(value)
	if uri == "" {
		return 0, nil
	}
	data := decodeDataURI(uri)
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, fmt.Errorf("Screenshot dimensions could not be read")
	}
	if int64(cfg.Width) > 16_000_000/int64(cfg.Height) {
		return 0, fmt.Errorf("Input image exceeds pixel limit")
	}
	pixels := int64(cfg.Width) * int64(cfg.Height)
	switch format {
	case "png":
		if _, err := decodePNGStrict(data); err != nil {
			return 0, fmt.Errorf("Screenshot PNG data is invalid or corrupted")
		}
	case "jpeg":
		if _, err := jpeg.Decode(bytes.NewReader(data)); err != nil {
			return 0, fmt.Errorf("Screenshot JPEG data is invalid or corrupted")
		}
	default:
		return 0, fmt.Errorf("Unsupported screenshot format")
	}
	return pixels, nil
}

// loadReportImage mirrors reportImage(): safe data URI -> bytes + size.
// The 16 MP input limit matches sharp's limitInputPixels. Every payload is
// decoded after header validation so truncated or corrupt images fail early
// rather than producing broken PDF or DOCX packages. Interlaced or 16-bit PNGs
// (which go-pdf/fpdf rejects) are normalised to standard 8-bit non-interlaced
// PNGs while standard 8-bit PNGs and JPEGs keep their original bytes intact.
func loadReportImage(value any) (*reportImage, error) {
	uri := SafeReportImage(value)
	if uri == "" {
		return nil, nil
	}
	data := decodeDataURI(uri)
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, fmt.Errorf("Screenshot dimensions could not be read")
	}
	if int64(cfg.Width) > 16_000_000/int64(cfg.Height) {
		return nil, fmt.Errorf("Input image exceeds pixel limit")
	}
	var kind string
	switch format {
	case "png":
		kind = "png"
		decoded, err := decodePNGStrict(data)
		if err != nil {
			return nil, fmt.Errorf("Screenshot PNG data is invalid or corrupted")
		}
		// Standard PNG signature (8) + IHDR length/type (8) + width/height (8)
		// places bit depth at byte 24 and interlace method at byte 28.
		if len(data) >= 29 && (data[24] > 8 || data[28] != 0) {
			bounds := decoded.Bounds()
			dst := image.NewNRGBA(image.Rect(0, 0, bounds.Dx(), bounds.Dy()))
			draw.Draw(dst, dst.Bounds(), decoded, bounds.Min, draw.Src)
			var norm bytes.Buffer
			if err := png.Encode(&norm, dst); err != nil {
				return nil, fmt.Errorf("Screenshot PNG could not be normalised")
			}
			data = norm.Bytes()
		}
	case "jpeg":
		kind = "jpg"
		if _, err := jpeg.Decode(bytes.NewReader(data)); err != nil {
			return nil, fmt.Errorf("Screenshot JPEG data is invalid or corrupted")
		}
	default:
		return nil, fmt.Errorf("Unsupported screenshot format")
	}
	return &reportImage{bytes: data, width: cfg.Width, height: cfg.Height, kind: kind}, nil
}

// ---- DOCX (WordprocessingML written directly) ----------------------------

var docxPageSizes = map[string][2]int{"LETTER": {12240, 15840}, "A4": {11906, 16838}}

type docxWriter struct {
	body    strings.Builder
	width   int     // text width in twips; zero means Letter
	size    float64 // body text size in points; zero means 11
	media   []zipEntry
	rels    []string
	nextRel int
	drawing int
}

func run(text string, props string) string {
	return `<w:r>` + rPr(props) + `<w:t xml:space="preserve">` + escapeXML(text) + `</w:t></w:r>`
}

func rPr(props string) string {
	if props == "" {
		return ""
	}
	return "<w:rPr>" + props + "</w:rPr>"
}

func fontProps(font string) string {
	f := escapeXML(safeFont(font))
	return `<w:rFonts w:ascii="` + f + `" w:hAnsi="` + f + `" w:cs="` + f + `"/>`
}

func (w *docxWriter) para(pPr string, runs ...string) {
	w.body.WriteString("<w:p>")
	if pPr != "" {
		w.body.WriteString("<w:pPr>" + pPr + "</w:pPr>")
	}
	for _, r := range runs {
		w.body.WriteString(r)
	}
	w.body.WriteString("</w:p>")
}

// docxStyle is the look a paragraph gives its spans.
type docxStyle struct {
	bold  bool
	props string // colour and size, after the font, bold and italic
}

func (st docxStyle) runs(spans []mdSpan) string {
	if len(spans) == 0 {
		return run("", "")
	}
	var b strings.Builder
	for _, s := range spans {
		props := ""
		if s.code {
			props = fontProps("Courier New")
		}
		if s.bold || st.bold {
			props += `<w:b/>`
		}
		if s.italic {
			props += `<w:i/>`
		}
		b.WriteString(run(s.text, props+st.props))
	}
	return b.String()
}

// docxFlow returns paragraphs for lines of text: plain lines share one, and
// each list item gets its own with a hanging indent. Markers are typed text,
// so the numbers an author gave always survive.
func docxFlow(lines []mdLine, st docxStyle, spacing string) string {
	var b strings.Builder
	for i := 0; i < len(lines); {
		n := i + 1
		for n < len(lines) && lines[n].list == lines[i].list && lines[n].marker == "" {
			n++
		}
		part, pPr, start := lines[i:n], spacing, ""
		if part[0].list {
			if spacing == "" {
				after := 40
				if n == len(lines) || !lines[n].list {
					after = 120
				}
				pPr = fmt.Sprintf(`<w:spacing w:after="%d"/>`, after)
			}
			pPr += fmt.Sprintf(`<w:ind w:left="%d" w:hanging="360"/>`, 360*(part[0].level+1))
			start = run(part[0].listMarker(), "") + `<w:r><w:tab/></w:r>`
		} else if i > 0 || n < len(lines) { // lists bring their own spacing
			for len(part) > 1 && len(part[0].spans) == 0 {
				part = part[1:]
			}
			for len(part) > 1 && len(part[len(part)-1].spans) == 0 {
				part = part[:len(part)-1]
			}
		}
		b.WriteString("<w:p>")
		if pPr != "" {
			b.WriteString("<w:pPr>" + pPr + "</w:pPr>")
		}
		b.WriteString(start)
		for j, l := range part {
			if j > 0 {
				b.WriteString(`<w:r><w:br/></w:r>`)
			}
			b.WriteString(st.runs(l.spans))
		}
		b.WriteString("</w:p>")
		i = n
	}
	if b.Len() == 0 { // a table cell needs a paragraph
		return "<w:p><w:pPr>" + spacing + "</w:pPr></w:p>"
	}
	return b.String()
}

// textPara mirrors new Paragraph({ text }): docx splits on nothing, Word
// renders "\n" as a space, so map newlines to <w:br/> for readability.
func (w *docxWriter) textPara(pPr, text string) {
	w.body.WriteString(docxFlow(plainCell(text), docxStyle{}, pPr))
}

func (w *docxWriter) heading(level int, text string, pageBreak bool) {
	p := fmt.Sprintf(`<w:pStyle w:val="Heading%d"/>`, level)
	if pageBreak {
		p += `<w:pageBreakBefore/>`
	}
	w.para(p, run(text, ""))
}

func (w *docxWriter) pageBreak() { w.para("", `<w:r><w:br w:type="page"/></w:r>`) }

const docxMargin = 1440

func (w *docxWriter) textWidth() int {
	if w.width > 0 {
		return w.width
	}
	return docxPageSizes["LETTER"][0] - 2*docxMargin
}

// codeLines writes literal text one monospaced paragraph per line.
func (w *docxWriter) codeLines(text string) {
	lines := normaliseLines(text)
	for i, line := range lines {
		if line == "" {
			line = " "
		}
		after := 0
		if i == len(lines)-1 {
			after = 120
		}
		w.para(fmt.Sprintf(`<w:spacing w:after="%d" w:line="240"/>`, after), run(expandTabs(line), fontProps("Courier New")+`<w:sz w:val="18"/>`))
	}
}

// blocks writes parsed Markdown.
func (w *docxWriter) blocks(blocks []mdBlock, primary string) {
	for _, block := range blocks {
		switch block.kind {
		case mdCode:
			w.codeLines(block.code)
		case mdTable:
			header, body := block.tableRows()
			w.cellTable(header, body, primary)
			w.para(`<w:spacing w:after="0" w:line="160" w:lineRule="exact"/>`)
		default:
			w.body.WriteString(docxFlow(block.lines, docxStyle{}, ""))
		}
	}
}

// textWidths estimates, in twips, the widest line and the widest word of a
// cell. Word measures the real font; this errs wide so short words such as
// identifiers are not broken.
func (w *docxWriter) textWidths(cell tableCell) (line, word float64) {
	twips := 20 * w.size
	if w.size == 0 {
		twips = 220
	}
	for _, l := range cell {
		indent := 0.0
		if l.list {
			indent = 360 * float64(l.level+1)
		}
		x, run := indent, indent
		for _, r := range spansText(l.spans) {
			em := 0.57
			switch {
			case strings.ContainsRune("MWmw@%", r):
				em = 0.92
			case unicode.IsUpper(r):
				em = 0.75
			}
			x += em * twips
			run += em * twips
			if r == ' ' {
				run = indent
			}
			word = max(word, run)
		}
		line = max(line, x)
	}
	return line, word
}

func (w *docxWriter) columnWidths(headers []tableCell, rows [][]tableCell) []int {
	const padding = 260
	words, lines := make([]float64, len(headers)), make([]float64, len(headers))
	for _, row := range append([][]tableCell{headers}, rows...) {
		for i := range min(len(headers), len(row)) {
			line, word := w.textWidths(row[i])
			lines[i], words[i] = max(lines[i], line+padding), max(words[i], word+padding)
		}
	}
	out := make([]int, len(headers))
	left := w.textWidth()
	for i, width := range fitColumns(words, lines, float64(left)) {
		out[i] = int(width)
		left -= out[i]
	}
	out[len(out)-1] += left
	return out
}

const (
	docxCellMargins = `<w:tcMar><w:top w:w="100" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar>`
	docxCellSpacing = `<w:spacing w:after="0"/>`
	docxBorders     = `<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:left w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:right w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="auto"/></w:tblBorders>`
)

// separateTables keeps Word from joining two adjacent tables into one.
func (w *docxWriter) separateTables() {
	if strings.HasSuffix(w.body.String(), "</w:tbl>") {
		w.para(`<w:spacing w:after="0" w:line="200" w:lineRule="exact"/>`)
	}
}

func (w *docxWriter) table(headers []string, rows [][]string, primary string) {
	w.cellTable(plainRow(headers), plainRows(rows), primary)
}

func (w *docxWriter) cellTable(headers []tableCell, rows [][]tableCell, primary string) {
	if len(headers) == 0 {
		return
	}
	w.separateTables()
	widths := w.columnWidths(headers, rows)
	var b strings.Builder
	fmt.Fprintf(&b, `<w:tbl><w:tblPr><w:tblW w:w="%d" w:type="dxa"/><w:tblInd w:w="120" w:type="dxa"/>%s<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>`, w.textWidth(), docxBorders)
	for _, wd := range widths {
		fmt.Fprintf(&b, `<w:gridCol w:w="%d"/>`, wd)
	}
	b.WriteString(`</w:tblGrid>`)
	b.WriteString(`<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>`)
	for i, h := range headers {
		fmt.Fprintf(&b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="EEF3F6"/>%s</w:tcPr>%s</w:tc>`,
			widths[i], docxCellMargins, docxFlow(h, docxStyle{true, `<w:color w:val="` + primary + `"/>`}, `<w:keepNext/>`+docxCellSpacing))
	}
	b.WriteString(`</w:tr>`)
	for _, row := range rows {
		b.WriteString(`<w:tr>`)
		if w.rowLines(row, widths) <= 30 { // taller rows must be free to split
			b.WriteString(`<w:trPr><w:cantSplit/></w:trPr>`)
		}
		for i := range headers {
			var cell tableCell
			if i < len(row) {
				cell = row[i]
			}
			fmt.Fprintf(&b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>%s</w:tcPr>%s</w:tc>`, widths[i], docxCellMargins, docxFlow(cell, docxStyle{}, docxCellSpacing))
		}
		b.WriteString(`</w:tr>`)
	}
	b.WriteString(`</w:tbl>`)
	w.body.WriteString(b.String())
}

// rowLines estimates the tallest cell of a row in text lines.
func (w *docxWriter) rowLines(row []tableCell, widths []int) int {
	tallest := 1
	for i := range min(len(row), len(widths)) {
		lines := 0
		for _, l := range row[i] {
			width, _ := w.textWidths(tableCell{l})
			lines += 1 + int(width/max(1, float64(widths[i]-240)))
		}
		tallest = max(tallest, lines)
	}
	return tallest
}

func (w *docxWriter) severityBars(c Counts, primary, primaryText string) {
	if len(c) == 0 {
		return
	}
	w.separateTables()
	highest := 1
	for _, e := range c {
		highest = max(highest, e.Value)
	}
	labelWidth := w.textWidth() / 4
	barWidth := w.textWidth() - labelWidth
	var b strings.Builder
	fmt.Fprintf(&b, `<w:tbl><w:tblPr><w:tblW w:w="%d" w:type="dxa"/><w:tblInd w:w="120" w:type="dxa"/>%s</w:tblPr><w:tblGrid><w:gridCol w:w="%d"/><w:gridCol w:w="%d"/></w:tblGrid>`, w.textWidth(), docxBorders, labelWidth, barWidth)
	for _, e := range c {
		bars := int(math.Round(severityBar(e.Value, highest, 20, 1)))
		fmt.Fprintf(&b, `<w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>%s</w:tcPr><w:p><w:pPr><w:keepNext/>%s</w:pPr>%s</w:p></w:tc><w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="EEF3F6"/>%s</w:tcPr><w:p><w:pPr><w:keepNext/>%s</w:pPr>%s</w:p></w:tc></w:tr>`,
			labelWidth, docxCellMargins, docxCellSpacing, run(fmt.Sprintf("%s: %d", displayLabel(e.Key), e.Value), `<w:b/><w:color w:val="`+primaryText+`"/>`),
			barWidth, docxCellMargins, docxCellSpacing, run(strings.Repeat("█", bars), `<w:color w:val="`+primary+`"/>`))
	}
	b.WriteString(`</w:tbl>`)
	w.body.WriteString(b.String())
}

func (w *docxWriter) imageScaled(img *reportImage, maxW, maxH float64, title, description, name string) {
	if img == nil || img.width <= 0 || img.height <= 0 {
		return
	}
	scale := math.Min(math.Min(maxW/float64(img.width), maxH/float64(img.height)), 1)
	// docx ImageRun transformation is in pixels; 1 px = 9525 EMU.
	cx := int(math.Max(1, math.Round(float64(img.width)*scale))) * 9525
	cy := int(math.Max(1, math.Round(float64(img.height)*scale))) * 9525
	w.nextRel++
	w.drawing++
	rid := fmt.Sprintf("rIdImg%d", w.nextRel)
	file := fmt.Sprintf("image%d.%s", w.drawing, img.kind)
	w.media = append(w.media, zipEntry{"word/media/" + file, img.bytes})
	w.rels = append(w.rels, `<Relationship Id="`+rid+`" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/`+file+`"/>`)
	drawing := fmt.Sprintf(`<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="%d" cy="%d"/><wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="%d" name="%s" descr="%s" title="%s"/><wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="0" name="%s"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>`,
		cx, cy, w.drawing, escapeXML(name), escapeXML(description), escapeXML(title), escapeXML(file), rid, cx, cy)
	w.para("", drawing)
}

func (w *docxWriter) image(img *reportImage, title, description, name string) {
	w.imageScaled(img, 600, 550, title, description, name)
}

// RenderDOCX mirrors renderReportDocx (docx@9 output structure: cover runs,
// Heading1/Heading2 styles, fixed-width shaded tables, severity bars, inline
// screenshots, header/footer with PAGE field, signatures page).
func RenderDOCX(m *DocumentModel) ([]byte, error) {
	m = printableModel(m)
	// Pale brand colours stay as they are in charts but darken for text.
	bars := safeHex(m.Theme.PrimaryColour, "174B6B")
	primary := safeHex(readableOnWhite("#"+bars), "174B6B")
	accent := safeHex(readableOnWhite("#"+safeHex(m.Theme.AccentColour, "D59B2D")), "D59B2D")
	const muted = "53616D"
	// Older stored report models that omitted theme.pageSize rendered as US
	// Letter; preserve that fallback while newly built reports explicitly set
	// theme.pageSize (defaulting to A4).
	size := docxPageSizes["LETTER"]
	if deref(m.Theme.PageSize) == "A4" {
		size = docxPageSizes["A4"]
	}
	w := &docxWriter{width: size[0] - 2*docxMargin, size: safeBodySize(m.Theme.BodySize)}
	for _, s := range m.Sections {
		d, content := s.Definition, s.Content
		if d.Type == "page_break" {
			w.pageBreak()
			continue
		}
		if d.Type == "cover" {
			coverTop := ` w:before="2640"`
			if logo := SafeLogoDataURI(m.LogoDataURI); logo != nil {
				if img, err := loadReportImage(*logo); err == nil && img != nil {
					w.imageScaled(img, 320, 64, "Organisation logo", m.OrganisationName, "cover-logo")
					coverTop = ` w:before="720"`
				}
			}
			w.para(`<w:spacing`+coverTop+` w:after="360"/>`, run(strings.ToUpper(m.OrganisationName),
				`<w:b/><w:color w:val="`+accent+`"/><w:sz w:val="22"/>`+fontProps(m.Theme.HeadingFont)))
			if deref(m.Tagline) != "" {
				w.para(`<w:spacing w:after="200"/>`, run(*m.Tagline, `<w:color w:val="`+muted+`"/><w:sz w:val="22"/>`+fontProps(m.Theme.BodyFont)))
			}
			w.para(`<w:spacing w:after="240"/>`, run(m.Title, `<w:b/><w:color w:val="`+primary+`"/><w:sz w:val="58"/>`+fontProps(m.Theme.HeadingFont)))
			w.para(`<w:spacing w:after="240"/>`, run(m.ClientName+" | "+m.EngagementReference+" | "+m.versionLabel(), `<w:color w:val="`+muted+`"/><w:sz w:val="28"/>`+fontProps(m.Theme.BodyFont)))
			if deref(m.StartDate) != "" || deref(m.EndDate) != "" {
				w.para(`<w:spacing w:after="200"/>`, run("Testing window: "+or(m.StartDate, "not recorded")+" - "+or(m.EndDate, "not recorded"),
					`<w:color w:val="`+muted+`"/><w:sz w:val="22"/>`+fontProps(m.Theme.BodyFont)))
			}
			if m.Exam != nil {
				var parts []string
				for _, p := range []string{m.Exam.CandidateName, m.Exam.CandidateEmail, m.Exam.OSID} {
					if p != "" {
						parts = append(parts, p)
					}
				}
				w.textPara("", strings.Join(parts, " | "))
			}
			w.para(`<w:spacing w:before="1800"/><w:jc w:val="center"/>`, run(strings.ToUpper(m.Classification), `<w:b/><w:sz w:val="20"/>`))
			w.pageBreak()
			continue
		}
		w.heading(1, sectionTitle(d), pageBreakBefore(d))
		switch d.Type {
		case "code":
			w.codeLines(deref(content))
		case "image":
			img, err := loadReportImage(d.Options["imageDataUri"])
			if err != nil {
				return nil, err
			}
			if img != nil {
				description := "Report evidence"
				if content != nil {
					description = markdownPlain(*content)
				}
				w.image(img, or(d.Title, "Screenshot"), description, d.ID)
			}
			w.blocks(parseMarkdown(deref(content)), primary)
		default:
			w.blocks(parseMarkdown(deref(content)), primary)
		}
		docxDataSection(w, m, d.Type, bars, primary)
	}
	if len(m.Signatures) > 0 {
		w.heading(1, signaturesTitle, true)
		for _, s := range m.Signatures {
			w.para(`<w:pBdr><w:top w:val="single" w:sz="4" w:space="1" w:color="475569"/></w:pBdr><w:spacing w:before="800" w:after="80"/>`,
				run(s.Label+" - "+s.Role, `<w:sz w:val="20"/>`))
			w.para(`<w:spacing w:after="240"/>`)
		}
	}
	sect := fmt.Sprintf(`<w:sectPr><w:headerReference w:type="default" r:id="rIdHeader1"/><w:footerReference w:type="default" r:id="rIdFooter1"/><w:pgSz w:w="%d" w:h="%d" w:orient="portrait"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/><w:pgNumType/><w:docGrid w:linePitch="360"/></w:sectPr>`, size[0], size[1])
	document := xmlHeader + `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>` + w.body.String() + sect + `</w:body></w:document>`

	// A right tab puts the second label at the right margin, as in the PDF.
	rightTab := fmt.Sprintf(`<w:tabs><w:tab w:val="right" w:pos="%d"/></w:tabs>`, w.textWidth())
	furniture := `<w:color w:val="` + muted + `"/><w:sz w:val="16"/>`
	tab := `<w:r><w:tab/></w:r>`
	header := xmlHeader + `<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="1" w:color="D7DBE2"/></w:pBdr>` + rightTab + `</w:pPr>` +
		run(or(m.Theme.HeaderLeft, m.OrganisationName), furniture) + tab + run(or(m.Theme.HeaderRight, m.Classification), furniture) + `</w:p>`
	if deref(m.Theme.Watermark) != "" {
		header += `<w:p><w:pPr><w:jc w:val="center"/></w:pPr>` + run(*m.Theme.Watermark, `<w:b/><w:color w:val="D9E0E5"/><w:sz w:val="36"/>`) + `</w:p>`
	}
	header += `</w:hdr>`
	footerRuns := run(m.versionLabel()+" | "+or(m.Theme.FooterLeft, m.EngagementReference), furniture)
	if m.Theme.ShowPageNumbers {
		mp := rPr(furniture)
		field := func(code string) string {
			return `<w:r>` + mp + `<w:fldChar w:fldCharType="begin"/></w:r><w:r>` + mp + `<w:instrText xml:space="preserve">` + code + `</w:instrText></w:r><w:r>` + mp + `<w:fldChar w:fldCharType="separate"/></w:r><w:r>` + mp + `<w:t>1</w:t></w:r><w:r>` + mp + `<w:fldChar w:fldCharType="end"/></w:r>`
		}
		footerRuns += tab + run("Page ", furniture) + field("PAGE") + run(" of ", furniture) + field("NUMPAGES")
	}
	footer := xmlHeader + `<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:p><w:pPr>` + rightTab + `</w:pPr>` + footerRuns + `</w:p></w:ftr>`

	headingStyle := func(id string, level, size, before, after int) string {
		return fmt.Sprintf(`<w:style w:type="paragraph" w:styleId="%s"><w:name w:val="heading %d"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="%d" w:after="%d"/><w:outlineLvl w:val="%d"/></w:pPr><w:rPr>%s<w:b/><w:color w:val="%s"/><w:sz w:val="%d"/></w:rPr></w:style>`,
			id, level, before, after, level-1, fontProps(m.Theme.HeadingFont), primary, size)
	}
	bodyHalfPt := int(math.Round(safeBodySize(m.Theme.BodySize) * 2))
	styles := xmlHeader + `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr>` + fontProps(m.Theme.BodyFont) +
		`<w:color w:val="17202A"/><w:sz w:val="` + strconv.Itoa(bodyHalfPt) + `"/><w:szCs w:val="` + strconv.Itoa(bodyHalfPt) + `"/>` +
		`</w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264"/></w:pPr></w:pPrDefault></w:docDefaults>` +
		`<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>` +
		headingStyle("Heading1", 1, 32, 320, 160) + headingStyle("Heading2", 2, 26, 240, 120) +
		`<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/><w:tblPr><w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar><w:top w:w="0" w:type="dxa"/><w:left w:w="108" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>`

	docRels := xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/><Relationship Id="rIdHeader1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/><Relationship Id="rIdFooter1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>` + strings.Join(w.rels, "") + `</Relationships>`
	core := xmlHeader + `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>` + escapeXML(m.Title) + `</dc:title><dc:description>` + escapeXML(m.EngagementName) + `</dc:description><dc:creator>` + escapeXML(m.OrganisationName) + `</dc:creator></cp:coreProperties>`
	contentTypes := xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpg" ContentType="image/jpeg"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/><Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/><Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`
	rootRels := xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`
	entries := []zipEntry{
		{"[Content_Types].xml", []byte(contentTypes)},
		{"_rels/.rels", []byte(rootRels)},
		{"docProps/core.xml", []byte(core)},
		{"word/document.xml", []byte(document)},
		{"word/styles.xml", []byte(styles)},
		{"word/header1.xml", []byte(header)},
		{"word/footer1.xml", []byte(footer)},
		{"word/_rels/document.xml.rels", []byte(docRels)},
	}
	entries = append(entries, w.media...)
	return createStoredZip(entries), nil
}

func docxDataSection(w *docxWriter, m *DocumentModel, t, bars, primary string) {
	switch t {
	case "findings":
		for _, f := range m.Findings {
			w.heading(2, f.Identifier+": "+f.Title, false)
			cvss := ""
			if deref(f.CVSSScore) != "" {
				cvss = " | CVSS " + *f.CVSSScore
			}
			vector := ""
			if deref(f.CVSSVector) != "" {
				vector = " " + *f.CVSSVector
			}
			w.para(`<w:keepNext/>`, run(strings.ToUpper(displayLabel(f.Severity)), `<w:b/><w:color w:val="`+primary+`"/>`), run(cvss, ""), run(vector, ""))
			if summary := deref(f.ExecutiveSummary); strings.TrimSpace(summary) != "" {
				w.blocks(parseMarkdown(summary), primary)
			}
			for _, fb := range recordedFieldBlocks(f) {
				w.para(`<w:keepNext/>`, run(fb.Label, `<w:b/>`))
				w.blocks(fb.blocks(), primary)
			}
		}
		return
	case "chart", "risk_matrix":
		w.severityBars(m.SeverityCounts, bars, primary)
		w.table([]string{"Severity", "Findings"}, SeverityChartRows(m.SeverityCounts), primary)
		if t == "risk_matrix" && m.RiskMatrix != nil {
			h, r := RiskMatrixTable(m.RiskMatrix)
			w.table(h, r, primary)
		}
		return
	}
	if extra := structuredSection(m, t); extra != nil {
		if extra.kind == "table" {
			w.cellTable(plainRow(extra.headers), extra.cells(), primary)
		} else {
			for _, item := range extra.items {
				w.textPara("", item)
			}
		}
	}
}
