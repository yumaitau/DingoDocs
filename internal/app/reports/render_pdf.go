package reports

import (
	"bytes"
	_ "embed"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
)

// RenderPDF ports renderReportPdf (PDFKit) to go-pdf/fpdf with the same page
// geometry (LETTER/A4, 72pt margins, 104pt bottom), the same section flow
// (cover page, headings, body, data tables, severity chart, findings,
// signatures page) and the same running header/footer, watermark and
// "Page N of M" numbering. Code blocks use the embedded Noto Sans Mono so
// commands stay literal, selectable UTF-8 text.

//go:embed fonts/NotoSansMono-Regular.ttf
var notoSansMono []byte

const (
	pdfMarginTop    = 72.0
	pdfMarginSide   = 72.0
	pdfMarginBottom = 104.0 // keeps body text clear of the footer
	pdfLineFactor   = 1.16  // PDFKit line height ≈ font size * 1.16 for Helvetica
)

var pdfPageSizes = map[string][2]float64{
	"LETTER": {612, 792},
	"A4":     {595.28, 841.89},
}

var monoFontPattern = regexp.MustCompile(`(?i)^noto\s*sans\s*mono$`)

type pdfWidthKey struct {
	face pdfFace
	r    rune
}

// pdfContentsLine is a drawn contents entry still waiting for its page number.
type pdfContentsLine struct {
	page, heading int
	x, y, height  float64
}

type pdfDoc struct {
	f        *fpdf.Fpdf
	width    float64
	height   float64
	face     pdfFace
	size     float64
	bodyMono bool
	headMono bool
	loaded   map[pdfFace]bool
	widths   map[pdfWidthKey]float64
	contents []pdfContentsLine
	headings []pdfHeading // in contents order
	head     string       // table header text colour
}

type pdfHeading struct {
	page int
	y    float64
}

func hexRGB(hex string) (int, int, int) {
	v, _ := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 32)
	return int(v >> 16 & 0xff), int(v >> 8 & 0xff), int(v & 0xff)
}

func (d *pdfDoc) fill(hex string) { r, g, b := hexRGB(hex); d.f.SetFillColor(r, g, b) }
func (d *pdfDoc) color(hex string) {
	r, g, b := hexRGB(hex)
	d.f.SetTextColor(r, g, b)
}
func (d *pdfDoc) stroke(hex string) { r, g, b := hexRGB(hex); d.f.SetDrawColor(r, g, b) }

// setFont selects "body", "heading" or "code" (mono) faces.
func (d *pdfDoc) setFont(kind string, size float64) {
	switch {
	case kind == "code" || (kind == "body" && d.bodyMono) || (kind == "heading" && d.headMono):
		d.face = pdfFace{pdfCodeFamily, ""}
	case kind == "heading":
		d.face = pdfFace{pdfCoreFamily, "B"}
	default:
		d.face = pdfFace{pdfCoreFamily, ""}
	}
	d.size = size
	d.use(d.face)
}

func (d *pdfDoc) lineHeight() float64 { return d.size * pdfLineFactor }

func (d *pdfDoc) moveDown(n float64) { d.f.SetY(d.f.GetY() + n*d.lineHeight()) }

func (d *pdfDoc) addPage() {
	d.f.AddPageFormat("P", fpdf.SizeType{Wd: d.width, Ht: d.height})
	d.fill("#ffffff")
	d.f.Rect(0, 0, d.width, d.height, "F")
	d.f.SetXY(pdfMarginSide, pdfMarginTop)
	d.use(d.face)
}

func (d *pdfDoc) ensureSpace(h float64) {
	if d.f.GetY() > pdfMarginTop && d.f.GetY()+h > d.bottom() {
		d.addPage()
	}
}

func (d *pdfDoc) contentWidth() float64 { return d.width - 2*pdfMarginSide }

// text writes wrapped text at the left margin (PDFKit document.text).
func (d *pdfDoc) text(s string, gap float64, align string) {
	d.flow(d.wrap(s, d.contentWidth()), d.lineHeight(), align)
	if gap > 0 {
		d.f.SetY(d.f.GetY() + gap)
	}
}

const pdfCodeSize = 9.0

// code writes a literal monospaced block and restores the previous font.
func (d *pdfDoc) code(s string) {
	face, size := d.face, d.size
	d.setFont("code", pdfCodeSize)
	d.flow(d.wrap(s, d.contentWidth()), d.lineHeight()+2, "L")
	d.face, d.size = face, size
	d.use(d.face)
}

// field writes a finding field: a bold label kept with the text under it.
func (d *pdfDoc) field(fb fieldBlock) {
	d.moveDown(0.3)
	d.setFont("body", 10)
	blocks := fb.blocks()
	d.ensureSpace(d.lineHeight() + 3 + d.blocksLead(blocks, 2))
	d.setFont("heading", 10)
	d.text(fb.Label, 0, "L")
	d.setFont("body", 10)
	d.blocks(blocks)
}

// blocks writes parsed Markdown in the current font.
func (d *pdfDoc) blocks(blocks []mdBlock) {
	face, size := d.face, d.size
	for i, block := range blocks {
		if i > 0 && block.kind != mdTable && blocks[i-1].kind != mdTable {
			d.moveDown(0.4)
		}
		switch block.kind {
		case mdCode:
			d.code(block.code)
		case mdTable:
			header, body := block.tableRows()
			pdfTable(d, header, body, d.head)
			d.color("#263746")
			d.face, d.size = face, size
			d.use(face)
		default:
			d.flow(d.layout(block.lines, d.contentWidth()), d.lineHeight(), "L")
		}
	}
}

// blocksLead is the height of the first lines of text, or the start of the
// table, that blocks open with.
func (d *pdfDoc) blocksLead(blocks []mdBlock, lines int) float64 {
	if len(blocks) == 0 {
		return 0
	}
	face, size := d.face, d.size
	defer func() {
		d.face, d.size = face, size
		d.use(face)
	}()
	switch first := blocks[0]; first.kind {
	case mdCode:
		d.setFont("code", pdfCodeSize)
		return float64(min(lines, len(d.wrap(first.code, d.contentWidth())))) * (d.lineHeight() + 2)
	case mdTable:
		header, body := first.tableRows()
		return pdfTableLead(d, header, body)
	default:
		return float64(min(lines, len(d.layout(first.lines, d.contentWidth())))) * d.lineHeight()
	}
}

// heading starts a section, keeping its title with the first lead points of
// whatever follows.
func (d *pdfDoc) heading(title, colour string, lead float64) {
	d.setFont("heading", 19)
	d.ensureSpace(d.lineHeight()*float64(1+len(d.wrap(title, d.contentWidth()))) + 10 + lead)
	d.moveDown(1)
	d.color(colour)
	d.text(title, 0, "L")
}

func (d *pdfDoc) markHeading() {
	d.headings = append(d.headings, pdfHeading{d.f.PageNo(), max(0, d.f.GetY()-30)})
}

// RenderPDF renders the model to PDF bytes.
func RenderPDF(m *DocumentModel) ([]byte, error) {
	sizeKey := "LETTER"
	if deref(m.Theme.PageSize) == "A4" {
		sizeKey = "A4"
	}
	size := pdfPageSizes[sizeKey]
	f := fpdf.NewCustom(&fpdf.InitType{OrientationStr: "P", UnitStr: "pt", Size: fpdf.SizeType{Wd: size[0], Ht: size[1]}})
	f.SetMargins(pdfMarginSide, pdfMarginTop, pdfMarginSide)
	f.SetAutoPageBreak(false, 0) // pdfDoc.flow and ensureSpace own page breaks
	f.SetCellMargin(0)
	f.SetTitle(m.Title, true)
	f.SetAuthor(m.OrganisationName, true)
	f.SetSubject(m.EngagementName, true)
	creator := "DingoDocs"
	if m.WhiteLabel != nil && *m.WhiteLabel {
		creator = strings.TrimSpace(m.OrganisationName)
	}
	f.SetCreator(creator, true)
	f.SetProducer(creator, true)
	f.SetCreationDate(time.Now().UTC())
	d := &pdfDoc{
		f: f, width: size[0], height: size[1],
		loaded: map[pdfFace]bool{}, widths: map[pdfWidthKey]float64{},
		bodyMono: monoFontPattern.MatchString(strings.TrimSpace(m.Theme.BodyFont)) || m.Theme.BodyFont == "ReportCode",
		headMono: monoFontPattern.MatchString(strings.TrimSpace(m.Theme.HeadingFont)) || m.Theme.HeadingFont == "ReportCode",
	}
	primary := safeColour(m.Theme.PrimaryColour, "#174b6b")
	// Pale brand colours stay as they are in charts but darken for text.
	primaryText := readableOnWhite(primary)
	accentText := readableOnWhite(safeColour(m.Theme.AccentColour, "#d59b2d"))
	d.head = primaryText
	bodySize := safeBodySize(m.Theme.BodySize)
	d.setFont("body", bodySize)
	d.addPage()
	imageSeq := 0
	for i, s := range m.Sections {
		def, content := s.Definition, deref(s.Content)
		if i > 0 {
			prev := m.Sections[i-1].Definition.Type
			if prev == "cover" || def.Type == "cover" || def.Type == "page_break" || pageBreakBefore(def) {
				d.addPage()
			}
		}
		if def.Type == "cover" {
			placed := false
			if logo := SafeLogoDataURI(m.LogoDataURI); logo != nil {
				if img, err := loadReportImage(*logo); err == nil && img != nil && img.width > 0 && img.height > 0 {
					imageSeq++
					name := fmt.Sprintf("logo-%d", imageSeq)
					opts := fpdf.ImageOptions{ImageType: img.kind, ReadDpi: false}
					if info := f.RegisterImageOptionsReader(name, opts, bytes.NewReader(img.bytes)); info != nil && !f.Err() {
						h := 48.0
						w := h * float64(img.width) / float64(img.height)
						if maxW := d.contentWidth(); w > maxW {
							h = h * maxW / w
							w = maxW
						}
						f.ImageOptions(name, 72, 72, w, h, false, opts, 0, "")
						placed = true
					}
					f.ClearError()
				}
			}
			if placed {
				f.SetY(72 + 48)
				d.moveDown(4)
			} else {
				d.moveDown(7)
			}
			d.color(accentText)
			d.setFont("heading", 11)
			d.text(strings.ToUpper(m.OrganisationName), 0, "L")
			if deref(m.Tagline) != "" {
				d.moveDown(0.4)
				d.color("#52606d")
				d.setFont("body", 11)
				d.text(*m.Tagline, 0, "L")
			}
			d.moveDown(1)
			d.color(primaryText)
			d.setFont("heading", 30)
			d.text(m.Title, 0, "L")
			d.moveDown(1)
			d.color("#52606d")
			d.setFont("body", 14)
			d.text(m.ClientName+" | "+m.EngagementReference, 0, "L")
			if m.Exam != nil {
				var parts []string
				for _, p := range []string{m.Exam.CandidateName, m.Exam.CandidateEmail, m.Exam.OSID} {
					if p != "" {
						parts = append(parts, p)
					}
				}
				d.moveDown(1)
				d.setFont("body", 12)
				d.text(strings.Join(parts, "\n"), 0, "L")
			}
			if deref(m.StartDate) != "" || deref(m.EndDate) != "" {
				d.moveDown(0.4)
				d.setFont("body", 11)
				d.text("Testing window: "+or(m.StartDate, "not recorded")+" – "+or(m.EndDate, "not recorded"), 0, "L")
			}
			// PDFKit's moveDown(12) at 11pt; clamp so the rule stays on the cover page.
			y := math.Min(f.GetY()+12*d.lineHeight(), d.height-130)
			d.stroke("#cbd5dc")
			f.SetLineWidth(1)
			f.Line(72, y, 72+d.contentWidth(), y)
			f.SetY(y)
			d.moveDown(1)
			d.color("#263746")
			d.setFont("heading", 10)
			d.text(strings.ToUpper(m.Classification), 0, "C")
			continue
		}
		if def.Type == "page_break" {
			continue
		}
		lead, err := d.lead(m, s, bodySize)
		if err != nil {
			return nil, err
		}
		d.heading(sectionTitle(def), primaryText, lead)
		if inContents(def.Type) {
			d.markHeading()
		}
		d.setFont("body", bodySize)
		d.moveDown(0.5)
		d.color("#263746")
		switch def.Type {
		case "code":
			d.code(content)
		case "image":
			img, err := loadReportImage(def.Options["imageDataUri"])
			if err != nil {
				return nil, err
			}
			if img != nil && img.width > 0 && img.height > 0 {
				w, h := d.imageSize(img)
				d.ensureSpace(h + d.captionLead(content, bodySize))
				y := f.GetY()
				imageSeq++
				name := fmt.Sprintf("img-%d", imageSeq)
				opts := fpdf.ImageOptions{ImageType: img.kind}
				if info := f.RegisterImageOptionsReader(name, opts, bytes.NewReader(img.bytes)); info != nil && !f.Err() {
					f.ImageOptions(name, 72, y, w, h, false, opts, 0, "")
					f.SetY(y + h + 10)
				} else if f.Err() {
					return nil, f.Error()
				}
			}
			d.blocks(parseMarkdown(content))
		default:
			if blocks := parseMarkdown(content); len(blocks) > 0 {
				d.blocks(blocks)
				f.SetY(f.GetY() + 8)
			}
		}
		pdfDataSection(d, m, def.Type, primary, primaryText, accentText)
	}
	if len(m.Signatures) > 0 {
		d.addPage()
		d.color(primaryText)
		d.setFont("heading", 19)
		d.text(signaturesTitle, 0, "L")
		d.markHeading()
		for _, s := range m.Signatures {
			d.setFont("body", 10)
			d.moveDown(4)
			d.ensureSpace(30)
			y := f.GetY()
			d.stroke("#475569")
			f.SetLineWidth(1)
			f.Line(72, y, 300, y)
			d.moveDown(0.5)
			d.color("#263746")
			d.text(s.Label+" - "+s.Role, 0, "L")
		}
	}
	// Running furniture on every page (PDFKit bufferPages loop).
	total := f.PageCount()
	contentW := d.contentWidth()
	footerY := d.height - 82
	for page := 1; page <= total; page++ {
		f.SetPage(page)
		if wm := deref(m.Theme.Watermark); wm != "" {
			f.TransformBegin()
			f.TransformRotate(28, d.width/2, d.height/2)
			f.SetAlpha(0.08, "Normal")
			d.color("#93a1ad")
			d.setFont("heading", 54)
			for i, line := range d.wrap(wm, d.width-160) {
				d.drawLine(line, 80, d.height/2-30+float64(i)*d.lineHeight(), d.width-160, d.lineHeight(), "C")
			}
			f.SetAlpha(1, "Normal")
			f.TransformEnd()
		}
		d.color("#64748b")
		d.setFont("body", 8)
		d.label(or(m.Theme.HeaderLeft, m.OrganisationName), 72, 34, contentW/2, 10, "L")
		d.label(or(m.Theme.HeaderRight, m.Classification), 72+contentW/2, 34, contentW/2, 10, "R")
		d.label(or(m.Theme.FooterLeft, m.EngagementReference), 72, footerY, contentW/2, 10, "L")
		if m.Theme.ShowPageNumbers {
			d.label(fmt.Sprintf("Page %d of %d", page, total), 72+contentW/2, footerY, contentW/2, 10, "R")
		}
	}
	d.numberContents(m.Theme.ShowPageNumbers)
	f.SetPage(total)
	if err := f.Error(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := f.Output(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// numberContents links each contents entry to its section and, when the
// document shows page numbers, prints the page the section starts on.
func (d *pdfDoc) numberContents(showNumbers bool) {
	for _, entry := range d.contents {
		if entry.heading >= len(d.headings) {
			continue
		}
		target := d.headings[entry.heading]
		d.f.SetPage(entry.page)
		link := d.f.AddLink()
		d.f.SetLink(link, target.y, target.page)
		d.f.Link(pdfMarginSide, entry.y, d.contentWidth(), entry.height, link)
		if !showNumbers {
			continue
		}
		d.setFont("body", pdfContentsSize)
		d.color("#263746")
		right := pdfMarginSide + d.contentWidth()
		d.label(strconv.Itoa(target.page), right-30, entry.y, 30, entry.height, "R")
		if from, to, y := entry.x+6, right-26, entry.y+entry.height*0.72; to > from {
			d.stroke("#cbd5dc")
			d.f.SetLineWidth(0.5)
			d.f.SetDashPattern([]float64{0.5, 3}, 0)
			d.f.Line(from, y, to, y)
			d.f.SetDashPattern([]float64{}, 0)
		}
	}
}

// lead is the height of the first part of a section that must share a page
// with its heading.
func (d *pdfDoc) lead(m *DocumentModel, s ModelSection, bodySize float64) (float64, error) {
	def, content := s.Definition, deref(s.Content)
	if def.Type == "image" {
		img, err := loadReportImage(def.Options["imageDataUri"])
		if err != nil {
			return 0, err
		}
		if img != nil {
			_, h := d.imageSize(img)
			return h + d.captionLead(content, bodySize), nil
		}
	}
	if blocks := parseMarkdown(content); len(blocks) > 0 && def.Type != "code" {
		d.setFont("body", bodySize)
		return d.blocksLead(blocks, 3), nil
	} else if content != "" {
		return d.blocksLead([]mdBlock{{kind: mdCode, code: content}}, 3), nil
	}
	switch def.Type {
	case "findings":
		if len(m.Findings) > 0 {
			return pdfFindingLead, nil
		}
	case "chart", "risk_matrix":
		return pdfChartHeight + 60, nil
	case "scope":
		return pdfTableLead(d, plainRow([]string{"Name", "Value", "Status"}), plainRows(scopeRows(m))), nil
	case "assets":
		return pdfTableLead(d, plainRow([]string{"Asset", "Type", "Identifier"}), plainRows(assetRows(m, false))), nil
	case "evidence":
		return pdfTableLead(d, plainRow([]string{"File", "Type", "Classification"}), plainRows(evidenceRows(m, false))), nil
	}
	if extra := structuredSection(m, def.Type); extra != nil && extra.kind == "table" {
		return pdfTableLead(d, plainRow(extra.headers), extra.cells()), nil
	}
	return 40, nil
}

func (d *pdfDoc) imageSize(img *reportImage) (w, h float64) {
	scale := math.Min(math.Min(d.contentWidth()/float64(img.width), 430/float64(img.height)), 1)
	return float64(img.width) * scale, float64(img.height) * scale
}

func (d *pdfDoc) captionLead(caption string, bodySize float64) float64 {
	if caption == "" {
		return 10
	}
	d.setFont("body", bodySize)
	return 10 + d.blocksLead(parseMarkdown(caption), 3)
}

const (
	pdfContentsSize = 10.5
	pdfChartHeight  = 120.0
	pdfFindingLead  = 170.0
)

func pdfDataSection(d *pdfDoc, m *DocumentModel, t, primary, primaryText, accentText string) {
	switch t {
	case "findings":
		for _, fd := range m.Findings {
			d.ensureSpace(pdfFindingLead)
			d.setFont("heading", 9)
			d.moveDown(1)
			d.color(accentText)
			d.text(strings.ToUpper(displayLabel(fd.Severity)), 0, "L")
			d.color(primaryText)
			d.setFont("heading", 13)
			d.text(fd.Identifier+": "+fd.Title, 0, "L")
			d.color("#263746")
			d.setFont("body", 10)
			if summary := deref(fd.ExecutiveSummary); strings.TrimSpace(summary) != "" {
				d.moveDown(0.2)
				d.blocks(parseMarkdown(summary))
			}
			var parts []string
			for _, p := range []string{deref(fd.CVSSScore), deref(fd.CVSSVector)} {
				if p != "" {
					parts = append(parts, p)
				}
			}
			if len(parts) > 0 {
				d.field(fieldBlock{Label: "CVSS", Text: strings.Join(parts, " ")})
			}
			for _, fb := range recordedFieldBlocks(fd) {
				d.field(fb)
			}
		}
	case "scope":
		pdfRows(d, []string{"Name", "Value", "Status"}, scopeRows(m), primaryText)
	case "assets":
		pdfRows(d, []string{"Asset", "Type", "Identifier"}, assetRows(m, false), primaryText)
	case "evidence":
		pdfRows(d, []string{"File", "Type", "Classification"}, evidenceRows(m, false), primaryText)
	case "chart", "risk_matrix":
		pdfSeverityChart(d, m.SeverityCounts, primary)
		pdfRows(d, []string{"Severity", "Findings"}, SeverityChartRows(m.SeverityCounts), primaryText)
		if t == "risk_matrix" && m.RiskMatrix != nil {
			h, r := RiskMatrixTable(m.RiskMatrix)
			pdfRows(d, h, r, primaryText)
		}
	}
	extra := structuredSection(m, t)
	if extra == nil {
		return
	}
	if extra.kind == "table" {
		pdfTable(d, plainRow(extra.headers), extra.cells(), primaryText)
		return
	}
	for i, item := range extra.items {
		d.setFont("body", pdfContentsSize)
		d.moveDown(0.2)
		lines := d.wrap(item, d.contentWidth()-40) // leave room for the page number
		d.flow(lines, d.lineHeight(), "L")
		if t == "table_of_contents" {
			last := lines[len(lines)-1]
			d.contents = append(d.contents, pdfContentsLine{
				page: d.f.PageNo(), heading: i,
				x: pdfMarginSide + last.width, y: d.f.GetY() - d.lineHeight(), height: d.lineHeight(),
			})
		}
	}
}

const (
	pdfCellLine  = 10.0 // line height inside table cells
	pdfCellInset = 14.0 // vertical padding of a row
	pdfTableGap  = 8.0
	pdfSplitMin  = 4 // fewest lines of a split row worth starting on a page
)

type pdfRow struct {
	cells  [][]pdfLine
	lines  int
	header bool
}

func (r pdfRow) height() float64 { return math.Max(28, pdfCellInset+float64(r.lines)*pdfCellLine) }

func (d *pdfDoc) cellFont(header bool) {
	if header {
		d.setFont("heading", 8.5)
	} else {
		d.setFont("body", 8.5)
	}
}

func cellPadding(width float64) float64 { return math.Min(6, width/4) }

func (d *pdfDoc) columnWidths(headers []tableCell, rows [][]tableCell) []float64 {
	words, lines := make([]float64, len(headers)), make([]float64, len(headers))
	add := func(cells []tableCell, header bool) {
		d.cellFont(header)
		for i := range min(len(headers), len(cells)) {
			line, word := d.measure(cells[i])
			lines[i] = max(lines[i], line+12.5)
			words[i] = max(words[i], word+12.5)
		}
	}
	add(headers, true)
	for _, r := range rows {
		add(r, false)
	}
	return fitColumns(words, lines, d.contentWidth())
}

func (d *pdfDoc) layoutRow(cells []tableCell, widths []float64, header bool) pdfRow {
	d.cellFont(header)
	row := pdfRow{cells: make([][]pdfLine, len(widths)), lines: 1, header: header}
	for i, w := range widths {
		if i < len(cells) {
			row.cells[i] = d.layout(cells[i], math.Max(1, w-2*cellPadding(w)))
			row.lines = max(row.lines, len(row.cells[i]))
		}
	}
	return row
}

// pdfTableLead is the height of a table's header plus the start of its first row.
func pdfTableLead(d *pdfDoc, headers []tableCell, rows [][]tableCell) float64 {
	if len(headers) == 0 {
		return 0
	}
	widths := d.columnWidths(headers, rows)
	h := pdfTableGap + d.layoutRow(headers, widths, true).height()
	if len(rows) > 0 {
		h += d.layoutRow(rows[0], widths, false).height()
	}
	return math.Min(h, (d.bottom()-pdfMarginTop)/2)
}

// pdfRows draws a table of stored values.
func pdfRows(d *pdfDoc, headers []string, rows [][]string, headerColour string) {
	pdfTable(d, plainRow(headers), plainRows(rows), headerColour)
}

// pdfTable draws a table. Rows move to the next page whole, under a repeated
// header; only a row taller than a page is split, so no text is ever lost.
func pdfTable(d *pdfDoc, headers []tableCell, rows [][]tableCell, headerColour string) {
	if len(headers) == 0 {
		return
	}
	d.ensureSpace(pdfTableLead(d, headers, rows))
	widths := d.columnWidths(headers, rows)
	headerRow := d.layoutRow(headers, widths, true)
	y := d.f.GetY() + pdfTableGap
	draw := func(r pdfRow, from, count int) {
		h := pdfRow{lines: count}.height()
		d.cellFont(r.header)
		x := pdfMarginSide
		for i, w := range widths {
			if r.header {
				d.fill("#eef3f6")
			} else {
				d.fill("#ffffff")
			}
			d.stroke("#cbd5dc")
			d.f.SetLineWidth(0.5)
			d.f.Rect(x, y, w, h, "FD")
			if r.header {
				d.color(headerColour)
			} else {
				d.color("#263746")
			}
			pad := cellPadding(w)
			for n := from; n < min(from+count, len(r.cells[i])); n++ {
				d.drawLine(r.cells[i][n], x+pad, y+7+float64(n-from)*pdfCellLine, w-2*pad, pdfCellLine, "L")
			}
			x += w
		}
		y += h
	}
	pageHeight := d.bottom() - pdfMarginTop - pdfTableGap
	repeatHeader := headerRow.height() <= pageHeight/3
	nextPage := func() {
		d.addPage()
		y = pdfMarginTop + pdfTableGap
		if repeatHeader {
			draw(headerRow, 0, headerRow.lines)
		}
	}
	place := func(r pdfRow) {
		available := pageHeight
		if repeatHeader && !r.header {
			available -= headerRow.height()
		}
		if y+r.height() <= d.bottom()+0.01 {
			draw(r, 0, r.lines)
			return
		}
		if r.height() <= available+0.01 {
			nextPage()
			draw(r, 0, r.lines)
			return
		}
		for from := 0; from < r.lines; {
			fit := int((d.bottom() - y - pdfCellInset) / pdfCellLine)
			if fit < min(pdfSplitMin, r.lines-from) && y > pdfMarginTop+pdfTableGap+headerRow.height()+1 {
				nextPage()
				fit = int((d.bottom() - y - pdfCellInset) / pdfCellLine)
			}
			count := min(max(fit, 1), r.lines-from)
			draw(r, from, count)
			from += count
			if from < r.lines {
				nextPage()
			}
		}
	}
	place(headerRow)
	for _, cells := range rows {
		place(d.layoutRow(cells, widths, false))
	}
	d.f.SetXY(pdfMarginSide, y+pdfTableGap)
}

func pdfSeverityChart(d *pdfDoc, c Counts, primary string) {
	if len(c) == 0 {
		return
	}
	f := d.f
	maxVal := 1
	for _, e := range c {
		if e.Value > maxVal {
			maxVal = e.Value
		}
	}
	d.ensureSpace(pdfChartHeight + 60)
	baseY := f.GetY() + pdfChartHeight + 22 // clears the count above the tallest bar
	slotW := d.contentWidth() / float64(len(c))
	barW := math.Min(44, math.Max(16, slotW-16))
	d.setFont("body", 9)
	for i, e := range c {
		barH := math.Max(4, float64(e.Value)/float64(maxVal)*pdfChartHeight)
		slotX := pdfMarginSide + float64(i)*slotW
		barX := slotX + (slotW-barW)/2
		y := baseY - barH
		d.fill(primary)
		f.Rect(barX, y, barW, barH, "F")
		d.color("#263746")
		d.label(strconv.Itoa(e.Value), slotX, y-14, slotW, 10, "C")
		d.color("#53616d")
		d.label(displayLabel(e.Key), slotX+2, baseY+6, slotW-4, 10, "C")
	}
	f.SetXY(pdfMarginSide, baseY+28)
}
