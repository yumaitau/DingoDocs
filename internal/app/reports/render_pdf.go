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
// geometry (LETTER/A4, 72pt margins, 90pt bottom), the same section flow
// (cover page, headings, body, data tables, severity chart, findings,
// signatures page) and the same running header/footer, watermark and
// "Page N of M" numbering. Code blocks use the embedded Noto Sans Mono so
// commands stay literal, selectable UTF-8 text.

//go:embed fonts/NotoSansMono-Regular.ttf
var notoSansMono []byte

const (
	pdfMarginTop    = 72.0
	pdfMarginSide   = 72.0
	pdfMarginBottom = 90.0
	pdfLineFactor   = 1.16 // PDFKit line height ≈ font size * 1.16 for Helvetica
)

var pdfPageSizes = map[string][2]float64{
	"LETTER": {612, 792},
	"A4":     {595.28, 841.89},
}

var monoFontPattern = regexp.MustCompile(`(?i)^noto\s*sans\s*mono$`)

type pdfDoc struct {
	f        *fpdf.Fpdf
	width    float64
	height   float64
	tr       func(string) string
	font     string
	style    string
	size     float64
	bodyFont string
	bodyMono bool
	headMono bool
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
		d.font, d.style = "ReportCode", ""
	case kind == "heading":
		d.font, d.style = "Helvetica", "B"
	default:
		d.font, d.style = "Helvetica", ""
	}
	d.size = size
	d.f.SetFont(d.font, d.style, size)
}

func (d *pdfDoc) txt(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\x00", "")
	if d.font == "ReportCode" {
		return s
	}
	return d.tr(s)
}

func (d *pdfDoc) lineHeight() float64 { return d.size * pdfLineFactor }

func (d *pdfDoc) moveDown(n float64) { d.f.SetY(d.f.GetY() + n*d.lineHeight()) }

func (d *pdfDoc) addPage() {
	d.f.AddPageFormat("P", fpdf.SizeType{Wd: d.width, Ht: d.height})
	d.fill("#ffffff")
	d.f.Rect(0, 0, d.width, d.height, "F")
	d.f.SetXY(pdfMarginSide, pdfMarginTop)
	if d.font != "" {
		d.f.SetFont(d.font, d.style, d.size)
	}
}

func (d *pdfDoc) ensureSpace(h float64) {
	if d.f.GetY() > pdfMarginTop && d.f.GetY()+h > d.height-112 {
		d.addPage()
	}
}

func (d *pdfDoc) contentWidth() float64 { return d.width - 2*pdfMarginSide }

// text writes wrapped text at the left margin (PDFKit document.text).
func (d *pdfDoc) text(s string, gap float64, align string) {
	d.f.SetX(pdfMarginSide)
	d.f.MultiCell(d.contentWidth(), d.lineHeight(), d.txt(s), "", align, false)
	if gap > 0 {
		d.f.SetY(d.f.GetY() + gap)
	}
	d.f.SetX(pdfMarginSide)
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
	f.SetAutoPageBreak(true, pdfMarginBottom)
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
	f.AddUTF8FontFromBytes("ReportCode", "", notoSansMono)
	d := &pdfDoc{
		f: f, width: size[0], height: size[1],
		tr:       f.UnicodeTranslatorFromDescriptor(""),
		bodyMono: monoFontPattern.MatchString(strings.TrimSpace(m.Theme.BodyFont)) || m.Theme.BodyFont == "ReportCode",
		headMono: monoFontPattern.MatchString(strings.TrimSpace(m.Theme.HeadingFont)) || m.Theme.HeadingFont == "ReportCode",
	}
	primary := safeColour(m.Theme.PrimaryColour, "#174b6b")
	accent := safeColour(m.Theme.AccentColour, "#d59b2d")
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
			d.color(accent)
			d.setFont("heading", 11)
			d.text(spaced(strings.ToUpper(m.OrganisationName)), 0, "L")
			if deref(m.Tagline) != "" {
				d.moveDown(0.4)
				d.color("#52606d")
				d.setFont("body", 11)
				d.text(*m.Tagline, 0, "L")
			}
			d.moveDown(1)
			d.color(primary)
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
			y := math.Min(f.GetY()+12*d.lineHeight(), d.height-pdfMarginBottom-40)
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
		d.ensureSpace(90)
		d.setFont("heading", 19)
		d.moveDown(1)
		d.color(primary)
		d.text(sectionTitle(def), 0, "L")
		d.setFont("body", bodySize)
		d.moveDown(0.5)
		d.color("#263746")
		switch def.Type {
		case "code":
			d.setFont("code", 9)
			saved := d.size
			d.f.SetX(pdfMarginSide)
			f.MultiCell(d.contentWidth(), saved*pdfLineFactor+2, d.txt(content), "", "L", false)
			d.setFont("body", bodySize)
		case "image":
			img, err := loadReportImage(def.Options["imageDataUri"])
			if err != nil {
				return nil, err
			}
			if img != nil && img.width > 0 && img.height > 0 {
				scale := math.Min(math.Min(d.contentWidth()/float64(img.width), 430/float64(img.height)), 1)
				h := float64(img.height) * scale
				d.ensureSpace(h + 40)
				y := f.GetY()
				imageSeq++
				name := fmt.Sprintf("img-%d", imageSeq)
				opts := fpdf.ImageOptions{ImageType: img.kind}
				if info := f.RegisterImageOptionsReader(name, opts, bytes.NewReader(img.bytes)); info != nil && !f.Err() {
					f.ImageOptions(name, 72, y, float64(img.width)*scale, h, false, opts, 0, "")
					f.SetY(y + h + 10)
				} else if f.Err() {
					return nil, f.Error()
				}
			}
			if content != "" {
				d.text(content, 8, "L")
			}
		default:
			if content != "" {
				d.text(content, 8, "L")
			}
		}
		pdfDataSection(d, m, def.Type, primary, accent)
	}
	if len(m.Signatures) > 0 {
		d.addPage()
		d.color(primary)
		d.setFont("heading", 19)
		d.text("Approvals and signatures", 0, "L")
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
	f.SetAutoPageBreak(false, 0)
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
			f.SetXY(80, d.height/2-30)
			f.MultiCell(d.width-160, 54*pdfLineFactor, d.txt(wm), "", "C", false)
			f.SetAlpha(1, "Normal")
			f.TransformEnd()
		}
		d.color("#64748b")
		d.setFont("body", 8)
		f.SetXY(72, 34)
		f.CellFormat(contentW/2, 10, d.txt(clip(d, or(m.Theme.HeaderLeft, m.OrganisationName), contentW/2)), "", 0, "L", false, 0, "")
		f.SetXY(72+contentW/2, 34)
		f.CellFormat(contentW/2, 10, d.txt(clip(d, or(m.Theme.HeaderRight, m.Classification), contentW/2)), "", 0, "R", false, 0, "")
		f.SetXY(72, footerY)
		f.CellFormat(contentW/2, 10, d.txt(clip(d, or(m.Theme.FooterLeft, m.EngagementReference), contentW/2)), "", 0, "L", false, 0, "")
		if m.Theme.ShowPageNumbers {
			f.SetXY(72+contentW/2, footerY)
			f.CellFormat(contentW/2, 10, fmt.Sprintf("Page %d of %d", page, total), "", 0, "R", false, 0, "")
		}
	}
	if err := f.Error(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := f.Output(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// lineCount mirrors the wrapped line count MultiCell will produce.
func (d *pdfDoc) lineCount(s string, w float64) int {
	if d.font == "ReportCode" {
		return max(1, len(d.f.SplitText(s, w)))
	}
	n := 0
	for _, para := range strings.Split(d.txt(s), "\n") {
		n += max(1, len(d.f.SplitLines([]byte(para), w)))
	}
	return n
}

// spaced approximates PDFKit characterSpacing: 1.5 on the cover kicker.
func spaced(s string) string { return s }

// clip shortens a single-line label to width (PDFKit lineBreak:false clips).
func clip(d *pdfDoc, s string, width float64) string {
	if width <= 0 {
		return ""
	}
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" || d.f.GetStringWidth(d.txt(s)) <= width {
		return s
	}
	r := []rune(s)
	lo, hi := 0, len(r)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if d.f.GetStringWidth(d.txt(string(r[:mid]))) <= width {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return string(r[:lo])
}

func pdfDataSection(d *pdfDoc, m *DocumentModel, t, primary, accent string) {
	switch t {
	case "findings":
		for _, fd := range m.Findings {
			d.ensureSpace(170)
			d.setFont("heading", 9)
			d.moveDown(1)
			d.color(accent)
			d.text(strings.ToUpper(fd.Severity), 0, "L")
			d.color(primary)
			d.setFont("heading", 13)
			d.text(fd.Identifier+": "+fd.Title, 0, "L")
			d.color("#263746")
			d.setFont("body", 10)
			d.text(deref(fd.ExecutiveSummary), 5, "L")
			if deref(fd.CVSSScore) != "" || deref(fd.CVSSVector) != "" {
				d.setFont("heading", 10)
				d.text("CVSS", 0, "L")
				d.setFont("body", 10)
				var parts []string
				for _, p := range []string{deref(fd.CVSSScore), deref(fd.CVSSVector)} {
					if p != "" {
						parts = append(parts, p)
					}
				}
				d.text(strings.Join(parts, " "), 0, "L")
			}
			for _, fb := range FindingFieldBlocks(fd) {
				d.moveDown(0.3)
				d.setFont("heading", 10)
				d.text(fb.Label, 0, "L")
				d.setFont("body", 10)
				d.text(fb.Text, 0, "L")
			}
		}
	case "scope":
		pdfRows(d, []string{"Name", "Value", "Status"}, scopeRows(m))
	case "assets":
		pdfRows(d, []string{"Asset", "Type", "Identifier"}, assetRows(m, false))
	case "evidence":
		pdfRows(d, []string{"File", "Type", "Classification"}, evidenceRows(m, false))
	case "chart", "risk_matrix":
		pdfSeverityChart(d, m.SeverityCounts, primary)
		pdfRows(d, []string{"Severity", "Findings"}, SeverityChartRows(m.SeverityCounts))
		if t == "risk_matrix" && m.RiskMatrix != nil {
			h, r := RiskMatrixTable(m.RiskMatrix)
			pdfRows(d, h, r)
		}
	}
	if extra := structuredSection(m, t); extra != nil {
		if extra.kind == "table" {
			pdfRows(d, extra.headers, extra.rows)
		} else {
			for _, item := range extra.items {
				d.setFont("body", 10.5)
				d.moveDown(0.2)
				d.text(item, 0, "L")
			}
		}
	}
}

func pdfRows(d *pdfDoc, headers []string, rows [][]string) {
	if len(headers) == 0 {
		return
	}
	f := d.f
	x := pdfMarginSide
	colW := d.contentWidth() / float64(len(headers))
	padX := math.Min(6, colW/4)
	innerW := math.Max(1, colW-2*padX)
	y := f.GetY() + 8
	var draw func(row []string, header bool)
	draw = func(row []string, header bool) {
		if header {
			d.setFont("heading", 8.5)
		} else {
			d.setFont("body", 8.5)
		}
		lines := 1
		for i := range headers {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			n := d.lineCount(cell, innerW)
			if n > lines {
				lines = n
			}
		}
		h := math.Max(28, 14+float64(lines)*10)
		if f.GetY() < y {
			f.SetY(y)
		}
		before := f.PageNo()
		d.ensureSpace(h + 8)
		if f.PageNo() != before {
			y = f.GetY() + 8
			if !header {
				draw(headers, true)
				d.setFont("body", 8.5)
			}
		}
		for i := range headers {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			if header {
				d.fill("#eef3f6")
			} else {
				d.fill("#ffffff")
			}
			d.stroke("#cbd5dc")
			f.SetLineWidth(0.5)
			f.Rect(x+float64(i)*colW, y, colW, h, "FD")
			if header {
				d.color("#174b6b")
			} else {
				d.color("#263746")
			}
			f.SetAutoPageBreak(false, 0)
			f.SetXY(x+float64(i)*colW+padX, y+7)
			f.MultiCell(innerW, 10, d.txt(cell), "", "L", false)
			f.SetAutoPageBreak(true, pdfMarginBottom)
		}
		y += h
		f.SetY(y)
	}
	draw(headers, true)
	for _, r := range rows {
		draw(r, false)
	}
	f.SetXY(pdfMarginSide, y+8)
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
	const chartHeight = 120.0
	d.ensureSpace(chartHeight + 50)
	baseY := f.GetY() + chartHeight + 10
	slotW := d.contentWidth() / float64(len(c))
	barW := math.Min(44, math.Max(16, slotW-16))
	d.setFont("body", 9)
	for i, e := range c {
		barH := math.Max(4, float64(e.Value)/float64(maxVal)*chartHeight)
		slotX := pdfMarginSide + float64(i)*slotW
		barX := slotX + (slotW-barW)/2
		y := baseY - barH
		d.fill(primary)
		f.Rect(barX, y, barW, barH, "F")
		d.color("#263746")
		f.SetXY(slotX, y-14)
		f.CellFormat(slotW, 10, strconv.Itoa(e.Value), "", 0, "C", false, 0, "")
		d.color("#53616d")
		f.SetXY(slotX, baseY+6)
		f.CellFormat(slotW, 10, d.txt(clip(d, e.Key, slotW-4)), "", 0, "C", false, 0, "")
	}
	f.SetXY(pdfMarginSide, baseY+28)
}
