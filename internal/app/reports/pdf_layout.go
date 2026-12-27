package reports

import (
	"fmt"
	"strings"
	"sync"

	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/unicode/norm"
)

// Text layout for the PDF renderer. The built-in Helvetica faces only cover
// Windows-1252, and fpdf replaces anything else with "." (or fails the whole
// document for runes above U+FFFF), so every string is split into runs drawn
// with the first face that has the glyph. Wrapping and page breaks happen
// here too, so measuring and drawing can never disagree.

type pdfFace struct{ family, style string }

const (
	pdfCoreFamily = "Helvetica"
	pdfSansFamily = "ReportSans" // Go Regular/Bold: macrons, Greek, Cyrillic
	pdfCodeFamily = "ReportCode" // Noto Sans Mono
)

// pdfFontData returns the embedded font file for a face, nil for core fonts.
func pdfFontData(face pdfFace) []byte {
	switch {
	case face.family == pdfCodeFamily:
		return notoSansMono
	case face.family == pdfSansFamily && face.style == "B":
		return gobold.TTF
	case face.family == pdfSansFamily:
		return goregular.TTF
	}
	return nil
}

var pdfFontCoverage = sync.OnceValue(func() map[pdfFace]*sfnt.Font {
	out := map[pdfFace]*sfnt.Font{}
	for _, face := range []pdfFace{{pdfCodeFamily, ""}, {pdfSansFamily, ""}, {pdfSansFamily, "B"}} {
		if parsed, err := sfnt.Parse(pdfFontData(face)); err == nil {
			out[face] = parsed
		}
	}
	return out
})

func pdfFaceCovers(face pdfFace, r rune) bool {
	if r > 0xFFFF { // fpdf only embeds the Basic Multilingual Plane
		return false
	}
	font := pdfFontCoverage()[face]
	if font == nil {
		return false
	}
	index, err := font.GlyphIndex(nil, r)
	return err == nil && index != 0
}

type pdfGlyph struct {
	face  pdfFace
	r     rune
	text  string // encoded for the face
	width float64
}

type pdfSpan struct {
	face  pdfFace
	text  string
	width float64
}

type pdfLine struct {
	spans []pdfSpan
	width float64
}

// use selects a face, registering embedded fonts on first use so documents
// only carry the fonts they need.
func (d *pdfDoc) use(face pdfFace) {
	if data := pdfFontData(face); data != nil && !d.loaded[face] {
		d.f.AddUTF8FontFromBytes(face.family, face.style, data)
		d.loaded[face] = true
	}
	d.f.SetFont(face.family, face.style, d.size)
}

func (d *pdfDoc) glyph(face pdfFace, r rune, text string) pdfGlyph {
	key := pdfWidthKey{face, r}
	unit, ok := d.widths[key]
	if !ok {
		d.use(face)
		unit = d.f.GetStringWidth(text) / d.size
		d.widths[key] = unit
		d.use(d.face)
	}
	return pdfGlyph{face: face, r: r, text: text, width: unit * d.size}
}

// invisible reports formatting characters that have no glyph of their own.
func invisible(r rune) bool {
	switch {
	case r < 0x20, r >= 0x7F && r <= 0x9F:
		return true
	case r >= 0x200B && r <= 0x200F, r == 0x2060, r == 0xFEFF, r >= 0xFE00 && r <= 0xFE0F:
		return true
	}
	return false
}

// glyphs resolves one line of text to drawable glyphs. Characters no embedded
// font can draw (emoji, for example) become a readable "[U+1F525]" so nothing
// disappears without trace.
func (d *pdfDoc) glyphs(s string) []pdfGlyph {
	mono := d.face.family == pdfCodeFamily
	if !mono {
		s = norm.NFC.String(s)
	}
	out := make([]pdfGlyph, 0, len(s))
	var add func(r rune)
	add = func(r rune) {
		if invisible(r) {
			return
		}
		if mono {
			if r < 0x7F || pdfFaceCovers(d.face, r) {
				out = append(out, d.glyph(d.face, r, string(r)))
				return
			}
		} else {
			if b, ok := charmap.Windows1252.EncodeRune(r); ok {
				out = append(out, d.glyph(d.face, r, string([]byte{b})))
				return
			}
			for _, face := range []pdfFace{{pdfSansFamily, d.face.style}, {pdfCodeFamily, ""}} {
				if pdfFaceCovers(face, r) {
					out = append(out, d.glyph(face, r, string(r)))
					return
				}
			}
		}
		for _, c := range fmt.Sprintf("[U+%04X]", r) {
			add(c)
		}
	}
	for _, r := range expandTabs(s) {
		add(r)
	}
	return out
}

// expandTabs replaces tabs with spaces up to the next four-column stop.
func expandTabs(line string) string {
	if !strings.Contains(line, "\t") {
		return line
	}
	var b strings.Builder
	column := 0
	for _, r := range line {
		if r == '\t' {
			n := 4 - column%4
			b.WriteString(strings.Repeat(" ", n))
			column += n
			continue
		}
		b.WriteRune(r)
		column++
	}
	return b.String()
}

func newPDFLine(glyphs []pdfGlyph) pdfLine {
	var line pdfLine
	for _, g := range glyphs {
		if n := len(line.spans); n > 0 && line.spans[n-1].face == g.face {
			line.spans[n-1].text += g.text
			line.spans[n-1].width += g.width
		} else {
			line.spans = append(line.spans, pdfSpan{g.face, g.text, g.width})
		}
		line.width += g.width
	}
	return line
}

// breakLine returns how many glyphs fit on the next line and how many spaces
// to swallow after it. It prefers spaces, then URL punctuation in unbroken
// prose strings, then a hard break.
func breakLine(glyphs []pdfGlyph, width float64, softBreaks bool) (n, skip int) {
	x, space, soft := 0.0, 0, 0
	word := false
	for i, g := range glyphs {
		if g.r == ' ' && word {
			space = i
		}
		if x+g.width > width+0.01 && i > 0 {
			switch {
			case space > 0:
				return space, 1
			case soft > 0:
				return soft, 0
			}
			return i, 0
		}
		x += g.width
		word = word || g.r != ' '
		if softBreaks && x >= width/2 && strings.ContainsRune("/-_?&=.,;:", g.r) {
			soft = i + 1
		}
	}
	return len(glyphs), 0
}

// wrap lays text out in the current font within width.
func (d *pdfDoc) wrap(s string, width float64) []pdfLine {
	var out []pdfLine
	for _, para := range normaliseLines(strings.TrimRight(s, "\r\n")) {
		glyphs := d.glyphs(para)
		if len(glyphs) == 0 {
			out = append(out, pdfLine{})
			continue
		}
		for len(glyphs) > 0 {
			n, skip := breakLine(glyphs, width, d.face.family != pdfCodeFamily)
			out = append(out, newPDFLine(glyphs[:n]))
			glyphs = glyphs[min(n+skip, len(glyphs)):]
		}
	}
	return out
}

// measure returns the widest line and the widest unbroken word of s.
func (d *pdfDoc) measure(s string) (line, word float64) {
	for _, para := range normaliseLines(s) {
		x, w := 0.0, 0.0
		for _, g := range d.glyphs(para) {
			x += g.width
			if g.r == ' ' {
				w = 0
				continue
			}
			w += g.width
			word = max(word, w)
		}
		line = max(line, x)
	}
	return line, word
}

func (d *pdfDoc) drawLine(line pdfLine, x, y, width, height float64, align string) {
	switch align {
	case "C":
		x += (width - line.width) / 2
	case "R":
		x += width - line.width
	}
	for _, span := range line.spans {
		d.use(span.face)
		d.f.SetXY(x, y)
		d.f.CellFormat(span.width, height, span.text, "", 0, "L", false, 0, "")
		x += span.width
	}
	d.use(d.face)
}

// label draws one line of text cut to width; it never wraps or breaks a page.
func (d *pdfDoc) label(s string, x, y, width, height float64, align string) {
	glyphs := d.glyphs(strings.Join(normaliseLines(s), " "))
	used, n := 0.0, 0
	for n < len(glyphs) && used+glyphs[n].width <= width+0.01 {
		used += glyphs[n].width
		n++
	}
	d.drawLine(newPDFLine(glyphs[:n]), x, y, width, height, align)
}

func (d *pdfDoc) bottom() float64 { return d.height - pdfMarginBottom }

// flow writes wrapped lines down the page, starting new pages as needed and
// never leaving a single first or last line on its own.
func (d *pdfDoc) flow(lines []pdfLine, height float64, align string) {
	for i, line := range lines {
		need := 1
		if len(lines) > 1 && (i == 0 || i == len(lines)-2) {
			need = 2
		}
		if y := d.f.GetY(); y > pdfMarginTop && y+float64(need)*height > d.bottom()+0.01 {
			d.addPage()
			if len(line.spans) == 0 {
				continue
			}
		}
		y := d.f.GetY()
		d.drawLine(line, pdfMarginSide, y, d.contentWidth(), height, align)
		d.f.SetY(y + height)
	}
}

// fitColumns shares total between columns. Columns stay equal unless that
// would wrap a cell; then short columns keep to one line, the others keep room
// for their longest word, and the rest follows how much text a column holds.
func fitColumns(words, lines []float64, total float64) []float64 {
	n := len(words)
	out := make([]float64, n)
	equal := total / float64(n)
	fits := true
	for _, w := range lines {
		fits = fits && w <= equal
	}
	if fits {
		for i := range out {
			out[i] = equal
		}
		return out
	}
	sumWords, sumLines := 0.0, 0.0
	low, high := make([]float64, n), make([]float64, n)
	for i := range out {
		low[i] = min(max(words[i], 40), total*0.35)
		if lines[i] <= total*0.22 {
			low[i] = max(low[i], lines[i])
		}
		high[i] = max(min(lines[i], total*2), low[i])
		sumWords += low[i]
		sumLines += high[i]
	}
	for i := range out {
		switch {
		case sumWords >= total:
			out[i] = low[i] * total / sumWords
		case sumLines <= total:
			out[i] = high[i] + (total-sumLines)/float64(n)
		default:
			out[i] = low[i] + (high[i]-low[i])*(total-sumWords)/(sumLines-sumWords)
		}
	}
	return out
}
