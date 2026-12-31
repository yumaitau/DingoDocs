package reports

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The Markdown subset that finding and section text is written in: bold,
// italic, inline code, headings, block quotes, bullet and numbered lists,
// links, pipe tables and fenced code. The PDF, DOCX and HTML renderers all draw this one parse.
//
// Security reports are full of text that only looks like Markdown (globs,
// headers, pointers, masks), so anything ambiguous stays exactly as typed:
// underscores and backslashes never mean anything, and emphasis must wrap
// whole words. Nothing here produces markup; renderers escape every span.

// mdSpan is a run of text in one style. Code is literal.
type mdSpan struct {
	text               string
	bold, italic, code bool
}

// mdLine is one line of flowing text. A list item starts on the line that has
// a marker; the list lines after it without one continue the same item.
type mdLine struct {
	spans  []mdSpan
	list   bool
	level  int    // nesting of the item, from 0
	marker string // mdBullet or a number such as "3."
}

type mdKind int

const (
	mdFlow mdKind = iota
	mdCode
	mdTable
)

type mdBlock struct {
	kind  mdKind
	lines []mdLine     // mdFlow
	code  string       // mdCode
	rows  [][][]mdSpan // mdTable: header first, every row as wide as the header
}

const (
	mdBullet   = "•"
	mdMaxLevel = 3
	mdMaxURL   = 4096
)

var (
	mdItemPattern      = regexp.MustCompile(`^[ \t]*([-*]|\d{1,9}\.)[ \t]+(\S.*)$`)
	mdHeadingPattern   = regexp.MustCompile(`^#{1,3}[ \t]+(\S.*)$`)
	mdQuotePattern     = regexp.MustCompile(`^> +(\S.*)$`)
	mdFencePattern     = regexp.MustCompile("^[ \t]+```[^`]*$")
	mdDelimiterPattern = regexp.MustCompile(`^[ \t]*\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$`)
	mdPromptPattern    = regexp.MustCompile(`^[ \t]*(\$ |(PS )?[A-Za-z]:\\[^>]*>)`)
	mdWordPattern      = regexp.MustCompile(`^[\p{L}\p{N}](?:[\p{L}\p{N}'’-]*[\p{L}\p{N}])?[:;,!?]?$`)
	mdURLPattern       = regexp.MustCompile(`^(?:https?://|mailto:)[^\s/?#]`)
)

// mdIndent returns the width of the leading white space in columns.
func mdIndent(line string) int {
	n := 0
	for _, r := range line {
		switch r {
		case ' ':
			n++
		case '\t':
			n += 4 - n%4
		default:
			return n
		}
	}
	return n
}

// mdDedent removes up to n columns of leading white space.
func mdDedent(line string, n int) string {
	column := 0
	for i, r := range line {
		if column >= n || (r != ' ' && r != '\t') {
			return line[i:]
		}
		if r == '\t' {
			column += 4 - column%4
		} else {
			column++
		}
	}
	return ""
}

type mdOpenList struct{ indent, content int }

type mdParser struct {
	blocks []mdBlock
	flow   []mdLine
	blanks int          // blank lines waiting for the next line of text
	open   []mdOpenList // open list levels, outermost first
}

// parseMarkdown splits text into blocks. A line starting with ``` opens or
// closes a code block and an unclosed block runs to the end, matching the
// finding editor; a fence may also be indented under a list item.
func parseMarkdown(text string) []mdBlock {
	var p mdParser
	lines := normaliseLines(text)
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		indented := mdFencePattern.MatchString(line)
		switch {
		case strings.HasPrefix(line, "```") || indented:
			end := i + 1
			for ; end < len(lines); end++ {
				if strings.HasPrefix(lines[end], "```") || indented && strings.HasPrefix(strings.TrimLeft(lines[end], " \t"), "```") {
					break
				}
			}
			code := make([]string, 0, end-i)
			for _, l := range lines[i+1 : end] {
				code = append(code, mdDedent(l, mdIndent(line)))
			}
			if joined := strings.Join(code, "\n"); strings.TrimSpace(joined) != "" {
				p.add(mdBlock{kind: mdCode, code: strings.Trim(joined, "\n")})
			}
			i = end
		case strings.TrimSpace(line) == "":
			p.blanks++
		default:
			if rows := p.table(lines[i:]); rows != nil {
				p.add(mdBlock{kind: mdTable, rows: rows})
				i += len(rows) // the header and rows, plus the delimiter line
				continue
			}
			if spans := mdStandalone(lines, i); spans != nil {
				p.open = nil
				p.push(mdLine{spans: spans})
				continue
			}
			p.line(line)
		}
	}
	p.flush()
	return p.blocks
}

// mdStandalone reads a heading (as bold text) or a block quote (as italic
// text) at lines[i], or returns nil. The finding editor writes both with blank
// lines around them. Anywhere else the line is more likely a root prompt with
// its output, a comment in a config file or a captured request, so it stays
// as typed.
func mdStandalone(lines []string, i int) []mdSpan {
	if i > 0 && strings.TrimSpace(lines[i-1]) != "" || i+1 < len(lines) && strings.TrimSpace(lines[i+1]) != "" {
		return nil
	}
	heading, quote := mdHeadingPattern.FindStringSubmatch(lines[i]), mdQuotePattern.FindStringSubmatch(lines[i])
	var spans []mdSpan
	switch {
	case heading != nil:
		spans = mdInline(heading[1])
	case quote != nil:
		spans = mdInline(quote[1])
	default:
		return nil
	}
	for n := range spans {
		if !spans[n].code {
			spans[n].bold = spans[n].bold || heading != nil
			spans[n].italic = spans[n].italic || quote != nil
		}
	}
	return spans
}

func (p *mdParser) flush() {
	if len(p.flow) > 0 {
		numberLists(p.flow)
		p.blocks = append(p.blocks, mdBlock{kind: mdFlow, lines: p.flow})
	}
	p.flow, p.blanks = nil, 0
}

func (p *mdParser) add(b mdBlock) {
	p.flush()
	p.blocks = append(p.blocks, b)
}

// push appends a line, restoring the blank lines typed before it. Items of
// one list stay together: the finding editor puts a blank line between them.
func (p *mdParser) push(l mdLine) {
	if n := len(p.flow); n > 0 && !(p.flow[n-1].list && l.marker != "") {
		for range p.blanks {
			p.flow = append(p.flow, mdLine{list: l.list && l.marker == "", level: l.level})
		}
	}
	p.blanks = 0
	p.flow = append(p.flow, l)
}

func (p *mdParser) line(line string) {
	indent := mdIndent(line)
	previous := mdLine{}
	if n := len(p.flow); n > 0 {
		previous = p.flow[n-1]
	}
	if marker, content, ok := p.item(line, indent, len(p.flow) > 0 && p.blanks == 0 && !previous.list); ok {
		for len(p.open) > 0 && indent < p.open[len(p.open)-1].indent {
			p.open = p.open[:len(p.open)-1]
		}
		at := mdOpenList{indent, indent + len(marker) + 1}
		if n := len(p.open); n == 0 || indent >= p.open[n-1].indent+2 {
			p.open = append(p.open, at)
		} else {
			p.open[n-1] = at
		}
		if marker == "-" || marker == "*" {
			marker = mdBullet
		}
		p.push(mdLine{spans: mdInline(content), list: true, level: min(len(p.open)-1, mdMaxLevel), marker: marker})
		return
	}
	if len(p.open) > 0 && indent >= 2 && previous.list {
		for len(p.open) > 1 && indent <= p.open[len(p.open)-1].indent {
			p.open = p.open[:len(p.open)-1]
		}
		rest := mdDedent(line, p.open[len(p.open)-1].content)
		p.push(mdLine{spans: mdText(rest), list: true, level: min(len(p.open)-1, mdMaxLevel)})
		return
	}
	if indent < 2 {
		p.open = nil
	}
	p.push(mdLine{spans: mdText(line)})
}

// item reports whether a line is a list item. interrupts is set when the line
// directly follows a line of prose.
func (p *mdParser) item(line string, indent int, interrupts bool) (marker, content string, ok bool) {
	match := mdItemPattern.FindStringSubmatch(line)
	if match == nil {
		return "", "", false
	}
	marker, content = match[1], match[2]
	if strings.Trim(content, "-*_ \t") == "" { // "* * *" and "- - -"
		return "", "", false
	}
	if marker == "*" {
		// "* * * * * job" is a schedule and "* 2 * 3" a sum.
		for i, field := range strings.Fields(content) {
			if i < 4 && field == "*" {
				return "", "", false
			}
		}
	}
	if len(p.open) == 0 {
		// Four columns is quoted code; " * " continues a comment block; a
		// wrapped sentence can start with any number but 1.
		if indent > 3 || marker == "*" && indent > 0 || interrupts && marker != "-" && marker != "*" && marker != "1." {
			return "", "", false
		}
	}
	return marker, content, true
}

// numberLists counts up the items of a list that was typed as 1. 1. 1.;
// every other list keeps the numbers it was given.
func numberLists(lines []mdLine) {
	for i := range lines {
		if lines[i].marker == "" || lines[i].marker == mdBullet {
			continue
		}
		var items []int
		same := true
		for j := i; j < len(lines) && lines[j].list; j++ {
			if lines[j].marker == "" || lines[j].level > lines[i].level {
				continue
			}
			if lines[j].level < lines[i].level || lines[j].marker == mdBullet {
				break
			}
			if same = lines[j].marker == lines[i].marker; !same {
				break
			}
			items = append(items, j)
		}
		if !same || len(items) < 2 {
			continue
		}
		first, _ := strconv.Atoi(strings.TrimSuffix(lines[i].marker, "."))
		for n, j := range items {
			lines[j].marker = strconv.Itoa(first+n) + "."
		}
	}
}

// ---- tables --------------------------------------------------------------

// table reads a pipe table at the start of lines, or returns nil.
func (p *mdParser) table(lines []string) [][][]mdSpan {
	if len(lines) < 2 || !strings.Contains(lines[0], "|") || !strings.Contains(lines[1], "|") || !mdDelimiterPattern.MatchString(lines[1]) {
		return nil
	}
	if len(p.open) == 0 && mdIndent(lines[0]) > 3 {
		return nil
	}
	header := mdCells(lines[0])
	if len(header) == 0 || len(header) != len(mdCells(lines[1])) {
		return nil
	}
	row := func(cells []string) [][]mdSpan {
		out := make([][]mdSpan, len(header))
		if extra := len(cells) - len(header); extra > 0 { // never drop text
			last := len(header) - 1
			cells = append(cells[:last:last], strings.Join(cells[last:], " | "))
		}
		for i, c := range cells {
			out[i] = mdInline(c)
		}
		return out
	}
	rows := [][][]mdSpan{row(header)}
	for _, line := range lines[2:] {
		cells := mdCells(line)
		if cells == nil || strings.HasPrefix(line, "```") || mdItemPattern.MatchString(line) {
			break
		}
		rows = append(rows, row(cells))
	}
	return rows
}

// mdCells splits a table line on its pipes, leaving pipes in code alone. It
// returns nil for a line without any.
func mdCells(line string) []string {
	line = strings.TrimSpace(line)
	code := mdCodeRuns(line)
	var cells []string
	var cell strings.Builder
	pipes := 0
	for i := 0; i < len(line); {
		if end, ok := code[i]; ok {
			cell.WriteString(strings.ReplaceAll(line[i:end], `\|`, "|"))
			i = end
			continue
		}
		switch {
		case strings.HasPrefix(line[i:], `\|`):
			cell.WriteByte('|')
			i += 2
			continue
		case line[i] == '|':
			pipes++
			if i > 0 { // the first pipe may only open the row
				cells = append(cells, strings.TrimSpace(cell.String()))
			}
			cell.Reset()
		default:
			cell.WriteByte(line[i])
		}
		i++
	}
	if pipes == 0 {
		return nil
	}
	if rest := strings.TrimSpace(cell.String()); rest != "" || !strings.HasSuffix(line, "|") {
		cells = append(cells, rest)
	}
	return cells
}

// ---- inline --------------------------------------------------------------

// mdCodeRuns maps the start of every code span to its end, backticks included.
func mdCodeRuns(s string) map[int]int {
	if !strings.Contains(s, "`") {
		return nil
	}
	type run struct{ start, end int }
	var runs []run
	for i := 0; i < len(s); i++ {
		if s[i] != '`' {
			continue
		}
		start := i
		for i < len(s) && s[i] == '`' {
			i++
		}
		if start == 0 || s[start-1] != '\\' {
			runs = append(runs, run{start, i})
		}
	}
	next, after := make([]int, len(runs)), map[int]int{}
	for i := len(runs) - 1; i >= 0; i-- {
		next[i] = -1
		if j, ok := after[runs[i].end-runs[i].start]; ok {
			next[i] = j
		}
		after[runs[i].end-runs[i].start] = i
	}
	out := map[int]int{}
	for i := 0; i < len(runs); i++ {
		if j := next[i]; j >= 0 && strings.TrimSpace(s[runs[i].end:runs[j].start]) != "" {
			out[runs[i].start] = runs[j].end
			i = j
		}
	}
	return out
}

// mdText parses a line of prose. Lines indented as code and shell prompts are
// commands somebody pasted, so they stay as typed.
func mdText(line string) []mdSpan {
	if line == "" {
		return nil
	}
	if mdIndent(line) >= 4 || mdPromptPattern.MatchString(line) {
		return []mdSpan{{text: line}}
	}
	return mdInline(line)
}

type mdToken struct {
	text        string
	code, url   bool
	stars       int // unmatched asterisks of an emphasis marker
	start, end  int
	open, close bool
}

// mdInline parses the bold, italic, code and links of one line.
func mdInline(s string) []mdSpan {
	if s == "" {
		return nil
	}
	if !strings.ContainsAny(s, "*`[") {
		return []mdSpan{{text: s}}
	}
	tokens := mdTokens(s)
	bold, italic := make([]int, len(tokens)+1), make([]int, len(tokens)+1)
	var active, strong []int // markers still waiting for a partner
	for i := range tokens {
		t := &tokens[i]
		if t.stars == 0 {
			continue
		}
		for t.close && t.stars > 0 {
			// A run of two only pairs as bold and a run of one as italic; a run
			// of three closes the nearest marker first.
			single := -1
			if n := len(active); n > 0 && t.stars != 2 {
				if at := active[n-1]; tokens[at].open && tokens[at].stars != 2 && mdItalic(s, tokens[at:i+1]) {
					single = at
				}
			}
			if n := len(strong); n > 0 && t.stars >= 2 && strong[n-1] >= single {
				from := strong[n-1]
				strong = strong[:n-1]
				tokens[from].stars -= 2
				t.stars -= 2
				bold[from+1]++
				bold[i]--
				for len(active) > 0 && active[len(active)-1] >= from {
					active = active[:len(active)-1]
				}
				if tokens[from].stars > 0 {
					active = append(active, from)
				}
				continue
			}
			if single < 0 {
				break
			}
			tokens[single].stars--
			t.stars--
			italic[single+1]++
			italic[i]--
			if tokens[single].stars == 0 {
				active = active[:len(active)-1]
			}
		}
		if t.stars > 0 {
			active = append(active, i)
			if t.open && t.stars >= 2 {
				strong = append(strong, i)
			}
		}
	}
	var out []mdSpan
	var run strings.Builder
	b, em := 0, 0
	for i, t := range tokens {
		b, em = b+bold[i], em+italic[i]
		span := mdSpan{text: t.text, bold: b > 0, italic: em > 0, code: t.code}
		if t.end > t.start {
			span.text = strings.Repeat("*", t.stars)
		}
		if t.url {
			span.bold, span.italic = false, false
		}
		if span.text == "" {
			continue
		}
		if n := len(out); n > 0 && out[n-1].bold == span.bold && out[n-1].italic == span.italic && out[n-1].code == span.code {
			// Start buffering on the first merge. A long literal run can
			// contain thousands of tokens, each with the same style.
			if run.Len() == 0 {
				run.WriteString(out[n-1].text)
			}
			run.WriteString(span.text)
			out[n-1].text = run.String()
			continue
		}
		run.Reset()
		out = append(out, span)
	}
	return out
}

// mdItalic rejects *globs.*: without a space, the text between two single
// asterisks has to read as a word.
func mdItalic(s string, tokens []mdToken) bool {
	first, last := tokens[0], tokens[len(tokens)-1]
	if first.end-first.start == 3 || strings.ContainsAny(s[first.end:last.start], " \t") {
		return true
	}
	for _, t := range tokens[1 : len(tokens)-1] {
		if t.text != "" && !t.code && !t.url && !mdWordPattern.MatchString(t.text) {
			return false
		}
	}
	return true
}

func mdTokens(s string) []mdToken {
	code := mdCodeRuns(s)
	var tokens []mdToken
	var brackets []int // tokens holding an unmatched "[", -1 for an image
	from := 0
	text := func(to int) {
		if to > from {
			tokens = append(tokens, mdToken{text: s[from:to]})
		}
	}
	for i := 0; i < len(s); {
		if end, ok := code[i]; ok {
			text(i)
			ticks := 0
			for s[i+ticks] == '`' {
				ticks++
			}
			inner := s[i+ticks : end-ticks]
			if len(inner) > 2 && inner[0] == ' ' && inner[len(inner)-1] == ' ' {
				inner = inner[1 : len(inner)-1]
			}
			tokens = append(tokens, mdToken{text: inner, code: true})
			i, from = end, end
			continue
		}
		switch s[i] {
		case '*':
			text(i)
			end := i
			for end < len(s) && s[end] == '*' {
				end++
			}
			t := mdToken{stars: end - i, start: i, end: end}
			if t.stars <= 3 {
				t.open, t.close = mdFlanks(s, i, end)
			}
			tokens = append(tokens, t)
			i, from = end, end
			continue
		case '[':
			if i > 0 && (s[i-1] == '!' || s[i-1] == '\\') {
				brackets = append(brackets, -1)
				break
			}
			text(i)
			from = i
			text(i + 1)
			from = i + 1
			brackets = append(brackets, len(tokens)-1)
		case ']':
			n := len(brackets)
			if n == 0 {
				break
			}
			at := brackets[n-1]
			brackets = brackets[:n-1]
			if at < 0 || at == len(tokens)-1 && from == i {
				break
			}
			url := mdURL(s[i+1:])
			if url == "" {
				break
			}
			text(i)
			tokens[at].text = "" // the opening bracket
			var label strings.Builder
			for _, t := range tokens[at:] {
				label.WriteString(t.text)
			}
			if shown := strings.TrimPrefix(url, "mailto:"); shown != label.String() {
				tokens = append(tokens, mdToken{text: " (" + shown + ")", url: true})
			}
			brackets = nil // links do not nest
			i += len("](") + len(url) + len(")")
			from = i
			continue
		}
		i++
	}
	text(len(s))
	return tokens
}

// mdURL returns the address in "(address)" at the start of s when it is a web
// or mail address. Balanced brackets may be part of it.
func mdURL(s string) string {
	if len(s) < 2 || s[0] != '(' || !mdURLPattern.MatchString(s[1:min(len(s), 32)]) {
		return ""
	}
	depth := 0
	for i := 1; i < len(s) && i <= mdMaxURL; i++ {
		switch c := s[i]; {
		case c <= ' ' || c == '<' || c == '>' || c == 0x7F:
			return ""
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return s[1:i]
			}
			depth--
		}
	}
	return ""
}

func mdWordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// mdFlanks decides whether the asterisks s[start:end] may open or close
// emphasis: they have to sit on the outside edge of a word, away from the
// characters that surround them in paths, globs and expressions.
func mdFlanks(s string, start, end int) (open, close bool) {
	before, _ := utf8.DecodeLastRuneInString(s[:start])
	after, _ := utf8.DecodeRuneInString(s[end:])
	atStart, atEnd := start == 0, end == len(s)
	spaceBefore, spaceAfter := atStart || unicode.IsSpace(before), atEnd || unicode.IsSpace(after)
	single := end-start == 1

	switch {
	case spaceAfter || !spaceBefore && !strings.ContainsRune("([{“‘«—–", before) && (single || !strings.ContainsRune(`"',:;>|`, before)):
	case single:
		open = (unicode.IsLetter(after) || unicode.IsDigit(after) || strings.ContainsRune("“‘([`", after)) && !mdAfterOption(s[:start])
	default:
		open = !strings.ContainsRune(`)]},;:!?=`, after)
	}
	switch {
	case spaceBefore || strings.ContainsRune(`/\([{=|`, before):
	case single:
		rest := strings.TrimLeft(s[end:], ".,;:!?)}’”»…")
		next, _ := utf8.DecodeRuneInString(rest)
		close = rest == "" || unicode.IsSpace(next) || strings.ContainsRune("—–]", next)
	default:
		close = atEnd || !mdWordRune(after) && !strings.ContainsRune(`/\=`, after)
	}
	return open, close
}

// mdAfterOption reports a command-line option just before a glob, as in
// "find / -name *secret*".
func mdAfterOption(s string) bool {
	s = strings.TrimRight(s, " \t")
	name := strings.TrimLeft(s[strings.LastIndexAny(s, " \t")+1:], "-")
	return strings.HasSuffix(s, "-"+name) && name != "" && unicode.IsLetter(rune(name[0]))
}

// ---- table cells ---------------------------------------------------------

// tableCell is the content of one table cell, as lines.
type tableCell []mdLine

// plainCell shows a stored value exactly as it is.
func plainCell(text string) tableCell {
	var out tableCell
	for _, line := range normaliseLines(text) {
		out = append(out, mdLine{spans: []mdSpan{{text: line}}})
	}
	return out
}

// markdownCell flattens finding text into the lines of a cell. A table cannot
// sit inside a cell, so its rows become lines of their own.
func markdownCell(text string) tableCell {
	var out tableCell
	for i, block := range parseMarkdown(text) {
		if i > 0 {
			out = append(out, mdLine{})
		}
		switch block.kind {
		case mdFlow:
			out = append(out, block.lines...)
		case mdCode:
			for _, line := range normaliseLines(block.code) {
				out = append(out, mdLine{spans: []mdSpan{{text: line, code: true}}})
			}
		case mdTable:
			for n, row := range block.rows {
				var spans []mdSpan
				for c, cell := range row {
					if c > 0 {
						spans = append(spans, mdSpan{text: " | "})
					}
					for _, span := range cell {
						span.bold = span.bold || n == 0
						spans = append(spans, span)
					}
				}
				out = append(out, mdLine{spans: spans})
			}
		}
	}
	return out
}

func plainRow(cells []string) []tableCell {
	out := make([]tableCell, len(cells))
	for i, c := range cells {
		out[i] = plainCell(c)
	}
	return out
}

func plainRows(rows [][]string) [][]tableCell {
	out := make([][]tableCell, len(rows))
	for i, r := range rows {
		out[i] = plainRow(r)
	}
	return out
}

// tableRows turns a parsed Markdown table into a header and body cells.
func (b mdBlock) tableRows() (header []tableCell, body [][]tableCell) {
	for i, row := range b.rows {
		cells := make([]tableCell, len(row))
		for c, spans := range row {
			cells[c] = tableCell{{spans: spans}}
		}
		if i == 0 {
			header = cells
		} else {
			body = append(body, cells)
		}
	}
	return header, body
}

func spansText(spans []mdSpan) string {
	var b strings.Builder
	for _, s := range spans {
		b.WriteString(s.text)
	}
	return b.String()
}

// markdownPlain is the text without its Markdown, for image descriptions.
func markdownPlain(text string) string {
	var out []string
	for _, line := range markdownCell(text) {
		if s := spansText(line.spans); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// listMarker is the marker as drawn in PDF and DOCX.
func (l mdLine) listMarker() string {
	if l.marker == mdBullet && l.level%2 == 1 {
		return "–"
	}
	return l.marker
}
