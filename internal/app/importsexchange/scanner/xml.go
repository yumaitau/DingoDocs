package scanner

// Linear-time tag scanning ported from src/lib/imports/adapters.ts
// (elements/blocks/firstTag/text/stripTags/attr/decodeXml/requireRoot).
// Indexes are byte offsets; the TS code used UTF-16 offsets, but every
// delimiter is ASCII and the lower-cased copy only folds A-Z, so both walk
// the same characters.

import (
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

type element struct{ start, openEnd, closeStart, end int }

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// elements scans `<tag ...>content</tag>` case-insensitively. A missing `>`
// or closing tag ends the scan (no later element could close either).
func elements(xml, tag string, needClose bool, yield func(element) bool) {
	lower := asciiLower(xml)
	open := "<" + ToLower(tag)
	closeTag := "</" + ToLower(tag) + ">"
	cursor := 0
	for cursor < len(lower) {
		rel := strings.Index(lower[cursor:], open)
		if rel == -1 {
			return
		}
		start := cursor + rel
		after := start + len(open)
		// `<hostname>` is not `<host>`; `<host/>` has no content.
		if after >= len(xml) {
			cursor = start + 1
			continue
		}
		next, _ := utf8.DecodeRuneInString(xml[after:])
		if next != '>' && !isJSWhitespace(next) {
			cursor = start + 1
			continue
		}
		gt := strings.IndexByte(lower[after:], '>')
		if gt == -1 {
			return
		}
		openEnd := after + gt
		if !needClose {
			if !yield(element{start, openEnd, -1, openEnd + 1}) {
				return
			}
			cursor = openEnd + 1
			continue
		}
		if openEnd > start && xml[openEnd-1] == '/' {
			cursor = openEnd + 1
			continue
		}
		cl := strings.Index(lower[openEnd+1:], closeTag)
		if cl == -1 {
			return
		}
		closeStart := openEnd + 1 + cl
		end := closeStart + len(closeTag)
		if !yield(element{start, openEnd, closeStart, end}) {
			return
		}
		cursor = end
	}
}

func blocks(xml, tag string) []string {
	return blocksLimit(xml, tag, 0)
}

func blocksLimit(xml, tag string, limit int) []string {
	var out []string
	elements(xml, tag, true, func(e element) bool {
		out = append(out, xml[e.start:e.end])
		return limit <= 0 || len(out) < limit
	})
	return out
}

func firstTag(xml, tag string) string {
	found := ""
	elements(xml, tag, false, func(e element) bool {
		found = xml[e.start:e.end]
		return false
	})
	return found
}

// text returns the first element's content with CDATA unwrapped, tags
// stripped around it, trimmed and entity-decoded.
func text(xml, tag string) string {
	content, ok := "", false
	elements(xml, tag, true, func(e element) bool {
		content, ok = xml[e.openEnd+1:e.closeStart], true
		return false
	})
	if !ok {
		return ""
	}
	var plain strings.Builder
	cursor := 0
	for cursor < len(content) {
		rel := strings.Index(content[cursor:], "<![CDATA[")
		if rel == -1 {
			break
		}
		start := cursor + rel
		endRel := strings.Index(content[start+9:], "]]>")
		if endRel == -1 {
			break
		}
		end := start + 9 + endRel
		plain.WriteString(stripTags(content[cursor:start]))
		plain.WriteString(content[start+9 : end])
		cursor = end + 3
	}
	plain.WriteString(stripTags(content[cursor:]))
	return decodeXML(Trim(plain.String()))
}

// stripTags equals replace(/<[^>]+>/g, "") without quadratic backtracking.
func stripTags(value string) string {
	var result strings.Builder
	cursor, search := 0, 0
	for search < len(value) {
		rel := strings.IndexByte(value[search:], '<')
		if rel == -1 {
			break
		}
		open := search + rel
		cl := strings.IndexByte(value[open+1:], '>')
		if cl == -1 {
			break
		}
		closeAt := open + 1 + cl
		if closeAt == open+1 {
			// `<>` is not a tag; keep it.
			search = open + 1
			continue
		}
		result.WriteString(value[cursor:open])
		cursor = closeAt + 1
		search = cursor
	}
	result.WriteString(value[cursor:])
	return result.String()
}

// jsSpace is the JavaScript \s class.
const jsSpace = `[\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`

var attrPatterns sync.Map

func attr(tag, name string) string {
	v, ok := attrPatterns.Load(name)
	if !ok {
		v, _ = attrPatterns.LoadOrStore(name, regexp.MustCompile(`(?i)`+jsSpace+regexp.QuoteMeta(name)+`=(?:"([^"]*)"|'([^']*)')`))
	}
	m := v.(*regexp.Regexp).FindStringSubmatchIndex(tag)
	if m == nil {
		return ""
	}
	if m[2] >= 0 {
		return decodeXML(tag[m[2]:m[3]])
	}
	return decodeXML(tag[m[4]:m[5]])
}

var xmlEntities = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`, "&apos;", "'")

func decodeXML(value string) string { return xmlEntities.Replace(value) }

var rootPatterns sync.Map

func requireRoot(xml, root string) error {
	v, ok := rootPatterns.Load(root)
	if !ok {
		v, _ = rootPatterns.LoadOrStore(root, regexp.MustCompile(`(?i)<`+regexp.QuoteMeta(root)+`(?:`+jsSpace+`|>)`))
	}
	if !v.(*regexp.Regexp).MatchString(xml) {
		return errorf("Expected %s XML document", root)
	}
	return nil
}

var (
	doctypePattern = regexp.MustCompile(`(?i)<!DOCTYPE|<!ENTITY`)
	entityPattern  = regexp.MustCompile(`(?i)<!ENTITY`)
)

func errDoctype() error {
	return errorf("XML entity declarations are not permitted")
}

// dropDoctype removes the document type declaration that real scanner output
// carries (`nmap -oX` writes `<!DOCTYPE nmaprun>`, Burp an inline element
// list). The tag scanner never expands entities or fetches a DTD, so a plain
// declaration is inert. Entity declarations have no place in scanner output
// and are refused, as is any declaration outside the prolog. CDATA is data:
// captured HTTP responses often start with `<!DOCTYPE html>`.
func dropDoctype(xml string) (string, error) {
	start := prologEnd(xml)
	if len(xml)-start >= len("<!DOCTYPE") && strings.EqualFold(xml[start:start+len("<!DOCTYPE")], "<!DOCTYPE") {
		length := doctypeLength(xml[start:])
		if length == -1 || entityPattern.MatchString(xml[start:start+length]) {
			return "", errDoctype()
		}
		xml = xml[:start] + xml[start+length:]
	}
	for rest := xml; rest != ""; {
		markup, after, inCDATA := strings.Cut(rest, "<![CDATA[")
		if doctypePattern.MatchString(markup) {
			return "", errDoctype()
		}
		if !inCDATA {
			break
		}
		_, next, closed := strings.Cut(after, "]]>")
		if !closed {
			// Not a CDATA section; text() reads the remainder as markup too.
			if doctypePattern.MatchString(after) {
				return "", errDoctype()
			}
			break
		}
		rest = next
	}
	return xml, nil
}

// prologEnd skips the whitespace, XML declaration, processing instructions
// and comments that may come before a document type declaration.
func prologEnd(xml string) int {
	i := 0
	for {
		i = len(xml) - len(TrimStart(xml[i:]))
		closing := ""
		switch {
		case strings.HasPrefix(xml[i:], "<?"):
			closing = "?>"
		case strings.HasPrefix(xml[i:], "<!--"):
			closing = "-->"
		default:
			return i
		}
		end := strings.Index(xml[i:], closing)
		if end == -1 {
			return i
		}
		i += end + len(closing)
	}
}

// doctypeLength measures the declaration at the start of s, including any
// internal subset, or returns -1 when it is not closed.
func doctypeLength(s string) int {
	inSubset := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\'':
			end := strings.IndexByte(s[i+1:], c)
			if end == -1 {
				return -1
			}
			i += end + 1
		case c == '<' && strings.HasPrefix(s[i:], "<!--"):
			end := strings.Index(s[i:], "-->")
			if end == -1 {
				return -1
			}
			i += end + len("-->") - 1
		case c == '[':
			inSubset = true
		case c == ']':
			inSubset = false
		case c == '>' && !inSubset:
			return i + 1
		}
	}
	return -1
}
