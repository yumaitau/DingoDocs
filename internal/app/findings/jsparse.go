package findings

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// jsonParseError returns the message V8 (Node 26) puts on the SyntaxError
// thrown by JSON.parse(text), or nil when text is valid JSON. TS surfaced
// these messages verbatim (createRiskMatrixAction: JSON.parse of the
// definition; enrichFindingIntel: response.json()). Positions, columns and
// the quoted context are counted in UTF-16 code units, as in JS. Verified
// against node by testdata/v8-json-errors.json.
func jsonParseError(text string) error {
	p := &jsonScanner{src: utf16.Encode([]rune(text))}
	p.skipWS()
	if err := p.value(); err != nil {
		return err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return p.atRaw("Unexpected non-whitespace character after JSON")
	}
	return nil
}

type jsonScanner struct {
	src []uint16
	pos int
}

var errJSONEnd = errors.New("Unexpected end of JSON input")

func (p *jsonScanner) eof() bool { return p.pos >= len(p.src) }

func (p *jsonScanner) skipWS() {
	for !p.eof() {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

// at formats "<message> in JSON at position N (line L column C)".
func (p *jsonScanner) at(message string) error { return p.atRaw(message + " in JSON") }

// atRaw formats "<message> at position N (line L column C)".
func (p *jsonScanner) atRaw(message string) error {
	line, col := 1, 1
	for i := 0; i < p.pos && i < len(p.src); i++ {
		if p.src[i] == '\n' {
			line, col = line+1, 1
		} else {
			col++
		}
	}
	return fmt.Errorf("%s at position %d (line %d column %d)", message, p.pos, line, col)
}

func (p *jsonScanner) str(from, to int) string {
	return string(utf16.Decode(p.src[from:to]))
}

// unexpected mirrors JsonParser::ReportUnexpectedToken for a character
// (kMaxContextCharacters = 10, kMinOriginalSourceLengthForContext = 20).
func (p *jsonScanner) unexpected() error {
	if p.eof() {
		return errJSONEnd
	}
	whole := p.str(0, len(p.src))
	switch whole {
	case "NaN", "Infinity", "undefined", "[object Object]":
		return fmt.Errorf("%q is not valid JSON", whole)
	}
	// A lone surrogate becomes U+FFFD when the JS string reaches UTF-8.
	token := p.str(p.pos, p.pos+1)
	const ctx = 10
	n := len(p.src)
	switch {
	case n < 2*ctx:
		return fmt.Errorf("Unexpected token '%s', \"%s\" is not valid JSON", token, whole)
	case p.pos < ctx:
		return fmt.Errorf("Unexpected token '%s', \"%s\"... is not valid JSON", token, p.str(0, p.pos+ctx))
	case p.pos < n-ctx:
		return fmt.Errorf("Unexpected token '%s', ...\"%s\"... is not valid JSON", token, p.str(p.pos-ctx, p.pos+ctx))
	default:
		return fmt.Errorf("Unexpected token '%s', ...\"%s\" is not valid JSON", token, p.str(p.pos-ctx, n))
	}
}

func (p *jsonScanner) value() error {
	if p.eof() {
		return errJSONEnd
	}
	switch c := p.src[p.pos]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.string()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case c == 't':
		return p.literal("true")
	case c == 'f':
		return p.literal("false")
	case c == 'n':
		return p.literal("null")
	default:
		return p.unexpected()
	}
}

func (p *jsonScanner) literal(word string) error {
	for i := 0; i < len(word); i++ {
		if p.eof() {
			return errJSONEnd
		}
		if p.src[p.pos] != uint16(word[i]) {
			return p.unexpected()
		}
		p.pos++
	}
	return nil
}

func isDigit(c uint16) bool { return c >= '0' && c <= '9' }

func (p *jsonScanner) number() error {
	if p.src[p.pos] == '-' {
		p.pos++
		if p.eof() || !isDigit(p.src[p.pos]) {
			return p.at("No number after minus sign")
		}
	}
	if p.src[p.pos] == '0' {
		p.pos++
		if !p.eof() && isDigit(p.src[p.pos]) {
			return p.at("Unexpected number")
		}
	} else {
		for !p.eof() && isDigit(p.src[p.pos]) {
			p.pos++
		}
	}
	if !p.eof() && p.src[p.pos] == '.' {
		p.pos++
		if p.eof() || !isDigit(p.src[p.pos]) {
			return p.at("Unterminated fractional number")
		}
		for !p.eof() && isDigit(p.src[p.pos]) {
			p.pos++
		}
	}
	if !p.eof() && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if !p.eof() && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.eof() || !isDigit(p.src[p.pos]) {
			return p.at("Exponent part is missing a number")
		}
		for !p.eof() && isDigit(p.src[p.pos]) {
			p.pos++
		}
	}
	return nil
}

func isHex(c uint16) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (p *jsonScanner) string() error {
	p.pos++ // opening quote
	for {
		if p.eof() {
			return p.at("Unterminated string")
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			return nil
		case c < 0x20:
			return p.at("Bad control character in string literal")
		case c == '\\':
			p.pos++
			if p.eof() {
				return errJSONEnd
			}
			switch p.src[p.pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p.pos++
			case 'u':
				p.pos++
				for i := 0; i < 4; i++ {
					if p.eof() {
						return errJSONEnd
					}
					if !isHex(p.src[p.pos]) {
						return p.at("Bad Unicode escape")
					}
					p.pos++
				}
			default:
				return p.at("Bad escaped character")
			}
		default:
			p.pos++
		}
	}
}

func (p *jsonScanner) object() error {
	p.pos++
	p.skipWS()
	if !p.eof() && p.src[p.pos] == '}' {
		p.pos++
		return nil
	}
	first := true
	for {
		if p.eof() || p.src[p.pos] != '"' {
			if first {
				return p.at("Expected property name or '}'")
			}
			return p.at("Expected double-quoted property name")
		}
		first = false
		if err := p.string(); err != nil {
			return err
		}
		p.skipWS()
		if p.eof() || p.src[p.pos] != ':' {
			return p.at("Expected ':' after property name")
		}
		p.pos++
		p.skipWS()
		if err := p.value(); err != nil {
			return err
		}
		p.skipWS()
		if p.eof() {
			return p.at("Expected ',' or '}' after property value")
		}
		switch p.src[p.pos] {
		case '}':
			p.pos++
			return nil
		case ',':
			p.pos++
			p.skipWS()
		default:
			return p.at("Expected ',' or '}' after property value")
		}
	}
}

func (p *jsonScanner) array() error {
	p.pos++
	p.skipWS()
	if !p.eof() && p.src[p.pos] == ']' {
		p.pos++
		return nil
	}
	for {
		if err := p.value(); err != nil {
			return err
		}
		p.skipWS()
		if p.eof() {
			return p.at("Expected ',' or ']' after array element")
		}
		switch p.src[p.pos] {
		case ']':
			p.pos++
			return nil
		case ',':
			p.pos++
			p.skipWS()
		default:
			return p.at("Expected ',' or ']' after array element")
		}
	}
}

// ---- validateRiskMatrix with JavaScript semantics -------------------------

// validateRiskMatrixJS runs validateRiskMatrix (src/server/services/
// findings.ts) over a JSON.parse result with JS semantics, so malformed
// shapes produce the same TypeError text TS surfaced (e.g. "Cannot read
// properties of undefined (reading 'length')", "definition.ratings is not
// iterable"). v is the encoding/json `any` decoding of the definition.
func validateRiskMatrixJS(v any) error {
	get := func(obj any, key string) any {
		if m, ok := obj.(map[string]any); ok {
			if x, ok := m[key]; ok {
				return x
			}
		}
		return jsUndefined{}
	}
	readProp := func(obj any, key string) error {
		switch obj.(type) {
		case jsUndefined:
			return fmt.Errorf("Cannot read properties of undefined (reading '%s')", key)
		case nil:
			return fmt.Errorf("Cannot read properties of null (reading '%s')", key)
		}
		return nil
	}
	if err := readProp(v, "likelihood"); err != nil {
		return err
	}
	likelihood, impact := get(v, "likelihood"), get(v, "impact")
	// !definition.likelihood.length || !definition.impact.length
	truthyLength := func(x any) (bool, error) {
		if err := readProp(x, "length"); err != nil {
			return false, err
		}
		switch t := x.(type) {
		case []any:
			return len(t) > 0, nil
		case string:
			return len(utf16.Encode([]rune(t))) > 0, nil
		}
		return false, nil // undefined .length on numbers, booleans, objects
	}
	ok, err := truthyLength(likelihood)
	if err != nil {
		return err
	}
	if ok {
		if ok, err = truthyLength(impact); err != nil {
			return err
		}
	}
	if !ok {
		return errors.New("Risk matrix requires likelihood and impact axes")
	}
	keys := func(x any, name string) (map[string]bool, []any, error) {
		items, isArray := x.([]any)
		if !isArray {
			return nil, nil, fmt.Errorf("definition.%s.map is not a function", name)
		}
		set := map[string]bool{}
		for _, item := range items {
			if err := readProp(item, "key"); err != nil {
				return nil, nil, err
			}
			if k, ok := get(item, "key").(string); ok {
				set[k] = true
			}
		}
		return set, items, nil
	}
	lset, litems, err := keys(likelihood, "likelihood")
	if err != nil {
		return err
	}
	iset, iitems, err := keys(impact, "impact")
	if err != nil {
		return err
	}
	// x.trim() on a property: TypeError text for missing/non-string values.
	trimmed := func(owner, name, prop string) func(any) (string, error) {
		return func(obj any) (string, error) {
			x := get(obj, prop)
			if err := readProp(x, "trim"); err != nil {
				return "", err
			}
			s, ok := x.(string)
			if !ok {
				return "", fmt.Errorf("%s.%s.trim is not a function", owner, name)
			}
			return strings.Trim(s, jsWhitespace), nil
		}
	}
	itemKey, itemLabel := trimmed("item", "key", "key"), trimmed("item", "label", "label")
	for _, item := range append(append([]any{}, litems...), iitems...) {
		k, err := itemKey(item)
		if err != nil {
			return err
		}
		if k == "" {
			return errors.New("Risk matrix entries require accessible text labels")
		}
		l, err := itemLabel(item)
		if err != nil {
			return err
		}
		if l == "" {
			return errors.New("Risk matrix entries require accessible text labels")
		}
	}
	var ratings []any
	switch r := get(v, "ratings").(type) {
	case []any:
		ratings = r
	case string: // strings are iterable: each rating is a 1-char string
		for _, ch := range utf16.Encode([]rune(r)) {
			ratings = append(ratings, string(utf16.Decode([]uint16{ch})))
		}
	default:
		return errors.New("definition.ratings is not iterable")
	}
	ratingLabel := trimmed("rating", "label", "label")
	for _, rating := range ratings {
		if err := readProp(rating, "likelihood"); err != nil {
			return err
		}
		l, lok := get(rating, "likelihood").(string)
		i, iok := get(rating, "impact").(string)
		if !lok || !iok || !lset[l] || !iset[i] {
			return errors.New("Risk matrix rating references an unknown axis value")
		}
		label, err := ratingLabel(rating)
		if err != nil {
			return err
		}
		colour, _ := get(rating, "colour").(string)
		if label == "" || !hexColour.MatchString(colour) {
			return errors.New("Risk ratings require a text label and six-digit colour")
		}
	}
	return nil
}

type jsUndefined struct{}

// jsWhitespace is the set String.prototype.trim removes (WhiteSpace +
// LineTerminator).
const jsWhitespace = " \t\n\v\f\r\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
