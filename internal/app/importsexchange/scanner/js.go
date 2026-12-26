package scanner

// JavaScript value semantics the TS adapters relied on (src/lib/imports/adapters.ts):
// JSON.parse with ordered objects, `undefined` vs `null`, String(), Number(),
// truthiness, String.prototype.trim and JSON.stringify for fingerprints.
// Porting them keeps fingerprints and normalised items identical to the
// Node implementation, so duplicates are detected across the rewrite.

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// undefinedT is JavaScript `undefined` (a missing property).
type undefinedT struct{}

var undef any = undefinedT{}

// Obj is a JSON object with JavaScript property order.
type Obj struct {
	keys []string
	vals map[string]any
}

func newObj() *Obj { return &Obj{vals: map[string]any{}} }

// Set adds or replaces a property (CreateDataProperty: first position kept).
func (o *Obj) Set(key string, v any) {
	if _, ok := o.vals[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.vals[key] = v
}

// Get returns the property or undefined.
func (o *Obj) Get(key string) any {
	if o == nil {
		return undef
	}
	if v, ok := o.vals[key]; ok {
		return v
	}
	return undef
}

// Keys returns own keys in JavaScript order: array indexes ascending, then
// other strings in insertion order (OrdinaryOwnPropertyKeys).
func (o *Obj) Keys() []string {
	var idx []string
	var rest []string
	for _, k := range o.keys {
		if isArrayIndex(k) {
			idx = append(idx, k)
		} else {
			rest = append(rest, k)
		}
	}
	slices.SortFunc(idx, func(a, b string) int {
		return cmp.Compare(arrayIndex(a), arrayIndex(b))
	})
	return append(idx, rest...)
}

func isArrayIndex(k string) bool {
	if k == "" || len(k) > 10 || (len(k) > 1 && k[0] == '0') {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < '0' || k[i] > '9' {
			return false
		}
	}
	return arrayIndex(k) < 4294967295
}

func arrayIndex(k string) uint64 { n, _ := strconv.ParseUint(k, 10, 64); return n }

// get reads a property of any value like `value.key` (arrays and primitives
// have no own data properties the adapters read).
func get(v any, key string) any {
	if o, ok := v.(*Obj); ok {
		return o.Get(key)
	}
	return undef
}

func isNullish(v any) bool { return v == nil || v == undef }

// coalesce is `a ?? b ?? ...`.
func coalesce(values ...any) any {
	if len(values) == 0 {
		return undef
	}
	for _, v := range values[:len(values)-1] {
		if !isNullish(v) {
			return v
		}
	}
	return values[len(values)-1]
}

// isRecord mirrors isRecord(): a non-null, non-array object.
func isRecord(v any) bool { _, ok := v.(*Obj); return ok }

func asArray(v any) ([]any, bool) { a, ok := v.([]any); return a, ok }

// truthy is JavaScript ToBoolean.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil, undefinedT:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	default:
		return true
	}
}

// jsString is String(value).
func jsString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case undefinedT:
		return "undefined"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return FormatNumber(x)
	case int:
		return strconv.Itoa(x)
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			if !isNullish(e) {
				parts[i] = jsString(e)
			}
		}
		return strings.Join(parts, ",")
	default:
		return "[object Object]"
	}
}

// str is the adapters' string() helper: "" for null/undefined, else trimmed String().
func str(v any) string {
	if isNullish(v) {
		return ""
	}
	return Trim(jsString(v))
}

// FormatNumber is Number.prototype.toString().
func FormatNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // 1.5e-07, 1e+21
	mant, exp, _ := strings.Cut(s, "e")
	sign := exp[0]
	exp = strings.TrimLeft(exp[1:], "0")
	if exp == "" {
		exp = "0"
	}
	return mant + "e" + string(sign) + exp
}

var (
	decimalLiteral = regexp.MustCompile(`^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)
	radixLiteral   = regexp.MustCompile(`^0([xXoObB])([0-9a-fA-F]+)$`)
)

// stringToNumber is ToNumber applied to a string.
func stringToNumber(s string) float64 {
	s = Trim(s)
	if s == "" {
		return 0
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if m := radixLiteral.FindStringSubmatch(s); m != nil {
		base := map[byte]int{'x': 16, 'X': 16, 'o': 8, 'O': 8, 'b': 2, 'B': 2}[m[1][0]]
		if base < 16 {
			maxDigit := byte('0' + base - 1)
			for i := 0; i < len(m[2]); i++ {
				if m[2][i] < '0' || m[2][i] > maxDigit {
					return math.NaN()
				}
			}
		}
		digits := strings.TrimLeft(m[2], "0")
		if digits == "" {
			return 0
		}
		// Any integer >= 2^1024 overflows float64 to +Inf; short-circuit before
		// parsing arbitrarily long literals into big.Int.
		maxDigits := map[int]int{16: 256, 8: 342, 2: 1024}[base]
		if len(digits) > maxDigits {
			return math.Inf(1)
		}
		n, ok := new(big.Int).SetString(digits, base)
		if !ok {
			return math.NaN()
		}
		f, _ := new(big.Float).SetInt(n).Float64()
		return f
	}
	if !decimalLiteral.MatchString(s) {
		return math.NaN()
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return math.NaN()
	}
	return f
}

// toNumber is Number(value).
func toNumber(v any) float64 {
	switch x := v.(type) {
	case undefinedT:
		return math.NaN()
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		return x
	case string:
		return stringToNumber(x)
	case []any:
		return stringToNumber(jsString(x))
	default:
		return math.NaN()
	}
}

// number mirrors number(): finite and >= 0, else undefined (nil).
func number(v any) *Num {
	f := toNumber(v)
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return nil
	}
	if f == 0 {
		f = 0 // -0 serialises as 0
	}
	n := Num(f)
	return &n
}

// Num is a JavaScript number in a normalised item (NaN/Infinity -> null).
type Num float64

func (n Num) MarshalJSON() ([]byte, error) { return []byte(stringifyNumber(float64(n))), nil }

func stringifyNumber(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "null"
	}
	return FormatNumber(f)
}

// isJSWhitespace is WhiteSpace + LineTerminator (String.prototype.trim, /\s/).
func isJSWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// Trim is String.prototype.trim.
func Trim(s string) string { return strings.TrimFunc(s, isJSWhitespace) }

// TrimStart is String.prototype.trimStart.
func TrimStart(s string) string { return strings.TrimLeftFunc(s, isJSWhitespace) }

var (
	lowerCaser = cases.Lower(language.Und)
	upperCaser = cases.Upper(language.Und)
)

// ToLower / ToUpper are the locale-independent JS case mappings.
func ToLower(s string) string { return lowerCaser.String(s) }
func ToUpper(s string) string { return upperCaser.String(s) }

// UTF16Len is String.prototype.length.
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// sliceUTF16 is s.slice(0, n).
func sliceUTF16(s string, n int) string {
	if UTF16Len(s) <= n {
		return s
	}
	units := utf16.Encode([]rune(s))
	return string(utf16.Decode(units[:n]))
}

// Stringify writes JSON.stringify output for strings, numbers, nil and
// []any (used for fingerprints and bundle checksums).
func Stringify(v any) string {
	var b strings.Builder
	writeJSON(&b, v)
	return b.String()
}

func writeJSON(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case float64:
		b.WriteString(stringifyNumber(x))
	case Num:
		b.WriteString(stringifyNumber(float64(x)))
	case string:
		writeJSONString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if e == undef {
				b.WriteString("null")
			} else {
				writeJSON(b, e)
			}
		}
		b.WriteByte(']')
	case *Obj:
		b.WriteByte('{')
		first := true
		for _, k := range x.Keys() {
			val := x.vals[k]
			if val == undef {
				continue
			}
			if !first {
				b.WriteByte(',')
			}
			first = false
			writeJSONString(b, k)
			b.WriteByte(':')
			writeJSON(b, val)
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
}

func writeJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteString(strconv.FormatInt(int64(r)>>4, 16))
				b.WriteString(strconv.FormatInt(int64(r)&0xf, 16))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ---- JSON.parse ---------------------------------------------------------

// SyntaxError mirrors a JSON.parse failure.
type SyntaxError struct{ Msg string }

func (e *SyntaxError) Error() string { return e.Msg }

// ParseJSON is JSON.parse: strict JSON with ordered objects. Values are
// nil, bool, float64, string, []any or *Obj. Error messages follow V8
// (src/json/json-parser.cc): positions and columns count UTF-16 units.
func ParseJSON(s string) (any, error) {
	p := jsonParser{s: s}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i < len(p.s) {
		return nil, p.at("Unexpected non-whitespace character after")
	}
	return v, nil
}

type jsonParser struct {
	s string
	i int
}

// utf16Offset converts a byte offset into a UTF-16 code unit offset.
func (p *jsonParser) utf16Offset(byteOffset int) int {
	return UTF16Len(p.s[:byteOffset])
}

// at is a positioned V8 message: "<msg> in JSON at position N (line L column C)".
func (p *jsonParser) at(msg string) error {
	line, lineStart := 1, 0
	for j := 0; j < p.i && j < len(p.s); j++ {
		c := p.s[j]
		if c == '\r' && j+1 < p.i && p.s[j+1] == '\n' {
			j++
		}
		if c == '\r' || c == '\n' {
			line++
			lineStart = j + 1
		}
	}
	pos := p.utf16Offset(min(p.i, len(p.s)))
	column := 1 + pos - p.utf16Offset(min(lineStart, len(p.s)))
	return &SyntaxError{fmt.Sprintf("%s JSON at position %d (line %d column %d)", msg, pos, line, column)}
}

// unexpected mirrors ReportUnexpectedCharacter at the cursor.
func (p *jsonParser) unexpected() error {
	if p.i >= len(p.s) {
		return &SyntaxError{"Unexpected end of JSON input"}
	}
	switch c := p.s[p.i]; {
	case c == '"':
		return p.at("Unexpected string in")
	case c == '-' || (c >= '0' && c <= '9'):
		return p.at("Unexpected number in")
	}
	switch p.s {
	case "[object Object]", "undefined", "Infinity", "NaN":
		return &SyntaxError{`"` + p.s + `" is not valid JSON`}
	}
	r, _ := utf8.DecodeRuneInString(p.s[p.i:])
	token := string(r)
	if r >= 0x10000 { // V8 reports the lead surrogate only
		token = "\ufffd"
	}
	units := utf16.Encode([]rune(p.s))
	pos := p.utf16Offset(p.i)
	const context = 10
	if len(units) < 2*context+1 {
		return &SyntaxError{"Unexpected token '" + token + "', \"" + p.s + "\" is not valid JSON"}
	}
	sub := func(a, b int) string { return string(utf16.Decode(units[a:min(b, len(units))])) }
	switch {
	case pos < context:
		return &SyntaxError{"Unexpected token '" + token + "', \"" + sub(0, pos+context) + "\"... is not valid JSON"}
	case pos < len(units)-context:
		return &SyntaxError{"Unexpected token '" + token + "', ...\"" + sub(pos-context, pos+context) + "\"... is not valid JSON"}
	default:
		return &SyntaxError{"Unexpected token '" + token + "', ...\"" + sub(pos-context, len(units)) + "\" is not valid JSON"}
	}
}

// expect reports a missing structural token (ExpectNext with an explicit
// message: positioned even at the end of input).
func (p *jsonParser) expect(msg string) error { return p.at(msg) }

func (p *jsonParser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) value(depth int) (any, error) {
	if depth > 5000 {
		return nil, &SyntaxError{"Maximum call stack size exceeded"}
	}
	p.ws()
	if p.i >= len(p.s) {
		return nil, p.unexpected()
	}
	switch c := p.s[p.i]; {
	case c == '{':
		p.i++
		o := newObj()
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == '}' {
			p.i++
			return o, nil
		}
		msg := "Expected property name or '}' in"
		for {
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != '"' {
				return nil, p.expect(msg)
			}
			msg = "Expected double-quoted property name in"
			k, err := p.str()
			if err != nil {
				return nil, err
			}
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != ':' {
				return nil, p.expect("Expected ':' after property name in")
			}
			p.i++
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			o.Set(k, v)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.s) && p.s[p.i] == '}' {
				p.i++
				return o, nil
			}
			return nil, p.expect("Expected ',' or '}' after property value in")
		}
	case c == '[':
		p.i++
		arr := []any{}
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == ']' {
			p.i++
			return arr, nil
		}
		for {
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
			p.ws()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.s) && p.s[p.i] == ']' {
				p.i++
				return arr, nil
			}
			return nil, p.expect("Expected ',' or ']' after array element in")
		}
	case c == '"':
		return p.str()
	case c == 't':
		return p.lit("true", true)
	case c == 'f':
		return p.lit("false", false)
	case c == 'n':
		return p.lit("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.num()
	}
	return nil, p.unexpected()
}

// lit mirrors ScanLiteral: the first mismatching character is reported.
func (p *jsonParser) lit(word string, v any) (any, error) {
	if strings.HasPrefix(p.s[p.i:], word) {
		p.i += len(word)
		return v, nil
	}
	p.i++
	for k := 1; k < len(word); k++ {
		if p.i >= len(p.s) {
			return nil, &SyntaxError{"Unexpected end of JSON input"}
		}
		if p.s[p.i] != word[k] {
			return nil, p.unexpected()
		}
		p.i++
	}
	return nil, p.unexpected()
}

func (p *jsonParser) num() (any, error) {
	start := p.i
	digit := func() bool { return p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' }
	if p.s[p.i] == '-' {
		p.i++
		if !digit() {
			return nil, p.at("No number after minus sign in")
		}
	}
	if p.s[p.i] == '0' {
		p.i++
		if digit() {
			return nil, p.at("Unexpected number in")
		}
	} else {
		for digit() {
			p.i++
		}
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if !digit() {
			return nil, p.at("Unterminated fractional number in")
		}
		for digit() {
			p.i++
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if !digit() {
			return nil, p.at("Exponent part is missing a number in")
		}
		for digit() {
			p.i++
		}
	}
	f, err := strconv.ParseFloat(p.s[start:p.i], 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, p.unexpected()
	}
	return f, nil
}

func (p *jsonParser) str() (string, error) {
	p.i++ // opening quote
	var b strings.Builder
	for {
		if p.i >= len(p.s) {
			return "", p.at("Unterminated string in")
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c < 0x20:
			return "", p.at("Bad control character in string literal in")
		case c == '\\':
			p.i++
			if p.i >= len(p.s) {
				return "", p.unexpected()
			}
			e := p.s[p.i]
			if e >= 0x80 {
				// Beyond Latin-1 the escape is reported as a token.
				if r, _ := utf8.DecodeRuneInString(p.s[p.i:]); r > 0xff {
					return "", p.unexpected()
				}
				return "", p.at("Bad escaped character in")
			}
			switch e {
			case '"', '\\', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				p.i++
				r, ok := p.hex4()
				if !ok {
					return "", p.at("Bad Unicode escape in")
				}
				p.i--
				if utf16.IsSurrogate(r) && r < 0xdc00 && strings.HasPrefix(p.s[p.i+1:], `\u`) {
					save := p.i
					p.i += 3
					if r2, ok := p.hex4(); ok && r2 >= 0xdc00 && r2 <= 0xdfff {
						b.WriteRune(utf16.DecodeRune(r, r2))
						continue // hex4 left the cursor past the pair
					}
					p.i = save
				}
				b.WriteRune(r) // lone surrogates become U+FFFD
			default:
				return "", p.at("Bad escaped character in")
			}
			p.i++
		default:
			b.WriteByte(c)
			p.i++
		}
	}
}

// hex4 reads four hex digits at p.i; the cursor stops on the last one
// read (V8 reports a bad escape there).
func (p *jsonParser) hex4() (rune, bool) {
	var n rune
	for k := 0; k < 4; k++ {
		if p.i >= len(p.s) {
			return 0, false
		}
		c := p.s[p.i]
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, false
		}
		n = n*16 + d
		if k < 3 {
			p.i++
		}
	}
	p.i++
	return n, true
}

// Exported JavaScript helpers for the organisation bundle import, which
// handles loosely typed JSON exactly like the TS code did.

// Undefined is JavaScript `undefined` (a missing property).
var Undefined = undef

// Nullish reports `value == null`.
func Nullish(v any) bool { return isNullish(v) }

// Coalesce is `a ?? b ?? ...`.
func Coalesce(values ...any) any { return coalesce(values...) }

// Truthy is ToBoolean.
func Truthy(v any) bool { return truthy(v) }

// JSString is String(value).
func JSString(v any) string { return jsString(v) }

// ToNumber is Number(value).
func ToNumber(v any) float64 { return toNumber(v) }

// Get reads `value[key]` for parsed JSON (undefined when absent).
func Get(v any, key string) any { return get(v, key) }

// Without returns a copy of o without key (`const { key, ...rest } = o`).
func (o *Obj) Without(key string) *Obj {
	out := newObj()
	if o == nil {
		return out
	}
	for _, k := range o.keys {
		if k != key {
			out.Set(k, o.vals[k])
		}
	}
	return out
}
