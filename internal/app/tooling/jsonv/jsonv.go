// Package jsonv is a tiny JavaScript-compatible JSON value model used by the
// tooling domain (MCP + CLI) where TS code did JSON.parse / JSON.stringify /
// String(value) and the exact text matters:
//
//   - Decode keeps object key order (first-insertion position, last value
//     wins, exactly like JSON.parse) and numbers as json.Number.
//   - Stringify reproduces JSON.stringify(value, null, indent): no HTML
//     escaping, U+2028/2029 left as-is, numbers in JS Number formatting.
//   - JSString reproduces String(value) for decoded values.
//   - Trim reproduces String.prototype.trim (JS WhiteSpace + LineTerminator).
package jsonv

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Member is one object property.
type Member struct {
	Key   string
	Value any
}

// Object is an insertion-ordered JSON object.
type Object struct {
	Members []Member
}

// NewObject builds an object from key/value pairs.
func NewObject(kv ...any) *Object {
	o := &Object{}
	for i := 0; i+1 < len(kv); i += 2 {
		o.Set(kv[i].(string), kv[i+1])
	}
	return o
}

// Get returns the value and whether the key is present.
func (o *Object) Get(key string) (any, bool) {
	if o == nil {
		return nil, false
	}
	for _, m := range o.Members {
		if m.Key == key {
			return m.Value, true
		}
	}
	return nil, false
}

// Set replaces an existing key's value in place or appends a new key (JS
// property assignment semantics).
func (o *Object) Set(key string, value any) {
	for i := range o.Members {
		if o.Members[i].Key == key {
			o.Members[i].Value = value
			return
		}
	}
	o.Members = append(o.Members, Member{Key: key, Value: value})
}

// Delete removes key.
func (o *Object) Delete(key string) {
	for i := range o.Members {
		if o.Members[i].Key == key {
			o.Members = append(o.Members[:i:i], o.Members[i+1:]...)
			return
		}
	}
}

// Undefined marks a property whose value is `undefined` (JSON.stringify
// omits it in objects and writes null in arrays).
type undefinedT struct{}

// Undefined is the JS undefined value.
var Undefined = undefinedT{}

// MarshalJSON lets *Object be used with encoding/json (keeps order).
func (o *Object) MarshalJSON() ([]byte, error) {
	return []byte(Stringify(o, "")), nil
}

// ErrSyntax is returned for any input JSON.parse would reject.
var ErrSyntax = errors.New("invalid JSON")

// Decode parses data like JSON.parse (leading/trailing whitespace allowed,
// nothing else after the value).
func Decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, ErrSyntax
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrSyntax
	}
	return v, nil
}

func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := &Object{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, ErrSyntax
				}
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				o.Set(key, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return o, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, ErrSyntax
	default:
		return tok, nil // string, json.Number, bool, nil
	}
}

// TypeName is the zod "received" name for a decoded value
// ("undefined" when absent).
func TypeName(v any, present bool) string {
	if !present {
		return "undefined"
	}
	switch v.(type) {
	case nil:
		return "null"
	case undefinedT:
		return "undefined"
	case bool:
		return "boolean"
	case json.Number, float64, int:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	default:
		return "object"
	}
}

// Stringify mirrors JSON.stringify(v, null, indent) for decoded values,
// *Object, []any, map-free Go scalars and json.RawMessage (re-encoded).
func Stringify(v any, indent string) string {
	var b strings.Builder
	write(&b, v, indent, "")
	return b.String()
}

func write(b *strings.Builder, v any, indent, prefix string) {
	switch t := v.(type) {
	case nil, undefinedT:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(NumberString(string(t)))
	case float64:
		b.WriteString(FormatNumber(t))
	case int:
		b.WriteString(strconv.Itoa(t))
	case string:
		Quote(b, t)
	case json.RawMessage:
		decoded, err := Decode(t)
		if err != nil {
			b.WriteString("null")
			return
		}
		write(b, decoded, indent, prefix)
	case []string:
		arr := make([]any, len(t))
		for i, s := range t {
			arr[i] = s
		}
		write(b, arr, indent, prefix)
	case []any:
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		inner := prefix + indent
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(inner)
			}
			write(b, e, indent, inner)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(prefix)
		}
		b.WriteByte(']')
	case *Object:
		members := make([]Member, 0, len(t.Members))
		for _, m := range t.Members {
			if _, undef := m.Value.(undefinedT); undef {
				continue
			}
			members = append(members, m)
		}
		if len(members) == 0 {
			b.WriteString("{}")
			return
		}
		inner := prefix + indent
		b.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				b.WriteByte(',')
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(inner)
			}
			Quote(b, m.Key)
			b.WriteByte(':')
			if indent != "" {
				b.WriteByte(' ')
			}
			write(b, m.Value, indent, inner)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(prefix)
		}
		b.WriteByte('}')
	default:
		// Fallback for other Go values: round-trip through encoding/json.
		raw, err := json.Marshal(t)
		if err != nil {
			b.WriteString("null")
			return
		}
		write(b, json.RawMessage(raw), indent, prefix)
	}
}

// Quote writes s as a JSON.stringify string literal.
func Quote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte("0123456789abcdef"[r>>4])
			b.WriteByte("0123456789abcdef"[r&0xf])
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
}

// QuoteString returns JSON.stringify(s).
func QuoteString(s string) string {
	var b strings.Builder
	Quote(&b, s)
	return b.String()
}

// NumberString formats a JSON number literal the way JS prints the parsed
// Number.
func NumberString(literal string) string {
	f, err := strconv.ParseFloat(literal, 64)
	if err != nil {
		// Out of range parses to ±Inf in JS, which JSON.stringify prints as null.
		return "null"
	}
	return FormatNumber(f)
}

// FormatNumber mirrors Number.prototype.toString() (and JSON.stringify,
// which prints non-finite numbers as null).
func FormatNumber(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "null"
	}
	if f == 0 {
		return "0"
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // e.g. 1e+21, 1.5e-07
	mant, exp, _ := strings.Cut(s, "e")
	sign := exp[0]
	digits := strings.TrimLeft(exp[1:], "0")
	if digits == "" {
		digits = "0"
	}
	return mant + "e" + string(sign) + digits
}

// JSString mirrors String(value) for decoded JSON values.
func JSString(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case undefinedT:
		return "undefined"
	case bool:
		if t {
			return "true"
		}
		return "false"
	case json.Number:
		return NumberString(string(t))
	case float64:
		return FormatNumber(t)
	case int:
		return strconv.Itoa(t)
	case string:
		return t
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			if e == nil {
				continue // null / undefined elements join as ""
			}
			if _, u := e.(undefinedT); u {
				continue
			}
			parts[i] = JSString(e)
		}
		return strings.Join(parts, ",")
	default:
		return "[object Object]"
	}
}

// Truthy mirrors JS truthiness for decoded values.
func Truthy(v any) bool {
	switch t := v.(type) {
	case nil, undefinedT:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		return err != nil || (f != 0 && !math.IsNaN(f))
	default:
		return true
	}
}

// isJSSpace reports JS WhiteSpace or LineTerminator code points
// (String.prototype.trim).
func isJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// Trim mirrors String.prototype.trim.
func Trim(s string) string { return strings.TrimFunc(s, isJSSpace) }

// TrimStart mirrors String.prototype.trimStart.
func TrimStart(s string) string { return strings.TrimLeftFunc(s, isJSSpace) }

// IsJSSpace is exported for callers emulating JS \s.
func IsJSSpace(r rune) bool { return isJSSpace(r) }
