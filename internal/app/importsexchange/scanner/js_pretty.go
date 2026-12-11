package scanner

import "strings"

// NewObj returns an empty ordered object.
func NewObj() *Obj { return newObj() }

// Len is the number of own properties.
func (o *Obj) Len() int { return len(o.keys) }

// StringifyIndent is JSON.stringify(value, null, 2).
func StringifyIndent(v any) string {
	var b strings.Builder
	writeIndented(&b, v, "")
	return b.String()
}

func writeIndented(b *strings.Builder, v any, indent string) {
	inner := indent + "  "
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, e := range x {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(inner)
			if e == undef {
				b.WriteString("null")
			} else {
				writeIndented(b, e, inner)
			}
		}
		b.WriteString("\n" + indent + "]")
	case *Obj:
		first := true
		for _, k := range x.Keys() {
			val := x.vals[k]
			if val == undef {
				continue
			}
			if first {
				b.WriteString("{\n")
			} else {
				b.WriteString(",\n")
			}
			first = false
			b.WriteString(inner)
			writeJSONString(b, k)
			b.WriteString(": ")
			writeIndented(b, val, inner)
		}
		if first {
			b.WriteString("{}")
			return
		}
		b.WriteString("\n" + indent + "}")
	default:
		writeJSON(b, v)
	}
}
