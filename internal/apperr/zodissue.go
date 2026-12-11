package apperr

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// zod 4.6 (node_modules/zod/v4/core/regexes.js) patterns as they appear in
// an invalid_format issue's `pattern` (RegExp#toString()).
const (
	ZodUUIDPattern          = `/^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/`
	zodDatePart             = `(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))`
	ZodDatePattern          = `/^` + zodDatePart + `$/`
	ZodDateTimePattern      = `/^` + zodDatePart + `T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z))$/`
	ZodLocalDateTimePattern = `/^` + zodDatePart + `T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z)|(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?)$/`
	ZodEmailPattern         = `/^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$/`
	zodSafeIntNote          = "Integers must be within the safe integer range."
)

var (
	sizeMessage    = regexp.MustCompile(`^Too (?:big|small): expected (\w+) to (?:have|be) (<=|<|>=|>)(-?\d+)(?: \w+)?$`)
	typeMessage    = regexp.MustCompile(`^Invalid input: expected (\w+), received (\S+)$`)
	optionsMessage = regexp.MustCompile(`^Invalid option: expected one of (.+)$`)
	literalMessage = regexp.MustCompile(`^Invalid input: expected (.+)$`)
	keysMessage    = regexp.MustCompile(`^Unrecognized keys?: (.+)$`)
	patternMessage = regexp.MustCompile(`^Invalid string: must match pattern (/.*/)$`)
)

// Int and Bool build the optional Issue fields.
func Int(n int64) *int64 { return &n }
func Bool(b bool) *bool  { return &b }

// withZodDefaults fills the zod extras a caller left empty. zod's English
// locale (node_modules/zod/v4/locales/en.js) builds each default message
// from exactly these parameters, so they are recovered from the message.
// A custom message (e.g. "At least one file is required") carries no
// parameters; such callers set the fields themselves.
func (i Issue) withZodDefaults() Issue {
	switch i.Code {
	case "too_big", "too_small":
		m := sizeMessage.FindStringSubmatch(i.Message)
		if m == nil {
			break
		}
		if i.Origin == "" {
			i.Origin = m[1]
		}
		n, err := strconv.ParseInt(m[3], 10, 64)
		if err == nil && i.Minimum == nil && i.Maximum == nil {
			if i.Code == "too_big" {
				i.Maximum = &n
			} else {
				i.Minimum = &n
			}
		}
		if i.Inclusive == nil {
			inc := strings.HasSuffix(m[2], "=")
			i.Inclusive = &inc
		}
		if i.Origin == "int" && i.Note == "" {
			i.Note = zodSafeIntNote
		}
	case "invalid_type":
		m := typeMessage.FindStringSubmatch(i.Message)
		if m == nil {
			break
		}
		if i.Expected == "" {
			i.Expected = m[1]
		}
		if i.Expected == "int" && i.Format == "" {
			i.Format = "safeint"
		}
		if i.Expected == "number" && i.Received == "" {
			switch m[2] {
			case "NaN", "Infinity", "-Infinity":
				i.Received = m[2]
			}
		}
	case "invalid_value":
		if i.Values != nil {
			break
		}
		if m := optionsMessage.FindStringSubmatch(i.Message); m != nil {
			i.Values = parseJoined(m[1], "|")
		} else if m := literalMessage.FindStringSubmatch(i.Message); m != nil {
			i.Values = parseJoined(m[1], "|")
		}
	case "unrecognized_keys":
		if i.Keys != nil {
			break
		}
		if m := keysMessage.FindStringSubmatch(i.Message); m != nil {
			for _, v := range parseJoined(m[1], ", ") {
				if s, ok := v.(string); ok {
					i.Keys = append(i.Keys, s)
				}
			}
		}
	case "invalid_format":
		if i.Format != "" {
			break
		}
		switch i.Message {
		case "Invalid UUID":
			i.Origin, i.Format, i.Pattern = "string", "uuid", ZodUUIDPattern
		case "Invalid ISO date":
			i.Origin, i.Format, i.Pattern = "string", "date", ZodDatePattern
		case "Invalid ISO datetime":
			i.Origin, i.Format = "string", "datetime"
			if i.Pattern == "" {
				i.Pattern = ZodDateTimePattern
			}
		case "Invalid email address":
			i.Origin, i.Format, i.Pattern = "string", "email", ZodEmailPattern
		case "Invalid URL":
			i.Format = "url"
		default:
			if m := patternMessage.FindStringSubmatch(i.Message); m != nil {
				i.Origin, i.Format, i.Pattern = "string", "regex", m[1]
			}
		}
	}
	return i
}

// parseJoined reverses zod's util.joinValues: each value is
// JSON-stringified when it is a string, String(v) otherwise.
func parseJoined(s, sep string) []any {
	var out []any
	for _, part := range splitJoined(s, sep) {
		var v any
		if err := json.Unmarshal([]byte(part), &v); err != nil {
			return nil
		}
		out = append(out, v)
	}
	return out
}

// splitJoined splits on sep outside JSON string literals.
func splitJoined(s, sep string) []string {
	var parts []string
	inString, escaped, start := false, false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case c == '\\' && inString:
			escaped = true
		case c == '"':
			inString = !inString
		case !inString && strings.HasPrefix(s[i:], sep):
			parts = append(parts, s[start:i])
			start = i + len(sep)
			i += len(sep) - 1
		}
	}
	return append(parts, s[start:])
}

// MarshalJSON writes the issue with zod 4's key order for its code (the
// order the issue object is built in $ZodCheck*/$Zod* and finalizeIssue).
func (i Issue) MarshalJSON() ([]byte, error) {
	i = i.withZodDefaults()
	path := i.Path
	if path == nil {
		path = []any{}
	}
	var keys []string
	vals := map[string]any{"code": i.Code, "path": path, "message": i.Message}
	set := func(k string, v any) {
		keys = append(keys, k)
		if k != "code" {
			vals[k] = v
		}
	}
	switch i.Code {
	case "too_big", "too_small":
		bound, boundKey := i.Maximum, "maximum"
		if i.Code == "too_small" {
			bound, boundKey = i.Minimum, "minimum"
		}
		if i.Origin == "int" && i.Note != "" {
			set("code", nil)
			if bound != nil {
				set(boundKey, *bound)
			}
			set("note", i.Note)
			set("origin", i.Origin)
		} else {
			if i.Origin != "" {
				set("origin", i.Origin)
			}
			set("code", nil)
			if bound != nil {
				set(boundKey, *bound)
			}
		}
		if i.Inclusive != nil {
			set("inclusive", *i.Inclusive)
		}
	case "invalid_type":
		switch {
		case i.Expected != "" && i.Expected[0] >= 'A' && i.Expected[0] <= 'Z':
			// z.instanceof(Class): code first.
			set("code", nil)
			set("expected", i.Expected)
		default:
			if i.Expected != "" {
				set("expected", i.Expected)
			}
			if i.Format != "" {
				set("format", i.Format)
			}
			set("code", nil)
			if i.Received != "" {
				set("received", i.Received)
			}
		}
	case "invalid_value":
		set("code", nil)
		if i.Values != nil {
			set("values", i.Values)
		}
	case "unrecognized_keys":
		set("code", nil)
		if i.Keys != nil {
			set("keys", i.Keys)
		}
	case "invalid_format":
		if i.Origin != "" {
			set("origin", i.Origin)
		}
		set("code", nil)
		if i.Format != "" {
			set("format", i.Format)
		}
		if i.Pattern != "" {
			set("pattern", i.Pattern)
		}
	default:
		set("code", nil)
	}
	keys = append(keys, "path", "message")
	var b bytes.Buffer
	b.WriteByte('{')
	for n, k := range keys {
		if n > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, err := json.Marshal(vals[k])
		if err != nil {
			return nil, err
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
