package reports

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
)

// zod 4.6.7 issue codes/messages for the schemas the reports routes parse.
// apperr.Issue carries code/path/message (foundation contract); zod's
// extra keys (origin, minimum, expected, …) are not reproduced.

// zodLen is zod's string length: Unicode code points (zod 4.6.7
// $ZodCheckMinLength/$ZodCheckMaxLength), not UTF-16 units.
func zodLen(s string) int { return utf8.RuneCountInString(s) }

func zodTypeName(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64, json.Number:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		_ = x
		return "unknown"
	}
}

func zodInvalidType(field, expected string, got any, present bool) apperr.Issue {
	received := "undefined"
	if present {
		received = zodTypeName(got)
	}
	return apperr.Issue{Code: "invalid_type", Path: []any{field}, Message: "Invalid input: expected " + expected + ", received " + received}
}

// zodString checks z.string().trim().min(lo).max(hi) for one JSON field
// and returns the trimmed value. hi <= 0 means no maximum; lo <= 0 none.
func zodString(raw map[string]json.RawMessage, field string, lo, hi int, optional bool) (string, bool, []apperr.Issue) {
	value, ok := raw[field]
	if !ok {
		if optional {
			return "", false, nil
		}
		return "", false, []apperr.Issue{zodInvalidType(field, "string", nil, false)}
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil || string(value) == "null" {
		var anyV any
		_ = json.Unmarshal(value, &anyV)
		issues := []apperr.Issue{zodInvalidType(field, "string", anyV, true)}
		// zod also runs length checks on non-strings that have a length
		// (arrays): `when` = has .length.
		if arr, isArr := anyV.([]any); isArr {
			if lo > 0 && len(arr) < lo {
				issues = append(issues, apperr.Issue{Code: "too_small", Path: []any{field}, Message: fmt.Sprintf("Too small: expected array to have >=%d items", lo)})
			}
			if hi > 0 && len(arr) > hi {
				issues = append(issues, apperr.Issue{Code: "too_big", Path: []any{field}, Message: fmt.Sprintf("Too big: expected array to have <=%d items", hi)})
			}
		}
		return "", true, issues
	}
	s = jsTrim(s)
	var issues []apperr.Issue
	if lo > 0 && zodLen(s) < lo {
		issues = append(issues, apperr.Issue{Code: "too_small", Path: []any{field}, Message: fmt.Sprintf("Too small: expected string to have >=%d characters", lo)})
	}
	if hi > 0 && zodLen(s) > hi {
		issues = append(issues, apperr.Issue{Code: "too_big", Path: []any{field}, Message: fmt.Sprintf("Too big: expected string to have <=%d characters", hi)})
	}
	return s, true, issues
}

// zodUUIDField checks z.string().uuid() for one JSON field.
func zodUUIDField(raw map[string]json.RawMessage, field string) (string, []apperr.Issue) {
	value, ok := raw[field]
	if !ok {
		return "", []apperr.Issue{zodInvalidType(field, "string", nil, false)}
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil || string(value) == "null" {
		var anyV any
		_ = json.Unmarshal(value, &anyV)
		return "", []apperr.Issue{zodInvalidType(field, "string", anyV, true)}
	}
	if !zodUUIDPattern.MatchString(s) {
		return s, []apperr.Issue{{Code: "invalid_format", Path: []any{field}, Message: "Invalid UUID"}}
	}
	return s, nil
}

// zodUUIDPattern is zod 4's z.string().uuid() (RFC 9562 variants + nil/max).
var zodUUIDPattern = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)

// jsTrim mirrors String.prototype.trim (JS whitespace + line terminators).
func jsTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch r {
		case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
			return true
		}
		return r >= 0x2000 && r <= 0x200a
	})
}

const maxSafeInt = 9007199254740991

// jsToNumber mirrors Number(string) for z.coerce.number(): trims JS
// whitespace, "" → 0, accepts decimal/exponent, 0x/0o/0b integers and
// ±Infinity; anything else is NaN.
func jsToNumber(raw string) float64 {
	s := jsTrim(raw)
	if s == "" {
		return 0
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			n, err := strconv.ParseUint(s[2:], base, 64)
			if err != nil {
				return math.NaN()
			}
			return float64(n)
		}
	}
	if !jsDecimal.MatchString(s) {
		return math.NaN()
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		// ParseFloat reports range errors with ±Inf, which is what JS does.
		if ne, ok := err.(*strconv.NumError); ok && ne.Err == strconv.ErrRange {
			return n
		}
		return math.NaN()
	}
	return n
}

var jsDecimal = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)

// zodCoerceInt mirrors z.coerce.number().int().min(lo).max(hi) on a query
// parameter. hi <= 0 means no maximum.
func zodCoerceInt(field, raw string, lo, hi int) (int, []apperr.Issue) {
	n := jsToNumber(raw)
	path := []any{field}
	if math.IsNaN(n) {
		return 0, []apperr.Issue{{Code: "invalid_type", Path: path, Message: "Invalid input: expected number, received NaN"}}
	}
	if math.IsInf(n, 1) {
		return 0, []apperr.Issue{{Code: "invalid_type", Path: path, Message: "Invalid input: expected number, received Infinity"}}
	}
	if math.IsInf(n, -1) {
		return 0, []apperr.Issue{{Code: "invalid_type", Path: path, Message: "Invalid input: expected number, received -Infinity"}}
	}
	if n != math.Trunc(n) {
		return 0, []apperr.Issue{{Code: "invalid_type", Path: path, Message: "Invalid input: expected int, received number"}}
	}
	var issues []apperr.Issue
	if n > maxSafeInt {
		issues = append(issues, apperr.Issue{Code: "too_big", Path: path, Message: "Too big: expected int to be <=9007199254740991"})
	}
	if n < -maxSafeInt {
		issues = append(issues, apperr.Issue{Code: "too_small", Path: path, Message: "Too small: expected int to be >=-9007199254740991"})
	}
	if n < float64(lo) {
		issues = append(issues, apperr.Issue{Code: "too_small", Path: path, Message: fmt.Sprintf("Too small: expected number to be >=%d", lo)})
	}
	if hi > 0 && n > float64(hi) {
		issues = append(issues, apperr.Issue{Code: "too_big", Path: path, Message: fmt.Sprintf("Too big: expected number to be <=%d", hi)})
	}
	if len(issues) > 0 {
		return 0, issues
	}
	return int(n), nil
}
