package integrationsops

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"dingodocs/internal/apperr"
)

// Zod 4 compatible validation helpers. Messages follow zod's English locale
// (node_modules/zod/v4/locales/en.js) because server actions surfaced the
// first issue message to the UI through userFacingError, and the /api/v1
// envelope carries the issues as `details`.

var (
	// zod 4 email pattern.
	emailPattern = regexp.MustCompile(`^(?:[A-Za-z0-9_'+\-]|\.)*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`)
	// zod 4 uuid(): RFC 9562 variants plus the nil and max UUIDs.
	uuidPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)
	datePattern = regexp.MustCompile(`^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$`)
)

// fieldError is a single zod-like issue; it renders through apperr.Validation
// on /api/v1 routes and as its message in server-action states.
func fieldError(path []any, code, message string) *apperr.Error {
	return apperr.Validation(apperr.Issue{Code: code, Path: path, Message: message})
}

// typeName mirrors zod's parsedType for the invalid_type message.
func typeName(v any, present bool) string {
	if !present {
		return "undefined"
	}
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64, json.Number:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

// str validates a string with optional trim and length bounds (characters).
// minLen/maxLen < 0 disable the bound.
type strRule struct {
	trim     bool
	min, max int
	format   string // "", "url", "email", "uuid", "date"
}

func checkString(path []any, v any, present bool, r strRule) (string, *apperr.Error) {
	s, ok := v.(string)
	if !ok || !present {
		return "", fieldError(path, "invalid_type", fmt.Sprintf("Invalid input: expected string, received %s", typeName(v, present)))
	}
	if r.trim {
		s = strings.TrimSpace(s)
	}
	n := utf8.RuneCountInString(s)
	if r.min > 0 && n < r.min {
		return "", fieldError(path, "too_small", fmt.Sprintf("Too small: expected string to have >=%d characters", r.min))
	}
	if r.max > 0 && n > r.max {
		return "", fieldError(path, "too_big", fmt.Sprintf("Too big: expected string to have <=%d characters", r.max))
	}
	switch r.format {
	case "url":
		if !isZodURL(s) {
			return "", fieldError(path, "invalid_format", "Invalid URL")
		}
	case "email":
		if !emailPattern.MatchString(s) {
			return "", fieldError(path, "invalid_format", "Invalid email address")
		}
	case "uuid":
		if !uuidPattern.MatchString(s) {
			return "", fieldError(path, "invalid_format", "Invalid UUID")
		}
	case "date":
		if !isISODate(s) {
			return "", fieldError(path, "invalid_format", "Invalid ISO date")
		}
	}
	return s, nil
}

// isZodURL approximates z.string().url(): WHATWG-parseable absolute URL.
func isZodURL(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return false
	}
	if u.Opaque != "" {
		return true
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Host != "" && u.Hostname() != ""
	}
	return u.Host != "" || u.Path != ""
}

func isISODate(s string) bool {
	if !datePattern.MatchString(s) {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// enumMessage mirrors "Invalid option: expected one of \"a\"|\"b\"".
func enumMessage(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		b, _ := json.Marshal(v)
		quoted[i] = string(b)
	}
	if len(values) == 1 {
		return "Invalid input: expected " + quoted[0]
	}
	return "Invalid option: expected one of " + strings.Join(quoted, "|")
}

func checkEnum(path []any, v any, present bool, values []string) (string, *apperr.Error) {
	s, ok := v.(string)
	if ok && present {
		for _, allowed := range values {
			if s == allowed {
				return s, nil
			}
		}
	}
	return "", fieldError(path, "invalid_value", enumMessage(values))
}

// form is a decoded server-action body: FormData field names mapped to a
// string or (for repeated fields) an array of strings.
type form map[string]any

// get mirrors formData.get(name): the first value, or (nil, false).
func (f form) get(name string) (any, bool) {
	v, ok := f[name]
	if !ok {
		return nil, false
	}
	if list, isList := v.([]any); isList {
		if len(list) == 0 {
			return nil, false
		}
		return list[0], true
	}
	return v, true
}

// getNull mirrors formData.get(name) passed straight to zod: a missing
// field is null (present, but not a string).
func (f form) getNull(name string) (any, bool) {
	if v, ok := f.get(name); ok {
		return v, true
	}
	return nil, true
}

// getOptional mirrors `formData.get(name) || undefined`.
func (f form) getOptional(name string) (any, bool) {
	v, ok := f.get(name)
	if !ok || v == nil || v == "" {
		return nil, false
	}
	return v, true
}

// getAll mirrors formData.getAll(name) (string entries only).
func (f form) getAll(name string) []any {
	v, ok := f[name]
	if !ok {
		return []any{}
	}
	if list, isList := v.([]any); isList {
		return list
	}
	return []any{v}
}

func (f form) str(name string) string {
	v, _ := f.get(name)
	s, _ := v.(string)
	return s
}
