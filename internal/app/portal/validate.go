package portal

// zod-equivalent field validation for the action endpoints (FormData values
// arrive as JSON strings via formObject).

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
)

// zodUUID mirrors zod v4 z.string().uuid() (RFC variant, versions 1-8, plus
// the nil and max UUIDs).
var zodUUID = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)

// IsZodUUID reports whether s passes z.string().uuid().
func IsZodUUID(s string) bool { return zodUUID.MatchString(s) }

type form map[string]any

// str returns the field as a string (first value for repeated fields) and
// whether it was a string at all (FormData.get semantics).
func (f form) str(name string) (string, bool) {
	switch v := f[name].(type) {
	case string:
		return v, true
	case []any:
		if len(v) > 0 {
			s, ok := v[0].(string)
			return s, ok
		}
	}
	return "", false
}

func invalidType(field string) *apperr.Error {
	return apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{field}, Message: "Invalid input: expected string, received null"})
}

func requireUUIDValue(field, v string) (string, error) {
	if !IsZodUUID(v) {
		return "", apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{field}, Message: "Invalid UUID"})
	}
	return v, nil
}

func (f form) uuid(field string) (string, error) {
	v, ok := f.str(field)
	if !ok {
		return "", invalidType(field)
	}
	return requireUUIDValue(field, v)
}

// text mirrors z.string().trim().min(1).max(max).
func (f form) text(field string, max int) (string, error) {
	v, ok := f.str(field)
	if !ok {
		return "", invalidType(field)
	}
	return checkText(field, strings.TrimSpace(v), 1, max)
}

func checkText(field, v string, min, max int) (string, error) {
	n := utf16Len(v)
	if n < min {
		return "", apperr.Validation(apperr.Issue{Code: "too_small", Path: []any{field}, Message: fmt.Sprintf("Too small: expected string to have >=%d characters", min)})
	}
	if max > 0 && n > max {
		return "", apperr.Validation(apperr.Issue{Code: "too_big", Path: []any{field}, Message: fmt.Sprintf("Too big: expected string to have <=%d characters", max)})
	}
	return v, nil
}

// optionalText mirrors z.string().trim().max(max).optional().parse(formData.get(x) || undefined).
func (f form) optionalText(field string, max int) (string, error) {
	v, _ := f.str(field)
	if v == "" {
		return "", nil
	}
	return checkText(field, strings.TrimSpace(v), 0, max)
}

// enum mirrors z.enum(values).
func (f form) enum(field string, values []string) (string, error) {
	v, ok := f.str(field)
	if ok && slices.Contains(values, v) {
		return v, nil
	}
	quoted := make([]string, len(values))
	for i, s := range values {
		quoted[i] = `"` + s + `"`
	}
	return "", apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{field}, Message: "Invalid option: expected one of " + strings.Join(quoted, "|")})
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	if !utf8.ValidString(s) {
		return len(s)
	}
	return n
}
