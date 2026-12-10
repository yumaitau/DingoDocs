package integrationsops

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"dingodocs/internal/apperr"
)

// Zod 4 compatible validation helpers. Messages follow zod's English locale
// (node_modules/zod/v4/locales/en.js) because server actions surfaced the
// first issue message to the UI through userFacingError, and the /api/v1
// envelope carries the issues as `details`.

// zod 4.6 regexes (node_modules/zod/v4/core/regexes.js). None uses a
// lookahead, so RE2 runs them unchanged. The *Source strings are the
// `pattern` field zod puts on invalid_format issues (RegExp#toString()).
const (
	emailSource = `^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`
	uuidSource  = `^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`
	dateSource  = `^(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))$`
)

var (
	emailPattern = regexp.MustCompile(emailSource)
	uuidPattern  = regexp.MustCompile(uuidSource)
	datePattern  = regexp.MustCompile(dateSource)
)

// zodIssue is one ZodError issue as JSON.stringify(error.issues) renders it
// in the /api/v1 400 envelope's details (src/lib/api/responses.ts). Field
// order follows zod's object construction.
type zodIssue struct {
	Origin    string   `json:"origin,omitempty"`
	Expected  string   `json:"expected,omitempty"`
	Code      string   `json:"code"`
	Values    []string `json:"values,omitempty"`
	Minimum   *int     `json:"minimum,omitempty"`
	Maximum   *int     `json:"maximum,omitempty"`
	Inclusive *bool    `json:"inclusive,omitempty"`
	Format    string   `json:"format,omitempty"`
	Pattern   string   `json:"pattern,omitempty"`
	Path      []any    `json:"path"`
	Message   string   `json:"message"`
}

// zodError is a 400 validation_error carrying zod-shaped issues.
func zodError(issues []zodIssue) *apperr.Error {
	e := apperr.Validation()
	if issues == nil {
		issues = []zodIssue{}
	}
	e.Details = issues
	return e
}

// fieldError is a single issue with only code/path/message (custom checks).
func fieldError(path []any, code, message string) *apperr.Error {
	return zodError([]zodIssue{{Code: code, Path: path, Message: message}})
}

// issuesOf returns the zod issues of a validation error (nil otherwise).
func issuesOf(err error) []zodIssue {
	e, ok := apperr.As(err)
	if !ok || e.Code != "validation_error" {
		return nil
	}
	switch list := e.Details.(type) {
	case []zodIssue:
		return list
	case []apperr.Issue:
		out := make([]zodIssue, len(list))
		for i, x := range list {
			out[i] = zodIssue{Code: x.Code, Path: x.Path, Message: x.Message}
		}
		return out
	}
	return nil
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

// strRule is a z.string() chain: optional .trim(), .min(), .max(), then one
// format check. min/max <= 0 disable the bound.
type strRule struct {
	trim     bool
	min, max int
	format   string // "", "url", "email", "uuid", "date"
}

// validator collects issues like a zod object parse: every field reports,
// and `aborted` records an issue that stops refinements (invalid_type,
// invalid_value and the array size cap set continue:false in zod 4).
type validator struct {
	issues  []zodIssue
	aborted bool
}

func (v *validator) add(i zodIssue, aborts bool) {
	if i.Path == nil {
		i.Path = []any{}
	}
	v.issues = append(v.issues, i)
	v.aborted = v.aborted || aborts
}

func (v *validator) err() error {
	if len(v.issues) == 0 {
		return nil
	}
	return zodError(v.issues)
}

func intp(n int) *int { return &n }

var truth = true

// invalidType records zod's invalid_type issue.
func (v *validator) invalidType(path []any, expected string, got any, present bool) {
	v.add(zodIssue{Expected: expected, Code: "invalid_type", Path: path,
		Message: fmt.Sprintf("Invalid input: expected %s, received %s", expected, typeName(got, present))}, true)
}

// str validates a string; ok is false when any issue was recorded. The
// returned value is the parsed output (trimmed; urls lose tabs/newlines).
func (v *validator) str(path []any, raw any, present bool, r strRule) (string, bool) {
	s, isString := raw.(string)
	if !isString || !present {
		v.invalidType(path, "string", raw, present)
		return "", false
	}
	before := len(v.issues)
	if r.trim {
		s = jsTrim(s)
	}
	n := utf16Len(s)
	if r.min > 0 && n < r.min {
		v.add(zodIssue{Origin: "string", Code: "too_small", Minimum: intp(r.min), Inclusive: &truth, Path: path,
			Message: fmt.Sprintf("Too small: expected string to have >=%d characters", r.min)}, false)
	}
	if r.max > 0 && n > r.max {
		v.add(zodIssue{Origin: "string", Code: "too_big", Maximum: intp(r.max), Inclusive: &truth, Path: path,
			Message: fmt.Sprintf("Too big: expected string to have <=%d characters", r.max)}, false)
	}
	format := func(name, pattern, message string) {
		origin := "string"
		if name == "url" {
			origin = ""
		}
		v.add(zodIssue{Origin: origin, Code: "invalid_format", Format: name, Pattern: pattern, Path: path, Message: message}, false)
	}
	switch r.format {
	case "url":
		trimmed := jsTrim(s)
		if canParseURL(trimmed) {
			s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(trimmed)
		} else {
			format("url", "", "Invalid URL")
		}
	case "email":
		if !emailPattern.MatchString(s) {
			format("email", "/"+emailSource+"/", "Invalid email address")
		}
	case "uuid":
		if !uuidPattern.MatchString(s) {
			format("uuid", "/"+uuidSource+"/", "Invalid UUID")
		}
	case "date":
		if !datePattern.MatchString(s) {
			format("date", "/"+dateSource+"/", "Invalid ISO date")
		}
	}
	return s, len(v.issues) == before
}

// enum validates z.enum(values) (or z.literal for one value).
func (v *validator) enum(path []any, raw any, present bool, values []string) (string, bool) {
	if s, ok := raw.(string); ok && present && slices.Contains(values, s) {
		return s, true
	}
	if len(values) == 1 {
		b, _ := json.Marshal(values[0])
		v.add(zodIssue{Code: "invalid_value", Values: values, Path: path, Message: "Invalid input: expected " + string(b)}, true)
	} else {
		v.add(zodIssue{Code: "invalid_value", Values: values, Path: path, Message: enumMessage(values)}, true)
	}
	return "", false
}

// strArray validates z.array(element).min(min).max(max): an oversized array
// is rejected before its elements (capSize); otherwise elements report
// first, then the min check.
func (v *validator) strArray(path []any, raw any, present bool, min, max int, element func(path []any, item any) (string, bool)) ([]string, bool) {
	list, isList := raw.([]any)
	if !isList || !present {
		v.invalidType(path, "array", raw, present)
		return nil, false
	}
	if max > 0 && len(list) > max {
		v.add(zodIssue{Origin: "array", Code: "too_big", Maximum: intp(max), Inclusive: &truth, Path: path,
			Message: fmt.Sprintf("Too big: expected array to have <=%d items", max)}, true)
		return nil, false
	}
	before := len(v.issues)
	out := make([]string, len(list))
	for i, item := range list {
		out[i], _ = element(append(slices.Clone(path), i), item)
	}
	if min > 0 && len(list) < min {
		v.add(zodIssue{Origin: "array", Code: "too_small", Minimum: intp(min), Inclusive: &truth, Path: path,
			Message: fmt.Sprintf("Too small: expected array to have >=%d items", min)}, false)
	}
	return out, len(v.issues) == before
}

// checkString is a standalone schema.parse(value): its error carries every
// issue of that one schema (server actions show the first).
func checkString(path []any, raw any, present bool, r strRule) (string, error) {
	var v validator
	s, _ := v.str(path, raw, present, r)
	return s, v.err()
}

func checkEnum(path []any, raw any, present bool, values []string) (string, error) {
	var v validator
	s, _ := v.enum(path, raw, present, values)
	return s, v.err()
}

func isISODate(s string) bool { return datePattern.MatchString(s) }

// utf16Len is JavaScript's string length.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xffff {
			n += 2
		} else {
			n++
		}
	}
	return n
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
