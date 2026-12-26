package findings

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"dingodocs/internal/apperr"
	"dingodocs/internal/db"
)

// A tiny zod stand-in. Messages follow zod 4 closely enough for clients that
// read details; tests only check status/code.

type validator struct{ issues []apperr.Issue }

func (v *validator) add(path []any, code, message string) {
	v.issues = append(v.issues, apperr.Issue{Code: code, Path: path, Message: message})
}

func (v *validator) err() error {
	if len(v.issues) == 0 {
		return nil
	}
	return apperr.Validation(v.issues...)
}

// object asserts the decoded JSON is an object.
func (v *validator) object(raw any) map[string]any {
	m, ok := raw.(map[string]any)
	if !ok {
		v.add([]any{}, "invalid_type", "Invalid input: expected object, received "+jsType(raw))
		return map[string]any{}
	}
	return m
}

func jsType(x any) string {
	switch x.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "undefined"
}

func jsLen(s string) int { return len(utf16.Encode([]rune(s))) }

type strRule struct {
	trim     bool
	min, max int // max 0 = unlimited
	optional bool
	pattern  *regexp.Regexp
	format   string // uuid | url | date
}

// str validates m[key] as a string. Returns (value, present).
func (v *validator) str(m map[string]any, key string, r strRule) (string, bool) {
	raw, ok := m[key]
	if !ok {
		if !r.optional {
			v.add([]any{key}, "invalid_type", "Invalid input: expected string, received undefined")
		}
		return "", false
	}
	s, isString := raw.(string)
	if !isString {
		v.add([]any{key}, "invalid_type", "Invalid input: expected string, received "+jsType(raw))
		return "", false
	}
	v.check([]any{key}, &s, r)
	return s, true
}

func (v *validator) check(path []any, s *string, r strRule) {
	if r.trim {
		*s = strings.TrimSpace(*s)
	}
	if r.min > 0 && jsLen(*s) < r.min {
		v.add(path, "too_small", fmt.Sprintf("Too small: expected string to have >=%d characters", r.min))
	}
	if r.max > 0 && jsLen(*s) > r.max {
		v.add(path, "too_big", fmt.Sprintf("Too big: expected string to have <=%d characters", r.max))
	}
	if r.pattern != nil && !r.pattern.MatchString(*s) {
		v.add(path, "invalid_format", "Invalid string: must match pattern "+r.pattern.String())
	}
	switch r.format {
	case "uuid":
		if !db.IsUUID(*s) {
			v.add(path, "invalid_format", "Invalid UUID")
		}
	case "url":
		if u, err := url.Parse(*s); err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "") {
			v.add(path, "invalid_format", "Invalid URL")
		}
	case "date":
		if !isISODate(*s) {
			v.add(path, "invalid_format", "Invalid ISO date")
		}
	}
}

var isoDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func isISODate(s string) bool {
	if !isoDate.MatchString(s) {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func (v *validator) optStr(m map[string]any, key string, r strRule) *string {
	r.optional = true
	s, ok := v.str(m, key, r)
	if !ok {
		return nil
	}
	return &s
}

func (v *validator) enum(m map[string]any, key string, options []string, optional bool) (string, bool) {
	raw, ok := m[key]
	if !ok {
		if !optional {
			v.add([]any{key}, "invalid_value", enumMessage(options))
		}
		return "", false
	}
	s, isString := raw.(string)
	if !isString || !slices.Contains(options, s) {
		v.add([]any{key}, "invalid_value", enumMessage(options))
		return "", false
	}
	return s, true
}

func enumMessage(options []string) string {
	quoted := make([]string, len(options))
	for i, o := range options {
		quoted[i] = fmt.Sprintf("%q", o)
	}
	return "Invalid option: expected one of " + strings.Join(quoted, "|")
}

// strArray validates an optional array of strings.
func (v *validator) strArray(m map[string]any, key string, maxItems int, r strRule, minItems int, optional bool) ([]string, bool) {
	raw, ok := m[key]
	if !ok {
		if !optional {
			v.add([]any{key}, "invalid_type", "Invalid input: expected array, received undefined")
		}
		return nil, false
	}
	list, isList := raw.([]any)
	if !isList {
		v.add([]any{key}, "invalid_type", "Invalid input: expected array, received "+jsType(raw))
		return nil, false
	}
	if len(list) < minItems {
		v.add([]any{key}, "too_small", fmt.Sprintf("Too small: expected array to have >=%d items", minItems))
	}
	if maxItems > 0 && len(list) > maxItems {
		v.add([]any{key}, "too_big", fmt.Sprintf("Too big: expected array to have <=%d items", maxItems))
	}
	out := make([]string, 0, len(list))
	for i, item := range list {
		s, isString := item.(string)
		if !isString {
			v.add([]any{key, i}, "invalid_type", "Invalid input: expected string, received "+jsType(item))
			continue
		}
		v.check([]any{key, i}, &s, r)
		out = append(out, s)
	}
	return out, true
}

// mappingArray validates the mappings schema.
func (v *validator) mappingArray(m map[string]any, key string) *[]Mapping {
	raw, ok := m[key]
	if !ok {
		return nil
	}
	list, isList := raw.([]any)
	if !isList {
		v.add([]any{key}, "invalid_type", "Invalid input: expected array, received "+jsType(raw))
		return nil
	}
	if len(list) > 100 {
		v.add([]any{key}, "too_big", "Too big: expected array to have <=100 items")
	}
	out := []Mapping{}
	for i, item := range list {
		obj, isObj := item.(map[string]any)
		if !isObj {
			v.add([]any{key, i}, "invalid_type", "Invalid input: expected object, received "+jsType(item))
			continue
		}
		sub := &validator{}
		framework, _ := sub.str(obj, "framework", strRule{trim: true, min: 1, max: 160})
		reference, _ := sub.str(obj, "reference", strRule{trim: true, min: 1, max: 240})
		title := sub.optStr(obj, "title", strRule{trim: true, min: 1, max: 240})
		for _, issue := range sub.issues {
			v.add(append([]any{key, i}, issue.Path...), issue.Code, issue.Message)
		}
		out = append(out, Mapping{Framework: framework, Reference: reference, Title: deref(title)})
	}
	return &out
}

func decodeAny(body []byte) (any, error) {
	var raw any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, apperr.InvalidJSON()
	}
	return raw, nil
}

// ---- form values (server-action JSON bodies built by formObject) --------

// form wraps a formObject body: each key is a string or []string.
type form map[string]any

// get mirrors formData.get / Object.fromEntries (last value wins for
// Object.fromEntries, first for get; actions use both — see call sites).
func (f form) get(key string) (string, bool) {
	switch v := f[key].(type) {
	case string:
		return v, true
	case []any:
		if len(v) > 0 {
			s, ok := v[0].(string)
			return s, ok
		}
	case float64:
		return fmt.Sprint(v), true
	case bool:
		if v {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

// last mirrors Object.fromEntries(formData)[key].
func (f form) last(key string) (string, bool) {
	if list, ok := f[key].([]any); ok && len(list) > 0 {
		s, ok := list[len(list)-1].(string)
		return s, ok
	}
	return f.get(key)
}

// all mirrors formData.getAll(key).map(String).
func (f form) all(key string) []string {
	switch v := f[key].(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, fmt.Sprint(item))
		}
		return out
	}
	return []string{}
}

// entries is Object.fromEntries(formData) as a zod input object.
func (f form) entries() map[string]any {
	out := map[string]any{}
	for k := range f {
		if s, ok := f.last(k); ok {
			out[k] = s
		}
	}
	return out
}

var listSplit = regexp.MustCompile(`[\n,]`)

// list mirrors the actions' list(): split on newline/comma, trim, drop empty.
func listValue(value string) []string {
	out := []string{}
	for _, part := range listSplit.Split(value, -1) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// mappingsValue mirrors the actions' mappings().
func mappingsValue(value string) ([]Mapping, error) {
	out := []Mapping{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		framework, reference, title := parts[0], "", ""
		if len(parts) > 1 {
			reference = parts[1]
		}
		if len(parts) > 2 {
			title = parts[2]
		}
		if framework == "" || reference == "" {
			return nil, apperr.Domain("Mappings must use Framework | Reference | Optional title")
		}
		out = append(out, Mapping{Framework: framework, Reference: reference, Title: title})
	}
	return out, nil
}
