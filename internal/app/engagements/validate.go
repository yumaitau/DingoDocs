package engagements

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/httpx"
)

// zod v4 equivalents for the schemas used by the engagements actions and
// API routes. Issue codes, paths and messages follow zod 4.6 so the
// validation_error details stay close to the TS output.

var (
	zodUUID          = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)
	zodDatePart      = `(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))`
	zodDate          = regexp.MustCompile(`^` + zodDatePart + `$`)
	zodDateTime      = regexp.MustCompile(`^` + zodDatePart + `T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z))$`)
	zodLocalDateTime = regexp.MustCompile(`^` + zodDatePart + `T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z)|(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?)$`)
	listSplit        = regexp.MustCompile(`[\n,]`)
)

func isZodUUID(s string) bool { return zodUUID.MatchString(s) }

// input is a decoded JSON object: an /api/v1 JSON body, or (form=true) a
// server-action FormData payload sent by the SPA's formObject(), where
// repeated fields arrive as arrays of strings.
type input struct {
	m    map[string]any
	form bool
}

func decodeForm(r *http.Request) (input, error) {
	in, err := decodeInput(r, true)
	in.form = true
	return in, err
}

func decodeInput(r *http.Request, optional bool) (input, error) {
	var raw any
	var err error
	if optional {
		err = httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &raw)
	} else {
		err = httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &raw)
	}
	if err != nil {
		return input{}, err
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		// z.object() on a non-object.
		return input{}, apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected object, received " + zodType(raw)})
	}
	return input{m: obj}, nil
}

// has reports whether the caller sent key at all, even as null.
func (in input) has(key string) bool {
	_, ok := in.m[key]
	return ok
}

// get mirrors Object.fromEntries(formData): repeated fields keep the LAST
// value. Returns (nil, false) when absent.
func (in input) get(key string) (any, bool) {
	v, ok := in.m[key]
	if !ok {
		return nil, false
	}
	if arr, isArr := v.([]any); isArr && in.form && formLike(arr) {
		if len(arr) == 0 {
			return nil, false
		}
		return arr[len(arr)-1], true
	}
	return v, true
}

func formLike(arr []any) bool {
	for _, v := range arr {
		if _, ok := v.(string); !ok {
			return false
		}
	}
	return true
}

// all mirrors formData.getAll(key).map(String).
func (in input) all(key string) []string {
	v, ok := in.m[key]
	if !ok || v == nil {
		return []string{}
	}
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, jsString(item))
		}
		return out
	default:
		return []string{jsString(t)}
	}
}

// formValue mirrors `formData.get(key)`: string or nil.
func (in input) formValue(key string) *string {
	v, ok := in.get(key)
	if !ok || v == nil {
		return nil
	}
	s := jsString(v)
	return &s
}

func jsString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(t)
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e21 {
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func zodType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

// v collects issues like a zod object parse.
type v struct{ issues []apperr.Issue }

func (val *v) add(path []any, code, message string) {
	val.issues = append(val.issues, apperr.Issue{Code: code, Path: path, Message: message})
}

func (val *v) err() error {
	if len(val.issues) == 0 {
		return nil
	}
	return apperr.Validation(val.issues...)
}

// strSpec describes a z.string() chain.
type strSpec struct {
	trim     bool
	min, max int // characters (UTF-16 code units in JS; runes here)
	optional bool
	uuid     bool
	date     bool
	datetime bool // z.string().datetime() (Z only)
	local    bool // z.string().datetime({local:true})
	pattern  *regexp.Regexp
	enum     []string
	// literalEmpty: z.union([schema, z.literal("")]) — "" is accepted as is.
	literalEmpty bool
}

func jsLen(s string) int {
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

// str validates key against spec. Returns nil when absent (optional) or
// invalid. When absent and optional it returns (nil, true).
func (val *v) str(in input, key string, spec strSpec) *string {
	raw, ok := in.get(key)
	path := []any{key}
	if !ok {
		if spec.optional {
			return nil
		}
		if spec.enum != nil {
			val.add(path, "invalid_value", enumMessage(spec.enum))
			return nil
		}
		val.add(path, "invalid_type", "Invalid input: expected string, received undefined")
		return nil
	}
	s, isStr := raw.(string)
	if !isStr {
		if spec.enum != nil {
			val.add(path, "invalid_value", enumMessage(spec.enum))
			return nil
		}
		val.add(path, "invalid_type", "Invalid input: expected string, received "+zodType(raw))
		return nil
	}
	return val.check(path, s, spec)
}

func (val *v) check(path []any, s string, spec strSpec) *string {
	if spec.literalEmpty && s == "" {
		return &s
	}
	if spec.enum != nil {
		for _, e := range spec.enum {
			if s == e {
				return &s
			}
		}
		val.add(path, "invalid_value", enumMessage(spec.enum))
		return nil
	}
	if spec.trim {
		s = strings.TrimSpace(s)
	}
	before := len(val.issues)
	if spec.min > 0 && jsLen(s) < spec.min {
		val.add(path, "too_small", fmt.Sprintf("Too small: expected string to have >=%d characters", spec.min))
	}
	if spec.max > 0 && jsLen(s) > spec.max {
		val.add(path, "too_big", fmt.Sprintf("Too big: expected string to have <=%d characters", spec.max))
	}
	switch {
	case spec.uuid && !zodUUID.MatchString(s):
		val.add(path, "invalid_format", "Invalid UUID")
	case spec.date && !zodDate.MatchString(s):
		val.add(path, "invalid_format", "Invalid ISO date")
	case spec.datetime && !zodDateTime.MatchString(s):
		val.add(path, "invalid_format", "Invalid ISO datetime")
	case spec.local && !zodLocalDateTime.MatchString(s):
		val.issues = append(val.issues, apperr.Issue{Code: "invalid_format", Path: path, Message: "Invalid ISO datetime", Pattern: apperr.ZodLocalDateTimePattern})
	case spec.pattern != nil && !spec.pattern.MatchString(s):
		val.add(path, "invalid_format", "Invalid string: must match pattern /"+spec.pattern.String()+"/")
	}
	if len(val.issues) != before {
		return nil
	}
	return &s
}

func enumMessage(values []string) string {
	quoted := make([]string, len(values))
	for i, e := range values {
		quoted[i] = strconv.Quote(e)
	}
	return "Invalid option: expected one of " + strings.Join(quoted, "|")
}

// boolOpt validates z.boolean().optional().
func (val *v) boolOpt(in input, key string) *bool {
	raw, ok := in.m[key]
	if !ok {
		return nil
	}
	b, isBool := raw.(bool)
	if !isBool {
		val.add([]any{key}, "invalid_type", "Invalid input: expected boolean, received "+zodType(raw))
		return nil
	}
	return &b
}

// nullableUUIDOpt validates z.string().uuid().nullable().optional().
// Returns (value, present). value nil means null/absent.
func (val *v) nullableUUIDOpt(in input, key string) *string {
	raw, ok := in.m[key]
	if !ok || raw == nil {
		return nil
	}
	s, isStr := raw.(string)
	if !isStr {
		val.add([]any{key}, "invalid_type", "Invalid input: expected string, received "+zodType(raw))
		return nil
	}
	return val.check([]any{key}, s, strSpec{uuid: true})
}

// nullableStr validates key against spec for a partial update, where an
// explicit null is a value (clear the column) and absence is not.
func (val *v) nullableStr(in input, key string, spec strSpec) patchValue[string] {
	raw, ok := in.get(key)
	if !ok {
		return patchValue[string]{}
	}
	if raw == nil {
		return patchValue[string]{set: true}
	}
	return patchValue[string]{set: true, value: val.str(in, key, spec)}
}

// uuidArrayOpt validates z.array(z.string().uuid()).max(n).optional().
func (val *v) uuidArrayOpt(in input, key string, max int) []string {
	raw, ok := in.m[key]
	if !ok {
		return nil
	}
	arr, isArr := raw.([]any)
	if !isArr {
		val.add([]any{key}, "invalid_type", "Invalid input: expected array, received "+zodType(raw))
		return nil
	}
	if len(arr) > max {
		val.add([]any{key}, "too_big", fmt.Sprintf("Too big: expected array to have <=%d items", max))
	}
	out := make([]string, 0, len(arr))
	for i, item := range arr {
		s, isStr := item.(string)
		if !isStr {
			val.add([]any{key, i}, "invalid_type", "Invalid input: expected string, received "+zodType(item))
			continue
		}
		if !zodUUID.MatchString(s) {
			val.add([]any{key, i}, "invalid_format", "Invalid UUID")
			continue
		}
		out = append(out, s)
	}
	return out
}

// uuidParam mirrors `z.string().uuid().parse(id)` on a route param (path []).
func uuidParam(id string) error {
	if zodUUID.MatchString(id) {
		return nil
	}
	return apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{}, Message: "Invalid UUID"})
}

// list mirrors the actions' list(): split on newline/comma, trim, drop empty.
func list(value string) []string {
	out := []string{}
	for _, part := range listSplit.Split(value, -1) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func validUTF8(s string) bool { return utf8.ValidString(s) }
