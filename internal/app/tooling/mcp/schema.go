package mcp

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/app/tooling/jsonv"
)

// This file ports the subset of zod 4.6 that src/mcp/tools.ts uses: parsing
// (strip unknown keys, trim, defaults, shape-ordered output), the issue
// messages agents see, and z.toJSONSchema output (HTTP MCP) plus the MCP
// SDK's draft-07 "input" variant (stdio MCP). tools_test.go checks the
// generated schemas against JSON captured from the TS implementation.

type kind int

const (
	kindString kind = iota
	kindEnum
	kindBool
	kindInt
	kindArray
	kindObject
)

type checkKind int

const (
	checkTrim checkKind = iota
	checkMin
	checkMax
	checkUUID
	checkURL
	checkDate
	checkDateTime
	checkRegex
)

type check struct {
	kind    checkKind
	n       int
	re      *regexp.Regexp
	source  string // JS regex source for messages / JSON Schema
	pattern string // JSON Schema pattern for formats (uuid, date, datetime)
}

// Schema is one zod schema node.
type Schema struct {
	kind        kind
	checks      []check // strings and integers, in declaration order
	enum        []string
	minItems    *int
	maxItems    *int
	items       *Schema
	fields      []Field
	optional    bool
	nullable    bool
	hasDefault  bool
	defaultVal  string
	description string
}

// Field is one object property, in shape order.
type Field struct {
	Name   string
	Schema *Schema
}

// Regex sources copied from zod/v4/core/regexes.js.
const (
	uuidSource     = `^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`
	dateBody       = `(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))`
	dateSource     = `^` + dateBody + `$`
	dateTimeSource = `^` + dateBody + `T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z))$`
)

var (
	uuidRe     = regexp.MustCompile(uuidSource)
	dateRe     = regexp.MustCompile(dateSource)
	dateTimeRe = regexp.MustCompile(dateTimeSource)
)

// Str is z.string().
func Str() *Schema { return &Schema{kind: kindString} }

// Enum is z.enum(values).
func Enum(values ...string) *Schema { return &Schema{kind: kindEnum, enum: values} }

// Bool is z.boolean().
func Bool() *Schema { return &Schema{kind: kindBool} }

// Int is z.number().int().
func Int() *Schema { return &Schema{kind: kindInt} }

// Arr is z.array(item).
func Arr(item *Schema) *Schema { return &Schema{kind: kindArray, items: item} }

// Obj is z.object(shape).
func Obj(fields ...Field) *Schema { return &Schema{kind: kindObject, fields: fields} }

// F builds a Field.
func F(name string, s *Schema) Field { return Field{Name: name, Schema: s} }

func (s *Schema) add(c check) *Schema { s.checks = append(s.checks, c); return s }

// Trim is .trim().
func (s *Schema) Trim() *Schema { return s.add(check{kind: checkTrim}) }

// Min is .min(n) (string length, integer value, or array items).
func (s *Schema) Min(n int) *Schema {
	if s.kind == kindArray {
		s.minItems = &n
		return s
	}
	return s.add(check{kind: checkMin, n: n})
}

// Max is .max(n) (string length, integer value, or array items).
func (s *Schema) Max(n int) *Schema {
	if s.kind == kindArray {
		s.maxItems = &n
		return s
	}
	return s.add(check{kind: checkMax, n: n})
}

// UUID is .uuid().
func (s *Schema) UUID() *Schema { return s.add(check{kind: checkUUID, pattern: uuidSource}) }

// URL is .url().
func (s *Schema) URL() *Schema { return s.add(check{kind: checkURL}) }

// Date is .date().
func (s *Schema) Date() *Schema { return s.add(check{kind: checkDate, pattern: dateSource}) }

// DateTime is .datetime().
func (s *Schema) DateTime() *Schema {
	return s.add(check{kind: checkDateTime, pattern: dateTimeSource})
}

// Regex is .regex(/source/); source must be valid for both JS and RE2.
func (s *Schema) Regex(source string) *Schema {
	return s.add(check{kind: checkRegex, re: regexp.MustCompile(source), source: source})
}

// Opt is .optional().
func (s *Schema) Opt() *Schema { s.optional = true; return s }

// Nullable is .nullable().
func (s *Schema) Nullable() *Schema { s.nullable = true; return s }

// Default is .default(v) for string/enum schemas.
func (s *Schema) Default(v string) *Schema { s.hasDefault = true; s.defaultVal = v; return s }

// Describe is .describe(text).
func (s *Schema) Describe(text string) *Schema { s.description = text; return s }

// Omit mirrors .omit({names}) on an object schema (copy).
func (s *Schema) Omit(names ...string) *Schema {
	out := &Schema{kind: kindObject}
	for _, f := range s.fields {
		skip := false
		for _, n := range names {
			if f.Name == n {
				skip = true
			}
		}
		if !skip {
			out.fields = append(out.fields, f)
		}
	}
	return out
}

// Partial mirrors .partial(): every field optional (copy).
func (s *Schema) Partial() *Schema {
	out := &Schema{kind: kindObject}
	for _, f := range s.fields {
		c := *f.Schema
		c.optional = true
		out.fields = append(out.fields, Field{Name: f.Name, Schema: &c})
	}
	return out
}

// Extend mirrors .extend({...}) (copy).
func (s *Schema) Extend(fields ...Field) *Schema {
	out := &Schema{kind: kindObject, fields: append([]Field{}, s.fields...)}
	for _, f := range fields {
		replaced := false
		for i := range out.fields {
			if out.fields[i].Name == f.Name {
				out.fields[i] = f
				replaced = true
			}
		}
		if !replaced {
			out.fields = append(out.fields, f)
		}
	}
	return out
}

// Issue is one zod issue.
type Issue struct {
	Code     string
	Path     []any
	Message  string
	Expected string // invalid_type only
}

// DotPath mirrors the MCP SDK getDotPath (zod-compat.js).
func DotPath(path []any) string {
	if len(path) == 0 {
		return "object root"
	}
	var b strings.Builder
	for i, seg := range path {
		switch v := seg.(type) {
		case int:
			if i == 0 {
				b.WriteString(strconv.Itoa(v))
			} else {
				fmt.Fprintf(&b, "[%d]", v)
			}
		default:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(fmt.Sprint(v))
		}
	}
	return b.String()
}

// Parse mirrors schema.safeParse(value): the parsed output (shape-ordered
// *jsonv.Object for objects) or the issues.
func (s *Schema) Parse(value any) (any, []Issue) {
	var issues []Issue
	out := s.parse(value, true, nil, &issues)
	if len(issues) > 0 {
		return nil, issues
	}
	return out, nil
}

func clonePath(path []any, seg any) []any {
	out := make([]any, len(path), len(path)+1)
	copy(out, path)
	return append(out, seg)
}

func typeIssue(expected string, value any, present bool, path []any) Issue {
	return Issue{
		Code:     "invalid_type",
		Path:     path,
		Expected: expected,
		Message:  fmt.Sprintf("Invalid input: expected %s, received %s", expected, jsonv.TypeName(value, present)),
	}
}

func (s *Schema) parse(value any, present bool, path []any, issues *[]Issue) any {
	if !present || value == jsonv.Undefined {
		if s.hasDefault {
			return s.defaultVal
		}
		if s.optional {
			return jsonv.Undefined
		}
		present = false
	}
	if present && value == nil && s.nullable {
		return nil
	}
	switch s.kind {
	case kindString:
		str, ok := value.(string)
		if !ok || !present {
			*issues = append(*issues, typeIssue("string", value, present, path))
			return nil
		}
		return s.parseString(str, path, issues)
	case kindEnum:
		str, ok := value.(string)
		if !ok || !present || !contains(s.enum, str) {
			quoted := make([]string, len(s.enum))
			for i, v := range s.enum {
				quoted[i] = jsonv.QuoteString(v)
			}
			*issues = append(*issues, Issue{Code: "invalid_value", Path: path, Message: "Invalid option: expected one of " + strings.Join(quoted, "|")})
			return nil
		}
		return str
	case kindBool:
		b, ok := value.(bool)
		if !ok || !present {
			*issues = append(*issues, typeIssue("boolean", value, present, path))
			return nil
		}
		return b
	case kindInt:
		if !present {
			*issues = append(*issues, typeIssue("number", value, false, path))
			return nil
		}
		n, isNum, isInt := parseIntValue(value)
		if !isNum {
			*issues = append(*issues, typeIssue("number", value, present, path))
			return nil
		}
		if !isInt {
			*issues = append(*issues, Issue{Code: "invalid_type", Path: path, Expected: "int", Message: "Invalid input: expected int, received number"})
			return nil
		}
		for _, c := range s.checks {
			switch c.kind {
			case checkMin:
				if n < int64(c.n) {
					*issues = append(*issues, Issue{Code: "too_small", Path: path, Message: fmt.Sprintf("Too small: expected number to be >=%d", c.n)})
				}
			case checkMax:
				if n > int64(c.n) {
					*issues = append(*issues, Issue{Code: "too_big", Path: path, Message: fmt.Sprintf("Too big: expected number to be <=%d", c.n)})
				}
			}
		}
		return json.Number(strconv.FormatInt(n, 10))
	case kindArray:
		arr, ok := value.([]any)
		if !ok || !present {
			*issues = append(*issues, typeIssue("array", value, present, path))
			return nil
		}
		// zod capSize: an oversized array fails its size check before any
		// element is parsed.
		if s.maxItems != nil && len(arr) > *s.maxItems {
			*issues = append(*issues, Issue{Code: "too_big", Path: path, Message: fmt.Sprintf("Too big: expected array to have <=%d items", *s.maxItems)})
			return nil
		}
		out := make([]any, len(arr))
		for i, item := range arr {
			out[i] = s.items.parse(item, true, clonePath(path, i), issues)
		}
		if s.minItems != nil && len(arr) < *s.minItems {
			*issues = append(*issues, Issue{Code: "too_small", Path: path, Message: fmt.Sprintf("Too small: expected array to have >=%d items", *s.minItems)})
		}
		return out
	case kindObject:
		obj, ok := value.(*jsonv.Object)
		if !ok || !present {
			*issues = append(*issues, typeIssue("object", value, present, path))
			return nil
		}
		out := &jsonv.Object{}
		for _, f := range s.fields {
			v, has := obj.Get(f.Name)
			parsed := f.Schema.parse(v, has, clonePath(path, f.Name), issues)
			if parsed == jsonv.Undefined {
				continue
			}
			out.Set(f.Name, parsed)
		}
		return out
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

const maxSafeInt = int64(1<<53 - 1)

func parseIntValue(v any) (n int64, isNum, isInt bool) {
	switch t := v.(type) {
	case int:
		return safeInt64(int64(t))
	case int64:
		return safeInt64(t)
	case json.Number:
		if i, err := strconv.ParseInt(string(t), 10, 64); err == nil {
			return safeInt64(i)
		}
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return 0, true, false
		}
		return floatToInt(f)
	case float64:
		return floatToInt(t)
	default:
		return 0, false, false
	}
}

func safeInt64(n int64) (int64, bool, bool) {
	if n < -maxSafeInt || n > maxSafeInt {
		return 0, true, false
	}
	return n, true, true
}

func floatToInt(f float64) (int64, bool, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, true, false
	}
	if f < -float64(maxSafeInt) || f > float64(maxSafeInt) {
		return 0, true, false
	}
	return int64(f), true, true
}

func (s *Schema) parseString(str string, path []any, issues *[]Issue) any {
	for _, c := range s.checks {
		switch c.kind {
		case checkTrim:
			str = jsonv.Trim(str)
		case checkMin:
			if utf8.RuneCountInString(str) < c.n {
				*issues = append(*issues, Issue{Code: "too_small", Path: path, Message: fmt.Sprintf("Too small: expected string to have >=%d characters", c.n)})
			}
		case checkMax:
			if utf8.RuneCountInString(str) > c.n {
				*issues = append(*issues, Issue{Code: "too_big", Path: path, Message: fmt.Sprintf("Too big: expected string to have <=%d characters", c.n)})
			}
		case checkUUID:
			if !uuidRe.MatchString(str) {
				*issues = append(*issues, Issue{Code: "invalid_format", Path: path, Message: "Invalid UUID"})
			}
		case checkDate:
			if !dateRe.MatchString(str) {
				*issues = append(*issues, Issue{Code: "invalid_format", Path: path, Message: "Invalid ISO date"})
			}
		case checkDateTime:
			if !dateTimeRe.MatchString(str) {
				*issues = append(*issues, Issue{Code: "invalid_format", Path: path, Message: "Invalid ISO datetime"})
			}
		case checkRegex:
			if !c.re.MatchString(str) {
				*issues = append(*issues, Issue{Code: "invalid_format", Path: path, Message: "Invalid string: must match pattern /" + c.source + "/"})
			}
		case checkURL:
			trimmed := jsonv.Trim(str)
			if !CanParseURL(trimmed) {
				*issues = append(*issues, Issue{Code: "invalid_format", Path: path, Message: "Invalid URL"})
			} else {
				str = stripTabAndNewline(trimmed)
			}
		}
	}
	return str
}

func stripTabAndNewline(s string) string {
	return strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
}

// JSONSchemaMode selects the converter being mirrored.
type JSONSchemaMode int

const (
	// SchemaHTTP is z.toJSONSchema(schema) minus $schema (protocol.ts):
	// output io (defaults are required), additionalProperties false.
	SchemaHTTP JSONSchemaMode = iota
	// SchemaStdio is the MCP SDK's toJsonSchemaCompat(draft-07,
	// pipeStrategy input): $schema first, no additionalProperties,
	// defaults optional.
	SchemaStdio
)

// JSONSchema renders the schema like the TS converters.
func (s *Schema) JSONSchema(mode JSONSchemaMode) *jsonv.Object {
	out := s.jsonSchema(mode)
	if mode == SchemaStdio {
		root := jsonv.NewObject("$schema", "http://json-schema.org/draft-07/schema#")
		root.Members = append(root.Members, out.Members...)
		return root
	}
	return out
}

func (s *Schema) jsonSchema(mode JSONSchemaMode) *jsonv.Object {
	inner := &jsonv.Object{}
	if s.description != "" {
		inner.Set("description", s.description)
	}
	if s.hasDefault {
		inner.Set("default", s.defaultVal)
	}
	switch s.kind {
	case kindString:
		inner.Set("type", "string")
		var minLen, maxLen *int
		format, pattern := "", ""
		var patterns []string
		for _, c := range s.checks {
			switch c.kind {
			case checkMin:
				n := c.n
				if minLen == nil || n > *minLen {
					minLen = &n
				}
			case checkMax:
				n := c.n
				if maxLen == nil || n < *maxLen {
					maxLen = &n
				}
			case checkUUID:
				format, pattern = "uuid", c.pattern
			case checkURL:
				format = "uri"
			case checkDate:
				format, pattern = "date", c.pattern
			case checkDateTime:
				format, pattern = "date-time", c.pattern
			case checkRegex:
				patterns = append(patterns, c.source)
			}
		}
		if pattern != "" {
			patterns = append([]string{pattern}, patterns...)
		}
		if minLen != nil {
			inner.Set("minLength", *minLen)
		}
		if maxLen != nil {
			inner.Set("maxLength", *maxLen)
		}
		if format != "" {
			inner.Set("format", format)
		}
		if len(patterns) == 1 {
			inner.Set("pattern", patterns[0])
		}
	case kindEnum:
		inner.Set("type", "string")
		vals := make([]any, len(s.enum))
		for i, v := range s.enum {
			vals[i] = v
		}
		inner.Set("enum", vals)
	case kindBool:
		inner.Set("type", "boolean")
	case kindInt:
		inner.Set("type", "integer")
		var minVal, maxVal *int
		for _, c := range s.checks {
			switch c.kind {
			case checkMin:
				n := c.n
				if minVal == nil || n > *minVal {
					minVal = &n
				}
			case checkMax:
				n := c.n
				if maxVal == nil || n < *maxVal {
					maxVal = &n
				}
			}
		}
		if minVal != nil {
			inner.Set("minimum", *minVal)
		}
		if maxVal != nil {
			inner.Set("maximum", *maxVal)
		}
	case kindArray:
		if s.minItems != nil {
			inner.Set("minItems", *s.minItems)
		}
		if s.maxItems != nil {
			inner.Set("maxItems", *s.maxItems)
		}
		inner.Set("type", "array")
		inner.Set("items", s.items.jsonSchema(mode))
	case kindObject:
		inner.Set("type", "object")
		props := &jsonv.Object{}
		var required []any
		for _, f := range s.fields {
			props.Set(f.Name, f.Schema.jsonSchema(mode))
			optional := f.Schema.optional || (f.Schema.hasDefault && mode == SchemaStdio)
			if !optional {
				required = append(required, f.Name)
			}
		}
		inner.Set("properties", props)
		if len(required) > 0 {
			inner.Set("required", required)
		}
		if mode == SchemaHTTP {
			inner.Set("additionalProperties", false)
		}
	}
	if s.nullable {
		return jsonv.NewObject("anyOf", []any{inner, jsonv.NewObject("type", "null")})
	}
	return inner
}

// zodIssuesJSON mirrors ZodError.message (JSON.stringify(issues, null, 2))
// for invalid_type issues, which is what the MCP SDK returns as a -32603
// message when request params fail its schema.
func zodIssuesJSON(issues []Issue) string {
	arr := make([]any, len(issues))
	for i, is := range issues {
		path := make([]any, len(is.Path))
		for j, p := range is.Path {
			if n, ok := p.(int); ok {
				path[j] = json.Number(strconv.Itoa(n))
			} else {
				path[j] = p
			}
		}
		arr[i] = jsonv.NewObject("expected", is.Expected, "code", is.Code, "path", path, "message", is.Message)
	}
	return jsonv.Stringify(arr, "  ")
}
