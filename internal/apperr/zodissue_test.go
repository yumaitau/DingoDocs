package apperr

import (
	"encoding/json"
	"strings"
	"testing"
)

// Each want is JSON.stringify(schema.safeParse(input).error.issues[0]) from
// zod 4.6.7 (the version main pinned), captured with node. Go validators
// only set code, path and message; the rest must match zod.
func TestIssueMatchesZod4(t *testing.T) {
	cases := []struct {
		in   Issue
		want string
	}{
		{Issue{Code: "too_big", Path: []any{"a"}, Message: "Too big: expected string to have <=3 characters"},
			`{"origin":"string","code":"too_big","maximum":3,"inclusive":true,"path":["a"],"message":"Too big: expected string to have <=3 characters"}`},
		{Issue{Code: "too_small", Path: []any{"a"}, Message: "Too small: expected string to have >=2 characters"},
			`{"origin":"string","code":"too_small","minimum":2,"inclusive":true,"path":["a"],"message":"Too small: expected string to have >=2 characters"}`},
		{Issue{Code: "too_big", Path: []any{"pageSize"}, Message: "Too big: expected number to be <=100"},
			`{"origin":"number","code":"too_big","maximum":100,"inclusive":true,"path":["pageSize"],"message":"Too big: expected number to be <=100"}`},
		{Issue{Code: "too_small", Path: []any{}, Message: "Too small: expected number to be >0"},
			`{"origin":"number","code":"too_small","minimum":0,"inclusive":false,"path":[],"message":"Too small: expected number to be >0"}`},
		{Issue{Code: "too_small", Path: []any{"a"}, Message: "Too small: expected array to have >=1 items"},
			`{"origin":"array","code":"too_small","minimum":1,"inclusive":true,"path":["a"],"message":"Too small: expected array to have >=1 items"}`},
		{Issue{Code: "too_big", Path: []any{"a"}, Message: "Too big: expected int to be <=9007199254740991"},
			`{"code":"too_big","maximum":9007199254740991,"note":"Integers must be within the safe integer range.","origin":"int","inclusive":true,"path":["a"],"message":"Too big: expected int to be <=9007199254740991"}`},
		{Issue{Code: "too_small", Path: []any{}, Message: "Too small: expected int to be >=-9007199254740991"},
			`{"code":"too_small","minimum":-9007199254740991,"note":"Integers must be within the safe integer range.","origin":"int","inclusive":true,"path":[],"message":"Too small: expected int to be >=-9007199254740991"}`},
		{Issue{Code: "invalid_type", Path: []any{"a"}, Message: "Invalid input: expected int, received number"},
			`{"expected":"int","format":"safeint","code":"invalid_type","path":["a"],"message":"Invalid input: expected int, received number"}`},
		{Issue{Code: "invalid_type", Path: []any{"a"}, Message: "Invalid input: expected string, received undefined"},
			`{"expected":"string","code":"invalid_type","path":["a"],"message":"Invalid input: expected string, received undefined"}`},
		{Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected object, received null"},
			`{"expected":"object","code":"invalid_type","path":[],"message":"Invalid input: expected object, received null"}`},
		{Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected number, received NaN"},
			`{"expected":"number","code":"invalid_type","received":"NaN","path":[],"message":"Invalid input: expected number, received NaN"}`},
		{Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected number, received Infinity"},
			`{"expected":"number","code":"invalid_type","received":"Infinity","path":[],"message":"Invalid input: expected number, received Infinity"}`},
		{Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected number, received string"},
			`{"expected":"number","code":"invalid_type","path":[],"message":"Invalid input: expected number, received string"}`},
		{Issue{Code: "invalid_type", Path: []any{0}, Message: "Invalid input: expected File, received string"},
			`{"code":"invalid_type","expected":"File","path":[0],"message":"Invalid input: expected File, received string"}`},
		{Issue{Code: "invalid_value", Path: []any{"a"}, Message: `Invalid option: expected one of "x"|"y"`},
			`{"code":"invalid_value","values":["x","y"],"path":["a"],"message":"Invalid option: expected one of \"x\"|\"y\""}`},
		{Issue{Code: "invalid_value", Path: []any{"a"}, Message: "Invalid input: expected true"},
			`{"code":"invalid_value","values":[true],"path":["a"],"message":"Invalid input: expected true"}`},
		{Issue{Code: "invalid_value", Path: []any{}, Message: `Invalid input: expected "confirm"`},
			`{"code":"invalid_value","values":["confirm"],"path":[],"message":"Invalid input: expected \"confirm\""}`},
		{Issue{Code: "unrecognized_keys", Path: []any{}, Message: `Unrecognized keys: "foo", "bar"`},
			`{"code":"unrecognized_keys","keys":["foo","bar"],"path":[],"message":"Unrecognized keys: \"foo\", \"bar\""}`},
		{Issue{Code: "unrecognized_keys", Path: []any{}, Message: `Unrecognized key: "foo"`},
			`{"code":"unrecognized_keys","keys":["foo"],"path":[],"message":"Unrecognized key: \"foo\""}`},
		{Issue{Code: "invalid_format", Path: []any{"a"}, Message: "Invalid UUID"},
			`{"origin":"string","code":"invalid_format","format":"uuid","pattern":"/^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/","path":["a"],"message":"Invalid UUID"}`},
		{Issue{Code: "invalid_format", Path: []any{"a"}, Message: "Invalid ISO date"},
			`{"origin":"string","code":"invalid_format","format":"date","pattern":"/^(?:(?:\\d\\d[2468][048]|\\d\\d[13579][26]|\\d\\d0[48]|[02468][048]00|[13579][26]00)-02-29|\\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\\d|30)|(?:02)-(?:0[1-9]|1\\d|2[0-8])))$/","path":["a"],"message":"Invalid ISO date"}`},
		{Issue{Code: "invalid_format", Path: []any{"a"}, Message: "Invalid ISO datetime"},
			`{"origin":"string","code":"invalid_format","format":"datetime","pattern":"/^(?:(?:\\d\\d[2468][048]|\\d\\d[13579][26]|\\d\\d0[48]|[02468][048]00|[13579][26]00)-02-29|\\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\\d|30)|(?:02)-(?:0[1-9]|1\\d|2[0-8])))T(?:(?:[01]\\d|2[0-3]):[0-5]\\d:[0-5]\\d(?:\\.\\d+)?(?:Z))$/","path":["a"],"message":"Invalid ISO datetime"}`},
		{Issue{Code: "invalid_format", Path: []any{"a"}, Message: "Invalid email address"},
			`{"origin":"string","code":"invalid_format","format":"email","pattern":"/^(?:[A-Za-z0-9_'+\\-]+\\.)*[A-Za-z0-9_'+\\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\\-]*\\.)+[A-Za-z]{2,}$/","path":["a"],"message":"Invalid email address"}`},
		{Issue{Code: "invalid_format", Path: []any{"a"}, Message: "Invalid URL"},
			`{"code":"invalid_format","format":"url","path":["a"],"message":"Invalid URL"}`},
		{Issue{Code: "invalid_format", Path: []any{}, Message: "Invalid string: must match pattern /^[a-z]+$/"},
			`{"origin":"string","code":"invalid_format","format":"regex","pattern":"/^[a-z]+$/","path":[],"message":"Invalid string: must match pattern /^[a-z]+$/"}`},
		{Issue{Code: "too_small", Origin: "array", Minimum: Int(1), Inclusive: Bool(true), Path: []any{}, Message: "At least one file is required"},
			`{"origin":"array","code":"too_small","minimum":1,"inclusive":true,"path":[],"message":"At least one file is required"}`},
		{Issue{Code: "custom", Path: []any{}, Message: "Provide a notification id or all"},
			`{"code":"custom","path":[],"message":"Provide a notification id or all"}`},
	}
	for _, c := range cases {
		raw, err := json.Marshal(c.in)
		if err != nil {
			t.Fatal(err)
		}
		// encoding/json writes <, >, & as \u003c etc. (same value once
		// decoded); JSON.stringify does not. Compare the unescaped text.
		got := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(raw))
		if got != c.want {
			t.Errorf("%s\n got: %s\nwant: %s", c.in.Message, got, c.want)
		}
	}
}
