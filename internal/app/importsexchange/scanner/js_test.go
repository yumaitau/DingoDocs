package scanner

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

func TestStringifyMatchesJavaScript(t *testing.T) {
	v, err := ParseJSON(`{"b":1.0,"a":[],"2":{},"1":[1e21,1e-7,0.1,-0," <&>\u0001"],"n":null}`)
	if err != nil {
		t.Fatal(err)
	}
	// node -p 'JSON.stringify(JSON.parse(src))'
	want := `{"1":[1e+21,1e-7,0.1,0," <&>\u0001"],"2":{},"b":1,"a":[],"n":null}`
	if got := Stringify(v); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	pretty := "{\n  \"x\": [\n    1,\n    {}\n  ],\n  \"y\": []\n}"
	p, _ := ParseJSON(`{"x":[1,{}],"y":[]}`)
	if got := StringifyIndent(p); got != pretty {
		t.Fatalf("got %q", got)
	}
	if _, err := ParseJSON(`{"a":1,}`); err == nil {
		t.Fatal("trailing comma must fail")
	}
	if Without := v.(*Obj).Without("b"); Without.Len() != 4 {
		t.Fatal(Without.Keys())
	}
}

// TestParseJSONMatchesV8 compares ParseJSON results and SyntaxError
// messages with Node (testdata/jsonparse.json from tools/jsonparse-golden.mjs).
func TestParseJSONMatchesV8(t *testing.T) {
	raw, err := os.ReadFile("testdata/jsonparse.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Source string  `json:"source"`
		Value  *string `json:"value"`
		Error  string  `json:"error"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	// Lone surrogates decode to U+FFFD: Go strings cannot hold them (an
	// existing, documented limitation of ParseJSON).
	loneSurrogate := map[string]bool{`"\uD83D"`: true, `"\uDE00x"`: true}
	for _, c := range cases {
		if loneSurrogate[c.Source] {
			continue
		}
		v, err := ParseJSON(c.Source)
		switch {
		case c.Error != "" && err == nil:
			t.Errorf("%q: parsed, want %q", c.Source, c.Error)
		case c.Error != "" && err.Error() != c.Error:
			t.Errorf("%q:\n got %q\nwant %q", c.Source, err.Error(), c.Error)
		case c.Error == "" && err != nil:
			t.Errorf("%q: %v", c.Source, err)
		case c.Error == "" && Stringify(v) != *c.Value:
			t.Errorf("%q: got %s want %s", c.Source, Stringify(v), *c.Value)
		}
	}
}

func TestRadixLiteralBoundsAndNilObjWithout(t *testing.T) {
	if got := stringToNumber("0x" + strings.Repeat("f", 500)); !math.IsInf(got, 1) {
		t.Fatalf("huge hex = %v, want +Inf", got)
	}
	if got := stringToNumber("0b" + strings.Repeat("1", 1500)); !math.IsInf(got, 1) {
		t.Fatalf("huge binary = %v, want +Inf", got)
	}
	if got := stringToNumber("0o" + strings.Repeat("7", 400)); !math.IsInf(got, 1) {
		t.Fatalf("huge octal = %v, want +Inf", got)
	}
	if got := stringToNumber("0b" + strings.Repeat("2", 1500)); !math.IsNaN(got) {
		t.Fatalf("invalid huge binary = %v, want NaN", got)
	}
	if got := stringToNumber("0o" + strings.Repeat("9", 400)); !math.IsNaN(got) {
		t.Fatalf("invalid huge octal = %v, want NaN", got)
	}
	if got := stringToNumber("0x" + strings.Repeat("0", 1000)); got != 0 {
		t.Fatalf("all-zero hex = %v, want 0", got)
	}
	var nilObj *Obj
	if out := nilObj.Without("x"); out == nil || out.Len() != 0 {
		t.Fatalf("nil Without = %v", out)
	}
	if got := coalesce(); got != undef {
		t.Fatalf("empty coalesce = %v, want undef", got)
	}
}
