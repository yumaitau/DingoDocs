package scanner

import "testing"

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
