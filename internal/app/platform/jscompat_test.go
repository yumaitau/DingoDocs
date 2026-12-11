package platform

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"dingodocs/internal/apperr"
)

// Expected values below were produced by Node 26.13 (V8, ICU, WHATWG URL,
// zod 4.6.7); see the parity notes in docs/rewrite/parity/platform.md.

func TestFormEncodeMatchesURLSearchParams(t *testing.T) {
	// new URLSearchParams({q: v}).toString().slice(2)
	for in, want := range map[string]string{
		"a*b~c":     "a*b%7Ec",
		"x y+z":     "x+y%2Bz",
		"é/?&=":     "%C3%A9%2F%3F%26%3D",
		"!'()":      "%21%27%28%29",
		"AZaz09-._": "AZaz09-._",
		"😀":         "%F0%9F%98%80",
	} {
		if got := formEncode(in); got != want {
			t.Errorf("formEncode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := AuditCSVHref(AuditListFilters{Q: "a*b~c", Action: "x y"}); got != "/api/exports/audit?q=a*b%7Ec&action=x+y&format=csv" {
		t.Fatal(got)
	}
}

func TestIsEmailMatchesZod(t *testing.T) {
	// z.string().email().safeParse(v).success
	for in, want := range map[string]bool{
		"a@b.co":             true,
		"jürgen@example.com": false,
		"a.b@c.d":            false,
		"a..b@c.com":         false,
		"a@b":                false,
		"a@-b.com":           false,
		"A_B+c@ex-ample.COM": true,
		"a@b.c1":             false,
		"x@y.io ":            false,
		`"q"@a.com`:          false,
	} {
		if got := isEmail(in); got != want {
			t.Errorf("isEmail(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParseWHATWGURLMatchesNode(t *testing.T) {
	// new URL(v) -> {protocol, host} or a TypeError (nil). IDNA and IPv4
	// shorthand normalisation are documented gaps and not listed here.
	type res struct{ protocol, host string }
	cases := map[string]*res{
		"https:host":                {"https:", "host"},
		"HTTPS:host":                {"https:", "host"},
		"https:/host/x":             {"https:", "host"},
		`https:\\host\path`:         {"https:", "host"},
		"https://a.com/b c":         {"https:", "a.com"},
		" https://a.com ":           {"https:", "a.com"},
		"mailto:x":                  {"mailto:", ""},
		"foo:bar":                   {"foo:", ""},
		"https://":                  nil,
		"http://[::1]:80":           {"http:", "[::1]"},
		"https://ex ample.com":      nil,
		"https://a.com:99999":       nil,
		"//a.com":                   nil,
		"https://%zz.com":           nil,
		"https://a.com/%zz":         {"https:", "a.com"},
		"https://A.COM:443/x":       {"https:", "a.com"},
		"http://a.com:80":           {"http:", "a.com"},
		"https://a.com:8443":        {"https:", "a.com:8443"},
		"\thttps://a\n.com":         {"https:", "a.com"},
		"https://user:pw@a.com":     {"https:", "a.com"},
		"https://a.com?x":           {"https:", "a.com"},
		"https://a.com#f":           {"https:", "a.com"},
		"ftp://x":                   {"ftp:", "x"},
		"file:///etc":               {"file:", ""},
		"https://a_b.com":           {"https:", "a_b.com"},
		"https://a<b.com":           nil,
		"1http://a":                 nil,
		"https://a..com":            {"https:", "a..com"},
		"https://1.2.3.4":           {"https:", "1.2.3.4"},
		"https://[zz]":              nil,
		"https://a.com:":            {"https:", "a.com"},
		"https:////a.com":           {"https:", "a.com"},
		"http://a.com:0080":         {"http:", "a.com"},
		"https://-a.com":            {"https:", "-a.com"},
		"https://xn--bcher-kva.com": {"https:", "xn--bcher-kva.com"},
	}
	for in, want := range cases {
		got, ok := parseWHATWGURL(in)
		switch {
		case want == nil && ok:
			t.Errorf("parseWHATWGURL(%q) = %+v, want failure", in, got)
		case want != nil && !ok:
			t.Errorf("parseWHATWGURL(%q) failed, want %+v", in, *want)
		case want != nil && (got.Protocol != want.protocol || got.Host != want.host):
			t.Errorf("parseWHATWGURL(%q) = %+v, want %+v", in, got, *want)
		}
	}
	// z.string().url() on the same inputs (zod trims first).
	if !isURL("https:host") || !isURL("mailto:x") || isURL("https://") || isURL("http://a b.com") {
		t.Fatal("isURL disagrees with zod")
	}
}

func TestLocaleCompareMatchesICU(t *testing.T) {
	// [...names].sort((a, b) => a.localeCompare(b)) in Node 26 (en-US).
	names := []string{"Zeta", "alpha", "Älpha", "beta", "Beta", "b-eta", "beta2", "beta10", "_under", "(paren)", "éclair", "eclair", "Eclair", "CWE-79", "CWE-200", "cwe-89"}
	want := []string{"_under", "(paren)", "alpha", "Älpha", "b-eta", "beta", "Beta", "beta10", "beta2", "CWE-200", "CWE-79", "cwe-89", "eclair", "Eclair", "éclair", "Zeta"}
	compare := newLocaleCompare()
	sort.SliceStable(names, func(i, j int) bool { return compare(names[i], names[j]) < 0 })
	if strings.Join(names, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", names)
	}
}

func TestSliceUTF16AndSearchLength(t *testing.T) {
	if got := sliceUTF16("ab😀c", 3); got != "ab" {
		t.Fatal(got) // JS keeps a lone high surrogate; Go drops the split pair
	}
	if got := sliceUTF16("ab😀c", 4); got != "ab😀" {
		t.Fatal(got)
	}
	// A single astral character is two UTF-16 units: searched in TS.
	if utf16Len("😀") != 2 {
		t.Fatal(utf16Len("😀"))
	}
}

func TestZodTypeNameMessages(t *testing.T) {
	// zod: z.string().uuid().optional() on {"id": v}
	for raw, want := range map[string]string{"null": "null", "5": "number", "true": "boolean", "{}": "object", "[]": "array", `"x"`: "string"} {
		if got := zodTypeName(json.RawMessage(raw)); got != want {
			t.Errorf("%s: %s", raw, got)
		}
	}
	_, err := parseMarkBody(map[string]json.RawMessage{"id": json.RawMessage("null")})
	if err == nil || !strings.Contains(validationMessage(err), "Invalid input: expected string, received null") {
		t.Fatal(err)
	}
}

func validationMessage(err error) string {
	e, ok := apperr.As(err)
	if !ok {
		return err.Error()
	}
	b, _ := json.Marshal(e.Details)
	return string(b)
}

func TestJSONParseErrorMatchesV8(t *testing.T) {
	// try { JSON.parse(t) } catch (e) { e.message }
	for in, want := range map[string]string{
		"":      "Unexpected end of JSON input",
		" ":     "Unexpected end of JSON input",
		"hello": `Unexpected token 'h', "hello" is not valid JSON`,
		"<!DOCTYPE html><html><head><title>x</title></head></html>": `Unexpected token '<', "<!DOCTYPE "... is not valid JSON`,
		" <html>":                      `Unexpected token '<', " <html>" is not valid JSON`,
		"OK":                           `Unexpected token 'O', "OK" is not valid JSON`,
		"nul":                          "Unexpected end of JSON input",
		"tru":                          "Unexpected end of JSON input",
		`{"displayName":"A"} trailing`: "Unexpected non-whitespace character after JSON at position 20 (line 1 column 21)",
		"123abc":                       "Unexpected non-whitespace character after JSON at position 3 (line 1 column 4)",
		"xxxxxxxxxxxxxxxxxxxx":         `Unexpected token 'x', "xxxxxxxxxxxxxxxxxxxx" is not valid JSON`,
		"[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,x]": `Unexpected token 'x', ...",16,17,18,x]" is not valid JSON`,
		`{"a":1}`: "",
	} {
		got := ""
		if err := jsonParseError([]byte(in)); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("jsonParseError(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAssertCertificateAcceptsNegativeSerialLikeNode(t *testing.T) {
	pemBytes, err := os.ReadFile("testdata/negative-serial.pem")
	if err != nil {
		t.Fatal(err)
	}
	// Node: new X509Certificate(pem).serialNumber === "-3039".
	if err := assertCertificate(string(pemBytes)); err != nil {
		t.Fatal(err)
	}
	if err := assertCertificate("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"); err == nil {
		t.Fatal("garbage accepted")
	}
}

// tzdataSkew lists zones whose UTC offsets differ between the Go toolchain's
// tz database (2026c in Go 1.27.4) and Node 26.13's ICU (tz 2026e). These are
// rule changes, not formatting differences; they disappear when both sides
// ship the same tzdata release.
var tzdataSkew = map[string]string{
	// Observed: Node (tz 2026e) is GMT-5 from Nov 2026; Go's 2026c keeps -4.
	"America/Havana": "Cuba DST rules differ between tz 2026c (Go) and 2026e (Node ICU)",
}

// TestFormatDateTimeMatchesNodeFixture checks FormatDateTime and the
// supported-zone list against Node's Intl for every zone at five instants
// (testdata/format-date-time.json, regenerated by gen-time-zone-fixture.mjs).
func TestFormatDateTimeMatchesNodeFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/format-date-time.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Instants []string            `json:"instants"`
		Cases    map[string][]string `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != len(ListSupportedTimeZones()) {
		t.Fatalf("zone list drift: node %d, go %d", len(fixture.Cases), len(ListSupportedTimeZones()))
	}
	checked := 0
	for _, zone := range ListSupportedTimeZones() {
		want, ok := fixture.Cases[zone]
		if !ok {
			t.Fatalf("%s is not supported by node", zone)
		}
		for i, instant := range fixture.Instants {
			at := mustTime(t, instant)
			if got := FormatDateTime(&at, zone); got != want[i] {
				if reason, ok := tzdataSkew[zone]; ok {
					t.Logf("%s @ %s: got %q, node %q (known tz data skew: %s)", zone, instant, got, want[i], reason)
					continue
				}
				t.Errorf("%s @ %s: got %q, node %q", zone, instant, got, want[i])
			}
			checked++
		}
	}
	if checked < 2000 {
		t.Fatal(checked)
	}
}
