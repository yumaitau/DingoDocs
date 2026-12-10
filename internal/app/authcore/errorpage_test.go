package authcore

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
)

// TestErrorPageMatchesBetterAuth compares GET /error (development) with
// the HTML rendered by the real better-auth 1.7.25 endpoint
// (testdata/error-page.json from testdata/gen-error-page.mjs).
func TestErrorPageMatchesBetterAuth(t *testing.T) {
	raw, err := os.ReadFile("testdata/error-page.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Path, ContentType, Body string
		Status                  int
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	e := &Engine{}
	for _, tc := range cases {
		r := httptest.NewRequest("GET", tc.Path, nil)
		c := &rc{e: e, r: r, ctx: r.Context(), query: r.URL.Query()}
		v, err := e.errorPage(c)
		if err != nil {
			t.Fatal(err)
		}
		res := v.(rawResponse)
		if res.status != tc.Status || res.header.Get("Content-Type") != tc.ContentType || string(res.body) != tc.Body {
			t.Errorf("%s: status %d content-type %q body equal=%v", tc.Path, res.status, res.header.Get("Content-Type"), string(res.body) == tc.Body)
		}
	}
	e.production = true
	r := httptest.NewRequest("GET", "/api/auth/error?error=bad%20code&error_description=a*b~c", nil)
	v, _ := e.errorPage(&rc{e: e, r: r, ctx: r.Context(), query: r.URL.Query()})
	if loc := v.(rawResponse).header.Get("Location"); loc != "/?error=UNKNOWN&error_description=a*b%7Ec" {
		t.Fatal("production redirect", loc)
	}
}
