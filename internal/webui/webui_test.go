package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// The Go page list must be exactly the SPA route table, so a page added to
// web/src/routes is not served as a 404.
func TestPagesMatchWebRoutes(t *testing.T) {
	files, err := filepath.Glob("../../web/src/routes/*.tsx")
	if err != nil || len(files) == 0 {
		t.Fatalf("no route files: %v", err)
	}
	re := regexp.MustCompile(`path:\s*"([^"]+)"`)
	var web []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			web = append(web, m[1])
		}
	}
	slices.Sort(web)
	got := slices.Clone(Pages)
	slices.Sort(got)
	if !slices.Equal(web, got) {
		t.Fatalf("webui.Pages differs from web/src/routes:\n web: %v\n  go: %v", web, got)
	}
}

// Next answered a path no page.tsx matched with the not-found page and
// HTTP 404 (after the proxy's sign-in redirect for protected paths).
func TestUnknownPageIs404(t *testing.T) {
	h, err := New()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path   string
		cookie bool
		want   int
	}{
		{"/sign-in", false, 200},
		{"/invite/abc", false, 200},
		{"/sign-in/nope", false, 404},
		{"/no-such-page", true, 404},
		{"/engagements/abc", true, 200},
		{"/engagements/abc/extra", true, 404},
		{"/reports/abc/edit", true, 200},
		{"/.gitkeep", true, 404},
		{"/no-such-page", false, http.StatusTemporaryRedirect},
	}
	for _, c := range cases {
		for _, method := range []string{"GET", "HEAD"} {
			req := httptest.NewRequest(method, c.path, nil)
			if c.cookie {
				req.Header.Set("Cookie", "better-auth.session_token=x.y")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Errorf("%s %s = %d, want %d", method, c.path, rec.Code, c.want)
			}
			if c.want == 404 {
				if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
					t.Errorf("%s %s content-type %q", method, c.path, ct)
				}
				if (method == "HEAD") != (rec.Body.Len() == 0) {
					t.Errorf("%s %s body length %d", method, c.path, rec.Body.Len())
				}
			}
		}
	}
}

func TestSignInRedirectCleansProtocolRelativePath(t *testing.T) {
	h, err := New()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://dingodocs.test//evil.example/phish?x=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("status %d, want %d", rec.Code, http.StatusTemporaryRedirect)
	}
	if got := rec.Header().Get("Location"); got != "/sign-in?next=%2Fevil.example%2Fphish%3Fx%3D1" {
		t.Fatalf("Location = %q", got)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}

	req2 := httptest.NewRequest("GET", "http://dingodocs.test/\\evil.example/phish", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTemporaryRedirect || rec2.Header().Get("Location") != "/sign-in?next=%2Fevil.example%2Fphish" {
		t.Fatalf("backslash redirect = %d %q", rec2.Code, rec2.Header().Get("Location"))
	}
}
