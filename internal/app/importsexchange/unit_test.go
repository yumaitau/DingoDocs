package importsexchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/storage"
)

// attemptRunID must match uuid.v5(JSON.stringify([...]), attemptId) from the
// TS service, so retries keep resolving to runs staged by the Node app.
// Expected values from `node -e` with the uuid package in node_modules.
func TestAttemptRunIDMatchesUUIDv5(t *testing.T) {
	ns := "6f1c2a52-58a4-4c39-9a1f-6f8d1f4b2c11"
	got, err := attemptRunID(authz.Actor{OrganisationID: "0197f30f-122c-7000-8000-000000000002", UserID: "u1"}, "e1", "preview", ns)
	if err != nil || got != "2fda64e6-d180-5d96-86c1-ef182c03b72a" {
		t.Fatal(got, err)
	}
	got, _ = attemptRunID(authz.Actor{OrganisationID: "o", UserID: "u", ServiceAccountID: "sa"}, "e", "ingest", ns)
	if got != "6d0be4b8-a0ca-53bb-90a5-4668afc139cd" {
		t.Fatal(got)
	}
}

func TestToFixed1MatchesJavaScript(t *testing.T) {
	// (x).toFixed(1) in Node.
	for in, want := range map[float64]string{0: "0.0", 7.25: "7.3", 7.35: "7.3", 9.8: "9.8", 10: "10.0", 0.05: "0.1", 0.04: "0.0", 5.55: "5.5", -0.1: "-0.1", -7.25: "-7.3"} {
		if got := toFixed1(in); got != want {
			t.Errorf("toFixed1(%v) = %s, want %s", in, got, want)
		}
	}
	if got := toFixed1(math.NaN()); got != "NaN" {
		t.Fatalf("toFixed1(NaN) = %q", got)
	}
	if got := toFixed1(math.Inf(1)); got != "Infinity" {
		t.Fatalf("toFixed1(+Inf) = %q", got)
	}
	if got := toFixed1(math.Inf(-1)); got != "-Infinity" {
		t.Fatalf("toFixed1(-Inf) = %q", got)
	}
}

func TestDueAtFromSlaBoundsOverflowAndLocalStorageExistsRejectsDirs(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	if got := dueAtFromSla("high", "c1", []slaPolicy{{severity: "high", days: 999_999}}, now); got != nil {
		t.Fatalf("overflowing SLA days must return nil, got %v", *got)
	}
	if got := dueAtFromSla("high", "c1", []slaPolicy{{severity: "high", days: 30}}, now); got == nil || !got.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("expected +30d, got %v", got)
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "org", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	store := &localStorage{root: root}
	exists, err := store.Exists(context.Background(), "org/sub")
	if err != nil || exists {
		t.Fatalf("directory key must not report Exists=true: exists=%v err=%v", exists, err)
	}
}

type countingReader struct {
	remaining int
	read      int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > c.remaining {
		n = c.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	c.remaining -= n
	c.read += n
	return n, nil
}

func TestLocalStorageRejectsSymlinksAndCapsOversizedUploads(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	store := &localStorage{root: root}
	ctx := context.Background()

	if _, err := store.Get(ctx, "escape/secret.txt"); err == nil {
		t.Fatal("Get through symlinked directory must fail")
	}
	if _, err := store.Put(ctx, storage.PutInput{
		Key:          "escape/injected.txt",
		Body:         bytes.NewReader([]byte("x")),
		MediaType:    "text/plain",
		ExpectedSize: 1,
	}); err == nil {
		t.Fatal("Put through symlinked directory must fail")
	}
	if err := store.Delete(ctx, "escape/secret.txt"); err == nil {
		t.Fatal("Delete through symlinked directory must fail")
	}
	if exists, err := store.Exists(ctx, "escape/secret.txt"); err != nil || exists {
		t.Fatalf("Exists through symlink = (%v, %v), want (false, nil)", exists, err)
	}

	r := &countingReader{remaining: 1 << 20}
	if _, err := store.Put(ctx, storage.PutInput{
		Key:          "org/oversized.txt",
		Body:         r,
		MediaType:    "text/plain",
		ExpectedSize: 16,
	}); err == nil {
		t.Fatal("oversized stream must fail")
	}
	if r.read > 64 {
		t.Fatalf("oversized stream read %d bytes, expected bounded read", r.read)
	}
}

func TestSafeUploadFilenameAndMediaType(t *testing.T) {
	if got := safeUploadFilename("my scan (1).nessus"); got != "my-scan-1-.nessus" {
		t.Fatal(got)
	}
	if got := safeUploadFilename("日本"); got != "-" {
		t.Fatal(got)
	}
	if got := safeUploadFilename(""); got != "evidence" {
		t.Fatal(got)
	}
	for name, c := range map[string]struct{ file, body, want string }{
		"csv":   {"a.CSV", "{}", "text/csv"},
		"xml":   {"a.json", "  <x/>", "application/xml"},
		"json":  {"a.txt", `{"a":1}`, "application/json"},
		"jsonl": {"a.jsonl", "{}\n{}", "text/plain"},
	} {
		if got := mediaTypeForImport(c.file, []byte(c.body)); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
	}
	if err := validateContentSignature([]byte("{}\n{}"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if err := validateContentSignature([]byte("<x/>"), "application/json"); err == nil {
		t.Fatal("mismatch must fail")
	}
}

func TestUserFacingError(t *testing.T) {
	if got := userFacingError(errExchangeScope(), "fallback"); got != "The requested exchange resource was not found" {
		t.Fatal(got)
	}
	if got := userFacingError(&scanner.Error{Message: "Import source is empty"}, "fallback"); got != "Import source is empty" {
		t.Fatal(got)
	}
	if got := userFacingError(&errBundleDatabase{sqlState: "22P02", detail: "invalid input syntax"}, "fallback"); got != "fallback" {
		t.Fatalf("database error leaked: %q", got)
	}
	if got := userFacingError(errors.New("open /var/lib/secret: permission denied"), "fallback"); got != "fallback" {
		t.Fatalf("unexpected internal error leaked: %q", got)
	}
}

func TestImportIdentifierShortFingerprintAndActionNoStore(t *testing.T) {
	if got := importIdentifier("abc"); got != "IMP-ABC" {
		t.Fatalf("short fingerprint = %q, want IMP-ABC", got)
	}
	if got := importIdentifier("0123456789abcdef"); got != "IMP-0123456789" {
		t.Fatalf("full fingerprint = %q, want IMP-0123456789", got)
	}

	h := &handlers{d: &app.Deps{Auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}}}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/app/importsexchange/preview-scanner-import", strings.NewReader("bad"))
	req.Header.Set("Content-Type", "text/plain")
	h.previewScannerImportAction(rec, req)
	if rec.Code != 401 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preview action error status=%d Cache-Control=%q, want 401 no-store", rec.Code, rec.Header().Get("Cache-Control"))
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/app/importsexchange/imports/x/apply", strings.NewReader("{bad"))
	h.applyScannerImportAction(rec2, req2)
	if rec2.Code != 401 || rec2.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("apply action error status=%d Cache-Control=%q, want 401 no-store", rec2.Code, rec2.Header().Get("Cache-Control"))
	}

	for name, tc := range map[string]struct {
		method, path string
		fn           func(*httptest.ResponseRecorder, *http.Request)
	}{
		"post imports": {"POST", "/api/v1/engagements/not-a-uuid/imports", func(w *httptest.ResponseRecorder, r *http.Request) { h.postEngagementImports(w, r) }},
		"get import":   {"GET", "/api/v1/imports/not-a-uuid", func(w *httptest.ResponseRecorder, r *http.Request) { h.getImport(w, r) }},
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad"))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "not-a-uuid")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
			tc.fn(rec, req)
			if rec.Code != 401 || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("expected 401 no-store before UUID check, got %d %q", rec.Code, rec.Header().Get("Cache-Control"))
			}
		})
	}
}
