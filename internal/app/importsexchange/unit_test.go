package importsexchange

import (
	"errors"
	"testing"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/authz"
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
	for in, want := range map[float64]string{0: "0.0", 7.25: "7.3", 7.35: "7.3", 9.8: "9.8", 10: "10.0", 0.05: "0.1", 0.04: "0.0", 5.55: "5.5"} {
		if got := toFixed1(in); got != want {
			t.Errorf("toFixed1(%v) = %s, want %s", in, got, want)
		}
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
