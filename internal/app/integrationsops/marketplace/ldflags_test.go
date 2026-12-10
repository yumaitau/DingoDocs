package marketplace

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestLinkerContractFailsClosed builds the real binary the way the
// Marketplace image does (go build -ldflags -X on the five symbols below,
// wired by tooling's marketplace-ldflags helper) and checks that:
//   - every -X symbol exists (go build silently ignores unknown symbols, so
//     a rename here would ship a binary that skips the licence check);
//   - "dingodocs/internal/app/integrationsops/marketplace.Enforce" is in the
//     binary (tooling's `marketplace-ldflags verify` greps for it);
//   - an unentitled Marketplace binary refuses `migrate` before it touches
//     the database (DATABASE_URL points at a closed port).
func TestLinkerContractFailsClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cmd/dingodocs")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	const pkg = "dingodocs/internal/app/integrationsops/marketplace"
	flags := []string{
		"-X " + pkg + ".distribution=aws-marketplace",
		"-X " + pkg + ".productCode=test-code",
		"-X " + pkg + ".productSKU=test-sku",
		"-X " + pkg + ".contractDimension=test-dimension",
		"-X " + pkg + ".keyFingerprint=aws:000000000000:test-fingerprint",
	}
	out := filepath.Join(t.TempDir(), "dingodocs")
	build := exec.Command(goBin, "build", "-ldflags", strings.Join(flags, " "), "-o", out, "../../../../cmd/dingodocs")
	if msg, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, msg)
	}
	binary, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{pkg + ".Enforce", "test-sku", "test-dimension", "aws:000000000000:test-fingerprint", "test-code"} {
		if !bytes.Contains(binary, []byte(want)) {
			t.Fatalf("binary lacks %q", want)
		}
	}
	for _, args := range [][]string{{"migrate"}, {"migrate", "status"}, {"serve"}} {
		cmd := exec.Command(out, args...)
		// No AWS_REGION: the check fails closed as not_configured without
		// any network call.
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "DATABASE_URL=postgres://u:p@127.0.0.1:1/never_e2e"}
		msg, err := cmd.CombinedOutput()
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ExitCode() != 1 {
			t.Fatalf("%v: want exit 1, got %v\n%s", args, err, msg)
		}
		text := string(msg)
		if !strings.Contains(text, "reason=not_configured") || strings.Contains(text, "127.0.0.1:1") {
			t.Fatalf("%v: licence must fail before the database is used:\n%s", args, text)
		}
	}
	// help stays available without a licence.
	if msg, _ := exec.Command(out, "help").CombinedOutput(); !strings.Contains(string(msg), "usage: dingodocs") {
		t.Fatalf("help: %s", msg)
	}
}
