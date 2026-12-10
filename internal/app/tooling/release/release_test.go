package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func lookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := env[k]; return v, ok }
}

var fullIdentity = map[string]string{
	"DINGODOCS_DISTRIBUTION":              "aws-marketplace",
	"AWS_MARKETPLACE_PRODUCT_CODE":        " 9gqyuklhwioved4ebtp9isjn5 ",
	"AWS_MARKETPLACE_PRODUCT_SKU":         "sku-test-1",
	"AWS_MARKETPLACE_CONTRACT_DIMENSION":  "workspace",
	"AWS_MARKETPLACE_LICENSE_FINGERPRINT": "aws:294406891311:AWS/Marketplace:issuer-fingerprint",
}

// Mirrors embed-marketplace-identity.mjs: default distribution, unknown
// distribution, trimming, and the fail-closed blank-identity check.
func TestFromEnvMatchesEmbedScript(t *testing.T) {
	id, err := FromEnv(lookup(map[string]string{}))
	if err != nil || id.Distribution != "development" {
		t.Fatalf("default: %+v %v", id, err)
	}
	if got := id.LDFlags(); got != "-X "+MarketplacePackage+".distribution=development" {
		t.Fatalf("development ldflags = %q", got)
	}
	if _, err := FromEnv(lookup(map[string]string{"DINGODOCS_DISTRIBUTION": ""})); err == nil || err.Error() != "Unsupported DingoDocs distribution: " {
		t.Fatalf("empty distribution: %v", err)
	}
	if _, err := FromEnv(lookup(map[string]string{"DINGODOCS_DISTRIBUTION": "enterprise"})); err == nil || err.Error() != "Unsupported DingoDocs distribution: enterprise" {
		t.Fatalf("unknown distribution: %v", err)
	}
	if id, err := FromEnv(lookup(map[string]string{"DINGODOCS_DISTRIBUTION": "community"})); err != nil || id.Distribution != "community" {
		t.Fatalf("community: %v", err)
	}
	for blank := range fullIdentity {
		if blank == "DINGODOCS_DISTRIBUTION" {
			continue
		}
		env := map[string]string{}
		for k, v := range fullIdentity {
			env[k] = v
		}
		env[blank] = "   "
		if _, err := FromEnv(lookup(env)); err != ErrMissingIdentity {
			t.Fatalf("blank %s: err = %v", blank, err)
		}
		delete(env, blank)
		if _, err := FromEnv(lookup(env)); err != ErrMissingIdentity {
			t.Fatalf("unset %s: err = %v", blank, err)
		}
	}
	id, err = FromEnv(lookup(fullIdentity))
	if err != nil {
		t.Fatal(err)
	}
	flags := id.LDFlags()
	for _, want := range []string{
		"-X " + MarketplacePackage + ".distribution=aws-marketplace",
		"-X " + MarketplacePackage + ".productCode=9gqyuklhwioved4ebtp9isjn5",
		"-X " + MarketplacePackage + ".productSKU=sku-test-1",
		"-X " + MarketplacePackage + ".contractDimension=workspace",
		"-X " + MarketplacePackage + ".keyFingerprint=aws:294406891311:AWS/Marketplace:issuer-fingerprint",
	} {
		if !strings.Contains(flags, want) {
			t.Errorf("ldflags %q missing %q", flags, want)
		}
	}
	env := map[string]string{}
	for k, v := range fullIdentity {
		env[k] = v
	}
	env["AWS_MARKETPLACE_PRODUCT_SKU"] = "sku with space"
	if _, err := FromEnv(lookup(env)); err == nil {
		t.Fatal("a value with whitespace must be refused (it would split the -ldflags string)")
	}
}

func TestVerifyFailsClosed(t *testing.T) {
	id, _ := FromEnv(lookup(fullIdentity))
	if err := id.Verify([]byte("no marketplace here")); err == nil || !strings.Contains(err.Error(), "not linked") {
		t.Fatalf("unlinked: %v", err)
	}
	linked := []byte(MarketplacePackage + ".Enforce\x009gqyuklhwioved4ebtp9isjn5 sku-test-1 workspace")
	if err := id.Verify(linked); err == nil || !strings.Contains(err.Error(), "keyFingerprint") {
		t.Fatalf("missing fingerprint: %v", err)
	}
	if err := id.Verify(append(linked, []byte("aws:294406891311:AWS/Marketplace:issuer-fingerprint")...)); err != nil {
		t.Fatal(err)
	}
	dev, _ := FromEnv(lookup(map[string]string{}))
	if err := dev.Verify(nil); err != nil {
		t.Fatalf("development builds skip verification: %v", err)
	}
}

// Builds the real binary the way the Dockerfile does. The marketplace
// package (integrations-ops) is linked once that domain is merged; before
// then a Marketplace build must FAIL verification rather than quietly
// producing an unlicensed binary.
func TestDockerBuildFlagsAgainstRealBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cmd/dingodocs")
	}
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	id, err := FromEnv(lookup(fullIdentity))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "dingodocs")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w "+id.LDFlags(), "-o", out, "./cmd/dingodocs")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	binary, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	_, statErr := os.Stat(filepath.Join(root, "internal/app/integrationsops/marketplace/marketplace.go"))
	err = id.Verify(binary)
	if statErr == nil {
		if err != nil {
			t.Fatalf("marketplace package present but verification failed: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "not linked") {
		t.Fatalf("without the marketplace package a Marketplace build must fail verification, got %v", err)
	}
}
