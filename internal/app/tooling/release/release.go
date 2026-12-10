// Package release replaces scripts/embed-marketplace-identity.mjs for the Go
// image. The TS build wrote src/lib/marketplace/aws/identity.generated.ts
// from DINGODOCS_DISTRIBUTION and the four AWS_MARKETPLACE_* build
// arguments, and failed when a Marketplace build had a blank identity value.
// The Go build compiles the same values into the integrations-ops
// marketplace package with `go build -ldflags -X` (the linker contract in
// internal/app/integrationsops/marketplace/marketplace.go).
//
// `go build -ldflags -X` silently ignores a symbol that does not exist, so a
// typo or a missing package would produce a "development" binary that skips
// the licence check. Verify closes that gap: for a Marketplace build it
// requires the marketplace package to be linked into the binary and every
// identity value to be present in it.
package release

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// MarketplacePackage is the import path whose variables the linker sets.
const MarketplacePackage = "dingodocs/internal/app/integrationsops/marketplace"

// Distributions accepted by embed-marketplace-identity.mjs.
var Distributions = []string{"development", "community", "aws-marketplace"}

// Marketplace is the distribution that enforces the AWS licence.
const Marketplace = "aws-marketplace"

// identityVars maps the linker variable to its build argument, in the order
// embed-marketplace-identity.mjs read them.
var identityVars = []struct{ symbol, env string }{
	{"productCode", "AWS_MARKETPLACE_PRODUCT_CODE"},
	{"productSKU", "AWS_MARKETPLACE_PRODUCT_SKU"},
	{"contractDimension", "AWS_MARKETPLACE_CONTRACT_DIMENSION"},
	{"keyFingerprint", "AWS_MARKETPLACE_LICENSE_FINGERPRINT"},
}

// A value is passed to the linker unquoted, so it must not contain
// whitespace or quotes. Real product codes, SKUs, dimensions and issuer
// fingerprints (aws:294406891311:AWS/Marketplace:issuer-fingerprint) fit.
var safeValue = regexp.MustCompile(`^[A-Za-z0-9._:/@+=,-]+$`)

// ErrMissingIdentity is the embed-marketplace-identity.mjs error text.
var ErrMissingIdentity = errors.New("Marketplace image builds require product code, SKU, dimension, and fingerprint")

// Identity is the build-time distribution and Marketplace identity.
type Identity struct {
	Distribution string
	Values       map[string]string // linker symbol -> value (trimmed)
}

// FromEnv reads and validates the build arguments exactly as
// embed-marketplace-identity.mjs did: the distribution defaults to
// "development" (only when unset), identity values are trimmed, and a
// Marketplace build with any blank value fails.
func FromEnv(lookup func(string) (string, bool)) (Identity, error) {
	distribution, ok := lookup("DINGODOCS_DISTRIBUTION")
	if !ok {
		distribution = "development"
	}
	valid := false
	for _, d := range Distributions {
		valid = valid || d == distribution
	}
	if !valid {
		return Identity{}, fmt.Errorf("Unsupported DingoDocs distribution: %s", distribution)
	}
	id := Identity{Distribution: distribution, Values: map[string]string{}}
	missing := false
	for _, v := range identityVars {
		raw, _ := lookup(v.env)
		value := strings.TrimSpace(raw)
		id.Values[v.symbol] = value
		missing = missing || value == ""
		if value != "" && !safeValue.MatchString(value) {
			return Identity{}, fmt.Errorf("%s contains characters the Go linker cannot embed unquoted", v.env)
		}
	}
	if distribution == Marketplace && missing {
		return Identity{}, ErrMissingIdentity
	}
	return id, nil
}

// LDFlags returns the -X flags (without -s -w) for `go build -ldflags`.
// The distribution is always set; identity values only when non-empty (the
// package defaults are empty strings).
func (id Identity) LDFlags() string {
	flags := []string{"-X " + MarketplacePackage + ".distribution=" + id.Distribution}
	for _, v := range identityVars {
		if value := id.Values[v.symbol]; value != "" {
			flags = append(flags, "-X "+MarketplacePackage+"."+v.symbol+"="+value)
		}
	}
	return strings.Join(flags, " ")
}

// Verify checks a built binary. Non-Marketplace builds pass (they skip the
// licence check by design). A Marketplace build fails unless the
// marketplace package's enforcement entry point is linked and every
// identity value was embedded.
func (id Identity) Verify(binary []byte) error {
	if id.Distribution != Marketplace {
		return nil
	}
	if !bytes.Contains(binary, []byte(MarketplacePackage+".Enforce")) {
		return fmt.Errorf("Marketplace build: %s is not linked into the binary, so the AWS licence check would not run", MarketplacePackage)
	}
	for _, v := range identityVars {
		if !bytes.Contains(binary, []byte(id.Values[v.symbol])) {
			return fmt.Errorf("Marketplace build: %s.%s was not embedded (go build -ldflags -X had no effect)", MarketplacePackage, v.symbol)
		}
	}
	return nil
}
