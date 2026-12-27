// Package marketplace ports src/lib/marketplace/aws/** and
// scripts/enforce-marketplace-license.ts: AWS Marketplace container licence
// enforcement as a startup check of `dingodocs serve`, plus revalidation.
//
// The distribution and product identity are compile-time values (they
// replace identity.generated.ts, written by embed-marketplace-identity.mjs).
// Marketplace image builds set them with the linker:
//
//	go build -ldflags "\
//	  -X dingodocs/internal/app/integrationsops/marketplace.distribution=aws-marketplace \
//	  -X dingodocs/internal/app/integrationsops/marketplace.productCode=... \
//	  -X dingodocs/internal/app/integrationsops/marketplace.productSKU=... \
//	  -X dingodocs/internal/app/integrationsops/marketplace.contractDimension=... \
//	  -X dingodocs/internal/app/integrationsops/marketplace.keyFingerprint=..." ./cmd/dingodocs
//
// Buyer-controlled runtime environment variables cannot change them.
package marketplace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/logx"
)

// Linker-set identity (defaults: development build).
var (
	distribution      = "development"
	productCode       = ""
	productSKU        = ""
	contractDimension = ""
	keyFingerprint    = ""
)

// Constants mirror container-license.ts.
const (
	RevalidateInterval      = 15 * time.Minute
	StartupRetryAttempts    = 3
	StartupRetryDelay       = 5 * time.Second
	TransientFailureLimit   = 3
	UsageEntitlement        = "AWS::Marketplace::Usage"
	DistributionMarketplace = "aws-marketplace"
)

// Identity mirrors AwsMarketplaceIdentity.
type Identity struct {
	ProductCode, ProductSKU, ContractDimension, KeyFingerprint string
}

// Distribution is the compiled distribution (DINGODOCS_DISTRIBUTION).
func Distribution() string { return distribution }

// CompiledIdentity is AWS_MARKETPLACE_IDENTITY.
func CompiledIdentity() Identity {
	return Identity{productCode, productSKU, contractDimension, keyFingerprint}
}

// IsMarketplaceDistribution mirrors isAwsMarketplaceDistribution.
func IsMarketplaceDistribution(d string) bool { return d == DistributionMarketplace }

// Error mirrors AwsMarketplaceLicenseError.
type Error struct {
	Message string
	Code    string // not_entitled | not_configured | unsupported_platform | credentials_missing | access_denied | checkout_failed
}

func (e *Error) Error() string { return e.Message }

// Entitlement is one requested entitlement.
type Entitlement struct{ Name, Unit, Value string }

// CheckoutInput mirrors checkoutLicense's input.
type CheckoutInput struct {
	ProductSKU, KeyFingerprint, ClientToken, Region string
	Entitlements                                    []Entitlement
}

// Checkout mirrors AwsContainerLicenseCheckout.
type Checkout struct {
	Names                   []string
	LicenseConsumptionToken string
	Expiration              string
}

// Client mirrors AwsContainerLicenseClient.
type Client interface {
	CheckoutLicense(ctx context.Context, in CheckoutInput) (Checkout, error)
	CheckInLicense(ctx context.Context, token, region string) error
}

// NamedError lets fakes carry an AWS error name (error.name in TS).
type NamedError struct{ Name, Message string }

func (e *NamedError) Error() string { return e.Message }

// Deps mirrors LicenseDeps.
type Deps struct {
	Distribution    string // "" = compiled
	Identity        *Identity
	Client          Client
	Getenv          func(string) string
	Exit            func(code int)
	Sleep           func(time.Duration)
	StartupAttempts int
	StartupRetry    time.Duration
	State           *RevalidationState
	Check           string // consume | heartbeat
	ClientToken     func() string
	// RevalidateEvery overrides RevalidateInterval (tests).
	RevalidateEvery time.Duration
}

// RevalidationState mirrors RevalidationState.
type RevalidationState struct {
	mu                      sync.Mutex
	ConsecutiveTransient    int
	LicenseConsumptionToken string
	Expiration              string
}

// Result is the successful validation ({mode:"contract", ...}).
type Result struct {
	Skipped                 bool
	Mode                    string
	LicenseConsumptionToken string
	Expiration              string
}

func (d Deps) distribution() string {
	if d.Distribution != "" {
		return d.Distribution
	}
	return Distribution()
}

func (d Deps) getenv(name string) string {
	if d.Getenv != nil {
		return d.Getenv(name)
	}
	return os.Getenv(name)
}

// ResolveRuntimeRegion mirrors resolveAwsRuntimeRegion.
func ResolveRuntimeRegion(getenv func(string) string) (string, error) {
	region := strings.TrimSpace(getenv("AWS_REGION"))
	if region == "" {
		region = strings.TrimSpace(getenv("AWS_DEFAULT_REGION"))
	}
	if region == "" {
		return "", &Error{"AWS_REGION is required for Marketplace license validation", "not_configured"}
	}
	return region, nil
}

// Assert mirrors assertAwsMarketplaceContainerLicense.
func Assert(ctx context.Context, d Deps) (Result, error) {
	if !IsMarketplaceDistribution(d.distribution()) {
		return Result{Skipped: true}, nil
	}
	identity := CompiledIdentity()
	if d.Identity != nil {
		identity = *d.Identity
	}
	if identity.ProductCode == "" || identity.ProductSKU == "" || identity.ContractDimension == "" || identity.KeyFingerprint == "" {
		return Result{}, &Error{"DingoDocs Marketplace identity is missing from this image", "not_configured"}
	}
	client := d.Client
	if client == nil {
		client = AWSClient{}
	}
	region, err := ResolveRuntimeRegion(d.getenv)
	if err != nil {
		return Result{}, err
	}
	check := d.Check
	if check == "" {
		check = "consume"
	}
	token := d.ClientToken
	if token == nil {
		token = uuid.NewString
	}
	result, err := checkout(ctx, client, identity, region, check, token)
	if err == nil {
		return result, nil
	}
	mapped := mapError(err)
	if check == "consume" && mapped.Code == "not_entitled" {
		result, err := checkout(ctx, client, identity, region, "heartbeat", token)
		if err != nil {
			return Result{}, mapError(err)
		}
		logx.Info("marketplace.license.seat_already_consumed", map[string]any{
			"message": "AWS Marketplace contract seat already consumed; subscription confirmed",
		})
		return result, nil
	}
	return Result{}, mapped
}

func checkout(ctx context.Context, client Client, identity Identity, region, check string, token func() string) (Result, error) {
	required := identity.ContractDimension
	entitlements := []Entitlement{{Name: identity.ContractDimension, Unit: "Count", Value: "1"}}
	if check == "heartbeat" {
		required = UsageEntitlement
		entitlements = []Entitlement{{Name: UsageEntitlement, Unit: "None"}}
	}
	out, err := client.CheckoutLicense(ctx, CheckoutInput{
		ProductSKU: identity.ProductSKU, KeyFingerprint: identity.KeyFingerprint,
		ClientToken: token(), Region: region, Entitlements: entitlements,
	})
	if err != nil {
		return Result{}, err
	}
	if !slices.Contains(out.Names, required) {
		return Result{}, &Error{"This AWS account is not subscribed to DingoDocs on AWS Marketplace", "not_entitled"}
	}
	if check == "consume" && out.LicenseConsumptionToken == "" {
		return Result{}, &Error{"AWS License Manager did not return a consumption token", "checkout_failed"}
	}
	return Result{Mode: "contract", LicenseConsumptionToken: out.LicenseConsumptionToken, Expiration: out.Expiration}, nil
}

var (
	credentialPattern = regexp.MustCompile(`(?i)credential`)
	accessDenied      = regexp.MustCompile(`(?i)AccessDenied`)
	accessDeniedMsg   = regexp.MustCompile(`(?i)access denied`)
	notEntitledMsg    = regexp.MustCompile(`(?i)not entitled|NoEntitlementsAllowed`)
)

// errorName extracts an AWS error code / name.
func errorName(err error) string {
	var named *NamedError
	if errors.As(err, &named) {
		return named.Name
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	return ""
}

func mapError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	name, message := errorName(err), err.Error()
	switch {
	case slices.Contains([]string{"CredentialsProviderError", "ExpiredTokenException", "TokenProviderError", "UnrecognizedClientException"}, name) || credentialPattern.MatchString(message):
		return &Error{"AWS credentials are unavailable", "credentials_missing"}
	case accessDenied.MatchString(name) || accessDeniedMsg.MatchString(message):
		return &Error{"AWS License Manager denied access", "access_denied"}
	case name == "CustomerNotEntitledException" || name == "NoEntitlementsAllowedException" || notEntitledMsg.MatchString(message):
		return &Error{"No active DingoDocs entitlement was found", "not_entitled"}
	case name == "PlatformNotSupportedException":
		return &Error{"Marketplace licensing requires ECS, EKS, or Fargate", "unsupported_platform"}
	}
	return &Error{"AWS Marketplace license checkout failed", "checkout_failed"}
}

func isTransient(e *Error) bool {
	return e.Code == "checkout_failed" || e.Code == "credentials_missing"
}

// Lease mirrors MarketplaceLicenseLease: CheckIn releases the consumed seat
// once.
type Lease struct {
	deps    Deps
	state   *RevalidationState
	mu      sync.Mutex
	checked bool
}

// CheckIn mirrors lease.checkIn.
func (l *Lease) CheckIn(ctx context.Context) error {
	if l == nil || l.state == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.state.mu.Lock()
	token := l.state.LicenseConsumptionToken
	l.state.mu.Unlock()
	if l.checked || token == "" {
		return nil
	}
	client := l.deps.Client
	if client == nil {
		client = AWSClient{}
	}
	region, err := ResolveRuntimeRegion(l.deps.getenv)
	if err != nil {
		return err
	}
	if err := client.CheckInLicense(ctx, token, region); err != nil {
		return err
	}
	l.checked = true
	return nil
}

// Enforce mirrors enforceAwsMarketplaceLicenseOrExit (without starting
// revalidation; see StartRevalidation). Non-Marketplace builds return nil.
func Enforce(ctx context.Context, d Deps) *Lease {
	if !IsMarketplaceDistribution(d.distribution()) {
		return nil
	}
	exit := d.Exit
	if exit == nil {
		exit = os.Exit
	}
	sleep := d.Sleep
	if sleep == nil {
		sleep = func(wait time.Duration) {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
		}
	}
	attempts := d.StartupAttempts
	if attempts <= 0 {
		attempts = StartupRetryAttempts
	}
	retry := d.StartupRetry
	if retry <= 0 {
		retry = StartupRetryDelay
	}
	for attempt := 1; attempt <= attempts; attempt++ {
		if ctx.Err() != nil {
			return nil
		}
		logx.Info("marketplace.license.validating", map[string]any{"message": "Validating AWS Marketplace entitlement"})
		result, err := Assert(ctx, d)
		if err == nil {
			if result.Skipped {
				return nil
			}
			logx.Info("marketplace.license.validated", map[string]any{"message": "AWS Marketplace entitlement validated"})
			state := d.State
			if state == nil {
				state = &RevalidationState{}
			}
			state.mu.Lock()
			state.ConsecutiveTransient = 0
			state.LicenseConsumptionToken = result.LicenseConsumptionToken
			state.Expiration = result.Expiration
			state.mu.Unlock()
			d.State = state
			return &Lease{deps: d, state: state}
		}
		if ctx.Err() != nil {
			return nil
		}
		mapped := mapError(err)
		if !isTransient(mapped) || attempt == attempts {
			logx.Error("marketplace.license.invalid", map[string]any{
				"message": "DingoDocs could not validate its AWS Marketplace entitlement", "reason": mapped.Code,
			})
			fmt.Fprintln(os.Stderr, "DingoDocs could not validate its AWS Marketplace entitlement")
			fmt.Fprintf(os.Stderr, "reason=%s\n", mapped.Code)
			exit(1)
			return nil
		}
		logx.Warn("marketplace.license.retrying", map[string]any{"message": "Marketplace validation unavailable; retrying"})
		sleep(retry)
	}
	return nil
}

// RevalidationTick mirrors runMarketplaceRevalidationTick: "ok" | "retry" | "fatal".
func RevalidationTick(ctx context.Context, d Deps, state *RevalidationState) string {
	if ctx.Err() != nil {
		return "retry"
	}
	heartbeat := d
	heartbeat.Check = "heartbeat"
	_, err := Assert(ctx, heartbeat)
	if err != nil && ctx.Err() != nil {
		return "retry"
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if err == nil {
		state.ConsecutiveTransient = 0
		return "ok"
	}
	if !isTransient(mapError(err)) {
		return "fatal"
	}
	state.ConsecutiveTransient++
	if state.ConsecutiveTransient >= TransientFailureLimit {
		return "fatal"
	}
	return "retry"
}

// Release returns the consumed seat and waits for the check-in (bounded
// to 10s). Call it before the process exits: the TS SIGTERM/SIGINT handler
// awaited lease.checkIn() before process.exit, so the seat is free for the
// next start instead of relying on the not_entitled -> heartbeat fallback.
func (l *Lease) Release() {
	if l == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := l.CheckIn(ctx); err != nil {
		logx.Warn("marketplace.license.checkin_failed", map[string]any{
			"message": "AWS Marketplace license check-in failed during shutdown",
		})
	}
}

// StartRevalidation runs a heartbeat every 15 minutes until ctx ends; a
// fatal outcome checks the seat in and exits 1 (startMarketplaceRevalidation).
// Shutdown check-in is not done here: the caller calls lease.Release()
// synchronously after the server stops, so the process cannot exit first.
func StartRevalidation(ctx context.Context, d Deps, lease *Lease) {
	if lease == nil {
		return
	}
	exit := d.Exit
	if exit == nil {
		exit = os.Exit
	}
	interval := d.RevalidateEvery
	if interval <= 0 {
		interval = RevalidateInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if ctx.Err() != nil {
					return
				}
				if RevalidationTick(ctx, lease.deps, lease.state) == "fatal" {
					if ctx.Err() != nil {
						return
					}
					logx.Error("marketplace.license.revoked", map[string]any{"message": "AWS Marketplace entitlement is no longer valid"})
					checkInCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					_ = lease.CheckIn(checkInCtx)
					cancel()
					exit(1)
					return
				}
			}
		}
	}()
}
