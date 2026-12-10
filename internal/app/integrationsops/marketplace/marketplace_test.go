package marketplace

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"sync"
	"testing"
	"time"
)

var identity = Identity{
	ProductCode: "test-product-code", ProductSKU: "prod-test",
	ContractDimension: "standard_workspace", KeyFingerprint: "aws:test:fingerprint",
}

func region(name string) string {
	if name == "AWS_REGION" {
		return "ap-southeast-2"
	}
	return ""
}

type fakeClient struct {
	mu       sync.Mutex
	checkout func(CheckoutInput) (Checkout, error)
	calls    []CheckoutInput
	checkIns []string
}

func (f *fakeClient) CheckoutLicense(_ context.Context, in CheckoutInput) (Checkout, error) {
	f.mu.Lock()
	f.calls = append(f.calls, in)
	f.mu.Unlock()
	if f.checkout != nil {
		return f.checkout(in)
	}
	return Checkout{Names: []string{in.Entitlements[0].Name}, LicenseConsumptionToken: "consumption-token"}, nil
}

func (f *fakeClient) CheckInLicense(_ context.Context, token, region string) error {
	f.checkIns = append(f.checkIns, token+"@"+region)
	return nil
}

func TestCommunityBuildsIgnoreBuyerEnvironment(t *testing.T) {
	if Distribution() != "development" || IsMarketplaceDistribution(Distribution()) {
		t.Fatal("default build must be development")
	}
	result, err := Assert(context.Background(), Deps{Getenv: func(k string) string {
		return map[string]string{"DINGODOCS_DISTRIBUTION": "aws-marketplace", "DISABLE_LICENSE": "true"}[k]
	}})
	if err != nil || !result.Skipped {
		t.Fatalf("%+v %v", result, err)
	}
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f-]{36}$`)

func TestChecksBakedContractDimension(t *testing.T) {
	client := &fakeClient{}
	result, err := Assert(context.Background(), Deps{Distribution: DistributionMarketplace, Identity: &identity, Getenv: region, Client: client})
	if err != nil || result.Mode != "contract" || result.LicenseConsumptionToken != "consumption-token" {
		t.Fatalf("%+v %v", result, err)
	}
	in := client.calls[0]
	if in.ProductSKU != "prod-test" || in.KeyFingerprint != "aws:test:fingerprint" || in.Region != "ap-southeast-2" ||
		!reflect.DeepEqual(in.Entitlements, []Entitlement{{"standard_workspace", "Count", "1"}}) || !uuidPattern.MatchString(in.ClientToken) {
		t.Fatalf("checkout input %+v", in)
	}
}

func TestFreshIdempotencyTokenPerCheckout(t *testing.T) {
	client := &fakeClient{}
	d := Deps{Distribution: DistributionMarketplace, Identity: &identity, Getenv: region, Client: client}
	Assert(context.Background(), d)
	Assert(context.Background(), d)
	if len(client.calls) != 2 || client.calls[0].ClientToken == client.calls[1].ClientToken {
		t.Fatalf("tokens %+v", client.calls)
	}
}

func TestFailsClosedWithoutIdentityOrEntitlement(t *testing.T) {
	broken := identity
	broken.ProductSKU = ""
	_, err := Assert(context.Background(), Deps{Distribution: DistributionMarketplace, Identity: &broken, Getenv: region})
	var e *Error
	if !errors.As(err, &e) || e.Code != "not_configured" {
		t.Fatalf("got %v", err)
	}
	exitCode := -1
	lease := Enforce(context.Background(), Deps{
		Distribution: DistributionMarketplace, Identity: &identity, Getenv: region,
		Client: &fakeClient{checkout: func(CheckoutInput) (Checkout, error) {
			return Checkout{}, &NamedError{"CustomerNotEntitledException", "not entitled"}
		}},
		Exit: func(code int) { exitCode = code },
	})
	if exitCode != 1 || lease != nil {
		t.Fatalf("exit %d lease %v", exitCode, lease)
	}
}

func TestUsesUsageEntitlementWhenSeatIsHeld(t *testing.T) {
	client := &fakeClient{checkout: func(in CheckoutInput) (Checkout, error) {
		if in.Entitlements[0].Name == identity.ContractDimension {
			return Checkout{}, &NamedError{"NoEntitlementsAllowedException", "no contract entitlement"}
		}
		return Checkout{Names: []string{UsageEntitlement}}, nil
	}}
	result, err := Assert(context.Background(), Deps{Distribution: DistributionMarketplace, Identity: &identity, Getenv: region, Client: client})
	if err != nil || result.Mode != "contract" || len(client.calls) != 2 {
		t.Fatalf("%+v %v %d", result, err, len(client.calls))
	}
	if !reflect.DeepEqual(client.calls[1].Entitlements, []Entitlement{{Name: UsageEntitlement, Unit: "None"}}) {
		t.Fatalf("heartbeat %+v", client.calls[1])
	}
}

func TestPreservesTransientHeartbeatFailureWhenSeatHeld(t *testing.T) {
	client := &fakeClient{checkout: func(in CheckoutInput) (Checkout, error) {
		if in.Entitlements[0].Name == identity.ContractDimension {
			return Checkout{}, &NamedError{"NoEntitlementsAllowedException", "seat held"}
		}
		return Checkout{}, &NamedError{"ExpiredTokenException", "expired credentials"}
	}}
	_, err := Assert(context.Background(), Deps{Distribution: DistributionMarketplace, Identity: &identity, Getenv: region, Client: client})
	var e *Error
	if !errors.As(err, &e) || e.Code != "credentials_missing" {
		t.Fatalf("got %v", err)
	}
}

func TestRevalidatesWithUsageAndChecksInOnce(t *testing.T) {
	client := &fakeClient{checkout: func(in CheckoutInput) (Checkout, error) {
		token := ""
		if in.Entitlements[0].Name == identity.ContractDimension {
			token = "consumption-token"
		}
		return Checkout{Names: []string{in.Entitlements[0].Name}, LicenseConsumptionToken: token}, nil
	}}
	state := &RevalidationState{LicenseConsumptionToken: "consumption-token"}
	d := Deps{Distribution: DistributionMarketplace, Identity: &identity, Getenv: region, Client: client, State: state}
	lease := Enforce(context.Background(), d)
	if got := RevalidationTick(context.Background(), d, state); got != "ok" {
		t.Fatalf("tick %s", got)
	}
	if client.calls[1].Region != "ap-southeast-2" || !reflect.DeepEqual(client.calls[1].Entitlements, []Entitlement{{Name: UsageEntitlement, Unit: "None"}}) {
		t.Fatalf("heartbeat %+v", client.calls[1])
	}
	lease.CheckIn(context.Background())
	lease.CheckIn(context.Background())
	if !reflect.DeepEqual(client.checkIns, []string{"consumption-token@ap-southeast-2"}) {
		t.Fatalf("check-ins %v", client.checkIns)
	}
}

func TestToleratesTwoTransientHeartbeatsThenFailsClosed(t *testing.T) {
	state := &RevalidationState{LicenseConsumptionToken: "consumption-token"}
	d := Deps{Distribution: DistributionMarketplace, Identity: &identity, Getenv: region, Client: &fakeClient{
		checkout: func(CheckoutInput) (Checkout, error) { return Checkout{}, &Error{"timeout", "checkout_failed"} },
	}}
	for i, want := range []string{"retry", "retry", "fatal"} {
		if got := RevalidationTick(context.Background(), d, state); got != want {
			t.Fatalf("tick %d = %s want %s", i, got, want)
		}
	}
}

func TestStartupRetriesTransientFailures(t *testing.T) {
	attempts := 0
	slept := 0
	lease := Enforce(context.Background(), Deps{
		Distribution: DistributionMarketplace, Identity: &identity, Getenv: region,
		Client: &fakeClient{checkout: func(in CheckoutInput) (Checkout, error) {
			attempts++
			if attempts < 3 {
				return Checkout{}, errors.New("network down")
			}
			return Checkout{Names: []string{in.Entitlements[0].Name}, LicenseConsumptionToken: "t"}, nil
		}},
		Sleep: func(time.Duration) { slept++ },
		Exit:  func(int) { t.Fatal("exited") },
	})
	if lease == nil || attempts != 3 || slept != 2 {
		t.Fatalf("lease %v attempts %d slept %d", lease, attempts, slept)
	}
}
