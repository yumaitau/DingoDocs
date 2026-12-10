package marketplace

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/licensemanager"
	lmtypes "github.com/aws/aws-sdk-go-v2/service/licensemanager/types"
)

// AWSClient is the real License Manager client (container-client.ts).
type AWSClient struct{}

func (AWSClient) client(ctx context.Context, region string) (*licensemanager.Client, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, err
	}
	return licensemanager.NewFromConfig(cfg), nil
}

// CheckoutLicense runs a PROVISIONAL CheckoutLicense.
func (c AWSClient) CheckoutLicense(ctx context.Context, in CheckoutInput) (Checkout, error) {
	client, err := c.client(ctx, in.Region)
	if err != nil {
		return Checkout{}, err
	}
	entitlements := make([]lmtypes.EntitlementData, len(in.Entitlements))
	for i, e := range in.Entitlements {
		entitlements[i] = lmtypes.EntitlementData{Name: aws.String(e.Name), Unit: lmtypes.EntitlementDataUnit(e.Unit)}
		if e.Value != "" {
			entitlements[i].Value = aws.String(e.Value)
		}
	}
	out, err := client.CheckoutLicense(ctx, &licensemanager.CheckoutLicenseInput{
		ProductSKU:     aws.String(in.ProductSKU),
		CheckoutType:   lmtypes.CheckoutTypeProvisional,
		KeyFingerprint: aws.String(in.KeyFingerprint),
		ClientToken:    aws.String(in.ClientToken),
		Entitlements:   entitlements,
	})
	if err != nil {
		return Checkout{}, err
	}
	var names []string
	for _, e := range out.EntitlementsAllowed {
		if e.Name != nil && *e.Name != "" {
			names = append(names, *e.Name)
		}
	}
	return Checkout{Names: names, LicenseConsumptionToken: aws.ToString(out.LicenseConsumptionToken), Expiration: aws.ToString(out.Expiration)}, nil
}

// CheckInLicense releases a consumed seat.
func (c AWSClient) CheckInLicense(ctx context.Context, token, region string) error {
	client, err := c.client(ctx, region)
	if err != nil {
		return err
	}
	_, err = client.CheckInLicense(ctx, &licensemanager.CheckInLicenseInput{LicenseConsumptionToken: aws.String(token)})
	return err
}
