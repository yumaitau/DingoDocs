package objstore

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
)

type staticToken struct{}

func (staticToken) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "test", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// userDelegationCredentialForTest obtains a real UserDelegationCredential
// (its constructor is internal to the SDK) from a fake Get User Delegation
// Key endpoint, mirroring the TS test's injected delegation key.
func userDelegationCredentialForTest(start, expiry time.Time) *service.UserDelegationCredential {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><UserDelegationKey><SignedOid>11111111-2222-3333-4444-555555555555</SignedOid><SignedTid>66666666-7777-8888-9999-aaaaaaaaaaaa</SignedTid><SignedStart>%s</SignedStart><SignedExpiry>%s</SignedExpiry><SignedService>b</SignedService><SignedVersion>2024-11-04</SignedVersion><Value>%s</Value></UserDelegationKey>`,
			start.UTC().Format(sas.TimeFormat), expiry.UTC().Format(sas.TimeFormat), demoAccountKey)
	}))
	defer server.Close()
	options := &service.ClientOptions{}
	options.Transport = server.Client()
	options.InsecureAllowCredentialWithHTTP = true
	client, err := service.NewClient(server.URL+"/", staticToken{}, options)
	if err != nil {
		panic(err)
	}
	credential, err := client.GetUserDelegationCredential(context.Background(), service.KeyInfo{
		Start:  strPtr(start.UTC().Format(sas.TimeFormat)),
		Expiry: strPtr(expiry.UTC().Format(sas.TimeFormat)),
	}, nil)
	if err != nil {
		panic(err)
	}
	return credential
}

func strPtr(s string) *string { return &s }
