package authfederation

import (
	"context"

	"dingodocs/internal/app"
)

// scimAdmin implements app.ScimAdmin for platform's settings actions, so
// SCIM token issue and domain verification (claim check, advisory lock,
// audit) have exactly one implementation.
type scimAdmin struct {
	scim    *ScimService
	domains *DomainService
}

var _ app.ScimAdmin = scimAdmin{}

// CreateScimToken mirrors createScimToken inside one transaction (the TS
// ran the revoke + insert + audit on the owner connection).
func (a scimAdmin) CreateScimToken(ctx context.Context, organisationID, userID string) (string, error) {
	var token string
	err := a.scim.DB.Tx(ctx, func(ctx context.Context) error {
		var err error
		_, token, _, err = a.scim.CreateScimToken(ctx, organisationID, userID)
		return err
	})
	return token, err
}

func (a scimAdmin) AddScimDomain(ctx context.Context, organisationID, userID, input string) (string, string, error) {
	entry, err := a.domains.AddScimDomain(ctx, DomainActor{organisationID, userID}, input)
	return entry.Domain, entry.Token, err
}

func (a scimAdmin) VerifyScimDomain(ctx context.Context, organisationID, userID, input string) (string, error) {
	entry, err := a.domains.VerifyScimDomain(ctx, DomainActor{organisationID, userID}, input)
	return entry.Domain, err
}

func (a scimAdmin) RemoveScimDomain(ctx context.Context, organisationID, userID, input string) error {
	return a.domains.RemoveScimDomain(ctx, DomainActor{organisationID, userID}, input)
}

// NewScimAdmin builds the port. resolver nil = system DNS (tests inject one).
func NewScimAdmin(d *app.Deps, resolver TxtResolver) app.ScimAdmin {
	return scimAdmin{
		scim:    &ScimService{DB: d.DB, Audit: d.Audit},
		domains: &DomainService{DB: d.DB, Audit: d.Audit, Resolver: resolver},
	}
}
