package platform

import (
	"context"
	"errors"
	"strings"
	"testing"

	"dingodocs/internal/apperr"
	"dingodocs/internal/email"
)

type brokenMail struct{}

func (brokenMail) SendAuthentication(context.Context, string, string, email.Purpose) error {
	return errors.New("dial tcp 10.0.0.9:587: connection refused")
}

// The person inviting learns that the email failed, without mail details, and
// no invitation stays behind that nobody received.
func TestInvitationSaysThatTheEmailFailed(t *testing.T) {
	f := newFixture(t)
	org, owner := f.org("Mail down"), f.user("Mail Owner")
	f.member(org, owner, "organisation_owner")
	f.d.Email = brokenMail{}
	err := f.d.DB.WithTenant(context.Background(), org, func(ctx context.Context) error {
		_, err := f.h.CreateSecureInvitation(ctx, SecurityActor{OrganisationID: org, UserID: owner}, "new@test.invalid", "consultant")
		return err
	})
	e, ok := apperr.As(err)
	if !ok || !strings.Contains(e.Message, "invitation email could not be sent") || strings.Contains(e.Message, "10.0.0.9") {
		t.Fatalf("message: %v", err)
	}
	var open int
	if err := f.pool.QueryRow(context.Background(), `select count(*)::int from organisation_invitations where organisation_id = $1 and revoked_at is null`, org).Scan(&open); err != nil || open != 0 {
		t.Fatalf("%d invitations stayed open (%v)", open, err)
	}
}
