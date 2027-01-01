package authcore_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/authz"
)

// A second invitation replaces the first, members cannot be invited, and the
// invited person is told why a link no longer works.
func TestInvitationLinksStayInStepWithTheLatestDecision(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	port := securityPort(h)
	org := h.createOrg("Invitation org")
	ownerEmail, inviteeEmail := unique("owner"), unique("invitee")
	owner := h.createUser(ownerEmail, pw, true, false)
	admin := h.createUser(unique("admin"), pw, true, false)
	invitee := h.createUser(inviteeEmail, pw, true, false)
	h.addMember(org, owner, "organisation_owner")
	h.addMember(org, admin, "organisation_administrator")
	ownerActor := authz.Actor{OrganisationID: org, UserID: owner}
	adminActor := authz.Actor{OrganisationID: org, UserID: admin}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	tokenOf := func() string {
		link := h.mail.last(inviteeEmail)
		return link[strings.LastIndex(link, "/")+1:]
	}

	if _, err := port.CreateSecureInvitation(ctx, ownerActor, ownerEmail, "consultant"); !strings.Contains(domainMessage(err), "already a member") {
		t.Fatal("invited an existing member:", err)
	}

	// The owner offers a privileged role; an administrator may not withdraw it.
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, inviteeEmail, "organisation_owner"); err != nil {
		t.Fatal(err)
	}
	if gotOrg := h.mail.lastOrg(inviteeEmail); gotOrg != "Invitation org" {
		t.Fatalf("invitation email org = %q, want %q", gotOrg, "Invitation org")
	}
	ownerRole := tokenOf()
	if _, err := port.CreateSecureInvitation(ctx, adminActor, inviteeEmail, "consultant"); !strings.Contains(domainMessage(err), "more privileged role") {
		t.Fatal("replaced a more privileged invitation:", err)
	}
	// If sending a replacement email fails, the earlier working link must stay
	// valid and no undelivered pending replacement may be left behind.
	h.mail.setFailNext(errors.New("smtp connection refused"))
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, inviteeEmail, "consultant"); !strings.Contains(domainMessage(err), "invitation email could not be sent") {
		t.Fatal("delivery failure must say that the email was not sent:", err)
	}
	c := h.signIn(inviteeEmail, pw, ip(211))
	lookup := func(token string) (int, map[string]any, string) {
		r := c.do("GET", "/api/app/authcore/invite/"+token, nil, nil)
		return r.status, r.body, r.raw
	}
	if status, body, raw := lookup(ownerRole); status != 200 || body["role"] != "organisation_owner" {
		t.Fatalf("earlier link broke after failed re-invite email: %d %s", status, raw)
	}
	var pendingAfterFail int
	if err := h.pool.QueryRow(ctx, `select count(*) from organisation_invitations where organisation_id = $1 and email = $2 and accepted_at is null and revoked_at is null`, org, inviteeEmail).Scan(&pendingAfterFail); err != nil || pendingAfterFail != 1 {
		t.Fatalf("pending after failed delivery = %d (err %v), want 1", pendingAfterFail, err)
	}
	// The owner corrects the role (email succeeds): the first link must stop working.
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, inviteeEmail, "consultant"); err != nil {
		t.Fatal(err)
	}
	consultant := tokenOf()
	if n := h.auditCount(`organisation_id = $1 and action = 'invitation.revoked' and metadata->>'replaced' = 'true'`, org); n != 1 {
		t.Fatal("replacement audit", n)
	}
	if status, _, raw := lookup(ownerRole); status == 200 || !strings.Contains(raw, "withdrawn or replaced") {
		t.Fatal(status, raw)
	}
	if status, body, raw := lookup(consultant); status != 200 || body["organisationName"] != "Invitation org" || body["role"] != "consultant" {
		t.Fatal(status, raw)
	}
	if status, _, raw := lookup(uuid.NewString() + uuid.NewString()); status == 200 || !strings.Contains(raw, "is not for "+inviteeEmail) {
		t.Fatal(status, raw)
	}
	// Somebody else signed in learns nothing about the invitation.
	other := h.signIn(ownerEmail, pw, ip(212))
	if r := other.do("GET", "/api/app/authcore/invite/"+consultant, nil, nil); r.status == 200 || strings.Contains(r.raw, "Invitation org") {
		t.Fatal(r.status, r.raw)
	}

	exec(`update organisation_invitations set expires_at = now() - interval '1 minute' where email = $1 and revoked_at is null`, inviteeEmail)
	if status, _, raw := lookup(consultant); status == 200 || !strings.Contains(raw, "has expired") {
		t.Fatal(status, raw)
	}

	// An accepted invitation is reported as already a member.
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, inviteeEmail, "consultant"); err != nil {
		t.Fatal(err)
	}
	fresh := tokenOf()
	if _, err := port.AcceptSecureInvitation(ctx, invitee, inviteeEmail, fresh); err != nil {
		t.Fatal(err)
	}
	if status, body, raw := lookup(fresh); status != 200 || body["alreadyMember"] != true {
		t.Fatal(status, raw)
	}
	var live int
	if err := h.pool.QueryRow(ctx, `select count(*) from organisation_invitations where organisation_id = $1 and accepted_at is null and revoked_at is null`, org).Scan(&live); err != nil || live != 0 {
		t.Fatal("pending invitations left", live, err)
	}

	// Overlapping re-invites: if a slow earlier send (A) finishes after a newer
	// re-invite (B) has already been delivered, B already revoked A, so A's
	// reconciliation must not revoke B and B remains usable.
	overlapEmail := unique("overlap")
	h.createUser(overlapEmail, pw, true, false)
	var tokenA, tokenB string
	firstSend := true
	h.mail.setOnSend(func(to, link, _ string) error {
		if to != overlapEmail {
			return nil
		}
		if firstSend {
			firstSend = false
			tokenA = link[strings.LastIndex(link, "/")+1:]
			// While send A is still in flight, owner issues a newer re-invite (B) that succeeds.
			if _, err := port.CreateSecureInvitation(ctx, ownerActor, overlapEmail, "reviewer"); err != nil {
				return err
			}
			return nil
		}
		tokenB = link[strings.LastIndex(link, "/")+1:]
		return nil
	})
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, overlapEmail, "consultant"); err != nil {
		t.Fatal("overlapping invite A:", err)
	}
	oc := h.signIn(overlapEmail, pw, ip(213))
	if r := oc.do("GET", "/api/app/authcore/invite/"+tokenA, nil, nil); r.status == 200 || !strings.Contains(r.raw, "withdrawn or replaced") {
		t.Fatalf("slow earlier invite A should be withdrawn: %d %s", r.status, r.raw)
	}
	if r := oc.do("GET", "/api/app/authcore/invite/"+tokenB, nil, nil); r.status != 200 || r.body["role"] != "reviewer" {
		t.Fatalf("newer invite B must remain working: %d %s", r.status, r.raw)
	}

	// Overlapping re-invites where the newer send (B) fails delivery: A must stay
	// usable (and still revoke older link O) instead of being revoked while B is
	// still unsent.
	overlapFailEmail := unique("overlap-fail")
	h.createUser(overlapFailEmail, pw, true, false)
	h.mail.setOnSend(nil)
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, overlapFailEmail, "organisation_owner"); err != nil {
		t.Fatal("initial owner invite O:", err)
	}
	linkO := h.mail.last(overlapFailEmail)
	tokenO := linkO[strings.LastIndex(linkO, "/")+1:]
	var tokenA2 string
	firstFailOverlap := true
	h.mail.setOnSend(func(to, link, _ string) error {
		if to != overlapFailEmail {
			return nil
		}
		if firstFailOverlap {
			firstFailOverlap = false
			tokenA2 = link[strings.LastIndex(link, "/")+1:]
			// Start a newer invite B whose delivery fails while A is still in flight.
			if _, err := port.CreateSecureInvitation(ctx, ownerActor, overlapFailEmail, "reviewer"); err == nil {
				t.Fatal("expected newer invite B to fail delivery")
			}
			return nil
		}
		return errors.New("smtp temporary outage")
	})
	defer h.mail.setOnSend(nil)
	if _, err := port.CreateSecureInvitation(ctx, ownerActor, overlapFailEmail, "consultant"); err != nil {
		t.Fatal("overlapping invite A2:", err)
	}
	ofc := h.signIn(overlapFailEmail, pw, ip(214))
	if r := ofc.do("GET", "/api/app/authcore/invite/"+tokenO, nil, nil); r.status == 200 || !strings.Contains(r.raw, "withdrawn or replaced") {
		t.Fatalf("older owner link O must be withdrawn by delivered A2: %d %s", r.status, r.raw)
	}
	if r := ofc.do("GET", "/api/app/authcore/invite/"+tokenA2, nil, nil); r.status != 200 || r.body["role"] != "consultant" {
		t.Fatalf("delivered invite A2 must remain working when newer B fails delivery: %d %s", r.status, r.raw)
	}
}
