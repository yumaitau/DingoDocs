package integrationsops

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/events"
)

type audienceFixture struct {
	*fixture
	owner, actor, member, nonMember, clientA, clientB string
	engagementA, engagementB                          string
}

// domain-events.integration.test.ts fixture: two clients/engagements, staff
// on engagement A, a staff member only on B, and a client user per engagement.
func newAudienceFixture(t *testing.T) *audienceFixture {
	f := newFixture(t, nil)
	a := &audienceFixture{fixture: f, owner: f.owner}
	a.actor, a.member, a.nonMember, a.clientA, a.clientB = f.user(), f.user(), f.user(), f.user(), f.user()
	f.member(f.org, a.actor, "engagement_manager")
	f.member(f.org, a.member, "consultant")
	f.member(f.org, a.nonMember, "consultant")
	f.member(f.org, a.clientA, "client_user")
	f.member(f.org, a.clientB, "client_administrator")
	cA, cB := uuid.NewString(), uuid.NewString()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $3, 'Client A'), ($2, $3, 'Client B')`, cA, cB, f.org)
	a.engagementA, a.engagementB = uuid.NewString(), uuid.NewString()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values
($1, $3, $4, 'Client A assessment', $5, 'Web application'), ($2, $3, $6, 'Client B assessment', $7, 'Cloud')`,
		a.engagementA, a.engagementB, f.org, cA, "EVA-"+a.engagementA[:8], cB, "EVB-"+a.engagementB[:8])
	f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values
($1, $2, $3, 'engagement_manager'), ($1, $2, $4, 'consultant'), ($1, $5, $6, 'consultant')`,
		f.org, a.engagementA, a.actor, a.member, a.engagementB, a.nonMember)
	contactA, contactB := uuid.NewString(), uuid.NewString()
	f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values
($1, $3, $4, $5, 'Client A user', $6), ($2, $3, $7, $8, 'Client B admin', $9)`,
		contactA, contactB, f.org, cA, a.clientA, a.clientA+"@test.invalid", cB, a.clientB, a.clientB+"@test.invalid")
	f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id) values ($1, $2, $3), ($1, $4, $5)`,
		f.org, a.engagementA, contactA, a.engagementB, contactB)
	return a
}

func (a *audienceFixture) recipients(title string) map[string]bool {
	out := map[string]bool{}
	rows, err := a.pool.Query(context.Background(), `select user_id::text from notifications where organisation_id = $1 and title = $2`, a.org, title)
	if err != nil {
		a.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		rows.Scan(&id)
		out[id] = true
	}
	return out
}

func sameSet(got map[string]bool, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, w := range want {
		if !got[w] {
			return false
		}
	}
	return true
}

func TestClientVisibleEventsReachOnlyThatEngagement(t *testing.T) {
	a := newAudienceFixture(t)
	title := "Report published: A " + uuid.NewString()
	(&Emitter{S: a.svc}).Emit(context.Background(), events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "report.published", Title: title, EngagementID: a.engagementA,
	})
	if got := a.recipients(title); !sameSet(got, a.owner, a.member, a.clientA) {
		t.Fatalf("recipients %v", got)
	}
}

// Staff, chat channels and webhooks heard about the report when it was
// published, so sharing it later reaches only the client's inbox.
func TestInboxOnlyClientEventSkipsStaffAndWebhooks(t *testing.T) {
	a := newAudienceFixture(t)
	title := "Report published: shared later " + uuid.NewString()
	deliveries := func() (n int) {
		if err := a.svc.D.DB.Pool.QueryRow(context.Background(), `select (select count(*) from webhook_deliveries where organisation_id = $1) + (select count(*) from notification_deliveries where organisation_id = $1)`, a.org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := a.svc.D.DB.Pool.Exec(context.Background(), `insert into notification_channels (organisation_id, name, provider, enabled, configuration_encrypted) values ($1, 'Mail', 'smtp', true, '')`, a.org); err != nil {
		t.Fatal(err)
	}
	before := deliveries()
	(&Emitter{S: a.svc}).Emit(context.Background(), events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "report.published", Title: title, EngagementID: a.engagementA,
		Audience: events.AudienceClient, InboxOnly: true,
	})
	if got := a.recipients(title); !sameSet(got, a.clientA) {
		t.Fatalf("recipients %v", got)
	}
	if after := deliveries(); after != before {
		t.Fatalf("deliveries %d, want %d", after, before)
	}
}

func TestInternalEngagementEventsSkipNonMembersAndClients(t *testing.T) {
	a := newAudienceFixture(t)
	title := "Finding F-001 transitioned " + uuid.NewString()
	(&Emitter{S: a.svc}).Emit(context.Background(), events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "finding.transitioned", Title: title, EngagementID: a.engagementA,
	})
	if got := a.recipients(title); !sameSet(got, a.owner, a.member) {
		t.Fatalf("recipients %v", got)
	}
}

func TestClientsNeverNotifiedWithoutEngagement(t *testing.T) {
	a := newAudienceFixture(t)
	title := "Client-safe orphan " + uuid.NewString()
	(&Emitter{S: a.svc}).Emit(context.Background(), events.WithClientAudience(events.Event{
		OrganisationID: a.org, EventType: "retest.completed", Title: title,
	}))
	got := a.recipients(title)
	if got[a.clientA] || got[a.clientB] || !got[a.nonMember] {
		t.Fatalf("recipients %v", got)
	}
}

// The comment-reply case of domain-events.integration.test.ts drives
// createComment/replyComment (portal's comments port); here the same
// audience rule is exercised directly: a team-only reply stays internal and
// a client-visible reply (withClientAudience) reaches the engagement's
// client only.
func TestCommentRepliesFanOutToClientsOnlyWhenClientVisible(t *testing.T) {
	a := newAudienceFixture(t)
	e := &Emitter{S: a.svc}
	team := "Team reply " + uuid.NewString()
	no := false
	e.Emit(context.Background(), events.Event{OrganisationID: a.org, ActorUserID: a.actor, EventType: "comment.replied", Title: team, EngagementID: a.engagementA, ClientSafe: &no})
	if got := a.recipients(team); !sameSet(got, a.owner, a.member) {
		t.Fatalf("team reply %v", got)
	}
	client := "Client reply " + uuid.NewString()
	e.Emit(context.Background(), events.WithClientAudience(events.Event{OrganisationID: a.org, ActorUserID: a.actor, EventType: "comment.replied", Title: client, EngagementID: a.engagementA}))
	got := a.recipients(client)
	if !got[a.clientA] || got[a.clientB] || got[a.nonMember] {
		t.Fatalf("client reply %v", got)
	}
}

// Emit inside a tenant transaction must not abort the caller even when a
// step fails, and webhook/channel fan-out happens in the same transaction.
func TestEmitIsGuardedInsideTenantScopeAndFansOut(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	ctx := context.Background()
	if _, err := f.svc.CreateWebhook(ctx, f.actor(), WebhookInput{Name: "All events", URL: "https://8.8.8.8/all", Events: []string{"*"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "Slack", Provider: "slack", Configuration: ChannelConfiguration{URL: "https://8.8.8.8/slack"}}); err != nil {
		t.Fatal(err)
	}
	err := f.deps.DB.WithTenant(ctx, f.org, func(ctx context.Context) error {
		e := &Emitter{S: f.svc}
		e.Emit(ctx, events.Event{OrganisationID: f.org, EventType: "BAD TYPE", Title: "x"}) // invalid: logged, skipped
		e.Emit(ctx, events.Event{OrganisationID: f.org, EventType: "finding.published", Title: "Finding published", ActionURL: "https://evil.example"})
		_, err := f.deps.DB.Q(ctx).Exec(ctx, `select 1`)
		return err
	})
	if err != nil {
		t.Fatalf("caller transaction aborted: %v", err)
	}
	var webhookDeliveries, channelDeliveries int
	var actionURL *string
	f.pool.QueryRow(ctx, `select count(*) from webhook_deliveries where organisation_id = $1 and event_type = 'finding.published'`, f.org).Scan(&webhookDeliveries)
	f.pool.QueryRow(ctx, `select count(*), max(action_url) from notification_deliveries where organisation_id = $1`, f.org).Scan(&channelDeliveries, &actionURL)
	if webhookDeliveries != 1 || channelDeliveries != 1 || actionURL != nil {
		t.Fatalf("webhooks %d channels %d action %v", webhookDeliveries, channelDeliveries, actionURL)
	}
}

func TestInboxSkipsDisabledAndBannedMembers(t *testing.T) {
	a := newAudienceFixture(t)
	disabledUser, bannedUser, expiredBanUser := a.user(), a.user(), a.user()
	a.fixture.member(a.org, disabledUser, "consultant")
	a.fixture.member(a.org, bannedUser, "consultant")
	a.fixture.member(a.org, expiredBanUser, "consultant")
	a.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant'), ($1, $2, $4, 'consultant'), ($1, $2, $5, 'consultant')`,
		a.org, a.engagementA, disabledUser, bannedUser, expiredBanUser)
	a.exec(`update users set disabled_at = now() where id = $1`, disabledUser)
	a.exec(`update users set banned = true where id = $1`, bannedUser)
	a.exec(`update users set banned = true, ban_expires = now() - interval '1 hour' where id = $1`, expiredBanUser)

	title := "Active-only inbox " + uuid.NewString()
	(&Emitter{S: a.svc}).Emit(context.Background(), events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "finding.transitioned", Title: title, EngagementID: a.engagementA,
	})
	got := a.recipients(title)
	if !sameSet(got, a.owner, a.member, expiredBanUser) {
		t.Fatalf("expected disabled/banned members excluded and expired-ban included, got %v", got)
	}
}

func TestPersonalEventsReachOnlyTheNamedPersonsInbox(t *testing.T) {
	a := newAudienceFixture(t)
	a.stubServer(nil)
	ctx := context.Background()
	if _, err := a.svc.CreateWebhook(ctx, a.fixture.actor(), WebhookInput{Name: "All events", URL: "https://8.8.8.8/all", Events: []string{"*"}}); err != nil {
		t.Fatal(err)
	}
	title := "Task assigned to you: retest " + uuid.NewString()
	// The person acting, clients and staff outside the engagement are left out.
	(&Emitter{S: a.svc}).Emit(ctx, events.Event{
		OrganisationID: a.org, ActorUserID: a.actor, EventType: "task.assigned", Title: title, EngagementID: a.engagementA,
		Recipients: []string{a.member, a.actor, a.clientA, a.nonMember},
	})
	if got := a.recipients(title); !sameSet(got, a.member) {
		t.Fatalf("recipients %v", got)
	}
	var deliveries int
	if err := a.pool.QueryRow(ctx, `select count(*) from webhook_deliveries where organisation_id = $1 and event_type = 'task.assigned'`, a.org).Scan(&deliveries); err != nil || deliveries != 0 {
		t.Fatal(deliveries, err)
	}
}
