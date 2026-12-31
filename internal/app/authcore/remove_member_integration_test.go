package authcore_test

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/authz"
)

func TestRemovingAMemberEndsTheirAccess(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	port := securityPort(h)
	org, other := h.createOrg("Leavers org"), h.createOrg("Leavers other org")
	email := unique("leaver")
	owner, admin, leaver := h.createUser(unique("owner"), pw, true, false), h.createUser(unique("admin"), pw, true, false), h.createUser(email, pw, true, false)
	platform := h.createUser(unique("platform"), pw, true, false)
	h.addMember(org, owner, "organisation_owner")
	h.addMember(org, admin, "organisation_administrator")
	h.addMember(org, leaver, "consultant")
	h.addMember(org, platform, "platform_administrator")
	h.addMember(other, leaver, "consultant")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	client, engagement, contact := uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Leavers client')`, client, org)
	exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Leavers engagement', 'LEAVE-1', 'Web')`, engagement, org, client)
	exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant'), ($1, $2, $4, 'consultant')`, org, engagement, leaver, admin)
	exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values ($1, $2, $3, $4, 'Leaver', $5)`, contact, org, client, leaver, email)
	exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id) values ($1, $2, $3)`, org, engagement, contact)
	for _, id := range []string{org, other} {
		exec(`insert into api_keys (organisation_id, name, kind, user_id, key_prefix, key_hash, scopes, created_by) values ($1, 'mine', 'personal', $2, 'dd_pat_x', $3, '{}', $2)`, id, leaver, uuid.NewString())
	}

	actor := func(id string) authz.Actor { return authz.Actor{OrganisationID: org, UserID: id} }
	for _, c := range []struct{ actor, target, want string }{
		{admin, admin, "You cannot remove yourself. Ask another administrator."},
		{admin, owner, "Cannot remove a more privileged member"},
		{leaver, admin, "Cannot remove a more privileged member"},
		{platform, owner, "Cannot remove the last organisation owner"},
		{admin, uuid.NewString(), "User is not an active organisation member"},
	} {
		if got := domainMessage(port.RemoveOrganisationMember(ctx, actor(c.actor), c.target)); got != c.want {
			t.Fatalf("got %q, want %q", got, c.want)
		}
	}

	// An invitation that was never used must not survive the removal.
	unused := h.invitation(org, email, "organisation_administrator", owner)
	session := h.signIn(email, pw, ip(71))
	otherDevice := h.signIn(email, pw, ip(72))
	left := func() (out string) {
		t.Helper()
		if err := h.pool.QueryRow(ctx, `select concat_ws('|',
  (select string_agg(o.name, ',') from organisation_members m join organisations o on o.id = m.organisation_id where m.user_id = $1 and m.deleted_at is null),
  (select count(*) from engagement_members where user_id = $1 and deleted_at is null),
  (select count(*) from engagement_contacts where contact_id = $2),
  (select string_agg(o.name, ',') from api_keys k join organisations o on o.id = k.organisation_id where k.user_id = $1 and k.revoked_at is null))`, leaver, contact).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if err := port.RemoveOrganisationMember(ctx, actor(admin), leaver); err != nil {
		t.Fatal(err)
	}
	if n := h.auditCount(`organisation_id=$1 and actor_id=$2 and target_type='engagement' and target_id=$3 and action='portal.access_revoked'
and metadata->>'contactId'=$4 and metadata->>'portalUserId'=$5 and metadata ? 'accessLevel'`, org, admin, engagement, contact, leaver); n != 1 {
		t.Fatal("missing portal revocation", n)
	}
	if got := left(); got != "Leavers other org|0|0|Leavers other org" {
		t.Fatal(got)
	}
	r := session.do("GET", "/api/app/session", nil, nil)
	if o, _ := r.body["organisation"].(map[string]any); r.status != 200 || (o != nil && o["id"] == org) {
		t.Fatal("still signed in to the organisation", r.raw)
	}
	if n := h.auditCount(`organisation_id = $1 and action = 'organisation.member.removed' and actor_id = $2 and target_id = $3 and metadata->>'engagementsEnded' = '1' and metadata->>'apiAccessEnded' = '1'`, org, admin, leaver); n != 1 {
		t.Fatal("audit", n)
	}
	if got := domainMessage(port.RemoveOrganisationMember(ctx, actor(admin), leaver)); got != "User is not an active organisation member" {
		t.Fatal(got)
	}

	if r := session.do("POST", "/api/app/authcore/invite/"+unused+"/accept", map[string]any{}, nil); r.status != 422 {
		t.Fatalf("an invitation from before the removal let them back in: %d %s", r.status, r.raw)
	}

	// Coming back restores nothing but what the new invitation grants:
	// accepting via HTTP rotates the active browser session so the member is
	// not stuck on session_revoked, while any other pre-removal device stays
	// revoked in the rejoined organisation.
	invToken := h.invitation(org, email, "read_only", owner)
	acc := session.do("POST", "/api/app/authcore/invite/"+invToken+"/accept", map[string]any{}, nil)
	if acc.status != 200 || !setsSessionCookie(acc) {
		t.Fatalf("accept re-invitation => %d %s (setsSessionCookie=%v)", acc.status, acc.raw, setsSessionCookie(acc))
	}
	r2 := session.do("GET", "/api/app/session", nil, nil)
	if r2.status != 200 || r2.body["revoked"] == true {
		t.Fatalf("re-invited member session revoked: %d %s", r2.status, r2.raw)
	}
	if o, _ := r2.body["organisation"].(map[string]any); o == nil || o["organisationId"] != org || o["role"] != "read_only" {
		t.Fatalf("re-invited member organisation = %v, want %s read_only", r2.body["organisation"], org)
	}
	// The second pre-removal session must stay revoked for the rejoined organisation.
	rOther := otherDevice.do("GET", "/api/app/session", nil, map[string]string{
		"Cookie": "dingodocs_active_organisation=" + org,
	})
	if rOther.status != 200 || rOther.body["revoked"] != true {
		t.Fatalf("second pre-removal session should stay revoked in rejoined org: %d %s", rOther.status, rOther.raw)
	}
	var role string
	if err := h.pool.QueryRow(ctx, `select role from organisation_members where organisation_id = $1 and user_id = $2 and deleted_at is null`, org, leaver).Scan(&role); err != nil || role != "read_only" {
		t.Fatal(role, err)
	}
	var engagements int
	if err := h.pool.QueryRow(ctx, `select count(*) from engagement_members where user_id = $1 and deleted_at is null`, leaver).Scan(&engagements); err != nil || engagements != 0 {
		t.Fatal(engagements, err)
	}
	// With another owner in place, an owner can be removed.
	h.addMember(org, h.createUser(unique("owner2"), pw, true, false), "organisation_owner")
	if err := port.RemoveOrganisationMember(ctx, actor(platform), owner); err != nil {
		t.Fatal(err)
	}
}

// Session start times come from the application's clock, so removal has to
// revoke against the same clock even when the database's runs behind.
func TestRemovalRevokesSessionsWhenTheDatabaseClockIsBehind(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	// Unqualified now() in application SQL resolves to this one, an hour slow.
	schema := "slowclock_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, `create schema `+schema+`;
create function `+schema+`.now() returns timestamptz language sql stable as $f$ select pg_catalog.now() - interval '1 hour' $f$;
grant usage on schema `+schema+` to public`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(ctx, dsn)
		if err == nil {
			_, _ = c.Exec(ctx, `drop schema `+schema+` cascade`)
			_ = c.Close(ctx)
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema+",public,pg_catalog")
	u.RawQuery = q.Encode()
	t.Setenv("TEST_DATABASE_URL", u.String())

	h := newHarness(t, nil)
	port := securityPort(h)
	org := h.createOrg("Slow clock org")
	email := unique("leaver")
	owner, leaver := h.createUser(unique("owner"), pw, true, false), h.createUser(email, pw, true, false)
	h.addMember(org, owner, "organisation_owner")
	h.addMember(org, leaver, "consultant")
	session := h.signIn(email, pw, ip(73))
	if err := port.RemoveOrganisationMember(ctx, authz.Actor{OrganisationID: org, UserID: owner}, leaver); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `update organisation_members set deleted_at = null where organisation_id = $1 and user_id = $2`, org, leaver); err != nil {
		t.Fatal(err)
	}
	r := session.do("GET", "/api/app/session", nil, map[string]string{"Cookie": "dingodocs_active_organisation=" + org})
	if r.status != 200 || r.body["revoked"] != true {
		t.Fatalf("a session from before the removal is accepted: %d %s", r.status, r.raw)
	}
}
