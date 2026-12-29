package engagements

import (
	"testing"

	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
)

func TestNextOccurrenceCarriesOverScopeAssetsAndTeam(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, tester, gone, contact := e.user("Repeat Owner"), e.user("Repeat Tester"), e.user("Repeat Leaver"), e.user("Repeat Contact")
	e.member(org, owner, "organisation_owner")
	e.member(org, tester, "consultant")
	e.member(org, gone, "consultant")
	e.member(org, contact, "client_user")
	client := e.client(org, "Harbour Repeat Co")
	eng := e.engagement(org, client, "testing", "")
	e.exec(`update engagements set recurrence = 'quarterly', start_date = '2026-01-05', end_date = '2026-01-16', reference = 'REP-1' where id = $1`, eng)
	e.engagementMember(org, eng, tester, "lead_consultant")
	e.engagementMember(org, eng, gone, "consultant")
	e.exec(`update organisation_members set deleted_at = now() where user_id = $1`, gone)

	approved, draft, item, live, removed := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, created_by) values ($1,$3,$4,1,'approved',$5), ($2,$3,$4,2,'draft',$5)`, approved, draft, org, eng, owner)
	e.exec(`insert into scope_items (id, organisation_id, engagement_id, scope_version_id, name, type, value, scope_status, exclusion_reason, testing_restrictions, approved_methods) values
($1,$3,$4,$5,'Portal','Web','portal.test','in_scope',null,'No DoS','{Manual}'),
($2,$3,$4,$5,'Legacy','Host','old.test','excluded','Fragile',null,'{}')`, item, httpx.NewUUID(), org, eng, approved)
	e.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value, scope_status) values ($1,$2,$3,'Unapproved','Host','new.test','in_scope')`, org, eng, draft)
	e.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier, criticality, deleted_at) values ($1,$3,$4,'Portal','Web','portal.test','high',null), ($2,$3,$4,'Gone','Host','gone.test',null,now())`, live, removed, org, eng)
	e.exec(`insert into asset_scope_items (organisation_id, asset_id, scope_item_id) values ($1,$2,$3)`, org, live, item)

	sent := &events.Recorder{}
	e.deps.Events = sent
	r := e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{"engagementId": eng}, e.sessionCookie(owner, org), "")
	next := stringify(e.scalar(`select id::text from engagements where organisation_id = $1 and id <> $2`, org, eng))
	if r.Status != 200 || r.Body["redirect"] != "/engagements/"+next {
		t.Fatal(r.Status, string(r.Raw), next)
	}
	for what, c := range map[string]struct{ sql, want string }{
		"scope version": {`select concat_ws('|', version, status, change_summary, approved_by) from scope_versions where engagement_id = $1`, "1|draft|Carried over from REP-1"},
		"scope items": {`select string_agg(concat_ws('|', name, value, scope_status, exclusion_reason, testing_restrictions, array_to_string(approved_methods, '+')), ',' order by name) from scope_items where engagement_id = $1`,
			"Legacy|old.test|excluded|Fragile|,Portal|portal.test|in_scope|No DoS|Manual"},
		"assets": {`select string_agg(concat_ws('|', a.name, a.identifier, a.criticality, i.value), ',') from assets a left join asset_scope_items l on l.asset_id = a.id
left join scope_items i on i.id = l.scope_item_id and i.engagement_id = a.engagement_id where a.engagement_id = $1`, "Portal|portal.test|high|portal.test"},
		"team": {`select string_agg(u.name || '|' || em.role, ',' order by u.name) from engagement_members em join users u on u.id = em.user_id where em.engagement_id = $1`,
			"Repeat Owner|engagement_manager,Repeat Tester|lead_consultant"},
		"portal access": {`select count(*)::text from engagement_contacts where engagement_id = $1`, "0"},
	} {
		if got := e.scalar(c.sql, next); got != c.want {
			t.Errorf("%s = %v, want %s", what, got, c.want)
		}
	}
	if len(sent.Events) != 1 || len(sent.Events[0].Recipients) != 1 || sent.Events[0].Recipients[0] != tester || sent.Events[0].ActionURL != "/engagements/"+next {
		t.Errorf("the team that carried over should be told: %+v", sent.Events)
	}
	// The source keeps its own records.
	if got := e.scalar(`select concat_ws('|', (select count(*) from scope_items where engagement_id = $1), (select count(*) from assets where engagement_id = $1), (select count(*) from asset_scope_items where asset_id = $2))`, eng, live); got != "3|2|1" {
		t.Fatal(got)
	}
	// With no scope or assets there is nothing to carry, and that is fine.
	bare := e.engagement(org, client, "testing", "")
	e.exec(`update engagements set start_date = '2026-01-05', end_date = '2026-01-06' where id = $1`, bare)
	if r := e.do("POST", "/api/app/engagements/set-engagement-recurrence", map[string]any{"engagementId": bare, "recurrence": "yearly"}, e.sessionCookie(owner, org), ""); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{"engagementId": bare}, e.sessionCookie(owner, org), ""); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if got := e.scalar(`select string_agg(start_date::text, ',' order by start_date) from engagements where organisation_id = $1 and recurrence = 'yearly'`, org); got != "2026-01-05,2027-01-05" {
		t.Fatal("yearly occurrence", got)
	}
	if n := e.scalar(`select count(*)::int from scope_versions where organisation_id = $1`, org); n != int32(3) {
		t.Fatal("an empty scope version was created", n)
	}
}
