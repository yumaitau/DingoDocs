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

func TestNextOccurrenceCarriesOverOpenFindingsForRetest(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Retest Owner")
	e.member(org, owner, "organisation_owner")
	client := e.client(org, "Harbour Retest Co")
	e.exec(`update clients set retention_policy = '{"findingDays":30}'::jsonb where id = $1`, client)
	eng := e.engagement(org, client, "complete", "")
	e.exec(`update engagements set recurrence = 'yearly', start_date = '2026-03-01', end_date = '2026-03-14', reference = 'RET-2026' where id = $1`, eng)
	e.exec(`insert into sla_policies (organisation_id, client_id, severity, days) values ($1, $2, 'high', 30)`, org, client)

	asset := httpx.NewUUID()
	e.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier, criticality) values ($1,$2,$3,'API Gateway','application','api.retest.test','high')`, asset, org, eng)

	openID, resolvedID, closedID, acceptedID, deletedID := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, executive_summary, remediation, client_visible, published_at, approved_version, author_id, deleted_at) values
($1,$6,$7,'WEB-001','Open SSRF','published','high','Summary','Fix it',true,now(),1,$8,null),
($2,$6,$7,'WEB-002','Resolved XSS','resolved','medium','Done','Fixed',true,now(),1,$8,null),
($3,$6,$7,'WEB-003','Closed IDOR','closed','high','Done','Fixed',true,now(),1,$8,null),
($4,$6,$7,'WEB-004','Accepted TLS','risk_accepted','low','Accepted','None',true,now(),1,$8,null),
($5,$6,$7,'WEB-005','Deleted FP','draft','low','FP','None',false,null,null,$8,now())`,
		openID, resolvedID, closedID, acceptedID, deletedID, org, eng, owner)
	e.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1,$2,$3)`, org, openID, asset)

	r := e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{
		"engagementId":      eng,
		"carryOverFindings": "on",
	}, e.sessionCookie(owner, org), "")
	next := stringify(e.scalar(`select id::text from engagements where organisation_id = $1 and id <> $2`, org, eng))
	if r.Status != 200 || r.Body["redirect"] != "/engagements/"+next {
		t.Fatal(r.Status, string(r.Raw), next)
	}

	// Only the open finding carries over, as a fresh unshared draft ready for retest with SLA due_at set.
	if got := e.scalar(`select string_agg(concat_ws('|', identifier, title, status::text, severity::text, client_visible::text, coalesce(retest_status,''), coalesce(published_at::text,'none'), (due_at is not null)::text, source_provenance->>'channel', source_provenance->>'sourceEngagementReference'), ',')
from findings where engagement_id = $1`, next); got != "WEB-001|Open SSRF|draft|high|false|pending_retest|none|true|carry_over|RET-2026" {
		t.Fatalf("carried findings = %v", got)
	}
	// Linked to the newly carried-over asset on the new engagement, not the old asset row.
	if got := e.scalar(`select concat_ws('|', count(*)::text, bool_and(a.engagement_id = $1)::text, string_agg(a.identifier, ','))
from finding_assets fa join findings f on f.id = fa.finding_id join assets a on a.id = fa.asset_id
where f.engagement_id = $1`, next); got != "1|true|api.retest.test" {
		t.Fatalf("carried finding assets = %v", got)
	}
	// Has an initial v1 snapshot recording where it came from.
	if got := e.scalar(`select concat_ws('|', fv.version::text, fv.change_summary)
from finding_versions fv join findings f on f.id = fv.finding_id where f.engagement_id = $1`, next); got != "1|Carried over from RET-2026" {
		t.Fatalf("carried finding version = %v", got)
	}
	// Client policy has findingDays=30 and no engagementDays: carried finding gets a finding retention deadline while engagement stays null.
	if got := e.scalar(`select concat_ws('|', (e.retain_until is null)::text, (f.retain_until is not null)::text)
from engagements e join findings f on f.engagement_id = e.id where e.id = $1`, next); got != "true|true" {
		t.Fatalf("retention policy application (engNull|findingSet) = %v, want true|true", got)
	}
}
