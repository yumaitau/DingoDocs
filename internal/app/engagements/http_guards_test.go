package engagements

import (
	"context"
	"net/http"
	"net/http/httptest"

	"dingodocs/internal/httpx"
	"strings"
	"testing"
)

// Every page-data endpoint sat under src/app/(app)/layout.tsx, which sent
// client_user / client_administrator to /portal before the page queried
// anything. A client-role session (including a demoted member who still
// has engagement_members rows) must be refused server-side, not just by the
// SPA GroupGuard.
func TestPageDataRefusesClientRoles(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Owner")
	e.member(org, owner, "organisation_owner")
	client := e.client(org, "Secret client name")
	engagement := e.engagement(org, client, "testing", "")
	e.exec(`insert into sla_policies (organisation_id, client_id, severity, days) values ($1, $2, 'critical', 7)`, org, client)
	e.exec(`insert into tasks (organisation_id, engagement_id, title, created_by) values ($1, $2, 'Internal task', $3)`, org, engagement, owner)

	paths := []string{
		"/clients", "/clients/" + client, "/new-client", "/engagements", "/new-engagement",
		"/engagements/" + engagement, "/engagements/" + engagement + "/workspace",
		"/engagements/" + engagement + "/methodology", "/engagements/" + engagement + "/reports",
		"/engagements/" + engagement + "/qa", "/engagements/" + engagement + "/audit",
		"/schedule", "/programs", "/opportunities", "/runbooks", "/tasks", "/tasks?view=board",
		"/views?resource=tasks", "/views?resource=analytics", "/sla-policies",
	}
	for _, role := range []string{"client_user", "client_administrator"} {
		u := e.user("Demoted " + role)
		e.member(org, u, role)
		// Left over from when the user was internal: TS kept these rows on
		// demotion (account-security updateMemberRole).
		e.engagementMember(org, engagement, u, "consultant")
		cookies := e.sessionCookie(u, org)
		for _, p := range paths {
			r := e.do("GET", "/api/app/engagements"+p, nil, cookies, "")
			if r.Status != http.StatusForbidden || r.errCode() != "permission_denied" {
				t.Errorf("%s %s: %d %s", role, p, r.Status, r.Raw)
			}
			if strings.Contains(string(r.Raw), "Secret client name") || strings.Contains(string(r.Raw), "Internal task") {
				t.Errorf("%s %s leaked data: %s", role, p, r.Raw)
			}
		}
	}
	// Internal roles still get the data (control).
	cookies := e.sessionCookie(owner, org)
	for _, p := range paths {
		if r := e.do("GET", "/api/app/engagements"+p, nil, cookies, ""); r.Status != 200 {
			t.Errorf("owner %s: %d %s", p, r.Status, r.Raw)
		}
	}
	// read_only is an internal role: reaches the layout, but new-client /
	// new-engagement still need the permission.
	ro := e.user("Read only")
	e.member(org, ro, "read_only")
	roCookies := e.sessionCookie(ro, org)
	if r := e.do("GET", "/api/app/engagements/engagements", nil, roCookies, ""); r.Status != 200 {
		t.Errorf("read_only engagements: %d %s", r.Status, r.Raw)
	}
	for _, p := range []string{"/new-client", "/new-engagement"} {
		if r := e.do("GET", "/api/app/engagements"+p, nil, roCookies, ""); r.Status != 403 || r.errCode() != "permission_denied" {
			t.Errorf("read_only %s: %d %s", p, r.Status, r.Raw)
		}
	}
	// Signed out.
	for _, p := range []string{"/sla-policies", "/views?resource=tasks", "/new-client"} {
		if r := e.do("GET", "/api/app/engagements"+p, nil, nil, ""); r.Status != 401 {
			t.Errorf("anon %s: %d", p, r.Status)
		}
	}
}

func TestPlanningSLAAndViewsEndpoints(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, consultant := e.user("Owner"), e.user("Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	e.member(other, owner, "organisation_owner")
	clientA := e.client(org, "Alpha")
	foreign := e.client(other, "Foreign")
	cookies := e.sessionCookie(owner, org)
	post := func(c []*http.Cookie, body map[string]any) resp {
		return e.do("POST", "/api/app/engagements/upsert-sla-policy", body, c, "")
	}
	list := func() []any {
		r := e.do("GET", "/api/app/engagements/sla-policies", nil, cookies, "")
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		return r.Body["rows"].([]any)
	}

	// insert organisation default, then client override, then update in place
	if r := post(cookies, map[string]any{"severity": "high", "days": "30", "clientId": ""}); r.Status != 200 || r.Body["ok"] != true {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(cookies, map[string]any{"severity": "high", "days": "14", "clientId": clientA}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(cookies, map[string]any{"severity": "high", "days": "21", "clientId": clientA}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(cookies, map[string]any{"severity": "critical", "days": "7"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	rows := list()
	if len(rows) != 3 {
		t.Fatal(rows)
	}
	// order by severity (enum order critical < high), then client name
	// (nulls last in Postgres asc).
	want := []struct {
		sev    string
		days   float64
		client any
	}{{"critical", 7, nil}, {"high", 21, "Alpha"}, {"high", 30, nil}}
	for i, w := range want {
		row := rows[i].(map[string]any)
		if row["severity"] != w.sev || row["days"] != w.days || row["clientName"] != w.client {
			t.Errorf("row %d = %v, want %v", i, row, w)
		}
	}
	// key order = the TS select object (id, severity, days, clientId, clientName)
	raw := e.do("GET", "/api/app/engagements/sla-policies", nil, cookies, "").Raw
	first := raw[strings.Index(string(raw), "[")+1:]
	if keys := orderedKeys(t, first[:strings.Index(string(first), "}")+1]); strings.Join(keys, ",") != "id,severity,days,clientId,clientName" {
		t.Error(keys)
	}
	if n := e.scalar(`select count(*)::int from sla_policies where organisation_id = $1`, org); n != int32(3) {
		t.Fatal(n)
	}

	// validation (zod issues) and guards
	for _, c := range []struct {
		body map[string]any
		path string
	}{
		{map[string]any{"severity": "urgent", "days": "5"}, "severity"},
		{map[string]any{"severity": "low", "days": "0"}, "days"},
		{map[string]any{"severity": "low", "days": "3651"}, "days"},
		{map[string]any{"severity": "low"}, "days"},
		{map[string]any{"severity": "low", "days": "1.5"}, "days"},
		{map[string]any{"severity": "low", "days": "5", "clientId": "nope"}, "clientId"},
	} {
		r := post(cookies, c.body)
		if r.Status != 400 || r.errCode() != "validation_error" || !strings.Contains(string(r.Raw), `"`+c.path+`"`) {
			t.Errorf("%v: %d %s", c.body, r.Status, r.Raw)
		}
	}
	if r := post(cookies, map[string]any{"severity": "low", "days": "5", "clientId": foreign}); r.Status != 422 || r.errMessage() != "Client not found" {
		t.Errorf("foreign client: %d %s", r.Status, r.Raw)
	}
	if r := post(e.sessionCookie(consultant, org), map[string]any{"severity": "low", "days": "5"}); r.Status != 403 {
		t.Errorf("consultant upsert: %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", "/api/app/engagements/upsert-sla-policy", map[string]any{"severity": "low", "days": "5"}, nil, ""); r.Status != 401 {
		t.Errorf("anon upsert: %d", r.Status)
	}
	// Other organisation's policies are not listed.
	otherCookies := e.sessionCookie(owner, other)
	if r := e.do("GET", "/api/app/engagements/sla-policies", nil, otherCookies, ""); r.Status != 200 || len(r.Body["rows"].([]any)) != 0 {
		t.Errorf("other org: %d %s", r.Status, r.Raw)
	}

	// views?resource=: the caller's own views for that resource only.
	for _, v := range []struct{ name, resource, filters string }{
		{"Tasks one", "tasks", `{"view":"board"}`}, {"Analytics one", "analytics", `{"period":"30"}`},
	} {
		if r := e.do("POST", "/api/app/engagements/save-view", map[string]any{"name": v.name, "resource": v.resource, "filtersJson": v.filters}, cookies, ""); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
	}
	consultantCookies := e.sessionCookie(consultant, org)
	if r := e.do("POST", "/api/app/engagements/save-view", map[string]any{"name": "Consultant view", "resource": "tasks", "filtersJson": `{}`}, consultantCookies, ""); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	views := e.do("GET", "/api/app/engagements/views?resource=tasks", nil, cookies, "")
	if views.Status != 200 || len(views.Body["rows"].([]any)) != 1 {
		t.Fatal(views.Status, string(views.Raw))
	}
	row := views.Body["rows"].([]any)[0].(map[string]any)
	if row["name"] != "Tasks one" || row["filters"].(map[string]any)["view"] != "board" {
		t.Fatal(row)
	}
	if a := e.do("GET", "/api/app/engagements/views?resource=analytics", nil, cookies, ""); len(a.Body["rows"].([]any)) != 1 {
		t.Fatal(string(a.Raw))
	}
	if r := e.do("GET", "/api/app/engagements/views?resource=reports", nil, cookies, ""); r.Status != 400 || r.errCode() != "validation_error" {
		t.Errorf("bad resource: %d %s", r.Status, r.Raw)
	}
	for _, filters := range []string{`[1,2]`, `null`, `42`} {
		if r := e.do("POST", "/api/app/engagements/save-view", map[string]any{"name": "Not object", "resource": "tasks", "filtersJson": filters}, cookies, ""); r.Status != 422 || r.errMessage() != "Filters must be a JSON object" {
			t.Errorf("%s filters: %d %s", filters, r.Status, r.Raw)
		}
	}
	// JSON.parse SyntaxError: TS surfaced V8's position-specific text; Go
	// returns one fixed message (documented deviation). Same status/code.
	if r := e.do("POST", "/api/app/engagements/save-view", map[string]any{"name": "Broken", "resource": "tasks", "filtersJson": `{bad`}, cookies, ""); r.Status != 422 || r.errCode() != "action_failed" || r.errMessage() != "Unexpected token in JSON" {
		t.Errorf("broken JSON: %d %s", r.Status, r.Raw)
	}
	if n := e.scalar(`select count(*)::int from saved_views where organisation_id = $1 and name in ('Not object', 'Broken')`, org); n != int32(0) {
		t.Error("invalid views were saved", n)
	}

	// delete-view: requires auth, refuses another user's view, deletes caller's own view.
	ownerViewID := row["id"].(string)
	if r := e.do("POST", "/api/app/engagements/delete-view", map[string]any{"viewId": ownerViewID}, nil, ""); r.Status != 401 {
		t.Errorf("anon delete-view: %d", r.Status)
	}
	if r := e.do("POST", "/api/app/engagements/delete-view", map[string]any{"viewId": ownerViewID}, consultantCookies, ""); r.Status != 404 {
		t.Errorf("other user delete-view: %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", "/api/app/engagements/delete-view", map[string]any{"viewId": ownerViewID}, cookies, ""); r.Status != 200 {
		t.Errorf("owner delete-view: %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", "/api/app/engagements/delete-view", map[string]any{"viewId": ownerViewID}, cookies, ""); r.Status != 404 {
		t.Errorf("repeat delete-view: %d %s", r.Status, r.Raw)
	}
	if after := e.do("GET", "/api/app/engagements/views?resource=tasks", nil, cookies, ""); after.Status != 200 || len(after.Body["rows"].([]any)) != 0 {
		t.Errorf("views after delete: %d %s", after.Status, after.Raw)
	}

	// delete-sla-policy: requires ClientManage, removes policy, and records audit event.
	slaList := e.do("GET", "/api/app/engagements/sla-policies", nil, cookies, "")
	slaRows := slaList.Body["rows"].([]any)
	policyID := slaRows[0].(map[string]any)["id"].(string)
	if r := e.do("POST", "/api/app/engagements/delete-sla-policy", map[string]any{"policyId": policyID}, nil, ""); r.Status != 401 {
		t.Errorf("anon delete-sla-policy: %d", r.Status)
	}
	if r := e.do("POST", "/api/app/engagements/delete-sla-policy", map[string]any{"policyId": policyID}, consultantCookies, ""); r.Status != 403 {
		t.Errorf("consultant delete-sla-policy: %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", "/api/app/engagements/delete-sla-policy", map[string]any{"policyId": policyID}, otherCookies, ""); r.Status != 404 {
		t.Errorf("foreign org delete-sla-policy: %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", "/api/app/engagements/delete-sla-policy", map[string]any{"policyId": policyID}, cookies, ""); r.Status != 200 {
		t.Errorf("owner delete-sla-policy: %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", "/api/app/engagements/delete-sla-policy", map[string]any{"policyId": policyID}, cookies, ""); r.Status != 404 {
		t.Errorf("repeat delete-sla-policy: %d %s", r.Status, r.Raw)
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'sla_policy.deleted' and target_id = $2`, org, policyID); n != int32(1) {
		t.Errorf("sla_policy.deleted audit count = %v, want 1", n)
	}
}

func TestNewClientAndNewEngagementPages(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	manager, consultant := e.user("Manager"), e.user("Consultant")
	e.member(org, manager, "engagement_manager")
	e.member(org, consultant, "consultant")
	e.client(org, "Zeta")
	e.client(org, "Alpha")
	m := e.sessionCookie(manager, org)
	if r := e.do("GET", "/api/app/engagements/new-client", nil, m, ""); r.Status != 200 || r.Body["ok"] != true {
		t.Fatal(r.Status, string(r.Raw))
	}
	r := e.do("GET", "/api/app/engagements/new-engagement", nil, m, "")
	if r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if !strings.Contains(string(r.Raw), "Alpha") || !strings.Contains(string(r.Raw), "Zeta") {
		t.Fatal(string(r.Raw))
	}
	c := e.sessionCookie(consultant, org)
	for _, p := range []string{"/new-client", "/new-engagement"} {
		if r := e.do("GET", "/api/app/engagements"+p, nil, c, ""); r.Status != 403 || r.errCode() != "permission_denied" {
			t.Errorf("consultant %s: %d %s", p, r.Status, r.Raw)
		}
	}
}

// update-scope-item and acknowledge-rules through HTTP: guard, bound id,
// zod validation, domain errors and persisted effects.
func TestScopeItemAndRulesAcknowledgementEndpoints(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, lead, consultant, outsider := e.user("Owner"), e.user("Lead"), e.user("Consultant"), e.user("Outsider")
	e.member(org, owner, "organisation_owner")
	e.member(org, lead, "lead_consultant")
	e.member(org, consultant, "consultant")
	e.member(org, outsider, "consultant")
	client := e.client(org, "Client")
	engagement := e.engagement(org, client, "scoping", "")
	e.engagementMember(org, engagement, lead, "lead_consultant")
	e.engagementMember(org, engagement, consultant, "consultant")
	ownerC, leadC, consC, outC := e.sessionCookie(owner, org), e.sessionCookie(lead, org), e.sessionCookie(consultant, org), e.sessionCookie(outsider, org)
	base := "/api/app/engagements/engagements/" + engagement
	post := func(c []*http.Cookie, path string, body map[string]any) resp {
		return e.do("POST", base+path, body, c, "")
	}
	get := func(c []*http.Cookie) map[string]any {
		r := e.do("GET", base+"/workspace", nil, c, "")
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		return r.Body
	}

	if r := post(leadC, "/create-scope-draft", map[string]any{"changeSummary": "Draft one"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	draft := get(leadC)["currentScope"].(map[string]any)["id"].(string)
	if r := post(leadC, "/add-scope-item", map[string]any{"scopeVersionId": draft, "name": "Portal", "type": "Web application", "value": "portal.test", "scopeStatus": "in_scope"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	item := get(leadC)["currentScopeItems"].([]any)[0].(map[string]any)["id"].(string)

	update := map[string]any{"scopeVersionId": draft, "itemId": item, "name": "Portal v2", "value": "portal2.test", "scopeStatus": "excluded", "exclusionReason": "Client request", "testingRestrictions": "No DoS"}
	if r := post(consC, "/update-scope-item", update); r.Status != 200 || r.Body["ok"] != true {
		t.Fatal(r.Status, string(r.Raw))
	}
	got := get(leadC)["currentScopeItems"].([]any)[0].(map[string]any)
	if got["name"] != "Portal v2" || got["value"] != "portal2.test" || got["scopeStatus"] != "excluded" || got["exclusionReason"] != "Client request" || got["testingRestrictions"] != "No DoS" {
		t.Fatal(got)
	}
	if n := e.scalar(`select count(*)::int from audit_events where action = 'scope.item.updated' and target_id = $1`, item); n != int32(1) {
		t.Fatal(n)
	}
	// Type, environment and methods change when sent and stay when left out.
	details := func() any {
		return e.scalar(`select concat_ws('|', type, environment, array_to_string(approved_methods, ',')) from scope_items where id = $1`, item)
	}
	full := map[string]any{"type": "API", "environment": "Production", "approvedMethods": "Manual, Scan"}
	for k, v := range update {
		full[k] = v
	}
	for i, body := range []map[string]any{full, update} {
		if r := post(consC, "/update-scope-item", body); r.Status != 200 || details() != "API|Production|Manual,Scan" {
			t.Fatal(i, r.Status, string(r.Raw), details())
		}
	}
	full["environment"], full["approvedMethods"] = "", ""
	if r := post(consC, "/update-scope-item", full); r.Status != 200 || details() != "API|" {
		t.Fatal(r.Status, string(r.Raw), details())
	}
	// back in scope clears the exclusion reason
	if r := post(consC, "/update-scope-item", map[string]any{"scopeVersionId": draft, "itemId": item, "name": "Portal v2", "value": "portal2.test", "scopeStatus": "in_scope"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if v := e.scalar(`select coalesce(exclusion_reason, '<null>') from scope_items where id = $1`, item); v != "<null>" {
		t.Fatal(v)
	}
	// excluded needs a reason
	if r := post(consC, "/update-scope-item", map[string]any{"scopeVersionId": draft, "itemId": item, "name": "Portal v2", "value": "x", "scopeStatus": "excluded"}); r.Status != 409 || r.errMessage() != "Excluded scope requires a reason" {
		t.Errorf("excluded w/o reason: %d %s", r.Status, r.Raw)
	}
	// zod validation
	for _, bad := range []map[string]any{
		{"scopeVersionId": draft, "itemId": item, "name": "P", "value": "x", "scopeStatus": "in_scope"},
		{"scopeVersionId": draft, "itemId": "nope", "name": "Portal", "value": "x", "scopeStatus": "in_scope"},
		{"scopeVersionId": draft, "itemId": item, "name": "Portal", "value": "x", "scopeStatus": "maybe"},
		{"scopeVersionId": draft, "itemId": item, "name": "Portal", "value": "   ", "scopeStatus": "in_scope"},
	} {
		if r := post(consC, "/update-scope-item", bad); r.Status != 400 || r.errCode() != "validation_error" {
			t.Errorf("%v: %d %s", bad, r.Status, r.Raw)
		}
	}
	// non-member consultant: scope:manage on this engagement is denied
	if r := post(outC, "/update-scope-item", update); r.Status != 403 {
		t.Errorf("outsider: %d %s", r.Status, r.Raw)
	}
	// unknown item in the draft
	update["itemId"] = "0197f30f-122c-7000-8000-00000000beef"
	if r := post(consC, "/update-scope-item", update); r.Status != 404 {
		t.Errorf("unknown item: %d %s", r.Status, r.Raw)
	}
	// bad bound engagement id
	if r := e.do("POST", "/api/app/engagements/engagements/not-a-uuid/update-scope-item", update, consC, ""); r.Status != 400 {
		t.Errorf("bad engagement id: %d %s", r.Status, r.Raw)
	}
	// approved scope versions are immutable
	if r := post(ownerC, "/approve-scope-version", map[string]any{"scopeVersionId": draft}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	update["itemId"] = item
	if r := post(consC, "/update-scope-item", update); r.Status < 400 || r.Status == 500 {
		t.Errorf("approved scope edit: %d %s", r.Status, r.Raw)
	}

	// acknowledge-rules: must be approved first, must be a member, idempotent
	if r := post(leadC, "/create-rules-version", map[string]any{"permittedTestTimes": "09:00-17:00", "sourceIpAddresses": "192.0.2.10",
		"approvedTooling": "Browser", "prohibitedTechniques": "DoS", "stopTestingProcedure": "Stop", "escalationProcedure": "Call",
		"evidenceHandling": "Local", "dataDestruction": "Discard"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	rulesID := get(leadC)["rules"].([]any)[0].(map[string]any)["id"].(string)
	if r := post(consC, "/acknowledge-rules", map[string]any{"rulesId": rulesID}); r.Status != 409 || r.errMessage() != "Rules must be approved first" {
		t.Errorf("unapproved ack: %d %s", r.Status, r.Raw)
	}
	if r := post(ownerC, "/approve-rules", map[string]any{"rulesId": rulesID}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	for i := 0; i < 2; i++ {
		if r := post(consC, "/acknowledge-rules", map[string]any{"rulesId": rulesID}); r.Status != 200 {
			t.Fatal(i, r.Status, string(r.Raw))
		}
	}
	if n := e.scalar(`select count(*)::int from rule_acknowledgements where rules_id = $1 and user_id = $2`, rulesID, consultant); n != int32(1) {
		t.Fatal("acknowledgement not idempotent", n)
	}
	if n := e.scalar(`select count(*)::int from audit_events where action = 'rules.acknowledged' and target_id = $1`, rulesID); n != int32(1) {
		t.Fatal(n)
	}
	acks := get(leadC)["ruleAcknowledgements"].([]any)
	if len(acks) != 1 {
		t.Fatal(acks)
	}
	// owner is organisation-wide but not an engagement member: scope miss
	if r := post(ownerC, "/acknowledge-rules", map[string]any{"rulesId": rulesID}); r.Status != 404 {
		t.Errorf("non-member owner ack: %d %s", r.Status, r.Raw)
	}
	if r := post(outC, "/acknowledge-rules", map[string]any{"rulesId": rulesID}); r.Status != 403 {
		t.Errorf("outsider ack: %d %s", r.Status, r.Raw)
	}
	if r := post(consC, "/acknowledge-rules", map[string]any{"rulesId": "nope"}); r.Status != 400 || r.errCode() != "validation_error" {
		t.Errorf("bad rulesId: %d %s", r.Status, r.Raw)
	}
}

// Actions now run inside RunInOrganisation (TS used the owner pool with the
// same predicates). An owner of organisation B passing organisation A's ids
// to every id-taking action must change nothing in A, and the audit_events
// rows (a table without RLS, now written as the tenant role) must carry B's
// organisation id only.
func TestActionsCannotReachAnotherOrganisation(t *testing.T) {
	e := newEnv(t)
	orgA, orgB := e.org(), e.org()
	ownerA, ownerB := e.user("Owner A"), e.user("Owner B")
	e.member(orgA, ownerA, "organisation_owner")
	e.member(orgB, ownerB, "organisation_owner")
	clientA := e.client(orgA, "Client A")
	engA := e.engagement(orgA, clientA, "scoping", "")
	e.engagementMember(orgA, engA, ownerA, "engagement_manager")
	taskA := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, created_by, status) values ($1, $2, $3, 'A task', $4, 'todo')`, taskA, orgA, engA, ownerA)
	programA := httpx.NewUUID()
	e.exec(`insert into programs (id, organisation_id, client_id, name, year) values ($1, $2, $3, 'A program', 2026)`, programA, orgA, clientA)
	tplA := httpx.NewUUID()
	e.exec(`insert into runbook_templates (id, organisation_id, name, status, created_by) values ($1, $2, 'A runbook', 'draft', $3)`, tplA, orgA, ownerA)
	snapshot := func() string {
		return stringify(e.scalar(`select json_build_object(
 'clients', (select json_agg(json_build_object('n', name, 'r', report_preferences, 'p', retention_policy)) from clients where organisation_id = $1),
 'eng', (select json_agg(json_build_object('s', status, 'r', recurrence, 'p', program_id, 'v', version)) from engagements where organisation_id = $1),
 'tasks', (select json_agg(status) from tasks where organisation_id = $1),
 'tpl', (select json_agg(status) from runbook_templates where organisation_id = $1),
 'counts', (select json_build_array((select count(*) from engagements where organisation_id = $1), (select count(*) from scope_versions where organisation_id = $1),
   (select count(*) from assets where organisation_id = $1), (select count(*) from notes where organisation_id = $1), (select count(*) from sla_policies where organisation_id = $1),
   (select count(*) from engagement_members where organisation_id = $1), (select count(*) from runbook_templates where organisation_id = $1)))
)::text`, orgA))
	}
	before := snapshot()
	cB := e.sessionCookie(ownerB, orgB)
	base := "/api/app/engagements"
	attempts := []struct {
		path string
		body map[string]any
	}{
		{"/update-client", map[string]any{"clientId": clientA, "name": "Hijack"}},
		{"/save-client-defaults", map[string]any{"clientId": clientA, "pageSize": "LETTER", "evidenceDays": "1"}},
		{"/create-engagement", map[string]any{"name": "Hijack", "clientId": clientA, "type": "API Assessment", "startDate": "2026-10-01", "endDate": "2026-10-31"}},
		{"/update-task-status", map[string]any{"taskId": taskA, "status": "done"}},
		{"/set-engagement-recurrence", map[string]any{"engagementId": engA, "recurrence": "monthly"}},
		{"/create-next-occurrence", map[string]any{"engagementId": engA}},
		{"/create-program", map[string]any{"clientId": clientA, "name": "Hijack", "year": "2026"}},
		{"/update-program", map[string]any{"programId": programA, "name": "Hijack", "year": "2027"}},
		{"/delete-program", map[string]any{"programId": programA}},
		{"/assign-engagement-program", map[string]any{"engagementId": engA, "programId": programA}},
		{"/create-opportunity", map[string]any{"name": "Hijack", "clientId": clientA, "stage": "lead"}},
		{"/upsert-sla-policy", map[string]any{"severity": "high", "days": "1", "clientId": clientA}},
		{"/publish-runbook-template", map[string]any{"templateId": tplA}},
		{"/archive-runbook-template", map[string]any{"templateId": tplA}},
		{"/engagements/" + engA + "/create-scope-draft", map[string]any{"changeSummary": "Hijack"}},
		{"/engagements/" + engA + "/create-asset", map[string]any{"name": "Hijack", "type": "API", "identifier": "x.invalid", "criticality": "low"}},
		{"/engagements/" + engA + "/create-workspace-note", map[string]any{"kind": "note", "visibility": "team", "title": "Hijack", "body": "x"}},
		{"/engagements/" + engA + "/assign-engagement-member", map[string]any{"userId": ownerB, "role": "consultant"}},
		{"/engagements/" + engA + "/transition-engagement", map[string]any{"toStatus": "cancelled", "reason": "x"}},
		{"/engagements/" + engA + "/apply-runbook-template", map[string]any{"templateId": tplA}},
	}
	for _, a := range attempts {
		r := e.do("POST", base+a.path, a.body, cB, "")
		if r.Status == 200 && a.path != "/set-engagement-recurrence" && a.path != "/assign-engagement-program" {
			// set-engagement-recurrence is an UPDATE … WHERE organisation_id
			// (0 rows, TS also returned success); every other action must
			// fail. The snapshot below proves nothing changed either way.
			t.Errorf("%s: unexpectedly succeeded: %s", a.path, r.Raw)
		}
		if r.Status == 500 {
			t.Errorf("%s: 500 %s", a.path, r.Raw)
		}
	}
	if after := snapshot(); after != before {
		t.Fatalf("organisation A changed:\nbefore %s\nafter  %s", before, after)
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1`, orgA); n != int32(0) {
		t.Fatal("audit rows written into organisation A:", n)
	}
	// page data for A's records from B's session: 404 envelopes, not data
	for _, p := range []string{"/clients/" + clientA, "/engagements/" + engA, "/engagements/" + engA + "/workspace", "/engagements/" + engA + "/audit"} {
		if r := e.do("GET", base+p, nil, cB, ""); r.Status != 404 {
			t.Errorf("%s: %d %s", p, r.Status, r.Raw)
		}
	}
}

// A Next server action kept running after the browser navigated away. The
// SPA's task Status select fires update-task-status and the user (and
// workflows.e2e.ts) navigate immediately, so a client disconnect must not
// cancel the tenant transaction and roll the write back.
func TestMutationsSurviveClientDisconnect(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Owner")
	e.member(org, owner, "organisation_owner")
	client := e.client(org, "Client")
	engagement := e.engagement(org, client, "testing", "")
	task := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, created_by, status) values ($1, $2, $3, 'T', $4, 'todo')`, task, org, engagement, owner)
	cookies := e.sessionCookie(owner, org)
	send := func(method, path string, body string, bearer string) int {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // the browser has already gone
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set(httpx.ActionHeader, "1")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send("POST", "/api/app/engagements/update-task-status", `{"taskId":"`+task+`","status":"in_progress"}`, ""); code != 200 {
		t.Fatal(code)
	}
	if v := e.scalar(`select status::text from tasks where id = $1`, task); v != "in_progress" {
		t.Fatal("write rolled back after client disconnect:", v)
	}
	key := e.apiKey(org, owner, []string{"tasks:write"}, false)
	if code := send("POST", "/api/v1/tasks", `{"engagementId":"`+engagement+`","title":"Detached task"}`, key); code != 201 {
		t.Fatal("v1 create task:", code)
	}
	if n := e.scalar(`select count(*)::int from tasks where engagement_id = $1 and title = 'Detached task'`, engagement); n != int32(1) {
		t.Fatal(n)
	}
}

func TestPlanningPagesEnforceClientVisibilityAndHideDeletedClients(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, consultant := e.user("Owner"), e.user("Scoped Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")

	visibleClient := e.client(org, "Visible Client")
	hiddenClient := e.client(org, "Hidden Client")
	deletedClient := e.client(org, "Deleted Client")
	e.exec(`update clients set deleted_at = now() where id = $1`, deletedClient)

	eng := e.engagement(org, visibleClient, "testing", "")
	e.engagementMember(org, eng, consultant, "consultant")

	e.exec(`insert into programs (organisation_id, client_id, name, year) values
($1, $2, 'Visible Program', 2026),
($1, $3, 'Hidden Program', 2026),
($1, $4, 'Deleted Client Program', 2026)`, org, visibleClient, hiddenClient, deletedClient)

	e.exec(`insert into opportunities (organisation_id, client_id, name, stage) values
($1, $2, 'Visible Opp', 'lead'),
($1, $3, 'Hidden Opp', 'proposal'),
($1, null, 'Unassigned Opp', 'lead')`, org, visibleClient, hiddenClient)

	e.exec(`insert into sla_policies (organisation_id, client_id, severity, days) values
($1, null, 'critical', 7),
($1, $2, 'high', 14),
($1, $3, 'medium', 30),
($1, $4, 'low', 60)`, org, visibleClient, hiddenClient, deletedClient)

	consCookies := e.sessionCookie(consultant, org)

	progs := e.do("GET", "/api/app/engagements/programs", nil, consCookies, "")
	if progs.Status != 200 {
		t.Fatalf("programs: %d %s", progs.Status, progs.Raw)
	}
	if strings.Contains(string(progs.Raw), "Hidden Client") || strings.Contains(string(progs.Raw), "Hidden Program") || strings.Contains(string(progs.Raw), "Deleted Client") {
		t.Fatalf("programs leaked unauthorized or deleted client data: %s", progs.Raw)
	}
	if !strings.Contains(string(progs.Raw), "Visible Program") || !strings.Contains(string(progs.Raw), "Visible Client") {
		t.Fatalf("programs omitted visible client data: %s", progs.Raw)
	}

	opps := e.do("GET", "/api/app/engagements/opportunities", nil, consCookies, "")
	if opps.Status != 200 {
		t.Fatalf("opportunities: %d %s", opps.Status, opps.Raw)
	}
	if strings.Contains(string(opps.Raw), "Hidden Opp") || strings.Contains(string(opps.Raw), "Hidden Client") {
		t.Fatalf("opportunities leaked unauthorized client data: %s", opps.Raw)
	}
	if !strings.Contains(string(opps.Raw), "Visible Opp") || !strings.Contains(string(opps.Raw), "Unassigned Opp") {
		t.Fatalf("opportunities omitted visible/unassigned data: %s", opps.Raw)
	}

	slas := e.do("GET", "/api/app/engagements/sla-policies", nil, consCookies, "")
	if slas.Status != 200 {
		t.Fatalf("sla-policies: %d %s", slas.Status, slas.Raw)
	}
	if strings.Contains(string(slas.Raw), "Hidden Client") || strings.Contains(string(slas.Raw), "Deleted Client") {
		t.Fatalf("sla-policies leaked unauthorized or deleted client override: %s", slas.Raw)
	}
	rows := slas.Body["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("consultant sla-policies count = %d, want 2 (org default + visible client): %s", len(rows), slas.Raw)
	}

	// Owner sees active clients' overrides, but still skips soft-deleted clients.
	ownerSlas := e.do("GET", "/api/app/engagements/sla-policies", nil, e.sessionCookie(owner, org), "")
	if ownerSlas.Status != 200 || strings.Contains(string(ownerSlas.Raw), "Deleted Client") || len(ownerSlas.Body["rows"].([]any)) != 3 {
		t.Fatalf("owner sla-policies unexpected: %d %s", ownerSlas.Status, ownerSlas.Raw)
	}
}
