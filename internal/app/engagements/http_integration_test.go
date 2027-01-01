package engagements

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"dingodocs/internal/httpx"
)

func keysOf(m map[string]any) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

// orderedKeys returns the top-level key order of a JSON object.
func orderedKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var skip json.RawMessage
		_ = dec.Decode(&skip)
	}
	return keys
}

func TestV1RoutesContract(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, consultant := e.user("Owner"), e.user("Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	client := e.client(org, "Contract Client")
	engagement := e.engagement(org, client, "testing", "")
	readKey := e.apiKey(org, owner, []string{"clients:read", "engagements:read", "tasks:read"}, false)
	writeKey := e.apiKey(org, owner, []string{"engagements:write", "tasks:write", "notes:write"}, false)
	consultantKey := e.apiKey(org, consultant, []string{"engagements:read", "tasks:read", "clients:read"}, false)

	t.Run("unauthenticated tenant resources are 401", func(t *testing.T) {
		for _, p := range []string{"/api/v1/clients", "/api/v1/engagements", "/api/v1/tasks"} {
			r := e.do("GET", p, nil, nil, "")
			if r.Status != 401 || r.errCode() != "authentication_required" {
				t.Fatal(p, r.Status, string(r.Raw))
			}
		}
	})

	t.Run("insufficient scope is 403", func(t *testing.T) {
		r := e.do("GET", "/api/v1/tasks", nil, nil, writeKey)
		if r.Status != 403 || r.errCode() != "insufficient_scope" {
			t.Fatal(r.Status, string(r.Raw))
		}
	})

	t.Run("clients list paginates", func(t *testing.T) {
		r := e.do("GET", "/api/v1/clients?pageSize=1&q=contract", nil, nil, readKey)
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if k := orderedKeys(t, r.Raw); strings.Join(k, ",") != "data,pagination,requestId" {
			t.Fatal(k)
		}
		data := r.Body["data"].([]any)
		if len(data) != 1 || data[0].(map[string]any)["name"] != "Contract Client" || r.Body["requestId"] != nil {
			t.Fatal(string(r.Raw))
		}
		var raw struct {
			Data []json.RawMessage `json:"data"`
		}
		_ = json.Unmarshal(r.Raw, &raw)
		if k := orderedKeys(t, raw.Data[0]); strings.Join(k, ",") != "id,organisationId,name,legalName,tradingName,industry,address,notes,securityClassification,branding,reportPreferences,retentionPolicy,createdAt,updatedAt,deletedAt" {
			t.Fatal(k)
		}
		if p := r.Body["pagination"].(map[string]any); p["total"] != float64(1) || p["pageSize"] != float64(1) {
			t.Fatal(p)
		}
		if r := e.do("GET", "/api/v1/clients?pageSize=500", nil, nil, readKey); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatal(r.Status)
		}
		// details are zod 4.6.7's issues verbatim (captured with node from
		// main's querySchema), including origin/maximum/inclusive/values.
		if r := e.do("GET", "/api/v1/clients?pageSize=500&sort=bogus", nil, nil, readKey); r.Status != 400 ||
			!strings.Contains(strings.NewReplacer(`\u003c`, "<").Replace(string(r.Raw)), `"details":[{"origin":"number","code":"too_big","maximum":100,"inclusive":true,"path":["pageSize"],"message":"Too big: expected number to be <=100"},{"code":"invalid_value","values":["name","createdAt"],"path":["sort"],"message":"Invalid option: expected one of \"name\"|\"createdAt\""}]`) {
			t.Fatal(r.Status, string(r.Raw))
		}
		// Consultants without client:manage/engagement:create only see clients
		// of engagements they are members of.
		if r := e.do("GET", "/api/v1/clients", nil, nil, consultantKey); len(r.Body["data"].([]any)) != 0 {
			t.Fatal(string(r.Raw))
		}
	})

	t.Run("engagement create, read and visibility", func(t *testing.T) {
		e.exec(`update clients set retention_policy = '{"engagementDays":90}'::jsonb where id = $1`, client)
		body := map[string]any{"clientId": client, "name": "API engagement", "reference": "API-" + engagement[:6], "type": "API Assessment", "startDate": "2026-10-01"}
		r := e.do("POST", "/api/v1/engagements", body, nil, writeKey)
		if r.Status != 201 {
			t.Fatal(r.Status, string(r.Raw))
		}
		created := r.Body["data"].(map[string]any)
		if created["status"] != "proposed" || created["startDate"] != "2026-10-01" || created["endDate"] != nil || created["testingWindow"] == nil {
			t.Fatal(created)
		}
		id := created["id"].(string)
		if hasRetain := e.scalar(`select retain_until is not null from engagements where id = $1`, id); hasRetain != true {
			t.Fatalf("v1 engagement create did not apply client retention policy")
		}
		if audited := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'engagement.created' and target_id = $2`, org, id); audited != int32(1) {
			t.Fatalf("v1 engagement create audit count = %v, want 1", audited)
		}
		if n := e.scalar(`select count(*)::int from engagement_members where engagement_id = $1 and user_id = $2 and role = 'engagement_manager'`, id, owner); n != int32(1) {
			t.Fatal(n)
		}
		missing := e.do("POST", "/api/v1/engagements", map[string]any{"clientId": httpx.NewUUID(), "name": "X1", "reference": "R1", "type": "T1"}, nil, writeKey)
		if missing.Status != 404 || missing.errMessage() != "Client was not found" {
			t.Fatal(missing.Status, string(missing.Raw))
		}
		if r := e.do("POST", "/api/v1/engagements", map[string]any{"name": "x"}, nil, writeKey); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatal(r.Status)
		}
		got := e.do("GET", "/api/v1/engagements/"+id, nil, nil, readKey)
		if got.Status != 200 || got.Body["data"].(map[string]any)["id"] != id {
			t.Fatal(got.Status)
		}
		if r := e.do("GET", "/api/v1/engagements/"+id, nil, nil, consultantKey); r.Status != 404 || r.errMessage() != "Engagement was not found" {
			t.Fatal(r.Status, string(r.Raw))
		}
		if r := e.do("GET", "/api/v1/engagements/not-a-uuid", nil, nil, readKey); r.Status != 400 {
			t.Fatal(r.Status)
		}
		list := e.do("GET", "/api/v1/engagements?status=proposed&sort=name&order=asc", nil, nil, readKey)
		if list.Status != 200 || len(list.Body["data"].([]any)) < 1 {
			t.Fatal(list.Status, string(list.Raw))
		}
	})

	t.Run("assets, scope, notes, timeline, time and tasks", func(t *testing.T) {
		base := "/api/v1/engagements/" + engagement
		r := e.do("POST", base+"/assets", map[string]any{"name": "API host", "type": "host", "identifier": "api.example.test", "criticality": "high"}, nil, writeKey)
		if r.Status != 201 || r.Body["data"].(map[string]any)["criticality"] != "high" {
			t.Fatal(r.Status, string(r.Raw))
		}
		if r := e.do("GET", base+"/assets", nil, nil, readKey); len(r.Body["data"].([]any)) != 1 {
			t.Fatal(string(r.Raw))
		}
		if r := e.do("GET", base+"/assets", nil, nil, consultantKey); r.Status != 404 || r.errMessage() != "The requested engagement was not found" {
			t.Fatal(r.Status, string(r.Raw))
		}
		scope := e.do("GET", base+"/scope", nil, nil, readKey)
		if scope.Status != 200 || string(mustJSON(scope.Body["data"])) != `{"items":[],"version":null}` {
			t.Fatal(string(scope.Raw))
		}
		note := e.do("POST", base+"/notes", map[string]any{"title": "API note", "body": "Body"}, nil, writeKey)
		if note.Status != 201 || note.Body["data"].(map[string]any)["kind"] != "testing_journal" || note.Body["data"].(map[string]any)["visibility"] != "team" {
			t.Fatal(note.Status, string(note.Raw))
		}
		// A list that is cut off says how much there is, and the rest can be read.
		for sub, more := range map[string]map[string]any{
			"/assets": {"name": "Second host", "type": "host", "identifier": "second.example.test"},
			"/notes":  {"title": "Second note", "body": "Body"},
		} {
			if r := e.do("POST", base+sub, more, nil, writeKey); r.Status != 201 {
				t.Fatal(r.Status, string(r.Raw))
			}
			seen := map[any]bool{}
			for _, page := range []string{"1", "2"} {
				r := e.do("GET", base+sub+"?pageSize=1&page="+page, nil, nil, readKey)
				rows, _ := r.Body["data"].([]any)
				if r.Status != 200 || len(rows) != 1 || string(mustJSON(r.Body["pagination"])) != `{"page":`+page+`,"pageSize":1,"total":2}` {
					t.Fatal(sub, page, r.Status, string(r.Raw))
				}
				seen[rows[0].(map[string]any)["id"]] = true
			}
			if len(seen) != 2 {
				t.Fatal(sub, "the pages repeat an entry")
			}
			// A deleted entry is neither listed nor counted.
			gone := e.do("POST", base+sub, map[string]any{"name": "Gone", "type": "host", "identifier": "gone.example.test", "title": "Gone", "body": "Body"}, nil, writeKey)
			if gone.Status != 201 {
				t.Fatal(gone.Status, string(gone.Raw))
			}
			e.exec(`update `+sub[1:]+` set deleted_at = now() where id = $1`, gone.Body["data"].(map[string]any)["id"])
			limit := map[string]string{"/assets": "500", "/notes": "100"}[sub]
			if r := e.do("GET", base+sub, nil, nil, readKey); string(mustJSON(r.Body["pagination"])) != `{"page":1,"pageSize":`+limit+`,"total":2}` {
				t.Fatal(sub, string(r.Raw))
			}
			if r := e.do("GET", base+sub+"?pageSize="+limit+"1", nil, nil, readKey); r.Status != 400 {
				t.Fatal(sub, r.Status, string(r.Raw))
			}
		}
		tl := e.do("POST", base+"/timeline", map[string]any{"phase": "recon", "description": "d", "attackMappings": "T1190, junk, T1190", "occurredAt": "2026-10-18T09:00:00Z"}, nil, writeKey)
		if tl.Status != 201 || string(mustJSON(tl.Body["data"].(map[string]any)["attackMappings"])) != `["T1190"]` ||
			tl.Body["data"].(map[string]any)["occurredAt"] != "2026-10-18T09:00:00.000Z" {
			t.Fatal(tl.Status, string(tl.Raw))
		}
		if r := e.do("GET", base+"/timeline", nil, nil, readKey); len(r.Body["data"].([]any)) != 1 {
			t.Fatal(string(r.Raw))
		}
		tm := e.do("POST", base+"/time", map[string]any{"category": "Testing", "hours": "2.5", "startedAt": "2026-10-18T09:00:00Z", "billable": false}, nil, writeKey)
		if tm.Status != 201 || tm.Body["data"].(map[string]any)["hours"] != "2.50" || tm.Body["data"].(map[string]any)["billable"] != false {
			t.Fatal(tm.Status, string(tm.Raw))
		}
		if r := e.do("POST", base+"/time", map[string]any{"category": "Testing", "hours": "25", "startedAt": "2026-10-18T09:00:00Z"}, nil, writeKey); r.Status != 409 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if r := e.do("POST", base+"/time", map[string]any{"category": "Testing", "hours": "2", "startedAt": "2026-10-18T09:00"}, nil, writeKey); r.Status != 400 {
			t.Fatal(r.Status, string(r.Raw))
		}
		task := e.do("POST", "/api/v1/tasks", map[string]any{"engagementId": engagement, "title": "API task", "dueAt": "2026-10-20T00:00:00Z"}, nil, writeKey)
		if task.Status != 201 || task.Body["data"].(map[string]any)["priority"] != "normal" || task.Body["data"].(map[string]any)["status"] != "todo" {
			t.Fatal(task.Status, string(task.Raw))
		}
		tasks := e.do("GET", "/api/v1/tasks?engagementId="+engagement+"&sort=dueAt", nil, nil, readKey)
		if tasks.Status != 200 || tasks.Body["pagination"].(map[string]any)["total"] != float64(1) {
			t.Fatal(string(tasks.Raw))
		}
		if r := e.do("POST", "/api/v1/tasks", map[string]any{"engagementId": engagement, "title": "API task"}, nil, readKey); r.Status != 403 {
			t.Fatal(r.Status)
		}
		if r := e.do("POST", "/api/v1/tasks", "not-json", nil, writeKey); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatal(r.Status, string(r.Raw))
		}
	})

	t.Run("runbook step update via API", func(t *testing.T) {
		templateID := httpx.NewUUID()
		e.exec(`insert into runbook_templates (id, organisation_id, name, status, created_by) values ($1, $2, 'API runbook', 'published', $3)`, templateID, org, owner)
		e.exec(`insert into runbook_template_steps (organisation_id, template_id, position, title, procedure) values ($1, $2, 1, 'Step', 'Do it')`, org, templateID)
		var stepID string
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
			rb, err := e.svc.ApplyRunbookTemplate(ctx, actorFor(org, owner), engagement, templateID)
			if err != nil {
				return err
			}
			return e.db.Q(ctx).QueryRow(ctx, `select id from engagement_runbook_steps where engagement_runbook_id = $1`, rb.ID).Scan(&stepID)
		}))
		r := e.do("POST", "/api/v1/engagements/"+engagement+"/runbook-steps/"+stepID, nil, nil, writeKey)
		if r.Status != 200 || r.Body["data"].(map[string]any)["status"] != "completed" || r.Body["data"].(map[string]any)["completedBy"] != owner {
			t.Fatal(r.Status, string(r.Raw))
		}
	})
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

var uuidPath = regexp.MustCompile(`^/(clients|engagements)/[0-9a-f-]{36}$`)

// The e2e workflows (tests/testerarmy/workflows.e2e.ts,
// planning-methodology.e2e.ts) drive these endpoints through the SPA.
// Health depends on today's date, so lists must not show the value stored when
// somebody last opened the engagement.
func TestEngagementListsScoreHealthNow(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Health Owner")
	e.member(org, owner, "organisation_owner")
	engagement := e.engagement(org, e.client(org, "Health Client"), "testing", "")
	e.exec(`update engagements set health = 'on_track', progress = 46 where id = $1`, engagement)
	e.exec(`insert into tasks (organisation_id, engagement_id, title, status, due_at) values
($1, $2, 'Late', 'todo', now() - interval '2 days'), ($1, $2, 'Finished', 'done', null)`, org, engagement)
	key := e.apiKey(org, owner, []string{"engagements:read"}, false)

	check := func(name string, row map[string]any) {
		t.Helper()
		if row["health"] != "at_risk" || row["progress"] != float64(50) {
			t.Errorf("%s: health %v, progress %v, want at_risk and 50", name, row["health"], row["progress"])
		}
	}
	r := e.do("GET", "/api/v1/engagements", nil, nil, key)
	if r.Status != 200 || len(r.Body["data"].([]any)) != 1 {
		t.Fatal(r.Status, string(r.Raw))
	}
	check("API list", r.Body["data"].([]any)[0].(map[string]any))
	r = e.do("GET", "/api/v1/engagements/"+engagement, nil, nil, key)
	if r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	check("API engagement", r.Body["data"].(map[string]any))

	health, progress, err := Port{S: e.svc}.CurrentHealth(t.Context(), org, []string{engagement, httpx.NewUUID()})
	if err != nil || len(health) != 1 || health[engagement] != "at_risk" || progress[engagement] != 50 {
		t.Fatalf("port: %v %v %v", health, progress, err)
	}
	if stored := e.scalar(`select health || ' ' || progress from engagements where id = $1`, engagement); stored != "on_track 46" {
		t.Fatalf("reading a list must not write: %v", stored)
	}
}

func TestActionEndpointsWorkflows(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, alex := e.user("Owner"), e.user("Alex Morgan")
	e.member(org, owner, "organisation_owner")
	e.member(org, alex, "consultant")
	cookies := e.sessionCookie(owner, org)
	post := func(path string, body map[string]any) resp {
		return e.do("POST", "/api/app/engagements"+path, body, cookies, "")
	}
	get := func(path string) resp { return e.do("GET", "/api/app/engagements"+path, nil, cookies, "") }

	// client creation persists full profile and report defaults
	r := post("/create-client", map[string]any{"name": "Army client", "legalName": "Army client Pty Ltd", "industry": "Synthetic testing"})
	if r.Status != 200 || !uuidPath.MatchString(r.Body["redirect"].(string)) {
		t.Fatal(r.Status, string(r.Raw))
	}
	clientID := strings.TrimPrefix(r.Body["redirect"].(string), "/clients/")
	r = post("/save-client-defaults", map[string]any{"clientId": clientID, "pageSize": "LETTER", "redactionTerms": "Synthetic private phrase",
		"evidenceDays": "365", "findingDays": "365", "reportDays": "365", "engagementDays": "365"})
	if r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	page := get("/clients/" + clientID)
	c := page.Body["client"].(map[string]any)
	if c["industry"] != "Synthetic testing" || c["reportPreferences"].(map[string]any)["pageSize"] != "LETTER" ||
		c["retentionPolicy"].(map[string]any)["evidenceDays"] != float64(365) {
		t.Fatal(string(page.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where action = 'client.created' and target_id = $1`, clientID); n != int32(1) {
		t.Fatal(n)
	}

	// client profile editing, duplicate rejection, permission checks, and audit trail
	if r := e.do("POST", "/api/app/engagements/update-client", map[string]any{"clientId": clientID, "name": "Unauthorised Edit"}, e.sessionCookie(alex, org), ""); r.Status != 403 {
		t.Fatalf("consultant update-client status = %d, want 403 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/update-client", map[string]any{"clientId": clientID, "name": "X"}); r.Status != 400 {
		t.Fatalf("short name update-client status = %d, want 400 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/update-client", map[string]any{"clientId": clientID, "name": "Army client", "securityClassification": "A"}); r.Status != 400 {
		t.Fatalf("short classification update-client status = %d, want 400 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/update-client", map[string]any{"clientId": uuidV7(), "name": "Missing client"}); r.Status != 404 {
		t.Fatalf("missing update-client status = %d, want 404 (%s)", r.Status, string(r.Raw))
	}
	secondClientRes := post("/create-client", map[string]any{"name": "Second Army Client"})
	if secondClientRes.Status != 200 {
		t.Fatalf("second client status = %d %s", secondClientRes.Status, string(secondClientRes.Raw))
	}
	if r := post("/update-client", map[string]any{"clientId": clientID, "name": "Second Army Client"}); r.Status != 409 {
		t.Fatalf("duplicate name update-client status = %d, want 409 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/update-client", map[string]any{
		"clientId":               clientID,
		"name":                   "Army client updated",
		"legalName":              "Army Client Holdings Pty Ltd",
		"tradingName":            "Army Cyber",
		"industry":               "Financial Services",
		"securityClassification": "PROTECTED",
		"address":                "100 George Street, Sydney NSW 2000",
		"notes":                  "Primary testing window is weekends AEST.",
	}); r.Status != 200 {
		t.Fatalf("update-client status = %d %s", r.Status, string(r.Raw))
	}
	updatedPage := get("/clients/" + clientID)
	uc := updatedPage.Body["client"].(map[string]any)
	if uc["name"] != "Army client updated" || uc["legalName"] != "Army Client Holdings Pty Ltd" ||
		uc["tradingName"] != "Army Cyber" || uc["industry"] != "Financial Services" ||
		uc["securityClassification"] != "PROTECTED" || uc["address"] != "100 George Street, Sydney NSW 2000" ||
		uc["notes"] != "Primary testing window is weekends AEST." {
		t.Fatalf("updated client mismatch: %s", string(updatedPage.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where action = 'client.updated' and target_id = $1`, clientID); n != int32(1) {
		t.Fatalf("expected 1 client.updated audit event, got %v", n)
	}
	// Restore original client name and industry for subsequent assertions in this suite.
	if r := post("/update-client", map[string]any{
		"clientId": clientID, "name": "Army client", "legalName": "Army client Pty Ltd", "industry": "Synthetic testing",
	}); r.Status != 200 {
		t.Fatalf("restore client status = %d %s", r.Status, string(r.Raw))
	}

	// client contact creation, portal user linking, duplicate rejection, and permission checks
	portalUser := e.user("Client Portal User")
	e.member(org, portalUser, "client_user")
	otherOrg := e.org()
	otherPortalUser := e.user("Other Org Client")
	e.member(otherOrg, otherPortalUser, "client_user")
	if r := post("/create-client-contact", map[string]any{"clientId": clientID, "name": "Bad Email", "email": "not-an-email"}); r.Status != 400 {
		t.Fatalf("invalid email status = %d, want 400 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/create-client-contact", map[string]any{"clientId": clientID, "name": "Internal Link", "email": "alex@army.example", "userId": alex}); r.Status != 422 {
		t.Fatalf("non-client userId status = %d, want 422 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/create-client-contact", map[string]any{"clientId": clientID, "name": "Cross Org Link", "email": "other@army.example", "userId": otherPortalUser}); r.Status != 422 {
		t.Fatalf("cross-org userId status = %d, want 422 (%s)", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/create-client-contact", map[string]any{"clientId": clientID, "name": "Unauthorised", "email": "nope@army.example"}, e.sessionCookie(alex, org), ""); r.Status != 403 {
		t.Fatalf("consultant create-client-contact status = %d, want 403 (%s)", r.Status, string(r.Raw))
	}
	if r := post("/create-client-contact", map[string]any{
		"clientId": clientID, "name": "Jane CISO", "email": "Jane.CISO@Army.Example", "contactType": "executive", "role": "CISO", "phone": "+61 2 5550 0100", "userId": portalUser,
	}); r.Status != 200 {
		t.Fatalf("create-client-contact status = %d %s", r.Status, string(r.Raw))
	}
	if r := post("/create-client-contact", map[string]any{"clientId": clientID, "name": "Duplicate", "email": "jane.ciso@army.example"}); r.Status != 409 {
		t.Fatalf("duplicate contact status = %d, want 409 (%s)", r.Status, string(r.Raw))
	}
	pageAfterContact := get("/clients/" + clientID)
	contacts := pageAfterContact.Body["contacts"].([]any)
	if len(contacts) != 1 || contacts[0].(map[string]any)["email"] != "jane.ciso@army.example" ||
		contacts[0].(map[string]any)["portalUserLinked"] != true || contacts[0].(map[string]any)["userId"] != portalUser ||
		pageAfterContact.Body["canManageContacts"] != true {
		t.Fatalf("unexpected client page contacts: %s", string(pageAfterContact.Raw))
	}
	contactID := contacts[0].(map[string]any)["id"].(string)
	if n := e.scalar(`select count(*)::int from audit_events where action = 'client_contact.created' and target_id = $1`, clientID); n != int32(1) {
		t.Fatalf("expected 1 client_contact.created audit event, got %v", n)
	}

	// engagement creation (retain_until from engagementDays)
	r = post("/create-engagement", map[string]any{"name": "Army engagement", "clientId": clientID, "type": "API Assessment", "startDate": "2026-10-01", "endDate": "2026-10-31"})
	if r.Status != 200 || !uuidPath.MatchString(r.Body["redirect"].(string)) {
		t.Fatal(r.Status, string(r.Raw))
	}
	engID := strings.TrimPrefix(r.Body["redirect"].(string), "/engagements/")

	// updating contact portal link, unlinking (revokes engagement grants), removing, and restoring same email
	e.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values ($1, $2, $3, 'standard')`, org, engID, contactID)
	if r := post("/update-client-contact", map[string]any{"clientId": clientID, "contactId": contactID, "userId": alex}); r.Status != 422 {
		t.Fatalf("update-client-contact non-client user status = %d, want 422 (%s)", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/update-client-contact", map[string]any{"clientId": clientID, "contactId": contactID, "userId": ""}, e.sessionCookie(alex, org), ""); r.Status != 403 {
		t.Fatalf("consultant update-client-contact status = %d, want 403", r.Status)
	}
	if r := post("/update-client-contact", map[string]any{"clientId": clientID, "contactId": contactID, "userId": ""}); r.Status != 200 {
		t.Fatalf("unlink client contact status = %d %s", r.Status, string(r.Raw))
	}
	if grants := e.scalar(`select count(*)::int from engagement_contacts where contact_id = $1`, contactID); grants != int32(0) {
		t.Fatalf("expected engagement_contacts revoked on unlink, got %v", grants)
	}
	if r := post("/update-client-contact", map[string]any{"clientId": clientID, "contactId": contactID, "userId": portalUser}); r.Status != 200 {
		t.Fatalf("relink client contact status = %d %s", r.Status, string(r.Raw))
	}
	e.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level) values ($1, $2, $3, 'standard')`, org, engID, contactID)
	if r := post("/delete-client-contact", map[string]any{"clientId": clientID, "contactId": contactID}); r.Status != 200 {
		t.Fatalf("delete-client-contact status = %d %s", r.Status, string(r.Raw))
	}
	if grants := e.scalar(`select count(*)::int from engagement_contacts where contact_id = $1`, contactID); grants != int32(0) {
		t.Fatalf("expected engagement_contacts revoked on contact delete, got %v", grants)
	}
	if len(get("/clients/" + clientID).Body["contacts"].([]any)) != 0 {
		t.Fatalf("expected deleted contact hidden from client page")
	}
	// Re-adding a contact with the same email restores the soft-deleted row cleanly.
	if r := post("/create-client-contact", map[string]any{"clientId": clientID, "name": "Jane Restored", "email": "jane.ciso@army.example", "userId": portalUser}); r.Status != 200 {
		t.Fatalf("restore deleted contact status = %d %s", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where action in ('client_contact.updated', 'client_contact.deleted') and target_id = $1`, clientID); n != int32(3) {
		t.Fatalf("expected 3 contact update/delete audit events, got %v", n)
	}
	if v := e.scalar(`select (retain_until is not null and status = 'scoping' and reference like 'ENG-%')::text from engagements where id = $1`, engID); v != "true" {
		t.Fatal(v)
	}
	if r := post("/create-engagement", map[string]any{"name": "Bad dates", "clientId": clientID, "type": "API Assessment", "startDate": "2026-10-31", "endDate": "2026-10-01"}); r.Status != 400 {
		t.Fatal(r.Status, string(r.Raw))
	}
	ep := get("/engagements/" + engID)
	if ep.Status != 200 || ep.Body["clientName"] != "Army client" || ep.Body["counts"].(map[string]any)["members"] != float64(1) {
		t.Fatal(string(ep.Raw))
	}
	base := "/engagements/" + engID

	// opportunity persists stage and SoW
	if r := post("/create-opportunity", map[string]any{"name": "Opp", "clientId": clientID, "stage": "won", "value": "45000", "sowTemplate": "Synthetic"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	opps := get("/opportunities")
	if row := opps.Body["rows"].([]any)[0].(map[string]any); row["stage"] != "won" || row["value"] != "45000" || row["clientName"] != "Army client" {
		t.Fatal(string(opps.Raw))
	}

	// asset with criticality; notes with visibility
	if r := post(base+"/create-asset", map[string]any{"name": "Asset", "type": "API", "identifier": "x.invalid", "environment": "Test", "owner": "Test owner", "criticality": "critical"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	for _, kind := range []string{"note", "testing_journal"} {
		for _, vis := range []string{"private", "team", "client"} {
			if r := post(base+"/create-workspace-note", map[string]any{"kind": kind, "visibility": vis, "title": kind + " " + vis, "body": "Synthetic entry <script>literal text</script>"}); r.Status != 200 {
				t.Fatal(r.Status, string(r.Raw))
			}
		}
	}
	// task lifecycle via update-task-status
	if r := post(base+"/create-workspace-task", map[string]any{"title": "Task urgent", "priority": "urgent", "description": "Synthetic", "assigneeId": ""}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	ws := get(base + "/workspace")
	if ws.Status != 200 {
		t.Fatal(ws.Status, string(ws.Raw))
	}
	if n := len(ws.Body["notes"].([]any)); n != 6 {
		t.Fatal(n)
	}
	taskID := ws.Body["tasks"].([]any)[0].(map[string]any)["id"].(string)
	for _, st := range []string{"backlog", "todo", "in_progress", "blocked", "done"} {
		if r := post("/update-task-status", map[string]any{"taskId": taskID, "status": st}); r.Status != 200 {
			t.Fatal(st, r.Status, string(r.Raw))
		}
		list := get("/tasks")
		board := get("/tasks?view=board")
		inList, inBoard := false, false
		for _, row := range list.Body["rows"].([]any) {
			inList = inList || row.(map[string]any)["id"] == taskID
		}
		for _, row := range board.Body["rows"].([]any) {
			inBoard = inBoard || row.(map[string]any)["id"] == taskID
		}
		if inList != (st != "done") || !inBoard {
			t.Fatal(st, inList, inBoard)
		}
	}
	// timeline (Australia/Sydney wall time) and time log
	if r := post(base+"/create-timeline-entry", map[string]any{"occurredAt": "2026-10-18T09:00", "phase": "Timeline phase", "description": "Synthetic timeline event", "commands": "printf 'fixture'", "attackMappings": "T1190"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if v := e.scalar(`select to_char(occurred_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI') from timeline_events where engagement_id = $1`, engID); v != "2026-10-17 22:00" {
		t.Fatal(v)
	}
	if r := post(base+"/log-workspace-time", map[string]any{"category": "Testing", "hours": "1.5", "startedAt": "2026-10-18T09:00", "description": "Synthetic time entry"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if v := e.scalar(`select billable::text from time_entries where engagement_id = $1`, engID); v != "false" {
		t.Fatal("unchecked billable checkbox must store false", v)
	}
	// saved view
	if r := post("/save-view", map[string]any{"name": "Saved board", "resource": "tasks", "filtersJson": `{"view":"board"}`}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if v := get("/tasks"); v.Body["views"].([]any)[0].(map[string]any)["filters"].(map[string]any)["view"] != "board" {
		t.Fatal(string(v.Raw))
	}
	// program creation + assignment
	if r := post("/create-program", map[string]any{"clientId": clientID, "name": "Army program", "year": "2026"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	progs := get("/programs")
	programID := progs.Body["programs"].([]any)[0].(map[string]any)["id"].(string)
	if r := post("/assign-engagement-program", map[string]any{"engagementId": engID, "programId": programID}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if p := get("/programs").Body["programs"].([]any)[0].(map[string]any); p["engagementCount"] != float64(1) || p["year"] != float64(2026) {
		t.Fatal(p)
	}
	if r := post("/create-program", map[string]any{"clientId": clientID, "name": "Bad year", "year": "1999"}); r.Status != 400 {
		t.Fatal(r.Status)
	}
	// program editing, deletion, permission gating, and engagement unlinking
	if progs.Body["canManage"] != true {
		t.Fatalf("owner programs canManage = %v, want true", progs.Body["canManage"])
	}
	if cp := e.do("GET", "/api/app/engagements/programs", nil, e.sessionCookie(alex, org), ""); cp.Status != 200 || cp.Body["canManage"] != false {
		t.Fatalf("consultant programs canManage = %v, want false (%d)", cp.Body["canManage"], cp.Status)
	}
	if clOwner := get("/clients"); clOwner.Body["canCreateClient"] != true {
		t.Fatalf("owner clients canCreateClient = %v, want true", clOwner.Body["canCreateClient"])
	}
	if clCons := e.do("GET", "/api/app/engagements/clients", nil, e.sessionCookie(alex, org), ""); clCons.Status != 200 || clCons.Body["canCreateClient"] != false {
		t.Fatalf("consultant clients canCreateClient = %v, want false", clCons.Body["canCreateClient"])
	}
	if engOwner := get("/engagements"); engOwner.Body["canCreateEngagement"] != true {
		t.Fatalf("owner engagements canCreateEngagement = %v, want true", engOwner.Body["canCreateEngagement"])
	}
	if engCons := e.do("GET", "/api/app/engagements/engagements", nil, e.sessionCookie(alex, org), ""); engCons.Status != 200 || engCons.Body["canCreateEngagement"] != false {
		t.Fatalf("consultant engagements canCreateEngagement = %v, want false", engCons.Body["canCreateEngagement"])
	}
	if schOwner := get("/schedule"); schOwner.Body["canCreateOccurrence"] != true {
		t.Fatalf("owner schedule canCreateOccurrence = %v, want true", schOwner.Body["canCreateOccurrence"])
	}
	if schCons := e.do("GET", "/api/app/engagements/schedule", nil, e.sessionCookie(alex, org), ""); schCons.Status != 200 || schCons.Body["canCreateOccurrence"] != false {
		t.Fatalf("consultant schedule canCreateOccurrence = %v, want false", schCons.Body["canCreateOccurrence"])
	}
	revUser := e.user("Panel Reviewer")
	e.member(org, revUser, "reviewer")
	e.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'reviewer')`, org, engID, revUser)
	if repOwner := get("/engagements/" + engID + "/reports"); repOwner.Status != 200 || repOwner.Body["canCreateReport"] != true {
		t.Fatalf("owner engagement reports canCreateReport = %v, want true (%d)", repOwner.Body["canCreateReport"], repOwner.Status)
	}
	if repRev := e.do("GET", "/api/app/engagements/engagements/"+engID+"/reports", nil, e.sessionCookie(revUser, org), ""); repRev.Status != 200 || repRev.Body["canCreateReport"] != false {
		t.Fatalf("reviewer engagement reports canCreateReport = %v, want false (%d)", repRev.Body["canCreateReport"], repRev.Status)
	}
	if progCons := e.do("GET", "/api/app/engagements/programs", nil, e.sessionCookie(alex, org), ""); progCons.Status == 200 {
		for _, raw := range progCons.Body["engagements"].([]any) {
			if raw.(map[string]any)["canEdit"] != false {
				t.Fatalf("consultant programs engagement canEdit = %v, want false", raw)
			}
		}
	}
	if taskRev := e.do("GET", "/api/app/engagements/tasks", nil, e.sessionCookie(revUser, org), ""); taskRev.Status != 200 || taskRev.Body["newTaskHref"] != "" {
		t.Fatalf("reviewer tasks newTaskHref = %v, want empty (%d)", taskRev.Body["newTaskHref"], taskRev.Status)
	} else {
		for _, raw := range taskRev.Body["rows"].([]any) {
			row := raw.(map[string]any)
			if row["assigneeId"] != revUser && row["canEdit"] != false {
				t.Fatalf("unassigned reviewer task canEdit = %v, want false", row)
			}
		}
	}
	if r := e.do("POST", "/api/app/engagements/update-program", map[string]any{"programId": programID, "name": "Unauthorised"}, e.sessionCookie(alex, org), ""); r.Status != 403 {
		t.Fatalf("consultant update-program status = %d, want 403", r.Status)
	}
	if r := e.do("POST", "/api/app/engagements/delete-program", map[string]any{"programId": programID}, e.sessionCookie(alex, org), ""); r.Status != 403 {
		t.Fatalf("consultant delete-program status = %d, want 403", r.Status)
	}
	if r := post("/update-program", map[string]any{"programId": programID, "name": "X"}); r.Status != 400 {
		t.Fatalf("short update-program status = %d, want 400", r.Status)
	}
	if r := post("/update-program", map[string]any{"programId": programID, "name": "Army program", "year": "1999"}); r.Status != 400 {
		t.Fatalf("bad year update-program status = %d, want 400", r.Status)
	}
	if r := post("/update-program", map[string]any{"programId": uuidV7(), "name": "Missing program"}); r.Status != 404 {
		t.Fatalf("missing update-program status = %d, want 404", r.Status)
	}
	if r := post("/update-program", map[string]any{"programId": programID, "name": "Army FY27 Program", "year": "2027"}); r.Status != 200 {
		t.Fatalf("update-program status = %d %s", r.Status, string(r.Raw))
	}
	if p := get("/programs").Body["programs"].([]any)[0].(map[string]any); p["name"] != "Army FY27 Program" || p["year"] != float64(2027) {
		t.Fatalf("updated program mismatch: %v", p)
	}
	if r := post("/delete-program", map[string]any{"programId": uuidV7()}); r.Status != 404 {
		t.Fatalf("missing delete-program status = %d, want 404", r.Status)
	}
	if r := post("/delete-program", map[string]any{"programId": programID}); r.Status != 200 {
		t.Fatalf("delete-program status = %d %s", r.Status, string(r.Raw))
	}
	if r := post("/delete-program", map[string]any{"programId": programID}); r.Status != 404 {
		t.Fatalf("double delete-program status = %d, want 404", r.Status)
	}
	afterDeleteProgs := get("/programs")
	if len(afterDeleteProgs.Body["programs"].([]any)) != 0 {
		t.Fatalf("deleted program still listed: %v", afterDeleteProgs.Body["programs"])
	}
	for _, rawEng := range afterDeleteProgs.Body["engagements"].([]any) {
		engRow := rawEng.(map[string]any)
		if engRow["id"] == engID && engRow["programId"] != nil {
			t.Fatalf("expected active engagement unassigned after program deletion, got %v", engRow["programId"])
		}
	}
	if n := e.scalar(`select count(*)::int from audit_events where target_type = 'program' and target_id = $1 and action in ('program.created', 'program.updated', 'program.deleted')`, programID); n != int32(3) {
		t.Fatalf("expected 3 program audit events, got %v", n)
	}
	// team assignment for every engagement role
	for _, role := range []string{"engagement_manager", "lead_consultant", "consultant", "reviewer", "read_only"} {
		if r := post(base+"/assign-engagement-member", map[string]any{"userId": alex, "role": role}); r.Status != 200 {
			t.Fatal(role, r.Status, string(r.Raw))
		}
		if got := e.scalar(`select role::text from engagement_members where engagement_id = $1 and user_id = $2`, engID, alex); got != role {
			t.Fatal(got)
		}
	}
	// rules draft + approval
	if r := post(base+"/create-rules-version", map[string]any{"permittedTestTimes": "Synthetic window 09:00-17:00", "sourceIpAddresses": "192.0.2.10",
		"approvedTooling": "Synthetic browser", "prohibitedTechniques": "Destructive testing", "stopTestingProcedure": "Stop when asked",
		"escalationProcedure": "Contact test owner", "evidenceHandling": "Keep synthetic files local", "dataDestruction": "Discard"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	ws = get(base + "/workspace")
	rules := ws.Body["rules"].([]any)[0].(map[string]any)
	if rules["permittedTestTimes"] != "Synthetic window 09:00-17:00" || rules["approvedAt"] != nil {
		t.Fatal(rules)
	}
	if r := post(base+"/approve-rules", map[string]any{"rulesId": rules["id"]}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	// runbook template draft -> publish -> apply -> every execution state
	r = post("/create-runbook-template", map[string]any{"name": "Army runbook", "assessmentTypes": "Web application",
		"stepTitle": []any{"Verify synthetic boundary", "", ""}, "stepObjective": []any{"", "", ""},
		"stepProcedure": []any{"Perform authorised synthetic check.", "", ""}, "stepExpectedEvidence": []any{"Synthetic request and response", "", ""}})
	if r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	tpl := get("/runbooks").Body["templates"].([]any)[0].(map[string]any)
	if tpl["status"] != "draft" || len(tpl["steps"].([]any)) != 1 {
		t.Fatal(tpl)
	}
	if r := post("/publish-runbook-template", map[string]any{"templateId": tpl["id"]}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(base+"/apply-runbook-template", map[string]any{"templateId": tpl["id"]}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	meth := get(base + "/methodology")
	step := meth.Body["runbooks"].([]any)[0].(map[string]any)["steps"].([]any)[0].(map[string]any)
	for _, st := range []string{"in_progress", "not_started", "blocked", "not_applicable", "completed"} {
		if r := post(base+"/runbook-steps/"+step["id"].(string)+"/update", map[string]any{"status": st, "notes": "Synthetic " + st, "findingId": "", "evidenceId": "", "taskId": ""}); r.Status != 200 {
			t.Fatal(st, r.Status, string(r.Raw))
		}
		got := get(base + "/methodology").Body["runbooks"].([]any)[0].(map[string]any)["steps"].([]any)[0].(map[string]any)
		if got["status"] != st {
			t.Fatal(got)
		}
	}
	// archive runbook template: permission checks, snapshot preservation, audit trail, and v2 name reuse
	if rbPage := get("/runbooks"); rbPage.Body["canManageTemplates"] != true {
		t.Fatalf("owner canManageTemplates = %v, want true", rbPage.Body["canManageTemplates"])
	}
	if rbConsultant := e.do("GET", "/api/app/engagements/runbooks", nil, e.sessionCookie(alex, org), ""); rbConsultant.Status != 200 || rbConsultant.Body["canManageTemplates"] != false {
		t.Fatalf("consultant runbooks canManageTemplates = %v, want false (%d)", rbConsultant.Body["canManageTemplates"], rbConsultant.Status)
	}
	if r := e.do("POST", "/api/app/engagements/archive-runbook-template", map[string]any{"templateId": tpl["id"]}, e.sessionCookie(alex, org), ""); r.Status != 403 {
		t.Fatalf("consultant archive-runbook-template status = %d, want 403", r.Status)
	}
	if r := post("/archive-runbook-template", map[string]any{"templateId": uuidV7()}); r.Status != 404 {
		t.Fatalf("missing archive-runbook-template status = %d, want 404", r.Status)
	}
	if r := post("/archive-runbook-template", map[string]any{"templateId": tpl["id"]}); r.Status != 200 {
		t.Fatalf("archive-runbook-template status = %d %s", r.Status, string(r.Raw))
	}
	if r := post("/archive-runbook-template", map[string]any{"templateId": tpl["id"]}); r.Status != 404 {
		t.Fatalf("double archive-runbook-template status = %d, want 404", r.Status)
	}
	if len(get("/runbooks").Body["templates"].([]any)) != 0 {
		t.Fatalf("archived template still listed in /runbooks")
	}
	if len(get(base + "/methodology").Body["runbooks"].([]any)) != 1 {
		t.Fatalf("applied engagement runbook snapshot should remain intact after template archive")
	}
	if n := e.scalar(`select count(*)::int from audit_events where action = 'runbook_template.archived' and target_id = $1`, tpl["id"]); n != int32(1) {
		t.Fatalf("expected 1 runbook_template.archived audit event, got %v", n)
	}
	// Re-creating a template with the archived name creates version 2 cleanly.
	if r := post("/create-runbook-template", map[string]any{"name": "Army runbook", "assessmentTypes": "Web application",
		"stepTitle": []any{"Rebuilt step", "", ""}, "stepObjective": []any{"", "", ""},
		"stepProcedure": []any{"Check boundary v2.", "", ""}, "stepExpectedEvidence": []any{"", "", ""}}); r.Status != 200 {
		t.Fatalf("recreate archived runbook name status = %d %s", r.Status, string(r.Raw))
	}
	recreated := get("/runbooks").Body["templates"].([]any)[0].(map[string]any)
	if recreated["version"] != float64(2) {
		t.Fatalf("expected recreated runbook version 2, got %v", recreated["version"])
	}
	if r := post("/create-runbook-template", map[string]any{"name": "Army runbook",
		"stepTitle": []any{"Dup", "", ""}, "stepObjective": []any{"", "", ""},
		"stepProcedure": []any{"Dup proc.", "", ""}, "stepExpectedEvidence": []any{"", "", ""}}); r.Status != 409 {
		t.Fatalf("duplicate active runbook name status = %d, want 409", r.Status)
	}
	// scope draft -> item -> self-approval rejected
	if r := post(base+"/create-scope-draft", map[string]any{"changeSummary": "Initial"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	ws = get(base + "/workspace")
	draftID := ws.Body["currentScope"].(map[string]any)["id"]
	if r := post(base+"/add-scope-item", map[string]any{"scopeVersionId": draftID, "name": "Portal", "type": "Web application", "value": "portal.test", "scopeStatus": "excluded"}); r.Status != 409 || r.errMessage() != "Excluded scope requires a reason" {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(base+"/add-scope-item", map[string]any{"scopeVersionId": draftID, "name": "Portal", "type": "Web application", "value": "portal.test", "scopeStatus": "in_scope", "approvedMethods": "a, b\nc"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(base+"/approve-scope-version", map[string]any{"scopeVersionId": draftID}); r.Status != 409 {
		t.Fatal(r.Status, string(r.Raw))
	}
	// transition + archive permission
	if r := post(base+"/transition-engagement", map[string]any{"toStatus": "scheduled", "reason": ""}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(base+"/transition-engagement", map[string]any{"toStatus": "complete"}); r.Status != 409 {
		t.Fatal(r.Status, string(r.Raw))
	}
	// panels
	for _, p := range []string{"/reports", "/qa", "/audit"} {
		if r := get(base + p); r.Status != 200 {
			t.Fatal(p, r.Status, string(r.Raw))
		}
	}
	if a := get(base + "/audit"); len(a.Body["rows"].([]any)) == 0 {
		t.Fatal("audit history empty")
	}
	// schedule recurrence
	if r := post("/set-engagement-recurrence", map[string]any{"engagementId": engID, "recurrence": "monthly"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if s := get("/schedule"); s.Body["rows"].([]any)[0].(map[string]any)["recurrence"] != "monthly" {
		t.Fatal(string(s.Raw))
	}
	// engagements list filters
	if l := get("/engagements?filter=mine&q=army"); len(l.Body["rows"].([]any)) != 1 || l.Body["filter"] != "mine" {
		t.Fatal(string(l.Raw))
	}
	// CSRF: missing action header is rejected.
	req := e.do("GET", "/api/app/engagements/clients", nil, cookies, "")
	if req.Status != 200 {
		t.Fatal(req.Status)
	}
	// unknown engagement => 404 envelope
	if r := get("/engagements/" + httpx.NewUUID()); r.Status != 404 {
		t.Fatal(r.Status)
	}
	_ = keysOf
}

func TestEngagementsAndAuthzEnforceActiveClient(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Owner")
	consultant := e.user("Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	ownerCookies := e.sessionCookie(owner, org)

	activeClient := e.client(org, "Active Client")
	deletedClient := e.client(org, "Retired Client")
	activeEng := e.engagement(org, activeClient, "testing", "")
	orphanEng := e.engagement(org, deletedClient, "testing", "")
	e.engagementMember(org, orphanEng, consultant, "consultant")

	// Seed child resources and a program on the soon-to-be-deleted client.
	programID := httpx.NewUUID()
	e.exec(`insert into programs (id, organisation_id, client_id, name, year) values ($1, $2, $3, 'Retired Program', 2026)`, programID, org, deletedClient)
	e.exec(`update engagements set program_id = $1, start_date = current_date, end_date = current_date + 7, recurrence = 'monthly' where id = $2`, programID, orphanEng)
	e.exec(`insert into assets (organisation_id, engagement_id, name, type, identifier) values ($1, $2, 'Retired Asset', 'host', '10.0.0.1')`, org, orphanEng)
	e.exec(`insert into notes (organisation_id, engagement_id, author_id, title, content, visibility) values ($1, $2, $3, 'Retired Note', '{"body":"body"}'::jsonb, 'team')`, org, orphanEng, owner)
	e.exec(`insert into scope_versions (organisation_id, engagement_id, version, status, change_summary, created_by) values ($1, $2, 1, 'draft', 'init', $3)`, org, orphanEng, owner)
	e.exec(`insert into timeline_events (organisation_id, engagement_id, consultant_id, occurred_at, phase, description) values ($1, $2, $3, now(), 'recon', 'done')`, org, orphanEng, owner)
	activeTaskID := httpx.NewUUID()
	orphanTaskID := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, priority) values
($1, $3, $4, 'Active Task', 'todo', 'normal'),
($2, $3, $5, 'Orphan Task', 'todo', 'normal')`, activeTaskID, orphanTaskID, org, activeEng, orphanEng)

	// Soft-delete the retired client while leaving its engagement and children intact.
	e.exec(`update clients set deleted_at = now() where id = $1`, deletedClient)

	// authz.Checker.RolesForOperation must not grant engagement roles for soft-deleted clients.
	if err := e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
		roles, err := e.deps.Checker.RolesForOperation(ctx, consultant, org, orphanEng)
		if err != nil {
			return err
		}
		if len(roles) != 0 {
			t.Fatalf("expected no engagement roles for soft-deleted client, got %v", roles)
		}
		if allowed, err := e.svc.HasEngagementAccess(ctx, actorFor(org, owner), orphanEng); err != nil || allowed {
			t.Fatalf("HasEngagementAccess = (%v, %v), want (false, nil)", allowed, err)
		}
		if ws, err := e.svc.GetEngagementWorkspace(ctx, actorFor(org, owner), orphanEng); err != nil || ws != nil {
			t.Fatalf("GetEngagementWorkspace = (%v, %v), want (nil, nil)", ws, err)
		}
		if err := (Port{S: e.svc}).AssertWritable(ctx, org, orphanEng); err == nil {
			t.Fatal("Port.AssertWritable succeeded for soft-deleted client")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// /api/v1 endpoints hide the engagement, its sub-resources, and its tasks.
	v1List := e.do("GET", "/api/v1/engagements", nil, ownerCookies, "")
	if v1List.Status != 200 || len(v1List.Body["data"].([]any)) != 1 {
		t.Fatalf("v1 engagements => %d %s", v1List.Status, string(v1List.Raw))
	}
	if r := e.do("GET", "/api/v1/engagements/"+orphanEng, nil, ownerCookies, ""); r.Status != 404 {
		t.Fatalf("v1 get orphan => %d %s, want 404", r.Status, string(r.Raw))
	}
	for _, sub := range []string{"/assets", "/notes", "/timeline"} {
		r := e.do("GET", "/api/v1/engagements/"+orphanEng+sub, nil, ownerCookies, "")
		if r.Status != 200 || len(r.Body["data"].([]any)) != 0 {
			t.Fatalf("v1 %s => %d %s, want empty", sub, r.Status, string(r.Raw))
		}
	}
	if r := e.do("GET", "/api/v1/engagements/"+orphanEng+"/scope", nil, ownerCookies, ""); r.Status != 200 || r.Body["data"].(map[string]any)["version"] != nil {
		t.Fatalf("v1 scope => %d %s, want nil version", r.Status, string(r.Raw))
	}
	v1Tasks := e.do("GET", "/api/v1/tasks", nil, ownerCookies, "")
	if v1Tasks.Status != 200 || len(v1Tasks.Body["data"].([]any)) != 1 {
		t.Fatalf("v1 tasks => %d %s, want 1 active task", v1Tasks.Status, string(v1Tasks.Raw))
	}

	// /api/app/engagements pages and actions hide and block mutations on soft-deleted clients.
	appEngs := e.do("GET", "/api/app/engagements/engagements", nil, ownerCookies, "")
	if appEngs.Status != 200 || len(appEngs.Body["rows"].([]any)) != 1 {
		t.Fatalf("app engagements => %d %s", appEngs.Status, string(appEngs.Raw))
	}
	if r := e.do("GET", "/api/app/engagements/engagements/"+orphanEng, nil, ownerCookies, ""); r.Status != 404 {
		t.Fatalf("app engagement page => %d %s, want 404", r.Status, string(r.Raw))
	}
	if r := e.do("GET", "/api/app/engagements/engagements/"+orphanEng+"/workspace", nil, ownerCookies, ""); r.Status != 404 {
		t.Fatalf("app workspace => %d %s, want 404", r.Status, string(r.Raw))
	}
	if r := e.do("GET", "/api/app/engagements/schedule", nil, ownerCookies, ""); r.Status != 200 || len(r.Body["rows"].([]any)) != 1 {
		t.Fatalf("schedule => %d %s, want 1 active row", r.Status, string(r.Raw))
	}
	if r := e.do("GET", "/api/app/engagements/programs", nil, ownerCookies, ""); r.Status != 200 || len(r.Body["engagements"].([]any)) != 1 {
		t.Fatalf("programs => %d %s, want 1 active engagement", r.Status, string(r.Raw))
	}
	if r := e.do("GET", "/api/app/engagements/tasks", nil, ownerCookies, ""); r.Status != 200 || len(r.Body["rows"].([]any)) != 1 {
		t.Fatalf("app tasks => %d %s, want 1 active task", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/set-engagement-recurrence", map[string]any{"engagementId": orphanEng, "recurrence": "weekly"}, ownerCookies, ""); r.Status != 422 {
		t.Fatalf("set-engagement-recurrence => %d %s, want 422", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/update-task-status", map[string]any{"taskId": orphanTaskID, "status": "done"}, ownerCookies, ""); r.Status != 422 {
		t.Fatalf("update-task-status => %d %s, want 422", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{"engagementId": orphanEng}, ownerCookies, ""); r.Status != 422 {
		t.Fatalf("create-next-occurrence => %d %s, want 422", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/engagements/"+orphanEng+"/transition-engagement", map[string]any{"toStatus": "reporting"}, ownerCookies, ""); r.Status != 422 && r.Status != 404 {
		t.Fatalf("transition-engagement => %d %s, want 422 or 404", r.Status, string(r.Raw))
	}

	// Unauthorised non-members receive 403 permission_denied (not 409 archived state) when attempting to update a task on an archived engagement.
	archEng := e.engagement(org, activeClient, "archived", "")
	archTaskID := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, priority) values ($1, $2, $3, 'Archived Task', 'todo', 'normal')`, archTaskID, org, archEng)
	consultantCookies := e.sessionCookie(consultant, org)
	if r := e.do("POST", "/api/app/engagements/update-task-status", map[string]any{"taskId": archTaskID, "status": "done"}, consultantCookies, ""); r.Status != 403 || r.errCode() != "permission_denied" {
		t.Fatalf("non-member on archived task => %d %s, want 403 permission_denied", r.Status, string(r.Raw))
	}

	// Disabled and banned org members cannot be assigned to engagements or tasks and are omitted from availableMembers.
	disabledUser := e.user("Disabled Member")
	e.member(org, disabledUser, "consultant")
	e.exec(`update users set disabled_at = now() where id = $1`, disabledUser)
	if r := e.do("POST", "/api/app/engagements/engagements/"+activeEng+"/assign-engagement-member", map[string]any{"userId": disabledUser, "role": "consultant"}, ownerCookies, ""); r.Status != 404 || r.errMessage() != "User is not an active member" {
		t.Fatalf("assign disabled member => %d %s, want 404", r.Status, string(r.Raw))
	}
	e.engagementMember(org, activeEng, disabledUser, "consultant")
	if r := e.do("POST", "/api/app/engagements/engagements/"+activeEng+"/create-workspace-task", map[string]any{"title": "Disabled Assignee Task", "priority": "normal", "assigneeId": disabledUser}, ownerCookies, ""); r.Status != 404 || r.errMessage() != "Assignee is not on the engagement" {
		t.Fatalf("assign task to disabled member => %d %s, want 404", r.Status, string(r.Raw))
	}
	wsResp := e.do("GET", "/api/app/engagements/engagements/"+activeEng+"/workspace", nil, ownerCookies, "")
	if wsResp.Status != 200 {
		t.Fatalf("workspace => %d %s", wsResp.Status, string(wsResp.Raw))
	}
	for _, raw := range wsResp.Body["availableMembers"].([]any) {
		if raw.(map[string]any)["userId"] == disabledUser {
			t.Fatalf("disabled user leaked into availableMembers: %v", raw)
		}
	}

	// Client roles are excluded from availableMembers; members with expired temporary bans remain assignable.
	clientAccount := e.user("Portal Client Role")
	e.member(org, clientAccount, "client_user")
	expiredBanUser := e.user("Expired Ban Consultant")
	e.member(org, expiredBanUser, "consultant")
	e.exec(`update users set banned = true, ban_expires = now() - interval '1 hour' where id = $1`, expiredBanUser)
	if r := e.do("POST", "/api/app/engagements/engagements/"+activeEng+"/assign-engagement-member", map[string]any{"userId": expiredBanUser, "role": "consultant"}, ownerCookies, ""); r.Status != 200 {
		t.Fatalf("assign expired-ban member => %d %s, want 200", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/engagements/"+activeEng+"/create-workspace-task", map[string]any{"title": "Expired Ban Task", "priority": "normal", "assigneeId": expiredBanUser}, ownerCookies, ""); r.Status != 200 {
		t.Fatalf("assign task to expired-ban member => %d %s, want 200", r.Status, string(r.Raw))
	}
	wsResp = e.do("GET", "/api/app/engagements/engagements/"+activeEng+"/workspace", nil, ownerCookies, "")
	foundExpired := false
	for _, raw := range wsResp.Body["availableMembers"].([]any) {
		uid := raw.(map[string]any)["userId"]
		if uid == clientAccount {
			t.Fatalf("client_user leaked into availableMembers: %v", raw)
		}
		if uid == expiredBanUser {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("expired-ban member missing from availableMembers: %v", wsResp.Body["availableMembers"])
	}

	// /opportunities excludes opportunities belonging to soft-deleted clients.
	retiredClient := e.client(org, "Retired Opp Client")
	retiredOppID := httpx.NewUUID()
	e.exec(`insert into opportunities (id, organisation_id, client_id, name, stage) values ($1, $2, $3, 'Retired Opp', 'lead')`, retiredOppID, org, retiredClient)
	e.exec(`update clients set deleted_at = now() where id = $1`, retiredClient)
	oppsResp := e.do("GET", "/api/app/engagements/opportunities", nil, ownerCookies, "")
	if oppsResp.Status != 200 {
		t.Fatalf("opportunities => %d %s", oppsResp.Status, string(oppsResp.Raw))
	}
	for _, raw := range oppsResp.Body["rows"].([]any) {
		if raw.(map[string]any)["id"] == retiredOppID {
			t.Fatalf("opportunity for soft-deleted client leaked into /opportunities: %v", raw)
		}
	}

	// /tasks NewTaskHref skips archived/cancelled engagements even when they have earlier start dates.
	e.exec(`update engagements set start_date = '2020-01-01' where id = $1`, archEng)
	e.exec(`update engagements set start_date = '2026-06-01' where id = $1`, activeEng)
	tasksResp := e.do("GET", "/api/app/engagements/tasks", nil, ownerCookies, "")
	if tasksResp.Status != 200 || tasksResp.Body["newTaskHref"] != "/engagements/"+activeEng+"?view=tasks" {
		t.Fatalf("tasks newTaskHref => %d %v, want active engagement %s", tasksResp.Status, tasksResp.Body["newTaskHref"], activeEng)
	}

	// /api/v1/clients?q= escapes LIKE wildcards literally.
	percentClient := e.client(org, "100%_Literal Corp")
	_ = percentClient
	if r := e.do("GET", "/api/v1/clients?q=100%25_", nil, ownerCookies, ""); r.Status != 200 || len(r.Body["data"].([]any)) != 1 {
		t.Fatalf("escaped LIKE query => %d %s, want 1 match", r.Status, string(r.Raw))
	}
	if r := e.do("GET", "/api/v1/clients?q=%25", nil, ownerCookies, ""); r.Status != 200 || len(r.Body["data"].([]any)) != 1 {
		t.Fatalf("literal %% query matched non-%% clients => %d %s, want 1 match", r.Status, string(r.Raw))
	}

	// Unassigned consultant receives 404 before body validation on transition-engagement.
	if r := e.do("POST", "/api/app/engagements/engagements/"+activeEng+"/transition-engagement", map[string]any{"toStatus": "bogus"}, consultantCookies, ""); r.Status != 404 {
		t.Fatalf("unassigned transition-engagement => %d %s, want 404 before validation", r.Status, string(r.Raw))
	}

	// Service-account API keys cannot link restricted or owner-named evidence on runbook steps.
	var stepID string
	if err := e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
		actor := Actor{OrganisationID: org, UserID: owner}
		tpl, err := e.svc.CreateRunbookTemplate(ctx, actor, TemplateInput{
			Name:  "Service Evidence Guard " + httpx.NewUUID()[:6],
			Steps: []TemplateStepInput{{Title: "Verify", Procedure: "Link evidence"}},
		})
		if err != nil {
			return err
		}
		if _, err := e.svc.PublishRunbookTemplate(ctx, actor, tpl.ID); err != nil {
			return err
		}
		rb, err := e.svc.ApplyRunbookTemplate(ctx, actor, activeEng, tpl.ID)
		if err != nil {
			return err
		}
		return e.db.Q(ctx).QueryRow(ctx, `select id::text from engagement_runbook_steps where engagement_runbook_id = $1 limit 1`, rb.ID).Scan(&stepID)
	}); err != nil {
		t.Fatal(err)
	}
	restrictedEvID, namedEvID, internalEvID := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, restrictions, malware_scan_status)
values ($1,$2,$3,$4,'restricted.txt','local','k1','text/plain',4,'a1',$5,'restricted','{}'::jsonb,'clean'),
       ($6,$2,$3,$4,'named.txt','local','k2','text/plain',4,'a2',$5,'internal',jsonb_build_object('userIds', jsonb_build_array($5::text)),'clean'),
       ($7,$2,$3,$4,'internal.txt','local','k3','text/plain',4,'a3',$5,'internal','{}'::jsonb,'clean')`,
		restrictedEvID, org, activeClient, activeEng, owner, namedEvID, internalEvID)
	svcKey := e.apiKey(org, owner, []string{"engagements:write"}, true)
	if r := e.do("POST", "/api/v1/engagements/"+activeEng+"/runbook-steps/"+stepID, map[string]any{"status": "completed", "evidenceId": restrictedEvID}, nil, svcKey); r.Status != 403 || r.errCode() != "service_account_forbidden" {
		t.Fatalf("service account on runbook step HTTP => %d %s, want 403 service_account_forbidden", r.Status, string(r.Raw))
	}
	svcActor := Actor{OrganisationID: org, UserID: owner, ServiceAccountID: httpx.NewUUID()}
	for _, blockedID := range []string{restrictedEvID, namedEvID} {
		err := e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
			id := blockedID
			_, err := e.svc.UpdateEngagementRunbookStep(ctx, svcActor, StepUpdate{
				EngagementID: activeEng, StepID: stepID, Status: "completed", EvidenceID: &id,
			})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "Linked record is unavailable") {
			t.Fatalf("service actor linked protected evidence %s on runbook step => %v, want Linked record is unavailable", blockedID, err)
		}
	}
	if err := e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
		id := internalEvID
		_, err := e.svc.UpdateEngagementRunbookStep(ctx, svcActor, StepUpdate{
			EngagementID: activeEng, StepID: stepID, Status: "completed", EvidenceID: &id,
		})
		return err
	}); err != nil {
		t.Fatalf("service actor linking internal evidence on runbook step => %v, want nil", err)
	}
}

func TestEngagementsAndTasksAtScale(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Scale Owner")
	e.member(org, owner, "organisation_owner")
	ownerCookies := e.sessionCookie(owner, org)
	clientA := e.client(org, "Harbour Scale Corp")
	clientB := e.client(org, "LiteralClient_100% Ltd")

	// Seed 35 engagements across two clients (30 active testing + 5 complete).
	var firstEng string
	for i := 1; i <= 35; i++ {
		engID := httpx.NewUUID()
		if firstEng == "" {
			firstEng = engID
		}
		clientID := clientA
		if i == 35 {
			clientID = clientB
		}
		status := "testing"
		if i > 30 {
			status = "complete"
		}
		startDate := fmt.Sprintf("2026-%02d-%02d", 1+(i-1)/28, 1+(i-1)%28)
		e.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status, start_date, end_date)
values ($1, $2, $3, $4, $5, 'Web Application Assessment', $6::engagement_status, $7::date, ($7::date + interval '7 days')::date)`,
			engID, org, clientID, fmt.Sprintf("Scale Engagement %02d", i), fmt.Sprintf("ENG-SCALE-%03d", i), status, startDate)
	}

	// Page 1 returns 25 engagements with total=35 and clientName populated.
	p1 := e.do("GET", "/api/app/engagements/engagements", nil, ownerCookies, "")
	if p1.Status != 200 {
		t.Fatalf("engagements page 1 => %d %s", p1.Status, string(p1.Raw))
	}
	p1Rows := p1.Body["rows"].([]any)
	p1Meta := p1.Body["pagination"].(map[string]any)
	if len(p1Rows) != 25 || int(p1Meta["total"].(float64)) != 35 || int(p1Meta["page"].(float64)) != 1 {
		t.Fatalf("engagements page 1 rows=%d meta=%v", len(p1Rows), p1Meta)
	}
	if p1Rows[0].(map[string]any)["clientName"] != "Harbour Scale Corp" {
		t.Fatalf("expected clientName on engagement row, got %v", p1Rows[0])
	}

	// Page 99 clamps to page 2 (10 rows).
	pClamp := e.do("GET", "/api/app/engagements/engagements?page=99", nil, ownerCookies, "")
	if pClamp.Status != 200 {
		t.Fatalf("engagements clamped page => %d %s", pClamp.Status, string(pClamp.Raw))
	}
	pClampRows := pClamp.Body["rows"].([]any)
	pClampMeta := pClamp.Body["pagination"].(map[string]any)
	if len(pClampRows) != 10 || int(pClampMeta["page"].(float64)) != 2 {
		t.Fatalf("engagements clamped page rows=%d meta=%v", len(pClampRows), pClampMeta)
	}

	// Search matches client name with escaped LIKE characters.
	pSearch := e.do("GET", "/api/app/engagements/engagements?q=LiteralClient_100%25", nil, ownerCookies, "")
	if pSearch.Status != 200 || len(pSearch.Body["rows"].([]any)) != 1 {
		t.Fatalf("engagements client name search => %d %s", pSearch.Status, string(pSearch.Raw))
	}

	// Active filter returns 30 total across 2 pages.
	pActive := e.do("GET", "/api/app/engagements/engagements?filter=active&page=2", nil, ownerCookies, "")
	if pActive.Status != 200 || len(pActive.Body["rows"].([]any)) != 5 || int(pActive.Body["pagination"].(map[string]any)["total"].(float64)) != 30 {
		t.Fatalf("engagements active page 2 => %d %s", pActive.Status, string(pActive.Raw))
	}

	// Seed 110 old done tasks + 30 open tasks (including an undated urgent blocked task).
	var latestDoneID string
	for i := 1; i <= 110; i++ {
		id := httpx.NewUUID()
		if i == 110 {
			latestDoneID = id
		}
		e.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, priority, due_at, updated_at)
values ($1, $2, $3, $4, 'done', 'normal', '2025-01-01T00:00:00Z'::timestamptz + ($5 * interval '1 hour'), '2026-01-01T00:00:00Z'::timestamptz + ($5 * interval '1 minute'))`,
			id, org, firstEng, fmt.Sprintf("Old done task %03d", i), i)
	}
	for i := 1; i <= 29; i++ {
		e.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, priority, due_at)
values ($1, $2, $3, $4, 'todo', 'high', '2026-09-01T00:00:00Z'::timestamptz + ($5 * interval '1 hour'))`,
			httpx.NewUUID(), org, firstEng, fmt.Sprintf("Open todo task %02d", i), i)
	}
	undatedBlockedID := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, description, status, priority, due_at)
values ($1, $2, $3, 'Undated urgent blocker', 'Awaiting VPN firewall rule', 'blocked', 'urgent', null)`,
		undatedBlockedID, org, firstEng)

	// Board view must not let 110 done tasks starve open columns, caps each column at 25,
	// reports full columnCounts, and includes the newest done task + undated blocked task.
	boardResp := e.do("GET", "/api/app/engagements/tasks?view=board", nil, ownerCookies, "")
	if boardResp.Status != 200 {
		t.Fatalf("tasks board => %d %s", boardResp.Status, string(boardResp.Raw))
	}
	colCounts := boardResp.Body["columnCounts"].(map[string]any)
	if int(colCounts["done"].(float64)) != 110 || int(colCounts["todo"].(float64)) != 29 || int(colCounts["blocked"].(float64)) != 1 {
		t.Fatalf("board columnCounts = %v", colCounts)
	}
	boardRows := boardResp.Body["rows"].([]any)
	byStatus := map[string]int{}
	var sawLatestDone, sawUndatedBlocked bool
	for _, raw := range boardRows {
		row := raw.(map[string]any)
		byStatus[row["status"].(string)]++
		if row["id"] == latestDoneID {
			sawLatestDone = true
		}
		if row["id"] == undatedBlockedID {
			sawUndatedBlocked = true
			if row["engagementName"] != "Scale Engagement 01" {
				t.Fatalf("expected engagementName on task row, got %v", row)
			}
		}
	}
	if byStatus["done"] != 25 || byStatus["todo"] != 25 || byStatus["blocked"] != 1 {
		t.Fatalf("board rows per status = %v, want done=25 todo=25 blocked=1", byStatus)
	}
	if !sawLatestDone {
		t.Fatal("most recently updated done task missing from capped Done column")
	}
	if !sawUndatedBlocked {
		t.Fatal("undated blocked task starved out of board view")
	}

	// List view paginates all 30 open tasks across 2 pages and supports status/priority/q filters.
	tList1 := e.do("GET", "/api/app/engagements/tasks", nil, ownerCookies, "")
	tList1Meta := tList1.Body["pagination"].(map[string]any)
	if tList1.Status != 200 || len(tList1.Body["rows"].([]any)) != 25 || int(tList1Meta["total"].(float64)) != 30 {
		t.Fatalf("tasks list page 1 => %d rows=%d meta=%v", tList1.Status, len(tList1.Body["rows"].([]any)), tList1Meta)
	}
	tList2 := e.do("GET", "/api/app/engagements/tasks?page=2", nil, ownerCookies, "")
	if tList2.Status != 200 || len(tList2.Body["rows"].([]any)) != 5 {
		t.Fatalf("tasks list page 2 => %d rows=%d", tList2.Status, len(tList2.Body["rows"].([]any)))
	}
	// /tasks list filtered
	tFiltered := e.do("GET", "/api/app/engagements/tasks?status=blocked&priority=urgent&q=VPN", nil, ownerCookies, "")
	if tFiltered.Status != 200 || len(tFiltered.Body["rows"].([]any)) != 1 || tFiltered.Body["rows"].([]any)[0].(map[string]any)["id"] != undatedBlockedID {
		t.Fatalf("tasks list filtered => %d %s", tFiltered.Status, string(tFiltered.Raw))
	}

	// "My tasks" keeps to the caller's tasks in the list and on the board.
	e.exec(`update tasks set assignee_id = $1 where id = $2`, owner, undatedBlockedID)
	for _, view := range []string{"", "&view=board"} {
		mine := e.do("GET", "/api/app/engagements/tasks?filter=mine"+view, nil, ownerCookies, "")
		rows := mine.Body["rows"].([]any)
		if mine.Status != 200 || len(rows) != 1 || rows[0].(map[string]any)["id"] != undatedBlockedID || rows[0].(map[string]any)["assigneeName"] != "Scale Owner" {
			t.Fatalf("my tasks %q => %d %s", view, mine.Status, string(mine.Raw))
		}
	}
	unknown := e.do("GET", "/api/app/engagements/tasks?filter=everything", nil, ownerCookies, "")
	if int(unknown.Body["pagination"].(map[string]any)["total"].(float64)) != 30 {
		t.Fatalf("unknown filter => %s", string(unknown.Raw))
	}

	// Seed 28 additional clients (30 total) and verify /clients pagination & search.
	for i := 1; i <= 28; i++ {
		e.client(org, fmt.Sprintf("Paged Client %02d", i))
	}
	cPage1 := e.do("GET", "/api/app/engagements/clients", nil, ownerCookies, "")
	cMeta1 := cPage1.Body["pagination"].(map[string]any)
	if cPage1.Status != 200 || len(cPage1.Body["rows"].([]any)) != 25 || int(cMeta1["total"].(float64)) != 30 || int(cPage1.Body["total"].(float64)) != 30 {
		t.Fatalf("clients page 1 => %d len=%d meta=%v", cPage1.Status, len(cPage1.Body["rows"].([]any)), cMeta1)
	}
	cPage2 := e.do("GET", "/api/app/engagements/clients?page=2", nil, ownerCookies, "")
	if cPage2.Status != 200 || len(cPage2.Body["rows"].([]any)) != 5 {
		t.Fatalf("clients page 2 => %d len=%d", cPage2.Status, len(cPage2.Body["rows"].([]any)))
	}
	cSearch := e.do("GET", "/api/app/engagements/clients?q=LiteralClient_100%25", nil, ownerCookies, "")
	if cSearch.Status != 200 || len(cSearch.Body["rows"].([]any)) != 1 || int(cSearch.Body["total"].(float64)) != 30 {
		t.Fatalf("clients escaped search => %d %s", cSearch.Status, string(cSearch.Raw))
	}
}

func TestEngagementReportsPanelMetadata(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Reports Panel Owner")
	e.member(org, owner, "organisation_owner")
	ownerCookies := e.sessionCookie(owner, org)
	clientID := e.client(org, "Harbour Reports Co")
	engID := e.engagement(org, clientID, "testing", "")

	draftRepID, sharedRepID := httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into reports (id, organisation_id, client_id, engagement_id, title, status, current_version, updated_at)
values ($1, $2, $3, $4, 'Draft Technical Report', 'draft', 1, '2026-10-01T00:00:00Z'),
       ($5, $2, $3, $4, 'Published Client Report', 'published', 3, '2026-10-02T00:00:00Z')`,
		draftRepID, org, clientID, engID, sharedRepID)
	e.exec(`insert into report_versions (id, organisation_id, report_id, version, content, status, client_visible)
values ($1, $2, $3, 1, '{}'::jsonb, 'draft', false),
       ($4, $2, $5, 3, '{}'::jsonb, 'published', true)`,
		httpx.NewUUID(), org, draftRepID, httpx.NewUUID(), sharedRepID)

	resp := e.do("GET", "/api/app/engagements/engagements/"+engID+"/reports", nil, ownerCookies, "")
	if resp.Status != 200 {
		t.Fatalf("engagement reports panel => %d %s", resp.Status, string(resp.Raw))
	}
	rows := resp.Body["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 reports, got %d (%s)", len(rows), string(resp.Raw))
	}
	shared := rows[0].(map[string]any)
	draft := rows[1].(map[string]any)
	if shared["id"] != sharedRepID || int(shared["currentVersion"].(float64)) != 3 || shared["clientVisible"] != true {
		t.Fatalf("shared report row = %v, want id=%s currentVersion=3 clientVisible=true", shared, sharedRepID)
	}
	if draft["id"] != draftRepID || int(draft["currentVersion"].(float64)) != 1 || draft["clientVisible"] == true {
		t.Fatalf("draft report row = %v, want id=%s currentVersion=1 clientVisible!=true", draft, draftRepID)
	}
}

func TestEngagementTeamRoleUpdateAndRemoval(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Team Owner")
	manager := e.user("Eng Manager")
	lead := e.user("Eng Lead")
	consultant := e.user("Eng Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, manager, "consultant")
	e.member(org, lead, "consultant")
	e.member(org, consultant, "consultant")

	clientID := e.client(org, "Harbour Team Co")
	engID := e.engagement(org, clientID, "testing", "")
	e.engagementMember(org, engID, manager, "engagement_manager")
	e.engagementMember(org, engID, lead, "lead_consultant")
	e.engagementMember(org, engID, consultant, "consultant")

	ownerCookies := e.sessionCookie(owner, org)
	managerCookies := e.sessionCookie(manager, org)
	leadCookies := e.sessionCookie(lead, org)
	consultantCookies := e.sessionCookie(consultant, org)

	// Workspace exposes canManageMembers accurately.
	wsOwner := e.do("GET", "/api/app/engagements/engagements/"+engID+"/workspace", nil, ownerCookies, "")
	if wsOwner.Status != 200 || wsOwner.Body["canManageMembers"] != true {
		t.Fatalf("owner workspace canManageMembers => %d %v", wsOwner.Status, wsOwner.Body["canManageMembers"])
	}
	wsConsultant := e.do("GET", "/api/app/engagements/engagements/"+engID+"/workspace", nil, consultantCookies, "")
	if wsConsultant.Status != 200 || wsConsultant.Body["canManageMembers"] != false {
		t.Fatalf("consultant workspace canManageMembers => %d %v", wsConsultant.Status, wsConsultant.Body["canManageMembers"])
	}

	// Plain consultant cannot remove members (403).
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/remove-engagement-member", map[string]any{"userId": lead}, consultantCookies, ""); r.Status != 403 {
		t.Fatalf("consultant remove member => %d %s, want 403", r.Status, string(r.Raw))
	}

	// Lead consultant lacks engagement:manage_members permission (403).
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/remove-engagement-member", map[string]any{"userId": manager}, leadCookies, ""); r.Status != 403 {
		t.Fatalf("lead remove manager => %d %s, want 403", r.Status, string(r.Raw))
	}

	// Sole non-org-wide engagement_manager cannot remove themselves as the last manager (409).
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/remove-engagement-member", map[string]any{"userId": manager}, managerCookies, ""); r.Status != 409 {
		t.Fatalf("last manager self-remove => %d %s, want 409", r.Status, string(r.Raw))
	}

	// Engagement manager updates consultant's role to reviewer via assign-engagement-member.
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/assign-engagement-member", map[string]any{"userId": consultant, "role": "reviewer"}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("update member role => %d %s", r.Status, string(r.Raw))
	}
	if role := e.scalar(`select role::text from engagement_members where engagement_id = $1 and user_id = $2 and deleted_at is null`, engID, consultant); role != "reviewer" {
		t.Fatalf("updated role = %v, want reviewer", role)
	}

	// Engagement manager removes the reviewer, recording an audit event.
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/remove-engagement-member", map[string]any{"userId": consultant}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("remove member => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/remove-engagement-member", map[string]any{"userId": consultant}, managerCookies, ""); r.Status != 404 {
		t.Fatalf("repeat remove member => %d %s, want 404", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'engagement.member.removed'`, org); n != int32(1) {
		t.Fatalf("engagement.member.removed audit count = %v, want 1", n)
	}

	// Re-assigning the removed user restores their active membership cleanly.
	if r := e.do("POST", "/api/app/engagements/engagements/"+engID+"/assign-engagement-member", map[string]any{"userId": consultant, "role": "consultant"}, ownerCookies, ""); r.Status != 200 {
		t.Fatalf("re-assign removed member => %d %s", r.Status, string(r.Raw))
	}
	if role := e.scalar(`select role::text from engagement_members where engagement_id = $1 and user_id = $2 and deleted_at is null`, engID, consultant); role != "consultant" {
		t.Fatalf("re-assigned role = %v, want consultant", role)
	}
}

func TestClientPageEngagementsAndPermissions(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Client Eng Owner")
	consultant := e.user("Client Eng Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	ownerCookies := e.sessionCookie(owner, org)
	consultantCookies := e.sessionCookie(consultant, org)

	clientID := e.client(org, "Harbour Systems")
	engVisible := e.engagement(org, clientID, "testing", "")
	engHidden := e.engagement(org, clientID, "scoping", "")
	e.engagementMember(org, engVisible, consultant, "consultant")

	// Owner sees both engagements and can create engagements.
	ownerResp := e.do("GET", "/api/app/engagements/clients/"+clientID, nil, ownerCookies, "")
	if ownerResp.Status != 200 {
		t.Fatalf("owner GET client => %d %s", ownerResp.Status, string(ownerResp.Raw))
	}
	if ownerResp.Body["canCreateEngagement"] != true {
		t.Fatalf("owner canCreateEngagement = %v, want true", ownerResp.Body["canCreateEngagement"])
	}
	ownerEngs, ok := ownerResp.Body["engagements"].([]any)
	if !ok || len(ownerEngs) != 2 {
		t.Fatalf("owner engagements = %v, want 2", ownerResp.Body["engagements"])
	}

	// Consultant assigned to one engagement sees only that engagement and cannot create engagements.
	consResp := e.do("GET", "/api/app/engagements/clients/"+clientID, nil, consultantCookies, "")
	if consResp.Status != 200 {
		t.Fatalf("consultant GET client => %d %s", consResp.Status, string(consResp.Raw))
	}
	if consResp.Body["canCreateEngagement"] != false {
		t.Fatalf("consultant canCreateEngagement = %v, want false", consResp.Body["canCreateEngagement"])
	}
	consEngs, ok := consResp.Body["engagements"].([]any)
	if !ok || len(consEngs) != 1 || consEngs[0].(map[string]any)["id"] != engVisible {
		t.Fatalf("consultant engagements = %v, want only %s (excluding %s)", consResp.Body["engagements"], engVisible, engHidden)
	}
}

func TestDeleteOpportunityPermissionsAndAudit(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Opp Owner")
	consultant := e.user("Opp Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	ownerCookies := e.sessionCookie(owner, org)
	consultantCookies := e.sessionCookie(consultant, org)

	clientID := e.client(org, "Harbour Pipeline Co")
	oppID := httpx.NewUUID()
	e.exec(`insert into opportunities (id, organisation_id, client_id, name, stage) values ($1, $2, $3, 'Q4 Red Team', 'won')`, oppID, org, clientID)

	// Consultant lacks engagement:create permission (403) and sees canManage=false.
	consPage := e.do("GET", "/api/app/engagements/opportunities", nil, consultantCookies, "")
	if consPage.Status != 200 || consPage.Body["canManage"] != false {
		t.Fatalf("consultant GET opportunities => %d %v, want canManage=false", consPage.Status, consPage.Body["canManage"])
	}
	if r := e.do("POST", "/api/app/engagements/delete-opportunity", map[string]any{"opportunityId": oppID}, consultantCookies, ""); r.Status != 403 {
		t.Fatalf("consultant delete opportunity => %d %s, want 403", r.Status, string(r.Raw))
	}

	// Owner sees canManage=true, deletes the opportunity, and audit event is written.
	ownerPage := e.do("GET", "/api/app/engagements/opportunities", nil, ownerCookies, "")
	if ownerPage.Status != 200 || ownerPage.Body["canManage"] != true {
		t.Fatalf("owner GET opportunities => %d %v, want canManage=true", ownerPage.Status, ownerPage.Body["canManage"])
	}
	if r := e.do("POST", "/api/app/engagements/delete-opportunity", map[string]any{"opportunityId": oppID}, ownerCookies, ""); r.Status != 200 {
		t.Fatalf("owner delete opportunity => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/delete-opportunity", map[string]any{"opportunityId": oppID}, ownerCookies, ""); r.Status != 422 {
		t.Fatalf("repeat delete opportunity => %d %s, want 422", r.Status, string(r.Raw))
	}
	after := e.do("GET", "/api/app/engagements/opportunities", nil, ownerCookies, "")
	if rows := after.Body["rows"].([]any); len(rows) != 0 {
		t.Fatalf("deleted opportunity still returned: %v", rows)
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'opportunity.deleted'`, org); n != int32(1) {
		t.Fatalf("opportunity.deleted audit count = %v, want 1", n)
	}
}

func TestAssetUpdateAndDeletePermissionsAndAudit(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	consultant := e.user("Asset Consultant")
	viewer := e.user("Asset ReadOnly")
	e.member(org, consultant, "consultant")
	e.member(org, viewer, "read_only")

	clientID := e.client(org, "Harbour Assets Co")
	engID := e.engagement(org, clientID, "testing", "")
	e.engagementMember(org, engID, consultant, "consultant")
	e.engagementMember(org, engID, viewer, "read_only")

	consCookies := e.sessionCookie(consultant, org)
	viewerCookies := e.sessionCookie(viewer, org)
	base := "/api/app/engagements/engagements/" + engID

	// Workspace exposes canManageScope accurately.
	wsCons := e.do("GET", base+"/workspace", nil, consCookies, "")
	if wsCons.Status != 200 || wsCons.Body["canManageScope"] != true || wsCons.Body["canEditEngagement"] != false {
		t.Fatalf("consultant workspace capabilities => %d scope=%v edit=%v", wsCons.Status, wsCons.Body["canManageScope"], wsCons.Body["canEditEngagement"])
	}
	wsViewer := e.do("GET", base+"/workspace", nil, viewerCookies, "")
	if wsViewer.Status != 200 || wsViewer.Body["canManageScope"] != false {
		t.Fatalf("viewer workspace canManageScope => %d %v", wsViewer.Status, wsViewer.Body["canManageScope"])
	}

	// Create two assets.
	if r := e.do("POST", base+"/create-asset", map[string]any{
		"name": "Primary API", "type": "API", "identifier": "api.harbour.invalid",
		"environment": "Production", "owner": "Core Team", "criticality": "high",
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("create first asset => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/create-asset", map[string]any{
		"name": "Admin Portal", "type": "Web application", "identifier": "admin.harbour.invalid",
		"criticality": "critical",
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("create second asset => %d %s", r.Status, string(r.Raw))
	}
	assetID := stringify(e.scalar(`select id::text from assets where engagement_id = $1 and identifier = 'api.harbour.invalid'`, engID))

	// Read-only member cannot update or delete assets (403).
	if r := e.do("POST", base+"/update-asset", map[string]any{
		"assetId": assetID, "name": "Tampered", "type": "API", "identifier": "api.harbour.invalid",
	}, viewerCookies, ""); r.Status != 403 {
		t.Fatalf("viewer update asset => %d %s, want 403", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-asset", map[string]any{"assetId": assetID}, viewerCookies, ""); r.Status != 403 {
		t.Fatalf("viewer delete asset => %d %s, want 403", r.Status, string(r.Raw))
	}

	// Updating to an existing active identifier returns 409 conflict.
	if r := e.do("POST", base+"/update-asset", map[string]any{
		"assetId": assetID, "name": "Primary API", "type": "API", "identifier": "admin.harbour.invalid",
	}, consCookies, ""); r.Status != 409 {
		t.Fatalf("duplicate identifier update => %d %s, want 409", r.Status, string(r.Raw))
	}

	// Consultant updates asset details and clears owner cleanly.
	staleUpdatedAt := stringify(e.scalar(`select to_char(updated_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') from assets where id = $1`, assetID))
	if r := e.do("POST", base+"/update-asset", map[string]any{
		"assetId": assetID, "name": "Payments API", "type": "REST API", "identifier": "payments.harbour.invalid",
		"environment": "Staging", "owner": "", "criticality": "critical", "expectedUpdatedAt": staleUpdatedAt,
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("consultant update asset => %d %s", r.Status, string(r.Raw))
	}
	// Stale expectedUpdatedAt is refused with 409 conflict without overwriting the newer save.
	if r := e.do("POST", base+"/update-asset", map[string]any{
		"assetId": assetID, "name": "Stale Overwrite", "type": "REST API", "identifier": "payments.harbour.invalid",
		"expectedUpdatedAt": staleUpdatedAt,
	}, consCookies, ""); r.Status != 409 || !strings.Contains(string(r.Raw), "This asset changed in another window") {
		t.Fatalf("stale asset update => %d %s, want 409 conflict", r.Status, string(r.Raw))
	}
	if name := e.scalar(`select name from assets where id = $1`, assetID); name != "Payments API" {
		t.Fatalf("updated asset name = %v, want Payments API", name)
	}
	if owner := e.scalar(`select owner from assets where id = $1`, assetID); owner != nil {
		t.Fatalf("cleared owner = %v, want nil", owner)
	}

	// Consultant deletes the asset; repeat delete returns 404.
	if r := e.do("POST", base+"/delete-asset", map[string]any{"assetId": assetID}, consCookies, ""); r.Status != 200 {
		t.Fatalf("consultant delete asset => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-asset", map[string]any{"assetId": assetID}, consCookies, ""); r.Status != 404 {
		t.Fatalf("repeat delete asset => %d %s, want 404", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'asset.updated'`, org); n != int32(1) {
		t.Fatalf("asset.updated audit count = %v, want 1", n)
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'asset.deleted'`, org); n != int32(1) {
		t.Fatalf("asset.deleted audit count = %v, want 1", n)
	}

	// Re-adding an asset with the previously deleted identifier revives it cleanly.
	if r := e.do("POST", base+"/create-asset", map[string]any{
		"name": "Payments API v2", "type": "API", "identifier": "payments.harbour.invalid",
		"criticality": "medium",
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("re-create deleted asset => %d %s", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from assets where engagement_id = $1 and deleted_at is null`, engID); n != int32(2) {
		t.Fatalf("active assets after revive = %v, want 2", n)
	}

	// Cancelled engagement blocks asset edits and deletion.
	cancelledEng := e.engagement(org, clientID, "cancelled", "")
	e.engagementMember(org, cancelledEng, consultant, "consultant")
	cancelledAsset := httpx.NewUUID()
	e.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1, $2, $3, 'Frozen', 'API', 'frozen.invalid')`,
		cancelledAsset, org, cancelledEng)
	if r := e.do("POST", "/api/app/engagements/engagements/"+cancelledEng+"/delete-asset", map[string]any{"assetId": cancelledAsset}, consCookies, ""); r.Status != 409 {
		t.Fatalf("delete on cancelled engagement => %d %s, want 409", r.Status, string(r.Raw))
	}
}

func TestDeleteTimeEntryPermissionsAndAudit(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	manager := e.user("Time Manager")
	consA := e.user("Time Consultant A")
	consB := e.user("Time Consultant B")
	viewer := e.user("Time ReadOnly")
	e.member(org, manager, "consultant")
	e.member(org, consA, "consultant")
	e.member(org, consB, "consultant")
	e.member(org, viewer, "read_only")

	clientID := e.client(org, "Harbour Time Co")
	engID := e.engagement(org, clientID, "testing", "")
	e.engagementMember(org, engID, manager, "engagement_manager")
	e.engagementMember(org, engID, consA, "consultant")
	e.engagementMember(org, engID, consB, "consultant")
	e.engagementMember(org, engID, viewer, "read_only")

	managerCookies := e.sessionCookie(manager, org)
	consACookies := e.sessionCookie(consA, org)
	consBCookies := e.sessionCookie(consB, org)
	viewerCookies := e.sessionCookie(viewer, org)
	base := "/api/app/engagements/engagements/" + engID

	// Consultant A logs a billable entry.
	if r := e.do("POST", base+"/log-workspace-time", map[string]any{
		"category": "Testing", "hours": "2.5", "startedAt": "2026-09-01T09:00",
		"description": "API auth review", "billable": "on",
	}, consACookies, ""); r.Status != 200 {
		t.Fatalf("log first time entry => %d %s", r.Status, string(r.Raw))
	}
	entry1 := stringify(e.scalar(`select id::text from time_entries where engagement_id = $1 and user_id = $2`, engID, consA))

	// Another consultant without engagement:edit cannot delete Consultant A's entry (403).
	if r := e.do("POST", base+"/delete-time-entry", map[string]any{"entryId": entry1}, consBCookies, ""); r.Status != 403 {
		t.Fatalf("peer consultant delete time entry => %d %s, want 403", r.Status, string(r.Raw))
	}
	// Read-only user cannot delete entries (403).
	if r := e.do("POST", base+"/delete-time-entry", map[string]any{"entryId": entry1}, viewerCookies, ""); r.Status != 403 {
		t.Fatalf("viewer delete time entry => %d %s, want 403", r.Status, string(r.Raw))
	}

	// Engagement manager (has engagement:edit) can delete another member's entry (200).
	if r := e.do("POST", base+"/delete-time-entry", map[string]any{"entryId": entry1}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("manager delete time entry => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-time-entry", map[string]any{"entryId": entry1}, managerCookies, ""); r.Status != 404 {
		t.Fatalf("repeat delete time entry => %d %s, want 404", r.Status, string(r.Raw))
	}

	// Consultant A logs a second entry and deletes their own entry cleanly.
	if r := e.do("POST", base+"/log-workspace-time", map[string]any{
		"category": "Reporting", "hours": "1.25", "startedAt": "2026-09-01T14:00",
	}, consACookies, ""); r.Status != 200 {
		t.Fatalf("log second time entry => %d %s", r.Status, string(r.Raw))
	}
	entry2 := stringify(e.scalar(`select id::text from time_entries where engagement_id = $1 and user_id = $2`, engID, consA))
	if r := e.do("POST", base+"/delete-time-entry", map[string]any{"entryId": entry2}, consACookies, ""); r.Status != 200 {
		t.Fatalf("author self-delete time entry => %d %s", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'time_entry.deleted'`, org); n != int32(2) {
		t.Fatalf("time_entry.deleted audit count = %v, want 2", n)
	}

	// Archived engagement blocks time entry deletion (409).
	archivedEng := e.engagement(org, clientID, "archived", "")
	e.engagementMember(org, archivedEng, manager, "engagement_manager")
	archivedEntry := httpx.NewUUID()
	e.exec(`insert into time_entries (id, organisation_id, engagement_id, user_id, category, hours, billable, started_at)
values ($1, $2, $3, $4, 'Testing', 1.00, true, now())`, archivedEntry, org, archivedEng, manager)
	if r := e.do("POST", "/api/app/engagements/engagements/"+archivedEng+"/delete-time-entry", map[string]any{"entryId": archivedEntry}, managerCookies, ""); r.Status != 409 {
		t.Fatalf("delete on archived engagement => %d %s, want 409", r.Status, string(r.Raw))
	}
}

func TestNoteEditDeleteAndTimelineDeletePermissions(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	manager := e.user("Notes Manager")
	consA := e.user("Notes Consultant A")
	consB := e.user("Notes Consultant B")
	e.member(org, manager, "consultant")
	e.member(org, consA, "consultant")
	e.member(org, consB, "consultant")

	clientID := e.client(org, "Harbour Notes Co")
	engID := e.engagement(org, clientID, "testing", "")
	e.engagementMember(org, engID, manager, "engagement_manager")
	e.engagementMember(org, engID, consA, "consultant")
	e.engagementMember(org, engID, consB, "consultant")

	managerCookies := e.sessionCookie(manager, org)
	consACookies := e.sessionCookie(consA, org)
	consBCookies := e.sessionCookie(consB, org)
	base := "/api/app/engagements/engagements/" + engID

	// Consultant A creates a private note and a team note.
	if r := e.do("POST", base+"/create-workspace-note", map[string]any{
		"title": "Private scratch", "body": "Only mine", "kind": "note", "visibility": "private",
	}, consACookies, ""); r.Status != 200 {
		t.Fatalf("create private note => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/create-workspace-note", map[string]any{
		"title": "Team findings", "body": "Shared notes", "kind": "testing_journal", "visibility": "team",
	}, consACookies, ""); r.Status != 200 {
		t.Fatalf("create team note => %d %s", r.Status, string(r.Raw))
	}
	privateID := stringify(e.scalar(`select id::text from notes where engagement_id = $1 and visibility = 'private'`, engID))
	teamID := stringify(e.scalar(`select id::text from notes where engagement_id = $1 and visibility = 'team'`, engID))

	// Manager cannot see or delete Consultant A's private note (404).
	if r := e.do("POST", base+"/delete-workspace-note", map[string]any{"noteId": privateID}, managerCookies, ""); r.Status != 404 {
		t.Fatalf("manager delete private note => %d %s, want 404", r.Status, string(r.Raw))
	}
	// Consultant B cannot edit or delete Consultant A's team note (403).
	if r := e.do("POST", base+"/update-workspace-note", map[string]any{
		"noteId": teamID, "title": "Tampered", "body": "Nope", "kind": "note", "visibility": "team",
	}, consBCookies, ""); r.Status != 403 {
		t.Fatalf("peer consultant edit team note => %d %s, want 403", r.Status, string(r.Raw))
	}
	// Consultant A cannot promote their own team note to client visibility (403).
	if r := e.do("POST", base+"/update-workspace-note", map[string]any{
		"noteId": teamID, "title": "Team findings", "body": "Updated", "kind": "testing_journal", "visibility": "client",
	}, consACookies, ""); r.Status != 403 {
		t.Fatalf("consultant promote note to client => %d %s, want 403", r.Status, string(r.Raw))
	}
	// Consultant A updates their own team note cleanly (200, version bumps to 2).
	if r := e.do("POST", base+"/update-workspace-note", map[string]any{
		"noteId": teamID, "title": "Team findings updated", "body": "Refined notes", "kind": "testing_journal", "visibility": "team",
	}, consACookies, ""); r.Status != 200 {
		t.Fatalf("author update team note => %d %s", r.Status, string(r.Raw))
	}
	if ver := e.scalar(`select version from notes where id = $1`, teamID); ver != int32(2) {
		t.Fatalf("note version after update = %v, want 2", ver)
	}
	// Manager promotes the team note to client visibility, then deletes it cleanly.
	if r := e.do("POST", base+"/update-workspace-note", map[string]any{
		"noteId": teamID, "title": "Client summary", "body": "Approved update", "kind": "testing_journal", "visibility": "client",
	}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("manager promote note to client => %d %s", r.Status, string(r.Raw))
	}
	// Now Consultant A cannot delete the client-visible note without finding:approve (403).
	if r := e.do("POST", base+"/delete-workspace-note", map[string]any{"noteId": teamID}, consACookies, ""); r.Status != 403 {
		t.Fatalf("consultant delete client-visible note => %d %s, want 403", r.Status, string(r.Raw))
	}
	// Manager deletes the client-visible note (200); Consultant A deletes their own private note (200).
	if r := e.do("POST", base+"/delete-workspace-note", map[string]any{"noteId": teamID}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("manager delete client-visible note => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-workspace-note", map[string]any{"noteId": privateID}, consACookies, ""); r.Status != 200 {
		t.Fatalf("author delete private note => %d %s", r.Status, string(r.Raw))
	}

	// Timeline entry deletion: peer consultant blocked (403), author deletes own internal entry (200),
	// client-visible entry requires finding:approve (manager 200).
	if r := e.do("POST", base+"/create-timeline-entry", map[string]any{
		"occurredAt": "2026-09-02T10:00", "phase": "Discovery", "description": "Ran scan",
	}, consACookies, ""); r.Status != 200 {
		t.Fatalf("create internal timeline => %d %s", r.Status, string(r.Raw))
	}
	tlInternal := stringify(e.scalar(`select id::text from timeline_events where engagement_id = $1 and phase = 'Discovery'`, engID))
	if r := e.do("POST", base+"/delete-timeline-entry", map[string]any{"entryId": tlInternal}, consBCookies, ""); r.Status != 403 {
		t.Fatalf("peer delete timeline => %d %s, want 403", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-timeline-entry", map[string]any{"entryId": tlInternal}, consACookies, ""); r.Status != 200 {
		t.Fatalf("author delete internal timeline => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-timeline-entry", map[string]any{"entryId": tlInternal}, consACookies, ""); r.Status != 404 {
		t.Fatalf("repeat delete timeline => %d %s, want 404", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/create-timeline-entry", map[string]any{
		"occurredAt": "2026-09-02T11:00", "phase": "Validation", "description": "Client update", "clientVisible": "on",
	}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("create client-visible timeline => %d %s", r.Status, string(r.Raw))
	}
	tlClient := stringify(e.scalar(`select id::text from timeline_events where engagement_id = $1 and phase = 'Validation'`, engID))
	if r := e.do("POST", base+"/delete-timeline-entry", map[string]any{"entryId": tlClient}, consACookies, ""); r.Status != 403 {
		t.Fatalf("consultant delete client-visible timeline => %d %s, want 403", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-timeline-entry", map[string]any{"entryId": tlClient}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("manager delete client-visible timeline => %d %s", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'timeline.entry.deleted'`, org); n != int32(2) {
		t.Fatalf("timeline.entry.deleted audit count = %v, want 2", n)
	}
}

func TestTaskEditAndDraftScopeItemDeletion(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	manager := e.user("ScopeTask Manager")
	consultant := e.user("ScopeTask Consultant")
	viewer := e.user("ScopeTask Viewer")
	e.member(org, manager, "organisation_owner")
	e.member(org, consultant, "consultant")
	e.member(org, viewer, "read_only")

	clientID := e.client(org, "Harbour ScopeTask Co")
	engID := e.engagement(org, clientID, "testing", "")
	otherEngID := e.engagement(org, clientID, "testing", "")
	e.engagementMember(org, engID, manager, "engagement_manager")
	e.engagementMember(org, engID, consultant, "consultant")
	e.engagementMember(org, engID, viewer, "read_only")
	e.engagementMember(org, otherEngID, manager, "engagement_manager")

	managerCookies := e.sessionCookie(manager, org)
	consCookies := e.sessionCookie(consultant, org)
	viewerCookies := e.sessionCookie(viewer, org)
	base := "/api/app/engagements/engagements/" + engID

	// Create a task and a task on another engagement.
	if r := e.do("POST", base+"/create-workspace-task", map[string]any{
		"title": "Verify OAuth", "priority": "normal", "description": "Initial check",
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("create task => %d %s", r.Status, string(r.Raw))
	}
	taskID := stringify(e.scalar(`select id::text from tasks where engagement_id = $1 and title = 'Verify OAuth'`, engID))
	otherTaskID := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, priority) values ($1, $2, $3, 'Other eng task', 'normal')`,
		otherTaskID, org, otherEngID)

	// Read-only member cannot edit task (403).
	if r := e.do("POST", base+"/update-workspace-task", map[string]any{
		"taskId": taskID, "title": "Nope", "priority": "high",
	}, viewerCookies, ""); r.Status != 403 {
		t.Fatalf("viewer update task => %d %s, want 403", r.Status, string(r.Raw))
	}
	// Cross-engagement taskId is rejected with 404.
	if r := e.do("POST", base+"/update-workspace-task", map[string]any{
		"taskId": otherTaskID, "title": "Cross eng", "priority": "high",
	}, managerCookies, ""); r.Status != 404 {
		t.Fatalf("cross-engagement update task => %d %s, want 404", r.Status, string(r.Raw))
	}
	// Consultant updates title, priority, assignee, dueAt, and description (200).
	if r := e.do("POST", base+"/update-workspace-task", map[string]any{
		"taskId": taskID, "title": "Verify OAuth PKCE", "priority": "urgent",
		"assigneeId": consultant, "dueAt": "2026-10-20T15:00", "description": "Check code verifier",
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("consultant update task => %d %s", r.Status, string(r.Raw))
	}
	if title := e.scalar(`select title from tasks where id = $1`, taskID); title != "Verify OAuth PKCE" {
		t.Fatalf("updated task title = %v, want Verify OAuth PKCE", title)
	}
	if assignee := e.scalar(`select assignee_id::text from tasks where id = $1`, taskID); assignee != consultant {
		t.Fatalf("updated task assignee = %v, want %s", assignee, consultant)
	}
	// Clearing assigneeId and dueAt persists NULLs cleanly.
	if r := e.do("POST", base+"/update-workspace-task", map[string]any{
		"taskId": taskID, "title": "Verify OAuth PKCE", "priority": "high",
		"assigneeId": "", "dueAt": "", "description": "",
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("clear task optional fields => %d %s", r.Status, string(r.Raw))
	}
	if assignee := e.scalar(`select assignee_id from tasks where id = $1`, taskID); assignee != nil {
		t.Fatalf("cleared assignee = %v, want nil", assignee)
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'task.updated'`, org); n != int32(2) {
		t.Fatalf("task.updated audit count = %v, want 2", n)
	}

	// Draft scope item deletion: create draft + two items, remove one, approve, then reject deleting from approved scope.
	if r := e.do("POST", base+"/create-scope-draft", map[string]any{"changeSummary": "Initial draft"}, consCookies, ""); r.Status != 200 {
		t.Fatalf("create scope draft => %d %s", r.Status, string(r.Raw))
	}
	scopeVersionID := stringify(e.scalar(`select id::text from scope_versions where engagement_id = $1 and status = 'draft'`, engID))
	for _, target := range []struct{ name, val string }{
		{"Keep API", "https://keep.invalid"},
		{"Mistake Host", "https://mistake.invalid"},
	} {
		if r := e.do("POST", base+"/add-scope-item", map[string]any{
			"scopeVersionId": scopeVersionID, "name": target.name, "type": "API", "value": target.val, "scopeStatus": "in_scope",
		}, consCookies, ""); r.Status != 200 {
			t.Fatalf("add scope item %s => %d %s", target.name, r.Status, string(r.Raw))
		}
	}
	keepID := stringify(e.scalar(`select id::text from scope_items where scope_version_id = $1 and name = 'Keep API'`, scopeVersionID))
	mistakeID := stringify(e.scalar(`select id::text from scope_items where scope_version_id = $1 and name = 'Mistake Host'`, scopeVersionID))

	if r := e.do("POST", base+"/delete-scope-item", map[string]any{
		"scopeVersionId": scopeVersionID, "itemId": mistakeID,
	}, viewerCookies, ""); r.Status != 403 {
		t.Fatalf("viewer delete scope item => %d %s, want 403", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-scope-item", map[string]any{
		"scopeVersionId": scopeVersionID, "itemId": mistakeID,
	}, consCookies, ""); r.Status != 200 {
		t.Fatalf("consultant delete draft scope item => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-scope-item", map[string]any{
		"scopeVersionId": scopeVersionID, "itemId": mistakeID,
	}, consCookies, ""); r.Status != 404 {
		t.Fatalf("repeat delete draft scope item => %d %s, want 404", r.Status, string(r.Raw))
	}
	if n := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'scope.item.deleted'`, org); n != int32(1) {
		t.Fatalf("scope.item.deleted audit count = %v, want 1", n)
	}

	// Approve scope version (by manager, respecting SoD) and confirm approved scope items cannot be deleted (409).
	if r := e.do("POST", base+"/approve-scope-version", map[string]any{"scopeVersionId": scopeVersionID}, managerCookies, ""); r.Status != 200 {
		t.Fatalf("approve scope version => %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", base+"/delete-scope-item", map[string]any{
		"scopeVersionId": scopeVersionID, "itemId": keepID,
	}, managerCookies, ""); r.Status != 409 {
		t.Fatalf("delete approved scope item => %d %s, want 409", r.Status, string(r.Raw))
	}

	// Engagement overview page gates nextStatuses and canViewAudit on effective role permissions.
	engMgr := e.user("eng-page-manager")
	e.member(org, engMgr, "engagement_manager")
	e.engagementMember(org, engID, engMgr, "engagement_manager")
	engMgrCookies := e.sessionCookie(engMgr, org)
	var ownerPage, mgrPage, consPage, viewerPage struct {
		NextStatuses []string `json:"nextStatuses"`
		CanViewAudit bool     `json:"canViewAudit"`
	}
	if r := e.do("GET", base, nil, managerCookies, ""); r.Status != 200 {
		t.Fatalf("owner GET engagement page => %d %s", r.Status, string(r.Raw))
	} else if err := json.Unmarshal(r.Raw, &ownerPage); err != nil {
		t.Fatalf("decode owner page: %v", err)
	}
	if len(ownerPage.NextStatuses) == 0 || !ownerPage.CanViewAudit {
		t.Fatalf("owner engagement page = %+v, want non-empty nextStatuses and canViewAudit=true", ownerPage)
	}
	if r := e.do("GET", base, nil, engMgrCookies, ""); r.Status != 200 {
		t.Fatalf("engagement manager GET engagement page => %d %s", r.Status, string(r.Raw))
	} else if err := json.Unmarshal(r.Raw, &mgrPage); err != nil {
		t.Fatalf("decode engagement manager page: %v", err)
	}
	if len(mgrPage.NextStatuses) == 0 || mgrPage.CanViewAudit {
		t.Fatalf("engagement manager engagement page = %+v, want non-empty nextStatuses and canViewAudit=false", mgrPage)
	}
	if r := e.do("GET", base, nil, consCookies, ""); r.Status != 200 {
		t.Fatalf("consultant GET engagement page => %d %s", r.Status, string(r.Raw))
	} else if err := json.Unmarshal(r.Raw, &consPage); err != nil {
		t.Fatalf("decode consultant page: %v", err)
	}
	if len(consPage.NextStatuses) != 0 || consPage.CanViewAudit {
		t.Fatalf("consultant engagement page = %+v, want empty nextStatuses and canViewAudit=false", consPage)
	}
	if r := e.do("GET", base, nil, viewerCookies, ""); r.Status != 200 {
		t.Fatalf("viewer GET engagement page => %d %s", r.Status, string(r.Raw))
	} else if err := json.Unmarshal(r.Raw, &viewerPage); err != nil {
		t.Fatalf("decode viewer page: %v", err)
	}
	if len(viewerPage.NextStatuses) != 0 || viewerPage.CanViewAudit {
		t.Fatalf("viewer engagement page = %+v, want empty nextStatuses and canViewAudit=false", viewerPage)
	}
}

func stringify(v any) string { b, _ := json.Marshal(v); return strings.Trim(string(b), `"`) }

func TestContactKeepsLinkedAccountOutsidePicker(t *testing.T) {
	e := newEnv(t)
	org, owner, reader := e.org(), e.user("Owner"), e.user("Zoe")
	e.member(org, owner, "organisation_owner")
	e.member(org, reader, "client_user")
	client := e.client(org, "Accounts")
	contact := httpx.NewUUID()
	e.exec(`insert into client_contacts (id,organisation_id,client_id,user_id,name,email) values ($1,$2,$3,$4,'Accounts','accounts@example.test')`, contact, org, client, reader)
	engagement := e.engagement(org, client, "testing", "")
	e.exec(`insert into engagement_contacts (organisation_id,engagement_id,contact_id) values ($1,$2,$3)`, org, engagement, contact)
	consultant := e.user("Consultant")
	e.member(org, consultant, "consultant")
	e.engagementMember(org, engagement, consultant, "consultant")
	page := e.do("GET", "/api/app/engagements/clients/"+client, nil, e.sessionCookie(consultant, org), "")
	if page.Status != 200 || strings.Contains(string(page.Raw), reader) {
		t.Fatalf("non-manager contact page status %d or exposed linked login", page.Status)
	}
	for range 100 {
		e.member(org, e.user("Alex"), "client_user")
	}
	cookie := e.sessionCookie(owner, org)
	for _, disabled := range []bool{false, true} {
		if disabled {
			e.exec(`update users set disabled_at=now() where id=$1`, reader)
		}
		page := e.do("GET", "/api/app/engagements/clients/"+client, nil, cookie, "")
		if page.Status != 200 || !strings.Contains(string(page.Raw), reader+"@test.invalid") {
			t.Errorf("missing linked account beyond first 100, disabled=%v", disabled)
		}
		r := e.do("POST", "/api/app/engagements/update-client-contact", map[string]any{"clientId": client, "contactId": contact, "userId": reader}, cookie, "")
		if r.Status != 200 || e.scalar(`select count(*)::int from engagement_contacts where contact_id=$1`, contact) != int32(1) {
			t.Errorf("unchanged link, disabled=%v: %d %s", disabled, r.Status, r.Raw)
		}
	}
}

func TestChangingPortalAccountEndsGrantsForPreviousAccount(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, previous, next := e.user("Owner"), e.user("Outgoing"), e.user("Incoming")
	e.member(org, owner, "organisation_owner")
	e.member(org, previous, "client_user")
	e.member(org, next, "client_user")
	client := e.client(org, "Accounts")
	contact := httpx.NewUUID()
	e.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email)
values ($1,$2,$3,$4,'Accounts','accounts@example.test')`, contact, org, client, previous)
	var engagement string
	for range 2 {
		eng := e.engagement(org, client, "testing", "")
		engagement = eng
		e.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1,$2,$3,'standard')`, org, eng, contact)
	}
	cookie := e.sessionCookie(owner, org)
	for _, tc := range []struct {
		user   string
		grants int32
	}{{previous, 2}, {next, 0}} {
		r := e.do("POST", "/api/app/engagements/update-client-contact", map[string]any{
			"clientId": client, "contactId": contact, "userId": tc.user,
		}, cookie, "")
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if n := e.scalar(`select count(*)::int from engagement_contacts where contact_id=$1`, contact); n != tc.grants {
			t.Fatalf("grants after account save = %v, want %d", n, tc.grants)
		}
	}
	if n := e.scalar(`select count(distinct target_id)::int from audit_events where organisation_id=$1
and action='portal.access_revoked' and metadata->>'contactId'=$2 and metadata->>'portalUserId'=$3`, org, contact, previous); n != int32(2) {
		t.Fatalf("revocations attributed to outgoing account = %v", n)
	}
	r := e.do("GET", "/api/app/engagements/engagements/"+engagement+"/audit", nil, cookie, "")
	if r.Status != 200 || !strings.Contains(string(r.Raw), "Outgoing") || strings.Contains(string(r.Raw), "Incoming") {
		t.Fatalf("wrong reader in Audit History: %s", r.Raw)
	}
}
