package engagements

import "testing"

func TestRunbooksCanBeRevised(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, consultant, stranger := e.user("Runbook Owner"), e.user("Runbook Consultant"), e.user("Runbook Stranger")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	e.member(other, stranger, "organisation_owner")
	eng := e.engagement(org, e.client(org, "Harbour Runbook Co"), "testing", "")
	cookies := e.sessionCookie(owner, org)
	post := func(action string, body map[string]any) resp {
		return e.do("POST", "/api/app/engagements/"+action, body, cookies, "")
	}
	form := func(id, name string, titles ...string) map[string]any {
		procedures, required := []string{}, []string{}
		for i := range titles {
			procedures = append(procedures, "Do "+titles[i])
			required = append(required, map[bool]string{true: "false", false: "true"}[titles[i] == "Optional"])
		}
		return map[string]any{"templateId": id, "name": name, "description": "How", "assessmentTypes": "API", "tags": "x, y", "stepTitle": titles, "stepProcedure": procedures, "stepRequired": required}
	}
	state := func() string {
		return stringify(e.scalar(`select string_agg(concat_ws(':', name, 'v' || version, status, case when archived_at is null then 'live' else 'archived' end,
(select string_agg(title || case when required then '' else '?' end, '+' order by position) from runbook_template_steps s where s.template_id = t.id)), ' ' order by name, version) from runbook_templates t where organisation_id = $1`, org))
	}
	id := func(version int) string {
		return stringify(e.scalar(`select id::text from runbook_templates where organisation_id = $1 and name = 'API review' and version = $2`, org, version))
	}
	must := func(r resp, want string) {
		t.Helper()
		if r.Status != 200 || state() != want {
			t.Fatalf("%d %s\n got %s\nwant %s", r.Status, r.Raw, state(), want)
		}
	}
	must(post("create-runbook-template", form("", "Draft", "One", "Two")), "Draft:v1:draft:live:One+Two")
	draft := stringify(e.scalar(`select id::text from runbook_templates where organisation_id = $1`, org))
	// A draft changes in place, steps included.
	must(post("revise-runbook-template", form(draft, "API review", "One", "Optional", "Three")), "API review:v1:draft:live:One+Optional?+Three")
	must(post("publish-runbook-template", map[string]any{"templateId": draft}), "API review:v1:published:live:One+Optional?+Three")
	if r := e.do("POST", "/api/app/engagements/engagements/"+eng+"/apply-runbook-template", map[string]any{"templateId": draft}, cookies, ""); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	// A published one gets a draft beside it, and stays in use.
	withDraft := "API review:v1:published:live:One+Optional?+Three API review:v2:draft:live:One+New"
	must(post("revise-runbook-template", form(draft, "API review", "One", "New")), withDraft)
	for name, r := range map[string]resp{
		"a second draft":       post("revise-runbook-template", form(draft, "API review", "Again")),
		"renaming a published": post("revise-runbook-template", form(draft, "Other name", "Again")),
		"no steps":             post("revise-runbook-template", form(id(2), "API review")),
		"a consultant":         e.do("POST", "/api/app/engagements/revise-runbook-template", form(id(2), "API review", "X"), e.sessionCookie(consultant, org), ""),
		"another organisation": e.do("POST", "/api/app/engagements/revise-runbook-template", form(id(2), "API review", "X"), e.sessionCookie(stranger, other), ""),
	} {
		if r.Status < 400 || r.Status >= 500 || state() != withDraft {
			t.Fatalf("%s => %d %s\n%s", name, r.Status, r.Raw, state())
		}
	}
	// Publishing the draft replaces the old version. Work already started
	// keeps the steps it had.
	must(post("publish-runbook-template", map[string]any{"templateId": id(2)}), "API review:v1:published:archived:One+Optional?+Three API review:v2:published:live:One+New")
	if got := e.scalar(`select string_agg(s.title, '+' order by s.position) from engagement_runbook_steps s join engagement_runbooks r on r.id = s.engagement_runbook_id where r.engagement_id = $1`, eng); got != "One+Optional+Three" {
		t.Fatal(got)
	}
	// Another runbook's name cannot be taken.
	if r := post("create-runbook-template", form("", "Cloud review", "One")); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	cloud := stringify(e.scalar(`select id::text from runbook_templates where organisation_id = $1 and name = 'Cloud review'`, org))
	before := state()
	if r := post("revise-runbook-template", form(cloud, "API review", "One")); r.Status != 409 || state() != before {
		t.Fatal(r.Status, string(r.Raw), state())
	}
}
