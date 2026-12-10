package engagements

import (
	"strings"
	"testing"
)

// Every parameter value from tests/testerarmy/workflows.e2e.ts, driven
// through the same action + page-data endpoints the SPA forms use (field
// names = the forms' FormData names). This is server-side coverage only;
// it does not replace running the Tester Army suite in a browser.
func TestWorkflowParameterSweep(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Owner")
	e.member(org, owner, "organisation_owner")
	cookies := e.sessionCookie(owner, org)
	post := func(path string, body map[string]any) resp {
		t.Helper()
		r := e.do("POST", "/api/app/engagements"+path, body, cookies, "")
		if r.Status != 200 {
			t.Fatalf("%s %v: %d %s", path, body, r.Status, r.Raw)
		}
		return r
	}
	get := func(path string) resp {
		t.Helper()
		r := e.do("GET", "/api/app/engagements"+path, nil, cookies, "")
		if r.Status != 200 {
			t.Fatalf("%s: %d %s", path, r.Status, r.Raw)
		}
		return r
	}
	r := post("/create-client", map[string]any{"name": "Sweep client", "legalName": "", "industry": ""})
	clientID := strings.TrimPrefix(r.Body["redirect"].(string), "/clients/")

	// engagement creation supports ${type} (9 assessment types)
	var engID string
	for _, typ := range []string{
		"External Penetration Test", "Internal Penetration Test", "Web Application Assessment",
		"API Assessment", "Mobile Application Assessment", "Cloud Security Review",
		"Red Team Exercise", "Purple Team Exercise", "Vulnerability Assessment",
	} {
		r := post("/create-engagement", map[string]any{"name": "Sweep " + typ, "clientId": clientID, "type": typ, "startDate": "2026-10-01", "endDate": "2026-10-31"})
		id := strings.TrimPrefix(r.Body["redirect"].(string), "/engagements/")
		page := get("/engagements/" + id)
		if page.Body["engagement"].(map[string]any)["type"] != typ {
			t.Fatalf("%s: %s", typ, page.Raw)
		}
		if engID == "" {
			engID = id
		}
	}
	base := "/engagements/" + engID

	// opportunity persists ${stage} stage and statement of work
	for _, stage := range []string{"lead", "scoped", "proposal", "won", "lost"} {
		post("/create-opportunity", map[string]any{"name": "Opp " + stage, "clientId": clientID, "stage": stage, "value": "45000", "sowTemplate": "SoW " + stage})
	}
	found := map[string]bool{}
	for _, row := range get("/opportunities").Body["rows"].([]any) {
		m := row.(map[string]any)
		if strings.TrimPrefix(m["name"].(string), "Opp ") == m["stage"] && m["sowTemplate"] == "SoW "+m["stage"].(string) && m["value"] == "45000" {
			found[m["stage"].(string)] = true
		}
	}
	if len(found) != 5 {
		t.Fatal("opportunity stages persisted:", found)
	}

	// asset persists ${criticality} criticality
	for _, c := range []string{"low", "medium", "high", "critical"} {
		post(base+"/create-asset", map[string]any{"name": "Asset " + c, "type": "API", "identifier": c + ".invalid", "environment": "Test", "owner": "Test owner", "criticality": c})
	}
	// ${kind} persists with ${visibility} visibility
	for _, kind := range []string{"note", "testing_journal"} {
		for _, vis := range []string{"private", "team", "client"} {
			post(base+"/create-workspace-note", map[string]any{"kind": kind, "visibility": vis, "title": kind + " " + vis, "body": "Synthetic entry <script>literal text</script>"})
		}
	}
	// task persists ${priority} priority
	for _, p := range []string{"low", "normal", "high", "urgent"} {
		post(base+"/create-workspace-task", map[string]any{"title": "Task " + p, "priority": p, "description": "Synthetic", "assigneeId": ""})
	}
	ws := get(base + "/workspace").Body
	crit := map[string]bool{}
	for _, a := range ws["assets"].([]any) {
		m := a.(map[string]any)
		if m["name"] == "Asset "+stringify(m["criticality"]) {
			crit[m["criticality"].(string)] = true
		}
	}
	if len(crit) != 4 {
		t.Fatal("criticalities:", crit)
	}
	notes := map[string]bool{}
	for _, n := range ws["notes"].([]any) {
		m := n.(map[string]any)
		if m["title"] == m["kind"].(string)+" "+m["visibility"].(string) && strings.Contains(string(mustJSON(m["content"])), "Synthetic entry \\u003cscript\\u003eliteral text\\u003c/script\\u003e") {
			notes[m["title"].(string)] = true
		}
	}
	if len(notes) != 6 {
		t.Fatal("note kind/visibility pairs:", notes)
	}
	prio := map[string]string{}
	for _, tk := range ws["tasks"].([]any) {
		m := tk.(map[string]any)
		prio[m["priority"].(string)] = m["id"].(string)
	}
	if len(prio) != 4 {
		t.Fatal("priorities:", prio)
	}
	// active workflow states and completion for every priority
	for p, id := range prio {
		for _, st := range []string{"backlog", "todo", "in_progress", "blocked", "done"} {
			post("/update-task-status", map[string]any{"taskId": id, "status": st})
			inList := false
			for _, row := range get("/tasks").Body["rows"].([]any) {
				if row.(map[string]any)["id"] == id {
					inList = row.(map[string]any)["status"] == st
				}
			}
			if inList != (st != "done") {
				t.Fatalf("%s %s: list membership %v", p, st, inList)
			}
		}
	}
}
