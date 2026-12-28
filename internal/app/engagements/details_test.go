package engagements

import (
	"strings"
	"sync"
	"testing"
)

func TestEngagementReferencesAreShortAndUnique(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, stranger := e.user("Reference Owner"), e.user("Reference Stranger")
	e.member(org, owner, "organisation_owner")
	e.member(other, stranger, "organisation_owner")
	client := e.client(org, "Harbour Reference Co")
	cookies := e.sessionCookie(owner, org)
	create := func(name, start, reference string) resp {
		body := map[string]any{"name": name, "clientId": client, "type": "API Assessment", "startDate": start, "endDate": "2027-12-31"}
		if reference != "" {
			body["reference"] = reference
		}
		return e.do("POST", "/api/app/engagements/create-engagement", body, cookies, "")
	}
	reference := func(name string) string {
		return stringify(e.scalar(`select reference from engagements where organisation_id = $1 and name = $2`, org, name))
	}
	// Old long references and other organisations do not affect the count.
	e.exec(`insert into engagements (organisation_id, client_id, name, reference, type) values ($1,$2,'Old','ENG-2026-01A2BD30-9335-79BC-8F3F-740B89567BCD','API'), ($1,$2,'Seeded','ENG-2026-013','API')`, org, client)
	e.exec(`insert into engagements (organisation_id, client_id, name, reference, type) values ($1,$2,'Theirs','ENG-2026-500','API')`, other, e.client(other, "Other Reference Co"))
	for _, c := range [][4]string{{"First", "2026-10-01", "", "ENG-2026-014"}, {"Next year", "2027-02-01", "", "ENG-2027-001"}, {"Chosen", "2026-10-01", "ACME-7", "ACME-7"}, {"Second", "2026-11-01", "", "ENG-2026-015"}} {
		if r := create(c[0], c[1], c[2]); r.Status != 200 || reference(c[0]) != c[3] {
			t.Fatalf("%s => %d %s, reference %s, want %s", c[0], r.Status, r.Raw, reference(c[0]), c[3])
		}
	}
	if r := create("Clash", "2026-10-01", "ACME-7"); r.Status != 409 || r.errMessage() != errReferenceTaken {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := create("Tiny", "2026-10-01", "A"); r.Status != 400 {
		t.Fatal(r.Status, string(r.Raw))
	}
	// Created together, they still get different numbers.
	var wg sync.WaitGroup
	statuses := make([]int, 6)
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i] = create("Together", "2027-05-01", "").Status
		}()
	}
	wg.Wait()
	got := e.scalar(`select string_agg(reference, ',' order by reference) from engagements where organisation_id = $1 and name = 'Together'`, org)
	if got != "ENG-2027-002,ENG-2027-003,ENG-2027-004,ENG-2027-005,ENG-2027-006,ENG-2027-007" {
		t.Fatal(statuses, got)
	}
}

func TestEngagementDetailsCanBeEdited(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, consultant := e.user("Details Owner"), e.user("Details Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	client := e.client(org, "Harbour Details Co")
	eng, taken := e.engagement(org, client, "testing", ""), e.engagement(org, client, "testing", "")
	e.engagementMember(org, eng, consultant, "consultant")
	e.exec(`update engagements set reference = 'TAKEN-1' where id = $1`, taken)
	path := "/api/app/engagements/engagements/" + eng
	cookies := e.sessionCookie(owner, org)
	edit := func(changes map[string]any) map[string]any {
		body := map[string]any{"version": "1", "name": "Renamed test", "reference": "NEW-1", "type": "API Assessment", "securityClassification": "Secret",
			"startDate": "2026-03-02", "endDate": "2026-03-13", "reportingDeadline": "2026-03-27", "objectives": "Find weaknesses.\nReport them.", "assumptions": "", "constraints": "No DoS", "dependencies": ""}
		for k, v := range changes {
			body[k] = v
		}
		return body
	}
	row := func() string {
		return e.scalar(`select concat_ws('|', name, reference, type, security_classification, start_date, end_date, reporting_deadline, objectives, coalesce(assumptions, '<null>'), constraints, version) from engagements where id = $1`, eng).(string)
	}
	if page := e.do("GET", path, nil, e.sessionCookie(consultant, org), ""); page.Body["canEditDetails"] != false {
		t.Fatal(string(page.Raw))
	}
	if page := e.do("GET", path, nil, cookies, ""); page.Body["canEditDetails"] != true {
		t.Fatal(string(page.Raw))
	}
	before := row()
	for name, c := range map[string]struct {
		changes map[string]any
		status  int
		message string
	}{
		"end before start": {map[string]any{"endDate": "2026-03-01"}, 400, ""},
		"not a date":       {map[string]any{"reportingDeadline": "soon"}, 400, ""},
		"no name":          {map[string]any{"name": " "}, 400, ""},
		"taken reference":  {map[string]any{"reference": "TAKEN-1"}, 409, errReferenceTaken},
		"stale form":       {map[string]any{"version": "7"}, 409, "Engagement changed; reload and try again"},
	} {
		if r := e.do("POST", path+"/update-details", edit(c.changes), cookies, ""); r.Status != c.status || !strings.Contains(string(r.Raw), c.message) || row() != before {
			t.Fatalf("%s => %d %s, row %s", name, r.Status, r.Raw, row())
		}
	}
	if r := e.do("POST", path+"/update-details", edit(nil), e.sessionCookie(consultant, org), ""); r.Status != 403 {
		t.Fatal(r.Status, string(r.Raw))
	}
	want := "Renamed test|NEW-1|API Assessment|Secret|2026-03-02|2026-03-13|2026-03-27|Find weaknesses.\nReport them.|<null>|No DoS|2"
	if r := e.do("POST", path+"/update-details", edit(nil), cookies, ""); r.Status != 200 || row() != want {
		t.Fatalf("%d %s\n%s", r.Status, r.Raw, row())
	}
	// Saving with nothing changed adds no version and no audit entry.
	if r := e.do("POST", path+"/update-details", edit(map[string]any{"version": "2"}), cookies, ""); r.Status != 200 || row() != want {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	if got := e.scalar(`select count(*)::text || '|' || min(new_values->>'reference') from audit_events where action = 'engagement.updated' and target_id = $1`, eng); got != "1|NEW-1" {
		t.Fatal(got)
	}
	// The deadline can be cleared, and an archived engagement stays as it was.
	if r := e.do("POST", path+"/update-details", edit(map[string]any{"version": "2", "reportingDeadline": ""}), cookies, ""); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if v := e.scalar(`select reporting_deadline::text from engagements where id = $1`, eng); v != nil {
		t.Fatal(v)
	}
	e.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, eng)
	if r := e.do("POST", path+"/update-details", edit(map[string]any{"version": "3", "name": "Too late"}), cookies, ""); r.Status < 400 || strings.Contains(row(), "Too late") {
		t.Fatal(r.Status, string(r.Raw))
	}
}

func TestPatchEngagementThroughTheAPI(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, consultant, stranger := e.user("Patch Owner"), e.user("Patch Consultant"), e.user("Patch Stranger")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	e.member(other, stranger, "organisation_owner")
	eng := e.engagement(org, e.client(org, "Harbour Patch Co"), "testing", "")
	e.engagementMember(org, eng, consultant, "consultant")
	e.exec(`update engagements set name = 'Before', reference = 'PATCH-1', start_date = '2026-03-02', end_date = '2026-03-13', objectives = 'Old', constraints = 'Keep' where id = $1`, eng)
	path, cookies := "/api/v1/engagements/"+eng, e.sessionCookie(owner, org)
	patch := func(body map[string]any) resp { return e.do("PATCH", path, body, cookies, "") }
	row := func() string {
		return e.scalar(`select concat_ws('|', name, reference, start_date, end_date, coalesce(objectives, 'none'), constraints, version) from engagements where id = $1`, eng).(string)
	}

	r := patch(map[string]any{"name": "After", "endDate": "2026-03-20", "objectives": nil, "version": 1})
	data, _ := r.Body["data"].(map[string]any)
	if r.Status != 200 || data["name"] != "After" || data["version"] != 2.0 || row() != "After|PATCH-1|2026-03-02|2026-03-20|none|Keep|2" {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	before := row()
	for name, c := range map[string]struct {
		body   map[string]any
		status int
	}{
		"nothing to change": {map[string]any{"version": 2}, 400}, "end before the stored start": {map[string]any{"endDate": "2026-03-01"}, 400},
		"null name": {map[string]any{"name": nil}, 400}, "stale version": {map[string]any{"name": "Late", "version": 1}, 409},
		"bad date": {map[string]any{"startDate": "soon"}, 400},
	} {
		if r := patch(c.body); r.Status != c.status || row() != before {
			t.Errorf("%s => %d %s, row %s", name, r.Status, r.Raw, row())
		}
	}
	if r := e.do("PATCH", path, map[string]any{"name": "No"}, e.sessionCookie(consultant, org), ""); r.Status != 403 || row() != before {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := e.do("PATCH", path, map[string]any{"name": "No"}, e.sessionCookie(stranger, other), ""); (r.Status != 404 && r.Status != 403) || row() != before {
		t.Fatal(r.Status, string(r.Raw))
	}
}
