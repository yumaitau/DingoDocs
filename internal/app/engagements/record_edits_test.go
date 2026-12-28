package engagements

import (
	"testing"

	"dingodocs/internal/httpx"
)

func TestTimelineAndTimeEntriesCanBeCorrected(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	author, colleague, manager := e.user("Edit Author"), e.user("Edit Colleague"), e.user("Edit Manager")
	for _, u := range []string{author, colleague, manager} {
		e.member(org, u, "consultant")
	}
	client := e.client(org, "Harbour Edit Co")
	eng, elsewhere := e.engagement(org, client, "testing", ""), e.engagement(org, client, "testing", "")
	e.engagementMember(org, eng, author, "consultant")
	e.engagementMember(org, eng, colleague, "consultant")
	e.engagementMember(org, eng, manager, "engagement_manager")
	e.engagementMember(org, elsewhere, author, "consultant")
	event, shared, entry := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into timeline_events (id, organisation_id, engagement_id, occurred_at, phase, description, consultant_id, client_visible) values
($1,$3,$4,'2026-08-03T02:00:33Z','Recon','Typo hree',$5,false), ($2,$3,$4,'2026-08-03T02:00:00Z','Shared','Client sees this',$5,true)`, event, shared, org, eng, author)
	e.exec(`insert into time_entries (id, organisation_id, engagement_id, user_id, category, hours, billable, description, started_at) values ($1,$2,$3,$4,'Testing',25.00/2,true,'API','2026-08-03T01:00:44Z')`, entry, org, eng, author)
	base := "/api/app/engagements/engagements/" + eng
	post := func(user, path string, body map[string]any) resp {
		return e.do("POST", path, body, e.sessionCookie(user, org), "")
	}
	timeline := func(id string, changes map[string]any) map[string]any {
		body := map[string]any{"entryId": id, "occurredAt": "2026-08-03T12:00", "phase": "Recon", "description": "Typo here", "commands": "nmap -sV", "attackMappings": "T1190"}
		for k, v := range changes {
			body[k] = v
		}
		return body
	}
	row := func(id string) string {
		return e.scalar(`select concat_ws('|', phase, description, commands, to_char(occurred_at at time zone 'UTC', 'HH24:MI:SS'), client_visible, consultant_id = $2) from timeline_events where id = $1`, id, author).(string)
	}

	// 12:00 in Sydney is 02:00 UTC, the stored minute, so its seconds stay.
	if r := post(author, base+"/update-timeline-entry", timeline(event, nil)); r.Status != 200 || row(event) != "Recon|Typo here|nmap -sV|02:00:33|f|t" {
		t.Fatal(r.Status, string(r.Raw), row(event))
	}
	for name, c := range map[string]struct {
		user, path string
		body       map[string]any
		status     int
	}{
		"a colleague's event":         {colleague, base, timeline(event, nil), 403},
		"making it client visible":    {author, base, timeline(event, map[string]any{"clientVisible": "on"}), 403},
		"an event the client can see": {author, base, timeline(shared, nil), 403},
		"through another engagement":  {author, "/api/app/engagements/engagements/" + elsewhere, timeline(event, nil), 404},
		"without a description":       {author, base, timeline(event, map[string]any{"description": ""}), 400},
	} {
		if r := post(c.user, c.path+"/update-timeline-entry", c.body); r.Status != c.status || row(event) != "Recon|Typo here|nmap -sV|02:00:33|f|t" || row(shared) != "Shared|Client sees this|02:00:00|t|t" {
			t.Errorf("%s => %d %s", name, r.Status, r.Raw)
		}
	}
	if r := post(manager, base+"/update-timeline-entry", timeline(shared, map[string]any{"clientVisible": "on", "occurredAt": "2026-08-03T13:30"})); r.Status != 200 || row(shared) != "Recon|Typo here|nmap -sV|03:30:00|t|t" {
		t.Fatal(r.Status, string(r.Raw), row(shared))
	}
	if got := e.scalar(`select concat_ws('|', count(*), min(previous_values->>'description'), min(new_values->>'description')) from audit_events where action = 'timeline.entry.updated' and target_id = $1`, event); got != "1|Typo hree|Typo here" {
		t.Fatal(got)
	}

	hours := func() string {
		return e.scalar(`select concat_ws('|', category, hours, billable, description, to_char(started_at at time zone 'UTC', 'HH24:MI:SS'), user_id = $2) from time_entries where id = $1`, entry, author).(string)
	}
	fix := map[string]any{"entryId": entry, "category": "Reporting", "hours": "2.5", "startedAt": "2026-08-03T11:00", "description": ""}
	if r := post(colleague, base+"/update-time-entry", fix); r.Status != 403 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := post(manager, base+"/update-time-entry", fix); r.Status != 200 || hours() != "Reporting|2.50|f|01:00:44|t" {
		t.Fatal(r.Status, string(r.Raw), hours())
	}
	for _, bad := range []string{"0", "24.5", "lots"} {
		fix["hours"] = bad
		if r := post(author, base+"/update-time-entry", fix); r.Status < 400 || r.Status >= 500 || hours() != "Reporting|2.50|f|01:00:44|t" {
			t.Fatal(bad, r.Status, string(r.Raw))
		}
	}
	e.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, eng)
	fix["hours"] = "3"
	if r := post(author, base+"/update-time-entry", fix); r.Status < 400 || hours() != "Reporting|2.50|f|01:00:44|t" {
		t.Fatal(r.Status, string(r.Raw))
	}
}

func TestOpportunityCanBeEdited(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, consultant, stranger := e.user("Deal Owner"), e.user("Deal Consultant"), e.user("Deal Stranger")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	e.member(other, stranger, "organisation_owner")
	client, foreign := e.client(org, "Harbour Deal Co"), e.client(other, "Foreign Deal Co")
	id := httpx.NewUUID()
	e.exec(`insert into opportunities (id, organisation_id, name, stage, value, sow_template) values ($1,$2,'Draft','proposal','$1','Old SoW')`, id, org)
	edit := func(user, tenant, clientID string) resp {
		return e.do("POST", "/api/app/engagements/update-opportunity", map[string]any{"opportunityId": id, "name": "Portal test", "clientId": clientID, "value": "", "sowTemplate": "Line one\nLine two"}, e.sessionCookie(user, tenant), "")
	}
	row := func() string {
		return e.scalar(`select concat_ws('|', name, stage, coalesce(value, 'none'), sow_template, client_id = $2) from opportunities where id = $1`, id, client).(string)
	}
	before := row()
	for name, r := range map[string]resp{"consultant": edit(consultant, org, client), "another organisation": edit(stranger, other, ""), "another organisation's client": edit(owner, org, foreign)} {
		if r.Status < 400 || r.Status >= 500 || row() != before {
			t.Errorf("%s => %d %s", name, r.Status, r.Raw)
		}
	}
	if r := edit(owner, org, client); r.Status != 200 || row() != "Portal test|proposal|none|Line one\nLine two|t" {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	if got := e.scalar(`select previous_values->>'sowTemplate' from audit_events where action = 'opportunity.updated' and target_id = $1`, id); got != "Old SoW" {
		t.Fatal(got)
	}
}
