package engagements

import (
	"strings"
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

// An agent may write longer entries than a person would type. They still have
// to be correctable in the web application.
func TestLongEntriesFromTheAPICanBeCorrected(t *testing.T) {
	e := newEnv(t)
	org, owner := e.org(), e.user("Long Owner")
	e.member(org, owner, "organisation_owner")
	eng := e.engagement(org, e.client(org, "Long Co"), "testing", "")
	long, phase := strings.Repeat("x", 20_000), strings.Repeat("p", 120)
	r := e.do("POST", "/api/v1/engagements/"+eng+"/timeline", map[string]any{"phase": phase, "description": long, "commands": long, "commandOutput": long, "detectionNotes": long},
		nil, e.apiKey(org, owner, []string{"notes:write"}, false))
	if r.Status != 201 {
		t.Fatalf("create => %d %s", r.Status, r.Raw[:200])
	}
	r = e.do("POST", "/api/app/engagements/engagements/"+eng+"/update-timeline-entry", map[string]any{
		"entryId": r.Body["data"].(map[string]any)["id"], "occurredAt": "2026-08-03T10:00", "phase": phase,
		"description": long, "commands": long, "commandOutput": long, "detectionNotes": long, "operator": "alice"}, e.sessionCookie(owner, org), "")
	if r.Status != 200 {
		t.Fatalf("correct => %d %.300s", r.Status, r.Raw)
	}
}

func TestTimelineOplogAndDetectionFields(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	author := e.user("Red Operator")
	e.member(org, author, "organisation_owner")
	client := e.client(org, "Oplog Client")
	eng := e.engagement(org, client, "testing", "")
	e.engagementMember(org, eng, author, "engagement_manager")
	cookie := e.sessionCookie(author, org)
	apiKey := e.apiKey(org, author, []string{"engagements:read", "notes:write"}, false)
	base := "/api/app/engagements/engagements/" + eng

	// 1. Create oplog entry via app action with full red-team + purple-team detection fields.
	r := e.do("POST", base+"/create-timeline-entry", map[string]any{
		"occurredAt":          "2026-08-03T12:00",
		"endedAt":             "2026-08-03T12:15",
		"phase":               "Lateral Movement",
		"description":         "Kerberoasted service account SPN from jumpbox.",
		"operator":            "alice.red",
		"sourceHost":          "203.0.113.10",
		"destinationHost":     "dc01.corp.internal",
		"tool":                "impacket-GetUserSPNs",
		"commands":            "impacket-GetUserSPNs corp.internal/svc:pass -request",
		"commandOutput":       "$krb5tgs$23$*svc_sql$...",
		"attackMappings":      "T1558.003",
		"detectionStatus":     "alerted",
		"timeToDetectSeconds": "42",
		"detectionNotes":      "SIEM fired Event ID 4769 RC4 alert within 42s.",
	}, cookie, "")
	if r.Status != 200 {
		t.Fatalf("create oplog via app failed: %d %s", r.Status, string(r.Raw))
	}
	entryID := e.scalar(`select id::text from timeline_events where engagement_id = $1 and phase = 'Lateral Movement'`, eng).(string)
	gotRow := e.scalar(`select concat_ws('|', coalesce(operator,''), coalesce(source_host,''), coalesce(destination_host,''), coalesce(tool,''), coalesce(detection_status,''), coalesce(time_to_detect_seconds::text,''), ended_at is not null) from timeline_events where id = $1`, entryID).(string)
	if gotRow != "alice.red|203.0.113.10|dc01.corp.internal|impacket-GetUserSPNs|alerted|42|t" {
		t.Fatalf("unexpected created oplog row: %s", gotRow)
	}

	// 2. Reject invalid endedAt (< occurredAt), invalid detectionStatus, and negative timeToDetectSeconds.
	for name, bad := range map[string]map[string]any{
		"endedAt before occurredAt": {
			"occurredAt": "2026-08-03T12:00", "endedAt": "2026-08-03T11:30",
			"phase": "Recon", "description": "Backwards timestamps",
		},
		"invalid detectionStatus": {
			"occurredAt": "2026-08-03T12:00", "phase": "Recon",
			"description": "Bogus detection", "detectionStatus": "unknown_status",
		},
		"negative timeToDetectSeconds": {
			"occurredAt": "2026-08-03T12:00", "phase": "Recon",
			"description": "Negative TTD", "timeToDetectSeconds": "-5",
		},
		"overflow timeToDetectSeconds": {
			"occurredAt": "2026-08-03T12:00", "phase": "Recon",
			"description": "Huge TTD", "timeToDetectSeconds": "999999999999",
		},
	} {
		if resp := e.do("POST", base+"/create-timeline-entry", bad, cookie, ""); resp.Status < 400 || resp.Status >= 500 {
			t.Errorf("%s expected 4xx, got %d %s", name, resp.Status, string(resp.Raw))
		}
	}

	// 3. Update oplog fields and verify audit diff captures previous/new values.
	r = e.do("POST", base+"/update-timeline-entry", map[string]any{
		"entryId":             entryID,
		"occurredAt":          "2026-08-03T12:00",
		"endedAt":             "2026-08-03T12:20",
		"phase":               "Lateral Movement",
		"description":         "Kerberoasted service account SPN from jumpbox.",
		"operator":            "bob.red",
		"sourceHost":          "203.0.113.10",
		"destinationHost":     "dc02.corp.internal",
		"tool":                "Rubeus",
		"commands":            "Rubeus.exe kerberoast /nowrap",
		"commandOutput":       "Ticket retrieved.",
		"attackMappings":      "T1558.003",
		"detectionStatus":     "blocked",
		"timeToDetectSeconds": "15",
		"detectionNotes":      "EDR quarantined Rubeus execution.",
	}, cookie, "")
	if r.Status != 200 {
		t.Fatalf("update oplog failed: %d %s", r.Status, string(r.Raw))
	}
	auditDiff := e.scalar(`select concat_ws('|', previous_values->>'operator', new_values->>'operator', previous_values->>'detectionStatus', new_values->>'detectionStatus', new_values->>'timeToDetectSeconds') from audit_events where action = 'timeline.entry.updated' and target_id = $1`, entryID).(string)
	if auditDiff != "alice.red|bob.red|alerted|blocked|15" {
		t.Fatalf("unexpected audit diff: %s", auditDiff)
	}

	// 4. Create & list oplog entry via /api/v1/engagements/{id}/timeline.
	r = e.do("POST", "/api/v1/engagements/"+eng+"/timeline", map[string]any{
		"phase":               "Initial Access",
		"description":         "Delivered macro payload over phish.",
		"occurredAt":          "2026-08-03T01:00:00Z",
		"endedAt":             "2026-08-03T01:05:00Z",
		"operator":            "carol.red",
		"sourceHost":          "198.51.100.22",
		"destinationHost":     "wkstn-04.corp.internal",
		"tool":                "Mythic",
		"commands":            "shell whoami /priv",
		"commandOutput":       "corp\\jdoe",
		"attackMappings":      "T1566.001",
		"detectionStatus":     "missed",
		"detectionNotes":      "No email gateway alert observed.",
		"timeToDetectSeconds": 0,
	}, nil, apiKey)
	if r.Status != 201 {
		t.Fatalf("v1 create oplog failed: %d %s", r.Status, string(r.Raw))
	}
	data := r.Body["data"].(map[string]any)
	if data["operator"] != "carol.red" || data["sourceHost"] != "198.51.100.22" || data["tool"] != "Mythic" || data["detectionStatus"] != "missed" || data["timeToDetectSeconds"] != float64(0) {
		t.Fatalf("unexpected v1 response: %s", string(r.Raw))
	}
	// Reject invalid timeToDetectSeconds on v1.
	if r := e.do("POST", "/api/v1/engagements/"+eng+"/timeline", map[string]any{
		"phase": "Recon", "description": "Bad TTD", "timeToDetectSeconds": -1,
	}, nil, apiKey); r.Status != 400 {
		t.Fatalf("expected 400 for negative v1 timeToDetectSeconds, got %d %s", r.Status, string(r.Raw))
	}
	r = e.do("GET", "/api/v1/engagements/"+eng+"/timeline", nil, nil, apiKey)
	if r.Status != 200 {
		t.Fatalf("v1 list timeline failed: %d %s", r.Status, string(r.Raw))
	}
	items := r.Body["data"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 timeline items, got %d", len(items))
	}

	// 5. Clearing timeToDetectSeconds audits null (not -1), and editing an event
	// with stored non-zero seconds keeps ended_at >= occurred_at when endedAt is in the same minute.
	secID := httpx.NewUUID()
	e.exec(`insert into timeline_events (id, organisation_id, engagement_id, occurred_at, phase, description, consultant_id, client_visible, time_to_detect_seconds)
values ($1,$2,$3,'2026-08-03T02:00:45Z','Discovery','With seconds',$4,false,30)`, secID, org, eng, author)
	r = e.do("POST", base+"/update-timeline-entry", map[string]any{
		"entryId":             secID,
		"occurredAt":          "2026-08-03T12:00",
		"endedAt":             "2026-08-03T12:00",
		"phase":               "Discovery",
		"description":         "With seconds updated",
		"timeToDetectSeconds": "",
	}, cookie, "")
	if r.Status != 200 {
		t.Fatalf("same-minute update failed: %d %s", r.Status, string(r.Raw))
	}
	if validOrder := e.scalar(`select ended_at >= occurred_at from timeline_events where id = $1`, secID); validOrder != true {
		t.Fatalf("expected ended_at >= occurred_at after same-minute update")
	}
	clearedTTD := e.scalar(`select coalesce(new_values->>'timeToDetectSeconds', 'NULL') from audit_events where action = 'timeline.entry.updated' and target_id = $1`, secID).(string)
	if clearedTTD != "NULL" {
		t.Fatalf("expected null in audit new_values for cleared timeToDetectSeconds, got %q", clearedTTD)
	}
}
