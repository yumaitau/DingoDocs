package engagements

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"

	"dingodocs/internal/apperr"
	"dingodocs/internal/httpx"
)

func (e *env) evidence(org, client, engagement, name, classification string) string {
	id := httpx.NewUUID()
	e.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, classification, malware_scan_status)
values ($1,$2,$3,$4,$5,'local','log-'||$5,'video/mp4',5,repeat('a',64),$6::evidence_classification,'clean')`, id, org, client, engagement, name, classification)
	return id
}

func TestLogEntriesLinkEvidenceAndKeepCorrectionsApart(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, tester := e.user("Log Owner"), e.user("Log Tester")
	e.member(org, owner, "organisation_owner")
	e.member(org, tester, "consultant")
	client, otherClient := e.client(org, "Harbour Log Co"), e.client(other, "Elsewhere")
	eng, eng2 := e.engagement(org, client, "testing", ""), e.engagement(org, client, "testing", "")
	foreign := e.engagement(other, otherClient, "testing", "")
	e.engagementMember(org, eng, tester, "consultant")
	recording := e.evidence(org, client, eng, "=session.mp4", "internal")
	screenshot := e.evidence(org, client, eng, "screen.png", "internal")
	restricted := e.evidence(org, client, eng, "secret-dump.txt", "restricted")
	wrongEngagement := e.evidence(org, client, eng2, "other.png", "internal")
	wrongTenant := e.evidence(other, otherClient, foreign, "foreign.png", "internal")
	cookie, ownerCookie := e.sessionCookie(tester, org), e.sessionCookie(owner, org)
	base := "/api/app/engagements/engagements/" + eng
	entry := func(extra map[string]any) map[string]any {
		out := map[string]any{"occurredAt": "2026-08-03T10:00", "phase": "Access", "description": "Logged on", "operator": "alice"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	for name, id := range map[string]string{"another engagement": wrongEngagement, "another organisation": wrongTenant, "a restricted file": restricted} {
		if r := e.do("POST", base+"/create-timeline-entry", entry(map[string]any{"evidenceIds": id}), cookie, ""); r.Status != 400 {
			t.Fatalf("linking a file of %s => %d %s", name, r.Status, r.Raw)
		}
	}
	if n := e.scalar(`select count(*)::int from timeline_events where engagement_id = $1`, eng); n != int32(0) {
		t.Fatalf("a refused link left %v entries", n)
	}
	if r := e.do("POST", base+"/create-timeline-entry", entry(map[string]any{"evidenceIds": []string{recording, screenshot}}), ownerCookie, ""); r.Status != 200 {
		t.Fatalf("create => %d %s", r.Status, r.Raw)
	}
	id := e.scalar(`select id::text from timeline_events where engagement_id = $1`, eng).(string)
	e.exec(`update timeline_events set consultant_id = $2 where id = $1`, id, tester)
	links := func() string {
		return stringify(e.scalar(`select coalesce(string_agg(ev.original_filename, ',' order by ev.original_filename), '') from timeline_event_evidence l join evidence ev on ev.id = l.evidence_id where l.timeline_event_id = $1`, id))
	}
	update := func(extra map[string]any) resp {
		body := entry(extra)
		body["entryId"] = id
		return e.do("POST", base+"/update-timeline-entry", body, cookie, "")
	}
	// The owner links a restricted file; the tester learns that it exists, not what it is.
	body := entry(map[string]any{"entryId": id, "evidenceIds": []string{recording, screenshot, restricted}})
	if r := e.do("POST", base+"/update-timeline-entry", body, ownerCookie, ""); r.Status != 200 || links() != "=session.mp4,screen.png,secret-dump.txt" {
		t.Fatalf("owner link => %d %s, %s", r.Status, r.Raw, links())
	}
	page := e.do("GET", base+"/workspace", nil, cookie, "")
	if strings.Contains(string(page.Raw), "secret-dump") || !strings.Contains(string(page.Raw), `"unavailableEvidence":1`) {
		t.Fatalf("workspace for the tester: %s", page.Raw)
	}
	// An edit that does not mention files keeps them; clearing the list keeps only the hidden one.
	if r := update(map[string]any{"description": "Logged on again"}); r.Status != 200 || links() != "=session.mp4,screen.png,secret-dump.txt" {
		t.Fatalf("plain edit => %d %s, %s", r.Status, r.Raw, links())
	}
	if r := update(map[string]any{"evidenceLinks": "1", "evidenceIds": recording}); r.Status != 200 || links() != "=session.mp4,secret-dump.txt" {
		t.Fatalf("unlink => %d %s, %s", r.Status, r.Raw, links())
	}
	// A correction based on an older version is refused.
	version := stringify(e.scalar(`select version::text from timeline_events where id = $1`, id))
	if r := update(map[string]any{"expectedVersion": version, "description": "First"}); r.Status != 200 {
		t.Fatalf("current version => %d %s", r.Status, r.Raw)
	}
	if r := update(map[string]any{"expectedVersion": version, "description": "Second"}); r.Status < 400 || e.scalar(`select description from timeline_events where id = $1`, id) != "First" {
		t.Fatalf("old version => %d %s", r.Status, r.Raw)
	}
	// The export names what this person may open.
	export := e.do("GET", base+"/oplog.csv", nil, cookie, "")
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(export.Raw), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 2 || records[0][15] != "Evidence" ||
		records[1][15] != "'=session.mp4 (sha256 "+strings.Repeat("a", 64)+"); 1 linked but not available to this account" {
		t.Fatalf("export: %v %q", err, records)
	}
	// Removing an entry keeps what it said in the audit history.
	if r := e.do("POST", base+"/delete-timeline-entry", map[string]any{"entryId": id}, cookie, ""); r.Status != 200 {
		t.Fatalf("delete => %d %s", r.Status, r.Raw)
	}
	kept := stringify(e.scalar(`select concat_ws('|', previous_values->>'description', previous_values->>'operator', position($2 in previous_values->>'evidenceIds') > 0) from audit_events where action = 'timeline.entry.deleted' and target_id = $1`, id, recording))
	if kept != "First|alice|t" {
		t.Fatalf("audit of the removed entry: %s", kept)
	}
	if n := e.scalar(`select count(*)::int from evidence where id = $1`, recording); n != int32(1) {
		t.Fatal("removing an entry removed its file")
	}
}

func TestDeconflictionExportAndLogFilters(t *testing.T) {
	e := newEnv(t)
	org, other := e.org(), e.org()
	owner, outsider := e.user("Rules Owner"), e.user("Outsider")
	e.member(org, owner, "organisation_owner")
	e.member(other, outsider, "organisation_owner")
	eng := e.engagement(org, e.client(org, "Harbour Rules Co"), "testing", "")
	rules := func(version int, times, approved string) {
		e.exec(`insert into rules_of_engagement (organisation_id, engagement_id, version, permitted_test_times, source_ip_addresses, created_by, approved_at)
values ($1,$2,$3,$4,array['203.0.113.0/28'],$5,$6::timestamptz)`, org, eng, version, times, owner, approved)
	}
	rules(1, "Mon-Fri 09:00-17:00 AEST", "2026-08-01T00:00:00Z")
	rules(2, "Business hours", "2026-08-20T00:00:00Z")
	add := func(at, source, operator, tool string) {
		e.exec(`insert into timeline_events (organisation_id, engagement_id, occurred_at, phase, description, commands, source_host, operator, tool, consultant_id)
values ($1,$2,$3::timestamptz,'Access','Internal wording','secret-command',$4,nullif($5,''),$6,$7)`, org, eng, at, source, operator, tool, owner)
	}
	add("2026-08-03T01:00:00Z", "203.0.113.10", "alice", "nmap")     // Monday 11:00, listed
	add("2026-08-03T12:00:00Z", "203.0.113.10", "bob", "nmap")       // Monday 22:00
	add("2026-08-04T01:00:00Z", "198.51.100.5", "", "=HYPERLINK(1)") // not listed
	add("2026-08-24T01:00:00Z", "203.0.113.10", "alice", "Sliver")   // version 2 cannot be read
	cookie := e.sessionCookie(owner, org)
	path := "/api/app/engagements/engagements/" + eng + "/deconfliction.csv"
	if r := e.do("GET", path, nil, e.sessionCookie(outsider, other), ""); r.Status != 404 {
		t.Fatalf("another organisation => %d", r.Status)
	}
	r := e.do("GET", path, nil, cookie, "")
	if r.Status != 200 || strings.Contains(string(r.Raw), "secret-command") || strings.Contains(string(r.Raw), "Internal wording") {
		t.Fatalf("export => %d %s", r.Status, r.Raw)
	}
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(r.Raw), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 5 {
		t.Fatalf("%v %q", err, records)
	}
	for i, want := range []string{
		"Within the rules|Listed|Within permitted times|1", "Outside the rules|Listed|Outside permitted times|1",
		"Outside the rules|Not listed|Within permitted times|1", "Not checked|Listed|Not checked|2",
	} {
		row := records[i+1]
		if got := strings.Join([]string{row[8], row[9], row[11], row[13]}, "|"); got != want {
			t.Errorf("row %d: %s, want %s", i+1, got, want)
		}
	}
	if records[3][2] != "Rules Owner" || records[3][5] != "'=HYPERLINK(1)" {
		t.Errorf("operator or formula: %q", records[3])
	}
	if got := stringify(e.scalar(`select concat_ws('|', metadata->>'entries', metadata->>'outside', metadata->>'notChecked') from audit_events where action = 'timeline.deconfliction.exported' and target_id = $1`, eng)); got != "4|2|1" {
		t.Errorf("audit: %s", got)
	}

	key := e.apiKey(org, owner, []string{"engagements:read"}, false)
	for query, want := range map[string]float64{
		"": 4, "?operator=ALICE": 2, "?operator=alice&tool=nmap": 1, "?sourceHost=198.51.100.5": 1, "?operator=Rules%20Owner": 1, "?destinationHost=nowhere": 0, "?pageSize=1": 4,
	} {
		r := e.do("GET", "/api/v1/engagements/"+eng+"/timeline"+query, nil, nil, key)
		if r.Status != 200 || r.Body["pagination"].(map[string]any)["total"] != want {
			t.Errorf("%s => %d %s", query, r.Status, r.Raw)
		}
	}
	first := e.do("GET", "/api/v1/engagements/"+eng+"/timeline?pageSize=1", nil, nil, key).Body["data"].([]any)
	if len(first) != 1 || first[0].(map[string]any)["rulesCheck"].(map[string]any)["result"] != "not_checked" {
		t.Errorf("first page: %v", first)
	}
}

func TestOplogImportRefusesRowsWithoutATime(t *testing.T) {
	for _, csv := range []string{"description,tool\nScan,nmap", "start_date,description\n2026-08-03T01:00:00Z,One\n,Two"} {
		_, _, _, err := parseOplogCSV(csv, "", "UTC")
		e, ok := apperr.As(err)
		if !ok || !strings.Contains(fmt.Sprintf("%+v", *e), "no start time") {
			t.Errorf("%q => %+v", csv, err)
		}
	}
}
