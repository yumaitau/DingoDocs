package importsexchange

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"dingodocs/internal/authz"
)

// The operation log is part of a handover. Entries arrive internal with the
// name of whoever did the work, and never replace a later correction.
func TestOperationLogSurvivesExportAndHandover(t *testing.T) {
	f := newFixture(t)
	from, to := f.org("Log Source"), f.org("Log Target")
	sender, receiver := f.user(from, "organisation_owner"), f.user(to, "organisation_owner")
	client, eng := f.engagement(from)
	f.exec(`update users set name = 'Original Tester' where id = $1`, sender)
	var entry, evidence string
	if err := f.pool.QueryRow(f.ctx, `insert into timeline_events (organisation_id, engagement_id, occurred_at, phase, description, commands, source_host, attack_mappings, detection_status, time_to_detect_seconds, consultant_id, client_visible)
values ($1,$2,'2026-08-03T02:00:33Z','Access','Logged on to the jump host','ssh jump','203.0.113.10','["T1021"]','missed',0,$3,true) returning id::text`, from, eng, sender).Scan(&entry); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(f.ctx, `insert into evidence (organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, classification, malware_scan_status)
values ($1,$2,$3,'session.mp4','local','handover','video/mp4',5,repeat('b',64),'internal','clean') returning id::text`, from, client, eng).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	f.exec(`insert into timeline_event_evidence (organisation_id, timeline_event_id, evidence_id) values ($1,$2,$3)`, from, entry, evidence)
	source := authz.Actor{OrganisationID: from, UserID: sender}
	export := func(mode string) map[string]any {
		t.Helper()
		var out Export
		if err := f.deps.DB.WithTenant(f.ctx, from, func(ctx context.Context) (err error) {
			out, err = f.svc.ExportOrganisation(ctx, source, mode)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(out.JSON), &payload); err != nil {
			t.Fatal(err)
		}
		return payload
	}
	for _, mode := range []string{"data", "migration"} {
		payload := export(mode)
		events, links := payload["timelineEvents"].([]any), payload["timelineEventEvidence"].([]any)
		if len(events) != 1 || events[0].(map[string]any)["commands"] != "ssh jump" || len(links) != 1 || links[0].(map[string]any)["evidenceId"] != evidence {
			t.Fatalf("%s export: %v %v", mode, events, links)
		}
	}
	bundle := export("migration")
	raw, _ := json.Marshal(bundle)

	counts, err := f.svc.ImportOrganisationBundleWithOptions(f.ctx, authz.Actor{OrganisationID: to, UserID: receiver}, string(raw), ImportOptions{AllowDifferentOrganisation: true})
	if err != nil || counts.TimelineEvents != 1 || !strings.Contains(importMessage(counts), "logEntries=1") {
		t.Fatalf("handover: %+v %v", counts, err)
	}
	got := f.scalar(`select concat_ws('|', operator, source_host, commands, attack_mappings::text, detection_status, time_to_detect_seconds, client_visible, consultant_id is null, to_char(occurred_at at time zone 'UTC','HH24:MI:SS')) from timeline_events where organisation_id = $1`, to)
	if got != `Original Tester|203.0.113.10|ssh jump|["T1021"]|missed|0|f|t|02:00:33` {
		t.Fatalf("handed over entry: %v", got)
	}

	// Into the same organisation: an existing entry keeps its correction, a lost one returns.
	f.exec(`update timeline_events set description = 'Corrected' where id = $1`, entry)
	if counts, err = f.svc.ImportOrganisationBundle(f.ctx, source, string(raw)); err != nil || counts.TimelineEvents != 0 {
		t.Fatalf("re-import: %+v %v", counts, err)
	}
	if got := f.scalar(`select string_agg(description, ',') from timeline_events where organisation_id = $1`, from); got != "Corrected" {
		t.Fatalf("after re-import: %v", got)
	}
	f.exec(`delete from timeline_events where id = $1`, entry)
	if counts, err = f.svc.ImportOrganisationBundle(f.ctx, source, string(raw)); err != nil || counts.TimelineEvents != 1 {
		t.Fatalf("restore: %+v %v", counts, err)
	}
	if counts, err = f.svc.ImportOrganisationBundle(f.ctx, source, string(raw)); err != nil || counts.TimelineEvents != 0 {
		t.Fatalf("importing the same bundle again: %+v %v", counts, err)
	}
	if got := f.scalar(`select consultant_id::text from timeline_events where organisation_id = $1`, from); got != sender {
		t.Fatalf("author after restore: %v", got)
	}

	// An entry without a time is refused, not dated today.
	bundle["timelineEvents"].([]any)[0].(map[string]any)["occurredAt"] = nil
	raw, _ = json.Marshal(bundle)
	if _, err = f.svc.ImportOrganisationBundle(f.ctx, source, string(raw)); err == nil || !strings.Contains(err.Error(), "no time") {
		t.Fatalf("undated entry: %v", err)
	}
}
