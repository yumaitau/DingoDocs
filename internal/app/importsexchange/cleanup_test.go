package importsexchange

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"dingodocs/internal/authz"
)

func TestCleanupItemsTravelInOrganisationBundles(t *testing.T) {
	f := newFixture(t)
	org, target := f.org("Cleanup source"), f.org("Cleanup target")
	admin := authz.Actor{OrganisationID: org, UserID: f.user(org, "organisation_owner"), Role: "organisation_owner"}
	receiver := authz.Actor{OrganisationID: target, UserID: f.user(target, "organisation_owner"), Role: "organisation_owner"}
	clientID, engagementID := f.engagement(org)
	verified, open, event, file := newUUID(), newUUID(), newUUID(), newUUID()
	f.exec(`insert into timeline_events (id, organisation_id, engagement_id, occurred_at, phase, description) values ($1, $2, $3, now(), 'Persistence', 'Shell')`, event, org, engagementID)
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, storage_provider, storage_key, original_filename, media_type, size_bytes, sha256) values ($1, $2, $3, $4, 'local', gen_random_uuid()::text, 'shell.txt', 'text/plain', 1, repeat('0', 64))`, file, org, clientID, engagementID)
	f.exec(`insert into cleanup_items (id, organisation_id, engagement_id, kind, host, description, placed_at, status, removed_by, removed_at, verified_by, verified_at, timeline_event_id, client_visible) values
($1, $3, $4, 'account', 'dc01', 'svc-red', '2026-08-03T02:00:00Z', 'verified_removed', 'Client IT', '2026-08-04T02:00:00Z', 'Ada', '2026-08-05T02:00:00Z', $5, true),
($2, $3, $4, 'file', 'web01', 'Shell', '2026-08-03T02:00:00Z', 'left_in_place', null, null, null, null, null, true)`, verified, open, org, engagementID, event)
	f.exec(`insert into cleanup_item_evidence (organisation_id, cleanup_item_id, evidence_id) values ($1, $2, $3)`, org, verified, file)

	var bundle string
	for _, mode := range []string{"data", "migration"} {
		if err := f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
			out, err := f.svc.ExportOrganisation(ctx, admin, mode)
			bundle = out.JSON
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var payload struct {
			CleanupItems        []map[string]any `json:"cleanupItems"`
			CleanupItemEvidence []map[string]any `json:"cleanupItemEvidence"`
		}
		if err := json.Unmarshal([]byte(bundle), &payload); err != nil {
			t.Fatal(err)
		}
		if len(payload.CleanupItems) != 2 || len(payload.CleanupItemEvidence) != 1 || payload.CleanupItemEvidence[0]["evidenceId"] != file || payload.CleanupItemEvidence[0]["cleanupItemId"] != verified {
			t.Fatalf("%s: %+v", mode, payload)
		}
		for _, item := range payload.CleanupItems {
			if item["id"] == verified && (item["timelineEventId"] != event || item["removedAt"] != "2026-08-04T02:00:00.000Z") {
				t.Fatalf("%s: %+v", mode, item)
			}
		}
	}

	counts, err := f.svc.ImportOrganisationBundleWithOptions(f.ctx, receiver, bundle, ImportOptions{AllowDifferentOrganisation: true})
	if err != nil || counts.CleanupItems != 2 || !strings.Contains(importMessage(counts), "cleanupItems=2") {
		t.Fatalf("%+v %v", counts, err)
	}
	list := func(organisationID string) string {
		return f.scalar(`select string_agg(concat_ws('|', kind, host, status, removed_by, to_char(removed_at at time zone 'UTC', 'DD HH24'), verified_by, client_visible, timeline_event_id is null), ' ' order by host)
from cleanup_items where organisation_id = $1`, organisationID).(string)
	}
	if got := list(target); got != "account|dc01|verified_removed|Client IT|04 02|Ada|f|f file|web01|left_in_place|f|t" {
		t.Fatal(got)
	}

	// In the same organisation an old bundle brings back what is missing and
	// leaves a recorded removal alone, however often it is imported.
	f.exec(`update cleanup_items set status = 'removed', removed_by = 'Ada', version = 2 where id = $1`, open)
	f.exec(`delete from cleanup_items where id = $1`, verified)
	for range 2 {
		if _, err := f.svc.ImportOrganisationBundle(f.ctx, admin, bundle); err != nil {
			t.Fatal(err)
		}
	}
	if got := list(org); got != "account|dc01|verified_removed|Client IT|04 02|Ada|f|f file|web01|removed|Ada|t|t" {
		t.Fatal(got)
	}
}

func TestImportedCleanupItemsAreNeverCleanerThanRecorded(t *testing.T) {
	f := newFixture(t)
	org := f.org("Cleanup doubtful")
	admin := authz.Actor{OrganisationID: org, UserID: f.user(org, "organisation_owner"), Role: "organisation_owner"}
	client, engagement := newUUID(), newUUID()
	raw, _ := json.Marshal(map[string]any{
		"organisation": map[string]any{"id": org},
		"clients":      []any{map[string]any{"id": client, "name": "Doubtful"}},
		"engagements":  []any{map[string]any{"id": engagement, "clientId": client, "name": "Doubtful"}},
		"cleanupItems": []any{
			map[string]any{"id": newUUID(), "engagementId": engagement, "host": "a", "kind": "rootkit", "placedAt": "2026-08-03T02:00:00Z", "status": "cleaned", "removedBy": "Nobody", "clientVisible": true},
			map[string]any{"id": newUUID(), "engagementId": engagement, "host": "b", "placedAt": "2026-08-03T02:00:00Z", "kind": "file", "status": "verified_removed", "verifiedBy": ""},
			map[string]any{"id": newUUID(), "engagementId": newUUID(), "host": "c", "kind": "file"},
		},
	})
	if _, err := f.svc.ImportOrganisationBundle(f.ctx, admin, string(raw)); err != nil {
		t.Fatal(err)
	}
	if got := f.scalar(`select string_agg(concat_ws('|', host, kind, status, coalesce(removed_by, '-'), client_visible), ' ' order by host) from cleanup_items where organisation_id = $1`, org); got != "a|other|left_in_place|-|f b|file|removed|-|f" {
		t.Fatal(got)
	}
	// An item without a date is refused, not dated today.
	undated := strings.Replace(string(raw), `"placedAt":"2026-08-03T02:00:00Z",`, "", 1)
	if _, err := f.svc.ImportOrganisationBundle(f.ctx, admin, undated); err == nil || !strings.Contains(err.Error(), "has no date") {
		t.Fatalf("undated item: %v", err)
	}
}
