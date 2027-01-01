package engagements

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/httpx"
)

func TestCleanupStateNeedsWhoAndWhen(t *testing.T) {
	at := func(s string) *time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return &v
	}
	placed, name, blank := *at("2026-08-03T02:00:30Z"), "Ada", ""
	future := time.Now().Add(time.Hour)
	for label, c := range map[string]struct {
		st CleanupState
		ok bool
	}{
		"left in place":               {CleanupState{Status: "left_in_place"}, true},
		"removed, details unknown":    {CleanupState{Status: "removed"}, true},
		"removed in the same minute":  {CleanupState{Status: "removed", RemovedAt: at("2026-08-03T02:00:00Z")}, true},
		"removed before it was there": {CleanupState{Status: "removed", RemovedAt: at("2026-08-03T01:59:00Z")}, false},
		"removed in the future":       {CleanupState{Status: "removed", RemovedAt: &future}, false},
		"verified":                    {CleanupState{Status: "verified_removed", VerifiedBy: &name, VerifiedAt: at("2026-08-04T02:00:00Z")}, true},
		"verified by nobody":          {CleanupState{Status: "verified_removed", VerifiedBy: &blank, VerifiedAt: at("2026-08-04T02:00:00Z")}, false},
		"verified without a time":     {CleanupState{Status: "verified_removed", VerifiedBy: &name}, false},
		"verified before the removal": {CleanupState{Status: "verified_removed", RemovedAt: at("2026-08-05T02:00:00Z"), VerifiedBy: &name, VerifiedAt: at("2026-08-04T02:00:00Z")}, false},
		"verified in the future":      {CleanupState{Status: "verified_removed", VerifiedBy: &name, VerifiedAt: &future}, false},
		"an unknown status":           {CleanupState{Status: "gone"}, false},
	} {
		if _, err := c.st.checked(placed); (err == nil) != c.ok {
			t.Errorf("%s: %v", label, err)
		}
	}
	st, err := CleanupState{Status: "left_in_place", RemovedBy: &name, RemovedAt: at("2026-08-04T02:00:00Z")}.checked(placed)
	if err != nil || st.RemovedBy != nil || st.RemovedAt != nil {
		t.Fatal("an item in place keeps no removal", st, err)
	}
	if _, err := (CleanupState{Status: "left_in_place"}).checked(future); err == nil {
		t.Fatal("an item was put in place in the future")
	}
}

// cleanupFixture is one engagement with an author, a colleague without edit
// rights, a manager and a read-only member.
type cleanupFixture struct {
	*env
	org, client, eng, elsewhere        string
	author, colleague, manager, reader string
	base                               string
}

func newCleanupFixture(t *testing.T) *cleanupFixture {
	f := &cleanupFixture{env: newEnv(t)}
	f.org = f.env.org()
	f.client = f.env.client(f.org, "Cleanup Client")
	f.eng, f.elsewhere = f.engagement(f.org, f.client, "testing", ""), f.engagement(f.org, f.client, "testing", "")
	for name, c := range map[string]struct {
		id   *string
		role string
	}{"Author": {&f.author, "consultant"}, "Colleague": {&f.colleague, "consultant"}, "Manager": {&f.manager, "engagement_manager"}, "Reader": {&f.reader, "read_only"}} {
		*c.id = f.user(name)
		f.member(f.org, *c.id, c.role)
		f.engagementMember(f.org, f.eng, *c.id, c.role)
	}
	f.base = "/api/app/engagements/engagements/" + f.eng
	return f
}

func (f *cleanupFixture) post(user, name string, body map[string]any) resp {
	f.t.Helper()
	return f.do("POST", f.base+"/"+name, body, f.sessionCookie(user, f.org), "")
}

func cleanupForm(changes map[string]any) map[string]any {
	body := map[string]any{"kind": "file", "host": "web01", "description": "Web shell in /uploads", "placedAt": "2026-08-03T12:00", "status": "left_in_place"}
	for k, v := range changes {
		body[k] = v
	}
	return body
}

func (f *cleanupFixture) evidence(engagement, name, classification string, users ...string) string {
	f.t.Helper()
	id := httpx.NewUUID()
	restrictions, _ := json.Marshal(map[string]any{"userIds": append([]string{}, users...)})
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, storage_provider, storage_key, original_filename, media_type, size_bytes, sha256, classification, restrictions, malware_scan_status)
values ($1, $2, $3, $4, 'local', $5, $6, 'text/plain', 1, repeat('0', 64), $7::evidence_classification, $8, 'clean')`, id, f.org, f.client, engagement, id, name, classification, json.RawMessage(restrictions))
	return id
}

func (f *cleanupFixture) items(user string) []map[string]any {
	f.t.Helper()
	r := f.do("GET", f.base+"/cleanup", nil, f.sessionCookie(user, f.org), "")
	if r.Status != 200 {
		f.t.Fatal(r.Status, string(r.Raw))
	}
	out := []map[string]any{}
	for _, item := range r.Body["items"].([]any) {
		out = append(out, item.(map[string]any))
	}
	return out
}

func TestCleanupItemLifecycleAndAudit(t *testing.T) {
	f := newCleanupFixture(t)
	if r := f.post(f.author, "create-cleanup-item", cleanupForm(nil)); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	id := f.scalar(`select id::text from cleanup_items where engagement_id = $1`, f.eng).(string)
	row := func() string {
		return f.scalar(`select concat_ws('|', status, coalesce(removed_by,'-'), coalesce(to_char(removed_at at time zone 'UTC','HH24:MI'),'-'),
coalesce(verified_by,'-'), coalesce(to_char(verified_at at time zone 'UTC','HH24:MI'),'-'), version, client_visible) from cleanup_items where id = $1`, id).(string)
	}
	// 12:00 in Sydney, the default time zone, is 02:00 UTC.
	if got := f.scalar(`select to_char(placed_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI') from cleanup_items where id = $1`, id); got != "2026-08-03 02:00" || row() != "left_in_place|-|-|-|-|1|f" {
		t.Fatal(got, row())
	}
	status := func(user string, version string, changes map[string]any) resp {
		body := map[string]any{"itemId": id, "expectedVersion": version}
		for k, v := range changes {
			body[k] = v
		}
		return f.post(user, "set-cleanup-status", body)
	}
	if r := status(f.author, "1", map[string]any{"status": "removed", "removedBy": "Client IT", "removedAt": "2026-08-04T12:00"}); r.Status != 200 || row() != "removed|Client IT|02:00|-|-|2|f" {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	// Somebody who still has the first version open overwrites nothing.
	if r := status(f.author, "1", map[string]any{"status": "left_in_place"}); r.Status != 409 || !strings.Contains(r.errMessage(), "changed in another window") || row() != "removed|Client IT|02:00|-|-|2|f" {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	if r := status(f.author, "2", map[string]any{"status": "verified_removed", "removedBy": "Client IT", "removedAt": "2026-08-04T12:00"}); r.Status != 409 || !strings.HasPrefix(row(), "removed|") {
		t.Fatal("verified without who and when", r.Status, string(r.Raw), row())
	}
	if r := status(f.author, "2", map[string]any{"status": "verified_removed", "removedBy": "Client IT", "removedAt": "2026-08-04T12:00", "verifiedBy": "Ada", "verifiedAt": "2026-08-05T09:30"}); r.Status != 200 || row() != "verified_removed|Client IT|02:00|Ada|23:30|3|f" {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	if r := status(f.author, "3", map[string]any{"status": "left_in_place", "removedBy": "Client IT", "removedAt": "2026-08-04T12:00"}); r.Status != 200 || row() != "left_in_place|-|-|-|-|4|f" {
		t.Fatal(r.Status, string(r.Raw), row())
	}
	audited := f.scalar(`select string_agg(concat_ws('|', action, previous_values->>'status', new_values->>'status', previous_values->>'verifiedBy', new_values->>'verifiedBy', metadata->>'engagementId' = $2), ' ' order by created_at, id)
from audit_events where target_id = $1`, id, f.eng)
	if audited != "cleanup.item.created|left_in_place||t cleanup.item.status_changed|left_in_place|removed|t cleanup.item.status_changed|removed|verified_removed||Ada|t cleanup.item.status_changed|verified_removed|left_in_place|Ada||t" {
		t.Fatal(audited)
	}
	if r := f.post(f.author, "update-cleanup-item", cleanupForm(map[string]any{"itemId": id, "expectedVersion": "4", "kind": "account", "host": "dc01"})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if got := f.scalar(`select concat_ws('|', previous_values, new_values) from audit_events where target_id = $1 and action = 'cleanup.item.updated'`, id); got != `{"host": "web01", "kind": "file"}|{"host": "dc01", "kind": "account"}` {
		t.Fatal(got)
	}
	if r := f.post(f.author, "delete-cleanup-item", map[string]any{"itemId": id, "expectedVersion": "5"}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if got := f.scalar(`select concat_ws('|', previous_values->>'description', previous_values->>'host', (select count(*) from cleanup_items where id::text = $1)) from audit_events where target_id = $1 and action = 'cleanup.item.deleted'`, id); got != "Web shell in /uploads|dc01|0" {
		t.Fatal(got)
	}
}

func TestCleanupPermissionsFollowTimelineEntries(t *testing.T) {
	f := newCleanupFixture(t)
	refused := func(label string, r resp, want int) {
		t.Helper()
		if r.Status != want {
			t.Errorf("%s: %d %s", label, r.Status, r.Raw)
		}
	}
	refused("read-only create", f.post(f.reader, "create-cleanup-item", cleanupForm(nil)), 403)
	refused("release without approval rights", f.post(f.author, "create-cleanup-item", cleanupForm(map[string]any{"clientVisible": "on"})), 403)
	if r := f.post(f.author, "create-cleanup-item", cleanupForm(nil)); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	id := f.scalar(`select id::text from cleanup_items where engagement_id = $1`, f.eng).(string)
	edit := func(version string, changes map[string]any) map[string]any {
		body := cleanupForm(map[string]any{"itemId": id, "expectedVersion": version, "host": "web02"})
		for k, v := range changes {
			body[k] = v
		}
		return body
	}
	removed := map[string]any{"itemId": id, "expectedVersion": "1", "status": "removed"}
	for _, user := range []string{f.colleague, f.reader} {
		refused("edit", f.post(user, "update-cleanup-item", edit("1", nil)), 403)
		refused("status", f.post(user, "set-cleanup-status", removed), 403)
		refused("delete", f.post(user, "delete-cleanup-item", map[string]any{"itemId": id, "expectedVersion": "1"}), 403)
	}
	if got := f.items(f.reader); len(got) != 1 || got[0]["createdByName"] != "Author" {
		t.Fatal("a read-only member can read the items", got)
	}
	if r := f.post(f.manager, "update-cleanup-item", edit("1", map[string]any{"clientVisible": "on"})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	// The client can see it now, so its author may no longer change it alone.
	refused("author status on a released item", f.post(f.author, "set-cleanup-status", map[string]any{"itemId": id, "expectedVersion": "2", "status": "removed"}), 403)
	refused("author delete on a released item", f.post(f.author, "delete-cleanup-item", map[string]any{"itemId": id, "expectedVersion": "2"}), 403)
	f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, f.eng)
	refused("archived engagement", f.post(f.manager, "set-cleanup-status", map[string]any{"itemId": id, "expectedVersion": "2", "status": "removed"}), 409)
	if got := f.scalar(`select concat_ws('|', status, host, version) from cleanup_items where id = $1`, id); got != "left_in_place|web02|2" {
		t.Fatal(got)
	}
}

func TestCleanupLinksStayOnTheEngagement(t *testing.T) {
	f := newCleanupFixture(t)
	event := func(engagement string) string {
		id := httpx.NewUUID()
		f.exec(`insert into timeline_events (id, organisation_id, engagement_id, occurred_at, phase, description, consultant_id) values ($1, $2, $3, now(), 'Persistence', 'Dropped a shell', $4)`, id, f.org, engagement, f.author)
		return id
	}
	here, foreign := event(f.eng), event(f.elsewhere)
	open, foreignFile := f.evidence(f.eng, "shell.txt", "internal"), f.evidence(f.elsewhere, "other.txt", "internal")
	restricted := f.evidence(f.eng, "restricted.txt", "restricted")
	for label, changes := range map[string]map[string]any{
		"an entry of another engagement": {"timelineEventId": foreign},
		"evidence of another engagement": {"evidenceIds": foreignFile},
		"restricted evidence":            {"evidenceIds": []any{open, restricted}},
		"evidence that does not exist":   {"evidenceIds": httpx.NewUUID()},
		"an entry that does not exist":   {"timelineEventId": httpx.NewUUID()},
	} {
		if r := f.post(f.author, "create-cleanup-item", cleanupForm(changes)); r.Status != 404 {
			t.Errorf("%s: %d %s", label, r.Status, r.Raw)
		}
	}
	if n := f.scalar(`select count(*)::int from cleanup_items where organisation_id = $1`, f.org); n != int32(0) {
		t.Fatal("refused items were kept", n)
	}
	if r := f.post(f.manager, "create-cleanup-item", cleanupForm(map[string]any{"timelineEventId": here, "evidenceIds": []any{open, restricted}})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	id := f.scalar(`select id::text from cleanup_items where engagement_id = $1`, f.eng).(string)
	// The author of the item is handed to a consultant who may not see one file.
	f.exec(`update cleanup_items set created_by = $2 where id = $1`, id, f.author)
	seen := f.items(f.author)[0]["evidence"].([]any)
	if len(seen) != 1 || seen[0].(map[string]any)["filename"] != "shell.txt" || len(f.items(f.manager)[0]["evidence"].([]any)) != 2 {
		t.Fatal("restricted evidence visibility", seen)
	}
	raw := f.do("GET", f.base+"/cleanup", nil, f.sessionCookie(f.author, f.org), "")
	if !strings.Contains(string(raw.Raw), `"unavailableEvidence":1`) {
		t.Fatal("the hidden link is not counted", string(raw.Raw))
	}
	if strings.Contains(string(raw.Raw), "restricted.txt") || strings.Contains(string(raw.Raw), restricted) {
		t.Fatal("restricted evidence reached the page", string(raw.Raw))
	}
	// Saving the form without the visible file unlinks only that file.
	if r := f.post(f.author, "update-cleanup-item", cleanupForm(map[string]any{"itemId": id, "expectedVersion": "1", "timelineEventId": here})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if got := f.scalar(`select string_agg(evidence_id::text, ',') from cleanup_item_evidence where cleanup_item_id = $1`, id); got != restricted {
		t.Fatal("links after the edit", got)
	}
	f.exec(`delete from timeline_events where id = $1`, here)
	if got := f.scalar(`select coalesce(timeline_event_id::text, 'none') from cleanup_items where id = $1`, id); got != "none" {
		t.Fatal(got)
	}
}

// A file that became restricted while the form was open stays linked.
func TestCleanupKeepsALinkThatBecameRestricted(t *testing.T) {
	f := newCleanupFixture(t)
	file := f.evidence(f.eng, "shell.txt", "internal")
	if r := f.post(f.author, "create-cleanup-item", cleanupForm(map[string]any{"evidenceIds": file})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	id := f.scalar(`select id::text from cleanup_items where engagement_id = $1`, f.eng).(string)
	f.exec(`update evidence set classification = 'restricted' where id = $1`, file)
	if r := f.post(f.author, "update-cleanup-item", cleanupForm(map[string]any{"itemId": id, "expectedVersion": "1", "host": "web02", "evidenceIds": file})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if got := f.scalar(`select count(*)::int from cleanup_item_evidence where cleanup_item_id = $1`, id); got != int32(1) {
		t.Fatal("the link was lost")
	}
}

// Neither list may answer a tester who is not on the engagement, and a service
// account does not inherit its owner's access to a file for named people.
func TestRecordListsFollowEngagementAndFileAccess(t *testing.T) {
	f := newCleanupFixture(t)
	stranger := f.user("Stranger")
	f.member(f.org, stranger, "consultant")
	file := f.evidence(f.eng, "named-person.txt", "internal")
	f.exec(`update evidence set restrictions = jsonb_build_object('userIds', jsonb_build_array($2::text)) where id = $1`, file, f.manager)
	if r := f.post(f.manager, "create-cleanup-item", cleanupForm(map[string]any{"evidenceIds": file})); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	if r := f.post(f.manager, "create-timeline-entry", map[string]any{"occurredAt": "2026-08-03T10:00", "phase": "Access", "description": "Logged on", "evidenceIds": file}); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	scopes := []string{"engagements:read"}
	for _, list := range []string{"/cleanup-items", "/timeline"} {
		path := "/api/v1/engagements/" + f.eng + list
		if r := f.do("GET", path, nil, nil, f.apiKey(f.org, stranger, scopes, false)); r.Status != 404 {
			t.Errorf("%s for a tester who is not on the engagement: %d", list, r.Status)
		}
		if r := f.do("GET", path, nil, nil, f.apiKey(f.org, f.manager, scopes, false)); !strings.Contains(string(r.Raw), "named-person.txt") {
			t.Errorf("%s for the named person: %d %s", list, r.Status, r.Raw)
		}
		r := f.do("GET", path, nil, nil, f.apiKey(f.org, f.manager, scopes, true))
		if r.Status != 200 || strings.Contains(string(r.Raw), "named-person.txt") || !strings.Contains(string(r.Raw), `"unavailableEvidence":1`) {
			t.Errorf("%s for a service account: %d %s", list, r.Status, r.Raw)
		}
	}
}

func TestCleanupAPI(t *testing.T) {
	f := newCleanupFixture(t)
	path := "/api/v1/engagements/" + f.eng + "/cleanup-items"
	scopes := []string{"engagements:read", "notes:write"}
	consultant, service := f.apiKey(f.org, f.author, scopes, false), f.apiKey(f.org, f.manager, scopes, true)
	if r := f.do("GET", path, nil, nil, consultant); r.Status != 200 || strings.TrimSpace(string(r.Raw)) != `{"data":[],"requestId":null}` {
		t.Fatal(r.Status, string(r.Raw))
	}
	body := map[string]any{"kind": "persistence", "host": "srv01", "description": "Scheduled task", "placedAt": "2026-08-03T02:00:00Z"}
	with := func(changes map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range []map[string]any{body, changes} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	r := f.do("POST", path, body, nil, service)
	if r.Status != 201 {
		t.Fatal(r.Status, string(r.Raw))
	}
	data := r.Body["data"].(map[string]any)
	if data["status"] != "left_in_place" || data["clientVisible"] != false || data["placedAt"] != "2026-08-03T02:00:00.000Z" || data["version"] != float64(1) {
		t.Fatal(string(r.Raw))
	}
	for label, c := range map[string]struct {
		key    string
		body   map[string]any
		status int
		code   string
	}{
		"service account release": {service, with(map[string]any{"clientVisible": true}), 403, "service_account_forbidden"},
		"consultant release":      {consultant, with(map[string]any{"clientVisible": true}), 403, "permission_denied"},
		"verified without who":    {consultant, with(map[string]any{"status": "verified_removed"}), 409, "conflict"},
		"unknown kind":            {consultant, with(map[string]any{"kind": "malware"}), 400, "validation_error"},
		"empty host":              {consultant, with(map[string]any{"host": " "}), 400, "validation_error"},
		"read scope only":         {f.apiKey(f.org, f.author, []string{"engagements:read"}, false), body, 403, "insufficient_scope"},
		"read-only member":        {f.apiKey(f.org, f.reader, scopes, false), body, 403, "permission_denied"},
	} {
		if r := f.do("POST", path, c.body, nil, c.key); r.Status != c.status || r.errCode() != c.code {
			t.Errorf("%s: %d %s", label, r.Status, r.Raw)
		}
	}
	// The service layer refuses a release by a service account on its own too.
	err := f.db.WithTenant(f.ctx, f.org, func(ctx context.Context) error {
		_, err := f.svc.CreateCleanupItem(ctx, Actor{OrganisationID: f.org, UserID: f.manager, ServiceAccountID: httpx.NewUUID()},
			CleanupInput{EngagementID: f.eng, Kind: "file", Host: "h", Description: "d", PlacedAt: time.Now(), ClientVisible: true}, CleanupState{Status: "left_in_place"})
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "service accounts") {
		t.Fatal(err)
	}
	if r := f.do("GET", path, nil, nil, consultant); r.Status != 200 || len(r.Body["data"].([]any)) != 1 {
		t.Fatal(r.Status, string(r.Raw))
	}
}

func TestCleanupTenantIsolation(t *testing.T) {
	f := newCleanupFixture(t)
	if r := f.post(f.author, "create-cleanup-item", cleanupForm(nil)); r.Status != 200 {
		t.Fatal(r.Status, string(r.Raw))
	}
	id := f.scalar(`select id::text from cleanup_items where engagement_id = $1`, f.eng).(string)
	file := f.evidence(f.eng, "shell.txt", "internal")
	f.exec(`insert into cleanup_item_evidence (organisation_id, cleanup_item_id, evidence_id) values ($1, $2, $3)`, f.org, id, file)
	other, stranger := f.env.org(), f.user("Stranger")
	f.member(other, stranger, "organisation_owner")
	cookie := f.sessionCookie(stranger, other)
	for _, c := range []struct{ method, path string }{{"GET", "/cleanup"}, {"POST", "/delete-cleanup-item"}, {"POST", "/set-cleanup-status"}} {
		if r := f.do(c.method, f.base+c.path, map[string]any{"itemId": id, "expectedVersion": "1", "status": "removed"}, cookie, ""); r.Status != 404 && r.Status != 403 {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.Status, r.Raw)
		}
	}
	for table := range map[string]bool{"cleanup_items": true, "cleanup_item_evidence": true} {
		for org, want := range map[string]int{f.org: 1, other: 0} {
			if err := f.db.WithTenant(f.ctx, org, func(ctx context.Context) error {
				var n int
				if err := f.db.Q(ctx).QueryRow(ctx, `select count(*) from `+table).Scan(&n); err != nil {
					return err
				}
				if n != want {
					t.Errorf("%s: an organisation sees %d rows, want %d", table, n, want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := f.db.WithTenant(f.ctx, other, func(ctx context.Context) error {
		_, err := f.db.Q(ctx).Exec(ctx, `insert into cleanup_items (organisation_id, engagement_id, kind, host, description, placed_at) values ($1, $2, 'file', 'h', 'd', now())`, f.org, f.eng)
		return err
	}); err == nil {
		t.Fatal("another organisation wrote a cleanup item")
	}
}

func TestCleanupItemsAreCountedAndErased(t *testing.T) {
	f := newCleanupFixture(t)
	keep := f.engagement(f.org, f.env.client(f.org, "Remaining"), "testing", "")
	f.exec(`insert into cleanup_items (organisation_id, engagement_id, kind, host, description, placed_at) values
($1, $2, 'file', 'a', 'a', now()), ($1, $2, 'file', 'b', 'b', now()), ($1, $3, 'file', 'c', 'c', now())`, f.org, f.eng, keep)
	root := t.TempDir()
	preview, err := EraseClient(f.ctx, f.db, root, f.org, f.client, "")
	if err != nil || preview.CleanupItems != 2 {
		t.Fatalf("%+v %v", preview, err)
	}
	done, err := EraseClient(f.ctx, f.db, root, f.org, f.client, "ERASE:"+f.client)
	if err != nil || done.Status != "completed" || done.CleanupItems != 2 {
		t.Fatalf("%+v %v", done, err)
	}
	if got := f.scalar(`select string_agg(host, ',') from cleanup_items where organisation_id = $1`, f.org); got != "c" {
		t.Fatal(got)
	}
}
