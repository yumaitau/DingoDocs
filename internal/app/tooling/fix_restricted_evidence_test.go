package tooling

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/app/tooling/testdb"
	"dingodocs/internal/db"
)

func TestFixRestrictedEvidenceArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	called := false
	opener := func(context.Context) (*db.DB, error) {
		called = true
		return nil, nil
	}
	if err := runFixRestrictedEvidenceWithIO(context.Background(), []string{"--help"}, &out, &errBuf, opener); err != nil {
		t.Fatalf("--help error: %v", err)
	}
	if called || !strings.Contains(out.String(), "fix-restricted-evidence") {
		t.Fatalf("unexpected --help behaviour: called=%v out=%q", called, out.String())
	}
	if err := runFixRestrictedEvidenceWithIO(context.Background(), []string{"--org", "not-a-uuid"}, &out, &errBuf, opener); err == nil {
		t.Fatal("expected error for invalid --org UUID")
	}
	if err := runFixRestrictedEvidenceWithIO(context.Background(), []string{"--bogus"}, &out, &errBuf, opener); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestFixRestrictedEvidenceDryRunAndApply(t *testing.T) {
	pool, dbURL := testdb.Open(t)
	ctx := context.Background()

	orgID := uuid.NewString()
	clientID := uuid.NewString()
	engID := uuid.NewString()
	consultantID := uuid.NewString()
	leadID := uuid.NewString()
	overrideConsultantID := uuid.NewString()
	removedMemberID := uuid.NewString()

	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, []string{consultantID, leadID, overrideConsultantID, removedMemberID})
	})

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	exec(`insert into organisations (id, name, slug) values ($1, 'Recovery Org', $2)`, orgID, "recovery-"+orgID[:8])
	for _, u := range []struct {
		id, email, name, role string
		deleted               bool
	}{
		{consultantID, "cons-" + orgID[:8] + "@example.test", "Cons", "consultant", false},
		{leadID, "lead-" + orgID[:8] + "@example.test", "Lead", "lead_consultant", false},
		{overrideConsultantID, "ovr-" + orgID[:8] + "@example.test", "Override", "consultant", false},
		{removedMemberID, "rem-" + orgID[:8] + "@example.test", "Removed Lead", "lead_consultant", true},
	} {
		exec(`insert into users (id, email, name, email_verified) values ($1, $2, $3, true)`, u.id, u.email, u.name)
		if u.deleted {
			exec(`insert into organisation_members (organisation_id, user_id, role, deleted_at) values ($1, $2, $3::organisation_role, now())`, orgID, u.id, u.role)
		} else {
			exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, $3::organisation_role)`, orgID, u.id, u.role)
		}
	}
	exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Acme')`, clientID, orgID)
	exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Web Test', 'WEB-1', 'Web')`, engID, orgID, clientID)
	exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'lead_consultant')`, orgID, engID, overrideConsultantID)

	insertEvidence := func(name string, uploadedBy any, restrictions string) string {
		id := uuid.NewString()
		exec(`insert into evidence (id, organisation_id, client_id, engagement_id, uploaded_by, original_filename, media_type, size_bytes, sha256, storage_provider, storage_key, classification, restrictions)
values ($1, $2, $3, $4, $5, $6, 'image/png', 128, $7, 'local', $8, 'restricted', $9::jsonb)`,
			id, orgID, clientID, engID, uploadedBy, name, strings.Repeat("a", 64), "k/"+id, restrictions)
		return id
	}

	// Should match and be reclassified to internal:
	legacyCons := insertEvidence("legacy-cons.png", consultantID, `{}`)
	legacySvc := insertEvidence("legacy-svc.png", nil, `{}`)
	// Must NOT be touched:
	withReason := insertEvidence("with-reason.png", consultantID, `{"reason":"Contains customer tokens"}`)
	withNamed := insertEvidence("with-named.png", consultantID, `{"userIds":["`+leadID+`"]}`)
	byLead := insertEvidence("by-lead.png", leadID, `{}`)
	byOverrideLead := insertEvidence("by-override.png", overrideConsultantID, `{}`)
	manuallyRestricted := insertEvidence("reclassified-by-lead.png", consultantID, `{}`)
	exec(`insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1, $2, 'evidence.reclassified', 'evidence', $3, '{"from":"internal","to":"restricted"}'::jsonb)`, orgID, leadID, manuallyRestricted)
	byRemovedMember := insertEvidence("by-removed-lead.png", removedMemberID, `{}`)

	// Dry run without --include-null-uploader matches ONLY the active
	// non-privileged consultant row (1), skips the NULL-uploader row with an
	// explicit notice, and leaves DB untouched.
	var dryOut, dryErr bytes.Buffer
	err := runFixRestrictedEvidenceWithIO(ctx, []string{"--org", orgID}, &dryOut, &dryErr, func(context.Context) (*db.DB, error) {
		return db.Open(ctx, dbURL, false)
	})
	if err != nil {
		t.Fatalf("dry run failed: %v", err)
	}
	if !strings.Contains(dryOut.String(), "would reclassify 1 file(s)") || !strings.Contains(dryOut.String(), "skipped 1 file(s) with NULL uploader") {
		t.Fatalf("unexpected dry run output: %q", dryOut.String())
	}
	var cls string
	if err := pool.QueryRow(ctx, `select classification::text from evidence where id = $1`, legacyCons).Scan(&cls); err != nil || cls != "restricted" {
		t.Fatalf("dry run modified row: cls=%q err=%v", cls, err)
	}

	// Default --apply updates ONLY legacyCons (1), leaving legacySvc untouched.
	var applyOut, applyErr bytes.Buffer
	err = runFixRestrictedEvidenceWithIO(ctx, []string{"--org", orgID, "--apply"}, &applyOut, &applyErr, func(context.Context) (*db.DB, error) {
		return db.Open(ctx, dbURL, false)
	})
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if !strings.Contains(applyOut.String(), "reclassified 1 file(s)") {
		t.Fatalf("unexpected apply output: %q", applyOut.String())
	}

	checkClass := func(id, want string) {
		t.Helper()
		var got string
		if err := pool.QueryRow(ctx, `select classification::text from evidence where id = $1`, id).Scan(&got); err != nil {
			t.Fatalf("query %s: %v", id, err)
		}
		if got != want {
			t.Fatalf("evidence %s classification = %q, want %q", id, got, want)
		}
	}
	checkClass(legacyCons, "internal")
	checkClass(legacySvc, "restricted")
	checkClass(withReason, "restricted")
	checkClass(withNamed, "restricted")
	checkClass(byLead, "restricted")
	checkClass(byOverrideLead, "restricted")
	checkClass(manuallyRestricted, "restricted")
	checkClass(byRemovedMember, "restricted")

	var rawMeta []byte
	if err := pool.QueryRow(ctx, `select metadata from audit_events where organisation_id = $1 and action = 'evidence.bulk_reclassified' order by created_at desc limit 1`, orgID).Scan(&rawMeta); err != nil {
		t.Fatalf("missing audit event: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(rawMeta, &meta); err != nil || int(meta["count"].(float64)) != 1 {
		t.Fatalf("unexpected audit metadata: %s", rawMeta)
	}

	// Opt-in --include-null-uploader --apply reclassifies legacySvc while still
	// preserving all intentionally restricted and removed-uploader files.
	var nullOut, nullErr bytes.Buffer
	if err := runFixRestrictedEvidenceWithIO(ctx, []string{"--org", orgID, "--include-null-uploader", "--apply"}, &nullOut, &nullErr, func(context.Context) (*db.DB, error) {
		return db.Open(ctx, dbURL, false)
	}); err != nil {
		t.Fatalf("include-null-uploader apply failed: %v", err)
	}
	if !strings.Contains(nullOut.String(), "reclassified 1 file(s)") {
		t.Fatalf("unexpected include-null-uploader output: %q", nullOut.String())
	}
	checkClass(legacySvc, "internal")
	checkClass(withReason, "restricted")
	checkClass(withNamed, "restricted")
	checkClass(byLead, "restricted")
	checkClass(byOverrideLead, "restricted")
	checkClass(manuallyRestricted, "restricted")
	checkClass(byRemovedMember, "restricted")

	// Subsequent run finds zero candidates.
	var secondOut, secondErr bytes.Buffer
	if err := runFixRestrictedEvidenceWithIO(ctx, []string{"--org", orgID, "--include-null-uploader", "--apply"}, &secondOut, &secondErr, func(context.Context) (*db.DB, error) {
		return db.Open(ctx, dbURL, false)
	}); err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if !strings.Contains(secondOut.String(), "No legacy default-restricted evidence files matched.") {
		t.Fatalf("unexpected second run output: %q", secondOut.String())
	}
}
