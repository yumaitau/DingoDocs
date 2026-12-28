package importsexchange

// Ports src/server/services/data-exchange.integration.test.ts and
// data-exchange-safety.integration.test.ts. The global-search case of the
// former belongs to platform (services/global-search.ts) and is not here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

type fixture struct {
	t      *testing.T
	ctx    context.Context
	pool   *pgxpool.Pool
	deps   *app.Deps
	svc    *service
	events *events.Recorder
	orgs   []string
	users  []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg, err := config.FromEnv(func(name string) string {
		if name == "LOCAL_STORAGE_ROOT" {
			return root
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	checker := &authz.Checker{DB: database}
	recorder := &events.Recorder{}
	deps := &app.Deps{
		Config: cfg, DB: database, Checker: checker,
		Auth:  &authz.Resolver{DB: database, Checker: checker},
		Audit: &audit.Logger{DB: database}, Events: recorder, Services: &app.Services{},
	}
	f := &fixture{t: t, ctx: ctx, pool: pool, deps: deps, svc: &service{d: deps}, events: recorder}
	t.Cleanup(f.cleanup)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) scalar(sql string, args ...any) any {
	f.t.Helper()
	var v any
	if err := f.pool.QueryRow(f.ctx, sql, args...).Scan(&v); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func (f *fixture) org(name string) string {
	id := newUUID()
	f.exec(`insert into organisations (id, slug, name) values ($1, $2, $3)`, id, "exchange-"+id, name)
	f.orgs = append(f.orgs, id)
	return id
}

func (f *fixture) user(orgID, role string) string {
	id := newUUID()
	f.exec(`insert into users (id, name, email, email_verified) values ($1, 'User', $2, true)`, id, id+"@test.invalid")
	f.users = append(f.users, id)
	f.exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, $3, now())`, orgID, id, role)
	return id
}

func (f *fixture) engagement(orgID string) (clientID, engagementID string) {
	clientID, engagementID = newUUID(), newUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, $3)`, clientID, orgID, "Client "+clientID[:8])
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Engagement', $4, 'Web')`,
		engagementID, orgID, clientID, "ENG-"+engagementID[:8])
	return clientID, engagementID
}

func (f *fixture) cleanup() {
	ctx := f.ctx
	if len(f.orgs) > 0 {
		tx, err := f.pool.Begin(ctx)
		if err == nil {
			_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
			_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[])`, f.orgs)
			_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
			_ = tx.Commit(ctx)
		}
		// import_runs restrict deleting their source evidence; drop runs first.
		_, _ = f.pool.Exec(ctx, `delete from import_runs where organisation_id = any($1::uuid[])`, f.orgs)
		if _, err := f.pool.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, f.orgs); err != nil {
			f.t.Errorf("cleanup organisations: %v", err)
		}
	}
	if len(f.users) > 0 {
		_, _ = f.pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, f.users)
	}
	f.pool.Close()
}

func csvBytes(rows ...string) []byte {
	return []byte("id,title,severity,host,description\n" + strings.Join(rows, "\n"))
}

func (f *fixture) preview(actor authz.Actor, engagementID string, source []byte, attemptID string) *Preview {
	f.t.Helper()
	p, err := f.svc.PreviewScannerImport(f.ctx, actor, PreviewInput{
		EngagementID: engagementID, Adapter: "csv", Filename: "scan.csv", MediaType: "text/csv", Bytes: source, AttemptID: attemptID,
	}, "preview")
	if err != nil {
		f.t.Fatalf("preview: %v", err)
	}
	return p
}

func isExchangeScope(err error) bool {
	e, ok := apperr.As(err)
	return ok && e.Name == "ExchangeScopeError"
}

func TestPreviewApplyAndDuplicateDetection(t *testing.T) {
	f := newFixture(t)
	orgA, orgB := f.org("Exchange A"), f.org("Exchange B")
	adminID := f.user(orgA, "organisation_owner")
	outsiderID := f.user(orgB, "organisation_owner")
	_, engagementID := f.engagement(orgA)
	admin := authz.Actor{OrganisationID: orgA, UserID: adminID, Role: "organisation_owner"}

	source := []byte("id,title,severity,host,description\nscan-1' OR 1=1 --,Imported issue,high,app.test,Scanner detail\nscan-2,Skipped issue,low,skip.test,Skip me")
	preview := f.preview(admin, engagementID, source, "")
	if s := preview.Run.ParsedSummary(); s.Total != 2 || s.New != 2 || s.Duplicate != 0 {
		t.Fatalf("summary %+v", s)
	}
	if preview.SourceEvidence.Classification != "internal" || !preview.SourceEvidence.Immutable {
		t.Fatalf("source evidence %+v", preview.SourceEvidence)
	}
	if immutable := f.scalar(`select immutable from evidence where id = $1`, preview.SourceEvidence.ID); immutable != true {
		t.Fatal("evidence row must be immutable")
	}
	applied, err := f.svc.ApplyScannerImport(f.ctx, admin, preview.Run.ID, []string{preview.Items[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 {
		t.Fatalf("applied %d", len(applied))
	}
	var title, severity, provenance string
	if err := f.pool.QueryRow(f.ctx, `select title, severity::text, source_provenance::text from findings where id = $1`, applied[0].FindingID).Scan(&title, &severity, &provenance); err != nil {
		t.Fatal(err)
	}
	var prov map[string]any
	_ = json.Unmarshal([]byte(provenance), &prov)
	if title != "Imported issue" || severity != "high" || prov["adapter"] != "csv" || prov["importRunId"] != preview.Run.ID || prov["externalId"] != "scan-1' OR 1=1 --" {
		t.Fatalf("finding %s %s %s", title, severity, provenance)
	}
	if len(f.events.Events) != 1 || f.events.Events[0].EventType != "import.applied" || f.events.Events[0].Title != "Scanner import applied (1 findings)" {
		t.Fatalf("events %+v", f.events.Events)
	}

	duplicate := f.preview(admin, engagementID, source, "")
	var found bool
	for _, item := range duplicate.Items {
		if item.Title == "Imported issue" {
			found = true
			if item.Action != "duplicate" || item.Selected {
				t.Fatalf("duplicate item %+v", item)
			}
		}
	}
	if !found {
		t.Fatal("duplicate item missing")
	}
	_, err = f.svc.ApplyScannerImport(f.ctx, authz.Actor{OrganisationID: orgB, UserID: outsiderID}, preview.Run.ID, nil)
	if !isExchangeScope(err) {
		t.Fatalf("cross-tenant apply: %v", err)
	}
	// audit trail
	if n := f.scalar(`select count(*) from audit_events where organisation_id = $1 and action in ('import.previewed','import.applied','evidence.uploaded')`, orgA); n.(int64) != 5 {
		t.Fatalf("audit rows %v", n)
	} // A false positive someone removed does not come back with the next scan.
	f.exec(`update findings set deleted_at = now(), identifier = identifier || '-x' where id = $1`, applied[0].FindingID)
	for _, item := range f.preview(admin, engagementID, source, "").Items {
		if item.Title == "Imported issue" && (item.Action != "duplicate" || item.Selected) {
			t.Fatalf("a removed finding was offered again: %+v", item)
		}
	}
	f.exec(`update findings set deleted_at = null, identifier = left(identifier, -2) where id = $1`, applied[0].FindingID)

}

func TestIngestCreatesDraftsAndJournalNote(t *testing.T) {
	f := newFixture(t)
	org := f.org("Ingest")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	source := []byte(`{"template-id":"exposed-panel","info":{"name":"Exposed admin panel","severity":"medium","description":"Admin console is reachable."},"host":"https://portal.test","port":"443"}`)
	in := IngestInput{EngagementID: engagementID, Adapter: "nuclei", Filename: "nuclei.json", Bytes: source, AttemptID: newUUID()}
	var wg sync.WaitGroup
	results := make([]*Ingested, 2)
	errs := make([]error, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = f.svc.IngestScannerImport(f.ctx, admin, in)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	ingested, replay := results[0], results[1]
	if replay.Run.ID != ingested.Run.ID || replay.NoteID != ingested.NoteID || replay.TimelineID != ingested.TimelineID {
		t.Fatal("replay must return the same run, note and timeline")
	}
	a, _ := json.Marshal(ingested)
	b, _ := json.Marshal(replay)
	if string(a) != string(b) {
		t.Fatalf("replay differs\n%s\n%s", a, b)
	}
	if replay.Run.Status != "applied" || ingested.Publication != "draft" || len(ingested.Applied) != 1 {
		t.Fatalf("ingested %+v", ingested)
	}
	var kind, visibility string
	if err := f.pool.QueryRow(f.ctx, `select kind, visibility from notes where id = $1`, ingested.NoteID).Scan(&kind, &visibility); err != nil {
		t.Fatal(err)
	}
	if kind != "testing_journal" || visibility != "team" || !strings.Contains(ingested.Summary.Note, "remain draft") {
		t.Fatalf("note %s %s %q", kind, visibility, ingested.Summary.Note)
	}
	var title, status, severity string
	if err := f.pool.QueryRow(f.ctx, `select title, status::text, severity::text from findings where id = $1`, ingested.Applied[0].FindingID).Scan(&title, &status, &severity); err != nil {
		t.Fatal(err)
	}
	if title != "Exposed admin panel" || status != "draft" || severity != "medium" {
		t.Fatal(title, status, severity)
	}
	if n := f.scalar(`select count(*) from audit_events where organisation_id = $1 and action = 'import.ingested'`, org); n.(int64) != 1 {
		t.Fatalf("ingest receipts %v", n)
	}
}

func TestStagesTenThousandRecordsAndReusesAttempt(t *testing.T) {
	f := newFixture(t)
	org := f.org("Large")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	lines := []string{"title"}
	for n := 0; n < 10000; n++ {
		lines = append(lines, fmt.Sprintf("Observation %d", n))
	}
	source := []byte(strings.Join(lines, "\n"))
	attemptID := newUUID()
	in := PreviewInput{EngagementID: engagementID, Adapter: "csv", Filename: "large.csv", MediaType: "text/csv", Bytes: source, AttemptID: attemptID}
	preview, err := f.svc.PreviewScannerImport(f.ctx, admin, in, "preview")
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Items) != 10000 || preview.Run.ParsedSummary().New != 10000 {
		t.Fatalf("items %d", len(preview.Items))
	}
	replay, err := f.svc.PreviewScannerImport(f.ctx, admin, in, "preview")
	if err != nil {
		t.Fatal(err)
	}
	if replay.SourceEvidence.ID != preview.SourceEvidence.ID {
		t.Fatal("same attempt must reuse source evidence")
	}
	in.Bytes = []byte("title\nchanged")
	if _, err := f.svc.PreviewScannerImport(f.ctx, admin, in, "preview"); err == nil || !strings.Contains(err.Error(), "different source") {
		t.Fatalf("got %v", err)
	}
}

func TestSoftDeletedImportedFindingIsDuplicate(t *testing.T) {
	f := newFixture(t)
	org := f.org("Safety")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	source := csvBytes("sd-1,Soft deleted issue,high,sd.test,Detail")
	first := f.preview(admin, engagementID, source, "")
	created, err := f.svc.ApplyScannerImport(f.ctx, admin, first.Run.ID, []string{first.Items[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`update findings set deleted_at = now() where id = $1`, created[0].FindingID)
	again := f.preview(admin, engagementID, source, "")
	if again.Items[0].Action != "duplicate" || again.Items[0].Selected {
		t.Fatalf("%+v", again.Items[0])
	}
	applied, err := f.svc.ApplyScannerImport(f.ctx, admin, again.Run.ID, []string{})
	if err != nil || len(applied) != 0 {
		t.Fatalf("%v %v", applied, err)
	}
}

func TestSkipsIdentifierTakenBetweenPreviews(t *testing.T) {
	f := newFixture(t)
	org := f.org("Safety")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	source := csvBytes("race-1,Raced issue,medium,race.test,Detail")
	a := f.preview(admin, engagementID, source, "")
	b := f.preview(admin, engagementID, source, "")
	if b.Items[0].Action != "create" {
		t.Fatal(b.Items[0].Action)
	}
	if _, err := f.svc.ApplyScannerImport(f.ctx, admin, a.Run.ID, []string{a.Items[0].ID}); err != nil {
		t.Fatal(err)
	}
	applied, err := f.svc.ApplyScannerImport(f.ctx, admin, b.Run.ID, []string{b.Items[0].ID})
	if err != nil || len(applied) != 0 {
		t.Fatalf("%v %v", applied, err)
	}
	var action string
	var selected bool
	if err := f.pool.QueryRow(f.ctx, `select action, selected from import_items where id = $1`, b.Items[0].ID).Scan(&action, &selected); err != nil {
		t.Fatal(err)
	}
	if action != "duplicate" || selected {
		t.Fatal(action, selected)
	}
	if status := f.scalar(`select status from import_runs where id = $1`, b.Run.ID); status != "applied" {
		t.Fatal(status)
	}
}

func TestSerialisesConcurrentApplies(t *testing.T) {
	f := newFixture(t)
	org := f.org("Safety")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	p := f.preview(admin, engagementID, csvBytes("conc-1,Concurrent issue,low,conc.test,Detail"), "")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = f.svc.ApplyScannerImport(f.ctx, admin, p.Run.ID, []string{p.Items[0].ID})
		}(i)
	}
	wg.Wait()
	ok, scope := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case isExchangeScope(err):
			scope++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || scope != 1 {
		t.Fatalf("ok=%d scope=%d", ok, scope)
	}
	if n := f.scalar(`select count(*) from findings where engagement_id = $1 and source_fingerprint = $2`, engagementID, p.Items[0].Fingerprint); n.(int64) != 1 {
		t.Fatalf("findings %v", n)
	}
}

func TestAppliesLargeImportInBulk(t *testing.T) {
	f := newFixture(t)
	org := f.org("Bulk")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	const total = 5000
	var lines []string
	for i := 0; i < total; i++ {
		lines = append(lines, fmt.Sprintf("bulk-%d,Bulk issue %d,medium,bulk-%d.test,Detail", i, i, i%50))
	}
	p := f.preview(admin, engagementID, csvBytes(lines...), "")
	if len(p.Items) != total {
		t.Fatal(len(p.Items))
	}
	ids := make([]string, len(p.Items))
	for i, item := range p.Items {
		ids[i] = item.ID
	}
	started := time.Now()
	applied, err := f.svc.ApplyScannerImport(f.ctx, admin, p.Run.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("bulk apply of %d items took %s", total, time.Since(started))
	if len(applied) != total {
		t.Fatal(len(applied))
	}
	assets := map[string]bool{}
	for _, a := range applied {
		if a.AssetID != nil {
			assets[*a.AssetID] = true
		}
	}
	if len(assets) != 50 {
		t.Fatalf("assets %d", len(assets))
	}
	if n := f.scalar(`select count(*) from finding_assets fa join findings f on f.id = fa.finding_id
where f.engagement_id = $1 and f.source_provenance->>'importRunId' = $2`, engagementID, p.Run.ID); n.(int64) != total {
		t.Fatalf("linked %v", n)
	}
	if n := f.scalar(`select count(*) from import_items where import_run_id = $1 and (finding_id is null or applied_at is null)`, p.Run.ID); n.(int64) != 0 {
		t.Fatalf("pending %v", n)
	}
}

func TestBundleImportsDraftsAndNeverOverwritesReviewedWork(t *testing.T) {
	f := newFixture(t)
	org := f.org("Bundle")
	adminID := f.user(org, "organisation_owner")
	clientID, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	liveID, publishedID, newID := newUUID(), newUUID(), newUUID()
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity) values ($1, $2, $3, 'LIVE-1', 'Live finding', 'draft', 'high')`, liveID, org, engagementID)
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, client_visible, published_at, approved_version)
values ($1, $2, $3, 'PUB-1', 'Published finding', 'published', 'critical', true, now(), 1)`, publishedID, org, engagementID)
	bundle := fmt.Sprintf(`{"organisation":{"id":%q},"clients":[{"id":%q,"name":"Live Client"}],
"engagements":[{"id":%q,"clientId":%q,"name":"Live Engagement","reference":"LIVE","type":"Web"}],
"findings":[
 {"id":%q,"engagementId":%q,"identifier":"LIVE-1","title":"Live finding (imported edit)","status":"published","severity":"medium"},
 {"id":%q,"engagementId":%q,"identifier":"PUB-1","title":"Tampered published finding","status":"draft","severity":"low"},
 {"id":%q,"engagementId":%q,"identifier":"NEW-1","title":"Smuggled published finding","status":"published","severity":"high","clientVisible":true,"publishedAt":"2026-01-01T00:00:00.000Z","approvedVersion":3}]}`,
		org, clientID, engagementID, clientID, liveID, engagementID, publishedID, engagementID, newID, engagementID)
	counts, err := f.svc.ImportOrganisationBundle(f.ctx, admin, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Findings != 2 || counts.FindingsSkipped != 1 {
		t.Fatalf("%+v", counts)
	}
	type row struct {
		id, title, status, severity string
		clientVisible               bool
		version                     int
		publishedAt                 *time.Time
		approvedVersion             *int
	}
	read := func(identifier string) row {
		var r row
		if err := f.pool.QueryRow(f.ctx, `select id, title, status::text, severity::text, client_visible, version, published_at, approved_version
from findings where engagement_id = $1 and identifier = $2`, engagementID, identifier).Scan(&r.id, &r.title, &r.status, &r.severity, &r.clientVisible, &r.version, &r.publishedAt, &r.approvedVersion); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := read("PUB-1"); r.title != "Published finding" || r.status != "published" || r.severity != "critical" || !r.clientVisible || r.version != 1 {
		t.Fatalf("published %+v", r)
	}
	created := read("NEW-1")
	if created.status != "draft" || created.clientVisible || created.publishedAt != nil || created.approvedVersion != nil {
		t.Fatalf("created %+v", created)
	}
	if r := read("LIVE-1"); r.title != "Live finding (imported edit)" || r.status != "draft" || r.version != 2 {
		t.Fatalf("live %+v", r)
	}
	var version int
	var snapshotTitle string
	if err := f.pool.QueryRow(f.ctx, `select version, snapshot->>'title' from finding_versions where finding_id = $1`, liveID).Scan(&version, &snapshotTitle); err != nil {
		t.Fatal(err)
	}
	if version != 1 || snapshotTitle != "Live finding" {
		t.Fatal(version, snapshotTitle)
	}
	rows, err := f.pool.Query(f.ctx, `select target_id, action from audit_events where organisation_id = $1 and target_id = any($2)`, org, []string{liveID, publishedID, created.id})
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]string{}
	for rows.Next() {
		var target, action string
		_ = rows.Scan(&target, &action)
		actions[target] = action
	}
	rows.Close()
	if len(actions) != 2 || actions[liveID] != "finding.import_updated" || actions[created.id] != "finding.imported" {
		t.Fatalf("audits %v", actions)
	}
	if got := importMessage(counts); got != "Imported clients=1 engagements=1 findings=2 templates=0 runbooks=0 matrices=0 (evidence binaries skipped=0)" {
		t.Fatal(got)
	}
	// Mismatched organisation and checksum are refused.
	if _, err := f.svc.ImportOrganisationBundle(f.ctx, admin, `{"organisation":{"id":"`+newUUID()+`"}}`); err == nil || !strings.Contains(err.Error(), "does not match the active organisation") {
		t.Fatalf("got %v", err)
	}
	if _, err := f.svc.ImportOrganisationBundle(f.ctx, admin, `{"checksum":"bad","organisation":{"id":"`+org+`"}}`); err == nil || err.Error() != "Organisation bundle checksum mismatch" {
		t.Fatalf("got %v", err)
	}
}

func TestExportOmitsSecretsPrivateAndDeletedRows(t *testing.T) {
	f := newFixture(t)
	org := f.org("Export")
	adminID := f.user(org, "organisation_owner")
	f.exec(`update organisations set security_policy = $2::jsonb where id = $1`, org,
		`{"mfaMode":"optional","sso":{"protocol":"oidc","issuer":"https://idp.test","clientId":"public-client-id","clientSecretEncrypted":"enc-secret-must-not-export"}}`)
	clientID, engagementID := f.engagement(org)
	deletedClient, orphanEngagement := newUUID(), newUUID()
	f.exec(`insert into clients (id, organisation_id, name, deleted_at) values ($1, $2, 'Deleted Client', now())`, deletedClient, org)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Orphan', 'ORPH', 'Web')`, orphanEngagement, org, deletedClient)
	liveFinding, deletedFinding, orphanFinding := newUUID(), newUUID(), newUUID()
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, cvss_score) values ($1, $2, $3, 'LIVE-1', 'Live finding', 'draft', 'high', 7.5)`, liveFinding, org, engagementID)
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, deleted_at) values ($1, $2, $3, 'DEL-1', 'Deleted finding', 'draft', 'high', now())`, deletedFinding, org, engagementID)
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity) values ($1, $2, $3, 'ORPH-1', 'Orphan finding', 'draft', 'low')`, orphanFinding, org, orphanEngagement)
	f.exec(`insert into notes (organisation_id, engagement_id, title, content, visibility, author_id) values ($1, $2, 'Team note', '{}', 'team', $3), ($1, $2, 'Private note', '{}', 'private', $3)`, org, engagementID, adminID)
	f.exec(`insert into comments (organisation_id, target_type, target_id, body, visibility, author_id) values
($1, 'finding', $2, 'team comment', 'team', $4), ($1, 'finding', $2, 'private comment', 'private', $4), ($1, 'finding', $3, 'comment on deleted finding', 'team', $4)`,
		org, liveFinding, deletedFinding, adminID)
	_ = clientID
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}

	var data, migration Export
	err := f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
		var err error
		if data, err = f.svc.ExportOrganisation(ctx, admin, "data"); err != nil {
			return err
		}
		migration, err = f.svc.ExportOrganisation(ctx, admin, "migration")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(data.JSON), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["format"] != "dingodocs-organisation" || payload["mode"] != "data" {
		t.Fatal(payload["format"], payload["mode"])
	}
	for _, key := range []string{"engagements", "findings", "evidence", "assets", "scopeVersions", "scopeItems", "reports", "tasks", "auditEvents", "timeEntries"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	if _, ok := payload["members"]; ok {
		t.Fatal("data export must not include members")
	}
	if strings.Contains(data.JSON, "storageKey") || len(data.Checksum) != 64 {
		t.Fatal("storage locator or checksum")
	}
	if !strings.HasPrefix(data.JSON, "{\n  \"format\": \"dingodocs-organisation\",\n  \"version\": 1,\n  \"mode\": \"data\",") {
		t.Fatalf("key order/indent: %.120s", data.JSON)
	}
	if !strings.Contains(data.JSON, `"cvssScore": "7.5"`) {
		t.Fatal("numeric columns export as strings")
	}
	var m struct {
		Organisation struct {
			SecurityPolicy struct {
				SSO map[string]any `json:"sso"`
			} `json:"securityPolicy"`
		} `json:"organisation"`
		Clients, Engagements, Findings []struct {
			ID        string  `json:"id"`
			DeletedAt *string `json:"deletedAt"`
		}
		Notes []struct {
			Title string `json:"title"`
		} `json:"notes"`
		Comments []struct {
			Body string `json:"body"`
		} `json:"comments"`
		Members          []any `json:"members"`
		FindingTemplates []any `json:"findingTemplates"`
	}
	if err := json.Unmarshal([]byte(migration.JSON), &m); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(migration.JSON, "enc-secret-must-not-export") || m.Organisation.SecurityPolicy.SSO["clientId"] != "public-client-id" || m.Organisation.SecurityPolicy.SSO["issuer"] != "https://idp.test" {
		t.Fatal("sso secret handling")
	}
	if len(m.Clients) != 1 || m.Clients[0].ID != clientID || len(m.Engagements) != 1 || m.Engagements[0].ID != engagementID {
		t.Fatalf("clients/engagements %+v %+v", m.Clients, m.Engagements)
	}
	if len(m.Findings) != 1 || m.Findings[0].ID != liveFinding || m.Findings[0].DeletedAt != nil {
		t.Fatalf("findings %+v", m.Findings)
	}
	if len(m.Notes) != 1 || m.Notes[0].Title != "Team note" || len(m.Comments) != 1 || m.Comments[0].Body != "team comment" {
		t.Fatalf("notes %+v comments %+v", m.Notes, m.Comments)
	}
	if len(m.Members) != 1 || m.FindingTemplates == nil {
		t.Fatal("migration superset")
	}
	if n := f.scalar(`select count(*) from audit_events where organisation_id = $1 and action in ('organisation.data_exported','organisation.migration_exported')`, org); n.(int64) != 2 {
		t.Fatalf("export audits %v", n)
	}
}

func TestPreviewRefusesArchivedEngagementAndParseErrors(t *testing.T) {
	f := newFixture(t)
	org := f.org("Guards")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	_, err := f.svc.PreviewScannerImport(f.ctx, admin, PreviewInput{EngagementID: engagementID, Adapter: "json", Filename: "x.json", MediaType: "application/json", Bytes: []byte(`{"findings":[]}`)}, "preview")
	if e, ok := apperr.As(err); !ok || e.Message != "No supported json records were found" {
		t.Fatalf("got %v", err)
	}
	f.exec(`update engagements set status = 'archived' where id = $1`, engagementID)
	_, err = f.svc.PreviewScannerImport(f.ctx, admin, PreviewInput{EngagementID: engagementID, Adapter: "csv", Filename: "x.csv", MediaType: "text/csv", Bytes: csvBytes("1,A,low,a.test,d")}, "preview")
	if e, ok := apperr.As(err); !ok || e.Status != 409 {
		t.Fatalf("archived: %v", err)
	}
	_, err = f.svc.PreviewScannerImport(f.ctx, admin, PreviewInput{EngagementID: newUUID(), Adapter: "csv", Filename: "x.csv", MediaType: "text/csv", Bytes: csvBytes("1,A,low,a.test,d")}, "preview")
	if !isExchangeScope(err) {
		t.Fatalf("missing engagement: %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatal("unexpected")
	}
}

func TestBundleImportPreservesArchivedEngagementsAndRejectsNonStringChecksum(t *testing.T) {
	f := newFixture(t)
	org := f.org("Bundle Archived")
	adminID := f.user(org, "organisation_owner")
	clientID, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}

	f.exec(`update engagements set name = 'Frozen Engagement', status = 'archived', archived_at = now() where id = $1`, engagementID)
	existingFindingID := newUUID()
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity) values ($1, $2, $3, 'ARC-1', 'Archived draft', 'draft', 'high')`, existingFindingID, org, engagementID)

	bundle := fmt.Sprintf(`{"organisation":{"id":%q},"clients":[{"id":%q,"name":"Archived Client"}],
"engagements":[{"id":%q,"clientId":%q,"name":"Reopened Engagement","reference":"REOPEN","type":"Web","status":"testing"}],
"findings":[
  {"id":%q,"engagementId":%q,"identifier":"ARC-1","title":"Tampered archived draft","severity":"low"},
  {"id":%q,"engagementId":%q,"identifier":"ARC-2","title":"Injected finding","severity":"critical"}
]}`, org, clientID, engagementID, clientID, existingFindingID, engagementID, newUUID(), engagementID)

	counts, err := f.svc.ImportOrganisationBundle(f.ctx, admin, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Clients != 1 || counts.Engagements != 0 || counts.Findings != 0 || counts.FindingsSkipped != 2 {
		t.Fatalf("archived bundle counts = %+v, want clients=1 engagements=0 findings=0 skipped=2", counts)
	}
	var engName, engStatus string
	var archivedAt *time.Time
	if err := f.pool.QueryRow(f.ctx, `select name, status::text, archived_at from engagements where id = $1`, engagementID).Scan(&engName, &engStatus, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if engName != "Frozen Engagement" || engStatus != "archived" || archivedAt == nil {
		t.Fatalf("archived engagement mutated: name=%q status=%q archivedAt=%v", engName, engStatus, archivedAt)
	}
	if n := f.scalar(`select count(*) from findings where engagement_id = $1`, engagementID); n.(int64) != 1 {
		t.Fatalf("findings injected into archived engagement: count=%v", n)
	}
	if title := f.scalar(`select title from findings where id = $1`, existingFindingID); title != "Archived draft" {
		t.Fatalf("existing finding on archived engagement mutated: %v", title)
	}

	// A crafted bundle must not reparent or overwrite a finding from an archived or
	// sibling engagement by targeting its ID at a different writable engagement.
	writableEngID := newUUID()
	otherActiveEngID := newUUID()
	otherFindingID := newUUID()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values
($1, $3, $4, 'Writable Engagement', 'WRIT-1', 'Web', 'testing'),
($2, $3, $4, 'Other Active Engagement', 'OTH-1', 'Web', 'testing')`, writableEngID, otherActiveEngID, org, clientID)
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity) values ($1, $2, $3, 'OTH-1', 'Sibling draft', 'draft', 'medium')`, otherFindingID, org, otherActiveEngID)

	reparentBundle := fmt.Sprintf(`{"organisation":{"id":%q},"clients":[{"id":%q,"name":"Archived Client"}],
"engagements":[{"id":%q,"clientId":%q,"name":"Writable Engagement","reference":"WRIT-1","type":"Web","status":"testing"}],
"findings":[
  {"id":%q,"engagementId":%q,"identifier":"ARC-1","title":"Stolen from archived","severity":"low"},
  {"id":%q,"engagementId":%q,"identifier":"OTH-1","title":"Stolen from sibling","severity":"low"}
]}`, org, clientID, writableEngID, clientID, existingFindingID, writableEngID, otherFindingID, writableEngID)
	reparentCounts, err := f.svc.ImportOrganisationBundle(f.ctx, admin, reparentBundle)
	if err != nil {
		t.Fatal(err)
	}
	if reparentCounts.Findings != 0 || reparentCounts.FindingsSkipped != 2 {
		t.Fatalf("reparent bundle counts = %+v, want findings=0 skipped=2", reparentCounts)
	}
	if gotEng := f.scalar(`select engagement_id::text from findings where id = $1`, existingFindingID); gotEng != engagementID {
		t.Fatalf("archived finding moved to %v, want %s", gotEng, engagementID)
	}
	if gotTitle := f.scalar(`select title from findings where id = $1`, existingFindingID); gotTitle != "Archived draft" {
		t.Fatalf("archived finding title mutated to %v", gotTitle)
	}
	if gotEng := f.scalar(`select engagement_id::text from findings where id = $1`, otherFindingID); gotEng != otherActiveEngID {
		t.Fatalf("sibling finding moved to %v, want %s", gotEng, otherActiveEngID)
	}
	if gotTitle := f.scalar(`select title from findings where id = $1`, otherFindingID); gotTitle != "Sibling draft" {
		t.Fatalf("sibling finding title mutated to %v", gotTitle)
	}

	// Non-string truthy checksum values must still be rejected cleanly.
	for _, raw := range []string{
		`{"checksum":true,"organisation":{"id":"` + org + `"}}`,
		`{"checksum":123,"organisation":{"id":"` + org + `"}}`,
		`{"checksum":["abc"],"organisation":{"id":"` + org + `"}}`,
	} {
		if _, err := f.svc.ImportOrganisationBundle(f.ctx, admin, raw); err == nil || err.Error() != "Organisation bundle checksum mismatch" {
			t.Fatalf("checksum %s => %v", raw, err)
		}
	}
}

func TestApplyRefusesEngagementArchivedAfterPreview(t *testing.T) {
	f := newFixture(t)
	org := f.org("Apply Archived")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}

	p := f.preview(admin, engagementID, csvBytes("arch-1,Archived after preview,high,arch.test,Detail"), "")
	f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, engagementID)

	_, err := f.svc.ApplyScannerImport(f.ctx, admin, p.Run.ID, []string{p.Items[0].ID})
	if e, ok := apperr.As(err); !ok || e.Name != "EngagementReadOnlyError" || e.Status != 409 {
		t.Fatalf("apply on archived engagement = %v, want 409 EngagementReadOnlyError", err)
	}
	if status := f.scalar(`select status from import_runs where id = $1`, p.Run.ID); status != "previewed" {
		t.Fatalf("run status changed to %v", status)
	}
	if n := f.scalar(`select count(*) from findings where engagement_id = $1`, engagementID); n.(int64) != 0 {
		t.Fatalf("unexpected findings created: %v", n)
	}
}

func TestImportsEnforceEngagementAccessAndActiveClient(t *testing.T) {
	f := newFixture(t)
	org := f.org("Import Access")
	adminID := f.user(org, "organisation_owner")
	unassignedID := f.user(org, "consultant")
	clientID, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}
	unassigned := authz.Actor{OrganisationID: org, UserID: unassignedID, Role: "consultant"}

	p := f.preview(admin, engagementID, csvBytes("acc-1,Scoped finding,high,app.test,Detail"), "")

	// An unassigned consultant must not be able to apply an import run directly,
	// whether the run is still previewed or already applied.
	if _, err := f.svc.ApplyScannerImport(f.ctx, unassigned, p.Run.ID, []string{p.Items[0].ID}); err == nil {
		t.Fatal("unassigned consultant applied scanner import")
	}
	_, appliedEngID := f.engagement(org)
	appliedRun := f.preview(admin, appliedEngID, csvBytes("acc-applied,Already applied,low,app.test,Detail"), "")
	if _, err := f.svc.ApplyScannerImport(f.ctx, admin, appliedRun.Run.ID, []string{appliedRun.Items[0].ID}); err != nil {
		t.Fatalf("admin apply: %v", err)
	}
	if _, err := f.svc.ApplyScannerImport(f.ctx, unassigned, appliedRun.Run.ID, []string{appliedRun.Items[0].ID}); err == nil {
		t.Fatal("unassigned consultant applied already-applied run")
	} else if e, ok := apperr.As(err); !ok || e.Name != "EngagementAccessError" {
		t.Fatalf("unassigned consultant on applied run = %v, want EngagementAccessError", err)
	}

	// Soft-deleting the client must block preview lookup, apply, new previews, and ingest.
	f.exec(`update clients set deleted_at = now() where id = $1`, clientID)
	if err := f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
		_, _, err := f.svc.GetImportPreview(ctx, admin, p.Run.ID)
		return err
	}); !isExchangeScope(err) {
		t.Fatalf("GetImportPreview on deleted client = %v, want ExchangeScopeError", err)
	}
	if _, err := f.svc.ApplyScannerImport(f.ctx, admin, p.Run.ID, []string{p.Items[0].ID}); !isExchangeScope(err) {
		t.Fatalf("ApplyScannerImport on deleted client = %v, want ExchangeScopeError", err)
	}
	if _, err := f.svc.PreviewScannerImport(f.ctx, admin, PreviewInput{
		EngagementID: engagementID, Adapter: "csv", Filename: "scan2.csv", MediaType: "text/csv",
		Bytes: csvBytes("acc-2,Deleted client scan,low,app.test,Detail"),
	}, "preview"); !isExchangeScope(err) {
		t.Fatalf("PreviewScannerImport on deleted client = %v, want ExchangeScopeError", err)
	}
	if n := f.scalar(`select count(*) from findings where engagement_id = $1`, engagementID); n.(int64) != 0 {
		t.Fatalf("findings created on deleted client engagement: %v", n)
	}
}
