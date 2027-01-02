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
		`{"mfaMode":"optional","sso":{"protocol":"oidc","issuer":"https://idp.test","clientId":"public-client-id","clientSecretEncrypted":"enc-secret-must-not-export"},"scimDomains":[{"domain":"verify.test","token":"scim-dns-token-must-not-export","verifiedAt":"2026-12-29T00:00:00.000Z"}]}`)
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
				SSO         map[string]any   `json:"sso"`
				ScimDomains []map[string]any `json:"scimDomains"`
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
	if strings.Contains(migration.JSON, "enc-secret-must-not-export") || strings.Contains(data.JSON, "enc-secret-must-not-export") ||
		m.Organisation.SecurityPolicy.SSO["clientId"] != "public-client-id" || m.Organisation.SecurityPolicy.SSO["issuer"] != "https://idp.test" {
		t.Fatal("sso secret handling")
	}
	if strings.Contains(migration.JSON, "scim-dns-token-must-not-export") || strings.Contains(data.JSON, "scim-dns-token-must-not-export") {
		t.Fatal("scim domain verification token leaked into organisation export")
	}
	if len(m.Organisation.SecurityPolicy.ScimDomains) != 1 || m.Organisation.SecurityPolicy.ScimDomains[0]["domain"] != "verify.test" {
		t.Fatalf("scimDomains metadata lost: %+v", m.Organisation.SecurityPolicy.ScimDomains)
	}
	// Stripping scimDomains[*].token must also work when sso is absent.
	f.exec(`update organisations set security_policy = $2::jsonb where id = $1`, org,
		`{"mfaMode":"optional","scimDomains":[{"domain":"only-scim.test","token":"scim-only-secret-token"}]}`)
	var noSSO Export
	if err := f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
		var err error
		noSSO, err = f.svc.ExportOrganisation(ctx, admin, "data")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(noSSO.JSON, "scim-only-secret-token") || !strings.Contains(noSSO.JSON, "only-scim.test") {
		t.Fatalf("scim-only export secret stripping failed: %s", noSSO.JSON)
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
	if n := f.scalar(`select count(*) from audit_events where organisation_id = $1 and action in ('organisation.data_exported','organisation.migration_exported')`, org); n.(int64) != 3 {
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

func TestScannerImportHandlesOutOfRangeCVSSScores(t *testing.T) {
	f := newFixture(t)
	org := f.org("CVSS Bounds")
	adminID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}

	// Out-of-range CVSS in uploaded CSV must not crash Postgres numeric(3, 1).
	p := f.preview(admin, engagementID, []byte("title,severity,cvss,host\nOverflow CSV,high,100,app.test\nValid CSV,high,8.2,app.test"), "")
	ids := []string{p.Items[0].ID, p.Items[1].ID}
	applied, err := f.svc.ApplyScannerImport(f.ctx, admin, p.Run.ID, ids)
	if err != nil {
		t.Fatalf("apply with out-of-range CVSS failed: %v", err)
	}
	if len(applied) != 2 {
		t.Fatalf("applied %d items, want 2", len(applied))
	}
	var overflowScore, validScore *string
	if err := f.pool.QueryRow(f.ctx, `select cvss_score::text from findings where engagement_id = $1 and title = 'Overflow CSV'`, engagementID).Scan(&overflowScore); err != nil {
		t.Fatal(err)
	}
	if overflowScore != nil {
		t.Fatalf("overflow CVSS should store NULL, got %q", *overflowScore)
	}
	if err := f.pool.QueryRow(f.ctx, `select cvss_score::text from findings where engagement_id = $1 and title = 'Valid CSV'`, engagementID).Scan(&validScore); err != nil {
		t.Fatal(err)
	}
	if validScore == nil || *validScore != "8.2" {
		t.Fatalf("valid CVSS = %v, want 8.2", validScore)
	}

	// Pre-existing staged import_items with an out-of-range cvssScore in normalized
	// JSON must also apply cleanly (defence in depth in applyInScope).
	p2 := f.preview(admin, engagementID, []byte("title,severity,host\nStaged Overflow,medium,staged.test"), "")
	f.exec(`update import_items set normalized = jsonb_set(normalized, '{cvssScore}', '150'::jsonb) where id = $1`, p2.Items[0].ID)
	applied2, err := f.svc.ApplyScannerImport(f.ctx, admin, p2.Run.ID, []string{p2.Items[0].ID})
	if err != nil || len(applied2) != 1 {
		t.Fatalf("staged overflow apply: applied=%v err=%v", applied2, err)
	}
	var stagedScore *string
	if err := f.pool.QueryRow(f.ctx, `select cvss_score::text from findings where id = $1`, applied2[0].FindingID).Scan(&stagedScore); err != nil {
		t.Fatal(err)
	}
	if stagedScore != nil {
		t.Fatalf("staged overflow CVSS should store NULL, got %q", *stagedScore)
	}
}

func TestMigrationExportAndBundleUpsertPreserveFullFieldsRunbooksAndMatrices(t *testing.T) {
	f := newFixture(t)
	org := f.org("Roundtrip")
	adminID := f.user(org, "organisation_owner")
	clientID, engagementID := f.engagement(org)
	deletedClientID := newUUID()
	f.exec(`insert into clients (id, organisation_id, name, deleted_at) values ($1, $2, 'Deleted Client', now())`, deletedClientID, org)
	admin := authz.Actor{OrganisationID: org, UserID: adminID, Role: "organisation_owner"}

	findingID, templateID := newUUID(), newUUID()
	activeRunbookID, archivedRunbookID := newUUID(), newUUID()
	activeMatrixID, supersededMatrixID, deletedClientMatrixID := newUUID(), newUUID(), newUUID()

	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity,
  cvss_vector, cvss_score, reproduction_steps, "references", mappings)
values ($1, $2, $3, 'RT-1', 'Original finding', 'draft', 'medium', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 5.3, 'Old steps', array['https://old.example'], '[{"framework":"OWASP","control":"A01"}]'::jsonb)`,
		findingID, org, engagementID)
	f.exec(`insert into finding_templates (id, organisation_id, stable_key, version, title, summary, technical_description, severity, remediation, tags, "references")
values ($1, $2, 'rt-tmpl', 1, 'Original template', 'Old summary', 'Old tech', 'low', 'Old fix', array['old'], array['https://old.example'])`,
		templateID, org)
	f.exec(`insert into runbook_templates (id, organisation_id, name, description, assessment_types, tags, version, status, created_by)
values ($1, $2, 'Web Runbook', 'Active runbook', array['web'], array['owasp'], 1, 'published', $3)`,
		activeRunbookID, org, adminID)
	f.exec(`insert into runbook_templates (id, organisation_id, name, description, version, status, created_by, archived_at)
values ($1, $2, 'Archived Runbook', 'Should not export', 1, 'archived', $3, now())`,
		archivedRunbookID, org, adminID)
	f.exec(`insert into risk_matrices (id, organisation_id, client_id, name, definition, is_default, version, created_by)
values ($1, $2, $3, 'Client Matrix', '{"likelihood":["low"],"impact":["high"],"ratings":[]}'::jsonb, true, 2, $4)`,
		activeMatrixID, org, clientID, adminID)
	f.exec(`insert into risk_matrices (id, organisation_id, client_id, name, definition, is_default, version, created_by, superseded_at)
values ($1, $2, $3, 'Client Matrix', '{"likelihood":[],"impact":[],"ratings":[]}'::jsonb, false, 1, $4, now())`,
		supersededMatrixID, org, clientID, adminID)
	f.exec(`insert into risk_matrices (id, organisation_id, client_id, name, definition, is_default, version, created_by)
values ($1, $2, $3, 'Deleted Client Matrix', '{"likelihood":[],"impact":[],"ratings":[]}'::jsonb, false, 1, $4)`,
		deletedClientMatrixID, org, deletedClientID, adminID)

	var migration Export
	if err := f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
		var err error
		migration, err = f.svc.ExportOrganisation(ctx, admin, "migration")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var exported map[string]any
	if err := json.Unmarshal([]byte(migration.JSON), &exported); err != nil {
		t.Fatal(err)
	}
	runbooks, ok := exported["runbookTemplates"].([]any)
	if !ok || len(runbooks) != 1 || runbooks[0].(map[string]any)["id"] != activeRunbookID {
		t.Fatalf("exported runbookTemplates = %v, want only %s", exported["runbookTemplates"], activeRunbookID)
	}
	matrices, ok := exported["riskMatrices"].([]any)
	if !ok || len(matrices) != 1 || matrices[0].(map[string]any)["id"] != activeMatrixID {
		t.Fatalf("exported riskMatrices = %v, want only %s", exported["riskMatrices"], activeMatrixID)
	}

	// Edit finding + template fields in the exported bundle and re-import.
	findingObj := exported["findings"].([]any)[0].(map[string]any)
	findingObj["title"] = "Updated finding"
	findingObj["severity"] = "high"
	findingObj["cvssVector"] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	findingObj["cvssScore"] = "9.1"
	findingObj["reproductionSteps"] = "Step 1 -> Step 2"
	findingObj["proofOfConcept"] = "curl https://target.example"
	findingObj["businessImpact"] = "Account compromise"
	findingObj["technicalImpact"] = "Session hijack"
	findingObj["verificationGuidance"] = "Re-test token rotation"
	findingObj["cwe"] = "CWE-384"
	findingObj["owasp"] = "A07:2021"
	findingObj["cve"] = "CVE-2026-0001"
	findingObj["kev"] = true
	findingObj["references"] = []string{"https://new-ref.example"}
	findingObj["mappings"] = []map[string]any{{"framework": "ASD", "control": "ISM-0421"}}
	findingObj["attackTechniques"] = []string{"T1190"}
	findingObj["complianceTags"] = []string{"essential8"}

	tmplObj := exported["findingTemplates"].([]any)[0].(map[string]any)
	tmplObj["title"] = "Updated template"
	tmplObj["executiveDescription"] = "Updated exec"
	tmplObj["businessImpact"] = "Updated business"
	tmplObj["technicalImpact"] = "Updated technical"
	tmplObj["likelihood"] = "high"
	tmplObj["riskRationale"] = "Internet exposed"
	tmplObj["verificationSteps"] = "Confirm header"
	tmplObj["references"] = []string{"https://tmpl-ref.example"}
	tmplObj["tags"] = []string{"auth", "web"}
	tmplObj["assessmentTypes"] = []string{"web_app"}
	tmplObj["mappings"] = []map[string]any{{"framework": "OWASP", "control": "ASVS-2.1"}}

	editedRaw, err := json.Marshal(exported)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := f.svc.ImportOrganisationBundle(f.ctx, admin, string(editedRaw))
	if err != nil {
		t.Fatalf("re-import failed: %v", err)
	}
	if counts.Findings != 1 || counts.Templates != 1 || counts.Runbooks != 1 || counts.RiskMatrices != 1 {
		t.Fatalf("counts = %+v", counts)
	}

	var gotCVSS, gotVector, gotRepro, gotPoC, gotBiz, gotTech, gotVerif, gotCWE, gotOWASP, gotCVE, gotMappings string
	var gotKEV bool
	var gotRefs, gotAttack, gotCompliance []string
	if err := f.pool.QueryRow(f.ctx, `select cvss_score::text, cvss_vector, reproduction_steps, proof_of_concept,
  business_impact, technical_impact, verification_guidance, cwe, owasp, cve, kev, "references", mappings::text,
  attack_techniques, compliance_tags
from findings where id = $1`, findingID).Scan(
		&gotCVSS, &gotVector, &gotRepro, &gotPoC, &gotBiz, &gotTech, &gotVerif, &gotCWE, &gotOWASP, &gotCVE,
		&gotKEV, &gotRefs, &gotMappings, &gotAttack, &gotCompliance); err != nil {
		t.Fatal(err)
	}
	if gotCVSS != "9.1" || gotVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" ||
		gotRepro != "Step 1 -> Step 2" || gotPoC != "curl https://target.example" ||
		gotBiz != "Account compromise" || gotTech != "Session hijack" ||
		gotVerif != "Re-test token rotation" || gotCWE != "CWE-384" || gotOWASP != "A07:2021" ||
		gotCVE != "CVE-2026-0001" || !gotKEV || len(gotRefs) != 1 || gotRefs[0] != "https://new-ref.example" ||
		!strings.Contains(gotMappings, "ISM-0421") || len(gotAttack) != 1 || gotAttack[0] != "T1190" ||
		len(gotCompliance) != 1 || gotCompliance[0] != "essential8" {
		t.Fatalf("updated finding fields not persisted: cvss=%q refs=%v mappings=%s", gotCVSS, gotRefs, gotMappings)
	}

	var tExec, tBiz, tTech, tLike, tRat, tVerif, tMappings string
	var tRefs, tTags, tTypes []string
	if err := f.pool.QueryRow(f.ctx, `select executive_description, business_impact, technical_impact, likelihood,
  risk_rationale, verification_steps, "references", tags, assessment_types, mappings::text
from finding_templates where id = $1`, templateID).Scan(
		&tExec, &tBiz, &tTech, &tLike, &tRat, &tVerif, &tRefs, &tTags, &tTypes, &tMappings); err != nil {
		t.Fatal(err)
	}
	if tExec != "Updated exec" || tBiz != "Updated business" || tTech != "Updated technical" ||
		tLike != "high" || tRat != "Internet exposed" || tVerif != "Confirm header" ||
		len(tRefs) != 1 || tRefs[0] != "https://tmpl-ref.example" || len(tTags) != 2 ||
		len(tTypes) != 1 || tTypes[0] != "web_app" || !strings.Contains(tMappings, "ASVS-2.1") {
		t.Fatalf("updated template fields not persisted: exec=%q tags=%v mappings=%s", tExec, tTags, tMappings)
	}
}

func TestRedAndPurpleTeamRunbooksMigrationExportAndImport(t *testing.T) {
	f := newFixture(t)
	orgA := f.org("Runbooks A")
	orgB := f.org("Runbooks B")
	adminA := authz.Actor{OrganisationID: orgA, UserID: f.user(orgA, "organisation_owner"), Role: "organisation_owner"}
	adminB := authz.Actor{OrganisationID: orgB, UserID: f.user(orgB, "organisation_owner"), Role: "organisation_owner"}

	rawLib, err := os.ReadFile("../tooling/seed/data/runbook-library.json")
	if err != nil {
		t.Fatalf("read runbook-library.json: %v", err)
	}
	var lib []struct {
		Name            string   `json:"name"`
		Description     string   `json:"description"`
		AssessmentTypes []string `json:"assessmentTypes"`
		Tags            []string `json:"tags"`
		Steps           []struct {
			Title            string  `json:"title"`
			Procedure        string  `json:"procedure"`
			Objective        *string `json:"objective"`
			ExpectedEvidence *string `json:"expectedEvidence"`
			Required         *bool   `json:"required"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(rawLib, &lib); err != nil {
		t.Fatal(err)
	}

	wanted := map[string]int{
		"Red Team Exercise (ATT&CK Operations & Governance)":     12,
		"Purple Team Exercise (Detection Validation & Coverage)": 11,
	}
	inserted := 0
	for _, item := range lib {
		wantSteps, ok := wanted[item.Name]
		if !ok {
			continue
		}
		if len(item.Steps) != wantSteps {
			t.Fatalf("%q has %d steps, want %d", item.Name, len(item.Steps), wantSteps)
		}
		var tplID string
		if err := f.pool.QueryRow(f.ctx, `insert into runbook_templates (organisation_id, name, description, assessment_types, tags, version, status, created_by)
values ($1, $2, $3, $4, $5, 1, 'published', $6) returning id::text`,
			orgA, item.Name, item.Description, item.AssessmentTypes, item.Tags, adminA.UserID).Scan(&tplID); err != nil {
			t.Fatal(err)
		}
		for i, st := range item.Steps {
			req := true
			if st.Required != nil {
				req = *st.Required
			}
			f.exec(`insert into runbook_template_steps (organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, $4, $5, $6, $7, $8)`,
				orgA, tplID, i+1, st.Title, st.Objective, st.Procedure, st.ExpectedEvidence, req)
		}
		inserted++
	}
	if inserted != 2 {
		t.Fatalf("inserted %d target runbooks from library, want 2", inserted)
	}

	var exported Export
	if err := f.deps.DB.WithTenant(f.ctx, orgA, func(ctx context.Context) error {
		var err error
		exported, err = f.svc.ExportOrganisation(ctx, adminA, "migration")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Same-organisation re-import is clean and idempotent.
	sameCounts, err := f.svc.ImportOrganisationBundle(f.ctx, adminA, exported.JSON)
	if err != nil {
		t.Fatalf("same-org re-import: %v", err)
	}
	if sameCounts.Runbooks != 2 {
		t.Fatalf("same-org counts = %+v, want 2 runbooks", sameCounts)
	}

	// Cross-organisation handover import into orgB preserves both templates and all 23 steps.
	handoverCounts, err := f.svc.ImportOrganisationBundleWithOptions(f.ctx, adminB, exported.JSON, ImportOptions{AllowDifferentOrganisation: true})
	if err != nil {
		t.Fatalf("cross-org import: %v", err)
	}
	if handoverCounts.Runbooks != 2 {
		t.Fatalf("cross-org counts = %+v, want 2 runbooks", handoverCounts)
	}

	for name, wantSteps := range wanted {
		var stepCount int
		var hasObjective, hasEvidence bool
		var types []string
		if err := f.pool.QueryRow(f.ctx, `select rt.assessment_types,
  (select count(*)::int from runbook_template_steps s where s.template_id = rt.id),
  exists (select 1 from runbook_template_steps s where s.template_id = rt.id and coalesce(s.objective, '') <> ''),
  exists (select 1 from runbook_template_steps s where s.template_id = rt.id and coalesce(s.expected_evidence, '') <> '')
from runbook_templates rt
where rt.organisation_id = $1 and rt.name = $2`, orgB, name).Scan(&types, &stepCount, &hasObjective, &hasEvidence); err != nil {
			t.Fatalf("query imported %q in orgB: %v", name, err)
		}
		if stepCount != wantSteps || !hasObjective || !hasEvidence || len(types) != 1 {
			t.Fatalf("imported %q in orgB: steps=%d obj=%v ev=%v types=%v", name, stepCount, hasObjective, hasEvidence, types)
		}
	}
}
