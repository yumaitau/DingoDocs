package findings

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
	"dingodocs/internal/storage"
)

// Cross-domain port behaviour: Evidence.UploadWith (imports-exchange's
// atomic scanner ingest), evidence.scan handler registration, domain events
// for retests, and the presigned 303 download path for object stores.

// recordingStore wraps LocalStorage and records deletes/destroys; it can
// also act as a Presigner.
type recordingStore struct {
	LocalStorage
	mu        sync.Mutex
	deleted   []string
	presign   bool
	presigned []string
}

func (s *recordingStore) Name() string { return "local" }

func (s *recordingStore) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	s.deleted = append(s.deleted, key)
	s.mu.Unlock()
	return s.LocalStorage.Delete(ctx, key)
}

type presigningStore struct{ *recordingStore }

func (s presigningStore) CreateDownloadURL(_ context.Context, key string, expires time.Duration, o storage.DownloadURLOptions) (string, error) {
	s.mu.Lock()
	s.presigned = append(s.presigned, key+"|"+expires.String()+"|"+o.Filename+"|"+o.ContentType)
	s.mu.Unlock()
	return "https://objects.example/" + key + "?sig=abc", nil
}

var _ storage.Presigner = presigningStore{}

// structural port, as a consumer outside this package would declare it.
type evidenceUploader interface {
	UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
		onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error)
}

type fakeJobs struct {
	mu       sync.Mutex
	handlers map[string]app.JobHandler
}

func (j *fakeJobs) Enqueue(context.Context, string, string, map[string]any, string) (string, error) {
	return "", nil
}

func (j *fakeJobs) RegisterHandler(jobType string, h app.JobHandler) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handlers == nil {
		j.handlers = map[string]app.JobHandler{}
	}
	j.handlers[jobType] = h
}

func (j *fakeJobs) handler(jobType string) app.JobHandler {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.handlers[jobType]
}

func TestEvidencePortUploadWith(t *testing.T) {
	f := newFixture(t)
	org := f.org("Port Tenant")
	userID := f.user("Importer")
	f.member(org, userID, "organisation_owner")
	client := f.client(org)
	engagement := f.engagement(org, client)
	store := &recordingStore{LocalStorage: LocalStorage{Root: f.env["LOCAL_STORAGE_ROOT"]}}
	f.x.evidence.Storage = store

	port, ok := f.deps.Services.Evidence().(evidenceUploader)
	if !ok {
		t.Fatal("d.Services.Evidence() does not expose UploadWith")
	}
	actor := app.EvidenceActor{OrganisationID: org, UserID: userID, CanViewRestricted: true}
	scan := []byte(`{"scanner":"synthetic","findings":[]}`)

	t.Run("onStored runs in the same tenant transaction as the evidence row", func(t *testing.T) {
		var inScope bool
		rec, err := port.UploadWith(context.Background(), actor, app.EvidenceUpload{
			EngagementID: engagement, Filename: "scan.json", MediaType: "application/json", Body: bytes.NewReader(scan),
			Classification: "internal", AllowDuplicate: true,
		}, func(ctx context.Context, row app.EvidenceRecord) error {
			// data-exchange.ts: mark the source immutable + insert findings.
			q := f.deps.DB.Q(ctx)
			var org2 string
			_ = q.QueryRow(ctx, `select current_setting('app.organisation_id', true)`).Scan(&org2)
			inScope = org2 == org
			if _, err := q.Exec(ctx, `update evidence set immutable = true where id = $1`, row.ID); err != nil {
				return err
			}
			_, err := q.Exec(ctx, `insert into findings (organisation_id, engagement_id, identifier, title, severity) values ($1,$2,'IMP-1','Imported','low')`, org, engagement)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if !inScope {
			t.Fatal("onStored did not run inside the tenant scope")
		}
		if rec.ID == "" || rec.EngagementID != engagement || rec.Filename != "scan.json" || rec.Classification != "internal" || rec.Size != int64(len(scan)) || len(rec.SHA256) != 64 {
			t.Fatalf("%+v", rec)
		}
		if got := f.scalar(`select immutable::text || '|' || malware_scan_status from evidence where id = $1`, rec.ID); got != "true|unavailable" {
			t.Fatal(got)
		}
		if f.count(`select count(*) from background_jobs where type = 'evidence.scan' and payload->>'evidenceId' = $1`, rec.ID) != 1 ||
			f.count(`select count(*) from audit_events where target_id = $1 and action = 'evidence.uploaded'`, rec.ID) != 1 {
			t.Fatal("scan job / audit missing")
		}
		if rc, err := store.Get(context.Background(), rec.StorageKey); err != nil {
			t.Fatal(err)
		} else {
			b, _ := io.ReadAll(rc)
			rc.Close()
			if !bytes.Equal(b, scan) {
				t.Fatal("stored bytes differ")
			}
		}
	})

	t.Run("onStored failure rolls back the row, its links and deletes the object", func(t *testing.T) {
		before := f.count(`select count(*) from evidence where organisation_id = $1`, org)
		var key string
		_, err := port.UploadWith(context.Background(), actor, app.EvidenceUpload{
			EngagementID: engagement, Filename: "scan2.json", MediaType: "application/json", Body: strings.NewReader(`{"n":2}`),
			Classification: "internal", AllowDuplicate: true,
		}, func(ctx context.Context, row app.EvidenceRecord) error {
			key = row.StorageKey
			if _, err := f.deps.DB.Q(ctx).Exec(ctx, `insert into findings (organisation_id, engagement_id, identifier, title, severity) values ($1,$2,'IMP-2','Rolled back','low')`, org, engagement); err != nil {
				return err
			}
			return errors.New("import conflict")
		})
		if err == nil || err.Error() != "import conflict" {
			t.Fatal(err)
		}
		if after := f.count(`select count(*) from evidence where organisation_id = $1`, org); after != before {
			t.Fatal("evidence row survived", before, after)
		}
		if f.count(`select count(*) from findings where identifier = 'IMP-2'`) != 0 ||
			f.count(`select count(*) from background_jobs where organisation_id = $1 and type = 'evidence.scan'`, org) != 1 {
			t.Fatal("transaction not rolled back")
		}
		store.mu.Lock()
		deleted := append([]string{}, store.deleted...)
		store.mu.Unlock()
		if key == "" || len(deleted) != 1 || deleted[0] != key {
			t.Fatal("stored object not cleaned up", key, deleted)
		}
		if ok, _ := store.Exists(context.Background(), key); ok {
			t.Fatal("object still exists")
		}
	})

	t.Run("Upload (no hook) enforces MAX_UPLOAD_BYTES on the stream", func(t *testing.T) {
		f.env["MAX_UPLOAD_BYTES"] = "8"
		defer delete(f.env, "MAX_UPLOAD_BYTES")
		_, err := f.deps.Services.Evidence().Upload(context.Background(), actor, app.EvidenceUpload{
			EngagementID: engagement, Filename: "big.txt", MediaType: "text/plain", Body: strings.NewReader("0123456789"), Classification: "internal",
		})
		if err == nil || !strings.Contains(err.Error(), "File must be between 1 byte and 8 bytes") {
			t.Fatal(err)
		}
	})
}

func TestEvidenceScanHandlerRegistration(t *testing.T) {
	f := newFixture(t)
	org := f.org("Scan Tenant")
	userID := f.user("Uploader")
	f.member(org, userID, "organisation_owner")
	client := f.client(org)
	engagement := f.engagement(org, client)
	f.x.evidence.Storage = &recordingStore{LocalStorage: LocalStorage{Root: f.env["LOCAL_STORAGE_ROOT"]}}
	// newFixture registers without a Jobs port (integrations-ops absent).
	if f.x.evidence.scanHandler == nil || f.x.evidence.scanHandler.ensure() {
		t.Fatal("handler must not be registered without a Jobs port")
	}
	// The port appears later (e.g. a different wiring order): the next
	// upload with a scanner configured registers the handler.
	jobs := &fakeJobs{}
	f.deps.Services.SetJobs(jobs)
	f.env["MALWARE_SCAN_URL"] = "https://scanner.example/scan"
	defer delete(f.env, "MALWARE_SCAN_URL")
	row, err := f.x.evidence.UploadBytes(context.Background(), EvidenceActor{OrganisationID: org, UserID: userID, CanViewRestricted: true},
		UploadInput{EngagementID: engagement, Filename: "a.txt", MediaType: "text/plain", Bytes: []byte("hello scan"), Classification: "internal"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := jobs.handler("evidence.scan")
	if h == nil {
		t.Fatal("evidence.scan handler not registered once the Jobs port exists")
	}
	if row.MalwareScanStatus != "pending" {
		t.Fatal(row.MalwareScanStatus)
	}
	// The handler runs scanEvidenceJob: without a scanner URL it marks the
	// row unavailable (and an unknown id is a no-op).
	delete(f.env, "MALWARE_SCAN_URL")
	if err := h(context.Background(), org, map[string]any{"evidenceId": row.ID}); err != nil {
		t.Fatal(err)
	}
	if err := h(context.Background(), org, map[string]any{"evidenceId": f.id()}); err != nil {
		t.Fatal(err)
	}
	if got := f.scalar(`select malware_scan_status from evidence where id = $1`, row.ID); got != "unavailable" {
		t.Fatal(got)
	}

	// Register with the port already present registers immediately.
	f2 := newFixtureWithJobs(t)
	if f2.jobs.handler("evidence.scan") == nil {
		t.Fatal("Register did not install evidence.scan")
	}
}

// newFixtureWithJobs is newFixture with a Jobs port installed BEFORE
// Register (the server.Provide order).
func newFixtureWithJobs(t *testing.T) *struct {
	*fixture
	jobs *fakeJobs
} {
	t.Helper()
	jobs := &fakeJobs{}
	preRegister = func(d *app.Deps) { d.Services.SetJobs(jobs) }
	defer func() { preRegister = nil }()
	return &struct {
		*fixture
		jobs *fakeJobs
	}{newFixture(t), jobs}
}

func TestRetestAndDownloadPorts(t *testing.T) {
	f := newFixture(t)
	org := f.org("Retest Events")
	ownerID := f.user("Owner")
	f.member(org, ownerID, "organisation_owner")
	client := f.client(org)
	engagement := f.engagement(org, client)
	cookie := f.session(ownerID)

	t.Run("API retest emits retest.requested after commit", func(t *testing.T) {
		finding := f.id()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, version, approved_version, published_at)
values ($1,$2,$3,'RT-1','Retestable','high','published',1,1,now())`, finding, org, engagement)
		before := len(f.events.Events)
		rec := f.do("POST", "/api/v1/findings/"+finding+"/retest", cookie, map[string]any{"note": "Fixed in 2.3"}, nil)
		if rec.Code != 201 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		attempt := f.scalar(`select id::text from retest_attempts where finding_id = $1`, finding)
		var got []string
		for _, e := range f.events.Events[before:] {
			got = append(got, e.EventType)
			if e.EventType == "retest.requested" {
				if e.Title != "Retest requested for RT-1" || e.ActionURL != "/engagements/"+engagement+"?view=retesting" || e.EngagementID != engagement ||
					e.Payload["attemptId"] != attempt || e.Payload["findingId"] != finding || e.Payload["identifier"] != "RT-1" || e.OrganisationID != org || e.ActorUserID != ownerID {
					t.Fatalf("%+v", e)
				}
			}
		}
		if strings.Join(got, ",") != "retest.requested" {
			t.Fatal(got)
		}
		// a refused retest emits nothing
		before = len(f.events.Events)
		if rec := f.do("POST", "/api/v1/findings/"+finding+"/retest", cookie, nil, nil); rec.Code != 409 || len(f.events.Events) != before {
			t.Fatal(rec.Code, len(f.events.Events)-before)
		}
	})

	t.Run("download redirects 303 to a presigned URL for object stores", func(t *testing.T) {
		store := presigningStore{&recordingStore{LocalStorage: LocalStorage{Root: f.env["LOCAL_STORAGE_ROOT"]}}}
		f.x.evidence.Storage = store
		defer func() { f.x.evidence.Storage = nil }()
		rec := f.upload(engagement, cookie, nil, "internal", "report final.pdf", "application/pdf", []byte("%PDF-1.7\n%synthetic\n"))
		if rec.Code != 201 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		evidenceID := f.scalar(`select id::text from evidence where engagement_id = $1 and original_filename = 'report-final.pdf'`, engagement)
		key := f.scalar(`select storage_key from evidence where id = $1`, evidenceID)
		rec = f.do("POST", "/api/v1/evidence/"+evidenceID+"/download", cookie, nil, nil)
		if rec.Code != 303 || rec.Header().Get("Location") != "https://objects.example/"+key+"?sig=abc" || rec.Body.Len() != 0 {
			t.Fatal(rec.Code, rec.Header(), rec.Body.String())
		}
		store.mu.Lock()
		presigned := append([]string{}, store.presigned...)
		store.mu.Unlock()
		if len(presigned) != 1 || presigned[0] != key+"|2m0s|report-final.pdf|application/pdf" {
			t.Fatal(presigned)
		}
		// the download is audited even though bytes never pass through us
		if f.count(`select count(*) from audit_events where target_id = $1 and action = 'evidence.downloaded'`, evidenceID) != 1 {
			t.Fatal("download audit")
		}
		// preview still streams (no redirect for inline previews)
		rec = f.do("GET", "/api/v1/evidence/"+evidenceID+"/preview", cookie, nil, nil)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "%PDF") {
			t.Fatal(rec.Code)
		}
	})

	t.Run("evidence port exposes the access condition used by portal/search", func(t *testing.T) {
		var args testArgs
		sql := f.deps.Services.Evidence().AccessCondition(app.EvidenceViewer{UserID: ownerID, ClientVisibleOnly: true}, "ev", &args)
		for _, part := range []string{"ev.deleted_at is null", "ev.malware_scan_status not in ('infected', 'pending')", "ev.classification = 'client_visible'", "ev.classification <> 'restricted'"} {
			if !strings.Contains(sql, part) {
				t.Fatal(part, sql)
			}
		}
		if len(args) != 1 || args[0] != ownerID {
			t.Fatal(args)
		}
		actor, err := tenant(f, org, func(ctx context.Context) (app.EvidenceActor, error) {
			return f.deps.Services.Evidence().ScopedActor(ctx, org, ownerID, []authz.Role{authz.OrganisationOwner})
		})
		if err != nil || !actor.CanViewRestricted || actor.EngagementIDs != nil || actor.ClientIDs != nil {
			t.Fatalf("%+v %v", actor, err)
		}
	})
}

type testArgs []any

func (a *testArgs) Add(v any) string {
	*a = append(*a, v)
	return "$" + string(rune('0'+len(*a)))
}
