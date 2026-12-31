package reports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db/migrations"
	"dingodocs/internal/jobs"
	"dingodocs/internal/storage"
)

// Tests for the gaps found in the reports parity review: severity order,
// the review-guards report cases, the job runtime path, presigned
// downloads, the create-revision endpoint and the app.Reports port.

// ---- severity order (buildReportModel orderBy(desc(severity), asc(identifier)))

func TestModelOrdersFindingsBySeverityEnum(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	author := f.actor(f.author)
	engagementID, clientID := uuid.NewString(), uuid.NewString()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Ordering')`, clientID, f.orgA)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1::uuid, $2, $3, 'Ordering', $1::text, 'Web')`, engagementID, f.orgA, clientID)
	// Inserted so that both alphabetical-by-text and insertion order differ
	// from the enum order.
	for _, row := range [][3]string{
		{"M-001", "medium", "Medium issue"}, {"I-001", "informational", "Info note"},
		{"C-002", "critical", "Second critical"}, {"L-001", "low", "Low issue"},
		{"H-001", "high", "High issue"}, {"C-001", "critical", "First critical"},
	} {
		f.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, remediation) values ($1,$2,$3,$4,$5,'qa_approved','Fix '||$4)`,
			f.orgA, engagementID, row[0], row[2], row[1])
	}
	layout := testDefinition()
	layout.Sections = []SectionDefinition{{ID: "summary", Type: "executive_summary"}, {ID: "findings", Type: "findings"}}
	var c *Created
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Ordering", "", mustJSON(layout), nil)
		if err != nil {
			return err
		}
		c, err = f.svc.CreateReport(ctx, meta, author, engagementID, tpl.ID, "Ordering report", "")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, fm := range c.Model.Findings {
		got = append(got, fm.Identifier)
	}
	want := []string{"C-001", "C-002", "H-001", "M-001", "L-001", "I-001"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("finding order %v, want %v", got, want)
	}
	var recs []string
	for _, r := range c.Model.Recommendations {
		recs = append(recs, r.Identifier)
	}
	if strings.Join(recs, ",") != strings.Join(want, ",") {
		t.Fatalf("recommendation order %v", recs)
	}
	summary := deref(c.Model.Sections[0].Content)
	if !strings.Contains(summary, "Highest priority items: C-001 (critical): First critical; C-002 (critical): Second critical; H-001 (high): High issue; M-001 (medium): Medium issue; L-001 (low): Low issue.") {
		t.Fatalf("summary %q", summary)
	}
	md, err := Render(c.Model, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(string(md), "C-001") > strings.Index(string(md), "M-001") {
		t.Fatal("markdown lists medium before critical")
	}
}

// ---- review-guards.integration.test.ts (report cases)

func TestReportReviewGuards(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	owner := f.actor(f.approver)
	f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`, f.orgA, f.approver)
	engagementID := uuid.NewString()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1::uuid, $2, $3, 'Guarded assessment', 'GRD-'||left($1::text, 8), 'Web Application', 'reporting')`, engagementID, f.orgA, f.client)
	ids := map[string]string{}
	finding := func(key, identifier, title, severity, status string, clientVisible, published bool, approved bool) {
		ids[key] = uuid.NewString()
		var publishedAt any
		if published {
			publishedAt = time.Now()
		}
		var approvedVersion any
		if published || approved {
			approvedVersion = 1
		}
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at, approved_version, remediation, author_id)
values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'Fix '||$5,$11)`, ids[key], f.orgA, engagementID, identifier, title, severity, status, clientVisible, publishedAt, approvedVersion, f.author)
	}
	finding("draft", "DRAFT-001", "Draft secret title", "critical", "draft", false, false, false)
	finding("hidden", "HID-001", "Hidden published title", "high", "published", false, true, false)
	finding("visible", "VIS-001", "Visible published title", "high", "published", true, true, false)
	finding("closed", "CLS-001", "Closed client finding", "high", "closed", true, true, false)
	finding("peer", "PEER-001", "Peer reviewed finding", "high", "peer_reviewed", false, false, false)
	finding("approved", "QA-001", "QA approved finding", "high", "qa_approved", false, false, true)
	evidence := func(key, filename, findingKey string) {
		ids[key] = uuid.NewString()
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1::uuid,$2::uuid,$3,$4,$5,'local',$2::text||'/'||$1::text,'image/png',68,rpad(replace($1::text,'-',''),64,'0'),$6,'restricted','clean')`, ids[key], f.orgA, f.client, engagementID, filename, f.author)
		f.exec(`insert into evidence_findings (organisation_id, evidence_id, finding_id) values ($1,$2,$3)`, f.orgA, ids[key], ids[findingKey])
	}
	evidence("linked", "linked-proof.png", "visible")
	evidence("unlinked", "draft-only-proof.png", "draft")
	definition := TemplateDefinition{
		Sections: []SectionDefinition{
			{ID: "cover", Type: "cover"},
			{ID: "summary", Type: "executive_summary", Title: ptr("Executive summary")},
			{ID: "findings", Type: "findings", Title: ptr("Findings")},
			withCondition(sec("evidence", "evidence", "Evidence"), "hasEvidence"),
			secC("notes", "appendix", "Notes", "Follow-up on Hidden published title is tracked internally."),
		},
		ReusableContent: map[string]string{}, Variables: map[string]string{},
		Branding:   Branding{OrganisationName: ptr("Guard Security"), PrimaryColour: "#174b6b", AccentColour: "#d59b2d"},
		Typography: Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:     PageHeader{Left: ptr("{{organisation.name}}"), Right: ptr(""), ShowRule: ptr(true)},
		Footer:     PageFooter{Left: ptr("{{engagement.reference}}"), ShowPageNumbers: ptr(true)},
		Watermark:  ptr(""), Classification: "Confidential", Approvals: []Approval{}, Signatures: []Signature{},
	}
	var reportID, versionID string

	t.Run("builds reports from QA-approved findings only and keeps withheld findings out of the client view", func(t *testing.T) {
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, owner, "Guarded template", "", mustJSON(definition), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, owner, engagementID, tpl.ID, "Guarded report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		reportID, versionID = created.Report.ID, created.Version.ID
		internal := created.Model
		var got []string
		for _, fm := range internal.Findings {
			got = append(got, fm.Identifier)
		}
		// expect(...sort()).toEqual([...]): same set; order is severity
		// (all high) then identifier.
		if strings.Join(got, ",") != "CLS-001,HID-001,QA-001,VIS-001" {
			t.Fatalf("internal findings %v", got)
		}
		if len(internal.Evidence) != 1 || internal.Evidence[0].Filename != "linked-proof.png" {
			t.Fatalf("internal evidence %+v", internal.Evidence)
		}
		internalHTML := RenderHTML(internal)
		for _, leaked := range []string{"Draft secret title", "DRAFT-001", "Peer reviewed finding", "draft-only-proof.png"} {
			if strings.Contains(internalHTML, leaked) {
				t.Fatalf("internal html leaked %q", leaked)
			}
		}
		var client *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			client, err = f.svc.PresentClientReport(ctx, f.orgA, internal)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		clientHTML := RenderHTML(client)
		for _, leaked := range []string{"Draft secret title", "DRAFT-001", "Hidden published title", "HID-001", "QA approved finding"} {
			if strings.Contains(clientHTML, leaked) {
				t.Fatalf("client html leaked %q", leaked)
			}
		}
		if !strings.Contains(clientHTML, "Visible published title") {
			t.Fatal("client html is missing the published client-visible finding")
		}
		var summary, notes string
		for _, s := range client.Sections {
			if s.Definition.Type == "executive_summary" {
				summary = deref(s.Content)
			}
			if s.Definition.ID == "notes" {
				notes = deref(s.Content)
			}
		}
		if !strings.Contains(summary, "VIS-001") || strings.Contains(summary, "HID-001") {
			t.Fatalf("client summary %q", summary)
		}
		if !strings.Contains(notes, "[REDACTED]") {
			t.Fatalf("client notes %q", notes)
		}
	})

	t.Run("archives a published report without touching its immutable version", func(t *testing.T) {
		f.exec(`update reports set status = 'published' where id = $1`, reportID)
		f.exec(`update report_versions set status = 'published', immutable = true where id = $1`, versionID)
		transition := func(to string) (*ReportRow, error) {
			var out *ReportRow
			err := f.in(f.orgA, func(ctx context.Context) error {
				var err error
				out, _, err = f.svc.Transition(ctx, meta, owner, reportID, to, nil)
				return err
			})
			return out, err
		}
		_, err := transition("draft")
		wantErr(t, err, "cannot transition")
		archived, err := transition("archived")
		if err != nil || archived.Status != "archived" {
			t.Fatalf("archive %v %+v", err, archived)
		}
		var immutable bool
		var status string
		if err := f.pool.QueryRow(f.ctx, `select immutable, status::text from report_versions where id = $1`, versionID).Scan(&immutable, &status); err != nil {
			t.Fatal(err)
		}
		if !immutable || status != "archived" {
			t.Fatalf("version immutable=%v status=%s", immutable, status)
		}
	})

	t.Run("marks report generation failed even when export cleanup fails", func(t *testing.T) {
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, owner, "Cleanup template", "", mustJSON(definition), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, owner, engagementID, tpl.ID, "Cleanup report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		failing := &failingStore{}
		svc := *f.svc
		svc.Storage = func() storage.Provider { return failing }
		err := svc.GenerateJob(f.ctx, created.Version.ID, []string{"html", "markdown"})
		wantErr(t, err, "storage write failed")
		var renderStatus string
		var renderError *string
		if err := f.pool.QueryRow(f.ctx, `select render_status, render_error from report_versions where id = $1`, created.Version.ID).Scan(&renderStatus, &renderError); err != nil {
			t.Fatal(err)
		}
		if renderStatus != "failed" || deref(renderError) != "storage write failed" {
			t.Fatalf("render %s %v", renderStatus, deref(renderError))
		}
		if failing.deletes != 1 {
			t.Fatalf("cleanup attempted %d deletes, want 1", failing.deletes)
		}
		failing.putErr = &os.PathError{Op: "open", Path: "/private/export.pdf", Err: os.ErrPermission}
		err = svc.GenerateJob(f.ctx, created.Version.ID, []string{"pdf"})
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("underlying job error = %v", err)
		}
		if err := f.pool.QueryRow(f.ctx, `select render_error from report_versions where id=$1`, created.Version.ID).Scan(&renderError); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(deref(renderError), "storage access") || strings.Contains(deref(renderError), "/private/") {
			t.Fatalf("staff-facing error = %q", deref(renderError))
		}
	})
}

// failingStore accepts one put, then fails puts and every delete (the TS
// test's provider).
type failingStore struct {
	putErr  error
	mu      sync.Mutex
	puts    int
	deletes int
}

func (s *failingStore) Name() string { return "failing" }
func (s *failingStore) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	if s.putErr != nil {
		return storage.StoredObject{}, s.putErr
	}
	if s.puts > 1 {
		return storage.StoredObject{}, errors.New("storage write failed")
	}
	return storage.StoredObject{Key: in.Key, SHA256: strings.Repeat("0", 64), Size: 1}, nil
}
func (s *failingStore) Get(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("not found")
}
func (s *failingStore) Delete(context.Context, string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes++
	return errors.New("storage delete failed")
}
func (s *failingStore) Exists(context.Context, string) (bool, error) { return false, nil }
func (s *failingStore) HealthCheck(context.Context) error            { return nil }

// ---- jobs: real dispatcher path (Jobs port present) and fallback retries

// testJobs is an app.Jobs backed by the real jobs.Registry-style map and
// jobs.Dispatcher (the same Claim/Complete/Fail runtime integrations-ops
// starts), so report.generate runs exactly as it will in production.
type testJobs struct {
	mu       sync.Mutex
	handlers map[string]app.JobHandler
	enqueued int
	svc      *Service
}

func (j *testJobs) Enqueue(ctx context.Context, organisationID, jobType string, payload map[string]any, key string) (string, error) {
	j.mu.Lock()
	j.enqueued++
	j.mu.Unlock()
	return j.svc.enqueueDirect(ctx, organisationID, jobType, payload, key)
}

func (j *testJobs) RegisterHandler(jobType string, h app.JobHandler) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handlers == nil {
		j.handlers = map[string]app.JobHandler{}
	}
	j.handlers[jobType] = h
}

func (j *testJobs) handle(ctx context.Context, job jobs.Job) error {
	j.mu.Lock()
	h := j.handlers[job.Type]
	j.mu.Unlock()
	if h == nil {
		return errors.New("no handler for " + job.Type)
	}
	return h(ctx, "", job.Payload)
}

func TestReportGenerateThroughJobsPortAndDispatcher(t *testing.T) {
	ports := &testJobs{}
	h := newHTTPFixtureWith(t, func(d *app.Deps) { d.Services.SetJobs(ports) })
	ports.svc = h.svc
	if ports.handlers["report.generate"] == nil {
		t.Fatal("Register did not install the report.generate handler on the Jobs port")
	}
	reportID := h.createReport(t, "Dispatcher report")
	w := h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": []string{"html", "pdf"}}, true)
	if w.Code != 200 {
		t.Fatalf("queue %d %s", w.Code, w.Body.String())
	}
	if ports.enqueued != 1 {
		t.Fatalf("enqueued through port %d times", ports.enqueued)
	}
	// No inline worker may run when the port exists.
	time.Sleep(200 * time.Millisecond)
	if rp := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false)); rp.Current.RenderStatus != "queued" {
		t.Fatalf("job ran without the dispatcher: %s", rp.Current.RenderStatus)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&jobs.Dispatcher{Pool: h.pool, Poll: 50 * time.Millisecond, Lanes: []jobs.Lane{
			{Name: "work", Filter: reportJobFilter, Concurrency: 2, Handle: ports.handle},
		}}).Run(ctx)
	}()
	rp := h.waitRender(t, reportID)
	cancel()
	<-done
	if rp.Current.RenderStatus != "completed" || len(rp.Current.ExportKeys) != 2 {
		t.Fatalf("render %s %v keys=%d", rp.Current.RenderStatus, rp.Current.RenderError, len(rp.Current.ExportKeys))
	}
	var status string
	var attempts int
	if err := h.pool.QueryRow(h.ctx, `select status::text, attempts from background_jobs where organisation_id = $1 and type = 'report.generate'`, h.orgA).Scan(&status, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "completed" || attempts != 1 {
		t.Fatalf("job %s attempts=%d", status, attempts)
	}
}

func TestFallbackWorkerRetriesWithBackoff(t *testing.T) {
	failing := &flakyStore{failures: 1}
	h := newHTTPFixtureWith(t, func(d *app.Deps) { d.Storage = failing })
	// The timer re-drains after 500ms; the loop below pulls available_at
	// (30s real backoff) forward well before that.
	h.registered().RetryDelay = func(int) time.Duration { return 500 * time.Millisecond }
	reportID := h.createReport(t, "Retry report")
	w := h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": []string{"html"}}, true)
	if w.Code != 200 {
		t.Fatalf("queue %d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(10 * time.Second)
	var status string
	var attempts int
	var lastError *string
	for time.Now().Before(deadline) {
		_ = h.pool.QueryRow(h.ctx, `select status::text, attempts, last_error from background_jobs where organisation_id = $1 and type = 'report.generate'`, h.orgA).Scan(&status, &attempts, &lastError)
		if status == "retrying" {
			// Pull the backoff forward so the timer's re-drain claims it.
			// Once only: another update would lock the row, and the worker skips
			// locked rows without looking again.
			h.exec(`update background_jobs set available_at = now() where organisation_id = $1 and status = 'retrying' and available_at > now()`, h.orgA)
		}
		if status == "completed" || status == "dead_letter" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if status != "completed" || attempts != 2 || deref(lastError) != "storage write failed" {
		t.Fatalf("job %s attempts=%d lastError=%v", status, attempts, deref(lastError))
	}
	rp := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if rp.Current.RenderStatus != "completed" {
		t.Fatalf("render %s", rp.Current.RenderStatus)
	}
}

// flakyStore fails the first `failures` puts, then stores in memory.
type flakyStore struct {
	mu       sync.Mutex
	failures int
	objects  map[string][]byte
	presign  bool
	signed   []presignCall
}

type presignCall struct {
	key     string
	expires time.Duration
	opts    storage.DownloadURLOptions
}

func (s *flakyStore) Name() string { return "memory" }
func (s *flakyStore) Put(_ context.Context, in storage.PutInput) (storage.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures > 0 {
		s.failures--
		return storage.StoredObject{}, errors.New("storage write failed")
	}
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return storage.StoredObject{}, err
	}
	if s.objects == nil {
		s.objects = map[string][]byte{}
	}
	s.objects[in.Key] = b
	return storage.StoredObject{Key: in.Key, Size: int64(len(b)), SHA256: strings.Repeat("a", 64), MediaType: in.MediaType}, nil
}
func (s *flakyStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.objects[key]
	if !ok {
		return nil, errors.New("missing object")
	}
	return io.NopCloser(strings.NewReader(string(b))), nil
}
func (s *flakyStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.objects, key)
	return nil
}
func (s *flakyStore) Exists(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.objects[key]
	return ok, nil
}
func (s *flakyStore) HealthCheck(context.Context) error { return nil }

// presigningStore adds storage.Presigner to flakyStore.
type presigningStore struct{ *flakyStore }

func (s presigningStore) CreateDownloadURL(_ context.Context, key string, expires time.Duration, o storage.DownloadURLOptions) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signed = append(s.signed, presignCall{key, expires, o})
	return "https://objects.test.invalid/" + key + "?sig=1&filename=" + url.QueryEscape(o.Filename), nil
}

func TestPresignedDownloadRedirect(t *testing.T) {
	store := presigningStore{&flakyStore{}}
	h := newHTTPFixtureWith(t, func(d *app.Deps) { d.Storage = store })
	reportID := h.createReport(t, "Signed report")
	if w := h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": []string{"pdf", "markdown"}}, true); w.Code != 200 {
		t.Fatalf("queue %d", w.Code)
	}
	if rp := h.waitRender(t, reportID); rp.Current.RenderStatus != "completed" {
		t.Fatalf("render %s", rp.Current.RenderStatus)
	}
	w := h.do("POST", "/api/v1/reports/"+reportID+"/exports/markdown", nil, false)
	if w.Code != 303 {
		t.Fatalf("download %d %s", w.Code, w.Body.String())
	}
	if len(store.signed) != 1 {
		t.Fatalf("presign calls %d", len(store.signed))
	}
	call := store.signed[0]
	if call.expires != 120*time.Second || call.opts.Filename != "Signed-report-v1.md" || call.opts.ContentType != MediaTypes["markdown"] {
		t.Fatalf("presign %+v", call)
	}
	if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "https://objects.test.invalid/"+call.key+"?sig=1") {
		t.Fatalf("location %q", loc)
	}
	// The download is still audited before redirecting.
	var n int
	_ = h.pool.QueryRow(h.ctx, `select count(*) from audit_events where action = 'report.export_downloaded' and target_id = $1`, reportID).Scan(&n)
	if n != 1 {
		t.Fatalf("download audits %d", n)
	}
}

func TestOSAIExamPDFIsNeverPresigned(t *testing.T) {
	store := presigningStore{&flakyStore{}}
	h := newHTTPFixtureWith(t, func(d *app.Deps) { d.Storage = store })
	tpl := OSAIReportTemplate()
	tpl.Exam.OSID = "OS-123456"
	// Fill the starter placeholders so this exercises a downloadable exam PDF.
	for i, section := range tpl.Sections {
		if section.Type == "image" {
			tpl.Sections[i].Options = map[string]any{"imageDataUri": onePixelPNG}
		}
	}
	w := h.do("POST", "/api/app/reports/create-report-template", map[string]any{"name": "Exam", "definition": string(mustJSON(tpl))}, true)
	if w.Code != 200 {
		t.Fatalf("template %d %s", w.Code, w.Body.String())
	}
	templateID := strings.TrimPrefix(decode[actionOK](t, w).Redirect, "/templates/")
	if w := h.do("POST", "/api/app/reports/create-report", map[string]any{"engagementId": h.engagement, "templateId": templateID, "title": "Exam report"}, true); w.Code != 200 {
		t.Fatalf("create %d %s", w.Code, w.Body.String())
	}
	reportID := decode[listPage](t, h.do("GET", "/api/app/reports/reports", nil, false)).Reports[0].ID
	if w := h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": []string{"pdf"}}, true); w.Code != 200 {
		t.Fatalf("queue %d", w.Code)
	}
	if rp := h.waitRender(t, reportID); rp.Current.RenderStatus != "completed" {
		t.Fatalf("render %s %v", rp.Current.RenderStatus, rp.Current.RenderError)
	}
	w = h.do("POST", "/api/v1/reports/"+reportID+"/exports/pdf", nil, false)
	if w.Code != 200 || w.Header().Get("Content-Disposition") != `attachment; filename="OSAI-OS-123456-Exam-Report.pdf"` || !strings.HasPrefix(w.Body.String(), "%PDF") {
		t.Fatalf("exam pdf %d %v", w.Code, w.Header())
	}
	if len(store.signed) != 0 {
		t.Fatal("exam PDF was presigned")
	}
}

// ---- createReportRevisionAction endpoint

func TestCreateRevisionEndpoint(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Revision report")
	path := "/api/app/reports/reports/" + reportID + "/create-revision"
	// A consultant lacks report:publish → 403 permission envelope.
	consultant := h.cookieFor(t, h.qa, "consultant")
	w := h.doAs(consultant, "POST", path, nil, true)
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"code":"permission_denied"`) {
		t.Fatalf("consultant %d %s", w.Code, w.Body.String())
	}
	// Owner, unpublished → 422 action_failed with the TS message.
	w = h.do("POST", path, nil, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), `"code":"action_failed"`) ||
		!strings.Contains(w.Body.String(), "Create a revision only after a report has been published") {
		t.Fatalf("unpublished %d %s", w.Code, w.Body.String())
	}
	// CSRF guard.
	if w := h.do("POST", path, nil, false); w.Code != 403 {
		t.Fatalf("csrf %d", w.Code)
	}
	// Bad id → zod 400.
	if w := h.do("POST", "/api/app/reports/reports/not-a-uuid/create-revision", nil, true); w.Code != 400 {
		t.Fatalf("bad id %d", w.Code)
	}
	h.exec(`update reports set status = 'published' where id = $1`, reportID)
	h.exec(`update report_versions set status = 'published', immutable = true where report_id = $1`, reportID)
	w = h.do("POST", path, nil, true)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("revision %d %s", w.Code, w.Body.String())
	}
	rp := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if rp.Current.Version != 2 || rp.Current.Status != "draft" || rp.Report.Status != "draft" {
		t.Fatalf("after revision %+v %+v", rp.Current.Version, rp.Report.Status)
	}
	var n int
	_ = h.pool.QueryRow(h.ctx, `select count(*) from audit_events where action = 'report.revision_created' and target_id = $1 and request_id is not null`, reportID).Scan(&n)
	if n != 1 {
		t.Fatalf("revision audit rows with request meta %d", n)
	}
}

// ---- app.Reports port (portal consumer)

func TestReportsPortForPortal(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReportFrom(t, "Portal report", testDefinition())
	ported, ok := h.deps.Services.Reports().(Port)
	if !ok {
		t.Fatal("Services.Reports() does not implement reports.Port")
	}
	actor := authz.Actor{OrganisationID: h.orgA, UserID: h.author}
	_, err := ported.CreateRevision(context.Background(), actor, reportID)
	wantErr(t, err, "Create a revision only after a report has been published")
	h.exec(`update reports set status = 'published' where id = $1`, reportID)
	h.exec(`update report_versions set status = 'published', immutable = true where report_id = $1`, reportID)
	meta := audit.RequestMeta{IPAddress: "203.0.113.7", UserAgent: "portal-test", RequestID: uuid.NewString()}
	versionID, err := ported.CreateRevisionWithMeta(context.Background(), meta, actor, reportID)
	if err != nil || versionID == "" {
		t.Fatalf("revision %q %v", versionID, err)
	}
	var ip, rid string
	if err := h.pool.QueryRow(h.ctx, `select ip_address, request_id from audit_events where action = 'report.revision_created' and target_id = $1`, reportID).Scan(&ip, &rid); err != nil {
		t.Fatal(err)
	}
	if ip != meta.IPAddress || rid != meta.RequestID {
		t.Fatalf("audit meta %s %s", ip, rid)
	}
	// Cross-tenant: another organisation cannot revise it.
	_, err = ported.CreateRevision(context.Background(), authz.Actor{OrganisationID: h.orgB, UserID: h.outsider}, reportID)
	if !IsScopeError(err) {
		t.Fatalf("cross tenant %v", err)
	}

	var content []byte
	if err := h.pool.QueryRow(h.ctx, `select content from report_versions where id = $1`, versionID).Scan(&content); err != nil {
		t.Fatal(err)
	}
	// The fixture finding is qa_approved (unpublished): withheld from the
	// client render.
	html, media, err := ported.RenderClientVersion(context.Background(), h.orgA, content, "html")
	if err != nil || media != "text/html; charset=utf-8" || strings.Contains(string(html), "Cross-tenant invoice access") {
		t.Fatalf("client html %v %s leaked=%v", err, media, strings.Contains(string(html), "Cross-tenant invoice access"))
	}
	h.exec(`update findings set status = 'published', client_visible = true, published_at = now() where id = $1`, h.finding)
	html, _, err = ported.RenderClientVersion(context.Background(), h.orgA, content, "html")
	if err != nil || !strings.Contains(string(html), "Cross-tenant invoice access") {
		t.Fatalf("published client-visible finding missing: %v", err)
	}
	for _, format := range []string{"pdf", "docx"} {
		out, media, err := ported.RenderClientVersion(context.Background(), h.orgA, content, format)
		if err != nil || media != MediaTypes[format] || len(out) < 4 {
			t.Fatalf("%s %v %s", format, err, media)
		}
	}
	for _, format := range []string{"markdown", "json", "xlsx", "pptx", "exe"} {
		if _, _, err := ported.RenderClientVersion(context.Background(), h.orgA, content, format); err == nil {
			t.Fatalf("portal render accepted %s", format)
		}
	}
}

func TestQueueGenerationEnforcesPerOrgActiveLimit(t *testing.T) {
	h := newHTTPFixture(t)
	ctx := h.ctx
	ids := make([]string, 0, MaxActiveReportGenerationsPerOrg+1)
	for i := 0; i <= MaxActiveReportGenerationsPerOrg; i++ {
		ids = append(ids, h.createReport(t, "Cap Report "+string(rune('A'+i))))
	}
	// Mark the first MaxActiveReportGenerationsPerOrg reports as actively
	// generating (with live running background jobs) so the next admission hits
	// the per-org concurrency cap.
	versionIDs := make([]string, MaxActiveReportGenerationsPerOrg)
	for i := 0; i < MaxActiveReportGenerationsPerOrg; i++ {
		if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and organisation_id = $2`, ids[i], h.orgA).Scan(&versionIDs[i]); err != nil {
			t.Fatal(err)
		}
		h.exec(`update report_versions set render_status = 'running' where id = $1`, versionIDs[i])
		h.exec(`insert into background_jobs (organisation_id, type, status, payload, attempts, max_attempts, available_at)
values ($1, 'report.generate', 'running', jsonb_build_object('reportVersionId', $2::text), 1, 3, now())`, h.orgA, versionIDs[i])
	}
	w := h.do("POST", "/api/app/reports/reports/"+ids[MaxActiveReportGenerationsPerOrg]+"/queue-generation", map[string]any{"formats": []string{"html"}}, true)
	if w.Code != 429 || w.Header().Get("Retry-After") != "15" || !strings.Contains(w.Body.String(), `"report_generation_limit"`) {
		t.Fatalf("over-cap queue-generation => %d Retry-After=%q body=%s, want 429 report_generation_limit", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	v1w := h.do("POST", "/api/v1/reports/"+ids[MaxActiveReportGenerationsPerOrg]+"/export", map[string]any{"format": "html"}, true)
	if v1w.Code != 429 || v1w.Header().Get("Retry-After") != "15" || !strings.Contains(v1w.Body.String(), `"report_generation_limit"`) {
		t.Fatalf("over-cap /api/v1 export => %d Retry-After=%q body=%s, want 429 report_generation_limit", v1w.Code, v1w.Header().Get("Retry-After"), v1w.Body.String())
	}

	// Once one active generation completes, queueing succeeds again.
	h.exec(`update report_versions set render_status = 'completed' where id = $1`, versionIDs[0])
	h.exec(`update background_jobs set status = 'completed' where organisation_id = $1 and payload->>'reportVersionId' = $2`, h.orgA, versionIDs[0])
	w = h.do("POST", "/api/app/reports/reports/"+ids[MaxActiveReportGenerationsPerOrg]+"/queue-generation", map[string]any{"formats": []string{"html"}}, true)
	if w.Code != 200 {
		t.Fatalf("queue-generation after slot freed => %d %s, want 200", w.Code, w.Body.String())
	}
	_ = ctx
}

func TestDeadLetteredReportGenerationRecoversAndRetryingCountsTowardCap(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Crash Recovery Report")
	var versionID string
	if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and organisation_id = $2`, reportID, h.orgA).Scan(&versionID); err != nil {
		t.Fatal(err)
	}

	// Simulate a worker crash on the final retry attempt: the background job
	// moved to dead_letter while report_versions.render_status remained running.
	h.exec(`update report_versions set render_status = 'running', render_error = null where id = $1`, versionID)
	h.exec(`insert into background_jobs (organisation_id, type, status, payload, attempts, max_attempts, last_error, available_at, failed_at)
values ($1, 'report.generate', 'dead_letter', jsonb_build_object('reportVersionId', $2::text), 3, 3, 'worker crashed mid-render', now(), now())`, h.orgA, versionID)

	// The report workspace immediately surfaces the failed state rather than a
	// stuck spinner, and allows editing/regeneration.
	rp := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if rp.Current.RenderStatus != "failed" || rp.Current.RenderError == nil || !strings.Contains(*rp.Current.RenderError, "worker crashed mid-render") {
		t.Fatalf("GET report page renderStatus=%q renderError=%v, want failed with crash reason", rp.Current.RenderStatus, rp.Current.RenderError)
	}
	if !rp.CanEdit {
		t.Fatalf("expected CanEdit=true after dead-letter reconciliation")
	}

	// Queueing generation again recovers the wedged version cleanly.
	w := h.do("POST", "/api/app/reports/reports/"+reportID+"/queue-generation", map[string]any{"formats": []string{"html"}}, true)
	if w.Code != 200 {
		t.Fatalf("queue-generation after dead_letter => %d %s, want 200", w.Code, w.Body.String())
	}
	rpDone := h.waitRender(t, reportID)
	if rpDone.Current.RenderStatus != "completed" {
		t.Fatalf("re-queued renderStatus=%q, want completed", rpDone.Current.RenderStatus)
	}

	// A queued/running version whose generation job has completely disappeared
	// (no matching row in background_jobs) must also recover cleanly rather than
	// staying wedged until database intervention.
	orphanReportID := h.createReport(t, "Disappeared Job Report")
	var orphanVersionID string
	if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and organisation_id = $2`, orphanReportID, h.orgA).Scan(&orphanVersionID); err != nil {
		t.Fatal(err)
	}
	h.exec(`update report_versions set render_status = 'running', render_error = null where id = $1`, orphanVersionID)
	rpOrphan := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+orphanReportID, nil, false))
	if rpOrphan.Current.RenderStatus != "failed" || rpOrphan.Current.RenderError == nil || !strings.Contains(*rpOrphan.Current.RenderError, "no longer queued") {
		t.Fatalf("disappeared job GET renderStatus=%q renderError=%v, want failed with no longer queued", rpOrphan.Current.RenderStatus, rpOrphan.Current.RenderError)
	}
	if !rpOrphan.CanEdit {
		t.Fatalf("expected CanEdit=true when generation job disappeared")
	}
	if wOrphan := h.do("POST", "/api/app/reports/reports/"+orphanReportID+"/queue-generation", map[string]any{"formats": []string{"html"}}, true); wOrphan.Code != 200 {
		t.Fatalf("queue-generation after disappeared job => %d %s, want 200", wOrphan.Code, wOrphan.Body.String())
	}
	if doneOrphan := h.waitRender(t, orphanReportID); doneOrphan.Current.RenderStatus != "completed" {
		t.Fatalf("orphan re-queue renderStatus=%q, want completed", doneOrphan.Current.RenderStatus)
	}

	// A report.generate job in 'retrying' backoff (where the failed attempt left
	// report_versions.render_status = 'failed') must still count toward the
	// per-org concurrency cap, without blocking that version from retrying itself.
	capIDs := make([]string, 0, MaxActiveReportGenerationsPerOrg+1)
	for i := 0; i <= MaxActiveReportGenerationsPerOrg; i++ {
		capIDs = append(capIDs, h.createReport(t, "Retry Cap "+string(rune('A'+i))))
	}
	for i := 0; i < MaxActiveReportGenerationsPerOrg; i++ {
		var vid string
		if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and organisation_id = $2`, capIDs[i], h.orgA).Scan(&vid); err != nil {
			t.Fatal(err)
		}
		h.exec(`update report_versions set render_status = 'failed' where id = $1`, vid)
		h.exec(`insert into background_jobs (organisation_id, type, status, payload, attempts, max_attempts, available_at)
values ($1, 'report.generate', 'retrying', jsonb_build_object('reportVersionId', $2::text), 1, 5, now() + interval '5 minutes')`, h.orgA, vid)
	}
	over := h.do("POST", "/api/app/reports/reports/"+capIDs[MaxActiveReportGenerationsPerOrg]+"/queue-generation", map[string]any{"formats": []string{"html"}}, true)
	if over.Code != 429 || !strings.Contains(over.Body.String(), `"report_generation_limit"`) {
		t.Fatalf("retrying jobs should count toward cap: got %d %s, want 429 report_generation_limit", over.Code, over.Body.String())
	}
	// One of the failed/retrying versions can still re-queue itself without
	// counting its own retrying job against the cap.
	selfRetry := h.do("POST", "/api/app/reports/reports/"+capIDs[0]+"/queue-generation", map[string]any{"formats": []string{"html"}}, true)
	if selfRetry.Code != 200 {
		t.Fatalf("re-queuing a failed/retrying version itself => %d %s, want 200", selfRetry.Code, selfRetry.Body.String())
	}
}

func TestRefreshFindingsUpdatesClientNameDatesAndScope(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReportFrom(t, "Post-Issue Corrections Report", ProfessionalPentestTemplate())

	// Update client name and address, engagement dates, and approve a new scope
	// version while the draft report is open.
	h.exec(`update clients set name = 'Corrected Client Holdings Pty Ltd', address = '42 Harbour Street, Sydney NSW' where id = $1 and organisation_id = $2`, h.client, h.orgA)
	h.exec(`update engagements set name = 'Corrected Portal Assessment', reference = 'ENG-CORR-02', start_date = '2026-09-01', end_date = '2026-09-12' where id = $1 and organisation_id = $2`, h.engagement, h.orgA)
	svID := uuid.NewString()
	h.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, created_by)
values ($1, $2, $3, 99, 'approved', $4)`, svID, h.orgA, h.engagement, h.author)
	h.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value, scope_status)
values ($1, $2, $3, 'Corrected Portal', 'web_application', 'https://corrected.example', 'in_scope')`, h.orgA, h.engagement, svID)

	w := h.do("POST", "/api/app/reports/reports/"+reportID+"/refresh-findings", map[string]any{}, true)
	if w.Code != 200 {
		t.Fatalf("refresh-findings => %d %s, want 200", w.Code, w.Body.String())
	}

	var raw []byte
	if err := h.pool.QueryRow(h.ctx, `select content from report_versions where report_id = $1 and organisation_id = $2`, reportID, h.orgA).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	model, err := parseModel(raw)
	if err != nil {
		t.Fatal(err)
	}
	if model.ClientName != "Corrected Client Holdings Pty Ltd" {
		t.Fatalf("ClientName = %q, want Corrected Client Holdings Pty Ltd", model.ClientName)
	}
	if model.Address == nil || *model.Address != "42 Harbour Street, Sydney NSW" {
		t.Fatalf("Address = %v, want 42 Harbour Street, Sydney NSW", model.Address)
	}
	if model.StartDate == nil || *model.StartDate != "2026-09-01" || model.EndDate == nil || *model.EndDate != "2026-09-12" {
		t.Fatalf("StartDate/EndDate = %v / %v, want 2026-09-01 / 2026-09-12", model.StartDate, model.EndDate)
	}
	if model.EngagementName != "Corrected Portal Assessment" || model.EngagementReference != "ENG-CORR-02" {
		t.Fatalf("Engagement = %q (%q), want Corrected Portal Assessment (ENG-CORR-02)", model.EngagementName, model.EngagementReference)
	}
	var gotClient, gotWindow string
	for _, row := range model.DocumentControl {
		if row.Field == "Client" {
			gotClient = row.Value
		}
		if row.Field == "Testing window" {
			gotWindow = row.Value
		}
	}
	if gotClient != "Corrected Client Holdings Pty Ltd" {
		t.Fatalf("DocumentControl Client = %q, want Corrected Client Holdings Pty Ltd", gotClient)
	}
	if !strings.Contains(gotWindow, "2026-09-01") || !strings.Contains(gotWindow, "2026-09-12") {
		t.Fatalf("DocumentControl Testing window = %q, want 2026-09-01..2026-09-12", gotWindow)
	}
	if len(model.Scope) != 1 || model.Scope[0].Value != "https://corrected.example" {
		t.Fatalf("Scope = %+v, want https://corrected.example", model.Scope)
	}
	// Verify rendered HTML cover and document control both carry the updated
	// client name and testing window dates.
	htmlBytes, err := Render(model, "html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	if !strings.Contains(html, "Corrected Client Holdings Pty Ltd") || !strings.Contains(html, "2026-09-01") || !strings.Contains(html, "2026-09-12") {
		t.Fatalf("rendered HTML missing updated client or dates")
	}

	// Clearing classification via SaveDraft and refreshing again must keep both
	// model.Classification and the DocumentControl Classification row empty
	// rather than restoring the template's default Confidential value.
	edit := decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false))
	edit.Definition.Classification = ""
	saveW := h.do("POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{
		"versionId":        edit.VersionID,
		"expectedRevision": edit.ExpectedRevision,
		"definition":       string(mustJSON(edit.Definition)),
	}, true)
	if saveW.Code != 200 {
		t.Fatalf("save-draft empty classification => %d %s", saveW.Code, saveW.Body.String())
	}
	refreshAgain := h.do("POST", "/api/app/reports/reports/"+reportID+"/refresh-findings", map[string]any{}, true)
	if refreshAgain.Code != 200 {
		t.Fatalf("second refresh-findings => %d %s", refreshAgain.Code, refreshAgain.Body.String())
	}
	if err := h.pool.QueryRow(h.ctx, `select content from report_versions where report_id = $1 and organisation_id = $2`, reportID, h.orgA).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	clearedModel, err := parseModel(raw)
	if err != nil {
		t.Fatal(err)
	}
	if clearedModel.Classification != "" {
		t.Fatalf("cleared Classification = %q, want empty", clearedModel.Classification)
	}
	for _, row := range clearedModel.DocumentControl {
		if row.Field == documentClassificationLabel && row.Value != "" {
			t.Fatalf("DocumentControl Classification = %q after empty classification refresh, want empty", row.Value)
		}
	}
}

func TestReportRenderFencingBlocksStaleRetriesAndOverlappingWorkers(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Fenced Render Report")
	var versionID string
	if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and organisation_id = $2`, reportID, h.orgA).Scan(&versionID); err != nil {
		t.Fatal(err)
	}

	// Queue a render (token T1), simulate a transient failure into retrying,
	// then save a draft edit. SaveDraft must cancel the retrying job and clear
	// render_token so a stale worker carrying T1 cannot overwrite the draft or
	// later approved state.
	meta := audit.RequestMeta{}
	author := Actor{OrganisationID: h.orgA, UserID: h.author}
	if err := h.in(h.orgA, func(ctx context.Context) error {
		_, err := h.registered().QueueGeneration(ctx, meta, author, reportID, []string{"html"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var jobID, token1 string
	if err := h.pool.QueryRow(h.ctx, `select id::text, payload->>'renderToken' from background_jobs
where organisation_id = $1 and type = 'report.generate' and payload->>'reportVersionId' = $2
order by created_at desc limit 1`, h.orgA, versionID).Scan(&jobID, &token1); err != nil {
		t.Fatal(err)
	}
	if token1 == "" {
		t.Fatal("expected QueueGeneration to populate renderToken in job payload")
	}
	h.exec(`update background_jobs set status = 'retrying', attempts = 1, available_at = now() + interval '5 minutes' where id = $1`, jobID)
	h.exec(`update report_versions set render_status = 'failed', render_error = 'transient error' where id = $1`, versionID)

	edit := decode[editPage](t, h.do("GET", "/api/app/reports/reports/"+reportID+"/edit", nil, false))
	saveW := h.do("POST", "/api/app/reports/reports/"+reportID+"/save-draft", map[string]any{
		"versionId":        edit.VersionID,
		"expectedRevision": edit.ExpectedRevision,
		"definition":       string(mustJSON(edit.Definition)),
		"title":            "Fenced Render Report Updated",
	}, true)
	if saveW.Code != 200 {
		t.Fatalf("save-draft after failed/retrying render => %d %s", saveW.Code, saveW.Body.String())
	}

	var jobStatus string
	if err := h.pool.QueryRow(h.ctx, `select status from background_jobs where id = $1`, jobID).Scan(&jobStatus); err != nil {
		t.Fatal(err)
	}
	if jobStatus != "cancelled" {
		t.Fatalf("superseded retrying job status = %q, want cancelled", jobStatus)
	}

	// Even if a slow worker had already picked up the old T1 payload before
	// SaveDraft ran, HandleJobForOrg must fence it out without altering state.
	if err := h.registered().HandleJobForOrg(h.ctx, h.orgA, map[string]any{
		"reportVersionId": versionID,
		"formats":         []any{"html"},
		"renderToken":     token1,
	}); err != nil {
		t.Fatalf("stale HandleJobForOrg err = %v, want nil skip", err)
	}
	var renderStatus string
	var exportKeys map[string]string
	var rawKeys []byte
	if err := h.pool.QueryRow(h.ctx, `select render_status, export_keys from report_versions where id = $1`, versionID).Scan(&renderStatus, &rawKeys); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(rawKeys, &exportKeys)
	if renderStatus != "not_requested" || len(exportKeys) != 0 {
		t.Fatalf("stale T1 retry mutated draft: render_status=%q export_keys=%v", renderStatus, exportKeys)
	}

	// Now test two overlapping workers carrying the SAME active renderToken T2
	// (simulating lease expiry and reclaim). Worker 1 pauses mid-Put while
	// Worker 2 reclaims and completes; Worker 1 must be fenced out and clean up
	// its orphaned object without clobbering Worker 2's export keys.
	if err := h.in(h.orgA, func(ctx context.Context) error {
		_, err := h.registered().QueueGeneration(ctx, meta, author, reportID, []string{"html"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var token2 string
	if err := h.pool.QueryRow(h.ctx, `select render_token from report_versions where id = $1`, versionID).Scan(&token2); err != nil {
		t.Fatal(err)
	}
	if token2 == "" || token2 == token1 {
		t.Fatalf("expected fresh render_token T2, got %q", token2)
	}

	baseStore := h.registered().Storage()
	var w1Key string
	w1Paused := make(chan struct{})
	w1Release := make(chan struct{})
	w1Store := &putHookStore{
		base: baseStore,
		onPutKey: func(key string) {
			w1Key = key
			close(w1Paused)
			<-w1Release
		},
	}
	w1Svc := *h.registered()
	w1Svc.Storage = func() storage.Provider { return w1Store }

	w1Done := make(chan error, 1)
	go func() {
		w1Done <- w1Svc.GenerateJobWithToken(h.ctx, h.orgA, versionID, token2, []string{"html"})
	}()
	<-w1Paused

	// Worker 2 reclaims the same renderToken T2 and completes while Worker 1 is stalled.
	if err := h.registered().GenerateJobWithToken(h.ctx, h.orgA, versionID, token2, []string{"html"}); err != nil {
		close(w1Release)
		t.Fatalf("worker 2 GenerateJobWithToken err = %v", err)
	}
	var w2RawKeys []byte
	if err := h.pool.QueryRow(h.ctx, `select render_status, export_keys from report_versions where id = $1`, versionID).Scan(&renderStatus, &w2RawKeys); err != nil {
		close(w1Release)
		t.Fatal(err)
	}
	w2Keys := map[string]string{}
	_ = json.Unmarshal(w2RawKeys, &w2Keys)
	if renderStatus != "completed" || w2Keys["html"] == "" {
		close(w1Release)
		t.Fatalf("worker 2 did not complete: status=%q keys=%v", renderStatus, w2Keys)
	}

	// Release Worker 1; it must not overwrite Worker 2's key and must delete its own.
	close(w1Release)
	if err := <-w1Done; err != nil {
		t.Fatalf("fenced worker 1 returned err = %v, want nil", err)
	}
	var afterRawKeys []byte
	if err := h.pool.QueryRow(h.ctx, `select render_status, export_keys from report_versions where id = $1`, versionID).Scan(&renderStatus, &afterRawKeys); err != nil {
		t.Fatal(err)
	}
	afterKeys := map[string]string{}
	_ = json.Unmarshal(afterRawKeys, &afterKeys)
	if renderStatus != "completed" || afterKeys["html"] != w2Keys["html"] {
		t.Fatalf("fenced worker 1 clobbered worker 2: status=%q keys=%v want=%v", renderStatus, afterKeys, w2Keys)
	}
	if exists, _ := baseStore.Exists(h.ctx, w1Key); exists {
		t.Fatalf("fenced worker 1 left orphaned storage object %q", w1Key)
	}

	// Downloading the completed export must include exact Content-Length and X-Content-Sha256.
	dl := h.do("POST", "/api/v1/reports/"+reportID+"/exports/html", nil, false)
	if dl.Code != 200 {
		t.Fatalf("download html => %d %s", dl.Code, dl.Body.String())
	}
	sum := sha256.Sum256(dl.Body.Bytes())
	if got := dl.Header().Get("Content-Length"); got != strconv.Itoa(dl.Body.Len()) {
		t.Fatalf("report export Content-Length = %q, want %d", got, dl.Body.Len())
	}
	if got := dl.Header().Get("X-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("report export X-Content-Sha256 = %q, want %x", got, sum)
	}

	// Legacy tokenless background jobs dispatched via HandleJobForOrg must not
	// displace a newer tokenised render, and requesting changes while a render
	// is queued/running must reset render_status to not_requested so editing is
	// not blocked.
	if err := h.in(h.orgA, func(ctx context.Context) error {
		if _, _, err := h.registered().Transition(ctx, meta, author, reportID, "internal_review", nil); err != nil {
			return err
		}
		_, err := h.registered().QueueGeneration(ctx, meta, author, reportID, []string{"html"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.registered().HandleJobForOrg(h.ctx, h.orgA, map[string]any{
		"reportVersionId": versionID,
		"formats":         []any{"html"},
	}); err != nil {
		t.Fatalf("legacy tokenless HandleJobForOrg err = %v, want nil skip", err)
	}
	if err := h.pool.QueryRow(h.ctx, `select render_status from report_versions where id = $1`, versionID).Scan(&renderStatus); err != nil {
		t.Fatal(err)
	}
	if renderStatus != "queued" {
		t.Fatalf("legacy tokenless job displaced active tokenised render: render_status=%q, want queued", renderStatus)
	}

	reason := "Please expand remediation detail"
	if err := h.in(h.orgA, func(ctx context.Context) error {
		_, _, err := h.registered().Transition(ctx, meta, author, reportID, "changes_requested", &reason)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(h.ctx, `select render_status from report_versions where id = $1`, versionID).Scan(&renderStatus); err != nil {
		t.Fatal(err)
	}
	if renderStatus != "not_requested" {
		t.Fatalf("changes_requested during queued render left render_status=%q, want not_requested", renderStatus)
	}
	rpEditable := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
	if !rpEditable.CanEdit {
		t.Fatalf("expected CanEdit=true immediately after changes_requested cancelled queued render")
	}

	// Pre-upgrade legacy tokenless jobs must also be skipped when render_status
	// is not_requested or already completed (even when render_token is NULL),
	// while still running cleanly for a legitimate queued/failed legacy job.
	h.exec(`update report_versions set status = 'approved', render_status = 'not_requested', render_token = null, export_keys = '{}'::jsonb, export_checksums = '{}'::jsonb, storage_key_pdf = null, storage_key_docx = null where id = $1`, versionID)
	if err := h.registered().HandleJobForOrg(h.ctx, h.orgA, map[string]any{
		"reportVersionId": versionID,
		"formats":         []any{"html"},
	}); err != nil {
		t.Fatalf("legacy job on not_requested approved version err = %v", err)
	}
	if err := h.pool.QueryRow(h.ctx, `select render_status from report_versions where id = $1`, versionID).Scan(&renderStatus); err != nil {
		t.Fatal(err)
	}
	if renderStatus != "not_requested" {
		t.Fatalf("legacy tokenless job overwrote not_requested version: render_status=%q", renderStatus)
	}
	// Legitimate pre-upgrade queued legacy job (render_token IS NULL, render_status='queued') completes cleanly.
	h.exec(`update report_versions set render_status = 'queued', render_token = null where id = $1`, versionID)
	if err := h.registered().HandleJobForOrg(h.ctx, h.orgA, map[string]any{
		"reportVersionId": versionID,
		"formats":         []any{"html"},
	}); err != nil {
		t.Fatalf("legitimate legacy queued job err = %v", err)
	}
	var completedKeysRaw []byte
	if err := h.pool.QueryRow(h.ctx, `select render_status, export_keys from report_versions where id = $1`, versionID).Scan(&renderStatus, &completedKeysRaw); err != nil {
		t.Fatal(err)
	}
	completedKeys := map[string]string{}
	_ = json.Unmarshal(completedKeysRaw, &completedKeys)
	if renderStatus != "completed" || completedKeys["html"] == "" {
		t.Fatalf("legitimate legacy queued job did not complete: status=%q keys=%v", renderStatus, completedKeys)
	}
	// Another stale legacy tokenless job arriving after completion must NOT overwrite completed export_keys.
	if err := h.registered().HandleJobForOrg(h.ctx, h.orgA, map[string]any{
		"reportVersionId": versionID,
		"formats":         []any{"markdown"},
	}); err != nil {
		t.Fatalf("stale legacy job on completed version err = %v", err)
	}
	var afterCompletedKeysRaw []byte
	if err := h.pool.QueryRow(h.ctx, `select export_keys from report_versions where id = $1`, versionID).Scan(&afterCompletedKeysRaw); err != nil {
		t.Fatal(err)
	}
	afterCompletedKeys := map[string]string{}
	_ = json.Unmarshal(afterCompletedKeysRaw, &afterCompletedKeys)
	if afterCompletedKeys["html"] != completedKeys["html"] || afterCompletedKeys["markdown"] != "" {
		t.Fatalf("stale legacy job mutated completed export_keys: got %v, want %v", afterCompletedKeys, completedKeys)
	}
}

func TestRemediationLetterAndRetestRecommendations(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	author := f.actor(f.author)
	engID := uuid.NewString()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status)
values ($1::uuid, $2, $3, 'Retest Letter Test', 'RLT-'||left($1::text, 8), 'Web Application', 'reporting')`, engID, f.orgA, f.client)
	for _, row := range []struct{ id, title, status string }{
		{"OPEN-001", "Still open issue", "published"},
		{"RES-002", "Resolved issue", "resolved"},
		{"CLS-003", "Closed issue", "closed"},
		{"ACC-004", "Accepted risk", "risk_accepted"},
	} {
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, remediation, client_visible, published_at, author_id)
values ($1::uuid, $2, $3, $4, $5, $6, 'high', 'Action for '||$4, true, now(), $7)`,
			uuid.NewString(), f.orgA, engID, row.id, row.title, row.status, f.author)
	}
	var letter, retest *Created
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Letter Tpl", "", mustJSON(ProfessionalPentestTemplate()), nil)
		if err != nil {
			return err
		}
		if letter, err = f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Remediation Letter", "remediation_letter"); err != nil {
			return err
		}
		retest, err = f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Retest Report", "retest")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, rep := range []*Created{letter, retest} {
		if len(rep.Model.Recommendations) != 1 || rep.Model.Recommendations[0].Identifier != "OPEN-001" {
			t.Fatalf("%s recommendations = %+v, want only OPEN-001", rep.Report.Title, rep.Model.Recommendations)
		}
	}
	var findingsHeading string
	for _, sec := range letter.Model.Sections {
		if sec.Definition.Type == "findings" {
			findingsHeading = deref(sec.Definition.Title)
		}
	}
	if findingsHeading != "Findings and remediation status" {
		t.Fatalf("remediation_letter findings heading = %q, want %q", findingsHeading, "Findings and remediation status")
	}
}

func TestMigration0023CancelsSupersededLegacyReportJobs(t *testing.T) {
	h := newHTTPFixture(t)
	reportID := h.createReport(t, "Legacy Two-Job Upgrade")
	var versionID string
	if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and version = 1`, reportID).Scan(&versionID); err != nil {
		t.Fatal(err)
	}
	// Simulate pre-0022 state: an older html-only job failed into retrying, then
	// the user queued a newer pdf+docx job while render_status was failed.
	// Neither job carries renderToken.
	h.exec(`update report_versions set render_status = 'queued', render_token = null, render_attempt_token = null, export_keys = '{}'::jsonb, export_checksums = '{}'::jsonb where id = $1`, versionID)
	oldJobID := uuid.NewString()
	newJobID := uuid.NewString()
	staleTargetVersionID := uuid.NewString()
	// Also verify a second report version where an older retrying html job
	// coexists with a newer crashed 'running' pdf+docx job: migration 0023 must
	// rank the running job newest, cancel the older retrying job, and leave the
	// running job intact so its lease-expiry retry generates pdf+docx.
	reportID2 := h.createReport(t, "Legacy Running Newer Job")
	var versionID2 string
	if err := h.pool.QueryRow(h.ctx, `select id::text from report_versions where report_id = $1 and version = 1`, reportID2).Scan(&versionID2); err != nil {
		t.Fatal(err)
	}
	h.exec(`update report_versions set render_status = 'running', render_token = null, render_attempt_token = null where id = $1`, versionID2)
	oldRetry2 := uuid.NewString()
	newerRunning2 := uuid.NewString()
	h.exec(`insert into background_jobs (id, organisation_id, type, status, payload, created_at) values
($1, $4, 'report.generate', 'retrying', jsonb_build_object('reportVersionId', $5::text, 'formats', jsonb_build_array('html')), now() - interval '5 minutes'),
($2, $4, 'report.generate', 'queued', jsonb_build_object('reportVersionId', $5::text, 'formats', jsonb_build_array('pdf', 'docx')), now() - interval '1 minute'),
($3, $4, 'report.generate', 'retrying', jsonb_build_object('reportVersionId', $6::text, 'formats', jsonb_build_array('html')), now() - interval '2 minutes'),
($7, $4, 'report.generate', 'retrying', jsonb_build_object('reportVersionId', $9::text, 'formats', jsonb_build_array('html')), now() - interval '6 minutes'),
($8, $4, 'report.generate', 'running', jsonb_build_object('reportVersionId', $9::text, 'formats', jsonb_build_array('pdf', 'docx')), now() - interval '2 minutes')`,
		oldJobID, newJobID, uuid.NewString(), h.orgA, versionID, staleTargetVersionID, oldRetry2, newerRunning2, versionID2)

	rawSQL, err := migrations.FS.ReadFile("0023_cancel_superseded_legacy_report_jobs.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range strings.Split(string(rawSQL), "--> statement-breakpoint") {
		if q := strings.TrimSpace(stmt); q != "" {
			h.exec(q)
		}
	}

	var oldStatus, newStatus, oldStatus2, newStatus2 string
	if err := h.pool.QueryRow(h.ctx, `select status::text from background_jobs where id = $1`, oldJobID).Scan(&oldStatus); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(h.ctx, `select status::text from background_jobs where id = $1`, newJobID).Scan(&newStatus); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(h.ctx, `select status::text from background_jobs where id = $1`, oldRetry2).Scan(&oldStatus2); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(h.ctx, `select status::text from background_jobs where id = $1`, newerRunning2).Scan(&newStatus2); err != nil {
		t.Fatal(err)
	}
	if oldStatus != "cancelled" || newStatus != "queued" {
		t.Fatalf("after migration 0023: oldStatus=%q newStatus=%q, want cancelled/queued", oldStatus, newStatus)
	}
	if oldStatus2 != "cancelled" || newStatus2 != "running" {
		t.Fatalf("after migration 0023 (running newer job): oldStatus2=%q newStatus2=%q, want cancelled/running", oldStatus2, newStatus2)
	}
	var staleCancelled int
	if err := h.pool.QueryRow(h.ctx, `select count(*)::int from background_jobs where organisation_id = $1 and payload->>'reportVersionId' = $2 and status = 'cancelled'`, h.orgA, staleTargetVersionID).Scan(&staleCancelled); err != nil || staleCancelled != 1 {
		t.Fatalf("stale legacy job not cancelled by migration 0023: count=%d err=%v", staleCancelled, err)
	}

	// Executing the remaining newest legacy job produces both pdf and docx cleanly.
	if err := h.registered().HandleJobForOrg(h.ctx, h.orgA, map[string]any{
		"reportVersionId": versionID,
		"formats":         []any{"pdf", "docx"},
	}); err != nil {
		t.Fatalf("newest legacy job err = %v", err)
	}
	var renderStatus string
	var keysRaw []byte
	if err := h.pool.QueryRow(h.ctx, `select render_status::text, export_keys from report_versions where id = $1`, versionID).Scan(&renderStatus, &keysRaw); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	_ = json.Unmarshal(keysRaw, &keys)
	if renderStatus != "completed" || keys["pdf"] == "" || keys["docx"] == "" {
		t.Fatalf("newest legacy job did not produce pdf and docx: status=%q keys=%v", renderStatus, keys)
	}
}

// ---- helpers

// registered is the Service Register built (the one the handlers use).
func (h *httpFixture) registered() *Service { return h.deps.Services.Reports().(*port).svc }

func (h *httpFixture) createReport(t *testing.T, title string) string {
	t.Helper()
	return h.createReportFrom(t, title, BlankTemplate())
}

func (h *httpFixture) createReportFrom(t *testing.T, title string, def TemplateDefinition) string {
	t.Helper()
	w := h.do("POST", "/api/app/reports/create-report-template", map[string]any{"name": title + " template", "definition": string(mustJSON(def))}, true)
	if w.Code != 200 {
		t.Fatalf("template %d %s", w.Code, w.Body.String())
	}
	templateID := strings.TrimPrefix(decode[actionOK](t, w).Redirect, "/templates/")
	if w := h.do("POST", "/api/app/reports/create-report", map[string]any{"engagementId": h.engagement, "templateId": templateID, "title": title}, true); w.Code != 200 {
		t.Fatalf("create %d %s", w.Code, w.Body.String())
	}
	var id string
	if err := h.pool.QueryRow(h.ctx, `select id::text from reports where organisation_id = $1 and title = $2`, h.orgA, title).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (h *httpFixture) waitRender(t *testing.T, reportID string) reportPage {
	t.Helper()
	var rp reportPage
	for i := 0; i < 200; i++ {
		rp = decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+reportID, nil, false))
		if rp.Current.RenderStatus == "completed" || rp.Current.RenderStatus == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return rp
}

func TestExportRequiresScreenshotInImageBlock(t *testing.T) {
	h := newHTTPFixture(t)
	def := BlankTemplate()
	def.Sections = append(def.Sections, SectionDefinition{ID: "proof", Type: "image"})
	id := h.createReportFrom(t, "Missing screenshot", def)
	w := h.do("POST", "/api/app/reports/reports/"+id+"/queue-generation", map[string]any{"formats": []string{"pdf", "docx"}}, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "screenshot") {
		t.Fatalf("empty screenshot queued: %d %s", w.Code, w.Body.String())
	}
	h.exec(`update report_versions set render_status='completed',status='approved' where report_id=$1`, id)
	h.exec(`update reports set status='approved' where id=$1`, id)
	w = h.do("POST", "/api/app/reports/reports/"+id+"/transition", map[string]any{"toStatus": "published"}, true)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "screenshot") {
		t.Fatalf("pre-upgrade incomplete export published: %d %s", w.Code, w.Body.String())
	}
}

func TestReportPageTracksOnlyCurrentRenderRetry(t *testing.T) {
	h := newHTTPFixture(t)
	id := h.createReport(t, "Interrupted report")
	h.exec(`update report_versions set render_status='failed',render_token='current' where report_id=$1`, id)
	h.exec(`insert into background_jobs(organisation_id,type,status,payload,attempts,max_attempts,available_at)
select organisation_id,'report.generate','retrying',jsonb_build_object('reportVersionId',id::text,'renderToken','current'),1,5,now()+interval '1 minute' from report_versions where report_id=$1`, id)
	for _, want := range []string{"retrying", "failed"} {
		rp := decode[reportPage](t, h.do("GET", "/api/app/reports/reports/"+id, nil, false))
		if rp.Current.RenderStatus != want {
			t.Fatalf("workspace status = %s, want %s", rp.Current.RenderStatus, want)
		}
		h.exec(`update report_versions set render_token='replacement' where report_id=$1`, id)
	}
}
