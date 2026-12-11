package importsexchange

// Regression tests for the adversarial-review gaps (docs/rewrite/parity/
// imports-exchange.md "Review fixes"). DB tests need TEST_DATABASE_URL.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/httpx"
)

// cancellingBody cancels the request context once the handler has read the
// whole body: the browser dropping the fetch (navigation right after
// "Import selected") while the server works on the request.
type cancellingBody struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (b *cancellingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.cancel()
	}
	return n, err
}

func (b *cancellingBody) Close() error { return nil }

// doAborted sends a request whose context is cancelled as soon as the body
// has been consumed.
func (h *httpFixture) doAborted(method, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(method, path, nil).WithContext(ctx)
	req.Body = &cancellingBody{r: bytes.NewReader(body), cancel: cancel}
	req.ContentLength = int64(len(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func TestClientAbortDoesNotRollBackApplyOrIngest(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Abort")
	ownerID := h.user(org, "organisation_owner")
	cookie := h.cookie(ownerID)
	_, engagementID := h.engagement(org)
	admin := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	preview := h.preview(admin, engagementID, csvBytes("1,Abort marker,high,abort.test,x", "2,Abort excluded,low,abort.test,y"), "")
	var marker string
	for _, item := range preview.Items {
		if item.Title == "Abort marker" {
			marker = item.ID
		}
	}

	// applyScannerImportAction: the browser navigates away right after the click.
	rec := h.doAborted("POST", "/api/app/importsexchange/imports/"+preview.Run.ID+"/apply",
		[]byte(`{"itemIds":["`+marker+`"]}`), map[string]string{"Cookie": cookie, "Content-Type": "application/json"})
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	if n := h.scalar(`select count(*) from findings where engagement_id = $1 and title = 'Abort marker'`, engagementID); n.(int64) != 1 {
		t.Fatal("aborted apply must still commit the finding")
	}
	if status := h.scalar(`select status from import_runs where id = $1`, preview.Run.ID); status != "applied" {
		t.Fatal(status)
	}

	// POST /api/v1/engagements/{id}/imports (ingest) with a dropped client.
	key := h.apiKey(org, ownerID, []string{"imports:write"})
	body := []byte(`{"adapter":"json","content":"{\"findings\":[{\"title\":\"Aborted ingest\",\"severity\":\"low\"}]}"}`)
	rec = h.doAborted("POST", "/api/v1/engagements/"+engagementID+"/imports", body,
		map[string]string{"Authorization": "Bearer " + key, "Content-Type": "application/json"})
	if rec.Code != 201 {
		t.Fatalf("ingest: %d %s", rec.Code, rec.Body.String())
	}
	if n := h.scalar(`select count(*) from findings where engagement_id = $1 and title = 'Aborted ingest'`, engagementID); n.(int64) != 1 {
		t.Fatal("aborted ingest must still commit")
	}

	// importOrganisationBundleAction with a dropped client.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "bundle.json")
	_, _ = fw.Write([]byte(`{"organisation":{"id":"` + org + `"},"clients":[{"id":"` + newUUID() + `","name":"Aborted bundle client"}]}`))
	_ = mw.Close()
	rec = h.doAborted("POST", "/api/app/importsexchange/import-organisation-bundle", buf.Bytes(),
		map[string]string{"Cookie": cookie, "Content-Type": mw.FormDataContentType()})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"message":"Imported clients=1`) {
		t.Fatalf("bundle: %d %s", rec.Code, rec.Body.String())
	}
	if n := h.scalar(`select count(*) from clients where organisation_id = $1 and name = 'Aborted bundle client'`, org); n.(int64) != 1 {
		t.Fatal("aborted bundle import must still commit")
	}
}

func TestServiceAccountIngestRechecksKeyCreatorAccess(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Service account ingest")
	creatorID := h.user(org, "consultant")
	_, engagementID := h.engagement(org)
	serviceAccountID := newUUID()
	h.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1, $2, 'scanner', $3)`, serviceAccountID, org, creatorID)
	token := "dd_svc_" + strings.ReplaceAll(newUUID(), "-", "")
	sum := sha256.Sum256([]byte(token))
	h.exec(`insert into api_keys (organisation_id, kind, service_account_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, 'service', $2, $3, 'svc', $4, $5, $6)`, org, serviceAccountID, creatorID, token[:12], hex.EncodeToString(sum[:]), []string{"imports:write"})
	headers := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}
	body := func(title string) io.Reader {
		return strings.NewReader(`{"adapter":"json","content":"{\"findings\":[{\"title\":\"` + title + `\",\"severity\":\"low\"}]}"}`)
	}

	// The key creator is not an engagement member: createWorkspaceNote's
	// requireEngagement -> assertEngagementAccess(createdBy) refuses with 404
	// and the whole ingest rolls back (preview skipped the check because
	// service accounts see every engagement).
	rec := h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", body("Refused service ingest"), headers)
	if rec.Code != 404 || envelopeCode(t, rec) != "not_found" || !strings.Contains(rec.Body.String(), "The requested engagement was not found") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if n := h.scalar(`select count(*) from findings where engagement_id = $1 and title = 'Refused service ingest'`, engagementID); n.(int64) != 0 {
		t.Fatal("the refused ingest must roll back its findings")
	}
	if n := h.scalar(`select count(*) from notes where engagement_id = $1`, engagementID); n.(int64) != 0 {
		t.Fatal("no journal note may be written")
	}

	// Once the creator is an engagement member the same key ingests.
	h.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, org, engagementID, creatorID)
	rec = h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", body("Allowed service ingest"), headers)
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if author := h.scalar(`select author_id::text from notes where engagement_id = $1`, engagementID); author != creatorID {
		t.Fatal("journal note author", author)
	}
}

func TestNoteFallbackRechecksWritableEngagement(t *testing.T) {
	f := newFixture(t)
	org := f.org("Workspace writable")
	ownerID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	actor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	f.exec(`update engagements set status = 'archived' where id = $1`, engagementID)
	err := f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
		_, err := f.svc.createNote(ctx, actor, app.NoteInput{EngagementID: engagementID, Title: "x", Body: "y", Kind: "testing_journal", Visibility: "team"})
		return err
	})
	if e, ok := apperr.As(err); !ok || e.Name != "EngagementReadOnlyError" {
		t.Fatalf("archived engagement: %v", err)
	}
	err = f.deps.DB.WithTenant(f.ctx, org, func(ctx context.Context) error {
		_, err := f.svc.createTimelineEntry(ctx, actor, app.TimelineInput{EngagementID: newUUID(), OccurredAt: time.Now(), Phase: "testing", Description: "x"})
		return err
	})
	if e, ok := apperr.As(err); !ok || e.Status != 404 {
		t.Fatalf("unknown engagement: %v", err)
	}
}

func TestStorageFallbackFailsClosedForRemoteProviders(t *testing.T) {
	f := newFixture(t)
	org := f.org("Storage provider")
	ownerID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	actor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	for provider, want := range map[string]string{
		"s3":    "Storage provider s3 is not available",
		"minio": "Storage provider minio is not available",
		"azure": "Storage provider azure is not available",
		"ftp":   "Unknown storage provider ftp",
	} {
		cfg, err := config.FromEnv(func(name string) string {
			switch name {
			case "STORAGE_PROVIDER":
				return provider
			case "LOCAL_STORAGE_ROOT":
				return t.TempDir()
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		deps := *f.deps
		deps.Config = cfg
		svc := &service{d: &deps}
		_, err = svc.PreviewScannerImport(f.ctx, actor, PreviewInput{EngagementID: engagementID, Adapter: "csv", Filename: "scan.csv",
			MediaType: "text/csv", Bytes: csvBytes("1,Remote,high,r.test,x")}, "preview")
		if err == nil || err.Error() != want {
			t.Fatalf("%s: %v", provider, err)
		}
	}
	if n := f.scalar(`select count(*) from evidence where organisation_id = $1`, org); n.(int64) != 0 {
		t.Fatal("no evidence may be diverted to local storage")
	}
}

// fakeUploader records UploadWith calls and runs onStored like the findings
// port: inside a tenant transaction after inserting the evidence row.
type fakeUploader struct {
	app.Evidence
	f     *fixture
	calls atomic.Int32
	got   app.EvidenceUpload
	actor app.EvidenceActor
}

func (u *fakeUploader) UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
	onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error) {
	u.calls.Add(1)
	u.got, u.actor = in, a
	body, _ := io.ReadAll(in.Body)
	sum := sha256.Sum256(body)
	row := app.EvidenceRecord{EngagementID: in.EngagementID, Filename: safeUploadFilename(in.Filename), SHA256: hex.EncodeToString(sum[:]),
		Classification: in.Classification, MediaType: in.MediaType, Size: int64(len(body))}
	err := u.f.deps.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		var clientID string
		if err := u.f.deps.DB.Q(ctx).QueryRow(ctx, `select client_id from engagements where id = $1`, in.EngagementID).Scan(&clientID); err != nil {
			return err
		}
		if err := u.f.deps.DB.Q(ctx).QueryRow(ctx, `insert into evidence (organisation_id, client_id, engagement_id, original_filename,
  storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification)
values ($1, $2, $3, $4, 'local', $5, $6, $7, $8, $9, 'internal') returning id`, a.OrganisationID, clientID, in.EngagementID, row.Filename,
			"fake/"+newUUID(), in.MediaType, row.Size, row.SHA256, a.UserID).Scan(&row.ID); err != nil {
			return err
		}
		return onStored(ctx, row)
	})
	return row, err
}

func TestSourceUploadUsesEvidencePortWhenInstalled(t *testing.T) {
	f := newFixture(t)
	org := f.org("Evidence port")
	ownerID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	uploader := &fakeUploader{f: f}
	f.deps.Services.SetEvidence(uploader)
	actor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	p := f.preview(actor, engagementID, csvBytes("1,Port item,high,p.test,x"), newUUID())
	if uploader.calls.Load() != 1 || uploader.got.Classification != "internal" || !uploader.got.AllowDuplicate ||
		!uploader.actor.CanViewRestricted || uploader.got.MediaType != "text/csv" || uploader.got.Filename != "scan.csv" {
		t.Fatalf("upload %+v actor %+v", uploader.got, uploader.actor)
	}
	if p.Run.SourceEvidenceID == "" || p.Run.SourceEvidenceID != p.SourceEvidence.ID || len(p.Items) != 1 {
		t.Fatalf("run %+v", p.Run)
	}
	if immutable := f.scalar(`select immutable from evidence where id = $1`, p.Run.SourceEvidenceID); immutable != true {
		t.Fatal("source evidence must be immutable")
	}
}

// fakeFindings is the Findings port: ScheduleDefaults must run on the apply
// transaction (Q(ctx)) once per distinct severity.
type fakeFindings struct {
	app.Findings
	f          *fixture
	severities []string
	inTx       bool
}

func (p *fakeFindings) ScheduleDefaults(ctx context.Context, organisationID, clientID, severity string, dueAt *time.Time) (*time.Time, *time.Time, error) {
	p.severities = append(p.severities, severity)
	var locked bool
	// The run row is locked by the apply transaction: only that transaction
	// can see the lock as its own.
	if err := p.f.deps.DB.Q(ctx).QueryRow(ctx, `select pg_current_xact_id_if_assigned() is not null`).Scan(&locked); err != nil {
		return nil, nil, err
	}
	p.inTx = p.inTx || locked
	due := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	retain := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	return &due, &retain, nil
}

func TestApplyUsesFindingsSchedulePort(t *testing.T) {
	f := newFixture(t)
	org := f.org("Schedule port")
	ownerID := f.user(org, "organisation_owner")
	_, engagementID := f.engagement(org)
	port := &fakeFindings{f: f}
	f.deps.Services.SetFindings(port)
	actor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	p := f.preview(actor, engagementID, csvBytes("1,High one,high,s.test,x", "2,High two,high,s.test,y", "3,Low one,low,s.test,z"), "")
	ids := []string{}
	for _, item := range p.Items {
		ids = append(ids, item.ID)
	}
	if _, err := f.svc.ApplyScannerImport(f.ctx, actor, p.Run.ID, ids); err != nil {
		t.Fatal(err)
	}
	if len(port.severities) != 2 || !port.inTx {
		t.Fatalf("severities %v inTx %v", port.severities, port.inTx)
	}
	var due, retain time.Time
	if err := f.pool.QueryRow(f.ctx, `select due_at, retain_until from findings where engagement_id = $1 and title = 'Low one'`, engagementID).Scan(&due, &retain); err != nil {
		t.Fatal(err)
	}
	if due.Year() != 2030 || retain.Year() != 2031 {
		t.Fatal(due, retain)
	}
}

func TestLocalScheduleDefaultsFollowJavaScriptNumber(t *testing.T) {
	f := newFixture(t)
	org := f.org("Retention coercion")
	ownerID := f.user(org, "organisation_owner")
	clientID, engagementID := f.engagement(org)
	actor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	f.exec(`insert into sla_policies (organisation_id, severity, days) values ($1, 'high', 7)`, org)
	f.exec(`insert into sla_policies (organisation_id, client_id, severity, days) values ($1, $2, 'high', 3)`, org, clientID)
	for i, c := range []struct {
		policy string
		days   int // 0 = no retention date
	}{
		{`{"findingDays":" 30 "}`, 30}, {`{"findingDays":[30]}`, 30}, {`{"findingDays":"0x1e"}`, 30},
		{`{"findingDays":30.9}`, 30}, {`{"findingDays":"30abc"}`, 0}, {`{"findingDays":36501}`, 0}, {`{}`, 0},
	} {
		f.exec(`update clients set retention_policy = $2::jsonb where id = $1`, clientID, c.policy)
		p := f.preview(actor, engagementID, csvBytes(strings.Repeat("9", i+1)+",Retention "+c.policy+",high,ret.test,x"), "")
		if _, err := f.svc.ApplyScannerImport(f.ctx, actor, p.Run.ID, []string{p.Items[0].ID}); err != nil {
			t.Fatal(err)
		}
		var due, created time.Time
		var retain *time.Time
		if err := f.pool.QueryRow(f.ctx, `select due_at, retain_until, created_at from findings where id = (select finding_id from import_items where id = $1)`,
			p.Items[0].ID).Scan(&due, &retain, &created); err != nil {
			t.Fatal(err)
		}
		if d := due.Sub(created); d < 71*time.Hour || d > 73*time.Hour {
			t.Fatalf("%s: client SLA (3 days) must win, got %v", c.policy, d)
		}
		switch {
		case c.days == 0 && retain != nil:
			t.Fatalf("%s: unexpected retention %v", c.policy, retain)
		case c.days > 0 && (retain == nil || retain.Sub(created).Round(time.Hour) != time.Duration(c.days)*24*time.Hour):
			t.Fatalf("%s: retention %v", c.policy, retain)
		}
	}
}

func TestBundleImportErrorWordingAndDates(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Bundle wording")
	cookie := h.cookie(h.user(org, "organisation_owner"))
	upload := func(content string) string {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "bundle.json")
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		rec := h.do("POST", "/api/app/importsexchange/import-organisation-bundle", &buf, map[string]string{"Cookie": cookie, "Content-Type": mw.FormDataContentType()})
		var out struct {
			Data OrganisationImportState `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.Data.Error != "" {
			return out.Data.Error
		}
		return out.Data.Message
	}
	// The bundle's client id is new to the org, so each import inserts a
	// remapped client; keep names unique (clients_org_name_uq).
	clientID := newUUID()
	bundle := func(engagement string) string {
		return `{"organisation":{"id":"` + org + `"},"clients":[{"id":"` + clientID + `","name":"C ` + newUUID() + `"}],"engagements":[` + engagement + `]}`
	}
	engagement := func(fields string) string {
		return `{"id":"` + newUUID() + `","clientId":"` + clientID + `"` + fields + `}`
	}
	for _, c := range []struct{ name, content, want string }{
		// Postgres rejected these in TS; userFacingError hid the detail.
		{"fractional progress", bundle(engagement(`,"progress":1.5`)), "Organisation import failed"},
		{"NaN progress", bundle(engagement(`,"progress":"abc"`)), "Organisation import failed"},
		{"exponent progress", bundle(engagement(`,"progress":1e21`)), "Organisation import failed"},
		{"year 0 retainUntil", bundle(engagement(`,"retainUntil":"0000-01-01T00:00:00Z"`)), "Organisation import failed"},
		// RangeError from toISOString is an intentional message.
		{"invalid retainUntil", bundle(engagement(`,"retainUntil":"not a date"`)), "Invalid time value"},
		// JSON.parse SyntaxError messages match V8.
		{"syntax", `{"organisation":`, "Unexpected end of JSON input"},
		{"syntax position", `{"organisation" 1}`, "Expected ':' after property name in JSON at position 16 (line 1 column 17)"},
		{"syntax token", `not json`, `Unexpected token 'o', "not json" is not valid JSON`},
	} {
		if got := upload(c.content); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
	// Dates JS accepts and the old fixed layouts did not.
	for raw, want := range map[string]time.Time{
		"Thu, 01 Jan 2026 10:00:00 +0200": time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC),
		"2026-01-01 10:00:00Z":            time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC),
		"2026-01-01T10:00:00+0000":        time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC),
		"2026-06-01":                      time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	} {
		name := "Dated " + newUUID() // unknown ids are remapped: find the row by name
		got := upload(bundle(`{"id":"` + newUUID() + `","clientId":"` + clientID + `","name":"` + name + `","retainUntil":"` + raw + `"}`))
		if !strings.HasPrefix(got, "Imported clients=1 engagements=1") {
			t.Fatalf("%s: %s", raw, got)
		}
		var stored time.Time
		if err := h.pool.QueryRow(h.ctx, `select retain_until from engagements where organisation_id = $1 and name = $2`, org, name).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !stored.Equal(want) {
			t.Fatalf("%s: stored %s want %s", raw, stored.UTC(), want)
		}
	}
}

func TestMultipartEdgeCasesMatchUndici(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("Multipart")
	ownerID := h.user(org, "organisation_owner")
	_, engagementID := h.engagement(org)
	key := h.apiKey(org, ownerID, []string{"imports:write"})
	post := func(contentType string, body []byte) *httptest.ResponseRecorder {
		return h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", bytes.NewReader(body),
			map[string]string{"Authorization": "Bearer " + key, "Content-Type": contentType})
	}
	part := func(disposition, content string) string {
		return "--XyZboundary\r\nContent-Disposition: form-data; " + disposition + "\r\n\r\n" + content + "\r\n"
	}
	form := func(parts ...string) []byte { return []byte(strings.Join(parts, "") + "--XyZboundary--\r\n") }
	const ct = "multipart/form-data; boundary=XyZboundary"
	csv := "title\nMultipart edge"

	// (1) Missing or wrong boundary: undici throws a TypeError -> 500.
	for _, c := range []struct {
		contentType string
		body        []byte
	}{
		{"multipart/form-data", form(part(`name="adapter"`, "csv"))},
		{"multipart/form-data; boundary=other", form(part(`name="adapter"`, "csv"))},
		{ct, []byte("garbage")},
	} {
		if rec := post(c.contentType, c.body); rec.Code != 500 || envelopeCode(t, rec) != "internal_error" {
			t.Fatalf("%q: %d %s", c.contentType, rec.Code, rec.Body.String())
		}
	}
	// (2) filename="" is still a File; its name falls back to the field.
	rec := post(ct, form(part(`name="adapter"`, "csv"), part(`name="mode"`, "preview"), part(`name="filename"`, "named.csv"),
		part(`name="file"; filename=""`, csv)))
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"sourceFilename":"named.csv"`) {
		t.Fatalf("empty filename: %d %s", rec.Code, rec.Body.String())
	}
	// (3) Directory parts are kept by undici and sanitised (dir/scan.csv -> dir-scan.csv).
	rec = post(ct, form(part(`name="adapter"`, "csv"), part(`name="mode"`, "preview"), part(`name="file"; filename="dir/scan.csv"`, csv+" 2")))
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"sourceFilename":"dir-scan.csv"`) {
		t.Fatalf("directory filename: %d %s", rec.Code, rec.Body.String())
	}
	// A text field named file is not a File (zod instanceof issue, 400).
	rec = post(ct, form(part(`name="adapter"`, "csv"), part(`name="file"`, csv)))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"message":"Invalid input: expected File, received string"`) {
		t.Fatalf("text file field: %d %s", rec.Code, rec.Body.String())
	}
}

func TestJSONBodyWithBOMIsAccepted(t *testing.T) {
	h := newHTTPFixture(t)
	org := h.org("BOM")
	ownerID := h.user(org, "organisation_owner")
	_, engagementID := h.engagement(org)
	key := h.apiKey(org, ownerID, []string{"imports:write"})
	body := "\ufeff" + `{"adapter":"csv","content":"title\nBOM item","mode":"preview"}`
	rec := h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", strings.NewReader(body),
		map[string]string{"Authorization": "Bearer " + key, "Content-Type": "application/json"})
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	// Invalid UTF-8 is still invalid_json.
	rec = h.do("POST", "/api/v1/engagements/"+engagementID+"/imports", bytes.NewReader([]byte{'{', 0xff, '}'}),
		map[string]string{"Authorization": "Bearer " + key, "Content-Type": "application/json"})
	if rec.Code != 400 || envelopeCode(t, rec) != "invalid_json" {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

// ---- database-free tests ----------------------------------------------------

// TestScannerImportValidationMatchesZod compares the 400 details with zod 4
// output captured from node (src/app/api/v1/engagements/[id]/imports jsonSchema
// with the real adapter list).
func TestScannerImportValidationMatchesZod(t *testing.T) {
	adapters := `["nmap","nessus","openvas","zap","burp","nuclei","sarif","trivy","grype","nikto","wpscan","testssl","prowler","scoutsuite","bloodhound","plextrac","dradis","ghostwriter","sysreptor","csv","json"]`
	enumMsg := `Invalid option: expected one of \"nmap\"|\"nessus\"|\"openvas\"|\"zap\"|\"burp\"|\"nuclei\"|\"sarif\"|\"trivy\"|\"grype\"|\"nikto\"|\"wpscan\"|\"testssl\"|\"prowler\"|\"scoutsuite\"|\"bloodhound\"|\"plextrac\"|\"dradis\"|\"ghostwriter\"|\"sysreptor\"|\"csv\"|\"json\"`
	uuidPattern := `"/^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/"`
	cases := []struct{ body, want string }{
		{`[]`, `[{"expected":"object","code":"invalid_type","path":[],"message":"Invalid input: expected object, received array"}]`},
		{`null`, `[{"expected":"object","code":"invalid_type","path":[],"message":"Invalid input: expected object, received null"}]`},
		{`{}`, `[{"code":"invalid_value","values":` + adapters + `,"path":["adapter"],"message":"` + enumMsg + `"},{"expected":"string","code":"invalid_type","path":["content"],"message":"Invalid input: expected string, received undefined"}]`},
		{`{"adapter":"bad","content":""}`, `[{"code":"invalid_value","values":` + adapters + `,"path":["adapter"],"message":"` + enumMsg + `"},{"origin":"string","code":"too_small","minimum":1,"inclusive":true,"path":["content"],"message":"Too small: expected string to have >=1 characters"}]`},
		{`{"adapter":5,"content":5,"attemptId":5,"filename":5,"mode":5}`, `[{"expected":"string","code":"invalid_type","path":["attemptId"],"message":"Invalid input: expected string, received number"},{"code":"invalid_value","values":` + adapters + `,"path":["adapter"],"message":"` + enumMsg + `"},{"expected":"string","code":"invalid_type","path":["filename"],"message":"Invalid input: expected string, received number"},{"expected":"string","code":"invalid_type","path":["content"],"message":"Invalid input: expected string, received number"},{"code":"invalid_value","values":["preview","ingest"],"path":["mode"],"message":"Invalid option: expected one of \"preview\"|\"ingest\""}]`},
		{`{"adapter":"nmap","content":"x","attemptId":"not-uuid","filename":"   ","mode":"bad"}`, `[{"origin":"string","code":"invalid_format","format":"uuid","pattern":` + uuidPattern + `,"path":["attemptId"],"message":"Invalid UUID"},{"origin":"string","code":"too_small","minimum":1,"inclusive":true,"path":["filename"],"message":"Too small: expected string to have >=1 characters"},{"code":"invalid_value","values":["preview","ingest"],"path":["mode"],"message":"Invalid option: expected one of \"preview\"|\"ingest\""}]`},
		{`{"adapter":"nmap","content":"x","filename":"` + strings.Repeat("a", 241) + `"}`, `[{"origin":"string","code":"too_big","maximum":240,"inclusive":true,"path":["filename"],"message":"Too big: expected string to have <=240 characters"}]`},
		{`{"adapter":"nmap","content":"x","filename":null,"mode":null,"attemptId":null}`, `[{"expected":"string","code":"invalid_type","path":["attemptId"],"message":"Invalid input: expected string, received null"},{"expected":"string","code":"invalid_type","path":["filename"],"message":"Invalid input: expected string, received null"},{"code":"invalid_value","values":["preview","ingest"],"path":["mode"],"message":"Invalid option: expected one of \"preview\"|\"ingest\""}]`},
	}
	h := &handlers{}
	for _, c := range cases {
		req := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		_, err := h.readScannerImportRequest(req)
		e, ok := apperr.As(err)
		if !ok || e.Code != "validation_error" {
			t.Fatalf("%s: %v", c.body, err)
		}
		// Compare decoded JSON: httpx.WriteJSON (foundation) escapes < > &
		// as \u003c..., which JSON clients decode identically.
		got, _ := json.Marshal(e.Details)
		var gotValue, wantValue any
		if err := json.Unmarshal(got, &gotValue); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(c.want), &wantValue); err != nil {
			t.Fatal(err)
		}
		g, _ := json.Marshal(gotValue)
		w, _ := json.Marshal(wantValue)
		if string(g) != string(w) || !bytes.Equal(keyOrder(got), keyOrder([]byte(c.want))) {
			t.Errorf("%s\n got %s\nwant %s", c.body, got, c.want)
		}
	}
	// The envelope carries the same details.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/", nil)
	httpx.WriteError(rec, req, zodError(zodInvalidUUID()))
	if !strings.Contains(rec.Body.String(), `"details":[{"origin":"string","code":"invalid_format","format":"uuid"`) {
		t.Fatal(rec.Body.String())
	}
}

// keyOrder lists the keys of each object in an array of flat objects, in
// document order (zod's key order is what clients printing details see).
func keyOrder(b []byte) []byte {
	var issues []json.RawMessage
	if err := json.Unmarshal(b, &issues); err != nil {
		return nil
	}
	var out []byte
	for _, issue := range issues {
		dec := json.NewDecoder(bytes.NewReader(issue))
		_, _ = dec.Token() // {
		for dec.More() {
			key, _ := dec.Token()
			out = append(out, key.(string)...)
			out = append(out, ',')
			var skip json.RawMessage
			_ = dec.Decode(&skip)
		}
		out = append(out, '|')
	}
	return out
}

func TestParseFormDataFlavours(t *testing.T) {
	body := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"C:\\\\dir\\\\scan.xml\"\r\n\r\n<x/>\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"blank\"; filename=\"\"\r\n\r\nzz\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\nbin\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n\ufeffhi\r\n--b--\r\n"
	undici, err := parseFormData([]byte(body), "multipart/form-data; boundary=b", undiciForm)
	if err != nil {
		t.Fatal(err)
	}
	if f := undici.file("file"); f == nil || f.name != `C:\\dir\\scan.xml` { // quoted values are not unescaped
		t.Fatalf("undici keeps the raw name: %+v", undici.get("file"))
	}
	if f := undici.file("blank"); f == nil || f.name != "" {
		t.Fatal("undici: filename=\"\" is a File")
	}
	if _, ok := undici.get("blob").(string); !ok {
		t.Fatal("undici: no filename means a string")
	}
	if undici.get("text") != "\ufeffhi" {
		t.Fatalf("undici keeps a BOM in text fields: %q", undici.get("text"))
	}
	busboy, err := parseFormData([]byte(body), "multipart/form-data; boundary=b", busboyForm)
	if err != nil {
		t.Fatal(err)
	}
	if f := busboy.file("file"); f == nil || f.name != "scan.xml" {
		t.Fatalf("busboy strips directories: %+v", busboy.get("file"))
	}
	if _, ok := busboy.get("blank").(string); !ok {
		t.Fatal("busboy: filename=\"\" is a field")
	}
	if f := busboy.file("blob"); f == nil || f.name != "" {
		t.Fatal("busboy: application/octet-stream is a file")
	}
	if _, err := parseFormData([]byte(body), "multipart/form-data", undiciForm); !errors.Is(err, errFormData) {
		t.Fatal(err)
	}
}

func TestPositiveDaysIsJavaScriptNumber(t *testing.T) {
	for _, c := range []struct {
		in   any
		days int
		ok   bool
	}{
		{30.0, 30, true}, {30.9, 30, true}, {" 30 ", 30, true}, {"\n30\t", 30, true}, {[]any{30.0}, 30, true},
		{[]any{"30"}, 30, true}, {"0x1e", 30, true}, {"1e1", 10, true}, {true, 1, true}, {36500.0, 36500, true},
		{"", 0, false}, {"30abc", 0, false}, {[]any{1.0, 2.0}, 0, false}, {nil, 0, false}, {false, 0, false},
		{0.0, 0, false}, {-1.0, 0, false}, {36500.5, 0, false}, {"Infinity", 0, false}, {map[string]any{}, 0, false},
	} {
		days, ok := positiveDays(c.in)
		if days != c.days || ok != c.ok {
			t.Errorf("positiveDays(%#v) = %d, %v; want %d, %v", c.in, days, ok, c.days, c.ok)
		}
	}
}

func TestDetachedIgnoresClientCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var seen error
	detached(func(w http.ResponseWriter, r *http.Request) { seen = r.Context().Err() })(httptest.NewRecorder(),
		httptest.NewRequest("POST", "/", nil).WithContext(ctx))
	if seen != nil {
		t.Fatal("detached handlers must not see the client's cancellation", seen)
	}
}
