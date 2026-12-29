package reports

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
	"dingodocs/internal/storage"
)

// Port of src/server/services/reports.integration.test.ts (the report
// engine cases; the AI-caption case belongs to integrations-ops/findings).

type fixture struct {
	t                                                  *testing.T
	ctx                                                context.Context
	pool                                               *pgxpool.Pool
	svc                                                *Service
	store                                              *localStore
	rec                                                *events.Recorder
	orgA, orgB, author, qa, approver, outsider, client string
	engagement, scope, asset, finding, evidence        string
}

func newFixture(t *testing.T) *fixture {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	d := db.New(pool)
	store, _ := newLocalStore(t.TempDir())
	rec := &events.Recorder{}
	f := &fixture{t: t, ctx: ctx, pool: pool, store: store, rec: rec}
	for _, p := range []*string{&f.orgA, &f.orgB, &f.author, &f.qa, &f.approver, &f.outsider, &f.client, &f.engagement, &f.scope, &f.asset, &f.finding, &f.evidence} {
		*p = uuid.NewString()
	}
	f.svc = &Service{DB: d, Audit: &audit.Logger{DB: d}, Events: func() events.Emitter { return rec }, Storage: func() storage.Provider { return store }}
	f.svc.Enqueue = f.svc.enqueueDirect
	t.Cleanup(f.cleanup)
	f.exec(`insert into users (id, name, email, email_verified) values ($1::uuid,'Report Author',$1::text||'@test.invalid',true),($2::uuid,'Report QA',$2::text||'@test.invalid',true),($3::uuid,'Report Approver',$3::text||'@test.invalid',true),($4::uuid,'Other Tenant',$4::text||'@test.invalid',true)`,
		f.author, f.qa, f.approver, f.outsider)
	f.exec(`insert into organisations (id, slug, name) values ($1::uuid, 'reports-'||$1::text, 'Report Security'), ($2::uuid, 'reports-'||$2::text, 'Other Reports')`, f.orgA, f.orgB)
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Report Client')`, f.client, f.orgA)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1::uuid, $2, $3, 'Portal Assessment', 'RPT-'||left($1::text, 8), 'Web Application', 'reporting')`, f.engagement, f.orgA, f.client)
	f.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, change_summary, created_by, approved_by, approved_at) values ($1,$2,$3,1,'approved','Approved scope',$4,$5,now())`, f.scope, f.orgA, f.engagement, f.author, f.qa)
	f.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value, scope_status) values ($1,$2,$3,'Portal','application','portal.report.test','in_scope')`, f.orgA, f.engagement, f.scope)
	f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier, criticality) values ($1,$2,$3,'Portal','application','portal.report.test','high')`, f.asset, f.orgA, f.engagement)
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, executive_summary, technical_detail, business_impact, remediation, cvss_vector, cvss_score, author_id)
values ($1,$2,$3,'WEB-001','Cross-tenant invoice access','qa_approved','high','Invoices can be retrieved across tenants.','The lookup omits the active tenant identifier.','Customer invoice data may be disclosed.','Scope invoice lookups to the active tenant.','CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H',8.7,$4)`, f.finding, f.orgA, f.engagement, f.author)
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2::uuid,$3,$4::uuid,'invoice-proof.png','local',$2::text||'/'||$4::text||'/invoice-proof.png','image/png',68,repeat('b',64),$5,'restricted','clean')`, f.evidence, f.orgA, f.client, f.engagement, f.author)
	f.exec(`insert into evidence_findings (organisation_id, evidence_id, finding_id) values ($1,$2,$3)`, f.orgA, f.evidence, f.finding)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("%v: %s", err, sql)
	}
}

func (f *fixture) cleanup() {
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err == nil {
		_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1)`, []string{f.orgA, f.orgB})
		_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
		_ = tx.Commit(ctx)
	}
	_, _ = f.pool.Exec(ctx, `delete from background_jobs where organisation_id = any($1)`, []string{f.orgA, f.orgB})
	_, _ = f.pool.Exec(ctx, `delete from organisations where id = any($1)`, []string{f.orgA, f.orgB})
	_, _ = f.pool.Exec(ctx, `delete from users where id = any($1)`, []string{f.author, f.qa, f.approver, f.outsider})
	f.pool.Close()
}

// in runs fn in a tenant scope for org (what every HTTP handler does).
func (f *fixture) in(org string, fn func(ctx context.Context) error) error {
	return f.svc.DB.WithTenant(f.ctx, org, fn)
}

func (f *fixture) actor(user string) Actor { return Actor{OrganisationID: f.orgA, UserID: user} }

func testDefinition() TemplateDefinition {
	return TemplateDefinition{
		Sections: []SectionDefinition{
			sec("cover", "cover", ""),
			secC("summary", "executive_summary", "Executive summary", "{{engagement.name}} for {{client.name}}"),
			withReusable(sec("method", "reusable_content", "Methodology"), "methodology"),
			withCondition(sec("chart", "chart", "Severity chart"), "hasFindings"),
			sec("matrix", "risk_matrix", "Risk matrix"),
			sec("scope", "scope", "Scope"),
			sec("assets", "assets", "Assets"),
			sec("findings", "findings", "Findings"),
			withCondition(sec("evidence", "evidence", "Evidence"), "hasEvidence"),
			sec("break", "page_break", ""),
			secC("appendix", "appendix", "Appendix", "Controlled document."),
		},
		ReusableContent: map[string]string{"methodology": "Risk-based testing under the approved Rules of Engagement."},
		Variables:       map[string]string{},
		Branding:        Branding{OrganisationName: ptr("Report Security"), PrimaryColour: "#174b6b", AccentColour: "#d59b2d"},
		Typography:      Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:          PageHeader{Left: ptr("{{organisation.name}}"), Right: ptr("Highly Confidential"), ShowRule: ptr(true)},
		Footer:          PageFooter{Left: ptr("{{engagement.reference}}"), ShowPageNumbers: ptr(true)},
		Watermark:       ptr("CONFIDENTIAL"),
		Classification:  "Confidential",
		Approvals:       []Approval{{"quality_assurance", true}},
		Signatures:      []Signature{{"Prepared by", "Lead consultant"}, {"Approved by", "Approver"}},
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func wantErr(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), contains) {
		t.Fatalf("expected error containing %q, got %v", contains, err)
	}
}

func isReadOnly(err error) bool {
	e, ok := apperr.As(err)
	return ok && e.Name == "EngagementReadOnlyError"
}

func TestReportEngine(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	author, qa, approver := f.actor(f.author), f.actor(f.qa), f.actor(f.approver)
	var reportID string
	var created *Created

	t.Run("versions templates and snapshots the complete live-preview model", func(t *testing.T) {
		err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Technical Assessment", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			revised := testDefinition()
			revised.Classification = "Highly Confidential"
			rev, err := f.svc.ReviseTemplate(ctx, meta, author, tpl.ID, mustJSON(revised), nil)
			if err != nil {
				return err
			}
			if rev.Version != 2 {
				t.Fatalf("revision version %d", rev.Version)
			}
			created, err = f.svc.CreateReport(ctx, meta, author, f.engagement, rev.ID, "Portal Security Assessment", "")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		reportID = created.Report.ID
		m := created.Model
		if m.ClientName != "Report Client" || !strings.HasPrefix(m.EngagementReference, "RPT-") || m.Classification != "Highly Confidential" {
			t.Fatalf("model %+v", m)
		}
		types := map[string]bool{}
		for _, s := range m.Sections {
			types[s.Definition.Type] = true
			if s.Definition.ID == "summary" && !strings.Contains(deref(s.Content), "Portal Assessment for Report Client") {
				t.Fatalf("summary %q", deref(s.Content))
			}
		}
		for _, want := range []string{"cover", "findings", "scope", "assets", "chart", "risk_matrix", "evidence", "appendix"} {
			if !types[want] {
				t.Fatalf("missing %s", want)
			}
		}
		if m.Findings[0].Identifier != "WEB-001" || deref(m.Findings[0].CVSSScore) != "8.7" {
			t.Fatalf("finding %+v", m.Findings[0])
		}
		f.exec(`update findings set title = 'Updated after snapshot' where id = $1`, f.finding)
		_ = f.in(f.orgA, func(ctx context.Context) error {
			ws, err := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			if err != nil {
				t.Fatal(err)
			}
			cur, _ := parseModel(ws.Current.Content)
			if cur.Findings[0].Title != "Cross-tenant invoice access" {
				t.Fatal("snapshot changed")
			}
			return nil
		})
		err = f.in(f.orgB, func(ctx context.Context) error {
			_, err := f.svc.GetWorkspace(ctx, f.orgB, reportID)
			return err
		})
		if !IsScopeError(err) {
			t.Fatalf("cross-tenant workspace: %v", err)
		}
	})

	t.Run("generates and stores all formats through the background-job handler", func(t *testing.T) {
		if err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.QueueGeneration(ctx, meta, author, reportID, Formats)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := f.pool.QueryRow(f.ctx, `select payload from background_jobs where organisation_id = $1 and type = 'report.generate' order by created_at desc limit 1`, f.orgA).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if err := f.svc.HandleJob(f.ctx, payload); err != nil {
			t.Fatal(err)
		}
		_ = f.in(f.orgA, func(ctx context.Context) error {
			ws, err := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			if err != nil {
				t.Fatal(err)
			}
			if ws.Current.RenderStatus != "completed" {
				t.Fatalf("render status %s %v", ws.Current.RenderStatus, ws.Current.RenderError)
			}
			for _, format := range Formats {
				key := ws.Current.ExportKeys[format]
				if ok, _ := f.store.Exists(ctx, key); key == "" || !ok {
					t.Fatalf("missing %s export", format)
				}
			}
			read := func(format string) []byte {
				rc, _ := f.store.Get(ctx, ws.Current.ExportKeys[format])
				b, _ := io.ReadAll(rc)
				rc.Close()
				return b
			}
			if string(read("pdf")[:4]) != "%PDF" || string(read("docx")[:2]) != "PK" {
				t.Fatal("binary exports")
			}
			model, _ := parseModel(ws.Current.Content)
			if string(read("html")) != RenderHTML(model) {
				t.Fatal("stored html differs from live preview")
			}
			if ws.Current.Checksum == nil || *ws.Current.Checksum != ws.Current.ExportChecksums["pdf"] {
				t.Fatal("checksum")
			}
			return nil
		})
	})

	t.Run("enforces review separation, publication, immutability, and revisions", func(t *testing.T) {
		step := func(a Actor, to string, comment *string) error {
			return f.in(f.orgA, func(ctx context.Context) error {
				_, _, err := f.svc.Transition(ctx, meta, a, reportID, to, comment)
				return err
			})
		}
		if err := step(author, "internal_review", nil); err != nil {
			t.Fatal(err)
		}
		wantErr(t, step(author, "qa_approved", nil), "authors cannot")
		if err := step(qa, "qa_approved", ptr("QA checks complete")); err != nil {
			t.Fatal(err)
		}
		if err := step(qa, "client_review", nil); err != nil {
			t.Fatal(err)
		}
		wantErr(t, step(qa, "approved", nil), "different approver")
		if err := step(approver, "approved", ptr("Client and approver accepted")); err != nil {
			t.Fatal(err)
		}
		if err := step(approver, "published", nil); err != nil {
			t.Fatal(err)
		}
		_ = f.in(f.orgA, func(ctx context.Context) error {
			ws, _ := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			if !ws.Current.Immutable || ws.Current.Status != "published" {
				t.Fatal("not published/immutable")
			}
			_, err := f.svc.QueueGeneration(ctx, meta, author, reportID, nil)
			wantErr(t, err, "immutable")
			return nil
		})
		var published bool
		for _, e := range f.rec.Events {
			published = published || (e.EventType == "report.published" && e.ActionURL == "/reports/"+reportID)
		}
		_ = published // emitted by callers after commit; checked in HTTP tests
		_ = f.in(f.orgA, func(ctx context.Context) error {
			rev, err := f.svc.CreateRevision(ctx, meta, author, reportID)
			if err != nil {
				t.Fatal(err)
			}
			if rev.Version != 2 || rev.Immutable || rev.Status != "draft" {
				t.Fatalf("revision %+v", rev)
			}
			ws, _ := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			cur, _ := parseModel(ws.Current.Content)
			if cur.Findings[0].Title != "Updated after snapshot" {
				t.Fatal("revision did not rebuild findings")
			}
			for _, v := range ws.Versions {
				if v.Version == 1 && (!v.Immutable || v.Status != "superseded") {
					t.Fatalf("v1 %+v", v.Status)
				}
			}
			return nil
		})
	})

	t.Run("saves authored drafts, rejects stale or inaccessible edits, and invalidates exports", func(t *testing.T) {
		var draftID, draftVersion string
		var createdModel *DocumentModel
		_ = f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Editable layout", "", mustJSON(testDefinition()), nil)
			if err != nil {
				t.Fatal(err)
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Editable assessment", "")
			if err != nil {
				t.Fatal(err)
			}
			draftID, draftVersion, createdModel = c.Report.ID, c.Version.ID, c.Model
			return nil
		})
		edited := testDefinition()
		edited.Sections = []SectionDefinition{secC("commands", "code", "Commands", "echo \"{{literal}}\"\n  whoami")}
		save := func(org string, a Actor, rev string) (*DocumentModel, error) {
			var out *DocumentModel
			err := f.in(org, func(ctx context.Context) error {
				var err error
				out, err = f.svc.SaveDraft(ctx, meta, a, draftID, draftVersion, rev, mustJSON(edited), nil, nil)
				return err
			})
			return out, err
		}
		if _, err := save(f.orgB, Actor{OrganisationID: f.orgB, UserID: f.author}, "initial"); !IsScopeError(err) {
			t.Fatalf("cross-tenant save: %v", err)
		}
		saved, err := save(f.orgA, author, "initial")
		if err != nil {
			t.Fatal(err)
		}
		if deref(saved.Sections[0].Content) != "echo \"{{literal}}\"\n  whoami" {
			t.Fatal("code content changed")
		}
		if string(mustJSON(saved.Findings)) != string(mustJSON(createdModel.Findings)) {
			t.Fatal("findings changed on save")
		}
		_, err = save(f.orgA, author, "initial")
		wantErr(t, err, "another window")
		renamed := "Corrected assessment"
		if err := f.in(f.orgA, func(ctx context.Context) (err error) {
			saved, err = f.svc.SaveDraft(ctx, meta, author, draftID, draftVersion, *saved.EditRevision, mustJSON(edited), nil, &renamed)
			return
		}); err != nil {
			t.Fatal(err)
		}
		var listed string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			return f.svc.q(ctx).QueryRow(ctx, `select title from reports where id = $1`, draftID).Scan(&listed)
		}); err != nil {
			t.Fatal(err)
		}
		if saved.Title != renamed || saved.DocumentControl[0].Value != renamed || listed != renamed {
			t.Fatalf("title %q, document control %q, listed %q", saved.Title, saved.DocumentControl[0].Value, listed)
		}
		queue := func() {
			if err := f.in(f.orgA, func(ctx context.Context) error {
				_, err := f.svc.QueueGeneration(ctx, meta, author, draftID, []string{"html"})
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		queue()
		_, err = save(f.orgA, author, *saved.EditRevision)
		wantErr(t, err, "generation to finish")
		if err := f.svc.GenerateJob(f.ctx, draftVersion, []string{"html"}); err != nil {
			t.Fatal(err)
		}
		queue()
		var jobs int
		_ = f.pool.QueryRow(f.ctx, `select count(*) from background_jobs where organisation_id = $1 and payload->>'reportVersionId' = $2`, f.orgA, draftVersion).Scan(&jobs)
		if jobs != 2 {
			t.Fatalf("jobs %d", jobs)
		}
		if err := f.svc.GenerateJob(f.ctx, draftVersion, []string{"html"}); err != nil {
			t.Fatal(err)
		}
		editedAgain, err := save(f.orgA, author, *saved.EditRevision)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.in(f.orgA, func(ctx context.Context) error {
			ws, _ := f.svc.GetWorkspace(ctx, f.orgA, draftID)
			if len(ws.Current.ExportKeys) != 0 || ws.Current.RenderStatus != "not_requested" {
				t.Fatal("exports not invalidated")
			}
			if _, err := f.svc.GetExport(ctx, meta, author, draftVersion, "html"); err == nil {
				t.Fatal("export should be unavailable")
			}
			return nil
		})
		step := func(a Actor, to string) {
			if err := f.in(f.orgA, func(ctx context.Context) error {
				_, _, err := f.svc.Transition(ctx, meta, a, draftID, to, nil)
				return err
			}); err != nil {
				t.Fatalf("%s: %v", to, err)
			}
		}
		step(author, "internal_review")
		_, err = save(f.orgA, author, *editedAgain.EditRevision)
		wantErr(t, err, "Only draft")
		queue()
		if err := f.svc.GenerateJob(f.ctx, draftVersion, []string{"html"}); err != nil {
			t.Fatal(err)
		}
		step(qa, "qa_approved")
		step(approver, "approved")
		step(approver, "published")
		_ = f.in(f.orgA, func(ctx context.Context) error {
			rev, err := f.svc.CreateRevision(ctx, meta, author, draftID)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := parseModel(rev.Content)
			if string(mustJSON(m.Sections)) != string(mustJSON(editedAgain.Sections)) {
				t.Fatalf("revision sections %s", mustJSON(m.Sections))
			}

			// A renamed revision nobody wanted goes, and the published version
			// comes back exactly as it was. Rolled back for the steps below.
			err = f.svc.DB.SavepointIfScoped(ctx, func(ctx context.Context) error {
				before, _ := f.svc.GetWorkspace(ctx, f.orgA, draftID)
				retitled := "Unwanted title"
				if _, err := f.svc.SaveDraft(ctx, meta, author, draftID, rev.ID, *m.EditRevision, mustJSON(edited), nil, &retitled); err != nil {
					return err
				}
				if err := f.svc.DiscardDraft(ctx, meta, author, draftID, false); err == nil || !strings.Contains(err.Error(), "publish") {
					t.Fatalf("discarded a revision without permission to publish: %v", err)
				}
				if err := f.svc.DiscardDraft(ctx, meta, author, draftID, true); err != nil {
					return err
				}
				after, err := f.svc.GetWorkspace(ctx, f.orgA, draftID)
				if err != nil {
					return err
				}
				if after.Report.Status != "published" || after.Report.CurrentVersion != 1 || after.Report.Title != before.Report.Title ||
					after.Current.Status != "published" || !after.Current.Immutable || len(after.Versions) != 1 {
					t.Fatalf("report %+v", after.Report)
				}
				wantErr(t, f.svc.DiscardDraft(ctx, meta, author, draftID, true), "Only a draft")
				again, err := f.svc.CreateRevision(ctx, meta, author, draftID)
				if err != nil || again.Version != 2 {
					t.Fatalf("a new revision after discarding: %+v %v", again, err)
				}
				return errRollBack
			})
			if !errors.Is(err, errRollBack) {
				t.Fatal(err)
			}
			return nil
		})
	})

	t.Run("audits export/download history and rejects cross-tenant records", func(t *testing.T) {
		var original *VersionRow
		_ = f.in(f.orgA, func(ctx context.Context) error {
			ws, _ := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			for _, v := range ws.Versions {
				if v.Version == 1 {
					original = v
				}
			}
			res, err := f.svc.GetExport(ctx, meta, author, original.ID, "pdf")
			if err != nil || res.Key == "" {
				t.Fatal(err)
			}
			return nil
		})
		var n int
		_ = f.pool.QueryRow(f.ctx, `select count(*) from audit_events where action = 'report.export_downloaded' and target_id = $1`, reportID).Scan(&n)
		if n != 1 {
			t.Fatalf("audits %d", n)
		}
		err := f.in(f.orgB, func(ctx context.Context) error {
			_, err := f.svc.GetExport(ctx, meta, Actor{OrganisationID: f.orgB, UserID: f.outsider}, original.ID, "pdf")
			return err
		})
		if !IsScopeError(err) {
			t.Fatalf("cross tenant export: %v", err)
		}
	})

	t.Run("freezes every report mutation once the engagement is archived", func(t *testing.T) {
		var tplID string
		var draft *Created
		_ = f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Frozen layout", "", mustJSON(testDefinition()), nil)
			if err != nil {
				t.Fatal(err)
			}
			tplID = tpl.ID
			draft, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Frozen draft", "")
			if err != nil {
				t.Fatal(err)
			}
			return nil
		})
		f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, f.engagement)
		defer f.exec(`update engagements set status = 'reporting', archived_at = null where id = $1`, f.engagement)
		mutations := []func(ctx context.Context) error{
			func(ctx context.Context) error {
				_, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tplID, "Late report", "")
				return err
			},
			func(ctx context.Context) error {
				_, err := f.svc.SaveDraft(ctx, meta, author, draft.Report.ID, draft.Version.ID, "initial", mustJSON(testDefinition()), nil, nil)
				return err
			},
			func(ctx context.Context) error {
				_, _, err := f.svc.Transition(ctx, meta, author, draft.Report.ID, "internal_review", nil)
				return err
			},
			func(ctx context.Context) error {
				_, _, err := f.svc.Transition(ctx, meta, approver, reportID, "archived", nil)
				return err
			},
			func(ctx context.Context) error {
				_, err := f.svc.CreateRevision(ctx, meta, author, reportID)
				return err
			},
			func(ctx context.Context) error {
				_, err := f.svc.RefreshFindings(ctx, meta, author, draft.Report.ID)
				return err
			},
			func(ctx context.Context) error {
				_, err := f.svc.QueueGeneration(ctx, meta, author, draft.Report.ID, []string{"html"})
				return err
			},
		}
		for i, m := range mutations {
			if err := f.in(f.orgA, m); !isReadOnly(err) {
				t.Fatalf("mutation %d: %v", i, err)
			}
		}
		var status string
		_ = f.pool.QueryRow(f.ctx, `select status::text from reports where id = $1`, draft.Report.ID).Scan(&status)
		if status != "draft" {
			t.Fatal(status)
		}
		if err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.GetWorkspace(ctx, f.orgA, draft.Report.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("keeps client redactions and updates only generated summaries across refresh and revision", func(t *testing.T) {
		engagementID, clientID := uuid.NewString(), uuid.NewString()
		f.exec(`insert into clients (id, organisation_id, name, report_preferences) values ($1, $2, 'Protected', '{"redactionTerms":"ALPHA-HOST"}')`, clientID, f.orgA)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1::uuid, $2, $3, 'Summary', $1::text, 'Web')`, engagementID, f.orgA, clientID)
		layout := testDefinition()
		layout.Sections = []SectionDefinition{{ID: "summary", Type: "executive_summary"}, {ID: "findings", Type: "findings"}}
		var c *Created
		_ = f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Generated summary", "", mustJSON(layout), nil)
			if err != nil {
				t.Fatal(err)
			}
			c, err = f.svc.CreateReport(ctx, meta, author, engagementID, tpl.ID, "Refresh check", "")
			if err != nil {
				t.Fatal(err)
			}
			return nil
		})
		if bytes.Contains(mustJSON(c), []byte("ALPHA-HOST")) {
			t.Fatal("redaction terms leaked into the model")
		}
		legacy := c.Model.clone()
		legacy.Sections[0].AutoSummary = nil
		f.exec(`update report_versions set content = $1 where id = $2`, mustJSON(legacy), c.Version.ID)
		scopeVerID := uuid.NewString()
		f.exec(`insert into scope_versions (id, organisation_id, engagement_id, version, status, created_by) values ($1, $2, $3, 1, 'approved', $4)`, scopeVerID, f.orgA, engagementID, author.UserID)
		f.exec(`insert into scope_items (organisation_id, engagement_id, scope_version_id, name, type, value, scope_status) values ($1, $2, $3, 'ALPHA-HOST portal', 'application', 'https://ALPHA-HOST.internal', 'in_scope')`, f.orgA, engagementID, scopeVerID)
		assetID := uuid.NewString()
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1, $2, $3, 'ALPHA-HOST', 'application', 'ALPHA-HOST.corp')`, assetID, f.orgA, engagementID)
		findingID := uuid.NewString()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, technical_detail, "references") values ($1,$2,$3,'H-001','Exposure on ALPHA-HOST','high','qa_approved','Observed on ALPHA-HOST', array['https://wiki.internal/ALPHA-HOST'])`, findingID, f.orgA, engagementID)
		f.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1, $2, $3)`, f.orgA, findingID, assetID)
		f.exec(`update clients set report_preferences = '{}' where id = $1`, clientID)
		refresh := func() *DocumentModel {
			var out *DocumentModel
			if err := f.in(f.orgA, func(ctx context.Context) error {
				var err error
				out, err = f.svc.RefreshFindings(ctx, meta, author, c.Report.ID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return out
		}
		fresh := refresh()
		if !strings.Contains(deref(fresh.Sections[0].Content), "1 high") || strings.Contains(RenderHTML(fresh), "No confirmed findings") {
			t.Fatalf("summary %q", deref(fresh.Sections[0].Content))
		}
		if deref(fresh.Findings[0].TechnicalDetail) != "Observed on [REDACTED]" ||
			fresh.Findings[0].Title != "Exposure on [REDACTED]" ||
			len(fresh.Findings[0].AffectedAssets) != 1 || fresh.Findings[0].AffectedAssets[0] != "[REDACTED]" ||
			len(fresh.Findings[0].References) != 1 || fresh.Findings[0].References[0] != "https://wiki.internal/[REDACTED]" ||
			len(fresh.Scope) != 1 || fresh.Scope[0].Name != "[REDACTED] portal" ||
			len(fresh.Assets) != 1 || fresh.Assets[0].Name != "[REDACTED]" {
			t.Fatalf("redaction leaked ALPHA-HOST: finding=%+v scope=%+v assets=%+v", fresh.Findings[0], fresh.Scope, fresh.Assets)
		}
		if strings.Contains(RenderHTML(fresh), "ALPHA-HOST") {
			t.Fatal("ALPHA-HOST leaked into rendered HTML")
		}
		layout.Sections[0].Title = ptr("Summary for ALPHA-HOST")
		layout.Sections[0].Content = ptr("Approved custom narrative for ALPHA-HOST")
		var saved *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, c.Report.ID, c.Version.ID, *fresh.EditRevision, mustJSON(layout), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(saved.Sections[0].Definition.Title) != "Summary for [REDACTED]" || deref(saved.Sections[0].Content) != "Approved custom narrative for [REDACTED]" {
			t.Fatalf("SaveDraft did not enforce redaction terms: title=%q content=%q", deref(saved.Sections[0].Definition.Title), deref(saved.Sections[0].Content))
		}
		// Header/footer edits in SaveDraft must also respect redaction terms.
		layout.Header.Left = ptr("Header for ALPHA-HOST")
		layout.Footer.Left = ptr("Footer for ALPHA-HOST")
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, c.Report.ID, c.Version.ID, *saved.EditRevision, mustJSON(layout), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if deref(saved.Theme.HeaderLeft) != "Header for [REDACTED]" || deref(saved.Theme.FooterLeft) != "Footer for [REDACTED]" {
			t.Fatalf("SaveDraft did not redact header/footer: hl=%q fl=%q", deref(saved.Theme.HeaderLeft), deref(saved.Theme.FooterLeft))
		}
		layout.Header.Left = ptr("{{organisation.name}}")
		layout.Footer.Left = ptr("{{engagement.reference}}")
		layout.Sections[0].Title = nil
		layout.Sections[0].Content = ptr("Approved custom narrative for NEW-SECRET")
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, c.Report.ID, c.Version.ID, *saved.EditRevision, mustJSON(layout), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		// Adding a new client redaction term later must scrub preserved sections on RefreshFindings and CreateRevision.
		f.exec(`update clients set report_preferences = '{"redactionTerms":"NEW-SECRET"}' where id = $1`, clientID)
		custom := refresh()
		if deref(custom.Sections[0].Content) != "Approved custom narrative for [REDACTED]" {
			t.Fatalf("RefreshFindings did not redact preserved section with new client term: %q", deref(custom.Sections[0].Content))
		}
		// Verify a second newly-added term also scrubs preserved custom sections on CreateRevision.
		f.exec(`update clients set report_preferences = '{"redactionTerms":"NEW-SECRET, REV-SECRET"}' where id = $1`, clientID)
		layout.Sections[0].Content = ptr("Approved custom narrative for REV-SECRET")
		if err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.SaveDraft(ctx, meta, author, c.Report.ID, c.Version.ID, *custom.EditRevision, mustJSON(layout), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update reports set status = 'published' where id = $1`, c.Report.ID)
		f.exec(`update report_versions set status = 'published', immutable = true where id = $1`, c.Version.ID)
		_ = f.in(f.orgA, func(ctx context.Context) error {
			rev, err := f.svc.CreateRevision(ctx, meta, author, c.Report.ID)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := parseModel(rev.Content)
			if deref(m.Sections[0].Content) != "Approved custom narrative for [REDACTED]" || deref(m.Findings[0].TechnicalDetail) != "Observed on [REDACTED]" {
				t.Fatalf("revision %s", mustJSON(m.Sections))
			}
			return nil
		})
	})

	t.Run("client view keeps only published client-visible findings", func(t *testing.T) {
		_ = f.in(f.orgA, func(ctx context.Context) error {
			ws, _ := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			m, _ := parseModel(ws.Current.Content)
			client, err := f.svc.PresentClientReport(ctx, f.orgA, m)
			if err != nil {
				t.Fatal(err)
			}
			if len(client.Findings) != 0 || len(client.Evidence) != 0 {
				t.Fatalf("unpublished finding leaked: %d", len(client.Findings))
			}
			return nil
		})
	})

	t.Run("excludes soft-deleted assets and quarantined evidence from built models", func(t *testing.T) {
		deletedAsset := uuid.NewString()
		quarantinedEv := uuid.NewString()
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier, criticality, deleted_at)
values ($1,$2,$3,'Retired Host','host','retired.report.test','medium',now())`, deletedAsset, f.orgA, f.engagement)
		f.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1,$2,$3)`, f.orgA, f.finding, deletedAsset)
		f.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1,$2,$3)`, f.orgA, f.finding, f.asset)
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status, quarantined_at)
values ($1,$2::uuid,$3,$4::uuid,'malware.bin','local',$2::text||'/'||$4::text||'/malware.bin','application/octet-stream',12,repeat('e',64),$5,'client_visible','infected',now())`, quarantinedEv, f.orgA, f.client, f.engagement, f.author)
		pendingEv := uuid.NewString()
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2::uuid,$3,$4::uuid,'unscanned.png','local',$2::text||'/'||$4::text||'/unscanned.png','image/png',12,repeat('f',64),$5,'client_visible','pending')`, pendingEv, f.orgA, f.client, f.engagement, f.author)
		defer f.exec(`delete from evidence where id = $1`, pendingEv)
		var built *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Clean Model Check", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			built, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Clean Snapshot", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(built.Model.Findings) == 0 {
			t.Fatal("expected findings in built model")
		}
		for _, a := range built.Model.Findings[0].AffectedAssets {
			if a == "Retired Host" {
				t.Fatalf("soft-deleted asset leaked into AffectedAssets: %v", built.Model.Findings[0].AffectedAssets)
			}
		}
		for _, ev := range built.Model.Evidence {
			if ev.Filename == "malware.bin" || ev.Filename == "unscanned.png" {
				t.Fatalf("quarantined/infected/pending evidence leaked into report register: %+v", ev)
			}
		}
	})

	t.Run("merges template and client redaction terms and scrubs header, footer, title and evidence filenames", func(t *testing.T) {
		cID, eID := uuid.NewString(), uuid.NewString()
		f.exec(`insert into clients (id, organisation_id, name, address, report_preferences) values ($1, $2, 'MergeCorp', '10 CLIENT-ONLY-TOKEN Way', '{"redactionTerms":"CLIENT-ONLY-TOKEN"}')`, cID, f.orgA)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1::uuid, $2, $3, 'Audit for CLIENT-ONLY-TOKEN', 'REF-TPL-TOKEN', 'Web')`, eID, f.orgA, cID)
		evID := uuid.NewString()
		f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2::uuid,$3,$4::uuid,'CLIENT-ONLY-TOKEN-capture.png','local',$2::text||'/'||$4::text||'/ev.png','image/png',68,repeat('c',64),$5,'client_visible','clean')`, evID, f.orgA, cID, eID, f.author)
		def := testDefinition()
		def.Variables = map[string]string{"redactionTerms": "TPL-TOKEN"}
		def.Header.Left = ptr("Header CLIENT-ONLY-TOKEN / TPL-TOKEN")
		def.Footer.Left = ptr("Footer TPL-TOKEN")
		def.Watermark = ptr("WM CLIENT-ONLY-TOKEN")
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Merged Redaction Template", "", mustJSON(def), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, author, eID, tpl.ID, "Report CLIENT-ONLY-TOKEN TPL-TOKEN", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		html := RenderHTML(created.Model)
		for _, secret := range []string{"CLIENT-ONLY-TOKEN", "TPL-TOKEN"} {
			if strings.Contains(html, secret) {
				t.Fatalf("merged redaction term %q leaked into rendered HTML", secret)
			}
		}
		if !slices.Contains(created.Version.RedactionTerms, "TPL-TOKEN") || !slices.Contains(created.Version.RedactionTerms, "CLIENT-ONLY-TOKEN") {
			t.Fatalf("expected both template and client redaction terms, got %v", created.Version.RedactionTerms)
		}
		if created.Model.Address == nil || strings.Contains(*created.Model.Address, "CLIENT-ONLY-TOKEN") || !strings.Contains(*created.Model.Address, "[REDACTED]") {
			t.Fatalf("client address was not redacted: %v", created.Model.Address)
		}
	})

	t.Run("redacts cover branding, classification, contacts, document control, signatures, finding metadata and exam fields across all export formats", func(t *testing.T) {
		const secret = "TOPSECRET-META-77"
		eID := uuid.NewString()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1::uuid, $2, $3, 'Meta Redact Eng', 'MR-1', 'Web')`, eID, f.orgA, f.client)
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, cwe, owasp, cve, attack_techniques, compliance_tags, mappings, author_id, published_at)
values ($1, $2, $3::uuid, 'MR-F1', 'Meta Finding', 'published', 'high', $4, $5, $6, array[$7], array[$8], $9::jsonb, $10, now())`,
			uuid.NewString(), f.orgA, eID,
			"CWE-"+secret, "OWASP-"+secret, "CVE-"+secret,
			"T1059-"+secret, "TAG-"+secret,
			`[{"framework":"FW-`+secret+`","reference":"REF-`+secret+`","title":"Map `+secret+`"}]`, f.author)
		def := testDefinition()
		def.Variables = map[string]string{"redactionTerms": secret}
		def.Classification = "RESTRICTED-" + secret
		def.Branding.OrganisationName = ptr("Org " + secret)
		def.Branding.Tagline = ptr("Tag " + secret)
		def.Branding.PreparedBy = ptr("Lead " + secret)
		def.Branding.ContactEmail = ptr("lead-" + secret + "@example.test")
		def.Exam = &ReportExam{Type: "osai", OSID: "OS-12345", CandidateName: "Candidate " + secret, CandidateEmail: "cand-" + secret + "@example.test"}
		def.Signatures = []Signature{{Label: "Signer " + secret, Role: "Role " + secret}}
		def.Sections = append(def.Sections,
			SectionDefinition{ID: "docctrl", Type: "document_control", Title: ptr("Document Control")},
			SectionDefinition{ID: "contacts", Type: "contacts", Title: ptr("Contacts")},
			SectionDefinition{ID: "compliance", Type: "compliance", Title: ptr("Compliance")},
		)
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Full Metadata Redaction Template", "", mustJSON(def), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, author, eID, tpl.ID, "Report "+secret, "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, format := range Formats {
			raw, err := Render(created.Model, format)
			if err != nil {
				t.Fatalf("Render(%s): %v", format, err)
			}
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("redaction term %q leaked into %s output", secret, format)
			}
		}
		// Saving a draft with branding/classification mentioning the secret must also scrub metadata.
		var saved *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, or(created.Model.EditRevision, "initial"), mustJSON(def), nil, ptr("Updated "+secret))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(saved.OrganisationName, secret) || strings.Contains(saved.Classification, secret) ||
			(saved.Exam != nil && (strings.Contains(saved.Exam.CandidateName, secret) || saved.Exam.CandidateEmail != "")) ||
			(len(saved.Signatures) > 0 && (strings.Contains(saved.Signatures[0].Label, secret) || strings.Contains(saved.Signatures[0].Role, secret))) {
			t.Fatalf("SaveDraft leaked secret into metadata: org=%q class=%q exam=%+v sigs=%+v", saved.OrganisationName, saved.Classification, saved.Exam, saved.Signatures)
		}
		// Re-saving the layout returned by LayoutFromReport must still pass ParseExam validation
		// even after CandidateEmail was cleared by redaction.
		roundTrip := LayoutFromReport(saved)
		if err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, or(saved.EditRevision, "initial"), mustJSON(roundTrip), nil, nil)
			return err
		}); err != nil {
			t.Fatalf("SaveDraft round-trip after exam email redaction failed: %v", err)
		}
	})

	t.Run("serialises concurrent template revisions and report revisions cleanly", func(t *testing.T) {
		var tplID string
		var pubReportID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Race Template", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			tplID = tpl.ID
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Race Report", "")
			if err != nil {
				return err
			}
			pubReportID = c.Report.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update reports set status = 'published' where id = $1`, pubReportID)
		f.exec(`update report_versions set status = 'published', immutable = true where report_id = $1`, pubReportID)

		// Concurrent ReviseTemplate: exactly one succeeds, the other gets the domain error.
		var wg sync.WaitGroup
		tplErrs := make([]error, 2)
		for i := range tplErrs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				tplErrs[i] = f.in(f.orgA, func(ctx context.Context) error {
					_, err := f.svc.ReviseTemplate(ctx, meta, author, tplID, mustJSON(testDefinition()), nil)
					return err
				})
			}(i)
		}
		wg.Wait()
		tplOK := 0
		for _, err := range tplErrs {
			if err == nil {
				tplOK++
			} else if !strings.Contains(err.Error(), "Only the latest report template") {
				t.Fatalf("unexpected concurrent ReviseTemplate err: %v", err)
			}
		}
		if tplOK != 1 {
			t.Fatalf("expected 1 winning template revision, got %d (%v)", tplOK, tplErrs)
		}

		// Concurrent CreateRevision: exactly one succeeds, the other gets the domain error.
		revErrs := make([]error, 2)
		for i := range revErrs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				revErrs[i] = f.in(f.orgA, func(ctx context.Context) error {
					_, err := f.svc.CreateRevision(ctx, meta, author, pubReportID)
					return err
				})
			}(i)
		}
		wg.Wait()
		revOK := 0
		for _, err := range revErrs {
			if err == nil {
				revOK++
			} else if !strings.Contains(err.Error(), "after a report has been published") {
				t.Fatalf("unexpected concurrent CreateRevision err: %v", err)
			}
		}
		if revOK != 1 {
			t.Fatalf("expected 1 winning report revision, got %d (%v)", revOK, revErrs)
		}

		// QueueGeneration rejects invalid formats cleanly.
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.QueueGeneration(ctx, meta, author, pubReportID, []string{"exe"})
			return err
		})
		wantErr(t, err, "valid export format")
	})

	t.Run("GetExport hides exports belonging to a soft-deleted engagement", func(t *testing.T) {
		var versionID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			ws, err := f.svc.GetWorkspace(ctx, f.orgA, reportID)
			if err != nil {
				return err
			}
			for _, v := range ws.Versions {
				if v.Version == 1 {
					versionID = v.ID
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update engagements set deleted_at = now() where id = $1`, f.engagement)
		defer f.exec(`update engagements set deleted_at = null where id = $1`, f.engagement)
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.GetExport(ctx, meta, author, versionID, "pdf")
			return err
		})
		if !IsScopeError(err) {
			t.Fatalf("soft-deleted engagement GetExport err = %v, want ScopeError", err)
		}
	})

	t.Run("serialises concurrent first-time CreateTemplate calls with the same name", func(t *testing.T) {
		const workers = 4
		versions := make([]int, workers)
		errs := make([]error, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		name := "Concurrent First Template " + uuid.NewString()[:8]
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				errs[idx] = f.in(f.orgA, func(ctx context.Context) error {
					row, err := f.svc.CreateTemplate(ctx, meta, author, name, "", mustJSON(testDefinition()), nil)
					if row != nil {
						versions[idx] = row.Version
					}
					return err
				})
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("concurrent CreateTemplate %d failed: %v", i, err)
			}
		}
		slices.Sort(versions)
		if !slices.Equal(versions, []int{1, 2, 3, 4}) {
			t.Fatalf("concurrent CreateTemplate versions = %v, want [1 2 3 4]", versions)
		}
	})

	t.Run("GenerateJobForOrg protects immutable versions, rejects invalid formats, and cleans up stale renders", func(t *testing.T) {
		var immVersionID, staleVersionID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Job Guard Template", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			c1, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Immutable Guard Report", "")
			if err != nil {
				return err
			}
			c2, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Stale Render Guard Report", "")
			if err != nil {
				return err
			}
			immVersionID, staleVersionID = c1.Version.ID, c2.Version.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// HandleJobForOrg must reject an empty formats list instead of marking completed with zero exports.
		if err := f.svc.HandleJobForOrg(f.ctx, f.orgA, map[string]any{
			"reportVersionId": staleVersionID,
			"formats":         []any{},
		}); err == nil {
			t.Fatal("expected HandleJobForOrg to reject empty formats")
		}

		// GenerateJobForOrg must reject unknown formats cleanly and not store bogus export keys.
		if err := f.svc.GenerateJobForOrg(f.ctx, f.orgA, staleVersionID, []string{"exe"}); err == nil {
			t.Fatal("expected GenerateJobForOrg to reject unknown format")
		}
		var badStatus string
		_ = f.pool.QueryRow(f.ctx, `select render_status from report_versions where id = $1`, staleVersionID).Scan(&badStatus)
		if badStatus != "failed" {
			t.Fatalf("invalid format render_status = %q, want failed", badStatus)
		}

		// Immutable version must not be touched by a replayed job.
		f.exec(`update report_versions set status = 'published', immutable = true, render_status = 'completed', export_keys = '{"html":"orig-key"}'::jsonb where id = $1`, immVersionID)
		putCalled := false
		hookStore := &putHookStore{
			base: f.store,
			onPut: func() {
				putCalled = true
			},
		}
		svcImm := *f.svc
		svcImm.Storage = func() storage.Provider { return hookStore }
		if err := svcImm.GenerateJobForOrg(f.ctx, f.orgA, immVersionID, []string{"html"}); err != nil {
			t.Fatalf("immutable GenerateJobForOrg err = %v", err)
		}
		if putCalled {
			t.Fatal("immutable version should not trigger storage writes")
		}
		var immKeys map[string]string
		_ = f.pool.QueryRow(f.ctx, `select export_keys from report_versions where id = $1`, immVersionID).Scan(&immKeys)
		if immKeys["html"] != "orig-key" {
			t.Fatalf("immutable export_keys mutated: %+v", immKeys)
		}

		// If the version becomes invalidated/immutable while rendering is in progress,
		// GenerateJobForOrg must clean up uploaded storage objects and not overwrite the row.
		var uploadedKey string
		raceStore := &putHookStore{
			base: f.store,
			onPutKey: func(key string) {
				uploadedKey = key
				f.exec(`update report_versions set render_status = 'not_requested', export_keys = '{}'::jsonb where id = $1`, staleVersionID)
			},
		}
		svcRace := *f.svc
		svcRace.Storage = func() storage.Provider { return raceStore }
		if err := svcRace.GenerateJobForOrg(f.ctx, f.orgA, staleVersionID, []string{"html"}); err != nil {
			t.Fatalf("stale render GenerateJobForOrg err = %v", err)
		}
		if uploadedKey == "" {
			t.Fatal("expected raceStore to observe uploaded key")
		}
		if exists, _ := f.store.Exists(f.ctx, uploadedKey); exists {
			t.Fatalf("stale render object %q was not cleaned up", uploadedKey)
		}
		var afterStatus string
		var afterKeys map[string]string
		_ = f.pool.QueryRow(f.ctx, `select render_status, export_keys from report_versions where id = $1`, staleVersionID).Scan(&afterStatus, &afterKeys)
		if afterStatus != "not_requested" || len(afterKeys) != 0 {
			t.Fatalf("stale render overwrote version: status=%q keys=%+v", afterStatus, afterKeys)
		}
	})

	t.Run("orders finding AffectedAssets deterministically by asset name", func(t *testing.T) {
		zAsset, aAsset := uuid.NewString(), uuid.NewString()
		f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier, criticality) values
($1,$2,$3,'Zeta Host','host','zeta.report.test','low'),
($4,$2,$3,'Alpha Host','host','alpha.report.test','high')`, zAsset, f.orgA, f.engagement, aAsset)
		f.exec(`insert into finding_assets (organisation_id, finding_id, asset_id) values ($1,$2,$3),($1,$2,$4)`, f.orgA, f.finding, zAsset, aAsset)
		var built *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Asset Order Template", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			built, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Asset Order Report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(built.Model.Findings) == 0 {
			t.Fatal("missing finding")
		}
		got := built.Model.Findings[0].AffectedAssets
		if !slices.IsSorted(got) || len(got) < 2 {
			t.Fatalf("AffectedAssets not sorted deterministically: %v", got)
		}
	})
}

type putHookStore struct {
	base     storage.Provider
	onPut    func()
	onPutKey func(string)
}

func (s *putHookStore) Name() string { return s.base.Name() }
func (s *putHookStore) Put(ctx context.Context, in storage.PutInput) (storage.StoredObject, error) {
	if s.onPut != nil {
		s.onPut()
	}
	obj, err := s.base.Put(ctx, in)
	if err == nil && s.onPutKey != nil {
		s.onPutKey(obj.Key)
	}
	return obj, err
}
func (s *putHookStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return s.base.Get(ctx, key)
}
func (s *putHookStore) Delete(ctx context.Context, key string) error {
	return s.base.Delete(ctx, key)
}
func (s *putHookStore) Exists(ctx context.Context, key string) (bool, error) {
	return s.base.Exists(ctx, key)
}
func (s *putHookStore) HealthCheck(ctx context.Context) error { return s.base.HealthCheck(ctx) }

func TestReportsLifecycleAndConcurrencyHardening(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	author := f.actor(f.author)

	t.Run("validates UUIDs before Postgres casts and trims report title consistently", func(t *testing.T) {
		var tpl *TemplateRow
		err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			_, err = f.svc.CreateTemplate(ctx, meta, author, "Bad Client UUID", "not-a-uuid", mustJSON(testDefinition()), nil)
			return err
		})
		if !IsScopeError(err) || httpx.IsDatabaseError(err) {
			t.Fatalf("CreateTemplate non-UUID clientID = %v, want ScopeError without SQLSTATE", err)
		}

		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			tpl, err = f.svc.CreateTemplate(ctx, meta, author, "Trimmed Title Template", "", mustJSON(testDefinition()), nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		err = f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.CreateReport(ctx, meta, author, "not-a-uuid", tpl.ID, "Invalid Eng", "")
			return err
		})
		if !IsScopeError(err) || httpx.IsDatabaseError(err) {
			t.Fatalf("CreateReport non-UUID engagementID = %v, want ScopeError without SQLSTATE", err)
		}

		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			created, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "  Trimmed Report Title  ", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if created.Report.Title != "Trimmed Report Title" || created.Model.Title != "Trimmed Report Title" {
			t.Fatalf("untrimmed titles: report=%q model=%q", created.Report.Title, created.Model.Title)
		}
		if len(created.Model.DocumentControl) == 0 || created.Model.DocumentControl[0].Value != "Trimmed Report Title" {
			t.Fatalf("untrimmed document control title: %+v", created.Model.DocumentControl)
		}

		// PresentClientReport handles non-UUID ReportID cleanly without SQLSTATE 22P02.
		nonUUIDModel := created.Model.clone()
		nonUUIDModel.ReportID = "not-a-uuid"
		if err := f.in(f.orgA, func(ctx context.Context) error {
			filtered, err := f.svc.PresentClientReport(ctx, f.orgA, nonUUIDModel)
			if err != nil {
				return err
			}
			if len(filtered.Findings) != 0 || len(filtered.Evidence) != 0 {
				t.Fatalf("expected empty client view for non-UUID report id, got findings=%d evidence=%d", len(filtered.Findings), len(filtered.Evidence))
			}
			if _, err := f.svc.PresentClientReport(ctx, f.orgA, nil); err == nil {
				t.Fatal("expected error for nil model")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("rejects revising a template whose scoped client was soft-deleted", func(t *testing.T) {
		delClient := uuid.NewString()
		f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Retired Template Client')`, delClient, f.orgA)
		var tplID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Client Scoped Template", delClient, mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			tplID = tpl.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update clients set deleted_at = now() where id = $1`, delClient)
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.ReviseTemplate(ctx, meta, author, tplID, mustJSON(testDefinition()), nil)
			return err
		})
		if !IsScopeError(err) || !strings.Contains(err.Error(), "Client is unavailable") {
			t.Fatalf("ReviseTemplate on deleted client = %v, want ScopeError('Client is unavailable')", err)
		}
	})

	t.Run("refuses to revise an archived terminal report", func(t *testing.T) {
		var reportID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Archive Guard Template", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Archived Report", "")
			if err != nil {
				return err
			}
			reportID = c.Report.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update reports set status = 'archived' where id = $1`, reportID)
		f.exec(`update report_versions set status = 'archived', immutable = true where report_id = $1`, reportID)

		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.CreateRevision(ctx, meta, author, reportID)
			return err
		})
		wantErr(t, err, "Archived reports cannot be revised")

		var repStatus, verStatus string
		var curVer int
		if err := f.pool.QueryRow(f.ctx, `select r.status::text, r.current_version, v.status::text from reports r join report_versions v on v.report_id = r.id where r.id = $1`, reportID).Scan(&repStatus, &curVer, &verStatus); err != nil {
			t.Fatal(err)
		}
		if repStatus != "archived" || curVer != 1 || verStatus != "archived" {
			t.Fatalf("archived report mutated: status=%s curVer=%d verStatus=%s", repStatus, curVer, verStatus)
		}
	})

	t.Run("GenerateJobForOrg skips archived engagements, cleans up mid-render archival, and avoids stale content races", func(t *testing.T) {
		engID := uuid.NewString()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1::uuid, $2, $3, 'Job Guard Eng', 'JG-'||left($1::text, 8), 'Web', 'reporting')`, engID, f.orgA, f.client)
		var created *Created
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Job Atomic Template", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			created, err = f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Job Atomic Report", "")
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Archived engagement must be skipped without writing storage or changing render_status.
		f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, engID)
		putCalled := false
		guardSvc := *f.svc
		guardSvc.Storage = func() storage.Provider {
			return &putHookStore{base: f.store, onPut: func() { putCalled = true }}
		}
		if err := guardSvc.GenerateJobForOrg(f.ctx, f.orgA, created.Version.ID, []string{"html"}); err != nil {
			t.Fatalf("archived engagement GenerateJobForOrg err = %v", err)
		}
		if putCalled {
			t.Fatal("archived engagement should not write export objects")
		}
		var status string
		_ = f.pool.QueryRow(f.ctx, `select render_status from report_versions where id = $1`, created.Version.ID).Scan(&status)
		if status != "not_requested" {
			t.Fatalf("archived engagement mutated render_status to %q", status)
		}

		// 2. Superseded version must be skipped even if immutable is false.
		f.exec(`update engagements set status = 'reporting', archived_at = null where id = $1`, engID)
		f.exec(`update report_versions set status = 'superseded', immutable = false where id = $1`, created.Version.ID)
		if err := guardSvc.GenerateJobForOrg(f.ctx, f.orgA, created.Version.ID, []string{"html"}); err != nil {
			t.Fatalf("superseded version GenerateJobForOrg err = %v", err)
		}
		if putCalled {
			t.Fatal("superseded version should not write export objects")
		}
		f.exec(`update report_versions set status = 'draft' where id = $1`, created.Version.ID)

		// 3. Archiving the engagement mid-render must clean up uploaded objects and not mark completed.
		var orphanedKey string
		midArchiveSvc := *f.svc
		midArchiveSvc.Storage = func() storage.Provider {
			return &putHookStore{
				base: f.store,
				onPutKey: func(key string) {
					orphanedKey = key
					f.exec(`update engagements set status = 'archived', archived_at = now() where id = $1`, engID)
				},
			}
		}
		if err := midArchiveSvc.GenerateJobForOrg(f.ctx, f.orgA, created.Version.ID, []string{"html"}); err != nil {
			t.Fatalf("mid-render archival GenerateJobForOrg err = %v", err)
		}
		if orphanedKey == "" {
			t.Fatal("expected Put hook to observe uploaded key")
		}
		if exists, _ := f.store.Exists(f.ctx, orphanedKey); exists {
			t.Fatalf("mid-render archived export %q was not cleaned up", orphanedKey)
		}
		var keys map[string]string
		_ = f.pool.QueryRow(f.ctx, `select render_status, export_keys from report_versions where id = $1`, created.Version.ID).Scan(&status, &keys)
		if status == "completed" || len(keys) != 0 {
			t.Fatalf("mid-render archival still completed version: status=%q keys=%+v", status, keys)
		}

		// 4. Atomic claim + read prevents rendering stale content when a draft edit commits concurrently.
		f.exec(`update engagements set status = 'reporting', archived_at = null where id = $1`, engID)
		f.exec(`update report_versions set render_status = 'not_requested', export_keys = '{}'::jsonb where id = $1`, created.Version.ID)

		initial := created.Model.clone()
		initial.Sections[1].Content = ptr("INITIAL-MARKER")
		f.exec(`update report_versions set content = $1 where id = $2`, mustJSON(initial), created.Version.ID)

		fresh := created.Model.clone()
		fresh.Sections[1].Content = ptr("FRESH-EDIT-MARKER")

		tx, err := f.pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if _, err := tx.Exec(f.ctx, `update report_versions set content = $1, export_keys = '{}'::jsonb where id = $2`, mustJSON(fresh), created.Version.ID); err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		go func() {
			done <- f.svc.GenerateJobForOrg(f.ctx, f.orgA, created.Version.ID, []string{"html"})
		}()

		deadline := time.Now().Add(5 * time.Second)
		locked := false
		for time.Now().Before(deadline) {
			var n int
			_ = f.pool.QueryRow(f.ctx, `select count(*) from pg_stat_activity where datname = current_database()
and wait_event_type = 'Lock' and query ilike '%update report_versions%'`).Scan(&n)
			if n > 0 {
				locked = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !locked {
			t.Fatal("GenerateJobForOrg did not wait for concurrent draft edit lock")
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("GenerateJobForOrg after concurrent edit failed: %v", err)
		}
		var exportKeys map[string]string
		if err := f.pool.QueryRow(f.ctx, `select export_keys from report_versions where id = $1`, created.Version.ID).Scan(&exportKeys); err != nil {
			t.Fatal(err)
		}
		rc, err := f.store.Get(f.ctx, exportKeys["html"])
		if err != nil {
			t.Fatal(err)
		}
		rendered, _ := io.ReadAll(rc)
		rc.Close()
		if !strings.Contains(string(rendered), "FRESH-EDIT-MARKER") || strings.Contains(string(rendered), "INITIAL-MARKER") {
			t.Fatalf("GenerateJobForOrg rendered stale content: %s", string(rendered))
		}
	})

	t.Run("RefreshFindings redacts client address when new redaction terms are added", func(t *testing.T) {
		cID, eID := uuid.NewString(), uuid.NewString()
		f.exec(`insert into clients (id, organisation_id, name, address) values ($1, $2, 'Address Client', '42 SECRET-STREET Sydney')`, cID, f.orgA)
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1::uuid, $2, $3, 'Address Eng', 'ADR-'||left($1::text, 8), 'Web')`, eID, f.orgA, cID)
		var reportID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Address Refresh Template", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, eID, tpl.ID, "Address Report", "")
			if err != nil {
				return err
			}
			reportID = c.Report.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.exec(`update clients set report_preferences = '{"redactionTerms":"SECRET-STREET"}' where id = $1`, cID)
		var refreshed *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			refreshed, err = f.svc.RefreshFindings(ctx, meta, author, reportID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if refreshed.Address == nil || *refreshed.Address != "42 [REDACTED] Sydney" {
			t.Fatalf("RefreshFindings did not redact Address: %v", refreshed.Address)
		}
	})

	t.Run("Transition report.published sets ClientSafe from version visibility", func(t *testing.T) {
		approver := f.actor(f.approver)
		publishWithVisibility := func(name string, clientVisible bool) *bool {
			var repID, verID string
			if err := f.in(f.orgA, func(ctx context.Context) error {
				tpl, err := f.svc.CreateTemplate(ctx, meta, author, name+" Tpl", "", mustJSON(testDefinition()), nil)
				if err != nil {
					return err
				}
				created, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, name, "")
				if err != nil {
					return err
				}
				repID, verID = created.Report.ID, created.Version.ID
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			f.exec(`update reports set status = 'approved' where id = $1`, repID)
			f.exec(`update report_versions set status = 'approved', render_status = 'completed', client_visible = $2 where id = $1`, verID, clientVisible)
			before := len(f.rec.Events)
			var emit func(context.Context)
			if err := f.in(f.orgA, func(ctx context.Context) error {
				var err error
				_, emit, err = f.svc.Transition(ctx, meta, approver, repID, "published", nil)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			emit(f.ctx)
			for _, e := range f.rec.Events[before:] {
				if e.EventType == "report.published" && e.ActionURL == "/reports/"+repID {
					return e.ClientSafe
				}
			}
			t.Fatalf("no report.published event emitted for %s", name)
			return nil
		}
		if safe := publishWithVisibility("Internal Only Report", false); safe == nil || *safe {
			t.Fatalf("unshared publish should set ClientSafe=false, got %v", safe)
		}
		if safe := publishWithVisibility("Already Shared Report", true); safe == nil || !*safe {
			t.Fatalf("shared publish should set ClientSafe=true, got %v", safe)
		}
	})

	t.Run("CreateTemplate supersedes prior versions and rejects cross-scope name collisions", func(t *testing.T) {
		name := "Scoped Template " + uuid.NewString()[:8]
		var v1, v2 *TemplateRow
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			v1, err = f.svc.CreateTemplate(ctx, meta, author, name, "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			v2, err = f.svc.CreateTemplate(ctx, meta, author, name, "", mustJSON(testDefinition()), nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if v1.Version != 1 || v2.Version != 2 {
			t.Fatalf("versions = %d, %d, want 1, 2", v1.Version, v2.Version)
		}
		var activeCount int
		if err := f.in(f.orgA, func(ctx context.Context) error {
			return f.svc.q(ctx).QueryRow(ctx, `select count(*) from report_templates where organisation_id = $1 and name = $2 and superseded_at is null`, f.orgA, name).Scan(&activeCount)
		}); err != nil {
			t.Fatal(err)
		}
		if activeCount != 1 {
			t.Fatalf("active templates with name %q = %d, want 1", name, activeCount)
		}
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.CreateTemplate(ctx, meta, author, name, f.client, mustJSON(testDefinition()), nil)
			return err
		})
		wantErr(t, err, "different scope")
	})

	t.Run("SaveDraft syncs classification across DocumentControl, matching HeaderRight, and revisions", func(t *testing.T) {
		var repID, verID string
		var created *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tplDef := testDefinition()
			tplDef.Header.Right = ptr("{{report.classification}}")
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Classification Sync Tpl", "", mustJSON(tplDef), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Classification Sync Report", "")
			if err != nil {
				return err
			}
			repID, verID, created = c.Report.ID, c.Version.ID, c.Model
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		findControl := func(m *DocumentModel, field string) string {
			for _, row := range m.DocumentControl {
				if row.Field == field {
					return row.Value
				}
			}
			return ""
		}
		if got := findControl(created, "Classification"); got != "Confidential" {
			t.Fatalf("initial classification control = %q, want Confidential", got)
		}

		edited := testDefinition()
		edited.Classification = "TLP:AMBER"
		edited.Header.Right = created.Theme.HeaderRight
		var saved *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, repID, verID, "initial", mustJSON(edited), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if saved.Classification != "TLP:AMBER" || findControl(saved, "Classification") != "TLP:AMBER" || deref(saved.Theme.HeaderRight) != "TLP:AMBER" {
			t.Fatalf("classification sync failed: cls=%q control=%q headerRight=%q", saved.Classification, findControl(saved, "Classification"), deref(saved.Theme.HeaderRight))
		}

		// Custom running header is preserved when classification changes again.
		edited2 := testDefinition()
		edited2.Classification = "TLP:RED"
		edited2.Header.Right = ptr("Custom Header")
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			saved, err = f.svc.SaveDraft(ctx, meta, author, repID, verID, *saved.EditRevision, mustJSON(edited2), nil, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if findControl(saved, "Classification") != "TLP:RED" || deref(saved.Theme.HeaderRight) != "Custom Header" {
			t.Fatalf("custom header preservation failed: control=%q headerRight=%q", findControl(saved, "Classification"), deref(saved.Theme.HeaderRight))
		}

		// Creating a revision after publication carries the edited classification into DocumentControl.
		f.exec(`update reports set status = 'published' where id = $1`, repID)
		f.exec(`update report_versions set status = 'published', immutable = true where id = $1`, verID)
		var revModel *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			v, err := f.svc.CreateRevision(ctx, meta, f.actor(f.approver), repID)
			if err != nil {
				return err
			}
			revModel, err = parseModel(v.Content)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if revModel.Classification != "TLP:RED" || findControl(revModel, "Classification") != "TLP:RED" {
			t.Fatalf("revision classification control = %q (cls=%q), want TLP:RED", findControl(revModel, "Classification"), revModel.Classification)
		}
	})

	t.Run("QueueGeneration rejects discarded archived draft with an archived-specific error", func(t *testing.T) {
		var repID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Discarded Queue Tpl", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Discarded Draft", "")
			if err != nil {
				return err
			}
			repID = c.Report.ID
			return f.svc.DiscardDraft(ctx, meta, author, repID, false)
		}); err != nil {
			t.Fatal(err)
		}
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.QueueGeneration(ctx, meta, author, repID, []string{"html"})
			return err
		})
		wantErr(t, err, "Archived report versions cannot generate exports")
	})

	t.Run("buildModel preserves nil headers/titles so exports fall back to classification and default headings", func(t *testing.T) {
		var model *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			def := OSAIReportTemplate()
			def.Sections = append(def.Sections, SectionDefinition{ID: "untitled-scope", Type: "scope", Title: nil})
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "OSAI Nil Header Tpl", "", mustJSON(def), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "OSAI Fallback Report", "")
			if err != nil {
				return err
			}
			model = c.Model
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if model.Theme.HeaderRight != nil {
			t.Fatalf("nil template Header.Right should remain nil, got %q", *model.Theme.HeaderRight)
		}
		var untitled ModelSection
		for _, s := range model.Sections {
			if s.Definition.ID == "untitled-scope" {
				untitled = s
			}
		}
		if untitled.Definition.ID == "" || untitled.Definition.Title != nil {
			t.Fatalf("nil section title should remain nil, got %+v", untitled.Definition.Title)
		}
		if got := sectionTitle(untitled.Definition); got != "Scope" {
			t.Fatalf("sectionTitle(nil) = %q, want Scope", got)
		}
		if got := sectionTitle(SectionDefinition{Type: "findings", Title: ptr("   ")}); got != "Findings" {
			t.Fatalf("sectionTitle(whitespace) = %q, want Findings", got)
		}
		html := RenderHTML(model)
		if !strings.Contains(html, "<h2>Scope</h2>") {
			t.Fatal("rendered HTML missing fallback <h2>Scope</h2> heading")
		}
	})

	t.Run("RefreshFindings inserts newly-eligible conditional sections without resurrecting author-deleted ones", func(t *testing.T) {
		// Create a dedicated empty engagement so hasFindings is initially false.
		emptyEng := uuid.NewString()
		f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status)
values ($1, $2, $3, 'Empty Eng', 'EMP-1', 'Web', 'testing')`, emptyEng, f.orgA, f.client)

		var repID, verID string
		var initial *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			def := ProfessionalPentestTemplate()
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Conditional Refresh Tpl", "", mustJSON(def), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, emptyEng, tpl.ID, "Conditional Refresh Report", "")
			if err != nil {
				return err
			}
			repID, verID, initial = c.Report.ID, c.Version.ID, c.Model
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		hasSection := func(m *DocumentModel, id string) bool {
			for _, s := range m.Sections {
				if s.Definition.ID == id {
					return true
				}
			}
			return false
		}
		if hasSection(initial, "severity-chart") {
			t.Fatal("severity-chart should be omitted before findings exist")
		}

		// Add a QA-approved finding and refresh: severity-chart must now appear.
		findingID := uuid.NewString()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, author_id)
values ($1, $2, $3, 'EMP-001', 'New Finding', 'high', 'qa_approved', $4)`, findingID, f.orgA, emptyEng, f.author)
		var refreshed *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) error {
			var err error
			refreshed, err = f.svc.RefreshFindings(ctx, meta, author, repID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !hasSection(refreshed, "severity-chart") {
			t.Fatal("RefreshFindings failed to insert newly-eligible severity-chart section")
		}

		// If the author explicitly deletes severity-chart while findings exist, a subsequent refresh must not resurrect it.
		edited := LayoutFromReport(refreshed)
		kept := make([]SectionDefinition, 0, len(edited.Sections))
		for _, s := range edited.Sections {
			if s.ID != "severity-chart" {
				kept = append(kept, s)
			}
		}
		edited.Sections = kept
		if err := f.in(f.orgA, func(ctx context.Context) error {
			if _, err := f.svc.SaveDraft(ctx, meta, author, repID, verID, *refreshed.EditRevision, mustJSON(edited), nil, nil); err != nil {
				return err
			}
			var err error
			refreshed, err = f.svc.RefreshFindings(ctx, meta, author, repID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if hasSection(refreshed, "severity-chart") {
			t.Fatal("RefreshFindings resurrected author-deleted severity-chart section")
		}
	})

	t.Run("Transition to changes_requested and SaveDraft clear stale approval timestamps", func(t *testing.T) {
		var repID, verID string
		if err := f.in(f.orgA, func(ctx context.Context) error {
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Approval Reset Tpl", "", mustJSON(testDefinition()), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Approval Reset Report", "")
			if err != nil {
				return err
			}
			repID, verID = c.Report.ID, c.Version.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Simulate an approved + client-approved version that is sent back for changes.
		f.exec(`update reports set status = 'approved' where id = $1`, repID)
		f.exec(`update report_versions set status = 'approved', approved_by = $2, approved_at = now(), client_approved_by = $2, client_approved_at = now() where id = $1`, verID, f.approver)

		if err := f.in(f.orgA, func(ctx context.Context) error {
			_, _, err := f.svc.Transition(ctx, meta, f.actor(f.approver), repID, "changes_requested", ptr("Fix scope table"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var appBy, clientAppBy *string
		var appAt, clientAppAt *time.Time
		if err := f.pool.QueryRow(context.Background(), `select approved_by::text, approved_at, client_approved_by::text, client_approved_at from report_versions where id = $1`, verID).
			Scan(&appBy, &appAt, &clientAppBy, &clientAppAt); err != nil {
			t.Fatal(err)
		}
		if appBy != nil || appAt != nil || clientAppBy != nil || clientAppAt != nil {
			t.Fatalf("changes_requested left stale approvals: approvedBy=%v approvedAt=%v clientApprovedBy=%v clientApprovedAt=%v", appBy, appAt, clientAppBy, clientAppAt)
		}
	})

	t.Run("Transition notifications use redacted title when redaction terms apply", func(t *testing.T) {
		var emitted []events.Event
		origEvents := f.svc.Events
		f.svc.Events = func() events.Emitter {
			return captureEmitter{fn: func(ev events.Event) { emitted = append(emitted, ev) }}
		}
		defer func() { f.svc.Events = origEvents }()

		var repID string
		var emit func(context.Context)
		if err := f.in(f.orgA, func(ctx context.Context) error {
			def := testDefinition()
			def.Variables = map[string]string{"redactionTerms": "SecretKangaroo"}
			tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Redacted Notif Tpl", "", mustJSON(def), nil)
			if err != nil {
				return err
			}
			c, err := f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "SecretKangaroo Q1 Report", "")
			if err != nil {
				return err
			}
			repID = c.Report.ID
			_, emit, err = f.svc.Transition(ctx, meta, author, repID, "internal_review", ptr("Check redaction"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if emit != nil {
			emit(context.Background())
		}
		if len(emitted) == 0 {
			t.Fatal("expected report.transitioned event to be emitted")
		}
		if strings.Contains(emitted[0].Title, "SecretKangaroo") || !strings.Contains(emitted[0].Title, "[REDACTED]") {
			t.Fatalf("report.transitioned leaked unredacted title: %q", emitted[0].Title)
		}
	})
}

type captureEmitter struct{ fn func(events.Event) }

func (c captureEmitter) Emit(_ context.Context, ev events.Event) { c.fn(ev) }

var errRollBack = errors.New("roll back")
