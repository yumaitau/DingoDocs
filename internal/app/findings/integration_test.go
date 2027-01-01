package findings

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
	"dingodocs/internal/storage"
)

// Ports src/server/services/{findings,evidence,review-guards}.integration.test.ts
// (the findings-domain cases) and the route tests. Needs TEST_DATABASE_URL.

type fixture struct {
	t       *testing.T
	pool    *pgxpool.Pool
	deps    *app.Deps
	svc     *Service
	ev      *EvidenceService
	env     map[string]string
	events  *events.Recorder
	orgs    []string
	users   []string
	handler http.Handler
	// x is the actions/handlers/services instance Register wired.
	x *actions
}

// preRegister runs against the deps before Register (tests that need a
// port installed first, like server.Provide does).
var preRegister func(d *app.Deps)

func newFixture(t *testing.T) *fixture {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, pool: pool, env: map[string]string{"LOCAL_STORAGE_ROOT": t.TempDir()}, events: &events.Recorder{}}
	cfg, err := config.FromEnv(func(k string) string { return f.env[k] })
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	sessions := &session.Store{DB: database, Secret: cfg.AuthSecret, Names: session.Names(false)}
	checker := &authz.Checker{DB: database}
	f.deps = &app.Deps{Config: cfg, DB: database, Sessions: sessions, Checker: checker,
		Auth:  &authz.Resolver{DB: database, Sessions: sessions, Checker: checker},
		Audit: &audit.Logger{DB: database}, Events: f.events, Email: email.Noop{}, Services: &app.Services{}}
	f.svc = NewService(f.deps)
	f.ev = NewEvidenceService(f.deps)
	root := chi.NewRouter()
	root.Use(httpx.RequestIDMiddleware, authz.CacheMiddleware)
	// Same wiring as server.New: App = Root + SameOrigin.
	sameOrigin := httpx.SameOrigin(append([]string{cfg.AuthOrigin()}, cfg.TrustedOrigins...))
	if preRegister != nil {
		preRegister(f.deps)
	}
	onRegister = func(x *actions) { f.x = x }
	defer func() { onRegister = nil }()
	if err := Register(app.Router{Root: root, App: root.With(sameOrigin)}, f.deps); err != nil {
		t.Fatal(err)
	}
	f.handler = root
	t.Cleanup(func() {
		ctx := context.Background()
		if len(f.orgs) > 0 {
			// audit_events is append-only (trigger); mirror deleteAuditEventsForOrganisations.
			if tx, err := pool.Begin(ctx); err == nil {
				_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
				_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = any($1::uuid[])`, f.orgs)
				_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
				_ = tx.Commit(ctx)
			}
			_, _ = pool.Exec(ctx, `delete from background_jobs where organisation_id = any($1::uuid[])`, f.orgs)
			// evidence_annotations restrict evidence deletion; clear them first.
			_, _ = pool.Exec(ctx, `delete from evidence_annotations where organisation_id = any($1::uuid[])`, f.orgs)
			if _, err := pool.Exec(ctx, `delete from organisations where id = any($1::uuid[])`, f.orgs); err != nil {
				t.Log("cleanup organisations:", err)
			}
		}
		if len(f.users) > 0 {
			_, _ = pool.Exec(ctx, `delete from users where id = any($1::uuid[])`, f.users)
		}
		pool.Close()
	})
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) id() string { return httpx.NewUUID() }

func (f *fixture) user(name string) string {
	id := f.id()
	f.exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, id, name, id+"@test.invalid")
	f.users = append(f.users, id)
	return id
}

func (f *fixture) org(name string) string {
	id := f.id()
	f.exec(`insert into organisations (id, slug, name) values ($1, $2, $3)`, id, "findings-"+id, name)
	f.orgs = append(f.orgs, id)
	return id
}

func (f *fixture) member(org, user, role string) {
	f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1,$2,$3)`, org, user, role)
}

func (f *fixture) client(org string) string {
	id := f.id()
	f.exec(`insert into clients (id, organisation_id, name) values ($1,$2,$3)`, id, org, "Findings Client "+id[:8])
	return id
}

func (f *fixture) engagement(org, client string) string {
	id := f.id()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1,$2,$3,'Findings Assessment',$4,'Web Application')`,
		id, org, client, "FND-"+id[:8])
	return id
}

// session creates a Better Auth session row and returns the cookie header.
func (f *fixture) session(user string) string {
	token := session.GenerateID(32)
	f.exec(`insert into sessions (user_id, token, expires_at) values ($1, $2, now() + interval '8 hours')`, user, token)
	return f.deps.Sessions.Names.SessionToken + "=" + session.SignCookieValue(token, f.deps.Sessions.Secret)
}

func (f *fixture) do(method, path, cookie string, body any, headers map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	case string:
		reader = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func tenant[T any](f *fixture, org string, fn func(ctx context.Context) (T, error)) (T, error) {
	var out T
	err := f.deps.DB.WithTenant(context.Background(), org, func(ctx context.Context) error {
		var err error
		out, err = fn(ctx)
		return err
	})
	return out, err
}

// must panics on error (a panic fails the running test with a stack).
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func wantErr(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), contains) {
		t.Fatalf("want error containing %q, got %v", contains, err)
	}
}

func strp(s string) *string { return &s }

// ---- findings.integration.test.ts ----------------------------------------

func TestFindingLibraryAndWorkflow(t *testing.T) {
	f := newFixture(t)
	orgA, orgB := f.org("Findings Tenant"), f.org("Other Findings Tenant")
	authorID, reviewerID, qaID, outsiderID := f.user("Finding Author"), f.user("Peer Reviewer"), f.user("QA Reviewer"), f.user("Tenant Outsider")
	client := f.client(orgA)
	engagement := f.engagement(orgA, client)
	asset := f.id()
	f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1,$2,$3,'Customer portal','application','portal.findings.test')`, asset, orgA, engagement)
	evidence := f.id()
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, classification, malware_scan_status)
values ($1,$2,$3,$4,'finding-proof.png','local',$5,'image/png',68,$6,$7,'internal','clean')`, evidence, orgA, client, engagement, orgA+"/"+engagement+"/proof.png", strings.Repeat("a", 64), authorID)
	author, reviewer, qa := Actor{OrganisationID: orgA, UserID: authorID}, Actor{OrganisationID: orgA, UserID: reviewerID}, Actor{OrganisationID: orgA, UserID: qaID}

	var templateID, findingID string
	t.Run("authors, maps, reviews, versions, and searches templates", func(t *testing.T) {
		mappings := []Mapping{{Framework: "CWE", Reference: "CWE-639", Title: "Authorization Bypass Through User-Controlled Key"}, {Framework: "OWASP", Reference: "A01:2021"}}
		tags, types := []string{"access-control", "multi-tenant"}, []string{"web"}
		tpl := must(tenant(f, orgA, func(ctx context.Context) (Template, error) {
			return f.svc.CreateTemplate(ctx, author, TemplateInput{StableKey: strp("broken-access-control"), Title: strp("Broken access control"),
				Summary: strp("Authorisation checks can be bypassed."), TechnicalDescription: strp("A user can request another tenant's object identifier."),
				BusinessImpact: strp("Confidential information may be disclosed."), Severity: strp("high"),
				Remediation: strp("Enforce object-level authorisation on every request."), Tags: &tags, AssessmentTypes: &types, Mappings: &mappings})
		}))
		templateID = tpl.ID
		must(tenant(f, orgA, func(ctx context.Context) (*Template, error) {
			return f.svc.TransitionTemplateReview(ctx, reviewer, templateID, "in_review", nil)
		}))
		approved := must(tenant(f, orgA, func(ctx context.Context) (*Template, error) {
			return f.svc.TransitionTemplateReview(ctx, reviewer, templateID, "approved", nil)
		}))
		if approved == nil || approved.ReviewStatus != "approved" || approved.Version != 1 {
			t.Fatal(approved)
		}
		matches := must(tenant(f, orgA, func(ctx context.Context) ([]Template, error) {
			return f.svc.SearchTemplates(ctx, orgA, "CWE-639", true, 1)
		}))
		if len(matches) == 0 || matches[0].ID != templateID {
			t.Fatal(matches)
		}
		other := must(tenant(f, orgB, func(ctx context.Context) ([]Template, error) {
			return f.svc.SearchTemplates(ctx, orgB, "access control", false, 1)
		}))
		if len(other) != 0 {
			t.Fatal(other)
		}
		_, err := tenant(f, orgA, func(ctx context.Context) (Template, error) {
			return f.svc.CreateTemplate(ctx, author, TemplateInput{StableKey: strp("broken-access-control"), Title: strp("Dup"), Summary: strp("x"),
				TechnicalDescription: strp("x"), Severity: strp("low"), Remediation: strp("x")})
		})
		wantErr(t, err, "stable key already exists")
		_, err = tenant(f, orgA, func(ctx context.Context) (*Template, error) {
			return f.svc.TransitionTemplateReview(ctx, reviewer, templateID, "in_review", nil)
		})
		wantErr(t, err, "cannot transition from approved to in_review")

		// Service-account API keys cannot link restricted or owner-named evidence, nor probe owner-named duplicates.
		evClient := f.client(orgA)
		evEng := f.engagement(orgA, evClient)
		evFinding := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateDraft(ctx, author, DraftInput{
				EngagementID: evEng, Identifier: "SVC-EV-1",
				NarrativeInput: NarrativeInput{Title: "Service account evidence isolation", Severity: "medium"},
			})
		}))
		ownerAdmin := f.user("Service Key Owner")
		f.member(orgA, ownerAdmin, "organisation_owner")
		ownerEvActor := EvidenceActor{OrganisationID: orgA, UserID: ownerAdmin, CanViewRestricted: true}
		restrictedEv := must(f.ev.UploadBytes(context.Background(), ownerEvActor, UploadInput{
			EngagementID: evEng, Filename: "secret.txt", MediaType: "text/plain",
			Bytes: []byte("restricted-payload-" + f.id()), Classification: "restricted",
		}, nil))
		namedPayload := []byte("named-owner-payload-" + f.id())
		namedEv := must(f.ev.UploadBytes(context.Background(), ownerEvActor, UploadInput{
			EngagementID: evEng, Filename: "named.txt", MediaType: "text/plain",
			Bytes: namedPayload, Classification: "internal", RestrictedUserIDs: []string{ownerAdmin},
		}, nil))
		internalEv := must(f.ev.UploadBytes(context.Background(), ownerEvActor, UploadInput{
			EngagementID: evEng, Filename: "open.txt", MediaType: "text/plain",
			Bytes: []byte("internal-payload-" + f.id()), Classification: "internal",
		}, nil))
		svcToken := "dd_svc_" + session.GenerateID(43)
		saID := f.id()
		f.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1,$2,'Scanner',$3)`, saID, orgA, ownerAdmin)
		f.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, service_account_id)
values ($1,'scanner','dd_svc_',$2,$3,$4,'service',$5)`, orgA, authz.TokenHash(svcToken), []string{"findings:write", "evidence:write"}, ownerAdmin, saID)
		svcHeaders := map[string]string{"Authorization": "Bearer " + svcToken}
		for _, blockedID := range []string{restrictedEv.ID, namedEv.ID} {
			if rec := f.do("POST", "/api/v1/findings/"+evFinding.ID+"/evidence", "", map[string]any{"evidenceIds": []string{blockedID}}, svcHeaders); rec.Code == 200 {
				t.Fatalf("service account linked protected evidence %s: %d %s", blockedID, rec.Code, rec.Body.String())
			}
		}
		if rec := f.do("POST", "/api/v1/findings/"+evFinding.ID+"/evidence", "", map[string]any{"evidenceIds": []string{internalEv.ID}}, svcHeaders); rec.Code != 200 {
			t.Fatalf("service account linking internal evidence => %d %s, want 200", rec.Code, rec.Body.String())
		}
		svcEvActor := EvidenceActor{OrganisationID: orgA, UserID: ownerAdmin, ServiceAccountID: saID}
		if err := f.deps.DB.WithTenant(context.Background(), orgA, func(ctx context.Context) error {
			_, err := f.ev.GetForAccess(ctx, svcEvActor, namedEv.ID)
			return err
		}); !IsEvidenceScopeError(err) {
			t.Fatalf("service account GetForAccess on owner-named evidence = %v, want EvidenceScopeError", err)
		}
		if _, err := f.ev.UploadBytes(context.Background(), svcEvActor, UploadInput{
			EngagementID: evEng, Filename: "probe.txt", MediaType: "text/plain",
			Bytes: namedPayload, Classification: "internal",
		}, nil); err != nil {
			var dup *DuplicateError
			if errors.As(err, &dup) {
				t.Fatalf("service account upload probed owner-named duplicate: %v", err)
			}
			t.Fatalf("service account upload with same bytes as owner-named evidence failed: %v", err)
		}
	})

	t.Run("snapshots templates, compares explicit revisions, and versions authoring", func(t *testing.T) {
		finding := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateFromTemplate(ctx, author, engagement, templateID, "F-001", []string{asset})
		}))
		findingID = finding.ID
		var snap map[string]any
		_ = json.Unmarshal(finding.TemplateSnapshot, &snap)
		if snap["summary"] != "Authorisation checks can be bypassed." {
			t.Fatal(snap)
		}
		summary, remediation := "Object authorisation checks can be bypassed across tenant boundaries.", "Use a central policy layer and deny cross-tenant identifiers."
		revision := must(tenant(f, orgA, func(ctx context.Context) (Template, error) {
			return f.svc.ReviseTemplate(ctx, author, templateID, TemplateInput{Summary: &summary, Remediation: &remediation})
		}))
		for _, to := range []string{"in_review", "approved"} {
			must(tenant(f, orgA, func(ctx context.Context) (*Template, error) {
				return f.svc.TransitionTemplateReview(ctx, reviewer, revision.ID, to, nil)
			}))
		}
		_, err := tenant(f, orgA, func(ctx context.Context) (Template, error) {
			return f.svc.ReviseTemplate(ctx, author, templateID, TemplateInput{Summary: &summary})
		})
		wantErr(t, err, "Only the latest template version")
		before := must(tenant(f, orgA, func(ctx context.Context) ([]EngagementFinding, error) {
			return f.svc.EngagementFindings(ctx, orgA, engagement, "")
		}))
		if deref(before[0].ExecutiveSummary) != "Authorisation checks can be bypassed." {
			t.Fatal(deref(before[0].ExecutiveSummary))
		}
		cmp := must(tenant(f, orgA, func(ctx context.Context) (*TemplateComparison, error) {
			return f.svc.CompareTemplate(ctx, orgA, findingID)
		}))
		fields := map[string]bool{}
		for _, c := range cmp.Changes {
			fields[c.Field] = true
		}
		if !fields["summary"] || !fields["remediation"] || fields["title"] {
			t.Fatal(cmp.Changes)
		}
		updated := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.UpdateFromLatestTemplate(ctx, author, findingID)
		}))
		if *updated.TemplateVersion != 2 || deref(updated.Remediation) != remediation {
			t.Fatal(updated.TemplateVersion, deref(updated.Remediation))
		}
		due := mustTime("2030-03-01T00:00:00Z")
		narrative := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.UpdateNarrative(ctx, author, findingID, NarrativeInput{
				Title: "Broken object-level authorisation", Severity: "critical", Likelihood: strp("likely"), Impact: strp("major"),
				CvssVector: strp("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"), CvssScore: strp("9.3"),
				ExecutiveSummary: strp("A user can retrieve another tenant's records."), TechnicalDetail: strp("The object lookup is not scoped by tenant."),
				ReproductionSteps: strp("Sign in, then replace the object identifier."), ProofOfConcept: strp("GET /objects/other-tenant-id"),
				BusinessImpact: strp("Cross-tenant disclosure."), TechnicalImpact: strp("Confidentiality and integrity loss."),
				Remediation: strp("Scope every lookup to the active tenant."), VerificationGuidance: strp("Repeat with identifiers from a separate tenant."),
				References: []string{"https://cwe.mitre.org/data/definitions/639.html"}, Mappings: &[]Mapping{{Framework: "CWE", Reference: "CWE-639"}},
				ClientOwner: strp("Application Security"), DueAt: &due,
			}, "Add assessment-specific reproduction and scoring")
		}))
		if deref(narrative.CvssScore) != "9.3" || narrative.Version != 3 {
			t.Fatal(deref(narrative.CvssScore), narrative.Version)
		}
		must(tenant(f, orgA, func(ctx context.Context) ([]IDRow, error) {
			return f.svc.LinkEvidence(ctx, author, findingID, []string{evidence})
		}))
		must(tenant(f, orgA, func(ctx context.Context) (Comment, error) {
			return f.svc.AddComment(ctx, reviewer, findingID, "Reproduced independently.", "team")
		}))
		enriched := must(tenant(f, orgA, func(ctx context.Context) ([]EngagementFinding, error) {
			return f.svc.EngagementFindings(ctx, orgA, engagement, "")
		}))
		if enriched[0].AssetIDs[0] != asset || enriched[0].EvidenceIDs[0] != evidence || enriched[0].Comments[0].Body != "Reproduced independently." {
			t.Fatal(enriched[0].AssetIDs, enriched[0].EvidenceIDs, enriched[0].Comments)
		}
		var versions int
		_ = f.pool.QueryRow(context.Background(), `select count(*) from finding_versions where finding_id = $1`, findingID).Scan(&versions)
		// v1 (created), v1 again on template update (on conflict do nothing), v2.
		if versions != 2 {
			t.Fatal("finding_versions", versions)
		}
	})

	t.Run("rejects a late edit after concurrent review submission", func(t *testing.T) {
		ctx := context.Background()
		lock, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lock.Exec(ctx, `update findings set status = 'ready_for_review' where id = $1`, findingID); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := tenant(f, orgA, func(ctx context.Context) (Finding, error) {
				return f.svc.PatchNarrative(ctx, author, findingID, NarrativePatch{Title: strp("Late forbidden edit")}, "Concurrent edit")
			})
			done <- err
		}()
		waitForLock(t, f.pool)
		if err := lock.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err == nil {
			t.Fatal("late edit must fail")
		}
		var title, status string
		var version int
		_ = f.pool.QueryRow(ctx, `select title, status::text, version from findings where id = $1`, findingID).Scan(&title, &status, &version)
		if title == "Late forbidden edit" || version != 3 || status != "ready_for_review" {
			t.Fatal(title, version, status)
		}
		f.exec(`update findings set status = 'draft' where id = $1`, findingID)
	})

	t.Run("shows private finding comments only to their author", func(t *testing.T) {
		private := must(tenant(f, orgA, func(ctx context.Context) (Comment, error) {
			return f.svc.AddComment(ctx, author, findingID, "Author private detail", "private")
		}))
		shared := must(tenant(f, orgA, func(ctx context.Context) (Comment, error) {
			return f.svc.AddComment(ctx, author, findingID, "Team detail", "team")
		}))
		ids := func(user string) map[string]bool {
			rows := must(tenant(f, orgA, func(ctx context.Context) ([]EngagementFinding, error) {
				return f.svc.EngagementFindings(ctx, orgA, engagement, user)
			}))
			out := map[string]bool{}
			for _, row := range rows {
				if row.ID == findingID {
					for _, c := range row.Comments {
						out[c.ID] = true
					}
				}
			}
			return out
		}
		if !ids(authorID)[private.ID] {
			t.Fatal("author must see private comment")
		}
		other := ids(reviewerID)
		if other[private.ID] || !other[shared.ID] {
			t.Fatal(other)
		}
		// private comments emit no domain event
		for _, e := range f.events.Events {
			if e.EventType == "comment.created" && e.Payload["commentId"] == private.ID {
				t.Fatal("private comment emitted an event")
			}
		}
	})

	t.Run("tells staff who wrote each comment and what the client reported", func(t *testing.T) {
		contact := f.user("Portal Contact")
		f.member(orgA, contact, "client_user")
		f.exec(`insert into comments (organisation_id, target_type, target_id, body, visibility, author_id) values ($1,'finding',$2,'Is the export affected?','client',$3)`, orgA, findingID, contact)
		f.exec(`insert into remediation_updates (organisation_id, finding_id, submitted_by, status, owner, note, created_at) values
($1,$2,$3,'in_progress',null,null,now() - interval '1 hour'), ($1,$2,$3,'remediated','Platform','Deployed in 4.2.1',now())`, orgA, findingID, contact)
		rows := must(tenant(f, orgA, func(ctx context.Context) ([]EngagementFinding, error) {
			return f.svc.EngagementFindings(ctx, orgA, engagement, reviewerID)
		}))
		row := rows[slices.IndexFunc(rows, func(r EngagementFinding) bool { return r.ID == findingID })]
		var client, team int
		for _, c := range row.Comments {
			if c.AuthorName == nil || *c.AuthorName == "" || c.FromClient != (c.Body == "Is the export affected?") {
				t.Fatalf("%q by %v, from client %t", c.Body, c.AuthorName, c.FromClient)
			}
			if c.FromClient {
				client++
			} else {
				team++
			}
		}
		if client != 1 || team == 0 {
			t.Fatal(client, team)
		}
		u := row.RemediationUpdates
		if len(u) != 2 || u[0].Status != "remediated" || deref(u[0].Owner) != "Platform" || deref(u[0].Note) != "Deployed in 4.2.1" || deref(u[0].SubmittedName) != "Portal Contact" || u[1].Status != "in_progress" {
			t.Fatalf("%+v", u)
		}
	})

	t.Run("enforces independent peer review, QA, approval versions, and audited overrides", func(t *testing.T) {
		transition := func(a Actor, id, to string, canOverride bool, reason, comment *string) (Finding, error) {
			return tenant(f, orgA, func(ctx context.Context) (Finding, error) {
				return f.svc.TransitionFinding(ctx, a, TransitionInput{FindingID: id, ToStatus: to, CanOverride: canOverride, OverrideReason: reason, Comment: comment})
			})
		}
		must(transition(author, findingID, "ready_for_review", false, nil, nil))
		_, err := transition(author, findingID, "peer_reviewed", false, nil, nil)
		wantErr(t, err, "author cannot")
		must(transition(reviewer, findingID, "peer_reviewed", false, nil, strp("Peer review complete")))
		_, err = transition(reviewer, findingID, "qa_approved", false, nil, nil)
		wantErr(t, err, "different reviewer")
		approved := must(transition(qa, findingID, "qa_approved", false, nil, strp("QA checks complete")))
		if approved.ApprovedVersion == nil || *approved.ApprovedVersion != 3 {
			t.Fatal(approved.ApprovedVersion)
		}
		published := must(transition(qa, findingID, "published", false, nil, nil))
		if published.PublishedAt == nil {
			t.Fatal("publishedAt")
		}
		templates := must(tenant(f, orgA, func(ctx context.Context) ([]Template, error) {
			return f.svc.SearchTemplates(ctx, orgA, "broken-access-control", true, 1)
		}))
		override := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateFromTemplate(ctx, author, engagement, templates[0].ID, "F-002", nil)
		}))
		_, err = transition(qa, override.ID, "published", true, nil, nil)
		wantErr(t, err, "reason")
		reason := "Emergency client disclosure approved by the engagement manager"
		must(transition(qa, override.ID, "published", true, &reason, nil))
		var metadata json.RawMessage
		if err := f.pool.QueryRow(context.Background(), `select metadata from audit_events where action = 'finding.transition.overridden' and target_id = $1`, override.ID).Scan(&metadata); err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(metadata, &m)
		if m["overrideReason"] != reason {
			t.Fatal(m)
		}
		found := false
		for _, e := range f.events.Events {
			if e.EventType == "finding.transitioned" && e.Payload["findingId"] == override.ID && e.ActionURL == "/engagements/"+engagement+"?view=findings&finding="+override.ID {
				found = true
			}
		}
		if !found {
			t.Fatal("finding.transitioned event missing")
		}
		_, err = transition(author, override.ID, "draft", false, nil, nil)
		wantErr(t, err, "cannot transition from published to draft")
		_, err = transition(reviewer, findingID, "remediation_in_progress", false, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("validates accessible organisation/client risk matrices and tenant isolation", func(t *testing.T) {
		def := `{"likelihood":[{"key":"likely","label":"Likely","order":1}],"impact":[{"key":"major","label":"Major","order":1}],"ratings":[{"likelihood":"likely","impact":"major","severity":"high","label":"High","colour":"#dc2626"}]}`
		matrix := must(tenant(f, orgA, func(ctx context.Context) (RiskMatrix, error) {
			return f.svc.CreateRiskMatrix(ctx, author, client, "Client risk", json.RawMessage(def), true)
		}))
		if matrix.ClientID == nil || *matrix.ClientID != client || matrix.Version != 1 || !matrix.IsDefault {
			t.Fatal(matrix)
		}
		// Revising the same matrix supersedes v1; saving a new v1 matrix as default
		// clears is_default on prior defaults in the same scope so the new matrix wins.
		v2 := must(tenant(f, orgA, func(ctx context.Context) (RiskMatrix, error) {
			return f.svc.CreateRiskMatrix(ctx, author, client, "Client risk", json.RawMessage(def), true)
		}))
		if v2.Version != 2 || !v2.IsDefault {
			t.Fatalf("v2 = %+v", v2)
		}
		defCritical := `{"likelihood":[{"key":"likely","label":"Likely","order":1}],"impact":[{"key":"major","label":"Major","order":1}],"ratings":[{"likelihood":"likely","impact":"major","severity":"critical","label":"Critical","colour":"#991b1b"}]}`
		replacement := must(tenant(f, orgA, func(ctx context.Context) (RiskMatrix, error) {
			return f.svc.CreateRiskMatrix(ctx, author, client, "Replacement risk", json.RawMessage(defCritical), true)
		}))
		if replacement.Version != 1 || !replacement.IsDefault {
			t.Fatalf("replacement = %+v", replacement)
		}
		var defaultCount, activeClientRisk int
		if err := f.pool.QueryRow(context.Background(), `select count(*) from risk_matrices where organisation_id = $1 and client_id = $2 and is_default = true`, orgA, client).Scan(&defaultCount); err != nil || defaultCount != 1 {
			t.Fatalf("defaultCount = %d (err=%v), want 1", defaultCount, err)
		}
		if err := f.pool.QueryRow(context.Background(), `select count(*) from risk_matrices where organisation_id = $1 and name = 'Client risk' and superseded_at is null`, orgA).Scan(&activeClientRisk); err != nil || activeClientRisk != 1 {
			t.Fatalf("activeClientRisk = %d (err=%v), want 1", activeClientRisk, err)
		}
		// Restore Client risk (high) as default so downstream assertions below expect high.
		_ = must(tenant(f, orgA, func(ctx context.Context) (RiskMatrix, error) {
			return f.svc.CreateRiskMatrix(ctx, author, client, "Client risk", json.RawMessage(def), true)
		}))
		_, err := tenant(f, orgA, func(ctx context.Context) (RiskMatrix, error) {
			return f.svc.CreateRiskMatrix(ctx, author, "", "Invalid", json.RawMessage(`{"likelihood":[{"key":"likely","label":"","order":1}],"impact":[{"key":"major","label":"Major","order":1}],"ratings":[]}`), false)
		})
		wantErr(t, err, "accessible text labels")
		_, err = tenant(f, orgB, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateFromTemplate(ctx, Actor{OrganisationID: orgB, UserID: outsiderID}, engagement, templateID, "FORBIDDEN", nil)
		})
		if !IsScopeError(err) {
			t.Fatal(err)
		}
		rows := must(tenant(f, orgB, func(ctx context.Context) ([]EngagementFinding, error) {
			return f.svc.EngagementFindings(ctx, orgB, engagement, "")
		}))
		if len(rows) != 0 {
			t.Fatal(rows)
		}
		_, err = tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.AssertFindingEngagement(ctx, orgA, f.id(), findingID)
		})
		if !IsScopeError(err) {
			t.Fatal(err)
		}
		// Risk-matrix severity derivation: likely/major -> high unless locked.
		draft := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateDraft(ctx, author, DraftInput{EngagementID: engagement, Identifier: "F-RM",
				NarrativeInput: NarrativeInput{Title: "Matrix derived", Severity: "low", Likelihood: strp("likely"), Impact: strp("major")}})
		}))
		if draft.Severity != "high" || draft.SeverityLocked {
			t.Fatalf("matrix severity=%s locked=%v", draft.Severity, draft.SeverityLocked)
		}
		locked := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.CreateDraft(ctx, author, DraftInput{EngagementID: engagement, Identifier: "F-RM2",
				NarrativeInput: NarrativeInput{Title: "Matrix locked", Severity: "low", SeverityLocked: true, Likelihood: strp("likely"), Impact: strp("major")}})
		}))
		if locked.Severity != "low" || !locked.SeverityLocked {
			t.Fatalf("locked severity=%s locked=%v", locked.Severity, locked.SeverityLocked)
		}
		// Partial patches (such as AI draft acceptance or API PATCH) preserve severity_locked.
		patched := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.PatchNarrative(ctx, author, locked.ID, NarrativePatch{ExecutiveSummary: strp("Refined summary")}, "Refine summary")
		}))
		if patched.Severity != "low" || !patched.SeverityLocked {
			t.Fatalf("patched locked finding lost severity lock: severity=%s locked=%v", patched.Severity, patched.SeverityLocked)
		}
		// Explicitly unlocking re-enables risk-matrix severity derivation.
		unlocked := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.UpdateNarrative(ctx, author, locked.ID, NarrativeInput{
				Title: "Matrix unlocked", Severity: "low", SeverityLocked: false, Likelihood: strp("likely"), Impact: strp("major"),
			}, "Unlock severity")
		}))
		if unlocked.Severity != "high" || unlocked.SeverityLocked {
			t.Fatalf("unlocked finding should re-derive matrix severity: severity=%s locked=%v", unlocked.Severity, unlocked.SeverityLocked)
		}

		// Optimistic concurrency: stale expectedVersion is rejected instead of silently overwriting a colleague's edits.
		vBefore := unlocked.Version
		firstEdit := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.UpdateNarrative(ctx, author, locked.ID, NarrativeInput{
				Title: "Colleague A edit", Severity: "high", TechnicalDetail: strp("Colleague A detail"), ExpectedVersion: &vBefore,
			}, "Colleague A saved")
		}))
		if firstEdit.Version != vBefore+1 {
			t.Fatalf("expected version %d, got %d", vBefore+1, firstEdit.Version)
		}
		if _, err := tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.UpdateNarrative(ctx, author, locked.ID, NarrativeInput{
				Title: "Colleague B stale edit", Severity: "low", TechnicalDetail: strp("Stale overwrite"), ExpectedVersion: &vBefore,
			}, "Colleague B stale save")
		}); err == nil || !strings.Contains(err.Error(), "changed in another window") {
			t.Fatalf("stale UpdateNarrative = %v, want conflict error", err)
		}
		if _, err := tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.PatchNarrative(ctx, author, locked.ID, NarrativePatch{
				Title: strp("API stale patch"), ExpectedVersion: &vBefore,
			}, "API stale patch")
		}); err == nil || !strings.Contains(err.Error(), "changed in another window") {
			t.Fatalf("stale PatchNarrative = %v, want conflict error", err)
		}
		afterConflict := must(tenant(f, orgA, func(ctx context.Context) (Finding, error) {
			return f.svc.requireFinding(ctx, orgA, locked.ID)
		}))
		if afterConflict.Title != "Colleague A edit" || deref(afterConflict.TechnicalDetail) != "Colleague A detail" {
			t.Fatalf("stale edit overwrote earlier work: title=%q detail=%q", afterConflict.Title, deref(afterConflict.TechnicalDetail))
		}
	})
}

func mustTime(s string) (t time.Time) {
	t, _ = time.Parse(time.RFC3339, s)
	return t
}

func waitForLock(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		_ = pool.QueryRow(context.Background(), `select count(*) from pg_stat_activity where datname = current_database()
and wait_event_type = 'Lock' and query ilike '%update%findings%'`).Scan(&n)
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("edit did not reach the locked finding")
}

// ---- review-guards.integration.test.ts (findings cases) --------------------

func TestReviewGuards(t *testing.T) {
	f := newFixture(t)
	org := f.org("Review Guards")
	ownerID, authorID, qaID := f.user("Owner"), f.user("Author"), f.user("QA")
	f.member(org, ownerID, "organisation_owner")
	f.member(org, authorID, "organisation_owner")
	f.member(org, qaID, "organisation_owner")
	client := f.client(org)
	engagement := f.engagement(org, client)
	insertFinding := func(identifier, status string, author string) string {
		id := f.id()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, author_id, version, approved_version)
values ($1,$2,$3,$4,$5,'high',$6::finding_status,$7,1,1)`, id, org, engagement, identifier, "Guard "+identifier, status, author)
		return id
	}
	visible := insertFinding("RG-1", "published", authorID)
	draft := insertFinding("RG-2", "draft", authorID)
	closed := insertFinding("RG-3", "closed", authorID)
	qaReady := insertFinding("RG-4", "peer_reviewed", authorID)
	bulkDraft := insertFinding("RG-5", "draft", authorID)
	bulkPublished := insertFinding("RG-6", "published", authorID)
	owner, author, qa := Actor{OrganisationID: org, UserID: ownerID}, Actor{OrganisationID: org, UserID: authorID}, Actor{OrganisationID: org, UserID: qaID}

	t.Run("denies service-account keys approval and publication", func(t *testing.T) {
		token := "dd_svc_" + session.GenerateID(43)
		saID := f.id()
		f.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1,$2,'CI',$3)`, saID, org, ownerID)
		f.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, service_account_id)
values ($1,'ci','dd_svc_',$2,$3,$4,'service',$5)`, org, authz.TokenHash(token), []string{"findings:write", "findings:read"}, ownerID, saID)
		bearer := map[string]string{"Authorization": "Bearer " + token}
		rec := f.do("POST", "/api/v1/findings/"+visible+"/transition", "", map[string]any{"status": "closed"}, bearer)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "service_account_forbidden") || !strings.Contains(rec.Body.String(), "cannot approve or publish") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var status string
		_ = f.pool.QueryRow(context.Background(), `select status::text from findings where id = $1`, visible).Scan(&status)
		if status != "published" {
			t.Fatal(status)
		}
		// finding:create is allowed for service keys: draft -> in_progress.
		rec = f.do("POST", "/api/v1/findings/"+draft+"/transition", "", map[string]any{"status": "in_progress"}, bearer)
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		f.exec(`update findings set status = 'draft' where id = $1`, draft)
		// Client-visible evidence upload is refused for service keys.
		rec = f.upload(engagement, "", bearer, "client_visible", "a.json", "application/json", []byte(`{"a":1}`))
		if rec.Code != 401 && rec.Code != 403 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("personal API keys resolve owner permissions for client_visible uploads and restricted duplicate detection", func(t *testing.T) {
		ownerToken := "dd_pat_" + session.GenerateID(43)
		f.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, user_id)
values ($1,'owner-ev','dd_pat_',$2,$3,$4,'personal',$4)`, org, authz.TokenHash(ownerToken), []string{"evidence:write"}, ownerID)
		ownerBearer := map[string]string{"Authorization": "Bearer " + ownerToken}

		// Owner personal key holds evidence:view_restricted and can upload client_visible evidence.
		rec := f.upload(engagement, "", ownerBearer, "client_visible", "shared.txt", "text/plain", []byte("shared via personal key"))
		if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("owner personal key client_visible upload => %d %s", rec.Code, rec.Body.String())
		}

		// Uploading the same restricted payload twice with the owner's personal key triggers duplicate detection.
		restrictedBytes := []byte("unique restricted payload " + f.id())
		first := f.upload(engagement, "", ownerBearer, "restricted", "secret.txt", "text/plain", restrictedBytes)
		if first.Code != 201 || !strings.Contains(first.Body.String(), `"ok":true`) {
			t.Fatalf("first restricted upload => %d %s", first.Code, first.Body.String())
		}
		second := f.upload(engagement, "", ownerBearer, "restricted", "secret-dup.txt", "text/plain", restrictedBytes)
		if second.Code != 400 || !strings.Contains(second.Body.String(), `"duplicateId"`) {
			t.Fatalf("duplicate restricted upload with personal key should return duplicateId, got %d %s", second.Code, second.Body.String())
		}

		// Consultant personal key lacks evidence:view_restricted and is refused client_visible upload.
		consID := f.user("Evidence Consultant")
		f.member(org, consID, "consultant")
		f.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1,$2,$3,'consultant')`, org, engagement, consID)
		consToken := "dd_pat_" + session.GenerateID(43)
		f.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, user_id)
values ($1,'cons-ev','dd_pat_',$2,$3,$4,'personal',$5)`, org, authz.TokenHash(consToken), []string{"evidence:write"}, ownerID, consID)
		consBearer := map[string]string{"Authorization": "Bearer " + consToken}
		consRec := f.upload(engagement, "", consBearer, "client_visible", "nope.txt", "text/plain", []byte("consultant shared"))
		if consRec.Code != 400 || !strings.Contains(consRec.Body.String(), "restricted-evidence permission") {
			t.Fatalf("consultant personal key client_visible upload => %d %s", consRec.Code, consRec.Body.String())
		}
		// Consultant personal key is also refused explicit restricted upload.
		consRestr := f.upload(engagement, "", consBearer, "restricted", "secret-cons.txt", "text/plain", []byte("consultant restricted"))
		if consRestr.Code != 400 || !strings.Contains(consRestr.Body.String(), "restricted-evidence permission") {
			t.Fatalf("consultant personal key restricted upload => %d %s", consRestr.Code, consRestr.Body.String())
		}
		// Omitting classification defaults to internal for consultants, keeping uploads visible and deduplicable.
		consDefaultBytes := []byte("consultant default payload " + f.id())
		consDef1 := f.upload(engagement, "", consBearer, "", "cons-default.txt", "text/plain", consDefaultBytes)
		if consDef1.Code != 201 || !strings.Contains(consDef1.Body.String(), `"ok":true`) {
			t.Fatalf("consultant default upload => %d %s", consDef1.Code, consDef1.Body.String())
		}
		var consOut struct {
			Results []struct {
				ID string `json:"id"`
			} `json:"results"`
		}
		_ = json.Unmarshal(consDef1.Body.Bytes(), &consOut)
		var storedClass string
		_ = f.pool.QueryRow(context.Background(), `select classification::text from evidence where id = $1`, consOut.Results[0].ID).Scan(&storedClass)
		if storedClass != "internal" {
			t.Fatalf("consultant default upload classification = %q, want internal", storedClass)
		}
		consDefDup := f.upload(engagement, "", consBearer, "", "cons-default-dup.txt", "text/plain", consDefaultBytes)
		if consDefDup.Code != 400 || !strings.Contains(consDefDup.Body.String(), `"duplicateId":"`+consOut.Results[0].ID+`"`) {
			t.Fatalf("consultant default duplicate upload => %d %s", consDefDup.Code, consDefDup.Body.String())
		}

		// Supplying restrictionReason without classification must NOT downgrade to internal:
		// owners get restricted, while consultants without evidence:view_restricted are refused.
		uploadWithReason := func(headers map[string]string, filename string, payload []byte) *httptest.ResponseRecorder {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			_ = mw.WriteField("restrictionReason", "Contains live credentials")
			ph := make(map[string][]string)
			ph["Content-Disposition"] = []string{`form-data; name="files"; filename="` + filename + `"`}
			ph["Content-Type"] = []string{"text/plain"}
			part, _ := mw.CreatePart(ph)
			_, _ = part.Write(payload)
			_ = mw.Close()
			req := httptest.NewRequest("POST", "/api/v1/engagements/"+engagement+"/evidence", bytes.NewReader(buf.Bytes()))
			req.Header.Set("Content-Type", mw.FormDataContentType())
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			return rec
		}
		consReasonRec := uploadWithReason(consBearer, "cons-reason.txt", []byte("consultant secret "+f.id()))
		if consReasonRec.Code != 400 || !strings.Contains(consReasonRec.Body.String(), "restricted-evidence permission") {
			t.Fatalf("consultant upload with restrictionReason and omitted classification must be refused, got %d %s", consReasonRec.Code, consReasonRec.Body.String())
		}
		ownerReasonRec := uploadWithReason(ownerBearer, "owner-reason.txt", []byte("owner secret "+f.id()))
		if ownerReasonRec.Code != 201 {
			t.Fatalf("owner upload with restrictionReason and omitted classification => %d %s", ownerReasonRec.Code, ownerReasonRec.Body.String())
		}
		var ownerReasonOut struct {
			Results []struct {
				ID string `json:"id"`
			} `json:"results"`
		}
		_ = json.Unmarshal(ownerReasonRec.Body.Bytes(), &ownerReasonOut)
		_ = f.pool.QueryRow(context.Background(), `select classification::text from evidence where id = $1`, ownerReasonOut.Results[0].ID).Scan(&storedClass)
		if storedClass != "restricted" {
			t.Fatalf("owner upload with restrictionReason classification = %q, want restricted", storedClass)
		}

		// Service-account key with evidence:write is still refused client_visible and restricted upload,
		// and omitting classification defaults to internal.
		svcToken := "dd_svc_" + session.GenerateID(43)
		saID := f.id()
		f.exec(`insert into service_accounts (id, organisation_id, name, created_by) values ($1,$2,'EvSvc',$3)`, saID, org, ownerID)
		f.exec(`insert into api_keys (organisation_id, name, key_prefix, key_hash, scopes, created_by, kind, service_account_id)
values ($1,'svc-ev','dd_svc_',$2,$3,$4,'service',$5)`, org, authz.TokenHash(svcToken), []string{"evidence:write"}, ownerID, saID)
		svcBearer := map[string]string{"Authorization": "Bearer " + svcToken}
		svcRec := f.upload(engagement, "", svcBearer, "client_visible", "svc.txt", "text/plain", []byte("service shared"))
		if svcRec.Code != 400 && svcRec.Code != 403 {
			t.Fatalf("service key client_visible upload should be refused, got %d %s", svcRec.Code, svcRec.Body.String())
		}
		svcRestr := f.upload(engagement, "", svcBearer, "restricted", "svc-secret.txt", "text/plain", []byte("service restricted"))
		if svcRestr.Code != 400 || !strings.Contains(svcRestr.Body.String(), "restricted-evidence permission") {
			t.Fatalf("service key restricted upload should be refused, got %d %s", svcRestr.Code, svcRestr.Body.String())
		}
		svcDef := f.upload(engagement, "", svcBearer, "", "svc-default.txt", "text/plain", []byte("service default "+f.id()))
		if svcDef.Code != 201 || !strings.Contains(svcDef.Body.String(), `"ok":true`) {
			t.Fatalf("service key default upload => %d %s", svcDef.Code, svcDef.Body.String())
		}
		var svcOut struct {
			Results []struct {
				ID string `json:"id"`
			} `json:"results"`
		}
		_ = json.Unmarshal(svcDef.Body.Bytes(), &svcOut)
		_ = f.pool.QueryRow(context.Background(), `select classification::text from evidence where id = $1`, svcOut.Results[0].ID).Scan(&storedClass)
		if storedClass != "internal" {
			t.Fatalf("service key default upload classification = %q, want internal", storedClass)
		}
	})

	t.Run("stops authors approving or publishing their own findings", func(t *testing.T) {
		tr := func(a Actor, id, to string, override bool, reason *string) error {
			_, err := tenant(f, org, func(ctx context.Context) (Finding, error) {
				return f.svc.TransitionFinding(ctx, a, TransitionInput{FindingID: id, ToStatus: to, CanOverride: override, OverrideReason: reason})
			})
			return err
		}
		wantErr(t, tr(author, qaReady, "qa_approved", false, nil), "without an override reason")
		f.exec(`update findings set status = 'qa_approved', approved_version = 1 where id = $1`, qaReady)
		wantErr(t, tr(author, qaReady, "published", false, nil), "without an override reason")
		wantErr(t, tr(author, qaReady, "published", true, nil), "reason")
		if err := tr(qa, qaReady, "published", false, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("gates bulk updates by permission, editable status and rolls back on failure", func(t *testing.T) {
		yes := true
		if BulkUpdatePermission("in_progress", nil) != "finding:create" || BulkUpdatePermission("", &yes) != "finding:approve" {
			t.Fatal("permission")
		}
		for _, s := range []string{"peer_reviewed", "qa_approved", "published", "closed"} {
			if BulkUpdatePermission(s, nil) != "finding:approve" {
				t.Fatal(s)
			}
		}
		bulk := func(in BulkInput) ([]Finding, error) {
			return tenant(f, org, func(ctx context.Context) ([]Finding, error) { return f.svc.BulkUpdate(ctx, owner, in) })
		}
		_, err := bulk(BulkInput{IDs: []string{bulkDraft}, AssigneeID: ownerID})
		wantErr(t, err, "Bulk assignment is not supported")
		ids := make([]string, 101)
		for i := range ids {
			ids[i] = f.id()
		}
		_, err = bulk(BulkInput{IDs: ids})
		wantErr(t, err, "capped at 100")
		_, err = bulk(BulkInput{IDs: []string{bulkDraft, bulkPublished}, Severity: "critical"})
		wantErr(t, err, "severity can only change")
		var severity string
		_ = f.pool.QueryRow(context.Background(), `select severity::text from findings where id = $1`, bulkDraft).Scan(&severity)
		if severity != "high" {
			t.Fatal("rollback failed", severity)
		}
		updated := must(bulk(BulkInput{IDs: []string{bulkDraft}, Severity: "critical", ClientVisible: &yes}))
		if len(updated) != 1 || updated[0].Severity != "critical" || !updated[0].ClientVisible || updated[0].Version != 2 {
			t.Fatal(updated)
		}
		var n int
		_ = f.pool.QueryRow(context.Background(), `select count(*) from finding_versions where finding_id = $1`, bulkDraft).Scan(&n)
		if n != 1 {
			t.Fatal("finding_versions", n)
		}
	})

	t.Run("rejects API retests for unpublished, closed or already open findings", func(t *testing.T) {
		retest := func(id string) (RetestAttempt, error) {
			return tenant(f, org, func(ctx context.Context) (RetestAttempt, error) {
				return f.svc.RequestRetestForAPI(ctx, owner, id, nil)
			})
		}
		_, err := retest(draft)
		wantErr(t, err, "draft finding")
		_, err = retest(closed)
		wantErr(t, err, "closed finding")
		attempt := must(retest(visible))
		if attempt.Status != "requested" || attempt.OriginalFindingVersion != 1 {
			t.Fatal(attempt)
		}
		_, err = retest(visible)
		wantErr(t, err, "already open")
		// HTTP: conflict maps to 409.
		cookie := f.session(ownerID)
		rec := f.do("POST", "/api/v1/findings/"+visible+"/retest", cookie, nil, nil)
		if rec.Code != 409 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})
}

// ---- API route behaviour --------------------------------------------------

func TestFindingsAPI(t *testing.T) {
	f := newFixture(t)
	org := f.org("API Tenant")
	ownerID := f.user("API Owner")
	consultantID := f.user("Consultant")
	f.member(org, ownerID, "organisation_owner")
	f.member(org, consultantID, "consultant")
	client := f.client(org)
	engagement := f.engagement(org, client)
	cookie := f.session(ownerID)

	t.Run("rejects a bad credential before reading the body", func(t *testing.T) {
		body := &readTracker{r: strings.NewReader("{not json")}
		req := httptest.NewRequest("POST", "/api/v1/findings", body)
		req.Header.Set("Authorization", "Bearer short")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != 401 || body.read {
			t.Fatal(rec.Code, body.read)
		}
		if rec.Header().Get("WWW-Authenticate") != `Bearer realm="DingoDocs API"` {
			t.Fatal(rec.Header())
		}
	})

	var templateID, findingID string
	t.Run("templates CRUD", func(t *testing.T) {
		rec := f.do("POST", "/api/v1/templates", cookie, map[string]any{"title": "Weak TLS", "summary": "Old ciphers.",
			"technicalDescription": "TLS 1.0 enabled.", "severity": "medium", "remediation": "Disable TLS 1.0.",
			"mappings": []map[string]string{{"framework": "CWE", "reference": "CWE-326"}}}, map[string]string{"X-Request-Id": "req-1"})
		if rec.Code != 201 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var created struct {
			Data      Template `json:"data"`
			RequestID string   `json:"requestId"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &created)
		if created.Data.StableKey != "weak-tls" || created.RequestID != "req-1" || created.Data.ReviewStatus != "draft" {
			t.Fatal(rec.Body.String())
		}
		templateID = created.Data.ID
		if !strings.HasPrefix(rec.Body.String(), `{"data":{"id":`) {
			t.Fatal("key order", rec.Body.String()[:40])
		}
		rec = f.do("POST", "/api/v1/templates", cookie, map[string]any{"title": "x"}, nil)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "validation_error") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/templates/"+templateID, cookie, map[string]any{}, nil)
		if rec.Code != 400 {
			t.Fatal("empty revise", rec.Code)
		}
		rec = f.do("POST", "/api/v1/templates/"+templateID, cookie, map[string]any{"summary": "Legacy ciphers."}, nil)
		if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"version":2`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("GET", "/api/v1/templates?q=weak", cookie, nil, nil)
		if rec.Code != 200 || strings.Count(rec.Body.String(), `"stableKey":"weak-tls"`) != 2 || !strings.Contains(rec.Body.String(), `"pagination":{"page":1,"pageSize":200,"total":2},"requestId":null`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		// The total counts all pages, also from a page past the end.
		rec = f.do("GET", "/api/v1/templates?q=weak&page=2", cookie, nil, nil)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), `{"data":[],"pagination":{"page":2,"pageSize":200,"total":2}`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("GET", "/api/v1/templates/"+f.id(), cookie, nil, nil)
		if rec.Code != 404 || !strings.Contains(rec.Body.String(), "Template was not found") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("GET", "/api/v1/templates/not-a-uuid", cookie, nil, nil)
		if rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		// from-template refuses an unapproved template, with the reason.
		rec = f.do("POST", "/api/v1/findings/from-template", cookie, map[string]any{"engagementId": engagement, "templateId": templateID, "identifier": "T-1"}, nil)
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), "action_failed") {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("create, list, get, patch, transition findings", func(t *testing.T) {
		rec := f.do("POST", "/api/v1/findings", cookie, map[string]any{"engagementId": engagement, "identifier": "API-1", "title": "API finding",
			"severity": "high", "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "dueAt": "2030-01-02",
			"references": []string{"https://example.com/advisory"}, "cwe": "CWE-639", "owasp": "A01:2021", "cve": "CVE-2026-0001"}, map[string]string{"X-Dingodocs-Source": "mcp"})
		if rec.Code != 201 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var created struct{ Data Finding }
		_ = json.Unmarshal(rec.Body.Bytes(), &created)
		findingID = created.Data.ID
		if deref(created.Data.Cwe) != "CWE-639" || deref(created.Data.Owasp) != "A01:2021" || deref(created.Data.Cve) != "CVE-2026-0001" {
			t.Fatalf("classification not stored: %s", rec.Body.String())
		}
		if deref(created.Data.CvssScore) != "9.8" || created.Data.DueAt == nil || db.JSTime(created.Data.DueAt.Time) != "2030-01-02T23:59:59.999Z" ||
			canonicalJSON(created.Data.SourceProvenance) != `{"channel":"mcp"}` {
			t.Fatal(rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/findings", cookie, map[string]any{"engagementId": engagement, "identifier": "API-2", "title": "x", "severity": "nope"}, nil)
		if rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		rec = f.do("POST", "/api/v1/findings", cookie, "{bad", nil)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_json") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("GET", "/api/v1/findings?engagementId="+engagement+"&severity=high&pageSize=1", cookie, nil, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"pagination":{"page":1,"pageSize":1,"total":1}`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("GET", "/api/v1/findings?pageSize=500", cookie, nil, nil)
		if rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		rec = f.do("GET", "/api/v1/findings/"+findingID, cookie, nil, nil)
		if rec.Code != 200 {
			t.Fatal(rec.Code)
		}
		rec = f.do("GET", "/api/v1/findings/"+f.id(), cookie, nil, nil)
		if rec.Code != 404 || !strings.Contains(rec.Body.String(), "Finding was not found") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		// Consultant without engagement membership: invisible.
		consultant := f.session(consultantID)
		rec = f.do("GET", "/api/v1/findings/"+findingID, consultant, nil, nil)
		if rec.Code != 404 {
			t.Fatal("consultant visibility", rec.Code)
		}
		rec = f.do("PATCH", "/api/v1/findings/"+findingID, cookie, map[string]any{"title": "Patched title", "changeSummary": "Edit via API"}, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"title":"Patched title"`) || !strings.Contains(rec.Body.String(), `"version":2`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("PATCH", "/api/v1/findings/"+findingID, cookie, map[string]any{"title": "No summary"}, nil)
		if rec.Code != 400 {
			t.Fatal(rec.Code)
		}
		rec = f.do("POST", "/api/v1/findings/"+findingID+"/transition", cookie, map[string]any{"status": "in_progress"}, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"in_progress"`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/findings/"+findingID+"/transition", cookie, map[string]any{"status": "published"}, nil)
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), "Finding cannot transition from in_progress to published") {
			t.Fatal("invalid transition must explain itself", rec.Code, rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/findings", cookie, map[string]any{"engagementId": engagement, "identifier": "API-1", "title": "Duplicate identifier",
			"severity": "low", "executiveSummary": "Duplicate"}, nil)
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), "A finding with this identifier already exists on the engagement") {
			t.Fatal("duplicate identifier", rec.Code, rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/findings/"+findingID+"/retest", cookie, "", nil)
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), "in_progress finding") {
			t.Fatal(rec.Code, rec.Body.String())
		}
	})

	t.Run("evidence upload, link, download, preview", func(t *testing.T) {
		content := []byte(`{"marker":"synthetic"}`)
		rec := f.upload(engagement, cookie, nil, "internal", "proof.json", "application/json", content)
		if rec.Code != 201 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var out struct {
			Results []struct {
				OK       bool   `json:"ok"`
				ID       string `json:"id"`
				Filename string `json:"filename"`
				Version  int    `json:"version"`
			} `json:"results"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if len(out.Results) != 1 || !out.Results[0].OK || out.Results[0].Filename != "proof.json" {
			t.Fatal(rec.Body.String())
		}
		evidenceID := out.Results[0].ID
		rec = f.upload(engagement, cookie, nil, "internal", "copy.json", "application/json", content)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"duplicateId":"`+evidenceID+`"`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/findings/"+findingID+"/evidence", cookie, map[string]any{"evidenceIds": []string{evidenceID}}, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"data":[{"id":"`+evidenceID+`"}]`) {
			t.Fatal(rec.Code, rec.Body.String())
		}
		rec = f.do("POST", "/api/v1/evidence/"+evidenceID+"/download", cookie, nil, nil)
		if rec.Code != 200 || rec.Body.String() != string(content) || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), `attachment; filename="proof.json"`) ||
			rec.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal(rec.Code, rec.Header(), rec.Body.String())
		}
		rec = f.do("GET", "/api/v1/evidence/"+evidenceID+"/preview", cookie, nil, nil)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "inline;") {
			t.Fatal(rec.Code, rec.Header())
		}
		// Active formats (PDF) and binary archives (ZIP) must download as attachments on /preview
		// rather than executing inline or dumping binary bytes as text/plain.
		pdfBytes := []byte("%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n")
		pdfRec := f.upload(engagement, cookie, nil, "internal", "proof.pdf", "application/pdf", pdfBytes)
		if pdfRec.Code != 201 {
			t.Fatalf("pdf upload => %d %s", pdfRec.Code, pdfRec.Body.String())
		}
		var pdfOut struct {
			Results []struct {
				ID string `json:"id"`
			} `json:"results"`
		}
		_ = json.Unmarshal(pdfRec.Body.Bytes(), &pdfOut)
		pdfPreview := f.do("GET", "/api/v1/evidence/"+pdfOut.Results[0].ID+"/preview", cookie, nil, nil)
		if pdfPreview.Code != 200 || pdfPreview.Header().Get("Content-Type") != "application/pdf" || !strings.HasPrefix(pdfPreview.Header().Get("Content-Disposition"), `attachment; filename="proof.pdf"`) {
			t.Fatalf("pdf preview must force attachment download, got %d headers=%v", pdfPreview.Code, pdfPreview.Header())
		}
		zipBytes := []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00}
		zipRec := f.upload(engagement, cookie, nil, "internal", "bundle.zip", "application/zip", zipBytes)
		if zipRec.Code != 201 {
			t.Fatalf("zip upload => %d %s", zipRec.Code, zipRec.Body.String())
		}
		var zipOut struct {
			Results []struct {
				ID string `json:"id"`
			} `json:"results"`
		}
		_ = json.Unmarshal(zipRec.Body.Bytes(), &zipOut)
		zipPreview := f.do("GET", "/api/v1/evidence/"+zipOut.Results[0].ID+"/preview", cookie, nil, nil)
		if zipPreview.Code != 200 || zipPreview.Header().Get("Content-Type") != "application/zip" || !strings.HasPrefix(zipPreview.Header().Get("Content-Disposition"), `attachment; filename="bundle.zip"`) {
			t.Fatalf("zip preview must force attachment download, got %d headers=%v", zipPreview.Code, zipPreview.Header())
		}
		pngRec := f.upload(engagement, cookie, nil, "internal", "screen.png", "image/png", pngBytes())
		if pngRec.Code != 201 {
			t.Fatalf("png upload => %d %s", pngRec.Code, pngRec.Body.String())
		}
		var pngOut struct {
			Results []struct {
				ID string `json:"id"`
			} `json:"results"`
		}
		_ = json.Unmarshal(pngRec.Body.Bytes(), &pngOut)
		pngPreview := f.do("GET", "/api/v1/evidence/"+pngOut.Results[0].ID+"/preview", cookie, nil, nil)
		if pngPreview.Code != 200 || pngPreview.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(pngPreview.Header().Get("Content-Disposition"), "inline;") {
			t.Fatalf("png preview must stay inline image/png, got %d headers=%v", pngPreview.Code, pngPreview.Header())
		}
		rec = f.do("GET", "/api/v1/evidence/"+f.id()+"/preview", cookie, nil, nil)
		if rec.Code != 404 || strings.TrimSpace(rec.Body.String()) != `{"error":"Evidence was not found"}` {
			t.Fatal(rec.Code, rec.Body.String())
		}
		var audits int
		_ = f.pool.QueryRow(context.Background(), `select count(*) from audit_events where target_id = $1 and action in ('evidence.downloaded','evidence.previewed','evidence.uploaded')`, evidenceID).Scan(&audits)
		if audits != 3 {
			t.Fatal("audits", audits)
		}
	})

	t.Run("upload body limits", func(t *testing.T) {
		f.env["MAX_UPLOAD_REQUEST_BYTES"] = "1024"
		defer delete(f.env, "MAX_UPLOAD_REQUEST_BYTES")
		body, contentType := multipartBody("internal", "a.txt", "text/plain", make([]byte, 4096))
		// streamed without content-length
		req := httptest.NewRequest("POST", "/api/v1/engagements/"+engagement+"/evidence", io.MultiReader(bytes.NewReader(body)))
		req.ContentLength = -1
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != 413 {
			t.Fatal("streamed", rec.Code, rec.Body.String())
		}
		// declared content-length over the cap: body never read
		small, smallType := multipartBody("internal", "a.txt", "text/plain", []byte("tiny"))
		tracker := &readTracker{r: bytes.NewReader(small)}
		req = httptest.NewRequest("POST", "/api/v1/engagements/"+engagement+"/evidence", tracker)
		req.Header.Set("Content-Type", smallType)
		req.Header.Set("Content-Length", "999999")
		req.Header.Set("Cookie", cookie)
		rec = httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != 413 || tracker.read {
			t.Fatal("declared", rec.Code, tracker.read)
		}
		// exactly at the aggregate cap
		exact, exactType := multipartBody("internal", "exact.txt", "text/plain", []byte("exact body "+f.id()))
		f.env["MAX_UPLOAD_REQUEST_BYTES"] = strconv.Itoa(len(exact))
		req = httptest.NewRequest("POST", "/api/v1/engagements/"+engagement+"/evidence", io.MultiReader(bytes.NewReader(exact)))
		req.ContentLength = -1
		req.Header.Set("Content-Type", exactType)
		req.Header.Set("Cookie", cookie)
		rec = httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != 201 {
			t.Fatal("exact", rec.Code, rec.Body.String())
		}
	})
}

type readTracker struct {
	r    io.Reader
	read bool
}

func (t *readTracker) Read(p []byte) (int, error) { t.read = true; return t.r.Read(p) }

func multipartBody(classification, filename, mediaType string, content []byte) ([]byte, string) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if classification != "" {
		_ = w.WriteField("classification", classification)
	}
	h := make(map[string][]string)
	h["Content-Disposition"] = []string{`form-data; name="files"; filename="` + filename + `"`}
	h["Content-Type"] = []string{mediaType}
	part, _ := w.CreatePart(h)
	_, _ = part.Write(content)
	_ = w.Close()
	return buf.Bytes(), w.FormDataContentType()
}

func (f *fixture) upload(engagement, cookie string, headers map[string]string, classification, filename, mediaType string, content []byte) *httptest.ResponseRecorder {
	body, contentType := multipartBody(classification, filename, mediaType, content)
	req := httptest.NewRequest("POST", "/api/v1/engagements/"+engagement+"/evidence", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

// ---- evidence.integration.test.ts -------------------------------------------

func pngBytes() []byte {
	b, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	return b
}

func TestEvidenceLifecycle(t *testing.T) {
	f := newFixture(t)
	orgA, orgB := f.org("Evidence Tenant"), f.org("Other Evidence Tenant")
	actorID, namedID, outsiderID := f.user("Evidence Author"), f.user("Named Viewer"), f.user("Other Tenant")
	clientA, clientB := f.client(orgA), f.client(orgA)
	engagementA, engagementB := f.engagement(orgA, clientA), f.engagement(orgA, clientB)
	assetA := f.id()
	f.exec(`insert into assets (id, organisation_id, engagement_id, name, type, identifier) values ($1,$2,$3,'Portal','application','portal.evidence.test')`, assetA, orgA, engagementA)
	contact := f.id()
	f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email, contact_type) values ($1,$2,$3,$4,'Named Viewer',$5,'security')`, contact, orgA, clientA, namedID, namedID+"@test.invalid")
	f.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id) values ($1,$2,$3)`, orgA, engagementA, contact)
	actor := EvidenceActor{OrganisationID: orgA, UserID: actorID, CanViewRestricted: true}
	ctx := context.Background()
	var sourceID string

	t.Run("validates, hashes, classifies, restricts, retains, links, and detects duplicates", func(t *testing.T) {
		retention := mustTime("2030-01-02T00:00:00Z")
		src, err := f.ev.UploadBytes(ctx, actor, UploadInput{EngagementID: engagementA, Filename: "portal.capture.final.png", MediaType: "image/png",
			Bytes: pngBytes(), Classification: "restricted", RestrictionReason: "Contains authentication tokens", RestrictedUserIDs: []string{namedID},
			RetentionUntil: &retention, AssetIDs: []string{assetA}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sourceID = src.ID
		r := src.restrictionSet()
		if src.MediaType != "image/png" || src.Classification != "restricted" || src.Version != 1 || !src.RetentionUntil.Equal(retention) ||
			r.Reason != "Contains authentication tokens" || len(r.UserIDs) != 1 || r.UserIDs[0] != namedID || len(src.SHA256) != 64 {
			t.Fatal(src)
		}
		provider, _ := f.ev.provider()
		if ok, _ := provider.Exists(ctx, src.StorageKey); !ok {
			t.Fatal("stored object missing")
		}
		if err := f.ev.AuditDownload(ctx, actor, src, "evidence.downloaded"); err != nil {
			t.Fatal(err)
		}
		var n int
		_ = f.pool.QueryRow(ctx, `select count(*) from asset_evidence where evidence_id = $1`, src.ID).Scan(&n)
		if n != 1 {
			t.Fatal("asset link", n)
		}
		_ = f.pool.QueryRow(ctx, `select count(*) from background_jobs where idempotency_key = $1`, "evidence.scan:"+src.ID).Scan(&n)
		if n != 1 {
			t.Fatal("scan job", n)
		}
		_, err = f.ev.UploadBytes(ctx, actor, UploadInput{EngagementID: engagementA, Filename: "copy.png", MediaType: "image/png", Bytes: pngBytes(), Classification: "internal"}, nil)
		var dup *DuplicateError
		if !errors.As(err, &dup) || dup.EvidenceID != src.ID {
			t.Fatal(err)
		}
		_, err = f.ev.UploadBytes(ctx, actor, UploadInput{EngagementID: engagementB, Filename: "wrong-signature.png", MediaType: "image/png", Bytes: []byte("not png"), Classification: "internal"}, nil)
		wantErr(t, err, "does not match")
	})

	t.Run("enforces tenant, engagement, and named-user restrictions", func(t *testing.T) {
		portal := must(tenant(f, orgA, func(ctx context.Context) (EvidenceActor, error) {
			return f.ev.ScopedActor(ctx, orgA, namedID, []authz.Role{authz.ClientUser})
		}))
		if len(portal.ClientIDs) != 1 || portal.ClientIDs[0] != clientA || len(portal.EngagementIDs) != 1 || portal.EngagementIDs[0] != engagementA || portal.CanViewRestricted {
			t.Fatal(portal)
		}
		get := func(a EvidenceActor) error {
			_, err := tenant(f, a.OrganisationID, func(ctx context.Context) (Evidence, error) { return f.ev.GetForAccess(ctx, a, sourceID) })
			return err
		}
		if !IsEvidenceScopeError(get(EvidenceActor{OrganisationID: orgA, UserID: actorID})) {
			t.Fatal("restricted permission required")
		}
		if !IsEvidenceScopeError(get(EvidenceActor{OrganisationID: orgA, UserID: f.id(), CanViewRestricted: true})) {
			t.Fatal("named users")
		}
		if !IsEvidenceScopeError(get(EvidenceActor{OrganisationID: orgB, UserID: outsiderID, CanViewRestricted: true})) {
			t.Fatal("tenant")
		}
		if err := get(EvidenceActor{OrganisationID: orgA, UserID: namedID, CanViewRestricted: true}); err != nil {
			t.Fatal(err)
		}
		wantErr(t, get(EvidenceActor{OrganisationID: orgA, UserID: namedID, CanViewRestricted: true, ClientIDs: []string{clientB}}), "another client")
		wantErr(t, get(EvidenceActor{OrganisationID: orgA, UserID: namedID, CanViewRestricted: true, ClientIDs: []string{clientA}, EngagementIDs: []string{engagementB}}), "another engagement")
		wantErr(t, get(EvidenceActor{OrganisationID: orgA, UserID: namedID, CanViewRestricted: true, ClientIDs: []string{clientA}, EngagementIDs: []string{engagementA}}), "not client visible")
		_, err := f.ev.UploadBytes(ctx, EvidenceActor{OrganisationID: orgB, UserID: outsiderID}, UploadInput{EngagementID: engagementA, Filename: "cross-client.png",
			MediaType: "image/png", Bytes: pngBytes(), Classification: "internal"}, nil)
		if !IsEvidenceScopeError(err) {
			t.Fatal(err)
		}
		crop := 1.0
		zero := 0.0
		_, err = f.ev.CreateAnnotation(ctx, actor, sourceID, engagementB, []AnnotationOperation{{Type: "crop", Left: &zero, Top: &zero, Width: &crop, Height: &crop}})
		wantErr(t, err, "another engagement")
	})

	t.Run("preserves the source while creating annotated evidence versions", func(t *testing.T) {
		before := must(tenant(f, orgA, func(ctx context.Context) (Evidence, error) { return f.ev.GetForAccess(ctx, actor, sourceID) }))
		one, zero := 1.0, 0.0
		derived, err := f.ev.CreateAnnotation(ctx, actor, sourceID, "", []AnnotationOperation{{Type: "highlight", Left: &zero, Top: &zero, Width: &one, Height: &one, Colour: strp("#ffff00")}})
		if err != nil {
			t.Fatal(err)
		}
		after := must(tenant(f, orgA, func(ctx context.Context) (Evidence, error) { return f.ev.GetForAccess(ctx, actor, sourceID) }))
		if after.SHA256 != before.SHA256 || derived.ParentID == nil || *derived.ParentID != sourceID || derived.Version != 2 || derived.MediaType != "image/png" {
			t.Fatal(derived)
		}
		if derived.OriginalFilename != "portal.capture.final-annotated.png" {
			t.Fatal(derived.OriginalFilename)
		}
		provider, _ := f.ev.provider()
		for _, key := range []string{before.StorageKey, derived.StorageKey} {
			if ok, _ := provider.Exists(ctx, key); !ok {
				t.Fatal("missing", key)
			}
		}
		var source string
		if err := f.pool.QueryRow(ctx, `select source_evidence_id from evidence_annotations where output_evidence_id = $1`, derived.ID).Scan(&source); err != nil || source != sourceID {
			t.Fatal(source, err)
		}
	})

	t.Run("withholds evidence awaiting a configured scan but not when no scanner exists", func(t *testing.T) {
		unscanned, err := f.ev.UploadBytes(ctx, actor, UploadInput{EngagementID: engagementA, Filename: "no-scanner.txt", MediaType: "text/plain",
			Bytes: []byte("no scanner " + f.id()), Classification: "internal"}, nil)
		if err != nil || unscanned.MalwareScanStatus != "unavailable" {
			t.Fatal(unscanned.MalwareScanStatus, err)
		}
		if _, err := tenant(f, orgA, func(ctx context.Context) (Evidence, error) { return f.ev.GetForAccess(ctx, actor, unscanned.ID) }); err != nil {
			t.Fatal(err)
		}
		f.env["MALWARE_SCAN_URL"] = "https://scanner.test/scan"
		defer delete(f.env, "MALWARE_SCAN_URL")
		pending, err := f.ev.UploadBytes(ctx, actor, UploadInput{EngagementID: engagementA, Filename: "pending.txt", MediaType: "text/plain",
			Bytes: []byte("pending " + f.id()), Classification: "internal"}, nil)
		if err != nil || pending.MalwareScanStatus != "pending" {
			t.Fatal(pending.MalwareScanStatus, err)
		}
		_, err = tenant(f, orgA, func(ctx context.Context) (Evidence, error) { return f.ev.GetForAccess(ctx, actor, pending.ID) })
		wantErr(t, err, "awaiting a malware scan")
		var args db.Args
		cond := AccessConditionSQL(app.EvidenceViewer{UserID: f.id(), CanViewRestricted: true}, "ev", &args)
		rows, err := f.pool.Query(ctx, `select ev.id from evidence ev where ev.engagement_id = `+args.Add(engagementA)+` and `+cond, args.Values()...)
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{}
		for rows.Next() {
			var id string
			_ = rows.Scan(&id)
			listed[id] = true
		}
		rows.Close()
		if !listed[unscanned.ID] || listed[pending.ID] || listed[sourceID] {
			t.Fatal(listed)
		}
	})

	t.Run("quarantines infected evidence through the scan hook", func(t *testing.T) {
		f.env["MALWARE_SCAN_URL"] = "https://scanner.test/scan"
		defer delete(f.env, "MALWARE_SCAN_URL")
		f.ev.HTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-Content-Sha256") == "" {
				t.Error("missing sha header")
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{"clean":false,"engine":"fixture-av","signature":"EICAR-Test"}`))}, nil
		})}
		if err := f.ev.ScanJob(ctx, sourceID); err != nil {
			t.Fatal(err)
		}
		var status string
		var quarantined *time.Time
		_ = f.pool.QueryRow(ctx, `select malware_scan_status, quarantined_at from evidence where id = $1`, sourceID).Scan(&status, &quarantined)
		if status != "infected" || quarantined == nil {
			t.Fatal(status, quarantined)
		}
		_, err := tenant(f, orgA, func(ctx context.Context) (Evidence, error) { return f.ev.GetForAccess(ctx, actor, sourceID) })
		wantErr(t, err, "quarantined")
		var n int
		_ = f.pool.QueryRow(ctx, `select count(*) from audit_events where action = 'evidence.quarantined' and target_id = $1`, sourceID).Scan(&n)
		if n != 1 {
			t.Fatal("quarantine audit", n)
		}

		// Quarantined/infected evidence cannot be linked to a finding.
		linkFinding := f.id()
		f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, author_id)
values ($1,$2,$3,'INF-1','Quarantine link check','high',$4)`, linkFinding, orgA, engagementA, actorID)
		_, err = tenant(f, orgA, func(ctx context.Context) ([]IDRow, error) {
			return f.svc.LinkEvidence(ctx, Actor{OrganisationID: orgA, UserID: actorID}, linkFinding, []string{sourceID})
		})
		if !IsScopeError(err) {
			t.Fatalf("linking infected evidence = %v, want FindingScopeError", err)
		}

		// ListEngagement enforces named-user restrictions even for CanViewRestricted callers,
		// enforces classification <> 'restricted' without permission, and enforces client_visible for portal callers.
		namedInternal, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "named-only.txt", MediaType: "text/plain",
			Bytes: []byte("named-only " + f.id()), Classification: "internal", RestrictedUserIDs: []string{namedID},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		clientShared, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "client-shared.txt", MediaType: "text/plain",
			Bytes: []byte("client-shared " + f.id()), Classification: "client_visible",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hasID := func(rows []Evidence, id string) bool {
			for _, r := range rows {
				if r.ID == id {
					return true
				}
			}
			return false
		}
		otherAdmin := EvidenceActor{OrganisationID: orgA, UserID: f.id(), CanViewRestricted: true}
		adminList := must(tenant(f, orgA, func(ctx context.Context) ([]Evidence, error) {
			return f.ev.ListEngagement(ctx, otherAdmin, engagementA)
		}))
		if hasID(adminList, namedInternal.ID) || hasID(adminList, sourceID) || !hasID(adminList, clientShared.ID) {
			t.Fatalf("other admin saw named-only evidence or missed shared evidence: %v", adminList)
		}
		namedNoRestricted := EvidenceActor{OrganisationID: orgA, UserID: namedID, CanViewRestricted: false}
		namedList := must(tenant(f, orgA, func(ctx context.Context) ([]Evidence, error) {
			return f.ev.ListEngagement(ctx, namedNoRestricted, engagementA)
		}))
		if !hasID(namedList, namedInternal.ID) || hasID(namedList, sourceID) {
			t.Fatalf("named user without restricted permission got unexpected list: %v", namedList)
		}
		portalActor := EvidenceActor{OrganisationID: orgA, UserID: namedID, ClientIDs: []string{clientA}, EngagementIDs: []string{engagementA}}
		portalPendingList := must(tenant(f, orgA, func(ctx context.Context) ([]Evidence, error) {
			return f.ev.ListEngagement(ctx, portalActor, engagementA)
		}))
		if hasID(portalPendingList, clientShared.ID) || hasID(portalPendingList, namedInternal.ID) {
			t.Fatalf("portal actor list leaked pending or non-client-visible evidence: %v", portalPendingList)
		}
		f.exec(`update evidence set malware_scan_status = 'clean' where id = $1`, clientShared.ID)
		portalList := must(tenant(f, orgA, func(ctx context.Context) ([]Evidence, error) {
			return f.ev.ListEngagement(ctx, portalActor, engagementA)
		}))
		if hasID(portalList, namedInternal.ID) || !hasID(portalList, clientShared.ID) {
			t.Fatalf("portal actor list leaked non-client-visible evidence or missed clean shared evidence: %v", portalList)
		}
	})
	t.Run("enforces replacement access control, prevents hidden duplicate oracles, and preserves manual quarantine on clean scans", func(t *testing.T) {
		restrictedSecret := []byte("restricted-secret-" + f.id())
		restrictedRow, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "restricted-secret.txt", MediaType: "text/plain",
			Bytes: restrictedSecret, Classification: "restricted",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		namedSecret := []byte("named-secret-" + f.id())
		namedRow, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "named-secret.txt", MediaType: "text/plain",
			Bytes: namedSecret, Classification: "internal", RestrictedUserIDs: []string{namedID},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}

		noRestrictedActor := EvidenceActor{OrganisationID: orgA, UserID: f.user("Unrestricted Viewer"), CanViewRestricted: false}
		otherAdminActor := EvidenceActor{OrganisationID: orgA, UserID: f.user("Other Admin"), CanViewRestricted: true}

		// Replacement must require full access to the target evidence row and matching engagement.
		if _, err := f.ev.UploadBytes(ctx, noRestrictedActor, UploadInput{
			EngagementID: engagementA, Filename: "hijack.txt", MediaType: "text/plain",
			Bytes: []byte("hijack " + f.id()), Classification: "internal", ReplaceEvidenceID: restrictedRow.ID,
		}, nil); !IsEvidenceScopeError(err) {
			t.Fatalf("unauthorised restricted replacement = %v, want EvidenceScopeError", err)
		}
		if _, err := f.ev.UploadBytes(ctx, otherAdminActor, UploadInput{
			EngagementID: engagementA, Filename: "hijack-named.txt", MediaType: "text/plain",
			Bytes: []byte("hijack named " + f.id()), Classification: "internal", ReplaceEvidenceID: namedRow.ID,
		}, nil); !IsEvidenceScopeError(err) {
			t.Fatalf("unauthorised named-user replacement = %v, want EvidenceScopeError", err)
		}
		if _, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "replace-infected.txt", MediaType: "text/plain",
			Bytes: []byte("replace infected " + f.id()), Classification: "internal", ReplaceEvidenceID: sourceID,
		}, nil); !IsEvidenceScopeError(err) {
			t.Fatalf("replacing quarantined/infected evidence = %v, want EvidenceScopeError", err)
		}
		if _, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementB, Filename: "cross-eng.txt", MediaType: "text/plain",
			Bytes: []byte("cross eng " + f.id()), Classification: "internal", ReplaceEvidenceID: restrictedRow.ID,
		}, nil); !IsEvidenceScopeError(err) {
			t.Fatalf("cross-engagement replacement = %v, want EvidenceScopeError", err)
		}

		// Portal actors cannot upload non-client-visible classifications.
		portalActor := EvidenceActor{OrganisationID: orgA, UserID: namedID, ClientIDs: []string{clientA}, EngagementIDs: []string{engagementA}}
		if _, err := f.ev.UploadBytes(ctx, portalActor, UploadInput{
			EngagementID: engagementA, Filename: "portal-internal.txt", MediaType: "text/plain",
			Bytes: []byte("portal internal " + f.id()), Classification: "internal",
		}, nil); !IsEvidenceScopeError(err) {
			t.Fatalf("portal internal upload = %v, want EvidenceScopeError", err)
		}

		// Uploading identical bytes to hidden restricted or named-user evidence must not leak its UUID via DuplicateError.
		if _, err := f.ev.UploadBytes(ctx, noRestrictedActor, UploadInput{
			EngagementID: engagementA, Filename: "probe-restricted.txt", MediaType: "text/plain",
			Bytes: restrictedSecret, Classification: "internal",
		}, nil); err != nil {
			t.Fatalf("duplicate check leaked hidden restricted evidence: %v", err)
		}
		if _, err := f.ev.UploadBytes(ctx, otherAdminActor, UploadInput{
			EngagementID: engagementA, Filename: "probe-named.txt", MediaType: "text/plain",
			Bytes: namedSecret, Classification: "internal",
		}, nil); err != nil {
			t.Fatalf("duplicate check leaked hidden named-user evidence: %v", err)
		}

		// Async clean malware scan must preserve an existing manual quarantine timestamp.
		f.env["MALWARE_SCAN_URL"] = "https://scanner.test/scan"
		defer delete(f.env, "MALWARE_SCAN_URL")
		manualQ, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "manual-quarantine.txt", MediaType: "text/plain",
			Bytes: []byte("manual quarantine " + f.id()), Classification: "internal",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`update evidence set quarantined_at = now() - interval '5 minutes' where id = $1`, manualQ.ID)
		f.ev.HTTPClient = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"clean":true,"engine":"clamav"}`)), Header: http.Header{}}, nil
		})}
		if err := f.ev.ScanJobForOrg(ctx, orgA, manualQ.ID); err != nil {
			t.Fatal(err)
		}
		var stillQuarantined bool
		if err := f.pool.QueryRow(ctx, `select quarantined_at is not null from evidence where id = $1`, manualQ.ID).Scan(&stillQuarantined); err != nil || !stillQuarantined {
			t.Fatalf("clean scan cleared manual quarantine: stillQuarantined=%v err=%v", stillQuarantined, err)
		}

		// Nonsense 200 responses without a boolean clean field must fail/retry and keep evidence pending (never quarantine as infected).
		for _, body := range []string{`{}`, `{"ok":true}`, `{"clean":null}`} {
			pendingEv, err := f.ev.UploadBytes(ctx, actor, UploadInput{
				EngagementID: engagementA, Filename: "pending-" + f.id()[:8] + ".txt", MediaType: "text/plain",
				Bytes: []byte("pending body " + body + f.id()), Classification: "internal",
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			f.ev.HTTPClient = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
			})}
			if err := f.ev.ScanJobForOrg(ctx, orgA, pendingEv.ID); err == nil {
				t.Fatalf("expected error for malformed scanner body %s, got nil", body)
			}
			var scanStatus string
			var qAt *time.Time
			if err := f.pool.QueryRow(ctx, `select malware_scan_status, quarantined_at from evidence where id = $1`, pendingEv.ID).Scan(&scanStatus, &qAt); err != nil {
				t.Fatal(err)
			}
			if scanStatus != "pending" || qAt != nil {
				t.Fatalf("malformed scanner body %s mutated evidence to status=%q quarantined=%v", body, scanStatus, qAt)
			}
		}

		// HTTP upload enforces restrictionReason length bound (max 500 chars).
		f.member(orgA, actorID, "organisation_owner")
		cookie := f.session(actorID)
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("classification", "internal")
		_ = mw.WriteField("restrictionReason", strings.Repeat("x", 501))
		h := make(map[string][]string)
		h["Content-Disposition"] = []string{`form-data; name="files"; filename="reason.txt"`}
		h["Content-Type"] = []string{"text/plain"}
		part, _ := mw.CreatePart(h)
		_, _ = part.Write([]byte("reason check"))
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/api/v1/engagements/"+engagementA+"/evidence", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Restriction reason must be at most 500 characters") {
			t.Fatalf("overlong restrictionReason = %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("serialises concurrent evidence replacements and maps duplicate template keys cleanly", func(t *testing.T) {
		root, err := f.ev.UploadBytes(ctx, actor, UploadInput{
			EngagementID: engagementA, Filename: "chain-root.txt", MediaType: "text/plain",
			Bytes: []byte("chain root " + f.id()), Classification: "internal",
		}, nil)
		if err != nil || root.Version != 1 {
			t.Fatalf("root upload = (%+v, %v)", root, err)
		}
		const workers = 4
		versions := make([]int, workers)
		errs := make([]error, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				ev, err := f.ev.UploadBytes(ctx, actor, UploadInput{
					EngagementID: engagementA, Filename: "chain-next.txt", MediaType: "text/plain",
					Bytes:             []byte("chain next " + strconv.Itoa(idx) + " " + f.id()),
					Classification:    "internal",
					ReplaceEvidenceID: root.ID,
				}, nil)
				versions[idx] = ev.Version
				errs[idx] = err
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("replacement %d failed: %v", i, err)
			}
		}
		slices.Sort(versions)
		if !slices.Equal(versions, []int{2, 3, 4, 5}) {
			t.Fatalf("replacement versions = %v, want [2 3 4 5]", versions)
		}

		// Concurrent CreateTemplate with identical stableKey must yield 1 success
		// and domain errors (never raw SQLSTATE unique violations) for the rest.
		key := "concurrent-key-" + f.id()[:8]
		title, summary, tech, sev, rem := "Concurrent Template", "Summary", "Detail", "medium", "Fix"
		tplErrs := make([]error, workers)
		tplStart := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-tplStart
				_, err := tenant(f, orgA, func(ctx context.Context) (Template, error) {
					return f.svc.CreateTemplate(ctx, Actor{OrganisationID: orgA, UserID: actor.UserID}, TemplateInput{
						StableKey: &key, Title: &title, Summary: &summary,
						TechnicalDescription: &tech, Severity: &sev, Remediation: &rem,
					})
				})
				tplErrs[idx] = err
			}(i)
		}
		close(tplStart)
		wg.Wait()
		var okCount, dupCount int
		for _, err := range tplErrs {
			if err == nil {
				okCount++
				continue
			}
			if strings.Contains(err.Error(), "A template with this stable key already exists") {
				dupCount++
				continue
			}
			t.Fatalf("unexpected concurrent CreateTemplate error: %v", err)
		}
		if okCount != 1 || dupCount != workers-1 {
			t.Fatalf("concurrent CreateTemplate: ok=%d dup=%d", okCount, dupCount)
		}

		// SearchTemplates must escape LIKE wildcards (% and _) literally.
		litKey := "literal-pct-" + f.id()[:8]
		litTitle, litSummary := "100% literal_match template", "Literal match summary"
		_ = must(tenant(f, orgA, func(ctx context.Context) (Template, error) {
			return f.svc.CreateTemplate(ctx, Actor{OrganisationID: orgA, UserID: actor.UserID}, TemplateInput{
				StableKey: &litKey, Title: &litTitle, Summary: &litSummary,
				TechnicalDescription: &tech, Severity: &sev, Remediation: &rem,
			})
		}))
		plainKey := "plain-alpha-" + f.id()[:8]
		plainTitle, plainSummary := "Alpha beta gamma", "No special chars"
		_ = must(tenant(f, orgA, func(ctx context.Context) (Template, error) {
			return f.svc.CreateTemplate(ctx, Actor{OrganisationID: orgA, UserID: actor.UserID}, TemplateInput{
				StableKey: &plainKey, Title: &plainTitle, Summary: &plainSummary,
				TechnicalDescription: &tech, Severity: &sev, Remediation: &rem,
			})
		}))
		pctMatches := must(tenant(f, orgA, func(ctx context.Context) ([]Template, error) {
			return f.svc.SearchTemplates(ctx, orgA, "100%", false, 1)
		}))
		if len(pctMatches) != 1 || pctMatches[0].StableKey != litKey {
			t.Fatalf("SearchTemplates('100%%') = %v, want only %s", pctMatches, litKey)
		}
		underMatches := must(tenant(f, orgA, func(ctx context.Context) ([]Template, error) {
			return f.svc.SearchTemplates(ctx, orgA, "literal_match", false, 1)
		}))
		if len(underMatches) != 1 || underMatches[0].StableKey != litKey {
			t.Fatalf("SearchTemplates('literal_match') = %v, want only %s", underMatches, litKey)
		}
		noWild := must(tenant(f, orgA, func(ctx context.Context) ([]Template, error) {
			return f.svc.SearchTemplates(ctx, orgA, "%%%", false, 1)
		}))
		if len(noWild) != 0 {
			t.Fatalf("SearchTemplates('%%%%%%') matched %d rows, want 0", len(noWild))
		}
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type putHookStorage struct {
	storage.Provider
	onPut func(key string)
}

func (s putHookStorage) Put(ctx context.Context, in storage.PutInput) (storage.StoredObject, error) {
	stored, err := s.Provider.Put(ctx, in)
	if err == nil && s.onPut != nil {
		s.onPut(stored.Key)
	}
	return stored, err
}

func TestPortalUploadRechecksGrantAndValidatesUUID(t *testing.T) {
	f := newFixture(t)
	org := f.org("Portal Upload Guard")
	clientID := f.client(org)
	engID := f.engagement(org, clientID)
	clientUser := f.user("Portal Uploader")
	f.member(org, clientUser, "client_user")
	contactID := f.id()
	f.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email)
values ($1, $2, $3, $4, 'Portal Uploader', $5)`, contactID, org, clientID, clientUser, clientUser+"@test.invalid")
	grantID := f.id()
	f.exec(`insert into engagement_contacts (id, organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, $4, 'standard')`, grantID, org, engID, contactID)

	portalActor := EvidenceActor{
		OrganisationID: org,
		UserID:         clientUser,
		ClientIDs:      []string{clientID},
		EngagementIDs:  []string{engID},
	}

	// Non-UUID engagement ID must return EvidenceScopeError rather than SQLSTATE 22P02.
	_, err := f.ev.UploadBytes(context.Background(), portalActor, UploadInput{
		EngagementID:   "not-a-uuid",
		Filename:       "proof.txt",
		MediaType:      "text/plain",
		Bytes:          []byte("portal evidence"),
		Classification: "client_visible",
	}, nil)
	if !IsEvidenceScopeError(err) || httpx.IsDatabaseError(err) {
		t.Fatalf("non-UUID portal upload = %v, want EvidenceScopeError without SQLSTATE", err)
	}

	// Downgrading the portal grant to read_only while bytes are being uploaded must
	// abort the DB commit and clean up the stored object.
	baseStore := LocalStorage{Root: f.env["LOCAL_STORAGE_ROOT"]}
	var storedKey string
	f.ev.Storage = putHookStorage{
		Provider: baseStore,
		onPut: func(key string) {
			storedKey = key
			f.exec(`update engagement_contacts set access_level = 'read_only' where id = $1`, grantID)
		},
	}
	_, err = f.ev.UploadBytes(context.Background(), portalActor, UploadInput{
		EngagementID:   engID,
		Filename:       "mid-upload.txt",
		MediaType:      "text/plain",
		Bytes:          []byte("downgraded mid upload"),
		Classification: "client_visible",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "portal resource was not found") {
		t.Fatalf("mid-upload downgraded portal upload = %v, want PortalNotFoundError", err)
	}
	if storedKey == "" {
		t.Fatal("expected storage.Put hook to run")
	}
	exists, err := baseStore.Exists(context.Background(), storedKey)
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatalf("stored object %s was not cleaned up after aborted portal upload", storedKey)
	}
	var count int
	if err := f.pool.QueryRow(context.Background(), `select count(*) from evidence where organisation_id = $1`, org).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("evidence row committed after portal grant downgrade: count=%d", count)
	}
}

func TestSupersededTemplateReviewGuard(t *testing.T) {
	f := newFixture(t)
	org := f.org("Template Review Guard Tenant")
	authorID, reviewerID := f.user("Template Author"), f.user("Template Reviewer")
	author := Actor{OrganisationID: org, UserID: authorID}
	reviewer := Actor{OrganisationID: org, UserID: reviewerID}

	v1 := must(tenant(f, org, func(ctx context.Context) (Template, error) {
		return f.svc.CreateTemplate(ctx, author, TemplateInput{
			StableKey:            strp("superseded-review-guard"),
			Title:                strp("Superseded review guard"),
			Summary:              strp("Initial draft summary."),
			TechnicalDescription: strp("Initial technical description."),
			Severity:             strp("medium"),
			Remediation:          strp("Initial remediation advice."),
		})
	}))
	if v1.Version != 1 || v1.ReviewStatus != "draft" || v1.SupersededAt != nil {
		t.Fatalf("unexpected v1 template: %+v", v1)
	}

	v2 := must(tenant(f, org, func(ctx context.Context) (Template, error) {
		return f.svc.ReviseTemplate(ctx, author, v1.ID, TemplateInput{
			Summary: strp("Revised summary for review."),
		})
	}))
	if v2.Version != 2 || v2.ReviewStatus != "draft" || v2.SupersededAt != nil {
		t.Fatalf("unexpected v2 template: %+v", v2)
	}

	var v1Superseded *time.Time
	if err := f.pool.QueryRow(context.Background(), `select superseded_at from finding_templates where id = $1`, v1.ID).Scan(&v1Superseded); err != nil || v1Superseded == nil {
		t.Fatalf("v1 should be marked superseded after revise: superseded_at=%v err=%v", v1Superseded, err)
	}

	_, err := tenant(f, org, func(ctx context.Context) (*Template, error) {
		return f.svc.TransitionTemplateReview(ctx, reviewer, v1.ID, "in_review", nil)
	})
	wantErr(t, err, "Superseded template versions cannot be reviewed")

	var v1Status string
	var v1Audits int
	if err := f.pool.QueryRow(context.Background(), `select review_status from finding_templates where id = $1`, v1.ID).Scan(&v1Status); err != nil || v1Status != "draft" {
		t.Fatalf("v1 review_status = %q (err=%v), want draft", v1Status, err)
	}
	if err := f.pool.QueryRow(context.Background(), `select count(*) from audit_events where action = 'finding_template.review_transition' and target_id = $1`, v1.ID).Scan(&v1Audits); err != nil || v1Audits != 0 {
		t.Fatalf("v1 review_transition audits = %d (err=%v), want 0", v1Audits, err)
	}

	inReview := must(tenant(f, org, func(ctx context.Context) (*Template, error) {
		return f.svc.TransitionTemplateReview(ctx, reviewer, v2.ID, "in_review", nil)
	}))
	if inReview == nil || inReview.ReviewStatus != "in_review" || inReview.Version != 2 {
		t.Fatalf("v2 in_review transition = %+v", inReview)
	}

	approved := must(tenant(f, org, func(ctx context.Context) (*Template, error) {
		return f.svc.TransitionTemplateReview(ctx, reviewer, v2.ID, "approved", nil)
	}))
	if approved == nil || approved.ReviewStatus != "approved" || approved.Version != 2 {
		t.Fatalf("v2 approved transition = %+v", approved)
	}

	// Concurrent revise/review race: when another transaction supersedes a template
	// before TransitionTemplateReview updates it, the WHERE superseded_at is null
	// predicate prevents mutating review_status and returns nil without auditing.
	raceV1 := must(tenant(f, org, func(ctx context.Context) (Template, error) {
		return f.svc.CreateTemplate(ctx, author, TemplateInput{
			StableKey:            strp("superseded-review-race"),
			Title:                strp("Superseded review race"),
			Summary:              strp("Draft racing with revise."),
			TechnicalDescription: strp("Technical detail."),
			Severity:             strp("low"),
			Remediation:          strp("Remediation detail."),
		})
	}))

	ctx := context.Background()
	lock, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(ctx) }()
	if _, err := lock.Exec(ctx, `update finding_templates set superseded_at = now() where id = $1`, raceV1.ID); err != nil {
		t.Fatal(err)
	}

	type reviewRes struct {
		tpl *Template
		err error
	}
	done := make(chan reviewRes, 1)
	go func() {
		tpl, err := tenant(f, org, func(ctx context.Context) (*Template, error) {
			return f.svc.TransitionTemplateReview(ctx, reviewer, raceV1.ID, "in_review", nil)
		})
		done <- reviewRes{tpl: tpl, err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	locked := false
	for time.Now().Before(deadline) {
		var n int
		_ = f.pool.QueryRow(ctx, `select count(*) from pg_stat_activity where datname = current_database()
and wait_event_type = 'Lock' and query ilike '%update finding_templates%'`).Scan(&n)
		if n > 0 {
			locked = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !locked {
		t.Fatal("TransitionTemplateReview did not block on the superseded template row lock")
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	res := <-done
	if res.err != nil || res.tpl != nil {
		t.Fatalf("concurrent review after supersede = (%+v, %v), want (nil, nil)", res.tpl, res.err)
	}
	var raceStatus string
	var raceAudits int
	if err := f.pool.QueryRow(ctx, `select review_status from finding_templates where id = $1`, raceV1.ID).Scan(&raceStatus); err != nil || raceStatus != "draft" {
		t.Fatalf("raceV1 review_status = %q (err=%v), want draft", raceStatus, err)
	}
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events where action = 'finding_template.review_transition' and target_id = $1`, raceV1.ID).Scan(&raceAudits); err != nil || raceAudits != 0 {
		t.Fatalf("raceV1 review_transition audits = %d (err=%v), want 0", raceAudits, err)
	}
}
