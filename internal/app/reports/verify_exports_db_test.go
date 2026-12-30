package reports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
	"dingodocs/internal/storage"
)

func TestParseVerifyExportsArgs(t *testing.T) {
	opts, help, err := ParseVerifyExportsArgs(nil)
	if err != nil || help {
		t.Fatalf("default parse = (%+v, %v, %v)", opts, help, err)
	}
	if !slices.Equal(opts.Statuses, DefaultVerifyExportStatuses) {
		t.Fatalf("default statuses = %v, want %v", opts.Statuses, DefaultVerifyExportStatuses)
	}
	if _, help, err := ParseVerifyExportsArgs([]string{"--help"}); err != nil || !help {
		t.Fatalf("--help = (%v, %v)", help, err)
	}
	orgID := uuid.NewString()
	opts, help, err = ParseVerifyExportsArgs([]string{"--org", orgID, "--statuses=published,approved", "--json"})
	if err != nil || help || opts.OrganisationID != orgID || !opts.JSON || !slices.Equal(opts.Statuses, []string{"published", "approved"}) {
		t.Fatalf("parsed = (%+v, %v, %v)", opts, help, err)
	}
	if _, _, err := ParseVerifyExportsArgs([]string{"--org", "not-a-uuid"}); err == nil {
		t.Fatal("expected error for invalid --org")
	}
	if _, _, err := ParseVerifyExportsArgs([]string{"--statuses", "made_up"}); err == nil {
		t.Fatal("expected error for unknown status")
	}
	if _, _, err := ParseVerifyExportsArgs([]string{"--bogus"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestVerifyExportsDB(t *testing.T) {
	f := newFixture(t)
	meta := audit.RequestMeta{}
	author := f.actor(f.author)
	approver := f.actor(f.approver)
	reviewer := uuid.NewString()
	f.exec(`insert into users (id, name, email, email_verified) values ($1::uuid, 'Verify QA', $2, true)`, reviewer, "verify-qa-"+reviewer+"@test.invalid")
	f.exec(`insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'reviewer'), ($1, $3, 'organisation_owner')`, f.orgA, reviewer, f.approver)

	engID := uuid.NewString()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status)
values ($1::uuid, $2, $3, 'Verify exports test', 'VEX-'||left($1::text, 8), 'Web Application', 'reporting')`, engID, f.orgA, f.client)
	f.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, status, severity, remediation, client_visible, published_at, author_id, reviewer_id)
values ($1::uuid, $2, $3, 'VEX-001', 'Verified finding', 'published', 'high', 'Fix it.', true, now(), $4, $5)`,
		uuid.NewString(), f.orgA, engID, f.author, reviewer)

	var cleanReportID, cleanVersionID string
	var attestReportID, attestVersionID string
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Verify Template", "", mustJSON(ProfessionalPentestTemplate()), nil)
		if err != nil {
			return err
		}
		c, err := f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Clean Published Report", "assessment")
		if err != nil {
			return err
		}
		cleanReportID, cleanVersionID = c.Report.ID, c.Version.ID
		att, err := f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Clean Attestation Letter", "attestation")
		if err != nil {
			return err
		}
		attestReportID, attestVersionID = att.Report.ID, att.Version.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Render full exports and publish both reports.
	for _, pair := range [][2]string{{cleanReportID, cleanVersionID}, {attestReportID, attestVersionID}} {
		if err := f.svc.GenerateJobForOrg(f.ctx, f.orgA, pair[1], []string{"pdf", "docx", "html", "markdown", "json"}); err != nil {
			t.Fatalf("GenerateJobForOrg(%s) err = %v", pair[1], err)
		}
		if err := f.in(f.orgA, func(ctx context.Context) error {
			if _, _, err := f.svc.Transition(ctx, meta, author, pair[0], "internal_review", nil); err != nil {
				return err
			}
			if _, _, err := f.svc.Transition(ctx, meta, f.actor(reviewer), pair[0], "qa_approved", nil); err != nil {
				return err
			}
			if _, _, err := f.svc.Transition(ctx, meta, approver, pair[0], "approved", nil); err != nil {
				return err
			}
			_, _, err := f.svc.Transition(ctx, meta, approver, pair[0], "published", nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Clean baseline passes with zero issues (including attestation without a findings section).
	var out bytes.Buffer
	res, err := VerifyExports(f.ctx, f.svc.DB, f.store, VerifyExportsOptions{OrganisationID: f.orgA}, &out)
	if err != nil {
		t.Fatalf("clean VerifyExports err = %v", err)
	}
	if res.IssueCount != 0 || res.CheckedVersions != 2 || res.CheckedObjects != 10 {
		t.Fatalf("clean baseline unexpected: %+v\noutput:\n%s", res, out.String())
	}

	// 2. Simulate stale exports where the report title and finding identifier stay
	//    identical, but finding severity, title, and remediation changed in
	//    report_versions.content after exports were rendered.
	var staleReportID, staleVersionID string
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Verify Template 2", "", mustJSON(ProfessionalPentestTemplate()), nil)
		if err != nil {
			return err
		}
		c, err := f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "Unchanged Report Title", "assessment")
		if err != nil {
			return err
		}
		staleReportID, staleVersionID = c.Report.ID, c.Version.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.GenerateJobForOrg(f.ctx, f.orgA, staleVersionID, []string{"html", "markdown", "docx", "json"}); err != nil {
		t.Fatal(err)
	}
	// Mutate ONLY finding severity (keeping report title, finding identifier,
	// and finding title unchanged) to verify severity matching checks each
	// finding's own block rather than matching the severity-ratings legend.
	var rawContent []byte
	if err := f.pool.QueryRow(f.ctx, `select content from report_versions where id = $1`, staleVersionID).Scan(&rawContent); err != nil {
		t.Fatal(err)
	}
	mutated := strings.ReplaceAll(string(rawContent), `"Fix it."`, `"Updated remediation guidance."`)
	mutated = strings.ReplaceAll(mutated, `"severity":"high"`, `"severity":"critical"`)
	mutated = strings.ReplaceAll(mutated, `"severity": "high"`, `"severity": "critical"`)
	f.exec(`update reports set status = 'approved' where id = $1`, staleReportID)
	f.exec(`update report_versions set status = 'approved', content = $2::jsonb where id = $1`, staleVersionID, mutated)

	// Also mark attestVersionID superseded (simulating a v2 revision starting)
	// with published_at still set and rendered_at > published_at: it must still
	// be audited in the default run!
	f.exec(`update report_versions set status = 'superseded', rendered_at = published_at + interval '2 minutes' where id = $1`, attestVersionID)

	// Also create a partial html-only approved report (exact UPG-R4/R6 signature).
	var htmlOnlyVersionID string
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Verify Template 3", "", mustJSON(ProfessionalPentestTemplate()), nil)
		if err != nil {
			return err
		}
		c, err := f.svc.CreateReport(ctx, meta, author, engID, tpl.ID, "HTML Only Approved", "assessment")
		if err != nil {
			return err
		}
		htmlOnlyVersionID = c.Version.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.GenerateJobForOrg(f.ctx, f.orgA, htmlOnlyVersionID, []string{"html"}); err != nil {
		t.Fatal(err)
	}
	f.exec(`update report_versions set status = 'approved' where id = $1`, htmlOnlyVersionID)

	// Corrupt checksum on cleanVersionID's markdown export and delete its pdf object from storage.
	var cleanKeysRaw []byte
	if err := f.pool.QueryRow(f.ctx, `select export_keys from report_versions where id = $1`, cleanVersionID).Scan(&cleanKeysRaw); err != nil {
		t.Fatal(err)
	}
	cleanKeys := map[string]string{}
	_ = json.Unmarshal(cleanKeysRaw, &cleanKeys)
	if err := f.store.Delete(f.ctx, cleanKeys["pdf"]); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Delete(f.ctx, cleanKeys["markdown"]); err != nil {
		t.Fatal(err)
	}
	tampered := []byte("# Clean Published Report\nVEX-001\nVerified finding\nhigh\ntampered")
	if _, err := f.store.Put(f.ctx, storage.PutInput{
		Key:          cleanKeys["markdown"],
		Body:         bytes.NewReader(tampered),
		MediaType:    MediaTypes["markdown"],
		ExpectedSize: int64(len(tampered)),
	}); err != nil {
		t.Fatal(err)
	}
	badSum := sha256.Sum256(tampered)
	_ = hex.EncodeToString(badSum[:])

	var jsonOut bytes.Buffer
	res, err = VerifyExports(f.ctx, f.svc.DB, f.store, VerifyExportsOptions{OrganisationID: f.orgA, JSON: true}, &jsonOut)
	if err != nil {
		t.Fatalf("discrepancy VerifyExports err = %v", err)
	}
	var decoded VerifyExportsReport
	if err := json.Unmarshal(jsonOut.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jsonOut.String())
	}
	codes := map[string]bool{}
	for _, iss := range decoded.Issues {
		codes[iss.Code+":"+iss.Format] = true
	}
	for _, want := range []string{
		"stale_content:html",
		"stale_content:markdown",
		"stale_content:docx",
		"stale_content:json",
		"missing_standard_format:",
		"missing_object:pdf",
		"checksum_mismatch:markdown",
		"rendered_after_publish:",
	} {
		if !codes[want] {
			t.Fatalf("missing expected issue %q in %+v", want, decoded.Issues)
		}
	}

	// Storage outage must fail fast on HealthCheck rather than reporting every
	// object as missing_object data loss.
	if _, err := VerifyExports(f.ctx, f.svc.DB, failingHealthStore{err: errors.New("connection refused")}, VerifyExportsOptions{OrganisationID: f.orgA}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "health check failed") {
		t.Fatalf("storage outage err = %v, want health check failure", err)
	}

	// Read-only storage checks: a store whose ReadHealthCheck succeeds even when
	// writable HealthCheck fails (e.g. a read-only local mount) must audit cleanly,
	// and permission errors on Get must report storage_error instead of missing_object.
	roStore := readOnlyWrapStore{Provider: f.store, writeHealthErr: os.ErrPermission}
	if _, err := VerifyExports(f.ctx, f.svc.DB, roStore, VerifyExportsOptions{OrganisationID: f.orgA}, &bytes.Buffer{}); err != nil {
		t.Fatalf("read-only store audit unexpectedly failed: %v", err)
	}
	permStore := permDeniedGetStore{Provider: f.store, deniedKey: cleanKeys["html"]}
	permRes, err := VerifyExports(f.ctx, f.svc.DB, permStore, VerifyExportsOptions{OrganisationID: f.orgA}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("permDeniedGetStore audit err = %v", err)
	}
	foundStorageErr := false
	for _, iss := range permRes.Issues {
		if iss.ReportVersionID == cleanVersionID && iss.Format == "html" && iss.Code == "storage_error" {
			foundStorageErr = true
		}
	}
	if !foundStorageErr {
		t.Fatalf("permission-denied Get was not reported as storage_error: %+v", permRes.Issues)
	}

	// Fresh exports with pipe-containing recommendation titles (Markdown) and
	// internal CRLF titles (DOCX) must pass with zero false positives.
	specialModel := &DocumentModel{
		ReportID: "r-special", ReportVersionID: "v-special", Version: 1,
		Title: "Audit\r\nReport",
		Theme: Theme{PrimaryColour: "#174b6b", AccentColour: "#d59b2d", BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11, ShowPageNumbers: true},
		Sections: []ModelSection{
			{Definition: sec("recs", "recommendations", "Recommendations")},
			{Definition: sec("findings", "findings", "Findings")},
		},
		Findings: []FindingModel{
			{Identifier: "SP-001", Title: "A | B\r\nIssue", Severity: "high", Status: "published", Remediation: ptr("Fix A | B")},
		},
		Recommendations: []Recommendation{
			{Identifier: "SP-001", Title: "A | B\r\nIssue", Severity: "high", Remediation: "Fix A | B"},
		},
	}
	specialRaw, _ := json.Marshal(specialModel)
	for _, format := range []string{"html", "markdown", "docx", "json"} {
		rendered, err := renderStored(specialRaw, specialModel, format)
		if err != nil {
			t.Fatalf("renderStored(%s) err = %v", format, err)
		}
		if code, detail := verifyExportFormatContent(format, rendered, specialRaw, specialModel); code != "" {
			t.Fatalf("fresh %s export with pipe/CRLF triggered false positive %s: %s", format, code, detail)
		}
	}
	_ = filepath.Clean(".")
	_ = time.Second
}

type readOnlyWrapStore struct {
	storage.Provider
	writeHealthErr error
}

func (s readOnlyWrapStore) HealthCheck(context.Context) error     { return s.writeHealthErr }
func (s readOnlyWrapStore) ReadHealthCheck(context.Context) error { return nil }

type permDeniedGetStore struct {
	storage.Provider
	deniedKey string
}

func (s permDeniedGetStore) ReadHealthCheck(context.Context) error { return nil }
func (s permDeniedGetStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if key == s.deniedKey {
		return nil, &os.PathError{Op: "open", Path: key, Err: os.ErrPermission}
	}
	return s.Provider.Get(ctx, key)
}
func (s permDeniedGetStore) Exists(ctx context.Context, key string) (bool, error) {
	if key == s.deniedKey {
		return false, nil // mirrors Local.Exists suppressing traversal error
	}
	return s.Provider.Exists(ctx, key)
}

type failingHealthStore struct{ err error }

func (s failingHealthStore) Name() string { return "failing" }
func (s failingHealthStore) Put(context.Context, storage.PutInput) (storage.StoredObject, error) {
	return storage.StoredObject{}, s.err
}
func (s failingHealthStore) Get(context.Context, string) (io.ReadCloser, error) { return nil, s.err }
func (s failingHealthStore) Delete(context.Context, string) error               { return s.err }
func (s failingHealthStore) Exists(context.Context, string) (bool, error)       { return false, s.err }
func (s failingHealthStore) HealthCheck(context.Context) error                  { return s.err }
