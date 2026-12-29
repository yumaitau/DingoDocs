package reports

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
)

func TestReportReviewBaselineTracksChangesRequestedAndClearsOnPublishAndDiscard(t *testing.T) {
	hf := newHTTPFixture(t)
	meta := audit.RequestMeta{}
	author := hf.actor(hf.author)
	reviewer := hf.actor(hf.qa)
	approver := hf.actor(hf.approver)
	reviewerCookie := hf.cookieFor(t, hf.qa, "organisation_owner")

	f1ID, f2ID := uuid.NewString(), uuid.NewString()
	hf.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity, status, author_id, executive_summary, technical_detail, remediation, version)
values ($1,$3,$4,'REV-001','First finding','high','qa_approved',$5,'Summary one','Detail one','Fix one',1),
       ($2,$3,$4,'REV-002','Second finding','medium','qa_approved',$5,'Summary two','Detail two','Fix two',1)`,
		f1ID, f2ID, hf.orgA, hf.engagement, hf.author)

	def := testDefinition()
	def.Sections = []SectionDefinition{
		secC("exec", "executive_summary", "Executive summary", "Initial executive summary."),
		sec("findings", "findings", "Findings"),
	}

	var tpl *TemplateRow
	var created *Created
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		tpl, err = hf.svc.CreateTemplate(ctx, meta, author, "Review Baseline Template", "", mustJSON(def), nil)
		if err != nil {
			return err
		}
		created, err = hf.svc.CreateReport(ctx, meta, author, hf.engagement, tpl.ID, "Q4 Review Diff Report", "")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Before any changes_requested transition, reviewDiff is absent.
	w := hf.do("GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("initial report GET %d: %s", w.Code, w.Body.String())
	}
	page := decode[reportPage](t, w)
	if page.ReviewDiff != nil {
		t.Fatalf("expected nil reviewDiff before changes_requested, got %+v", page.ReviewDiff)
	}

	// Submit to internal_review, then reviewer sends back changes_requested.
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		if _, _, err := hf.svc.Transition(ctx, meta, author, created.Report.ID, "internal_review", ptr("Ready for QA")); err != nil {
			return err
		}
		_, _, err := hf.svc.Transition(ctx, meta, reviewer, created.Report.ID, "changes_requested", ptr("Tighten REV-002 remediation"))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Immediately after changes_requested, reviewDiff is present and empty.
	w = hf.doAs(reviewerCookie, "GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("post-rejection GET %d: %s", w.Code, w.Body.String())
	}
	page = decode[reportPage](t, w)
	if page.ReviewDiff == nil {
		t.Fatal("expected reviewDiff after changes_requested, got nil")
	}
	if len(page.ReviewDiff.Added)+len(page.ReviewDiff.Removed)+len(page.ReviewDiff.Changed)+len(page.ReviewDiff.ChangedSections) != 0 {
		t.Fatalf("expected empty initial reviewDiff, got %+v", page.ReviewDiff)
	}

	// Author updates only REV-002, refreshes findings, and updates the Executive summary.
	hf.exec(`update findings set remediation = 'Rotate all signing keys immediately.', version = 2 where id = $1`, f2ID)
	editedDef := def
	editedDef.Sections = []SectionDefinition{
		secC("exec", "executive_summary", "Executive summary", "Updated executive summary after reviewer feedback."),
		sec("findings", "findings", "Findings"),
	}
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		refreshed, err := hf.svc.RefreshFindings(ctx, meta, author, created.Report.ID)
		if err != nil {
			return err
		}
		_, err = hf.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, or(refreshed.EditRevision, "initial"), mustJSON(editedDef), nil, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Resubmit for internal_review and verify reviewer sees only REV-002 and Executive summary in reviewDiff.
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		_, _, err := hf.svc.Transition(ctx, meta, author, created.Report.ID, "internal_review", ptr("Addressed REV-002 feedback"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w = hf.doAs(reviewerCookie, "GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("resubmit GET %d: %s", w.Code, w.Body.String())
	}
	page = decode[reportPage](t, w)
	if page.ReviewDiff == nil {
		t.Fatal("expected reviewDiff on resubmitted draft")
	}
	if !slices.Equal(page.ReviewDiff.Changed, []string{"REV-002"}) {
		t.Fatalf("reviewDiff.Changed = %v, want [REV-002]", page.ReviewDiff.Changed)
	}
	if !slices.Contains(page.ReviewDiff.ChangedSections, "Executive summary") {
		t.Fatalf("reviewDiff.ChangedSections = %v, want Executive summary", page.ReviewDiff.ChangedSections)
	}

	// A second changes_requested updates the baseline to the latest rejected snapshot.
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		_, _, err := hf.svc.Transition(ctx, meta, reviewer, created.Report.ID, "changes_requested", ptr("One more tweak to REV-001"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	hf.exec(`update findings set remediation = 'Enforce strict RBAC check.', version = 2 where id = $1`, f1ID)
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		_, err := hf.svc.RefreshFindings(ctx, meta, author, created.Report.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w = hf.doAs(reviewerCookie, "GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	page = decode[reportPage](t, w)
	if page.ReviewDiff == nil || !slices.Equal(page.ReviewDiff.Changed, []string{"REV-001"}) {
		t.Fatalf("second cycle reviewDiff = %+v, want only REV-001 changed", page.ReviewDiff)
	}

	// Move through qa_approved, approved, and published: review_baseline must be cleared and reviewDiff omitted.
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		if _, _, err := hf.svc.Transition(ctx, meta, author, created.Report.ID, "internal_review", ptr("Fixed REV-001")); err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, reviewer, created.Report.ID, "qa_approved", ptr("QA verified")); err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, approver, created.Report.ID, "approved", ptr("Approved for release")); err != nil {
			return err
		}
		if _, err := hf.svc.q(ctx).Exec(ctx, `update report_versions set render_status = 'completed' where id = $1 and organisation_id = $2`, created.Version.ID, hf.orgA); err != nil {
			return err
		}
		_, _, err := hf.svc.Transition(ctx, meta, approver, created.Report.ID, "published", ptr("Publish v1"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var baselineCount int
	if err := hf.pool.QueryRow(context.Background(), `select count(*) from report_versions where id = $1 and review_baseline is not null`, created.Version.ID).Scan(&baselineCount); err != nil {
		t.Fatal(err)
	}
	if baselineCount != 0 {
		t.Fatalf("published version retained non-null review_baseline")
	}
	w = hf.doAs(reviewerCookie, "GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	page = decode[reportPage](t, w)
	if page.ReviewDiff != nil {
		t.Fatalf("published report must omit reviewDiff, got %+v", page.ReviewDiff)
	}
	// Even if a stale review_baseline were left behind on a published version (e.g. after rollback/re-upgrade),
	// GET must still omit reviewDiff.
	hf.exec(`update report_versions set review_baseline = content where id = $1`, created.Version.ID)
	w = hf.doAs(reviewerCookie, "GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	page = decode[reportPage](t, w)
	if page.ReviewDiff != nil {
		t.Fatalf("published report with stale review_baseline must still omit reviewDiff, got %+v", page.ReviewDiff)
	}
	hf.exec(`update report_versions set review_baseline = null where id = $1`, created.Version.ID)

	// Discarding an unissued v1 draft after changes_requested must archive it and clear review_baseline.
	var unissued *Created
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		unissued, err = hf.svc.CreateReport(ctx, meta, author, hf.engagement, tpl.ID, "Unissued Draft Report", "")
		if err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, author, unissued.Report.ID, "internal_review", ptr("Review draft")); err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, reviewer, unissued.Report.ID, "changes_requested", ptr("Discard instead")); err != nil {
			return err
		}
		return hf.svc.DiscardDraft(ctx, meta, author, unissued.Report.ID, false)
	}); err != nil {
		t.Fatal(err)
	}
	if err := hf.pool.QueryRow(context.Background(), `select count(*) from report_versions where id = $1 and review_baseline is not null`, unissued.Version.ID).Scan(&baselineCount); err != nil {
		t.Fatal(err)
	}
	if baselineCount != 0 {
		t.Fatalf("discarded unissued draft retained non-null review_baseline")
	}
}
