package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/audit"
)

// Report content is stored as jsonb, which returns object keys sorted by length.
func TestSeverityOrderSurvivesStorage(t *testing.T) {
	var counts Counts
	if err := json.Unmarshal([]byte(`{"low": 1, "high": 2, "medium": 3, "critical": 4, "informational": 5}`), &counts); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range SeverityChartRows(counts) {
		got = append(got, row[0]+row[1])
	}
	if strings.Join(got, ",") != "Critical4,High2,Medium3,Low1,Informational5" {
		t.Fatal(got)
	}
	m := cleanupModel()
	m.SeverityCounts = counts
	slide := map[string]int{}
	for name, body := range assertValidZipXML(t, mustRender(t, m, "pptx")) {
		var n int
		if _, err := fmt.Sscanf(name, "ppt/slides/slide%d.xml", &n); err != nil {
			continue
		}
		for _, severity := range []string{"Critical", "Low"} {
			if strings.Contains(body, severity+" findings") {
				slide[severity] = n
			}
		}
	}
	if slide["Critical"] == 0 || slide["Critical"] > slide["Low"] {
		t.Errorf("slides are out of order: %v", slide)
	}
}

// After a retest the client must be able to read which findings were fixed.
func TestIssuedFindingPrintsItsRemediationStatus(t *testing.T) {
	status := func(s string) string {
		for _, fb := range recordedFieldBlocks(FindingModel{Status: s}) {
			if fb.Label == "Status" {
				return fb.Text
			}
		}
		return ""
	}
	for s, want := range map[string]string{"published": "", "qa_approved": "", "resolved": "Resolved", "retested": "Retested"} {
		if got := status(s); got != want {
			t.Errorf("%s prints %q, want %q", s, got, want)
		}
	}
	// The same status follows from three outcomes, one of which says nothing
	// about the fix.
	for outcome, want := range map[string]string{"not_remediated": "Retested, not fixed", "partially_remediated": "Retested, partly fixed",
		"unable_to_verify": "Retest could not be completed", "requested_by_client": "Retested"} {
		if got := statusBlock(FindingModel{Status: "retested", RetestOutcome: &outcome}); got[0].Text != want {
			t.Errorf("%s prints %q, want %q", outcome, got[0].Text, want)
		}
	}
	if got := statusBlock(FindingModel{Status: "resolved", RetestOutcome: ptr("unable_to_verify")}); got[0].Text != "Resolved" {
		t.Errorf("an old outcome changed a resolved finding: %v", got)
	}
}

func TestStarterMethodologyLeavesOutProductInternals(t *testing.T) {
	if strings.Contains(DefaultMethodology, "MCP") {
		t.Fatal("the client report must not explain DingoDocs")
	}
}

// The client reads the status in the documents, not only in the spreadsheet.
func TestDocumentsPrintWhetherAFindingWasFixed(t *testing.T) {
	m := cleanupModel()
	m.Sections = append(m.Sections, ModelSection{Definition: sec("findings", "findings", "Findings")})
	m.Findings = []FindingModel{{Identifier: "WEB-001", Title: "Open door", Severity: "high", Status: "resolved"}}
	for _, format := range []string{"pdf", "docx", "html", "markdown"} {
		if text := documentText(t, m, format); !strings.Contains(text, "Resolved") {
			t.Errorf("%s does not say that the finding was resolved", format)
		}
	}
	m.Findings[0].Status = "published"
	if text := documentText(t, m, "markdown"); strings.Contains(text, "#### Status") {
		t.Error("a finding as first reported has a status line")
	}
}

// 08:30 on Monday in Sydney is still Sunday in UTC.
func TestDateOfIssueIsTheAuthorsDay(t *testing.T) {
	f := newFixture(t)
	f.svc.Now = func() time.Time { return time.Date(2026, 8, 2, 22, 30, 0, 0, time.UTC) }
	issued := func(user, zone string) string {
		t.Helper()
		f.exec(`update users set time_zone = $2 where id = $1`, user, zone)
		var got string
		if err := f.in(f.orgA, func(ctx context.Context) (err error) {
			got, err = f.svc.issueDate(ctx, user)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for zone, want := range map[string]string{"Australia/Sydney": "2026-08-03", "UTC": "2026-08-02", "America/New_York": "2026-08-02"} {
		if got := issued(f.author, zone); got != want {
			t.Errorf("%s: %s, want %s", zone, got, want)
		}
	}
	issued(f.author, "Australia/Sydney")
	var control []ControlRow
	var reportID string
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, audit.RequestMeta{}, f.actor(f.author), "Issue date", "", mustJSON(testDefinition()), nil)
		if err != nil {
			return err
		}
		created, err := f.svc.CreateReport(ctx, audit.RequestMeta{}, f.actor(f.author), f.engagement, tpl.ID, "Issue date", "")
		if err != nil {
			return err
		}
		control, reportID = created.Model.DocumentControl, created.Report.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(control, ControlRow{"Date of issue", "2026-08-03"}) {
		t.Fatalf("document control: %v", control)
	}

	// Refreshing and revising give the day of whoever does it. Changing the
	// template keeps the date that is there.
	date := func(m *DocumentModel) string {
		for _, row := range m.DocumentControl {
			if row.Field == issueDateLabel {
				return row.Value
			}
		}
		return ""
	}
	step := func(name, want string, now time.Time, fn func(ctx context.Context) (*DocumentModel, error)) *DocumentModel {
		t.Helper()
		f.svc.Now = func() time.Time { return now }
		var m *DocumentModel
		if err := f.in(f.orgA, func(ctx context.Context) (err error) { m, err = fn(ctx); return err }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := date(m); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
		return m
	}
	f.exec(`update users set time_zone = 'America/New_York' where id = $1`, f.qa)
	f.exec(`update findings set status = 'retested', retest_status = 'unable_to_verify' where id = $1`, f.finding)
	m := step("refresh in New York", "2026-08-04", time.Date(2026, 8, 5, 2, 0, 0, 0, time.UTC), func(ctx context.Context) (*DocumentModel, error) {
		return f.svc.RefreshFindings(ctx, audit.RequestMeta{}, f.actor(f.qa), reportID)
	})
	if got := statusBlock(m.Findings[0]); len(got) != 1 || got[0].Text != "Retest could not be completed" {
		t.Errorf("status after a retest nobody could carry out: %v", got)
	}
	m = step("another template", "2026-08-04", time.Date(2026, 8, 9, 2, 0, 0, 0, time.UTC), func(ctx context.Context) (*DocumentModel, error) {
		other, err := f.svc.CreateTemplate(ctx, audit.RequestMeta{}, f.actor(f.author), "Other layout", "", mustJSON(testDefinition()), nil)
		if err != nil {
			return nil, err
		}
		return f.svc.SwitchTemplate(ctx, audit.RequestMeta{}, f.actor(f.author), reportID, other.ID, or(m.EditRevision, "initial"))
	})
	f.exec(`update report_versions set status = 'published', immutable = true where report_id = $1`, reportID)
	f.exec(`update reports set status = 'published' where id = $1`, reportID)
	step("new revision in Sydney", "2026-08-11", time.Date(2026, 8, 10, 22, 0, 0, 0, time.UTC), func(ctx context.Context) (*DocumentModel, error) {
		v, err := f.svc.CreateRevision(ctx, audit.RequestMeta{}, f.actor(f.author), reportID)
		if err != nil {
			return nil, err
		}
		return parseModel(v.Content)
	})
}
