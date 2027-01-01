package reports

import (
	"context"
	"encoding/json"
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
	for s, want := range map[string]string{"published": "", "qa_approved": "", "resolved": "Resolved", "retested": "Retested, not resolved"} {
		if got := status(s); got != want {
			t.Errorf("%s prints %q, want %q", s, got, want)
		}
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
	if err := f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, audit.RequestMeta{}, f.actor(f.author), "Issue date", "", mustJSON(testDefinition()), nil)
		if err != nil {
			return err
		}
		created, err := f.svc.CreateReport(ctx, audit.RequestMeta{}, f.actor(f.author), f.engagement, tpl.ID, "Issue date", "")
		if err != nil {
			return err
		}
		control = created.Model.DocumentControl
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(control, ControlRow{"Date of issue", "2026-08-03"}) {
		t.Fatalf("document control: %v", control)
	}
}
