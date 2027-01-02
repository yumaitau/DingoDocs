package reports

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"dingodocs/internal/app"
)

// scoreStub stands in for the findings domain: every vector is worth 9.3.
type scoreStub struct{ app.Findings }

func (scoreStub) CheckCvss(vector, score *string) (calculated, problem string) {
	if vector == nil || deref(score) == "9.3" {
		return "", ""
	}
	return "9.3", ""
}

// The report page says what a version, and the client's copy of it, leave
// out. It has to agree with what the client really receives.
func TestReportPageShowsFindingCoverage(t *testing.T) {
	h := newHTTPFixtureWith(t, func(d *app.Deps) { d.Services.SetFindings(scoreStub{}) })
	h.exec(`delete from findings where engagement_id = $1`, h.engagement)
	add := func(identifier, status string, shared bool) {
		t.Helper()
		h.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, client_visible, published_at)
values ($1, $2, $3, 'Finding ' || $3, 'high', $4::finding_status, $5, case when $4 = 'published' then now() end)`, h.orgA, h.engagement, identifier, status, shared)
	}
	add("C-1", "published", true)
	add("C-2", "published", false)
	add("C-3", "qa_approved", false)
	add("C-4", "draft", false)
	reportID := h.createReport(t, "Coverage report")
	add("C-5", "published", true) // after the version was written
	h.exec(`update findings set cvss_vector = 'stub', cvss_score = 8.5 where engagement_id = $1 and identifier = 'C-1'`, h.engagement)

	page := func() reportPage {
		t.Helper()
		w := h.do("GET", "/api/app/reports/reports/"+reportID, nil, false)
		if w.Code != 200 {
			t.Fatalf("page %d %s", w.Code, w.Body.String())
		}
		return decode[reportPage](t, w)
	}
	ids := func(findings []coveredFinding) []string {
		out := []string{}
		for _, f := range findings {
			out = append(out, f.Identifier)
		}
		return out
	}
	expect := func(name string, got findingCoverage, included int, hidden, added, waiting []string) {
		t.Helper()
		if got.Included != included || !slices.Equal(ids(got.Hidden), hidden) || !slices.Equal(ids(got.Added), added) || !slices.Equal(ids(got.Waiting), waiting) {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	draft := page().Findings
	expect("draft", draft, 3, []string{"C-2", "C-3"}, []string{"C-5"}, []string{"C-4"})
	if len(draft.Scores) != 0 {
		t.Fatalf("this version prints no score yet: %+v", draft.Scores)
	}

	if w := h.do("POST", "/api/app/reports/reports/"+reportID+"/refresh-findings", map[string]any{}, true); w.Code != 200 {
		t.Fatalf("refresh %d %s", w.Code, w.Body.String())
	}
	h.exec(`update findings set client_visible = true where engagement_id = $1 and identifier = 'C-2'`, h.engagement)
	covered := page().Findings
	expect("refreshed", covered, 4, []string{"C-3"}, []string{}, []string{"C-4"})
	// Correcting the finding is not enough: the version still prints 8.5.
	h.exec(`update findings set cvss_score = 9.3 where engagement_id = $1 and identifier = 'C-1'`, h.engagement)
	if got := page().Findings.Scores; !slices.Equal(got, []scoreDifference{{Identifier: "C-1", Title: "Finding C-1", Reported: "8.5", Calculated: "9.3"}}) {
		t.Fatalf("scores = %+v", got)
	}
	if w := h.do("POST", "/api/app/reports/reports/"+reportID+"/refresh-findings", map[string]any{}, true); w.Code != 200 {
		t.Fatalf("refresh %d %s", w.Code, w.Body.String())
	}
	if got := page().Findings.Scores; len(got) != 0 {
		t.Fatalf("after the refresh scores = %+v", got)
	}

	// The client's copy holds exactly the included findings that are not hidden.
	var content []byte
	if err := h.pool.QueryRow(h.ctx, `select content from report_versions where report_id = $1`, reportID).Scan(&content); err != nil {
		t.Fatal(err)
	}
	var model DocumentModel
	if err := json.Unmarshal(content, &model); err != nil {
		t.Fatal(err)
	}
	var client *DocumentModel
	svc := h.registered()
	if err := svc.DB.WithTenant(h.ctx, h.orgA, func(ctx context.Context) (err error) {
		client, err = svc.PresentClientReport(ctx, h.orgA, &model)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var received []string
	for _, f := range client.Findings {
		received = append(received, f.Identifier)
	}
	slices.Sort(received)
	if !slices.Equal(received, []string{"C-1", "C-2", "C-5"}) || len(received) != covered.Included-len(covered.Hidden) {
		t.Fatalf("client receives %v", received)
	}
}
