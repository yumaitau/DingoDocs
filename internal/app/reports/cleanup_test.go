package reports

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
)

func cleanupModel(items ...CleanupRow) *DocumentModel {
	m := fixtureModel()
	m.Sections = append(m.Sections, ModelSection{Definition: sec("cleanup", cleanupSection, "Cleanup and artefact verification"), Content: ptr("Status when this report was prepared.")})
	m.Cleanup = &CleanupRegister{Items: emptyList(items)}
	return m
}

func cleanupItems() []CleanupRow {
	return []CleanupRow{
		{ID: "1", Kind: "persistence", Host: "srv01.internal", Description: "Scheduled task", PlacedAt: "2026-08-03T02:00:30Z", Status: "left_in_place"},
		{ID: "2", Kind: "account", Host: "dc01.internal", Description: "Test account svc-red", PlacedAt: "2026-08-03T03:00:00Z", Status: "removed"},
		{ID: "3", Kind: "configuration_change", Host: "fw01.internal", Description: "Temporary rule", PlacedAt: "2026-08-03T04:00:00Z", Status: "verified_removed",
			RemovedBy: ptr("Client IT"), RemovedAt: ptr("2026-08-04T01:15:00Z"), VerifiedBy: ptr("Ada Tester"), VerifiedAt: ptr("2026-08-05T01:30:00Z")},
	}
}

// documentText is the readable text of an export, without markup or wrapping.
func documentText(t *testing.T, m *DocumentModel, format string) string {
	t.Helper()
	data := mustRender(t, m, format)
	switch format {
	case "pdf":
		return strings.Join(strings.Fields(pdfText(pdfRuns(t, data))), " ")
	case "docx", "xlsx", "pptx":
		var out strings.Builder
		for _, body := range assertValidZipXML(t, data) {
			for _, part := range strings.Split(body, "<")[1:] {
				if _, text, ok := strings.Cut(part, ">"); ok {
					out.WriteString(text + " ")
				}
			}
		}
		return strings.Join(strings.Fields(out.String()), " ")
	}
	return string(data)
}

func TestCleanupTableInEveryFormat(t *testing.T) {
	squash := func(s string) string { return strings.ReplaceAll(s, " ", "") }
	for _, format := range []string{"html", "markdown", "pdf", "docx", "xlsx", "pptx", "json"} {
		text := squash(documentText(t, cleanupModel(cleanupItems()...), format))
		want := []string{"srv01.internal", "Scheduled task", "dc01.internal", "fw01.internal"}
		switch format {
		case "json":
			want = append(want, `"status":"left_in_place"`, `"verifiedBy":"AdaTester"`)
		case "pptx":
			want = append(want, "1 of 3 listed still in place", "Left in place: Persistence on srv01.internal", "Verified removed: Configuration change on")
		default:
			want = append(want, "Left in place", "Verified removed", "Configuration change", "2026-08-03 02:00 UTC",
				"Who removed it and when is not recorded", "Removed 2026-08-04 01:15 UTC by Client IT", "Verified 2026-08-05 01:30 UTC by Ada Tester")
		}
		for _, w := range want {
			if format == "json" {
				w = strings.ReplaceAll(w, "\n", "")
			}
			if !strings.Contains(strings.ReplaceAll(text, "\n", ""), squash(w)) {
				t.Errorf("%s lacks %q", format, w)
			}
		}
		if open, gone := strings.Index(text, "srv01"), strings.Index(text, "fw01"); open > gone {
			t.Errorf("%s lists a removed item before one still in place", format)
		}
	}
}

func TestCleanupSectionWithoutItemsNeverReadsAsClean(t *testing.T) {
	for _, format := range []string{"html", "markdown", "pdf", "docx", "xlsx", "pptx"} {
		text := documentText(t, cleanupModel(), format)
		if !strings.Contains(strings.ReplaceAll(text, " ", ""), strings.ReplaceAll(noCleanupItems, " ", "")) {
			t.Errorf("%s does not say that nothing is listed", format)
		}
		if strings.Contains(strings.ToLower(text), "all removed") {
			t.Errorf("%s claims everything was removed", format)
		}
	}
}

func TestReportsWithoutACleanupSectionDoNotChange(t *testing.T) {
	plain, loaded := fixtureModel(), fixtureModel()
	loaded.Cleanup = &CleanupRegister{Items: cleanupItems()}
	for _, format := range []string{"html", "markdown", "docx", "xlsx", "pptx"} {
		if !bytes.Equal(mustRender(t, plain, format), mustRender(t, loaded, format)) {
			t.Errorf("%s changed without a cleanup section", format)
		}
	}
	// PDF bytes differ between two renders of the same model, so compare what
	// is drawn and where.
	if !reflect.DeepEqual(pdfRuns(t, mustRender(t, plain, "pdf")), pdfRuns(t, mustRender(t, loaded, "pdf"))) {
		t.Error("pdf changed without a cleanup section")
	}
	if stored := string(mustJSON(plain)); strings.Contains(stored, "cleanup") {
		t.Fatal("stored content gained a key", stored)
	}
	if files := assertValidZipXML(t, mustRender(t, plain, "xlsx")); files["xl/worksheets/sheet2.xml"] != "" {
		t.Fatal("the workbook gained a sheet")
	}
	assertPackageResolves(t, assertValidZipXML(t, mustRender(t, cleanupModel(cleanupItems()...), "xlsx")))
}

func TestClientCopyDropsCleanupItemsThatAreNotReleased(t *testing.T) {
	m := cleanupModel(cleanupItems()...)
	m.Cleanup.Items[0].Description = "Shell dropped through Missing object authorisation (WEB-001)"
	if got := FilterClientReportModel(m, nil, nil); len(got.Cleanup.Items) != 0 {
		t.Fatal("unknown release state must hide every item", got.Cleanup.Items)
	}
	got := filterClientReportModel(m, nil, nil, map[string]bool{"1": true})
	if len(got.Cleanup.Items) != 1 || got.Cleanup.Items[0].ID != "1" || strings.Contains(got.Cleanup.Items[0].Description, "WEB-001") || strings.Contains(got.Cleanup.Items[0].Description, "Missing object") {
		t.Fatalf("%+v", got.Cleanup.Items)
	}
	if len(m.Cleanup.Items) != 3 || !strings.Contains(m.Cleanup.Items[0].Description, "WEB-001") {
		t.Fatal("the stored model was changed")
	}
	if FilterClientReportModel(fixtureModel(), nil, nil).Cleanup != nil {
		t.Fatal("a report without the section gained one")
	}
}

func TestRedTeamStarterHasTheCleanupTable(t *testing.T) {
	found := false
	for name, definition := range Starters() {
		for _, s := range definition.Sections {
			if s.Type == cleanupSection {
				if name != "red-team" {
					t.Errorf("%s starter changed", name)
				}
				found = true
			}
		}
		if _, err := ValidateTemplate(mustJSON(definition)); err != nil && name == "red-team" {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("red team starter has no cleanup table")
	}
}

func TestCleanupSnapshotFollowsReleaseAndRefresh(t *testing.T) {
	f := newFixture(t)
	meta, author := audit.RequestMeta{}, f.actor(f.author)
	released, staffOnly := uuid.NewString(), uuid.NewString()
	f.exec(`insert into cleanup_items (id, organisation_id, engagement_id, kind, host, description, placed_at, client_visible) values
($1, $3, $4, 'file', 'web01.secretcorp.test', 'Shell on secretcorp', now(), true), ($2, $3, $4, 'account', 'staff-only-host', 'Unreleased account', now(), false)`, released, staffOnly, f.orgA, f.engagement)
	definition := testDefinition()
	plain := definition
	definition.Sections = append([]SectionDefinition{}, definition.Sections...)
	definition.Sections = append(definition.Sections, sec("cleanup", cleanupSection, "Cleanup"))
	definition.Variables = map[string]string{"redactionTerms": "secretcorp"}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stored := func(versionID string) string {
		var raw string
		must(f.pool.QueryRow(f.ctx, `select content::text from report_versions where id = $1`, versionID).Scan(&raw))
		return raw
	}
	var with, without *Created
	must(f.in(f.orgA, func(ctx context.Context) error {
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "With cleanup", "", mustJSON(definition), nil)
		if err != nil {
			return err
		}
		if with, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "With", ""); err != nil {
			return err
		}
		if tpl, err = f.svc.CreateTemplate(ctx, meta, author, "Without cleanup", "", mustJSON(plain), nil); err != nil {
			return err
		}
		without, err = f.svc.CreateReport(ctx, meta, author, f.engagement, tpl.ID, "Without", "")
		return err
	}))
	content := stored(with.Version.ID)
	if strings.Contains(content, "secretcorp") || !strings.Contains(content, "web01.[REDACTED].test") {
		t.Fatal("redaction terms", content)
	}
	if strings.Contains(content, "staff-only-host") || strings.Contains(content, "Unreleased") {
		t.Fatal("a staff-only item is in the report")
	}
	if strings.Contains(strings.ToLower(stored(without.Version.ID)), "cleanup") {
		t.Fatal("a report without the section gained cleanup content")
	}

	coverage := func() *cleanupCoverage {
		t.Helper()
		var out *cleanupCoverage
		must(f.in(f.orgA, func(ctx context.Context) error {
			m, err := parseModel([]byte(stored(with.Version.ID)))
			if err != nil {
				return err
			}
			out, err = f.svc.cleanupCoverage(ctx, f.orgA, f.engagement, m, []string{"secretcorp"})
			return err
		}))
		return out
	}
	if got := *coverage(); got != (cleanupCoverage{Included: 1, StaffOnly: 1, StaffOnlyInPlace: 1}) {
		t.Fatalf("%+v", got)
	}

	// A change to the record reaches the report only through Refresh findings.
	f.exec(`update cleanup_items set status = 'removed', removed_by = 'Ada' where id = $1`, released)
	if got := coverage(); !got.Outdated || strings.Contains(stored(with.Version.ID), `"removed"`) {
		t.Fatalf("%+v", got)
	}
	must(f.in(f.orgA, func(ctx context.Context) error {
		_, err := f.svc.RefreshFindings(ctx, meta, author, with.Report.ID)
		return err
	}))
	if got := coverage(); got.Outdated || !strings.Contains(stored(with.Version.ID), `"removedBy": "Ada"`) {
		t.Fatalf("%+v %s", got, stored(with.Version.ID))
	}

	// Saving a layout keeps the snapshot, and adds one for a new section.
	f.exec(`update cleanup_items set removed_by = 'Somebody else' where id = $1`, released)
	save := func(c *Created, d TemplateDefinition) *DocumentModel {
		t.Helper()
		var out *DocumentModel
		must(f.in(f.orgA, func(ctx context.Context) error {
			m, err := parseModel([]byte(stored(c.Version.ID)))
			if err != nil {
				return err
			}
			out, err = f.svc.SaveDraft(ctx, meta, author, c.Report.ID, c.Version.ID, or(m.EditRevision, "initial"), mustJSON(d), nil, nil)
			return err
		}))
		return out
	}
	if m := save(with, definition); deref(m.Cleanup.Items[0].RemovedBy) != "Ada" {
		t.Fatalf("%+v", m.Cleanup)
	}
	if m := save(without, definition); m.Cleanup == nil || len(m.Cleanup.Items) != 1 || deref(m.Cleanup.Items[0].RemovedBy) != "Somebody else" {
		t.Fatalf("%+v", m.Cleanup)
	}
	if m := save(without, plain); m.Cleanup != nil {
		t.Fatalf("removing the section keeps its items: %+v", m.Cleanup)
	}

	// Withdrawing an item removes it from the client's copy of this version.
	client := func() *DocumentModel {
		t.Helper()
		var out *DocumentModel
		must(f.in(f.orgA, func(ctx context.Context) error {
			m, err := parseModel([]byte(stored(with.Version.ID)))
			if err != nil {
				return err
			}
			out, err = f.svc.PresentClientReport(ctx, f.orgA, m)
			return err
		}))
		return out
	}
	if got := client(); len(got.Cleanup.Items) != 1 {
		t.Fatalf("%+v", got.Cleanup)
	}
	f.exec(`update cleanup_items set client_visible = false where id = $1`, released)
	got := client()
	if len(got.Cleanup.Items) != 0 || coverage().Withdrawn != 1 {
		t.Fatalf("%+v", got.Cleanup)
	}
	html := RenderHTML(got)
	if !strings.Contains(html, noCleanupItems) || strings.Contains(html, "staff") || strings.Contains(html, "released") {
		t.Fatal("the client is told about items that were not released")
	}
}

func TestReportPagesWarnStaffAboutCleanupItems(t *testing.T) {
	h := newHTTPFixture(t)
	h.exec(`insert into cleanup_items (organisation_id, engagement_id, kind, host, description, placed_at) values ($1, $2, 'file', 'web01', 'Shell', now())`, h.orgA, h.engagement)
	definition := testDefinition()
	definition.Sections = append(definition.Sections, sec("cleanup", cleanupSection, "Cleanup"))
	var created *Created
	if err := h.in(h.orgA, func(ctx context.Context) error {
		tpl, err := h.svc.CreateTemplate(ctx, audit.RequestMeta{}, h.actor(h.author), "Cleanup", "", mustJSON(definition), nil)
		if err != nil {
			return err
		}
		created, err = h.svc.CreateReport(ctx, audit.RequestMeta{}, h.actor(h.author), h.engagement, tpl.ID, "Cleanup", "")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/edit"} {
		w := h.do("GET", "/api/app/reports/reports/"+created.Report.ID+path, nil, false)
		page := decode[struct {
			Cleanup json.RawMessage `json:"cleanup"`
		}](t, w)
		if string(page.Cleanup) != `{"included":0,"staffOnly":1,"staffOnlyInPlace":1,"withdrawn":0,"outdated":false}` {
			t.Errorf("%q: %d %s", path, w.Code, page.Cleanup)
		}
	}
}
