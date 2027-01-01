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
	"dingodocs/internal/detection"
)

func detectionModel(entries ...detection.Entry) *DocumentModel {
	m := fixtureModel()
	m.Sections = append(m.Sections, ModelSection{Definition: sec("coverage", detectionSection, "Detection scorecard"), Content: ptr("Results of the exercise.")})
	m.Detection = newDetectionCounts(entries, nil)
	return m
}

func detectionEntries() []detection.Entry {
	return []detection.Entry{
		{ID: "1", Outcome: "alerted", Techniques: []string{"T1059", "T1078"}, TimeToDetectSeconds: ptr(540)},
		{ID: "2", Outcome: "detected", Techniques: []string{"T1059"}, TimeToDetectSeconds: ptr(31)},
		{ID: "3", Outcome: "missed", Techniques: []string{"T1558.003"}},
		{ID: "4", Outcome: "not_tested", Techniques: []string{"T1595"}},
		{ID: "5", Outcome: ""},
		{ID: "6", Outcome: "blocked", Techniques: []string{"T1059"}},
	}
}

var documentFormats = []string{"html", "markdown", "pdf", "docx", "xlsx", "pptx"}

func squashed(s string) string { return strings.Join(strings.Fields(s), "") }

func TestDetectionSectionInEveryFormat(t *testing.T) {
	m := detectionModel(detectionEntries()...)
	for _, format := range documentFormats {
		text := squashed(documentText(t, m, format))
		// 31 and 540 seconds average to 285.5.
		want := []string{"Operation log entries in this report", "4 min 45.5 s, based on 2 of 3 entries recorded as detected, alerted or blocked",
			"Neither counts as missed.", "T1558.003", "No technique recorded"}
		switch format {
		case "html":
			want = append(want, "<td>Not recorded</td><td>1</td>", "<td>T1059</td><td>3</td><td>1 detected, 1 alerted, 1 blocked</td>")
		case "markdown":
			want = append(want, "Results of the exercise.", "| Missed | 1 |", "| Not tested | 1 |", "| Not recorded | 1 |",
				"| T1558.003 | 1 | 1 missed |", "| T1059 | 3 | 1 detected, 1 alerted, 1 blocked |", "| No technique recorded | 1 | 1 not recorded |")
		case "xlsx":
			want = append(want, "Not recorded 1", "T1059 3 0 1 1 1 0 0", "No technique recorded 1 0 0 0 0 0 1")
		case "pptx":
			want = append(want, "Missed: 1", "Not recorded: 1", "T1059: 1 detected, 1 alerted, 1 blocked")
		default:
			want = append(want, "Results of the exercise.", "Missed 1", "Not recorded 1", "T1059 3 1 detected, 1 alerted, 1 blocked")
		}
		for _, w := range want {
			if !strings.Contains(text, squashed(w)) {
				t.Errorf("%s lacks %q", format, w)
			}
		}
		if strings.Contains(text, "%") && format != "html" && format != "docx" && format != "pptx" {
			t.Errorf("%s prints a percentage", format)
		}
		if missed, noticed := strings.Index(text, "T1558.003"), strings.Index(text, "T1059"); missed > noticed {
			t.Errorf("%s does not list the missed technique first", format)
		}
	}
	var stored struct {
		Detection DetectionCounts `json:"detection"`
	}
	if err := json.Unmarshal(mustRender(t, m, "json"), &stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&stored.Detection, m.Detection) || stored.Detection.Summary.Outcomes.NotRecorded != 1 || *stored.Detection.Summary.MedianSeconds != 285.5 {
		t.Fatalf("%+v", stored.Detection)
	}
	if strings.Contains(deref(m.Sections[len(m.Sections)-1].Content), "Median") {
		t.Fatal("rendering wrote the summary into the author's text")
	}
}

func TestDetectionSectionWithoutEntriesMakesNoClaim(t *testing.T) {
	missing := detectionModel()
	missing.Detection = nil // as left by an older binary
	for _, m := range []*DocumentModel{detectionModel(), missing} {
		for _, format := range documentFormats {
			text := squashed(documentText(t, m, format))
			if !strings.Contains(text, squashed(noDetectionEntries)) {
				t.Errorf("%s does not say that nothing is listed", format)
			}
			if strings.Contains(text, "Mediantime") {
				t.Errorf("%s prints figures without entries", format)
			}
		}
	}
	untimed := RenderMarkdown(detectionModel(detection.Entry{ID: "1", Outcome: "missed"}, detection.Entry{ID: "2", Outcome: ""}))
	if !strings.Contains(untimed, "Median time to detect: not available, because no entry is recorded as detected, alerted or blocked.") {
		t.Fatal(untimed)
	}
	untimed = RenderMarkdown(detectionModel(detection.Entry{ID: "1", Outcome: "blocked"}))
	if !strings.Contains(untimed, "not available, because no entry recorded as detected, alerted or blocked has a time.") {
		t.Fatal(untimed)
	}
}

func TestReportsWithoutADetectionSectionDoNotChange(t *testing.T) {
	for name, build := range map[string]func() *DocumentModel{
		"plain": fixtureModel, "cleanup": func() *DocumentModel { return cleanupModel(cleanupItems()...) },
	} {
		plain, loaded := build(), build()
		loaded.Detection = newDetectionCounts(detectionEntries(), nil)
		for _, format := range []string{"html", "markdown", "docx", "xlsx", "pptx"} {
			if !bytes.Equal(mustRender(t, plain, format), mustRender(t, loaded, format)) {
				t.Errorf("%s %s changed without a detection section", name, format)
			}
		}
		if !reflect.DeepEqual(pdfRuns(t, mustRender(t, plain, "pdf")), pdfRuns(t, mustRender(t, loaded, "pdf"))) {
			t.Errorf("%s pdf changed without a detection section", name)
		}
		if stored := string(mustJSON(plain)); strings.Contains(stored, `"detection"`) {
			t.Fatal("stored content gained a key", stored)
		}
	}
}

func TestWorkbookHoldsCleanupAndDetectionSheets(t *testing.T) {
	both := cleanupModel(cleanupItems()...)
	both.Sections = append(both.Sections, detectionModel().Sections[len(fixtureModel().Sections)])
	both.Detection = newDetectionCounts(detectionEntries(), nil)
	files := assertValidZipXML(t, mustRender(t, both, "xlsx"))
	assertPackageResolves(t, files)
	for path, want := range map[string]string{"sheet2": "srv01.internal", "sheet3": "Median time to detect", "sheet4": "T1558.003"} {
		if !strings.Contains(files["xl/worksheets/"+path+".xml"], want) {
			t.Errorf("%s lacks %q", path, want)
		}
	}
	for _, name := range []string{"Findings", "Cleanup", "Detection", "Detection by technique"} {
		if !strings.Contains(files["xl/workbook.xml"], `name="`+name+`"`) {
			t.Errorf("no sheet %q", name)
		}
	}
	assertPackageResolves(t, assertValidZipXML(t, mustRender(t, detectionModel(detectionEntries()...), "xlsx")))
}

func TestManyTechniquesContinueOnFurtherSlides(t *testing.T) {
	var entries []detection.Entry
	for i := range 40 {
		entries = append(entries, detection.Entry{ID: uuid.NewString(), Outcome: "missed", Techniques: []string{"T10" + string(rune('0'+i/10)) + string(rune('0'+i%10))}})
	}
	files := assertValidZipXML(t, mustRender(t, detectionModel(entries...), "pptx"))
	all := ""
	for _, body := range files {
		all += body
		if n := strings.Count(body, "1 missed"); n > pptxBodyLines {
			t.Errorf("%d techniques on one slide", n)
		}
	}
	if strings.Count(all, "1 missed") != 40 || !strings.Contains(all, "Detection by technique (continued)") {
		t.Fatal("techniques were lost")
	}
}

func TestClientCopyCountsOnlyReleasedEntries(t *testing.T) {
	m := detectionModel(detectionEntries()...)
	m.Detection.Entries[0].Techniques = []string{"T1059", "WEB-001"}
	if got := FilterClientReportModel(m, nil, nil); got.Detection.Summary.Entries != 0 || len(got.Detection.Entries) != 0 {
		t.Fatalf("unknown release state must hide every entry: %+v", got.Detection)
	}
	got := filterClientReportModel(m, nil, nil, map[string]bool{"1": true, "5": true})
	s := got.Detection.Summary
	if s.Entries != 2 || s.Outcomes != (detection.Counts{Alerted: 1, NotRecorded: 1}) || *s.MedianSeconds != 540 || s.TimedEntries != 1 || s.WithoutTechnique.Entries != 1 {
		t.Fatalf("%+v", s)
	}
	stored := string(mustJSON(got))
	for _, secret := range []string{"T1558.003", "T1595", "T1078", "WEB-001"} {
		if strings.Contains(stored, secret) {
			t.Errorf("the client's copy contains %s", secret)
		}
	}
	if len(m.Detection.Entries) != 6 || m.Detection.Summary.Entries != 6 {
		t.Fatal("the stored model was changed")
	}
	if FilterClientReportModel(fixtureModel(), nil, nil).Detection != nil {
		t.Fatal("a report without the section gained one")
	}
}

func TestRedactedTechniquesCountOncePerEntry(t *testing.T) {
	got := newDetectionCounts([]detection.Entry{{ID: "1", Outcome: "missed", Techniques: []string{"T1059", "T1078", "T1595"}}}, []string{"t1059", "T1078"})
	if want := []string{"[REDACTED]", "T1595"}; !reflect.DeepEqual(got.Entries[0].Techniques, want) || got.Summary.Techniques[1].Entries+got.Summary.Techniques[0].Entries != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestPurpleTeamStarterCountsDetection(t *testing.T) {
	for name, definition := range Starters() {
		has := false
		for _, s := range definition.Sections {
			has = has || s.Type == detectionSection
		}
		if has != (name == "purple-team") {
			t.Errorf("%s starter: detection section = %t", name, has)
		}
		if name == "purple-team" {
			if _, err := ValidateTemplate(mustJSON(definition)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDetectionSnapshotFollowsReleaseAndRefresh(t *testing.T) {
	f := newFixture(t)
	meta, author, approver := audit.RequestMeta{}, f.actor(f.author), f.actor(f.approver)
	shared, redacted, internal := uuid.NewString(), uuid.NewString(), uuid.NewString()
	f.exec(`insert into timeline_events (id, organisation_id, engagement_id, occurred_at, phase, description, attack_mappings, detection_status, time_to_detect_seconds, client_visible) values
($1, $4, $5, now(), 'Execution', 'Shared entry', '["T1059"]', 'alerted', 60, true),
($2, $4, $5, now(), 'Access', 'Shared entry', '["T1078", "T1078"]', null, null, true),
($3, $4, $5, now(), 'Credentials', 'Internal entry', '["T1558.003"]', 'missed', null, false)`, shared, redacted, internal, f.orgA, f.engagement)
	// The organisation's other engagements must change neither the figures nor
	// the staff notice. Tenant isolation would not catch that.
	other := uuid.NewString()
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1::uuid, $2, $3, 'Other', 'OTH-'||left($1::text, 8), 'Web Application', 'reporting')`, other, f.orgA, f.client)
	f.exec(`insert into timeline_events (organisation_id, engagement_id, occurred_at, phase, description, attack_mappings, detection_status, client_visible) values
($1, $2, now(), 'Execution', 'Elsewhere', '["T1190"]', 'missed', true), ($1, $2, now(), 'Execution', 'Elsewhere', '["T1190"]', 'missed', false)`, f.orgA, other)
	plain := testDefinition()
	definition := testDefinition()
	definition.Sections = append(definition.Sections, sec("coverage", detectionSection, "Coverage"))
	definition.Variables = map[string]string{"redactionTerms": "T1078"}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// current is the stored content of the report's current version.
	current := func(reportID string) (versionID, raw string, m *DocumentModel) {
		t.Helper()
		must(f.pool.QueryRow(f.ctx, `select v.id::text, v.content::text from report_versions v join reports r on r.id = v.report_id and r.current_version = v.version where r.id = $1`, reportID).Scan(&versionID, &raw))
		m, err := parseModel([]byte(raw))
		must(err)
		return versionID, raw, m
	}
	var with, without *Created
	var withTemplate, plainTemplate *TemplateRow
	must(f.in(f.orgA, func(ctx context.Context) error {
		var err error
		if withTemplate, err = f.svc.CreateTemplate(ctx, meta, author, "With detection", "", mustJSON(definition), nil); err != nil {
			return err
		}
		if with, err = f.svc.CreateReport(ctx, meta, author, f.engagement, withTemplate.ID, "With", ""); err != nil {
			return err
		}
		if plainTemplate, err = f.svc.CreateTemplate(ctx, meta, author, "Without detection", "", mustJSON(plain), nil); err != nil {
			return err
		}
		without, err = f.svc.CreateReport(ctx, meta, author, f.engagement, plainTemplate.ID, "Without", "")
		return err
	}))
	_, raw, m := current(with.Report.ID)
	if s := m.Detection.Summary; s.Entries != 2 || s.Outcomes != (detection.Counts{Alerted: 1, NotRecorded: 1}) || *s.MedianSeconds != 60 {
		t.Fatalf("%+v", s)
	}
	if strings.Contains(raw, "T1558") || strings.Contains(raw, internal) {
		t.Fatal("an internal entry is in the report")
	}
	if strings.Contains(raw, "T1078") || m.Detection.Summary.Techniques[1].ID != "[REDACTED]" && m.Detection.Summary.Techniques[0].ID != "[REDACTED]" {
		t.Fatal("redaction terms do not apply", raw)
	}
	if _, raw, _ := current(without.Report.ID); strings.Contains(raw, `"detection"`) || strings.Contains(raw, "T1059") {
		t.Fatal("a report without the section gained detection content")
	}

	coverage := func() detectionCoverage {
		t.Helper()
		var out *detectionCoverage
		_, _, m := current(with.Report.ID)
		must(f.in(f.orgA, func(ctx context.Context) error {
			var err error
			out, err = f.svc.detectionCoverage(ctx, f.orgA, f.engagement, m, []string{"T1078"})
			return err
		}))
		return *out
	}
	if got := coverage(); got != (detectionCoverage{Included: 2, StaffOnly: 1, StaffOnlyMissed: 1}) {
		t.Fatalf("%+v", got)
	}

	// An older binary drops the figures when it refreshes a draft.
	versionID, raw, _ := current(with.Report.ID)
	f.exec(`update report_versions set content = content - 'detection' where id = $1`, versionID)
	if got := coverage(); got != (detectionCoverage{StaffOnly: 1, StaffOnlyMissed: 1, Outdated: true}) {
		t.Fatalf("%+v", got)
	}
	f.exec(`update report_versions set content = $2::jsonb where id = $1`, versionID, raw)

	// A change to the log reaches the report only through Refresh findings.
	f.exec(`update timeline_events set detection_status = 'missed', time_to_detect_seconds = null where id = $1`, shared)
	_, _, m = current(with.Report.ID)
	if got := coverage(); !got.Outdated || m.Detection.Summary.Outcomes.Missed != 0 {
		t.Fatalf("%+v %+v", got, m.Detection.Summary)
	}
	refresh := func() {
		t.Helper()
		must(f.in(f.orgA, func(ctx context.Context) error {
			_, err := f.svc.RefreshFindings(ctx, meta, author, with.Report.ID)
			return err
		}))
	}
	refresh()
	_, _, m = current(with.Report.ID)
	if got := coverage(); got.Outdated || m.Detection.Summary.Outcomes.Missed != 1 || m.Detection.Summary.MedianSeconds != nil {
		t.Fatalf("%+v %+v", got, m.Detection.Summary)
	}

	// Saving and changing the template keep the snapshot; a new section gets
	// the entries of today and a removed one drops them.
	f.exec(`update timeline_events set detection_status = 'blocked' where id = $1`, shared)
	save := func(reportID string, d TemplateDefinition) *DocumentModel {
		t.Helper()
		versionID, _, m := current(reportID)
		must(f.in(f.orgA, func(ctx context.Context) error {
			var err error
			m, err = f.svc.SaveDraft(ctx, meta, author, reportID, versionID, or(m.EditRevision, "initial"), mustJSON(d), nil, nil)
			return err
		}))
		return m
	}
	if m := save(with.Report.ID, definition); m.Detection.Summary.Outcomes.Missed != 1 {
		t.Fatalf("%+v", m.Detection)
	}
	switchTo := func(reportID, templateID string) *DocumentModel {
		t.Helper()
		_, _, m := current(reportID)
		must(f.in(f.orgA, func(ctx context.Context) error {
			var err error
			m, err = f.svc.SwitchTemplate(ctx, meta, author, reportID, templateID, or(m.EditRevision, "initial"))
			return err
		}))
		return m
	}
	undo := func(reportID string) *DocumentModel {
		t.Helper()
		_, _, m := current(reportID)
		must(f.in(f.orgA, func(ctx context.Context) error {
			var err error
			m, err = f.svc.UndoTemplateSwitch(ctx, meta, author, reportID, or(m.EditRevision, "initial"))
			return err
		}))
		return m
	}
	if m := switchTo(with.Report.ID, plainTemplate.ID); m.Detection != nil {
		t.Fatalf("a template without the section keeps its figures: %+v", m.Detection)
	}
	if m := undo(with.Report.ID); m.Detection == nil || m.Detection.Summary.Outcomes.Missed != 1 {
		t.Fatalf("undo does not restore the figures: %+v", m.Detection)
	}
	var kept TemplateRow
	must(f.in(f.orgA, func(ctx context.Context) error {
		second := definition
		second.Classification = "Restricted"
		tpl, err := f.svc.CreateTemplate(ctx, meta, author, "Also with detection", "", mustJSON(second), nil)
		if err == nil {
			kept = *tpl
		}
		return err
	}))
	if m := switchTo(with.Report.ID, kept.ID); m.Detection == nil || m.Detection.Summary.Outcomes.Missed != 1 {
		t.Fatalf("a template with the section reads the log again: %+v", m.Detection)
	}
	if m := switchTo(without.Report.ID, withTemplate.ID); m.Detection == nil || m.Detection.Summary.Outcomes.Blocked != 1 {
		t.Fatalf("a new section has no figures: %+v", m.Detection)
	}
	if m := save(without.Report.ID, plain); m.Detection != nil {
		t.Fatalf("removing the section keeps its figures: %+v", m.Detection)
	}

	// Withdrawing an entry changes the client's copy of this version.
	client := func() *DocumentModel {
		t.Helper()
		_, _, m := current(with.Report.ID)
		must(f.in(f.orgA, func(ctx context.Context) error {
			var err error
			m, err = f.svc.PresentClientReport(ctx, f.orgA, m)
			return err
		}))
		return m
	}
	if got := client(); got.Detection.Summary.Entries != 2 {
		t.Fatalf("%+v", got.Detection)
	}
	f.exec(`update timeline_events set client_visible = false where id = $1`, shared)
	got := client()
	if html := RenderHTML(got); got.Detection.Summary.Entries != 1 || coverage().Withdrawn != 1 || strings.Contains(html, "T1059") || strings.Contains(html, "staff") || strings.Contains(html, "released") || strings.Contains(html, "client visible") {
		t.Fatalf("%+v", got.Detection)
	}

	// A revision reads the log again; discarding it brings back the old version.
	f.exec(`update report_versions set status = 'published', immutable = true where report_id = $1`, with.Report.ID)
	f.exec(`update reports set status = 'published' where id = $1`, with.Report.ID)
	f.exec(`insert into report_transitions (organisation_id, report_id, report_version_id, from_status, to_status, actor_id)
select organisation_id, report_id, id, 'approved', 'published', $2 from report_versions where report_id = $1`, with.Report.ID, f.approver)
	must(f.in(f.orgA, func(ctx context.Context) error {
		_, err := f.svc.CreateRevision(ctx, meta, approver, with.Report.ID)
		return err
	}))
	_, _, before := current(with.Report.ID)
	if before.Version != 2 || before.Detection.Summary.Entries != 1 || before.Detection.Summary.Outcomes.NotRecorded != 1 {
		t.Fatalf("%+v", before.Detection)
	}
	must(f.in(f.orgA, func(ctx context.Context) error {
		return f.svc.DiscardDraft(ctx, meta, approver, with.Report.ID, true)
	}))
	_, _, after := current(with.Report.ID)
	if after.Version != 1 || after.Detection.Summary.Entries != 2 || after.Detection.Summary.Outcomes.Missed != 1 {
		t.Fatalf("%+v", after.Detection)
	}
	if d := DiffReportVersions(before, after); !strings.Contains(strings.Join(d.ChangedSections, ","), "Detection outcomes") {
		t.Fatalf("%+v", d)
	}
}

func TestReportPagesWarnStaffAboutInternalEntries(t *testing.T) {
	h := newHTTPFixture(t)
	h.exec(`insert into timeline_events (organisation_id, engagement_id, occurred_at, phase, description, detection_status) values ($1, $2, now(), 'Recon', 'Scan', 'missed')`, h.orgA, h.engagement)
	definition := testDefinition()
	definition.Sections = append(definition.Sections, sec("coverage", detectionSection, "Coverage"))
	var created *Created
	if err := h.in(h.orgA, func(ctx context.Context) error {
		tpl, err := h.svc.CreateTemplate(ctx, audit.RequestMeta{}, h.actor(h.author), "Detection", "", mustJSON(definition), nil)
		if err != nil {
			return err
		}
		created, err = h.svc.CreateReport(ctx, audit.RequestMeta{}, h.actor(h.author), h.engagement, tpl.ID, "Detection", "")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/edit"} {
		w := h.do("GET", "/api/app/reports/reports/"+created.Report.ID+path, nil, false)
		page := decode[struct {
			Detection json.RawMessage `json:"detection"`
		}](t, w)
		if string(page.Detection) != `{"included":0,"staffOnly":1,"staffOnlyMissed":1,"withdrawn":0,"outdated":false}` {
			t.Errorf("%q: %d %s", path, w.Code, page.Detection)
		}
	}
}

// An author who forgets to end a code block must not turn the figures into code.
func TestFiguresSurviveAnOpenCodeBlock(t *testing.T) {
	for name, text := range map[string]string{
		"open":              "Query used:\n\n```\nindex=edr T1059",
		"with a language":   "```sql\nselect 1",
		"tildes":            "~~~\nindex=edr",
		"in a list":         "1. Query:\n\n   ```\n   index=edr",
		"longer than three": "````\n```\nindex=edr",
		"closed":            "```\nindex=edr\n```",
		"old line ends":     "```\rindex=edr\r```",
		"closed, indented":  "   ```\n   index=edr\n   ```",
		"blank lines first": "\n\n   ```\n   index=edr\n   ```",
	} {
		m := detectionModel(detectionEntries()...)
		m.Sections[len(m.Sections)-1].Content = ptr(text)
		if got := squashed(documentText(t, m, "html")); !strings.Contains(got, squashed("<td>Not recorded</td><td>1</td>")) {
			t.Errorf("%s: the figures are not a table", name)
		}
	}
	if got := closeFence("```\na\n```\ntext"); got != "```\na\n```\ntext" {
		t.Errorf("finished text changed: %q", got)
	}
}
