package reports

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
)

func TestTemplateSwitchPreviewApplyUndoAndGuards(t *testing.T) {
	hf := newHTTPFixture(t)
	meta := audit.RequestMeta{}
	author := hf.actor(hf.author)

	// One-pixel valid PNG data URI for testing embedded screenshot preservation.
	const tinyPNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8b8AAAAASUVORK5CYII="

	// Create four templates:
	// 1. Source template v1 (later superseded by v2)
	// 2. Revised v2 of source template (with prose, custom prose, embedded image, code, and empty appendix)
	// 3. Different Executive template with different IDs, branding, redaction term, and matching (type, title) prose + image
	// 4. Another client's private template (must be rejected)
	srcDef := testDefinition()
	srcDef.Classification = "CONFIDENTIAL"
	srcDef.Branding.PrimaryColour = "#0f172a"
	srcDef.Branding.AccentColour = "#1d4ed8"
	srcDef.Variables = map[string]string{"redactionTerms": "OldSecretCodename"}
	srcDef.Sections = []SectionDefinition{
		secC("exec", "executive_summary", "Executive summary", ""),
		secC("scope-prose", "prose", "Assessment Notes", ""),
		secC("custom-notes", "prose", "Late Afternoon Walkthrough", ""),
		{ID: "proof-img", Type: "image", Title: ptr("Exploitation Screenshot"), Options: map[string]any{"imageDataUri": ""}},
		{ID: "poc-code", Type: "code", Title: ptr("Proof Script"), Content: ptr("curl -i https://example.test/api"), Options: map[string]any{"language": "bash"}},
		secC("untouched-boilerplate", "prose", "Boilerplate Notice", "Original v1 boilerplate text that was never edited."),
		sec("empty-unused", "appendix", "Unused Appendix"),
		sec("findings", "findings", "Findings"),
	}

	targetDef := testDefinition()
	targetDef.Classification = "RESTRICTED"
	targetDef.Branding.PrimaryColour = "#1e293b"
	targetDef.Branding.AccentColour = "#0d9488"
	targetDef.Variables = map[string]string{"redactionTerms": "NewSecretToken"}
	targetDef.Sections = []SectionDefinition{
		secC("summary-new-id", "executive_summary", "Board Executive Summary", ""),
		secC("notes-new-id", "prose", "Assessment Notes", ""),
		{ID: "proof-img-new", Type: "image", Title: ptr("Exploitation Screenshot")},
		secC("board-guidance", "prose", "Board Guidance", "Default guidance paragraph."),
		sec("findings", "findings", "Findings"),
	}

	otherClientID := uuid.NewString()
	hf.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Other Bank')`, otherClientID, hf.orgA)

	var srcV1, srcV2, execTpl, otherClientTpl *TemplateRow
	var created *Created
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		srcV1, err = hf.svc.CreateTemplate(ctx, meta, author, "Harbour Standard", "", mustJSON(srcDef), nil)
		if err != nil {
			return err
		}
		srcV2, err = hf.svc.ReviseTemplate(ctx, meta, author, srcV1.ID, mustJSON(srcDef), nil)
		if err != nil {
			return err
		}
		execTpl, err = hf.svc.CreateTemplate(ctx, meta, author, "Harbour Executive", "", mustJSON(targetDef), nil)
		if err != nil {
			return err
		}
		otherClientTpl, err = hf.svc.CreateTemplate(ctx, meta, author, "Other Bank Private", otherClientID, mustJSON(targetDef), nil)
		if err != nil {
			return err
		}
		created, err = hf.svc.CreateReport(ctx, meta, author, hf.engagement, srcV2.ID, "Coral Bank Q4 Report", "")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Author rich content across executive_summary, matched (type, title) prose, unmatched custom prose,
	// embedded image (without caption), and code block via SaveDraft, leaving untouched-boilerplate untouched.
	draftDef := srcDef
	draftDef.Sections = []SectionDefinition{
		secC("exec", "executive_summary", "Executive summary", "Bespoke executive summary written by Riley with NewSecretToken redacted later."),
		secC("scope-prose", "prose", "Assessment Notes", "Matched prose by type and title across templates."),
		secC("custom-notes", "prose", "Late Afternoon Walkthrough", "Unmatched custom tester walkthrough that must never be dropped."),
		{ID: "proof-img", Type: "image", Title: ptr("Exploitation Screenshot"), Options: map[string]any{"imageDataUri": tinyPNG}},
		{ID: "poc-code", Type: "code", Title: ptr("Proof Script"), Content: ptr("curl -sS https://banking.example/transfer"), Options: map[string]any{"language": "bash"}},
		secC("untouched-boilerplate", "prose", "Boilerplate Notice", "Original v1 boilerplate text that was never edited."),
		sec("empty-unused", "appendix", "Unused Appendix"),
		sec("findings", "findings", "Findings"),
	}
	var savedModel *DocumentModel
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		savedModel, err = hf.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, or(created.Model.EditRevision, "initial"), mustJSON(draftDef), nil, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Preview via HTTP is non-destructive and reports kept, added, preserved custom, removed empty, style & redaction changes.
	w := hf.do("GET", "/api/app/reports/reports/"+created.Report.ID+"/template-switch-preview?templateId="+execTpl.ID, nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("preview status %d: %s", w.Code, w.Body.String())
	}
	preview := decode[TemplateSwitchPreview](t, w)
	if preview.CurrentTemplate == nil || preview.CurrentTemplate.ID != srcV2.ID {
		t.Fatalf("currentTemplate = %+v, want %s", preview.CurrentTemplate, srcV2.ID)
	}
	if preview.TargetTemplate.ID != execTpl.ID {
		t.Fatalf("targetTemplate = %+v, want %s", preview.TargetTemplate, execTpl.ID)
	}
	if preview.TotalPreservedWords < 20 {
		t.Fatalf("expected preserved words >= 20, got %d", preview.TotalPreservedWords)
	}
	foundKeptProse, foundKeptImage := false, false
	for _, s := range preview.KeptSections {
		if s.ID == "notes-new-id" && s.PreservedWords > 0 {
			foundKeptProse = true
		}
		if s.ID == "proof-img-new" {
			foundKeptImage = true
		}
	}
	if !foundKeptProse || !foundKeptImage {
		t.Fatalf("expected prose + image matched by (type, title) in KeptSections, got %+v", preview.KeptSections)
	}
	if len(preview.PreservedCustomSections) != 2 {
		t.Fatalf("expected 2 preserved custom sections (custom-notes, poc-code), got %+v", preview.PreservedCustomSections)
	}
	// Untouched template boilerplate (untouched-boilerplate) and empty-unused should both be dropped cleanly, not appended as fake custom sections.
	if len(preview.RemovedEmptySections) != 2 {
		t.Fatalf("expected 2 removed empty/untouched sections (untouched-boilerplate, empty-unused), got %+v", preview.RemovedEmptySections)
	}
	if len(preview.RedactionTermsAdded) != 1 || preview.RedactionTermsAdded[0] != "NewSecretToken" {
		t.Fatalf("expected NewSecretToken added, got %+v", preview.RedactionTermsAdded)
	}

	// 2. Reject read_only user, superseded template, cross-client template, same template, and stale expectedRevision.
	roUser := uuid.NewString()
	hf.exec(`insert into users (id, email, name) values ($1, $2, 'RO User')`, roUser, "ro-"+roUser+"@example.test")
	t.Cleanup(func() { _, _ = hf.pool.Exec(context.Background(), `delete from users where id = $1`, roUser) })
	hf.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'read_only')`, hf.orgA, hf.engagement, roUser)
	roCookie := hf.cookieFor(t, roUser, "read_only")
	if w := hf.doAs(roCookie, "GET", "/api/app/reports/reports/"+created.Report.ID+"/template-switch-preview?templateId="+execTpl.ID, nil, false); w.Code != http.StatusForbidden {
		t.Fatalf("read_only preview status %d: %s", w.Code, w.Body.String())
	}
	if w := hf.doAs(roCookie, "POST", "/api/app/reports/reports/"+created.Report.ID+"/switch-template", map[string]any{
		"templateId": execTpl.ID, "expectedRevision": preview.ExpectedRevision,
	}, true); w.Code != http.StatusForbidden {
		t.Fatalf("read_only switch status %d: %s", w.Code, w.Body.String())
	}

	for _, tc := range []struct {
		name string
		tpl  string
		rev  string
		want int
	}{
		{"superseded", srcV1.ID, preview.ExpectedRevision, http.StatusUnprocessableEntity},
		{"cross-client", otherClientTpl.ID, preview.ExpectedRevision, http.StatusNotFound},
		{"same-template", srcV2.ID, preview.ExpectedRevision, http.StatusUnprocessableEntity},
		{"stale-revision", execTpl.ID, "wrong-rev", http.StatusUnprocessableEntity},
	} {
		w := hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/switch-template", map[string]any{
			"templateId":       tc.tpl,
			"expectedRevision": tc.rev,
		}, true)
		if w.Code != tc.want {
			t.Fatalf("%s: status %d, want %d (%s)", tc.name, w.Code, tc.want, w.Body.String())
		}
	}

	// 3. Apply template switch via HTTP.
	w = hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/switch-template", map[string]any{
		"templateId":       execTpl.ID,
		"expectedRevision": preview.ExpectedRevision,
	}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("switch-template status %d: %s", w.Code, w.Body.String())
	}

	// Verify report switched, every word and embedded image preserved, redaction applied, and undo summary exposed.
	w = hf.do("GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("report page after switch: %d %s", w.Code, w.Body.String())
	}
	pageResp := decode[struct {
		CurrentTemplate    *TemplateRef               `json:"currentTemplate"`
		TemplateSwitchUndo *TemplateSwitchUndoSummary `json:"templateSwitchUndo"`
		ExpectedRevision   string                     `json:"expectedRevision"`
	}](t, w)
	if pageResp.CurrentTemplate == nil || pageResp.CurrentTemplate.ID != execTpl.ID {
		t.Fatalf("currentTemplate after switch = %+v", pageResp.CurrentTemplate)
	}
	if pageResp.TemplateSwitchUndo == nil || pageResp.TemplateSwitchUndo.FromTemplate == nil || pageResp.TemplateSwitchUndo.FromTemplate.ID != srcV2.ID {
		t.Fatalf("templateSwitchUndo = %+v", pageResp.TemplateSwitchUndo)
	}

	// Verify persisted DocumentModel contents directly.
	var switchedModel *DocumentModel
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		ws, err := hf.svc.GetWorkspace(ctx, hf.orgA, created.Report.ID)
		if err != nil {
			return err
		}
		switchedModel, err = parseModel(ws.Current.Content)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rawJSON, _ := json.Marshal(switchedModel)
	rawStr := string(rawJSON)
	for _, mustKeep := range []string{
		"Bespoke executive summary written by Riley",
		"Matched prose by type and title across templates.",
		"Unmatched custom tester walkthrough that must never be dropped.",
		"curl -sS https://banking.example/transfer",
		tinyPNG,
	} {
		if !strings.Contains(rawStr, mustKeep) {
			t.Fatalf("switched model lost %q", mustKeep)
		}
	}
	if strings.Contains(rawStr, "NewSecretToken") {
		t.Fatalf("target template redaction term NewSecretToken leaked into switched model")
	}
	if strings.Contains(rawStr, "templateSwitchUndo") || strings.Contains(rawStr, "previousContent") {
		t.Fatalf("undo metadata leaked into DocumentModel")
	}

	// 4. Transition to internal_review -> both switch and undo MUST be refused.
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		_, _, err := hf.svc.Transition(ctx, meta, author, created.Report.ID, "internal_review", ptr("Submitting for QA"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/switch-template", map[string]any{
		"templateId":       srcV2.ID,
		"expectedRevision": pageResp.ExpectedRevision,
	}, true); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("switch during internal_review status %d: %s", w.Code, w.Body.String())
	}
	if w := hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/undo-template-switch", map[string]any{
		"expectedRevision": pageResp.ExpectedRevision,
	}, true); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("undo during internal_review status %d: %s", w.Code, w.Body.String())
	}

	// 5. Reviewer returns report to changes_requested -> Undo succeeds and restores exact prior template, content, and redaction terms.
	reviewer := hf.actor(hf.qa)
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		_, _, err := hf.svc.Transition(ctx, meta, reviewer, created.Report.ID, "changes_requested", ptr("Switch back to standard template"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/undo-template-switch", map[string]any{
		"expectedRevision": pageResp.ExpectedRevision,
	}, true); w.Code != http.StatusOK {
		t.Fatalf("undo-template-switch status %d: %s", w.Code, w.Body.String())
	}

	w = hf.do("GET", "/api/app/reports/reports/"+created.Report.ID, nil, false)
	if w.Code != http.StatusOK {
		t.Fatalf("report page after undo: %d %s", w.Code, w.Body.String())
	}
	afterUndo := decode[struct {
		CurrentTemplate    *TemplateRef               `json:"currentTemplate"`
		TemplateSwitchUndo *TemplateSwitchUndoSummary `json:"templateSwitchUndo"`
		ExpectedRevision   string                     `json:"expectedRevision"`
	}](t, w)
	if afterUndo.CurrentTemplate == nil || afterUndo.CurrentTemplate.ID != srcV2.ID {
		t.Fatalf("expected restored template %s, got %+v", srcV2.ID, afterUndo.CurrentTemplate)
	}
	if afterUndo.TemplateSwitchUndo != nil {
		t.Fatalf("expected templateSwitchUndo cleared after undo, got %+v", afterUndo.TemplateSwitchUndo)
	}

	// Verify restored content & redaction terms match pre-switch state exactly (NewSecretToken un-redacted again).
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		ws, err := hf.svc.GetWorkspace(ctx, hf.orgA, created.Report.ID)
		if err != nil {
			return err
		}
		if len(ws.Current.RedactionTerms) != 1 || ws.Current.RedactionTerms[0] != "OldSecretCodename" {
			t.Fatalf("restored redactionTerms = %v, want [OldSecretCodename]", ws.Current.RedactionTerms)
		}
		if !strings.Contains(string(ws.Current.Content), "NewSecretToken") {
			t.Fatalf("expected original text before switch restored")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 6. Switch again, then SaveDraft -> undo snapshot MUST be cleared and UndoTemplateSwitch refused.
	if w := hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/switch-template", map[string]any{
		"templateId":       execTpl.ID,
		"expectedRevision": afterUndo.ExpectedRevision,
	}, true); w.Code != http.StatusOK {
		t.Fatalf("second switch status %d: %s", w.Code, w.Body.String())
	}
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		ws, err := hf.svc.GetWorkspace(ctx, hf.orgA, created.Report.ID)
		if err != nil {
			return err
		}
		m, err := parseModel(ws.Current.Content)
		if err != nil {
			return err
		}
		editedDef := targetDef
		editedDef.Sections = []SectionDefinition{
			secC("summary-new-id", "executive_summary", "Board Executive Summary", "Manual edit after template switch."),
			sec("findings", "findings", "Findings"),
		}
		savedModel, err = hf.svc.SaveDraft(ctx, meta, author, created.Report.ID, ws.Current.ID, or(m.EditRevision, "initial"), mustJSON(editedDef), nil, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := hf.do("POST", "/api/app/reports/reports/"+created.Report.ID+"/undo-template-switch", map[string]any{
		"expectedRevision": or(savedModel.EditRevision, "initial"),
	}, true); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("undo after manual edit status %d: %s", w.Code, w.Body.String())
	}

	// 7. Verify both audit events were recorded.
	var switchedAudit, undoneAudit int
	if err := hf.pool.QueryRow(context.Background(), `select
		count(*) filter (where action = 'report.template_switched')::int,
		count(*) filter (where action = 'report.template_switch_undone')::int
		from audit_events where organisation_id = $1 and target_id = $2`, hf.orgA, created.Report.ID).Scan(&switchedAudit, &undoneAudit); err != nil {
		t.Fatal(err)
	}
	if switchedAudit != 2 || undoneAudit != 1 {
		t.Fatalf("audit counts switched=%d undone=%d, want 2 and 1", switchedAudit, undoneAudit)
	}
}

func TestTemplateSwitchBoilerplateUpgradeAndDiscardRevisionRestoresTemplate(t *testing.T) {
	hf := newHTTPFixture(t)
	meta := audit.RequestMeta{}
	author := hf.actor(hf.author)
	reviewer := hf.actor(hf.qa)
	approver := hf.actor(hf.approver)

	v1Def := testDefinition()
	v1Def.Sections = []SectionDefinition{
		secC("conf", "confidentiality", "Confidentiality", "Old v1 confidentiality boilerplate."),
		secC("notes", "prose", "Tester Notes", "Default starter note."),
		secC("cleared-prose", "prose", "Optional Caveats", "Default caveats boilerplate."),
		secC("title-only-custom", "prose", "Original Custom Title", "Unedited boilerplate body."),
		sec("findings", "findings", "Findings"),
	}
	v2Def := testDefinition()
	v2Def.Sections = []SectionDefinition{
		secC("conf", "confidentiality", "Confidentiality", "Updated v2 confidentiality wording."),
		secC("notes", "prose", "Tester Notes", "Default starter note."),
		secC("cleared-prose", "prose", "Optional Caveats", "Updated v2 caveats boilerplate."),
		{ID: "crit-only", Type: "prose", Title: ptr("Critical Escalation"), Content: ptr("Critical issues require immediate remediation."), Condition: &ReportCondition{Field: "hasCritical", Operator: "truthy"}},
		sec("findings", "findings", "Findings"),
	}
	otherDef := testDefinition()
	otherDef.Sections = []SectionDefinition{
		secC("conf", "prose", "Different Type Same ID", "Prose sharing ID with confidentiality."),
		sec("findings", "findings", "Findings"),
	}

	var tplV1, tplV2, tplOther *TemplateRow
	var created *Created
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		tplV1, err = hf.svc.CreateTemplate(ctx, meta, author, "Revision Test", "", mustJSON(v1Def), nil)
		if err != nil {
			return err
		}
		created, err = hf.svc.CreateReport(ctx, meta, author, hf.engagement, tplV1.ID, "Revision Template Report", "")
		if err != nil {
			return err
		}
		tplV2, err = hf.svc.ReviseTemplate(ctx, meta, author, tplV1.ID, mustJSON(v2Def), nil)
		if err != nil {
			return err
		}
		tplOther, err = hf.svc.CreateTemplate(ctx, meta, author, "Other Template", "", mustJSON(otherDef), nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Add a brand-new critical QA-approved finding on the engagement AFTER creating the draft report
	// (without clicking Refresh findings) so we verify target conditions evaluate against the retained snapshot.
	hf.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, author_id)
values ($1, $2, 'CRIT-LATE-1', 'Late Critical Finding', 'critical', 'qa_approved', $3)`, hf.orgA, hf.engagement, hf.author)

	// Author renames "Tester Notes" heading and writes prose, deliberately clears "cleared-prose" to empty,
	// renames "title-only-custom" heading without editing its body, and leaves "conf" boilerplate untouched.
	edited := v1Def
	edited.Sections = []SectionDefinition{
		secC("conf", "confidentiality", "Confidentiality", "Old v1 confidentiality boilerplate."),
		secC("notes", "prose", "Renamed Author Heading", "Author prose that must survive v1 to v2."),
		secC("cleared-prose", "prose", "Optional Caveats", ""),
		secC("title-only-custom", "prose", "Renamed Unmatched Section", "Unedited boilerplate body."),
		sec("findings", "findings", "Findings"),
	}
	var afterSave *DocumentModel
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		afterSave, err = hf.svc.SaveDraft(ctx, meta, author, created.Report.ID, created.Version.ID, or(created.Model.EditRevision, "initial"), mustJSON(edited), nil, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Switch v1 -> v2:
	// - untouched "conf" MUST adopt v2's updated wording;
	// - "notes" MUST keep author's renamed heading and prose;
	// - "cleared-prose" MUST remain empty (intentional removal preserved);
	// - "title-only-custom" MUST be preserved because its title was edited;
	// - "crit-only" MUST be omitted because the retained report snapshot has no critical findings.
	var afterUpgrade *DocumentModel
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		var err error
		afterUpgrade, err = hf.svc.SwitchTemplate(ctx, meta, author, created.Report.ID, tplV2.ID, or(afterSave.EditRevision, "initial"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	byID := map[string]ModelSection{}
	for _, s := range afterUpgrade.Sections {
		byID[s.Definition.ID] = s
	}
	if deref(byID["conf"].Content) != "Updated v2 confidentiality wording." {
		t.Fatalf("expected updated v2 boilerplate, got %q", deref(byID["conf"].Content))
	}
	if deref(byID["notes"].Definition.Title) != "Renamed Author Heading" || deref(byID["notes"].Content) != "Author prose that must survive v1 to v2." {
		t.Fatalf("expected renamed heading + authored prose preserved, got title=%q content=%q",
			deref(byID["notes"].Definition.Title), deref(byID["notes"].Content))
	}
	if deref(byID["cleared-prose"].Content) != "" {
		t.Fatalf("expected intentionally cleared prose section to stay empty, got %q", deref(byID["cleared-prose"].Content))
	}
	if renamedSec, ok := byID["title-only-custom"]; !ok || deref(renamedSec.Definition.Title) != "Renamed Unmatched Section" {
		t.Fatalf("expected title-only edited unmatched section preserved, got %+v", renamedSec)
	}
	if _, hasCritSec := byID["crit-only"]; hasCritSec {
		t.Fatalf("expected crit-only conditional section omitted when retained snapshot has no critical findings")
	}

	// Publish v1 on tplV2 -> verify template_switch_undo is cleared on publish.
	if err := hf.in(hf.orgA, func(ctx context.Context) error {
		if _, _, err := hf.svc.Transition(ctx, meta, author, created.Report.ID, "internal_review", nil); err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, reviewer, created.Report.ID, "qa_approved", nil); err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, approver, created.Report.ID, "approved", nil); err != nil {
			return err
		}
		// Mark render_status completed so Transition("published") succeeds.
		if _, err := hf.svc.q(ctx).Exec(ctx, `update report_versions set render_status = 'completed' where id = $1 and organisation_id = $2`, created.Version.ID, hf.orgA); err != nil {
			return err
		}
		if _, _, err := hf.svc.Transition(ctx, meta, approver, created.Report.ID, "published", nil); err != nil {
			return err
		}
		ws, err := hf.svc.GetWorkspace(ctx, hf.orgA, created.Report.ID)
		if err != nil {
			return err
		}
		if len(ws.Current.TemplateSwitchUndo) != 0 && string(ws.Current.TemplateSwitchUndo) != "null" {
			t.Fatalf("expected template_switch_undo cleared on publish, got %s", string(ws.Current.TemplateSwitchUndo))
		}
		// Create revision v2, switch v2 to tplOther, then discard revision v2 -> reports.template_id MUST revert to tplV2!
		rev2, err := hf.svc.CreateRevision(ctx, meta, author, created.Report.ID)
		if err != nil {
			return err
		}
		m2, err := parseModel(rev2.Content)
		if err != nil {
			return err
		}
		if _, err := hf.svc.SwitchTemplate(ctx, meta, author, created.Report.ID, tplOther.ID, or(m2.EditRevision, "initial")); err != nil {
			return err
		}
		if err := hf.svc.DiscardDraft(ctx, meta, approver, created.Report.ID, true); err != nil {
			return err
		}
		wsAfterDiscard, err := hf.svc.GetWorkspace(ctx, hf.orgA, created.Report.ID)
		if err != nil {
			return err
		}
		if deref(wsAfterDiscard.Report.TemplateID) != tplV2.ID || wsAfterDiscard.Report.TemplateVersion == nil || *wsAfterDiscard.Report.TemplateVersion != tplV2.Version {
			t.Fatalf("after discarding switched revision, report template = (%v, %v), want (%s, %d)",
				wsAfterDiscard.Report.TemplateID, wsAfterDiscard.Report.TemplateVersion, tplV2.ID, tplV2.Version)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
