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
		{ID: "proof-img", Type: "image", Title: ptr("Exploitation Screenshot"), Options: map[string]any{"imageDataUri": tinyPNG}},
		{ID: "poc-code", Type: "code", Title: ptr("Proof Script"), Content: ptr("curl -i https://example.test/api"), Options: map[string]any{"language": "bash"}},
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
	// embedded image (without caption), and code block via SaveDraft.
	draftDef := srcDef
	draftDef.Sections = []SectionDefinition{
		secC("exec", "executive_summary", "Executive summary", "Bespoke executive summary written by Riley with NewSecretToken redacted later."),
		secC("scope-prose", "prose", "Assessment Notes", "Matched prose by type and title across templates."),
		secC("custom-notes", "prose", "Late Afternoon Walkthrough", "Unmatched custom tester walkthrough that must never be dropped."),
		{ID: "proof-img", Type: "image", Title: ptr("Exploitation Screenshot"), Options: map[string]any{"imageDataUri": tinyPNG}},
		{ID: "poc-code", Type: "code", Title: ptr("Proof Script"), Content: ptr("curl -sS https://banking.example/transfer"), Options: map[string]any{"language": "bash"}},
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
	if len(preview.RemovedEmptySections) != 1 || preview.RemovedEmptySections[0].ID != "empty-unused" {
		t.Fatalf("expected empty-unused removed, got %+v", preview.RemovedEmptySections)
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
