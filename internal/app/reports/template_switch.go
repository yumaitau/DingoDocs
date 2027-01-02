package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// TemplateRef identifies a report template revision shown in the UI and undo
// banner.
type TemplateRef struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// TemplateSwitchSectionChange describes how one section behaves when moving a
// draft report to another template.
type TemplateSwitchSectionChange struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Type           string `json:"type"`
	PreservedWords int    `json:"preservedWords"`
}

// TemplateSwitchPreview summarises every change before a draft report switches
// to a revised or different template.
type TemplateSwitchPreview struct {
	CurrentTemplate         *TemplateRef                  `json:"currentTemplate"`
	TargetTemplate          TemplateRef                   `json:"targetTemplate"`
	ExpectedRevision        string                        `json:"expectedRevision"`
	KeptSections            []TemplateSwitchSectionChange `json:"keptSections"`
	AddedSections           []TemplateSwitchSectionChange `json:"addedSections"`
	PreservedCustomSections []TemplateSwitchSectionChange `json:"preservedCustomSections"`
	RemovedEmptySections    []TemplateSwitchSectionChange `json:"removedEmptySections"`
	StyleChanges            []string                      `json:"styleChanges"`
	RedactionTermsAdded     []string                      `json:"redactionTermsAdded"`
	TotalPreservedWords     int                           `json:"totalPreservedWords"`
}

// TemplateSwitchUndoSummary is the safe UI summary of an available rollback on
// the current draft version.
type TemplateSwitchUndoSummary struct {
	FromTemplate *TemplateRef `json:"fromTemplate"`
	ToTemplate   TemplateRef  `json:"toTemplate"`
	SwitchedAt   string       `json:"switchedAt"`
}

// templateSwitchUndoRecord is stored server-side in
// report_versions.template_switch_undo so a template switch can be reversed
// without leaking previous content or redaction terms into report exports.
type templateSwitchUndoRecord struct {
	FromTemplateID         *string         `json:"fromTemplateId"`
	FromTemplateName       string          `json:"fromTemplateName"`
	FromTemplateVersion    *int            `json:"fromTemplateVersion"`
	ToTemplateID           string          `json:"toTemplateId"`
	ToTemplateName         string          `json:"toTemplateName"`
	ToTemplateVersion      int             `json:"toTemplateVersion"`
	SwitchedAt             string          `json:"switchedAt"`
	SwitchedBy             string          `json:"switchedBy"`
	PreviousContent        json.RawMessage `json:"previousContent"`
	PreviousRedactionTerms []string        `json:"previousRedactionTerms"`
	AppliedEditRevision    string          `json:"appliedEditRevision"`
}

func parseTemplateSwitchUndo(raw json.RawMessage) *templateSwitchUndoRecord {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var rec templateSwitchUndoRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.ToTemplateID == "" || len(rec.PreviousContent) == 0 {
		return nil
	}
	return &rec
}

func summariseTemplateSwitchUndo(raw json.RawMessage) *TemplateSwitchUndoSummary {
	rec := parseTemplateSwitchUndo(raw)
	if rec == nil {
		return nil
	}
	var from *TemplateRef
	if rec.FromTemplateID != nil && *rec.FromTemplateID != "" {
		ver := 0
		if rec.FromTemplateVersion != nil {
			ver = *rec.FromTemplateVersion
		}
		from = &TemplateRef{
			ID:      *rec.FromTemplateID,
			Name:    orDefault(rec.FromTemplateName, "Previous template"),
			Version: ver,
		}
	}
	return &TemplateSwitchUndoSummary{
		FromTemplate: from,
		ToTemplate: TemplateRef{
			ID:      rec.ToTemplateID,
			Name:    rec.ToTemplateName,
			Version: rec.ToTemplateVersion,
		},
		SwitchedAt: rec.SwitchedAt,
	}
}

func assertTemplateSwitchable(r *ReportRow, v *VersionRow) error {
	if v.Immutable || v.ClientVisible ||
		(v.Status != "draft" && v.Status != "changes_requested") ||
		(r.Status != "draft" && r.Status != "changes_requested") {
		return domainErr("Templates can only be changed on editable draft reports before review or publication")
	}
	if v.RenderStatus == "queued" || v.RenderStatus == "running" {
		return domainErr("Wait for report generation to finish before changing the template")
	}
	return nil
}

func (s *Service) validateTargetTemplate(ctx context.Context, organisationID string, r *ReportRow, targetTemplateID string) (*TemplateRow, error) {
	t, err := s.requireTemplate(ctx, organisationID, targetTemplateID)
	if err != nil {
		return nil, err
	}
	if t.ClientID != nil && *t.ClientID != r.ClientID {
		return nil, ScopeError("Report template is scoped to another client")
	}
	if t.SupersededAt != nil {
		return nil, domainErr("Superseded report templates cannot be applied. Choose the current revision instead.")
	}
	if r.TemplateID != nil && *r.TemplateID == t.ID {
		return nil, domainErr("This report already uses that template version")
	}
	return t, nil
}

func (s *Service) loadTemplateRef(ctx context.Context, organisationID string, id *string, version *int) *TemplateRef {
	if id == nil || *id == "" {
		return nil
	}
	var name string
	var ver int
	err := s.q(ctx).QueryRow(ctx, `select name, version from report_templates where id = $1 and organisation_id = $2 limit 1`, *id, organisationID).Scan(&name, &ver)
	if err != nil {
		v := 0
		if version != nil {
			v = *version
		}
		return &TemplateRef{ID: *id, Name: "Template", Version: v}
	}
	return &TemplateRef{ID: *id, Name: name, Version: ver}
}

func (s *Service) loadBaselineModel(ctx context.Context, in buildInput, currentTemplateID *string) *DocumentModel {
	if currentTemplateID == nil || *currentTemplateID == "" {
		return nil
	}
	curTpl, err := s.requireTemplate(ctx, in.OrganisationID, *currentTemplateID)
	if err != nil {
		return nil
	}
	in.Template = curTpl
	baseline, _, err := s.buildModel(ctx, in)
	if err != nil {
		return nil
	}
	return baseline
}

func wordCount(text string) int {
	return len(strings.Fields(text))
}

func sectionLabel(s ModelSection) string {
	if s.Definition.Title != nil && strings.TrimSpace(*s.Definition.Title) != "" {
		return strings.TrimSpace(*s.Definition.Title)
	}
	if s.Definition.Type != "" {
		return strings.ReplaceAll(s.Definition.Type, "_", " ")
	}
	return s.Definition.ID
}

func normaliseSectionMatchKey(secType, title string) string {
	return strings.ToLower(strings.TrimSpace(secType)) + "|" + strings.ToLower(strings.TrimSpace(title))
}

func isNarrativeSectionType(secType string) bool {
	switch secType {
	case "executive_summary", "prose", "reusable_content", "methodology",
		"confidentiality", "appendix", "glossary", "contacts", "compliance",
		"code", "image":
		return true
	default:
		return false
	}
}

func isStructuralSectionType(secType string) bool {
	switch secType {
	case "cover", "document_control", "table_of_contents", "page_break",
		"findings", "scope", "assets", "chart", "risk_matrix", "evidence",
		"severity_ratings", "recommendations", "compliance", cleanupSection, detectionSection:
		return true
	default:
		return false
	}
}

func findBaselineSection(baseline *DocumentModel, sec ModelSection) *ModelSection {
	if baseline == nil {
		return nil
	}
	for i := range baseline.Sections {
		if baseline.Sections[i].Definition.ID == sec.Definition.ID && baseline.Sections[i].Definition.Type == sec.Definition.Type {
			return &baseline.Sections[i]
		}
	}
	return nil
}

// isAuthoredSectionContent distinguishes author-written text or uploaded
// screenshots from untouched boilerplate inherited from the report's previous
// template, so moving v1 -> v2 picks up revised template wording while keeping
// every author edit.
func isAuthoredSectionContent(s ModelSection, current, baseline *DocumentModel) bool {
	base := findBaselineSection(baseline, s)
	if s.Definition.Type == "image" {
		curImg := SafeReportImage(s.Definition.Options["imageDataUri"])
		baseImg := ""
		if base != nil {
			baseImg = SafeReportImage(base.Definition.Options["imageDataUri"])
		}
		if curImg != "" && curImg != baseImg {
			return true
		}
		curCap := strings.TrimSpace(deref(s.Content))
		baseCap := ""
		if base != nil {
			baseCap = strings.TrimSpace(deref(base.Content))
		}
		return curCap != "" && curCap != baseCap
	}
	if s.Content == nil || strings.TrimSpace(*s.Content) == "" {
		return false
	}
	if isAutomaticSummary(s, current) {
		return false
	}
	if base != nil && strings.TrimSpace(deref(base.Content)) == strings.TrimSpace(*s.Content) {
		return false
	}
	return true
}

func hasAuthoredTitle(s ModelSection, baseline *DocumentModel) bool {
	if baseline == nil || s.Definition.Title == nil || strings.TrimSpace(*s.Definition.Title) == "" {
		return false
	}
	base := findBaselineSection(baseline, s)
	if base == nil {
		return false
	}
	return strings.TrimSpace(*s.Definition.Title) != strings.TrimSpace(deref(base.Definition.Title))
}

func isIntentionallyCleared(s ModelSection, baseline *DocumentModel) bool {
	if baseline == nil || s.Definition.Type == "executive_summary" || s.Definition.Type == "image" {
		return false
	}
	base := findBaselineSection(baseline, s)
	if base == nil || strings.TrimSpace(deref(base.Content)) == "" {
		return false
	}
	return s.Content != nil && strings.TrimSpace(*s.Content) == ""
}

func cloneOptionsMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func redactFindingList(findings []FindingModel, terms []string) []FindingModel {
	if len(terms) == 0 {
		return findings
	}
	out := make([]FindingModel, len(findings))
	for i, f := range findings {
		out[i] = redactFinding(f, terms)
	}
	return out
}

func redactScopeList(scope []ScopeRow, terms []string) []ScopeRow {
	if len(terms) == 0 {
		return scope
	}
	out := make([]ScopeRow, len(scope))
	for i, row := range scope {
		row.Name = RedactReportText(row.Name, terms)
		row.Value = RedactReportText(row.Value, terms)
		out[i] = row
	}
	return out
}

func redactAssetList(assets []AssetRow, terms []string) []AssetRow {
	if len(terms) == 0 {
		return assets
	}
	out := make([]AssetRow, len(assets))
	for i, row := range assets {
		row.Name = RedactReportText(row.Name, terms)
		row.Identifier = RedactReportText(row.Identifier, terms)
		out[i] = row
	}
	return out
}

func redactEvidenceList(evidence []EvidenceRow, terms []string) []EvidenceRow {
	if len(terms) == 0 {
		return evidence
	}
	out := make([]EvidenceRow, len(evidence))
	for i, row := range evidence {
		row.Filename = RedactReportText(row.Filename, terms)
		out[i] = row
	}
	return out
}

func redactRecommendationList(recs []Recommendation, terms []string) []Recommendation {
	if len(terms) == 0 {
		return recs
	}
	out := make([]Recommendation, len(recs))
	for i, row := range recs {
		row.Title = RedactReportText(row.Title, terms)
		row.Remediation = RedactReportText(row.Remediation, terms)
		out[i] = row
	}
	return out
}

// validateMergedSections checks the merged section list against the same
// 400-block, unique-ID, and aggregate image-pixel limits enforced by SaveDraft,
// so switching templates cannot create a draft that later fails to save.
func validateMergedSections(sections []ModelSection) error {
	defs := make([]SectionDefinition, len(sections))
	ids := make(map[string]bool, len(sections))
	for i, s := range sections {
		if strings.TrimSpace(s.Definition.ID) == "" || ids[s.Definition.ID] {
			return domainErr("Report section identifiers must be unique")
		}
		ids[s.Definition.ID] = true
		defs[i] = s.Definition
	}
	_, err := ParseReportSections(defs)
	return err
}

// mergeTemplateSwitch builds the switched DocumentModel and its human-readable
// preview diff while preserving author-written prose, custom section titles,
// and embedded screenshots (updating untouched boilerplate from the previous
// template to the target template's wording).
func mergeTemplateSwitch(current, fresh, baseline *DocumentModel, currentTerms, mergedTerms []string, currentRef *TemplateRef, targetRef TemplateRef) (*DocumentModel, TemplateSwitchPreview) {
	preview := TemplateSwitchPreview{
		CurrentTemplate:         currentRef,
		TargetTemplate:          targetRef,
		ExpectedRevision:        or(current.EditRevision, "initial"),
		KeptSections:            []TemplateSwitchSectionChange{},
		AddedSections:           []TemplateSwitchSectionChange{},
		PreservedCustomSections: []TemplateSwitchSectionChange{},
		RemovedEmptySections:    []TemplateSwitchSectionChange{},
		StyleChanges:            []string{},
		RedactionTermsAdded:     []string{},
	}

	prevTermSet := map[string]bool{}
	for _, t := range currentTerms {
		prevTermSet[t] = true
	}
	for _, t := range mergedTerms {
		if !prevTermSet[t] {
			preview.RedactionTermsAdded = append(preview.RedactionTermsAdded, t)
		}
	}

	// Match existing sections to target sections in two passes:
	// 1. Exact (Definition.ID, Definition.Type) match so an image and prose block
	//    sharing an ID never collide.
	// 2. Unique executive_summary match or case-insensitive (type, title) match
	//    for narrative/written sections.
	matchedExisting := make([]bool, len(current.Sections))
	targetToExisting := make([]int, len(fresh.Sections))
	targetTypes := map[string]bool{}
	for i, ts := range fresh.Sections {
		targetToExisting[i] = -1
		targetTypes[ts.Definition.Type] = true
	}

	for ti, ts := range fresh.Sections {
		for ei, es := range current.Sections {
			if matchedExisting[ei] {
				continue
			}
			if es.Definition.ID == ts.Definition.ID && es.Definition.Type == ts.Definition.Type {
				matchedExisting[ei] = true
				targetToExisting[ti] = ei
				break
			}
		}
	}

	for ti, ts := range fresh.Sections {
		if targetToExisting[ti] >= 0 {
			continue
		}
		if ts.Definition.Type == "executive_summary" {
			for ei, es := range current.Sections {
				if matchedExisting[ei] || es.Definition.Type != "executive_summary" {
					continue
				}
				matchedExisting[ei] = true
				targetToExisting[ti] = ei
				break
			}
			continue
		}
		if !isNarrativeSectionType(ts.Definition.Type) {
			continue
		}
		tKey := normaliseSectionMatchKey(ts.Definition.Type, sectionLabel(ts))
		for ei, es := range current.Sections {
			if matchedExisting[ei] || !isNarrativeSectionType(es.Definition.Type) {
				continue
			}
			if normaliseSectionMatchKey(es.Definition.Type, sectionLabel(es)) == tKey {
				matchedExisting[ei] = true
				targetToExisting[ti] = ei
				break
			}
		}
	}

	next := fresh.clone()
	// Keep the current report's findings, scope, assets, evidence, counts, and
	// recommendations so switching templates never silently pulls in unreviewed
	// engagement changes (Refresh findings stays explicit).
	next.Findings = redactFindingList(current.Findings, mergedTerms)
	next.Scope = redactScopeList(current.Scope, mergedTerms)
	next.Assets = redactAssetList(current.Assets, mergedTerms)
	next.Evidence = redactEvidenceList(current.Evidence, mergedTerms)
	next.SeverityCounts = append(Counts(nil), current.SeverityCounts...)
	next.Recommendations = redactRecommendationList(current.Recommendations, mergedTerms)

	// Preserve report title in DocumentControl.
	next.Title = RedactReportText(current.Title, mergedTerms)
	for i, row := range next.DocumentControl {
		if row.Field == documentTitleLabel {
			next.DocumentControl[i].Value = next.Title
		}
	}

	// Preserve OSAI exam candidate details when moving between exam templates.
	if current.Exam != nil && next.Exam != nil {
		examCopy := *next.Exam
		if strings.TrimSpace(current.Exam.CandidateName) != "" {
			examCopy.CandidateName = current.Exam.CandidateName
		}
		if strings.TrimSpace(current.Exam.CandidateEmail) != "" {
			examCopy.CandidateEmail = current.Exam.CandidateEmail
		}
		if strings.TrimSpace(current.Exam.OSID) != "" {
			examCopy.OSID = current.Exam.OSID
		}
		next.Exam = &examCopy
	}

	usedIDs := map[string]bool{}
	mergedSections := make([]ModelSection, 0, len(fresh.Sections)+len(current.Sections))
	for ti, ts := range fresh.Sections {
		ei := targetToExisting[ti]
		if ei < 0 {
			out := ts
			if out.Definition.Type == "executive_summary" && isAutomaticSummary(out, fresh) {
				auto := true
				out.AutoSummary = &auto
				out.Content = ptr(DefaultExecutiveSummary(next.SeverityCounts, next.Findings))
			}
			mergedSections = append(mergedSections, out)
			usedIDs[out.Definition.ID] = true
			preview.AddedSections = append(preview.AddedSections, TemplateSwitchSectionChange{
				ID:    out.Definition.ID,
				Title: sectionLabel(out),
				Type:  out.Definition.Type,
			})
			continue
		}

		es := current.Sections[ei]
		out := ts
		if hasAuthoredTitle(es, baseline) {
			titleCopy := *es.Definition.Title
			out.Definition.Title = &titleCopy
		}
		if isAuthoredSectionContent(es, current, baseline) {
			words := 0
			if es.Content != nil && strings.TrimSpace(*es.Content) != "" {
				content := *es.Content
				out.Content = &content
				words = wordCount(content)
			}
			if es.Definition.Type == "image" {
				if img := SafeReportImage(es.Definition.Options["imageDataUri"]); img != "" {
					opts := cloneOptionsMap(out.Definition.Options)
					if opts == nil {
						opts = map[string]any{}
					}
					opts["imageDataUri"] = img
					out.Definition.Options = opts
				}
			}
			if es.Definition.Type == "code" {
				if lang, ok := es.Definition.Options["language"].(string); ok && strings.TrimSpace(lang) != "" {
					opts := cloneOptionsMap(out.Definition.Options)
					if opts == nil {
						opts = map[string]any{}
					}
					opts["language"] = lang
					out.Definition.Options = opts
				}
			}
			if out.Definition.Type == "executive_summary" {
				auto := false
				out.AutoSummary = &auto
			}
			preview.TotalPreservedWords += words
			preview.KeptSections = append(preview.KeptSections, TemplateSwitchSectionChange{
				ID:             out.Definition.ID,
				Title:          sectionLabel(out),
				Type:           out.Definition.Type,
				PreservedWords: words,
			})
		} else if isIntentionallyCleared(es, baseline) {
			empty := ""
			out.Content = &empty
			preview.KeptSections = append(preview.KeptSections, TemplateSwitchSectionChange{
				ID:    out.Definition.ID,
				Title: sectionLabel(out),
				Type:  out.Definition.Type,
			})
		} else if out.Definition.Type == "executive_summary" && isAutomaticSummary(out, fresh) {
			auto := true
			out.AutoSummary = &auto
			out.Content = ptr(DefaultExecutiveSummary(next.SeverityCounts, next.Findings))
			preview.KeptSections = append(preview.KeptSections, TemplateSwitchSectionChange{
				ID:    out.Definition.ID,
				Title: sectionLabel(out),
				Type:  out.Definition.Type,
			})
		} else {
			preview.KeptSections = append(preview.KeptSections, TemplateSwitchSectionChange{
				ID:    out.Definition.ID,
				Title: sectionLabel(out),
				Type:  out.Definition.Type,
			})
		}
		mergedSections = append(mergedSections, out)
		usedIDs[out.Definition.ID] = true
	}

	// Preserve every unmatched existing section containing author-written prose
	// or an author-uploaded image so switching templates does not drop authored
	// work. If an unmatched structural section (such as findings or scope) had
	// custom intro text and the target already contains that structural block,
	// preserve the text as a prose section instead of duplicating its table.
	for ei, es := range current.Sections {
		if matchedExisting[ei] {
			continue
		}
		if isAuthoredSectionContent(es, current, baseline) || hasAuthoredTitle(es, baseline) {
			kept := es
			if isStructuralSectionType(kept.Definition.Type) && targetTypes[kept.Definition.Type] {
				title := sectionLabel(kept)
				kept.Definition.Type = "prose"
				kept.Definition.Title = &title
				kept.Definition.Options = nil
			}
			if usedIDs[kept.Definition.ID] {
				baseID := kept.Definition.ID
				for n := 1; ; n++ {
					candidate := fmt.Sprintf("%s-preserved-%d", baseID, n)
					if !usedIDs[candidate] {
						kept.Definition.ID = candidate
						break
					}
				}
			}
			usedIDs[kept.Definition.ID] = true
			words := wordCount(deref(kept.Content))
			preview.TotalPreservedWords += words
			mergedSections = append(mergedSections, kept)
			preview.PreservedCustomSections = append(preview.PreservedCustomSections, TemplateSwitchSectionChange{
				ID:             kept.Definition.ID,
				Title:          sectionLabel(kept),
				Type:           kept.Definition.Type,
				PreservedWords: words,
			})
			continue
		}
		preview.RemovedEmptySections = append(preview.RemovedEmptySections, TemplateSwitchSectionChange{
			ID:    es.Definition.ID,
			Title: sectionLabel(es),
			Type:  es.Definition.Type,
		})
	}

	next.Sections = redactSections(mergedSections, mergedTerms)
	redactDocumentMetadata(next, mergedTerms)

	// Record human-readable style and metadata differences for the preview.
	addStyle := func(msg string) {
		preview.StyleChanges = append(preview.StyleChanges, msg)
	}
	if current.Classification != next.Classification {
		addStyle(fmt.Sprintf("Classification changes: %s -> %s (verify before export)", orDefault(current.Classification, "none"), orDefault(next.Classification, "none")))
	}
	if current.OrganisationName != next.OrganisationName {
		addStyle(fmt.Sprintf("Cover organisation name: %s -> %s", current.OrganisationName, next.OrganisationName))
	}
	if deref(current.Tagline) != deref(next.Tagline) {
		addStyle("Cover tagline updated")
	}
	if deref(current.LogoDataURI) != deref(next.LogoDataURI) || deref(current.ClientLogoDataURI) != deref(next.ClientLogoDataURI) {
		addStyle("Cover logos updated")
	}
	if deref(current.Address) != deref(next.Address) {
		addStyle("Cover address updated")
	}
	if current.Theme.PrimaryColour != next.Theme.PrimaryColour || current.Theme.AccentColour != next.Theme.AccentColour {
		addStyle(fmt.Sprintf("Brand colours: %s / %s -> %s / %s",
			current.Theme.PrimaryColour, current.Theme.AccentColour,
			next.Theme.PrimaryColour, next.Theme.AccentColour))
	}
	if current.Theme.BodyFont != next.Theme.BodyFont || current.Theme.HeadingFont != next.Theme.HeadingFont || current.Theme.BodySize != next.Theme.BodySize {
		addStyle(fmt.Sprintf("Typography: %s / %s (%.0fpt) -> %s / %s (%.0fpt)",
			current.Theme.HeadingFont, current.Theme.BodyFont, current.Theme.BodySize,
			next.Theme.HeadingFont, next.Theme.BodyFont, next.Theme.BodySize))
	}
	curPageSize := orDefault(deref(current.Theme.PageSize), "LETTER")
	nextPageSize := orDefault(deref(next.Theme.PageSize), "LETTER")
	if curPageSize != nextPageSize {
		addStyle(fmt.Sprintf("Page size: %s -> %s", curPageSize, nextPageSize))
	}
	if current.Theme.ShowPageNumbers != next.Theme.ShowPageNumbers {
		addStyle("Page numbering updated")
	}
	if deref(current.Theme.HeaderLeft) != deref(next.Theme.HeaderLeft) || deref(current.Theme.HeaderRight) != deref(next.Theme.HeaderRight) || deref(current.Theme.FooterLeft) != deref(next.Theme.FooterLeft) {
		addStyle("Running headers or footer updated")
	}
	if deref(current.Theme.Watermark) != deref(next.Theme.Watermark) {
		addStyle(fmt.Sprintf("Watermark: %s -> %s", orDefault(deref(current.Theme.Watermark), "none"), orDefault(deref(next.Theme.Watermark), "none")))
	}
	if deref(current.Theme.CustomCSS) != deref(next.Theme.CustomCSS) {
		addStyle("Custom CSS updated")
	}
	if !slices.Equal(current.Contacts, next.Contacts) {
		addStyle("Report contact details updated")
	}
	if !slices.Equal(current.Signatures, next.Signatures) {
		addStyle(fmt.Sprintf("Signature blocks: %d -> %d", len(current.Signatures), len(next.Signatures)))
	}
	if current.Exam != nil && next.Exam == nil {
		addStyle("Removed exam submission metadata (target template is not an exam template)")
	} else if current.Exam == nil && next.Exam != nil {
		addStyle("Added exam submission metadata")
	}
	if len(preview.RedactionTermsAdded) > 0 {
		addStyle(fmt.Sprintf("Added %d redaction term(s) from target template (matching words in preserved sections will be redacted)", len(preview.RedactionTermsAdded)))
	}

	return next, preview
}

// PreviewTemplateSwitch computes a non-destructive preview of moving a draft
// report to targetTemplateID, without changing the database.
func (s *Service) PreviewTemplateSwitch(ctx context.Context, a Actor, reportID, targetTemplateID string) (*TemplateSwitchPreview, error) {
	r, err := s.requireReport(ctx, a.OrganisationID, reportID)
	if err != nil {
		return nil, err
	}
	e, err := s.requireEngagement(ctx, a.OrganisationID, r.EngagementID)
	if err != nil {
		return nil, err
	}
	if err := assertWritable(deref(e.Status), e.ArchivedAt); err != nil {
		return nil, err
	}
	v, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, false)
	if err != nil {
		return nil, err
	}
	if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, false); err != nil {
		return nil, err
	}
	if err := assertTemplateSwitchable(r, v); err != nil {
		return nil, err
	}
	target, err := s.validateTargetTemplate(ctx, a.OrganisationID, r, targetTemplateID)
	if err != nil {
		return nil, err
	}
	currentModel, err := parseModel(v.Content)
	if err != nil {
		return nil, err
	}
	bi := buildInput{
		ActorID:       a.UserID,
		PreviousTerms: v.RedactionTerms, OrganisationID: a.OrganisationID, ReportID: r.ID,
		ReportVersionID: v.ID, Version: v.Version, Title: r.Title, Engagement: e, Template: target, Kind: r.Kind,
		RetainedSnapshot: currentModel,
	}
	freshModel, mergedTerms, err := s.buildModel(ctx, bi)
	if err != nil {
		return nil, err
	}
	baselineModel := s.loadBaselineModel(ctx, bi, r.TemplateID)
	currentRef := s.loadTemplateRef(ctx, a.OrganisationID, r.TemplateID, r.TemplateVersion)
	targetRef := TemplateRef{ID: target.ID, Name: target.Name, Version: target.Version}
	merged, preview := mergeTemplateSwitch(currentModel, freshModel, baselineModel, v.RedactionTerms, mergedTerms, currentRef, targetRef)
	if err := validateMergedSections(merged.Sections); err != nil {
		return nil, err
	}
	return &preview, nil
}

// SwitchTemplate moves an editable draft report to a revised or different
// template, keeping authored prose and screenshots and saving a reversible undo
// snapshot.
func (s *Service) SwitchTemplate(ctx context.Context, meta audit.RequestMeta, a Actor, reportID, targetTemplateID, expectedRevision string) (*DocumentModel, error) {
	var out *DocumentModel
	err := s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		v, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, true)
		if err != nil {
			return err
		}
		if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, true); err != nil {
			return err
		}
		if err := assertTemplateSwitchable(r, v); err != nil {
			return err
		}
		target, err := s.validateTargetTemplate(ctx, a.OrganisationID, r, targetTemplateID)
		if err != nil {
			return err
		}
		currentModel, err := parseModel(v.Content)
		if err != nil {
			return err
		}
		if or(currentModel.EditRevision, "initial") != expectedRevision {
			return domainErr("This draft changed in another window. Reload before changing the template.")
		}
		e, err := s.requireEngagement(ctx, a.OrganisationID, r.EngagementID)
		if err != nil {
			return err
		}
		bi := buildInput{
			ActorID:       a.UserID,
			PreviousTerms: v.RedactionTerms, OrganisationID: a.OrganisationID, ReportID: r.ID,
			ReportVersionID: v.ID, Version: v.Version, Title: r.Title, Engagement: e, Template: target, Kind: r.Kind,
			RetainedSnapshot: currentModel,
		}
		freshModel, mergedTerms, err := s.buildModel(ctx, bi)
		if err != nil {
			return err
		}
		baselineModel := s.loadBaselineModel(ctx, bi, r.TemplateID)
		currentRef := s.loadTemplateRef(ctx, a.OrganisationID, r.TemplateID, r.TemplateVersion)
		targetRef := TemplateRef{ID: target.ID, Name: target.Name, Version: target.Version}
		merged, preview := mergeTemplateSwitch(currentModel, freshModel, baselineModel, v.RedactionTerms, mergedTerms, currentRef, targetRef)
		if err := validateMergedSections(merged.Sections); err != nil {
			return err
		}
		if err := s.attachRecords(ctx, a.OrganisationID, e.ID, merged, currentModel, mergedTerms); err != nil {
			return err
		}
		newEditRev := uuid.NewString()
		merged.EditRevision = &newEditRev

		fromName := ""
		if currentRef != nil {
			fromName = currentRef.Name
		}
		now := s.now()
		undoRec := templateSwitchUndoRecord{
			FromTemplateID:         r.TemplateID,
			FromTemplateName:       fromName,
			FromTemplateVersion:    r.TemplateVersion,
			ToTemplateID:           target.ID,
			ToTemplateName:         target.Name,
			ToTemplateVersion:      target.Version,
			SwitchedAt:             db.JSTime(now),
			SwitchedBy:             a.UserID,
			PreviousContent:        v.Content,
			PreviousRedactionTerms: append([]string{}, v.RedactionTerms...),
			AppliedEditRevision:    newEditRev,
		}
		undoJSON, err := json.Marshal(undoRec)
		if err != nil {
			return err
		}
		stored, err := json.Marshal(merged)
		if err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update report_versions
set content = $1, redaction_terms = $2, template_id = $3, template_version = $4, template_switch_undo = $5,
    render_status = 'not_requested', render_error = null, render_token = null, render_attempt_token = null, rendered_at = null,
    export_keys = '{}'::jsonb, export_checksums = '{}'::jsonb, storage_key_pdf = null, storage_key_docx = null, checksum = null,
    approved_by = null, approved_at = null, client_approved_by = null, client_approved_at = null
where id = $6 and organisation_id = $7`, stored, mergedTerms, target.ID, target.Version, undoJSON, v.ID, a.OrganisationID); err != nil {
			return err
		}
		if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded by a template switch"); err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update reports
set template_id = $1, template_version = $2, updated_at = $3
where id = $4 and organisation_id = $5`, target.ID, target.Version, now, r.ID, a.OrganisationID); err != nil {
			return err
		}
		out = merged
		return s.audit(ctx, meta, a, "report.template_switched", "report", r.ID, map[string]any{
			"version":                 v.Version,
			"fromTemplateId":          deref(r.TemplateID),
			"fromTemplateVersion":     r.TemplateVersion,
			"toTemplateId":            target.ID,
			"toTemplateVersion":       target.Version,
			"keptSections":            len(preview.KeptSections),
			"addedSections":           len(preview.AddedSections),
			"preservedCustomSections": len(preview.PreservedCustomSections),
			"totalPreservedWords":     preview.TotalPreservedWords,
		}, nil, nil)
	})
	return out, err
}

// UndoTemplateSwitch restores the exact pre-switch template, content, and
// redaction terms on an editable draft report.
func (s *Service) UndoTemplateSwitch(ctx context.Context, meta audit.RequestMeta, a Actor, reportID, expectedRevision string) (*DocumentModel, error) {
	var out *DocumentModel
	err := s.DB.Tx(ctx, func(ctx context.Context) error {
		r, err := s.lockReportAndWritableEngagement(ctx, a.OrganisationID, reportID)
		if err != nil {
			return err
		}
		v, err := s.requireCurrentVersion(ctx, a.OrganisationID, r, true)
		if err != nil {
			return err
		}
		if err := s.reconcileStaleRender(ctx, a.OrganisationID, v, true); err != nil {
			return err
		}
		if err := assertTemplateSwitchable(r, v); err != nil {
			return err
		}
		undo := parseTemplateSwitchUndo(v.TemplateSwitchUndo)
		if undo == nil {
			return domainErr("No template switch is available to undo on this draft")
		}
		currentModel, err := parseModel(v.Content)
		if err != nil {
			return err
		}
		if or(currentModel.EditRevision, "initial") != expectedRevision {
			return domainErr("This draft changed in another window. Reload before undoing the template switch.")
		}
		if or(currentModel.EditRevision, "initial") != undo.AppliedEditRevision {
			return domainErr("This draft was edited after the template switch, so it cannot be undone automatically")
		}
		restored, err := parseModel(undo.PreviousContent)
		if err != nil {
			return err
		}
		restored.EditRevision = ptr(uuid.NewString())
		stored, err := json.Marshal(restored)
		if err != nil {
			return err
		}
		prevTerms := undo.PreviousRedactionTerms
		if prevTerms == nil {
			prevTerms = []string{}
		}
		now := s.now()
		if _, err := s.q(ctx).Exec(ctx, `update report_versions
set content = $1, redaction_terms = $2, template_id = $3, template_version = $4, template_switch_undo = null,
    render_status = 'not_requested', render_error = null, render_token = null, render_attempt_token = null, rendered_at = null,
    export_keys = '{}'::jsonb, export_checksums = '{}'::jsonb, storage_key_pdf = null, storage_key_docx = null, checksum = null,
    approved_by = null, approved_at = null, client_approved_by = null, client_approved_at = null
where id = $5 and organisation_id = $6`, stored, prevTerms, undo.FromTemplateID, undo.FromTemplateVersion, v.ID, a.OrganisationID); err != nil {
			return err
		}
		if err := s.cancelPendingReportJobs(ctx, a.OrganisationID, v.ID, "Superseded by undoing a template switch"); err != nil {
			return err
		}
		if _, err := s.q(ctx).Exec(ctx, `update reports
set template_id = $1, template_version = $2, updated_at = $3
where id = $4 and organisation_id = $5`, undo.FromTemplateID, undo.FromTemplateVersion, now, r.ID, a.OrganisationID); err != nil {
			return err
		}
		out = restored
		return s.audit(ctx, meta, a, "report.template_switch_undone", "report", r.ID, map[string]any{
			"version":             v.Version,
			"restoredTemplateId":  deref(undo.FromTemplateID),
			"revertedTemplateId":  undo.ToTemplateID,
			"revertedTemplateVer": undo.ToTemplateVersion,
		}, nil, nil)
	})
	return out, err
}
