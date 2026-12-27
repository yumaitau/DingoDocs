package reports

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Ports of src/lib/reports/document-blocks.ts, src/lib/reports/model-layout.ts,
// src/server/services/report-client-view.ts (pure part) and report-diff.ts.

// ReportableFindingStatuses mirrors reportableFindingStatuses.
var ReportableFindingStatuses = []string{
	"qa_approved", "published", "remediation_in_progress", "ready_for_retest",
	"retested", "resolved", "risk_accepted", "closed",
}

var clientVisibleFindingStatuses = []string{
	"published", "remediation_in_progress", "ready_for_retest", "retested",
	"resolved", "risk_accepted", "closed",
}

var severityOrder = []string{"critical", "high", "medium", "low", "informational"}

// DefaultExecutiveSummary mirrors defaultExecutiveSummary.
func DefaultExecutiveSummary(counts Counts, findings []FindingModel) string {
	total := len(findings)
	if total == 0 {
		return "No confirmed findings were identified within the approved scope and testing window."
	}
	var parts []string
	for _, s := range severityOrder {
		if n := counts.Get(s); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	var top []string
	for i, f := range findings {
		if i >= 5 {
			break
		}
		top = append(top, fmt.Sprintf("%s (%s): %s", f.Identifier, f.Severity, f.Title))
	}
	plural := "s"
	if total == 1 {
		plural = ""
	}
	return fmt.Sprintf("This assessment identified %d finding%s (%s). Highest priority items: %s.",
		total, plural, strings.Join(parts, ", "), strings.Join(top, "; "))
}

func severityCountsFor(findings []FindingModel) Counts {
	out := Counts{}
	for _, s := range severityOrder {
		n := 0
		for _, f := range findings {
			if f.Severity == s {
				n++
			}
		}
		out = append(out, Count{Key: s, Value: n})
	}
	return out
}

func recommendationsFor(findings []FindingModel) []Recommendation {
	out := []Recommendation{}
	for _, f := range findings {
		if deref(f.Remediation) != "" {
			out = append(out, Recommendation{Identifier: f.Identifier, Title: f.Title, Severity: f.Severity, Remediation: deref(f.Remediation)})
		}
	}
	return out
}

func clientConditionMatches(c *ReportCondition, context map[string]bool) bool {
	if c == nil {
		return true
	}
	value, ok := context[c.Field]
	if !ok {
		return true
	}
	switch c.Operator {
	case "truthy":
		return value
	case "not_equals":
		b, isBool := c.Value.(bool)
		return !isBool || b != value
	}
	b, isBool := c.Value.(bool)
	return isBool && b == value
}

// FilterClientReportModel mirrors filterClientReportModel.
func FilterClientReportModel(model *DocumentModel, allowedIdentifiers, allowedEvidenceSHA256 map[string]bool) *DocumentModel {
	out := model.clone()
	visible := []FindingModel{}
	for _, f := range model.Findings {
		if allowedIdentifiers[f.Identifier] {
			visible = append(visible, f)
		}
	}
	counts := severityCountsFor(visible)
	visibleEvidence := []EvidenceRow{}
	for _, e := range model.Evidence {
		if e.Classification == "client_visible" && allowedEvidenceSHA256[e.SHA256] {
			visibleEvidence = append(visibleEvidence, e)
		}
	}
	visibleTerms := map[string]bool{}
	for _, f := range visible {
		visibleTerms[strings.ToLower(strings.TrimSpace(f.Identifier))] = true
		visibleTerms[strings.ToLower(strings.TrimSpace(f.Title))] = true
	}
	var withheld []string
	for _, f := range model.Findings {
		if allowedIdentifiers[f.Identifier] {
			continue
		}
		for _, term := range []string{f.Identifier, f.Title} {
			trimmed := strings.TrimSpace(term)
			if trimmed != "" && !visibleTerms[strings.ToLower(trimmed)] {
				withheld = append(withheld, trimmed)
			}
		}
	}
	generated := DefaultExecutiveSummary(model.SeverityCounts, model.Findings)
	context := map[string]bool{
		"hasFindings": len(visible) > 0,
		"hasEvidence": len(visibleEvidence) > 0,
		"hasCritical": counts.Get("critical") > 0,
		"hasHigh":     counts.Get("high") > 0,
	}
	sections := []ModelSection{}
	for _, s := range out.Sections {
		if !clientConditionMatches(s.Definition.Condition, context) {
			continue
		}
		auto := false
		if s.AutoSummary != nil {
			auto = *s.AutoSummary
		} else {
			auto = s.Content != nil && *s.Content == generated
		}
		if s.Definition.Title != nil && *s.Definition.Title != "" && len(withheld) > 0 {
			s.Definition.Title = ptr(RedactReportText(*s.Definition.Title, withheld))
		}
		if s.Definition.Type == "executive_summary" && auto {
			s.Content = ptr(DefaultExecutiveSummary(counts, visible))
		} else if deref(s.Content) != "" && len(withheld) > 0 {
			s.Content = ptr(RedactReportText(*s.Content, withheld))
		}
		sections = append(sections, s)
	}
	out.Sections = sections
	out.Findings = cloneFindings(visible)
	out.Recommendations = recommendationsFor(visible)
	out.SeverityCounts = counts
	out.Evidence = visibleEvidence
	return out
}

func cloneFindings(in []FindingModel) []FindingModel {
	b, _ := json.Marshal(in)
	var out []FindingModel
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = []FindingModel{}
	}
	return out
}

// ---- diff (report-diff.ts) ----------------------------------------------

// VersionDiff mirrors ReportVersionDiff.
type VersionDiff struct {
	Added           []string `json:"added"`
	Removed         []string `json:"removed"`
	Changed         []string `json:"changed"`
	ChangedSections []string `json:"changedSections"`
}

func emptyList[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func findingSignature(f FindingModel) string {
	kev := false
	if f.KEV != nil {
		kev = *f.KEV
	}
	b, _ := json.Marshal([]any{
		f.Title, f.Severity, f.Status, deref(f.ExecutiveSummary), deref(f.TechnicalDetail),
		deref(f.ReproductionSteps), deref(f.ProofOfConcept), deref(f.BusinessImpact),
		deref(f.TechnicalImpact), deref(f.Remediation), deref(f.CVSSScore), deref(f.CVSSVector),
		emptyList(f.References), emptyList(f.Mappings), emptyList(f.AffectedAssets), deref(f.CWE),
		deref(f.OWASP), emptyList(f.AttackTechniques), deref(f.CVE), deref(f.EPSSScore), kev,
		emptyList(f.ComplianceTags),
	})
	return string(b)
}

// DiffReportVersions mirrors diffReportVersions.
func DiffReportVersions(left, right *DocumentModel) VersionDiff {
	leftMap := map[string]FindingModel{}
	for _, f := range left.Findings {
		leftMap[f.Identifier] = f
	}
	rightMap := map[string]FindingModel{}
	for _, f := range right.Findings {
		rightMap[f.Identifier] = f
	}
	d := VersionDiff{Added: []string{}, Removed: []string{}, Changed: []string{}, ChangedSections: []string{}}
	for id := range rightMap {
		if _, ok := leftMap[id]; !ok {
			d.Added = append(d.Added, id)
		}
	}
	for id, lf := range leftMap {
		rf, ok := rightMap[id]
		if !ok {
			d.Removed = append(d.Removed, id)
			continue
		}
		if findingSignature(lf) != findingSignature(rf) {
			d.Changed = append(d.Changed, id)
		}
	}
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	sort.Strings(d.Changed)
	type prev struct{ title, content, typ string }
	leftSections := map[string]prev{}
	var leftOrder []string
	for _, s := range left.Sections {
		if _, seen := leftSections[s.Definition.ID]; !seen {
			leftOrder = append(leftOrder, s.Definition.ID)
		}
		leftSections[s.Definition.ID] = prev{or(s.Definition.Title, s.Definition.Type), deref(s.Content), s.Definition.Type}
	}
	var changed []string
	for _, s := range right.Sections {
		title := or(s.Definition.Title, s.Definition.Type)
		p, ok := leftSections[s.Definition.ID]
		if !ok || p.content != deref(s.Content) || p.title != title || p.typ != s.Definition.Type {
			changed = append(changed, title)
		}
	}
	for _, id := range leftOrder {
		found := false
		for _, s := range right.Sections {
			if s.Definition.ID == id {
				found = true
				break
			}
		}
		if !found {
			changed = append(changed, leftSections[id].title)
		}
	}
	seen := map[string]bool{}
	for _, c := range changed {
		if !seen[c] {
			seen[c] = true
			d.ChangedSections = append(d.ChangedSections, c)
		}
	}
	return d
}

// ---- document blocks -----------------------------------------------------

type fieldBlock struct{ Label, Text string }

// FindingFieldBlocks mirrors findingFieldBlocks.
func FindingFieldBlocks(f FindingModel) []fieldBlock {
	list := func(v []string) string {
		var out []string
		for _, s := range v {
			if s != "" {
				out = append(out, s)
			}
		}
		return strings.Join(out, "\n")
	}
	mappings := func(raw []json.RawMessage) string {
		var out []string
		for _, entry := range raw {
			var item any
			_ = json.Unmarshal(entry, &item)
			m, ok := item.(map[string]any)
			if !ok {
				if item == nil {
					out = append(out, "null")
				} else {
					out = append(out, fmt.Sprint(item))
				}
				continue
			}
			var parts []string
			for _, k := range []string{"framework", "reference", "title"} {
				if s, ok := m[k].(string); ok && s != "" {
					parts = append(parts, s)
				} else if v, ok := m[k]; ok && truthy(v) {
					parts = append(parts, fmt.Sprint(v))
				}
			}
			if line := strings.Join(parts, " — "); line != "" {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	kev := ""
	if f.KEV != nil {
		kev = "No"
		if *f.KEV {
			kev = "Yes"
		}
	}
	return []fieldBlock{
		{"Technical detail", deref(f.TechnicalDetail)},
		{"Reproduction steps", deref(f.ReproductionSteps)},
		{"Proof of concept", deref(f.ProofOfConcept)},
		{"Business impact", deref(f.BusinessImpact)},
		{"Technical impact", deref(f.TechnicalImpact)},
		{"Remediation", deref(f.Remediation)},
		{"References", list(f.References)},
		{"Mappings", mappings(f.Mappings)},
		{"Affected assets", list(f.AffectedAssets)},
		{"CWE", deref(f.CWE)},
		{"OWASP", deref(f.OWASP)},
		{"Attack techniques", list(f.AttackTechniques)},
		{"CVE", deref(f.CVE)},
		{"EPSS score", deref(f.EPSSScore)},
		{"KEV", kev},
		{"Compliance tags", list(f.ComplianceTags)},
	}
}

// recordedFieldBlocks drops the fields nobody filled in, so documents do not
// show a run of labels with nothing under them.
func recordedFieldBlocks(f FindingModel) []fieldBlock {
	var out []fieldBlock
	for _, fb := range FindingFieldBlocks(f) {
		if strings.TrimSpace(fb.Text) != "" {
			out = append(out, fb)
		}
	}
	return out
}

type textBlock struct {
	code bool
	text string
}

// splitFences separates ``` fenced code from prose, matching the finding
// editor: a line starting with ``` opens or closes a block, and an unclosed
// block runs to the end. Text without fences comes back unchanged.
func splitFences(text string) []textBlock {
	if !strings.Contains(text, "```") {
		return []textBlock{{text: text}}
	}
	var out []textBlock
	var lines []string
	code := false
	flush := func() {
		if joined := strings.Join(lines, "\n"); strings.TrimSpace(joined) != "" {
			out = append(out, textBlock{code, strings.Trim(joined, "\n")})
		}
		lines = nil
	}
	for _, line := range normaliseLines(text) {
		if strings.HasPrefix(line, "```") {
			flush()
			code = !code
			continue
		}
		lines = append(lines, line)
	}
	flush()
	return out
}

// SeverityChartRows mirrors severityChartRows.
func SeverityChartRows(c Counts) [][]string {
	rows := [][]string{}
	for _, e := range c {
		rows = append(rows, []string{e.Key, fmt.Sprint(e.Value)})
	}
	return rows
}

// RiskMatrixTable mirrors riskMatrixTable.
func RiskMatrixTable(m *RiskMatrix) ([]string, [][]string) {
	impacts := append([]RiskAxis(nil), m.Impact...)
	likelihoods := append([]RiskAxis(nil), m.Likelihood...)
	sort.SliceStable(impacts, func(i, j int) bool { return impacts[i].Order < impacts[j].Order })
	sort.SliceStable(likelihoods, func(i, j int) bool { return likelihoods[i].Order < likelihoods[j].Order })
	headers := []string{`Likelihood \ Impact`}
	for _, i := range impacts {
		headers = append(headers, i.Label)
	}
	rows := [][]string{}
	for _, l := range likelihoods {
		row := []string{l.Label}
		for _, i := range impacts {
			cell := ""
			for _, r := range m.Ratings {
				if r.Likelihood == l.Key && r.Impact == i.Key {
					cell = fmt.Sprintf("%s (%s)", r.Label, r.Severity)
					break
				}
			}
			row = append(row, cell)
		}
		rows = append(rows, row)
	}
	return headers, rows
}

type structured struct {
	kind    string // table | list
	headers []string
	rows    [][]string
	items   []string
}

func titleFor(t string) string {
	words := strings.Split(strings.ReplaceAll(t, "_", " "), " ")
	for i, w := range words {
		if w != "" {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func sectionTitle(d SectionDefinition) string { return or(d.Title, titleFor(d.Type)) }

const signaturesTitle = "Approvals and signatures"

// inContents reports whether a section type is listed in the contents.
func inContents(t string) bool {
	return t != "cover" && t != "page_break" && t != "table_of_contents"
}

func structuredSection(m *DocumentModel, t string) *structured {
	switch t {
	case "table_of_contents":
		items := []string{}
		n := 0
		for _, s := range m.Sections {
			if !inContents(s.Definition.Type) {
				continue
			}
			n++
			items = append(items, fmt.Sprintf("%d. %s", n, sectionTitle(s.Definition)))
		}
		if len(m.Signatures) > 0 {
			items = append(items, fmt.Sprintf("%d. %s", n+1, signaturesTitle))
		}
		return &structured{kind: "list", items: items}
	case "document_control":
		rows := [][]string{}
		for _, r := range m.DocumentControl {
			rows = append(rows, []string{r.Field, r.Value})
		}
		return &structured{kind: "table", headers: []string{"Field", "Value"}, rows: rows}
	case "severity_ratings":
		rows := [][]string{}
		for _, r := range m.SeverityRatings {
			rows = append(rows, []string{r.Severity, r.CVSS, r.Meaning})
		}
		return &structured{kind: "table", headers: []string{"Severity", "CVSS", "Meaning"}, rows: rows}
	case "recommendations":
		rows := [][]string{}
		for _, r := range m.Recommendations {
			rows = append(rows, []string{r.Identifier, r.Title, r.Severity, r.Remediation})
		}
		return &structured{kind: "table", headers: []string{"ID", "Finding", "Severity", "Recommendation"}, rows: rows}
	case "glossary":
		rows := [][]string{}
		for _, r := range m.Glossary {
			rows = append(rows, []string{r.Term, r.Definition})
		}
		return &structured{kind: "table", headers: []string{"Term", "Definition"}, rows: rows}
	case "contacts":
		rows := [][]string{}
		for _, r := range m.Contacts {
			rows = append(rows, []string{r.Role, r.Name, deref(r.Email), deref(r.Phone)})
		}
		return &structured{kind: "table", headers: []string{"Role", "Name", "Email", "Phone"}, rows: rows}
	}
	return nil
}

// LayoutFromReport mirrors layoutFromReport (model -> editor definition).
func LayoutFromReport(m *DocumentModel) TemplateDefinition {
	sections := []SectionDefinition{}
	for _, s := range m.Sections {
		d := s.Definition
		d.Content = s.Content
		sections = append(sections, d)
	}
	showPages := m.Theme.ShowPageNumbers
	return TemplateDefinition{
		Exam:     m.Exam,
		Sections: sections,
		Branding: Branding{
			OrganisationName: ptr(m.OrganisationName),
			PrimaryColour:    m.Theme.PrimaryColour,
			AccentColour:     m.Theme.AccentColour,
			WhiteLabel:       m.WhiteLabel,
			Tagline:          m.Tagline,
			LogoURL:          m.LogoDataURI,
			ClientLogoURL:    m.ClientLogoDataURI,
		},
		Typography:     Typography{BodyFont: m.Theme.BodyFont, HeadingFont: m.Theme.HeadingFont, BodySize: m.Theme.BodySize},
		Header:         PageHeader{Left: m.Theme.HeaderLeft, Right: m.Theme.HeaderRight},
		Footer:         PageFooter{Left: m.Theme.FooterLeft, ShowPageNumbers: &showPages},
		Watermark:      m.Theme.Watermark,
		Classification: m.Classification,
		Signatures:     m.Signatures,
	}
}
