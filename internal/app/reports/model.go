package reports

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"dingodocs/internal/naturalsort"
)

// Ports of src/lib/reports/document-blocks.ts, src/lib/reports/model-layout.ts,
// src/server/services/report-client-view.ts (pure part) and report-diff.ts.

const maxAssetLines = 10

func (m *DocumentModel) versionLabel() string {
	if m.Version < 1 {
		return "Unversioned report"
	}
	return "Report version " + strconv.Itoa(m.Version)
}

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
		if f.Status == "resolved" || f.Status == "closed" || f.Status == "risk_accepted" {
			continue
		}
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
	return filterClientReportModel(model, allowedIdentifiers, allowedEvidenceSHA256, nil)
}

// filterClientReportModel also takes the IDs of the cleanup items and operation
// log entries released to the client.
func filterClientReportModel(model *DocumentModel, allowedIdentifiers, allowedEvidenceSHA256, released map[string]bool) *DocumentModel {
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
	// Preserve stored recommendations for allowed identifiers so already-issued
	// reports never silently drop historical recommendations for clients, while
	// still generating open recommendations when a stored model omitted them.
	recs := []Recommendation{}
	seenRec := map[string]bool{}
	for _, r := range model.Recommendations {
		if allowedIdentifiers[r.Identifier] {
			recs = append(recs, r)
			seenRec[r.Identifier] = true
		}
	}
	for _, r := range recommendationsFor(visible) {
		if !seenRec[r.Identifier] {
			recs = append(recs, r)
		}
	}
	out.Recommendations = recs
	out.SeverityCounts = counts
	out.Evidence = visibleEvidence
	out.Cleanup = clientCleanup(model.Cleanup, released, withheld)
	out.Detection = clientDetection(model.Detection, released, withheld)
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
	sectionTitle := func(d SectionDefinition) string {
		if title := strings.TrimSpace(deref(d.Title)); title != "" {
			return title
		}
		return strings.ReplaceAll(d.Type, "_", " ")
	}
	type prev struct {
		title, content, typ, options, condition string
	}
	canonicalJSON := func(v any) string {
		if v == nil {
			return ""
		}
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		s := string(b)
		if s == "null" || s == "{}" || s == "[]" {
			return ""
		}
		return s
	}
	leftSections := map[string]prev{}
	var leftOrder []string
	for _, s := range left.Sections {
		if _, seen := leftSections[s.Definition.ID]; !seen {
			leftOrder = append(leftOrder, s.Definition.ID)
		}
		leftSections[s.Definition.ID] = prev{
			title:     sectionTitle(s.Definition),
			content:   deref(s.Content),
			typ:       s.Definition.Type,
			options:   canonicalJSON(s.Definition.Options),
			condition: canonicalJSON(s.Definition.Condition),
		}
	}
	var changed []string
	var rightOrder []string
	rightSeen := map[string]bool{}
	for _, s := range right.Sections {
		if !rightSeen[s.Definition.ID] {
			rightSeen[s.Definition.ID] = true
			rightOrder = append(rightOrder, s.Definition.ID)
		}
		title := sectionTitle(s.Definition)
		p, ok := leftSections[s.Definition.ID]
		if !ok ||
			p.content != deref(s.Content) ||
			p.title != title ||
			p.typ != s.Definition.Type ||
			p.options != canonicalJSON(s.Definition.Options) ||
			p.condition != canonicalJSON(s.Definition.Condition) {
			changed = append(changed, title)
		}
	}
	for _, id := range leftOrder {
		if !rightSeen[id] {
			changed = append(changed, leftSections[id].title)
		}
	}
	// Detect reordering of retained sections.
	var commonLeft, commonRight []string
	for _, id := range leftOrder {
		if rightSeen[id] {
			commonLeft = append(commonLeft, id)
		}
	}
	for _, id := range rightOrder {
		if _, ok := leftSections[id]; ok {
			commonRight = append(commonRight, id)
		}
	}
	if !slices.Equal(commonLeft, commonRight) {
		changed = append(changed, "Section order")
	}
	// Detect document-level metadata, scope/assets, evidence register, and exam changes.
	metaSig := func(m *DocumentModel) string {
		b, _ := json.Marshal([]any{
			m.Title, m.OrganisationName, m.ClientName, m.EngagementName, m.EngagementReference,
			m.Classification, m.WhiteLabel, m.Tagline, m.LogoDataURI, m.ClientLogoDataURI,
			m.StartDate, m.EndDate, m.PreparedBy, m.Address, m.Website,
			m.ContactEmail, m.ContactPhone, emptyList(m.DocumentControl),
			emptyList(m.SeverityRatings), emptyList(m.Glossary), emptyList(m.Contacts),
			m.RiskMatrix, m.Theme, emptyList(m.Signatures),
		})
		return string(b)
	}
	if metaSig(left) != metaSig(right) {
		changed = append(changed, "Report details")
	}
	if canonicalJSON(emptyList(left.Scope)) != canonicalJSON(emptyList(right.Scope)) ||
		canonicalJSON(emptyList(left.Assets)) != canonicalJSON(emptyList(right.Assets)) {
		changed = append(changed, "Scope and assets")
	}
	if canonicalJSON(emptyList(left.Evidence)) != canonicalJSON(emptyList(right.Evidence)) {
		changed = append(changed, "Evidence register")
	}
	if canonicalJSON(left.Cleanup) != canonicalJSON(right.Cleanup) {
		changed = append(changed, "Cleanup items")
	}
	if canonicalJSON(left.Detection) != canonicalJSON(right.Detection) {
		changed = append(changed, "Detection outcomes")
	}
	if canonicalJSON(left.Exam) != canonicalJSON(right.Exam) {
		changed = append(changed, "Exam details")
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

type fieldBlock struct {
	Label, Text string
	markdown    bool // written by an author, rather than a stored value or list
}

// blocks parses a field for the document renderers.
func (fb fieldBlock) blocks() []mdBlock {
	if fb.markdown {
		return parseMarkdown(fb.Text)
	}
	return []mdBlock{{kind: mdFlow, lines: plainCell(fb.Text)}}
}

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
	// A short list reads best one to a line. A long one, such as every host on
	// a network, would fill pages that way.
	assets := func(names []string) string {
		names = slices.SortedFunc(slices.Values(names), naturalsort.Compare)
		if len(names) > maxAssetLines {
			return strings.Join(names, ", ")
		}
		return list(names)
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
		{"Technical detail", deref(f.TechnicalDetail), true},
		{"Reproduction steps", deref(f.ReproductionSteps), true},
		{"Proof of concept", deref(f.ProofOfConcept), true},
		{"Business impact", deref(f.BusinessImpact), true},
		{"Technical impact", deref(f.TechnicalImpact), true},
		{"Remediation", deref(f.Remediation), true},
		{"References", list(f.References), false},
		{"Mappings", mappings(f.Mappings), false},
		{"Affected assets", assets(f.AffectedAssets), false},
		{"CWE", deref(f.CWE), false},
		{"OWASP", deref(f.OWASP), false},
		{"Attack techniques", list(f.AttackTechniques), false},
		{"CVE", deref(f.CVE), false},
		{"EPSS score", deref(f.EPSSScore), false},
		{"KEV", kev, false},
		{"Compliance tags", list(f.ComplianceTags), false},
	}
}

// statusBlock tells the client what happened to an issued finding since. It is
// apart from FindingFieldBlocks because the Excel export reads those by position
// and has its own status column.
func statusBlock(f FindingModel) []fieldBlock {
	label := remediationLabels[f.Status]
	if outcome := retestLabels[deref(f.RetestOutcome)]; f.Status == "retested" && outcome != "" {
		label = outcome
	}
	if label != "" {
		return []fieldBlock{{"Status", label, false}}
	}
	return nil
}

// recordedFieldBlocks drops the fields nobody filled in, so documents do not
// show a run of labels with nothing under them.
func recordedFieldBlocks(f FindingModel) []fieldBlock {
	out := statusBlock(f)
	for _, fb := range FindingFieldBlocks(f) {
		if strings.TrimSpace(fb.Text) != "" {
			out = append(out, fb)
		}
	}
	return out
}

var storedValuePattern = regexp.MustCompile(`^[a-z]+(?:_[a-z]+)*$`)

var labelAcronyms = map[string]string{
	"api": "API", "aws": "AWS", "cidr": "CIDR", "dns": "DNS", "gcp": "GCP", "iot": "IoT",
	"ip": "IP", "qa": "QA", "saas": "SaaS", "url": "URL", "vpn": "VPN",
}

// displayLabel words a stored value such as in_scope for a reader. Text with
// capitals, spaces or punctuation was typed by a person and stays as it is.
func displayLabel(value string) string {
	if !storedValuePattern.MatchString(value) {
		return value
	}
	words := strings.Split(value, "_")
	for i, w := range words {
		if acronym, ok := labelAcronyms[w]; ok {
			words[i] = acronym
		} else if i == 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// ordered lists the counts from critical to informational. Stored report
// content is jsonb, which sorts object keys by length, so the slice order of
// Counts read from the database is low, high, medium, critical, informational.
func (c Counts) ordered() Counts {
	out := slices.Clone(c)
	rank := func(key string) int {
		if i := slices.Index(severityOrder, key); i >= 0 {
			return i
		}
		return len(severityOrder)
	}
	slices.SortStableFunc(out, func(a, b Count) int { return rank(a.Key) - rank(b.Key) })
	return out
}

// SeverityChartRows mirrors severityChartRows.
func SeverityChartRows(c Counts) [][]string {
	rows := [][]string{}
	for _, e := range c.ordered() {
		rows = append(rows, []string{displayLabel(e.Key), fmt.Sprint(e.Value)})
	}
	return rows
}

// remediationLabels words the statuses a finding reaches after it was issued.
// A finding that is still as first reported prints no status line.
var remediationLabels = map[string]string{
	"remediation_in_progress": "Remediation in progress",
	"ready_for_retest":        "Fix reported, waiting for a retest",
	"retested":                "Retested",
	"resolved":                "Resolved",
	"risk_accepted":           "Risk accepted",
	"closed":                  "Closed",
}

// retestLabels words the outcomes that leave a finding "retested". Reports
// stored before the outcome was kept say only that it was retested.
var retestLabels = map[string]string{
	"not_remediated":       "Retested, not fixed",
	"partially_remediated": "Retested, partly fixed",
	"unable_to_verify":     "Retest could not be completed",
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
					cell = r.Label
					if severity := displayLabel(r.Severity); !strings.EqualFold(severity, r.Label) {
						cell = fmt.Sprintf("%s (%s)", r.Label, severity)
					}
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
	prose   int // number of the column holding finding text, 0 for none
}

func (s *structured) cells() [][]tableCell {
	out := plainRows(s.rows)
	for i, row := range s.rows {
		if s.prose > 0 && s.prose <= len(row) {
			out[i][s.prose-1] = markdownCell(row[s.prose-1])
		}
	}
	return out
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

func sectionTitle(d SectionDefinition) string {
	if t := strings.TrimSpace(deref(d.Title)); t != "" {
		return t
	}
	return titleFor(d.Type)
}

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
	case "scope":
		rows := [][]string{}
		for _, r := range m.Scope {
			rows = append(rows, []string{r.Name, r.Value, displayLabel(r.Status)})
		}
		return &structured{kind: "table", headers: []string{"Name", "Value", "Status"}, rows: rows}
	case "assets":
		rows := [][]string{}
		for _, r := range m.Assets {
			rows = append(rows, []string{r.Name, displayLabel(r.Type), r.Identifier, displayLabel(deref(r.Criticality))})
		}
		return &structured{kind: "table", headers: []string{"Asset", "Type", "Identifier", "Criticality"}, rows: rows}
	case "evidence":
		rows := [][]string{}
		for _, r := range m.Evidence {
			rows = append(rows, []string{r.Filename, r.MediaType, displayLabel(r.Classification), r.SHA256})
		}
		return &structured{kind: "table", headers: []string{"File", "Type", "Classification", "SHA-256"}, rows: rows}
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
			rows = append(rows, []string{r.Identifier, r.Title, displayLabel(r.Severity), r.Remediation})
		}
		return &structured{kind: "table", headers: []string{"ID", "Finding", "Severity", "Recommendation"}, rows: rows, prose: 4}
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
	case "compliance":
		return complianceSection(m.Findings)
	case cleanupSection:
		return cleanupStructured(m)
	case detectionSection:
		return detectionStructured(m)
	}
	return nil
}

func complianceSection(findings []FindingModel) *structured {
	type bucket struct {
		label       string
		identifiers []string
		rank        int
		severity    string
	}
	rankOf := func(sev string) int {
		for i, s := range severityOrder {
			if s == sev {
				return i
			}
		}
		return len(severityOrder)
	}
	byLabel := map[string]*bucket{}
	add := func(label string, f FindingModel) {
		label = strings.TrimSpace(label)
		if label == "" {
			return
		}
		b, ok := byLabel[label]
		if !ok {
			b = &bucket{label: label, rank: len(severityOrder)}
			byLabel[label] = b
		}
		if !slices.Contains(b.identifiers, f.Identifier) {
			b.identifiers = append(b.identifiers, f.Identifier)
		}
		if r := rankOf(f.Severity); r < b.rank {
			b.rank = r
			b.severity = f.Severity
		}
	}
	for _, f := range findings {
		for _, tag := range f.ComplianceTags {
			add(tag, f)
		}
		for _, raw := range f.Mappings {
			var mp struct {
				Framework string `json:"framework"`
				Reference string `json:"reference"`
				Control   string `json:"control"`
			}
			if json.Unmarshal(raw, &mp) == nil && strings.TrimSpace(mp.Framework) != "" {
				lbl := strings.TrimSpace(mp.Framework)
				ref := strings.TrimSpace(mp.Reference)
				if ref == "" {
					ref = strings.TrimSpace(mp.Control)
				}
				if ref != "" {
					lbl += ": " + ref
				}
				add(lbl, f)
			}
		}
	}
	buckets := make([]*bucket, 0, len(byLabel))
	for _, b := range byLabel {
		buckets = append(buckets, b)
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].rank != buckets[j].rank {
			return buckets[i].rank < buckets[j].rank
		}
		return buckets[i].label < buckets[j].label
	})
	rows := make([][]string, 0, len(buckets))
	for _, b := range buckets {
		rows = append(rows, []string{
			b.label,
			strings.Join(b.identifiers, ", "),
			strconv.Itoa(len(b.identifiers)),
			displayLabel(b.severity),
		})
	}
	return &structured{
		kind:    "table",
		headers: []string{"Framework / Control", "Findings", "Count", "Highest Severity"},
		rows:    rows,
	}
}

// blankOnPurposePattern finds titles of text sections that are printed empty so
// that somebody can sign or complete them.
var blankOnPurposePattern = regexp.MustCompile(`(?i)\b(?:signatures?|signed|sign[- ]?off|approvals?|acceptance|acknowledge?ments?|to be completed)\b`)

// hasContent reports whether a section prints anything under its heading.
func hasContent(m *DocumentModel, s ModelSection) bool {
	t, content := s.Definition.Type, deref(s.Content)
	switch t {
	case "cover", "page_break":
		return true
	case "code":
		return strings.TrimSpace(content) != ""
	}
	if len(parseMarkdown(content)) > 0 {
		return true
	}
	switch t {
	case "findings":
		return len(m.Findings) > 0
	case "chart":
		return len(m.SeverityCounts) > 0
	case "risk_matrix":
		return len(m.SeverityCounts) > 0 || m.RiskMatrix != nil
	case "image":
		return SafeReportImage(s.Definition.Options["imageDataUri"]) != ""
	}
	if extra := structuredSection(m, t); extra != nil {
		return len(extra.rows)+len(extra.items) > 0
	}
	return blankOnPurposePattern.MatchString(sectionTitle(s.Definition))
}

// printableModel leaves out sections with nothing under their heading, so
// documents and their contents lists do not announce empty pages. The stored
// model is not touched.
func printableModel(m *DocumentModel) *DocumentModel {
	out := *withDetectionSummary(m)
	filter := func(keep func(ModelSection) bool) {
		var sections []ModelSection
		omitted := false // since the last section that stayed
		// A page break that only led to an omitted section would leave a blank page.
		dropBreak := func() {
			if n := len(sections); omitted && n > 0 && sections[n-1].Definition.Type == "page_break" {
				sections = sections[:n-1]
			}
		}
		for _, s := range out.Sections {
			if !keep(s) {
				omitted = true
				continue
			}
			if t := s.Definition.Type; t == "page_break" || t == "cover" || pageBreakBefore(s.Definition) {
				dropBreak()
			}
			sections, omitted = append(sections, s), false
		}
		dropBreak()
		out.Sections = sections
	}
	filter(func(s ModelSection) bool { return s.Definition.Type == "table_of_contents" || hasContent(m, s) })
	filter(func(s ModelSection) bool { return hasContent(&out, s) }) // a contents list needs entries
	return &out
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
	pageSize := m.Theme.PageSize
	if deref(pageSize) == "" {
		// Legacy stored models without theme.pageSize (or with empty string) rendered as US Letter.
		pageSize = ptr("LETTER")
	}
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
		Typography:     Typography{BodyFont: m.Theme.BodyFont, HeadingFont: m.Theme.HeadingFont, BodySize: m.Theme.BodySize, PageSize: pageSize},
		Header:         PageHeader{Left: m.Theme.HeaderLeft, Right: m.Theme.HeaderRight},
		Footer:         PageFooter{Left: m.Theme.FooterLeft, ShowPageNumbers: &showPages},
		Watermark:      m.Theme.Watermark,
		Classification: m.Classification,
		Signatures:     m.Signatures,
	}
}
