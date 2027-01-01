package reports

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Types mirror src/db/schema/reports.ts (ReportTemplateDefinition and
// friends) and src/server/services/report-renderers.ts (ReportDocumentModel).
// JSON tags follow the TS key order. Optional TS properties (`x?:`) are
// pointers with omitempty so "absent" and "" stay distinct (the renderers
// rely on `??`, which treats "" as present).

// ReportCondition mirrors ReportCondition.
type ReportCondition struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    any    `json:"value,omitempty"` // string | bool
}

// SectionDefinition mirrors ReportSectionDefinition.
type SectionDefinition struct {
	ID          string           `json:"id"`
	Type        string           `json:"type"`
	Title       *string          `json:"title,omitempty"`
	Content     *string          `json:"content,omitempty"`
	ReusableKey *string          `json:"reusableKey,omitempty"`
	Condition   *ReportCondition `json:"condition,omitempty"`
	Options     map[string]any   `json:"options,omitempty"`
}

// ReportExam mirrors ReportExam.
type ReportExam struct {
	Type           string `json:"type"`
	OSID           string `json:"osid"`
	CandidateName  string `json:"candidateName"`
	CandidateEmail string `json:"candidateEmail"`
}

// Branding mirrors ReportTemplateDefinition["branding"].
type Branding struct {
	OrganisationName *string `json:"organisationName,omitempty"`
	LogoURL          *string `json:"logoUrl,omitempty"`
	ClientLogoURL    *string `json:"clientLogoUrl,omitempty"`
	PrimaryColour    string  `json:"primaryColour"`
	AccentColour     string  `json:"accentColour"`
	WhiteLabel       *bool   `json:"whiteLabel,omitempty"`
	Tagline          *string `json:"tagline,omitempty"`
	Address          *string `json:"address,omitempty"`
	Website          *string `json:"website,omitempty"`
	ContactEmail     *string `json:"contactEmail,omitempty"`
	ContactPhone     *string `json:"contactPhone,omitempty"`
	PreparedBy       *string `json:"preparedBy,omitempty"`
}

// Typography mirrors ReportTemplateDefinition["typography"].
type Typography struct {
	BodyFont    string  `json:"bodyFont"`
	HeadingFont string  `json:"headingFont"`
	BodySize    float64 `json:"bodySize"`
	PageSize    *string `json:"pageSize,omitempty"`
}

// PageHeader mirrors ReportTemplateDefinition["header"].
type PageHeader struct {
	Left     *string `json:"left,omitempty"`
	Right    *string `json:"right,omitempty"`
	ShowRule *bool   `json:"showRule,omitempty"`
}

// PageFooter mirrors ReportTemplateDefinition["footer"].
type PageFooter struct {
	Left            *string `json:"left,omitempty"`
	ShowPageNumbers *bool   `json:"showPageNumbers,omitempty"`
}

// Approval mirrors one approvals entry.
type Approval struct {
	Role     string `json:"role"`
	Required bool   `json:"required"`
}

// Signature mirrors one signatures entry.
type Signature struct {
	Label string `json:"label"`
	Role  string `json:"role"`
}

// TemplateDefinition mirrors ReportTemplateDefinition.
type TemplateDefinition struct {
	Exam            *ReportExam         `json:"exam,omitempty"`
	Sections        []SectionDefinition `json:"sections"`
	ReusableContent map[string]string   `json:"reusableContent,omitempty"`
	Variables       map[string]string   `json:"variables,omitempty"`
	Branding        Branding            `json:"branding"`
	Typography      Typography          `json:"typography"`
	Header          PageHeader          `json:"header"`
	Footer          PageFooter          `json:"footer"`
	Watermark       *string             `json:"watermark,omitempty"`
	Classification  string              `json:"classification"`
	Approvals       []Approval          `json:"approvals,omitempty"`
	Signatures      []Signature         `json:"signatures,omitempty"`
}

// FindingModel mirrors ReportFindingModel.
type FindingModel struct {
	Identifier        string            `json:"identifier"`
	Title             string            `json:"title"`
	Severity          string            `json:"severity"`
	Status            string            `json:"status"`
	ExecutiveSummary  *string           `json:"executiveSummary"`
	TechnicalDetail   *string           `json:"technicalDetail"`
	ReproductionSteps *string           `json:"reproductionSteps"`
	ProofOfConcept    *string           `json:"proofOfConcept"`
	BusinessImpact    *string           `json:"businessImpact"`
	TechnicalImpact   *string           `json:"technicalImpact"`
	Remediation       *string           `json:"remediation"`
	References        []string          `json:"references"`
	Mappings          []json.RawMessage `json:"mappings"`
	AffectedAssets    []string          `json:"affectedAssets"`
	CWE               *string           `json:"cwe"`
	OWASP             *string           `json:"owasp"`
	AttackTechniques  []string          `json:"attackTechniques"`
	CVE               *string           `json:"cve"`
	EPSSScore         *string           `json:"epssScore"`
	KEV               *bool             `json:"kev,omitempty"`
	ComplianceTags    []string          `json:"complianceTags"`
	CVSSVector        *string           `json:"cvssVector"`
	CVSSScore         *string           `json:"cvssScore"`
	// RetestOutcome is set while Status is "retested": that status also covers
	// a partial fix and a retest nobody could carry out.
	RetestOutcome *string `json:"retestOutcome,omitempty"`
}

// Theme mirrors ReportDocumentModel["theme"].
type Theme struct {
	PrimaryColour   string  `json:"primaryColour"`
	AccentColour    string  `json:"accentColour"`
	BodyFont        string  `json:"bodyFont"`
	HeadingFont     string  `json:"headingFont"`
	BodySize        float64 `json:"bodySize"`
	PageSize        *string `json:"pageSize,omitempty"`
	CustomCSS       *string `json:"customCss,omitempty"`
	HeaderLeft      *string `json:"headerLeft,omitempty"`
	HeaderRight     *string `json:"headerRight,omitempty"`
	FooterLeft      *string `json:"footerLeft,omitempty"`
	ShowPageNumbers bool    `json:"showPageNumbers"`
	Watermark       *string `json:"watermark,omitempty"`
}

// ModelSection mirrors one entry of ReportDocumentModel["sections"].
type ModelSection struct {
	AutoSummary *bool             `json:"autoSummary,omitempty"`
	Definition  SectionDefinition `json:"definition"`
	Content     *string           `json:"content,omitempty"`
}

// ControlRow, RatingRow etc. mirror the structured appendix rows.
type ControlRow struct {
	Field string `json:"field"`
	Value string `json:"value"`
}
type RatingRow struct {
	Severity string `json:"severity"`
	CVSS     string `json:"cvss"`
	Meaning  string `json:"meaning"`
}
type GlossaryRow struct {
	Term       string `json:"term"`
	Definition string `json:"definition"`
}
type ContactRow struct {
	Role  string  `json:"role"`
	Name  string  `json:"name"`
	Email *string `json:"email,omitempty"`
	Phone *string `json:"phone,omitempty"`
}
type Recommendation struct {
	Identifier  string `json:"identifier"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Remediation string `json:"remediation"`
}
type ScopeRow struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Status string `json:"status"`
}
type AssetRow struct {
	Name        string  `json:"name"`
	Type        string  `json:"type"`
	Identifier  string  `json:"identifier"`
	Criticality *string `json:"criticality"`
}
type EvidenceRow struct {
	Filename       string `json:"filename"`
	MediaType      string `json:"mediaType"`
	Classification string `json:"classification"`
	SHA256         string `json:"sha256"`
}

// RiskMatrix mirrors RiskMatrixDefinition.
type RiskMatrix struct {
	Likelihood []RiskAxis   `json:"likelihood"`
	Impact     []RiskAxis   `json:"impact"`
	Ratings    []RiskRating `json:"ratings"`
}
type RiskAxis struct {
	Key   string  `json:"key"`
	Label string  `json:"label"`
	Order float64 `json:"order"`
}
type RiskRating struct {
	Likelihood string `json:"likelihood"`
	Impact     string `json:"impact"`
	Severity   string `json:"severity"`
	Label      string `json:"label"`
	Colour     string `json:"colour"`
}

// DocumentModel mirrors ReportDocumentModel (key order of buildReportModel).
type DocumentModel struct {
	EditRevision        *string          `json:"editRevision,omitempty"`
	Exam                *ReportExam      `json:"exam,omitempty"`
	ReportID            string           `json:"reportId"`
	ReportVersionID     string           `json:"reportVersionId"`
	Version             int              `json:"version"`
	Title               string           `json:"title"`
	OrganisationName    string           `json:"organisationName"`
	ClientName          string           `json:"clientName"`
	EngagementName      string           `json:"engagementName"`
	EngagementReference string           `json:"engagementReference"`
	Classification      string           `json:"classification"`
	GeneratedAt         string           `json:"generatedAt"`
	WhiteLabel          *bool            `json:"whiteLabel,omitempty"`
	Tagline             *string          `json:"tagline,omitempty"`
	LogoDataURI         *string          `json:"logoDataUri,omitempty"`
	ClientLogoDataURI   *string          `json:"clientLogoDataUri,omitempty"`
	StartDate           *string          `json:"startDate"`
	EndDate             *string          `json:"endDate"`
	PreparedBy          *string          `json:"preparedBy,omitempty"`
	Address             *string          `json:"address,omitempty"`
	Website             *string          `json:"website,omitempty"`
	ContactEmail        *string          `json:"contactEmail,omitempty"`
	ContactPhone        *string          `json:"contactPhone,omitempty"`
	DocumentControl     []ControlRow     `json:"documentControl,omitempty"`
	SeverityRatings     []RatingRow      `json:"severityRatings,omitempty"`
	Glossary            []GlossaryRow    `json:"glossary,omitempty"`
	Contacts            []ContactRow     `json:"contacts,omitempty"`
	Recommendations     []Recommendation `json:"recommendations,omitempty"`
	RiskMatrix          *RiskMatrix      `json:"riskMatrix,omitempty"`
	Theme               Theme            `json:"theme"`
	Sections            []ModelSection   `json:"sections"`
	Findings            []FindingModel   `json:"findings"`
	Scope               []ScopeRow       `json:"scope"`
	Assets              []AssetRow       `json:"assets"`
	Evidence            []EvidenceRow    `json:"evidence"`
	Cleanup             *CleanupRegister `json:"cleanup,omitempty"`
	Detection           *DetectionCounts `json:"detection,omitempty"`
	SeverityCounts      Counts           `json:"severityCounts"`
	Signatures          []Signature      `json:"signatures"`
}

// Count is one severityCounts entry.
type Count struct {
	Key   string
	Value int
}

// Counts is Record<string, number> with insertion order preserved, because
// the renderers iterate Object.entries(severityCounts) (charts, tables, PPTX
// slides) and the order read back from jsonb is what TS rendered.
type Counts []Count

// Get returns the count for key (0 when absent).
func (c Counts) Get(key string) int {
	for _, e := range c {
		if e.Key == key {
			return e.Value
		}
	}
	return 0
}

// MarshalJSON writes an object in slice order.
func (c Counts) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, e := range c {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(e.Key)
		b.Write(k)
		fmt.Fprintf(&b, ":%d", e.Value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// UnmarshalJSON reads an object preserving key order.
func (c *Counts) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		*c = nil
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("severityCounts must be an object")
	}
	out := Counts{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := kt.(string)
		var v float64
		if err := dec.Decode(&v); err != nil {
			return err
		}
		out = append(out, Count{Key: key, Value: int(v)})
	}
	*c = out
	return nil
}

func ptr[T any](v T) *T { return &v }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// or returns *a when non-nil (JS `a ?? b`).
func or(a *string, b string) string {
	if a != nil {
		return *a
	}
	return b
}

// clone deep-copies a model via JSON.
func (m *DocumentModel) clone() *DocumentModel {
	b, _ := json.Marshal(m)
	var out DocumentModel
	_ = json.Unmarshal(b, &out)
	return &out
}

// parseModel decodes stored report_versions.content.
func parseModel(raw []byte) (*DocumentModel, error) {
	var m DocumentModel
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("report content is invalid: %w", err)
	}
	if m.SeverityCounts == nil {
		m.SeverityCounts = Counts{}
	}
	return &m, nil
}
