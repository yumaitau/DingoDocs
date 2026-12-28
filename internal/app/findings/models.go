package findings

import (
	"encoding/json"
	"strings"

	"dingodocs/internal/db"
)

// Row structs keep Drizzle's camelCase keys in schema order
// (src/db/schema/findings.ts, evidence.ts, collaboration.ts) so /api/v1
// JSON and stored snapshots stay byte-compatible.

// Finding mirrors typeof findings.$inferSelect.
type Finding struct {
	ID                   string          `json:"id"`
	OrganisationID       string          `json:"organisationId"`
	EngagementID         string          `json:"engagementId"`
	TemplateID           *string         `json:"templateId"`
	TemplateVersion      *int            `json:"templateVersion"`
	TemplateSnapshot     json.RawMessage `json:"templateSnapshot"`
	Identifier           string          `json:"identifier"`
	Title                string          `json:"title"`
	Status               string          `json:"status"`
	Severity             string          `json:"severity"`
	SeverityLocked       bool            `json:"severityLocked"`
	RiskRating           *string         `json:"riskRating"`
	Likelihood           *string         `json:"likelihood"`
	Impact               *string         `json:"impact"`
	CvssVector           *string         `json:"cvssVector"`
	CvssScore            *string         `json:"cvssScore"`
	ExecutiveSummary     *string         `json:"executiveSummary"`
	TechnicalDetail      *string         `json:"technicalDetail"`
	ReproductionSteps    *string         `json:"reproductionSteps"`
	ProofOfConcept       *string         `json:"proofOfConcept"`
	BusinessImpact       *string         `json:"businessImpact"`
	TechnicalImpact      *string         `json:"technicalImpact"`
	Remediation          *string         `json:"remediation"`
	VerificationGuidance *string         `json:"verificationGuidance"`
	References           []string        `json:"references"`
	Mappings             json.RawMessage `json:"mappings"`
	Cwe                  *string         `json:"cwe"`
	Owasp                *string         `json:"owasp"`
	AttackTechniques     []string        `json:"attackTechniques"`
	Cve                  *string         `json:"cve"`
	EpssScore            *string         `json:"epssScore"`
	Kev                  bool            `json:"kev"`
	ComplianceTags       []string        `json:"complianceTags"`
	RetainUntil          *db.Time        `json:"retainUntil"`
	AuthorID             *string         `json:"authorId"`
	ReviewerID           *string         `json:"reviewerId"`
	ClientOwner          *string         `json:"clientOwner"`
	DueAt                *db.Time        `json:"dueAt"`
	RetestStatus         *string         `json:"retestStatus"`
	Version              int             `json:"version"`
	ApprovedVersion      *int            `json:"approvedVersion"`
	ClientVisible        bool            `json:"clientVisible"`
	SourceFingerprint    *string         `json:"sourceFingerprint"`
	SourceProvenance     json.RawMessage `json:"sourceProvenance"`
	PublishedAt          *db.Time        `json:"publishedAt"`
	CreatedAt            db.Time         `json:"createdAt"`
	UpdatedAt            db.Time         `json:"updatedAt"`
	DeletedAt            *db.Time        `json:"deletedAt"`
}

func findingColumns(alias string) string {
	p := ""
	if alias != "" {
		p = alias + "."
	}
	cols := []string{"id", "organisation_id", "engagement_id", "template_id", "template_version", "template_snapshot",
		"identifier", "title", "status::text", "severity::text", "severity_locked", "risk_rating", "likelihood", "impact", "cvss_vector",
		"cvss_score::text", "executive_summary", "technical_detail", "reproduction_steps", "proof_of_concept",
		"business_impact", "technical_impact", "remediation", "verification_guidance", `"references"`, "mappings",
		"cwe", "owasp", "attack_techniques", "cve", "epss_score", "kev", "compliance_tags", "retain_until",
		"author_id", "reviewer_id", "client_owner", "due_at", "retest_status", "version", "approved_version",
		"client_visible", "source_fingerprint", "source_provenance", "published_at", "created_at", "updated_at", "deleted_at"}
	for i, c := range cols {
		cols[i] = p + c
	}
	return strings.Join(cols, ", ")
}

type scanner interface{ Scan(...any) error }

func scanFinding(row scanner) (Finding, error) {
	var f Finding
	err := row.Scan(&f.ID, &f.OrganisationID, &f.EngagementID, &f.TemplateID, &f.TemplateVersion, &f.TemplateSnapshot,
		&f.Identifier, &f.Title, &f.Status, &f.Severity, &f.SeverityLocked, &f.RiskRating, &f.Likelihood, &f.Impact, &f.CvssVector,
		&f.CvssScore, &f.ExecutiveSummary, &f.TechnicalDetail, &f.ReproductionSteps, &f.ProofOfConcept,
		&f.BusinessImpact, &f.TechnicalImpact, &f.Remediation, &f.VerificationGuidance, &f.References, &f.Mappings,
		&f.Cwe, &f.Owasp, &f.AttackTechniques, &f.Cve, &f.EpssScore, &f.Kev, &f.ComplianceTags, &f.RetainUntil,
		&f.AuthorID, &f.ReviewerID, &f.ClientOwner, &f.DueAt, &f.RetestStatus, &f.Version, &f.ApprovedVersion,
		&f.ClientVisible, &f.SourceFingerprint, &f.SourceProvenance, &f.PublishedAt, &f.CreatedAt, &f.UpdatedAt, &f.DeletedAt)
	if err != nil {
		return f, err
	}
	f.References = nonNil(f.References)
	f.AttackTechniques = nonNil(f.AttackTechniques)
	f.ComplianceTags = nonNil(f.ComplianceTags)
	return f, nil
}

// Template mirrors typeof findingTemplates.$inferSelect.
type Template struct {
	ID                   string          `json:"id"`
	OrganisationID       string          `json:"organisationId"`
	StableKey            string          `json:"stableKey"`
	Version              int             `json:"version"`
	Title                string          `json:"title"`
	Summary              string          `json:"summary"`
	ExecutiveDescription *string         `json:"executiveDescription"`
	TechnicalDescription string          `json:"technicalDescription"`
	BusinessImpact       *string         `json:"businessImpact"`
	TechnicalImpact      *string         `json:"technicalImpact"`
	Likelihood           *string         `json:"likelihood"`
	Severity             string          `json:"severity"`
	RiskRationale        *string         `json:"riskRationale"`
	Remediation          string          `json:"remediation"`
	VerificationSteps    *string         `json:"verificationSteps"`
	References           []string        `json:"references"`
	Tags                 []string        `json:"tags"`
	AssessmentTypes      []string        `json:"assessmentTypes"`
	Mappings             json.RawMessage `json:"mappings"`
	AuthorID             *string         `json:"authorId"`
	ReviewStatus         string          `json:"reviewStatus"`
	CreatedAt            db.Time         `json:"createdAt"`
	SupersededAt         *db.Time        `json:"supersededAt"`
}

func templateColumns(alias string) string {
	p := ""
	if alias != "" {
		p = alias + "."
	}
	cols := []string{"id", "organisation_id", "stable_key", "version", "title", "summary", "executive_description",
		"technical_description", "business_impact", "technical_impact", "likelihood", "severity::text", "risk_rationale",
		"remediation", "verification_steps", `"references"`, "tags", "assessment_types", "mappings", "author_id",
		"review_status", "created_at", "superseded_at"}
	for i, c := range cols {
		cols[i] = p + c
	}
	return strings.Join(cols, ", ")
}

func scanTemplate(row scanner) (Template, error) {
	var t Template
	err := row.Scan(&t.ID, &t.OrganisationID, &t.StableKey, &t.Version, &t.Title, &t.Summary, &t.ExecutiveDescription,
		&t.TechnicalDescription, &t.BusinessImpact, &t.TechnicalImpact, &t.Likelihood, &t.Severity, &t.RiskRationale,
		&t.Remediation, &t.VerificationSteps, &t.References, &t.Tags, &t.AssessmentTypes, &t.Mappings, &t.AuthorID,
		&t.ReviewStatus, &t.CreatedAt, &t.SupersededAt)
	t.References, t.Tags, t.AssessmentTypes = nonNil(t.References), nonNil(t.Tags), nonNil(t.AssessmentTypes)
	return t, err
}

// templateSnapshot mirrors templateSnapshot(): the versioned fields in
// versionedFields order (null values kept).
type templateSnapshotJSON struct {
	Title                string          `json:"title"`
	Summary              string          `json:"summary"`
	ExecutiveDescription *string         `json:"executiveDescription"`
	TechnicalDescription string          `json:"technicalDescription"`
	BusinessImpact       *string         `json:"businessImpact"`
	TechnicalImpact      *string         `json:"technicalImpact"`
	Likelihood           *string         `json:"likelihood"`
	Severity             string          `json:"severity"`
	RiskRationale        *string         `json:"riskRationale"`
	Remediation          string          `json:"remediation"`
	VerificationSteps    *string         `json:"verificationSteps"`
	References           []string        `json:"references"`
	Tags                 []string        `json:"tags"`
	AssessmentTypes      []string        `json:"assessmentTypes"`
	Mappings             json.RawMessage `json:"mappings"`
}

var versionedFields = []string{"title", "summary", "executiveDescription", "technicalDescription", "businessImpact",
	"technicalImpact", "likelihood", "severity", "riskRationale", "remediation", "verificationSteps", "references",
	"tags", "assessmentTypes", "mappings"}

func templateSnapshot(t Template) json.RawMessage {
	b, _ := json.Marshal(templateSnapshotJSON{t.Title, t.Summary, t.ExecutiveDescription, t.TechnicalDescription,
		t.BusinessImpact, t.TechnicalImpact, t.Likelihood, t.Severity, t.RiskRationale, t.Remediation,
		t.VerificationSteps, t.References, t.Tags, t.AssessmentTypes, rawOrEmptyArray(t.Mappings)})
	return b
}

// Mapping mirrors FrameworkMapping.
type Mapping struct {
	Framework string `json:"framework"`
	Reference string `json:"reference"`
	Title     string `json:"title,omitempty"`
}

// RiskMatrix mirrors typeof riskMatrices.$inferSelect.
type RiskMatrix struct {
	ID             string          `json:"id"`
	OrganisationID string          `json:"organisationId"`
	ClientID       *string         `json:"clientId"`
	Name           string          `json:"name"`
	Definition     json.RawMessage `json:"definition"`
	IsDefault      bool            `json:"isDefault"`
	Version        int             `json:"version"`
	CreatedBy      *string         `json:"createdBy"`
	CreatedAt      db.Time         `json:"createdAt"`
	SupersededAt   *db.Time        `json:"supersededAt"`
}

const riskMatrixColumns = "id, organisation_id, client_id, name, definition, is_default, version, created_by, created_at, superseded_at"

func scanRiskMatrix(row scanner) (RiskMatrix, error) {
	var m RiskMatrix
	err := row.Scan(&m.ID, &m.OrganisationID, &m.ClientID, &m.Name, &m.Definition, &m.IsDefault, &m.Version,
		&m.CreatedBy, &m.CreatedAt, &m.SupersededAt)
	return m, err
}

// Comment mirrors typeof comments.$inferSelect.
type Comment struct {
	ID             string   `json:"id"`
	OrganisationID string   `json:"organisationId"`
	TargetType     string   `json:"targetType"`
	TargetID       string   `json:"targetId"`
	Body           string   `json:"body"`
	Visibility     string   `json:"visibility"`
	ParentID       *string  `json:"parentId"`
	Mentions       []string `json:"mentions"`
	AuthorID       *string  `json:"authorId"`
	CreatedAt      db.Time  `json:"createdAt"`
	EditedAt       *db.Time `json:"editedAt"`
	DeletedAt      *db.Time `json:"deletedAt"`
}

const commentColumns = "id, organisation_id, target_type, target_id, body, visibility, parent_id, mentions, author_id, created_at, edited_at, deleted_at"

func scanComment(row scanner) (Comment, error) {
	var c Comment
	err := row.Scan(&c.ID, &c.OrganisationID, &c.TargetType, &c.TargetID, &c.Body, &c.Visibility, &c.ParentID,
		&c.Mentions, &c.AuthorID, &c.CreatedAt, &c.EditedAt, &c.DeletedAt)
	c.Mentions = nonNil(c.Mentions)
	return c, err
}

// RetestAttempt mirrors typeof retestAttempts.$inferSelect.
type RetestAttempt struct {
	ID                     string          `json:"id"`
	OrganisationID         string          `json:"organisationId"`
	FindingID              string          `json:"findingId"`
	RequestedBy            *string         `json:"requestedBy"`
	AssignedTo             *string         `json:"assignedTo"`
	Status                 string          `json:"status"`
	Outcome                *string         `json:"outcome"`
	Notes                  *string         `json:"notes"`
	ScheduledFor           *db.Time        `json:"scheduledFor"`
	OriginalFindingVersion int             `json:"originalFindingVersion"`
	OriginalSnapshot       json.RawMessage `json:"originalSnapshot"`
	RemediationSnapshot    json.RawMessage `json:"remediationSnapshot"`
	Comparison             json.RawMessage `json:"comparison"`
	UpdatedReportVersionID *string         `json:"updatedReportVersionId"`
	RequestedAt            db.Time         `json:"requestedAt"`
	CompletedAt            *db.Time        `json:"completedAt"`
}

const retestColumns = "id, organisation_id, finding_id, requested_by, assigned_to, status, outcome, notes, scheduled_for, original_finding_version, original_snapshot, remediation_snapshot, comparison, updated_report_version_id, requested_at, completed_at"

func scanRetest(row scanner) (RetestAttempt, error) {
	var a RetestAttempt
	err := row.Scan(&a.ID, &a.OrganisationID, &a.FindingID, &a.RequestedBy, &a.AssignedTo, &a.Status, &a.Outcome,
		&a.Notes, &a.ScheduledFor, &a.OriginalFindingVersion, &a.OriginalSnapshot, &a.RemediationSnapshot,
		&a.Comparison, &a.UpdatedReportVersionID, &a.RequestedAt, &a.CompletedAt)
	return a, err
}

// Evidence mirrors typeof evidence.$inferSelect.
type Evidence struct {
	ID                 string          `json:"id"`
	OrganisationID     string          `json:"organisationId"`
	ClientID           string          `json:"clientId"`
	EngagementID       string          `json:"engagementId"`
	ParentID           *string         `json:"parentId"`
	OriginalFilename   string          `json:"originalFilename"`
	StorageProvider    string          `json:"storageProvider"`
	StorageKey         string          `json:"storageKey"`
	MediaType          string          `json:"mediaType"`
	SizeBytes          int64           `json:"sizeBytes"`
	SHA256             string          `json:"sha256"`
	UploadedBy         *string         `json:"uploadedBy"`
	Classification     string          `json:"classification"`
	Restrictions       json.RawMessage `json:"restrictions"`
	RetentionStatus    string          `json:"retentionStatus"`
	RetentionUntil     *db.Time        `json:"retentionUntil"`
	EncryptionMetadata json.RawMessage `json:"encryptionMetadata"`
	Version            int             `json:"version"`
	Immutable          bool            `json:"immutable"`
	MalwareScanStatus  string          `json:"malwareScanStatus"`
	MalwareScanResult  json.RawMessage `json:"malwareScanResult"`
	QuarantinedAt      *db.Time        `json:"quarantinedAt"`
	CreatedAt          db.Time         `json:"createdAt"`
	DeletedAt          *db.Time        `json:"deletedAt"`
}

func evidenceColumns(alias string) string {
	p := ""
	if alias != "" {
		p = alias + "."
	}
	cols := []string{"id", "organisation_id", "client_id", "engagement_id", "parent_id", "original_filename",
		"storage_provider", "storage_key", "media_type", "size_bytes", "sha256", "uploaded_by", "classification::text",
		"restrictions", "retention_status", "retention_until", "encryption_metadata", "version", "immutable",
		"malware_scan_status", "malware_scan_result", "quarantined_at", "created_at", "deleted_at"}
	for i, c := range cols {
		cols[i] = p + c
	}
	return strings.Join(cols, ", ")
}

func scanEvidence(row scanner) (Evidence, error) {
	var e Evidence
	err := row.Scan(&e.ID, &e.OrganisationID, &e.ClientID, &e.EngagementID, &e.ParentID, &e.OriginalFilename,
		&e.StorageProvider, &e.StorageKey, &e.MediaType, &e.SizeBytes, &e.SHA256, &e.UploadedBy, &e.Classification,
		&e.Restrictions, &e.RetentionStatus, &e.RetentionUntil, &e.EncryptionMetadata, &e.Version, &e.Immutable,
		&e.MalwareScanStatus, &e.MalwareScanResult, &e.QuarantinedAt, &e.CreatedAt, &e.DeletedAt)
	return e, err
}

// restrictions decodes evidence.restrictions.
type restrictions struct {
	UserIDs []string `json:"userIds,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

func (e Evidence) restrictionSet() restrictions {
	var r restrictions
	_ = json.Unmarshal(e.Restrictions, &r)
	return r
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func rawOrEmptyArray(v json.RawMessage) json.RawMessage {
	if len(v) == 0 {
		return json.RawMessage("[]")
	}
	return v
}

func ptr[T any](v T) *T { return &v }

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
