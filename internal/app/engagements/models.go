package engagements

import (
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// Row structs mirror the Drizzle select() output of src/db/schema/*.ts: keys
// in schema declaration order, camelCase, timestamps as db.Time, dates as
// db.Date, numerics as strings and jsonb as raw JSON. Nullable columns are
// pointers without omitempty so they serialise as null exactly like TS.

// rawJSON scans a `col::text` jsonb value and marshals it verbatim
// (encoding/json compacts it, matching JSON.stringify of the parsed value).
type rawJSON = json.RawMessage

func jsonOrNull(s *string) rawJSON {
	if s == nil {
		return rawJSON("null")
	}
	return rawJSON(*s)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- engagements ---------------------------------------------------------

type Engagement struct {
	ID                     string   `json:"id"`
	OrganisationID         string   `json:"organisationId"`
	ClientID               string   `json:"clientId"`
	Name                   string   `json:"name"`
	Reference              string   `json:"reference"`
	Type                   string   `json:"type"`
	Status                 string   `json:"status"`
	StartDate              *db.Date `json:"startDate"`
	EndDate                *db.Date `json:"endDate"`
	ReportingDeadline      *db.Date `json:"reportingDeadline"`
	TestingWindow          rawJSON  `json:"testingWindow"`
	Objectives             *string  `json:"objectives"`
	Assumptions            *string  `json:"assumptions"`
	Constraints            *string  `json:"constraints"`
	Dependencies           *string  `json:"dependencies"`
	SecurityClassification string   `json:"securityClassification"`
	Health                 string   `json:"health"`
	Progress               int      `json:"progress"`
	Tags                   []string `json:"tags"`
	ProgramID              *string  `json:"programId"`
	Recurrence             *string  `json:"recurrence"`
	RetainUntil            *db.Time `json:"retainUntil"`
	Version                int      `json:"version"`
	CreatedAt              db.Time  `json:"createdAt"`
	UpdatedAt              db.Time  `json:"updatedAt"`
	ArchivedAt             *db.Time `json:"archivedAt"`
	DeletedAt              *db.Time `json:"deletedAt"`
}

// engagementColumns is prefixed with the alias "e".
const engagementColumns = `e.id, e.organisation_id, e.client_id, e.name, e.reference, e.type, e.status::text,
e.start_date, e.end_date, e.reporting_deadline, e.testing_window::text, e.objectives, e.assumptions,
e.constraints, e.dependencies, e.security_classification, e.health, e.progress, e.tags, e.program_id,
e.recurrence, e.retain_until, e.version, e.created_at, e.updated_at, e.archived_at, e.deleted_at`

func scanEngagement(row pgx.Row) (Engagement, error) {
	var e Engagement
	var window *string
	err := row.Scan(&e.ID, &e.OrganisationID, &e.ClientID, &e.Name, &e.Reference, &e.Type, &e.Status,
		&e.StartDate, &e.EndDate, &e.ReportingDeadline, &window, &e.Objectives, &e.Assumptions,
		&e.Constraints, &e.Dependencies, &e.SecurityClassification, &e.Health, &e.Progress, &e.Tags, &e.ProgramID,
		&e.Recurrence, &e.RetainUntil, &e.Version, &e.CreatedAt, &e.UpdatedAt, &e.ArchivedAt, &e.DeletedAt)
	e.TestingWindow = jsonOrNull(window)
	e.Tags = nonNil(e.Tags)
	return e, err
}

// ---- clients -------------------------------------------------------------

type Client struct {
	ID                     string   `json:"id"`
	OrganisationID         string   `json:"organisationId"`
	Name                   string   `json:"name"`
	LegalName              *string  `json:"legalName"`
	TradingName            *string  `json:"tradingName"`
	Industry               *string  `json:"industry"`
	Address                *string  `json:"address"`
	Notes                  *string  `json:"notes"`
	SecurityClassification string   `json:"securityClassification"`
	Branding               rawJSON  `json:"branding"`
	ReportPreferences      rawJSON  `json:"reportPreferences"`
	RetentionPolicy        rawJSON  `json:"retentionPolicy"`
	CreatedAt              db.Time  `json:"createdAt"`
	UpdatedAt              db.Time  `json:"updatedAt"`
	DeletedAt              *db.Time `json:"deletedAt"`
}

const clientColumns = `c.id, c.organisation_id, c.name, c.legal_name, c.trading_name, c.industry, c.address, c.notes,
c.security_classification, c.branding::text, c.report_preferences::text, c.retention_policy::text,
c.created_at, c.updated_at, c.deleted_at`

func scanClient(row pgx.Row) (Client, error) {
	var c Client
	var branding, prefs, retention *string
	err := row.Scan(&c.ID, &c.OrganisationID, &c.Name, &c.LegalName, &c.TradingName, &c.Industry, &c.Address, &c.Notes,
		&c.SecurityClassification, &branding, &prefs, &retention, &c.CreatedAt, &c.UpdatedAt, &c.DeletedAt)
	c.Branding, c.ReportPreferences, c.RetentionPolicy = jsonOrNull(branding), jsonOrNull(prefs), jsonOrNull(retention)
	return c, err
}

// ---- assets --------------------------------------------------------------

type Asset struct {
	ID               string   `json:"id"`
	OrganisationID   string   `json:"organisationId"`
	EngagementID     string   `json:"engagementId"`
	Name             string   `json:"name"`
	Type             string   `json:"type"`
	Identifier       string   `json:"identifier"`
	Environment      *string  `json:"environment"`
	Owner            *string  `json:"owner"`
	Criticality      *string  `json:"criticality"`
	Notes            *string  `json:"notes"`
	SourceProvenance rawJSON  `json:"sourceProvenance"`
	CreatedAt        db.Time  `json:"createdAt"`
	UpdatedAt        db.Time  `json:"updatedAt"`
	DeletedAt        *db.Time `json:"deletedAt"`
}

const assetColumns = `id, organisation_id, engagement_id, name, type, identifier, environment, owner, criticality, notes,
source_provenance::text, created_at, updated_at, deleted_at`

func scanAsset(row pgx.Row) (Asset, error) {
	var a Asset
	var prov *string
	err := row.Scan(&a.ID, &a.OrganisationID, &a.EngagementID, &a.Name, &a.Type, &a.Identifier, &a.Environment,
		&a.Owner, &a.Criticality, &a.Notes, &prov, &a.CreatedAt, &a.UpdatedAt, &a.DeletedAt)
	a.SourceProvenance = jsonOrNull(prov)
	return a, err
}

// ---- notes ---------------------------------------------------------------

type Note struct {
	ID             string   `json:"id"`
	OrganisationID string   `json:"organisationId"`
	EngagementID   string   `json:"engagementId"`
	Title          string   `json:"title"`
	Kind           string   `json:"kind"`
	Content        rawJSON  `json:"content"`
	Visibility     string   `json:"visibility"`
	AuthorID       *string  `json:"authorId"`
	Version        int      `json:"version"`
	CreatedAt      db.Time  `json:"createdAt"`
	UpdatedAt      db.Time  `json:"updatedAt"`
	DeletedAt      *db.Time `json:"deletedAt"`
}

const noteColumns = `id, organisation_id, engagement_id, title, kind, content::text, visibility, author_id, version,
created_at, updated_at, deleted_at`

func scanNote(row pgx.Row) (Note, error) {
	var n Note
	var content *string
	err := row.Scan(&n.ID, &n.OrganisationID, &n.EngagementID, &n.Title, &n.Kind, &content, &n.Visibility,
		&n.AuthorID, &n.Version, &n.CreatedAt, &n.UpdatedAt, &n.DeletedAt)
	n.Content = jsonOrNull(content)
	return n, err
}

// ---- tasks ---------------------------------------------------------------

type Task struct {
	ID             string   `json:"id"`
	OrganisationID string   `json:"organisationId"`
	EngagementID   *string  `json:"engagementId"`
	FindingID      *string  `json:"findingId"`
	Title          string   `json:"title"`
	Description    *string  `json:"description"`
	Status         string   `json:"status"`
	Priority       string   `json:"priority"`
	AssigneeID     *string  `json:"assigneeId"`
	DueAt          *db.Time `json:"dueAt"`
	ClientVisible  bool     `json:"clientVisible"`
	CreatedBy      *string  `json:"createdBy"`
	CreatedAt      db.Time  `json:"createdAt"`
	UpdatedAt      db.Time  `json:"updatedAt"`
}

const taskColumns = `id, organisation_id, engagement_id, finding_id, title, description, status::text, priority::text,
assignee_id, due_at, client_visible, created_by, created_at, updated_at`

func scanTask(row pgx.Row) (Task, error) {
	var t Task
	err := row.Scan(&t.ID, &t.OrganisationID, &t.EngagementID, &t.FindingID, &t.Title, &t.Description, &t.Status,
		&t.Priority, &t.AssigneeID, &t.DueAt, &t.ClientVisible, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	return t, err
}

// ---- timeline events -----------------------------------------------------

type TimelineEvent struct {
	ID                  string   `json:"id"`
	OrganisationID      string   `json:"organisationId"`
	EngagementID        string   `json:"engagementId"`
	OccurredAt          db.Time  `json:"occurredAt"`
	EndedAt             *db.Time `json:"endedAt,omitempty"`
	Phase               string   `json:"phase"`
	Operator            *string  `json:"operator,omitempty"`
	SourceHost          *string  `json:"sourceHost,omitempty"`
	DestinationHost     *string  `json:"destinationHost,omitempty"`
	Tool                *string  `json:"tool,omitempty"`
	Description         string   `json:"description"`
	Commands            *string  `json:"commands"`
	CommandOutput       *string  `json:"commandOutput,omitempty"`
	ConsultantID        *string  `json:"consultantId"`
	AttackMappings      rawJSON  `json:"attackMappings"`
	DetectionStatus     *string  `json:"detectionStatus,omitempty"`
	DetectionNotes      *string  `json:"detectionNotes,omitempty"`
	TimeToDetectSeconds *int     `json:"timeToDetectSeconds,omitempty"`
	ClientVisible       bool     `json:"clientVisible"`
	CreatedAt           db.Time  `json:"createdAt"`
	Version             int      `json:"version"`
	// Filled by completeTimeline.
	Evidence            []TimelineEvidence `json:"evidence"`
	UnavailableEvidence int                `json:"unavailableEvidence"`
	RulesCheck          *RulesCheck        `json:"rulesCheck,omitempty"`
}

const timelineColumns = `id, organisation_id, engagement_id, occurred_at, ended_at, phase, operator, source_host,
destination_host, tool, description, commands, command_output, consultant_id, attack_mappings::text,
detection_status, detection_notes, time_to_detect_seconds, client_visible, created_at, version`

func scanTimeline(row pgx.Row) (TimelineEvent, error) {
	var t TimelineEvent
	var mappings *string
	err := row.Scan(&t.ID, &t.OrganisationID, &t.EngagementID, &t.OccurredAt, &t.EndedAt, &t.Phase, &t.Operator,
		&t.SourceHost, &t.DestinationHost, &t.Tool, &t.Description, &t.Commands, &t.CommandOutput,
		&t.ConsultantID, &mappings, &t.DetectionStatus, &t.DetectionNotes, &t.TimeToDetectSeconds,
		&t.ClientVisible, &t.CreatedAt, &t.Version)
	t.AttackMappings = jsonOrNull(mappings)
	return t, err
}

// ---- time entries --------------------------------------------------------

type TimeEntry struct {
	ID             string  `json:"id"`
	OrganisationID string  `json:"organisationId"`
	EngagementID   string  `json:"engagementId"`
	UserID         string  `json:"userId"`
	Category       string  `json:"category"`
	Hours          string  `json:"hours"`
	Billable       bool    `json:"billable"`
	Description    *string `json:"description"`
	StartedAt      db.Time `json:"startedAt"`
	CreatedAt      db.Time `json:"createdAt"`
}

const timeEntryColumns = `id, organisation_id, engagement_id, user_id, category, hours::text, billable, description,
started_at, created_at`

func scanTimeEntry(row pgx.Row) (TimeEntry, error) {
	var t TimeEntry
	err := row.Scan(&t.ID, &t.OrganisationID, &t.EngagementID, &t.UserID, &t.Category, &t.Hours, &t.Billable,
		&t.Description, &t.StartedAt, &t.CreatedAt)
	return t, err
}

// ---- scope ---------------------------------------------------------------

type ScopeVersion struct {
	ID             string   `json:"id"`
	OrganisationID string   `json:"organisationId"`
	EngagementID   string   `json:"engagementId"`
	Version        int      `json:"version"`
	Status         string   `json:"status"`
	ChangeSummary  *string  `json:"changeSummary"`
	ApprovedBy     *string  `json:"approvedBy"`
	ApprovedAt     *db.Time `json:"approvedAt"`
	CreatedBy      string   `json:"createdBy"`
	CreatedAt      db.Time  `json:"createdAt"`
}

const scopeVersionColumns = `id, organisation_id, engagement_id, version, status, change_summary, approved_by,
approved_at, created_by, created_at`

func scanScopeVersion(row pgx.Row) (ScopeVersion, error) {
	var s ScopeVersion
	err := row.Scan(&s.ID, &s.OrganisationID, &s.EngagementID, &s.Version, &s.Status, &s.ChangeSummary,
		&s.ApprovedBy, &s.ApprovedAt, &s.CreatedBy, &s.CreatedAt)
	return s, err
}

type ScopeItem struct {
	ID                   string   `json:"id"`
	OrganisationID       string   `json:"organisationId"`
	EngagementID         string   `json:"engagementId"`
	ScopeVersionID       string   `json:"scopeVersionId"`
	Name                 string   `json:"name"`
	Type                 string   `json:"type"`
	Value                string   `json:"value"`
	Environment          *string  `json:"environment"`
	Owner                *string  `json:"owner"`
	BusinessCriticality  *string  `json:"businessCriticality"`
	TechnicalCriticality *string  `json:"technicalCriticality"`
	ScopeStatus          string   `json:"scopeStatus"`
	ExclusionReason      *string  `json:"exclusionReason"`
	TestingRestrictions  *string  `json:"testingRestrictions"`
	ApprovedMethods      []string `json:"approvedMethods"`
	Tags                 []string `json:"tags"`
	Notes                *string  `json:"notes"`
	CreatedAt            db.Time  `json:"createdAt"`
	UpdatedAt            db.Time  `json:"updatedAt"`
}

const scopeItemColumns = `id, organisation_id, engagement_id, scope_version_id, name, type, value, environment, owner,
business_criticality, technical_criticality, scope_status, exclusion_reason, testing_restrictions, approved_methods,
tags, notes, created_at, updated_at`

func scanScopeItem(row pgx.Row) (ScopeItem, error) {
	var s ScopeItem
	err := row.Scan(&s.ID, &s.OrganisationID, &s.EngagementID, &s.ScopeVersionID, &s.Name, &s.Type, &s.Value,
		&s.Environment, &s.Owner, &s.BusinessCriticality, &s.TechnicalCriticality, &s.ScopeStatus, &s.ExclusionReason,
		&s.TestingRestrictions, &s.ApprovedMethods, &s.Tags, &s.Notes, &s.CreatedAt, &s.UpdatedAt)
	s.ApprovedMethods, s.Tags = nonNil(s.ApprovedMethods), nonNil(s.Tags)
	return s, err
}

// ---- rules of engagement -------------------------------------------------

type Rules struct {
	ID                   string   `json:"id"`
	OrganisationID       string   `json:"organisationId"`
	EngagementID         string   `json:"engagementId"`
	Version              int      `json:"version"`
	PermittedTestTimes   *string  `json:"permittedTestTimes"`
	SourceIPAddresses    []string `json:"sourceIpAddresses"`
	ApprovedTooling      []string `json:"approvedTooling"`
	ProhibitedTechniques []string `json:"prohibitedTechniques"`
	Restrictions         rawJSON  `json:"restrictions"`
	EmergencyContacts    rawJSON  `json:"emergencyContacts"`
	StopTestingProcedure *string  `json:"stopTestingProcedure"`
	EscalationProcedure  *string  `json:"escalationProcedure"`
	EvidenceHandling     *string  `json:"evidenceHandling"`
	DataDestruction      *string  `json:"dataDestruction"`
	CreatedBy            string   `json:"createdBy"`
	ApprovedAt           *db.Time `json:"approvedAt"`
	CreatedAt            db.Time  `json:"createdAt"`
}

const rulesColumns = `id, organisation_id, engagement_id, version, permitted_test_times, source_ip_addresses,
approved_tooling, prohibited_techniques, restrictions::text, emergency_contacts::text, stop_testing_procedure,
escalation_procedure, evidence_handling, data_destruction, created_by, approved_at, created_at`

func scanRules(row pgx.Row) (Rules, error) {
	var r Rules
	var restrictions, contacts *string
	err := row.Scan(&r.ID, &r.OrganisationID, &r.EngagementID, &r.Version, &r.PermittedTestTimes, &r.SourceIPAddresses,
		&r.ApprovedTooling, &r.ProhibitedTechniques, &restrictions, &contacts, &r.StopTestingProcedure,
		&r.EscalationProcedure, &r.EvidenceHandling, &r.DataDestruction, &r.CreatedBy, &r.ApprovedAt, &r.CreatedAt)
	r.Restrictions, r.EmergencyContacts = jsonOrNull(restrictions), jsonOrNull(contacts)
	r.SourceIPAddresses, r.ApprovedTooling, r.ProhibitedTechniques = nonNil(r.SourceIPAddresses), nonNil(r.ApprovedTooling), nonNil(r.ProhibitedTechniques)
	return r, err
}

// ---- runbooks ------------------------------------------------------------

type RunbookTemplateStep struct {
	ID               string  `json:"id"`
	OrganisationID   string  `json:"organisationId"`
	TemplateID       string  `json:"templateId"`
	Position         int     `json:"position"`
	Title            string  `json:"title"`
	Objective        *string `json:"objective"`
	Procedure        string  `json:"procedure"`
	ExpectedEvidence *string `json:"expectedEvidence"`
	Required         bool    `json:"required"`
}

const templateStepColumns = `id, organisation_id, template_id, position, title, objective, procedure, expected_evidence, required`

func scanTemplateStep(row pgx.Row) (RunbookTemplateStep, error) {
	var s RunbookTemplateStep
	err := row.Scan(&s.ID, &s.OrganisationID, &s.TemplateID, &s.Position, &s.Title, &s.Objective, &s.Procedure,
		&s.ExpectedEvidence, &s.Required)
	return s, err
}

type RunbookTemplate struct {
	ID              string                `json:"id"`
	OrganisationID  string                `json:"organisationId"`
	Name            string                `json:"name"`
	Description     *string               `json:"description"`
	AssessmentTypes []string              `json:"assessmentTypes"`
	Tags            []string              `json:"tags"`
	Version         int                   `json:"version"`
	Status          string                `json:"status"`
	CreatedBy       string                `json:"createdBy"`
	CreatedAt       db.Time               `json:"createdAt"`
	UpdatedAt       db.Time               `json:"updatedAt"`
	ArchivedAt      *db.Time              `json:"archivedAt"`
	Steps           []RunbookTemplateStep `json:"steps,omitempty"`
}

const templateColumns = `id, organisation_id, name, description, assessment_types, tags, version, status, created_by,
created_at, updated_at, archived_at`

func scanTemplate(row pgx.Row) (RunbookTemplate, error) {
	var t RunbookTemplate
	err := row.Scan(&t.ID, &t.OrganisationID, &t.Name, &t.Description, &t.AssessmentTypes, &t.Tags, &t.Version,
		&t.Status, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &t.ArchivedAt)
	t.AssessmentTypes, t.Tags = nonNil(t.AssessmentTypes), nonNil(t.Tags)
	return t, err
}

type EngagementRunbookStep struct {
	ID                  string   `json:"id"`
	OrganisationID      string   `json:"organisationId"`
	EngagementRunbookID string   `json:"engagementRunbookId"`
	Position            int      `json:"position"`
	Title               string   `json:"title"`
	Objective           *string  `json:"objective"`
	Procedure           string   `json:"procedure"`
	ExpectedEvidence    *string  `json:"expectedEvidence"`
	Required            bool     `json:"required"`
	Status              string   `json:"status"`
	Notes               *string  `json:"notes"`
	FindingID           *string  `json:"findingId"`
	EvidenceID          *string  `json:"evidenceId"`
	TaskID              *string  `json:"taskId"`
	CompletedBy         *string  `json:"completedBy"`
	CompletedAt         *db.Time `json:"completedAt"`
	UpdatedAt           db.Time  `json:"updatedAt"`
}

const runbookStepColumns = `id, organisation_id, engagement_runbook_id, position, title, objective, procedure,
expected_evidence, required, status, notes, finding_id, evidence_id, task_id, completed_by, completed_at, updated_at`

func scanRunbookStep(row pgx.Row) (EngagementRunbookStep, error) {
	var s EngagementRunbookStep
	err := row.Scan(&s.ID, &s.OrganisationID, &s.EngagementRunbookID, &s.Position, &s.Title, &s.Objective,
		&s.Procedure, &s.ExpectedEvidence, &s.Required, &s.Status, &s.Notes, &s.FindingID, &s.EvidenceID, &s.TaskID,
		&s.CompletedBy, &s.CompletedAt, &s.UpdatedAt)
	return s, err
}

type EngagementRunbook struct {
	ID              string                  `json:"id"`
	OrganisationID  string                  `json:"organisationId"`
	EngagementID    string                  `json:"engagementId"`
	TemplateID      *string                 `json:"templateId"`
	TemplateName    string                  `json:"templateName"`
	TemplateVersion int                     `json:"templateVersion"`
	Status          string                  `json:"status"`
	CreatedBy       string                  `json:"createdBy"`
	CreatedAt       db.Time                 `json:"createdAt"`
	StartedAt       *db.Time                `json:"startedAt"`
	CompletedAt     *db.Time                `json:"completedAt"`
	Steps           []EngagementRunbookStep `json:"steps,omitempty"`
}

const runbookColumns = `id, organisation_id, engagement_id, template_id, template_name, template_version, status,
created_by, created_at, started_at, completed_at`

func scanRunbook(row pgx.Row) (EngagementRunbook, error) {
	var r EngagementRunbook
	err := row.Scan(&r.ID, &r.OrganisationID, &r.EngagementID, &r.TemplateID, &r.TemplateName, &r.TemplateVersion,
		&r.Status, &r.CreatedBy, &r.CreatedAt, &r.StartedAt, &r.CompletedAt)
	return r, err
}

// collect runs a query and scans every row with scan.
func collect[T any](rows pgx.Rows, err error, scan func(pgx.Row) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
