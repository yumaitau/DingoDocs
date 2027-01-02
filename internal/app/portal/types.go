package portal

import (
	"bytes"
	"encoding/json"
	"time"

	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Actor mirrors PortalActor / CommentActor ({organisationId, userId}).
type Actor struct {
	OrganisationID string
	UserID         string
	ImpersonatedBy string
}

func actorOf(a authz.Actor) Actor {
	return Actor{OrganisationID: a.OrganisationID, UserID: a.UserID, ImpersonatedBy: a.ImpersonatedBy}
}

// Finding statuses a client may see (visibleFindingStatuses).
var visibleFindingStatuses = authz.ClientFindingStatuses

// Clients see a report as it was issued to them (rv joined to its report r).
// Starting a revision renames the report and marks the last version superseded
// at once, but neither means anything to a client until the revision is issued.
const (
	issuedTitleSQL  = `coalesce(nullif(rv.content->>'title', ''), r.title)`
	issuedStatusSQL = `case when rv.status = 'superseded' and rv.published_at is not null and r.status <> 'superseded'
  and not exists (select 1 from report_versions n where n.report_id = rv.report_id and n.organisation_id = rv.organisation_id
    and n.version > rv.version and (n.immutable or n.client_visible)) then 'published' else rv.status::text end`
)

// Report version statuses the portal may show.
var portalReportStatuses = []string{"client_review", "approved", "published", "superseded"}

// RemediationStatuses mirrors RemediationStatus.
var RemediationStatuses = []string{"open", "in_progress", "remediated", "partially_remediated", "not_remediated", "risk_accepted"}

// RetestOutcomes mirrors RetestOutcome.
var RetestOutcomes = []string{"fixed", "partially_remediated", "not_remediated", "risk_accepted", "unable_to_verify"}

// EngagementFindingSummary holds per-engagement client-visible finding totals
// shown on the portal landing page.
type EngagementFindingSummary struct {
	Total            int `json:"total"`
	Open             int `json:"open"`
	CriticalHighOpen int `json:"criticalHighOpen"`
	RiskAccepted     int `json:"riskAccepted"`
	Resolved         int `json:"resolved"`
}

// PortalFindingOccurrence identifies one engagement occurrence of a recurring
// or returned finding.
type PortalFindingOccurrence struct {
	EngagementID        string  `json:"engagementId"`
	EngagementName      string  `json:"engagementName"`
	EngagementReference *string `json:"engagementReference"`
	FindingID           string  `json:"findingId"`
	Identifier          string  `json:"identifier"`
	Status              string  `json:"status"`
	Severity            string  `json:"severity"`
	FailedRetests       int     `json:"failedRetests"`
}

// PortalRecurringFinding is a finding that returned on retest or appeared
// across more than one shared assessment.
type PortalRecurringFinding struct {
	Title             string                    `json:"title"`
	Severity          string                    `json:"severity"`
	Reason            string                    `json:"reason"`
	AssessmentCount   int                       `json:"assessmentCount"`
	FailedRetestCount int                       `json:"failedRetestCount"`
	Occurrences       []PortalFindingOccurrence `json:"occurrences"`
}

// PortalRiskAcceptedItem is one client-visible risk-accepted finding across
// the client's shared assessments.
type PortalRiskAcceptedItem struct {
	FindingID           string   `json:"findingId"`
	EngagementID        string   `json:"engagementId"`
	EngagementName      string   `json:"engagementName"`
	EngagementReference *string  `json:"engagementReference"`
	Identifier          string   `json:"identifier"`
	Title               string   `json:"title"`
	Severity            string   `json:"severity"`
	ClientOwner         *string  `json:"clientOwner"`
	AcceptedBy          *string  `json:"acceptedBy"`
	Rationale           *string  `json:"rationale"`
	AcceptedAt          *db.Time `json:"acceptedAt"`
}

// PortalPosture summarises client-visible security posture across all
// engagements shared with the signed-in client contact.
type PortalPosture struct {
	SharedEngagements int                      `json:"sharedEngagements"`
	TotalFindings     int                      `json:"totalFindings"`
	OpenFindings      int                      `json:"openFindings"`
	ResolvedFindings  int                      `json:"resolvedFindings"`
	RiskAcceptedCount int                      `json:"riskAcceptedCount"`
	OpenBySeverity    map[string]int           `json:"openBySeverity"`
	OpenDefinition    string                   `json:"openDefinition"`
	RecurringTotal    int                      `json:"recurringTotal"`
	RecurringFindings []PortalRecurringFinding `json:"recurringFindings"`
	RiskAcceptedItems []PortalRiskAcceptedItem `json:"riskAcceptedItems"`
}

// EngagementView is the portalEngagementQuery row with JSON dates.
type EngagementView struct {
	ID                     string                    `json:"id"`
	OrganisationID         string                    `json:"organisationId"`
	ClientID               string                    `json:"clientId"`
	Name                   string                    `json:"name"`
	Reference              *string                   `json:"reference"`
	Type                   string                    `json:"type"`
	Status                 string                    `json:"status"`
	StartDate              *db.Date                  `json:"startDate"`
	EndDate                *db.Date                  `json:"endDate"`
	Objectives             *string                   `json:"objectives"`
	SecurityClassification *string                   `json:"securityClassification"`
	ClientName             string                    `json:"clientName"`
	ContactID              string                    `json:"contactId"`
	AccessLevel            string                    `json:"accessLevel"`
	FindingSummary         *EngagementFindingSummary `json:"findingSummary,omitempty"`
}

func dateOf(t *time.Time) *db.Date {
	if t == nil {
		return nil
	}
	return &db.Date{Time: *t}
}

func viewOf(g authz.PortalGrant) EngagementView {
	return EngagementView{
		ID: g.ID, OrganisationID: g.OrganisationID, ClientID: g.ClientID, Name: g.Name,
		Reference: g.Reference, Type: g.Type, Status: g.Status,
		StartDate: dateOf(g.StartDate), EndDate: dateOf(g.EndDate),
		Objectives: g.Objectives, SecurityClassification: g.SecurityClassification,
		ClientName: g.ClientName, ContactID: g.ContactID, AccessLevel: g.AccessLevel,
	}
}

// PortalScopeVersion is the approved scope version as the portal page
// rendered it (version and approval date only; no internal user ids).
type PortalScopeVersion struct {
	ID         string   `json:"id"`
	Version    int      `json:"version"`
	ApprovedAt *db.Time `json:"approvedAt"`
}

// ScopeItem is the client-safe scope item projection.
type ScopeItem struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Type                string   `json:"type"`
	Value               string   `json:"value"`
	Environment         *string  `json:"environment"`
	ScopeStatus         string   `json:"scopeStatus"`
	ExclusionReason     *string  `json:"exclusionReason"`
	TestingRestrictions *string  `json:"testingRestrictions"`
	ApprovedMethods     []string `json:"approvedMethods"`
}

// PortalFinding is the client-safe finding projection (no technical detail).
type PortalFinding struct {
	ID                   string  `json:"id"`
	Identifier           string  `json:"identifier"`
	Title                string  `json:"title"`
	Status               string  `json:"status"`
	Severity             string  `json:"severity"`
	ExecutiveSummary     *string `json:"executiveSummary"`
	BusinessImpact       *string `json:"businessImpact"`
	Remediation          *string `json:"remediation"`
	VerificationGuidance *string `json:"verificationGuidance"`
	// AffectedAssets are names only, as in the client's copy of the report.
	AffectedAssets []string `json:"affectedAssets"`
	ClientOwner    *string  `json:"clientOwner"`
	DueAt          *db.Time `json:"dueAt"`
	RetestStatus   *string  `json:"retestStatus"`
	Version        int      `json:"version"`
	PublishedAt    *db.Time `json:"publishedAt"`
	// EvidenceIDs are the client-visible files linked to the finding.
	EvidenceIDs []string `json:"evidenceIds"`
}

// PortalReport is one shared report version.
type PortalReport struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	ReportStatus     string   `json:"reportStatus"`
	VersionID        string   `json:"versionId"`
	Version          int      `json:"version"`
	VersionStatus    string   `json:"versionStatus"`
	ReviewRevision   string   `json:"reviewRevision"`
	PublishedAt      *db.Time `json:"publishedAt"`
	ClientApprovedAt *db.Time `json:"clientApprovedAt"`
}

// PortalEvidence is a client-visible evidence item.
type PortalEvidence struct {
	ID               string  `json:"id"`
	OriginalFilename string  `json:"originalFilename"`
	MediaType        string  `json:"mediaType"`
	SizeBytes        int64   `json:"sizeBytes"`
	SHA256           string  `json:"sha256"`
	Version          int     `json:"version"`
	CreatedAt        db.Time `json:"createdAt"`
}

// PortalComment is a client-visible comment. Mentions (resolved internal
// member emails) and the author id are not sent: the TS page rendered only
// body/createdAt/editedAt and never shipped them to the browser.
type PortalComment struct {
	ID         string  `json:"id"`
	TargetType string  `json:"targetType"`
	TargetID   string  `json:"targetId"`
	Body       string  `json:"body"`
	ParentID   *string `json:"parentId"`
	// ContactName is set when a portal contact wrote the comment. Staff are
	// never named to the client; the portal shows them as the assessment team.
	ContactName *string  `json:"contactName"`
	CreatedAt   db.Time  `json:"createdAt"`
	EditedAt    *db.Time `json:"editedAt"`
	CanEdit     bool     `json:"canEdit"`
	CanRemove   bool     `json:"canRemove"`
}

// RemediationUpdate is a remediation_updates row.
type RemediationUpdate struct {
	ID             string  `json:"id"`
	OrganisationID string  `json:"organisationId"`
	FindingID      string  `json:"findingId"`
	SubmittedBy    *string `json:"submittedBy"`
	Status         string  `json:"status"`
	Owner          *string `json:"owner"`
	Note           *string `json:"note"`
	CreatedAt      db.Time `json:"createdAt"`
}

const remediationColumns = `id, organisation_id, finding_id, submitted_by, status, owner, note, created_at`

func scanRemediation(row interface{ Scan(...any) error }) (RemediationUpdate, error) {
	var u RemediationUpdate
	err := row.Scan(&u.ID, &u.OrganisationID, &u.FindingID, &u.SubmittedBy, &u.Status, &u.Owner, &u.Note, &u.CreatedAt)
	return u, err
}

// PortalRemediationUpdate is the client-safe remediation update (no
// submitter id): what the portal page rendered.
type PortalRemediationUpdate struct {
	ID        string  `json:"id"`
	FindingID string  `json:"findingId"`
	Status    string  `json:"status"`
	Owner     *string `json:"owner"`
	Note      *string `json:"note"`
	CreatedAt db.Time `json:"createdAt"`
}

// PortalRetestAttempt is the client-safe retest attempt. The stored
// attempt also holds the full finding snapshot (technical detail, proof of
// concept, provenance, author/reviewer ids), the tester's comparison and
// completion notes, and the assignee: none of it may reach a client.
type PortalRetestAttempt struct {
	ID           string   `json:"id"`
	FindingID    string   `json:"findingId"`
	Status       string   `json:"status"`
	Outcome      *string  `json:"outcome"`
	ScheduledFor *db.Time `json:"scheduledFor"`
	RequestedAt  db.Time  `json:"requestedAt"`
	CompletedAt  *db.Time `json:"completedAt"`
}

// PortalRetestNote is a client-visible retest note (no author id).
type PortalRetestNote struct {
	ID              string  `json:"id"`
	RetestAttemptID string  `json:"retestAttemptId"`
	Visibility      string  `json:"visibility"`
	Body            string  `json:"body"`
	CreatedAt       db.Time `json:"createdAt"`
}

// RetestAttempt is a retest_attempts row (drizzle key order).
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

func attemptColumns(alias string) string {
	p := ""
	if alias != "" {
		p = alias + "."
	}
	return p + "id, " + p + "organisation_id, " + p + "finding_id, " + p + "requested_by, " + p + "assigned_to, " +
		p + "status, " + p + "outcome, " + p + "notes, " + p + "scheduled_for, " + p + "original_finding_version, " +
		p + "original_snapshot, " + p + "remediation_snapshot, " + p + "comparison, " + p + "updated_report_version_id, " +
		p + "requested_at, " + p + "completed_at"
}

func (a *RetestAttempt) dest() []any {
	return []any{&a.ID, &a.OrganisationID, &a.FindingID, &a.RequestedBy, &a.AssignedTo, &a.Status, &a.Outcome,
		&a.Notes, &a.ScheduledFor, &a.OriginalFindingVersion, &a.OriginalSnapshot, &a.RemediationSnapshot,
		&a.Comparison, &a.UpdatedReportVersionID, &a.RequestedAt, &a.CompletedAt}
}

// RetestNote is a retest_notes row.
type RetestNote struct {
	ID              string  `json:"id"`
	OrganisationID  string  `json:"organisationId"`
	RetestAttemptID string  `json:"retestAttemptId"`
	AuthorID        *string `json:"authorId"`
	Visibility      string  `json:"visibility"`
	Body            string  `json:"body"`
	CreatedAt       db.Time `json:"createdAt"`
}

const retestNoteColumns = `id, organisation_id, retest_attempt_id, author_id, visibility, body, created_at`

func scanRetestNote(row interface{ Scan(...any) error }) (RetestNote, error) {
	var n RetestNote
	err := row.Scan(&n.ID, &n.OrganisationID, &n.RetestAttemptID, &n.AuthorID, &n.Visibility, &n.Body, &n.CreatedAt)
	return n, err
}

// Counts is a JSON object that keeps insertion order (JS object semantics).
type Counts struct {
	keys   []string
	values map[string]int
}

func newCounts() *Counts { return &Counts{values: map[string]int{}} }

func (c *Counts) inc(key string) {
	if _, ok := c.values[key]; !ok {
		c.keys = append(c.keys, key)
	}
	c.values[key]++
}

// Get returns the count for key.
func (c *Counts) Get(key string) int { return c.values[key] }

// Len is the number of keys.
func (c *Counts) Len() int { return len(c.keys) }

func (c *Counts) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range c.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		b.Write(key)
		b.WriteByte(':')
		val, _ := json.Marshal(c.values[k])
		b.Write(val)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// Analytics mirrors buildPortalAnalytics output.
type Analytics struct {
	OpenBySeverity          *Counts `json:"openBySeverity"`
	RemediationStatusCounts *Counts `json:"remediationStatusCounts"`
	RetestOutcomeCounts     *Counts `json:"retestOutcomeCounts"`
	OverdueCount            int     `json:"overdueCount"`
	OpenCount               int     `json:"openCount"`
}

// EngagementData is getPortalEngagement's result reduced to what the TS
// portal page rendered. TS computed it in a server component, so internal
// columns never reached the browser; here the JSON is the browser payload,
// so every list is a client-safe projection.
type EngagementData struct {
	Engagement         EngagementView            `json:"engagement"`
	ApprovedScope      *PortalScopeVersion       `json:"approvedScope"`
	Scope              []ScopeItem               `json:"scope"`
	Findings           []PortalFinding           `json:"findings"`
	Reports            []PortalReport            `json:"reports"`
	Evidence           []PortalEvidence          `json:"evidence"`
	Comments           []PortalComment           `json:"comments"`
	RemediationUpdates []PortalRemediationUpdate `json:"remediationUpdates"`
	RetestAttempts     []PortalRetestAttempt     `json:"retestAttempts"`
	RetestNotes        []PortalRetestNote        `json:"retestNotes"`
	Cleanup            []PortalCleanupItem       `json:"cleanup"`
	Analytics          Analytics                 `json:"analytics"`
	// JiraConnected is false when pushing to Jira could only say it is not set up.
	JiraConnected bool `json:"jiraConnected"`
}

// findingRow is the subset of the findings row portal mutations need.
type findingRow struct {
	ID            string
	EngagementID  string
	Identifier    string
	Title         string
	Status        string
	Version       int
	ClientOwner   *string
	RetestStatus  *string
	ClientVisible bool
	PublishedAt   *time.Time
}

const findingRowColumns = `f.id, f.engagement_id, f.identifier, f.title, f.status::text, f.version, f.client_owner, f.retest_status, f.client_visible, f.published_at`

func scanFindingRow(row interface{ Scan(...any) error }) (findingRow, error) {
	var f findingRow
	err := row.Scan(&f.ID, &f.EngagementID, &f.Identifier, &f.Title, &f.Status, &f.Version, &f.ClientOwner, &f.RetestStatus, &f.ClientVisible, &f.PublishedAt)
	return f, err
}

func jsTimestamp(expr string) string {
	return `to_char(` + expr + ` at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
}

// findingSnapshotSQL builds the jsonb of `{ ...finding }` exactly as drizzle
// serialised the full findings row (camelCase keys, ISO timestamps, numeric
// as string).
func findingSnapshotSQL(a string) string {
	t := func(c string) string { return jsTimestamp(a + "." + c) }
	return `jsonb_build_object(
 'id', ` + a + `.id, 'organisationId', ` + a + `.organisation_id, 'engagementId', ` + a + `.engagement_id,
 'templateId', ` + a + `.template_id, 'templateVersion', ` + a + `.template_version, 'templateSnapshot', ` + a + `.template_snapshot,
 'identifier', ` + a + `.identifier, 'title', ` + a + `.title, 'status', ` + a + `.status, 'severity', ` + a + `.severity,
 'severityLocked', ` + a + `.severity_locked, 'riskRating', ` + a + `.risk_rating, 'likelihood', ` + a + `.likelihood, 'impact', ` + a + `.impact,
 'cvssVector', ` + a + `.cvss_vector, 'cvssScore', ` + a + `.cvss_score::text, 'executiveSummary', ` + a + `.executive_summary,
 'technicalDetail', ` + a + `.technical_detail, 'reproductionSteps', ` + a + `.reproduction_steps, 'proofOfConcept', ` + a + `.proof_of_concept,
 'businessImpact', ` + a + `.business_impact, 'technicalImpact', ` + a + `.technical_impact, 'remediation', ` + a + `.remediation,
 'verificationGuidance', ` + a + `.verification_guidance, 'references', to_jsonb(` + a + `.references), 'mappings', ` + a + `.mappings,
 'cwe', ` + a + `.cwe, 'owasp', ` + a + `.owasp, 'attackTechniques', to_jsonb(` + a + `.attack_techniques), 'cve', ` + a + `.cve,
 'epssScore', ` + a + `.epss_score, 'kev', ` + a + `.kev, 'complianceTags', to_jsonb(` + a + `.compliance_tags),
 'retainUntil', ` + t("retain_until") + `, 'authorId', ` + a + `.author_id, 'reviewerId', ` + a + `.reviewer_id,
 'clientOwner', ` + a + `.client_owner, 'dueAt', ` + t("due_at") + `, 'retestStatus', ` + a + `.retest_status,
 'version', ` + a + `.version, 'approvedVersion', ` + a + `.approved_version, 'clientVisible', ` + a + `.client_visible,
 'sourceFingerprint', ` + a + `.source_fingerprint, 'sourceProvenance', ` + a + `.source_provenance,
 'publishedAt', ` + t("published_at") + `, 'createdAt', ` + t("created_at") + `, 'updatedAt', ` + t("updated_at") + `,
 'deletedAt', ` + t("deleted_at") + `)`
}

func remediationSnapshotSQL(a string) string {
	return `jsonb_build_object('id', ` + a + `.id, 'organisationId', ` + a + `.organisation_id, 'findingId', ` + a + `.finding_id,
 'submittedBy', ` + a + `.submitted_by, 'status', ` + a + `.status, 'owner', ` + a + `.owner, 'note', ` + a + `.note,
 'createdAt', ` + jsTimestamp(a+".created_at") + `)`
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
