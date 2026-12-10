package app

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"dingodocs/internal/authz"
)

// Cross-domain calls go through these small interfaces ("ports"), never by
// importing another domain's package (that would make parallel work
// conflict and creates import cycles). The OWNER domain implements the port
// and installs it in Register via d.Services.Set<Name>(impl); consumers call
// d.Services.<Name>() at request time (after all Register calls ran). A nil
// port means the owner has not implemented it yet: consumers must return an
// error (apperr.Domain("... not available")), never panic.
//
// Port shapes mirror the TS functions that crossed domain boundaries (see
// docs/rewrite/ARCHITECTURE.md §Cross-domain ports). An owner MAY extend its
// port interface (add methods) — consumers only rely on what is listed here.
// Changing an existing method signature requires coordinating with every
// consumer listed in the comment.

// EngagementWorkspace is owned by engagements.
// Consumers: importsexchange (data-exchange), findings (retest-api).
type EngagementWorkspace interface {
	// createWorkspaceNote
	CreateNote(ctx context.Context, a authz.Actor, in NoteInput) (id string, err error)
	// createTimelineEntry
	CreateTimelineEntry(ctx context.Context, a authz.Actor, in TimelineInput) (id string, err error)
	// refreshEngagementHealth(organisationId, engagementId)
	RefreshHealth(ctx context.Context, organisationID, engagementID string) error
	// assertEngagementWritable for an engagement row (returns apperr.EngagementReadOnly)
	AssertWritable(ctx context.Context, organisationID, engagementID string) error
}

// NoteInput mirrors createWorkspaceNote input.
type NoteInput struct {
	EngagementID string
	Title, Body  string
	Kind         string // note | testing_journal
	Visibility   string // private | team | client ("" = default)
	AssetIDs     []string
}

// TimelineInput mirrors createTimelineEntry input.
type TimelineInput struct {
	EngagementID   string
	OccurredAt     time.Time
	Phase          string
	Description    string
	Commands       string
	ClientVisible  bool
	AttackMappings string
}

// Evidence is owned by findings (evidence lives with findings: services/evidence.ts).
// Consumers: importsexchange (uploadEvidenceWith), portal (uploadEvidence,
// evidenceAccessCondition), reports (report-client-view), platform
// (global-search), integrationsops (ai captions, evidence.scan jobs).
type Evidence interface {
	Upload(ctx context.Context, a EvidenceActor, in EvidenceUpload) (EvidenceRecord, error)
	// AccessCondition returns the SQL fragment of evidenceAccessCondition
	// for table alias `ev` with parameters appended to args.
	AccessCondition(v EvidenceViewer, alias string, args ArgAdder) string
	// ScopedActor mirrors scopedEvidenceActor.
	ScopedActor(ctx context.Context, organisationID, userID string, roles []authz.Role) (EvidenceActor, error)
}

// ArgAdder is satisfied by *db.Args.
type ArgAdder interface{ Add(v any) string }

// EvidenceActor mirrors EvidenceActor.
type EvidenceActor struct {
	OrganisationID    string
	UserID            string
	CanViewRestricted bool
	ClientIDs         []string // portal actors
	EngagementIDs     []string // non-org-wide internal actors
	ServiceAccountID  string
}

// EvidenceViewer mirrors the evidenceAccessCondition viewer.
type EvidenceViewer struct {
	UserID            string
	CanViewRestricted bool
	ClientVisibleOnly bool
}

// EvidenceUpload mirrors UploadEvidenceInput.
type EvidenceUpload struct {
	EngagementID      string
	Filename          string
	MediaType         string
	Body              io.Reader
	Size              int64
	Classification    string // internal | restricted | client_visible
	RestrictionReason string
	RestrictedUserIDs []string
	RetentionUntil    *time.Time
	ReplaceEvidenceID string
	AssetIDs          []string
	AllowDuplicate    bool
}

// EvidenceRecord is the inserted evidence row subset callers need.
type EvidenceRecord struct {
	ID, EngagementID, Filename, MediaType, SHA256, StorageKey, Classification string
	Size                                                                      int64
}

// Findings is owned by findings.
// Consumers: integrationsops (jira transitionFinding), importsexchange
// (findingScheduleDefaults), portal (retests touching findings).
type Findings interface {
	// transitionFinding (emits finding events)
	Transition(ctx context.Context, a authz.Actor, findingID, toStatus, comment string) error
	// findingScheduleDefaults -> (dueAt, retainUntil)
	ScheduleDefaults(ctx context.Context, organisationID, clientID, severity string, dueAt *time.Time) (*time.Time, *time.Time, error)
}

// Reports is owned by reports.
// Consumers: portal (createReportRevision, client report rendering).
type Reports interface {
	CreateRevision(ctx context.Context, a authz.Actor, reportID string) (versionID string, err error)
	// RenderClientVersion renders a stored report version for a client
	// (presentClientReport + renderReport) in format pdf|docx|html.
	RenderClientVersion(ctx context.Context, organisationID string, content []byte, format string) ([]byte, string, error)
}

// Portal is owned by portal.
// Consumers: platform (global-search: listPortalEngagements).
type Portal interface {
	ListEngagements(ctx context.Context, organisationID, userID string) ([]authz.PortalGrant, error)
}

// Comments is owned by portal (services/comments.ts is used by the portal
// and the internal finding/report comment threads).
// Consumers: findings, reports.
type Comments interface {
	Create(ctx context.Context, a authz.Actor, in CommentInput) (id string, err error)
	Reply(ctx context.Context, a authz.Actor, parentID, body string) (id string, err error)
}

// CommentInput mirrors createComment input.
type CommentInput struct {
	TargetType, TargetID, Body, Visibility, Title, ActionURL string
}

// Jobs is owned by integrationsops (background_jobs queue).
// Consumers: every domain that enqueued jobs (reports report.generate,
// findings evidence.scan, platform retention.*, integrationsops itself).
type Jobs interface {
	// Enqueue inserts a background_jobs row using Q(ctx) so it commits with
	// the caller's transaction. idempotencyKey "" = none.
	Enqueue(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string) (id string, err error)
	// RegisterHandler installs a Go handler for a job type (called from
	// Register; the dispatcher started by integrationsops.Start runs it).
	RegisterHandler(jobType string, h JobHandler)
}

// JobHandler runs one claimed job.
type JobHandler func(ctx context.Context, organisationID string, payload map[string]any) error

// AccountSecurity is owned by auth-core (account-security.ts).
// Consumers: platform (settings/team pages), portal (portal security page).
type AccountSecurity interface {
	RevokeOrganisationUserSessions(ctx context.Context, a authz.Actor, userID string) error
}

// Services is the port registry.
type Services struct {
	mu                  sync.RWMutex
	engagementWorkspace EngagementWorkspace
	evidence            Evidence
	findings            Findings
	reports             Reports
	portal              Portal
	comments            Comments
	jobs                Jobs
	accountSecurity     AccountSecurity
}

func set[T any](s *Services, dst *T, v T, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero T
	if any(*dst) != any(zero) {
		panic(fmt.Sprintf("app.Services: %s already set", name))
	}
	*dst = v
}

func get[T any](s *Services, v *T) T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return *v
}

func (s *Services) SetEngagementWorkspace(v EngagementWorkspace) {
	set(s, &s.engagementWorkspace, v, "EngagementWorkspace")
}
func (s *Services) EngagementWorkspace() EngagementWorkspace { return get(s, &s.engagementWorkspace) }
func (s *Services) SetEvidence(v Evidence)                   { set(s, &s.evidence, v, "Evidence") }
func (s *Services) Evidence() Evidence                       { return get(s, &s.evidence) }
func (s *Services) SetFindings(v Findings)                   { set(s, &s.findings, v, "Findings") }
func (s *Services) Findings() Findings                       { return get(s, &s.findings) }
func (s *Services) SetReports(v Reports)                     { set(s, &s.reports, v, "Reports") }
func (s *Services) Reports() Reports                         { return get(s, &s.reports) }
func (s *Services) SetPortal(v Portal)                       { set(s, &s.portal, v, "Portal") }
func (s *Services) Portal() Portal                           { return get(s, &s.portal) }
func (s *Services) SetComments(v Comments)                   { set(s, &s.comments, v, "Comments") }
func (s *Services) Comments() Comments                       { return get(s, &s.comments) }
func (s *Services) SetJobs(v Jobs)                           { set(s, &s.jobs, v, "Jobs") }
func (s *Services) Jobs() Jobs                               { return get(s, &s.jobs) }
func (s *Services) SetAccountSecurity(v AccountSecurity) {
	set(s, &s.accountSecurity, v, "AccountSecurity")
}
func (s *Services) AccountSecurity() AccountSecurity { return get(s, &s.accountSecurity) }
