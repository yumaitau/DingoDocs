package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Cross-domain calls go through these small interfaces ("ports"), never by
// importing another domain's package (that would make parallel work
// conflict and creates import cycles). The OWNER domain implements the port
// and installs it in Register via d.Services.Set<Name>(impl); consumers call
// d.Services.<Name>() at request time (after all Register calls ran). A nil
// port means the owner has not implemented it yet: consumers must return an
// error (apperr.ServerFault("... not available")), never panic.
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
	// CheckCvss compares a score with its CVSS vector. Both results are empty
	// when they agree or there is no vector; problem is set when the vector is
	// not valid.
	CheckCvss(vector, score *string) (calculated, problem string)
}

// Reports is owned by reports.
// Consumers: portal (createReportRevision, client report rendering).
type Reports interface {
	CreateRevision(ctx context.Context, a authz.Actor, reportID string) (versionID string, err error)
	CheckClientApproval(content []byte) error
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
// Errors for refused operations are apperr.Domain with the TS messages
// ("Cannot invite a more privileged role", "Cannot change your own role",
// "Cannot demote the last organisation owner", ...).
type AccountSecurity interface {
	RevokeOrganisationUserSessions(ctx context.Context, a authz.Actor, userID string) error
	// revokeOrganisationUserSessions (returns the revoked session count)
	RevokeOrganisationUserSessionsCount(ctx context.Context, a authz.Actor, userID string) (int, error)
	// listUserDevices (sessions not created by impersonation, newest first)
	ListUserDevices(ctx context.Context, userID string) ([]SecurityDevice, error)
	// revokeOwnSession
	RevokeOwnSession(ctx context.Context, a authz.Actor, sessionID string) error
	// listOrganisationUsers
	ListOrganisationUsers(ctx context.Context, organisationID string) ([]OrganisationUser, error)
	// createSecureInvitation (returns the invitation id)
	CreateSecureInvitation(ctx context.Context, a authz.Actor, email, role string) (string, error)
	// listPendingInvitations
	ListPendingInvitations(ctx context.Context, organisationID string) ([]PendingInvitation, error)
	// acceptSecureInvitation (returns the organisation id)
	AcceptSecureInvitation(ctx context.Context, userID, userEmail, token string) (string, error)
	// revokeSecureInvitation
	RevokeSecureInvitation(ctx context.Context, a authz.Actor, invitationID string) error
	// updateOrganisationMemberRole (returns the new role)
	UpdateOrganisationMemberRole(ctx context.Context, a authz.Actor, userID, role string) (string, error)
	// RemoveOrganisationMember ends a person's access to the organisation.
	RemoveOrganisationMember(ctx context.Context, a authz.Actor, userID string) error
}

// SecurityDevice mirrors listUserDevices rows.
type SecurityDevice struct {
	ID        string  `json:"id"`
	UserAgent *string `json:"userAgent"`
	IPAddress *string `json:"ipAddress"`
	CreatedAt db.Time `json:"createdAt"`
	UpdatedAt db.Time `json:"updatedAt"`
	ExpiresAt db.Time `json:"expiresAt"`
}

// OrganisationUser mirrors listOrganisationUsers rows.
type OrganisationUser struct {
	UserID                string `json:"userId"`
	Name                  string `json:"name"`
	Email                 string `json:"email"`
	Role                  string `json:"role"`
	ActiveSessions        int    `json:"activeSessions"`
	ActivePersonalAPIKeys int    `json:"activePersonalApiKeys"`
}

// PendingInvitation mirrors listPendingInvitations rows.
type PendingInvitation struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	Role      string  `json:"role"`
	ExpiresAt db.Time `json:"expiresAt"`
}

// AuthSessions is owned by auth-core: the Better Auth database hooks and
// router guards of src/lib/auth/auth.ts, for /api/auth/* endpoints that
// another domain serves. Consumer: auth-federation (OAuth callbacks,
// sign-in/social, SAML ACS, /sso/*).
type AuthSessions interface {
	// CreateSession mirrors internalAdapter.createSession with the
	// session.create hooks in Better Auth order: admin ban check (plugin
	// hook), second-factor guard (auth.ts hook, incl. trustsIdpMfa for the
	// SAML ACS), insert, then the authentication.session.created audit.
	// Refusals are *AuthHookError (403 BANNED_USER, or a 302 to
	// /sign-in?error=two_factor_required).
	CreateSession(ctx context.Context, r *http.Request, in AuthSessionCreate) (*session.Session, error)
	// DeleteSessionByToken deletes a session and writes the
	// authentication.session.ended audit (session.delete.after hook).
	DeleteSessionByToken(ctx context.Context, r *http.Request, token string) error
	// CheckSignUp mirrors databaseHooks.user.create.before (SIGN_UP_MODE +
	// x-dingodocs-invitation lookup). path is the Better Auth route
	// template ("/callback/:id", "/sso/saml/:orgSlug/acs", ...). nil =
	// allowed; refusal = *AuthHookError 403 SIGN_UP_DISABLED.
	CheckSignUp(ctx context.Context, r *http.Request, path, email string) error
	// RateLimit consumes the shared Better Auth memory limiter for a path
	// relative to /api/auth (e.g. "/sso/saml/acme/acs"). On refusal the
	// caller answers 429 {"message":"Too many requests. Please try again
	// later."} with X-Retry-After and Retry-After = retryAfter.
	RateLimit(r *http.Request, path string) (allowed bool, retryAfter int)
	// RevokedSessionGuard mirrors the hooks.before revoked-session guard
	// (nil when allowed; *AuthHookError 401 SESSION_REVOKED otherwise).
	RevokedSessionGuard(ctx context.Context, r *http.Request, path string) error
	// IsTrustedOrigin mirrors ctx.context.isTrustedOrigin (wildcard
	// trustedOrigins patterns included).
	IsTrustedOrigin(url string, allowRelativePaths bool) bool
	// SendVerificationEmail mirrors dispatchVerificationEmail
	// (emailVerification.sendOnSignUp for an OAuth sign-up with an
	// unverified email): a 1h verify-email JWT and the verify-email message.
	// Failures are logged, never returned (Better Auth logs and continues).
	SendVerificationEmail(ctx context.Context, r *http.Request, userID, to, callbackURL string)
}

// ScimAdmin is owned by auth-federation (src/server/services/scim.ts
// createScimToken and domain-verification.ts). Consumer: platform's
// settings actions (src/server/actions/security.ts). Errors are user-facing
// (err.Error()) unless they are database errors.
type ScimAdmin interface {
	// CreateScimToken revokes active tokens and returns a new plaintext one.
	CreateScimToken(ctx context.Context, organisationID, userID string) (string, error)
	// AddScimDomain returns the normalised domain and its TXT token.
	AddScimDomain(ctx context.Context, organisationID, userID, input string) (domain, token string, err error)
	// VerifyScimDomain returns the normalised, now verified domain.
	VerifyScimDomain(ctx context.Context, organisationID, userID, input string) (string, error)
	RemoveScimDomain(ctx context.Context, organisationID, userID, input string) error
}

// AuthSessionCreate is the input of AuthSessions.CreateSession.
type AuthSessionCreate struct {
	UserID string
	// Path is the Better Auth route template of the endpoint creating the
	// session; "" = trusted server code (no second-factor guard).
	Path         string
	DontRemember bool
	// TrustsIdPMFA decides the SAML ACS exception (nil = not trusted).
	TrustsIdPMFA func(ctx context.Context) (bool, error)
	// Provenance recorded on the created session row for live MFA policy checks.
	AuthMethod     string
	AuthProviderID string
	AuthIssuer     string
	AuthClientID   string
	AuthTenant     string
}

// AuthHookError is a Better Auth APIError raised by a hook: write
// {"message","code"} with Status, or a bare 302 to Location when set.
type AuthHookError struct {
	Status   int
	Code     string
	Message  string
	Location string
}

func (e *AuthHookError) Error() string {
	if e.Location != "" {
		return "redirect: " + e.Location
	}
	return e.Code + ": " + e.Message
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
	authSessions        AuthSessions
	scimAdmin           ScimAdmin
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
func (s *Services) SetAuthSessions(v AuthSessions)   { set(s, &s.authSessions, v, "AuthSessions") }
func (s *Services) AuthSessions() AuthSessions       { return get(s, &s.authSessions) }
func (s *Services) SetScimAdmin(v ScimAdmin)         { set(s, &s.scimAdmin, v, "ScimAdmin") }
func (s *Services) ScimAdmin() ScimAdmin             { return get(s, &s.scimAdmin) }
