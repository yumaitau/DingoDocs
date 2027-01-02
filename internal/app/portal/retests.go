package portal

// Internal (tester-side) half of src/server/services/client-portal.ts:
// retest scheduling/notes/evidence/completion and portal administration
// (grants, finding/report sharing).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

// findingTransitions is a copy of src/features/findings/workflow.ts (owned
// by findings). TODO(findings): dedupe at integration.
var findingTransitions = map[string][]string{
	"draft":                   {"in_progress", "ready_for_review"},
	"in_progress":             {"draft", "ready_for_review"},
	"ready_for_review":        {"changes_requested", "peer_reviewed"},
	"changes_requested":       {"in_progress", "ready_for_review"},
	"peer_reviewed":           {"changes_requested", "qa_approved"},
	"qa_approved":             {"changes_requested", "published"},
	"published":               {"remediation_in_progress", "ready_for_retest", "risk_accepted", "closed"},
	"remediation_in_progress": {"ready_for_retest", "risk_accepted"},
	"ready_for_retest":        {"retested"},
	"retested":                {"resolved", "remediation_in_progress", "risk_accepted"},
	"resolved":                {"closed", "ready_for_retest"},
	"risk_accepted":           {"closed", "ready_for_retest"},
	"closed":                  {},
}

func canTransitionFinding(from, to string) bool { return slices.Contains(findingTransitions[from], to) }

// RetestTransitionPath mirrors retestTransitionPath.
func RetestTransitionPath(from, to string) ([]string, error) {
	var path []string
	if from == "retested" {
		path = append(path, "remediation_in_progress")
	}
	if from != "ready_for_retest" {
		path = append(path, "ready_for_retest")
	}
	path = append(path, "retested")
	if to != "retested" {
		path = append(path, to)
	}
	current := from
	for _, next := range path {
		if !canTransitionFinding(current, next) {
			return nil, apperr.Conflict("Finding cannot transition from " + current + " to " + next)
		}
		current = next
	}
	return path, nil
}

var openRetestStatuses = []string{"requested", "scheduled"}

var retestableFindingStatuses = []string{"published", "ready_for_retest", "remediation_in_progress", "retested", "resolved", "risk_accepted"}

// RetestFinding is the finding half of requireInternalRetest's result.
type RetestFinding struct {
	ID           string  `json:"id"`
	EngagementID string  `json:"engagementId"`
	Identifier   string  `json:"identifier"`
	Title        string  `json:"title"`
	Status       string  `json:"status"`
	Version      int     `json:"version"`
	RetestStatus *string `json:"retestStatus"`
}

// InternalRetest mirrors {attempt, finding}.
type InternalRetest struct {
	Attempt RetestAttempt `json:"attempt"`
	Finding RetestFinding `json:"finding"`
}

func (s *Service) loadInternalRetest(ctx context.Context, a Actor, attemptID string) (InternalRetest, error) {
	var r InternalRetest
	dest := append(r.Attempt.dest(), &r.Finding.ID, &r.Finding.EngagementID, &r.Finding.Identifier, &r.Finding.Title,
		&r.Finding.Status, &r.Finding.Version, &r.Finding.RetestStatus)
	err := s.q(ctx).QueryRow(ctx, `select `+attemptColumns("ra")+`, f.id, f.engagement_id, f.identifier, f.title, f.status::text, f.version, f.retest_status
from retest_attempts ra
join findings f on f.id = ra.finding_id and f.organisation_id = ra.organisation_id
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ra.id = $1 and ra.organisation_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, attemptID, a.OrganisationID).Scan(dest...)
	if db.IsNoRows(err) {
		return r, authz.PortalNotFound()
	}
	return r, err
}

// requireInternalRetestWithRoles authorises finding:approve against the
// engagement that owns the attempt and returns the actor's effective roles.
func (s *Service) requireInternalRetestWithRoles(ctx context.Context, a Actor, attemptID string) (InternalRetest, []authz.Role, error) {
	r, err := s.loadInternalRetest(ctx, a, attemptID)
	if err != nil {
		return r, nil, err
	}
	roles, err := s.D.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, r.Finding.EngagementID)
	if err != nil {
		return r, nil, err
	}
	return r, roles, nil
}

// requireInternalRetest mirrors requireInternalRetest: authorises
// finding:approve against the engagement that owns the attempt.
func (s *Service) requireInternalRetest(ctx context.Context, a Actor, attemptID string) (InternalRetest, error) {
	r, _, err := s.requireInternalRetestWithRoles(ctx, a, attemptID)
	return r, err
}

func hasRolePermission(roles []authz.Role, p authz.Permission) bool {
	for _, r := range roles {
		if authz.HasPermission(r, p) {
			return true
		}
	}
	return false
}

func hasEvidenceViewRestricted(roles []authz.Role) bool {
	return hasRolePermission(roles, authz.EvidenceViewRestricted)
}

type lockedRetest struct {
	attempt RetestAttempt
	finding findingRow
}

// lockOpenRetest locks engagements (for share) -> findings (for update) ->
// retest_attempts (for update) in canonical lock order to prevent deadlocks
// and race conditions with concurrent engagement archival.
func (s *Service) lockOpenRetest(ctx context.Context, a Actor, engagementID, findingID, attemptID string) (lockedRetest, error) {
	l, err := s.lockUnfinishedRetest(ctx, a, engagementID, findingID, attemptID)
	if err == nil && !slices.Contains(retestableFindingStatuses, l.finding.Status) {
		err = apperr.Conflict("A retest cannot be recorded for a " + l.finding.Status + " finding")
	}
	return l, err
}

// lockUnfinishedRetest is lockOpenRetest for any finding status.
func (s *Service) lockUnfinishedRetest(ctx context.Context, a Actor, engagementID, findingID, attemptID string) (lockedRetest, error) {
	var l lockedRetest
	q := s.q(ctx)
	var status string
	var archivedAt *time.Time
	err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`,
		engagementID, a.OrganisationID).Scan(&status, &archivedAt)
	if db.IsNoRows(err) {
		return l, authz.PortalNotFound()
	}
	if err != nil {
		return l, err
	}
	if err := assertEngagementWritable(status, archivedAt); err != nil {
		return l, err
	}
	l.finding, err = scanFindingRow(q.QueryRow(ctx, `select `+findingRowColumns+` from findings f
where f.id = $1 and f.organisation_id = $2 and f.engagement_id = $3 and f.deleted_at is null for update`, findingID, a.OrganisationID, engagementID))
	if db.IsNoRows(err) {
		return l, authz.PortalNotFound()
	}
	if err != nil {
		return l, err
	}
	err = q.QueryRow(ctx, `select `+attemptColumns("")+` from retest_attempts where id = $1 and organisation_id = $2 and finding_id = $3 for update`,
		attemptID, a.OrganisationID, findingID).Scan(l.attempt.dest()...)
	if db.IsNoRows(err) {
		return l, authz.PortalNotFound()
	}
	if err != nil {
		return l, err
	}
	if !slices.Contains(openRetestStatuses, l.attempt.Status) {
		return l, apperr.Conflict("A " + l.attempt.Status + " retest cannot be changed")
	}
	return l, nil
}

// CancelRetest closes a retest that will not go ahead, which lets another be
// requested. The finding does not change. A reason is kept as a note that the
// client can read. Staff need finding:approve; clients may cancel on findings
// shared with them, and pass their engagement.
func (s *Service) CancelRetest(ctx context.Context, a authz.Actor, engagementID, attemptID, reason string) ([]events.Event, error) {
	pa := actorOf(a)
	var current InternalRetest
	var err error
	if a.IsClient() {
		if current, err = s.loadInternalRetest(ctx, pa, attemptID); err != nil {
			return nil, err
		}
		if _, err = s.requireVisibleFinding(ctx, pa, current.Finding.ID, engagementID); err != nil {
			return nil, err
		}
	} else if current, err = s.requireInternalRetest(ctx, pa, attemptID); err != nil {
		return nil, err
	}
	f := current.Finding
	var clientVisible bool
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		locked, err := s.lockUnfinishedRetest(ctx, pa, f.EngagementID, f.ID, attemptID)
		if err != nil {
			return err
		}
		clientVisible = locked.finding.ClientVisible && locked.finding.PublishedAt != nil && slices.Contains(visibleFindingStatuses, locked.finding.Status)
		if _, err := q.Exec(ctx, `update retest_attempts set status = 'cancelled' where id = $1 and organisation_id = $2`, attemptID, a.OrganisationID); err != nil {
			return err
		}
		if reason != "" {
			if _, err := q.Exec(ctx, `insert into retest_notes (organisation_id, retest_attempt_id, author_id, visibility, body) values ($1, $2, $3, 'client', $4)`,
				a.OrganisationID, attemptID, a.UserID, reason); err != nil {
				return err
			}
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "retest.cancelled", TargetType: "retest_attempt", TargetID: attemptID,
			Metadata: map[string]any{"findingId": f.ID, "from": locked.attempt.Status, "byClient": a.IsClient()},
		})
	})
	if err != nil {
		return nil, err
	}
	notClientSafe := false
	ev := events.Event{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "retest.cancelled",
		Title: "Retest cancelled for " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=retesting",
		EngagementID: f.EngagementID,
		ClientSafe:   &notClientSafe,
		Payload:      map[string]any{"attemptId": attemptID, "findingId": f.ID, "identifier": f.Identifier},
	}
	if clientVisible {
		ev = events.WithClientAudience(ev)
	}
	return []events.Event{ev}, nil
}

func (s *Service) requireInternalAssignee(ctx context.Context, a Actor, userID string) error {
	var id string
	// organisation_members/users: no RLS.
	err := s.q(ctx).QueryRow(ctx, `select m.user_id from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null
  and m.role not in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) limit 1`,
		a.OrganisationID, userID).Scan(&id)
	if db.IsNoRows(err) {
		return apperr.Conflict("Retests can only be assigned to active internal members")
	}
	return err
}

// ScheduleInput is scheduleRetest's input.
type ScheduleInput struct {
	AttemptID    string
	AssignedTo   string
	ScheduledFor time.Time
}

// ScheduleRetest mirrors scheduleRetest.
func (s *Service) ScheduleRetest(ctx context.Context, a Actor, in ScheduleInput) (RetestAttempt, []events.Event, error) {
	current, err := s.requireInternalRetest(ctx, a, in.AttemptID)
	if err != nil {
		return RetestAttempt{}, nil, err
	}
	var attempt RetestAttempt
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		locked, err := s.lockOpenRetest(ctx, a, current.Finding.EngagementID, current.Finding.ID, in.AttemptID)
		if err != nil {
			return err
		}
		if err := s.requireInternalAssignee(ctx, a, in.AssignedTo); err != nil {
			return err
		}
		err = s.q(ctx).QueryRow(ctx, `update retest_attempts set assigned_to = $1, scheduled_for = $2, status = 'scheduled'
where id = $3 and organisation_id = $4 and status = $5 returning `+attemptColumns(""),
			in.AssignedTo, in.ScheduledFor, in.AttemptID, a.OrganisationID, locked.attempt.Status).Scan(attempt.dest()...)
		if db.IsNoRows(err) {
			return apperr.Conflict("Retest changed; reload and try again")
		}
		return err
	})
	if err != nil {
		return RetestAttempt{}, nil, err
	}
	f := current.Finding
	return attempt, []events.Event{{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "retest.scheduled",
		Title: "Retest scheduled for " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=findings",
		EngagementID: f.EngagementID,
		Payload:      map[string]any{"attemptId": attempt.ID, "findingId": f.ID, "identifier": f.Identifier},
	}}, nil
}

func (s *Service) requireWritableInternalEngagement(ctx context.Context, organisationID, engagementID string) error {
	var status string
	var archivedAt *time.Time
	err := s.q(ctx).QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`,
		engagementID, organisationID).Scan(&status, &archivedAt)
	if db.IsNoRows(err) {
		return authz.PortalNotFound()
	}
	if err != nil {
		return err
	}
	return assertEngagementWritable(status, archivedAt)
}

// AddRetestNote mirrors addRetestNote.
func (s *Service) AddRetestNote(ctx context.Context, a Actor, attemptID, body, visibility string) (RetestNote, error) {
	current, err := s.requireInternalRetest(ctx, a, attemptID)
	if err != nil {
		return RetestNote{}, err
	}
	var note RetestNote
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.requireWritableInternalEngagement(ctx, a.OrganisationID, current.Finding.EngagementID); err != nil {
			return err
		}
		var err error
		note, err = scanRetestNote(s.q(ctx).QueryRow(ctx, `insert into retest_notes (organisation_id, retest_attempt_id, author_id, visibility, body)
values ($1, $2, $3, $4, $5) returning `+retestNoteColumns, a.OrganisationID, attemptID, a.UserID, visibility, strings.TrimSpace(body)))
		return err
	})
	return note, err
}

// AttachRetestEvidence mirrors attachRetestEvidence.
func (s *Service) AttachRetestEvidence(ctx context.Context, a Actor, attemptID, evidenceID string) error {
	current, roles, err := s.requireInternalRetestWithRoles(ctx, a, attemptID)
	if err != nil {
		return err
	}
	canRestricted := hasEvidenceViewRestricted(roles)
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		if err := s.requireWritableInternalEngagement(ctx, a.OrganisationID, current.Finding.EngagementID); err != nil {
			return err
		}
		var args db.Args
		evID := args.Add(evidenceID)
		org := args.Add(a.OrganisationID)
		eng := args.Add(current.Finding.EngagementID)
		cond := evidenceAccessCondition("ev", a.UserID, canRestricted, false, &args)
		var id string
		err := s.q(ctx).QueryRow(ctx, `select ev.id from evidence ev
where ev.id = `+evID+` and ev.organisation_id = `+org+` and ev.engagement_id = `+eng+` and `+cond+`
limit 1 for share`, args.Values()...).Scan(&id)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		_, err = s.q(ctx).Exec(ctx, `insert into retest_evidence (organisation_id, retest_attempt_id, evidence_id) values ($1, $2, $3) on conflict do nothing`,
			a.OrganisationID, attemptID, evidenceID)
		return err
	})
}

// CompleteInput is completeRetest's input.
type CompleteInput struct {
	AttemptID  string
	Outcome    string
	Notes      string
	Comparison map[string]any
}

// CompleteRetest is the first half of completeRetest: the completion
// transaction (attempt, finding version, transitions, audit row). The caller
// must commit it, emit the returned retest.completed event, and only then
// call ReviseReportAfterRetest in a NEW tenant scope: in TS the completion
// stayed committed even when createReportRevision failed afterwards.
func (s *Service) CompleteRetest(ctx context.Context, a authz.Actor, in CompleteInput) (RetestFinding, []events.Event, error) {
	pa := actorOf(a)
	current, err := s.requireInternalRetest(ctx, pa, in.AttemptID)
	if err != nil {
		return RetestFinding{}, nil, err
	}
	next := "retested"
	switch in.Outcome {
	case "fixed":
		next = "resolved"
	case "risk_accepted":
		next = "risk_accepted"
	}
	notes := strings.TrimSpace(in.Notes)
	comparison := in.Comparison
	if comparison == nil {
		comparison = map[string]any{}
	}
	var clientVisible bool
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		locked, err := s.lockOpenRetest(ctx, pa, current.Finding.EngagementID, current.Finding.ID, in.AttemptID)
		if err != nil {
			return err
		}
		f := locked.finding
		clientVisible = f.ClientVisible && f.PublishedAt != nil && slices.Contains(visibleFindingStatuses, next)
		path, err := RetestTransitionPath(f.Status, next)
		if err != nil {
			return err
		}
		nextVersion := f.Version + 1
		attemptNotes := locked.attempt.Notes
		if notes != "" {
			attemptNotes = &notes
		}
		tag, err := q.Exec(ctx, `update retest_attempts set status = 'completed', outcome = $1, notes = $2, comparison = $3, completed_at = now()
where id = $4 and organisation_id = $5 and status = any($6)`, in.Outcome, attemptNotes, comparison, locked.attempt.ID, pa.OrganisationID, openRetestStatuses)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return apperr.Conflict("Retest changed; reload and try again")
		}
		if _, err := q.Exec(ctx, `insert into finding_versions (organisation_id, finding_id, version, snapshot, changed_by, change_summary)
select $1::uuid, f.id, $3::int, `+findingSnapshotSQL("f")+` || jsonb_build_object('status', $4::text, 'retestStatus', $5::text, 'version', $3::int), $6::uuid, $7::text
from findings f where f.id = $2 and f.organisation_id = $1`,
			pa.OrganisationID, f.ID, nextVersion, next, in.Outcome, pa.UserID, "Retest completed: "+in.Outcome); err != nil {
			return err
		}
		tag, err = q.Exec(ctx, `update findings set status = $1, retest_status = $2, version = $3, updated_at = now()
where id = $4 and organisation_id = $5 and status::text = $6 and version = $7 and deleted_at is null`,
			next, in.Outcome, nextVersion, f.ID, pa.OrganisationID, f.Status, f.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return apperr.Conflict("Finding changed; reload and try again")
		}
		from := f.Status
		for _, to := range path {
			if _, err := q.Exec(ctx, `insert into finding_transitions (organisation_id, finding_id, from_status, to_status, actor_id, comment, finding_version)
values ($1, $2, $3, $4, $5, $6, $7)`, pa.OrganisationID, f.ID, from, to, pa.UserID, nullableString(in.Notes), nextVersion); err != nil {
				return err
			}
			from = to
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: pa.OrganisationID, ActorID: pa.UserID, Action: "retest.completed",
			TargetType: "retest_attempt", TargetID: in.AttemptID,
			Metadata: map[string]any{"findingId": f.ID, "originalFindingVersion": locked.attempt.OriginalFindingVersion,
				"resultFindingVersion": nextVersion, "outcome": in.Outcome},
		})
	})
	if err != nil {
		return RetestFinding{}, nil, err
	}
	f := current.Finding
	notClientSafe := false
	ev := events.Event{
		OrganisationID: pa.OrganisationID, ActorUserID: pa.UserID, EventType: "retest.completed",
		Title: "Retest completed for " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=findings",
		EngagementID: f.EngagementID,
		ClientSafe:   &notClientSafe,
		Payload:      map[string]any{"attemptId": in.AttemptID, "findingId": f.ID, "identifier": f.Identifier, "outcome": in.Outcome},
	}
	if clientVisible {
		ev = events.WithClientAudience(ev)
	}
	return f, []events.Event{ev}, nil
}

// ReviseReportAfterRetest is the second half of completeRetest, run after
// the completion committed and its event was emitted: when the engagement
// has a published report and the actor holds report:publish, create a
// report revision (reports' createReportRevision via the Reports port) and
// link it to the attempt. A PermissionDeniedError is swallowed (no
// revision); any other error is returned, but the completion stays
// committed. Returns requireInternalRetest(attemptId).
func (s *Service) ReviseReportAfterRetest(ctx context.Context, a authz.Actor, attemptID, engagementID string) (InternalRetest, error) {
	pa := actorOf(a)
	var publishedID string
	err := s.q(ctx).QueryRow(ctx, `select r.id from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.organisation_id = $1 and r.engagement_id = $2 and r.status = 'published'
  and e.deleted_at is null and c.deleted_at is null and e.archived_at is null and e.status not in ('archived', 'cancelled')
order by r.updated_at desc, r.id desc limit 1`, pa.OrganisationID, engagementID).Scan(&publishedID)
	if err != nil && !db.IsNoRows(err) {
		return InternalRetest{}, err
	}
	if publishedID != "" {
		_, permErr := s.D.Checker.RequireActorPermission(ctx, pa.UserID, pa.OrganisationID, authz.ReportPublish, engagementID)
		var ae *apperr.Error
		switch {
		case permErr == nil:
			reports := s.D.Services.Reports()
			if reports == nil {
				return InternalRetest{}, apperr.ServerFault("Report service is not available")
			}
			revisionID, err := reports.CreateRevision(ctx, a, publishedID)
			if err != nil {
				var pe *apperr.Error
				if errors.As(err, &pe) && pe.Code == "permission_denied" {
					break
				}
				return InternalRetest{}, err
			}
			if _, err := s.q(ctx).Exec(ctx, `update retest_attempts set updated_report_version_id = $1 where id = $2 and organisation_id = $3`, revisionID, attemptID, pa.OrganisationID); err != nil {
				return InternalRetest{}, err
			}
		case errors.As(permErr, &ae) && ae.Code == "permission_denied":
			// Not allowed to publish: keep the completed retest without a revision.
		default:
			return InternalRetest{}, permErr
		}
	}
	return s.requireInternalRetest(ctx, pa, attemptID)
}

// CompleteRetestFlow runs both halves of completeRetest with TS's commit
// boundaries: completion in its own tenant transaction, event emission,
// then the revision in a second tenant transaction. Used by the HTTP
// handler and the DB tests.
func (s *Service) CompleteRetestFlow(ctx context.Context, a authz.Actor, in CompleteInput) (InternalRetest, []events.Event, error) {
	var finding RetestFinding
	var evs []events.Event
	err := s.D.Auth.RunInOrganisation(ctx, a, func(ctx context.Context) error {
		var err error
		finding, evs, err = s.CompleteRetest(ctx, a, in)
		return err
	})
	if err != nil {
		return InternalRetest{}, nil, err
	}
	emitAll(ctx, s.D, evs)
	var result InternalRetest
	err = s.D.Auth.RunInOrganisation(ctx, a, func(ctx context.Context) error {
		var err error
		result, err = s.ReviseReportAfterRetest(ctx, a, in.AttemptID, finding.EngagementID)
		return err
	})
	return result, evs, err
}

// RetestAttachment is one getEngagementRetests attachment row.
type RetestAttachment struct {
	RetestAttemptID string `json:"retestAttemptId"`
	EvidenceID      string `json:"evidenceId"`
	Filename        string `json:"filename"`
	Classification  string `json:"classification"`
}

// EvidenceOption is an evidence id/filename option.
type EvidenceOption struct {
	ID       string `json:"id"`
	Filename string `json:"filename"`
}

// MemberOption is an engagement member (workspace.members subset).
type MemberOption struct {
	UserID string `json:"userId"`
	Name   string `json:"name"`
}

// EngagementRetests mirrors getEngagementRetests (+ the engagement members
// the Retesting section offered as assignees).
type EngagementRetests struct {
	Attempts          []InternalRetest   `json:"attempts"`
	Notes             []RetestNote       `json:"notes"`
	Attachments       []RetestAttachment `json:"attachments"`
	AvailableEvidence []EvidenceOption   `json:"availableEvidence"`
	Members           []MemberOption     `json:"members"`
	CanManageRetests  bool               `json:"canManageRetests"`
}

// GetEngagementRetests mirrors getEngagementRetests.
func (s *Service) GetEngagementRetests(ctx context.Context, organisationID, engagementID string) (*EngagementRetests, error) {
	return s.getEngagementRetests(ctx, organisationID, engagementID, "", true, true)
}

// GetEngagementRetestsForActor loads engagement retests while enforcing the
// caller's restricted and named-user evidence visibility.
func (s *Service) GetEngagementRetestsForActor(ctx context.Context, a authz.Actor, engagementID string) (*EngagementRetests, error) {
	roles, err := s.D.Checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
	if err != nil {
		return nil, err
	}
	return s.getEngagementRetests(ctx, a.OrganisationID, engagementID, a.UserID, hasEvidenceViewRestricted(roles), hasRolePermission(roles, authz.FindingApprove))
}

func (s *Service) getEngagementRetests(ctx context.Context, organisationID, engagementID, userID string, canViewRestricted, canManageRetests bool) (*EngagementRetests, error) {
	q := s.q(ctx)
	out := &EngagementRetests{Attempts: []InternalRetest{}, Notes: []RetestNote{}, Attachments: []RetestAttachment{},
		AvailableEvidence: []EvidenceOption{}, Members: []MemberOption{}}
	var engStatus string
	var archivedAt *time.Time
	err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, engagementID, organisationID).Scan(&engStatus, &archivedAt)
	if db.IsNoRows(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.CanManageRetests = canManageRetests && assertEngagementWritable(engStatus, archivedAt) == nil
	rows, err := q.Query(ctx, `select `+attemptColumns("ra")+`, f.id, f.engagement_id, f.identifier, f.title, f.status::text, f.version, f.retest_status
from retest_attempts ra
join findings f on f.id = ra.finding_id and f.organisation_id = ra.organisation_id
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ra.organisation_id = $1 and f.engagement_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null
order by ra.requested_at desc, ra.id desc`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r InternalRetest
		dest := append(r.Attempt.dest(), &r.Finding.ID, &r.Finding.EngagementID, &r.Finding.Identifier, &r.Finding.Title,
			&r.Finding.Status, &r.Finding.Version, &r.Finding.RetestStatus)
		if err := rows.Scan(dest...); err != nil {
			rows.Close()
			return nil, err
		}
		out.Attempts = append(out.Attempts, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out.Attempts))
	for _, r := range out.Attempts {
		ids = append(ids, r.Attempt.ID)
	}
	if len(ids) > 0 {
		rows, err = q.Query(ctx, `select `+retestNoteColumns+` from retest_notes where organisation_id = $1 and retest_attempt_id = any($2::uuid[])
order by created_at asc, id asc`, organisationID, ids)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			n, err := scanRetestNote(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out.Notes = append(out.Notes, n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		var attArgs db.Args
		attOrg := attArgs.Add(organisationID)
		attIDs := attArgs.Add(ids)
		attCond := evidenceAccessCondition("ev", userID, canViewRestricted, false, &attArgs)
		rows, err = q.Query(ctx, `select re.retest_attempt_id, ev.id, ev.original_filename, ev.classification::text
from retest_evidence re join evidence ev on ev.id = re.evidence_id and ev.organisation_id = re.organisation_id
where re.organisation_id = `+attOrg+` and re.retest_attempt_id = any(`+attIDs+`::uuid[]) and `+attCond+`
order by ev.created_at desc, ev.id desc`, attArgs.Values()...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var at RetestAttachment
			if err := rows.Scan(&at.RetestAttemptID, &at.EvidenceID, &at.Filename, &at.Classification); err != nil {
				rows.Close()
				return nil, err
			}
			out.Attachments = append(out.Attachments, at)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	var evArgs db.Args
	evOrg := evArgs.Add(organisationID)
	evEng := evArgs.Add(engagementID)
	evCond := evidenceAccessCondition("ev", userID, canViewRestricted, false, &evArgs)
	rows, err = q.Query(ctx, `select ev.id, ev.original_filename from evidence ev
where ev.organisation_id = `+evOrg+` and ev.engagement_id = `+evEng+` and `+evCond+`
order by ev.created_at desc, ev.id desc`, evArgs.Values()...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e EvidenceOption
		if err := rows.Scan(&e.ID, &e.Filename); err != nil {
			rows.Close()
			return nil, err
		}
		out.AvailableEvidence = append(out.AvailableEvidence, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select em.user_id, u.name from engagement_members em
join organisation_members m on m.organisation_id = em.organisation_id and m.user_id = em.user_id
join users u on u.id = em.user_id
where em.organisation_id = $1 and em.engagement_id = $2 and em.deleted_at is null
  and m.deleted_at is null and m.role not in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by u.name asc, em.user_id asc`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m MemberOption
		if err := rows.Scan(&m.UserID, &m.Name); err != nil {
			return nil, err
		}
		out.Members = append(out.Members, m)
	}
	return out, rows.Err()
}

// AdminContact / AdminGrant / AdminFinding / AdminReport mirror
// getPortalAdministration rows.
type AdminContact struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Email string  `json:"email"`
	Role  *string `json:"role"`
}

type AdminGrant struct {
	ID          string `json:"id"`
	ContactID   string `json:"contactId"`
	AccessLevel string `json:"accessLevel"`
	Name        string `json:"name"`
	Email       string `json:"email"`
}

type AdminFinding struct {
	ID            string   `json:"id"`
	Identifier    string   `json:"identifier"`
	Title         string   `json:"title"`
	Status        string   `json:"status"`
	PublishedAt   *db.Time `json:"publishedAt"`
	ClientVisible bool     `json:"clientVisible"`
}

type AdminReport struct {
	ReportID      string `json:"reportId"`
	Title         string `json:"title"`
	ReportStatus  string `json:"reportStatus"`
	VersionID     string `json:"versionId"`
	Version       int    `json:"version"`
	VersionStatus string `json:"versionStatus"`
	ClientVisible bool   `json:"clientVisible"`
}

// Administration mirrors getPortalAdministration (+ availableMemberCount,
// which the Client Portal section read from the workspace).
type Administration struct {
	ClientID             string         `json:"clientId"`
	Contacts             []AdminContact `json:"contacts"`
	Grants               []AdminGrant   `json:"grants"`
	Findings             []AdminFinding `json:"findings"`
	Reports              []AdminReport  `json:"reports"`
	AvailableMemberCount int            `json:"availableMemberCount"`
	CanManageAccess      bool           `json:"canManageAccess"`
	CanManageVisibility  bool           `json:"canManageVisibility"`
}

// GetAdministration mirrors getPortalAdministration.
func (s *Service) GetAdministration(ctx context.Context, organisationID, engagementID string) (*Administration, error) {
	return s.getAdministration(ctx, organisationID, engagementID, true, true)
}

// GetAdministrationForActor loads portal administration with permission-gated
// capability flags for the caller on this engagement.
func (s *Service) GetAdministrationForActor(ctx context.Context, a authz.Actor, engagementID string) (*Administration, error) {
	roles, err := s.D.Checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
	if err != nil {
		return nil, err
	}
	return s.getAdministration(ctx, a.OrganisationID, engagementID,
		hasRolePermission(roles, authz.ClientManage),
		hasRolePermission(roles, authz.FindingApprove))
}

func (s *Service) getAdministration(ctx context.Context, organisationID, engagementID string, canManageAccess, canManageVisibility bool) (*Administration, error) {
	q := s.q(ctx)
	out := &Administration{Contacts: []AdminContact{}, Grants: []AdminGrant{}, Findings: []AdminFinding{}, Reports: []AdminReport{}}
	var engStatus string
	var archivedAt *time.Time
	err := q.QueryRow(ctx, `select e.client_id, e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`,
		engagementID, organisationID).Scan(&out.ClientID, &engStatus, &archivedAt)
	if db.IsNoRows(err) {
		return nil, authz.PortalNotFound()
	}
	if err != nil {
		return nil, err
	}
	writable := assertEngagementWritable(engStatus, archivedAt) == nil
	out.CanManageAccess = writable && canManageAccess
	out.CanManageVisibility = writable && canManageVisibility
	rows, err := q.Query(ctx, `select cc.id, cc.name, u.email, cc.role from client_contacts cc
join users u on u.id = cc.user_id
where cc.organisation_id = $1 and cc.client_id = $2 and cc.user_id is not null and cc.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by cc.name asc, cc.id asc`, organisationID, out.ClientID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c AdminContact
		if err := rows.Scan(&c.ID, &c.Name, &c.Email, &c.Role); err != nil {
			rows.Close()
			return nil, err
		}
		out.Contacts = append(out.Contacts, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select ec.id, ec.contact_id, ec.access_level, cc.name, u.email
from engagement_contacts ec join client_contacts cc on cc.id = ec.contact_id and cc.organisation_id = ec.organisation_id
join users u on u.id = cc.user_id
where ec.organisation_id = $1 and ec.engagement_id = $2 and cc.client_id = $3 and cc.deleted_at is null
order by cc.name asc, ec.id asc`, organisationID, engagementID, out.ClientID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var g AdminGrant
		if err := rows.Scan(&g.ID, &g.ContactID, &g.AccessLevel, &g.Name, &g.Email); err != nil {
			rows.Close()
			return nil, err
		}
		out.Grants = append(out.Grants, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select id, identifier, title, status::text, published_at, client_visible from findings
where organisation_id = $1 and engagement_id = $2 and deleted_at is null order by identifier asc, id asc`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f AdminFinding
		if err := rows.Scan(&f.ID, &f.Identifier, &f.Title, &f.Status, &f.PublishedAt, &f.ClientVisible); err != nil {
			rows.Close()
			return nil, err
		}
		out.Findings = append(out.Findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select r.id, r.title, r.status::text, rv.id, rv.version, rv.status::text, rv.client_visible
from reports r join report_versions rv on rv.report_id = r.id and rv.organisation_id = r.organisation_id
where r.organisation_id = $1 and r.engagement_id = $2
  and (rv.version = r.current_version or rv.client_visible = true or (r.status <> 'archived' and rv.status::text = any($3)))
order by r.title asc, rv.version desc, rv.id desc`, organisationID, engagementID, portalReportStatuses)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r AdminReport
		if err := rows.Scan(&r.ReportID, &r.Title, &r.ReportStatus, &r.VersionID, &r.Version, &r.VersionStatus, &r.ClientVisible); err != nil {
			rows.Close()
			return nil, err
		}
		out.Reports = append(out.Reports, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// organisation_members/users: no RLS.
	err = q.QueryRow(ctx, `select count(*) from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))`, organisationID).Scan(&out.AvailableMemberCount)
	return out, err
}

// Grant is an engagement_contacts row.
type Grant struct {
	ID             string `json:"id"`
	OrganisationID string `json:"organisationId"`
	EngagementID   string `json:"engagementId"`
	ContactID      string `json:"contactId"`
	AccessLevel    string `json:"accessLevel"`
}

const grantColumns = `id, organisation_id, engagement_id, contact_id, access_level`

func scanGrant(row interface{ Scan(...any) error }) (Grant, error) {
	var g Grant
	err := row.Scan(&g.ID, &g.OrganisationID, &g.EngagementID, &g.ContactID, &g.AccessLevel)
	return g, err
}

func portalAccessRank(level string) int {
	switch level {
	case "read_only":
		return 1
	case "standard":
		return 2
	case "administrator":
		return 3
	default:
		return 0
	}
}

// GrantAccess mirrors grantPortalAccess.
func (s *Service) GrantAccess(ctx context.Context, a Actor, engagementID, contactID, accessLevel string) (Grant, error) {
	var g Grant
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		var existingLevel string
		err := q.QueryRow(ctx, `select access_level from engagement_contacts
where engagement_id = $1 and contact_id = $2 and organisation_id = $3
limit 1 for update`, engagementID, contactID, a.OrganisationID).Scan(&existingLevel)
		hasExisting := err == nil
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		isReduction := hasExisting && portalAccessRank(accessLevel) > 0 && portalAccessRank(accessLevel) <= portalAccessRank(existingLevel)
		if !isReduction {
			if err := authz.RefuseImpersonation(ctx, authz.Actor{OrganisationID: a.OrganisationID, UserID: a.UserID, ImpersonatedBy: a.ImpersonatedBy}, "portal:grant_access", "grant client portal access"); err != nil {
				return err
			}
		}
		var clientID, engStatus string
		var archivedAt *time.Time
		err = q.QueryRow(ctx, `select e.client_id, e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null
limit 1 for share of e, c`, engagementID, a.OrganisationID).Scan(&clientID, &engStatus, &archivedAt)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		if err := assertEngagementWritable(engStatus, archivedAt); err != nil {
			return err
		}
		var portalUserID string
		err = q.QueryRow(ctx, `select cc.user_id from client_contacts cc
join users u on u.id = cc.user_id
where cc.id = $1 and cc.organisation_id = $2 and cc.client_id = $3 and cc.user_id is not null and cc.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
limit 1 for share of cc`, contactID, a.OrganisationID, clientID).Scan(&portalUserID)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		g, err = scanGrant(q.QueryRow(ctx, `insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, $4) on conflict (engagement_id, contact_id) do update set access_level = $4
where engagement_contacts.organisation_id = excluded.organisation_id returning `+grantColumns,
			a.OrganisationID, engagementID, contactID, accessLevel))
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "portal.access_granted",
			TargetType: "engagement", TargetID: engagementID,
			Metadata: map[string]any{"contactId": contactID, "accessLevel": accessLevel, "portalUserId": portalUserID},
		})
	})
	return g, err
}

// RevokeAccess mirrors revokePortalAccess.
func (s *Service) RevokeAccess(ctx context.Context, a Actor, engagementID, grantID string) (Grant, error) {
	var g Grant
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		var err error
		g, err = scanGrant(s.q(ctx).QueryRow(ctx, `delete from engagement_contacts where id = $1 and engagement_id = $2 and organisation_id = $3
returning `+grantColumns, grantID, engagementID, a.OrganisationID))
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		var portalUserID *string
		if err := s.q(ctx).QueryRow(ctx, `select user_id from client_contacts where id = $1 and organisation_id = $2`, g.ContactID, a.OrganisationID).Scan(&portalUserID); err != nil {
			return err
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "portal.access_revoked",
			TargetType: "engagement", TargetID: g.EngagementID,
			Metadata: map[string]any{"contactId": g.ContactID, "portalUserId": portalUserID, "accessLevel": g.AccessLevel},
		})
	})
	return g, err
}

// SetFindingVisibility mirrors setFindingPortalVisibility.
func (s *Service) SetFindingVisibility(ctx context.Context, a Actor, engagementID, findingID string, visible bool) error {
	return s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		var engStatus string
		var archivedAt *time.Time
		err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`,
			engagementID, a.OrganisationID).Scan(&engStatus, &archivedAt)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		var publishedAt *time.Time
		err = q.QueryRow(ctx, `select published_at from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and deleted_at is null limit 1 for update`,
			findingID, a.OrganisationID, engagementID).Scan(&publishedAt)
		if db.IsNoRows(err) || (err == nil && visible && publishedAt == nil) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		if err := assertEngagementWritable(engStatus, archivedAt); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update findings set client_visible = $1, updated_at = now()
where id = $2 and organisation_id = $3 and engagement_id = $4 and deleted_at is null`, visible, findingID, a.OrganisationID, engagementID); err != nil {
			return err
		}
		action := "portal.finding_hidden"
		if visible {
			action = "portal.finding_shared"
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action, TargetType: "finding", TargetID: findingID,
			Metadata: map[string]any{"engagementId": engagementID},
		})
	})
}

// SetReportVisibility mirrors setReportPortalVisibility.
//
// The returned events tell the client contacts about a version that is shared
// for the first time in its state. Publishing emits report.published too, but it reaches
// clients only when the version was shared before it was published.
func (s *Service) SetReportVisibility(ctx context.Context, a Actor, engagementID, versionID string, visible bool) ([]events.Event, error) {
	var evs []events.Event
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		var engStatus string
		var archivedAt *time.Time
		err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`,
			engagementID, a.OrganisationID).Scan(&engStatus, &archivedAt)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		var reportID string
		err = q.QueryRow(ctx, `select rv.report_id from report_versions rv
join reports r on r.id = rv.report_id and r.organisation_id = rv.organisation_id
where rv.id = $1 and rv.organisation_id = $2 and r.engagement_id = $3 limit 1`,
			versionID, a.OrganisationID, engagementID).Scan(&reportID)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		var reportStatus string
		err = q.QueryRow(ctx, `select status::text from reports
where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for share`,
			reportID, a.OrganisationID, engagementID).Scan(&reportStatus)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		var status, title string
		var wasVisible bool
		err = q.QueryRow(ctx, `select rv.status::text, rv.client_visible, coalesce(nullif(rv.content->>'title', ''), r.title)
from report_versions rv join reports r on r.id = rv.report_id and r.organisation_id = rv.organisation_id
where rv.id = $1 and rv.organisation_id = $2 and rv.report_id = $3 limit 1 for update of rv`,
			versionID, a.OrganisationID, reportID).Scan(&status, &wasVisible, &title)
		if db.IsNoRows(err) || (err == nil && visible && (reportStatus == "archived" || !slices.Contains(portalReportStatuses, status))) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		if err := assertEngagementWritable(engStatus, archivedAt); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update report_versions set client_visible = $1 where id = $2 and organisation_id = $3`, visible, versionID, a.OrganisationID); err != nil {
			return err
		}
		action := "portal.report_hidden"
		if visible {
			action = "portal.report_shared"
		}
		metadata := map[string]any{"engagementId": engagementID}
		heading := sharedReportHeading(status)
		if visible && !wasVisible && heading != "" {
			// Hiding a version and sharing it again is no news.
			var told bool
			if err := q.QueryRow(ctx, `select exists (select 1 from audit_events where organisation_id = $1 and action = 'portal.report_shared'
and target_id = $2 and metadata->>'clientNotice' = $3)`, a.OrganisationID, versionID, status).Scan(&told); err != nil {
				return err
			}
			if told {
				heading = ""
			} else {
				metadata["clientNotice"] = status
			}
		}
		if visible && !wasVisible && heading != "" {
			evs = append(evs, events.Event{
				OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EngagementID: engagementID,
				EventType: "report.published", Title: heading + title, ActionURL: "/reports/" + reportID,
				Audience: events.AudienceClient, InboxOnly: true,
			})
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action, TargetType: "report_version", TargetID: versionID, Metadata: metadata,
		})
	})
	if err != nil {
		return nil, err
	}
	return evs, nil
}

// sharedReportHeading words the notice for a version the client can now open.
// An approved version gets none: publishing it sends one.
func sharedReportHeading(status string) string {
	switch status {
	case "published":
		return "Report published: "
	case "client_review":
		return "Report ready for your review: "
	}
	return ""
}
