package portal

// Port of src/server/services/client-portal.ts. Every method expects to run
// inside a tenant scope (Auth.RunInOrganisation / db.WithTenant) unless its
// comment says otherwise: queries go through d.DB.Q(ctx). Domain events are
// returned to the caller (or emitted by the *AndEmit helpers) after commit.

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/naturalsort"
)

// Service implements the client-portal service.
type Service struct {
	D *app.Deps
	// Now is a test hook for analytics (Date.now()).
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) q(ctx context.Context) db.Querier { return s.D.DB.Q(ctx) }

// ListEngagements mirrors listPortalEngagements (ordered by name, deduplicated
// per engagement keeping the highest-privilege contact grant).
func (s *Service) ListEngagements(ctx context.Context, a Actor) ([]authz.PortalGrant, error) {
	rows, err := s.q(ctx).Query(ctx, authz.PortalEngagementSQL+" order by e.name asc, e.id asc, "+authz.PortalGrantPriorityOrder, a.OrganisationID, a.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []authz.PortalGrant{}
	seen := map[string]bool{}
	for rows.Next() {
		g, err := authz.ScanPortalGrant(rows)
		if err != nil {
			return nil, err
		}
		if seen[g.ID] {
			continue
		}
		seen[g.ID] = true
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Service) requirePortalEngagement(ctx context.Context, a Actor, engagementID string, write bool) (authz.PortalGrant, error) {
	return authz.RequirePortalEngagement(ctx, s.D.DB, a.OrganisationID, a.UserID, engagementID, write)
}

// evidenceAccessCondition is a copy of evidenceAccessCondition
// (src/server/services/evidence.ts, owned by findings) for alias ev; the
// portal only needs the client view. TODO(findings): dedupe with the
// Evidence port's AccessCondition at integration.
func evidenceAccessCondition(alias, userID string, canViewRestricted, clientVisibleOnly bool, args *db.Args) string {
	named := alias + ".restrictions->'userIds'"
	count := "(case when jsonb_typeof(" + named + ") = 'array' then jsonb_array_length(" + named + ") else 0 end)"
	parts := []string{
		alias + ".deleted_at is null",
		alias + ".quarantined_at is null",
		alias + ".malware_scan_status not in ('infected', 'pending')",
	}
	if clientVisibleOnly {
		parts = append(parts, alias+".classification = 'client_visible'")
	}
	if !canViewRestricted {
		parts = append(parts, alias+".classification <> 'restricted'")
	}
	if userID != "" {
		parts = append(parts, count+" = 0 or "+named+" ? "+args.Add(userID)+"::text or "+alias+".uploaded_by = "+args.Add(userID)+"::uuid")
	} else {
		parts = append(parts, count+" = 0")
	}
	return db.And(parts...)
}

// GetEngagement mirrors getPortalEngagement.
func (s *Service) GetEngagement(ctx context.Context, a Actor, engagementID string) (*EngagementData, error) {
	grant, err := s.requirePortalEngagement(ctx, a, engagementID, false)
	if err != nil {
		return nil, err
	}
	q := s.q(ctx)
	out := &EngagementData{
		Engagement: viewOf(grant), Scope: []ScopeItem{}, Findings: []PortalFinding{}, Reports: []PortalReport{},
		Evidence: []PortalEvidence{}, Comments: []PortalComment{}, RemediationUpdates: []PortalRemediationUpdate{},
		RetestAttempts: []PortalRetestAttempt{}, RetestNotes: []PortalRetestNote{},
	}

	var sv PortalScopeVersion
	err = q.QueryRow(ctx, `select id, version, approved_at
from scope_versions where organisation_id = $1 and engagement_id = $2 and status = 'approved'
order by version desc, id desc limit 1`, a.OrganisationID, engagementID).Scan(&sv.ID, &sv.Version, &sv.ApprovedAt)
	if err != nil && !db.IsNoRows(err) {
		return nil, err
	}
	if err == nil {
		out.ApprovedScope = &sv
		rows, err := q.Query(ctx, `select id, name, type, value, environment, scope_status, exclusion_reason, testing_restrictions, approved_methods
from scope_items where organisation_id = $1 and engagement_id = $2 and scope_version_id = $3 order by name asc, id asc`, a.OrganisationID, engagementID, sv.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var it ScopeItem
			if err := rows.Scan(&it.ID, &it.Name, &it.Type, &it.Value, &it.Environment, &it.ScopeStatus, &it.ExclusionReason, &it.TestingRestrictions, &it.ApprovedMethods); err != nil {
				rows.Close()
				return nil, err
			}
			if it.ApprovedMethods == nil {
				it.ApprovedMethods = []string{}
			}
			out.Scope = append(out.Scope, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	rows, err := q.Query(ctx, `select id, identifier, title, status::text, severity::text, executive_summary, business_impact, remediation,
       verification_guidance, client_owner, due_at, retest_status, version, published_at,
       coalesce((select array_agg(a.name) from finding_assets fa join assets a on a.id = fa.asset_id and a.organisation_id = fa.organisation_id
                 where fa.finding_id = findings.id and fa.organisation_id = findings.organisation_id and a.deleted_at is null), '{}')
from findings
where organisation_id = $1 and engagement_id = $2 and client_visible = true and published_at is not null
  and status::text = any($3) and deleted_at is null
order by identifier asc, id asc`, a.OrganisationID, engagementID, visibleFindingStatuses)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f PortalFinding
		if err := rows.Scan(&f.ID, &f.Identifier, &f.Title, &f.Status, &f.Severity, &f.ExecutiveSummary, &f.BusinessImpact,
			&f.Remediation, &f.VerificationGuidance, &f.ClientOwner, &f.DueAt, &f.RetestStatus, &f.Version, &f.PublishedAt, &f.AffectedAssets); err != nil {
			rows.Close()
			return nil, err
		}
		slices.SortFunc(f.AffectedAssets, naturalsort.Compare)
		out.Findings = append(out.Findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = q.Query(ctx, `select r.id, `+issuedTitleSQL+`,
       case when rv.version = r.current_version and r.status::text = any($4) then r.status::text else `+issuedStatusSQL+` end,
       rv.id, rv.version, `+issuedStatusSQL+`,
       coalesce(rv.content->>'editRevision', 'initial'), rv.published_at, rv.client_approved_at
from reports r join report_versions rv on rv.report_id = r.id and rv.organisation_id = r.organisation_id
where r.organisation_id = $1 and r.engagement_id = $2 and r.client_id = $3 and r.status <> 'archived'
  and rv.client_visible = true and rv.status::text = any($4)
order by 2 asc, rv.version desc, rv.id desc`, a.OrganisationID, engagementID, grant.ClientID, portalReportStatuses)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r PortalReport
		if err := rows.Scan(&r.ID, &r.Title, &r.ReportStatus, &r.VersionID, &r.Version, &r.VersionStatus, &r.ReviewRevision, &r.PublishedAt, &r.ClientApprovedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out.Reports = append(out.Reports, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var args db.Args
	org, client, eng := args.Add(a.OrganisationID), args.Add(grant.ClientID), args.Add(engagementID)
	cond := evidenceAccessCondition("ev", a.UserID, false, true, &args)
	rows, err = q.Query(ctx, `select ev.id, ev.original_filename, ev.media_type, ev.size_bytes, ev.sha256, ev.version, ev.created_at
from evidence ev where ev.organisation_id = `+org+` and ev.client_id = `+client+` and ev.engagement_id = `+eng+` and `+cond+`
order by ev.created_at desc, ev.id desc`, args.Values()...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e PortalEvidence
		if err := rows.Scan(&e.ID, &e.OriginalFilename, &e.MediaType, &e.SizeBytes, &e.SHA256, &e.Version, &e.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out.Evidence = append(out.Evidence, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	findingIDs := make([]string, 0, len(out.Findings))
	for i, f := range out.Findings {
		findingIDs = append(findingIDs, f.ID)
		out.Findings[i].EvidenceIDs = []string{}
	}
	if len(findingIDs) > 0 && len(out.Evidence) > 0 {
		visible := make([]string, len(out.Evidence))
		for i, e := range out.Evidence {
			visible[i] = e.ID
		}
		rows, err = q.Query(ctx, `select finding_id::text, evidence_id::text from evidence_findings
where organisation_id = $1 and finding_id = any($2::uuid[]) and evidence_id = any($3::uuid[])`, a.OrganisationID, findingIDs, visible)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var findingID, evidenceID string
			if err := rows.Scan(&findingID, &evidenceID); err != nil {
				rows.Close()
				return nil, err
			}
			i := slices.Index(findingIDs, findingID)
			out.Findings[i].EvidenceIDs = append(out.Findings[i].EvidenceIDs, evidenceID)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if err := q.QueryRow(ctx, `select exists (select 1 from integration_connections where organisation_id = $1 and provider = 'jira' and enabled)`,
		a.OrganisationID).Scan(&out.JiraConnected); err != nil {
		return nil, err
	}
	targetIDs := append([]string{}, findingIDs...)
	seen := map[string]bool{}
	for _, r := range out.Reports {
		if !seen[r.ID] {
			seen[r.ID] = true
			targetIDs = append(targetIDs, r.ID)
		}
	}
	if len(targetIDs) > 0 {
		canWrite := authz.CanWritePortal(grant.AccessLevel) && assertEngagementWritable(grant.Status, nil) == nil
		findingStatus := make(map[string]string, len(out.Findings))
		for _, f := range out.Findings {
			findingStatus[f.ID] = f.Status
		}
		rows, err = q.Query(ctx, `select c.id, c.target_type, c.target_id, c.body, c.parent_id, c.created_at, c.edited_at,
case when m.role::text = any($3) then u.name end, coalesce(c.author_id = $4 and m.role::text = any($3), false),
exists (select 1 from comments r where r.organisation_id = c.organisation_id and r.parent_id = c.id and r.deleted_at is null),
case when c.target_type = 'report' then
  not exists (
    select 1 from reports rep
    join report_versions rv on rv.report_id = rep.id and rv.organisation_id = rep.organisation_id and rv.version = rep.current_version
    where rep.id = c.target_id and rep.organisation_id = c.organisation_id
      and rep.status <> 'archived' and rv.client_visible = true and rv.status = 'client_review'
      and not exists (
        select 1 from report_versions pv
        where pv.report_id = rep.id and pv.organisation_id = rep.organisation_id
          and pv.version < rv.version
          and (pv.immutable or pv.status::text in ('approved', 'published', 'superseded'))
          and (c.created_at <= coalesce(pv.published_at, pv.client_approved_at, pv.approved_at, rv.created_at) or c.created_at < rv.created_at)
      )
  )
else false end
from comments c
left join users u on u.id = c.author_id
left join organisation_members m on m.user_id = c.author_id and m.organisation_id = c.organisation_id
where c.organisation_id = $1 and c.visibility = 'client' and c.target_type in ('finding', 'report') and c.target_id = any($2::uuid[]) and c.deleted_at is null
order by c.created_at asc, c.id asc`, a.OrganisationID, targetIDs, []string{string(authz.ClientUser), string(authz.ClientAdministrator)}, a.UserID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var c PortalComment
			var own, hasReplies, reportLocked bool
			if err := rows.Scan(&c.ID, &c.TargetType, &c.TargetID, &c.Body, &c.ParentID, &c.CreatedAt, &c.EditedAt, &c.ContactName, &own, &hasReplies, &reportLocked); err != nil {
				rows.Close()
				return nil, err
			}
			locked := reportLocked
			if c.TargetType == "finding" {
				st := findingStatus[c.TargetID]
				locked = st == "closed" || st == "resolved"
			}
			if own && canWrite && !locked {
				c.CanEdit, c.CanRemove = authz.CommentChanges(authz.CommentFacts{AuthorID: a.UserID, FromClient: true, Visibility: "client", HasReplies: hasReplies}, a.UserID, nil)
			}
			out.Comments = append(out.Comments, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(findingIDs) > 0 {
		rows, err = q.Query(ctx, `select id, finding_id, status, owner, note, created_at from remediation_updates
where organisation_id = $1 and finding_id = any($2::uuid[]) order by created_at asc, id asc`, a.OrganisationID, findingIDs)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var u PortalRemediationUpdate
			if err := rows.Scan(&u.ID, &u.FindingID, &u.Status, &u.Owner, &u.Note, &u.CreatedAt); err != nil {
				rows.Close()
				return nil, err
			}
			out.RemediationUpdates = append(out.RemediationUpdates, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		// Never select the snapshots, comparison, notes or assignee: this
		// payload goes to the client browser.
		rows, err = q.Query(ctx, `select id, finding_id, status, outcome, scheduled_for, requested_at, completed_at from retest_attempts
where organisation_id = $1 and finding_id = any($2::uuid[]) order by requested_at desc, id desc`, a.OrganisationID, findingIDs)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var at PortalRetestAttempt
			if err := rows.Scan(&at.ID, &at.FindingID, &at.Status, &at.Outcome, &at.ScheduledFor, &at.RequestedAt, &at.CompletedAt); err != nil {
				rows.Close()
				return nil, err
			}
			out.RetestAttempts = append(out.RetestAttempts, at)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(out.RetestAttempts) > 0 {
		ids := make([]string, 0, len(out.RetestAttempts))
		for _, at := range out.RetestAttempts {
			ids = append(ids, at.ID)
		}
		rows, err = q.Query(ctx, `select id, retest_attempt_id, visibility, body, created_at from retest_notes
where organisation_id = $1 and retest_attempt_id = any($2::uuid[]) and visibility = 'client' order by created_at asc, id asc`, a.OrganisationID, ids)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n PortalRetestNote
			if err := rows.Scan(&n.ID, &n.RetestAttemptID, &n.Visibility, &n.Body, &n.CreatedAt); err != nil {
				rows.Close()
				return nil, err
			}
			out.RetestNotes = append(out.RetestNotes, n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if out.Cleanup, err = s.releasedCleanup(ctx, a.OrganisationID, engagementID); err != nil {
		return nil, err
	}
	out.Analytics = BuildAnalytics(out.Findings, out.RemediationUpdates, out.RetestAttempts, s.now())
	return out, nil
}

// BuildAnalytics mirrors buildPortalAnalytics.
func BuildAnalytics(findings []PortalFinding, updates []PortalRemediationUpdate, attempts []PortalRetestAttempt, now time.Time) Analytics {
	closed := map[string]bool{"resolved": true, "closed": true, "risk_accepted": true}
	out := Analytics{OpenBySeverity: newCounts(), RemediationStatusCounts: newCounts(), RetestOutcomeCounts: newCounts()}
	for _, f := range findings {
		if !closed[f.Status] {
			out.OpenCount++
			out.OpenBySeverity.inc(f.Severity)
		}
	}
	latest := LatestRemediation(updates)
	for _, f := range findings {
		status, ok := latest[f.ID]
		out.RemediationStatusCounts.inc(EffectiveRemediationStatus(f.Status, status, ok))
	}
	for _, at := range attempts {
		if at.Outcome == nil || *at.Outcome == "" {
			continue
		}
		out.RetestOutcomeCounts.inc(*at.Outcome)
	}
	for _, f := range findings {
		if f.DueAt != nil && f.DueAt.Before(now) && !closed[f.Status] {
			out.OverdueCount++
		}
	}
	return out
}

// EffectiveRemediationStatus derives the client-facing remediation status for a
// finding so closed, resolved, and risk-accepted findings are not counted or
// exported under an open or in-progress client remediation status.
func EffectiveRemediationStatus(findingStatus, latestUpdate string, hasUpdate bool) string {
	switch findingStatus {
	case "closed", "resolved", "risk_accepted":
		if !hasUpdate {
			return findingStatus
		}
		switch latestUpdate {
		case "", "open", "in_progress", "not_remediated", "partially_remediated":
			return findingStatus
		}
		return latestUpdate
	default:
		if hasUpdate && latestUpdate != "" {
			return latestUpdate
		}
		return "open"
	}
}

// LatestRemediation maps finding id -> latest remediation status (stable
// sort by createdAt ascending, last wins).
func LatestRemediation(updates []PortalRemediationUpdate) map[string]string {
	sorted := append([]PortalRemediationUpdate(nil), updates...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].CreatedAt.Before(sorted[j].CreatedAt.Time) })
	latest := map[string]string{}
	for _, u := range sorted {
		latest[u.FindingID] = u.Status
	}
	return latest
}

// requireVisibleFinding mirrors requireVisibleFinding (write grant + writable
// engagement). When expectedEngagementID is non-empty, the finding must belong
// to that engagement.
func (s *Service) requireVisibleFinding(ctx context.Context, a Actor, findingID, expectedEngagementID string) (findingRow, error) {
	f, err := scanFindingRow(s.q(ctx).QueryRow(ctx, `select `+findingRowColumns+` from findings f
where f.id = $1 and f.organisation_id = $2 and f.client_visible = true and f.published_at is not null
  and f.status::text = any($3) and f.deleted_at is null limit 1`, findingID, a.OrganisationID, visibleFindingStatuses))
	if db.IsNoRows(err) {
		return f, authz.PortalNotFound()
	}
	if err != nil {
		return f, err
	}
	if expectedEngagementID != "" && f.EngagementID != expectedEngagementID {
		return f, authz.PortalNotFound()
	}
	if _, err := s.requireWritablePortalEngagement(ctx, a, f.EngagementID); err != nil {
		return f, err
	}
	return f, nil
}

func assertEngagementWritable(status string, archivedAt *time.Time) error {
	if archivedAt != nil || status == "archived" || status == "cancelled" {
		return apperr.EngagementReadOnly()
	}
	return nil
}

func (s *Service) requireWritablePortalEngagement(ctx context.Context, a Actor, engagementID string) (authz.PortalGrant, error) {
	g, err := s.requirePortalEngagement(ctx, a, engagementID, true)
	if err != nil {
		return g, err
	}
	return g, assertEngagementWritable(g.Status, nil)
}

// CommentInput is addPortalComment's input.
type CommentInput struct {
	TargetType           string // finding | report
	TargetID             string
	Body                 string
	ParentID             string
	ExpectedEngagementID string
}

// AddComment mirrors addPortalComment. Returned events are emitted by the
// caller after commit.
func (s *Service) AddComment(ctx context.Context, a Actor, in CommentInput) (CommentRecord, []events.Event, error) {
	var (
		rec CommentRecord
		evs []events.Event
	)
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		title := "Comment added"
		actionURL := ""
		var engagementID string
		if in.TargetType == "finding" {
			err := q.QueryRow(ctx, `select f.engagement_id from findings f
where f.id = $1 and f.organisation_id = $2 and f.client_visible = true and f.published_at is not null
  and f.status::text = any($3) and f.deleted_at is null limit 1`,
				in.TargetID, a.OrganisationID, visibleFindingStatuses).Scan(&engagementID)
			if db.IsNoRows(err) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
			if in.ExpectedEngagementID != "" && engagementID != in.ExpectedEngagementID {
				return authz.PortalNotFound()
			}
			g, err := authz.ScanPortalGrant(q.QueryRow(ctx, authz.PortalEngagementSQL+" and e.id = $3 order by "+authz.PortalGrantPriorityOrder+" limit 1 for share", a.OrganisationID, a.UserID, engagementID))
			if db.IsNoRows(err) || (err == nil && !authz.CanWritePortal(g.AccessLevel)) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
			if err := assertEngagementWritable(g.Status, nil); err != nil {
				return err
			}
			var identifier string
			err = q.QueryRow(ctx, `select f.identifier from findings f
where f.id = $1 and f.organisation_id = $2 and f.engagement_id = $3 and f.client_visible = true and f.published_at is not null
  and f.status::text = any($4) and f.deleted_at is null limit 1 for share`,
				in.TargetID, a.OrganisationID, engagementID, visibleFindingStatuses).Scan(&identifier)
			if db.IsNoRows(err) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
			title = "Comment on " + identifier
			actionURL = "/engagements/" + engagementID + "?view=findings&finding=" + in.TargetID
		} else {
			err := q.QueryRow(ctx, `select r.engagement_id from reports r
join report_versions rv on rv.report_id = r.id and rv.organisation_id = r.organisation_id and rv.version = r.current_version and r.status <> 'archived' and rv.client_visible = true
where r.id = $1 and r.organisation_id = $2 and rv.status::text in ('client_review', 'approved', 'published') limit 1`,
				in.TargetID, a.OrganisationID).Scan(&engagementID)
			if db.IsNoRows(err) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
			if in.ExpectedEngagementID != "" && engagementID != in.ExpectedEngagementID {
				return authz.PortalNotFound()
			}
			g, err := authz.ScanPortalGrant(q.QueryRow(ctx, authz.PortalEngagementSQL+" and e.id = $3 order by "+authz.PortalGrantPriorityOrder+" limit 1 for share", a.OrganisationID, a.UserID, engagementID))
			if db.IsNoRows(err) || (err == nil && !authz.CanWritePortal(g.AccessLevel)) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
			if err := assertEngagementWritable(g.Status, nil); err != nil {
				return err
			}
			var lockedReport, reportStatus string
			err = q.QueryRow(ctx, `select r.id, rv.status::text from reports r
join report_versions rv on rv.report_id = r.id and rv.organisation_id = r.organisation_id and rv.version = r.current_version
where r.id = $1 and r.organisation_id = $2 and r.engagement_id = $3 and r.client_id = $4
  and r.status <> 'archived' and rv.client_visible = true and rv.status::text in ('client_review', 'approved', 'published')
limit 1 for share of r, rv`,
				in.TargetID, a.OrganisationID, engagementID, g.ClientID).Scan(&lockedReport, &reportStatus)
			if db.IsNoRows(err) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
			if reportStatus != "client_review" {
				return apperr.Domain("Comments can only be added while a report is in client review")
			}
			title = "Comment on report"
			actionURL = "/reports/" + in.TargetID
		}
		c := &Comments{D: s.D}
		var err error
		if in.ParentID != "" {
			rec, evs, err = c.ReplyComment(ctx, a, ReplyInput{ParentID: in.ParentID, Body: in.Body, TargetType: in.TargetType,
				TargetID: in.TargetID, Visibility: "client", Title: title, ActionURL: actionURL})
		} else {
			rec, evs, err = c.CreateComment(ctx, a, CreateInput{TargetType: in.TargetType, TargetID: in.TargetID, Body: in.Body,
				Visibility: "client", Title: title, ActionURL: actionURL})
		}
		if err != nil {
			if _, ok := err.(*CommentError); ok {
				return authz.PortalNotFound()
			}
			return err
		}
		return nil
	})
	if err != nil {
		return CommentRecord{}, nil, err
	}
	return rec, evs, nil
}

// RemediationInput is submitRemediationUpdate's input.
type RemediationInput struct {
	FindingID            string
	Status               string
	Owner                string
	Note                 string
	ExpectedEngagementID string
}

// SubmitRemediation mirrors submitRemediationUpdate.
func (s *Service) SubmitRemediation(ctx context.Context, a Actor, in RemediationInput) (RemediationUpdate, []events.Event, error) {
	f, err := s.requireVisibleFinding(ctx, a, in.FindingID, in.ExpectedEngagementID)
	if err != nil {
		return RemediationUpdate{}, nil, err
	}
	next := "remediation_in_progress"
	switch in.Status {
	case "remediated":
		next = "ready_for_retest"
	case "risk_accepted":
		next = "risk_accepted"
	case "open":
		next = f.Status
	}
	// Closed and resolved are tester decisions; a client remediation update
	// cannot reopen them or overwrite their remediation status.
	if f.Status == "closed" || f.Status == "resolved" {
		return RemediationUpdate{}, nil, apperr.Domain("A " + f.Status + " finding cannot be reopened from the portal")
	}
	owner := strings.TrimSpace(in.Owner)
	note := strings.TrimSpace(in.Note)
	var update RemediationUpdate
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		if err := s.requireWritableInternalEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		var currentStatus string
		var currentVersion int
		if err := q.QueryRow(ctx, `select status::text, version from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and client_visible = true and published_at is not null and deleted_at is null
limit 1 for update`, f.ID, a.OrganisationID, f.EngagementID).Scan(&currentStatus, &currentVersion); err != nil {
			if db.IsNoRows(err) {
				return authz.PortalNotFound()
			}
			return err
		}
		if currentStatus != f.Status || currentVersion != f.Version {
			return apperr.Domain("Finding changed; reload and submit the update again")
		}
		u, err := scanRemediation(q.QueryRow(ctx, `insert into remediation_updates (organisation_id, finding_id, submitted_by, status, owner, note)
values ($1, $2, $3, $4, $5, $6) returning `+remediationColumns, a.OrganisationID, f.ID, a.UserID, in.Status, nullableString(owner), nullableString(note)))
		if err != nil {
			return err
		}
		update = u
		clientOwner := f.ClientOwner
		if owner != "" {
			clientOwner = &owner
		}
		retestStatus := f.RetestStatus
		if in.Status == "remediated" {
			v := "requested_by_client"
			retestStatus = &v
		}
		tag, err := q.Exec(ctx, `update findings set client_owner = $1, status = $2, retest_status = $3, updated_at = now()
where id = $4 and organisation_id = $5 and status::text = $6 and version = $7 and deleted_at is null`,
			clientOwner, next, retestStatus, f.ID, a.OrganisationID, f.Status, f.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return apperr.Domain("Finding changed; reload and submit the update again")
		}
		if next != f.Status {
			if _, err := q.Exec(ctx, `insert into finding_transitions (organisation_id, finding_id, from_status, to_status, actor_id, comment, finding_version, override_reason)
values ($1, $2, $3, $4, $5, $6, $7, 'Client remediation update')`,
				a.OrganisationID, f.ID, f.Status, next, a.UserID, nullableString(in.Note), f.Version); err != nil {
				return err
			}
		}
		newValues := map[string]any{"remediationStatus": in.Status, "findingStatus": next}
		if in.Owner != "" {
			newValues["clientOwner"] = in.Owner
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "portal.remediation_updated",
			TargetType: "finding", TargetID: f.ID,
			PreviousValues: map[string]any{"status": f.Status, "clientOwner": f.ClientOwner},
			NewValues:      newValues,
		})
	})
	if err != nil {
		return RemediationUpdate{}, nil, err
	}
	ev := events.Event{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "remediation.submitted",
		Title: "Remediation submitted for " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=findings&finding=" + f.ID,
		EngagementID: f.EngagementID,
		Payload:      map[string]any{"updateId": update.ID, "findingId": f.ID, "identifier": f.Identifier, "status": in.Status},
	}
	return update, []events.Event{ev}, nil
}

// RequestRetest mirrors requestRetest.
func (s *Service) RequestRetest(ctx context.Context, a Actor, findingID, note string) (RetestAttempt, []events.Event, error) {
	return s.requestRetest(ctx, a, "", findingID, note)
}

func (s *Service) requestRetest(ctx context.Context, a Actor, expectedEngagementID, findingID, note string) (RetestAttempt, []events.Event, error) {
	f, err := s.requireVisibleFinding(ctx, a, findingID, expectedEngagementID)
	if err != nil {
		return RetestAttempt{}, nil, err
	}
	var attempt RetestAttempt
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		if err := s.requireWritableInternalEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		// The update lock makes concurrent requests for one finding queue, so
		// the open-retest check below cannot be raced.
		var lockedVersion int
		var status string
		if err := q.QueryRow(ctx, `select version, status::text from findings
where id = $1 and organisation_id = $2 and engagement_id = $3 and client_visible = true and published_at is not null
  and status::text = any($4) and deleted_at is null limit 1 for update`,
			findingID, a.OrganisationID, f.EngagementID, visibleFindingStatuses).Scan(&lockedVersion, &status); err != nil {
			if db.IsNoRows(err) {
				return authz.PortalNotFound()
			}
			return err
		}
		if !slices.Contains(retestableFindingStatuses, status) {
			return apperr.Conflict("A retest cannot be requested for a " + status + " finding")
		}
		var open bool
		if err := q.QueryRow(ctx, `select exists (select 1 from retest_attempts where organisation_id = $1 and finding_id = $2 and status = any($3))`,
			a.OrganisationID, findingID, openRetestStatuses).Scan(&open); err != nil {
			return err
		}
		if open {
			return apperr.Conflict("A retest is already open for this finding")
		}
		err := q.QueryRow(ctx, `insert into retest_attempts (organisation_id, finding_id, requested_by, status, notes, original_finding_version, original_snapshot, remediation_snapshot)
select $1::uuid, f.id, $3::uuid, 'requested', $4::text, f.version, `+findingSnapshotSQL("f")+`,
       coalesce((select `+remediationSnapshotSQL("ru")+` from remediation_updates ru
                 where ru.organisation_id = $1 and ru.finding_id = f.id order by ru.created_at desc, ru.id desc limit 1), '{}'::jsonb)
from findings f where f.id = $2 and f.organisation_id = $1 and f.deleted_at is null
returning `+attemptColumns(""), a.OrganisationID, findingID, a.UserID, nullableString(strings.TrimSpace(note))).Scan(attempt.dest()...)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "portal.retest_requested",
			TargetType: "retest_attempt", TargetID: attempt.ID,
			Metadata: map[string]any{"findingId": findingID, "findingVersion": lockedVersion},
		})
	})
	if err != nil {
		return RetestAttempt{}, nil, err
	}
	ev := events.Event{
		OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "retest.requested",
		Title: "Retest requested for " + f.Identifier, ActionURL: "/engagements/" + f.EngagementID + "?view=retesting",
		EngagementID: f.EngagementID,
		Payload:      map[string]any{"attemptId": attempt.ID, "findingId": f.ID, "identifier": f.Identifier},
	}
	return attempt, []events.Event{ev}, nil
}

// ApprovedVersion is the report_versions subset approvePortalReport returns.
type ApprovedVersion struct {
	ID               string   `json:"id"`
	ReportID         string   `json:"reportId"`
	Version          int      `json:"version"`
	Status           string   `json:"status"`
	ClientApprovedBy *string  `json:"clientApprovedBy"`
	ClientApprovedAt *db.Time `json:"clientApprovedAt"`
}

// ApproveExpected is approvePortalReport's `expected`.
type ApproveExpected struct {
	EngagementID string
	VersionID    string
	Revision     string
}

const staleReport = "Report changed since review. Reload and review the current version."

// ApproveReport mirrors approvePortalReport (runs in its own tenant tx in TS;
// here inside the caller's scope, as a savepoint).
func (s *Service) ApproveReport(ctx context.Context, a Actor, reportID string, exp ApproveExpected) (ApprovedVersion, error) {
	var out ApprovedVersion
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.q(ctx)
		g, err := authz.ScanPortalGrant(q.QueryRow(ctx, authz.PortalEngagementSQL+" and e.id = $3 order by "+authz.PortalGrantPriorityOrder+" limit 1 for share", a.OrganisationID, a.UserID, exp.EngagementID))
		if db.IsNoRows(err) || (err == nil && !authz.CanWritePortal(g.AccessLevel)) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		if err := assertEngagementWritable(g.Status, nil); err != nil {
			return err
		}
		var status string
		var currentVersion int
		err = q.QueryRow(ctx, `select status::text, current_version from reports
where id = $1 and organisation_id = $2 and engagement_id = $3 and client_id = $4 for update`,
			reportID, a.OrganisationID, g.ID, g.ClientID).Scan(&status, &currentVersion)
		if db.IsNoRows(err) {
			return authz.PortalNotFound()
		}
		if err != nil {
			return err
		}
		if status != "client_review" {
			return apperr.Conflict(staleReport)
		}
		// Validate the exact version matched by the guarded update. A failed
		// check rolls it back before any review or transition is recorded.
		var content []byte
		err = q.QueryRow(ctx, `update report_versions set status = 'approved', client_approved_by = $1, client_approved_at = now()
where id = $2 and report_id = $3 and organisation_id = $4 and version = $5 and status = 'client_review' and client_visible = true
  and coalesce(content->>'editRevision', 'initial') = $6
returning id, report_id, version, status::text, client_approved_by, client_approved_at, content`,
			a.UserID, exp.VersionID, reportID, a.OrganisationID, currentVersion, exp.Revision).
			Scan(&out.ID, &out.ReportID, &out.Version, &out.Status, &out.ClientApprovedBy, &out.ClientApprovedAt, &content)
		if db.IsNoRows(err) {
			return apperr.Conflict(staleReport)
		}
		if err != nil {
			return err
		}
		if err := s.D.Services.Reports().CheckClientApproval(content); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update reports set status = 'approved', updated_at = now() where id = $1 and organisation_id = $2`, reportID, a.OrganisationID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `insert into report_reviews (organisation_id, report_version_id, reviewer_id, decision)
values ($1, $2, $3, 'client_approved')`, a.OrganisationID, out.ID, a.UserID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `insert into report_transitions (organisation_id, report_id, report_version_id, from_status, to_status, actor_id, comment)
values ($1, $2, $3, 'client_review', 'approved', $4, 'Approved in the client portal')`, a.OrganisationID, reportID, out.ID, a.UserID); err != nil {
			return err
		}
		return s.insertAudit(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "portal.report_approved",
			TargetType: "report", TargetID: reportID,
			Metadata: map[string]any{"reportVersionId": out.ID, "revision": exp.Revision},
		})
	})
	return out, err
}

// ReportVersion is getPortalReportVersion's row.
type ReportVersion struct {
	ReportID     string
	EngagementID string
	Title        string
	VersionID    string
	Version      int
	Status       string
	Content      []byte
	ExportKeys   []byte
}

// GetReportVersion mirrors getPortalReportVersion.
func (s *Service) GetReportVersion(ctx context.Context, a Actor, versionID string) (ReportVersion, error) {
	var r ReportVersion
	var reportClientID string
	err := s.q(ctx).QueryRow(ctx, `select r.id, r.engagement_id, r.client_id, `+issuedTitleSQL+`, rv.id, rv.version, rv.status::text, rv.content, rv.export_keys
from report_versions rv join reports r on r.id = rv.report_id and r.organisation_id = rv.organisation_id
where rv.id = $1 and rv.organisation_id = $2 and r.status <> 'archived' and rv.client_visible = true and rv.status::text = any($3)
limit 1`, versionID, a.OrganisationID, portalReportStatuses).
		Scan(&r.ReportID, &r.EngagementID, &reportClientID, &r.Title, &r.VersionID, &r.Version, &r.Status, &r.Content, &r.ExportKeys)
	if db.IsNoRows(err) {
		return r, authz.PortalNotFound()
	}
	if err != nil {
		return r, err
	}
	g, err := s.requirePortalEngagement(ctx, a, r.EngagementID, false)
	if err != nil {
		return r, err
	}
	if reportClientID != g.ClientID {
		return r, authz.PortalNotFound()
	}
	return r, nil
}
