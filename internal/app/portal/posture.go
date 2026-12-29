package portal

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

const postureOpenDefinition = "Counts client-visible findings still open across your shared assessments (published, remediation in progress, ready for retest, or retested). Excludes resolved, closed, and risk-accepted findings."

var postureSeverityOrder = []string{"critical", "high", "medium", "low", "informational"}

func postureSeverityRank(sev string) int {
	switch sev {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func isPortalFindingOpen(status string) bool {
	switch status {
	case "resolved", "closed", "risk_accepted":
		return false
	default:
		return true
	}
}

// GetPosture computes a cross-engagement security posture rollup strictly
// scoped to the client contact's authorised engagement grants and client-visible
// published findings. Never includes draft/unpublished findings, internal user
// identifiers, internal transition comments, or internal staff names.
// When maxRecurring > 0, RecurringFindings is truncated to maxRecurring while
// RecurringTotal keeps the full count; pass 0 for the complete list (CSV export).
func (s *Service) GetPosture(ctx context.Context, a Actor, grants []authz.PortalGrant, maxRecurring int) (*PortalPosture, map[string]EngagementFindingSummary, error) {
	perEngagement := make(map[string]EngagementFindingSummary, len(grants))
	if len(grants) == 0 {
		return nil, perEngagement, nil
	}

	engIDs := make([]string, 0, len(grants))
	engByID := make(map[string]authz.PortalGrant, len(grants))
	for _, g := range grants {
		engIDs = append(engIDs, g.ID)
		engByID[g.ID] = g
		perEngagement[g.ID] = EngagementFindingSummary{}
	}

	type rawFinding struct {
		id           string
		engagementID string
		identifier   string
		title        string
		status       string
		severity     string
		clientOwner  *string
		updatedAt    time.Time
	}

	q := s.q(ctx)
	rows, err := q.Query(ctx, `select id::text, engagement_id::text, identifier, title, status::text, severity::text, client_owner, updated_at
from findings
where organisation_id = $1
  and engagement_id = any($2::uuid[])
  and client_visible = true
  and published_at is not null
  and status::text = any($3)
  and deleted_at is null
order by engagement_id asc, identifier asc, id asc`, a.OrganisationID, engIDs, visibleFindingStatuses)
	if err != nil {
		return nil, nil, err
	}
	var findings []rawFinding
	findingIDs := make([]string, 0)
	riskAcceptedIDs := make([]string, 0)
	for rows.Next() {
		var f rawFinding
		if err := rows.Scan(&f.id, &f.engagementID, &f.identifier, &f.title, &f.status, &f.severity, &f.clientOwner, &f.updatedAt); err != nil {
			rows.Close()
			return nil, nil, err
		}
		findings = append(findings, f)
		findingIDs = append(findingIDs, f.id)
		if f.status == "risk_accepted" {
			riskAcceptedIDs = append(riskAcceptedIDs, f.id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	failedRetests := map[string]int{}
	if len(findingIDs) > 0 {
		rrows, err := q.Query(ctx, `select finding_id::text, count(*)::int
from retest_attempts
where organisation_id = $1
  and finding_id = any($2::uuid[])
  and outcome = 'not_remediated'
group by finding_id`, a.OrganisationID, findingIDs)
		if err != nil {
			return nil, nil, err
		}
		for rrows.Next() {
			var fid string
			var n int
			if err := rrows.Scan(&fid, &n); err != nil {
				rrows.Close()
				return nil, nil, err
			}
			failedRetests[fid] = n
		}
		rrows.Close()
		if err := rrows.Err(); err != nil {
			return nil, nil, err
		}
	}

	clientRoles := []string{string(authz.ClientUser), string(authz.ClientAdministrator)}

	type riskTransition struct {
		contactName *string
		hasActor    bool
		createdAt   time.Time
	}
	riskTransitions := map[string]riskTransition{}
	latestNonAccept := map[string]time.Time{}

	type riskUpdate struct {
		owner       *string
		note        *string
		contactName *string
		hasAuthor   bool
		createdAt   time.Time
	}
	riskUpdates := map[string]riskUpdate{}

	if len(riskAcceptedIDs) > 0 {
		// Latest transition into risk_accepted gives the authoritative actor
		// and timestamp for both staff and client acceptances; internal
		// transition comments are never selected.
		trows, err := q.Query(ctx, `select distinct on (ft.finding_id)
  ft.finding_id::text,
  case when m.role::text = any($3) then u.name end,
  ft.actor_id is not null,
  ft.created_at
from finding_transitions ft
left join users u on u.id = ft.actor_id
left join organisation_members m on m.user_id = ft.actor_id and m.organisation_id = ft.organisation_id
where ft.organisation_id = $1
  and ft.finding_id = any($2::uuid[])
  and ft.to_status = 'risk_accepted'
order by ft.finding_id, ft.created_at desc, ft.id desc`,
			a.OrganisationID, riskAcceptedIDs, clientRoles)
		if err != nil {
			return nil, nil, err
		}
		for trows.Next() {
			var fid string
			var tr riskTransition
			if err := trows.Scan(&fid, &tr.contactName, &tr.hasActor, &tr.createdAt); err != nil {
				trows.Close()
				return nil, nil, err
			}
			riskTransitions[fid] = tr
		}
		trows.Close()
		if err := trows.Err(); err != nil {
			return nil, nil, err
		}

		// Latest non-risk_accepted transition (e.g. reopen) ensures an older
		// client remediation update from before a reopen can never attach to a
		// later acceptance, regardless of how quickly the reopen happened.
		rrows, err := q.Query(ctx, `select distinct on (ft.finding_id)
  ft.finding_id::text, ft.created_at
from finding_transitions ft
where ft.organisation_id = $1
  and ft.finding_id = any($2::uuid[])
  and ft.to_status <> 'risk_accepted'
order by ft.finding_id, ft.created_at desc, ft.id desc`,
			a.OrganisationID, riskAcceptedIDs)
		if err != nil {
			return nil, nil, err
		}
		for rrows.Next() {
			var fid string
			var ts time.Time
			if err := rrows.Scan(&fid, &ts); err != nil {
				rrows.Close()
				return nil, nil, err
			}
			latestNonAccept[fid] = ts
		}
		rrows.Close()
		if err := rrows.Err(); err != nil {
			return nil, nil, err
		}

		urows, err := q.Query(ctx, `select distinct on (ru.finding_id)
  ru.finding_id::text, ru.owner, ru.note,
  case when m.role::text = any($3) then u.name end,
  ru.submitted_by is not null,
  ru.created_at
from remediation_updates ru
left join users u on u.id = ru.submitted_by
left join organisation_members m on m.user_id = ru.submitted_by and m.organisation_id = ru.organisation_id
where ru.organisation_id = $1
  and ru.finding_id = any($2::uuid[])
  and ru.status = 'risk_accepted'
order by ru.finding_id, ru.created_at desc, ru.id desc`,
			a.OrganisationID, riskAcceptedIDs, clientRoles)
		if err != nil {
			return nil, nil, err
		}
		for urows.Next() {
			var fid string
			var ru riskUpdate
			if err := urows.Scan(&fid, &ru.owner, &ru.note, &ru.contactName, &ru.hasAuthor, &ru.createdAt); err != nil {
				urows.Close()
				return nil, nil, err
			}
			riskUpdates[fid] = ru
		}
		urows.Close()
		if err := urows.Err(); err != nil {
			return nil, nil, err
		}
	}

	posture := &PortalPosture{
		SharedEngagements: len(grants),
		OpenBySeverity: map[string]int{
			"critical":      0,
			"high":          0,
			"medium":        0,
			"low":           0,
			"informational": 0,
		},
		OpenDefinition:    postureOpenDefinition,
		RecurringFindings: []PortalRecurringFinding{},
		RiskAcceptedItems: []PortalRiskAcceptedItem{},
	}

	type titleGroup struct {
		displayTitle string
		engagements  map[string]bool
		failedCount  int
		maxSev       string
		occurrences  []PortalFindingOccurrence
	}
	byTitle := map[string]*titleGroup{}

	for _, f := range findings {
		posture.TotalFindings++
		es := perEngagement[f.engagementID]
		es.Total++
		if isPortalFindingOpen(f.status) {
			posture.OpenFindings++
			posture.OpenBySeverity[f.severity]++
			es.Open++
			if f.severity == "critical" || f.severity == "high" {
				es.CriticalHighOpen++
			}
		} else if f.status == "risk_accepted" {
			posture.RiskAcceptedCount++
			es.RiskAccepted++
		} else {
			posture.ResolvedFindings++
			es.Resolved++
		}
		perEngagement[f.engagementID] = es

		eng := engByID[f.engagementID]
		// Scope recurrence grouping per client so contacts granted access to
		// multiple client accounts do not merge findings across clients.
		normTitle := strings.ToLower(strings.TrimSpace(f.title))
		if normTitle == "" {
			normTitle = f.id
		}
		key := eng.ClientID + "\x00" + normTitle
		grp, ok := byTitle[key]
		if !ok {
			grp = &titleGroup{
				displayTitle: f.title,
				engagements:  map[string]bool{},
				maxSev:       f.severity,
			}
			byTitle[key] = grp
		}
		grp.engagements[f.engagementID] = true
		if postureSeverityRank(f.severity) > postureSeverityRank(grp.maxSev) {
			grp.maxSev = f.severity
		}
		fails := failedRetests[f.id]
		grp.failedCount += fails
		grp.occurrences = append(grp.occurrences, PortalFindingOccurrence{
			EngagementID:        f.engagementID,
			EngagementName:      eng.Name,
			EngagementReference: eng.Reference,
			FindingID:           f.id,
			Identifier:          f.identifier,
			Status:              f.status,
			Severity:            f.severity,
			FailedRetests:       fails,
		})

		if f.status == "risk_accepted" {
			item := PortalRiskAcceptedItem{
				FindingID:           f.id,
				EngagementID:        f.engagementID,
				EngagementName:      eng.Name,
				EngagementReference: eng.Reference,
				Identifier:          f.identifier,
				Title:               f.title,
				Severity:            f.severity,
				ClientOwner:         f.clientOwner,
				AcceptedAt:          &db.Time{Time: f.updatedAt},
			}
			tr, hasTr := riskTransitions[f.id]
			ru, hasRu := riskUpdates[f.id]

			if hasTr {
				item.AcceptedAt = &db.Time{Time: tr.createdAt}
				if tr.contactName != nil && strings.TrimSpace(*tr.contactName) != "" {
					item.AcceptedBy = tr.contactName
				} else if tr.hasActor {
					team := "Assessment team"
					item.AcceptedBy = &team
				}
			}

			// Only attach a client remediation update's rationale/owner when:
			//  1. It was not superseded by a later non-risk_accepted transition
			//     (such as a reopen), and
			//  2. If a finding_transitions row exists for the current
			//     acceptance, it was performed by a client contact (never
			//     attaching an earlier client note to a staff acceptance).
			reopenAt, hasReopen := latestNonAccept[f.id]
			notSupersededByReopen := !hasReopen || ru.createdAt.After(reopenAt)
			matchesActor := !hasTr || (tr.contactName != nil && strings.TrimSpace(*tr.contactName) != "")
			useUpdate := hasRu && notSupersededByReopen && matchesActor
			if useUpdate {
				if ru.owner != nil && strings.TrimSpace(*ru.owner) != "" {
					item.ClientOwner = ru.owner
				}
				if ru.note != nil && strings.TrimSpace(*ru.note) != "" {
					item.Rationale = ru.note
				}
				if !hasTr {
					if ru.contactName != nil && strings.TrimSpace(*ru.contactName) != "" {
						item.AcceptedBy = ru.contactName
					} else if ru.hasAuthor {
						team := "Assessment team"
						item.AcceptedBy = &team
					}
					item.AcceptedAt = &db.Time{Time: ru.createdAt}
				}
			}
			posture.RiskAcceptedItems = append(posture.RiskAcceptedItems, item)
		}
	}

	for _, grp := range byTitle {
		multiEng := len(grp.engagements) >= 2
		hasFailed := grp.failedCount > 0
		if !multiEng && !hasFailed {
			continue
		}
		reason := "failed_retest"
		if multiEng && hasFailed {
			reason = "recurring_and_failed_retest"
		} else if multiEng {
			reason = "recurring_across_assessments"
		}
		sort.Slice(grp.occurrences, func(i, j int) bool {
			if grp.occurrences[i].EngagementName != grp.occurrences[j].EngagementName {
				return grp.occurrences[i].EngagementName < grp.occurrences[j].EngagementName
			}
			return grp.occurrences[i].Identifier < grp.occurrences[j].Identifier
		})
		posture.RecurringFindings = append(posture.RecurringFindings, PortalRecurringFinding{
			Title:             grp.displayTitle,
			Severity:          grp.maxSev,
			Reason:            reason,
			AssessmentCount:   len(grp.engagements),
			FailedRetestCount: grp.failedCount,
			Occurrences:       grp.occurrences,
		})
	}

	sort.Slice(posture.RecurringFindings, func(i, j int) bool {
		ri, rj := postureSeverityRank(posture.RecurringFindings[i].Severity), postureSeverityRank(posture.RecurringFindings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if posture.RecurringFindings[i].AssessmentCount != posture.RecurringFindings[j].AssessmentCount {
			return posture.RecurringFindings[i].AssessmentCount > posture.RecurringFindings[j].AssessmentCount
		}
		if posture.RecurringFindings[i].FailedRetestCount != posture.RecurringFindings[j].FailedRetestCount {
			return posture.RecurringFindings[i].FailedRetestCount > posture.RecurringFindings[j].FailedRetestCount
		}
		return posture.RecurringFindings[i].Title < posture.RecurringFindings[j].Title
	})
	posture.RecurringTotal = len(posture.RecurringFindings)
	if maxRecurring > 0 && len(posture.RecurringFindings) > maxRecurring {
		posture.RecurringFindings = posture.RecurringFindings[:maxRecurring]
	}

	sort.Slice(posture.RiskAcceptedItems, func(i, j int) bool {
		ri, rj := postureSeverityRank(posture.RiskAcceptedItems[i].Severity), postureSeverityRank(posture.RiskAcceptedItems[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if posture.RiskAcceptedItems[i].EngagementName != posture.RiskAcceptedItems[j].EngagementName {
			return posture.RiskAcceptedItems[i].EngagementName < posture.RiskAcceptedItems[j].EngagementName
		}
		return posture.RiskAcceptedItems[i].Identifier < posture.RiskAcceptedItems[j].Identifier
	})

	return posture, perEngagement, nil
}

// PostureToCSV formats the cross-engagement security posture summary and
// registers as a single spreadsheet-safe CSV document.
func PostureToCSV(p *PortalPosture, engagements []EngagementView) string {
	lines := []string{
		strings.Join([]string{
			"section", "engagement", "reference", "identifier", "title", "severity",
			"status", "owner", "acceptedBy", "rationale", "metricValue",
		}, ","),
	}
	addRow := func(cells ...string) {
		escaped := make([]string, len(cells))
		for i, c := range cells {
			escaped[i] = csvEscape(c)
		}
		lines = append(lines, strings.Join(escaped, ","))
	}
	if p != nil {
		addRow("summary", "", "", "", "Shared assessments", "", "", "", "", "", strconv.Itoa(p.SharedEngagements))
		addRow("summary", "", "", "", "Open findings", "", "", "", "", p.OpenDefinition, strconv.Itoa(p.OpenFindings))
		for _, sev := range postureSeverityOrder {
			addRow("summary", "", "", "", "Open "+sev+" findings", sev, "", "", "", "", strconv.Itoa(p.OpenBySeverity[sev]))
		}
		addRow("summary", "", "", "", "Risk-accepted findings", "", "risk_accepted", "", "", "", strconv.Itoa(p.RiskAcceptedCount))
		addRow("summary", "", "", "", "Resolved or closed findings", "", "resolved", "", "", "", strconv.Itoa(p.ResolvedFindings))
		addRow("summary", "", "", "", "Returned or recurring issues", "", "", "", "", "", strconv.Itoa(p.RecurringTotal))
	}
	for _, e := range engagements {
		ref := ""
		if e.Reference != nil {
			ref = *e.Reference
		}
		openCount := 0
		if e.FindingSummary != nil {
			openCount = e.FindingSummary.Open
		}
		addRow("engagement", e.Name, ref, "", e.Type, "", e.Status, "", "", "", strconv.Itoa(openCount))
	}
	if p != nil {
		for _, r := range p.RecurringFindings {
			for _, occ := range r.Occurrences {
				ref := ""
				if occ.EngagementReference != nil {
					ref = *occ.EngagementReference
				}
				addRow("recurring", occ.EngagementName, ref, occ.Identifier, r.Title, occ.Severity, occ.Status, "", "", r.Reason, strconv.Itoa(occ.FailedRetests))
			}
		}
		for _, item := range p.RiskAcceptedItems {
			ref, owner, by, rationale := "", "", "", ""
			if item.EngagementReference != nil {
				ref = *item.EngagementReference
			}
			if item.ClientOwner != nil {
				owner = *item.ClientOwner
			}
			if item.AcceptedBy != nil {
				by = *item.AcceptedBy
			}
			if item.Rationale != nil {
				rationale = *item.Rationale
			}
			addRow("risk_accepted", item.EngagementName, ref, item.Identifier, item.Title, item.Severity, "risk_accepted", owner, by, rationale, "")
		}
	}
	return strings.Join(lines, "\n") + "\n"
}
