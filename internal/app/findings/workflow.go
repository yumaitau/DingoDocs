package findings

import (
	"fmt"
	"slices"
	"strings"

	"dingodocs/internal/apperr"
)

// Ports src/features/findings/workflow.ts.

// FindingStatuses mirrors findingStatusEnum (declaration order).
var FindingStatuses = []string{
	"draft", "in_progress", "ready_for_review", "changes_requested",
	"peer_reviewed", "qa_approved", "published", "remediation_in_progress",
	"ready_for_retest", "retested", "resolved", "risk_accepted", "closed",
}

// Severities mirrors severityEnum.
var Severities = []string{"informational", "low", "medium", "high", "critical"}

// Transitions mirrors findingTransitions.
var Transitions = map[string][]string{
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

// CanTransition mirrors canTransitionFinding.
func CanTransition(from, to string) bool { return slices.Contains(Transitions[from], to) }

// AssertTransition mirrors assertFindingTransition: override=true when an
// authorised override with a reason was used.
func AssertTransition(from, to string, canOverride bool, overrideReason string) (bool, error) {
	if CanTransition(from, to) {
		return false, nil
	}
	if !canOverride {
		return false, apperr.Domain(fmt.Sprintf("Finding cannot transition from %s to %s", from, to))
	}
	if strings.TrimSpace(overrideReason) == "" {
		return false, apperr.Domain("A workflow override requires a reason")
	}
	return true, nil
}

// editableStatuses: content edits (narrative, severity) only in these.
var editableStatuses = []string{"draft", "in_progress", "changes_requested"}

// approvalStatuses record a review/approval/publication/closure decision.
var approvalStatuses = []string{
	"changes_requested", "peer_reviewed", "qa_approved", "published",
	"retested", "resolved", "risk_accepted", "closed",
}

// TransitionPermission mirrors findingTransitionPermission.
func TransitionPermission(toStatus string) string {
	if slices.Contains(approvalStatuses, toStatus) {
		return "finding:approve"
	}
	return "finding:create"
}

// BulkUpdatePermission mirrors bulkFindingUpdatePermission.
func BulkUpdatePermission(status string, clientVisible *bool) string {
	if clientVisible != nil {
		return "finding:approve"
	}
	if status != "" {
		return TransitionPermission(status)
	}
	return "finding:create"
}

// BulkUpdatePermissions returns every permission required by a bulk update so
// setting clientVisible never bypasses finding:create checks for severity or
// authoring status transitions.
func BulkUpdatePermissions(status, severity string, clientVisible *bool) []string {
	var perms []string
	if clientVisible != nil || (status != "" && TransitionPermission(status) == "finding:approve") {
		perms = append(perms, "finding:approve")
	}
	if severity != "" || (status != "" && TransitionPermission(status) == "finding:create") {
		perms = append(perms, "finding:create")
	}
	if len(perms) == 0 {
		perms = append(perms, BulkUpdatePermission(status, clientVisible))
	}
	return perms
}
