package engagements

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"time"

	"dingodocs/internal/db"
)

// Ports of src/lib/clients/policy.ts and src/server/services/client-defaults.ts.
// PositiveDays and RetainUntilFromDays live in actions.go.

// ApplyClientReportPreferences mirrors applyClientReportPreferences on a
// report template definition (raw JSON). Client preferences fill gaps; an
// explicit template value wins. Returns the (possibly unchanged) definition
// and whether it changed. Reports consumes this through the engagements
// package's exported helpers or a copy (ARCHITECTURE.md §4 ports).
func ApplyClientReportPreferences(definition json.RawMessage, preferences map[string]any) (json.RawMessage, bool) {
	if preferences == nil {
		return definition, false
	}
	var def map[string]any
	if err := json.Unmarshal(definition, &def); err != nil || def == nil {
		return definition, false
	}
	pageSize := ""
	if p, ok := preferences["pageSize"].(string); ok && (p == "A4" || p == "LETTER") {
		pageSize = p
	}
	terms := ""
	if t, ok := preferences["redactionTerms"].(string); ok {
		terms = strings.TrimSpace(t)
	}
	typography, _ := def["typography"].(map[string]any)
	if typography == nil {
		typography = map[string]any{}
	}
	variables, _ := def["variables"].(map[string]any)
	current, _ := typography["pageSize"].(string)
	nextPageSize := current
	if _, has := typography["pageSize"]; !has || typography["pageSize"] == nil {
		nextPageSize = pageSize
	}
	currentTerms := ""
	if variables != nil {
		currentTerms, _ = variables["redactionTerms"].(string)
	}
	nextTerms := currentTerms
	if nextTerms == "" {
		nextTerms = terms
	}
	if nextPageSize == current && currentTerms == nextTerms {
		return definition, false
	}
	nextTypography := map[string]any{}
	for k, v := range typography {
		nextTypography[k] = v
	}
	if nextPageSize == "" {
		delete(nextTypography, "pageSize")
	} else {
		nextTypography["pageSize"] = nextPageSize
	}
	nextVariables := map[string]any{}
	for k, v := range variables {
		nextVariables[k] = v
	}
	if nextTerms != "" {
		nextVariables["redactionTerms"] = nextTerms
	}
	def["typography"], def["variables"] = nextTypography, nextVariables
	out, err := json.Marshal(def)
	if err != nil {
		return definition, false
	}
	return out, true
}

// ClientReportDefaults mirrors readClientReportDefaults' result.
type ClientReportDefaults struct {
	ReportPreferences map[string]any
	RetentionPolicy   map[string]any
}

// ReadClientReportDefaults mirrors readClientReportDefaults(clientId).
func (s *Service) ReadClientReportDefaults(ctx context.Context, clientID string) (ClientReportDefaults, error) {
	if !db.IsUUID(clientID) {
		return ClientReportDefaults{}, errPlain("Client was not found")
	}
	var prefs, retention *string
	var err error
	if org := db.CurrentOrganisationID(ctx); org != "" {
		err = s.d.DB.Q(ctx).QueryRow(ctx, `select report_preferences::text, retention_policy::text from clients
where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, clientID, org).Scan(&prefs, &retention)
	} else {
		err = s.d.DB.Q(ctx).QueryRow(ctx, `select report_preferences::text, retention_policy::text from clients
where id = $1 and deleted_at is null limit 1`, clientID).Scan(&prefs, &retention)
	}
	if db.IsNoRows(err) {
		return ClientReportDefaults{}, errPlain("Client was not found")
	}
	if err != nil {
		return ClientReportDefaults{}, err
	}
	return ClientReportDefaults{ReportPreferences: orderedObject(prefs), RetentionPolicy: orderedObject(retention)}, nil
}

// RetentionUntilFromPolicy mirrors retentionUntilFromPolicy (evidenceDays).
func RetentionUntilFromPolicy(policy map[string]any, from time.Time) *time.Time {
	days, ok := policy["evidenceDays"].(float64)
	if !ok || math.IsNaN(days) || math.IsInf(days, 0) || days <= 0 || days > 36_500 {
		return nil
	}
	t := from.Add(time.Duration(days * float64(24*time.Hour)))
	return &t
}
