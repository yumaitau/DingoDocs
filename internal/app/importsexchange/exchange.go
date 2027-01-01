package importsexchange

// Organisation export and bundle import: exportOrganisation and
// importOrganisationBundle from src/server/services/data-exchange.ts.
// Rows are rendered in Drizzle's JSON shape (rowjson.go) and handled as
// ordered JavaScript values, so JSON.stringify(payload, null, 2) output and
// its checksum are reproduced exactly.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/events"
)

// selectRows runs `select rowJSON from table alias where ...` and parses
// every row into an ordered object.
func (s *service) selectRows(ctx context.Context, table, from, where string, args []any, keys ...string) ([]*scanner.Obj, error) {
	alias := "t"
	if from == "" {
		from = table + " t"
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, "select "+rowJSON(table, alias, keys...)+" from "+from+" where "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*scanner.Obj{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		v, err := scanner.ParseJSON(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, v.(*scanner.Obj))
	}
	return out, rows.Err()
}

var exportRefKeys = []string{"clientId", "engagementId", "findingId", "evidenceId", "reportId", "reportVersionId", "retestAttemptId", "timelineEventId"}

// Export is the exportOrganisation result.
type Export struct {
	JSON     string
	Checksum string
}

// ExportOrganisation mirrors exportOrganisation (call inside RunInOrganisation).
func (s *service) ExportOrganisation(ctx context.Context, actor authz.Actor, mode string) (Export, error) {
	org := actor.OrganisationID
	// Allow at most one in-flight full organisation export per organisation so
	// concurrent requests cannot exhaust memory or database connections.
	var acquired bool
	if err := s.d.DB.Q(ctx).QueryRow(ctx, `select pg_try_advisory_xact_lock(hashtext($1))`, "org-export:"+org).Scan(&acquired); err != nil {
		return Export{}, err
	}
	if !acquired {
		return Export{}, apperr.TooManyRequests(
			"export_in_progress",
			"An organisation export is already running. Wait for it to finish before starting another.",
			15,
		)
	}
	byOrg := "t.organisation_id = $1"
	args := []any{org}
	load := func(table string, keys ...string) ([]*scanner.Obj, error) {
		return s.selectRows(ctx, table, "", byOrg, args, keys...)
	}
	organisation, err := s.selectRows(ctx, "organisations", "", "t.id = $1 and t.deleted_at is null", args)
	if err != nil {
		return Export{}, err
	}
	tables := map[string][]*scanner.Obj{}
	for _, table := range []string{"clients", "engagements", "findings", "assets", "scope_versions", "scope_items", "reports", "tasks", "audit_events", "time_entries", "notes", "finding_templates", "timeline_events", "timeline_event_evidence", "cleanup_items", "cleanup_item_evidence"} {
		if tables[table], err = load(table); err != nil {
			return Export{}, err
		}
	}
	if tables["evidence"], err = s.selectRows(ctx, "evidence", "", byOrg+" and t.deleted_at is null", args,
		"id", "clientId", "engagementId", "originalFilename", "mediaType", "sizeBytes", "sha256", "classification",
		"restrictions", "retentionStatus", "retentionUntil", "version", "immutable", "malwareScanStatus", "createdAt"); err != nil {
		return Export{}, err
	}
	if tables["report_versions"], err = load("report_versions", "id", "reportId", "version", "status", "content", "immutable",
		"renderStatus", "checksum", "createdBy", "approvedBy", "approvedAt", "clientVisible", "clientApprovedBy",
		"clientApprovedAt", "publishedAt", "createdAt"); err != nil {
		return Export{}, err
	}
	members, err := s.members(ctx, org)
	if err != nil {
		return Export{}, err
	}
	if len(organisation) == 0 {
		return Export{}, errExchangeScope()
	}
	migrationTables := []string{"client_contacts", "engagement_contacts", "engagement_members", "comments", "finding_versions",
		"finding_transitions", "evidence_findings", "report_transitions", "report_reviews", "remediation_updates",
		"retest_attempts", "retest_notes", "retest_evidence"}
	if mode == "migration" {
		for _, table := range migrationTables {
			if tables[table], err = load(table); err != nil {
				return Export{}, err
			}
		}
		if tables["runbook_templates"], err = s.selectRows(ctx, "runbook_templates", "", byOrg+" and t.archived_at is null", args); err != nil {
			return Export{}, err
		}
		if tables["runbook_template_steps"], err = s.loadRunbookTemplateSteps(ctx, org); err != nil {
			return Export{}, err
		}
		if tables["risk_matrices"], err = s.selectRows(ctx, "risk_matrices", "", byOrg+" and t.superseded_at is null", args); err != nil {
			return Export{}, err
		}
	}

	// Soft-deleted rows (and children of deleted parents) are not exported,
	// so export -> import cannot resurrect deleted data. Parents first.
	live := map[string]map[string]bool{}
	keep := func(rows []*scanner.Obj) []any {
		out := []any{}
		for _, row := range rows {
			if scanner.Truthy(row.Get("deletedAt")) {
				continue
			}
			ok := true
			for _, key := range exportRefKeys {
				value := row.Get(key)
				ids, tracked := live[key]
				if scanner.Truthy(value) && tracked && !ids[scanner.JSString(value)] {
					ok = false
					break
				}
			}
			if ok {
				out = append(out, row)
			}
		}
		return out
	}
	idsOf := func(rows []any) map[string]bool {
		ids := map[string]bool{}
		for _, row := range rows {
			ids[scanner.JSString(row.(*scanner.Obj).Get("id"))] = true
		}
		return ids
	}
	liveClients := keep(tables["clients"])
	live["clientId"] = idsOf(liveClients)
	liveEngagements := keep(tables["engagements"])
	live["engagementId"] = idsOf(liveEngagements)
	liveFindings := keep(tables["findings"])
	live["findingId"] = idsOf(liveFindings)
	liveEvidence := keep(tables["evidence"])
	live["evidenceId"] = idsOf(liveEvidence)
	liveReports := keep(tables["reports"])
	live["reportId"] = idsOf(liveReports)
	liveReportVersions := keep(tables["report_versions"])
	live["reportVersionId"] = idsOf(liveReportVersions)
	liveRetestAttempts := keep(tables["retest_attempts"])
	live["retestAttemptId"] = idsOf(liveRetestAttempts)

	liveTimeline := keep(tables["timeline_events"])
	live["timelineEventId"] = idsOf(liveTimeline)

	payload := scanner.NewObj()
	payload.Set("format", "dingodocs-organisation")
	payload.Set("version", float64(1))
	payload.Set("mode", mode)
	payload.Set("exportedAt", jsNow())
	payload.Set("organisation", withoutSecrets(organisation[0]))
	payload.Set("clients", liveClients)
	payload.Set("engagements", liveEngagements)
	payload.Set("findings", liveFindings)
	payload.Set("evidence", liveEvidence)
	payload.Set("assets", keep(tables["assets"]))
	payload.Set("scopeVersions", keep(tables["scope_versions"]))
	payload.Set("scopeItems", keep(tables["scope_items"]))
	payload.Set("reports", liveReports)
	payload.Set("reportVersions", liveReportVersions)
	payload.Set("tasks", keep(tables["tasks"]))
	payload.Set("auditEvents", objs(tables["audit_events"]))
	payload.Set("timeEntries", keep(tables["time_entries"]))
	payload.Set("timelineEvents", liveTimeline)
	payload.Set("timelineEventEvidence", keep(tables["timeline_event_evidence"]))
	payload.Set("cleanupItems", keep(tables["cleanup_items"]))
	payload.Set("cleanupItemEvidence", keep(tables["cleanup_item_evidence"]))
	if mode == "migration" {
		notes := []any{}
		for _, row := range keep(tables["notes"]) {
			if scanner.JSString(row.(*scanner.Obj).Get("visibility")) != "private" {
				notes = append(notes, row)
			}
		}
		payload.Set("notes", notes)
		payload.Set("findingTemplates", objs(tables["finding_templates"]))
		payload.Set("runbookTemplates", objs(tables["runbook_templates"]))
		payload.Set("runbookTemplateSteps", objs(tables["runbook_template_steps"]))
		payload.Set("riskMatrices", keep(tables["risk_matrices"]))
		payload.Set("members", members)
		payload.Set("clientContacts", keep(tables["client_contacts"]))
		payload.Set("engagementContacts", keep(tables["engagement_contacts"]))
		payload.Set("engagementMembers", keep(tables["engagement_members"]))
		commentTargets := map[string]map[string]bool{
			"finding":    live["findingId"],
			"report":     live["reportId"],
			"engagement": live["engagementId"],
			"evidence":   live["evidenceId"],
		}
		comments := []any{}
		for _, row := range keep(tables["comments"]) {
			c := row.(*scanner.Obj)
			if scanner.JSString(c.Get("visibility")) == "private" {
				continue
			}
			if targets, ok := commentTargets[scanner.JSString(c.Get("targetType"))]; ok && !targets[scanner.JSString(c.Get("targetId"))] {
				continue
			}
			comments = append(comments, row)
		}
		payload.Set("comments", comments)
		payload.Set("findingVersions", keep(tables["finding_versions"]))
		payload.Set("findingTransitions", keep(tables["finding_transitions"]))
		payload.Set("evidenceFindings", keep(tables["evidence_findings"]))
		payload.Set("reportTransitions", keep(tables["report_transitions"]))
		payload.Set("reportReviews", keep(tables["report_reviews"]))
		payload.Set("remediationUpdates", keep(tables["remediation_updates"]))
		payload.Set("retestAttempts", liveRetestAttempts)
		payload.Set("retestNotes", keep(tables["retest_notes"]))
		payload.Set("retestEvidence", keep(tables["retest_evidence"]))
	}
	out := scanner.StringifyIndent(payload)
	sum := sha256.Sum256([]byte(out))
	checksum := hex.EncodeToString(sum[:])
	err = insertAudit(ctx, s.d, auditRow{
		OrganisationID: org, ActorID: actor.UserID, Action: "organisation." + mode + "_exported",
		TargetType: "organisation", TargetID: org,
		Metadata: orderedJSON("checksum", checksum, "counts", orderedJSON(
			"engagements", len(liveEngagements), "findings", len(liveFindings), "evidence", len(liveEvidence), "timelineEvents", len(liveTimeline))),
	})
	return Export{JSON: out, Checksum: checksum}, err
}

func objs(rows []*scanner.Obj) []any {
	out := make([]any, len(rows))
	for i, r := range rows {
		out[i] = r
	}
	return out
}

func (s *service) members(ctx context.Context, organisationID string) ([]any, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select json_build_object('userId', m.user_id, 'role', m.role, 'name', u.name,
  'email', u.email, 'joinedAt', `+jsTimeSQL("m.joined_at")+`)::text
from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
order by u.name asc, m.user_id asc`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		v, err := scanner.ParseJSON(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// withoutSecrets mirrors withoutSecrets(): drop the SSO client secret and
// SCIM domain DNS verification tokens from exported organisation policy.
func withoutSecrets(row *scanner.Obj) *scanner.Obj {
	policy, ok := row.Get("securityPolicy").(*scanner.Obj)
	if !ok {
		return row
	}
	nextPolicy := policy.Without("")
	changed := false
	if sso, ok := policy.Get("sso").(*scanner.Obj); ok && scanner.Truthy(sso) {
		nextPolicy.Set("sso", sso.Without("clientSecretEncrypted"))
		changed = true
	}
	if domains, ok := policy.Get("scimDomains").([]any); ok && len(domains) > 0 {
		clean := make([]any, 0, len(domains))
		for _, item := range domains {
			if dom, ok := item.(*scanner.Obj); ok {
				clean = append(clean, dom.Without("token"))
				changed = true
			} else {
				clean = append(clean, item)
			}
		}
		nextPolicy.Set("scimDomains", clean)
	}
	if !changed {
		return row
	}
	out := row.Without("")
	out.Set("securityPolicy", nextPolicy)
	return out
}

// ---- organisation bundle import -------------------------------------------

// ImportCounts mirrors the importOrganisationBundle counts (key order kept).
type ImportCounts struct {
	Clients         int `json:"clients"`
	Engagements     int `json:"engagements"`
	Assets          int `json:"assets,omitempty"`
	ScopeVersions   int `json:"scopeVersions,omitempty"`
	ScopeItems      int `json:"scopeItems,omitempty"`
	CleanupItems    int `json:"cleanupItems,omitempty"`
	Findings        int `json:"findings"`
	FindingsSkipped int `json:"findingsSkipped"`
	Templates       int `json:"templates"`
	Runbooks        int `json:"runbooks"`
	RiskMatrices    int `json:"riskMatrices"`
	EvidenceSkipped int `json:"evidenceSkipped"`
	ReportsSkipped  int `json:"reportsSkipped,omitempty"`
	TimelineEvents  int `json:"timelineEvents,omitempty"`
	MembersSkipped  int `json:"membersSkipped,omitempty"`
}

// ImportOptions configures organisation bundle import behaviour.
type ImportOptions struct {
	// AllowDifferentOrganisation permits importing a bundle exported from
	// another organisation (such as a firm handover or fresh installation)
	// into the active organisation. All imported rows receive fresh IDs in the
	// target organisation and findings still start as unpublished drafts.
	AllowDifferentOrganisation bool
}

var bundleUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func asUUID(v any) string {
	if s, ok := v.(string); ok && bundleUUID.MatchString(s) {
		return s
	}
	return ""
}

// typeError mirrors a JavaScript TypeError from the TS bundle code.
func typeError(msg string) error { return apperr.Domain(msg) }

// field reads row.key where a nullish row throws.
func field(row any, key string) (any, error) {
	if scanner.Nullish(row) {
		return nil, typeError(fmt.Sprintf("Cannot read properties of %s (reading '%s')", scanner.JSString(row), key))
	}
	return scanner.Get(row, key), nil
}

// jsIterate mirrors `for (const row of value ?? [])`.
func jsIterate(v any, name string) ([]any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case []any:
		return x, nil
	case string:
		out := []any{}
		for _, r := range x {
			out = append(out, string(r))
		}
		return out, nil
	}
	if v == scanner.Undefined {
		return nil, nil
	}
	return nil, typeError(name + " is not iterable")
}

// nullableText mirrors `(row.x as string | null | undefined) ?? null`.
func nullableText(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return x
	case *scanner.Obj, []any:
		return scanner.Stringify(x)
	}
	if scanner.Nullish(v) {
		return nil
	}
	return scanner.JSString(v)
}

// textOr mirrors String(row.x ?? fallback).
func textOr(v any, fallback string) string {
	if scanner.Nullish(v) {
		return fallback
	}
	return scanner.JSString(v)
}

// jsonOr mirrors `(row.x as Record) ?? fallback` stored as jsonb.
func jsonOr(v any, fallback string) string {
	if scanner.Nullish(v) {
		return fallback
	}
	return scanner.Stringify(v)
}

// stringArray mirrors `Array.isArray(row.x) ? (row.x as string[]) : []`.
func stringArray(v any) []*string {
	arr, ok := v.([]any)
	out := []*string{}
	if !ok {
		return out
	}
	for _, e := range arr {
		if scanner.Nullish(e) {
			out = append(out, nil)
			continue
		}
		s := scanner.JSString(e)
		out = append(out, &s)
	}
	return out
}

// jsonArrayOr mirrors `Array.isArray(row.x) ? row.x : []` stored as jsonb.
func jsonArrayOr(v any) string {
	if arr, ok := v.([]any); ok {
		return scanner.Stringify(arr)
	}
	return "[]"
}

// nullableCVSS accepts a JSON number or numeric string in [0, 10] and formats
// it for findings.cvss_score (numeric(3, 1)). Missing or out-of-range values
// become nil rather than overflowing Postgres numeric(3, 1).
func nullableCVSS(v any) *string {
	if scanner.Nullish(v) {
		return nil
	}
	if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
		return nil
	}
	n := scanner.ToNumber(v)
	if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 10 {
		return nil
	}
	formatted := toFixed1(n)
	return &formatted
}

// errBundleDatabase stands for the Postgres error the TS code hit when a
// value reached an integer or timestamptz column: postgres-js sent
// String(number) / toISOString() and Postgres rejected it (22P02, 22003,
// 22007, 22008, 22009). userFacingError collapses database errors to the
// fallback, so only the class matters, not the SQLSTATE detail.
type errBundleDatabase struct{ sqlState, detail string }

func (e *errBundleDatabase) Error() string    { return e.detail }
func (e *errBundleDatabase) SQLState() string { return e.sqlState }

// numberOr mirrors Number(row.x ?? fallback) bound to an integer column.
func numberOr(v any, fallback float64) (any, error) {
	n := fallback
	if !scanner.Nullish(v) {
		n = scanner.ToNumber(v)
	}
	if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || strings.ContainsAny(scanner.FormatNumber(n), "e") {
		return nil, &errBundleDatabase{"22P02", fmt.Sprintf("invalid input syntax for type integer: %q", scanner.FormatNumber(n))}
	}
	if n < math.MinInt32 || n > math.MaxInt32 {
		return nil, &errBundleDatabase{"22003", fmt.Sprintf("value %q is out of range for type integer", scanner.FormatNumber(n))}
	}
	return int64(n), nil
}

// dateOrNil mirrors `row.x ? new Date(String(row.x)) : null` bound to a
// timestamptz column: V8 date parsing (zone-less date-times in the server's
// local time zone), RangeError "Invalid time value" from toISOString for
// an Invalid Date, and Postgres rejecting years outside 1..9999.
func dateOrNil(v any) (*time.Time, error) {
	if !scanner.Truthy(v) {
		return nil, nil
	}
	ms, ok := jsDateParse(scanner.JSString(v), time.Local)
	if !ok {
		return nil, typeError("Invalid time value")
	}
	t := time.UnixMilli(ms).UTC()
	if t.Year() < 1 || t.Year() > 9999 {
		return nil, &errBundleDatabase{"22008", "date/time field value out of range"}
	}
	return &t, nil
}

func isoDateOrNil(v any) (any, error) {
	if !scanner.Truthy(v) {
		return nil, nil
	}
	raw := strings.TrimSpace(scanner.JSString(v))
	if raw == "" {
		return nil, nil
	}
	if len(raw) >= 10 && (len(raw) == 10 || raw[10] == 'T' || raw[10] == ' ') {
		if t, err := time.Parse("2006-01-02", raw[:10]); err == nil && t.Year() >= 1 && t.Year() <= 9999 {
			return raw[:10], nil
		}
	}
	t, err := dateOrNil(v)
	if err != nil || t == nil {
		return nil, err
	}
	return t.Format("2006-01-02"), nil
}

func (s *service) loadRunbookTemplateSteps(ctx context.Context, organisationID string) ([]*scanner.Obj, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select st.id::text, st.organisation_id::text, st.template_id::text,
  st.position, st.title, st.objective, st.procedure, st.expected_evidence, st.required
from runbook_template_steps st
join runbook_templates rt on rt.id = st.template_id and rt.organisation_id = st.organisation_id
where st.organisation_id = $1 and rt.archived_at is null
order by st.template_id, st.position`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*scanner.Obj{}
	for rows.Next() {
		var id, orgID, templateID, title, procedure string
		var position int
		var objective, expectedEvidence *string
		var required bool
		if err := rows.Scan(&id, &orgID, &templateID, &position, &title, &objective, &procedure, &expectedEvidence, &required); err != nil {
			return nil, err
		}
		o := scanner.NewObj()
		o.Set("id", id)
		o.Set("organisationId", orgID)
		o.Set("templateId", templateID)
		o.Set("position", float64(position))
		o.Set("title", title)
		if objective != nil {
			o.Set("objective", *objective)
		} else {
			o.Set("objective", nil)
		}
		o.Set("procedure", procedure)
		if expectedEvidence != nil {
			o.Set("expectedEvidence", *expectedEvidence)
		} else {
			o.Set("expectedEvidence", nil)
		}
		o.Set("required", required)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *service) resolveImportID(ctx context.Context, organisationID, table, candidate string, crossOrg bool) (string, error) {
	if crossOrg || candidate == "" {
		return newUUID(), nil
	}
	var exists bool
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select exists (select 1 from `+table+` where id = $1 and organisation_id = $2)`, candidate, organisationID).Scan(&exists)
	if err != nil {
		return "", err
	}
	if exists {
		return candidate, nil
	}
	return newUUID(), nil
}

// resolveVersionedSeriesKey chooses one destination key/name for an entire
// versioned history (e.g. finding_templates.stable_key, runbook_templates.name,
// risk_matrices.name) so multi-version histories are never split across two
// keys or grafted onto an existing destination history on collision.
func (s *service) resolveVersionedSeriesKey(ctx context.Context, organisationID, table, column, baseKey string, suffixFmt func(base, idPrefix string) string, crossOrg bool, rows []struct {
	targetID string
	version  any
}, used map[string]bool) (string, error) {
	q := s.d.DB.Q(ctx)
	collides := used[baseKey]
	if !collides {
		if crossOrg {
			if err := q.QueryRow(ctx, `select exists (select 1 from `+table+` where organisation_id = $1 and `+column+` = $2)`,
				organisationID, baseKey).Scan(&collides); err != nil {
				return "", err
			}
		} else {
			for _, r := range rows {
				var taken bool
				if err := q.QueryRow(ctx, `select exists (select 1 from `+table+` where organisation_id = $1 and `+column+` = $2 and version = $3 and id <> $4)`,
					organisationID, baseKey, r.version, r.targetID).Scan(&taken); err != nil {
					return "", err
				}
				if taken {
					collides = true
					break
				}
			}
		}
	}
	if !collides {
		used[baseKey] = true
		return baseKey, nil
	}
	for {
		candidate := suffixFmt(baseKey, newUUID()[:6])
		if used[candidate] {
			continue
		}
		var taken bool
		if err := q.QueryRow(ctx, `select exists (select 1 from `+table+` where organisation_id = $1 and `+column+` = $2)`,
			organisationID, candidate).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			used[candidate] = true
			return candidate, nil
		}
	}
}

var bundleEditableStatuses = map[string]bool{"draft": true, "in_progress": true, "changes_requested": true}

// ImportOrganisationBundle mirrors importOrganisationBundle. raw is the
// uploaded JSON text. The writes run in one tenant transaction.
func (s *service) ImportOrganisationBundle(ctx context.Context, actor authz.Actor, raw string) (ImportCounts, error) {
	return s.ImportOrganisationBundleWithOptions(ctx, actor, raw, ImportOptions{})
}

// ImportOrganisationBundleWithOptions imports an organisation export bundle
// into actor.OrganisationID. Unless opts.AllowDifferentOrganisation is set,
// the bundle's organisation.id must match actor.OrganisationID.
func (s *service) ImportOrganisationBundleWithOptions(ctx context.Context, actor authz.Actor, raw string, opts ImportOptions) (ImportCounts, error) {
	var counts ImportCounts
	parsed, err := scanner.ParseJSON(raw)
	if err != nil {
		return counts, apperr.Domain(err.Error()) // SyntaxError message (V8 wording)
	}
	bundle := parsed
	checksum, err := field(bundle, "checksum")
	if err != nil {
		return counts, err
	}
	if scanner.Truthy(checksum) {
		rest := scanner.NewObj()
		if o, ok := bundle.(*scanner.Obj); ok {
			rest = o.Without("checksum")
		}
		sum := sha256.Sum256([]byte(scanner.Stringify(rest)))
		expected, ok := checksum.(string)
		if !ok || hex.EncodeToString(sum[:]) != expected {
			return counts, apperr.Domain("Organisation bundle checksum mismatch")
		}
	}
	orgID := scanner.Get(scanner.Get(bundle, "organisation"), "id")
	sourceOrgID, ok := orgID.(string)
	if !ok || sourceOrgID == "" || (!opts.AllowDifferentOrganisation && sourceOrgID != actor.OrganisationID) {
		return counts, apperr.Domain("Organisation bundle organisation id does not match the active organisation")
	}
	crossOrg := sourceOrgID != actor.OrganisationID
	if arr, ok := scanner.Get(bundle, "evidence").([]any); ok {
		counts.EvidenceSkipped = len(arr)
	}
	if arr, ok := scanner.Get(bundle, "reports").([]any); ok {
		counts.ReportsSkipped = len(arr)
	}
	if arr, ok := scanner.Get(bundle, "members").([]any); ok {
		counts.MembersSkipped = len(arr)
	}
	org := actor.OrganisationID
	err = s.d.DB.WithTenant(ctx, org, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		clientIDMap := map[string]string{}
		engagementIDMap := map[string]string{}
		scopeVersionIDMap := map[string]string{}
		scopeVersionEngagement := map[string]string{}
		writableEngagements := map[string]bool{}

		clients, err := jsIterate(scanner.Get(bundle, "clients"), "bundle.clients")
		if err != nil {
			return err
		}
		for _, row := range clients {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			targetID, err := s.resolveImportID(ctx, org, "clients", sourceID, crossOrg)
			if err != nil {
				return err
			}
			clientIDMap[sourceID] = targetID
			g := func(k string) any { return scanner.Get(row, k) }
			clientName := textOr(g("name"), "Imported client")
			var clientNameTaken bool
			if err := q.QueryRow(ctx, `select exists (select 1 from clients where organisation_id = $1 and name = $2 and id <> $3)`,
				org, clientName, targetID).Scan(&clientNameTaken); err != nil {
				return err
			}
			if clientNameTaken {
				clientName = clientName + " (" + targetID[:6] + ")"
			}
			if _, err := q.Exec(ctx, `insert into clients (id, organisation_id, name, legal_name, trading_name, industry, address, notes,
  security_classification, branding, report_preferences, retention_policy, updated_at, deleted_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, $12::jsonb, now(), null)
on conflict (id) do update set name = excluded.name, legal_name = excluded.legal_name, trading_name = excluded.trading_name,
  industry = excluded.industry, address = excluded.address, notes = excluded.notes,
  security_classification = excluded.security_classification, branding = excluded.branding,
  report_preferences = excluded.report_preferences, retention_policy = excluded.retention_policy,
  updated_at = excluded.updated_at, deleted_at = null
where clients.organisation_id = excluded.organisation_id`,
				targetID, org, clientName, nullableText(g("legalName")), nullableText(g("tradingName")),
				nullableText(g("industry")), nullableText(g("address")), nullableText(g("notes")),
				textOr(g("securityClassification"), "Confidential"), jsonOr(g("branding"), "{}"),
				jsonOr(g("reportPreferences"), "{}"), jsonOr(g("retentionPolicy"), "{}")); err != nil {
				return err
			}
			counts.Clients++
		}

		engagementRows, err := jsIterate(scanner.Get(bundle, "engagements"), "bundle.engagements")
		if err != nil {
			return err
		}
		for _, row := range engagementRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			clientID := clientIDMap[asUUID(scanner.Get(row, "clientId"))]
			if clientID == "" {
				continue
			}
			targetID, err := s.resolveImportID(ctx, org, "engagements", sourceID, crossOrg)
			if err != nil {
				return err
			}
			engagementIDMap[sourceID] = targetID
			g := func(k string) any { return scanner.Get(row, k) }
			progress, err := numberOr(g("progress"), 0)
			if err != nil {
				return err
			}
			startDate, err := isoDateOrNil(g("startDate"))
			if err != nil {
				return err
			}
			endDate, err := isoDateOrNil(g("endDate"))
			if err != nil {
				return err
			}
			reportingDeadline, err := isoDateOrNil(g("reportingDeadline"))
			if err != nil {
				return err
			}
			retainUntil, err := dateOrNil(g("retainUntil"))
			if err != nil {
				return err
			}
			reference := textOr(g("reference"), "IMP-"+targetID[:8])
			// Avoid colliding with an existing engagement reference when
			// inserting a new engagement (e.g. cross-organisation handover).
			var refTaken bool
			if err := q.QueryRow(ctx, `select exists (select 1 from engagements where organisation_id = $1 and reference = $2 and id <> $3)`, org, reference, targetID).Scan(&refTaken); err != nil {
				return err
			}
			if refTaken {
				reference = reference + "-" + targetID[:6]
			}
			tag, err := q.Exec(ctx, `insert into engagements (id, organisation_id, client_id, name, reference, type, status, start_date, end_date, reporting_deadline, objectives,
  assumptions, constraints, dependencies, security_classification, health, progress, tags, retain_until, updated_at, deleted_at)
values ($1, $2, $3, $4, $5, $6, $7::engagement_status, $8::date, $9::date, $10::date, $11, $12, $13, $14, $15, $16, $17, $18, $19, now(), null)
on conflict (id) do update set client_id = excluded.client_id, name = excluded.name, reference = excluded.reference,
  type = excluded.type, status = excluded.status, start_date = excluded.start_date, end_date = excluded.end_date,
  reporting_deadline = excluded.reporting_deadline, objectives = excluded.objectives, assumptions = excluded.assumptions,
  constraints = excluded.constraints, dependencies = excluded.dependencies,
  security_classification = excluded.security_classification, health = excluded.health, progress = excluded.progress,
  tags = excluded.tags, retain_until = excluded.retain_until, updated_at = excluded.updated_at, deleted_at = null
where engagements.organisation_id = excluded.organisation_id
  and engagements.archived_at is null
  and engagements.status not in ('archived', 'cancelled')`,
				targetID, org, clientID, textOr(g("name"), "Imported engagement"), reference,
				textOr(g("type"), "assessment"), textOr(g("status"), "proposed"), startDate, endDate, reportingDeadline,
				nullableText(g("objectives")),
				nullableText(g("assumptions")), nullableText(g("constraints")), nullableText(g("dependencies")),
				textOr(g("securityClassification"), "Confidential"), textOr(g("health"), "on_track"), progress,
				stringArray(g("tags")), retainUntil)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				writableEngagements[targetID] = true
				counts.Engagements++
			}
		}

		assetRows, err := jsIterate(scanner.Get(bundle, "assets"), "bundle.assets")
		if err != nil {
			return err
		}
		for _, row := range assetRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			engagementID := engagementIDMap[asUUID(scanner.Get(row, "engagementId"))]
			if engagementID == "" || !writableEngagements[engagementID] {
				continue
			}
			g := func(k string) any { return scanner.Get(row, k) }
			identifier := textOr(g("identifier"), "asset-"+sourceID[:8])
			var targetID string
			err = q.QueryRow(ctx, `select id::text from assets where organisation_id = $1 and engagement_id = $2 and identifier = $3 limit 1`, org, engagementID, identifier).Scan(&targetID)
			if isNoRows(err) {
				targetID, err = s.resolveImportID(ctx, org, "assets", sourceID, crossOrg)
			}
			if err != nil {
				return err
			}
			tag, err := q.Exec(ctx, `insert into assets (id, organisation_id, engagement_id, name, type, identifier, environment, owner, criticality, notes, source_provenance, updated_at, deleted_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, now(), null)
on conflict (id) do update set name = excluded.name, type = excluded.type, identifier = excluded.identifier,
  environment = excluded.environment, owner = excluded.owner, criticality = excluded.criticality,
  notes = excluded.notes, source_provenance = excluded.source_provenance, updated_at = excluded.updated_at, deleted_at = null
where assets.organisation_id = excluded.organisation_id and assets.engagement_id = excluded.engagement_id`,
				targetID, org, engagementID, textOr(g("name"), identifier), textOr(g("type"), "application"), identifier,
				nullableText(g("environment")), nullableText(g("owner")), nullableText(g("criticality")),
				nullableText(g("notes")), jsonOr(g("sourceProvenance"), "{}"))
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				counts.Assets++
			}
		}

		scopeVersionRows, err := jsIterate(scanner.Get(bundle, "scopeVersions"), "bundle.scopeVersions")
		if err != nil {
			return err
		}
		writableScopeVersions := map[string]bool{}
		for _, row := range scopeVersionRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			engagementID := engagementIDMap[asUUID(scanner.Get(row, "engagementId"))]
			if engagementID == "" || !writableEngagements[engagementID] {
				continue
			}
			g := func(k string) any { return scanner.Get(row, k) }
			versionAny, err := numberOr(g("version"), 1)
			if err != nil {
				return err
			}
			version := versionAny.(int64)
			if version < 1 {
				version = 1
			}
			var existingID, existingStatus string
			err = q.QueryRow(ctx, `select id::text, status from scope_versions where organisation_id = $1 and engagement_id = $2 and version = $3 limit 1`,
				org, engagementID, version).Scan(&existingID, &existingStatus)
			if err == nil {
				// Never mutate an already-approved or superseded scope version
				// during a re-import; keep its items immutable.
				if existingStatus != "draft" {
					scopeVersionIDMap[sourceID] = existingID
					scopeVersionEngagement[existingID] = engagementID
					continue
				}
				if _, err := q.Exec(ctx, `update scope_versions set change_summary = $1 where id = $2 and organisation_id = $3 and status = 'draft'`,
					nullableText(g("changeSummary")), existingID, org); err != nil {
					return err
				}
				scopeVersionIDMap[sourceID] = existingID
				scopeVersionEngagement[existingID] = engagementID
				writableScopeVersions[existingID] = true
				counts.ScopeVersions++
				continue
			}
			if !isNoRows(err) {
				return err
			}
			targetID, err := s.resolveImportID(ctx, org, "scope_versions", sourceID, crossOrg)
			if err != nil {
				return err
			}
			// Guard against an existing scope_version row in the same org with
			// a different version number holding the same UUID.
			var idInUse bool
			if err := q.QueryRow(ctx, `select exists (select 1 from scope_versions where id = $1)`, targetID).Scan(&idInUse); err != nil {
				return err
			}
			if idInUse {
				targetID = newUUID()
			}
			// Imports never carry scope approval state: every imported scope
			// version starts as a draft and requires normal two-person approval
			// (preventing SoD bypass via a crafted or handover bundle).
			if _, err := q.Exec(ctx, `insert into scope_versions (id, organisation_id, engagement_id, version, status, change_summary, approved_at, created_by)
values ($1, $2, $3, $4, 'draft', $5, null, $6)`,
				targetID, org, engagementID, version, nullableText(g("changeSummary")), actor.UserID); err != nil {
				return err
			}
			scopeVersionIDMap[sourceID] = targetID
			scopeVersionEngagement[targetID] = engagementID
			writableScopeVersions[targetID] = true
			counts.ScopeVersions++
		}

		scopeItemRows, err := jsIterate(scanner.Get(bundle, "scopeItems"), "bundle.scopeItems")
		if err != nil {
			return err
		}
		for _, row := range scopeItemRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			engagementID := engagementIDMap[asUUID(scanner.Get(row, "engagementId"))]
			scopeVersionID := scopeVersionIDMap[asUUID(scanner.Get(row, "scopeVersionId"))]
			if engagementID == "" || scopeVersionID == "" || !writableEngagements[engagementID] || !writableScopeVersions[scopeVersionID] || scopeVersionEngagement[scopeVersionID] != engagementID {
				continue
			}
			targetID, err := s.resolveImportID(ctx, org, "scope_items", sourceID, crossOrg)
			if err != nil {
				return err
			}
			g := func(k string) any { return scanner.Get(row, k) }
			scopeStatus := textOr(g("scopeStatus"), "in_scope")
			if scopeStatus != "in_scope" && scopeStatus != "excluded" {
				scopeStatus = "in_scope"
			}
			tag, err := q.Exec(ctx, `insert into scope_items (id, organisation_id, engagement_id, scope_version_id, name, type, value,
  environment, owner, business_criticality, technical_criticality, scope_status, exclusion_reason, testing_restrictions,
  approved_methods, tags, notes, updated_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, now())
on conflict (id) do update set scope_version_id = excluded.scope_version_id, name = excluded.name, type = excluded.type,
  value = excluded.value, environment = excluded.environment, owner = excluded.owner,
  business_criticality = excluded.business_criticality, technical_criticality = excluded.technical_criticality,
  scope_status = excluded.scope_status, exclusion_reason = excluded.exclusion_reason,
  testing_restrictions = excluded.testing_restrictions, approved_methods = excluded.approved_methods,
  tags = excluded.tags, notes = excluded.notes, updated_at = excluded.updated_at
where scope_items.organisation_id = excluded.organisation_id and scope_items.engagement_id = excluded.engagement_id and scope_items.scope_version_id = excluded.scope_version_id`,
				targetID, org, engagementID, scopeVersionID, textOr(g("name"), "Imported target"),
				textOr(g("type"), "application"), textOr(g("value"), ""),
				nullableText(g("environment")), nullableText(g("owner")),
				nullableText(g("businessCriticality")), nullableText(g("technicalCriticality")),
				scopeStatus, nullableText(g("exclusionReason")), nullableText(g("testingRestrictions")),
				stringArray(g("approvedMethods")), stringArray(g("tags")), nullableText(g("notes")))
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				counts.ScopeItems++
			}
		}
		timelineIDMap, err := s.importBundleTimeline(ctx, actor, bundle, engagementIDMap, writableEngagements, crossOrg, &counts)
		if err != nil {
			return err
		}
		if err := s.importBundleCleanup(ctx, actor, bundle, engagementIDMap, writableEngagements, timelineIDMap, crossOrg, &counts); err != nil {
			return err
		}

		var templateRows []any
		for _, key := range []string{"findingTemplates", "templates"} {
			list, err := jsIterate(scanner.Get(bundle, key), "bundle."+key)
			if err != nil {
				return err
			}
			templateRows = append(templateRows, list...)
		}
		type preparedSeriesItem struct {
			row      any
			sourceID string
			targetID string
			version  any
			baseKey  string
		}
		preparedTemplates := make([]preparedSeriesItem, 0, len(templateRows))
		templateSeries := map[string][]struct {
			targetID string
			version  any
		}{}
		for _, row := range templateRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			targetID, err := s.resolveImportID(ctx, org, "finding_templates", sourceID, crossOrg)
			if err != nil {
				return err
			}
			g := func(k string) any { return scanner.Get(row, k) }
			version, err := numberOr(g("version"), 1)
			if err != nil {
				return err
			}
			baseKey := textOr(g("stableKey"), "import-"+targetID)
			preparedTemplates = append(preparedTemplates, preparedSeriesItem{row: row, targetID: targetID, version: version, baseKey: baseKey})
			templateSeries[baseKey] = append(templateSeries[baseKey], struct {
				targetID string
				version  any
			}{targetID: targetID, version: version})
		}
		templateKeyMap := map[string]string{}
		usedTemplateKeys := map[string]bool{}
		for _, item := range preparedTemplates {
			stableKey, ok := templateKeyMap[item.baseKey]
			if !ok {
				var err error
				stableKey, err = s.resolveVersionedSeriesKey(ctx, org, "finding_templates", "stable_key", item.baseKey,
					func(base, idPrefix string) string { return base + "-" + idPrefix }, crossOrg, templateSeries[item.baseKey], usedTemplateKeys)
				if err != nil {
					return err
				}
				templateKeyMap[item.baseKey] = stableKey
			}
			targetID := item.targetID
			if stableKey != item.baseKey {
				// Disambiguated series get fresh IDs so an existing
				// destination row is neither left on the old key nor split
				// from its own sibling versions.
				targetID = newUUID()
			}
			g := func(k string) any { return scanner.Get(item.row, k) }
			if _, err := q.Exec(ctx, `insert into finding_templates (id, organisation_id, stable_key, version, title, summary,
  executive_description, technical_description, business_impact, technical_impact, likelihood, severity, risk_rationale,
  remediation, verification_steps, "references", tags, assessment_types, mappings)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::severity, $13, $14, $15, $16, $17, $18, $19::jsonb)
on conflict (id) do update set title = excluded.title, summary = excluded.summary,
  executive_description = excluded.executive_description, technical_description = excluded.technical_description,
  business_impact = excluded.business_impact, technical_impact = excluded.technical_impact,
  likelihood = excluded.likelihood, severity = excluded.severity, risk_rationale = excluded.risk_rationale,
  remediation = excluded.remediation, verification_steps = excluded.verification_steps,
  "references" = excluded."references", tags = excluded.tags, assessment_types = excluded.assessment_types,
  mappings = excluded.mappings
where finding_templates.organisation_id = excluded.organisation_id`,
				targetID, org, stableKey, item.version, textOr(g("title"), "Imported template"),
				textOr(g("summary"), ""), nullableText(g("executiveDescription")), textOr(g("technicalDescription"), ""),
				nullableText(g("businessImpact")), nullableText(g("technicalImpact")), nullableText(g("likelihood")),
				textOr(g("severity"), "informational"), nullableText(g("riskRationale")), textOr(g("remediation"), ""),
				nullableText(g("verificationSteps")), stringArray(g("references")), stringArray(g("tags")),
				stringArray(g("assessmentTypes")), jsonArrayOr(g("mappings"))); err != nil {
				return err
			}
			counts.Templates++
		}

		findingRows, err := jsIterate(scanner.Get(bundle, "findings"), "bundle.findings")
		if err != nil {
			return err
		}
		for _, row := range findingRows {
			if err := s.importBundleFinding(ctx, actor, row, engagementIDMap, writableEngagements, crossOrg, &counts); err != nil {
				return err
			}
		}

		var runbookRows []any
		for _, key := range []string{"runbookTemplates", "runbooks"} {
			list, err := jsIterate(scanner.Get(bundle, key), "bundle."+key)
			if err != nil {
				return err
			}
			runbookRows = append(runbookRows, list...)
		}
		preparedRunbooks := make([]preparedSeriesItem, 0, len(runbookRows))
		runbookSeries := map[string][]struct {
			targetID string
			version  any
		}{}
		for _, row := range runbookRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			targetID, err := s.resolveImportID(ctx, org, "runbook_templates", sourceID, crossOrg)
			if err != nil {
				return err
			}
			g := func(k string) any { return scanner.Get(row, k) }
			version, err := numberOr(g("version"), 1)
			if err != nil {
				return err
			}
			baseName := textOr(g("name"), "Imported runbook")
			preparedRunbooks = append(preparedRunbooks, preparedSeriesItem{row: row, sourceID: sourceID, targetID: targetID, version: version, baseKey: baseName})
			runbookSeries[baseName] = append(runbookSeries[baseName], struct {
				targetID string
				version  any
			}{targetID: targetID, version: version})
		}
		runbookIDMap := map[string]string{}
		runbookNameMap := map[string]string{}
		usedRunbookNames := map[string]bool{}
		for _, item := range preparedRunbooks {
			runbookName, ok := runbookNameMap[item.baseKey]
			if !ok {
				var err error
				runbookName, err = s.resolveVersionedSeriesKey(ctx, org, "runbook_templates", "name", item.baseKey,
					func(base, idPrefix string) string { return base + " (" + idPrefix + ")" }, crossOrg, runbookSeries[item.baseKey], usedRunbookNames)
				if err != nil {
					return err
				}
				runbookNameMap[item.baseKey] = runbookName
			}
			targetID := item.targetID
			if runbookName != item.baseKey {
				targetID = newUUID()
			}
			runbookIDMap[item.sourceID] = targetID
			g := func(k string) any { return scanner.Get(item.row, k) }
			if _, err := q.Exec(ctx, `insert into runbook_templates (id, organisation_id, name, description, assessment_types, tags,
  version, status, created_by, updated_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
on conflict (id) do update set name = excluded.name, description = excluded.description,
  assessment_types = excluded.assessment_types, tags = excluded.tags, status = excluded.status, updated_at = excluded.updated_at
where runbook_templates.organisation_id = excluded.organisation_id`,
				targetID, org, runbookName, nullableText(g("description")),
				stringArray(g("assessmentTypes")), stringArray(g("tags")), item.version, textOr(g("status"), "draft"), actor.UserID); err != nil {
				return err
			}
			counts.Runbooks++
		}

		runbookStepRows, err := jsIterate(scanner.Get(bundle, "runbookTemplateSteps"), "bundle.runbookTemplateSteps")
		if err != nil {
			return err
		}
		for idx, row := range runbookStepRows {
			templateID := runbookIDMap[asUUID(scanner.Get(row, "templateId"))]
			if templateID == "" {
				continue
			}
			g := func(k string) any { return scanner.Get(row, k) }
			posAny, err := numberOr(g("position"), float64(idx+1))
			if err != nil {
				return err
			}
			pos := posAny.(int64)
			if pos < 1 {
				continue
			}
			required := true
			if v := g("required"); v != nil && v != scanner.Undefined {
				required = scanner.Truthy(v)
			}
			if _, err := q.Exec(ctx, `insert into runbook_template_steps (id, organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
on conflict (template_id, position) do update set title = excluded.title, objective = excluded.objective,
  procedure = excluded.procedure, expected_evidence = excluded.expected_evidence, required = excluded.required
where runbook_template_steps.organisation_id = excluded.organisation_id`,
				newUUID(), org, templateID, pos, textOr(g("title"), "Imported step"), nullableText(g("objective")),
				textOr(g("procedure"), ""), nullableText(g("expectedEvidence")), required); err != nil {
				return err
			}
		}

		matrixRows, err := jsIterate(scanner.Get(bundle, "riskMatrices"), "bundle.riskMatrices")
		if err != nil {
			return err
		}
		preparedMatrices := make([]preparedSeriesItem, 0, len(matrixRows))
		matrixSeries := map[string][]struct {
			targetID string
			version  any
		}{}
		for _, row := range matrixRows {
			id, err := field(row, "id")
			if err != nil {
				return err
			}
			sourceID := asUUID(id)
			if sourceID == "" {
				sourceID = newUUID()
			}
			targetID, err := s.resolveImportID(ctx, org, "risk_matrices", sourceID, crossOrg)
			if err != nil {
				return err
			}
			g := func(k string) any { return scanner.Get(row, k) }
			version, err := numberOr(g("version"), 1)
			if err != nil {
				return err
			}
			baseName := textOr(g("name"), "Imported matrix")
			preparedMatrices = append(preparedMatrices, preparedSeriesItem{row: row, targetID: targetID, version: version, baseKey: baseName})
			matrixSeries[baseName] = append(matrixSeries[baseName], struct {
				targetID string
				version  any
			}{targetID: targetID, version: version})
		}
		matrixNameMap := map[string]string{}
		usedMatrixNames := map[string]bool{}
		for _, item := range preparedMatrices {
			matrixName, ok := matrixNameMap[item.baseKey]
			if !ok {
				var err error
				matrixName, err = s.resolveVersionedSeriesKey(ctx, org, "risk_matrices", "name", item.baseKey,
					func(base, idPrefix string) string { return base + " (" + idPrefix + ")" }, crossOrg, matrixSeries[item.baseKey], usedMatrixNames)
				if err != nil {
					return err
				}
				matrixNameMap[item.baseKey] = matrixName
			}
			targetID := item.targetID
			if matrixName != item.baseKey {
				targetID = newUUID()
			}
			g := func(k string) any { return scanner.Get(item.row, k) }
			var clientID any
			if source := asUUID(g("clientId")); source != "" {
				if mapped, ok := clientIDMap[source]; ok {
					clientID = mapped
				}
			}
			isDefault := scanner.Truthy(g("isDefault"))
			if crossOrg || matrixName != item.baseKey {
				// Never let a handover bundle or a disambiguated collision copy
				// hijack or duplicate the organisation's default risk matrix.
				isDefault = false
			}
			if _, err := q.Exec(ctx, `insert into risk_matrices (id, organisation_id, client_id, name, definition, is_default, version, created_by)
values ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)
on conflict (id) do update set name = excluded.name, definition = excluded.definition,
  is_default = excluded.is_default, version = excluded.version
where risk_matrices.organisation_id = excluded.organisation_id`,
				targetID, org, clientID, matrixName,
				jsonOr(g("definition"), `{"likelihood":[],"impact":[],"ratings":[]}`), isDefault, item.version, actor.UserID); err != nil {
				return err
			}
			counts.RiskMatrices++
		}
		countsJSON, _ := json.Marshal(counts)
		var countsMap map[string]any
		_ = json.Unmarshal(countsJSON, &countsMap)
		if crossOrg {
			countsMap["crossOrganisation"] = true
			countsMap["sourceOrganisationId"] = sourceOrgID
		}
		return insertAudit(ctx, s.d, auditRow{
			OrganisationID: org, ActorID: actor.UserID, Action: "organisation.imported",
			TargetType: "organisation", TargetID: org, Metadata: countsMap,
		})
	})
	if err != nil {
		return counts, err
	}
	countsJSON, _ := json.Marshal(counts)
	var countsMap map[string]any
	_ = json.Unmarshal(countsJSON, &countsMap)
	s.d.Events.Emit(ctx, events.Event{
		OrganisationID: org, ActorUserID: actor.UserID, EventType: "import.applied",
		Title:     fmt.Sprintf("Organisation bundle imported (%d findings)", counts.Findings),
		ActionURL: "/imports", Payload: countsMap,
	})
	return counts, nil
}

// importBundleFinding imports one bundle finding as a draft and never
// rewrites reviewed, approved or published work.
func (s *service) importBundleFinding(ctx context.Context, actor authz.Actor, row any, engagementIDMap map[string]string, writableEngagements map[string]bool, crossOrg bool, counts *ImportCounts) error {
	org := actor.OrganisationID
	q := s.d.DB.Q(ctx)
	id, err := field(row, "id")
	if err != nil {
		return err
	}
	sourceID := asUUID(id)
	if sourceID == "" {
		sourceID = newUUID()
	}
	engagementID := engagementIDMap[asUUID(scanner.Get(row, "engagementId"))]
	if engagementID == "" {
		return nil
	}
	if !writableEngagements[engagementID] {
		counts.FindingsSkipped++
		return nil
	}
	targetID, err := s.resolveImportID(ctx, org, "findings", sourceID, crossOrg)
	if err != nil {
		return err
	}
	var existing struct {
		snapshot, status, title, severity, engagementID, engStatus string
		engArchivedAt, engDeletedAt, clientDeletedAt               *time.Time
		version                                                    int
	}
	found := true
	err = q.QueryRow(ctx, `select `+rowJSON("findings", "f")+`, f.status::text, f.title, f.severity::text, f.version,
  f.engagement_id, e.status::text, e.archived_at, e.deleted_at, c.deleted_at
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.id = $1 and f.organisation_id = $2 for update of f`, targetID, org).Scan(
		&existing.snapshot, &existing.status, &existing.title, &existing.severity, &existing.version,
		&existing.engagementID, &existing.engStatus, &existing.engArchivedAt, &existing.engDeletedAt, &existing.clientDeletedAt)
	if isNoRows(err) {
		found = false
	} else if err != nil {
		return err
	}
	if found && (!bundleEditableStatuses[existing.status] ||
		existing.engagementID != engagementID ||
		existing.engArchivedAt != nil ||
		existing.engDeletedAt != nil ||
		existing.clientDeletedAt != nil ||
		existing.engStatus == "archived" ||
		existing.engStatus == "cancelled") {
		counts.FindingsSkipped++
		return nil
	}
	g := func(k string) any { return scanner.Get(row, k) }
	retainUntil, err := dateOrNil(g("retainUntil"))
	if err != nil {
		return err
	}
	identifier := textOr(g("identifier"), "F-"+targetID[:8])
	title := textOr(g("title"), "Imported finding")
	severity := textOr(g("severity"), "informational")
	provenance := jsonOr(g("sourceProvenance"), "{}")
	// Imports never carry workflow state: new findings start as unpublished
	// drafts and existing ones keep their own status.
	status := "draft"
	if found {
		status = existing.status
	}
	if !found {
		if _, err := q.Exec(ctx, `insert into findings (id, organisation_id, engagement_id, identifier, title, status, client_visible,
  published_at, approved_version, severity, risk_rating, likelihood, impact, cvss_vector, cvss_score,
  executive_summary, technical_detail, reproduction_steps, proof_of_concept, business_impact, technical_impact,
  remediation, verification_guidance, "references", mappings, cwe, owasp, attack_techniques, cve, epss_score, kev,
  compliance_tags, client_owner, source_provenance, retain_until, updated_at, deleted_at)
values ($1, $2, $3, $4, $5, 'draft', false, null, null, $6::severity, $7, $8, $9, $10, $11::numeric,
  $12, $13, $14, $15, $16, $17, $18, $19, $20, $21::jsonb, $22, $23, $24, $25, $26, $27,
  $28, $29, $30::jsonb, $31, now(), null)`,
			targetID, org, engagementID, identifier, title, severity,
			nullableText(g("riskRating")), nullableText(g("likelihood")), nullableText(g("impact")),
			nullableText(g("cvssVector")), nullableCVSS(g("cvssScore")),
			nullableText(g("executiveSummary")), nullableText(g("technicalDetail")),
			nullableText(g("reproductionSteps")), nullableText(g("proofOfConcept")),
			nullableText(g("businessImpact")), nullableText(g("technicalImpact")),
			nullableText(g("remediation")), nullableText(g("verificationGuidance")),
			stringArray(g("references")), jsonArrayOr(g("mappings")),
			nullableText(g("cwe")), nullableText(g("owasp")), stringArray(g("attackTechniques")),
			nullableText(g("cve")), nullableText(g("epssScore")), scanner.Truthy(g("kev")),
			stringArray(g("complianceTags")), nullableText(g("clientOwner")), provenance, retainUntil); err != nil {
			return err
		}
	} else {
		// Keep the pre-import content recoverable, as other edits do.
		if _, err := q.Exec(ctx, `insert into finding_versions (organisation_id, finding_id, version, snapshot, changed_by, change_summary)
values ($1, $2, $3, $4::jsonb, $5, 'Before organisation bundle import') on conflict do nothing`,
			org, targetID, existing.version, existing.snapshot, nullable(actor.UserID)); err != nil {
			return err
		}
		tag, err := q.Exec(ctx, `update findings set identifier = $4, title = $5, severity = $6::severity,
  risk_rating = $7, likelihood = $8, impact = $9, cvss_vector = $10, cvss_score = $11::numeric,
  executive_summary = $12, technical_detail = $13, reproduction_steps = $14, proof_of_concept = $15,
  business_impact = $16, technical_impact = $17, remediation = $18, verification_guidance = $19,
  "references" = $20, mappings = $21::jsonb, cwe = $22, owasp = $23, attack_techniques = $24,
  cve = $25, epss_score = $26, kev = $27, compliance_tags = $28, client_owner = $29,
  source_provenance = $30::jsonb, retain_until = $31, version = $32, updated_at = now(), deleted_at = null
where id = $1 and organisation_id = $2 and engagement_id = $3 and status = $33::finding_status and version = $34`,
			targetID, org, engagementID, identifier, title, severity,
			nullableText(g("riskRating")), nullableText(g("likelihood")), nullableText(g("impact")),
			nullableText(g("cvssVector")), nullableCVSS(g("cvssScore")),
			nullableText(g("executiveSummary")), nullableText(g("technicalDetail")),
			nullableText(g("reproductionSteps")), nullableText(g("proofOfConcept")),
			nullableText(g("businessImpact")), nullableText(g("technicalImpact")),
			nullableText(g("remediation")), nullableText(g("verificationGuidance")),
			stringArray(g("references")), jsonArrayOr(g("mappings")),
			nullableText(g("cwe")), nullableText(g("owasp")), stringArray(g("attackTechniques")),
			nullableText(g("cve")), nullableText(g("epssScore")), scanner.Truthy(g("kev")),
			stringArray(g("complianceTags")), nullableText(g("clientOwner")), provenance, retainUntil,
			existing.version+1, existing.status, existing.version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			counts.FindingsSkipped++
			return nil
		}
	}
	a := auditRow{
		OrganisationID: org, ActorID: actor.UserID, Action: "finding.imported", TargetType: "finding", TargetID: targetID,
		Metadata: orderedJSON("source", "organisation_bundle", "engagementId", engagementID, "status", status),
	}
	if found {
		a.Action = "finding.import_updated"
		a.PreviousValues = orderedJSON("title", existing.title, "severity", existing.severity, "version", existing.version)
	}
	if err := insertAudit(ctx, s.d, a); err != nil {
		return err
	}
	counts.Findings++
	return nil
}

// importMessage mirrors the importOrganisationBundleAction success message.
func importMessage(c ImportCounts) string {
	base := fmt.Sprintf("Imported clients=%d engagements=%d findings=%d templates=%d runbooks=%d matrices=%d",
		c.Clients, c.Engagements, c.Findings, c.Templates, c.Runbooks, c.RiskMatrices)
	if c.Assets > 0 || c.ScopeVersions > 0 || c.ScopeItems > 0 {
		base += fmt.Sprintf(" assets=%d scopeVersions=%d scopeItems=%d", c.Assets, c.ScopeVersions, c.ScopeItems)
	}
	if c.TimelineEvents > 0 {
		base += fmt.Sprintf(" logEntries=%d", c.TimelineEvents)
	}
	if c.CleanupItems > 0 {
		base += fmt.Sprintf(" cleanupItems=%d", c.CleanupItems)
	}
	skipped := []string{fmt.Sprintf("evidence binaries skipped=%d", c.EvidenceSkipped)}
	if c.ReportsSkipped > 0 {
		skipped = append(skipped, fmt.Sprintf("reports skipped=%d", c.ReportsSkipped))
	}
	if c.MembersSkipped > 0 {
		skipped = append(skipped, fmt.Sprintf("members skipped=%d", c.MembersSkipped))
	}
	return base + " (" + strings.Join(skipped, ", ") + ")"
}
