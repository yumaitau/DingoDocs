package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Ports src/server/services/analytics.ts and the analytics page data
// (getRiskAnalytics + listViews("analytics") + listSlaPolicies()).

var (
	analyticsPeriods      = []string{"30", "90", "180", "365", "all"}
	analyticsStatusGroups = []string{"open", "remediated", "risk_accepted", "all"}
	severities            = []string{"informational", "low", "medium", "high", "critical"}
	findingStatuses       = []string{"draft", "in_progress", "ready_for_review", "changes_requested", "peer_reviewed", "qa_approved", "published", "remediation_in_progress", "ready_for_retest", "retested", "resolved", "risk_accepted", "closed"}
)

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func isTerminal(status string) bool { return status == "resolved" || status == "closed" }

func openStatuses() []string {
	var out []string
	for _, s := range findingStatuses {
		if s != "resolved" && s != "risk_accepted" && s != "closed" {
			out = append(out, s)
		}
	}
	return out
}

// RiskAnalyticsFilters mirrors RiskAnalyticsFilters (clientId omitted when absent).
type RiskAnalyticsFilters struct {
	Period   string `json:"period"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	ClientID string `json:"clientId,omitempty"`
}

// ParseRiskAnalyticsFilters mirrors parseRiskAnalyticsFilters (first value wins).
func ParseRiskAnalyticsFilters(raw url.Values) RiskAnalyticsFilters {
	first := func(k string) (string, bool) {
		v, ok := raw[k]
		if !ok || len(v) == 0 {
			return "", false
		}
		return v[0], true
	}
	f := RiskAnalyticsFilters{Period: "all", Severity: "all", Status: "open"}
	if v, _ := first("period"); contains(analyticsPeriods, v) {
		f.Period = v
	}
	if v, ok := first("severity"); ok && (v == "all" || v == "high_risk" || contains(severities, v)) {
		f.Severity = v
	}
	if v, _ := first("status"); contains(analyticsStatusGroups, v) {
		f.Status = v
	}
	if v, _ := first("clientId"); db.IsUUID(v) {
		f.ClientID = v
	}
	return f
}

// StartOfUTCMonthsAgo mirrors startOfUtcMonthsAgo.
func StartOfUTCMonthsAgo(now time.Time, months int) time.Time {
	n := now.UTC()
	return time.Date(n.Year(), n.Month()-time.Month(months), 1, 0, 0, 0, 0, time.UTC)
}

type namedCount struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Value int    `json:"value"`
}

type monthCount struct {
	Month string `json:"month"`
	Label string `json:"label"`
	Value int    `json:"value"`
}

type clientOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type analyticsSummary struct {
	Total      int `json:"total"`
	HighRisk   int `json:"highRisk"`
	PastDue    int `json:"pastDue"`
	Remediated int `json:"remediated"`
}

type cweCount struct {
	CWE   string `json:"cwe"`
	Count int    `json:"count"`
}

type analyticsMetrics struct {
	MeanRemediationDays *float64   `json:"meanRemediationDays"`
	RetestPassRate      *float64   `json:"retestPassRate"`
	RetestTotal         int        `json:"retestTotal"`
	SLAOverdue          int        `json:"slaOverdue"`
	TopCWEs             []cweCount `json:"topCwes"`
}

type timeByUser struct {
	UserID      string  `json:"userId"`
	UserName    string  `json:"userName"`
	Hours       float64 `json:"hours"`
	Billable    float64 `json:"billable"`
	NonBillable float64 `json:"nonBillable"`
}

type timeByEngagement struct {
	EngagementID   string  `json:"engagementId"`
	EngagementName string  `json:"engagementName"`
	Hours          float64 `json:"hours"`
	Billable       float64 `json:"billable"`
	NonBillable    float64 `json:"nonBillable"`
}

type clientRisk struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Total    int    `json:"total"`
	HighRisk int    `json:"highRisk"`
	PastDue  int    `json:"pastDue"`
}

type analyticsFinding struct {
	ID             string   `json:"id"`
	Identifier     string   `json:"identifier"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Status         string   `json:"status"`
	DueAt          *db.Time `json:"dueAt"`
	CWE            *string  `json:"cwe"`
	PublishedAt    *db.Time `json:"publishedAt"`
	CreatedAt      db.Time  `json:"createdAt"`
	UpdatedAt      db.Time  `json:"updatedAt"`
	EngagementID   string   `json:"engagementId"`
	EngagementName string   `json:"engagementName"`
	ClientID       string   `json:"clientId"`
	ClientName     string   `json:"clientName"`
}

// RiskAnalytics mirrors the getRiskAnalytics return value.
type RiskAnalytics struct {
	Filters          RiskAnalyticsFilters `json:"filters"`
	ClientOptions    []clientOption       `json:"clientOptions"`
	Summary          analyticsSummary     `json:"summary"`
	SeverityCounts   []namedCount         `json:"severityCounts"`
	StatusCounts     []namedCount         `json:"statusCounts"`
	WorkflowCounts   []namedCount         `json:"workflowCounts"`
	AgeBands         []namedCount         `json:"ageBands"`
	MonthlyCounts    []monthCount         `json:"monthlyCounts"`
	Metrics          analyticsMetrics     `json:"metrics"`
	TimeByUser       []timeByUser         `json:"timeByUser"`
	TimeByEngagement []timeByEngagement   `json:"timeByEngagement"`
	Clients          []clientRisk         `json:"clients"`
	Findings         []analyticsFinding   `json:"findings"`
}

func titleCase(v string) string {
	words := strings.Split(strings.ReplaceAll(v, "_", " "), " ")
	for i, w := range words {
		if w != "" {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func monthLabel(month string) string {
	t, err := time.Parse("2006-01", month)
	if err != nil {
		return month
	}
	return fmt.Sprintf("%s ’%02d", auMonths[t.Month()-1], t.Year()%100)
}

func round(v float64, factor float64) float64 { return math.Round(v*factor) / factor }

func isPastDue(f analyticsFinding, now time.Time) bool {
	return f.DueAt != nil && f.DueAt.Before(now) && !isTerminal(f.Status) && f.Status != "risk_accepted"
}

// GetRiskAnalytics mirrors getRiskAnalytics(actor, filters, now). Call
// inside the actor's tenant scope.
func GetRiskAnalytics(ctx context.Context, q db.Querier, actor authz.Actor, filters RiskAnalyticsFilters, now time.Time) (RiskAnalytics, error) {
	org := actor.OrganisationID
	out := RiskAnalytics{Filters: filters}

	var a db.Args
	op := a.Add(org)
	conditions := []string{
		"f.organisation_id = " + op, "f.deleted_at is null",
		"e.organisation_id = " + op, "e.deleted_at is null",
		"c.organisation_id = " + op, "c.deleted_at is null",
		authz.EngagementVisibility(actor, "f.engagement_id", &a),
	}
	if filters.ClientID != "" {
		conditions = append(conditions, "e.client_id = "+a.Add(filters.ClientID))
	}
	if filters.Severity == "high_risk" {
		conditions = append(conditions, "f.severity in ('high','critical')")
	} else if filters.Severity != "all" {
		conditions = append(conditions, "f.severity = "+a.Add(filters.Severity)+"::severity")
	}
	if filters.Period != "all" {
		var days int
		_, _ = fmt.Sscanf(filters.Period, "%d", &days)
		conditions = append(conditions, "f.created_at >= "+a.Add(now.Add(-time.Duration(days)*24*time.Hour)))
	}
	switch filters.Status {
	case "risk_accepted":
		conditions = append(conditions, "f.status = 'risk_accepted'")
	case "remediated":
		conditions = append(conditions, "f.status in ('resolved','closed')")
	case "open":
		conditions = append(conditions, "f.status::text = any("+a.Add(openStatuses())+")")
	}
	rows, err := q.Query(ctx, `select f.id, f.identifier, f.title, f.severity::text, f.status::text, f.due_at, f.cwe,
  f.published_at, f.created_at, f.updated_at, e.id, e.name, c.id, c.name
from findings f
inner join engagements e on e.id = f.engagement_id and e.organisation_id = `+op+`
inner join clients c on c.id = e.client_id and c.organisation_id = `+op+`
where `+db.And(conditions...)+`
order by f.updated_at desc, f.id desc`, a.Values()...)
	if err != nil {
		return out, err
	}
	var findings []analyticsFinding
	for rows.Next() {
		var f analyticsFinding
		var due, published *time.Time
		if err := rows.Scan(&f.ID, &f.Identifier, &f.Title, &f.Severity, &f.Status, &due, &f.CWE,
			&published, &f.CreatedAt.Time, &f.UpdatedAt.Time, &f.EngagementID, &f.EngagementName, &f.ClientID, &f.ClientName); err != nil {
			rows.Close()
			return out, err
		}
		if due != nil {
			f.DueAt = &db.Time{Time: *due}
		}
		if published != nil {
			f.PublishedAt = &db.Time{Time: *published}
		}
		findings = append(findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}

	// Client options scoped to clients this actor is permitted to see.
	role := authz.Role(actor.Role)
	canListClients := authz.CanSeeAllEngagements(actor) || authz.HasPermission(role, authz.ClientManage) || authz.HasPermission(role, authz.EngagementCreate)
	out.ClientOptions = []clientOption{}
	{
		var ca db.Args
		cOrg := ca.Add(org)
		clientConds := []string{"c.organisation_id = " + cOrg, "c.deleted_at is null"}
		if !canListClients {
			clientConds = append(clientConds, `exists (
select 1 from engagements ce
inner join engagement_members cem
  on cem.engagement_id = ce.id
 and cem.organisation_id = ce.organisation_id
where ce.organisation_id = `+cOrg+`
  and ce.client_id = c.id
  and ce.deleted_at is null
  and cem.user_id = `+ca.Add(actor.UserID)+`
  and cem.deleted_at is null)`)
		}
		rows, err := q.Query(ctx, `select c.id, c.name from clients c where `+db.And(clientConds...)+` order by c.name asc, c.id asc`, ca.Values()...)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var c clientOption
			if err := rows.Scan(&c.ID, &c.Name); err != nil {
				rows.Close()
				return out, err
			}
			out.ClientOptions = append(out.ClientOptions, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	// First resolved/closed transition per published terminal finding in scope.
	resolvedAt := map[string]time.Time{}
	var terminalIDs []string
	for _, f := range findings {
		if f.PublishedAt != nil && isTerminal(f.Status) {
			terminalIDs = append(terminalIDs, f.ID)
		}
	}
	if len(terminalIDs) > 0 {
		rows, err := q.Query(ctx, `select finding_id, min(created_at) from finding_transitions
where organisation_id = $1 and finding_id = any($2::uuid[]) and to_status in ('resolved','closed')
group by finding_id`, org, terminalIDs)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var id string
			var at time.Time
			if err := rows.Scan(&id, &at); err != nil {
				rows.Close()
				return out, err
			}
			resolvedAt[id] = at
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	var retestTotal, retestPassed int
	{
		var ra db.Args
		rOrg := ra.Add(org)
		rWhere := db.And("ra.organisation_id = "+rOrg, "ra.outcome is not null", "f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "f.engagement_id", &ra))
		if err := q.QueryRow(ctx, `select count(*)::int, count(*) filter (where ra.outcome = 'fixed')::int
from retest_attempts ra
inner join findings f on f.id = ra.finding_id and f.organisation_id = ra.organisation_id
inner join engagements e on e.id = f.engagement_id and e.organisation_id = ra.organisation_id
inner join clients c on c.id = e.client_id and c.organisation_id = ra.organisation_id
where `+rWhere, ra.Values()...).Scan(&retestTotal, &retestPassed); err != nil {
			return out, err
		}
	}

	slaBySeverity := map[string]int{}
	{
		rows, err := q.Query(ctx, `select severity, days from sla_policies where organisation_id = $1 and client_id is null order by created_at asc, id asc`, org)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var sev string
			var days int
			if err := rows.Scan(&sev, &days); err != nil {
				rows.Close()
				return out, err
			}
			// Map semantics: a later row with the same key wins.
			slaBySeverity[sev] = days
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	// Time entries.
	userTotals := map[string]*timeByUser{}
	engagementTotals := map[string]*timeByEngagement{}
	var userOrder, engagementOrder []string
	{
		var a db.Args
		op := a.Add(org)
		where := db.And("t.organisation_id = "+op, "e.deleted_at is null", "c.deleted_at is null", authz.EngagementVisibility(actor, "t.engagement_id", &a))
		rows, err := q.Query(ctx, `select t.user_id, u.name, t.engagement_id, e.name, t.hours::float8, t.billable
from time_entries t
inner join users u on u.id = t.user_id
inner join engagements e on e.id = t.engagement_id and e.organisation_id = `+op+`
inner join clients c on c.id = e.client_id and c.organisation_id = `+op+`
where `+where+`
order by t.created_at asc, t.id asc`, a.Values()...)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var userID, userName, engagementID, engagementName string
			var hours float64
			var billable bool
			if err := rows.Scan(&userID, &userName, &engagementID, &engagementName, &hours, &billable); err != nil {
				rows.Close()
				return out, err
			}
			u, ok := userTotals[userID]
			if !ok {
				u = &timeByUser{UserID: userID, UserName: userName}
				userTotals[userID] = u
				userOrder = append(userOrder, userID)
			}
			e, ok := engagementTotals[engagementID]
			if !ok {
				e = &timeByEngagement{EngagementID: engagementID, EngagementName: engagementName}
				engagementTotals[engagementID] = e
				engagementOrder = append(engagementOrder, engagementID)
			}
			u.Hours += hours
			e.Hours += hours
			if billable {
				u.Billable += hours
				e.Billable += hours
			} else {
				u.NonBillable += hours
				e.NonBillable += hours
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	// Monthly created counts (last 6 UTC months).
	monthly := map[string]int{}
	{
		var a db.Args
		op := a.Add(org)
		where := db.And("f.organisation_id = "+op, "f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null",
			"f.created_at >= "+a.Add(StartOfUTCMonthsAgo(now, 5)), authz.EngagementVisibility(actor, "f.engagement_id", &a))
		rows, err := q.Query(ctx, `select to_char(date_trunc('month', f.created_at at time zone 'UTC'), 'YYYY-MM'), count(*)::int
from findings f
inner join engagements e on e.id = f.engagement_id and e.organisation_id = `+op+`
inner join clients c on c.id = e.client_id and c.organisation_id = `+op+`
where `+where+`
group by date_trunc('month', f.created_at at time zone 'UTC') order by date_trunc('month', f.created_at at time zone 'UTC')`, a.Values()...)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var month string
			var n int
			if err := rows.Scan(&month, &n); err != nil {
				rows.Close()
				return out, err
			}
			monthly[month] = n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	// ---- aggregation (pure, same order as TS) ----
	for _, sev := range severities {
		n := 0
		for _, f := range findings {
			if f.Severity == sev {
				n++
			}
		}
		out.SeverityCounts = append(out.SeverityCounts, namedCount{sev, strings.ToUpper(sev[:1]) + sev[1:], n})
	}
	for _, group := range []struct {
		key, label string
		statuses   []string
	}{
		{"authoring", "Authoring", []string{"draft", "in_progress", "changes_requested"}},
		{"review", "Review and QA", []string{"ready_for_review", "peer_reviewed", "qa_approved"}},
		{"remediation", "Remediation", []string{"published", "remediation_in_progress", "ready_for_retest", "retested"}},
		{"risk_accepted", "Risk accepted", []string{"risk_accepted"}},
		{"closed", "Resolved or closed", []string{"resolved", "closed"}},
	} {
		n := 0
		for _, f := range findings {
			if contains(group.statuses, f.Status) {
				n++
			}
		}
		out.WorkflowCounts = append(out.WorkflowCounts, namedCount{group.key, group.label, n})
	}
	out.StatusCounts = []namedCount{}
	for _, status := range findingStatuses {
		n := 0
		for _, f := range findings {
			if f.Status == status {
				n++
			}
		}
		if n > 0 {
			out.StatusCounts = append(out.StatusCounts, namedCount{status, titleCase(status), n})
		}
	}
	for _, band := range []struct {
		key, label string
		min, max   float64
	}{
		{"under_30", "Under 30 days", 0, 30},
		{"30_89", "30–89 days", 30, 90},
		{"90_179", "90–179 days", 90, 180},
		{"180_plus", "180+ days", 180, -1},
	} {
		n := 0
		for _, f := range findings {
			age := float64(now.Sub(f.CreatedAt.Time).Milliseconds()) / 86_400_000
			if age >= band.min && (band.max < 0 || age < band.max) {
				n++
			}
		}
		out.AgeBands = append(out.AgeBands, namedCount{band.key, band.label, n})
	}

	clientMap := map[string]*clientRisk{}
	var clientOrder []string
	for _, f := range findings {
		c, ok := clientMap[f.ClientID]
		if !ok {
			c = &clientRisk{ID: f.ClientID, Name: f.ClientName}
			clientMap[f.ClientID] = c
			clientOrder = append(clientOrder, f.ClientID)
		}
		c.Total++
		if f.Severity == "critical" || f.Severity == "high" {
			c.HighRisk++
		}
		if isPastDue(f, now) {
			c.PastDue++
		}
	}

	var durations []float64
	for _, f := range findings {
		if f.PublishedAt == nil || !isTerminal(f.Status) {
			continue
		}
		at, ok := resolvedAt[f.ID]
		if !ok {
			continue
		}
		days := float64(at.Sub(f.PublishedAt.Time).Milliseconds()) / 86_400_000
		if days >= 0 {
			durations = append(durations, days)
		}
	}
	if len(durations) > 0 {
		sum := 0.0
		for _, d := range durations {
			sum += d
		}
		v := round(sum/float64(len(durations)), 10)
		out.Metrics.MeanRemediationDays = &v
	}
	out.Metrics.RetestTotal = retestTotal
	if retestTotal > 0 {
		v := math.Round(float64(retestPassed)/float64(retestTotal)*1000) / 10
		out.Metrics.RetestPassRate = &v
	}
	open := openStatuses()
	for _, f := range findings {
		if !contains(open, f.Status) {
			continue
		}
		days, ok := slaBySeverity[f.Severity]
		if !ok || days <= 0 || days > 36_500 {
			continue
		}
		anchor := f.CreatedAt.Time
		if f.PublishedAt != nil {
			anchor = f.PublishedAt.Time
		}
		if anchor.Add(time.Duration(days) * 24 * time.Hour).Before(now) {
			out.Metrics.SLAOverdue++
		}
	}
	cwes := map[string]int{}
	for _, f := range findings {
		if f.CWE != nil && *f.CWE != "" {
			cwes[*f.CWE]++
		}
	}
	out.Metrics.TopCWEs = []cweCount{}
	for cwe, n := range cwes {
		out.Metrics.TopCWEs = append(out.Metrics.TopCWEs, cweCount{cwe, n})
	}
	compare := newLocaleCompare()
	sort.SliceStable(out.Metrics.TopCWEs, func(i, j int) bool {
		l, r := out.Metrics.TopCWEs[i], out.Metrics.TopCWEs[j]
		if l.Count != r.Count {
			return l.Count > r.Count
		}
		return compare(l.CWE, r.CWE) < 0
	})
	if len(out.Metrics.TopCWEs) > 10 {
		out.Metrics.TopCWEs = out.Metrics.TopCWEs[:10]
	}

	nowUTC := now.UTC()
	for i := 5; i >= 0; i-- {
		cursor := time.Date(nowUTC.Year(), nowUTC.Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC)
		key := cursor.Format("2006-01")
		out.MonthlyCounts = append(out.MonthlyCounts, monthCount{key, monthLabel(key), monthly[key]})
	}

	out.TimeByUser = []timeByUser{}
	for _, id := range userOrder {
		u := *userTotals[id]
		u.Hours, u.Billable, u.NonBillable = round(u.Hours, 100), round(u.Billable, 100), round(u.NonBillable, 100)
		out.TimeByUser = append(out.TimeByUser, u)
	}
	sort.SliceStable(out.TimeByUser, func(i, j int) bool {
		if out.TimeByUser[i].Hours != out.TimeByUser[j].Hours {
			return out.TimeByUser[i].Hours > out.TimeByUser[j].Hours
		}
		if c := compare(out.TimeByUser[i].UserName, out.TimeByUser[j].UserName); c != 0 {
			return c < 0
		}
		return out.TimeByUser[i].UserID < out.TimeByUser[j].UserID
	})
	out.TimeByEngagement = []timeByEngagement{}
	for _, id := range engagementOrder {
		e := *engagementTotals[id]
		e.Hours, e.Billable, e.NonBillable = round(e.Hours, 100), round(e.Billable, 100), round(e.NonBillable, 100)
		out.TimeByEngagement = append(out.TimeByEngagement, e)
	}
	sort.SliceStable(out.TimeByEngagement, func(i, j int) bool {
		if out.TimeByEngagement[i].Hours != out.TimeByEngagement[j].Hours {
			return out.TimeByEngagement[i].Hours > out.TimeByEngagement[j].Hours
		}
		if c := compare(out.TimeByEngagement[i].EngagementName, out.TimeByEngagement[j].EngagementName); c != 0 {
			return c < 0
		}
		return out.TimeByEngagement[i].EngagementID < out.TimeByEngagement[j].EngagementID
	})

	out.Clients = []clientRisk{}
	for _, id := range clientOrder {
		out.Clients = append(out.Clients, *clientMap[id])
	}
	sort.SliceStable(out.Clients, func(i, j int) bool {
		l, r := out.Clients[i], out.Clients[j]
		if l.HighRisk != r.HighRisk {
			return l.HighRisk > r.HighRisk
		}
		if l.PastDue != r.PastDue {
			return l.PastDue > r.PastDue
		}
		if c := compare(l.Name, r.Name); c != 0 {
			return c < 0
		}
		return l.ID < r.ID
	})

	for _, f := range findings {
		if f.Severity == "critical" || f.Severity == "high" {
			out.Summary.HighRisk++
		}
		if isPastDue(f, now) {
			out.Summary.PastDue++
		}
		if isTerminal(f.Status) {
			out.Summary.Remediated++
		}
	}
	out.Summary.Total = len(findings)
	out.Findings = []analyticsFinding{}
	if len(findings) > 50 {
		findings = findings[:50]
	}
	out.Findings = append(out.Findings, findings...)
	return out, nil
}

type savedView struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Filters   json.RawMessage `json:"filters"`
	CreatedAt db.Time         `json:"createdAt"`
	// Href is `/analytics?${toQuery(view.filters)}`.
	Href string `json:"href"`
}

type slaPolicy struct {
	ID         string  `json:"id"`
	Severity   string  `json:"severity"`
	Days       int     `json:"days"`
	ClientID   *string `json:"clientId"`
	ClientName *string `json:"clientName"`
}

type analyticsPage struct {
	RiskAnalytics
	Views        []savedView `json:"views"`
	SLAPolicies  []slaPolicy `json:"slaPolicies"`
	CanManageSLA bool        `json:"canManageSla"`
}

// viewQuery mirrors toQuery(filters): skip undefined/null/"" values,
// String() the rest, in the object's own key order.
func viewQuery(raw json.RawMessage) string {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return ""
	}
	var parts []string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return strings.Join(parts, "&")
		}
		key, _ := keyTok.(string)
		var value any
		if err := dec.Decode(&value); err != nil {
			return strings.Join(parts, "&")
		}
		var text string
		switch v := value.(type) {
		case nil:
			continue
		case string:
			if v == "" {
				continue
			}
			text = v
		case json.Number:
			text = v.String()
		case bool:
			text = fmt.Sprint(v)
		case []any:
			items := make([]string, len(v))
			for i, item := range v {
				items[i] = fmt.Sprint(item)
			}
			text = strings.Join(items, ",")
		default:
			text = "[object Object]"
		}
		// URLSearchParams.set replaces an earlier duplicate key in place.
		replaced := false
		for i, p := range parts {
			if strings.HasPrefix(p, formEncode(key)+"=") {
				parts[i] = formEncode(key) + "=" + formEncode(text)
				replaced = true
			}
		}
		if !replaced {
			parts = append(parts, formEncode(key)+"="+formEncode(text))
		}
	}
	return strings.Join(parts, "&")
}

func (h *handler) analytics(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	filters := ParseRiskAnalyticsFilters(r.URL.Query())
	page := analyticsPage{
		Views:        []savedView{},
		SLAPolicies:  []slaPolicy{},
		CanManageSLA: authz.HasPermission(authz.Role(actor.Role), authz.ClientManage),
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		page.RiskAnalytics, err = GetRiskAnalytics(ctx, q, actor, filters, time.Now())
		if err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select id, name, filters, created_at from saved_views
where organisation_id = $1 and user_id = $2 and resource = 'analytics' order by name asc, id asc`, actor.OrganisationID, actor.UserID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v savedView
			var filters []byte
			if err := rows.Scan(&v.ID, &v.Name, &filters, &v.CreatedAt.Time); err != nil {
				rows.Close()
				return err
			}
			v.Filters = filters
			v.Href = "/analytics?" + viewQuery(filters)
			page.Views = append(page.Views, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var sa db.Args
		sOrg := sa.Add(actor.OrganisationID)
		slaConds := []string{"s.organisation_id = " + sOrg, "(s.client_id is null or c.deleted_at is null)"}
		role := authz.Role(actor.Role)
		canListClients := authz.CanSeeAllEngagements(actor) || authz.HasPermission(role, authz.ClientManage) || authz.HasPermission(role, authz.EngagementCreate)
		if !canListClients {
			slaConds = append(slaConds, `(s.client_id is null or exists (
select 1 from engagements ce
inner join engagement_members cem
  on cem.engagement_id = ce.id
 and cem.organisation_id = ce.organisation_id
where ce.organisation_id = `+sOrg+`
  and ce.client_id = s.client_id
  and ce.deleted_at is null
  and cem.user_id = `+sa.Add(actor.UserID)+`
  and cem.deleted_at is null))`)
		}
		rows, err = q.Query(ctx, `select s.id, s.severity, s.days, s.client_id, c.name from sla_policies s
left join clients c on c.id = s.client_id and c.organisation_id = s.organisation_id
where `+db.And(slaConds...)+` order by s.severity asc, c.name asc, s.id asc`, sa.Values()...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p slaPolicy
			if err := rows.Scan(&p.ID, &p.Severity, &p.Days, &p.ClientID, &p.ClientName); err != nil {
				return err
			}
			page.SLAPolicies = append(page.SLAPolicies, p)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, page)
}
