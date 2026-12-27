package engagements

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// Port of src/server/services/engagement-health.ts.

var (
	terminalEngagementStatuses = set("complete", "archived", "cancelled")
	finishedTaskStatuses       = set("done", "cancelled")
	finishedStepStatuses       = set("completed", "not_applicable")
	progressedFindingStatuses  = set("published", "remediation_in_progress", "ready_for_retest", "retested", "resolved", "risk_accepted", "closed")
)

func set(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}

// HealthTask, HealthStep and HealthFinding are the EngagementHealthInput rows.
type HealthTask struct {
	Status string
	DueAt  *time.Time
}

type HealthStep struct{ Status string }

type HealthFinding struct {
	Status, Severity string
	DeletedAt        *time.Time
}

// HealthInput mirrors EngagementHealthInput. EndDate is "YYYY-MM-DD" or "".
type HealthInput struct {
	Status   string
	EndDate  string
	Now      time.Time
	Tasks    []HealthTask
	Steps    []HealthStep
	Findings []HealthFinding
}

// HealthScore is the scoreEngagementHealth result.
type HealthScore struct {
	Progress int
	Health   string // on_track | at_risk
}

// jsRound mirrors Math.round (half rounds towards +Infinity).
func jsRound(x float64) float64 { return math.Floor(x + 0.5) }

// ScoreEngagementHealth mirrors scoreEngagementHealth.
func ScoreEngagementHealth(in HealthInput) HealthScore {
	var ratios []float64
	if len(in.Tasks) > 0 {
		finished := 0
		for _, t := range in.Tasks {
			if finishedTaskStatuses[t.Status] {
				finished++
			}
		}
		ratios = append(ratios, float64(finished)/float64(len(in.Tasks)))
	}
	if len(in.Steps) > 0 {
		finished := 0
		for _, s := range in.Steps {
			if finishedStepStatuses[s.Status] {
				finished++
			}
		}
		ratios = append(ratios, float64(finished)/float64(len(in.Steps)))
	}
	var live []HealthFinding
	for _, f := range in.Findings {
		if f.DeletedAt == nil {
			live = append(live, f)
		}
	}
	if len(live) > 0 {
		progressed := 0
		for _, f := range live {
			if progressedFindingStatuses[f.Status] {
				progressed++
			}
		}
		ratios = append(ratios, float64(progressed)/float64(len(live)))
	}
	progress := 0
	if len(ratios) > 0 {
		sum := 0.0
		for _, r := range ratios {
			sum += r
		}
		progress = int(math.Min(100, math.Max(0, jsRound(sum/float64(len(ratios))*100))))
	}
	today := in.Now.UTC().Format("2006-01-02")
	endPast := in.EndDate != "" && in.EndDate < today
	overdueTask := false
	for _, t := range in.Tasks {
		if t.DueAt != nil && t.DueAt.UnixMilli() < in.Now.UnixMilli() && !finishedTaskStatuses[t.Status] {
			overdueTask = true
		}
	}
	openHigh := false
	for _, f := range live {
		if (f.Severity == "critical" || f.Severity == "high") && !progressedFindingStatuses[f.Status] {
			openHigh = true
		}
	}
	atRisk := (endPast && !terminalEngagementStatuses[in.Status]) || overdueTask || (openHigh && endPast)
	health := "on_track"
	if atRisk {
		health = "at_risk"
	}
	return HealthScore{Progress: progress, Health: health}
}

// HealthResult is what refreshEngagementHealth returns.
type HealthResult struct {
	Health    string
	Progress  int
	UpdatedAt time.Time
}

// RefreshHealth mirrors refreshEngagementHealth(organisationId,
// engagementId). Uses Q(ctx): inside a tenant scope RLS applies, outside it
// is the owner pool (TS used the global db, which follows the active scope).
func (s *Service) RefreshHealth(ctx context.Context, organisationID, engagementID string) error {
	_, err := s.refreshHealth(ctx, organisationID, engagementID)
	return err
}

func (s *Service) refreshHealth(ctx context.Context, organisationID, engagementID string) (*HealthResult, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return nil, nil
	}
	q := s.d.DB.Q(ctx)
	var (
		status, health string
		endDate        *db.Date
		progress       int
		updatedAt      time.Time
	)
	// Lock the engagement row for no-key update before scoring so concurrent
	// mutations and page refreshes do not deadlock on lock upgrades or overwrite
	// fresh progress with stale snapshots.
	err := q.QueryRow(ctx, `select e.status::text, e.end_date, e.health, e.progress, e.updated_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for no key update of e for share of c`, engagementID, organisationID).
		Scan(&status, &endDate, &health, &progress, &updatedAt)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	records, err := s.healthRecords(ctx, organisationID, []string{engagementID})
	if err != nil {
		return nil, err
	}
	in := records[engagementID]
	in.Status, in.Now = status, time.Now()
	if endDate != nil {
		in.EndDate = endDate.String()
	}
	scored := ScoreEngagementHealth(in)
	if scored.Health == health && scored.Progress == progress {
		return &HealthResult{Health: health, Progress: progress, UpdatedAt: updatedAt}, nil
	}
	now := time.Now()
	if _, err := q.Exec(ctx, `update engagements set health = $1, progress = $2, updated_at = $3
where id = $4 and organisation_id = $5 and deleted_at is null`, scored.Health, scored.Progress, now, engagementID, organisationID); err != nil {
		return nil, err
	}
	return &HealthResult{Health: scored.Health, Progress: scored.Progress, UpdatedAt: now}, nil
}

// healthRecords loads the tasks, runbook steps and findings that health is
// scored from, by engagement id.
func (s *Service) healthRecords(ctx context.Context, organisationID string, ids []string) (map[string]HealthInput, error) {
	q := s.d.DB.Q(ctx)
	out := make(map[string]HealthInput, len(ids))
	load := func(sql string, scan func(rows pgx.Rows, id *string, in *HealthInput) error) error {
		rows, err := q.Query(ctx, sql, organisationID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var one HealthInput
			if err := scan(rows, &id, &one); err != nil {
				return err
			}
			in := out[id]
			in.Tasks = append(in.Tasks, one.Tasks...)
			in.Steps = append(in.Steps, one.Steps...)
			in.Findings = append(in.Findings, one.Findings...)
			out[id] = in
		}
		return rows.Err()
	}
	if err := load(`select engagement_id::text, status::text, due_at from tasks where organisation_id = $1 and engagement_id = any($2::uuid[])`,
		func(rows pgx.Rows, id *string, in *HealthInput) error {
			in.Tasks = make([]HealthTask, 1)
			return rows.Scan(id, &in.Tasks[0].Status, &in.Tasks[0].DueAt)
		}); err != nil {
		return nil, err
	}
	if err := load(`select r.engagement_id::text, s.status from engagement_runbook_steps s
join engagement_runbooks r on r.id = s.engagement_runbook_id
where s.organisation_id = $1 and r.organisation_id = $1 and r.engagement_id = any($2::uuid[])`,
		func(rows pgx.Rows, id *string, in *HealthInput) error {
			in.Steps = make([]HealthStep, 1)
			return rows.Scan(id, &in.Steps[0].Status)
		}); err != nil {
		return nil, err
	}
	if err := load(`select engagement_id::text, status::text, severity::text, deleted_at from findings where organisation_id = $1 and engagement_id = any($2::uuid[])`,
		func(rows pgx.Rows, id *string, in *HealthInput) error {
			in.Findings = make([]HealthFinding, 1)
			f := &in.Findings[0]
			return rows.Scan(id, &f.Status, &f.Severity, &f.DeletedAt)
		}); err != nil {
		return nil, err
	}
	return out, nil
}

// applyCurrentHealth replaces the stored health and progress of rows with
// current values. Health depends on today's date, so a stored value goes stale
// when a task or the end date passes without anybody opening the engagement.
// Nothing is written: refreshHealth stores the score when the page is opened.
func (s *Service) applyCurrentHealth(ctx context.Context, organisationID string, rows []Engagement) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]string, len(rows))
	for i, e := range rows {
		ids[i] = e.ID
	}
	records, err := s.healthRecords(ctx, organisationID, ids)
	if err != nil {
		return err
	}
	now := time.Now()
	for i := range rows {
		in := records[rows[i].ID]
		in.Status, in.Now = rows[i].Status, now
		if rows[i].EndDate != nil {
			in.EndDate = rows[i].EndDate.String()
		}
		scored := ScoreEngagementHealth(in)
		rows[i].Health, rows[i].Progress = scored.Health, scored.Progress
	}
	return nil
}
