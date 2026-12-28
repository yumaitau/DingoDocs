package engagements

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Port of src/server/services/runbooks.ts.

// TemplateStepInput mirrors TemplateStepInput.
type TemplateStepInput struct {
	Title            string  `json:"title"`
	Objective        *string `json:"objective,omitempty"`
	Procedure        string  `json:"procedure"`
	ExpectedEvidence *string `json:"expectedEvidence,omitempty"`
	Required         *bool   `json:"required,omitempty"`
}

// TemplateInput mirrors createRunbookTemplate input.
type TemplateInput struct {
	Name                  string
	Description           *string
	AssessmentTypes, Tags []string
	Steps                 []TemplateStepInput
}

// CreateRunbookTemplate mirrors createRunbookTemplate.
func (s *Service) CreateRunbookTemplate(ctx context.Context, a Actor, in TemplateInput) (RunbookTemplate, error) {
	if len(in.Steps) == 0 {
		return RunbookTemplate{}, errRunbookTransition("A runbook requires at least one step")
	}
	var out RunbookTemplate
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var existingActive string
		err := q.QueryRow(ctx, `select id::text from runbook_templates
where organisation_id = $1 and name = $2 and archived_at is null limit 1 for share`,
			a.OrganisationID, in.Name).Scan(&existingActive)
		if err == nil {
			return errTransition("A runbook template with this name already exists")
		}
		if !db.IsNoRows(err) {
			return err
		}
		var nextVersion int
		if err := q.QueryRow(ctx, `select coalesce(max(version), 0) + 1 from runbook_templates
where organisation_id = $1 and name = $2`,
			a.OrganisationID, in.Name).Scan(&nextVersion); err != nil {
			return err
		}
		t, err := scanTemplate(q.QueryRow(ctx, `insert into runbook_templates
(organisation_id, name, description, assessment_types, tags, version, created_by)
values ($1, $2, $3, $4, $5, $6, $7) returning `+templateColumns,
			a.OrganisationID, in.Name, in.Description, nonNil(in.AssessmentTypes), nonNil(in.Tags), nextVersion, a.UserID))
		if db.IsUniqueViolation(err) {
			return errTransition("A runbook template with this name already exists")
		}
		if err != nil {
			return err
		}
		for i, step := range in.Steps {
			required := true
			if step.Required != nil {
				required = *step.Required
			}
			if _, err := q.Exec(ctx, `insert into runbook_template_steps
(organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, $4, $5, $6, $7, $8)`, a.OrganisationID, t.ID, i+1, step.Title, step.Objective, step.Procedure,
				step.ExpectedEvidence, required); err != nil {
				return err
			}
		}
		out = t
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "runbook_template.created",
			TargetType: "runbook_template", TargetID: t.ID,
			Metadata: map[string]any{"name": t.Name, "stepCount": len(in.Steps)},
		})
	})
	return out, err
}

// PublishRunbookTemplate mirrors publishRunbookTemplate.
func (s *Service) PublishRunbookTemplate(ctx context.Context, a Actor, templateID string) (RunbookTemplate, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(templateID) {
		return RunbookTemplate{}, errRunbookScope("")
	}
	var out RunbookTemplate
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		t, err := scanTemplate(q.QueryRow(ctx, `select `+templateColumns+` from runbook_templates
where id = $1 and organisation_id = $2 and archived_at is null limit 1 for update`, templateID, a.OrganisationID))
		if db.IsNoRows(err) {
			return errRunbookScope("")
		}
		if err != nil {
			return err
		}
		if t.Status != "draft" {
			return errRunbookTransition("Only draft runbooks can be published")
		}
		updated, err := scanTemplate(q.QueryRow(ctx, `update runbook_templates set status = 'published', updated_at = $1
where id = $2 and organisation_id = $3 and status = 'draft' and archived_at is null returning `+templateColumns, time.Now(), t.ID, a.OrganisationID))
		if err != nil {
			return err
		}
		out = updated
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "runbook_template.published",
			TargetType: "runbook_template", TargetID: t.ID,
			PreviousValues: map[string]any{"status": t.Status},
			NewValues:      map[string]any{"status": "published"},
		})
	})
	return out, err
}

// ArchiveRunbookTemplate archives an active runbook template while preserving
// existing immutable snapshots already applied to engagements.
func (s *Service) ArchiveRunbookTemplate(ctx context.Context, a Actor, templateID string) (RunbookTemplate, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(templateID) {
		return RunbookTemplate{}, apperr.NotFound("Runbook template was not found")
	}
	var out RunbookTemplate
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		t, err := scanTemplate(q.QueryRow(ctx, `select `+templateColumns+` from runbook_templates
where id = $1 and organisation_id = $2 and archived_at is null limit 1 for update`, templateID, a.OrganisationID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Runbook template was not found")
		}
		if err != nil {
			return err
		}
		now := time.Now()
		archived, err := scanTemplate(q.QueryRow(ctx, `update runbook_templates set archived_at = $1, updated_at = $1
where id = $2 and organisation_id = $3 and archived_at is null returning `+templateColumns, now, t.ID, a.OrganisationID))
		if err != nil {
			return err
		}
		out = archived
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "runbook_template.archived",
			TargetType: "runbook_template", TargetID: t.ID,
			PreviousValues: map[string]any{"status": t.Status, "archived": false},
			NewValues:      map[string]any{"status": t.Status, "archived": true},
			Metadata:       map[string]any{"name": t.Name, "version": t.Version},
		})
	})
	return out, err
}

// ListRunbookTemplates mirrors listRunbookTemplates.
func (s *Service) ListRunbookTemplates(ctx context.Context, organisationID string, publishedOnly bool) ([]RunbookTemplate, error) {
	q := s.d.DB.Q(ctx)
	extra := ""
	if publishedOnly {
		extra = " and status = 'published'"
	}
	rows, err := q.Query(ctx, `select `+templateColumns+` from runbook_templates
where organisation_id = $1 and archived_at is null`+extra+` order by updated_at desc, id desc`, organisationID)
	templates, err := collect(rows, err, scanTemplate)
	if err != nil || len(templates) == 0 {
		return templates, err
	}
	ids := make([]string, len(templates))
	for i, t := range templates {
		ids[i] = t.ID
	}
	rows, err = q.Query(ctx, `select `+templateStepColumns+` from runbook_template_steps
where organisation_id = $1 and template_id = any($2::uuid[]) order by position asc, id asc`, organisationID, ids)
	steps, err := collect(rows, err, scanTemplateStep)
	if err != nil {
		return nil, err
	}
	for i := range templates {
		templates[i].Steps = []RunbookTemplateStep{}
		for _, st := range steps {
			if st.TemplateID == templates[i].ID {
				templates[i].Steps = append(templates[i].Steps, st)
			}
		}
	}
	return templates, nil
}

// ApplyRunbookTemplate mirrors applyRunbookTemplate.
func (s *Service) ApplyRunbookTemplate(ctx context.Context, a Actor, engagementID, templateID string) (EngagementRunbook, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) {
		return EngagementRunbook{}, errRunbookScope("Engagement is unavailable")
	}
	if !db.IsUUID(templateID) {
		return EngagementRunbook{}, errRunbookScope("Published runbook is unavailable")
	}
	var out EngagementRunbook
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var status string
		var archivedAt *time.Time
		// Lock the engagement for no-key update upfront because refreshHealth
		// updates health/progress in the same tenant transaction.
		err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for no key update of e for share of c`, engagementID, a.OrganisationID).Scan(&status, &archivedAt)
		if db.IsNoRows(err) {
			return errRunbookScope("Engagement is unavailable")
		}
		if err != nil {
			return err
		}
		if err := AssertEngagementWritableRow(status, archivedAt); err != nil {
			return err
		}
		t, err := scanTemplate(q.QueryRow(ctx, `select `+templateColumns+` from runbook_templates
where id = $1 and organisation_id = $2 and status = 'published' and archived_at is null limit 1 for share`, templateID, a.OrganisationID))
		if db.IsNoRows(err) {
			return errRunbookScope("Published runbook is unavailable")
		}
		if err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select `+templateStepColumns+` from runbook_template_steps
where organisation_id = $1 and template_id = $2 order by position asc, id asc`, a.OrganisationID, t.ID)
		steps, err := collect(rows, err, scanTemplateStep)
		if err != nil {
			return err
		}
		if len(steps) == 0 {
			return errRunbookTransition("Published runbook has no steps")
		}
		var existing string
		err = q.QueryRow(ctx, `select id from engagement_runbooks where organisation_id = $1 and engagement_id = $2
and template_id = $3 and template_version = $4 limit 1`, a.OrganisationID, engagementID, t.ID, t.Version).Scan(&existing)
		if err == nil {
			return errRunbookTransition("This runbook version is already applied to the engagement")
		}
		if !db.IsNoRows(err) {
			return err
		}
		runbook, err := scanRunbook(q.QueryRow(ctx, `insert into engagement_runbooks
(organisation_id, engagement_id, template_id, template_name, template_version, created_by)
values ($1, $2, $3, $4, $5, $6) on conflict do nothing returning `+runbookColumns,
			a.OrganisationID, engagementID, t.ID, t.Name, t.Version, a.UserID))
		if db.IsNoRows(err) {
			return errRunbookTransition("This runbook version is already applied to the engagement")
		}
		if err != nil {
			return err
		}
		for _, st := range steps {
			if _, err := q.Exec(ctx, `insert into engagement_runbook_steps
(organisation_id, engagement_runbook_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, $4, $5, $6, $7, $8)`, a.OrganisationID, runbook.ID, st.Position, st.Title, st.Objective,
				st.Procedure, st.ExpectedEvidence, st.Required); err != nil {
				return err
			}
		}
		out = runbook
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement_runbook.applied",
			TargetType: "engagement_runbook", TargetID: runbook.ID,
			Metadata: map[string]any{"engagementId": engagementID, "templateId": t.ID, "templateVersion": t.Version},
		})
	})
	if err != nil {
		return EngagementRunbook{}, err
	}
	if _, err := s.refreshHealth(ctx, a.OrganisationID, engagementID); err != nil {
		return EngagementRunbook{}, err
	}
	return out, nil
}

// StepUpdate mirrors updateEngagementRunbookStep input. Notes nil means
// "leave unchanged" (Drizzle skips undefined); FindingID/EvidenceID/TaskID
// nil means null, unless the matching Keep field says the caller did not
// mention the link, which leaves it unchanged.
type StepUpdate struct {
	EngagementID, StepID, Status        string
	Notes                               *string
	FindingID, EvidenceID, TaskID       *string
	KeepFinding, KeepEvidence, KeepTask bool
}

// UpdateEngagementRunbookStep mirrors updateEngagementRunbookStep.
func (s *Service) UpdateEngagementRunbookStep(ctx context.Context, a Actor, in StepUpdate) (EngagementRunbookStep, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(in.EngagementID) || !db.IsUUID(in.StepID) {
		return EngagementRunbookStep{}, errRunbookScope("Runbook step is unavailable")
	}
	if !slices.Contains(runbookStepStatuses, in.Status) {
		return EngagementRunbookStep{}, errRunbookTransition("Invalid runbook step status")
	}
	var out EngagementRunbookStep
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var engStatus string
		var engArchivedAt *time.Time
		// Canonical parent-before-child lock order: engagements (FOR NO KEY UPDATE,
		// matching refreshHealth) + clients (FOR SHARE) -> engagement_runbooks
		// (FOR UPDATE) -> engagement_runbook_steps (FOR UPDATE).
		if err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for no key update of e for share of c`, in.EngagementID, a.OrganisationID).Scan(&engStatus, &engArchivedAt); db.IsNoRows(err) {
			return errRunbookScope("Runbook step is unavailable")
		} else if err != nil {
			return err
		}
		if err := AssertEngagementWritableRow(engStatus, engArchivedAt); err != nil {
			return err
		}
		var runbookID string
		var runbookStarted, runbookExistingCompleted *time.Time
		err := q.QueryRow(ctx, `select r.id, r.started_at, r.completed_at
from engagement_runbooks r
where r.organisation_id = $1 and r.engagement_id = $2
  and exists (
    select 1 from engagement_runbook_steps s
    where s.id = $3 and s.organisation_id = r.organisation_id and s.engagement_runbook_id = r.id
  )
limit 1 for update of r`, a.OrganisationID, in.EngagementID, in.StepID).Scan(&runbookID, &runbookStarted, &runbookExistingCompleted)
		if db.IsNoRows(err) {
			return errRunbookScope("Runbook step is unavailable")
		}
		if err != nil {
			return err
		}
		current, err := scanRunbookStep(q.QueryRow(ctx, `select `+runbookStepColumns+`
from engagement_runbook_steps
where id = $1 and organisation_id = $2 and engagement_runbook_id = $3 limit 1 for update`, in.StepID, a.OrganisationID, runbookID))
		if db.IsNoRows(err) {
			return errRunbookScope("Runbook step is unavailable")
		}
		if err != nil {
			return err
		}
		if in.KeepFinding {
			in.FindingID = current.FindingID
		}
		if in.KeepEvidence {
			in.EvidenceID = current.EvidenceID
		}
		if in.KeepTask {
			in.TaskID = current.TaskID
		}
		canViewRestricted := false
		if in.EvidenceID != nil && *in.EvidenceID != "" && *in.EvidenceID != deref(current.EvidenceID) {
			var err error
			if canViewRestricted, err = s.actorCanViewRestricted(ctx, a, in.EngagementID); err != nil {
				return err
			}
		}
		for _, link := range []struct {
			table       string
			id, current *string
			deleted     bool
		}{{"findings", in.FindingID, current.FindingID, true}, {"evidence", in.EvidenceID, current.EvidenceID, true}, {"tasks", in.TaskID, current.TaskID, false}} {
			// A link that stays as it was needs no access: the caller may be
			// unable to open evidence that someone else linked.
			if link.id != nil && *link.id == deref(link.current) {
				continue
			}
			if err := s.validateLink(ctx, q, link.table, link.id, link.deleted, a, canViewRestricted, in.EngagementID); err != nil {
				return err
			}
		}
		completed := in.Status == "completed" || in.Status == "not_applicable"
		now := time.Now()
		var completedBy *string
		var completedAt *time.Time
		if completed {
			completedBy, completedAt = &a.UserID, &now
			// Later edits do not change who finished the step, or when.
			if current.CompletedAt != nil && current.Status == in.Status {
				completedBy, completedAt = current.CompletedBy, &current.CompletedAt.Time
			}
		}
		var args db.Args
		sets := []string{"status = " + args.Add(in.Status)}
		if in.Notes != nil {
			sets = append(sets, "notes = "+args.Add(*in.Notes))
		}
		sets = append(sets,
			"finding_id = "+args.Add(in.FindingID),
			"evidence_id = "+args.Add(in.EvidenceID),
			"task_id = "+args.Add(in.TaskID),
			"completed_by = "+args.Add(completedBy),
			"completed_at = "+args.Add(completedAt),
			"updated_at = "+args.Add(now))
		updated, err := scanRunbookStep(q.QueryRow(ctx, `update engagement_runbook_steps set `+joinComma(sets)+
			` where id = `+args.Add(current.ID)+` and organisation_id = `+args.Add(a.OrganisationID)+` returning `+runbookStepColumns, args.Values()...))
		if err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select status, required from engagement_runbook_steps where engagement_runbook_id = $1 and organisation_id = $2`, runbookID, a.OrganisationID)
		if err != nil {
			return err
		}
		type st struct {
			status   string
			required bool
		}
		var all []st
		for rows.Next() {
			var x st
			if err := rows.Scan(&x.status, &x.required); err != nil {
				rows.Close()
				return err
			}
			all = append(all, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var required []st
		for _, x := range all {
			if x.required {
				required = append(required, x)
			}
		}
		completionSet := all
		if len(required) > 0 {
			completionSet = required
		}
		allComplete, blocked, started := true, false, false
		for _, x := range completionSet {
			if x.status != "completed" && x.status != "not_applicable" {
				allComplete = false
			}
		}
		for _, x := range all {
			if x.status == "blocked" {
				blocked = true
			}
			if x.status != "not_started" {
				started = true
			}
		}
		status := "not_started"
		switch {
		case allComplete:
			status = "complete"
		case blocked:
			status = "blocked"
		case started:
			status = "in_progress"
		}
		startedAt := runbookStarted
		if started && startedAt == nil {
			startedAt = &now
		}
		var runbookCompleted *time.Time
		if status == "complete" {
			if runbookExistingCompleted != nil {
				runbookCompleted = runbookExistingCompleted
			} else {
				runbookCompleted = &now
			}
		}
		if _, err := q.Exec(ctx, `update engagement_runbooks set status = $1, started_at = $2, completed_at = $3 where id = $4 and organisation_id = $5`,
			status, startedAt, runbookCompleted, runbookID, a.OrganisationID); err != nil {
			return err
		}
		out = updated
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement_runbook_step.updated",
			TargetType: "engagement_runbook_step", TargetID: current.ID,
			PreviousValues: map[string]any{"status": current.Status},
			NewValues:      map[string]any{"status": in.Status},
			Metadata: map[string]any{
				"engagementId": in.EngagementID, "engagementRunbookId": runbookID,
				"linkedFinding": deref(in.FindingID) != "", "linkedEvidence": deref(in.EvidenceID) != "",
				"linkedTask": deref(in.TaskID) != "",
			},
		})
	})
	if err != nil {
		return EngagementRunbookStep{}, err
	}
	if _, err := s.refreshHealth(ctx, a.OrganisationID, in.EngagementID); err != nil {
		return EngagementRunbookStep{}, err
	}
	return out, nil
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

func (s *Service) actorCanViewRestricted(ctx context.Context, a Actor, engagementID string) (bool, error) {
	if a.UserID == "" || a.ServiceAccountID != "" {
		return false, nil
	}
	roles, err := s.d.Checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, engagementID)
	if err != nil {
		return false, err
	}
	for _, r := range roles {
		if authz.HasPermission(r, authz.EvidenceViewRestricted) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) evidenceAccessSQL(userID string, canViewRestricted bool, alias string, args *db.Args) string {
	if ev := s.d.Services.Evidence(); ev != nil {
		return ev.AccessCondition(app.EvidenceViewer{UserID: userID, CanViewRestricted: canViewRestricted}, alias, args)
	}
	p := alias + "."
	named := p + "restrictions->'userIds'"
	count := "(case when jsonb_typeof(" + named + ") = 'array' then jsonb_array_length(" + named + ") else 0 end)"
	parts := []string{
		p + "deleted_at is null",
		p + "quarantined_at is null",
		p + "malware_scan_status not in ('infected', 'pending')",
	}
	if !canViewRestricted {
		parts = append(parts, p+"classification <> 'restricted'")
	}
	if userID != "" {
		u := args.Add(userID)
		parts = append(parts, "("+count+" = 0 or "+named+" ? "+u+"::text or "+p+"uploaded_by::text = "+u+"::text)")
	} else {
		parts = append(parts, count+" = 0")
	}
	return "(" + strings.Join(parts, " and ") + ")"
}

func (s *Service) validateLink(ctx context.Context, q db.Querier, table string, id *string, deleted bool, a Actor, canViewRestricted bool, engagementID string) error {
	if id == nil || *id == "" {
		return nil
	}
	if !db.IsUUID(*id) {
		return errRunbookScope("Linked record is unavailable")
	}
	if !slices.Contains([]string{"findings", "evidence", "tasks"}, table) {
		panic("validateLink: unexpected table " + table)
	}
	if table == "evidence" {
		viewerUserID := a.UserID
		if a.ServiceAccountID != "" {
			viewerUserID = ""
		}
		var args db.Args
		where := db.And(
			"ev.id = "+args.Add(*id),
			"ev.organisation_id = "+args.Add(a.OrganisationID),
			"ev.engagement_id = "+args.Add(engagementID),
			s.evidenceAccessSQL(viewerUserID, canViewRestricted, "ev", &args),
		)
		var found string
		err := q.QueryRow(ctx, `select ev.id from evidence ev where `+where+` limit 1 for share`, args.Values()...).Scan(&found)
		if db.IsNoRows(err) {
			return errRunbookScope("Linked record is unavailable")
		}
		return err
	}
	extra := ""
	if deleted {
		extra = " and deleted_at is null"
	}
	var found string
	err := q.QueryRow(ctx, `select id from `+table+` where id = $1 and organisation_id = $2 and engagement_id = $3`+extra+` limit 1 for share`,
		*id, a.OrganisationID, engagementID).Scan(&found)
	if db.IsNoRows(err) {
		return errRunbookScope("Linked record is unavailable")
	}
	return err
}

// ListEngagementRunbooks mirrors listEngagementRunbooks.
func (s *Service) ListEngagementRunbooks(ctx context.Context, organisationID, engagementID string) ([]EngagementRunbook, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return []EngagementRunbook{}, nil
	}
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select `+prefixColumns("r", runbookColumns)+` from engagement_runbooks r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.organisation_id = $1 and r.engagement_id = $2 and e.deleted_at is null and c.deleted_at is null
order by r.created_at desc, r.id desc`, organisationID, engagementID)
	runbooks, err := collect(rows, err, scanRunbook)
	if err != nil || len(runbooks) == 0 {
		return runbooks, err
	}
	ids := make([]string, len(runbooks))
	for i, r := range runbooks {
		ids[i] = r.ID
	}
	rows, err = q.Query(ctx, `select `+runbookStepColumns+` from engagement_runbook_steps
where organisation_id = $1 and engagement_runbook_id = any($2::uuid[]) order by position asc, id asc`, organisationID, ids)
	steps, err := collect(rows, err, scanRunbookStep)
	if err != nil {
		return nil, err
	}
	for i := range runbooks {
		runbooks[i].Steps = []EngagementRunbookStep{}
		for _, st := range steps {
			if st.EngagementRunbookID == runbooks[i].ID {
				runbooks[i].Steps = append(runbooks[i].Steps, st)
			}
		}
	}
	return runbooks, nil
}

// LinkOption is one getRunbookLinkOptions entry.
type LinkOption struct {
	ID    string  `json:"id"`
	Label string  `json:"label"`
	Title *string `json:"title,omitempty"`
}

// LinkOptions mirrors getRunbookLinkOptions.
type LinkOptions struct {
	Findings []LinkOption `json:"findings"`
	Evidence []LinkOption `json:"evidence"`
	Tasks    []LinkOption `json:"tasks"`
}

// GetRunbookLinkOptions mirrors getRunbookLinkOptions (unscoped convenience
// helper; HTTP callers should use GetRunbookLinkOptionsForActor so restricted
// and named-user evidence is filtered per actor).
func (s *Service) GetRunbookLinkOptions(ctx context.Context, organisationID, engagementID string) (LinkOptions, error) {
	return s.getRunbookLinkOptions(ctx, organisationID, engagementID, "", true, false)
}

// GetRunbookLinkOptionsForActor returns runbook link options with evidence
// filtered by the actor's restricted-evidence and named-user access rules.
func (s *Service) GetRunbookLinkOptionsForActor(ctx context.Context, a Actor, engagementID string) (LinkOptions, error) {
	canViewRestricted, err := s.actorCanViewRestricted(ctx, a, engagementID)
	if err != nil {
		return LinkOptions{}, err
	}
	viewerUserID := a.UserID
	if a.ServiceAccountID != "" {
		viewerUserID = ""
	}
	return s.getRunbookLinkOptions(ctx, a.OrganisationID, engagementID, viewerUserID, canViewRestricted, true)
}

func (s *Service) getRunbookLinkOptions(ctx context.Context, organisationID, engagementID, userID string, canViewRestricted, enforceAccess bool) (LinkOptions, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return LinkOptions{Findings: []LinkOption{}, Evidence: []LinkOption{}, Tasks: []LinkOption{}}, nil
	}
	q := s.d.DB.Q(ctx)
	scanOpt := func(withTitle bool) func(pgx.Row) (LinkOption, error) {
		return func(row pgx.Row) (LinkOption, error) {
			var o LinkOption
			if withTitle {
				var title string
				err := row.Scan(&o.ID, &o.Label, &title)
				o.Title = &title
				return o, err
			}
			err := row.Scan(&o.ID, &o.Label)
			return o, err
		}
	}
	var out LinkOptions
	var err error
	rows, qerr := q.Query(ctx, `select id, identifier, title from findings where organisation_id = $1 and engagement_id = $2
and deleted_at is null order by identifier asc, id asc`, organisationID, engagementID)
	if out.Findings, err = collect(rows, qerr, scanOpt(true)); err != nil {
		return out, err
	}
	if enforceAccess {
		var args db.Args
		where := db.And(
			"ev.organisation_id = "+args.Add(organisationID),
			"ev.engagement_id = "+args.Add(engagementID),
			s.evidenceAccessSQL(userID, canViewRestricted, "ev", &args),
		)
		rows, qerr = q.Query(ctx, `select ev.id, ev.original_filename from evidence ev where `+where+` order by ev.original_filename asc, ev.id asc`, args.Values()...)
	} else {
		rows, qerr = q.Query(ctx, `select id, original_filename from evidence where organisation_id = $1 and engagement_id = $2
and deleted_at is null and quarantined_at is null and malware_scan_status not in ('infected', 'pending') order by original_filename asc, id asc`, organisationID, engagementID)
	}
	if out.Evidence, err = collect(rows, qerr, scanOpt(false)); err != nil {
		return out, err
	}
	rows, qerr = q.Query(ctx, `select id, title from tasks where organisation_id = $1 and engagement_id = $2 order by title asc, id asc`,
		organisationID, engagementID)
	out.Tasks, err = collect(rows, qerr, scanOpt(false))
	return out, err
}
