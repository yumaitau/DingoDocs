package engagements

import (
	"context"
	"net/http"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

func (s *Service) insertTemplateSteps(ctx context.Context, organisationID, templateID string, steps []TemplateStepInput) error {
	for i, step := range steps {
		required := step.Required == nil || *step.Required
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `insert into runbook_template_steps
(organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, $4, $5, $6, $7, $8)`, organisationID, templateID, i+1, step.Title, step.Objective, step.Procedure,
			step.ExpectedEvidence, required); err != nil {
			return err
		}
	}
	return nil
}

// ReviseRunbookTemplate changes a draft in place. A published runbook is not
// changed: the edit becomes a new draft version, and the published one stays
// in use until that draft is published.
func (s *Service) ReviseRunbookTemplate(ctx context.Context, a Actor, templateID string, in TemplateInput) error {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(templateID) {
		return errRunbookScope("")
	}
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		t, err := scanTemplate(q.QueryRow(ctx, `select `+templateColumns+` from runbook_templates
where id = $1 and organisation_id = $2 and archived_at is null limit 1 for update`, templateID, a.OrganisationID))
		if db.IsNoRows(err) {
			return errRunbookScope("")
		}
		if err != nil {
			return err
		}
		// Another runbook may not take the name. The other version of this one
		// already has it.
		var taken, draftExists bool
		if err := q.QueryRow(ctx, `select
  exists (select 1 from runbook_templates where organisation_id = $1 and name = $2 and name <> $3 and archived_at is null),
  exists (select 1 from runbook_templates where organisation_id = $1 and name = $3 and status = 'draft' and archived_at is null)`,
			a.OrganisationID, in.Name, t.Name).Scan(&taken, &draftExists); err != nil {
			return err
		}
		if taken {
			return errTransition("A runbook template with this name already exists")
		}
		metadata := map[string]any{"name": in.Name, "stepCount": len(in.Steps)}
		action := "runbook_template.updated"
		target := t.ID
		if t.Status == "draft" {
			if _, err := q.Exec(ctx, `update runbook_templates set name = $3, description = $4, assessment_types = $5, tags = $6, updated_at = now()
where id = $1 and organisation_id = $2`, t.ID, a.OrganisationID, in.Name, in.Description, nonNil(in.AssessmentTypes), nonNil(in.Tags)); err != nil {
				if db.IsUniqueViolation(err) {
					return errTransition("A runbook template with this name already exists")
				}
				return err
			}
			if _, err := q.Exec(ctx, `delete from runbook_template_steps where template_id = $1 and organisation_id = $2`, t.ID, a.OrganisationID); err != nil {
				return err
			}
		} else {
			if draftExists {
				return errRunbookTransition("This runbook already has a draft version. Edit that draft instead.")
			}
			// Keep the name, so that publishing replaces the current version.
			if in.Name != t.Name {
				return errRunbookTransition("A new version keeps the runbook's name")
			}
			if err := q.QueryRow(ctx, `insert into runbook_templates (organisation_id, name, description, assessment_types, tags, version, created_by)
select $1, $2, $3, $4, $5, coalesce(max(version), 0) + 1, $6 from runbook_templates where organisation_id = $1 and name = $2 returning id::text`,
				a.OrganisationID, in.Name, in.Description, nonNil(in.AssessmentTypes), nonNil(in.Tags), a.UserID).Scan(&target); err != nil {
				if db.IsUniqueViolation(err) {
					return errRunbookTransition("This runbook already has a draft version. Edit that draft instead.")
				}
				return err
			}
			action = "runbook_template.created"
			metadata["revisionOf"] = t.ID
		}
		if err := s.insertTemplateSteps(ctx, a.OrganisationID, target, in.Steps); err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: action,
			TargetType: "runbook_template", TargetID: target, Metadata: metadata,
		})
	})
}

// archivePublishedVersions retires the versions that a newly published one
// replaces. Engagements keep the steps they already took from them.
func (s *Service) archivePublishedVersions(ctx context.Context, a Actor, published RunbookTemplate) error {
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `update runbook_templates set archived_at = now(), updated_at = now()
where organisation_id = $1 and name = $2 and id <> $3 and status = 'published' and archived_at is null returning id::text, version`,
		a.OrganisationID, published.Name, published.ID)
	if err != nil {
		return err
	}
	type old struct {
		id      string
		version int
	}
	var replaced []old
	for rows.Next() {
		var o old
		if err := rows.Scan(&o.id, &o.version); err != nil {
			rows.Close()
			return err
		}
		replaced = append(replaced, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range replaced {
		if err := s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "runbook_template.archived",
			TargetType: "runbook_template", TargetID: o.id,
			Metadata: map[string]any{"name": published.Name, "version": o.version, "replacedBy": published.ID},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (h *handlers) reviseRunbookTemplate(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.TemplateManage, "")
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := decodeForm(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var val v
	templateID := val.str(in, "templateId", strSpec{uuid: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	template, err := readRunbookTemplate(in)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.s.ReviseRunbookTemplate(ctx, a, *templateID, template)
	})
}
