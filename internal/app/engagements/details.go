package engagements

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

const errReferenceTaken = "An engagement with this reference already exists"

// nextReference returns the next free ENG-<year>-<number> for the
// organisation. The lock lasts until the transaction ends, so two engagements
// created together get different numbers.
func (s *Service) nextReference(ctx context.Context, organisationID, startDate string) (string, error) {
	year := strconv.Itoa(time.Now().Year())
	if d, err := time.Parse("2006-01-02", startDate); err == nil {
		year = strconv.Itoa(d.Year())
	}
	q := s.d.DB.Q(ctx)
	if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended('engagement-reference:' || $1, 0))`, organisationID); err != nil {
		return "", err
	}
	var next int
	err := q.QueryRow(ctx, `select coalesce(max(substring(reference from '^ENG-' || $2 || '-([0-9]{1,6})$')::int), 0) + 1
from engagements where organisation_id = $1`, organisationID, year).Scan(&next)
	return fmt.Sprintf("ENG-%s-%03d", year, next), err
}

// DetailsInput is everything about an engagement that its managers can edit.
type DetailsInput struct {
	EngagementID                                       string
	Version                                            int
	Name, Reference, Type, SecurityClassification      string
	StartDate, EndDate, ReportingDeadline              *string
	Objectives, Assumptions, Constraints, Dependencies *string
}

func (d DetailsInput) values() map[string]any {
	return map[string]any{
		"name": d.Name, "reference": d.Reference, "type": d.Type, "securityClassification": d.SecurityClassification,
		"startDate": deref(d.StartDate), "endDate": deref(d.EndDate), "reportingDeadline": deref(d.ReportingDeadline),
		"objectives": deref(d.Objectives), "assumptions": deref(d.Assumptions), "constraints": deref(d.Constraints), "dependencies": deref(d.Dependencies),
	}
}

// UpdateDetails saves an engagement's details. It refuses a form opened before
// someone else's change, which would otherwise undo it.
func (s *Service) UpdateDetails(ctx context.Context, a Actor, in DetailsInput) error {
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		e, err := s.requireEngagementWithLock(ctx, a, in.EngagementID, false, " for update")
		if err != nil {
			return err
		}
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.EngagementEdit, in.EngagementID); err != nil {
			return err
		}
		if e.Version != in.Version {
			return errTransition("Engagement changed; reload and try again")
		}
		date := func(d *db.Date) *string {
			if d == nil {
				return nil
			}
			text := d.String()
			return &text
		}
		before := DetailsInput{Name: e.Name, Reference: e.Reference, Type: e.Type, SecurityClassification: e.SecurityClassification,
			StartDate: date(e.StartDate), EndDate: date(e.EndDate), ReportingDeadline: date(e.ReportingDeadline),
			Objectives: e.Objectives, Assumptions: e.Assumptions, Constraints: e.Constraints, Dependencies: e.Dependencies}.values()
		previous, changed := map[string]any{}, map[string]any{}
		for key, value := range in.values() {
			if value != before[key] {
				previous[key], changed[key] = before[key], value
			}
		}
		if len(changed) == 0 {
			return nil
		}
		if _, err := s.d.DB.Q(ctx).Exec(ctx, `update engagements set name = $3, reference = $4, type = $5, security_classification = $6,
start_date = $7, end_date = $8, reporting_deadline = $9, objectives = $10, assumptions = $11, constraints = $12, dependencies = $13,
version = version + 1, updated_at = now() where id = $1 and organisation_id = $2`,
			in.EngagementID, a.OrganisationID, in.Name, in.Reference, in.Type, in.SecurityClassification, in.StartDate, in.EndDate, in.ReportingDeadline,
			in.Objectives, in.Assumptions, in.Constraints, in.Dependencies); err != nil {
			if db.IsUniqueViolation(err) {
				return errTransition(errReferenceTaken)
			}
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement.updated",
			TargetType: "engagement", TargetID: in.EngagementID, PreviousValues: previous, NewValues: changed,
		})
	})
	if err != nil {
		return err
	}
	// Dates feed the health score.
	_, err = s.refreshHealth(ctx, a.OrganisationID, in.EngagementID)
	return err
}

func (h *handlers) updateEngagementDetails(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.EngagementEdit)
	if !good {
		return
	}
	var val v
	name := val.str(in, "name", strSpec{trim: true, min: 3, max: 160})
	reference := val.str(in, "reference", strSpec{trim: true, min: 2, max: 80})
	typ := val.str(in, "type", strSpec{trim: true, min: 3, max: 100})
	classification := val.str(in, "securityClassification", strSpec{trim: true, min: 2, max: 80})
	version := val.coerceInt(in, "version", 0, 1, 1<<31-1)
	date := func(key string) *string {
		if emptyToNil(val.str(in, key, strSpec{trim: true, max: 10, optional: true})) == nil {
			return nil
		}
		return val.str(in, key, strSpec{date: true})
	}
	start, end, deadline := date("startDate"), date("endDate"), date("reportingDeadline")
	if start != nil && end != nil && *end < *start {
		val.add([]any{"endDate"}, "custom", "End date must be on or after start date")
	}
	text := func(key string) *string { return emptyToNil(val.str(in, key, optionalTextSpec)) }
	details := DetailsInput{
		EngagementID: id, Version: version, StartDate: start, EndDate: end, ReportingDeadline: deadline,
		Objectives: text("objectives"), Assumptions: text("assumptions"), Constraints: text("constraints"), Dependencies: text("dependencies"),
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	details.Name, details.Reference, details.Type, details.SecurityClassification = *name, *reference, *typ, *classification
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error { return h.s.UpdateDetails(ctx, a, details) })
}

// chosenReference reads the optional reference on the new engagement form.
func chosenReference(val *v, in input) string {
	reference := deref(val.str(in, "reference", strSpec{trim: true, max: 80, optional: true}))
	if len([]rune(reference)) == 1 {
		val.add([]any{"reference"}, "too_small", "Reference must be at least 2 characters")
	}
	return reference
}
