package engagements

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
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

// UpdateDetails applies edit to an engagement's details and saves them. With a
// version, it refuses an edit that started before someone else's change, which
// would otherwise undo it.
func (s *Service) UpdateDetails(ctx context.Context, a Actor, engagementID string, version *int, edit func(*DetailsInput)) (Engagement, error) {
	var out Engagement
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		e, err := s.requireEngagementWithLock(ctx, a, engagementID, false, " for update")
		if err != nil {
			return err
		}
		if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.EngagementEdit, engagementID); err != nil {
			return err
		}
		if version != nil && e.Version != *version {
			return errTransition("Engagement changed; reload and try again")
		}
		out = e
		in := detailsOf(e)
		before := in.values()
		edit(&in)
		if in.StartDate != nil && in.EndDate != nil && *in.EndDate < *in.StartDate {
			return apperr.Validation(apperr.Issue{Code: "custom", Path: []any{"endDate"}, Message: "End date must be on or after start date"})
		}
		previous, changed := map[string]any{}, map[string]any{}
		for key, value := range in.values() {
			if value != before[key] {
				previous[key], changed[key] = before[key], value
			}
		}
		if len(changed) == 0 {
			return nil
		}
		out, err = scanEngagement(s.d.DB.Q(ctx).QueryRow(ctx, `update engagements e set name = $3, reference = $4, type = $5, security_classification = $6,
start_date = $7, end_date = $8, reporting_deadline = $9, objectives = $10, assumptions = $11, constraints = $12, dependencies = $13,
version = e.version + 1, updated_at = now() where e.id = $1 and e.organisation_id = $2 returning `+engagementColumns,
			engagementID, a.OrganisationID, in.Name, in.Reference, in.Type, in.SecurityClassification, in.StartDate, in.EndDate, in.ReportingDeadline,
			in.Objectives, in.Assumptions, in.Constraints, in.Dependencies))
		if db.IsUniqueViolation(err) {
			return errTransition(errReferenceTaken)
		}
		if err != nil {
			return err
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "engagement.updated",
			TargetType: "engagement", TargetID: engagementID, PreviousValues: previous, NewValues: changed,
		})
	})
	if err != nil {
		return Engagement{}, err
	}
	// Dates feed the health score.
	scored, err := s.refreshHealth(ctx, a.OrganisationID, engagementID)
	if err != nil {
		return Engagement{}, err
	}
	if scored != nil {
		out.Health, out.Progress, out.UpdatedAt = scored.Health, scored.Progress, db.Time{Time: scored.UpdatedAt}
	}
	return out, nil
}

func detailsOf(e Engagement) DetailsInput {
	date := func(d *db.Date) *string {
		if d == nil {
			return nil
		}
		text := d.String()
		return &text
	}
	return DetailsInput{
		Name: e.Name, Reference: e.Reference, Type: e.Type, SecurityClassification: e.SecurityClassification,
		StartDate: date(e.StartDate), EndDate: date(e.EndDate), ReportingDeadline: date(e.ReportingDeadline),
		Objectives: e.Objectives, Assumptions: e.Assumptions, Constraints: e.Constraints, Dependencies: e.Dependencies,
	}
}

// updateEngagementV1 is PATCH /api/v1/engagements/{id}. Absent fields are
// unchanged and an explicit null clears a date or a text.
func (h *handlers) updateEngagementV1(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := h.d.Auth.APIRead(w, r, "engagements:write"); err != nil {
		h.v1Error(w, r, err)
		return
	}
	if err := uuidParam(id); err != nil {
		h.v1Error(w, r, err)
		return
	}
	actor, err := h.d.Auth.APIWrite(w, r, "engagements:write", authz.EngagementEdit, id)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	if actor.UserID == "" {
		h.v1Error(w, r, errNoOwner())
		return
	}
	in, err := decodeInput(r, false)
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	var val v
	var edits []func(*DetailsInput)
	required := func(key string, max int, field func(*DetailsInput) *string) {
		if !in.has(key) {
			return
		}
		if text := val.str(in, key, strSpec{trim: true, min: 2, max: max}); text != nil {
			edits = append(edits, func(d *DetailsInput) { *field(d) = *text })
		}
	}
	nullable := func(key string, spec strSpec, field func(*DetailsInput) **string) {
		if patch := val.nullableStr(in, key, spec); patch.set {
			edits = append(edits, func(d *DetailsInput) { *field(d) = emptyToNil(patch.value) })
		}
	}
	required("name", 200, func(d *DetailsInput) *string { return &d.Name })
	required("reference", 80, func(d *DetailsInput) *string { return &d.Reference })
	required("type", 120, func(d *DetailsInput) *string { return &d.Type })
	required("securityClassification", 80, func(d *DetailsInput) *string { return &d.SecurityClassification })
	date := strSpec{date: true}
	nullable("startDate", date, func(d *DetailsInput) **string { return &d.StartDate })
	nullable("endDate", date, func(d *DetailsInput) **string { return &d.EndDate })
	nullable("reportingDeadline", date, func(d *DetailsInput) **string { return &d.ReportingDeadline })
	nullable("objectives", optionalTextSpec, func(d *DetailsInput) **string { return &d.Objectives })
	nullable("assumptions", optionalTextSpec, func(d *DetailsInput) **string { return &d.Assumptions })
	nullable("constraints", optionalTextSpec, func(d *DetailsInput) **string { return &d.Constraints })
	nullable("dependencies", optionalTextSpec, func(d *DetailsInput) **string { return &d.Dependencies })
	var version *int
	if in.has("version") {
		n := val.coerceInt(in, "version", 0, 1, 1<<31-1)
		version = &n
	}
	if len(val.issues) == 0 && len(edits) == 0 {
		val.add([]any{}, "custom", "Provide at least one field to update")
	}
	if err := val.err(); err != nil {
		h.v1Error(w, r, err)
		return
	}
	var out Engagement
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, actor, id); err != nil {
			return err
		}
		out, err = h.s.UpdateDetails(ctx, actorOf(actor), id, version, func(d *DetailsInput) {
			for _, edit := range edits {
				edit(d)
			}
		})
		return err
	})
	if err != nil {
		h.v1Error(w, r, err)
		return
	}
	h.v1Write(w, 200, dataResponse{Data: out, RequestID: httpx.RequestIDOrNil(r)})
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
		StartDate: start, EndDate: end, ReportingDeadline: deadline,
		Objectives: text("objectives"), Assumptions: text("assumptions"), Constraints: text("constraints"), Dependencies: text("dependencies"),
	}
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	details.Name, details.Reference, details.Type, details.SecurityClassification = *name, *reference, *typ, *classification
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		_, err := h.s.UpdateDetails(ctx, a, id, &version, func(d *DetailsInput) { *d = details })
		return err
	})
}

// chosenReference reads the optional reference on the new engagement form.
func chosenReference(val *v, in input) string {
	reference := deref(val.str(in, "reference", strSpec{trim: true, max: 80, optional: true}))
	if len([]rune(reference)) == 1 {
		val.add([]any{"reference"}, "too_small", "Reference must be at least 2 characters")
	}
	return reference
}
