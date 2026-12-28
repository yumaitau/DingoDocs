package engagements

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Corrections to timeline events, time entries and opportunities. Each keeps
// the rule for removing the record, and audits what it said before.

func registerRecordEdits(r app.Router, h *handlers) {
	r.App.Post(pagePrefix+"/engagements/{id}/update-timeline-entry", detached(h.updateTimelineEntry))
	r.App.Post(pagePrefix+"/engagements/{id}/update-time-entry", detached(h.updateTimeEntry))
	r.App.Post(pagePrefix+"/update-opportunity", detached(h.updateOpportunity))
}

// sameMinute keeps a stored time when the form, which has no seconds, sends
// the same minute back.
func sameMinute(stored, sent time.Time) time.Time {
	if stored.Truncate(time.Minute).Equal(sent) {
		return stored
	}
	return sent
}

// changedValues splits two sets of values into what changed, before and after.
func changedValues(before, after map[string]any) (previous, changed map[string]any) {
	previous, changed = map[string]any{}, map[string]any{}
	for key, value := range after {
		if value != before[key] {
			previous[key], changed[key] = before[key], value
		}
	}
	return previous, changed
}

// requireRecordEditor lets the author correct their own record with
// scope:manage, and anyone else's needs engagement:edit.
func (s *Service) requireRecordEditor(ctx context.Context, a Actor, engagementID string, authorID *string) error {
	required := authz.EngagementEdit
	if authorID != nil && *authorID == a.UserID {
		required = authz.ScopeManage
	}
	_, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, required, engagementID)
	return err
}

// UpdateTimelineEntry corrects a timeline event.
func (s *Service) UpdateTimelineEntry(ctx context.Context, a Actor, entryID string, in TimelineInput) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var author, commands *string
		var phase, description, mappings string
		var occurred time.Time
		var visible bool
		err := q.QueryRow(ctx, `select consultant_id::text, occurred_at, phase, description, commands, client_visible, attack_mappings::text
from timeline_events where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`,
			entryID, a.OrganisationID, in.EngagementID).Scan(&author, &occurred, &phase, &description, &commands, &visible, &mappings)
		if db.IsNoRows(err) {
			return apperr.NotFound("Timeline event was not found")
		}
		if err != nil {
			return err
		}
		if err := s.requireRecordEditor(ctx, a, in.EngagementID, author); err != nil {
			return err
		}
		if visible || in.ClientVisible {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, in.EngagementID); err != nil {
				return err
			}
		}
		when := sameMinute(occurred, in.OccurredAt)
		parsed, err := json.Marshal(ParseAttackMappings(in.AttackMappings))
		if err != nil {
			return err
		}
		var newMappings string
		if err := q.QueryRow(ctx, `update timeline_events set occurred_at = $4, phase = $5, description = $6, commands = $7, client_visible = $8, attack_mappings = $9
where id = $1 and organisation_id = $2 and engagement_id = $3 returning attack_mappings::text`,
			entryID, a.OrganisationID, in.EngagementID, when, in.Phase, in.Description, emptyToNil(in.Commands), in.ClientVisible, json.RawMessage(parsed)).Scan(&newMappings); err != nil {
			return err
		}
		stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
		previous, changed := changedValues(
			map[string]any{"occurredAt": stamp(occurred), "phase": phase, "description": description, "commands": deref(commands), "clientVisible": visible, "attackMappings": mappings},
			map[string]any{"occurredAt": stamp(when), "phase": in.Phase, "description": in.Description, "commands": deref(in.Commands), "clientVisible": in.ClientVisible, "attackMappings": newMappings})
		if len(changed) == 0 {
			return nil
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "timeline.entry.updated", TargetType: "timeline_event", TargetID: entryID,
			PreviousValues: previous, NewValues: changed, Metadata: map[string]any{"engagementId": in.EngagementID},
		})
	})
}

// UpdateTimeEntry corrects logged time. It stays against the person who
// logged it.
func (s *Service) UpdateTimeEntry(ctx context.Context, a Actor, entryID string, in TimeInput) error {
	hours := jsNumber(in.Hours)
	fixed := strconv.FormatFloat(hours, 'f', 2, 64)
	if math.IsNaN(hours) || math.IsInf(hours, 0) || hours <= 0 || hours > 24 || fixed == "0.00" {
		return errTransition("Hours must be greater than 0 and at most 24")
	}
	billable := in.Billable == nil || *in.Billable
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var owner, category, oldHours string
		var description *string
		var started time.Time
		var wasBillable bool
		err := q.QueryRow(ctx, `select user_id::text, category, hours::numeric(10,2)::text, description, started_at, billable from time_entries
where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`, entryID, a.OrganisationID, in.EngagementID).
			Scan(&owner, &category, &oldHours, &description, &started, &wasBillable)
		if db.IsNoRows(err) {
			return apperr.NotFound("Time entry was not found")
		}
		if err != nil {
			return err
		}
		if err := s.requireRecordEditor(ctx, a, in.EngagementID, &owner); err != nil {
			return err
		}
		when := sameMinute(started, in.StartedAt)
		if _, err := q.Exec(ctx, `update time_entries set category = $4, hours = $5::numeric, description = $6, started_at = $7, billable = $8
where id = $1 and organisation_id = $2 and engagement_id = $3`,
			entryID, a.OrganisationID, in.EngagementID, in.Category, fixed, emptyToNil(in.Description), when, billable); err != nil {
			return err
		}
		stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
		previous, changed := changedValues(
			map[string]any{"category": category, "hours": oldHours, "description": deref(description), "startedAt": stamp(started), "billable": wasBillable},
			map[string]any{"category": in.Category, "hours": fixed, "description": deref(in.Description), "startedAt": stamp(when), "billable": billable})
		if len(changed) == 0 {
			return nil
		}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "time_entry.updated", TargetType: "time_entry", TargetID: entryID,
			PreviousValues: previous, NewValues: changed, Metadata: map[string]any{"engagementId": in.EngagementID, "userId": owner},
		})
	})
}

func (h *handlers) updateTimelineEntry(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	entryID := val.str(in, "entryId", strSpec{uuid: true})
	fields := readTimelineFields(&val, in)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	input, err := fields.input(id, actor.TimeZone)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error { return h.s.UpdateTimelineEntry(ctx, a, *entryID, input) })
}

func (h *handlers) updateTimeEntry(w http.ResponseWriter, r *http.Request) {
	actor, id, in, good := h.workspaceAction(w, r, authz.ScopeManage)
	if !good {
		return
	}
	var val v
	entryID := val.str(in, "entryId", strSpec{uuid: true})
	fields := readTimeFields(&val, in)
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	input, err := fields.input(id, actor.TimeZone)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error { return h.s.UpdateTimeEntry(ctx, a, *entryID, input) })
}

type timelineFields struct {
	occurredAt, phase, description, commands, mappings, visible *string
}

func readTimelineFields(val *v, in input) timelineFields {
	return timelineFields{
		occurredAt:  val.str(in, "occurredAt", strSpec{local: true}),
		phase:       val.str(in, "phase", strSpec{trim: true, min: 2, max: 80}),
		description: val.str(in, "description", textSpec),
		commands:    val.str(in, "commands", optionalTextSpec),
		mappings:    val.str(in, "attackMappings", strSpec{trim: true, max: 2_000, optional: true}),
		visible:     val.str(in, "clientVisible", strSpec{optional: true}),
	}
}

func (f timelineFields) input(engagementID, timeZone string) (TimelineInput, error) {
	occurred, err := ParseDateTimeInTimeZone(*f.occurredAt, timeZone)
	return TimelineInput{
		EngagementID: engagementID, OccurredAt: occurred, Phase: *f.phase, Description: *f.description, Commands: f.commands,
		AttackMappings: deref(f.mappings), ClientVisible: deref(f.visible) == "on",
	}, err
}

type timeFields struct {
	category, hours, description, startedAt, billable *string
}

func readTimeFields(val *v, in input) timeFields {
	return timeFields{
		category:    val.str(in, "category", strSpec{trim: true, min: 2, max: 80}),
		hours:       val.str(in, "hours", strSpec{pattern: hoursPattern}),
		description: val.str(in, "description", optionalTextSpec),
		startedAt:   val.str(in, "startedAt", strSpec{local: true}),
		billable:    val.str(in, "billable", strSpec{optional: true}),
	}
}

func (f timeFields) input(engagementID, timeZone string) (TimeInput, error) {
	started, err := ParseDateTimeInTimeZone(*f.startedAt, timeZone)
	billable := deref(f.billable) == "on"
	return TimeInput{EngagementID: engagementID, Category: *f.category, Hours: *f.hours, Description: f.description, StartedAt: started, Billable: &billable}, err
}

// updateOpportunity changes everything about an opportunity but its stage,
// which has its own control.
func (h *handlers) updateOpportunity(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.EngagementCreate, "")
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
	id := val.str(in, "opportunityId", strSpec{uuid: true})
	name := val.str(in, "name", strSpec{trim: true, min: 2, max: 160})
	clientID := val.str(in, "clientId", strSpec{uuid: true, literalEmpty: true, optional: true})
	value := val.str(in, "value", strSpec{trim: true, max: 80, optional: true})
	sow := val.str(in, "sowTemplate", strSpec{trim: true, max: 20_000, optional: true})
	if err := val.err(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.finish(w, r, actor, func(ctx context.Context, a Actor) error {
		return h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var args db.Args
			idArg, orgArg := args.Add(*id), args.Add(actor.OrganisationID)
			conds := []string{"o.id = " + idArg, "o.organisation_id = " + orgArg, "o.deleted_at is null", "(o.client_id is null or c.id is not null)"}
			if vis := authz.ClientVisibility(actor, "o.client_id", &args); vis != "" {
				conds = append(conds, "(o.client_id is null or "+vis+")")
			}
			var oldName string
			var oldClient, oldValue, oldSow *string
			err := q.QueryRow(ctx, `select o.name, o.client_id::text, o.value, o.sow_template from opportunities o
left join clients c on c.id = o.client_id and c.organisation_id = `+orgArg+` and c.deleted_at is null
where `+db.And(conds...)+` limit 1 for update of o`, args.Values()...).Scan(&oldName, &oldClient, &oldValue, &oldSow)
			if db.IsNoRows(err) {
				return errPlain("Opportunity not found")
			}
			if err != nil {
				return err
			}
			if next := deref(clientID); next != "" && next != deref(oldClient) {
				if err := h.requireClient(ctx, actor, next); err != nil {
					return err
				}
			}
			previous, changed := changedValues(
				map[string]any{"name": oldName, "clientId": deref(oldClient), "value": deref(oldValue), "sowTemplate": deref(oldSow)},
				map[string]any{"name": *name, "clientId": deref(clientID), "value": deref(value), "sowTemplate": deref(sow)})
			if len(changed) == 0 {
				return nil
			}
			if _, err := q.Exec(ctx, `update opportunities set name = $3, client_id = $4, value = $5, sow_template = $6 where id = $1 and organisation_id = $2`,
				*id, actor.OrganisationID, *name, emptyToNil(clientID), emptyToNil(value), emptyToNil(sow)); err != nil {
				return err
			}
			return h.s.record(ctx, auditInput{
				OrganisationID: actor.OrganisationID, ActorID: a.UserID, Action: "opportunity.updated", TargetType: "opportunity", TargetID: *id,
				PreviousValues: previous, NewValues: changed,
			})
		})
	})
}
