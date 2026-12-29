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
	if err := validateOplogFields(in); err != nil {
		return err
	}
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, in.EngagementID, false); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		var author, commands, operator, sourceHost, destHost, tool, cmdOut, detStatus, detNotes *string
		var phase, description, mappings string
		var occurred time.Time
		var endedAt *time.Time
		var ttd *int
		var visible bool
		err := q.QueryRow(ctx, `select consultant_id::text, occurred_at, ended_at, phase, operator, source_host, destination_host, tool,
description, commands, command_output, client_visible, attack_mappings::text, detection_status, detection_notes, time_to_detect_seconds
from timeline_events where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`,
			entryID, a.OrganisationID, in.EngagementID).Scan(&author, &occurred, &endedAt, &phase, &operator, &sourceHost,
			&destHost, &tool, &description, &commands, &cmdOut, &visible, &mappings, &detStatus, &detNotes, &ttd)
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
		var nextEnded *time.Time
		if in.EndedAt != nil {
			if endedAt != nil {
				t := sameMinute(*endedAt, *in.EndedAt)
				nextEnded = &t
			} else {
				t := *in.EndedAt
				nextEnded = &t
			}
			if nextEnded.Before(when) {
				if nextEnded.UTC().Truncate(time.Minute).Equal(when.UTC().Truncate(time.Minute)) {
					t := when
					nextEnded = &t
				} else {
					return errTransition("End time must not be earlier than occurred time")
				}
			}
		}
		parsed, err := json.Marshal(ParseAttackMappings(in.AttackMappings))
		if err != nil {
			return err
		}
		var newMappings string
		if err := q.QueryRow(ctx, `update timeline_events set occurred_at = $4, ended_at = $5, phase = $6, operator = $7,
source_host = $8, destination_host = $9, tool = $10, description = $11, commands = $12, command_output = $13,
client_visible = $14, attack_mappings = $15, detection_status = $16, detection_notes = $17, time_to_detect_seconds = $18
where id = $1 and organisation_id = $2 and engagement_id = $3 returning attack_mappings::text`,
			entryID, a.OrganisationID, in.EngagementID, when, nextEnded, in.Phase, emptyToNil(in.Operator),
			emptyToNil(in.SourceHost), emptyToNil(in.DestinationHost), emptyToNil(in.Tool), in.Description,
			emptyToNil(in.Commands), emptyToNil(in.CommandOutput), in.ClientVisible, json.RawMessage(parsed),
			emptyToNil(in.DetectionStatus), emptyToNil(in.DetectionNotes), in.TimeToDetectSeconds).Scan(&newMappings); err != nil {
			return err
		}
		stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
		stampOpt := func(t *time.Time) string {
			if t == nil {
				return ""
			}
			return stamp(*t)
		}
		intOpt := func(v *int) any {
			if v == nil {
				return nil
			}
			return *v
		}
		previous, changed := changedValues(
			map[string]any{
				"occurredAt": stamp(occurred), "endedAt": stampOpt(endedAt), "phase": phase,
				"operator": deref(operator), "sourceHost": deref(sourceHost), "destinationHost": deref(destHost),
				"tool": deref(tool), "description": description, "commands": deref(commands),
				"commandOutput": deref(cmdOut), "clientVisible": visible, "attackMappings": mappings,
				"detectionStatus": deref(detStatus), "detectionNotes": deref(detNotes), "timeToDetectSeconds": intOpt(ttd),
			},
			map[string]any{
				"occurredAt": stamp(when), "endedAt": stampOpt(nextEnded), "phase": in.Phase,
				"operator": deref(in.Operator), "sourceHost": deref(in.SourceHost), "destinationHost": deref(in.DestinationHost),
				"tool": deref(in.Tool), "description": in.Description, "commands": deref(in.Commands),
				"commandOutput": deref(in.CommandOutput), "clientVisible": in.ClientVisible, "attackMappings": newMappings,
				"detectionStatus": deref(in.DetectionStatus), "detectionNotes": deref(in.DetectionNotes), "timeToDetectSeconds": intOpt(in.TimeToDetectSeconds),
			})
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
	occurredAt, endedAt, phase, operator, sourceHost, destinationHost, tool, description, commands, commandOutput, mappings, visible, detectionStatus, detectionNotes, timeToDetectSeconds *string
}

func readTimelineFields(val *v, in input) timelineFields {
	return timelineFields{
		occurredAt:          val.str(in, "occurredAt", strSpec{local: true}),
		endedAt:             val.str(in, "endedAt", strSpec{local: true, literalEmpty: true, optional: true}),
		phase:               val.str(in, "phase", strSpec{trim: true, min: 2, max: 80}),
		operator:            val.str(in, "operator", strSpec{trim: true, max: 120, optional: true}),
		sourceHost:          val.str(in, "sourceHost", strSpec{trim: true, max: 240, optional: true}),
		destinationHost:     val.str(in, "destinationHost", strSpec{trim: true, max: 240, optional: true}),
		tool:                val.str(in, "tool", strSpec{trim: true, max: 120, optional: true}),
		description:         val.str(in, "description", textSpec),
		commands:            val.str(in, "commands", optionalTextSpec),
		commandOutput:       val.str(in, "commandOutput", optionalTextSpec),
		mappings:            val.str(in, "attackMappings", strSpec{trim: true, max: 2_000, optional: true}),
		visible:             val.str(in, "clientVisible", strSpec{optional: true}),
		detectionStatus:     val.str(in, "detectionStatus", strSpec{enum: DetectionStatuses, literalEmpty: true, optional: true}),
		detectionNotes:      val.str(in, "detectionNotes", optionalTextSpec),
		timeToDetectSeconds: val.str(in, "timeToDetectSeconds", strSpec{trim: true, max: 12, optional: true}),
	}
}

func (f timelineFields) input(engagementID, timeZone string) (TimelineInput, error) {
	occurred, err := ParseDateTimeInTimeZone(*f.occurredAt, timeZone)
	if err != nil {
		return TimelineInput{}, err
	}
	var endedAt *time.Time
	if s := deref(f.endedAt); s != "" {
		t, err := ParseDateTimeInTimeZone(s, timeZone)
		if err != nil {
			return TimelineInput{}, err
		}
		endedAt = &t
	}
	var ttd *int
	if s := deref(f.timeToDetectSeconds); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > maxTimeToDetectSeconds {
			return TimelineInput{}, errTransition("Time to detect must be an integer between 0 and 315360000 seconds")
		}
		ttd = &n
	}
	return TimelineInput{
		EngagementID:        engagementID,
		OccurredAt:          occurred,
		EndedAt:             endedAt,
		Phase:               *f.phase,
		Operator:            f.operator,
		SourceHost:          f.sourceHost,
		DestinationHost:     f.destinationHost,
		Tool:                f.tool,
		Description:         *f.description,
		Commands:            f.commands,
		CommandOutput:       f.commandOutput,
		AttackMappings:      deref(f.mappings),
		ClientVisible:       deref(f.visible) == "on",
		DetectionStatus:     f.detectionStatus,
		DetectionNotes:      f.detectionNotes,
		TimeToDetectSeconds: ttd,
	}, nil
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
