package engagements

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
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

// timelineValues is what the audit history keeps of an entry.
func timelineValues(e TimelineEvent, evidenceIDs []string) map[string]any {
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	ended, ttd := "", any(nil)
	if e.EndedAt != nil {
		ended = stamp(e.EndedAt.Time)
	}
	if e.TimeToDetectSeconds != nil {
		ttd = *e.TimeToDetectSeconds
	}
	return map[string]any{
		"occurredAt": stamp(e.OccurredAt.Time), "endedAt": ended, "phase": e.Phase,
		"operator": deref(e.Operator), "sourceHost": deref(e.SourceHost), "destinationHost": deref(e.DestinationHost),
		"tool": deref(e.Tool), "description": e.Description, "commands": deref(e.Commands),
		"commandOutput": deref(e.CommandOutput), "clientVisible": e.ClientVisible, "attackMappings": string(e.AttackMappings),
		"detectionStatus": deref(e.DetectionStatus), "detectionNotes": deref(e.DetectionNotes), "timeToDetectSeconds": ttd,
		"evidenceIds": strings.Join(evidenceIDs, ", "),
	}
}

func timelineEvidenceIDs(ctx context.Context, q db.Querier, organisationID, entryID string) ([]string, error) {
	var ids []string
	err := q.QueryRow(ctx, `select coalesce(array_agg(evidence_id::text order by evidence_id::text), '{}') from timeline_event_evidence
where timeline_event_id = $1 and organisation_id = $2`, entryID, organisationID).Scan(&ids)
	return ids, err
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
		stored, err := scanTimeline(q.QueryRow(ctx, `select `+timelineColumns+` from timeline_events
where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`, entryID, a.OrganisationID, in.EngagementID))
		if db.IsNoRows(err) {
			return apperr.NotFound("Timeline event was not found")
		}
		if err != nil {
			return err
		}
		if err := s.requireRecordEditor(ctx, a, in.EngagementID, stored.ConsultantID); err != nil {
			return err
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != stored.Version {
			return errTransition("This entry changed in another window. Copy your text, reload, and add it again.")
		}
		if stored.ClientVisible || in.ClientVisible {
			if _, err := s.d.Checker.RequireActorPermission(ctx, a.UserID, a.OrganisationID, authz.FindingApprove, in.EngagementID); err != nil {
				return err
			}
		}
		when := sameMinute(stored.OccurredAt.Time, in.OccurredAt)
		var nextEnded *time.Time
		if in.EndedAt != nil {
			if stored.EndedAt != nil {
				t := sameMinute(stored.EndedAt.Time, *in.EndedAt)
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
		linked, err := timelineEvidenceIDs(ctx, q, a.OrganisationID, entryID)
		if err != nil {
			return err
		}
		relinked := linked
		if in.EvidenceIDs != nil {
			if _, relinked, err = s.setTimelineEvidence(ctx, a, in.EngagementID, entryID, *in.EvidenceIDs); err != nil {
				return err
			}
		}
		next, err := scanTimeline(q.QueryRow(ctx, `update timeline_events set occurred_at = $4, ended_at = $5, phase = $6, operator = $7,
source_host = $8, destination_host = $9, tool = $10, description = $11, commands = $12, command_output = $13,
client_visible = $14, attack_mappings = $15, detection_status = $16, detection_notes = $17, time_to_detect_seconds = $18,
version = version + 1
where id = $1 and organisation_id = $2 and engagement_id = $3 returning `+timelineColumns,
			entryID, a.OrganisationID, in.EngagementID, when, nextEnded, in.Phase, emptyToNil(in.Operator),
			emptyToNil(in.SourceHost), emptyToNil(in.DestinationHost), emptyToNil(in.Tool), in.Description,
			emptyToNil(in.Commands), emptyToNil(in.CommandOutput), in.ClientVisible, json.RawMessage(parsed),
			emptyToNil(in.DetectionStatus), emptyToNil(in.DetectionNotes), in.TimeToDetectSeconds))
		if err != nil {
			return err
		}
		previous, changed := changedValues(timelineValues(stored, linked), timelineValues(next, relinked))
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
	occurredAt, endedAt, phase, operator, sourceHost, destinationHost, tool, description, commands, commandOutput, mappings, visible, detectionStatus, detectionNotes, timeToDetectSeconds, expectedVersion *string

	evidenceIDs *[]string
}

func readTimelineFields(val *v, in input) timelineFields {
	// A form sends nothing for a list with no ticks, so it marks the list as
	// present. Callers that do not mention files keep the links.
	var evidenceIDs *[]string
	if in.has("evidenceIds") || in.has("evidenceLinks") {
		ids := slices.DeleteFunc(in.all("evidenceIds"), func(id string) bool { return id == "" })
		if slices.ContainsFunc(ids, func(id string) bool { return !db.IsUUID(id) }) {
			val.add([]any{"evidenceIds"}, "invalid_format", "Invalid evidence identifier")
		}
		evidenceIDs = &ids
	}
	// The same limits as /api/v1 and the CSV import, so that every entry can
	// be corrected here.
	return timelineFields{
		evidenceIDs:         evidenceIDs,
		expectedVersion:     val.str(in, "expectedVersion", strSpec{trim: true, max: 12, optional: true}),
		occurredAt:          val.str(in, "occurredAt", strSpec{local: true}),
		endedAt:             val.str(in, "endedAt", strSpec{local: true, literalEmpty: true, optional: true}),
		phase:               val.str(in, "phase", strSpec{trim: true, min: 1, max: 120}),
		operator:            val.str(in, "operator", strSpec{trim: true, max: 120, optional: true}),
		sourceHost:          val.str(in, "sourceHost", strSpec{trim: true, max: 240, optional: true}),
		destinationHost:     val.str(in, "destinationHost", strSpec{trim: true, max: 240, optional: true}),
		tool:                val.str(in, "tool", strSpec{trim: true, max: 120, optional: true}),
		description:         val.str(in, "description", strSpec{trim: true, min: 1, max: 20_000}),
		commands:            val.str(in, "commands", strSpec{trim: true, max: 20_000, optional: true}),
		commandOutput:       val.str(in, "commandOutput", strSpec{trim: true, max: 20_000, optional: true}),
		mappings:            val.str(in, "attackMappings", strSpec{trim: true, max: 2_000, optional: true}),
		visible:             val.str(in, "clientVisible", strSpec{optional: true}),
		detectionStatus:     val.str(in, "detectionStatus", strSpec{enum: DetectionStatuses, literalEmpty: true, optional: true}),
		detectionNotes:      val.str(in, "detectionNotes", strSpec{trim: true, max: 20_000, optional: true}),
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
	var expected *int
	if s := deref(f.expectedVersion); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return TimelineInput{}, apperr.ValidationField("expectedVersion", "expectedVersion must be a positive integer")
		}
		expected = &n
	}
	return TimelineInput{
		EvidenceIDs:         f.evidenceIDs,
		ExpectedVersion:     expected,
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
