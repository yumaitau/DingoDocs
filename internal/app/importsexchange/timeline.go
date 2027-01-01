package importsexchange

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
)

var detectionOutcomes = map[string]bool{"detected": true, "alerted": true, "blocked": true, "missed": true, "not_tested": true}

// importBundleTimeline restores operation log entries and returns their new
// ids by source id. Entries arrive internal. One that already exists keeps its
// current text, so an old bundle cannot undo a correction.
func (s *service) importBundleTimeline(ctx context.Context, actor authz.Actor, bundle any, engagementIDMap map[string]string, writableEngagements map[string]bool, crossOrg bool, counts *ImportCounts) (map[string]string, error) {
	org, q, ids := actor.OrganisationID, s.d.DB.Q(ctx), map[string]string{}
	rows, err := jsIterate(scanner.Get(bundle, "timelineEvents"), "bundle.timelineEvents")
	if err != nil {
		return nil, err
	}
	members, err := jsIterate(scanner.Get(bundle, "members"), "bundle.members")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, member := range members {
		if name, ok := scanner.Get(member, "name").(string); ok {
			names[asUUID(scanner.Get(member, "userId"))] = name
		}
	}
	for i, row := range rows {
		id, err := field(row, "id")
		if err != nil {
			return nil, err
		}
		sourceID := asUUID(id)
		engagementID := engagementIDMap[asUUID(scanner.Get(row, "engagementId"))]
		if engagementID == "" || !writableEngagements[engagementID] {
			continue
		}
		targetID, err := s.resolveImportID(ctx, org, "timeline_events", sourceID, crossOrg)
		if err != nil {
			return nil, err
		}
		if targetID != sourceID && sourceID != "" {
			// The same entry of the same bundle gets the same id, so that
			// importing it again adds no second copy.
			targetID = uuid.NewSHA1(uuid.MustParse(engagementID), []byte(sourceID)).String()
		}
		g := func(k string) any { return scanner.Get(row, k) }
		occurred, err := dateOrNil(g("occurredAt"))
		if err != nil {
			return nil, err
		}
		if occurred == nil {
			return nil, apperr.Domain(fmt.Sprintf("Operation log entry %d in the bundle has no time. Nothing was imported", i+1))
		}
		ended, err := dateOrNil(g("endedAt"))
		if err != nil {
			return nil, err
		}
		if ended != nil && ended.Before(*occurred) {
			return nil, apperr.Domain(fmt.Sprintf("Operation log entry %d in the bundle ends before it starts. Nothing was imported", i+1))
		}
		created, err := dateOrNil(g("createdAt"))
		if err != nil {
			return nil, err
		}
		author := asUUID(g("consultantId"))
		operator := nullableText(g("operator"))
		if operator == nil || operator == "" {
			if name := names[author]; name != "" {
				operator = name
			}
		}
		// The author is a login here only if they belong to this organisation.
		var consultant *string
		if author != "" && !crossOrg {
			if err := q.QueryRow(ctx, `select (select user_id::text from organisation_members where organisation_id = $1 and user_id = $2 limit 1)`, org, author).Scan(&consultant); err != nil {
				return nil, err
			}
		}
		detection, _ := g("detectionStatus").(string)
		if !detectionOutcomes[detection] {
			detection = ""
		}
		var seconds *int
		if n, ok := g("timeToDetectSeconds").(float64); ok && n >= 0 && n <= 315_360_000 {
			v := int(n)
			seconds = &v
		}
		mappings := []string{}
		if list, ok := g("attackMappings").([]any); ok {
			for _, item := range list {
				if text, ok := item.(string); ok && len(mappings) < 20 {
					mappings = append(mappings, text)
				}
			}
		}
		encoded, err := json.Marshal(mappings)
		if err != nil {
			return nil, err
		}
		tag, err := q.Exec(ctx, `insert into timeline_events (id, organisation_id, engagement_id, occurred_at, ended_at, phase, operator,
  source_host, destination_host, tool, description, commands, command_output, consultant_id, attack_mappings,
  detection_status, detection_notes, time_to_detect_seconds, client_visible, created_at)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15::jsonb, nullif($16, ''), $17, $18, false, coalesce($19, now()))
on conflict (id) do nothing`,
			targetID, org, engagementID, occurred, ended, textOr(g("phase"), "Oplog"), operator,
			nullableText(g("sourceHost")), nullableText(g("destinationHost")), nullableText(g("tool")),
			textOr(g("description"), "No description in the imported entry"), nullableText(g("commands")), nullableText(g("commandOutput")), consultant,
			string(encoded), detection, nullableText(g("detectionNotes")), seconds, created)
		if err != nil {
			return nil, err
		}
		if sourceID != "" {
			ids[sourceID] = targetID
		}
		counts.TimelineEvents += int(tag.RowsAffected())
	}
	return ids, nil
}
