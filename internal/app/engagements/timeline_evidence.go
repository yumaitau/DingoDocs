package engagements

import (
	"context"
	"slices"
	"strings"

	"dingodocs/internal/apperr"
	"dingodocs/internal/db"
)

// Evidence files and recordings linked to operation log entries. A reader sees
// the links they may open; the rest are counted, never named.

const maxTimelineEvidence = 50

// TimelineEvidence is one linked file the reader may open.
type TimelineEvidence struct {
	ID        string `json:"id"`
	Filename  string `json:"filename"`
	MediaType string `json:"mediaType"`
	SHA256    string `json:"sha256"`
}

func (s *Service) evidenceViewer(ctx context.Context, a Actor, engagementID string) (userID string, canViewRestricted bool, err error) {
	canViewRestricted, err = s.actorCanViewRestricted(ctx, a, engagementID)
	if a.ServiceAccountID == "" {
		userID = a.UserID
	}
	return userID, canViewRestricted, err
}

// completeTimeline adds linked evidence and the rules comparison to entries
// of one engagement.
func (s *Service) completeTimeline(ctx context.Context, a Actor, engagementID string, rules []Rules, entries []TimelineEvent) error {
	if len(entries) == 0 {
		return nil
	}
	userID, canViewRestricted, err := s.evidenceViewer(ctx, a, engagementID)
	if err != nil {
		return err
	}
	ids := make([]string, len(entries))
	index := make(map[string]*TimelineEvent, len(entries))
	for i := range entries {
		entries[i].Evidence = []TimelineEvidence{}
		check := checkRules(rules, entries[i])
		entries[i].RulesCheck = &check
		ids[i] = entries[i].ID
		index[entries[i].ID] = &entries[i]
	}
	var args db.Args
	visible := s.evidenceAccessSQL(userID, canViewRestricted, "ev", &args)
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select l.timeline_event_id::text, ev.id::text, ev.original_filename, ev.media_type, ev.sha256,
coalesce(`+visible+`, false)
from timeline_event_evidence l join evidence ev on ev.id = l.evidence_id and ev.organisation_id = l.organisation_id
where l.organisation_id = `+args.Add(a.OrganisationID)+` and l.timeline_event_id = any(`+args.Add(ids)+`::uuid[])
order by ev.original_filename asc, ev.id asc`, args.Values()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var entryID string
		var file TimelineEvidence
		var ok bool
		if err := rows.Scan(&entryID, &file.ID, &file.Filename, &file.MediaType, &file.SHA256, &ok); err != nil {
			return err
		}
		if ok {
			index[entryID].Evidence = append(index[entryID].Evidence, file)
		} else {
			index[entryID].UnavailableEvidence++
		}
	}
	return rows.Err()
}

// setTimelineEvidence replaces the links the actor can see and returns the
// links before and after. Links the actor cannot see stay as they are, and a
// link that is already there needs no access to keep.
func (s *Service) setTimelineEvidence(ctx context.Context, a Actor, engagementID, entryID string, wanted []string) (before, after []string, err error) {
	q := s.d.DB.Q(ctx)
	userID, canViewRestricted, err := s.evidenceViewer(ctx, a, engagementID)
	if err != nil {
		return nil, nil, err
	}
	var args db.Args
	visible := s.evidenceAccessSQL(userID, canViewRestricted, "ev", &args)
	rows, err := q.Query(ctx, `select ev.id::text, coalesce(`+visible+`, false) from timeline_event_evidence l
join evidence ev on ev.id = l.evidence_id and ev.organisation_id = l.organisation_id
where l.organisation_id = `+args.Add(a.OrganisationID)+` and l.timeline_event_id = `+args.Add(entryID), args.Values()...)
	if err != nil {
		return nil, nil, err
	}
	next := map[string]bool{}
	for rows.Next() {
		var id string
		var ok bool
		if err := rows.Scan(&id, &ok); err != nil {
			rows.Close()
			return nil, nil, err
		}
		before = append(before, id)
		if !ok {
			next[id] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var added []string
	for _, id := range wanted {
		id = strings.ToLower(id)
		if next[id] {
			continue
		}
		next[id] = true
		if !slices.Contains(before, id) {
			added = append(added, id)
		}
	}
	if len(next) > maxTimelineEvidence {
		return nil, nil, apperr.ValidationField("evidenceIds", "Link at most 50 files to one entry")
	}
	if len(added) > 0 {
		var args db.Args
		var n int
		if err := q.QueryRow(ctx, `select count(*)::int from evidence ev where `+db.And(
			"ev.organisation_id = "+args.Add(a.OrganisationID), "ev.engagement_id = "+args.Add(engagementID),
			"ev.id = any("+args.Add(added)+"::uuid[])", s.evidenceAccessSQL(userID, canViewRestricted, "ev", &args)), args.Values()...).Scan(&n); err != nil {
			return nil, nil, err
		}
		if n != len(added) {
			return nil, nil, apperr.ValidationField("evidenceIds", "A linked file is not available in this engagement")
		}
	}
	for id := range next {
		after = append(after, id)
	}
	slices.Sort(before)
	slices.Sort(after)
	if slices.Equal(before, after) {
		return before, after, nil
	}
	if _, err := q.Exec(ctx, `delete from timeline_event_evidence where organisation_id = $1 and timeline_event_id = $2 and not (evidence_id = any($3::uuid[]))`,
		a.OrganisationID, entryID, nonNil(after)); err != nil {
		return nil, nil, err
	}
	_, err = q.Exec(ctx, `insert into timeline_event_evidence (organisation_id, timeline_event_id, evidence_id, created_by)
select $1, $2, unnest($3::uuid[]), $4 on conflict do nothing`, a.OrganisationID, entryID, nonNil(added), a.UserID)
	return before, after, err
}

func (s *Service) engagementRules(ctx context.Context, organisationID, engagementID string) ([]Rules, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select `+rulesColumns+` from rules_of_engagement where organisation_id = $1 and engagement_id = $2
order by version desc, id desc`, organisationID, engagementID)
	return collect(rows, err, scanRules)
}
