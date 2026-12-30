package portal

// Client half of src/server/services/global-search.ts (clientSearch), used by
// the /portal page's "Search shared records" form. Copied here so the portal
// page does not depend on platform's /api/search being ported.
// TODO(platform): dedupe with platform's globalSearch at integration.

import (
	"context"
	"strings"

	"dingodocs/internal/db"
)

// SearchResult mirrors GlobalSearchResult.
type SearchResult struct {
	Type     string  `json:"type"`
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Subtitle *string `json:"subtitle"`
	Href     string  `json:"href"`
	Rank     float64 `json:"rank"`
}

// ClientSearch mirrors globalSearch for client roles (limit 30).
func (s *Service) ClientSearch(ctx context.Context, a Actor, rawQuery string) ([]SearchResult, error) {
	query := []rune(strings.TrimSpace(rawQuery))
	if len(query) > 200 {
		query = query[:200]
	}
	out := []SearchResult{}
	if len(query) < 2 {
		return out, nil
	}
	allowed, err := s.ListEngagements(ctx, a)
	if err != nil {
		return nil, err
	}
	if len(allowed) == 0 {
		return out, nil
	}
	ids := make([]string, len(allowed))
	for i, g := range allowed {
		ids[i] = g.ID
	}
	var args db.Args
	q, org, eids := db.SearchQuery(&args, string(query)), args.Add(a.OrganisationID), args.Add(ids)
	statuses := args.Add(visibleFindingStatuses)
	ev := evidenceAccessCondition("evidence", a.UserID, false, true, &args)
	limit := args.Add(30)
	in := ` = any(` + eids + `::uuid[])`
	sql := `with q as (select ` + q + ` query), results as (
  select 'engagement' type, e.id::text id, e.name title, e.reference||' · '||e.type subtitle, '/portal/engagements/'||e.id::text href, ts_rank(to_tsvector('simple',coalesce(e.name,'')||' '||coalesce(e.reference,'')||' '||coalesce(e.objectives,'')),q.query) rank from engagements e,q where e.organisation_id=` + org + ` and e.id` + in + ` and e.deleted_at is null and to_tsvector('simple',coalesce(e.name,'')||' '||coalesce(e.reference,'')||' '||coalesce(e.objectives,'')) @@ q.query
  union all select 'finding', f.id::text, f.identifier||' · '||f.title, f.severity::text||' · '||f.status::text, '/portal/engagements/'||f.engagement_id::text, ts_rank(to_tsvector('simple',coalesce(f.title,'')||' '||coalesce(f.identifier,'')||' '||coalesce(f.executive_summary,'')||' '||coalesce(f.remediation,'')),q.query) from findings f,q where f.organisation_id=` + org + ` and f.engagement_id` + in + ` and f.client_visible=true and f.published_at is not null and f.status::text = any(` + statuses + `) and f.deleted_at is null and to_tsvector('simple',coalesce(f.title,'')||' '||coalesce(f.identifier,'')||' '||coalesce(f.executive_summary,'')||' '||coalesce(f.remediation,'')) @@ q.query
  union all select 'scope', s.id::text, s.name, s.value, '/portal/engagements/'||s.engagement_id::text, ts_rank(to_tsvector('simple',coalesce(s.name,'')||' '||coalesce(s.value,'')||' '||coalesce(s.testing_restrictions,'')),q.query) from scope_items s join scope_versions sv on sv.id=s.scope_version_id and sv.organisation_id=s.organisation_id,q where s.organisation_id=` + org + ` and s.engagement_id` + in + ` and sv.status='approved' and sv.id=(select sv2.id from scope_versions sv2 where sv2.organisation_id=sv.organisation_id and sv2.engagement_id=sv.engagement_id and sv2.status='approved' order by sv2.version desc, sv2.id desc limit 1) and to_tsvector('simple',coalesce(s.name,'')||' '||coalesce(s.value,'')||' '||coalesce(s.testing_restrictions,'')) @@ q.query
  union all select 'evidence', evidence.id::text, evidence.original_filename, evidence.media_type, '/api/v1/evidence/'||evidence.id::text||'/preview', ts_rank(to_tsvector('simple',coalesce(evidence.original_filename,'')||' '||coalesce(evidence.media_type,'')||' '||coalesce(evidence.sha256,'')),q.query) from evidence join engagements ge on ge.id=evidence.engagement_id and ge.client_id=evidence.client_id and ge.organisation_id=evidence.organisation_id,q where evidence.organisation_id=` + org + ` and evidence.engagement_id` + in + ` and ` + ev + ` and to_tsvector('simple',coalesce(evidence.original_filename,'')||' '||coalesce(evidence.media_type,'')||' '||coalesce(evidence.sha256,'')) @@ q.query
  union all select 'report', rv.id::text, ` + issuedTitleSQL + `, ` + issuedStatusSQL + `, '/api/portal/reports/'||rv.id::text||'/preview', ts_rank(to_tsvector('simple',` + issuedTitleSQL + `),q.query) from reports r join report_versions rv on rv.report_id=r.id and rv.organisation_id=r.organisation_id join engagements ge on ge.id=r.engagement_id and ge.client_id=r.client_id and ge.organisation_id=r.organisation_id,q where r.organisation_id=` + org + ` and r.engagement_id` + in + ` and r.status <> 'archived' and rv.client_visible=true and rv.status in ('client_review','approved','published','superseded') and to_tsvector('simple',` + issuedTitleSQL + `) @@ q.query
  union all select 'task', t.id::text, t.title, t.status::text, '/portal/engagements/'||t.engagement_id::text, ts_rank(to_tsvector('simple',coalesce(t.title,'')||' '||coalesce(t.description,'')),q.query) from tasks t,q where t.organisation_id=` + org + ` and t.engagement_id` + in + ` and t.client_visible=true and to_tsvector('simple',coalesce(t.title,'')||' '||coalesce(t.description,'')) @@ q.query
) select type, id, title, subtitle, href, rank::float8 from results order by rank desc, title asc, type asc, id asc limit ` + limit
	rows, err := s.q(ctx).Query(ctx, sql, args.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r SearchResult
		if err := rows.Scan(&r.Type, &r.ID, &r.Title, &r.Subtitle, &r.Href, &r.Rank); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
