package platform

import (
	"context"
	"net/http"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Ports src/server/services/global-search.ts and src/app/api/search/route.ts.

// SearchResult mirrors GlobalSearchResult (key order: type,id,title,subtitle,href,rank).
type SearchResult struct {
	Type     string  `json:"type"`
	ID       string  `json:"id"`
	Title    *string `json:"title"`
	Subtitle *string `json:"subtitle"`
	Href     string  `json:"href"`
	Rank     float32 `json:"rank"`
}

// evidenceAccessCondition is a copy of evidenceAccessCondition in
// src/server/services/evidence.ts (owned by findings; copied per
// ARCHITECTURE.md §4 so search works before the Evidence port lands). It
// references the unaliased "evidence" table like the TS predicate.
func evidenceAccessCondition(userID string, canViewRestricted, clientVisibleOnly bool, args *db.Args) string {
	named := `evidence.restrictions->'userIds'`
	count := `(case when jsonb_typeof(` + named + `) = 'array' then jsonb_array_length(` + named + `) else 0 end)`
	parts := []string{
		`evidence.deleted_at is null`,
		`evidence.quarantined_at is null`,
		`evidence.malware_scan_status not in ('infected', 'pending')`,
	}
	if clientVisibleOnly {
		parts = append(parts, `evidence.classification = 'client_visible'`)
	}
	if !canViewRestricted {
		parts = append(parts, `evidence.classification <> 'restricted'`)
	}
	if userID != "" {
		p := args.Add(userID)
		parts = append(parts, "("+count+" = 0 or "+named+" ? "+p+"::text or evidence.uploaded_by = "+p+"::uuid)")
	} else {
		parts = append(parts, count+" = 0")
	}
	return db.And(parts...)
}

// GlobalSearch mirrors globalSearch(actor, rawQuery, limit). Call inside the
// actor's tenant scope.
func (h *handler) GlobalSearch(ctx context.Context, actor authz.Actor, rawQuery string, limit int) ([]SearchResult, error) {
	// rawQuery.trim().slice(0, 200) and query.length: UTF-16 code units.
	query := sliceUTF16(trimJS(rawQuery), 200)
	if utf16Len(query) < 2 {
		return []SearchResult{}, nil
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	if authz.IsClientRole(actor.Role) {
		return h.clientSearch(ctx, actor, query, limit)
	}
	role := authz.Role(actor.Role)
	canViewRestricted := authz.HasPermission(role, authz.EvidenceViewRestricted)
	seeAll := authz.CanSeeAllEngagements(actor)
	canListClients := seeAll || authz.HasPermission(role, authz.ClientManage) || authz.HasPermission(role, authz.EngagementCreate)

	var a db.Args
	qp := db.SearchQuery(&a, query)
	org := a.Add(actor.OrganisationID)
	user := a.Add(actor.UserID)
	clientScope := "true"
	if !canListClients {
		clientScope = `exists (
        select 1 from engagements ce
        inner join engagement_members cem
          on cem.engagement_id = ce.id
         and cem.organisation_id = ce.organisation_id
        where ce.organisation_id = ` + org + `
          and ce.client_id = c.id
          and ce.deleted_at is null
          and cem.user_id = ` + user + `
          and cem.deleted_at is null
      )`
	}
	assigned := func(column string) string {
		if seeAll {
			return "true"
		}
		return "exists (select 1 from engagement_members em where em.organisation_id = " + org + " and em.user_id = " + user + " and em.deleted_at is null and em.engagement_id = " + column + ")"
	}
	activeEngagement := func(column string) string {
		if seeAll {
			return "exists (select 1 from engagements ge inner join clients gc on gc.id = ge.client_id and gc.organisation_id = ge.organisation_id where ge.id = " + column + " and ge.organisation_id = " + org + " and ge.deleted_at is null and gc.deleted_at is null)"
		}
		return "exists (select 1 from engagements ge inner join clients gc on gc.id = ge.client_id and gc.organisation_id = ge.organisation_id inner join engagement_members em on em.engagement_id = ge.id and em.organisation_id = ge.organisation_id where ge.id = " + column + " and ge.organisation_id = " + org + " and ge.deleted_at is null and gc.deleted_at is null and em.user_id = " + user + " and em.deleted_at is null)"
	}
	taskScope := activeEngagement("t.engagement_id")
	if seeAll {
		taskScope = "(t.engagement_id is null or " + taskScope + ")"
	}
	internalEvidence := evidenceAccessCondition(actor.UserID, canViewRestricted, false, &a)
	lim := a.Add(limit)
	sql := `with q as (select ` + qp + ` query), results as (
      select 'client' type, c.id::text id, c.name title, coalesce(c.industry,'Client') subtitle, '/clients/'||c.id::text href, ts_rank(to_tsvector('simple', coalesce(c.name,'')||' '||coalesce(c.legal_name,'')||' '||coalesce(c.industry,'')), q.query) rank from clients c, q where c.organisation_id=` + org + ` and c.deleted_at is null and ` + clientScope + ` and to_tsvector('simple', coalesce(c.name,'')||' '||coalesce(c.legal_name,'')||' '||coalesce(c.industry,'')) @@ q.query
      union all select 'engagement', e.id::text, e.name, e.reference||' · '||e.type, '/engagements/'||e.id::text, ts_rank(to_tsvector('simple', coalesce(e.name,'')||' '||coalesce(e.reference,'')||' '||coalesce(e.objectives,'')), q.query) from engagements e inner join clients ec on ec.id=e.client_id and ec.organisation_id=e.organisation_id,q where e.organisation_id=` + org + ` and e.deleted_at is null and ec.deleted_at is null and ` + assigned("e.id") + ` and to_tsvector('simple', coalesce(e.name,'')||' '||coalesce(e.reference,'')||' '||coalesce(e.objectives,'')) @@ q.query
      union all select 'finding', f.id::text, f.identifier||' · '||f.title, f.severity::text||' · '||f.status::text, '/engagements/'||f.engagement_id::text||'?view=findings&finding='||f.id::text, ts_rank(to_tsvector('simple', coalesce(f.title,'')||' '||coalesce(f.identifier,'')||' '||coalesce(f.executive_summary,'')||' '||coalesce(f.technical_detail,'')||' '||coalesce(f.remediation,'')), q.query) from findings f,q where f.organisation_id=` + org + ` and f.deleted_at is null and ` + activeEngagement("f.engagement_id") + ` and to_tsvector('simple', coalesce(f.title,'')||' '||coalesce(f.identifier,'')||' '||coalesce(f.executive_summary,'')||' '||coalesce(f.technical_detail,'')||' '||coalesce(f.remediation,'')) @@ q.query
      union all select 'template', t.id::text, t.title, t.stable_key, '/findings-library', ts_rank(to_tsvector('simple', coalesce(t.title,'')||' '||coalesce(t.summary,'')||' '||coalesce(t.technical_description,'')||' '||dingodocs_text_array_to_string(t.tags,' ')), q.query) from finding_templates t,q where t.organisation_id=` + org + ` and t.superseded_at is null and to_tsvector('simple', coalesce(t.title,'')||' '||coalesce(t.summary,'')||' '||coalesce(t.technical_description,'')||' '||dingodocs_text_array_to_string(t.tags,' ')) @@ q.query
      union all select 'runbook', rb.id::text, rb.name, rb.status||' · v'||rb.version::text, '/runbooks', ts_rank(to_tsvector('simple', coalesce(rb.name,'')||' '||coalesce(rb.description,'')||' '||dingodocs_text_array_to_string(rb.assessment_types,' ')||' '||dingodocs_text_array_to_string(rb.tags,' ')), q.query) from runbook_templates rb,q where rb.organisation_id=` + org + ` and rb.archived_at is null and to_tsvector('simple', coalesce(rb.name,'')||' '||coalesce(rb.description,'')||' '||dingodocs_text_array_to_string(rb.assessment_types,' ')||' '||dingodocs_text_array_to_string(rb.tags,' ')) @@ q.query
      union all select 'asset', a.id::text, a.name, a.identifier, '/engagements/'||a.engagement_id::text||'?view=assets', ts_rank(to_tsvector('simple', coalesce(a.name,'')||' '||coalesce(a.identifier,'')||' '||coalesce(a.notes,'')), q.query) from assets a,q where a.organisation_id=` + org + ` and a.deleted_at is null and ` + activeEngagement("a.engagement_id") + ` and to_tsvector('simple', coalesce(a.name,'')||' '||coalesce(a.identifier,'')||' '||coalesce(a.notes,'')) @@ q.query
      union all select 'scope', s.id::text, s.name, s.value, '/engagements/'||s.engagement_id::text||'?view=scope', ts_rank(to_tsvector('simple', coalesce(s.name,'')||' '||coalesce(s.value,'')||' '||coalesce(s.notes,'')), q.query) from scope_items s,q where s.organisation_id=` + org + ` and ` + activeEngagement("s.engagement_id") + ` and to_tsvector('simple', coalesce(s.name,'')||' '||coalesce(s.value,'')||' '||coalesce(s.notes,'')) @@ q.query
      union all select 'evidence', evidence.id::text, evidence.original_filename, evidence.media_type, '/api/v1/evidence/'||evidence.id::text||'/preview', ts_rank(to_tsvector('simple', coalesce(evidence.original_filename,'')||' '||coalesce(evidence.media_type,'')||' '||coalesce(evidence.sha256,'')), q.query) from evidence,q where evidence.organisation_id=` + org + ` and ` + activeEngagement("evidence.engagement_id") + ` and ` + internalEvidence + ` and to_tsvector('simple', coalesce(evidence.original_filename,'')||' '||coalesce(evidence.media_type,'')||' '||coalesce(evidence.sha256,'')) @@ q.query
      union all select 'report', r.id::text, r.title, r.status::text, '/reports/'||r.id::text, ts_rank(to_tsvector('simple', coalesce(r.title,'')), q.query) from reports r,q where r.organisation_id=` + org + ` and ` + activeEngagement("r.engagement_id") + ` and to_tsvector('simple',coalesce(r.title,'')) @@ q.query
      union all select 'note', n.id::text, n.title, n.kind, '/engagements/'||n.engagement_id::text||'?view=notes', ts_rank(to_tsvector('simple', coalesce(n.title,'')||' '||coalesce(n.content::text,'')), q.query) from notes n,q where n.organisation_id=` + org + ` and n.deleted_at is null and ` + activeEngagement("n.engagement_id") + ` and (n.visibility <> 'private' or n.author_id=` + user + `) and to_tsvector('simple', coalesce(n.title,'')||' '||coalesce(n.content::text,'')) @@ q.query
      union all select 'task', t.id::text, t.title, t.status::text, '/tasks', ts_rank(to_tsvector('simple', coalesce(t.title,'')||' '||coalesce(t.description,'')), q.query) from tasks t,q where t.organisation_id=` + org + ` and ` + taskScope + ` and to_tsvector('simple',coalesce(t.title,'')||' '||coalesce(t.description,'')) @@ q.query
      union all select 'person', u.id::text, u.name, u.email, '/team', ts_rank(to_tsvector('simple', coalesce(u.name,'')||' '||coalesce(u.email,'')), q.query) from organisation_members m join users u on u.id=m.user_id,q where m.organisation_id=` + org + ` and m.deleted_at is null and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) and to_tsvector('simple',coalesce(u.name,'')||' '||coalesce(u.email,'')) @@ q.query
    ) select type, id, title, subtitle, href, rank from results order by rank desc, title asc, type asc, id asc limit ` + lim
	return h.scanSearch(ctx, sql, a.Values())
}

func (h *handler) clientSearch(ctx context.Context, actor authz.Actor, query string, limit int) ([]SearchResult, error) {
	// listPortalEngagements(actor): portalEngagementQuery ordered by name.
	rows, err := h.d.DB.Q(ctx).Query(ctx, authz.PortalEngagementSQL+" order by e.name asc, e.id asc", actor.OrganisationID, actor.UserID)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		g, err := authz.ScanPortalGrant(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, g.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []SearchResult{}, nil
	}
	var a db.Args
	qp := db.SearchQuery(&a, query)
	org := a.Add(actor.OrganisationID)
	idList := "(" + a.Add(ids) + "::uuid[])"
	in := func(column string) string { return column + " = any" + idList }
	visibleStatuses := a.Add([]string{"published", "remediation_in_progress", "ready_for_retest", "retested", "resolved", "risk_accepted", "closed"})
	clientEvidence := evidenceAccessCondition(actor.UserID, false, true, &a)
	lim := a.Add(limit)
	// Match portal/types.go: clients see a report as it was issued to them,
	// not an unredacted or unreleased revision title/status on reports.
	issuedTitle := `coalesce(nullif(rv.content->>'title', ''), r.title)`
	issuedStatus := `case when rv.status = 'superseded' and rv.published_at is not null and r.status <> 'superseded'
  and not exists (select 1 from report_versions n where n.report_id = rv.report_id and n.organisation_id = rv.organisation_id
    and n.version > rv.version and (n.immutable or n.client_visible)) then 'published' else rv.status::text end`
	sql := `with q as (select ` + qp + ` query), results as (
      select 'engagement' type, e.id::text id, e.name title, e.reference||' · '||e.type subtitle, '/portal/engagements/'||e.id::text href, ts_rank(to_tsvector('simple',coalesce(e.name,'')||' '||coalesce(e.reference,'')||' '||coalesce(e.objectives,'')),q.query) rank from engagements e,q where e.organisation_id=` + org + ` and ` + in("e.id") + ` and e.deleted_at is null and to_tsvector('simple',coalesce(e.name,'')||' '||coalesce(e.reference,'')||' '||coalesce(e.objectives,'')) @@ q.query
      union all select 'finding', f.id::text, f.identifier||' · '||f.title, f.severity::text||' · '||f.status::text, '/portal/engagements/'||f.engagement_id::text, ts_rank(to_tsvector('simple',coalesce(f.title,'')||' '||coalesce(f.identifier,'')||' '||coalesce(f.executive_summary,'')||' '||coalesce(f.remediation,'')),q.query) from findings f,q where f.organisation_id=` + org + ` and ` + in("f.engagement_id") + ` and f.client_visible=true and f.published_at is not null and f.status::text = any(` + visibleStatuses + `) and f.deleted_at is null and to_tsvector('simple',coalesce(f.title,'')||' '||coalesce(f.identifier,'')||' '||coalesce(f.executive_summary,'')||' '||coalesce(f.remediation,'')) @@ q.query
      union all select 'scope', s.id::text, s.name, s.value, '/portal/engagements/'||s.engagement_id::text, ts_rank(to_tsvector('simple',coalesce(s.name,'')||' '||coalesce(s.value,'')||' '||coalesce(s.testing_restrictions,'')),q.query) from scope_items s join scope_versions sv on sv.id=s.scope_version_id and sv.organisation_id=s.organisation_id,q where s.organisation_id=` + org + ` and ` + in("s.engagement_id") + ` and sv.status='approved' and sv.id=(select sv2.id from scope_versions sv2 where sv2.organisation_id=sv.organisation_id and sv2.engagement_id=sv.engagement_id and sv2.status='approved' order by sv2.version desc, sv2.id desc limit 1) and to_tsvector('simple',coalesce(s.name,'')||' '||coalesce(s.value,'')||' '||coalesce(s.testing_restrictions,'')) @@ q.query
      union all select 'evidence', evidence.id::text, evidence.original_filename, evidence.media_type, '/api/v1/evidence/'||evidence.id::text||'/preview', ts_rank(to_tsvector('simple',coalesce(evidence.original_filename,'')||' '||coalesce(evidence.media_type,'')||' '||coalesce(evidence.sha256,'')),q.query) from evidence join engagements ge on ge.id=evidence.engagement_id and ge.client_id=evidence.client_id and ge.organisation_id=evidence.organisation_id,q where evidence.organisation_id=` + org + ` and ` + in("evidence.engagement_id") + ` and ` + clientEvidence + ` and to_tsvector('simple',coalesce(evidence.original_filename,'')||' '||coalesce(evidence.media_type,'')||' '||coalesce(evidence.sha256,'')) @@ q.query
      union all select 'report', rv.id::text, ` + issuedTitle + `, ` + issuedStatus + `, '/api/portal/reports/'||rv.id::text||'/preview', ts_rank(to_tsvector('simple',` + issuedTitle + `),q.query) from reports r join report_versions rv on rv.report_id=r.id and rv.organisation_id=r.organisation_id join engagements ge on ge.id=r.engagement_id and ge.client_id=r.client_id and ge.organisation_id=r.organisation_id,q where r.organisation_id=` + org + ` and ` + in("r.engagement_id") + ` and r.status <> 'archived' and rv.client_visible=true and rv.status in ('client_review','approved','published','superseded') and to_tsvector('simple',` + issuedTitle + `) @@ q.query
      union all select 'task', t.id::text, t.title, t.status::text, '/portal/engagements/'||t.engagement_id::text, ts_rank(to_tsvector('simple',coalesce(t.title,'')||' '||coalesce(t.description,'')),q.query) from tasks t,q where t.organisation_id=` + org + ` and ` + in("t.engagement_id") + ` and t.client_visible=true and to_tsvector('simple',coalesce(t.title,'')||' '||coalesce(t.description,'')) @@ q.query
    ) select type, id, title, subtitle, href, rank from results order by rank desc, title asc, type asc, id asc limit ` + lim
	return h.scanSearch(ctx, sql, a.Values())
}

func (h *handler) scanSearch(ctx context.Context, sql string, args []any) ([]SearchResult, error) {
	rows, err := h.d.DB.Q(ctx).Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SearchResult{}
	for rows.Next() {
		var r SearchResult
		if err := rows.Scan(&r.Type, &r.ID, &r.Title, &r.Subtitle, &r.Href, &r.Rank); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// search mirrors GET /api/search?q=.
func (h *handler) search(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	q := r.URL.Query().Get("q")
	if utf16Len(q) > 200 {
		httpx.WriteError(w, r, apperr.Validation(apperr.Issue{Code: "too_big", Path: []any{}, Message: "Too big: expected string to have <=200 characters"}))
		return
	}
	var results []SearchResult
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		results, err = h.GlobalSearch(ctx, actor, q, 30)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Results []SearchResult `json:"results"`
	}{results})
}
