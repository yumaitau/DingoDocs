package engagements

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// carryOver copies what a repeat engagement starts from: the latest scope, as
// a draft that must be approved again, the current assets with their links to
// that scope, and the team. When carryFindings is true, open findings (not
// resolved, risk-accepted, or closed) are also copied as fresh unshared drafts
// for retest with their carried-over affected assets and initial v1 snapshots.
// Client portal access is not copied, because it is granted for one engagement
// at a time. It returns the members it added and the count of carried findings.
func (s *Service) carryOver(ctx context.Context, organisationID, fromID, fromReference, toID, actorUserID string, retainUntil *time.Time, carryFindings bool) (added []string, findingsCarried int, err error) {
	q := s.d.DB.Q(ctx)
	var versionID, draftID *string
	err = q.QueryRow(ctx, `select id::text from scope_versions v where organisation_id = $1 and engagement_id = $2
  and exists (select 1 from scope_items i where i.scope_version_id = v.id and i.organisation_id = v.organisation_id)
order by (status = 'approved') desc, version desc limit 1`, organisationID, fromID).Scan(&versionID)
	if err != nil && !db.IsNoRows(err) {
		return nil, 0, err
	}
	if versionID != nil {
		if err := q.QueryRow(ctx, `insert into scope_versions (organisation_id, engagement_id, version, status, change_summary, created_by)
values ($1, $2, 1, 'draft', $3, $4) returning id::text`, organisationID, toID, "Carried over from "+fromReference, actorUserID).Scan(&draftID); err != nil {
			return nil, 0, err
		}
	}
	if err := q.QueryRow(ctx, `with items as materialized (
  select id as old_id, gen_random_uuid() as new_id from scope_items where organisation_id = $1 and scope_version_id = $3::uuid
), new_items as (
  insert into scope_items (id, organisation_id, engagement_id, scope_version_id, name, type, value, environment, owner, business_criticality,
    technical_criticality, scope_status, exclusion_reason, testing_restrictions, approved_methods, tags, notes)
  select m.new_id, i.organisation_id, $4, $5::uuid, i.name, i.type, i.value, i.environment, i.owner, i.business_criticality,
    i.technical_criticality, i.scope_status, i.exclusion_reason, i.testing_restrictions, i.approved_methods, i.tags, i.notes
  from scope_items i join items m on m.old_id = i.id
), hosts as materialized (
  select id as old_id, gen_random_uuid() as new_id from assets where organisation_id = $1 and engagement_id = $2 and deleted_at is null
), new_hosts as (
  insert into assets (id, organisation_id, engagement_id, name, type, identifier, environment, owner, criticality, notes)
  select h.new_id, a.organisation_id, $4, a.name, a.type, a.identifier, a.environment, a.owner, a.criticality, a.notes
  from assets a join hosts h on h.old_id = a.id
), new_asset_links as (
  insert into asset_scope_items (organisation_id, asset_id, scope_item_id)
  select $1, h.new_id, m.new_id from asset_scope_items l join hosts h on h.old_id = l.asset_id join items m on m.old_id = l.scope_item_id
  where l.organisation_id = $1
), open_findings as materialized (
  select id as old_id, gen_random_uuid() as new_id
  from findings
  where $8::boolean
    and organisation_id = $1
    and engagement_id = $2
    and deleted_at is null
    and status not in ('resolved', 'risk_accepted', 'closed')
), inserted_findings as (
  insert into findings (
    id, organisation_id, engagement_id, template_id, template_version, template_snapshot,
    identifier, title, status, severity, severity_locked, risk_rating, likelihood, impact,
    cvss_vector, cvss_score, executive_summary, technical_detail, reproduction_steps, proof_of_concept,
    business_impact, technical_impact, remediation, verification_guidance, "references", mappings,
    cwe, owasp, attack_techniques, cve, epss_score, kev, compliance_tags,
    author_id, client_owner, retest_status, version, client_visible, retain_until, source_provenance
  )
  select
    carry.new_id, f.organisation_id, $4, f.template_id, f.template_version, f.template_snapshot,
    f.identifier, f.title, 'draft'::finding_status, f.severity, f.severity_locked, f.risk_rating, f.likelihood, f.impact,
    f.cvss_vector, f.cvss_score, f.executive_summary, f.technical_detail, f.reproduction_steps, f.proof_of_concept,
    f.business_impact, f.technical_impact, f.remediation, f.verification_guidance, f."references", f.mappings,
    f.cwe, f.owasp, f.attack_techniques, f.cve, f.epss_score, f.kev, f.compliance_tags,
    $6::uuid, f.client_owner, 'pending_retest', 1, false, $7::timestamptz,
    jsonb_build_object(
      'channel', 'carry_over',
      'sourceEngagementId', $2::text,
      'sourceEngagementReference', $9::text,
      'sourceFindingId', f.id::text,
      'sourceStatus', f.status::text
    )
  from findings f join open_findings carry on carry.old_id = f.id
  returning *
), inserted_finding_assets as (
  insert into finding_assets (organisation_id, finding_id, asset_id)
  select $1, carry.new_id, h.new_id
  from finding_assets fa
  join open_findings carry on carry.old_id = fa.finding_id
  join hosts h on h.old_id = fa.asset_id
  where fa.organisation_id = $1
), inserted_finding_versions as (
  insert into finding_versions (organisation_id, finding_id, version, snapshot, changed_by, change_summary)
  select
    nf.organisation_id, nf.id, 1,
    jsonb_build_object(
      'id', nf.id::text,
      'identifier', nf.identifier,
      'title', nf.title,
      'status', nf.status::text,
      'severity', nf.severity::text,
      'version', nf.version,
      'executiveSummary', nf.executive_summary,
      'technicalDetail', nf.technical_detail,
      'reproductionSteps', nf.reproduction_steps,
      'proofOfConcept', nf.proof_of_concept,
      'businessImpact', nf.business_impact,
      'technicalImpact', nf.technical_impact,
      'remediation', nf.remediation,
      'verificationGuidance', nf.verification_guidance
    ),
    $6::uuid,
    'Carried over from ' || $9::text
  from inserted_findings nf
)
select count(*)::int from inserted_findings`,
		organisationID, fromID, versionID, toID, draftID, actorUserID, retainUntil, carryFindings, fromReference).Scan(&findingsCarried); err != nil {
		return nil, 0, err
	}
	rows, err := q.Query(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
select em.organisation_id, $3, em.user_id, em.role from engagement_members em
join organisation_members m on m.organisation_id = em.organisation_id and m.user_id = em.user_id and m.deleted_at is null
  and m.role not in ('client_user', 'client_administrator')
join users u on u.id = em.user_id and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
where em.organisation_id = $1 and em.engagement_id = $2 and em.deleted_at is null and em.user_id <> $4
on conflict do nothing returning user_id::text`, organisationID, fromID, toID, actorUserID)
	if err != nil {
		return nil, 0, err
	}
	added, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return added, findingsCarried, err
}
