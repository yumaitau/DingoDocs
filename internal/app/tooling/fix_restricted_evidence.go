package tooling

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

const fixRestrictedEvidenceUsage = `Usage: dingodocs fix-restricted-evidence [--org <uuid>] [--include-null-uploader] [--apply]

Finds active evidence files stored as restricted with no restriction reason,
no named viewer list, and no manual audit reclassification to restricted,
whose uploader is an active member who does not hold evidence:view_restricted
(the pre-Round-6 default for non-privileged uploaders).

Files with uploaded_by IS NULL (which can come from either a service-account
upload or a deleted user via ON DELETE SET NULL) are skipped by default and
reported for manual inspection. Pass --include-null-uploader only after
confirming none of those rows came from a deleted privileged user.

Runs in dry-run mode by default and prints the matching count per organisation.
Pass --apply to reclassify matching files to internal and write an
evidence.bulk_reclassified audit event per affected organisation.

Requires DATABASE_URL.
`

// restrictedEvidenceSummary reports one organisation's dry-run or applied count.
type restrictedEvidenceSummary struct {
	OrganisationID      string
	OrganisationName    string
	Count               int
	SkippedNullUploader int
	EvidenceIDs         []string
}

func rolesWithEvidenceViewRestricted() []string {
	out := make([]string, 0, len(authz.Roles))
	for _, r := range authz.Roles {
		if authz.HasPermission(r, authz.EvidenceViewRestricted) {
			out = append(out, string(r))
		}
	}
	return out
}

func runFixRestrictedEvidence(ctx context.Context, args []string) error {
	return runFixRestrictedEvidenceWithIO(ctx, args, os.Stdout, os.Stderr, openDatabaseForTool)
}

func runFixRestrictedEvidenceWithIO(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	opener func(context.Context) (*db.DB, error),
) error {
	var orgID string
	var apply bool
	var includeNullUploader bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-h", "--help":
			_, _ = io.WriteString(stdout, fixRestrictedEvidenceUsage)
			return nil
		case "--apply":
			apply = true
		case "--include-null-uploader":
			includeNullUploader = true
		case "--org":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return errors.New("--org requires an organisation UUID")
			}
			i++
			orgID = strings.TrimSpace(args[i])
			if !db.IsUUID(orgID) {
				return fmt.Errorf("invalid --org UUID: %s", orgID)
			}
		default:
			if strings.HasPrefix(args[i], "--org=") {
				orgID = strings.TrimSpace(strings.TrimPrefix(args[i], "--org="))
				if !db.IsUUID(orgID) {
					return fmt.Errorf("invalid --org UUID: %s", orgID)
				}
				continue
			}
			return fmt.Errorf("unknown argument %q\n%s", args[i], fixRestrictedEvidenceUsage)
		}
	}

	database, err := opener(ctx)
	if err != nil {
		return err
	}
	defer database.Close()

	mode := "would reclassify"
	if apply {
		mode = "reclassified"
	}
	summaries, err := fixRestrictedEvidence(ctx, database, orgID, apply, includeNullUploader, func(s restrictedEvidenceSummary) {
		if s.Count > 0 {
			_, _ = fmt.Fprintf(stdout, "%s (%s): %s %d file(s)\n", s.OrganisationName, s.OrganisationID, mode, s.Count)
		}
		if s.SkippedNullUploader > 0 {
			_, _ = fmt.Fprintf(stdout, "%s (%s): skipped %d file(s) with NULL uploader (service account or deleted user; inspect with SQL and pass --include-null-uploader only after confirming none came from a deleted privileged user)\n",
				s.OrganisationName, s.OrganisationID, s.SkippedNullUploader)
		}
	})
	if err != nil {
		return err
	}
	total := 0
	matchedOrgs := 0
	for _, s := range summaries {
		if s.Count > 0 {
			total += s.Count
			matchedOrgs++
		}
	}
	if total == 0 {
		_, _ = io.WriteString(stdout, "No legacy default-restricted evidence files matched.\n")
		return nil
	}
	if apply {
		_, _ = fmt.Fprintf(stdout, "Done: reclassified %d file(s) from restricted to internal across %d organisation(s).\n", total, matchedOrgs)
	} else {
		_, _ = fmt.Fprintf(stdout, "Dry run: %d file(s) matched across %d organisation(s). Re-run with --apply to update.\n", total, matchedOrgs)
	}
	return nil
}

func openDatabaseForTool(ctx context.Context) (*db.DB, error) {
	database, _, err := openDatabase(ctx)
	return database, err
}

// candidateRestrictedEvidenceBase selects active restricted evidence rows with
// no restriction reason, no named viewer list, and no explicit audit
// reclassification to restricted.
const candidateRestrictedEvidenceBase = `
  e.organisation_id = $1
  and e.classification = 'restricted'
  and e.deleted_at is null
  and coalesce(btrim(e.restrictions->>'reason'), '') = ''
  and (
    e.restrictions->'userIds' is null
    or jsonb_typeof(e.restrictions->'userIds') <> 'array'
    or jsonb_array_length(e.restrictions->'userIds') = 0
  )
  and not exists (
    select 1 from audit_events ae
    where ae.organisation_id = e.organisation_id
      and ae.action = 'evidence.reclassified'
      and ae.target_id = e.id::text
      and ae.metadata->>'to' = 'restricted'
  )`

const activeNonPrivilegedUploaderPredicate = `
  e.uploaded_by is not null
  and exists (
    select 1 from organisation_members om_act
    where om_act.organisation_id = e.organisation_id
      and om_act.user_id = e.uploaded_by
      and om_act.deleted_at is null
  )
  and not exists (
    select 1 from organisation_members om
    where om.organisation_id = e.organisation_id
      and om.user_id = e.uploaded_by
      and om.deleted_at is null
      and om.role::text = any($2)
  )
  and not exists (
    select 1 from engagement_members em
    where em.organisation_id = e.organisation_id
      and em.engagement_id = e.engagement_id
      and em.user_id = e.uploaded_by
      and em.role::text = any($2)
  )`

func candidateRestrictedEvidenceWhere(includeNullUploader bool) string {
	if includeNullUploader {
		return candidateRestrictedEvidenceBase + ` and (e.uploaded_by is null or (` + activeNonPrivilegedUploaderPredicate + `))`
	}
	return candidateRestrictedEvidenceBase + ` and (` + activeNonPrivilegedUploaderPredicate + `)`
}

func fixRestrictedEvidence(
	ctx context.Context,
	database *db.DB,
	orgID string,
	apply bool,
	includeNullUploader bool,
	onOrg func(restrictedEvidenceSummary),
) ([]restrictedEvidenceSummary, error) {
	type orgRef struct {
		id, name string
	}
	var orgs []orgRef
	if orgID != "" {
		var name string
		err := database.System().QueryRow(ctx, `select name from organisations where id = $1 and deleted_at is null`, orgID).Scan(&name)
		if db.IsNoRows(err) {
			return nil, fmt.Errorf("organisation %s was not found", orgID)
		}
		if err != nil {
			return nil, err
		}
		orgs = append(orgs, orgRef{id: orgID, name: name})
	} else {
		rows, err := database.System().Query(ctx, `select id::text, name from organisations where deleted_at is null order by name asc, id asc`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var o orgRef
			if err := rows.Scan(&o.id, &o.name); err != nil {
				rows.Close()
				return nil, err
			}
			orgs = append(orgs, o)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	restrictedRoles := rolesWithEvidenceViewRestricted()
	whereSQL := candidateRestrictedEvidenceWhere(includeNullUploader)
	var summaries []restrictedEvidenceSummary
	for _, org := range orgs {
		var matched []string
		var skippedNull int
		err := database.WithTenant(ctx, org.id, func(ctx context.Context) error {
			q := database.Q(ctx)
			if !includeNullUploader {
				if err := q.QueryRow(ctx, `select count(*)::int from evidence e where `+candidateRestrictedEvidenceBase+` and e.uploaded_by is null`, org.id).Scan(&skippedNull); err != nil {
					return err
				}
			}
			if !apply {
				rows, err := q.Query(ctx, `select e.id::text from evidence e where `+whereSQL+` order by e.created_at asc, e.id asc`, org.id, restrictedRoles)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var id string
					if err := rows.Scan(&id); err != nil {
						return err
					}
					matched = append(matched, id)
				}
				return rows.Err()
			}
			rows, err := q.Query(ctx, `update evidence e set classification = 'internal' where `+whereSQL+` returning e.id::text`, org.id, restrictedRoles)
			if err != nil {
				return err
			}
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				matched = append(matched, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if len(matched) == 0 {
				return nil
			}
			sample := matched
			truncated := false
			if len(sample) > 50 {
				sample = matched[:50]
				truncated = true
			}
			auditLogger := &audit.Logger{DB: database, SIEMWebhookURL: strings.TrimSpace(os.Getenv("SIEM_WEBHOOK_URL")), Production: os.Getenv("NODE_ENV") == "production"}
			return auditLogger.Record(ctx, audit.RequestMeta{}, audit.Event{
				OrganisationID: org.id,
				Action:         "evidence.bulk_reclassified",
				TargetType:     "organisation",
				TargetID:       org.id,
				Metadata: map[string]any{
					"from":                "restricted",
					"to":                  "internal",
					"count":               len(matched),
					"includeNullUploader": includeNullUploader,
					"reason":              "pre_round_6_default_restricted_recovery",
					"evidenceIds":         sample,
					"truncated":           truncated,
				},
			})
		})
		if err != nil {
			return summaries, err
		}
		if len(matched) > 0 || skippedNull > 0 {
			summary := restrictedEvidenceSummary{
				OrganisationID:      org.id,
				OrganisationName:    org.name,
				Count:               len(matched),
				SkippedNullUploader: skippedNull,
				EvidenceIDs:         matched,
			}
			summaries = append(summaries, summary)
			if onOrg != nil {
				onOrg(summary)
			}
		}
	}
	return summaries, nil
}
