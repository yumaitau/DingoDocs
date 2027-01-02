package reports

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// findingCoverage tells an author what a report version and the client's copy
// of it leave out. Neither is visible in the report itself.
type findingCoverage struct {
	Included int `json:"included"`
	// Hidden are in the report but not shared with the client, so the portal
	// preview and downloads omit them.
	Hidden []coveredFinding `json:"hidden"`
	// Added passed QA after this version was written. Refreshing the findings,
	// or a new revision, brings them in.
	Added []coveredFinding `json:"added"`
	// Waiting have not passed QA, so no report includes them yet.
	Waiting []coveredFinding `json:"waiting"`
	// Scores are the findings whose CVSS score in this version differs from the
	// one of their vector.
	Scores []scoreDifference `json:"scores"`
}

type scoreDifference struct {
	Identifier string `json:"identifier"`
	Title      string `json:"title"`
	// Reported is the score this version prints, empty when it has none.
	Reported   string `json:"reported"`
	Calculated string `json:"calculated"`
	// Problem is set instead of Calculated when the vector is not valid.
	Problem string `json:"problem"`
}

// scoreDifferences reads the scores from the version itself, because that is
// what gets issued, whatever the findings say by now.
func scoreDifferences(model *DocumentModel, check func(vector, score *string) (calculated, problem string)) []scoreDifference {
	out := []scoreDifference{}
	for _, f := range model.Findings {
		if calculated, problem := check(f.CVSSVector, f.CVSSScore); calculated != "" || problem != "" {
			out = append(out, scoreDifference{Identifier: f.Identifier, Title: f.Title, Reported: deref(f.CVSSScore), Calculated: calculated, Problem: problem})
		}
	}
	return out
}

type coveredFinding struct {
	Identifier string `json:"identifier"`
	Title      string `json:"title"`
	Status     string `json:"status"`
}

// findingCoverage compares the engagement's findings with the ones in model.
func (s *Service) findingCoverage(ctx context.Context, organisationID, engagementID string, model *DocumentModel) (findingCoverage, error) {
	out := findingCoverage{Included: len(model.Findings), Hidden: []coveredFinding{}, Added: []coveredFinding{}, Waiting: []coveredFinding{}, Scores: []scoreDifference{}}
	shared, err := s.clientFindingIdentifiers(ctx, organisationID, engagementID)
	if err != nil {
		return out, err
	}
	rows, err := s.q(ctx).Query(ctx, `select identifier, title, status::text from findings
where organisation_id = $1 and engagement_id = $2 and deleted_at is null order by severity desc, identifier asc, id asc`, organisationID, engagementID)
	if err != nil {
		return out, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[coveredFinding])
	if err != nil {
		return out, err
	}
	for _, f := range all {
		included := slices.ContainsFunc(model.Findings, func(m FindingModel) bool { return m.Identifier == f.Identifier })
		switch {
		case included && !shared[f.Identifier]:
			out.Hidden = append(out.Hidden, f)
		case included:
		case slices.Contains(ReportableFindingStatuses, f.Status):
			out.Added = append(out.Added, f)
		default:
			out.Waiting = append(out.Waiting, f)
		}
	}
	return out, nil
}

// clientFindingIdentifiers is the rule for which findings the client may see
// in any copy of a report.
func (s *Service) clientFindingIdentifiers(ctx context.Context, organisationID, engagementID string) (map[string]bool, error) {
	rows, err := s.q(ctx).Query(ctx, `select identifier from findings where organisation_id = $1 and engagement_id = $2 and client_visible = true
and published_at is not null and status::text = any($3) and deleted_at is null`, organisationID, engagementID, clientVisibleFindingStatuses)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}
