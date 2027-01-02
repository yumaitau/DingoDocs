package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"dingodocs/internal/db"
)

// CvssCheck says how the stored score of a finding differs from the score of
// its vector. Somebody may have chosen the stored one on purpose, so it is only
// shown and never replaced without a person accepting it.
type CvssCheck struct {
	StoredScore     *string `json:"storedScore"`
	CalculatedScore string  `json:"calculatedScore,omitempty"`
	Rating          string  `json:"rating,omitempty"`
	// Problem is set instead when the stored vector is not valid.
	Problem string `json:"problem,omitempty"`
}

// checkCvss compares a stored score with its vector; nil means that they agree
// or that there is no vector.
func checkCvss(vector, score *string) *CvssCheck {
	if strings.TrimSpace(deref(vector)) == "" {
		return nil
	}
	result, err := ScoreCvss(*vector)
	if err != nil {
		return &CvssCheck{StoredScore: score, Problem: err.Error()}
	}
	calculated := toFixed1(result.Score)
	if score != nil && sameScore(*score, calculated) {
		return nil
	}
	return &CvssCheck{StoredScore: score, CalculatedScore: calculated, Rating: result.Rating}
}

// AcceptCvssScore replaces the stored score with the one of the finding's
// vector. calculated is the score the person was shown.
func (s *Service) AcceptCvssScore(ctx context.Context, a Actor, findingID string, expectedVersion int, calculated string) (Finding, error) {
	var out Finding
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		if !slices.Contains(editableStatuses, f.Status) {
			return fail("Finding content can only change during authoring or requested changes")
		}
		check := checkCvss(f.CvssVector, f.CvssScore)
		if f.Version != expectedVersion || check == nil || check.Problem != "" || !sameScore(check.CalculatedScore, calculated) {
			return fail("This finding changed in another window. Reload before saving.")
		}
		if err := s.snapshotCurrent(ctx, a, f, "CVSS score calculated from the vector"); err != nil {
			return err
		}
		out, err = scanFinding(s.d.DB.Q(ctx).QueryRow(ctx, `update findings set cvss_score = $1::text::numeric, version = version + 1, updated_at = now()
where id = $2 and organisation_id = $3 and version = $4 and status = $5::text::finding_status and deleted_at is null returning `+findingColumns(""),
			check.CalculatedScore, f.ID, a.OrganisationID, f.Version, f.Status))
		if db.IsNoRows(err) {
			return stateChanged()
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding.cvss_score_accepted", TargetType: "finding", TargetID: f.ID,
			Metadata: map[string]any{"version": out.Version, "cvssVector": f.CvssVector, "previousScore": f.CvssScore, "score": check.CalculatedScore}})
	})
	return out, err
}

const checkCvssUsage = `Usage: dingodocs check-cvss-scores [--org <uuid>] [--json]

Lists findings whose stored CVSS score differs from the score of their vector,
and findings whose vector is not valid. A difference can be intended, for
example when a score was entered by hand.

Read-only: never modifies the database. Exits 0 also when it lists findings.

Options:
  --org <uuid>   Limit the list to one organisation
  --json         Print the list as JSON

Requires MIGRATION_DATABASE_URL or DATABASE_URL.
`

// CheckCvssUsage returns the CLI usage text for check-cvss-scores.
func CheckCvssUsage() string { return checkCvssUsage }

// CheckCvssOptions configures CheckCvssScores.
type CheckCvssOptions struct {
	OrganisationID string
	JSON           bool
}

// ParseCheckCvssArgs parses CLI flags for check-cvss-scores.
func ParseCheckCvssArgs(args []string) (opts CheckCvssOptions, help bool, err error) {
	limited := false
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-h" || arg == "--help":
			return opts, true, nil
		case arg == "--json":
			opts.JSON = true
		case arg == "--org" && i+1 < len(args):
			i++
			opts.OrganisationID, limited = args[i], true
		case strings.HasPrefix(arg, "--org="):
			opts.OrganisationID, limited = strings.TrimPrefix(arg, "--org="), true
		default:
			return opts, false, fmt.Errorf("unknown or incomplete argument %q\n\n%s", arg, checkCvssUsage)
		}
		// An empty value must not turn into every organisation.
		if limited && !db.IsUUID(opts.OrganisationID) {
			return opts, false, errors.New("--org must be an organisation UUID")
		}
	}
	return opts, false, nil
}

// CvssDifference is one line of check-cvss-scores.
type CvssDifference struct {
	OrganisationName    string `json:"organisationName"`
	EngagementReference string `json:"engagementReference"`
	FindingID           string `json:"findingId"`
	Identifier          string `json:"identifier"`
	Status              string `json:"status"`
	Vector              string `json:"cvssVector"`
	CvssCheck
}

// CheckCvssScores lists every finding that checkCvss reports.
func CheckCvssScores(ctx context.Context, database *db.DB, opts CheckCvssOptions, out io.Writer) ([]CvssDifference, error) {
	rows, err := database.System().Query(ctx, `select o.name, e.reference, f.id, f.identifier, f.status::text, f.cvss_vector, f.cvss_score::text
from findings f join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id join organisations o on o.id = f.organisation_id
where f.deleted_at is null and e.deleted_at is null and f.cvss_vector <> '' and ($1 = '' or f.organisation_id::text = $1)
order by o.name, e.reference, f.identifier`, strings.ToLower(opts.OrganisationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []CvssDifference{}
	checked := 0
	for rows.Next() {
		var d CvssDifference
		if err := rows.Scan(&d.OrganisationName, &d.EngagementReference, &d.FindingID, &d.Identifier, &d.Status, &d.Vector, &d.StoredScore); err != nil {
			return nil, err
		}
		checked++
		if check := checkCvss(&d.Vector, d.StoredScore); check != nil {
			d.CvssCheck = *check
			list = append(list, d)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if opts.JSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return list, encoder.Encode(map[string]any{"checked": checked, "differences": list})
	}
	for _, d := range list {
		stored, now := "none", d.CalculatedScore
		if d.StoredScore != nil {
			stored = *d.StoredScore
		}
		if d.Problem != "" {
			now = "vector not valid: " + strconv.Quote(d.Problem)
		}
		// Quoting keeps line breaks and control characters in names and vectors
		// out of the terminal.
		if _, err := fmt.Fprintf(out, "%q %q %q (%s): stored %s, calculated %s\n", d.OrganisationName, d.EngagementReference, d.Identifier, d.Status, stored, now); err != nil {
			return nil, err
		}
	}
	_, err = fmt.Fprintf(out, "%d finding(s) with a vector checked, %d to look at\n", checked, len(list))
	return list, err
}
