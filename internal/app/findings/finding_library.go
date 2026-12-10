package findings

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"dingodocs/internal/db"
)

// Port of src/db/seeds/finding-library.ts. FINDING_LIBRARY is exported
// verbatim to finding_library.json by testdata/dump-finding-library.ts
// (130 templates; regenerate while src/ exists). tooling's Go seed (the
// replacement for src/db/seeds/index.ts) calls SeedFindingLibrary inside
// its transaction.

//go:embed finding_library.json
var findingLibraryJSON []byte

// FindingLibraryTemplate mirrors FindingLibraryTemplate.
type FindingLibraryTemplate struct {
	StableKey            string    `json:"stableKey"`
	Title                string    `json:"title"`
	Severity             string    `json:"severity"`
	Summary              string    `json:"summary"`
	TechnicalDescription string    `json:"technicalDescription"`
	Remediation          string    `json:"remediation"`
	Tags                 []string  `json:"tags"`
	Mappings             []Mapping `json:"mappings"`
	AssessmentTypes      []string  `json:"assessmentTypes,omitempty"`
	References           []string  `json:"references,omitempty"`
}

// FindingLibrary mirrors FINDING_LIBRARY (a fresh copy per call).
func FindingLibrary() []FindingLibraryTemplate {
	var out []FindingLibraryTemplate
	if err := json.Unmarshal(findingLibraryJSON, &out); err != nil {
		panic(fmt.Sprintf("finding_library.json: %v", err))
	}
	return out
}

func orEmptyStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// SeedFindingLibrary mirrors seedFindingLibrary(tx, organisationId): inserts
// every library template whose stableKey the organisation does not have
// yet (any version or review status), as approved v1 rows, in chunks of 40.
// q is the caller's transaction (owner or tenant scope). Returns
// (inserted, skipped) like {inserted, skipped}.
func SeedFindingLibrary(ctx context.Context, q db.Querier, organisationID string) (inserted, skipped int, err error) {
	library := FindingLibrary()
	rows, err := q.Query(ctx, `select stable_key from finding_templates where organisation_id = $1`, organisationID)
	if err != nil {
		return 0, 0, err
	}
	present := map[string]bool{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return 0, 0, err
		}
		present[key] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	var missing []FindingLibraryTemplate
	for _, item := range library {
		if !present[item.StableKey] {
			missing = append(missing, item)
		}
	}
	if len(missing) == 0 {
		return 0, len(library), nil
	}
	const chunkSize = 40
	for i := 0; i < len(missing); i += chunkSize {
		chunk := missing[i:min(i+chunkSize, len(missing))]
		var args db.Args
		values := make([]string, len(chunk))
		for j, item := range chunk {
			mappings := item.Mappings
			if mappings == nil {
				mappings = []Mapping{}
			}
			raw, err := json.Marshal(mappings)
			if err != nil {
				return 0, 0, err
			}
			values[j] = fmt.Sprintf("(%s, %s, 1, %s, %s, %s, %s::severity, %s, %s, %s::jsonb, %s, %s, 'approved')",
				args.Add(organisationID), args.Add(item.StableKey), args.Add(item.Title), args.Add(item.Summary),
				args.Add(item.TechnicalDescription), args.Add(item.Severity), args.Add(item.Remediation),
				args.Add(orEmptyStrings(item.Tags)), args.Add(string(raw)), args.Add(orEmptyStrings(item.AssessmentTypes)),
				args.Add(orEmptyStrings(item.References)))
		}
		if _, err := q.Exec(ctx, `insert into finding_templates (organisation_id, stable_key, version, title, summary,
technical_description, severity, remediation, tags, mappings, assessment_types, "references", review_status)
values `+strings.Join(values, ", "), args.Values()...); err != nil {
			return 0, 0, err
		}
	}
	return len(missing), len(library) - len(missing), nil
}
