package engagements

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"dingodocs/internal/db"
)

// Port of src/db/seeds/runbook-library.ts. The library data is exported
// verbatim from RUNBOOK_LIBRARY into runbook_library.json (regenerate with
// `npx tsx` over the TS module while it exists). tooling's Go seed calls
// SeedRunbookLibrary.

//go:embed runbook_library.json
var runbookLibraryJSON []byte

// RunbookLibraryStep mirrors RunbookLibraryStep.
type RunbookLibraryStep struct {
	Title            string  `json:"title"`
	Procedure        string  `json:"procedure"`
	Objective        *string `json:"objective,omitempty"`
	ExpectedEvidence *string `json:"expectedEvidence,omitempty"`
	Required         *bool   `json:"required,omitempty"`
}

// RunbookLibraryTemplate mirrors RunbookLibraryTemplate.
type RunbookLibraryTemplate struct {
	Name            string               `json:"name"`
	Description     string               `json:"description"`
	AssessmentTypes []string             `json:"assessmentTypes"`
	Tags            []string             `json:"tags"`
	Steps           []RunbookLibraryStep `json:"steps"`
}

// RunbookLibrary mirrors RUNBOOK_LIBRARY.
func RunbookLibrary() []RunbookLibraryTemplate {
	var out []RunbookLibraryTemplate
	if err := json.Unmarshal(runbookLibraryJSON, &out); err != nil {
		panic(fmt.Sprintf("runbook_library.json: %v", err))
	}
	return out
}

// SeedRunbookLibrary mirrors seedRunbookLibrary(tx, organisationId,
// createdBy): inserts each library template (published, v1) that the
// organisation does not already have by name. q is the caller's
// transaction (owner or tenant scope).
func SeedRunbookLibrary(ctx context.Context, q db.Querier, organisationID, createdBy string) (inserted, total int, err error) {
	library := RunbookLibrary()
	for _, item := range library {
		var existing string
		err := q.QueryRow(ctx, `select id from runbook_templates where organisation_id = $1 and name = $2 and archived_at is null limit 1`,
			organisationID, item.Name).Scan(&existing)
		if err == nil {
			continue
		}
		if !db.IsNoRows(err) {
			return inserted, len(library), err
		}
		var templateID string
		if err := q.QueryRow(ctx, `insert into runbook_templates (organisation_id, name, description, assessment_types, tags, version, status, created_by)
values ($1, $2, $3, $4, $5, 1, 'published', $6) returning id`, organisationID, item.Name, item.Description,
			nonNil(item.AssessmentTypes), nonNil(item.Tags), createdBy).Scan(&templateID); err != nil {
			return inserted, len(library), fmt.Errorf("Unable to seed runbook %s: %w", item.Name, err)
		}
		for i, step := range item.Steps {
			required := true
			if step.Required != nil {
				required = *step.Required
			}
			if _, err := q.Exec(ctx, `insert into runbook_template_steps
(organisation_id, template_id, position, title, objective, procedure, expected_evidence, required)
values ($1, $2, $3, $4, $5, $6, $7, $8)`, organisationID, templateID, i+1, step.Title, step.Objective, step.Procedure,
				step.ExpectedEvidence, required); err != nil {
				return inserted, len(library), err
			}
		}
		inserted++
	}
	return inserted, len(library), nil
}
