ALTER TABLE "report_versions" ADD COLUMN "redaction_terms" text[];
--> statement-breakpoint
-- Preserve the effective terms available at upgrade for each revisable version.
UPDATE report_versions v
SET redaction_terms = ARRAY(
  SELECT trim(term)
  FROM unnest(string_to_array(coalesce(
    nullif(t.definition #>> '{variables,redactionTerms}', ''),
    c.report_preferences ->> 'redactionTerms', ''
  ), ',')) AS terms(term)
  WHERE trim(term) <> ''
)
FROM reports r
JOIN clients c ON c.id = r.client_id AND c.organisation_id = r.organisation_id
LEFT JOIN report_templates t ON t.id = r.template_id AND t.organisation_id = r.organisation_id
WHERE v.report_id = r.id AND v.organisation_id = r.organisation_id
  AND v.version = r.current_version;
