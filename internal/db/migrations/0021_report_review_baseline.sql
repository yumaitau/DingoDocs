-- Server-side snapshot of report_versions.content captured when a reviewer
-- requests changes, so subsequent review passes on the same draft version can
-- show only the findings and sections that changed (never emitted in exports
-- and cleared automatically on publication or archive).
ALTER TABLE "report_versions"
	ADD COLUMN IF NOT EXISTS "review_baseline" jsonb;
