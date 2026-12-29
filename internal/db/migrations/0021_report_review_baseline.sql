-- Server-side snapshot of report_versions.content captured when a reviewer
-- requests changes, so subsequent review passes on the same draft version can
-- highlight what changed since the last review request (never emitted in
-- exports and cleared automatically on publication, archive, or draft discard).
ALTER TABLE "report_versions"
	ADD COLUMN IF NOT EXISTS "review_baseline" jsonb;
