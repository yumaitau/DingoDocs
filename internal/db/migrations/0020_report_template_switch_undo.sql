-- Per-version template tracking and server-side rollback snapshot for draft
-- report template switching (never exposed in DocumentModel or report exports).
ALTER TABLE "report_versions"
	ADD COLUMN IF NOT EXISTS "template_id" uuid REFERENCES "public"."report_templates"("id") ON DELETE SET NULL,
	ADD COLUMN IF NOT EXISTS "template_version" integer,
	ADD COLUMN IF NOT EXISTS "template_switch_undo" jsonb;

UPDATE "report_versions" rv
SET "template_id" = r."template_id",
	"template_version" = r."template_version"
FROM "reports" r
WHERE rv."report_id" = r."id"
	AND rv."organisation_id" = r."organisation_id"
	AND rv."template_id" IS NULL;
