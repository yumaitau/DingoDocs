-- Fencing tokens for report.generate jobs so retries from superseded drafts
-- or stale workers whose job lease expired cannot overwrite newer exports or
-- render state.
ALTER TABLE "report_versions"
	ADD COLUMN IF NOT EXISTS "render_token" text;
--> statement-breakpoint
ALTER TABLE "report_versions"
	ADD COLUMN IF NOT EXISTS "render_attempt_token" text;
