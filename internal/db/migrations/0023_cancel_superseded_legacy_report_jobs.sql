-- Cancel superseded or stale pre-0022 tokenless report.generate jobs so
-- upgrading with multiple queued/retrying/running legacy jobs on the same
-- version keeps only the newest requested job (for example pdf+docx) rather
-- than letting an older retrying html-only job complete first and fence out
-- the newer job.
WITH ranked AS (
	SELECT id,
	       row_number() OVER (
	         PARTITION BY organisation_id, payload->>'reportVersionId'
	         ORDER BY created_at DESC, id DESC
	       ) AS rn
	FROM background_jobs
	WHERE type = 'report.generate'
	  AND status IN ('queued', 'retrying', 'running')
	  AND coalesce(payload->>'renderToken', '') = ''
	  AND payload ? 'reportVersionId'
)
UPDATE background_jobs bj
SET status = 'cancelled',
    failed_at = now(),
    locked_at = null,
    last_error = 'Superseded by a newer report generation request (migration 0023)'
FROM ranked
WHERE bj.id = ranked.id
  AND bj.status IN ('queued', 'retrying')
  AND ranked.rn > 1;
--> statement-breakpoint
UPDATE background_jobs bj
SET status = 'cancelled',
    failed_at = now(),
    locked_at = null,
    last_error = 'Target report version is no longer awaiting a legacy render (migration 0023)'
WHERE bj.type = 'report.generate'
  AND bj.status IN ('queued', 'retrying')
  AND coalesce(bj.payload->>'renderToken', '') = ''
  AND bj.payload ? 'reportVersionId'
  AND NOT EXISTS (
    SELECT 1 FROM report_versions rv
    WHERE rv.id::text = bj.payload->>'reportVersionId'
      AND rv.organisation_id = bj.organisation_id
      AND rv.render_token IS NULL
      AND rv.render_status IN ('queued', 'running', 'failed')
      AND NOT rv.immutable
      AND rv.status NOT IN ('superseded', 'archived')
  );
