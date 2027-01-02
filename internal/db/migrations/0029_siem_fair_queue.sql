CREATE INDEX IF NOT EXISTS "siem_deliveries_org_due_idx" ON "siem_deliveries" ("organisation_id", "available_at", "created_at") WHERE "status" IN ('queued', 'retrying');
--> statement-breakpoint
-- Confirmed deliveries are removed after 30 days by the server.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dingodocs_app') THEN
    GRANT DELETE ON TABLE "siem_deliveries" TO dingodocs_app;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE WARNING 'dingodocs: cannot grant DELETE on siem_deliveries to dingodocs_app (%)', SQLERRM;
END $$;
