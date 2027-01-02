CREATE TABLE IF NOT EXISTS "siem_deliveries" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"audit_event_id" uuid NOT NULL REFERENCES "audit_events"("id") ON DELETE CASCADE,
	"organisation_id" uuid,
	"payload" jsonb NOT NULL,
	"status" text DEFAULT 'queued' NOT NULL CHECK ("status" IN ('queued', 'running', 'retrying', 'delivered', 'dead_letter')),
	"attempts" integer DEFAULT 0 NOT NULL,
	"max_attempts" integer DEFAULT 200 NOT NULL,
	"available_at" timestamp with time zone DEFAULT now() NOT NULL,
	"locked_at" timestamp with time zone,
	"delivered_at" timestamp with time zone,
	"failed_at" timestamp with time zone,
	"last_error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_due_idx" ON "siem_deliveries" ("available_at", "created_at") WHERE "status" IN ('queued', 'retrying');
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_running_idx" ON "siem_deliveries" ("locked_at") WHERE "status" = 'running';
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_audit_event_idx" ON "siem_deliveries" ("audit_event_id");
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_waiting_org_idx" ON "siem_deliveries" ("organisation_id") WHERE "status" IN ('queued', 'running', 'retrying');
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_dead_letter_org_idx" ON "siem_deliveries" ("organisation_id") WHERE "status" = 'dead_letter';
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_delivered_idx" ON "siem_deliveries" ("delivered_at" DESC) WHERE "status" = 'delivered';
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_delivered_org_idx" ON "siem_deliveries" ("organisation_id", "delivered_at" DESC) WHERE "status" = 'delivered';
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_failed_idx" ON "siem_deliveries" ("failed_at" DESC, "id" DESC) WHERE "status" IN ('retrying', 'dead_letter') AND "failed_at" IS NOT NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "siem_deliveries_failed_org_idx" ON "siem_deliveries" ("organisation_id", "failed_at" DESC, "id" DESC) WHERE "status" IN ('retrying', 'dead_letter') AND "failed_at" IS NOT NULL;
--> statement-breakpoint
DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events;
--> statement-breakpoint
CREATE TRIGGER audit_events_no_truncate
BEFORE TRUNCATE ON audit_events
FOR EACH STATEMENT
EXECUTE FUNCTION audit_events_append_only();
--> statement-breakpoint
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE "audit_events" FROM PUBLIC;
--> statement-breakpoint
REVOKE ALL ON TABLE "siem_deliveries" FROM PUBLIC;
--> statement-breakpoint
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dingodocs_tenant') THEN
    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE "audit_events" FROM dingodocs_tenant;
    GRANT SELECT, INSERT ON TABLE "audit_events" TO dingodocs_tenant;
    REVOKE SELECT, UPDATE, DELETE, TRUNCATE ON TABLE "siem_deliveries" FROM dingodocs_tenant;
    GRANT INSERT ON TABLE "siem_deliveries" TO dingodocs_tenant;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE WARNING 'dingodocs: cannot adjust audit_events/siem_deliveries privileges for dingodocs_tenant (%)', SQLERRM;
END $$;
