-- Evidence and recordings linked to operation log entries, and a version that
-- stops one person's correction from overwriting another's.
ALTER TABLE "timeline_events" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
CREATE TABLE "timeline_event_evidence" (
	"organisation_id" uuid NOT NULL,
	"timeline_event_id" uuid NOT NULL,
	"evidence_id" uuid NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "timeline_event_evidence_pk" PRIMARY KEY ("timeline_event_id", "evidence_id"),
	CONSTRAINT "timeline_event_evidence_organisation_id_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."organisations"("id") ON DELETE cascade,
	CONSTRAINT "timeline_event_evidence_timeline_event_id_timeline_events_id_fk" FOREIGN KEY ("timeline_event_id") REFERENCES "public"."timeline_events"("id") ON DELETE cascade,
	CONSTRAINT "timeline_event_evidence_evidence_id_evidence_id_fk" FOREIGN KEY ("evidence_id") REFERENCES "public"."evidence"("id") ON DELETE cascade,
	CONSTRAINT "timeline_event_evidence_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX "timeline_event_evidence_evidence_idx" ON "timeline_event_evidence" USING btree ("organisation_id","evidence_id");--> statement-breakpoint
-- tenant_isolation as in 0016. The grant repeats 0016's default privileges for
-- installations where another database user runs the migrations.
DO $$
BEGIN
  ALTER TABLE "timeline_event_evidence" ENABLE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON "timeline_event_evidence"
    USING (organisation_id = nullif(current_setting('app.organisation_id', true), '')::uuid)
    WITH CHECK (organisation_id = nullif(current_setting('app.organisation_id', true), '')::uuid);
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dingodocs_tenant') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "timeline_event_evidence" TO dingodocs_tenant;
  END IF;
END $$;
