-- What an authorised test left in the client's systems, and whether it has
-- been removed. A record only: nothing here connects to or changes a system.
CREATE TABLE "cleanup_items" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organisation_id" uuid NOT NULL,
	"engagement_id" uuid NOT NULL,
	"kind" text NOT NULL,
	"host" text NOT NULL,
	"description" text NOT NULL,
	"placed_at" timestamp with time zone NOT NULL,
	"status" text DEFAULT 'left_in_place' NOT NULL,
	"removed_by" text,
	"removed_at" timestamp with time zone,
	"verified_by" text,
	"verified_at" timestamp with time zone,
	"timeline_event_id" uuid,
	"client_visible" boolean DEFAULT false NOT NULL,
	"created_by" uuid,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "cleanup_items_kind_check" CHECK ("kind" in ('file', 'account', 'persistence', 'configuration_change', 'other')),
	CONSTRAINT "cleanup_items_status_check" CHECK (
		("status" = 'left_in_place' and "removed_by" is null and "removed_at" is null and "verified_by" is null and "verified_at" is null)
		or ("status" = 'removed' and "verified_by" is null and "verified_at" is null)
		or ("status" = 'verified_removed' and "verified_by" is not null and "verified_at" is not null)
	)
);
--> statement-breakpoint
CREATE TABLE "cleanup_item_evidence" (
	"organisation_id" uuid NOT NULL,
	"cleanup_item_id" uuid NOT NULL,
	"evidence_id" uuid NOT NULL,
	CONSTRAINT "cleanup_item_evidence_cleanup_item_id_evidence_id_pk" PRIMARY KEY("cleanup_item_id","evidence_id")
);
--> statement-breakpoint
ALTER TABLE "cleanup_items" ADD CONSTRAINT "cleanup_items_organisation_id_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."organisations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "cleanup_items" ADD CONSTRAINT "cleanup_items_engagement_id_engagements_id_fk" FOREIGN KEY ("engagement_id") REFERENCES "public"."engagements"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "cleanup_items" ADD CONSTRAINT "cleanup_items_timeline_event_id_timeline_events_id_fk" FOREIGN KEY ("timeline_event_id") REFERENCES "public"."timeline_events"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "cleanup_items" ADD CONSTRAINT "cleanup_items_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "cleanup_item_evidence" ADD CONSTRAINT "cleanup_item_evidence_organisation_id_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."organisations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "cleanup_item_evidence" ADD CONSTRAINT "cleanup_item_evidence_cleanup_item_id_cleanup_items_id_fk" FOREIGN KEY ("cleanup_item_id") REFERENCES "public"."cleanup_items"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "cleanup_item_evidence" ADD CONSTRAINT "cleanup_item_evidence_evidence_id_evidence_id_fk" FOREIGN KEY ("evidence_id") REFERENCES "public"."evidence"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "cleanup_items_org_engagement_idx" ON "cleanup_items" USING btree ("organisation_id","engagement_id");--> statement-breakpoint
CREATE INDEX "cleanup_items_timeline_event_idx" ON "cleanup_items" USING btree ("timeline_event_id");--> statement-breakpoint
CREATE INDEX "cleanup_item_evidence_evidence_idx" ON "cleanup_item_evidence" USING btree ("evidence_id");--> statement-breakpoint
-- tenant_isolation as in 0016. The grant repeats 0016's default privileges for
-- installations where another database user runs the migrations.
DO $$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY['cleanup_items', 'cleanup_item_evidence'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', table_name);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I '
      'USING (organisation_id = nullif(current_setting(''app.organisation_id'', true), '''')::uuid) '
      'WITH CHECK (organisation_id = nullif(current_setting(''app.organisation_id'', true), '''')::uuid)',
      table_name
    );
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dingodocs_tenant') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO dingodocs_tenant', table_name);
    END IF;
  END LOOP;
END $$;
