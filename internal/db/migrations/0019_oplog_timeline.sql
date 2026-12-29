ALTER TABLE "timeline_events" ADD COLUMN "ended_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "operator" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "source_host" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "destination_host" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "tool" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "command_output" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "detection_status" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "detection_notes" text;--> statement-breakpoint
ALTER TABLE "timeline_events" ADD COLUMN "time_to_detect_seconds" integer;
