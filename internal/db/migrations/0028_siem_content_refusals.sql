ALTER TABLE "siem_deliveries" ADD COLUMN IF NOT EXISTS "content_refusals" integer DEFAULT 0 NOT NULL;
