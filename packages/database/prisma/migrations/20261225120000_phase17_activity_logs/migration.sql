-- Phase 17: Website Activity Logs.
--
-- Adds a tenant-scoped request/response history separate from security_events.
-- A row records what a connected activity source explicitly reported for one
-- website request. No request/response bodies, cookies, credentials or payment
-- data are persisted. `simulated` marks demonstration rows so the UI can label
-- them instead of presenting them as live activity.

CREATE TYPE "ActivityAction" AS ENUM ('ALLOWED', 'BLOCKED', 'REPORTED', 'UNKNOWN');

CREATE TABLE "activity_logs" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "incidentId" UUID,
  "requestId" VARCHAR(128) NOT NULL DEFAULT '',
  "method" VARCHAR(16) NOT NULL DEFAULT '',
  "path" VARCHAR(2048) NOT NULL DEFAULT '',
  "requestAt" TIMESTAMP(3) NOT NULL,
  "responseAt" TIMESTAMP(3),
  "durationMs" INTEGER,
  "statusCode" INTEGER,
  "action" "ActivityAction" NOT NULL DEFAULT 'UNKNOWN',
  "respondingService" VARCHAR(160),
  "dataSource" VARCHAR(64) NOT NULL,
  "simulated" BOOLEAN NOT NULL DEFAULT false,
  "metadata" JSONB NOT NULL DEFAULT '{}',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "activity_logs_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "activity_logs_organizationId_requestAt_idx"
  ON "activity_logs"("organizationId", "requestAt");
CREATE INDEX "activity_logs_organizationId_websiteId_requestAt_idx"
  ON "activity_logs"("organizationId", "websiteId", "requestAt");
CREATE INDEX "activity_logs_organizationId_statusCode_idx"
  ON "activity_logs"("organizationId", "statusCode");
CREATE INDEX "activity_logs_organizationId_action_idx"
  ON "activity_logs"("organizationId", "action");
CREATE INDEX "activity_logs_organizationId_dataSource_idx"
  ON "activity_logs"("organizationId", "dataSource");
CREATE INDEX "activity_logs_organizationId_requestId_idx"
  ON "activity_logs"("organizationId", "requestId");

ALTER TABLE "activity_logs"
  ADD CONSTRAINT "activity_logs_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "activity_logs"
  ADD CONSTRAINT "activity_logs_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "activity_logs"
  ADD CONSTRAINT "activity_logs_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Row Level Security ------------------------------------------------------

ALTER TABLE "activity_logs" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "activity_logs" FORCE ROW LEVEL SECURITY;
CREATE POLICY "activity_logs_tenant_isolation" ON "activity_logs"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));
