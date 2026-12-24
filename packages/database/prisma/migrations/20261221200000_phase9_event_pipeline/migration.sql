-- Phase 9: canonical security event identity and incident correlation.
--
-- The gateway now emits v2 events carrying a gateway-assigned event id, the
-- request id and the gateway id. Those columns are added without making the
-- migration dependent on a database-side UUID function: existing rows are
-- backfilled once and Prisma keeps assigning the ids from the client.

ALTER TABLE "security_events" ADD COLUMN "eventId" UUID;
UPDATE "security_events" SET "eventId" = gen_random_uuid() WHERE "eventId" IS NULL;
ALTER TABLE "security_events" ALTER COLUMN "eventId" SET NOT NULL;

ALTER TABLE "security_events" ADD COLUMN "requestId" VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE "security_events" ADD COLUMN "gatewayId" VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE "security_events" ADD COLUMN "schemaVersion" INTEGER NOT NULL DEFAULT 2;

-- A gateway can retry a batch, so the event id is unique within a tenant. The
-- unique index doubles as the idempotency guard for the PostgreSQL fallback.
CREATE UNIQUE INDEX "security_events_organizationId_eventId_key"
  ON "security_events"("organizationId", "eventId");
CREATE INDEX "security_events_organizationId_requestId_idx"
  ON "security_events"("organizationId", "requestId");
CREATE INDEX "security_events_organizationId_gatewayId_idx"
  ON "security_events"("organizationId", "gatewayId");

-- Correlated incidents are keyed by tenant, website, category and rule so a
-- repeated detection burst updates the open incident instead of duplicating it.
ALTER TABLE "security_incidents" ADD COLUMN "correlationKey" VARCHAR(320);
CREATE INDEX "security_incidents_organizationId_correlationKey_idx"
  ON "security_incidents"("organizationId", "correlationKey");
