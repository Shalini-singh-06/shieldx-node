-- Phase 2: investigation support for Website Activity Logs.
--
-- `eventId` is promoted out of the trace metadata so the API can search by it
-- and join the related security event directly. `occurredAt` keeps the source
-- timestamp (the gateway's clock) separate from `requestAt` (which may be
-- derived from the response time) and from `createdAt` (ShieldX ingestion).
-- `incidentLinkedAt` records when ShieldX linked the row to an incident, so the
-- request timeline can show ShieldX-side timestamps without guessing.
--
-- All three columns are nullable: rows written before this migration keep NULL
-- and the UI renders "Not recorded" instead of inventing a time.

ALTER TABLE "activity_logs"
  ADD COLUMN "eventId" VARCHAR(64),
  ADD COLUMN "occurredAt" TIMESTAMP(3),
  ADD COLUMN "incidentLinkedAt" TIMESTAMP(3);

-- Backfill the event id only when the stored metadata value is a valid UUID.
UPDATE "activity_logs"
SET "eventId" = metadata ->> 'eventId'
WHERE metadata ->> 'eventId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

-- Backfill the source timestamp from the security event written in the same
-- transaction; both rows describe the same event.
UPDATE "activity_logs" a
SET "occurredAt" = e."occurredAt"
FROM "security_events" e
WHERE e."organizationId" = a."organizationId"
  AND e."eventId"::text = a."eventId";

CREATE INDEX "activity_logs_organizationId_eventId_idx"
  ON "activity_logs" ("organizationId", "eventId");
