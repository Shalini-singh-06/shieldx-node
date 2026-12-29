-- Phase 17 follow-up: complete the fields the Activity Logs screen shows.
--
-- `sourceIp`, `severity` and `ruleId` are reported by the source on every
-- canonical event, so store them instead of leaving them in trace metadata.
-- `CHALLENGED` and `LOGGED` keep the two reports that are neither an allow nor
-- a block distinguishable; `REPORTED` remains for rows written before this
-- migration. All three new columns are nullable: an older producer that does
-- not report them must still ingest, and the UI renders "Not available".

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'CHALLENGED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'LOGGED';

ALTER TABLE "activity_logs"
  ADD COLUMN "sourceIp" VARCHAR(45),
  ADD COLUMN "severity" "EventSeverity",
  ADD COLUMN "ruleId" VARCHAR(128);

CREATE INDEX "activity_logs_organizationId_severity_idx"
  ON "activity_logs" ("organizationId", "severity");
