-- Phase 17 follow-up: remove the demonstration-data marker.
--
-- All seeded demonstration rows are gone, so the column no longer has a
-- meaning. Only real, source-reported activity is stored, and `dataSource`
-- remains to show which service reported each record.
ALTER TABLE "activity_logs" DROP COLUMN "simulated";
