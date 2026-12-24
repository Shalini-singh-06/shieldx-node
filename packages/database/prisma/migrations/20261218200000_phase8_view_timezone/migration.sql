-- Prisma DateTime columns are stored as UTC timestamps without a time zone.
-- Comparing them to CURRENT_TIMESTAMP makes PostgreSQL interpret the stored
-- value in the session time zone, so a server running ahead of UTC can publish
-- active entries as expired. Compare against UTC explicitly instead.
CREATE OR REPLACE VIEW "gateway_ip_lists" AS
SELECT
  "organizationId",
  "websiteId",
  "value",
  "action"::text AS "action",
  "reason",
  "expiresAt"
FROM "ip_lists"
WHERE "expiresAt" IS NULL
   OR "expiresAt" > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC');

CREATE OR REPLACE VIEW "gateway_temporary_blocks" AS
SELECT
  "organizationId",
  "websiteId",
  "value",
  "reason",
  "expiresAt"
FROM "temporary_blocks"
WHERE "expiresAt" > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC');

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_ip_lists" TO shieldx_app;
    GRANT SELECT ON "gateway_temporary_blocks" TO shieldx_app;
  END IF;
END
$$;
