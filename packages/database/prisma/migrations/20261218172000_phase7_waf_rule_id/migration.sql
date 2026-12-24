-- Include the row id in the gateway WAF rule read model.
--
-- The snapshot builder derives a deterministic rule key for legacy rows that
-- predate Phase 7, so it needs the stable row id even when `ruleKey` is blank.

-- The new leading column requires recreating the view rather than replacing
-- it; PostgreSQL cannot reorder an existing view's columns in place.
DROP VIEW IF EXISTS "gateway_waf_rules";

CREATE VIEW "gateway_waf_rules" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "ruleKey",
  "name",
  "description",
  "category",
  "severity",
  "conditions",
  "action"::text AS "action",
  "version",
  "enabled",
  "priority"
FROM "waf_rules"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_waf_rules" IS
  'Enabled customer WAF rules published into the gateway policy snapshot.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_waf_rules" TO shieldx_app;
  END IF;
END
$$;
