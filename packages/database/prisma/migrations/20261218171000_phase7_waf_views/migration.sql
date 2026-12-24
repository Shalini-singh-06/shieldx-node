-- Phase 7 gateway WAF read models.
--
-- The policy publisher runs outside a tenant transaction. These views expose
-- only enabled, non-secret rule metadata to the gateway snapshot builder so it
-- never needs to query tenant tables without an organization context.

CREATE OR REPLACE VIEW "gateway_waf_rules" AS
SELECT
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

CREATE OR REPLACE VIEW "gateway_waf_suppressions" AS
SELECT
  "organizationId",
  "websiteId",
  "ruleId",
  "pathPrefix",
  "reason",
  "enabled"
FROM "waf_false_positives"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_waf_suppressions" IS
  'Enabled WAF false-positive suppressions published into the gateway policy snapshot.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_waf_rules" TO shieldx_app;
    GRANT SELECT ON "gateway_waf_suppressions" TO shieldx_app;
  END IF;
END
$$;
