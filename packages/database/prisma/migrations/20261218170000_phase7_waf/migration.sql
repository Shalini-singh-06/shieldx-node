-- Phase 7 WAF control-plane storage.
--
-- The gateway still reads only the Redis snapshot. These tables are the write
-- model used by the control API and by the snapshot builder that publishes to
-- Redis. All tenant tables carry RLS.

ALTER TYPE "PolicyMode" ADD VALUE IF NOT EXISTS 'SIMULATE';

ALTER TABLE "security_policies"
  ADD COLUMN "wafEnabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "wafParanoiaLevel" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "wafManagedRuleset" VARCHAR(120) NOT NULL DEFAULT 'OWASP Core Rule Set',
  ADD COLUMN "wafManagedRulesetVersion" VARCHAR(64) NOT NULL DEFAULT '4.0.0-embedded';

ALTER TABLE "waf_rules"
  ADD COLUMN "ruleKey" VARCHAR(64) NOT NULL DEFAULT '',
  ADD COLUMN "severity" VARCHAR(16) NOT NULL DEFAULT 'MEDIUM',
  ADD COLUMN "version" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "conditions" JSONB NOT NULL DEFAULT '[]',
  ADD COLUMN "managed" BOOLEAN NOT NULL DEFAULT false;

-- Backfill stable customer-facing rule keys for pre-Phase-7 rows before the
-- unique index is installed. The value is derived from the row UUID so it is
-- deterministic and never empty.
UPDATE "waf_rules"
SET "ruleKey" = 'SX-' || upper(substr(replace("id"::text, '-', ''), 1, 12))
WHERE "ruleKey" = '';

-- Pre-Phase-7 rules stored a single pattern. Preserve it as a structured
-- condition instead of silently dropping customer configuration.
UPDATE "waf_rules"
SET "conditions" = jsonb_build_array(
  jsonb_build_object(
    'variable', 'ARGS',
    'operator', '@rx',
    'pattern', "pattern"
  )
)
WHERE "conditions" = '[]'::jsonb AND "pattern" <> '';

CREATE UNIQUE INDEX "waf_rules_organizationId_ruleKey_key"
  ON "waf_rules"("organizationId", "ruleKey");

CREATE TABLE "waf_false_positives" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "ruleId" VARCHAR(64) NOT NULL,
  "pathPrefix" VARCHAR(512) NOT NULL DEFAULT '',
  "reason" VARCHAR(500) NOT NULL DEFAULT '',
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "waf_false_positives_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "waf_false_positives_organizationId_ruleId_pathPrefix_key"
  ON "waf_false_positives"("organizationId", "ruleId", "pathPrefix");
CREATE INDEX "waf_false_positives_organizationId_enabled_idx"
  ON "waf_false_positives"("organizationId", "enabled");
CREATE INDEX "waf_false_positives_organizationId_websiteId_idx"
  ON "waf_false_positives"("organizationId", "websiteId");

ALTER TABLE "waf_false_positives"
  ADD CONSTRAINT "waf_false_positives_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "waf_false_positives"
  ADD CONSTRAINT "waf_false_positives_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "waf_false_positives" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "waf_false_positives" FORCE ROW LEVEL SECURITY;
CREATE POLICY "waf_false_positives_tenant_isolation" ON "waf_false_positives"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Extend the gateway read model with the effective WAF policy for each
-- protected website. A website-scoped policy wins over an organization-wide
-- policy; the most recently updated enabled policy wins within a scope.
CREATE OR REPLACE VIEW "gateway_policy_routing" AS
SELECT DISTINCT ON (w.id)
  w.id                                AS "websiteId",
  w."organizationId"                  AS "organizationId",
  lower(w.domain)                     AS "host",
  w."protectionMode"::text            AS "mode",
  o.hostname                          AS "originHostname",
  o.port                              AS "originPort",
  lower(o.protocol)                   AS "originScheme",
  o."tlsVerify"                       AS "tlsVerify",
  o."tlsServerName"                   AS "tlsServerName",
  o."authType"::text                  AS "authType",
  o.username                          AS "originUsername",
  o."encryptedCredentials"            AS "originEncryptedCredentials",
  w."updatedAt"                       AS "updatedAt",
  pol.id                              AS "wafPolicyId",
  COALESCE(pol."wafEnabled", false)   AS "wafEnabled",
  COALESCE(pol.mode::text, 'MONITOR') AS "wafMode",
  COALESCE(pol."wafParanoiaLevel", 1) AS "wafParanoiaLevel",
  COALESCE(pol."wafManagedRuleset", 'OWASP Core Rule Set') AS "wafManagedRuleset",
  COALESCE(pol."wafManagedRulesetVersion", '4.0.0-embedded') AS "wafManagedRulesetVersion"
FROM "websites" w
JOIN "origin_servers" o ON o."websiteId" = w.id
LEFT JOIN LATERAL (
  SELECT p.id, p.mode, p."wafEnabled", p."wafParanoiaLevel",
         p."wafManagedRuleset", p."wafManagedRulesetVersion"
  FROM "security_policies" p
  WHERE p."organizationId" = w."organizationId"
    AND p.enabled = true
    AND (p."websiteId" = w.id OR p."websiteId" IS NULL)
  ORDER BY (p."websiteId" = w.id) DESC, p."updatedAt" DESC
  LIMIT 1
) pol ON true
WHERE w.status <> 'PAUSED'
  AND w."onboardingState" = 'protected'
  AND o."verificationStatus" = 'verified'
ORDER BY w.id, o."verifiedAt" DESC NULLS LAST, o."updatedAt" DESC;

COMMENT ON VIEW "gateway_policy_routing" IS
  'Read-only projection published to the ShieldX gateway policy snapshot. Protected websites with verified origins only, including the effective WAF policy.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_policy_routing" TO shieldx_app;
  END IF;
END
$$;
