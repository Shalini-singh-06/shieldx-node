-- Phase 8 distributed traffic-abuse protection.
--
-- Write models stay in PostgreSQL; the gateway only reads the Redis snapshot
-- built from the read-model views at the bottom of this migration. Counter,
-- reputation and ephemeral temporary-block state lives in Redis.

CREATE TYPE "TrafficAction" AS ENUM ('ALLOW', 'LOG', 'CHALLENGE', 'BLOCK', 'TEMPORARY_BLOCK');
CREATE TYPE "RateLimitScope" AS ENUM ('IP', 'ROUTE', 'TENANT', 'USER', 'API_KEY');

ALTER TABLE "security_policies"
  ADD COLUMN "trafficProtectionEnabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "reputationChallengeScore" INTEGER NOT NULL DEFAULT 60,
  ADD COLUMN "reputationBlockScore" INTEGER NOT NULL DEFAULT 85,
  ADD COLUMN "reputationTtlSeconds" INTEGER NOT NULL DEFAULT 3600,
  ADD COLUMN "challengeDifficulty" INTEGER NOT NULL DEFAULT 3,
  ADD COLUMN "challengeTtlSeconds" INTEGER NOT NULL DEFAULT 900;

ALTER TABLE "ip_lists"
  ADD COLUMN "websiteId" UUID,
  ADD COLUMN "action" "TrafficAction" NOT NULL DEFAULT 'BLOCK',
  ADD COLUMN "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- Legacy Phase 4 action semantics map onto Phase 8 actions.
UPDATE "ip_lists"
SET "action" = CASE
  WHEN "type" = 'ALLOW' THEN 'ALLOW'::"TrafficAction"
  WHEN "type" = 'MONITOR' THEN 'LOG'::"TrafficAction"
  ELSE 'BLOCK'::"TrafficAction"
END;

ALTER TABLE "ip_lists"
  ADD CONSTRAINT "ip_lists_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE INDEX "ip_lists_organizationId_action_idx"
  ON "ip_lists"("organizationId", "action");
CREATE INDEX "ip_lists_organizationId_websiteId_idx"
  ON "ip_lists"("organizationId", "websiteId");

ALTER TABLE "rate_limit_rules"
  ADD COLUMN "scope" "RateLimitScope" NOT NULL DEFAULT 'IP',
  ADD COLUMN "keySource" VARCHAR(120) NOT NULL DEFAULT '',
  ADD COLUMN "temporaryBlockSeconds" INTEGER NOT NULL DEFAULT 300,
  ADD COLUMN "priority" INTEGER NOT NULL DEFAULT 100;

ALTER TABLE "rate_limit_rules" ALTER COLUMN "action" DROP DEFAULT;
ALTER TABLE "rate_limit_rules"
  ALTER COLUMN "action" TYPE "TrafficAction"
  USING ("action"::text::"TrafficAction");
ALTER TABLE "rate_limit_rules"
  ALTER COLUMN "action" SET DEFAULT 'CHALLENGE'::"TrafficAction";

CREATE INDEX "rate_limit_rules_organizationId_websiteId_idx"
  ON "rate_limit_rules"("organizationId", "websiteId");

CREATE TABLE "temporary_blocks" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "value" VARCHAR(64) NOT NULL,
  "reason" VARCHAR(500) NOT NULL DEFAULT '',
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "temporary_blocks_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "temporary_blocks_organizationId_expiresAt_idx"
  ON "temporary_blocks"("organizationId", "expiresAt");
CREATE INDEX "temporary_blocks_organizationId_websiteId_idx"
  ON "temporary_blocks"("organizationId", "websiteId");

ALTER TABLE "temporary_blocks"
  ADD CONSTRAINT "temporary_blocks_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "temporary_blocks"
  ADD CONSTRAINT "temporary_blocks_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "ip_metadata" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "cidr" VARCHAR(64) NOT NULL,
  "asn" VARCHAR(32) NOT NULL DEFAULT '',
  "asnOrganization" VARCHAR(200) NOT NULL DEFAULT '',
  "country" VARCHAR(80) NOT NULL DEFAULT '',
  "countryCode" VARCHAR(8) NOT NULL DEFAULT '',
  "region" VARCHAR(100) NOT NULL DEFAULT '',
  "city" VARCHAR(100) NOT NULL DEFAULT '',
  "simulated" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "ip_metadata_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "ip_metadata_organizationId_cidr_key"
  ON "ip_metadata"("organizationId", "cidr");

ALTER TABLE "ip_metadata"
  ADD CONSTRAINT "ip_metadata_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "temporary_blocks" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "temporary_blocks" FORCE ROW LEVEL SECURITY;
CREATE POLICY "temporary_blocks_tenant_isolation" ON "temporary_blocks"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "ip_metadata" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ip_metadata" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ip_metadata_tenant_isolation" ON "ip_metadata"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Effective abuse policy per protected host, alongside the existing WAF
-- projection. Website-scoped policy wins over organization-wide policy.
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
  COALESCE(pol."wafManagedRulesetVersion", '4.0.0-embedded') AS "wafManagedRulesetVersion",
  COALESCE(pol."trafficProtectionEnabled", false) AS "trafficProtectionEnabled",
  COALESCE(pol."reputationChallengeScore", 60) AS "reputationChallengeScore",
  COALESCE(pol."reputationBlockScore", 85) AS "reputationBlockScore",
  COALESCE(pol."reputationTtlSeconds", 3600) AS "reputationTtlSeconds",
  COALESCE(pol."challengeDifficulty", 3) AS "challengeDifficulty",
  COALESCE(pol."challengeTtlSeconds", 900) AS "challengeTtlSeconds"
FROM "websites" w
JOIN "origin_servers" o ON o."websiteId" = w.id
LEFT JOIN LATERAL (
  SELECT p.id, p.mode, p."wafEnabled", p."wafParanoiaLevel",
         p."wafManagedRuleset", p."wafManagedRulesetVersion",
         p."trafficProtectionEnabled", p."reputationChallengeScore",
         p."reputationBlockScore", p."reputationTtlSeconds",
         p."challengeDifficulty", p."challengeTtlSeconds"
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
  'Read-only projection published to the ShieldX gateway policy snapshot. Protected websites with verified origins only, including effective WAF and abuse policy.';

CREATE OR REPLACE VIEW "gateway_ip_lists" AS
SELECT
  "organizationId",
  "websiteId",
  "value",
  "action"::text AS "action",
  "reason",
  "expiresAt"
FROM "ip_lists"
WHERE "expiresAt" IS NULL OR "expiresAt" > CURRENT_TIMESTAMP;

COMMENT ON VIEW "gateway_ip_lists" IS
  'Non-expired IP allow/deny entries published into the gateway abuse policy.';

CREATE OR REPLACE VIEW "gateway_rate_limits" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "name",
  "pathPattern",
  "scope"::text AS "scope",
  "keySource",
  "threshold",
  "windowSeconds",
  "action"::text AS "action",
  "temporaryBlockSeconds",
  "priority"
FROM "rate_limit_rules"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_rate_limits" IS
  'Enabled rate-limit rules published into the gateway abuse policy.';

CREATE OR REPLACE VIEW "gateway_temporary_blocks" AS
SELECT
  "organizationId",
  "websiteId",
  "value",
  "reason",
  "expiresAt"
FROM "temporary_blocks"
WHERE "expiresAt" > CURRENT_TIMESTAMP;

COMMENT ON VIEW "gateway_temporary_blocks" IS
  'Active manual temporary blocks published into the gateway snapshot.';

CREATE OR REPLACE VIEW "gateway_ip_metadata" AS
SELECT
  "organizationId",
  "cidr",
  "asn",
  "asnOrganization",
  "country",
  "countryCode",
  "region",
  "city",
  "simulated"
FROM "ip_metadata";

COMMENT ON VIEW "gateway_ip_metadata" IS
  'Simulated ASN and geographic metadata used to enrich abuse decisions.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_policy_routing" TO shieldx_app;
    GRANT SELECT ON "gateway_ip_lists" TO shieldx_app;
    GRANT SELECT ON "gateway_rate_limits" TO shieldx_app;
    GRANT SELECT ON "gateway_temporary_blocks" TO shieldx_app;
    GRANT SELECT ON "gateway_ip_metadata" TO shieldx_app;
  END IF;
END
$$;
