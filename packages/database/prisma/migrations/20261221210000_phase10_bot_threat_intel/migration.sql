-- Phase 10: bot management and threat intelligence.
--
-- PostgreSQL remains the control-plane write model. The gateway receives a
-- Redis snapshot built from the read-only views at the bottom of this
-- migration, so classification never queries a database on the request path.

ALTER TYPE "BotAction" ADD VALUE IF NOT EXISTS 'MONITOR' BEFORE 'CHALLENGE';
ALTER TYPE "BotAction" ADD VALUE IF NOT EXISTS 'RATE_LIMIT' AFTER 'CHALLENGE';

CREATE TYPE "ThreatIndicatorType" AS ENUM ('IP', 'CIDR', 'ASN', 'USER_AGENT', 'DOMAIN');
CREATE TYPE "ThreatFeedStatus" AS ENUM ('ACTIVE', 'STALE', 'DISABLED', 'ERROR');

ALTER TABLE "bot_policies"
  ADD COLUMN "websiteId" UUID,
  ADD COLUMN "description" VARCHAR(500) NOT NULL DEFAULT '',
  ADD COLUMN "category" VARCHAR(64) NOT NULL DEFAULT 'automation',
  ADD COLUMN "pathPattern" VARCHAR(500) NOT NULL DEFAULT '*',
  ADD COLUMN "score" INTEGER NOT NULL DEFAULT 30,
  ADD COLUMN "priority" INTEGER NOT NULL DEFAULT 100;

ALTER TABLE "bot_policies"
  ADD CONSTRAINT "bot_policies_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE INDEX "bot_policies_organizationId_websiteId_idx"
  ON "bot_policies"("organizationId", "websiteId");
CREATE INDEX "bot_policies_organizationId_priority_idx"
  ON "bot_policies"("organizationId", "priority");

ALTER TABLE "bot_sources"
  ADD COLUMN "websiteId" UUID,
  ADD COLUMN "userAgentPattern" VARCHAR(500) NOT NULL DEFAULT '',
  ADD COLUMN "ipRanges" JSONB NOT NULL DEFAULT '[]',
  ADD COLUMN "verifyMode" VARCHAR(32) NOT NULL DEFAULT 'published_ranges',
  ADD COLUMN "action" "BotAction" NOT NULL DEFAULT 'ALLOW',
  ADD COLUMN "reputation" INTEGER NOT NULL DEFAULT 50,
  ADD COLUMN "lastVerifiedAt" TIMESTAMP(3),
  ADD COLUMN "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP;

ALTER TABLE "bot_sources"
  ADD CONSTRAINT "bot_sources_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE INDEX "bot_sources_organizationId_websiteId_idx"
  ON "bot_sources"("organizationId", "websiteId");

ALTER TABLE "ip_metadata"
  ADD COLUMN "reputation" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "confidence" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "tags" JSONB NOT NULL DEFAULT '[]';

CREATE TABLE "bot_exceptions" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "name" VARCHAR(160) NOT NULL,
  "matchType" VARCHAR(32) NOT NULL DEFAULT 'IP',
  "value" VARCHAR(500) NOT NULL,
  "reason" VARCHAR(500) NOT NULL DEFAULT '',
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "expiresAt" TIMESTAMP(3),
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "bot_exceptions_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "bot_exceptions_organizationId_matchType_value_key"
  ON "bot_exceptions"("organizationId", "matchType", "value");
CREATE INDEX "bot_exceptions_organizationId_enabled_idx"
  ON "bot_exceptions"("organizationId", "enabled");
CREATE INDEX "bot_exceptions_organizationId_websiteId_idx"
  ON "bot_exceptions"("organizationId", "websiteId");

ALTER TABLE "bot_exceptions"
  ADD CONSTRAINT "bot_exceptions_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "bot_exceptions"
  ADD CONSTRAINT "bot_exceptions_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "threat_feeds" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "name" VARCHAR(160) NOT NULL,
  "provider" VARCHAR(120) NOT NULL DEFAULT 'simulated',
  "kind" VARCHAR(32) NOT NULL DEFAULT 'simulated',
  "description" VARCHAR(500) NOT NULL DEFAULT '',
  "status" "ThreatFeedStatus" NOT NULL DEFAULT 'ACTIVE',
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "freshnessSeconds" INTEGER NOT NULL DEFAULT 86400,
  "lastRefreshedAt" TIMESTAMP(3),
  "simulated" BOOLEAN NOT NULL DEFAULT true,
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "threat_feeds_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "threat_feeds_organizationId_enabled_idx"
  ON "threat_feeds"("organizationId", "enabled");
CREATE INDEX "threat_feeds_organizationId_status_idx"
  ON "threat_feeds"("organizationId", "status");

ALTER TABLE "threat_feeds"
  ADD CONSTRAINT "threat_feeds_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "threat_indicators" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "feedId" UUID,
  "type" "ThreatIndicatorType" NOT NULL,
  "value" VARCHAR(500) NOT NULL,
  "severity" "EventSeverity" NOT NULL DEFAULT 'MEDIUM',
  "confidence" INTEGER NOT NULL DEFAULT 50,
  "source" VARCHAR(120) NOT NULL DEFAULT '',
  "description" VARCHAR(500) NOT NULL DEFAULT '',
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "expiresAt" TIMESTAMP(3),
  "lastSeenAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "threat_indicators_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "threat_indicators_organizationId_type_value_key"
  ON "threat_indicators"("organizationId", "type", "value");
CREATE INDEX "threat_indicators_organizationId_enabled_idx"
  ON "threat_indicators"("organizationId", "enabled");
CREATE INDEX "threat_indicators_organizationId_type_idx"
  ON "threat_indicators"("organizationId", "type");
CREATE INDEX "threat_indicators_organizationId_expiresAt_idx"
  ON "threat_indicators"("organizationId", "expiresAt");

ALTER TABLE "threat_indicators"
  ADD CONSTRAINT "threat_indicators_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "threat_indicators"
  ADD CONSTRAINT "threat_indicators_feedId_fkey"
  FOREIGN KEY ("feedId") REFERENCES "threat_feeds"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "bot_exceptions" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "bot_exceptions" FORCE ROW LEVEL SECURITY;
CREATE POLICY "bot_exceptions_tenant_isolation" ON "bot_exceptions"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "threat_feeds" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "threat_feeds" FORCE ROW LEVEL SECURITY;
CREATE POLICY "threat_feeds_tenant_isolation" ON "threat_feeds"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "threat_indicators" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "threat_indicators" FORCE ROW LEVEL SECURITY;
CREATE POLICY "threat_indicators_tenant_isolation" ON "threat_indicators"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Enabled bot policies. Website-scoped rows are layered over organization-wide
-- rows by the snapshot builder.
CREATE OR REPLACE VIEW "gateway_bot_policies" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "name",
  "description",
  "category",
  "action"::text AS "action",
  "userAgentPattern",
  "pathPattern",
  "score",
  "priority",
  "enabled"
FROM "bot_policies"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_bot_policies" IS
  'Enabled bot classification policies published into the gateway snapshot.';

CREATE OR REPLACE VIEW "gateway_bot_sources" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "name",
  "category",
  "userAgentPattern",
  "ipRanges",
  "verifyMode",
  "action"::text AS "action",
  "reputation",
  "verified",
  "lastVerifiedAt"
FROM "bot_sources";

COMMENT ON VIEW "gateway_bot_sources" IS
  'Crawler verification metadata and reputation published into the gateway snapshot.';

CREATE OR REPLACE VIEW "gateway_bot_exceptions" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "name",
  "matchType",
  "value",
  "reason",
  "expiresAt"
FROM "bot_exceptions"
WHERE "enabled" = true
  AND ("expiresAt" IS NULL OR "expiresAt" > CURRENT_TIMESTAMP);

COMMENT ON VIEW "gateway_bot_exceptions" IS
  'Active customer bot exceptions and false-positive overrides.';

CREATE OR REPLACE VIEW "gateway_threat_feeds" AS
SELECT
  "id",
  "organizationId",
  "name",
  "provider",
  "kind",
  "description",
  "status"::text AS "status",
  "freshnessSeconds",
  "lastRefreshedAt",
  "simulated"
FROM "threat_feeds"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_threat_feeds" IS
  'Enabled threat-feed integrations and their freshness metadata.';

CREATE OR REPLACE VIEW "gateway_threat_indicators" AS
SELECT
  i."id",
  i."organizationId",
  i."feedId",
  i."type"::text AS "type",
  i."value",
  i."severity"::text AS "severity",
  i."confidence",
  i."source",
  i."description",
  i."expiresAt",
  i."lastSeenAt"
FROM "threat_indicators" i
LEFT JOIN "threat_feeds" f ON f."id" = i."feedId"
WHERE i."enabled" = true
  AND (i."expiresAt" IS NULL OR i."expiresAt" > CURRENT_TIMESTAMP)
  AND (i."feedId" IS NULL OR (f."enabled" = true AND f."status" <> 'DISABLED'));

COMMENT ON VIEW "gateway_threat_indicators" IS
  'Active threat indicators from enabled feeds published into the gateway snapshot.';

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
  "simulated",
  "reputation",
  "confidence",
  "tags"
FROM "ip_metadata";

COMMENT ON VIEW "gateway_ip_metadata" IS
  'Operator-supplied ASN, geographic and reputation metadata. Country data is enrichment only and never a malicious signal.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_bot_policies" TO shieldx_app;
    GRANT SELECT ON "gateway_bot_sources" TO shieldx_app;
    GRANT SELECT ON "gateway_bot_exceptions" TO shieldx_app;
    GRANT SELECT ON "gateway_threat_feeds" TO shieldx_app;
    GRANT SELECT ON "gateway_threat_indicators" TO shieldx_app;
    GRANT SELECT ON "gateway_ip_metadata" TO shieldx_app;
  END IF;
END
$$;
