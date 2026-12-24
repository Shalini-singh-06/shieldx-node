-- Phase 11: API security module.
--
-- PostgreSQL remains the control-plane write model. The gateway receives a
-- Redis snapshot built from the read-only views at the bottom of this
-- migration and never queries a database on the request path. Request bodies
-- are never persisted: findings keep bounded, redacted evidence metadata only.

CREATE TYPE "ApiFindingType" AS ENUM (
  'SCHEMA_VIOLATION',
  'AUTH_ANOMALY',
  'EXCESSIVE_REQUESTS',
  'API_KEY_ABUSE',
  'SENSITIVE_ENDPOINT',
  'VERSION_DRIFT',
  'UNUSUAL_RESPONSE'
);
CREATE TYPE "ApiFindingStatus" AS ENUM ('OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE');
CREATE TYPE "ApiPolicyMode" AS ENUM ('MONITOR', 'ENFORCE');
CREATE TYPE "ApiAction" AS ENUM ('LOG', 'CHALLENGE', 'BLOCK');
CREATE TYPE "ApiSchemaStatus" AS ENUM ('UNKNOWN', 'VALID', 'INVALID');

CREATE TABLE "api_specifications" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "name" VARCHAR(160) NOT NULL,
  "version" VARCHAR(32) NOT NULL DEFAULT '1.0.0',
  "format" VARCHAR(32) NOT NULL DEFAULT 'openapi-json',
  "endpointCount" INTEGER NOT NULL DEFAULT 0,
  "contentHash" VARCHAR(128) NOT NULL,
  "document" JSONB NOT NULL DEFAULT '{}',
  "simulated" BOOLEAN NOT NULL DEFAULT true,
  "importedById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "api_specifications_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "api_specifications_organizationId_createdAt_idx"
  ON "api_specifications"("organizationId", "createdAt");
CREATE INDEX "api_specifications_organizationId_websiteId_idx"
  ON "api_specifications"("organizationId", "websiteId");

ALTER TABLE "api_specifications"
  ADD CONSTRAINT "api_specifications_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_specifications"
  ADD CONSTRAINT "api_specifications_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "api_endpoints"
  ADD COLUMN "specificationId" UUID,
  ADD COLUMN "name" VARCHAR(200) NOT NULL DEFAULT '',
  ADD COLUMN "description" VARCHAR(500) NOT NULL DEFAULT '',
  ADD COLUMN "version" VARCHAR(32) NOT NULL DEFAULT 'v1',
  ADD COLUMN "operationId" VARCHAR(200) NOT NULL DEFAULT '',
  ADD COLUMN "sensitive" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "enabled" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "schemaStatus" "ApiSchemaStatus" NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN "requestSchema" JSONB NOT NULL DEFAULT '{}',
  ADD COLUMN "responseSchema" JSONB NOT NULL DEFAULT '{}',
  ADD COLUMN "tags" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "requestCount" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "errorCount" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "lastStatus" INTEGER,
  ADD COLUMN "firstSeenAt" TIMESTAMP(3),
  ADD COLUMN "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP;

ALTER TABLE "api_endpoints"
  ADD CONSTRAINT "api_endpoints_specificationId_fkey"
  FOREIGN KEY ("specificationId") REFERENCES "api_specifications"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE UNIQUE INDEX "api_endpoints_organizationId_method_path_version_key"
  ON "api_endpoints"("organizationId", "method", "path", "version");
CREATE INDEX "api_endpoints_organizationId_websiteId_idx"
  ON "api_endpoints"("organizationId", "websiteId");
CREATE INDEX "api_endpoints_organizationId_sensitive_idx"
  ON "api_endpoints"("organizationId", "sensitive");

CREATE TABLE "api_policies" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "mode" "ApiPolicyMode" NOT NULL DEFAULT 'MONITOR',
  "schemaValidation" BOOLEAN NOT NULL DEFAULT true,
  "schemaAction" "ApiAction" NOT NULL DEFAULT 'LOG',
  "authAnomaly" BOOLEAN NOT NULL DEFAULT true,
  "authThreshold" INTEGER NOT NULL DEFAULT 10,
  "authWindowSeconds" INTEGER NOT NULL DEFAULT 300,
  "authAction" "ApiAction" NOT NULL DEFAULT 'LOG',
  "excessiveRequests" BOOLEAN NOT NULL DEFAULT true,
  "excessiveThreshold" INTEGER NOT NULL DEFAULT 600,
  "excessiveWindowSeconds" INTEGER NOT NULL DEFAULT 60,
  "excessiveAction" "ApiAction" NOT NULL DEFAULT 'BLOCK',
  "apiKeyAbuse" BOOLEAN NOT NULL DEFAULT true,
  "apiKeyThreshold" INTEGER NOT NULL DEFAULT 300,
  "apiKeyWindowSeconds" INTEGER NOT NULL DEFAULT 60,
  "apiKeyMaxRoutes" INTEGER NOT NULL DEFAULT 20,
  "apiKeyAction" "ApiAction" NOT NULL DEFAULT 'BLOCK',
  "sensitiveMonitoring" BOOLEAN NOT NULL DEFAULT true,
  "sensitiveAction" "ApiAction" NOT NULL DEFAULT 'LOG',
  "versionMonitoring" BOOLEAN NOT NULL DEFAULT true,
  "versionAction" "ApiAction" NOT NULL DEFAULT 'LOG',
  "responsePatterns" BOOLEAN NOT NULL DEFAULT true,
  "responseErrorRate" INTEGER NOT NULL DEFAULT 50,
  "responseMinRequests" INTEGER NOT NULL DEFAULT 20,
  "responseWindowSeconds" INTEGER NOT NULL DEFAULT 300,
  "bodyInspectionEnabled" BOOLEAN NOT NULL DEFAULT true,
  "maxBodyBytes" INTEGER NOT NULL DEFAULT 65536,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "api_policies_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "api_policies_organizationId_key" ON "api_policies"("organizationId");

ALTER TABLE "api_policies"
  ADD CONSTRAINT "api_policies_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "api_route_limits" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "method" VARCHAR(16) NOT NULL DEFAULT '*',
  "pathPattern" VARCHAR(500) NOT NULL,
  "threshold" INTEGER NOT NULL DEFAULT 100,
  "windowSeconds" INTEGER NOT NULL DEFAULT 60,
  "action" "ApiAction" NOT NULL DEFAULT 'BLOCK',
  "keySource" VARCHAR(32) NOT NULL DEFAULT 'IP',
  "priority" INTEGER NOT NULL DEFAULT 100,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "api_route_limits_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "api_route_limits_organizationId_enabled_idx"
  ON "api_route_limits"("organizationId", "enabled");
CREATE INDEX "api_route_limits_organizationId_websiteId_idx"
  ON "api_route_limits"("organizationId", "websiteId");

ALTER TABLE "api_route_limits"
  ADD CONSTRAINT "api_route_limits_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_route_limits"
  ADD CONSTRAINT "api_route_limits_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "api_findings" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "endpointId" UUID,
  "specificationId" UUID,
  "dedupeKey" VARCHAR(320) NOT NULL,
  "type" "ApiFindingType" NOT NULL,
  "severity" "EventSeverity" NOT NULL DEFAULT 'MEDIUM',
  "status" "ApiFindingStatus" NOT NULL DEFAULT 'OPEN',
  "title" VARCHAR(240) NOT NULL,
  "description" TEXT NOT NULL DEFAULT '',
  "evidence" JSONB NOT NULL DEFAULT '{}',
  "occurrenceCount" INTEGER NOT NULL DEFAULT 1,
  "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastEventId" UUID,
  "acknowledgedAt" TIMESTAMP(3),
  "resolvedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "api_findings_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "api_findings_organizationId_dedupeKey_key"
  ON "api_findings"("organizationId", "dedupeKey");
CREATE INDEX "api_findings_organizationId_status_idx"
  ON "api_findings"("organizationId", "status");
CREATE INDEX "api_findings_organizationId_type_idx"
  ON "api_findings"("organizationId", "type");
CREATE INDEX "api_findings_organizationId_lastSeenAt_idx"
  ON "api_findings"("organizationId", "lastSeenAt");

ALTER TABLE "api_findings"
  ADD CONSTRAINT "api_findings_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_findings"
  ADD CONSTRAINT "api_findings_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "api_findings"
  ADD CONSTRAINT "api_findings_endpointId_fkey"
  FOREIGN KEY ("endpointId") REFERENCES "api_endpoints"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "api_specifications" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_specifications" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_specifications_tenant_isolation" ON "api_specifications"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_policies" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_policies" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_policies_tenant_isolation" ON "api_policies"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_route_limits" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_route_limits" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_route_limits_tenant_isolation" ON "api_route_limits"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_findings" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_findings" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_findings_tenant_isolation" ON "api_findings"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Gateway read models -------------------------------------------------------

CREATE OR REPLACE VIEW "gateway_api_policies" AS
SELECT
  "organizationId",
  "enabled",
  "mode"::text AS "mode",
  "schemaValidation",
  "schemaAction"::text AS "schemaAction",
  "authAnomaly",
  "authThreshold",
  "authWindowSeconds",
  "authAction"::text AS "authAction",
  "excessiveRequests",
  "excessiveThreshold",
  "excessiveWindowSeconds",
  "excessiveAction"::text AS "excessiveAction",
  "apiKeyAbuse",
  "apiKeyThreshold",
  "apiKeyWindowSeconds",
  "apiKeyMaxRoutes",
  "apiKeyAction"::text AS "apiKeyAction",
  "sensitiveMonitoring",
  "sensitiveAction"::text AS "sensitiveAction",
  "versionMonitoring",
  "versionAction"::text AS "versionAction",
  "responsePatterns",
  "responseErrorRate",
  "responseMinRequests",
  "responseWindowSeconds",
  "bodyInspectionEnabled",
  "maxBodyBytes"
FROM "api_policies"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_api_policies" IS
  'API security configuration published into the gateway policy snapshot.';

CREATE OR REPLACE VIEW "gateway_api_endpoints" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "method",
  "path",
  "version",
  "authRequired",
  "sensitive",
  "requestSchema"
FROM "api_endpoints"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_api_endpoints" IS
  'Enabled API operations published into the gateway snapshot. Request schemas contain field descriptors only.';

CREATE OR REPLACE VIEW "gateway_api_route_limits" AS
SELECT
  "id",
  "organizationId",
  "websiteId",
  "method",
  "pathPattern",
  "threshold",
  "windowSeconds",
  "action"::text AS "action",
  "keySource",
  "priority"
FROM "api_route_limits"
WHERE "enabled" = true;

COMMENT ON VIEW "gateway_api_route_limits" IS
  'Enabled per-route API limits published into the gateway snapshot.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_api_policies" TO shieldx_app;
    GRANT SELECT ON "gateway_api_endpoints" TO shieldx_app;
    GRANT SELECT ON "gateway_api_route_limits" TO shieldx_app;
  END IF;
END
$$;
