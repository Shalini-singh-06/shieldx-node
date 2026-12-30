-- Phase 19: API Attack Surface Discovery.
--
-- Extends the existing API inventory. Endpoints stay deduplicated by
-- (organizationId, method, path, version); this migration adds evidence-source
-- metadata, historical definition snapshots and change records. Only bounded
-- schema descriptors and parameter names are stored, never values or bodies.
-- Every new table uses the same FORCE ROW LEVEL SECURITY tenant policy.

-- CreateEnum
CREATE TYPE "ApiDiscoverySource" AS ENUM ('OPENAPI_IMPORT', 'GATEWAY_TELEMETRY', 'MANUAL_ENTRY', 'APPLICATION_INVENTORY');

-- CreateEnum
CREATE TYPE "ApiEndpointStatus" AS ENUM ('ACTIVE', 'INACTIVE', 'DEPRECATED', 'UNVERIFIED');

-- CreateEnum
CREATE TYPE "ApiChangeType" AS ENUM ('ENDPOINT_ADDED', 'ENDPOINT_REMOVED', 'TRAFFIC_OBSERVED', 'METHOD_CHANGED', 'PARAMETER_ADDED', 'PARAMETER_REMOVED', 'REQUEST_SCHEMA_CHANGED', 'RESPONSE_SCHEMA_CHANGED', 'AUTH_CHANGED', 'STATUS_CHANGED');

-- CreateEnum
CREATE TYPE "ApiChangeConfidence" AS ENUM ('CONFIRMED_SCHEMA_CHANGE', 'OBSERVED_TRAFFIC_CHANGE', 'MISSING_TELEMETRY', 'UNVERIFIED_REMOVAL', 'MANUAL_OVERRIDE');

-- Extend the existing inventory with evidence and discovery metadata.
ALTER TABLE "api_endpoints"
  ADD COLUMN "authScheme" VARCHAR(64),
  ADD COLUMN "discoverySource" "ApiDiscoverySource" NOT NULL DEFAULT 'OPENAPI_IMPORT',
  ADD COLUMN "confidence" INTEGER NOT NULL DEFAULT 50,
  ADD COLUMN "status" "ApiEndpointStatus" NOT NULL DEFAULT 'UNVERIFIED',
  ADD COLUMN "documented" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "observed" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "deprecated" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "queryParameters" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "pathParameters" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "requestContentTypes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "responseContentTypes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "firstDiscoveredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ADD COLUMN "lastChangedAt" TIMESTAMP(3);

-- Backfill existing rows honestly: a linked specification means documented,
-- recorded traffic means observed. Nothing is invented for rows without
-- evidence.
UPDATE "api_endpoints"
SET
  "documented" = ("specificationId" IS NOT NULL),
  "observed" = ("lastSeenAt" IS NOT NULL),
  "discoverySource" = CASE
    WHEN "specificationId" IS NOT NULL THEN 'OPENAPI_IMPORT'::"ApiDiscoverySource"
    ELSE 'APPLICATION_INVENTORY'::"ApiDiscoverySource"
  END,
  "confidence" = CASE WHEN "specificationId" IS NOT NULL THEN 95 ELSE 60 END,
  "status" = CASE
    WHEN "specificationId" IS NOT NULL THEN 'ACTIVE'::"ApiEndpointStatus"
    WHEN "lastSeenAt" IS NOT NULL THEN 'ACTIVE'::"ApiEndpointStatus"
    ELSE 'UNVERIFIED'::"ApiEndpointStatus"
  END,
  "firstDiscoveredAt" = COALESCE("firstSeenAt", "createdAt");

-- CreateTable
CREATE TABLE "api_endpoint_sources" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "endpointId" UUID NOT NULL,
  "source" "ApiDiscoverySource" NOT NULL,
  "confidence" INTEGER NOT NULL DEFAULT 50,
  "firstObservedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastObservedAt" TIMESTAMP(3),
  "evidence" JSONB NOT NULL DEFAULT '{}',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "api_endpoint_sources_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "api_endpoint_snapshots" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "endpointId" UUID,
  "websiteId" UUID,
  "specificationId" UUID,
  "source" "ApiDiscoverySource" NOT NULL,
  "method" VARCHAR(16) NOT NULL,
  "path" VARCHAR(500) NOT NULL,
  "version" VARCHAR(32) NOT NULL,
  "definition" JSONB NOT NULL DEFAULT '{}',
  "contentHash" VARCHAR(128) NOT NULL,
  "capturedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "api_endpoint_snapshots_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "api_endpoint_changes" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "endpointId" UUID,
  "websiteId" UUID,
  "specificationId" UUID,
  "changeType" "ApiChangeType" NOT NULL,
  "confidence" "ApiChangeConfidence" NOT NULL,
  "message" VARCHAR(500) NOT NULL DEFAULT '',
  "previous" JSONB NOT NULL DEFAULT '{}',
  "current" JSONB NOT NULL DEFAULT '{}',
  "detectedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "api_endpoint_changes_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "api_endpoint_sources_endpointId_source_key" ON "api_endpoint_sources"("endpointId", "source");
CREATE INDEX "api_endpoint_sources_organizationId_source_idx" ON "api_endpoint_sources"("organizationId", "source");
CREATE INDEX "api_endpoint_snapshots_organizationId_capturedAt_idx" ON "api_endpoint_snapshots"("organizationId", "capturedAt");
CREATE INDEX "api_endpoint_snapshots_organizationId_endpointId_capturedAt_idx" ON "api_endpoint_snapshots"("organizationId", "endpointId", "capturedAt");
CREATE INDEX "api_endpoint_snapshots_organizationId_specificationId_idx" ON "api_endpoint_snapshots"("organizationId", "specificationId");
CREATE INDEX "api_endpoint_changes_organizationId_detectedAt_idx" ON "api_endpoint_changes"("organizationId", "detectedAt");
CREATE INDEX "api_endpoint_changes_organizationId_endpointId_detectedAt_idx" ON "api_endpoint_changes"("organizationId", "endpointId", "detectedAt");
CREATE INDEX "api_endpoint_changes_organizationId_specificationId_idx" ON "api_endpoint_changes"("organizationId", "specificationId");
CREATE INDEX "api_endpoints_organizationId_discoverySource_idx" ON "api_endpoints"("organizationId", "discoverySource");
CREATE INDEX "api_endpoints_organizationId_status_idx" ON "api_endpoints"("organizationId", "status");
CREATE INDEX "api_endpoints_organizationId_firstDiscoveredAt_idx" ON "api_endpoints"("organizationId", "firstDiscoveredAt");

-- AddForeignKey
ALTER TABLE "api_endpoint_sources" ADD CONSTRAINT "api_endpoint_sources_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_sources" ADD CONSTRAINT "api_endpoint_sources_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "api_endpoints"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_snapshots" ADD CONSTRAINT "api_endpoint_snapshots_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_snapshots" ADD CONSTRAINT "api_endpoint_snapshots_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_snapshots" ADD CONSTRAINT "api_endpoint_snapshots_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "api_endpoints"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_changes" ADD CONSTRAINT "api_endpoint_changes_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_changes" ADD CONSTRAINT "api_endpoint_changes_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "api_endpoint_changes" ADD CONSTRAINT "api_endpoint_changes_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "api_endpoints"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Backfill one evidence row per pre-existing endpoint so the inventory keeps
-- an explicit provenance instead of presenting legacy rows as fully observed.
INSERT INTO "api_endpoint_sources" (
  "id", "organizationId", "endpointId", "source", "confidence",
  "firstObservedAt", "lastObservedAt", "evidence", "createdAt", "updatedAt"
)
SELECT
  gen_random_uuid(),
  "organizationId",
  "id",
  "discoverySource",
  "confidence",
  "firstDiscoveredAt",
  "lastSeenAt",
  jsonb_build_object('backfilled', true),
  CURRENT_TIMESTAMP,
  CURRENT_TIMESTAMP
FROM "api_endpoints";

-- Row-level security: same tenant policy as the rest of the schema.
ALTER TABLE "api_endpoint_sources" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_endpoint_sources" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_endpoint_sources_tenant_isolation" ON "api_endpoint_sources"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_endpoint_snapshots" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_endpoint_snapshots" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_endpoint_snapshots_tenant_isolation" ON "api_endpoint_snapshots"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "api_endpoint_changes" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "api_endpoint_changes" FORCE ROW LEVEL SECURITY;
CREATE POLICY "api_endpoint_changes_tenant_isolation" ON "api_endpoint_changes"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Grant the non-superuser runtime role when it exists (local/prod runbook).
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "api_endpoint_sources" TO shieldx_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON "api_endpoint_snapshots" TO shieldx_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON "api_endpoint_changes" TO shieldx_app;
  END IF;
END $$;
