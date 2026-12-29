-- Phase 18: SSL & Certificate Intelligence.
--
-- Adds organization-scoped monitoring targets, immutable TLS check results and
-- per-organization warning thresholds. Raw certificate bytes, private keys and
-- credentials are never stored. Every table is protected by the same FORCE
-- ROW LEVEL SECURITY tenant policy used by the rest of the schema.

-- CreateEnum
CREATE TYPE "SslMonitorStatus" AS ENUM ('VALID', 'EXPIRING_SOON', 'EXPIRED', 'INVALID', 'CHAIN_INVALID', 'MONITORING_ERROR', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "SslCheckTrigger" AS ENUM ('SCHEDULED', 'MANUAL');

-- CreateEnum
CREATE TYPE "SslCertificateChange" AS ENUM ('NONE', 'FIRST_SEEN', 'RENEWAL', 'REPLACEMENT');

-- CreateEnum
CREATE TYPE "SslTargetSource" AS ENUM ('WEBSITE', 'DOMAIN_VERIFICATION');

-- CreateTable
CREATE TABLE "ssl_monitor_targets" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "websiteId" UUID NOT NULL,
    "hostname" VARCHAR(320) NOT NULL,
    "port" INTEGER NOT NULL DEFAULT 443,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "source" "SslTargetSource" NOT NULL DEFAULT 'WEBSITE',
    "lastStatus" "SslMonitorStatus" NOT NULL DEFAULT 'UNKNOWN',
    "lastCheckedAt" TIMESTAMP(3),
    "lastSuccessfulCheckAt" TIMESTAMP(3),
    "lastIssuer" VARCHAR(1000),
    "lastValidTo" TIMESTAMP(3),
    "lastRemainingDays" INTEGER,
    "lastChangeType" "SslCertificateChange" NOT NULL DEFAULT 'NONE',
    "consecutiveFailures" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ssl_monitor_targets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ssl_check_results" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "targetId" UUID NOT NULL,
    "trigger" "SslCheckTrigger" NOT NULL DEFAULT 'SCHEDULED',
    "status" "SslMonitorStatus" NOT NULL,
    "errorCode" VARCHAR(64),
    "errorMessage" TEXT,
    "checkedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "durationMs" INTEGER,
    "resolvedAddresses" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "hostname" VARCHAR(320) NOT NULL,
    "port" INTEGER NOT NULL DEFAULT 443,
    "subject" VARCHAR(1000),
    "issuer" VARCHAR(1000),
    "commonName" VARCHAR(320),
    "sans" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "serialNumber" VARCHAR(160),
    "fingerprintSha256" VARCHAR(160),
    "signatureAlgorithm" VARCHAR(96),
    "publicKeyAlgorithm" VARCHAR(64),
    "publicKeyBits" INTEGER,
    "validFrom" TIMESTAMP(3),
    "validTo" TIMESTAMP(3),
    "remainingDays" INTEGER,
    "tlsVersion" VARCHAR(32),
    "cipherName" VARCHAR(96),
    "hostnameVerified" BOOLEAN NOT NULL DEFAULT false,
    "chainValid" BOOLEAN NOT NULL DEFAULT false,
    "trustError" TEXT,
    "chain" JSONB,
    "changeType" "SslCertificateChange" NOT NULL DEFAULT 'NONE',
    "previousFingerprint" VARCHAR(160),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ssl_check_results_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ssl_monitoring_settings" (
    "organizationId" UUID NOT NULL,
    "warningThresholdDays" INTEGER[] DEFAULT ARRAY[30, 14, 7, 1],
    "checkIntervalSeconds" INTEGER NOT NULL DEFAULT 21600,
    "notificationsEnabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ssl_monitoring_settings_pkey" PRIMARY KEY ("organizationId")
);

-- CreateIndex
CREATE UNIQUE INDEX "ssl_monitor_targets_organizationId_hostname_port_key" ON "ssl_monitor_targets"("organizationId", "hostname", "port");
CREATE INDEX "ssl_monitor_targets_organizationId_lastStatus_idx" ON "ssl_monitor_targets"("organizationId", "lastStatus");
CREATE INDEX "ssl_monitor_targets_organizationId_websiteId_idx" ON "ssl_monitor_targets"("organizationId", "websiteId");
CREATE INDEX "ssl_monitor_targets_organizationId_lastCheckedAt_idx" ON "ssl_monitor_targets"("organizationId", "lastCheckedAt");

CREATE INDEX "ssl_check_results_organizationId_checkedAt_idx" ON "ssl_check_results"("organizationId", "checkedAt");
CREATE INDEX "ssl_check_results_targetId_checkedAt_idx" ON "ssl_check_results"("targetId", "checkedAt");
CREATE INDEX "ssl_check_results_organizationId_status_idx" ON "ssl_check_results"("organizationId", "status");

-- AddForeignKey
ALTER TABLE "ssl_monitor_targets" ADD CONSTRAINT "ssl_monitor_targets_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ssl_monitor_targets" ADD CONSTRAINT "ssl_monitor_targets_websiteId_fkey" FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ssl_check_results" ADD CONSTRAINT "ssl_check_results_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ssl_check_results" ADD CONSTRAINT "ssl_check_results_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "ssl_monitor_targets"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ssl_monitoring_settings" ADD CONSTRAINT "ssl_monitoring_settings_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Row-level security: same tenant policy as the rest of the schema.
ALTER TABLE "ssl_monitor_targets" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ssl_monitor_targets" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ssl_monitor_targets_tenant_isolation" ON "ssl_monitor_targets"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "ssl_check_results" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ssl_check_results" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ssl_check_results_tenant_isolation" ON "ssl_check_results"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "ssl_monitoring_settings" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ssl_monitoring_settings" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ssl_monitoring_settings_tenant_isolation" ON "ssl_monitoring_settings"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Grant the non-superuser runtime role when it exists (local/prod runbook).
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "ssl_monitor_targets" TO shieldx_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON "ssl_check_results" TO shieldx_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON "ssl_monitoring_settings" TO shieldx_app;
  END IF;
END $$;
