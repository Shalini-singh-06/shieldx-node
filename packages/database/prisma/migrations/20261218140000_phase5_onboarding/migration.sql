-- Phase 5: website onboarding lifecycle, domain management, SSRF-safe origin
-- probes, simulated TLS lifecycle and traffic cutover verification.

-- CreateEnum
CREATE TYPE "OnboardingState" AS ENUM (
  'pending_verification',
  'verified',
  'origin_pending',
  'ssl_pending',
  'ready_for_dns',
  'proxy_verification',
  'protected',
  'failed',
  'suspended'
);

-- CreateEnum
CREATE TYPE "ProxyStatus" AS ENUM ('not_configured', 'pending', 'verifying', 'routing', 'bypassed', 'error');

-- CreateEnum
CREATE TYPE "WebsiteHealth" AS ENUM ('unknown', 'healthy', 'degraded', 'down');

-- CreateEnum
CREATE TYPE "OriginAuthType" AS ENUM ('none', 'basic', 'bearer');

-- CreateEnum
CREATE TYPE "OriginVerificationStatus" AS ENUM ('unverified', 'verifying', 'verified', 'failed');

-- Website onboarding lifecycle
ALTER TABLE "websites"
  ADD COLUMN "onboardingState" "OnboardingState" NOT NULL DEFAULT 'pending_verification',
  ADD COLUMN "onboardingStartedAt" TIMESTAMP(3),
  ADD COLUMN "onboardingCompletedAt" TIMESTAMP(3),
  ADD COLUMN "onboardingFailureReason" TEXT,
  ADD COLUMN "proxyStatus" "ProxyStatus" NOT NULL DEFAULT 'not_configured',
  ADD COLUMN "proxyStatusDetail" VARCHAR(500),
  ADD COLUMN "health" "WebsiteHealth" NOT NULL DEFAULT 'unknown',
  ADD COLUMN "healthMessage" VARCHAR(500),
  ADD COLUMN "lastHealthCheckAt" TIMESTAMP(3),
  ADD COLUMN "lastTrafficAt" TIMESTAMP(3),
  ADD COLUMN "trafficVerifiedAt" TIMESTAMP(3),
  ADD COLUMN "protectionActivatedAt" TIMESTAMP(3),
  ADD COLUMN "suspendedAt" TIMESTAMP(3);

CREATE INDEX "websites_organizationId_onboardingState_idx"
  ON "websites"("organizationId", "onboardingState");

-- Domain verification metadata
ALTER TABLE "domain_verifications"
  ADD COLUMN "isPrimary" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "cnameTarget" VARCHAR(320),
  ADD COLUMN "dnsResult" JSONB,
  ADD COLUMN "failureReason" TEXT,
  ADD COLUMN "verificationAttempts" INTEGER NOT NULL DEFAULT 0;

CREATE INDEX "domain_verifications_websiteId_isPrimary_idx"
  ON "domain_verifications"("websiteId", "isPrimary");

-- Origin configuration and verification metadata
ALTER TABLE "origin_servers"
  ADD COLUMN "label" VARCHAR(160) NOT NULL DEFAULT 'Primary origin',
  ADD COLUMN "authType" "OriginAuthType" NOT NULL DEFAULT 'none',
  ADD COLUMN "username" VARCHAR(320),
  ADD COLUMN "encryptedCredentials" TEXT,
  ADD COLUMN "tlsVerify" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "tlsServerName" VARCHAR(255),
  ADD COLUMN "verificationStatus" "OriginVerificationStatus" NOT NULL DEFAULT 'unverified',
  ADD COLUMN "verifiedAt" TIMESTAMP(3),
  ADD COLUMN "failureReason" TEXT,
  ADD COLUMN "resolvedIps" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "lastResolvedAt" TIMESTAMP(3);

CREATE INDEX "origin_servers_websiteId_verificationStatus_idx"
  ON "origin_servers"("websiteId", "verificationStatus");

-- Certificate lifecycle metadata. `simulated` is explicit because no public
-- certificate authority is contacted by the local build.
ALTER TABLE "ssl_certificates"
  ADD COLUMN "fingerprint" VARCHAR(160),
  ADD COLUMN "keyAlgorithm" VARCHAR(64) NOT NULL DEFAULT 'ECDSA P-256',
  ADD COLUMN "renewalAt" TIMESTAMP(3),
  ADD COLUMN "simulated" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "lastError" TEXT;
