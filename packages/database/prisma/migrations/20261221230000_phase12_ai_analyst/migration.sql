-- Phase 12: AI Security Analyst persistence.
--
-- The AI service is stateless and never touches a database. The control plane
-- stores each validated analysis plus token/cost estimates, and every
-- recommendation is created pending explicit human approval. Approval records
-- a decision only; no gateway policy is ever changed by this module.

CREATE TYPE "AiAnalysisKind" AS ENUM (
  'INCIDENT_ANALYSIS',
  'CLASSIFICATION',
  'CORRELATION',
  'TIMELINE',
  'DAILY_REPORT',
  'QUERY'
);
CREATE TYPE "AiAnalysisStatus" AS ENUM ('COMPLETED', 'INSUFFICIENT_EVIDENCE', 'FAILED');
CREATE TYPE "AiRecommendationAction" AS ENUM (
  'MONITOR',
  'BLOCK_TEMPORARY',
  'ADD_RATE_LIMIT',
  'ENABLE_CHALLENGE',
  'TUNE_RULE',
  'REVIEW_RULE',
  'INVESTIGATE',
  'NO_ACTION'
);
CREATE TYPE "AiRecommendationStatus" AS ENUM ('PENDING_APPROVAL', 'APPROVED', 'REJECTED');

CREATE TABLE "ai_analyses" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "incidentId" UUID,
  "kind" "AiAnalysisKind" NOT NULL,
  "status" "AiAnalysisStatus" NOT NULL,
  "summary" TEXT NOT NULL,
  "answer" TEXT,
  "confidence" DOUBLE PRECISION NOT NULL DEFAULT 0,
  "severity" "EventSeverity",
  "falsePositiveVerdict" VARCHAR(32),
  "classifications" JSONB NOT NULL DEFAULT '[]',
  "severityRecommendation" JSONB,
  "rootCauses" JSONB NOT NULL DEFAULT '[]',
  "falsePositive" JSONB,
  "timeline" JSONB NOT NULL DEFAULT '[]',
  "evidence" JSONB NOT NULL DEFAULT '[]',
  "missingEvidence" JSONB NOT NULL DEFAULT '[]',
  "caveats" JSONB NOT NULL DEFAULT '[]',
  "injectionSignals" JSONB NOT NULL DEFAULT '[]',
  "redactionCount" INTEGER NOT NULL DEFAULT 0,
  "simulated" BOOLEAN NOT NULL DEFAULT true,
  "provider" VARCHAR(64) NOT NULL,
  "model" VARCHAR(128) NOT NULL,
  "inputTokens" INTEGER NOT NULL DEFAULT 0,
  "outputTokens" INTEGER NOT NULL DEFAULT 0,
  "costUsd" DECIMAL(12, 6) NOT NULL DEFAULT 0,
  "requestedById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ai_analyses_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ai_recommendations" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "analysisId" UUID NOT NULL,
  "action" "AiRecommendationAction" NOT NULL,
  "targetType" VARCHAR(32) NOT NULL DEFAULT 'NONE',
  "targetRef" VARCHAR(128) NOT NULL DEFAULT '',
  "title" VARCHAR(240) NOT NULL,
  "rationale" TEXT NOT NULL DEFAULT '',
  "priority" VARCHAR(16) NOT NULL DEFAULT 'medium',
  "confidence" DOUBLE PRECISION NOT NULL DEFAULT 0,
  "evidenceIds" JSONB NOT NULL DEFAULT '[]',
  "status" "AiRecommendationStatus" NOT NULL DEFAULT 'PENDING_APPROVAL',
  "advisoryOnly" BOOLEAN NOT NULL DEFAULT true,
  "policyValidated" BOOLEAN NOT NULL DEFAULT false,
  "policyIssues" JSONB NOT NULL DEFAULT '[]',
  "reviewedById" UUID,
  "reviewedAt" TIMESTAMP(3),
  "decisionNote" TEXT NOT NULL DEFAULT '',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "ai_recommendations_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "ai_analyses_organizationId_createdAt_idx"
  ON "ai_analyses"("organizationId", "createdAt");
CREATE INDEX "ai_analyses_organizationId_kind_idx"
  ON "ai_analyses"("organizationId", "kind");
CREATE INDEX "ai_analyses_organizationId_status_idx"
  ON "ai_analyses"("organizationId", "status");
CREATE INDEX "ai_analyses_organizationId_websiteId_createdAt_idx"
  ON "ai_analyses"("organizationId", "websiteId", "createdAt");
CREATE INDEX "ai_analyses_organizationId_incidentId_idx"
  ON "ai_analyses"("organizationId", "incidentId");

CREATE INDEX "ai_recommendations_organizationId_status_idx"
  ON "ai_recommendations"("organizationId", "status");
CREATE INDEX "ai_recommendations_organizationId_analysisId_idx"
  ON "ai_recommendations"("organizationId", "analysisId");
CREATE INDEX "ai_recommendations_organizationId_createdAt_idx"
  ON "ai_recommendations"("organizationId", "createdAt");

ALTER TABLE "ai_analyses"
  ADD CONSTRAINT "ai_analyses_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ai_recommendations"
  ADD CONSTRAINT "ai_recommendations_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ai_recommendations"
  ADD CONSTRAINT "ai_recommendations_analysisId_fkey"
  FOREIGN KEY ("analysisId") REFERENCES "ai_analyses"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ai_analyses" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ai_analyses" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ai_analyses_tenant_isolation" ON "ai_analyses"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "ai_recommendations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ai_recommendations" FORCE ROW LEVEL SECURITY;
CREATE POLICY "ai_recommendations_tenant_isolation" ON "ai_recommendations"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));
