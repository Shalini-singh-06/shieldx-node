-- Phase 15: evidence-based Security Health Score.
--
-- Snapshots preserve what was measured, with which weights and which scoring
-- version. Category and factor rows keep every deduction explainable. Evidence
-- references are bounded metadata only; raw logs and secrets are never stored.

CREATE TYPE "SecurityScoreScope" AS ENUM ('ORGANIZATION', 'WEBSITE', 'ENVIRONMENT');
CREATE TYPE "SecurityScoreCategoryKey" AS ENUM (
  'WEBSITE_PROTECTION',
  'API_SECURITY',
  'CLOUD_COMPLIANCE',
  'INCIDENT_MANAGEMENT'
);
CREATE TYPE "SecurityScoreStatus" AS ENUM ('AVAILABLE', 'INSUFFICIENT_DATA');
CREATE TYPE "SecurityPosture" AS ENUM (
  'EXCELLENT',
  'GOOD',
  'NEEDS_IMPROVEMENT',
  'AT_RISK',
  'CRITICAL'
);
CREATE TYPE "SecurityScoreFactorStatus" AS ENUM ('PASS', 'FAIL', 'MISSING', 'STALE', 'NOT_CONNECTED');
CREATE TYPE "SecurityScoreRuleKind" AS ENUM (
  'CATEGORY_WEIGHT',
  'POSTURE_THRESHOLD',
  'MINIMUM_EVIDENCE',
  'EVIDENCE_FRESHNESS'
);
CREATE TYPE "SecurityScoreRecommendationStatus" AS ENUM ('OPEN', 'IN_PROGRESS', 'RESOLVED', 'DISMISSED');
CREATE TYPE "SecurityScoreTrigger" AS ENUM ('REQUEST', 'MANUAL', 'SCHEDULED', 'SOURCE_CHANGE');

-- Snapshots --------------------------------------------------------------

CREATE TABLE "security_score_snapshots" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "websiteId" UUID,
  "environment" "EnvironmentType",
  "scope" "SecurityScoreScope" NOT NULL DEFAULT 'ORGANIZATION',
  "status" "SecurityScoreStatus" NOT NULL DEFAULT 'INSUFFICIENT_DATA',
  "score" DOUBLE PRECISION,
  "posture" "SecurityPosture",
  "coveragePercent" DOUBLE PRECISION NOT NULL DEFAULT 0,
  "minimumCoverage" DOUBLE PRECISION NOT NULL DEFAULT 50,
  "totalWeight" INTEGER NOT NULL DEFAULT 100,
  "connectedWeight" INTEGER NOT NULL DEFAULT 0,
  "scoringVersion" VARCHAR(32) NOT NULL DEFAULT '1.0.0',
  "trigger" "SecurityScoreTrigger" NOT NULL DEFAULT 'REQUEST',
  "evidence" JSONB NOT NULL DEFAULT '{}',
  "reasons" JSONB NOT NULL DEFAULT '[]',
  "sourceUpdatedAt" TIMESTAMP(3),
  "calculatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "security_score_snapshots_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "security_score_snapshots_organizationId_calculatedAt_idx"
  ON "security_score_snapshots"("organizationId", "calculatedAt");
CREATE INDEX "security_score_snapshots_organizationId_scope_calculatedAt_idx"
  ON "security_score_snapshots"("organizationId", "scope", "calculatedAt");
CREATE INDEX "security_score_snapshots_organizationId_websiteId_calculatedAt_idx"
  ON "security_score_snapshots"("organizationId", "websiteId", "calculatedAt");
CREATE INDEX "security_score_snapshots_organizationId_environment_calculatedAt_idx"
  ON "security_score_snapshots"("organizationId", "environment", "calculatedAt");

ALTER TABLE "security_score_snapshots"
  ADD CONSTRAINT "security_score_snapshots_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "security_score_snapshots"
  ADD CONSTRAINT "security_score_snapshots_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Categories -------------------------------------------------------------

CREATE TABLE "security_score_categories" (
  "id" UUID NOT NULL,
  "snapshotId" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "key" "SecurityScoreCategoryKey" NOT NULL,
  "weight" INTEGER NOT NULL DEFAULT 0,
  "connected" BOOLEAN NOT NULL DEFAULT false,
  "status" "SecurityScoreStatus" NOT NULL DEFAULT 'INSUFFICIENT_DATA',
  "score" DOUBLE PRECISION,
  "coveragePercent" DOUBLE PRECISION NOT NULL DEFAULT 0,
  "passedControls" INTEGER NOT NULL DEFAULT 0,
  "failedControls" INTEGER NOT NULL DEFAULT 0,
  "missingEvidence" INTEGER NOT NULL DEFAULT 0,
  "staleEvidence" INTEGER NOT NULL DEFAULT 0,
  "controls" JSONB NOT NULL DEFAULT '[]',
  "deductions" JSONB NOT NULL DEFAULT '[]',
  "evidence" JSONB NOT NULL DEFAULT '{}',
  "summary" TEXT NOT NULL DEFAULT '',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "security_score_categories_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "security_score_categories_snapshotId_key_key"
  ON "security_score_categories"("snapshotId", "key");
CREATE INDEX "security_score_categories_organizationId_key_idx"
  ON "security_score_categories"("organizationId", "key");

ALTER TABLE "security_score_categories"
  ADD CONSTRAINT "security_score_categories_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "security_score_categories"
  ADD CONSTRAINT "security_score_categories_snapshotId_fkey"
  FOREIGN KEY ("snapshotId") REFERENCES "security_score_snapshots"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Factors ----------------------------------------------------------------

CREATE TABLE "security_score_factors" (
  "id" UUID NOT NULL,
  "snapshotId" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "categoryKey" "SecurityScoreCategoryKey" NOT NULL,
  "key" VARCHAR(320) NOT NULL,
  "label" VARCHAR(240) NOT NULL,
  "status" "SecurityScoreFactorStatus" NOT NULL DEFAULT 'FAIL',
  "severity" "EventSeverity",
  "pointsDeducted" DOUBLE PRECISION NOT NULL DEFAULT 0,
  "reason" TEXT NOT NULL DEFAULT '',
  "assetType" VARCHAR(32) NOT NULL DEFAULT 'organization',
  "assetId" UUID,
  "assetName" VARCHAR(320) NOT NULL DEFAULT '',
  "evidenceSource" VARCHAR(160) NOT NULL DEFAULT '',
  "evidenceAt" TIMESTAMP(3),
  "metadata" JSONB NOT NULL DEFAULT '{}',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "security_score_factors_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "security_score_factors_snapshotId_categoryKey_idx"
  ON "security_score_factors"("snapshotId", "categoryKey");
CREATE INDEX "security_score_factors_organizationId_categoryKey_createdAt_idx"
  ON "security_score_factors"("organizationId", "categoryKey", "createdAt");

ALTER TABLE "security_score_factors"
  ADD CONSTRAINT "security_score_factors_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "security_score_factors"
  ADD CONSTRAINT "security_score_factors_snapshotId_fkey"
  FOREIGN KEY ("snapshotId") REFERENCES "security_score_snapshots"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Scoring rules (configurable weights, thresholds, freshness) -------------

CREATE TABLE "security_scoring_rules" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "kind" "SecurityScoreRuleKind" NOT NULL,
  "key" VARCHAR(160) NOT NULL,
  "categoryKey" "SecurityScoreCategoryKey",
  "label" VARCHAR(200) NOT NULL,
  "description" TEXT NOT NULL DEFAULT '',
  "weight" INTEGER,
  "threshold" DOUBLE PRECISION,
  "config" JSONB NOT NULL DEFAULT '{}',
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "version" INTEGER NOT NULL DEFAULT 1,
  "updatedById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "security_scoring_rules_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "security_scoring_rules_organizationId_key_key"
  ON "security_scoring_rules"("organizationId", "key");
CREATE INDEX "security_scoring_rules_organizationId_kind_idx"
  ON "security_scoring_rules"("organizationId", "kind");

ALTER TABLE "security_scoring_rules"
  ADD CONSTRAINT "security_scoring_rules_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Recommendations --------------------------------------------------------

CREATE TABLE "security_score_recommendations" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "snapshotId" UUID NOT NULL,
  "dedupeKey" VARCHAR(320) NOT NULL,
  "categoryKey" "SecurityScoreCategoryKey" NOT NULL,
  "severity" "EventSeverity" NOT NULL DEFAULT 'MEDIUM',
  "title" VARCHAR(240) NOT NULL,
  "assetType" VARCHAR(32) NOT NULL DEFAULT 'organization',
  "assetId" UUID,
  "assetName" VARCHAR(320) NOT NULL DEFAULT '',
  "reason" TEXT NOT NULL DEFAULT '',
  "action" TEXT NOT NULL DEFAULT '',
  "owner" VARCHAR(200) NOT NULL DEFAULT 'Security Operations',
  "status" "SecurityScoreRecommendationStatus" NOT NULL DEFAULT 'OPEN',
  "estimatedImprovement" DOUBLE PRECISION,
  "evidence" JSONB NOT NULL DEFAULT '{}',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "security_score_recommendations_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "security_score_recommendations_snapshotId_dedupeKey_key"
  ON "security_score_recommendations"("snapshotId", "dedupeKey");
CREATE INDEX "security_score_recommendations_organizationId_createdAt_idx"
  ON "security_score_recommendations"("organizationId", "createdAt");
CREATE INDEX "security_score_recommendations_organizationId_severity_status_idx"
  ON "security_score_recommendations"("organizationId", "severity", "status");

ALTER TABLE "security_score_recommendations"
  ADD CONSTRAINT "security_score_recommendations_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "security_score_recommendations"
  ADD CONSTRAINT "security_score_recommendations_snapshotId_fkey"
  FOREIGN KEY ("snapshotId") REFERENCES "security_score_snapshots"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Tenant isolation -------------------------------------------------------

ALTER TABLE "security_score_snapshots" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_score_snapshots" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_score_snapshots_tenant_isolation" ON "security_score_snapshots"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_score_categories" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_score_categories" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_score_categories_tenant_isolation" ON "security_score_categories"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_score_factors" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_score_factors" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_score_factors_tenant_isolation" ON "security_score_factors"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_scoring_rules" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_scoring_rules" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_scoring_rules_tenant_isolation" ON "security_scoring_rules"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "security_score_recommendations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_score_recommendations" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_score_recommendations_tenant_isolation" ON "security_score_recommendations"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Permissions ------------------------------------------------------------
-- security_health:read      -> every role (summaries and trends)
-- security_health:evidence  -> owners, admins, analysts, operators (detailed evidence)
-- security_health:configure -> owners and admins only (weights/thresholds)

INSERT INTO "permissions" ("id", "key", "name", "category")
SELECT gen_random_uuid(), v.key, v.name, v.category
FROM (VALUES
  ('security_health:read', 'Read security health score', 'security_health'),
  ('security_health:evidence', 'Inspect security health evidence', 'security_health'),
  ('security_health:configure', 'Configure security health scoring', 'security_health')
) AS v(key, name, category)
WHERE NOT EXISTS (
  SELECT 1 FROM "permissions" p WHERE p."key" = v.key
);

INSERT INTO "role_permissions" ("roleId", "permissionId")
SELECT r."id", p."id"
FROM (VALUES
  ('OWNER', 'security_health:read'),
  ('OWNER', 'security_health:evidence'),
  ('OWNER', 'security_health:configure'),
  ('ADMIN', 'security_health:read'),
  ('ADMIN', 'security_health:evidence'),
  ('ADMIN', 'security_health:configure'),
  ('SECURITY_ANALYST', 'security_health:read'),
  ('SECURITY_ANALYST', 'security_health:evidence'),
  ('SECURITY_OPERATOR', 'security_health:read'),
  ('SECURITY_OPERATOR', 'security_health:evidence'),
  ('READ_ONLY_VIEWER', 'security_health:read'),
  ('BILLING_MANAGER', 'security_health:read')
) AS v(role_key, permission_key)
JOIN "roles" r ON r."key" = v.role_key AND r."organizationId" IS NULL
JOIN "permissions" p ON p."key" = v.permission_key
WHERE NOT EXISTS (
  SELECT 1 FROM "role_permissions" rp
  WHERE rp."roleId" = r."id" AND rp."permissionId" = p."id"
);
