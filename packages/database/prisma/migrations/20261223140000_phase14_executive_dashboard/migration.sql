-- Phase 14: Executive Security Dashboard.
--
-- Adds organization-tracked compliance controls and an executive report
-- template marker on the existing reports table. No measured security metric is
-- stored here: every executive figure is derived from existing telemetry,
-- website, incident, API finding and compliance rows at request time.

CREATE TYPE "ComplianceFramework" AS ENUM ('ISO_27001', 'SOC_2', 'GDPR');
CREATE TYPE "ComplianceControlStatus" AS ENUM (
  'NOT_ASSESSED',
  'COMPLIANT',
  'PARTIALLY_COMPLIANT',
  'NON_COMPLIANT',
  'NEEDS_REVIEW'
);
CREATE TYPE "ExecutiveReportTemplate" AS ENUM (
  'WEEKLY_SUMMARY',
  'MONTHLY_REPORT',
  'QUARTERLY_REVIEW',
  'SECURITY_POSTURE',
  'COMPLIANCE_SUMMARY',
  'CRITICAL_INCIDENT'
);

-- Compliance controls ----------------------------------------------------

CREATE TABLE "compliance_controls" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "framework" "ComplianceFramework" NOT NULL,
  "code" VARCHAR(32) NOT NULL,
  "title" VARCHAR(240) NOT NULL,
  "description" TEXT NOT NULL DEFAULT '',
  "status" "ComplianceControlStatus" NOT NULL DEFAULT 'NOT_ASSESSED',
  "ownerId" UUID,
  "ownerName" VARCHAR(200) NOT NULL DEFAULT '',
  "evidenceUrl" VARCHAR(1000),
  "evidenceNotes" TEXT NOT NULL DEFAULT '',
  "evidenceUpdatedAt" TIMESTAMP(3),
  "lastReviewedAt" TIMESTAMP(3),
  "nextReviewAt" TIMESTAMP(3),
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "compliance_controls_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "compliance_controls_organizationId_framework_code_key"
  ON "compliance_controls"("organizationId", "framework", "code");
CREATE INDEX "compliance_controls_organizationId_framework_idx"
  ON "compliance_controls"("organizationId", "framework");
CREATE INDEX "compliance_controls_organizationId_status_idx"
  ON "compliance_controls"("organizationId", "status");

ALTER TABLE "compliance_controls"
  ADD CONSTRAINT "compliance_controls_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

-- Executive reports ------------------------------------------------------

ALTER TABLE "reports"
  ADD COLUMN "executiveTemplate" "ExecutiveReportTemplate";

CREATE INDEX "reports_organizationId_executiveTemplate_idx"
  ON "reports"("organizationId", "executiveTemplate");

-- Tenant isolation -------------------------------------------------------

ALTER TABLE "compliance_controls" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "compliance_controls" FORCE ROW LEVEL SECURITY;
CREATE POLICY "compliance_controls_tenant_isolation" ON "compliance_controls"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Permissions ------------------------------------------------------------
-- Executive dashboards are restricted to owners and admins. Compliance controls
-- are readable by the whole security team but only owners and admins may edit.

INSERT INTO "permissions" ("id", "key", "name", "category")
SELECT gen_random_uuid(), v.key, v.name, v.category
FROM (VALUES
  ('executive:read', 'Read executive security dashboards', 'executive'),
  ('compliance:read', 'Read compliance controls', 'compliance'),
  ('compliance:write', 'Manage compliance controls', 'compliance')
) AS v(key, name, category)
WHERE NOT EXISTS (
  SELECT 1 FROM "permissions" p WHERE p."key" = v.key
);

INSERT INTO "role_permissions" ("roleId", "permissionId")
SELECT r."id", p."id"
FROM (VALUES
  ('OWNER', 'executive:read'),
  ('OWNER', 'compliance:read'), ('OWNER', 'compliance:write'),
  ('ADMIN', 'executive:read'),
  ('ADMIN', 'compliance:read'), ('ADMIN', 'compliance:write'),
  ('SECURITY_ANALYST', 'compliance:read'),
  ('SECURITY_OPERATOR', 'compliance:read'),
  ('READ_ONLY_VIEWER', 'compliance:read')
) AS v(role_key, permission_key)
JOIN "roles" r ON r."key" = v.role_key AND r."organizationId" IS NULL
JOIN "permissions" p ON p."key" = v.permission_key
WHERE NOT EXISTS (
  SELECT 1 FROM "role_permissions" rp
  WHERE rp."roleId" = r."id" AND rp."permissionId" = p."id"
);
