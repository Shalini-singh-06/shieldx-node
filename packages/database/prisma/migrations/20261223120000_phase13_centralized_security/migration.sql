-- Phase 13: centralized security management.
--
-- Adds explicit environments, reusable policy assignments and a production
-- approval queue. Every table carries organizationId and is protected by the
-- same tenant-isolation RLS policy the rest of the control plane uses.

CREATE TYPE "EnvironmentType" AS ENUM ('DEVELOPMENT', 'STAGING', 'PRODUCTION');
CREATE TYPE "PolicyApprovalStatus" AS ENUM ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED');
CREATE TYPE "PolicyApprovalType" AS ENUM ('ASSIGN', 'PROMOTE', 'UPDATE');
CREATE TYPE "ReportScope" AS ENUM ('ORGANIZATION', 'WEBSITE', 'ENVIRONMENT');

-- Websites ---------------------------------------------------------------

ALTER TABLE "websites"
  ADD COLUMN "environment" "EnvironmentType" NOT NULL DEFAULT 'PRODUCTION';

CREATE INDEX "websites_organizationId_environment_idx"
  ON "websites"("organizationId", "environment");

-- Policies ---------------------------------------------------------------

ALTER TABLE "security_policies"
  ADD COLUMN "environment" "EnvironmentType";

CREATE INDEX "security_policies_organizationId_environment_idx"
  ON "security_policies"("organizationId", "environment");

-- Policy assignments -----------------------------------------------------

CREATE TABLE "policy_assignments" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "websiteId" UUID NOT NULL,
  "environment" "EnvironmentType" NOT NULL,
  "mode" "PolicyMode",
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "overrides" JSONB NOT NULL DEFAULT '{}',
  "assignedById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "policy_assignments_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "policy_assignments_policyId_websiteId_key"
  ON "policy_assignments"("policyId", "websiteId");
CREATE INDEX "policy_assignments_organizationId_websiteId_idx"
  ON "policy_assignments"("organizationId", "websiteId");
CREATE INDEX "policy_assignments_organizationId_environment_idx"
  ON "policy_assignments"("organizationId", "environment");

ALTER TABLE "policy_assignments"
  ADD CONSTRAINT "policy_assignments_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "policy_assignments"
  ADD CONSTRAINT "policy_assignments_policyId_fkey"
  FOREIGN KEY ("policyId") REFERENCES "security_policies"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "policy_assignments"
  ADD CONSTRAINT "policy_assignments_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

-- Policy approvals -------------------------------------------------------

CREATE TABLE "policy_approvals" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "websiteId" UUID,
  "environment" "EnvironmentType" NOT NULL,
  "type" "PolicyApprovalType" NOT NULL,
  "status" "PolicyApprovalStatus" NOT NULL DEFAULT 'PENDING',
  "payload" JSONB NOT NULL DEFAULT '{}',
  "validation" JSONB NOT NULL DEFAULT '{}',
  "note" VARCHAR(1000) NOT NULL DEFAULT '',
  "requestedById" UUID,
  "decidedById" UUID,
  "decidedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "policy_approvals_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "policy_approvals_organizationId_status_idx"
  ON "policy_approvals"("organizationId", "status");
CREATE INDEX "policy_approvals_organizationId_policyId_idx"
  ON "policy_approvals"("organizationId", "policyId");
CREATE INDEX "policy_approvals_organizationId_environment_idx"
  ON "policy_approvals"("organizationId", "environment");

ALTER TABLE "policy_approvals"
  ADD CONSTRAINT "policy_approvals_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "policy_approvals"
  ADD CONSTRAINT "policy_approvals_policyId_fkey"
  FOREIGN KEY ("policyId") REFERENCES "security_policies"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "policy_approvals"
  ADD CONSTRAINT "policy_approvals_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

-- Reports ----------------------------------------------------------------

ALTER TABLE "reports"
  ADD COLUMN "websiteId" UUID,
  ADD COLUMN "scope" "ReportScope" NOT NULL DEFAULT 'ORGANIZATION',
  ADD COLUMN "environment" "EnvironmentType",
  ADD COLUMN "filters" JSONB NOT NULL DEFAULT '{}',
  ADD COLUMN "summary" JSONB NOT NULL DEFAULT '{}',
  ADD COLUMN "rowCount" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "generatedAt" TIMESTAMP(3);

CREATE INDEX "reports_organizationId_scope_idx" ON "reports"("organizationId", "scope");
CREATE INDEX "reports_organizationId_websiteId_idx" ON "reports"("organizationId", "websiteId");

ALTER TABLE "reports"
  ADD CONSTRAINT "reports_websiteId_fkey"
  FOREIGN KEY ("websiteId") REFERENCES "websites"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

-- Tenant isolation -------------------------------------------------------

ALTER TABLE "policy_assignments" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "policy_assignments" FORCE ROW LEVEL SECURITY;
CREATE POLICY "policy_assignments_tenant_isolation" ON "policy_assignments"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "policy_approvals" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "policy_approvals" FORCE ROW LEVEL SECURITY;
CREATE POLICY "policy_approvals_tenant_isolation" ON "policy_approvals"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

-- Permissions ------------------------------------------------------------

INSERT INTO "permissions" ("id", "key", "name", "category")
SELECT gen_random_uuid(), v.key, v.name, v.category
FROM (VALUES
  ('environment:read', 'Read environments', 'environments'),
  ('environment:write', 'Manage environments', 'environments'),
  ('report:read', 'Read security reports', 'reports'),
  ('report:write', 'Generate security reports', 'reports'),
  ('policy:approve', 'Approve production policy changes', 'policies')
) AS v(key, name, category)
WHERE NOT EXISTS (
  SELECT 1 FROM "permissions" p WHERE p."key" = v.key
);

INSERT INTO "role_permissions" ("roleId", "permissionId")
SELECT r."id", p."id"
FROM (VALUES
  ('OWNER', 'environment:read'), ('OWNER', 'environment:write'),
  ('OWNER', 'report:read'), ('OWNER', 'report:write'), ('OWNER', 'policy:approve'),
  ('ADMIN', 'environment:read'), ('ADMIN', 'environment:write'),
  ('ADMIN', 'report:read'), ('ADMIN', 'report:write'), ('ADMIN', 'policy:approve'),
  ('SECURITY_ANALYST', 'environment:read'),
  ('SECURITY_ANALYST', 'report:read'), ('SECURITY_ANALYST', 'report:write'),
  ('SECURITY_OPERATOR', 'environment:read'), ('SECURITY_OPERATOR', 'environment:write'),
  ('SECURITY_OPERATOR', 'report:read'), ('SECURITY_OPERATOR', 'report:write'),
  ('READ_ONLY_VIEWER', 'environment:read'), ('READ_ONLY_VIEWER', 'report:read')
) AS v(role_key, permission_key)
JOIN "roles" r ON r."key" = v.role_key AND r."organizationId" IS NULL
JOIN "permissions" p ON p."key" = v.permission_key
WHERE NOT EXISTS (
  SELECT 1 FROM "role_permissions" rp
  WHERE rp."roleId" = r."id" AND rp."permissionId" = p."id"
);
