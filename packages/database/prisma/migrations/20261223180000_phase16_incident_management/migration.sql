-- Phase 16: Enterprise Incident Management.
--
-- Extends the existing security_incidents model additively and adds the
-- lifecycle, assignment, evidence, task, SLA, report and notification tables.
-- No existing column or row is dropped. Evidence bytes live outside the
-- database (private local object store); only metadata is persisted here.

-- Enums ------------------------------------------------------------------

ALTER TYPE "IncidentStatus" ADD VALUE IF NOT EXISTS 'ACKNOWLEDGED';
ALTER TYPE "IncidentStatus" ADD VALUE IF NOT EXISTS 'CLOSED';
ALTER TYPE "IncidentStatus" ADD VALUE IF NOT EXISTS 'REOPENED';
ALTER TYPE "IncidentStatus" ADD VALUE IF NOT EXISTS 'FALSE_POSITIVE';

ALTER TYPE "MembershipRole" ADD VALUE IF NOT EXISTS 'SECURITY_MANAGER';
ALTER TYPE "MembershipRole" ADD VALUE IF NOT EXISTS 'EXECUTIVE';

CREATE TYPE "IncidentPriority" AS ENUM ('P1', 'P2', 'P3', 'P4');
CREATE TYPE "IncidentTaskStatus" AS ENUM ('PENDING', 'IN_PROGRESS', 'COMPLETED', 'BLOCKED');
CREATE TYPE "IncidentEvidenceStatus" AS ENUM ('PENDING_SCAN', 'AVAILABLE', 'QUARANTINED', 'REJECTED');
CREATE TYPE "IncidentReportStatus" AS ENUM ('DRAFT', 'IN_REVIEW', 'APPROVED', 'FINALIZED');
CREATE TYPE "IncidentAssignmentType" AS ENUM ('PRIMARY', 'COLLABORATOR', 'TEAM');
CREATE TYPE "IncidentRelationType" AS ENUM ('LINK', 'MERGE');
CREATE TYPE "IncidentNotificationChannel" AS ENUM ('EMAIL', 'SLACK', 'TEAMS', 'WEBHOOK');
CREATE TYPE "IncidentNotificationStatus" AS ENUM ('PENDING', 'SENT', 'FAILED', 'SKIPPED');

-- Existing incident table -------------------------------------------------

ALTER TABLE "security_incidents" ADD COLUMN "incidentNumber" VARCHAR(32);
ALTER TABLE "security_incidents" ADD COLUMN "priority" "IncidentPriority" NOT NULL DEFAULT 'P3';
ALTER TABLE "security_incidents" ADD COLUMN "environment" "EnvironmentType";
ALTER TABLE "security_incidents" ADD COLUMN "detectionSource" VARCHAR(64) NOT NULL DEFAULT 'MANUAL';
ALTER TABLE "security_incidents" ADD COLUMN "dedupKey" VARCHAR(320);
ALTER TABLE "security_incidents" ADD COLUMN "teamId" UUID;
ALTER TABLE "security_incidents" ADD COLUMN "createdById" UUID;
ALTER TABLE "security_incidents" ADD COLUMN "updatedById" UUID;
ALTER TABLE "security_incidents" ADD COLUMN "resolvedById" UUID;
ALTER TABLE "security_incidents" ADD COLUMN "mergedIntoId" UUID;
ALTER TABLE "security_incidents" ADD COLUMN "acknowledgedAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "closedAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "reopenedAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "reopenCount" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "security_incidents" ADD COLUMN "resolutionSummary" TEXT NOT NULL DEFAULT '';
ALTER TABLE "security_incidents" ADD COLUMN "rootCause" TEXT NOT NULL DEFAULT '';
ALTER TABLE "security_incidents" ADD COLUMN "actionsTaken" TEXT NOT NULL DEFAULT '';
ALTER TABLE "security_incidents" ADD COLUMN "remainingRisks" TEXT NOT NULL DEFAULT '';
ALTER TABLE "security_incidents" ADD COLUMN "falsePositiveReason" TEXT;
ALTER TABLE "security_incidents" ADD COLUMN "slaAckDueAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "slaResolveDueAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "slaAckBreachedAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "slaResolveBreachedAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "slaPausedAt" TIMESTAMP(3);
ALTER TABLE "security_incidents" ADD COLUMN "slaPausedMs" INTEGER NOT NULL DEFAULT 0;

-- Backfill human-readable ids for incidents created before Phase 16.
WITH numbered AS (
  SELECT "id", row_number() OVER (
    PARTITION BY "organizationId" ORDER BY "createdAt", "id"
  ) AS rn
  FROM "security_incidents"
)
UPDATE "security_incidents" i
SET "incidentNumber" = 'INC-' || lpad(numbered.rn::text, 6, '0')
FROM numbered
WHERE i."id" = numbered."id";

UPDATE "security_incidents" SET "incidentNumber" = 'INC-000001' WHERE "incidentNumber" IS NULL;
ALTER TABLE "security_incidents" ALTER COLUMN "incidentNumber" SET NOT NULL;

CREATE UNIQUE INDEX "security_incidents_organizationId_incidentNumber_key"
  ON "security_incidents"("organizationId", "incidentNumber");
CREATE UNIQUE INDEX "security_incidents_organizationId_dedupKey_key"
  ON "security_incidents"("organizationId", "dedupKey");
CREATE INDEX "security_incidents_organizationId_priority_idx"
  ON "security_incidents"("organizationId", "priority");
CREATE INDEX "security_incidents_organizationId_assignedToId_idx"
  ON "security_incidents"("organizationId", "assignedToId");
CREATE INDEX "security_incidents_organizationId_teamId_idx"
  ON "security_incidents"("organizationId", "teamId");

ALTER TABLE "security_incidents"
  ADD CONSTRAINT "security_incidents_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "security_incidents"
  ADD CONSTRAINT "security_incidents_updatedById_fkey"
  FOREIGN KEY ("updatedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "security_incidents"
  ADD CONSTRAINT "security_incidents_resolvedById_fkey"
  FOREIGN KEY ("resolvedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "security_incidents"
  ADD CONSTRAINT "security_incidents_mergedIntoId_fkey"
  FOREIGN KEY ("mergedIntoId") REFERENCES "security_incidents"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Teams and counters ------------------------------------------------------

CREATE TABLE "security_teams" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "name" VARCHAR(120) NOT NULL,
  "description" VARCHAR(500) NOT NULL DEFAULT '',
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "security_teams_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "security_teams_organizationId_name_key"
  ON "security_teams"("organizationId", "name");
ALTER TABLE "security_teams"
  ADD CONSTRAINT "security_teams_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "security_incidents"
  ADD CONSTRAINT "security_incidents_teamId_fkey"
  FOREIGN KEY ("teamId") REFERENCES "security_teams"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "incident_counters" (
  "organizationId" UUID NOT NULL,
  "lastValue" INTEGER NOT NULL DEFAULT 0,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_counters_pkey" PRIMARY KEY ("organizationId")
);
ALTER TABLE "incident_counters"
  ADD CONSTRAINT "incident_counters_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Assignments -------------------------------------------------------------

CREATE TABLE "incident_assignments" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "assigneeId" UUID,
  "teamId" UUID,
  "assignmentType" "IncidentAssignmentType" NOT NULL DEFAULT 'PRIMARY',
  "action" VARCHAR(32) NOT NULL DEFAULT 'assigned',
  "note" VARCHAR(500) NOT NULL DEFAULT '',
  "assignedById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "incident_assignments_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_assignments_organizationId_incidentId_createdAt_idx"
  ON "incident_assignments"("organizationId", "incidentId", "createdAt");
CREATE INDEX "incident_assignments_organizationId_assigneeId_idx"
  ON "incident_assignments"("organizationId", "assigneeId");
ALTER TABLE "incident_assignments"
  ADD CONSTRAINT "incident_assignments_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_assignments"
  ADD CONSTRAINT "incident_assignments_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_assignments"
  ADD CONSTRAINT "incident_assignments_assigneeId_fkey"
  FOREIGN KEY ("assigneeId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "incident_assignments"
  ADD CONSTRAINT "incident_assignments_assignedById_fkey"
  FOREIGN KEY ("assignedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "incident_assignments"
  ADD CONSTRAINT "incident_assignments_teamId_fkey"
  FOREIGN KEY ("teamId") REFERENCES "security_teams"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Notes -------------------------------------------------------------------

CREATE TABLE "incident_notes" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "authorId" UUID,
  "content" TEXT NOT NULL,
  "evidenceRefs" JSONB NOT NULL DEFAULT '[]',
  "editedAt" TIMESTAMP(3),
  "editedById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_notes_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_notes_organizationId_incidentId_createdAt_idx"
  ON "incident_notes"("organizationId", "incidentId", "createdAt");
ALTER TABLE "incident_notes"
  ADD CONSTRAINT "incident_notes_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_notes"
  ADD CONSTRAINT "incident_notes_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_notes"
  ADD CONSTRAINT "incident_notes_authorId_fkey"
  FOREIGN KEY ("authorId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "incident_notes"
  ADD CONSTRAINT "incident_notes_editedById_fkey"
  FOREIGN KEY ("editedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Evidence ----------------------------------------------------------------

CREATE TABLE "incident_evidence" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "uploadedById" UUID,
  "fileName" VARCHAR(255) NOT NULL,
  "contentType" VARCHAR(160) NOT NULL,
  "sizeBytes" INTEGER NOT NULL,
  "storageKey" VARCHAR(400) NOT NULL,
  "checksum" VARCHAR(128) NOT NULL,
  "status" "IncidentEvidenceStatus" NOT NULL DEFAULT 'PENDING_SCAN',
  "scanEngine" VARCHAR(80) NOT NULL DEFAULT 'local-simulated',
  "scanResult" VARCHAR(500) NOT NULL DEFAULT '',
  "metadata" JSONB NOT NULL DEFAULT '{}',
  "retentionUntil" TIMESTAMP(3),
  "availableAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_evidence_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_evidence_organizationId_incidentId_createdAt_idx"
  ON "incident_evidence"("organizationId", "incidentId", "createdAt");
ALTER TABLE "incident_evidence"
  ADD CONSTRAINT "incident_evidence_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_evidence"
  ADD CONSTRAINT "incident_evidence_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_evidence"
  ADD CONSTRAINT "incident_evidence_uploadedById_fkey"
  FOREIGN KEY ("uploadedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Timeline (append-only) --------------------------------------------------

CREATE TABLE "incident_timeline" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "type" VARCHAR(64) NOT NULL,
  "message" TEXT NOT NULL,
  "actorId" UUID,
  "metadata" JSONB NOT NULL DEFAULT '{}',
  "previousHash" VARCHAR(64) NOT NULL DEFAULT '',
  "hash" VARCHAR(64) NOT NULL,
  "occurredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "incident_timeline_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_timeline_organizationId_incidentId_occurredAt_idx"
  ON "incident_timeline"("organizationId", "incidentId", "occurredAt");
ALTER TABLE "incident_timeline"
  ADD CONSTRAINT "incident_timeline_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_timeline"
  ADD CONSTRAINT "incident_timeline_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_timeline"
  ADD CONSTRAINT "incident_timeline_actorId_fkey"
  FOREIGN KEY ("actorId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE OR REPLACE FUNCTION prevent_incident_timeline_mutation()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'incident_timeline is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER incident_timeline_append_only
BEFORE UPDATE OR DELETE ON "incident_timeline"
FOR EACH ROW EXECUTE FUNCTION prevent_incident_timeline_mutation();

-- Tasks -------------------------------------------------------------------

CREATE TABLE "incident_tasks" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "title" VARCHAR(240) NOT NULL,
  "description" TEXT NOT NULL DEFAULT '',
  "ownerId" UUID,
  "priority" "IncidentPriority" NOT NULL DEFAULT 'P3',
  "dueAt" TIMESTAMP(3),
  "status" "IncidentTaskStatus" NOT NULL DEFAULT 'PENDING',
  "completionEvidence" TEXT NOT NULL DEFAULT '',
  "createdById" UUID,
  "completedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_tasks_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_tasks_organizationId_incidentId_status_idx"
  ON "incident_tasks"("organizationId", "incidentId", "status");
ALTER TABLE "incident_tasks"
  ADD CONSTRAINT "incident_tasks_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_tasks"
  ADD CONSTRAINT "incident_tasks_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_tasks"
  ADD CONSTRAINT "incident_tasks_ownerId_fkey"
  FOREIGN KEY ("ownerId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "incident_tasks"
  ADD CONSTRAINT "incident_tasks_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Status history ----------------------------------------------------------

CREATE TABLE "incident_status_history" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "fromStatus" "IncidentStatus",
  "toStatus" "IncidentStatus" NOT NULL,
  "reason" TEXT NOT NULL DEFAULT '',
  "actorId" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "incident_status_history_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_status_history_organizationId_incidentId_createdAt_idx"
  ON "incident_status_history"("organizationId", "incidentId", "createdAt");
ALTER TABLE "incident_status_history"
  ADD CONSTRAINT "incident_status_history_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_status_history"
  ADD CONSTRAINT "incident_status_history_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_status_history"
  ADD CONSTRAINT "incident_status_history_actorId_fkey"
  FOREIGN KEY ("actorId") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- SLA policies ------------------------------------------------------------

CREATE TABLE "incident_sla_policies" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "priority" "IncidentPriority" NOT NULL,
  "ackMinutes" INTEGER NOT NULL,
  "resolveMinutes" INTEGER NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_sla_policies_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "incident_sla_policies_organizationId_priority_key"
  ON "incident_sla_policies"("organizationId", "priority");
ALTER TABLE "incident_sla_policies"
  ADD CONSTRAINT "incident_sla_policies_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

INSERT INTO "incident_sla_policies" ("id", "organizationId", "priority", "ackMinutes", "resolveMinutes", "updatedAt")
SELECT gen_random_uuid(), o."id", v.priority::"IncidentPriority", v.ack, v.resolve, CURRENT_TIMESTAMP
FROM "organizations" o
CROSS JOIN (VALUES
  ('P1', 15, 240),
  ('P2', 30, 480),
  ('P3', 240, 1440),
  ('P4', 1440, 4320)
) AS v(priority, ack, resolve)
WHERE NOT EXISTS (
  SELECT 1 FROM "incident_sla_policies" p
  WHERE p."organizationId" = o."id" AND p."priority"::text = v.priority
);

-- Reports -----------------------------------------------------------------

CREATE TABLE "incident_reports" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "status" "IncidentReportStatus" NOT NULL DEFAULT 'DRAFT',
  "executiveSummary" TEXT NOT NULL DEFAULT '',
  "content" JSONB NOT NULL DEFAULT '{}',
  "createdById" UUID,
  "reviewedById" UUID,
  "reviewedAt" TIMESTAMP(3),
  "approvedById" UUID,
  "approvedAt" TIMESTAMP(3),
  "finalizedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_reports_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "incident_reports_organizationId_incidentId_createdAt_idx"
  ON "incident_reports"("organizationId", "incidentId", "createdAt");
ALTER TABLE "incident_reports"
  ADD CONSTRAINT "incident_reports_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_reports"
  ADD CONSTRAINT "incident_reports_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_reports"
  ADD CONSTRAINT "incident_reports_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "incident_reports"
  ADD CONSTRAINT "incident_reports_reviewedById_fkey"
  FOREIGN KEY ("reviewedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "incident_reports"
  ADD CONSTRAINT "incident_reports_approvedById_fkey"
  FOREIGN KEY ("approvedById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Notifications -----------------------------------------------------------

CREATE TABLE "incident_notifications" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID,
  "channel" "IncidentNotificationChannel" NOT NULL,
  "event" VARCHAR(64) NOT NULL,
  "recipient" VARCHAR(320) NOT NULL DEFAULT '',
  "status" "IncidentNotificationStatus" NOT NULL DEFAULT 'PENDING',
  "attempts" INTEGER NOT NULL DEFAULT 0,
  "lastError" VARCHAR(500) NOT NULL DEFAULT '',
  "dedupeKey" VARCHAR(320) NOT NULL,
  "payload" JSONB NOT NULL DEFAULT '{}',
  "sentAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "incident_notifications_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "incident_notifications_organizationId_dedupeKey_key"
  ON "incident_notifications"("organizationId", "dedupeKey");
CREATE INDEX "incident_notifications_organizationId_incidentId_createdAt_idx"
  ON "incident_notifications"("organizationId", "incidentId", "createdAt");
CREATE INDEX "incident_notifications_organizationId_status_idx"
  ON "incident_notifications"("organizationId", "status");
ALTER TABLE "incident_notifications"
  ADD CONSTRAINT "incident_notifications_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_notifications"
  ADD CONSTRAINT "incident_notifications_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Relations and linked security events -----------------------------------

CREATE TABLE "incident_relations" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "relatedIncidentId" UUID NOT NULL,
  "relationType" "IncidentRelationType" NOT NULL DEFAULT 'LINK',
  "reason" VARCHAR(500) NOT NULL DEFAULT '',
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "incident_relations_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "incident_relations_organizationId_incidentId_relatedIncidentId_relationType_key"
  ON "incident_relations"("organizationId", "incidentId", "relatedIncidentId", "relationType");
CREATE INDEX "incident_relations_organizationId_relatedIncidentId_idx"
  ON "incident_relations"("organizationId", "relatedIncidentId");
ALTER TABLE "incident_relations"
  ADD CONSTRAINT "incident_relations_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_relations"
  ADD CONSTRAINT "incident_relations_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_relations"
  ADD CONSTRAINT "incident_relations_relatedIncidentId_fkey"
  FOREIGN KEY ("relatedIncidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_relations"
  ADD CONSTRAINT "incident_relations_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "incident_event_links" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "incidentId" UUID NOT NULL,
  "securityEventId" UUID NOT NULL,
  "createdById" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "incident_event_links_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "incident_event_links_organizationId_incidentId_securityEventId_key"
  ON "incident_event_links"("organizationId", "incidentId", "securityEventId");
CREATE INDEX "incident_event_links_organizationId_securityEventId_idx"
  ON "incident_event_links"("organizationId", "securityEventId");
ALTER TABLE "incident_event_links"
  ADD CONSTRAINT "incident_event_links_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_event_links"
  ADD CONSTRAINT "incident_event_links_incidentId_fkey"
  FOREIGN KEY ("incidentId") REFERENCES "security_incidents"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_event_links"
  ADD CONSTRAINT "incident_event_links_securityEventId_fkey"
  FOREIGN KEY ("securityEventId") REFERENCES "security_events"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "incident_event_links"
  ADD CONSTRAINT "incident_event_links_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Row Level Security ------------------------------------------------------

ALTER TABLE "security_teams" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "security_teams" FORCE ROW LEVEL SECURITY;
CREATE POLICY "security_teams_tenant_isolation" ON "security_teams"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

ALTER TABLE "incident_counters" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "incident_counters" FORCE ROW LEVEL SECURITY;
CREATE POLICY "incident_counters_tenant_isolation" ON "incident_counters"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'incident_assignments',
    'incident_notes',
    'incident_evidence',
    'incident_timeline',
    'incident_tasks',
    'incident_status_history',
    'incident_sla_policies',
    'incident_reports',
    'incident_notifications',
    'incident_relations',
    'incident_event_links'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY %I ON %I USING ("organizationId"::text = current_setting(''app.current_organization'', true)) WITH CHECK ("organizationId"::text = current_setting(''app.current_organization'', true))',
      t || '_tenant_isolation', t
    );
  END LOOP;
END $$;

-- Roles, permissions and default grants -----------------------------------

INSERT INTO "roles" ("id", "organizationId", "key", "name", "description", "isSystem", "updatedAt")
SELECT gen_random_uuid(), NULL, v.key, v.name, v.description, true, CURRENT_TIMESTAMP
FROM (VALUES
  ('SECURITY_MANAGER', 'Security Manager', 'Assign incidents, approve resolution and configure SLA targets'),
  ('EXECUTIVE', 'Executive', 'View authorized business summaries without technical evidence')
) AS v(key, name, description)
WHERE NOT EXISTS (
  SELECT 1 FROM "roles" r WHERE r."organizationId" IS NULL AND r."key" = v.key
);

INSERT INTO "permissions" ("id", "key", "name", "category")
SELECT gen_random_uuid(), v.key, v.name, v.category
FROM (VALUES
  ('incident:assign', 'Assign incidents', 'incidents'),
  ('incident:resolve', 'Record incident resolution', 'incidents'),
  ('incident:close', 'Close incidents', 'incidents'),
  ('incident:reopen', 'Reopen incidents', 'incidents'),
  ('incident:merge', 'Link or merge incidents', 'incidents'),
  ('incident:evidence', 'Upload and download incident evidence', 'incidents'),
  ('incident:report', 'Create and approve post-incident reports', 'incidents'),
  ('incident:sla:configure', 'Configure incident SLA targets', 'incidents'),
  ('incident:team:manage', 'Manage incident response teams', 'incidents'),
  ('incident:notification:manage', 'Manage incident notification delivery', 'incidents')
) AS v(key, name, category)
WHERE NOT EXISTS (
  SELECT 1 FROM "permissions" p WHERE p."key" = v.key
);

INSERT INTO "role_permissions" ("roleId", "permissionId")
SELECT r."id", p."id"
FROM (VALUES
  ('OWNER', 'incident:read'),
  ('OWNER', 'incident:write'),
  ('OWNER', 'incident:assign'),
  ('OWNER', 'incident:resolve'),
  ('OWNER', 'incident:close'),
  ('OWNER', 'incident:reopen'),
  ('OWNER', 'incident:merge'),
  ('OWNER', 'incident:evidence'),
  ('OWNER', 'incident:report'),
  ('OWNER', 'incident:sla:configure'),
  ('OWNER', 'incident:team:manage'),
  ('OWNER', 'incident:notification:manage'),
  ('ADMIN', 'incident:read'),
  ('ADMIN', 'incident:write'),
  ('ADMIN', 'incident:assign'),
  ('ADMIN', 'incident:resolve'),
  ('ADMIN', 'incident:close'),
  ('ADMIN', 'incident:reopen'),
  ('ADMIN', 'incident:merge'),
  ('ADMIN', 'incident:evidence'),
  ('ADMIN', 'incident:report'),
  ('ADMIN', 'incident:sla:configure'),
  ('ADMIN', 'incident:team:manage'),
  ('ADMIN', 'incident:notification:manage'),
  ('SECURITY_MANAGER', 'incident:read'),
  ('SECURITY_MANAGER', 'incident:write'),
  ('SECURITY_MANAGER', 'incident:assign'),
  ('SECURITY_MANAGER', 'incident:resolve'),
  ('SECURITY_MANAGER', 'incident:close'),
  ('SECURITY_MANAGER', 'incident:reopen'),
  ('SECURITY_MANAGER', 'incident:merge'),
  ('SECURITY_MANAGER', 'incident:evidence'),
  ('SECURITY_MANAGER', 'incident:report'),
  ('SECURITY_MANAGER', 'incident:sla:configure'),
  ('SECURITY_MANAGER', 'incident:team:manage'),
  ('SECURITY_MANAGER', 'incident:notification:manage'),
  ('SECURITY_ANALYST', 'incident:read'),
  ('SECURITY_ANALYST', 'incident:write'),
  ('SECURITY_ANALYST', 'incident:assign'),
  ('SECURITY_ANALYST', 'incident:resolve'),
  ('SECURITY_ANALYST', 'incident:merge'),
  ('SECURITY_ANALYST', 'incident:evidence'),
  ('SECURITY_ANALYST', 'incident:report'),
  ('SECURITY_OPERATOR', 'incident:read'),
  ('SECURITY_OPERATOR', 'incident:write'),
  ('SECURITY_OPERATOR', 'incident:evidence'),
  ('SECURITY_OPERATOR', 'incident:resolve'),
  ('READ_ONLY_VIEWER', 'incident:read'),
  ('EXECUTIVE', 'incident:read'),
  ('EXECUTIVE', 'executive:read')
) AS v(role_key, permission_key)
JOIN "roles" r ON r."key" = v.role_key AND r."organizationId" IS NULL
JOIN "permissions" p ON p."key" = v.permission_key
WHERE NOT EXISTS (
  SELECT 1 FROM "role_permissions" rp
  WHERE rp."roleId" = r."id" AND rp."permissionId" = p."id"
);
