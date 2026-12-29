-- Phase 3: gateway health and telemetry monitoring -------------------------
-- One row per (organization, gatewayId). Health is computed at read time from
-- verified signal timestamps. Historical events are used only to backfill
-- first-seen/counts; their signal timestamps stay NULL so a gateway that never
-- sent a heartbeat or an accepted batch is reported as Unknown, never Healthy.

CREATE TABLE "gateways" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "gatewayId" VARCHAR(128) NOT NULL,
  "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastHeartbeatAt" TIMESTAMP(3),
  "lastIngestAt" TIMESTAMP(3),
  "lastEventAt" TIMESTAMP(3),
  "lastEventOccurredAt" TIMESTAMP(3),
  "totalEventsReceived" INTEGER NOT NULL DEFAULT 0,
  "lastBatchId" VARCHAR(128),
  "lastBatchAccepted" INTEGER NOT NULL DEFAULT 0,
  "failedIngestAttempts" INTEGER NOT NULL DEFAULT 0,
  "lastFailureAt" TIMESTAMP(3),
  "lastFailureReason" VARCHAR(500),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "gateways_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "gateways_organizationId_gatewayId_key"
  ON "gateways"("organizationId", "gatewayId");
CREATE INDEX "gateways_organizationId_lastIngestAt_idx"
  ON "gateways"("organizationId", "lastIngestAt");
CREATE INDEX "gateways_organizationId_lastHeartbeatAt_idx"
  ON "gateways"("organizationId", "lastHeartbeatAt");

ALTER TABLE "gateways"
  ADD CONSTRAINT "gateways_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Backfill known gateways from historical events. No signal timestamps are
-- written on purpose: old event rows are not proof that the gateway is alive.
INSERT INTO "gateways" (
  "id",
  "organizationId",
  "gatewayId",
  "firstSeenAt",
  "lastEventAt",
  "lastEventOccurredAt",
  "totalEventsReceived",
  "createdAt",
  "updatedAt"
)
SELECT
  gen_random_uuid(),
  "organizationId",
  "gatewayId",
  MIN("receivedAt"),
  MAX("receivedAt"),
  MAX("occurredAt"),
  COUNT(*)::int,
  CURRENT_TIMESTAMP,
  CURRENT_TIMESTAMP
FROM "security_events"
WHERE "gatewayId" <> ''
GROUP BY "organizationId", "gatewayId"
ON CONFLICT ("organizationId", "gatewayId") DO NOTHING;

-- Row Level Security ------------------------------------------------------

ALTER TABLE "gateways" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "gateways" FORCE ROW LEVEL SECURITY;
CREATE POLICY "gateways_tenant_isolation" ON "gateways"
  USING ("organizationId"::text = current_setting('app.current_organization', true))
  WITH CHECK ("organizationId"::text = current_setting('app.current_organization', true));
