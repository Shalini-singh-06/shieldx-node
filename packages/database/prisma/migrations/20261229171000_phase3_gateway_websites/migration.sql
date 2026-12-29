-- Phase 3 follow-up: remember which websites a gateway reported in accepted
-- batches. This is association only; health still comes from verified signals.
ALTER TABLE "gateways"
  ADD COLUMN "websiteIds" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

UPDATE "gateways" AS gateway
SET "websiteIds" = backfill.ids
FROM (
  SELECT
    "organizationId",
    "gatewayId",
    array_agg(DISTINCT "websiteId"::text) AS ids
  FROM "security_events"
  WHERE "gatewayId" <> '' AND "websiteId" IS NOT NULL
  GROUP BY "organizationId", "gatewayId"
) AS backfill
WHERE gateway."organizationId" = backfill."organizationId"
  AND gateway."gatewayId" = backfill."gatewayId";
