-- Phase 6 gateway routing read model.
--
-- The gateway never queries PostgreSQL on the request path. The control plane
-- periodically reads this view and publishes a policy snapshot to Redis.
--
-- The view is intentionally a read model that joins tenant-owned tables. It is
-- owned by the migration role and runs with the view owner's privileges, so the
-- application role can read only the already-scoped routing projection without
-- needing a tenant context. Only explicitly protected websites with a verified
-- origin are exposed.

CREATE OR REPLACE VIEW "gateway_policy_routing" AS
SELECT DISTINCT ON (w.id)
  w.id                                AS "websiteId",
  w."organizationId"                  AS "organizationId",
  lower(w.domain)                     AS "host",
  w."protectionMode"::text            AS "mode",
  o.hostname                          AS "originHostname",
  o.port                              AS "originPort",
  lower(o.protocol)                   AS "originScheme",
  o."tlsVerify"                       AS "tlsVerify",
  o."tlsServerName"                   AS "tlsServerName",
  o."authType"::text                  AS "authType",
  o.username                          AS "originUsername",
  o."encryptedCredentials"            AS "originEncryptedCredentials",
  w."updatedAt"                       AS "updatedAt"
FROM "websites" w
JOIN "origin_servers" o ON o."websiteId" = w.id
WHERE w.status <> 'PAUSED'
  AND w."onboardingState" = 'protected'
  AND o."verificationStatus" = 'verified'
ORDER BY w.id, o."verifiedAt" DESC NULLS LAST, o."updatedAt" DESC;

COMMENT ON VIEW "gateway_policy_routing" IS
  'Read-only projection published to the ShieldX gateway policy snapshot. Protected websites with verified origins only.';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shieldx_app') THEN
    GRANT SELECT ON "gateway_policy_routing" TO shieldx_app;
  END IF;
END
$$;
