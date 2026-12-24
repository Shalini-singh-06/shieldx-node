-- Local-only isolated OWASP Juice Shop target for Phase 7 WAF testing.
--
-- This seeds one protected website whose verified origin is the local Juice
-- Shop instance on 127.0.0.1:3010. It is simulated local test data, not a real
-- customer record and not proof of production protection. All traffic stays on
-- the loopback interface.
--
-- Run with psql against a local development database only, with Juice Shop
-- already listening on 127.0.0.1:3010.

BEGIN;

INSERT INTO organizations (id, slug, name, "updatedAt")
VALUES (
  '11111111-1111-4111-8111-111111111111',
  'shieldx-demo',
  'ShieldX Local Demo',
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name, "updatedAt" = NOW();

INSERT INTO websites (
  id, "organizationId", name, domain, status, "protectionMode",
  "onboardingState", "onboardingStartedAt", "onboardingCompletedAt",
  "proxyStatus", "proxyStatusDetail", health, "healthMessage",
  "protectionActivatedAt", "updatedAt"
)
VALUES (
  '22222222-2222-4222-8222-222222222223',
  '11111111-1111-4111-8111-111111111111',
  'OWASP Juice Shop (isolated)',
  'juice.localhost',
  'PROTECTED',
  'BLOCK',
  'protected',
  NOW() - INTERVAL '10 minutes',
  NOW() - INTERVAL '5 minutes',
  'routing',
  'Local simulated routing to an isolated Juice Shop instance',
  'healthy',
  'Local isolated Juice Shop origin is reachable',
  NOW() - INTERVAL '5 minutes',
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET domain = EXCLUDED.domain,
    status = EXCLUDED.status,
    "protectionMode" = EXCLUDED."protectionMode",
    "onboardingState" = EXCLUDED."onboardingState",
    "onboardingCompletedAt" = EXCLUDED."onboardingCompletedAt",
    "proxyStatus" = EXCLUDED."proxyStatus",
    "proxyStatusDetail" = EXCLUDED."proxyStatusDetail",
    health = EXCLUDED.health,
    "protectionActivatedAt" = EXCLUDED."protectionActivatedAt",
    "updatedAt" = NOW();

INSERT INTO domain_verifications (
  id, "organizationId", "websiteId", domain, method, token, status,
  "isPrimary", "cnameTarget", "verifiedAt"
)
VALUES (
  '44444444-4444-4444-8444-444444444445',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222223',
  'juice.localhost',
  'TXT',
  'shieldx-local-juice-token',
  'VERIFIED',
  TRUE,
  'edge.shieldx.local',
  NOW() - INTERVAL '6 minutes'
)
ON CONFLICT (id) DO UPDATE
SET status = EXCLUDED.status,
    "verifiedAt" = EXCLUDED."verifiedAt",
    "cnameTarget" = EXCLUDED."cnameTarget";

INSERT INTO origin_servers (
  id, "organizationId", "websiteId", label, hostname, port, protocol,
  health, "latencyMs", "lastCheckedAt", "authType", "tlsVerify",
  "verificationStatus", "verifiedAt", "resolvedIps", "lastResolvedAt", "updatedAt"
)
VALUES (
  '33333333-3333-4333-8333-333333333335',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222223',
  'Isolated Juice Shop origin',
  '127.0.0.1',
  3010,
  'http',
  'healthy',
  2,
  NOW(),
  'none',
  FALSE,
  'verified',
  NOW() - INTERVAL '5 minutes',
  ARRAY['127.0.0.1']::text[],
  NOW(),
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET hostname = EXCLUDED.hostname,
    port = EXCLUDED.port,
    protocol = EXCLUDED.protocol,
    health = EXCLUDED.health,
    "authType" = EXCLUDED."authType",
    "tlsVerify" = EXCLUDED."tlsVerify",
    "verificationStatus" = EXCLUDED."verificationStatus",
    "resolvedIps" = EXCLUDED."resolvedIps",
    "lastCheckedAt" = NOW(),
    "updatedAt" = NOW();

INSERT INTO security_policies (
  id, "organizationId", "websiteId", name, description, mode, enabled,
  "wafEnabled", "wafParanoiaLevel", "wafManagedRuleset",
  "wafManagedRulesetVersion", "updatedAt"
)
VALUES (
  '55555555-5555-4555-8555-555555555557',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222223',
  'Isolated Juice Shop WAF Policy',
  'Local simulated WAF policy: OWASP CRS in ENFORCE mode for isolated Juice Shop testing',
  'ENFORCE',
  TRUE,
  TRUE,
  1,
  'OWASP Core Rule Set',
  '4.0.0-embedded',
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET mode = EXCLUDED.mode,
    enabled = EXCLUDED.enabled,
    "wafEnabled" = EXCLUDED."wafEnabled",
    "wafParanoiaLevel" = EXCLUDED."wafParanoiaLevel",
    "wafManagedRuleset" = EXCLUDED."wafManagedRuleset",
    "wafManagedRulesetVersion" = EXCLUDED."wafManagedRulesetVersion",
    "updatedAt" = NOW();

INSERT INTO waf_rules (
  id, "organizationId", "websiteId", "ruleKey", name, description, category,
  pattern, severity, version, conditions, action, priority, enabled, managed,
  "updatedAt"
)
VALUES (
  '66666666-6666-4666-8666-666666666663',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222223',
  'SX-JUICE-SCANNER',
  'Block isolated Juice Shop test scanner header',
  'Website-scoped customer rule used to verify custom rule deployment against the isolated Juice Shop target',
  'custom',
  'shieldx-juice-test',
  'HIGH',
  1,
  '[{"variable":"REQUEST_HEADERS:X-Juice-Scanner","operator":"@contains","pattern":"shieldx-juice-test"}]'::jsonb,
  'BLOCK',
  10,
  TRUE,
  FALSE,
  NOW()
)
ON CONFLICT ("organizationId", "ruleKey") DO UPDATE
SET "websiteId" = EXCLUDED."websiteId",
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    category = EXCLUDED.category,
    pattern = EXCLUDED.pattern,
    severity = EXCLUDED.severity,
    conditions = EXCLUDED.conditions,
    action = EXCLUDED.action,
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO policy_versions (
  id, "organizationId", "policyId", version, mode, document, "createdBy"
)
VALUES (
  '88888888-8888-4888-8888-888888888887',
  '11111111-1111-4111-8111-111111111111',
  '55555555-5555-4555-8555-555555555557',
  1,
  'ENFORCE',
  jsonb_build_object(
    'name', 'Isolated Juice Shop WAF Policy',
    'description', 'Local simulated WAF policy (initial ENFORCE version)',
    'mode', 'ENFORCE',
    'enabled', TRUE,
    'websiteId', '22222222-2222-4222-8222-222222222223',
    'wafEnabled', TRUE,
    'wafParanoiaLevel', 1,
    'wafManagedRuleset', 'OWASP Core Rule Set',
    'wafManagedRulesetVersion', '4.0.0-embedded'
  ),
  'demo-seed'
)
ON CONFLICT ("policyId", version) DO NOTHING;

COMMIT;
