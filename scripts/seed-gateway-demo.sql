-- Local-only demo data for the Phase 6 gateway.
--
-- This seeds one protected website whose verified origin is the isolated
-- test-origin app on 127.0.0.1:9001. It is simulated local data, not a real
-- customer record and not proof of production protection.
--
-- Run with psql against a local development database only.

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
  '22222222-2222-4222-8222-222222222222',
  '11111111-1111-4111-8111-111111111111',
  'Gateway Demo Site',
  'demo.localhost',
  'PROTECTED',
  'BLOCK',
  'protected',
  NOW() - INTERVAL '10 minutes',
  NOW() - INTERVAL '5 minutes',
  'routing',
  'Local simulated routing through the ShieldX gateway',
  'healthy',
  'Local test origin is reachable',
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
  '44444444-4444-4444-8444-444444444444',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  'demo.localhost',
  'TXT',
  'shieldx-local-demo-token',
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
  '33333333-3333-4333-8333-333333333333',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  'Local test origin',
  '127.0.0.1',
  9001,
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

COMMIT;

-- Phase 7 WAF demo configuration.
--
-- The policy enables the embedded OWASP Core Rule Set in ENFORCE mode so the
-- local gateway blocks the isolated Juice Shop attack probes. Custom rules and
-- one false-positive suppression are simulated local examples only.
BEGIN;

INSERT INTO security_policies (
  id, "organizationId", "websiteId", name, description, mode, enabled,
  "wafEnabled", "wafParanoiaLevel", "wafManagedRuleset",
  "wafManagedRulesetVersion", "trafficProtectionEnabled",
  "reputationChallengeScore", "reputationBlockScore", "reputationTtlSeconds",
  "challengeDifficulty", "challengeTtlSeconds", "updatedAt"
)
VALUES (
  '55555555-5555-4555-8555-555555555555',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  'Demo WAF Policy',
  'Local simulated WAF policy: OWASP CRS in ENFORCE mode with demo abuse rules',
  'ENFORCE',
  TRUE,
  TRUE,
  1,
  'OWASP Core Rule Set',
  '4.0.0-embedded',
  TRUE,
  55,
  90,
  1800,
  3,
  600,
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET mode = EXCLUDED.mode,
    enabled = EXCLUDED.enabled,
    "wafEnabled" = EXCLUDED."wafEnabled",
    "wafParanoiaLevel" = EXCLUDED."wafParanoiaLevel",
    "wafManagedRuleset" = EXCLUDED."wafManagedRuleset",
    "wafManagedRulesetVersion" = EXCLUDED."wafManagedRulesetVersion",
    "trafficProtectionEnabled" = EXCLUDED."trafficProtectionEnabled",
    "reputationChallengeScore" = EXCLUDED."reputationChallengeScore",
    "reputationBlockScore" = EXCLUDED."reputationBlockScore",
    "reputationTtlSeconds" = EXCLUDED."reputationTtlSeconds",
    "challengeDifficulty" = EXCLUDED."challengeDifficulty",
    "challengeTtlSeconds" = EXCLUDED."challengeTtlSeconds",
    "updatedAt" = NOW();

INSERT INTO waf_rules (
  id, "organizationId", "websiteId", "ruleKey", name, description, category,
  pattern, severity, version, conditions, action, priority, enabled, managed,
  "updatedAt"
)
VALUES (
  '66666666-6666-4666-8666-666666666661',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  'SX-DEMO-DEBUG',
  'Block debug token parameter',
  'Demo customer rule that blocks a debug query parameter on the demo site',
  'custom',
  'allow-debug',
  'HIGH',
  1,
  '[{"variable":"ARGS:debug_token","operator":"@contains","pattern":"allow-debug"}]'::jsonb,
  'BLOCK',
  10,
  TRUE,
  FALSE,
  NOW()
)
ON CONFLICT ("organizationId", "ruleKey") DO UPDATE
SET name = EXCLUDED.name,
    description = EXCLUDED.description,
    category = EXCLUDED.category,
    pattern = EXCLUDED.pattern,
    severity = EXCLUDED.severity,
    conditions = EXCLUDED.conditions,
    action = EXCLUDED.action,
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO waf_rules (
  id, "organizationId", "websiteId", "ruleKey", name, description, category,
  pattern, severity, version, conditions, action, priority, enabled, managed,
  "updatedAt"
)
VALUES (
  '66666666-6666-4666-8666-666666666662',
  '11111111-1111-4111-8111-111111111111',
  NULL,
  'SX-DEMO-SCANNER',
  'Block local demo scanner header',
  'Organization-wide example rule matching an explicit demo scanner marker',
  'suspicious',
  'shieldx-demo-scanner',
  'MEDIUM',
  1,
  '[{"variable":"REQUEST_HEADERS:X-Demo-Scanner","operator":"@contains","pattern":"shieldx-demo-scanner"}]'::jsonb,
  'BLOCK',
  20,
  TRUE,
  FALSE,
  NOW()
)
ON CONFLICT ("organizationId", "ruleKey") DO UPDATE
SET name = EXCLUDED.name,
    description = EXCLUDED.description,
    category = EXCLUDED.category,
    pattern = EXCLUDED.pattern,
    severity = EXCLUDED.severity,
    conditions = EXCLUDED.conditions,
    action = EXCLUDED.action,
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO waf_false_positives (
  id, "organizationId", "websiteId", "ruleId", "pathPrefix", reason, enabled,
  "updatedAt"
)
VALUES (
  '77777777-7777-4777-8777-777777777771',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  '942100',
  '/search',
  'Demo false-positive suppression for a documented search payload format',
  TRUE,
  NOW()
)
ON CONFLICT ("organizationId", "ruleId", "pathPrefix") DO UPDATE
SET reason = EXCLUDED.reason,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO policy_versions (
  id, "organizationId", "policyId", version, mode, document, "createdBy"
)
VALUES (
  '88888888-8888-4888-8888-888888888881',
  '11111111-1111-4111-8111-111111111111',
  '55555555-5555-4555-8555-555555555555',
  1,
  'MONITOR',
  jsonb_build_object(
    'name', 'Demo WAF Policy',
    'description', 'Local simulated WAF policy (initial monitor-only version)',
    'mode', 'MONITOR',
    'enabled', TRUE,
    'websiteId', '22222222-2222-4222-8222-222222222222',
    'wafEnabled', TRUE,
    'wafParanoiaLevel', 1,
    'wafManagedRuleset', 'OWASP Core Rule Set',
    'wafManagedRulesetVersion', '4.0.0-embedded'
  ),
  'demo-seed'
)
ON CONFLICT ("policyId", version) DO NOTHING;

INSERT INTO policy_versions (
  id, "organizationId", "policyId", version, mode, document, "createdBy"
)
VALUES (
  '88888888-8888-4888-8888-888888888882',
  '11111111-1111-4111-8111-111111111111',
  '55555555-5555-4555-8555-555555555555',
  2,
  'ENFORCE',
  jsonb_build_object(
    'name', 'Demo WAF Policy',
    'description', 'Local simulated WAF policy: OWASP CRS in ENFORCE mode with demo custom rules',
    'mode', 'ENFORCE',
    'enabled', TRUE,
    'websiteId', '22222222-2222-4222-8222-222222222222',
    'wafEnabled', TRUE,
    'wafParanoiaLevel', 1,
    'wafManagedRuleset', 'OWASP Core Rule Set',
    'wafManagedRulesetVersion', '4.0.0-embedded'
  ),
  'demo-seed'
)
ON CONFLICT ("policyId", version) DO NOTHING;

COMMIT;

-- Phase 8 traffic-abuse demo configuration.
--
-- These are simulated local examples. The deny entry uses TEST-NET-3
-- (198.51.100.0/24) and the temporary block uses TEST-NET-3 as well; neither
-- represents a real abuser. The allow entry documents that operator-owned
-- infrastructure may be explicitly trusted. ASN/geo metadata is
-- operator-supplied and marked simulated because no commercial GeoIP database
-- ships with this build.
BEGIN;

INSERT INTO ip_lists (
  id, "organizationId", "websiteId", value, type, action, reason, "expiresAt",
  "updatedAt"
)
VALUES (
  '99999999-9999-4999-8999-999999999991',
  '11111111-1111-4111-8111-111111111111',
  NULL,
  '127.0.0.1',
  'ALLOW',
  'ALLOW',
  'Demo: explicitly trust the local test origin',
  NULL,
  NOW()
)
ON CONFLICT ("organizationId", type, value) DO UPDATE
SET action = EXCLUDED.action,
    reason = EXCLUDED.reason,
    "websiteId" = EXCLUDED."websiteId",
    "expiresAt" = EXCLUDED."expiresAt",
    "updatedAt" = NOW();

INSERT INTO ip_lists (
  id, "organizationId", "websiteId", value, type, action, reason, "expiresAt",
  "updatedAt"
)
VALUES (
  '99999999-9999-4999-8999-999999999992',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  '198.51.100.0/24',
  'BLOCK',
  'BLOCK',
  'Demo: simulated abusive network (TEST-NET-3)',
  NULL,
  NOW()
)
ON CONFLICT ("organizationId", type, value) DO UPDATE
SET action = EXCLUDED.action,
    reason = EXCLUDED.reason,
    "websiteId" = EXCLUDED."websiteId",
    "expiresAt" = EXCLUDED."expiresAt",
    "updatedAt" = NOW();

INSERT INTO rate_limit_rules (
  id, "organizationId", "websiteId", name, "pathPattern", scope, "keySource",
  threshold, "windowSeconds", action, "temporaryBlockSeconds", priority,
  enabled, "updatedAt"
)
VALUES (
  '99999999-9999-4999-8999-999999999993',
  '11111111-1111-4111-8111-111111111111',
  NULL,
  'Demo login burst limit',
  '/login',
  'IP',
  '',
  20,
  60,
  'CHALLENGE',
  300,
  10,
  TRUE,
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    "pathPattern" = EXCLUDED."pathPattern",
    scope = EXCLUDED.scope,
    "keySource" = EXCLUDED."keySource",
    threshold = EXCLUDED.threshold,
    "windowSeconds" = EXCLUDED."windowSeconds",
    action = EXCLUDED.action,
    "temporaryBlockSeconds" = EXCLUDED."temporaryBlockSeconds",
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO rate_limit_rules (
  id, "organizationId", "websiteId", name, "pathPattern", scope, "keySource",
  threshold, "windowSeconds", action, "temporaryBlockSeconds", priority,
  enabled, "updatedAt"
)
VALUES (
  '99999999-9999-4999-8999-999999999994',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  'Demo API-key budget',
  '/api/*',
  'API_KEY',
  'header:x-demo-api-key',
  500,
  3600,
  'LOG',
  300,
  20,
  TRUE,
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    "pathPattern" = EXCLUDED."pathPattern",
    scope = EXCLUDED.scope,
    "keySource" = EXCLUDED."keySource",
    threshold = EXCLUDED.threshold,
    "windowSeconds" = EXCLUDED."windowSeconds",
    action = EXCLUDED.action,
    "temporaryBlockSeconds" = EXCLUDED."temporaryBlockSeconds",
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO temporary_blocks (
  id, "organizationId", "websiteId", value, reason, "expiresAt"
)
VALUES (
  '99999999-9999-4999-8999-999999999995',
  '11111111-1111-4111-8111-111111111111',
  NULL,
  '203.0.113.9',
  'Demo: simulated escalated block (TEST-NET-3)',
  NOW() + INTERVAL '1 hour'
)
ON CONFLICT (id) DO UPDATE
SET value = EXCLUDED.value,
    reason = EXCLUDED.reason,
    "websiteId" = EXCLUDED."websiteId",
    "expiresAt" = EXCLUDED."expiresAt";

INSERT INTO ip_metadata (
  id, "organizationId", cidr, asn, "asnOrganization", country, "countryCode",
  region, city, simulated, "updatedAt"
)
VALUES (
  '99999999-9999-4999-8999-999999999996',
  '11111111-1111-4111-8111-111111111111',
  '203.0.113.0/24',
  'AS64500',
  'Example Transit (simulated)',
  'United Kingdom',
  'GB',
  'Demo Region',
  'Demo City',
  TRUE,
  NOW()
)
ON CONFLICT ("organizationId", cidr) DO UPDATE
SET asn = EXCLUDED.asn,
    "asnOrganization" = EXCLUDED."asnOrganization",
    country = EXCLUDED.country,
    "countryCode" = EXCLUDED."countryCode",
    region = EXCLUDED.region,
    city = EXCLUDED.city,
    simulated = EXCLUDED.simulated,
    "updatedAt" = NOW();

INSERT INTO policy_versions (
  id, "organizationId", "policyId", version, mode, document, "createdBy"
)
VALUES (
  '88888888-8888-4888-8888-888888888883',
  '11111111-1111-4111-8111-111111111111',
  '55555555-5555-4555-8555-555555555555',
  3,
  'ENFORCE',
  jsonb_build_object(
    'name', 'Demo WAF Policy',
    'description', 'Local simulated policy: CRS ENFORCE plus Phase 8 abuse rules',
    'mode', 'ENFORCE',
    'enabled', TRUE,
    'websiteId', '22222222-2222-4222-8222-222222222222',
    'wafEnabled', TRUE,
    'wafParanoiaLevel', 1,
    'wafManagedRuleset', 'OWASP Core Rule Set',
    'wafManagedRulesetVersion', '4.0.0-embedded',
    'trafficProtectionEnabled', TRUE,
    'reputationChallengeScore', 55,
    'reputationBlockScore', 90,
    'reputationTtlSeconds', 1800,
    'challengeDifficulty', 3,
    'challengeTtlSeconds', 600
  ),
  'demo-seed'
)
ON CONFLICT ("policyId", version) DO NOTHING;

-- Phase 10: bot management and threat intelligence samples.
--
-- All of this is simulated local data. Bot policies, sources and exceptions are
-- stored control-plane records snapshotted for the gateway. Threat feeds are
-- cached/simulated and never call an external provider.

UPDATE ip_metadata
SET reputation = 42,
    confidence = 35,
    tags = '["simulated","scanner-suspected"]'::jsonb,
    "updatedAt" = NOW()
WHERE "organizationId" = '11111111-1111-4111-8111-111111111111'
  AND cidr = '203.0.113.0/24';

INSERT INTO bot_policies (
  id, "organizationId", "websiteId", name, description, category, action,
  "userAgentPattern", "pathPattern", score, priority, enabled, "updatedAt"
)
VALUES
  (
    'dddddddd-dddd-4ddd-8ddd-ddddddddddd1',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Verified crawlers allowed',
    'Allowlisted publisher crawlers verified by published ranges.',
    'verified_crawler',
    'ALLOW',
    '(?i)(googlebot|bingbot)',
    '*',
    10,
    10,
    TRUE,
    NOW()
  ),
  (
    'dddddddd-dddd-4ddd-8ddd-ddddddddddd2',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Headless automation challenge',
    'Challenge user agents that advertise headless automation.',
    'automation',
    'CHALLENGE',
    '(?i)(headlesschrome|puppeteer|playwright)',
    '*',
    55,
    40,
    TRUE,
    NOW()
  ),
  (
    'dddddddd-dddd-4ddd-8ddd-ddddddddddd3',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Aggressive scraper rate limit',
    'Rate limit obvious off-site scrapers hitting catalog paths.',
    'scraper',
    'RATE_LIMIT',
    '(?i)(scrapy|python-requests)',
    '/products/**',
    65,
    60,
    TRUE,
    NOW()
  )
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    description = EXCLUDED.description,
    category = EXCLUDED.category,
    action = EXCLUDED.action,
    "userAgentPattern" = EXCLUDED."userAgentPattern",
    "pathPattern" = EXCLUDED."pathPattern",
    score = EXCLUDED.score,
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO bot_sources (
  id, "organizationId", "websiteId", name, category, "userAgentPattern",
  "ipRanges", "verifyMode", action, reputation, verified, "lastSeenAt",
  "lastVerifiedAt", "updatedAt"
)
VALUES
  (
    'dddddddd-dddd-4ddd-8ddd-dddddddddde1',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Simulated search crawler',
    'verified_crawler',
    '(?i)googlebot',
    '["198.51.100.0/24"]'::jsonb,
    'published_ranges',
    'ALLOW',
    90,
    TRUE,
    NOW() - INTERVAL '5 minutes',
    NOW() - INTERVAL '30 minutes',
    NOW()
  ),
  (
    'dddddddd-dddd-4ddd-8ddd-dddddddddde2',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Simulated partner monitor',
    'partner',
    '(?i)partner-monitor',
    '["203.0.113.128/25"]'::jsonb,
    'published_ranges',
    'ALLOW',
    70,
    TRUE,
    NOW() - INTERVAL '20 minutes',
    NOW() - INTERVAL '1 hour',
    NOW()
  )
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    category = EXCLUDED.category,
    "userAgentPattern" = EXCLUDED."userAgentPattern",
    "ipRanges" = EXCLUDED."ipRanges",
    "verifyMode" = EXCLUDED."verifyMode",
    action = EXCLUDED.action,
    reputation = EXCLUDED.reputation,
    verified = EXCLUDED.verified,
    "lastSeenAt" = EXCLUDED."lastSeenAt",
    "lastVerifiedAt" = EXCLUDED."lastVerifiedAt",
    "updatedAt" = NOW();

INSERT INTO bot_exceptions (
  id, "organizationId", "websiteId", name, "matchType", value, reason,
  enabled, "expiresAt", "updatedAt"
)
VALUES
  (
    'dddddddd-dddd-4ddd-8ddd-ddddddddddf1',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Partner monitoring allowlist',
    'CIDR',
    '203.0.113.128/25',
    'Known partner integration that must not be challenged.',
    TRUE,
    NULL,
    NOW()
  ),
  (
    'dddddddd-dddd-4ddd-8ddd-ddddddddddf2',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Verified crawler user agent exception',
    'USER_AGENT',
    '(?i)googlebot',
    'Published crawler traffic is verified separately; this avoids double-challenging.',
    TRUE,
    NULL,
    NOW()
  )
ON CONFLICT ("organizationId", "matchType", value) DO UPDATE
SET name = EXCLUDED.name,
    reason = EXCLUDED.reason,
    enabled = EXCLUDED.enabled,
    "expiresAt" = EXCLUDED."expiresAt",
    "updatedAt" = NOW();

INSERT INTO threat_feeds (
  id, "organizationId", name, provider, kind, description, status, enabled,
  "freshnessSeconds", "lastRefreshedAt", simulated, "updatedAt"
)
VALUES
  (
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
    '11111111-1111-4111-8111-111111111111',
    'Simulated scanner indicators',
    'local-simulation',
    'simulated',
    'Bundled cached indicators for local demonstration only.',
    'ACTIVE',
    TRUE,
    86400,
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '20 minutes',
    TRUE,
    (NOW() AT TIME ZONE 'UTC')
  ),
  (
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2',
    '11111111-1111-4111-8111-111111111111',
    'Simulated stale reputation feed',
    'local-simulation',
    'simulated',
    'Intentionally stale cached feed to exercise freshness monitoring.',
    'STALE',
    TRUE,
    3600,
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '5 hours',
    TRUE,
    (NOW() AT TIME ZONE 'UTC')
  )
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    provider = EXCLUDED.provider,
    kind = EXCLUDED.kind,
    description = EXCLUDED.description,
    status = EXCLUDED.status,
    enabled = EXCLUDED.enabled,
    "freshnessSeconds" = EXCLUDED."freshnessSeconds",
    "lastRefreshedAt" = EXCLUDED."lastRefreshedAt",
    simulated = EXCLUDED.simulated,
    "updatedAt" = NOW();

INSERT INTO threat_indicators (
  id, "organizationId", "feedId", type, value, severity, confidence, source,
  description, enabled, "expiresAt", "lastSeenAt", "updatedAt"
)
VALUES
  (
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee3',
    '11111111-1111-4111-8111-111111111111',
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
    'CIDR',
    '203.0.113.0/24',
    'HIGH',
    78,
    'local-simulation',
    'Simulated scanning network indicator.',
    TRUE,
    NULL,
    NOW() - INTERVAL '15 minutes',
    NOW()
  ),
  (
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee4',
    '11111111-1111-4111-8111-111111111111',
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
    'USER_AGENT',
    '(?i)scrapy',
    'MEDIUM',
    61,
    'local-simulation',
    'Simulated high-volume scraper user agent.',
    TRUE,
    NULL,
    NOW() - INTERVAL '10 minutes',
    NOW()
  ),
  (
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5',
    '11111111-1111-4111-8111-111111111111',
    'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2',
    'ASN',
    'AS64501',
    'LOW',
    35,
    'local-simulation',
    'Simulated ASN enrichment indicator; never sufficient alone.',
    TRUE,
    NULL,
    NOW() - INTERVAL '2 hours',
    NOW()
  )
ON CONFLICT ("organizationId", type, value) DO UPDATE
SET "feedId" = EXCLUDED."feedId",
    severity = EXCLUDED.severity,
    confidence = EXCLUDED.confidence,
    source = EXCLUDED.source,
    description = EXCLUDED.description,
    enabled = EXCLUDED.enabled,
    "expiresAt" = EXCLUDED."expiresAt",
    "lastSeenAt" = EXCLUDED."lastSeenAt",
    "updatedAt" = NOW();

-- ---------------------------------------------------------------------------
-- Phase 11: API security demo data.
--
-- One local simulated OpenAPI import with a few documented routes, a
-- monitor-mode API policy, two per-route budgets and two open findings. This is
-- illustrative local data; it is not a real customer API and does not prove
-- production protection.
-- ---------------------------------------------------------------------------

INSERT INTO api_policies (
  id, "organizationId", enabled, mode, "schemaValidation", "schemaAction",
  "authAnomaly", "authThreshold", "authWindowSeconds", "authAction",
  "excessiveRequests", "excessiveThreshold", "excessiveWindowSeconds", "excessiveAction",
  "apiKeyAbuse", "apiKeyThreshold", "apiKeyWindowSeconds", "apiKeyMaxRoutes", "apiKeyAction",
  "sensitiveMonitoring", "sensitiveAction", "versionMonitoring", "versionAction",
  "responsePatterns", "responseErrorRate", "responseMinRequests", "responseWindowSeconds",
  "bodyInspectionEnabled", "maxBodyBytes", "updatedAt"
)
VALUES (
  'abababab-abab-4bab-8bab-ababababab01',
  '11111111-1111-4111-8111-111111111111',
  TRUE,
  'MONITOR',
  TRUE,
  'LOG',
  TRUE,
  10,
  300,
  'LOG',
  TRUE,
  120,
  60,
  'BLOCK',
  TRUE,
  60,
  60,
  20,
  'BLOCK',
  TRUE,
  'LOG',
  TRUE,
  'LOG',
  TRUE,
  50,
  20,
  300,
  TRUE,
  65536,
  NOW()
)
ON CONFLICT ("organizationId") DO UPDATE
SET enabled = EXCLUDED.enabled,
    mode = EXCLUDED.mode,
    "schemaValidation" = EXCLUDED."schemaValidation",
    "schemaAction" = EXCLUDED."schemaAction",
    "authAnomaly" = EXCLUDED."authAnomaly",
    "authThreshold" = EXCLUDED."authThreshold",
    "excessiveRequests" = EXCLUDED."excessiveRequests",
    "excessiveThreshold" = EXCLUDED."excessiveThreshold",
    "excessiveAction" = EXCLUDED."excessiveAction",
    "apiKeyAbuse" = EXCLUDED."apiKeyAbuse",
    "apiKeyThreshold" = EXCLUDED."apiKeyThreshold",
    "sensitiveMonitoring" = EXCLUDED."sensitiveMonitoring",
    "versionMonitoring" = EXCLUDED."versionMonitoring",
    "responsePatterns" = EXCLUDED."responsePatterns",
    "bodyInspectionEnabled" = EXCLUDED."bodyInspectionEnabled",
    "maxBodyBytes" = EXCLUDED."maxBodyBytes",
    "updatedAt" = NOW();

INSERT INTO api_specifications (
  id, "organizationId", "websiteId", name, version, format, "endpointCount",
  "contentHash", document, simulated, "updatedAt"
)
VALUES (
  'acacacac-acac-4cac-8cac-acacacacac01',
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  'Demo Customer API',
  '1.0.0',
  'openapi-json',
  3,
  'simulated-demo-openapi-hash',
  '{"openapi":"3.0.0","info":{"title":"Demo Customer API","version":"1.0.0"}}'::jsonb,
  TRUE,
  NOW()
)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    version = EXCLUDED.version,
    "endpointCount" = EXCLUDED."endpointCount",
    document = EXCLUDED.document,
    simulated = EXCLUDED.simulated,
    "updatedAt" = NOW();

INSERT INTO api_endpoints (
  id, "organizationId", "websiteId", "specificationId", method, path, name,
  description, version, "operationId", "authRequired", sensitive, enabled,
  "schemaStatus", "requestSchema", "responseSchema", tags, "createdAt", "updatedAt"
)
VALUES
  (
    'adadadad-adad-4dad-8dad-adadadadad01',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'acacacac-acac-4cac-8cac-acacacacac01',
    'POST', '/api/v1/customers', 'Create customer',
    'Simulated customer signup route.', 'v1', 'createCustomer', TRUE, FALSE, TRUE,
    'VALID',
    '{"required":["email","plan"],"properties":{"email":"string","plan":"string"}}'::jsonb,
    '{"properties":{"id":"string","email":"string"}}'::jsonb,
    ARRAY['customers'],
    NOW() - INTERVAL '2 days', NOW()
  ),
  (
    'adadadad-adad-4dad-8dad-adadadadad02',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'acacacac-acac-4cac-8cac-acacacacac01',
    'GET', '/api/v1/customers/{id}', 'Read customer',
    'Simulated customer read route.', 'v1', 'getCustomer', TRUE, FALSE, TRUE,
    'UNKNOWN', '{}'::jsonb, '{}'::jsonb, ARRAY['customers'],
    NOW() - INTERVAL '2 days', NOW()
  ),
  (
    'adadadad-adad-4dad-8dad-adadadadad03',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'acacacac-acac-4cac-8cac-acacacacac01',
    'POST', '/api/v1/auth/token', 'Issue token',
    'Simulated sensitive token route.', 'v1', 'issueToken', TRUE, TRUE, TRUE,
    'VALID',
    '{"required":["username","password"],"properties":{"username":"string","password":"string"}}'::jsonb,
    '{}'::jsonb, ARRAY['auth'],
    NOW() - INTERVAL '2 days', NOW()
  )
ON CONFLICT ("organizationId", method, path, version) DO UPDATE
SET "websiteId" = EXCLUDED."websiteId",
    "specificationId" = EXCLUDED."specificationId",
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    sensitive = EXCLUDED.sensitive,
    "schemaStatus" = EXCLUDED."schemaStatus",
    "requestSchema" = EXCLUDED."requestSchema",
    tags = EXCLUDED.tags,
    "updatedAt" = NOW();

INSERT INTO api_route_limits (
  id, "organizationId", "websiteId", method, "pathPattern", threshold,
  "windowSeconds", action, "keySource", priority, enabled, "updatedAt"
)
VALUES
  (
    'aeaeaeae-aeae-4eae-8eae-aeaeaeaeae01',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'POST', '/api/v1/auth/token', 10, 60, 'BLOCK', 'IP', 10, TRUE, NOW()
  ),
  (
    'aeaeaeae-aeae-4eae-8eae-aeaeaeaeae02',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    '*', '/api/v1/customers/*', 120, 60, 'CHALLENGE', 'API_KEY', 50, TRUE, NOW()
  )
ON CONFLICT (id) DO UPDATE
SET threshold = EXCLUDED.threshold,
    "windowSeconds" = EXCLUDED."windowSeconds",
    action = EXCLUDED.action,
    "keySource" = EXCLUDED."keySource",
    priority = EXCLUDED.priority,
    enabled = EXCLUDED.enabled,
    "updatedAt" = NOW();

INSERT INTO api_findings (
  id, "organizationId", "websiteId", "endpointId", "specificationId", "dedupeKey",
  type, severity, status, title, description, evidence, "occurrenceCount",
  "firstSeenAt", "lastSeenAt", "createdAt", "updatedAt"
)
VALUES
  (
    'afafafaf-afaf-4faf-8faf-afafafafaf01',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'adadadad-adad-4dad-8dad-adadadadad01',
    'acacacac-acac-4cac-8cac-acacacacac01',
    'simulated-schema-violation-create-customer',
    'SCHEMA_VIOLATION',
    'MEDIUM',
    'OPEN',
    'Customer payload failed schema validation',
    'A simulated request omitted the required plan field. Only field names and types are recorded.',
    '{"field":"plan","reason":"missing"}'::jsonb,
    4,
    NOW() - INTERVAL '3 hours',
    NOW() - INTERVAL '20 minutes',
    NOW() - INTERVAL '3 hours',
    NOW() - INTERVAL '20 minutes'
  ),
  (
    'afafafaf-afaf-4faf-8faf-afafafafaf02',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'adadadad-adad-4dad-8dad-adadadadad03',
    'acacacac-acac-4cac-8cac-acacacacac01',
    'simulated-token-endpoint-abuse',
    'EXCESSIVE_REQUESTS',
    'HIGH',
    'ACKNOWLEDGED',
    'Token route exceeded its per-route budget',
    'A simulated client repeatedly called the token route above the configured IP budget.',
    '{"threshold":10,"windowSeconds":60}'::jsonb,
    2,
    NOW() - INTERVAL '1 day',
    NOW() - INTERVAL '2 hours',
    NOW() - INTERVAL '1 day',
    NOW() - INTERVAL '2 hours'
  )
ON CONFLICT ("organizationId", "dedupeKey") DO UPDATE
SET severity = EXCLUDED.severity,
    status = EXCLUDED.status,
    evidence = EXCLUDED.evidence,
    "occurrenceCount" = EXCLUDED."occurrenceCount",
    "lastSeenAt" = EXCLUDED."lastSeenAt",
    "updatedAt" = NOW();

COMMIT;
