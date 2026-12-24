-- Local-only demo login + sample security events for the Phase 9 pipeline.
--
-- Everything here is simulated local data. The events are explicitly marked
-- `simulated = true` so the dashboard never presents them as observed gateway
-- traffic. Real events arrive through the gateway → collector → processor
-- pipeline with `simulated = false`.
--
-- Login: priya.raman@shieldx.demo / demo-access
-- The password hash below was produced with Argon2id using the control API's
-- own parameters (memoryCost 19456, timeCost 2, parallelism 1).
--
-- Run with psql against a local development database only.

BEGIN;

INSERT INTO users (
  id, email, "displayName", "passwordHash", "emailVerifiedAt",
  "mfaEnabled", "createdAt", "updatedAt"
)
VALUES (
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
  'priya.raman@shieldx.demo',
  'Priya Raman',
  '$argon2id$v=19$m=19456,t=2,p=1$6ouSvgquzso406T3vLCQCA$hn87WXs1B2ile7YSPBaQQj1Tr7XRr8AjUUkROJAUT3A',
  (NOW() AT TIME ZONE 'UTC') - INTERVAL '30 minutes',
  FALSE,
  (NOW() AT TIME ZONE 'UTC') - INTERVAL '2 hours',
  NOW()
)
ON CONFLICT (email) DO UPDATE
SET "displayName" = EXCLUDED."displayName",
    "passwordHash" = EXCLUDED."passwordHash",
    "emailVerifiedAt" = COALESCE(users."emailVerifiedAt", EXCLUDED."emailVerifiedAt"),
    "disabledAt" = NULL,
    "updatedAt" = NOW();

INSERT INTO organization_members (
  id, "organizationId", "userId", role, status, "createdAt", "updatedAt"
)
VALUES (
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2',
  '11111111-1111-4111-8111-111111111111',
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
  'SECURITY_ANALYST',
  'ACTIVE',
  (NOW() AT TIME ZONE 'UTC') - INTERVAL '2 hours',
  NOW()
)
ON CONFLICT ("organizationId", "userId") DO UPDATE
SET role = EXCLUDED.role,
    status = EXCLUDED.status,
    "updatedAt" = NOW();

-- Sample events. Timestamps are relative so the live window and the default
-- 24h/7d range filters always show them shortly after seeding.
INSERT INTO security_events (
  id, "eventId", "organizationId", "websiteId", "occurredAt", "receivedAt",
  "requestId", "gatewayId", "schemaVersion", "sourceIp", country, method,
  path, "statusCode", "ruleId", category, "userAgent", action, severity,
  simulated, metadata
)
VALUES
  (
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1',
    'cccccccc-cccc-4ccc-8ccc-ccccccccccc1',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '2 minutes',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '2 minutes',
    'req-demo-0001',
    'gateway-demo-local',
    2,
    '203.0.113.24',
    'United Kingdom',
    'GET',
    '/search?q=%27%20OR%201%3D1--',
    403,
    '942100',
    'sqli',
    'sqlmap/1.8 (simulated)',
    'BLOCK',
    'HIGH',
    TRUE,
    '{"host":"demo.localhost","note":"simulated demo event"}'::jsonb
  ),
  (
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2',
    'cccccccc-cccc-4ccc-8ccc-ccccccccccc2',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '5 minutes',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '5 minutes',
    'req-demo-0002',
    'gateway-demo-local',
    2,
    '198.51.100.17',
    'Unknown',
    'POST',
    '/login',
    429,
    'abuse.rate_limit',
    'Abuse',
    'Mozilla/5.0 (simulated)',
    'CHALLENGE',
    'MEDIUM',
    TRUE,
    '{"host":"demo.localhost","note":"simulated demo event"}'::jsonb
  ),
  (
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3',
    'cccccccc-cccc-4ccc-8ccc-ccccccccccc3',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '8 minutes',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '8 minutes',
    'req-demo-0003',
    'gateway-demo-local',
    2,
    '192.0.2.44',
    'United States',
    'GET',
    '/assets/app.js',
    200,
    'gateway.route',
    'Gateway',
    'Mozilla/5.0 (simulated)',
    'ALLOW',
    'INFO',
    TRUE,
    '{"host":"demo.localhost","note":"simulated demo event"}'::jsonb
  ),
  (
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4',
    'cccccccc-cccc-4ccc-8ccc-ccccccccccc4',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '12 minutes',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '12 minutes',
    'req-demo-0004',
    'gateway-demo-local',
    2,
    '198.51.100.88',
    'Unknown',
    'GET',
    '/api/orders',
    200,
    'abuse.api_key_budget',
    'Abuse',
    'demo-client/1.0 (simulated)',
    'LOG',
    'LOW',
    TRUE,
    '{"host":"demo.localhost","note":"simulated demo event"}'::jsonb
  ),
  (
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb5',
    'cccccccc-cccc-4ccc-8ccc-ccccccccccc5',
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '18 minutes',
    (NOW() AT TIME ZONE 'UTC') - INTERVAL '18 minutes',
    'req-demo-0005',
    'gateway-demo-local',
    2,
    '203.0.113.91',
    'United Kingdom',
    'GET',
    '/products?debug_token=allow-debug',
    403,
    'SX-DEMO-DEBUG',
    'custom',
    'Mozilla/5.0 (simulated)',
    'BLOCK',
    'HIGH',
    TRUE,
    '{"host":"demo.localhost","note":"simulated demo event"}'::jsonb
  )
ON CONFLICT ("organizationId", "eventId") DO UPDATE
SET "occurredAt" = EXCLUDED."occurredAt",
    "receivedAt" = EXCLUDED."receivedAt",
    action = EXCLUDED.action,
    severity = EXCLUDED.severity,
    category = EXCLUDED.category,
    "ruleId" = EXCLUDED."ruleId",
    simulated = EXCLUDED.simulated,
    metadata = EXCLUDED.metadata;

COMMIT;
