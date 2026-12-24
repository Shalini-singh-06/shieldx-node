#!/usr/bin/env node
/**
 * Seeds a self-contained ShieldX demo environment (local only).
 *
 * Creates:
 *  - demo organization "Northwind Commerce (Demo)" (slug: northwind-demo)
 *  - demo owner (MFA enabled, TOTP secret written to scripts/demo/.demo-mfa)
 *  - two extra team members (analyst + viewer)
 *  - two protected websites with verified domains, origins and certificates
 *  - WAF rules, IP lists, rate limits, temporary blocks, bot/threat config
 *  - 48 simulated security events spread over the last ~19 hours
 *  - three incidents with timelines, notifications, billing, integrations
 *  - API specification with endpoints/findings, reports, AI analyses
 *
 * The real local organization/admin account is never touched.
 * Everything is removed again by cleanup-demo.mjs.
 */
import { createHash, randomUUID } from 'node:crypto';
import { writeFileSync, chmodSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  DEMO,
  ApiClient,
  json,
  q,
  psql,
  log,
  waitForApi,
  removeDemoData,
} from './lib.mjs';

const TOTP_PATH =
  process.env.TOTP_PATH ??
  new URL('../../apps/control-api/dist/common/crypto/totp.js', import.meta.url);

const { generateTotpCode } = await import(pathToFileURL(TOTP_PATH.pathname).href);

const id = () => randomUUID();
const now = Date.now();

async function register(client, email, displayName) {
  const res = await client.request('POST', '/api/auth/register', {
    email,
    password: DEMO.password,
    displayName,
  });
  if (res.status !== 201 && res.status !== 409) {
    throw new Error(`register ${email}: ${res.status} ${JSON.stringify(res.body)}`);
  }
  psql(`UPDATE users SET "emailVerifiedAt" = now() WHERE email = ${q(email)};`);
  return psql(`SELECT id FROM users WHERE email = ${q(email)};`);
}


/** Canonical JSON matching the control API's incident timeline hash chain. */
function stableStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const entries = Object.entries(value)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stableStringify(item)}`).join(',')}}`;
}

function sqlTimestamp(ms) {
  return `'${new Date(ms).toISOString().slice(0, 23).replace('T', ' ')}'::timestamp`;
}

/** Builds a hash-chained incident_timeline INSERT compatible with verifyTimeline(). */
function buildTimelineSql(orgId, nowMs, entries) {
  const previousByIncident = new Map();
  const rows = [...entries]
    .sort((left, right) => left.agoMs - right.agoMs)
    .map((entry) => {
      const occurredAt = nowMs - entry.agoMs;
      const previousHash = previousByIncident.get(entry.incidentId) ?? '';
      const metadata = entry.metadata ?? {};
      const hash = createHash('sha256')
        .update(
          stableStringify({
            previousHash,
            organizationId: orgId,
            incidentId: entry.incidentId,
            type: entry.type,
            message: entry.message,
            actorId: entry.actorId,
            metadata,
            occurredAt: new Date(occurredAt).toISOString(),
          }),
        )
        .digest('hex');
      previousByIncident.set(entry.incidentId, hash);
      return `  (${q(randomUUID())}, ${q(orgId)}, ${q(entry.incidentId)}, ${q(entry.type)}, ${q(entry.message)}, ${entry.actorId ? q(entry.actorId) : 'NULL'}, ${json(metadata)}, ${q(previousHash)}, ${q(hash)}, ${sqlTimestamp(occurredAt)})`;
    });

  return `INSERT INTO incident_timeline (id, "organizationId", "incidentId", type, message, "actorId", metadata, "previousHash", hash, "occurredAt")\nVALUES\n${rows.join(',\n')};`;
}

async function main() {
  await waitForApi();
  log('control API reachable');

  removeDemoData();
  log('previous demo data removed (if any)');

  const ownerClient = new ApiClient('owner');
  const ownerId = await register(ownerClient, DEMO.ownerEmail, 'Aarav Mehta');
  log('demo owner registered', DEMO.ownerEmail);
  const analystId = await register(
    new ApiClient('analyst'),
    DEMO.analystEmail,
    'Priya Nair',
  );
  const viewerId = await register(
    new ApiClient('viewer'),
    DEMO.viewerEmail,
    'Marco Silva',
  );
  log('team members registered', '2 extra users');

  const login = await ownerClient.expectStatus(
    await ownerClient.login(),
    200,
    'owner login',
  );
  if (login.body?.mfaRequired) {
    throw new Error('unexpected MFA challenge: demo user should not have MFA yet');
  }
  log('owner logged in');

  const created = await ownerClient.expectStatus(
    await ownerClient.request('POST', '/api/organizations', {
      name: DEMO.orgName,
      slug: DEMO.orgSlug,
    }),
    201,
    'create demo organization',
  );
  const orgId = created.body?.organization?.id;
  if (!orgId) throw new Error('organization id missing from response');
  log('demo organization created', orgId);

  const setup = await ownerClient.expectStatus(
    await ownerClient.request('POST', '/api/auth/mfa/setup', {}),
    200,
    'mfa setup',
  );
  const secret = setup.body?.secret;
  if (!secret) throw new Error('MFA secret missing');
  const enable = await ownerClient.expectStatus(
    await ownerClient.request('POST', '/api/auth/mfa/enable', {
      code: generateTotpCode(secret),
    }),
    200,
    'mfa enable',
  );
  log('MFA enabled', `${enable.body?.recoveryCodes?.length ?? 0} recovery codes`);

  writeFileSync(
    DEMO.secretFile,
    JSON.stringify(
      {
        email: DEMO.ownerEmail,
        secret,
        otpauthUrl: setup.body?.otpauthUrl,
        recoveryCodes: enable.body?.recoveryCodes ?? [],
        createdAt: new Date().toISOString(),
      },
      null,
      2,
    ),
  );
  chmodSync(DEMO.secretFile, 0o600);

  await ownerClient.expectStatus(
    await ownerClient.request('POST', `/api/organizations/${orgId}/switch`, {}),
    200,
    'switch to demo organization',
  );
  log('active organization set to demo org');

  // ------------------------------------------------------------------ ids
  const W1 = id();
  const W2 = id();
  const policy = id();
  const wafAdmin = id();
  const wafBot = id();
  const incident1 = id();
  const incident2 = id();
  const incident3 = id();
  const analysis1 = id();
  const analysis2 = id();
  const feed = id();

  const sql = [];

  sql.push(`
UPDATE organizations SET
  industry = 'Retail & e-commerce',
  website = 'https://www.northwind-store.example',
  "supportEmail" = 'security@northwind-store.example',
  region = 'EU West',
  timezone = 'Europe/Berlin',
  plan = 'Professional',
  seats = 10,
  "mfaRequired" = false,
  "onboardingStartedAt" = now() - interval '34 days',
  "onboardingCompletedAt" = now() - interval '33 days',
  "onboardingCompletedSteps" = ARRAY['organization','security','profile','team','preferences'],
  "onboardingSkippedSteps" = ARRAY[]::text[]
WHERE id = ${q(orgId)};

INSERT INTO organization_members (id, "organizationId", "userId", role, "roleId", status, "createdAt", "updatedAt")
SELECT gen_random_uuid(), ${q(orgId)}, ${q(analystId)}, 'SECURITY_OPERATOR', r.id, 'ACTIVE',
       now() - interval '24 days', now()
FROM roles r WHERE r.key = 'SECURITY_OPERATOR' AND r."organizationId" IS NULL LIMIT 1;

INSERT INTO organization_members (id, "organizationId", "userId", role, "roleId", status, "createdAt", "updatedAt")
SELECT gen_random_uuid(), ${q(orgId)}, ${q(viewerId)}, 'READ_ONLY_VIEWER', r.id, 'ACTIVE',
       now() - interval '18 days', now()
FROM roles r WHERE r.key = 'READ_ONLY_VIEWER' AND r."organizationId" IS NULL LIMIT 1;
`);

  sql.push(`
INSERT INTO websites (id, "organizationId", name, domain, status, "protectionMode", region,
  "onboardingState", "onboardingStartedAt", "onboardingCompletedAt", "proxyStatus", health,
  "healthMessage", "lastHealthCheckAt", "lastTrafficAt", "trafficVerifiedAt", "protectionActivatedAt",
  "createdById", "createdAt", "updatedAt")
VALUES
  (${q(W1)}, ${q(orgId)}, 'Northwind Storefront', 'www.northwind-store.example', 'PROTECTED', 'BLOCK',
   'EU West', 'protected', now() - interval '34 days', now() - interval '33 days', 'routing', 'healthy',
   'Edge healthy · origin responding normally', now() - interval '2 minutes', now() - interval '3 minutes',
   now() - interval '33 days', now() - interval '33 days', ${q(ownerId)},
   now() - interval '34 days', now() - interval '2 minutes'),
  (${q(W2)}, ${q(orgId)}, 'Northwind Partner API', 'api.northwind-store.example', 'PROTECTED', 'BLOCK',
   'US East', 'protected', now() - interval '30 days', now() - interval '29 days', 'routing', 'healthy',
   'Edge healthy · origin responding normally', now() - interval '2 minutes', now() - interval '4 minutes',
   now() - interval '29 days', now() - interval '29 days', ${q(ownerId)},
   now() - interval '30 days', now() - interval '2 minutes');

INSERT INTO domain_verifications (id, "organizationId", "websiteId", domain, method, token, status,
  "isPrimary", "cnameTarget", "dnsResult", "verificationAttempts", "verifiedAt", "lastCheckedAt", "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W1)}, 'www.northwind-store.example', 'CNAME', 'demo-txt-storefront-01',
   'VERIFIED', true, 'edge.shieldx-demo.local',
   ${json({ resolved: 'edge.shieldx-demo.local', checked: 'demo' })}, 3,
   now() - interval '33 days', now() - interval '1 hour', now() - interval '34 days'),
  (${q(id())}, ${q(orgId)}, ${q(W1)}, 'checkout.northwind-store.example', 'CNAME', 'demo-txt-storefront-02',
   'VERIFIED', false, 'edge.shieldx-demo.local',
   ${json({ resolved: 'edge.shieldx-demo.local', checked: 'demo' })}, 2,
   now() - interval '20 days', now() - interval '3 hours', now() - interval '21 days'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'api.northwind-store.example', 'CNAME', 'demo-txt-api-01',
   'VERIFIED', true, 'edge.shieldx-demo.local',
   ${json({ resolved: 'edge.shieldx-demo.local', checked: 'demo' })}, 2,
   now() - interval '29 days', now() - interval '2 hours', now() - interval '30 days');

INSERT INTO origin_servers (id, "organizationId", "websiteId", label, hostname, port, protocol, health,
  "latencyMs", "lastCheckedAt", "authType", "tlsVerify", "verificationStatus", "verifiedAt",
  "resolvedIps", "lastResolvedAt", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W1)}, 'Storefront origin', 'origin-store.northwind-store.example', 443, 'https',
   'healthy', 42, now() - interval '2 minutes', 'none', true, 'verified', now() - interval '33 days',
   ARRAY['192.0.2.20']::text[], now() - interval '5 minutes',
   now() - interval '34 days', now() - interval '2 minutes'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'Partner API origin', 'origin-api.northwind-store.example', 443, 'https',
   'healthy', 28, now() - interval '2 minutes', 'bearer', true, 'verified', now() - interval '29 days',
   ARRAY['192.0.2.30']::text[], now() - interval '5 minutes',
   now() - interval '30 days', now() - interval '2 minutes');

INSERT INTO ssl_certificates (id, "organizationId", "websiteId", issuer, "serialNumber", fingerprint,
  "keyAlgorithm", "issuedAt", "expiresAt", "renewalAt", status, "autoRenew", simulated, "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W1)}, 'ShieldX Demo CA', 'DEMO-NWD-STORE-2026', 'demo:fingerprint:store',
   'ECDSA P-256', now() - interval '33 days', now() + interval '57 days', now() + interval '27 days',
   'ACTIVE', true, true, now() - interval '34 days'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'ShieldX Demo CA', 'DEMO-NWD-API-2026', 'demo:fingerprint:api',
   'ECDSA P-256', now() - interval '29 days', now() + interval '61 days', now() + interval '31 days',
   'ACTIVE', true, true, now() - interval '30 days');

INSERT INTO security_policies (id, "organizationId", "websiteId", name, description, mode, enabled,
  "wafEnabled", "wafParanoiaLevel", "wafManagedRuleset", "wafManagedRulesetVersion",
  "trafficProtectionEnabled", "reputationChallengeScore", "reputationBlockScore",
  "reputationTtlSeconds", "challengeDifficulty", "challengeTtlSeconds", "createdById", "createdAt", "updatedAt")
VALUES
  (${q(policy)}, ${q(orgId)}, NULL, 'Northwind baseline protection',
   'Organization-wide baseline: OWASP CRS, reputation challenge and abuse limits.', 'ENFORCE', true,
   true, 2, 'OWASP Core Rule Set', '4.0.0-embedded', true, 55, 85, 3600, 3, 900,
   ${q(ownerId)}, now() - interval '33 days', now() - interval '6 hours');

INSERT INTO policy_versions (id, "organizationId", "policyId", version, mode, document, "createdBy", "createdAt")
VALUES (${q(id())}, ${q(orgId)}, ${q(policy)}, 1, 'ENFORCE',
  ${json({ mode: 'ENFORCE', wafEnabled: true, wafParanoiaLevel: 2, trafficProtectionEnabled: true })},
  ${q(DEMO.ownerEmail)}, now() - interval '33 days');

INSERT INTO waf_rules (id, "organizationId", "websiteId", name, description, "ruleKey", category, pattern,
  severity, version, conditions, managed, action, priority, enabled, "createdById", "createdAt", "updatedAt")
VALUES
  (${q(wafAdmin)}, ${q(orgId)}, ${q(W1)}, 'Block legacy admin path probes',
   'Blocks requests that probe retired WordPress admin paths.', 'CUSTOM-ADMIN-PROBE', 'custom',
   '/wp-admin', 'HIGH', 1,
   ${json([{ variable: 'REQUEST_URI', operator: '@contains', pattern: '/wp-admin' }])}, false, 'BLOCK', 10, true,
   ${q(ownerId)}, now() - interval '20 days', now() - interval '20 days'),
  (${q(wafBot)}, ${q(orgId)}, ${q(W1)}, 'Challenge headless checkout clients',
   'Challenges headless browser automation on the checkout flow.', 'CUSTOM-BOT-CHECKOUT', 'bot',
   'headless', 'MEDIUM', 1,
   ${json([{ variable: 'REQUEST_HEADERS', operator: '@contains', pattern: 'headless' }])}, false, 'CHALLENGE', 20, true,
   ${q(ownerId)}, now() - interval '12 days', now() - interval '12 days');

INSERT INTO policy_rules (id, "organizationId", "policyId", "wafRuleId", name, expression, action, priority, enabled, "createdAt", "updatedAt")
VALUES (${q(id())}, ${q(orgId)}, ${q(policy)}, ${q(wafAdmin)}, 'Admin probe block',
  'http.request.uri.path contains "/wp-admin"', 'BLOCK', 10, true,
  now() - interval '20 days', now() - interval '20 days');

INSERT INTO ip_lists (id, "organizationId", "websiteId", value, type, action, reason, "createdById", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, NULL, '203.0.113.66', 'BLOCK', 'BLOCK', 'Credential stuffing source (demo dataset)', ${q(ownerId)}, now() - interval '5 hours', now() - interval '5 hours'),
  (${q(id())}, ${q(orgId)}, NULL, '198.51.100.23', 'BLOCK', 'BLOCK', 'SQL injection campaign source (demo dataset)', ${q(ownerId)}, now() - interval '6 hours', now() - interval '6 hours'),
  (${q(id())}, ${q(orgId)}, NULL, '192.0.2.77', 'BLOCK', 'BLOCK', 'Scanner botnet (demo dataset)', ${q(ownerId)}, now() - interval '1 day', now() - interval '1 day'),
  (${q(id())}, ${q(orgId)}, NULL, '198.51.100.10', 'ALLOW', 'ALLOW', 'Corporate egress / partner health checks', ${q(ownerId)}, now() - interval '30 days', now() - interval '30 days');

INSERT INTO rate_limit_rules (id, "organizationId", "websiteId", name, "pathPattern", scope, "keySource",
  threshold, "windowSeconds", action, "temporaryBlockSeconds", priority, enabled, "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'Login and token endpoint limit', '/api/v1/auth/*', 'IP', '',
   20, 60, 'TEMPORARY_BLOCK', 600, 10, true, now() - interval '28 days', now() - interval '28 days'),
  (${q(id())}, ${q(orgId)}, ${q(W1)}, 'Checkout burst protection', '/checkout*', 'IP', '',
   60, 60, 'CHALLENGE', 300, 20, true, now() - interval '25 days', now() - interval '25 days'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'Partner API request budget', '/api/*', 'API_KEY', '',
   300, 60, 'BLOCK', 120, 30, true, now() - interval '25 days', now() - interval '25 days');

INSERT INTO temporary_blocks (id, "organizationId", "websiteId", value, reason, "expiresAt", "createdById", "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W2)}, '203.0.113.99', 'Auto-escalated after repeated token failures', now() + interval '28 minutes', ${q(ownerId)}, now() - interval '2 minutes'),
  (${q(id())}, ${q(orgId)}, ${q(W1)}, '192.0.2.150', 'Manual block while investigating scraping', now() + interval '2 hours', ${q(ownerId)}, now() - interval '40 minutes');

INSERT INTO ip_metadata (id, "organizationId", cidr, asn, "asnOrganization", country, "countryCode",
  region, city, reputation, confidence, tags, simulated, "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, '203.0.113.0/24', 'AS64501', 'Demo Hosting Ltd', 'Germany', 'DE', 'Hesse', 'Frankfurt', 12, 70, ${json(['hosting', 'demo'])}::jsonb, true, now() - interval '20 days', now() - interval '20 days'),
  (${q(id())}, ${q(orgId)}, '198.51.100.0/24', 'AS64502', 'Demo Bulletproof Hosting', 'Russia', 'RU', 'Moscow', 'Moscow', 8, 65, ${json(['hosting', 'abuse'])}::jsonb, true, now() - interval '20 days', now() - interval '20 days'),
  (${q(id())}, ${q(orgId)}, '192.0.2.0/24', 'AS64503', 'Demo Cloud Scanners', 'United States', 'US', 'Virginia', 'Ashburn', 25, 60, ${json(['cloud', 'scanner'])}::jsonb, true, now() - interval '20 days', now() - interval '20 days');

INSERT INTO bot_policies (id, "organizationId", "websiteId", name, description, category, action,
  "userAgentPattern", "pathPattern", score, priority, enabled, "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W1)}, 'Challenge unverified automation', 'Challenge clients that look automated but are not on the allowlist.', 'automation', 'CHALLENGE', '', '/checkout*', 45, 50, true, now() - interval '22 days', now() - interval '22 days'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'Block known scraper user agents', 'Blocks obvious scraping libraries on the partner API.', 'scraper', 'BLOCK', '(?i)(scrapy|python-requests)', '/api/*', 70, 40, true, now() - interval '22 days', now() - interval '22 days');

INSERT INTO bot_sources (id, "organizationId", "websiteId", name, category, "userAgentPattern", "ipRanges",
  "verifyMode", action, reputation, verified, "lastSeenAt", "lastVerifiedAt", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, NULL, 'Demo verified crawler', 'verified_crawler', 'DemoCrawler/2.0',
   ${json(['198.51.100.0/28'])}, 'published_ranges', 'ALLOW', 90, true, now() - interval '1 hour', now() - interval '1 hour', now() - interval '27 days', now() - interval '1 hour'),
  (${q(id())}, ${q(orgId)}, NULL, 'Demo headless cluster', 'automation', 'HeadlessChrome',
   ${json(['203.0.113.0/28'])}, 'none', 'CHALLENGE', 20, false, now() - interval '12 minutes', now() - interval '12 minutes', now() - interval '15 days', now() - interval '12 minutes');

INSERT INTO bot_exceptions (id, "organizationId", "websiteId", name, "matchType", value, reason, enabled, "createdById", "createdAt", "updatedAt")
VALUES (${q(id())}, ${q(orgId)}, NULL, 'Partner health-check allowlist', 'IP', '198.51.100.10',
  'Synthetic checks from the partner monitoring range', true, ${q(ownerId)}, now() - interval '26 days', now() - interval '26 days');

INSERT INTO threat_feeds (id, "organizationId", name, provider, kind, description, status, enabled,
  "freshnessSeconds", "lastRefreshedAt", simulated, "createdById", "createdAt", "updatedAt")
VALUES (${q(feed)}, ${q(orgId)}, 'ShieldX demo threat feed', 'simulated', 'simulated',
  'Local simulated feed used for demonstrations. No external provider is contacted.', 'ACTIVE', true,
  86400, now() - interval '30 minutes', true, ${q(ownerId)}, now() - interval '28 days', now() - interval '30 minutes');

INSERT INTO threat_indicators (id, "organizationId", "feedId", type, value, severity, confidence, source,
  description, enabled, "lastSeenAt", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(feed)}, 'IP', '203.0.113.66', 'HIGH', 85, 'ShieldX demo feed', 'Credential stuffing infrastructure', true, now() - interval '5 hours', now() - interval '27 days', now() - interval '5 hours'),
  (${q(id())}, ${q(orgId)}, ${q(feed)}, 'IP', '198.51.100.23', 'HIGH', 80, 'ShieldX demo feed', 'SQL injection campaign source', true, now() - interval '6 hours', now() - interval '27 days', now() - interval '6 hours'),
  (${q(id())}, ${q(orgId)}, ${q(feed)}, 'CIDR', '192.0.2.0/24', 'MEDIUM', 65, 'ShieldX demo feed', 'Scanner botnet range', true, now() - interval '1 day', now() - interval '27 days', now() - interval '1 day'),
  (${q(id())}, ${q(orgId)}, ${q(feed)}, 'USER_AGENT', 'sqlmap/1.8', 'HIGH', 90, 'ShieldX demo feed', 'Automated SQL injection tool', true, now() - interval '6 hours', now() - interval '27 days', now() - interval '6 hours');

INSERT INTO api_policies (id, "organizationId", enabled, mode, "schemaValidation", "schemaAction",
  "authAnomaly", "authThreshold", "authWindowSeconds", "authAction", "excessiveRequests",
  "excessiveThreshold", "excessiveWindowSeconds", "excessiveAction", "apiKeyAbuse", "apiKeyThreshold",
  "apiKeyWindowSeconds", "apiKeyMaxRoutes", "apiKeyAction", "sensitiveMonitoring", "sensitiveAction",
  "versionMonitoring", "versionAction", "responsePatterns", "responseErrorRate", "responseMinRequests",
  "responseWindowSeconds", "bodyInspectionEnabled", "maxBodyBytes", "createdAt", "updatedAt")
VALUES (${q(id())}, ${q(orgId)}, true, 'ENFORCE', true, 'LOG', true, 10, 300, 'BLOCK', true, 600, 60,
  'BLOCK', true, 300, 60, 20, 'BLOCK', true, 'LOG', true, 'LOG', true, 50, 20, 300, true, 65536,
  now() - interval '28 days', now() - interval '3 days');

INSERT INTO api_route_limits (id, "organizationId", "websiteId", method, "pathPattern", threshold,
  "windowSeconds", action, "keySource", priority, enabled, "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'POST', '/v1/auth/token', 20, 60, 'BLOCK', 'IP', 10, true, now() - interval '26 days', now() - interval '26 days'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'POST', '/v1/payments', 60, 60, 'CHALLENGE', 'API_KEY', 20, true, now() - interval '26 days', now() - interval '26 days'),
  (${q(id())}, ${q(orgId)}, ${q(W2)}, 'GET', '/v1/customers/*', 120, 60, 'LOG', 'API_KEY', 30, true, now() - interval '26 days', now() - interval '26 days');
`);

  const timelineSql = buildTimelineSql(orgId, now, [
    { incidentId: incident1, type: 'detected', message: 'Correlated 14 blocked SQL injection attempts from 198.51.100.23 and two related sources.', actorId: null, agoMs: 6 * 60 * 60_000 },
    { incidentId: incident1, type: 'status_changed', message: 'Status changed from OPEN to INVESTIGATING.', actorId: ownerId, agoMs: 5 * 60 * 60_000 + 20 * 60_000, metadata: { from: 'OPEN', to: 'INVESTIGATING' } },
    { incidentId: incident1, type: 'note', message: 'Confirmed all matched requests returned 403. Reviewing origin logs for any pre-WAF success.', actorId: ownerId, agoMs: 4 * 60 * 60_000 },
    { incidentId: incident1, type: 'note', message: 'Temporary block applied to the primary source IP for the next 24 hours.', actorId: analystId, agoMs: 45 * 60_000 },
    { incidentId: incident2, type: 'detected', message: 'Failed token rate crossed the configured threshold for 11 customer identifiers.', actorId: null, agoMs: 3 * 60 * 60_000 },
    { incidentId: incident2, type: 'note', message: 'Rate limit escalated to a temporary block; monitoring for username rotation.', actorId: analystId, agoMs: 2 * 60 * 60_000 + 10 * 60_000 },
    { incidentId: incident2, type: 'note', message: 'No successful authentications observed from the source range.', actorId: analystId, agoMs: 20 * 60_000 },
    { incidentId: incident3, type: 'detected', message: 'Custom rule CUSTOM-ADMIN-PROBE blocked 23 requests to retired admin paths.', actorId: null, agoMs: 26 * 60 * 60_000 },
    { incidentId: incident3, type: 'note', message: 'Scanner moved to other paths and stopped after repeated 403 responses.', actorId: analystId, agoMs: 23 * 60 * 60_000 },
    { incidentId: incident3, type: 'status_changed', message: 'Status changed from INVESTIGATING to CONTAINED.', actorId: analystId, agoMs: 21 * 60 * 60_000, metadata: { from: 'INVESTIGATING', to: 'CONTAINED' } },
  ]);

  sql.push(`
INSERT INTO security_incidents (id, "organizationId", "websiteId", "incidentNumber", title, description, severity, status,
  "correlationKey", "assignedToId", "detectedAt", "containedAt", "resolvedAt", "createdAt", "updatedAt")
VALUES
  (${q(incident1)}, ${q(orgId)}, ${q(W1)}, 'INC-000001', 'SQL injection campaign against product search',
   'Multiple blocked UNION/SLEEP payloads were sent to the product search endpoint from three source IPs. WAF rule 942100 blocked the requests; investigation is confirming whether any request bypassed the edge.',
   'CRITICAL', 'INVESTIGATING', 'demo-corr-sqli-search', ${q(ownerId)},
   now() - interval '6 hours', NULL, NULL, now() - interval '6 hours', now() - interval '45 minutes'),
  (${q(incident2)}, ${q(orgId)}, ${q(W2)}, 'INC-000002', 'Credential stuffing against partner API',
   'Elevated failed token requests for several customer identifiers from a single hosting range. The login rate limit escalated to a temporary block.',
   'HIGH', 'OPEN', 'demo-corr-credential-api', ${q(analystId)},
   now() - interval '3 hours', NULL, NULL, now() - interval '3 hours', now() - interval '20 minutes'),
  (${q(incident3)}, ${q(orgId)}, ${q(W1)}, 'INC-000003', 'Automated scanner probing admin endpoints',
   'A scanner range probed retired admin paths and configuration files. All probes were blocked by the custom admin-path rule; the block was later contained.',
   'MEDIUM', 'CONTAINED', 'demo-corr-scanner-admin', ${q(analystId)},
   now() - interval '26 hours', now() - interval '21 hours', NULL,
   now() - interval '26 hours', now() - interval '21 hours');

INSERT INTO incident_counters ("organizationId", "lastValue", "updatedAt")
VALUES (${q(orgId)}, 3, now());

${timelineSql}

INSERT INTO notifications (id, "organizationId", "userId", type, title, body, "readAt", "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'incident', 'Critical incident opened: SQL injection campaign',
   'A critical incident was opened for www.northwind-store.example. Review the correlated events and timeline.', NULL, now() - interval '6 hours'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'report', 'Daily security summary ready',
   'Yesterday: 48 simulated events, 41 blocked or challenged, 0 successful bypasses.', now() - interval '1 hour', now() - interval '9 hours'),
  (${q(id())}, ${q(orgId)}, NULL, 'system', 'API specification imported',
   'Northwind Partner API v1.4.0 was imported with 8 documented operations.', now() - interval '4 hours', now() - interval '5 hours');

INSERT INTO subscriptions (id, "organizationId", plan, status, seats, "pricePerSeatCents", currency,
  "currentPeriodStart", "currentPeriodEnd", "cancelAtPeriodEnd", "createdAt", "updatedAt")
VALUES (${q(id())}, ${q(orgId)}, 'Professional', 'ACTIVE', 10, 4900, 'USD',
  now() - interval '10 days', now() + interval '20 days', false, now() - interval '60 days', now() - interval '10 days');

INSERT INTO usage_records (id, "organizationId", metric, quantity, "periodStart", "periodEnd", "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, 'requests', 1842300, now() - interval '30 days', now(), now() - interval '1 day'),
  (${q(id())}, ${q(orgId)}, 'events', 48211, now() - interval '30 days', now(), now() - interval '1 day');

INSERT INTO invoices (id, "organizationId", number, "amountCents", currency, status, "issuedAt", "dueAt", "paidAt", "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, 'NWD-2026-0042', 49000, 'USD', 'PAID', now() - interval '40 days', now() - interval '25 days', now() - interval '27 days', now() - interval '40 days'),
  (${q(id())}, ${q(orgId)}, 'NWD-2026-0051', 49000, 'USD', 'DUE', now() - interval '2 days', now() + interval '12 days', NULL, now() - interval '2 days');

INSERT INTO integrations (id, "organizationId", provider, name, status, config, "lastSyncAt", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, 'slack', 'Security alerts (Slack)', 'HEALTHY',
   ${json({ channel: '#northwind-security', notifyOn: ['incident', 'critical_event'] })}, now() - interval '7 minutes', now() - interval '40 days', now() - interval '7 minutes'),
  (${q(id())}, ${q(orgId)}, 'pagerduty', 'On-call escalation', 'ATTENTION',
   ${json({ service: 'Northwind Security Ops', routingKey: 'demo-not-configured' })}, now() - interval '3 hours', now() - interval '40 days', now() - interval '3 hours'),
  (${q(id())}, ${q(orgId)}, 'webhook', 'SIEM export webhook', 'NOT_CONNECTED',
   ${json({ endpoint: 'https://siem.northwind-store.example/ingest' })}, NULL, now() - interval '15 days', now() - interval '15 days');

INSERT INTO audit_logs (id, "organizationId", "actorId", action, "resourceType", "resourceId", metadata, "createdAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'organization.created', 'organization', ${q(orgId)}, ${json({ slug: DEMO.orgSlug })}, now() - interval '34 days'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'website.created', 'website', ${q(W1)}, ${json({ name: 'Northwind Storefront' })}, now() - interval '34 days'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'website.protected', 'website', ${q(W1)}, ${json({ onboardingState: 'protected' })}, now() - interval '33 days'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'website.created', 'website', ${q(W2)}, ${json({ name: 'Northwind Partner API' })}, now() - interval '30 days'),
  (${q(id())}, ${q(orgId)}, ${q(analystId)}, 'member.invited', 'membership', ${q(viewerId)}, ${json({ role: 'READ_ONLY_VIEWER' })}, now() - interval '18 days'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'waf_rule.created', 'waf_rule', ${q(wafAdmin)}, ${json({ name: 'Block legacy admin path probes' })}, now() - interval '20 days'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'waf_rule.created', 'waf_rule', ${q(wafBot)}, ${json({ name: 'Challenge headless checkout clients' })}, now() - interval '12 days'),
  (${q(id())}, ${q(orgId)}, ${q(analystId)}, 'incident.status_changed', 'incident', ${q(incident3)}, ${json({ from: 'INVESTIGATING', to: 'CONTAINED' })}, now() - interval '21 hours'),
  (${q(id())}, ${q(orgId)}, ${q(analystId)}, 'ip_list.created', 'ip_list', NULL, ${json({ value: '198.51.100.23', action: 'BLOCK' })}, now() - interval '6 hours'),
  (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'incident.status_changed', 'incident', ${q(incident1)}, ${json({ from: 'OPEN', to: 'INVESTIGATING' })}, now() - interval '5 hours 20 minutes');

INSERT INTO ai_analyses (id, "organizationId", "websiteId", "incidentId", kind, status, summary, answer,
  confidence, severity, classifications, "rootCauses", timeline, evidence, "missingEvidence", caveats,
  simulated, provider, model, "inputTokens", "outputTokens", "costUsd", "requestedById", "createdAt")
VALUES
  (${q(analysis1)}, ${q(orgId)}, ${q(W1)}, ${q(incident1)}, 'INCIDENT_ANALYSIS', 'COMPLETED',
   'Blocked SQL injection attempts against the product search endpoint were consistently stopped at the edge. The evidence supports an automated campaign rather than a targeted bypass.',
   'The incident contains 14 modelled block events for rule 942100 from three source addresses, all returning 403. No evidence of a successful origin request is present in the supplied window. Recommended next steps are to keep the temporary block, confirm origin access logs for the same request ids, and add a targeted rule for the SLEEP-based payload variant.',
   0.82, 'CRITICAL',
   ${json([{ label: 'SQL injection', confidence: 0.9 }])}::jsonb,
   ${json([{ cause: 'Automated SQLi tooling targeting the search parameter', confidence: 0.86 }])}::jsonb,
   ${json([{ at: 'detected', detail: '14 blocked requests correlated' }, { at: 'investigating', detail: 'Origin logs requested' }])}::jsonb,
   ${json([{ ref: 'rule:942100', detail: 'UNION SELECT payload blocked' }, { ref: 'ip:198.51.100.23', detail: 'Primary source' }])}::jsonb,
   ${json(['Origin access logs for the same request ids'])}::jsonb,
   ${json(['Advisory only. Analysis uses stored simulated events and does not change policy automatically.'])}::jsonb,
   true, 'simulated', 'shieldx-demo-analyst', 0, 0, 0, ${q(ownerId)}, now() - interval '5 hours'),
  (${q(analysis2)}, ${q(orgId)}, NULL, NULL, 'DAILY_REPORT', 'COMPLETED',
   'Daily summary: 48 simulated events, 41 blocked or challenged, 2 open investigations. No successful bypass was observed in the stored dataset.',
   NULL, 0.74, 'HIGH', ${json([])}::jsonb, ${json([])}::jsonb, ${json([])}::jsonb,
   ${json([{ ref: 'analytics:24h', detail: '48 events / 41 blocked or challenged' }])}::jsonb,
   ${json(['External gateway telemetry beyond the local dataset'])}::jsonb,
   ${json(['Advisory only. Figures cover locally stored simulated data.'])}::jsonb,
   true, 'simulated', 'shieldx-demo-analyst', 0, 0, 0, ${q(ownerId)}, now() - interval '9 hours');

INSERT INTO ai_recommendations (id, "organizationId", "analysisId", action, "targetType", "targetRef",
  title, rationale, priority, confidence, "evidenceIds", status, "advisoryOnly", "policyValidated",
  "policyIssues", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(analysis1)}, 'BLOCK_TEMPORARY', 'IP', '198.51.100.23',
   'Keep the temporary block on 198.51.100.23', 'Primary SQLi source across the incident window; block already active, extend for 24 hours.', 'high', 0.86, ${json([])}::jsonb, 'PENDING_APPROVAL', true, false, ${json([])}::jsonb, now() - interval '5 hours', now() - interval '5 hours'),
  (${q(id())}, ${q(orgId)}, ${q(analysis1)}, 'TUNE_RULE', 'WAF_RULE', '942100',
   'Add a SLEEP() variant to the SQLi rule', 'The campaign used time-based payloads that the managed rule caught only at higher paranoia.', 'medium', 0.71, ${json([])}::jsonb, 'PENDING_APPROVAL', true, false, ${json([])}::jsonb, now() - interval '5 hours', now() - interval '5 hours'),
  (${q(id())}, ${q(orgId)}, ${q(analysis2)}, 'INVESTIGATE', 'INCIDENT', ${q(incident2)},
   'Review credential stuffing identifiers', 'Repeated failures used rotating customer identifiers; confirm no account lockout abuse.', 'medium', 0.68, ${json([])}::jsonb, 'PENDING_APPROVAL', true, false, ${json([])}::jsonb, now() - interval '9 hours', now() - interval '9 hours');
`);

  // ------------------------------------------------------------- events
  const templates = [
    { ip: '198.51.100.23', country: 'Germany', method: 'GET', path: "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", status: 403, ruleId: '942100', category: 'SQL Injection', severity: 'CRITICAL', action: 'BLOCK', ua: 'sqlmap/1.8 (https://sqlmap.org)' },
    { ip: '198.51.100.23', country: 'Germany', method: 'GET', path: '/product?id=12%20AND%20SLEEP(5)', status: 403, ruleId: '942100', category: 'SQL Injection', severity: 'HIGH', action: 'BLOCK', ua: 'sqlmap/1.8 (https://sqlmap.org)' },
    { ip: '203.0.113.41', country: 'Netherlands', method: 'GET', path: '/reviews?comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E', status: 403, ruleId: '941100', category: 'Cross-Site Scripting', severity: 'HIGH', action: 'BLOCK', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' },
    { ip: '203.0.113.66', country: 'Russia', method: 'GET', path: '/download?file=../../../../etc/passwd', status: 403, ruleId: '930100', category: 'Path Traversal', severity: 'HIGH', action: 'BLOCK', ua: 'curl/8.4.0' },
    { ip: '192.0.2.77', country: 'United States', method: 'GET', path: '/wp-admin/setup-config.php', status: 403, ruleId: '913100', category: 'Scanner', severity: 'LOW', action: 'BLOCK', ua: 'Nikto/2.5.0' },
    { ip: '203.0.113.88', country: 'Brazil', method: 'POST', path: '/checkout', status: 429, ruleId: '913100', category: 'Bot Activity', severity: 'MEDIUM', action: 'CHALLENGE', ua: 'Mozilla/5.0 HeadlessChrome/121.0.0.0' },
    { ip: '198.51.100.23', country: 'Germany', method: 'POST', path: '/api/v1/auth/token', status: 429, ruleId: '949110', category: 'Rate Limit', severity: 'MEDIUM', action: 'BLOCK', ua: 'python-requests/2.31.0' },
    { ip: '203.0.113.66', country: 'Russia', method: 'POST', path: '/api/v1/auth/token', status: 401, ruleId: '942200', category: 'Authentication Abuse', severity: 'HIGH', action: 'BLOCK', ua: 'python-requests/2.31.0' },
    { ip: '198.51.100.10', country: 'United States', method: 'GET', path: '/', status: 200, ruleId: 'BASELINE', category: 'Normal Traffic', severity: 'INFO', action: 'ALLOW', ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15' },
    { ip: '198.51.100.10', country: 'Singapore', method: 'POST', path: '/api/v1/orders', status: 201, ruleId: 'BASELINE', category: 'Normal Traffic', severity: 'INFO', action: 'ALLOW', ua: 'NorthwindPartner/3.2 (integration)' },
    { ip: '192.0.2.150', country: 'United States', method: 'GET', path: '/api/v1/customers', status: 200, ruleId: 'API-SCRAPE', category: 'Data Scraping', severity: 'LOW', action: 'LOG', ua: 'python-requests/2.31.0' },
    { ip: '203.0.113.88', country: 'China', method: 'GET', path: '/api/v1/customers/8842', status: 429, ruleId: '913200', category: 'Bot Activity', severity: 'MEDIUM', action: 'CHALLENGE', ua: 'Mozilla/5.0 HeadlessChrome/121.0.0.0' },
  ];

  const eventRows = [];
  for (let i = 0; i < 48; i += 1) {
    const template = templates[i % templates.length];
    const offsetMinutes = i < 8 ? (i + 1) * 3 : 24 + (i - 8) * 28;
    const occurredAt = new Date(now - offsetMinutes * 60_000);
    const receivedAt = new Date(occurredAt.getTime() + 1400);
    const websiteId = i % 3 === 0 ? W2 : W1;
    const host = websiteId === W2 ? 'api.northwind-store.example' : 'www.northwind-store.example';
    const eventId = id();
    const metadata = {
      host,
      userAgent: template.ua,
      matchedRule: template.ruleId,
      riskScore: template.action === 'ALLOW' ? 5 : 45 + (i % 5) * 10,
      sourceCountry: template.country,
      edgeLocation: websiteId === W2 ? 'us-east-1' : 'eu-west-1',
    };
    eventRows.push(
      `(${q(eventId)}, ${q(eventId)}, ${q(orgId)}, ${q(websiteId)}, ${q(occurredAt.toISOString())}, ${q(receivedAt.toISOString())}, ${q(`demo-req-${String(i + 1).padStart(4, '0')}`)}, 'gw-demo-eu-01', 2, ${q(template.ip)}, ${q(template.country)}, ${q(template.method)}, ${q(template.path)}, ${template.status}, ${q(template.ruleId)}, ${q(template.category)}, ${q(template.ua)}, ${q(template.action)}, ${q(template.severity)}, true, ${json(metadata)})`,
    );
  }

  sql.push(`
INSERT INTO security_events (id, "eventId", "organizationId", "websiteId", "occurredAt", "receivedAt",
  "requestId", "gatewayId", "schemaVersion", "sourceIp", country, method, path, "statusCode", "ruleId",
  category, "userAgent", action, severity, simulated, metadata)
VALUES
${eventRows.join(',\n')};
`);

  psql(`BEGIN;\n${sql.join('\n')}\nCOMMIT;`);
  log('tenant demo data seeded', 'websites, WAF, IPs, bots, incidents, billing, AI, 48 events');

  // ------------------------------------------------- API specification + report (via API)
  const spec = await ownerClient.expectStatus(
    await ownerClient.request('POST', `/api/organizations/${orgId}/api-security/specifications`, {
      name: 'Northwind Partner API',
      version: '1.4.0',
      websiteId: W2,
      simulated: true,
      document: {
        openapi: '3.0.3',
        info: { title: 'Northwind Partner API', version: '1.4.0' },
        servers: [{ url: 'https://api.northwind-store.example' }],
        components: {
          securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } },
        },
        security: [{ bearerAuth: [] }],
        paths: {
          '/v1/auth/token': {
            post: {
              operationId: 'issueToken',
              summary: 'Issue a partner access token',
              security: [],
              requestBody: {
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      required: ['clientId', 'clientSecret'],
                      properties: { clientId: { type: 'string' }, clientSecret: { type: 'string' } },
                    },
                  },
                },
              },
              responses: { 200: { description: 'Token issued' } },
            },
          },
          '/v1/customers': {
            get: {
              operationId: 'listCustomers',
              summary: 'List customers',
              tags: ['customers'],
              parameters: [{ name: 'page', in: 'query', schema: { type: 'integer' } }],
              responses: { 200: { description: 'Customer page' } },
            },
          },
          '/v1/customers/{customerId}': {
            get: {
              operationId: 'getCustomer',
              summary: 'Read a customer profile',
              tags: ['customers'],
              parameters: [{ name: 'customerId', in: 'path', required: true, schema: { type: 'string' } }],
              responses: { 200: { description: 'Customer profile' } },
            },
          },
          '/v1/orders': {
            post: {
              operationId: 'createOrder',
              summary: 'Create an order',
              tags: ['orders'],
              requestBody: {
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      required: ['customerId', 'items'],
                      properties: {
                        customerId: { type: 'string' },
                        items: { type: 'array', items: { type: 'object' } },
                        coupon: { type: 'string' },
                      },
                    },
                  },
                },
              },
              responses: { 201: { description: 'Order created' } },
            },
          },
          '/v1/orders/{orderId}': {
            get: {
              operationId: 'getOrder',
              summary: 'Read an order',
              tags: ['orders'],
              parameters: [{ name: 'orderId', in: 'path', required: true, schema: { type: 'string' } }],
              responses: { 200: { description: 'Order' } },
            },
          },
          '/v1/payments': {
            post: {
              operationId: 'createPayment',
              summary: 'Capture a payment',
              tags: ['payments', 'sensitive'],
              requestBody: {
                content: {
                  'application/json': {
                    schema: {
                      type: 'object',
                      required: ['orderId', 'amount'],
                      properties: { orderId: { type: 'string' }, amount: { type: 'number' } },
                    },
                  },
                },
              },
              responses: { 201: { description: 'Payment captured' } },
            },
          },
          '/v1/admin/users': {
            get: {
              operationId: 'adminListUsers',
              summary: 'Administrative user list',
              tags: ['admin', 'sensitive'],
              responses: { 200: { description: 'Admin user list' } },
            },
          },
          '/v1/reports/export': {
            get: {
              operationId: 'exportReport',
              summary: 'Export a settlement report',
              tags: ['reports'],
              parameters: [{ name: 'month', in: 'query', schema: { type: 'string' } }],
              responses: { 200: { description: 'Report export' } },
            },
          },
        },
      },
    }),
    201,
    'import api specification',
  );
  const specId = spec.body?.specification?.id;
  log('API specification imported', `${spec.body?.endpointCount ?? 0} endpoints`);

  psql(`
UPDATE api_endpoints SET
  "requestCount" = CASE path
    WHEN '/v1/auth/token' THEN 18420
    WHEN '/v1/customers' THEN 9312
    WHEN '/v1/customers/{customerId}' THEN 6041
    WHEN '/v1/orders' THEN 4120
    WHEN '/v1/orders/{orderId}' THEN 3880
    WHEN '/v1/payments' THEN 1410
    WHEN '/v1/admin/users' THEN 96
    WHEN '/v1/reports/export' THEN 212
    ELSE "requestCount" END,
  "errorCount" = CASE path
    WHEN '/v1/auth/token' THEN 612
    WHEN '/v1/customers' THEN 41
    WHEN '/v1/customers/{customerId}' THEN 28
    WHEN '/v1/orders' THEN 73
    WHEN '/v1/orders/{orderId}' THEN 12
    WHEN '/v1/payments' THEN 34
    WHEN '/v1/admin/users' THEN 9
    WHEN '/v1/reports/export' THEN 3
    ELSE "errorCount" END,
  "lastStatus" = 200,
  "lastSeenAt" = now() - interval '4 minutes',
  "firstSeenAt" = now() - interval '28 days'
WHERE "organizationId" = ${q(orgId)};

INSERT INTO api_findings (id, "organizationId", "websiteId", "endpointId", "specificationId", "dedupeKey",
  type, severity, status, title, description, evidence, "occurrenceCount", "firstSeenAt", "lastSeenAt", "createdAt", "updatedAt")
VALUES
  (${q(id())}, ${q(orgId)}, ${q(W2)},
   (SELECT id FROM api_endpoints WHERE "organizationId" = ${q(orgId)} AND method = 'GET' AND path = '/v1/admin/users' LIMIT 1),
   ${q(specId)}, 'demo-admin-endpoint-exposed', 'SENSITIVE_ENDPOINT', 'HIGH', 'OPEN',
   'Administrative endpoint reachable from the partner API host',
   'The OpenAPI document declares an admin user listing on the same host used by partner clients.',
   ${json({ path: '/v1/admin/users', tags: ['admin', 'sensitive'] })}, 3,
   now() - interval '4 days', now() - interval '4 minutes', now() - interval '4 days', now() - interval '4 minutes'),
  (${q(id())}, ${q(orgId)}, ${q(W2)},
   (SELECT id FROM api_endpoints WHERE "organizationId" = ${q(orgId)} AND method = 'POST' AND path = '/v1/auth/token' LIMIT 1),
   ${q(specId)}, 'demo-auth-anomaly-token', 'AUTH_ANOMALY', 'MEDIUM', 'ACKNOWLEDGED',
   'Repeated token failures from a single hosting range',
   'Credential stuffing pattern detected on the token endpoint; rate limit escalated to a temporary block.',
   ${json({ sourceIp: '203.0.113.66', failedAttempts: 218 })}, 14,
   now() - interval '3 hours', now() - interval '20 minutes', now() - interval '3 hours', now() - interval '20 minutes'),
  (${q(id())}, ${q(orgId)}, ${q(W2)},
   (SELECT id FROM api_endpoints WHERE "organizationId" = ${q(orgId)} AND method = 'POST' AND path = '/v1/orders' LIMIT 1),
   ${q(specId)}, 'demo-schema-violation-orders', 'SCHEMA_VIOLATION', 'MEDIUM', 'OPEN',
   'Unexpected fields in order creation payload',
   'Requests to /v1/orders included undocumented fields. Schema validation logged the difference.',
   ${json({ unexpectedFields: ['discountOverride', 'internalNote'] })}, 9,
   now() - interval '2 days', now() - interval '2 hours', now() - interval '2 days', now() - interval '2 hours'),
  (${q(id())}, ${q(orgId)}, ${q(W2)},
   (SELECT id FROM api_endpoints WHERE "organizationId" = ${q(orgId)} AND method = 'GET' AND path = '/v1/customers' LIMIT 1),
   ${q(specId)}, 'demo-excessive-requests-customers', 'EXCESSIVE_REQUESTS', 'LOW', 'OPEN',
   'Customer listing exceeded the route budget',
   'A partner integration repeatedly crossed the per-route request budget during a backfill.',
   ${json({ peakRpm: 168, threshold: 120 })}, 6,
   now() - interval '1 day', now() - interval '5 hours', now() - interval '1 day', now() - interval '5 hours');

INSERT INTO audit_logs (id, "organizationId", "actorId", action, "resourceType", "resourceId", metadata, "createdAt")
VALUES (${q(id())}, ${q(orgId)}, ${q(ownerId)}, 'api_specification.import', 'api_specification', ${q(specId)},
  ${json({ name: 'Northwind Partner API', version: '1.4.0', endpointCount: spec.body?.endpointCount ?? 8 })},
  now() - interval '5 hours');
`);

  await ownerClient.expectStatus(
    await ownerClient.request('POST', `/api/organizations/${orgId}/api-security/reports`, {
      name: 'Northwind API security summary',
      format: 'JSON',
      rangeStart: new Date(now - 7 * 86_400_000).toISOString(),
      rangeEnd: new Date(now).toISOString(),
    }),
    201,
    'create api report',
  );
  log('API report created');

  // ------------------------------------------------------------- summary
  const counts = psql(`select
    (select count(*) from websites where "organizationId" = ${q(orgId)}),
    (select count(*) from security_events where "organizationId" = ${q(orgId)}),
    (select count(*) from security_incidents where "organizationId" = ${q(orgId)}),
    (select count(*) from waf_rules where "organizationId" = ${q(orgId)}),
    (select count(*) from organization_members where "organizationId" = ${q(orgId)}),
    (select count(*) from api_endpoints where "organizationId" = ${q(orgId)}),
    (select count(*) from api_findings where "organizationId" = ${q(orgId)});`);
  const [sites, events, incidents, waf, members, endpoints, findings] = counts
    .split('|')
    .map(Number);

  console.log('\nDemo environment ready.');
  console.log('  organization :', DEMO.orgSlug, `(${orgId})`);
  console.log('  login        :', DEMO.ownerEmail, '/', DEMO.password);
  console.log('  TOTP secret  :', DEMO.secretFile, '(mode 600)');
  console.log(
    `  data         : ${sites} websites, ${events} events, ${incidents} incidents, ${waf} WAF rules, ${members} members, ${endpoints} API endpoints, ${findings} findings`,
  );
  console.log('\nGet the current MFA code with:');
  console.log('  node scripts/demo/print-totp.mjs');
  console.log('Remove everything afterwards with:');
  console.log('  node scripts/demo/cleanup-demo.mjs');
}

main().catch((error) => {
  console.error('\nseed failed:', error?.stack ?? error);
  process.exitCode = 1;
});
