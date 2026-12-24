import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import { generateTotpCode } from '../src/common/crypto/totp';
import { buildGatewayPolicySnapshot } from '../src/gateway/gateway-policy.snapshot';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';

// Must be set before AppModule (and therefore ConfigModule) is imported.
Object.assign(process.env, {
  APP_ENV: 'test',
  LOG_LEVEL: 'fatal',
  SERVICE_VERSION: '0.1.0-test',
  DATABASE_URL: APP_DATABASE_URL,
  REDIS_URL: 'redis://127.0.0.1:6399/0',
  CORS_ORIGINS: 'http://localhost:5173',
  AUTH_EXPOSE_DEV_TOKENS: 'true',
  AUTH_LOGIN_MAX_IP_FAILURES: '1000',
  AUTH_SESSION_TTL_MINUTES: '60',
  AUTH_SESSION_IDLE_MINUTES: '60',
  GATEWAY_INTERNAL_URL: 'http://127.0.0.1:8080',
  WAF_TEST_TIMEOUT_MS: '1000',
});

type Agent = ReturnType<typeof request.agent>;

const PASSWORD = 'LocalOnlyPass123!';

interface OwnerBootstrap {
  agent: Agent;
  csrf: string;
  organizationId: string;
  userId: string;
  email: string;
  secret: string;
}

let app: INestApplication;
let admin: PrismaClient;

function server() {
  return app.getHttpServer();
}

async function resetDatabase(): Promise<void> {
  await resetTestData(admin);
}

async function registerVerifiedUser(email: string, displayName: string): Promise<void> {
  const registration = await request(server())
    .post('/api/auth/register')
    .send({ email, displayName, password: PASSWORD })
    .expect(201);
  const token = registration.body.devToken as string;
  expect(token).toBeTruthy();
  await request(server()).post('/api/auth/email/verify').send({ token }).expect(200);
}

async function signIn(
  agent: Agent,
  email: string,
): Promise<{ csrf: string }> {
  const login = await agent.post('/api/auth/login').send({ email, password: PASSWORD }).expect(200);
  return { csrf: login.body.csrfToken as string };
}

async function enableMfa(agent: Agent, csrf: string): Promise<{ csrf: string; secret: string }> {
  const setup = await agent.post('/api/auth/mfa/setup').set('x-csrf-token', csrf).expect(200);
  const secret = setup.body.secret as string;
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', csrf)
    .send({ code: generateTotpCode(secret) })
    .expect(200);
  return { csrf: enabled.body.csrfToken as string, secret };
}

async function createOrganization(agent: Agent, csrf: string, name: string): Promise<string> {
  const created = await agent
    .post('/api/organizations')
    .set('x-csrf-token', csrf)
    .send({ name })
    .expect(201);
  return created.body.organization.id as string;
}

async function switchOrganization(
  agent: Agent,
  csrf: string,
  organizationId: string,
): Promise<string> {
  const switched = await agent
    .post(`/api/organizations/${organizationId}/switch`)
    .set('x-csrf-token', csrf)
    .expect(200);
  return switched.body.csrfToken as string;
}

async function bootstrapOwner(email: string, organizationName: string): Promise<OwnerBootstrap> {
  await registerVerifiedUser(email, organizationName);
  const agent = request.agent(server());
  const signedIn = await signIn(agent, email);
  const organizationId = await createOrganization(agent, signedIn.csrf, organizationName);
  const mfa = await enableMfa(agent, signedIn.csrf);
  const csrf = await switchOrganization(agent, mfa.csrf, organizationId);
  const me = await agent.get('/api/auth/me').expect(200);
  return {
    agent,
    csrf,
    organizationId,
    userId: me.body.user.id as string,
    email,
    secret: mfa.secret,
  };
}

beforeAll(async () => {
  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  await resetDatabase();

  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = moduleRef.createNestApplication({ logger: false });
  configureApplication(app, app.get(ConfigService));
  await app.init();
}, 120_000);

afterAll(async () => {
  await app?.close();
  if (admin) {
    await resetDatabase();
    await admin.$disconnect();
  }
});

jest.setTimeout(120_000);

interface TenantState {
  owner: OwnerBootstrap;
  websiteId: string;
  originId: string;
  policyId: string;
}

describe('Phase 8 traffic-abuse control plane', () => {
  const state: { a?: TenantState; b?: OwnerBootstrap } = {};

  beforeAll(async () => {
    const ownerA = await bootstrapOwner('phase8-owner-a@example.test', 'Phase 8 Tenant A');
    const ownerB = await bootstrapOwner('phase8-owner-b@example.test', 'Phase 8 Tenant B');
    state.b = ownerB;

    const url = (path: string) =>
      `/api/organizations/${ownerA.organizationId}/${path}`;

    const website = await ownerA.agent
      .post(url('websites'))
      .set('x-csrf-token', ownerA.csrf)
      .send({ name: 'Phase 8 Site', domain: 'phase8.example.test' })
      .expect(201);
    const websiteId = website.body.id as string;

    const origin = await ownerA.agent
      .post(url('origins'))
      .set('x-csrf-token', ownerA.csrf)
      .send({ websiteId, hostname: 'origin.example.test', port: 8443 })
      .expect(201);

    await admin.$executeRaw`
      UPDATE "websites"
      SET status = 'PROTECTED',
          "protectionMode" = 'BLOCK',
          "onboardingState" = 'protected',
          "protectionActivatedAt" = NOW(),
          "updatedAt" = NOW()
      WHERE id = ${websiteId}::uuid
    `;
    await admin.$executeRaw`
      UPDATE "origin_servers"
      SET "verificationStatus" = 'verified',
          "resolvedIps" = ARRAY['93.184.216.34']::text[],
          "updatedAt" = NOW()
      WHERE id = ${origin.body.id}::uuid
    `;

    const policy = await ownerA.agent
      .post(url('policies'))
      .set('x-csrf-token', ownerA.csrf)
      .send({
        name: 'Phase 8 Abuse Policy',
        description: 'Phase 8 integration policy',
        mode: 'ENFORCE',
        websiteId,
        wafEnabled: true,
        trafficProtectionEnabled: true,
        reputationChallengeScore: 55,
        reputationBlockScore: 90,
        reputationTtlSeconds: 1800,
        challengeDifficulty: 4,
        challengeTtlSeconds: 600,
      })
      .expect(201);

    state.a = {
      owner: ownerA,
      websiteId,
      originId: origin.body.id as string,
      policyId: policy.body.id as string,
    };
  });

  function a() {
    return state.a!.owner;
  }
  function b() {
    return state.b!;
  }
  function url(orgId: string, path: string) {
    return `/api/organizations/${orgId}/${path}`;
  }

  it('creates allow and deny entries while rejecting protected infrastructure', async () => {
    // Allow entries may reference private ranges: an operator can explicitly
    // trust their own infrastructure.
    const allowPrivate = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '10.0.0.0/8', action: 'ALLOW', reason: 'Trusted office range' })
      .expect(201);
    expect(allowPrivate.body.action).toBe('ALLOW');
    expect(allowPrivate.body.type).toBe('ALLOW');

    const deny = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({
        value: '198.51.100.0/24',
        site: 'ignored',
        action: 'BLOCK',
        reason: 'Known abusive network',
      })
      .expect(201);
    expect(deny.body.action).toBe('BLOCK');
    expect(deny.body.type).toBe('BLOCK');

    // Phase 4 clients still send `type`. It is mirrored into `action`.
    const legacy = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '198.51.100.200', type: 'MONITOR', reason: 'Watch only' })
      .expect(201);
    expect(legacy.body.action).toBe('LOG');
    expect(legacy.body.type).toBe('MONITOR');

    const challenge = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '198.51.100.201', action: 'CHALLENGE' })
      .expect(201);
    expect(challenge.body.action).toBe('CHALLENGE');

    for (const value of ['10.0.0.1', '127.0.0.1', '192.168.1.0/24', '100.64.0.0/10', 'fc00::/7']) {
      const rejected = await a()
        .agent.post(url(a().organizationId, 'ip-lists'))
        .set('x-csrf-token', a().csrf)
        .send({ value, action: 'BLOCK' })
        .expect(422);
      expect(rejected.body.error.code).toBe('VALIDATION_ERROR');
      expect(rejected.body.error.details[0].path).toBe('value');
    }

    const invalid = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: 'not-an-ip', action: 'BLOCK' })
      .expect(422);
    expect(invalid.body.error.code).toBe('VALIDATION_ERROR');

    const duplicate = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '198.51.100.0/24', action: 'BLOCK' })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');

    const list = await a()
      .agent.get(url(a().organizationId, 'ip-lists'))
      .query({ action: 'BLOCK', limit: 20 })
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].id).toBe(deny.body.id);
  });

  it('enforces identity sources for user and API-key rate-limit scopes', async () => {
    const ipLimit = await a()
      .agent.post(url(a().organizationId, 'rate-limits'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Per-IP login limit',
        pathPattern: '/login',
        scope: 'IP',
        threshold: 20,
        windowSeconds: 60,
        action: 'CHALLENGE',
      })
      .expect(201);
    expect(ipLimit.body.scope).toBe('IP');
    expect(ipLimit.body.action).toBe('CHALLENGE');
    expect(ipLimit.body.priority).toBe(100);

    const missingSource = await a()
      .agent.post(url(a().organizationId, 'rate-limits'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Per-user limit',
        scope: 'USER',
        threshold: 100,
        windowSeconds: 60,
        action: 'TEMPORARY_BLOCK',
      })
      .expect(422);
    expect(missingSource.body.error.code).toBe('VALIDATION_ERROR');
    expect(missingSource.body.error.details[0].path).toBe('keySource');

    const userLimit = await a()
      .agent.post(url(a().organizationId, 'rate-limits'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Per-user limit',
        pathPattern: '/api/*',
        scope: 'USER',
        keySource: 'header:x-user-id',
        threshold: 100,
        windowSeconds: 60,
        action: 'TEMPORARY_BLOCK',
        temporaryBlockSeconds: 120,
        priority: 5,
      })
      .expect(201);
    expect(userLimit.body.scope).toBe('USER');
    expect(userLimit.body.keySource).toBe('header:x-user-id');
    expect(userLimit.body.temporaryBlockSeconds).toBe(120);

    const apiKeyLimit = await a()
      .agent.post(url(a().organizationId, 'rate-limits'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Per-key limit',
        scope: 'API_KEY',
        keySource: 'bearer',
        threshold: 500,
        windowSeconds: 3600,
        action: 'LOG',
      })
      .expect(201);
    expect(apiKeyLimit.body.scope).toBe('API_KEY');

    const badSource = await a()
      .agent.post(url(a().organizationId, 'rate-limits'))
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Bad source', scope: 'USER', keySource: 'query:id', threshold: 10 })
      .expect(422);
    expect(badSource.body.error.code).toBe('VALIDATION_ERROR');

    const updated = await a()
      .agent.patch(url(a().organizationId, `rate-limits/${ipLimit.body.id}`))
      .set('x-csrf-token', a().csrf)
      .send({ threshold: 10, action: 'BLOCK' })
      .expect(200);
    expect(updated.body.threshold).toBe(10);
    expect(updated.body.action).toBe('BLOCK');

    const list = await a()
      .agent.get(url(a().organizationId, 'rate-limits'))
      .query({ scope: 'USER', limit: 20 })
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].id).toBe(userLimit.body.id);
  });

  it('creates temporary blocks and simulated ASN/geo metadata', async () => {
    const temporary = await a()
      .agent.post(url(a().organizationId, 'temporary-blocks'))
      .set('x-csrf-token', a().csrf)
      .send({
        value: '203.0.113.9',
        reason: 'Escalated by rate limit',
        durationSeconds: 300,
      })
      .expect(201);
    expect(temporary.body.value).toBe('203.0.113.9');
    expect(new Date(temporary.body.expiresAt).getTime()).toBeGreaterThan(Date.now());

    const past = await a()
      .agent.post(url(a().organizationId, 'temporary-blocks'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '203.0.113.10', expiresAt: '2000-01-01T00:00:00.000Z' })
      .expect(422);
    expect(past.body.error.code).toBe('VALIDATION_ERROR');

    const protectedBlock = await a()
      .agent.post(url(a().organizationId, 'temporary-blocks'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '127.0.0.1', durationSeconds: 300 })
      .expect(422);
    expect(protectedBlock.body.error.code).toBe('VALIDATION_ERROR');

    const needExpiry = await a()
      .agent.post(url(a().organizationId, 'temporary-blocks'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '203.0.113.11' })
      .expect(422);
    expect(needExpiry.body.error.code).toBe('VALIDATION_ERROR');

    const active = await a()
      .agent.get(url(a().organizationId, 'temporary-blocks'))
      .query({ active: 'true', limit: 20 })
      .expect(200);
    expect(active.body.total).toBe(1);
    expect(active.body.items[0].id).toBe(temporary.body.id);

    const metadata = await a()
      .agent.post(url(a().organizationId, 'ip-metadata'))
      .set('x-csrf-token', a().csrf)
      .send({
        cidr: '203.0.113.0/24',
        asn: 'AS64500',
        asnOrganization: 'Example Transit (simulated)',
        country: 'United Kingdom',
        countryCode: 'gb',
        region: 'Test Region',
        city: 'Test City',
      })
      .expect(201);
    expect(metadata.body.countryCode).toBe('GB');
    // Phase 8 ships no commercial GeoIP database; metadata is operator-
    // supplied and must be presented as simulated.
    expect(metadata.body.simulated).toBe(true);

    const duplicate = await a()
      .agent.post(url(a().organizationId, 'ip-metadata'))
      .set('x-csrf-token', a().csrf)
      .send({ cidr: '203.0.113.0/24', asn: 'AS64501' })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');

    const updated = await a()
      .agent.patch(url(a().organizationId, `ip-metadata/${metadata.body.id}`))
      .set('x-csrf-token', a().csrf)
      .send({ city: 'Updated City', simulated: false })
      .expect(200);
    expect(updated.body.city).toBe('Updated City');
    expect(updated.body.simulated).toBe(false);

    const search = await a()
      .agent.get(url(a().organizationId, 'ip-metadata'))
      .query({ search: 'AS64500', limit: 20 })
      .expect(200);
    expect(search.body.total).toBe(1);
  });

  it('records before/after audit documents and rolls back abuse changes', async () => {
    const created = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '198.51.100.77', action: 'BLOCK', reason: 'Initial reason' })
      .expect(201);

    const createdAudit = await a()
      .agent.get(url(a().organizationId, 'audit-logs'))
      .query({ action: 'ip_list.created', resourceId: created.body.id, limit: 5 })
      .expect(200);
    expect(createdAudit.body.total).toBe(1);
    const createdEntry = createdAudit.body.logs[0];
    expect(createdEntry.metadata.after.value).toBe('198.51.100.77');
    expect(createdEntry.metadata.after.action).toBe('BLOCK');
    expect(createdEntry.metadata.before).toBeUndefined();

    // Change the reason/action, then roll the update back to the before-image.
    await a()
      .agent.patch(url(a().organizationId, `ip-lists/${created.body.id}`))
      .set('x-csrf-token', a().csrf)
      .send({ action: 'LOG', reason: 'Changed reason' })
      .expect(200);

    const updatedAudit = await a()
      .agent.get(url(a().organizationId, 'audit-logs'))
      .query({ action: 'ip_list.updated', resourceId: created.body.id, limit: 5 })
      .expect(200);
    const updatedEntry = updatedAudit.body.logs[0];
    expect(updatedEntry.metadata.before.reason).toBe('Initial reason');
    expect(updatedEntry.metadata.before.action).toBe('BLOCK');
    expect(updatedEntry.metadata.after.reason).toBe('Changed reason');
    expect(updatedEntry.metadata.after.action).toBe('LOG');

    const restored = await a()
      .agent.post(url(a().organizationId, 'abuse/rollback'))
      .set('x-csrf-token', a().csrf)
      .send({ auditId: updatedEntry.id })
      .expect(200);
    expect(restored.body.rolledBack).toBe(true);
    expect(restored.body.action).toBe('restored');

    const afterRollback = await a()
      .agent.get(url(a().organizationId, 'ip-lists'))
      .query({ search: '198.51.100.77', limit: 5 })
      .expect(200);
    expect(afterRollback.body.items[0].reason).toBe('Initial reason');
    expect(afterRollback.body.items[0].action).toBe('BLOCK');

    // Rolling back the create removes the entry entirely.
    const removed = await a()
      .agent.post(url(a().organizationId, 'abuse/rollback'))
      .set('x-csrf-token', a().csrf)
      .send({ auditId: createdEntry.id })
      .expect(200);
    expect(removed.body.action).toBe('deleted');

    const gone = await a()
      .agent.get(url(a().organizationId, 'ip-lists'))
      .query({ search: '198.51.100.77', limit: 5 })
      .expect(200);
    expect(gone.body.total).toBe(0);

    const rollbackAudit = await a()
      .agent.get(url(a().organizationId, 'audit-logs'))
      .query({ action: 'abuse.rollback', limit: 10 })
      .expect(200);
    expect(rollbackAudit.body.total).toBeGreaterThanOrEqual(2);
    expect(rollbackAudit.body.logs[0].metadata.rolledBackAuditId).toBeTruthy();
  });

  it('publishes a v5 snapshot with scoped abuse policy', async () => {
    // The policy was created in beforeAll with abuse settings enabled.
    const snapshotResult = await buildGatewayPolicySnapshot(admin);
    const { snapshot } = snapshotResult;
    const policy = snapshot.policies['phase8.example.test']!;

    expect(snapshot.version).toBe(5);
    expect(policy).toBeTruthy();
    expect(policy.organizationId).toBe(a().organizationId);
    expect(policy.abuse.enabled).toBe(true);
    expect(policy.abuse.reputation).toEqual({
      enabled: true,
      challengeScore: 55,
      blockScore: 90,
      ttlSeconds: 1800,
    });
    expect(policy.abuse.challenge).toEqual({
      enabled: true,
      difficulty: 4,
      ttlSeconds: 600,
    });
    // Trusted infrastructure is deployment-local, never published from
    // customer-controlled rows.
    expect(policy.abuse.trustedInfrastructure).toEqual([]);

    const allowed = policy.abuse.allowList.map((entry) => entry.value);
    expect(allowed).toContain('10.0.0.0/8');

    const denied = policy.abuse.denyList.map((entry) => ({ value: entry.value, action: entry.action }));
    expect(denied).toEqual(
      expect.arrayContaining([
        { value: '198.51.100.0/24', action: 'BLOCK' },
        { value: '198.51.100.200', action: 'LOG' },
        { value: '198.51.100.201', action: 'CHALLENGE' },
      ]),
    );

    expect(policy.abuse.temporaryBlocks.map((entry) => entry.value)).toContain(
      '203.0.113.9',
    );

    const scopes = policy.abuse.rateLimits.map((limit) => limit.scope).sort();
    expect(scopes).toEqual(['API_KEY', 'IP', 'USER']);
    const userLimit = policy.abuse.rateLimits.find((limit) => limit.scope === 'USER')!;
    expect(userLimit.keySource).toBe('header:x-user-id');
    expect(userLimit.action).toBe('TEMPORARY_BLOCK');
    // Sorted by ascending priority.
    expect(policy.abuse.rateLimits[0]!.priority).toBe(5);

    expect(policy.abuse.metadata).toHaveLength(1);
    expect(policy.abuse.metadata[0]).toMatchObject({
      cidr: '203.0.113.0/24',
      asn: 'AS64500',
      countryCode: 'GB',
      simulated: false,
    });

    // Protected infrastructure is never published as a deny entry, even if a
    // row predates the write-side validation.
    await admin.$executeRaw`
      INSERT INTO "ip_lists"
        (id, "organizationId", value, type, action, reason, "createdAt", "updatedAt")
      VALUES
        (gen_random_uuid(), ${a().organizationId}::uuid, '10.1.2.3', 'BLOCK', 'BLOCK',
         'stale protected row', NOW(), NOW())
    `;
    const rebuilt = await buildGatewayPolicySnapshot(admin);
    const rebuiltPolicy = rebuilt.snapshot.policies['phase8.example.test']!;
    expect(rebuiltPolicy.abuse.denyList.map((entry) => entry.value)).not.toContain('10.1.2.3');
    expect(
      rebuilt.rejected.some((entry) => entry.reason.includes('protected infrastructure')),
    ).toBe(true);
  });

  it('isolates abuse resources and audit entries between tenants', async () => {
    const entry = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '198.51.100.55', action: 'BLOCK' })
      .expect(201);

    await b()
      .agent.patch(url(b().organizationId, `ip-lists/${entry.body.id}`))
      .set('x-csrf-token', b().csrf)
      .send({ reason: 'cross-tenant' })
      .expect(404);
    await b()
      .agent.delete(url(b().organizationId, `ip-lists/${entry.body.id}`))
      .set('x-csrf-token', b().csrf)
      .expect(404);

    const listB = await b()
      .agent.get(url(b().organizationId, 'ip-lists'))
      .query({ search: '198.51.100.55', limit: 5 })
      .expect(200);
    expect(listB.body.total).toBe(0);

    const auditA = await a()
      .agent.get(url(a().organizationId, 'audit-logs'))
      .query({ action: 'ip_list.created', resourceId: entry.body.id, limit: 5 })
      .expect(200);
    const auditId = auditA.body.logs[0].id as string;

    await b()
      .agent.post(url(b().organizationId, 'abuse/rollback'))
      .set('x-csrf-token', b().csrf)
      .send({ auditId })
      .expect(404);
  });
});
