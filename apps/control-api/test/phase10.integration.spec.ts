import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import { generateTotpCode } from '../src/common/crypto/totp';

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
  REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6379/15',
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

async function signIn(agent: Agent, email: string): Promise<{ csrf: string }> {
  const login = await agent.post('/api/auth/login').send({ email, password: PASSWORD }).expect(200);
  return { csrf: login.body.csrfToken as string };
}

async function enableMfa(agent: Agent, csrf: string): Promise<{ csrf: string }> {
  const setup = await agent.post('/api/auth/mfa/setup').set('x-csrf-token', csrf).expect(200);
  const secret = setup.body.secret as string;
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', csrf)
    .send({ code: generateTotpCode(secret) })
    .expect(200);
  return { csrf: enabled.body.csrfToken as string };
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

describe('Phase 10 bot and threat intelligence', () => {
  const state: { a?: OwnerBootstrap; b?: OwnerBootstrap; websiteId?: string } = {};

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase10-owner-a@example.test', 'Phase 10 Tenant A');
    state.b = await bootstrapOwner('phase10-owner-b@example.test', 'Phase 10 Tenant B');

    const website = await state.a.agent
      .post(`/api/organizations/${state.a.organizationId}/websites`)
      .set('x-csrf-token', state.a.csrf)
      .send({ name: 'Phase 10 Site', domain: 'phase10.example.test' })
      .expect(201);
    state.websiteId = website.body.id as string;
  });

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  it('stores, lists and toggles tenant-scoped bot policies', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/intelligence/bot-policies`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Challenge headless automation',
        description: 'Phase 10 test rule',
        category: 'automation',
        action: 'CHALLENGE',
        userAgentPattern: '(?i)headless',
        pathPattern: '*',
        score: 55,
        priority: 10,
        websiteId: state.websiteId,
      });
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({
      name: 'Challenge headless automation',
      action: 'CHALLENGE',
      enabled: true,
      organizationId: a().organizationId,
    });

    const list = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/bot-policies`)
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].id).toBe(created.body.id);

    const disabled = await a()
      .agent.patch(
        `/api/organizations/${a().organizationId}/intelligence/bot-policies/${created.body.id}`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ enabled: false })
      .expect(200);
    expect(disabled.body.enabled).toBe(false);

    const otherTenant = await b()
      .agent.get(`/api/organizations/${b().organizationId}/intelligence/bot-policies`)
      .expect(200);
    expect(otherTenant.body.total).toBe(0);

    const foreignUpdate = await b()
      .agent.patch(
        `/api/organizations/${b().organizationId}/intelligence/bot-policies/${created.body.id}`,
      )
      .set('x-csrf-token', b().csrf)
      .send({ name: 'hijacked' });
    expect(foreignUpdate.status).toBe(404);
  });

  it('stores verified bot sources and customer exceptions', async () => {
    const source = await a()
      .agent.post(`/api/organizations/${a().organizationId}/intelligence/bot-sources`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Simulated crawler',
        category: 'verified_crawler',
        userAgentPattern: '(?i)googlebot',
        ipRanges: ['198.51.100.0/24'],
        verifyMode: 'published_ranges',
        action: 'ALLOW',
        verified: true,
        reputation: 90,
      })
      .expect(201);
    expect(source.body.ipRanges).toEqual(['198.51.100.0/24']);

    const exception = await a()
      .agent.post(`/api/organizations/${a().organizationId}/intelligence/bot-exceptions`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Partner allowlist',
        matchType: 'CIDR',
        value: '203.0.113.128/25',
        reason: 'Known partner integration',
      })
      .expect(201);
    expect(exception.body).toMatchObject({
      matchType: 'CIDR',
      value: '203.0.113.128/25',
      enabled: true,
    });

    const exceptions = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/bot-exceptions`)
      .expect(200);
    expect(exceptions.body.total).toBe(1);

    const disabled = await a()
      .agent.patch(
        `/api/organizations/${a().organizationId}/intelligence/bot-exceptions/${exception.body.id}`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ enabled: false })
      .expect(200);
    expect(disabled.body.enabled).toBe(false);
  });

  it('stores cached threat feeds and reports freshness and indicators', async () => {
    const feed = await a()
      .agent.post(`/api/organizations/${a().organizationId}/intelligence/threat-feeds`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Simulated scanner feed',
        provider: 'local-simulation',
        kind: 'simulated',
        freshnessSeconds: 3600,
        simulated: true,
      })
      .expect(201);
    expect(feed.body).toMatchObject({ simulated: true, status: 'ACTIVE' });

    const freshness = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/feed-freshness`)
      .expect(200);
    expect(freshness.body.total).toBe(1);
    expect(freshness.body.items[0].stale).toBe(false);
    expect(freshness.body.notice).toContain('cached/simulated');

    await a()
      .agent.post(`/api/organizations/${a().organizationId}/intelligence/threat-indicators`)
      .set('x-csrf-token', a().csrf)
      .send({
        feedId: feed.body.id,
        type: 'CIDR',
        value: '203.0.113.0/24',
        severity: 'HIGH',
        confidence: 80,
        source: 'local-simulation',
      })
      .expect(201);

    const indicators = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/threat-indicators`)
      .expect(200);
    expect(indicators.body.total).toBe(1);
    expect(indicators.body.items[0]).toMatchObject({
      type: 'CIDR',
      value: '203.0.113.0/24',
      severity: 'HIGH',
      simulated: true,
    });

    const refreshed = await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/intelligence/threat-feeds/${feed.body.id}/refresh`,
      )
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(refreshed.body).toMatchObject({ refreshed: true, simulated: true });
    expect(refreshed.body.notice).toContain('no live provider request');

    const otherTenant = await b()
      .agent.get(`/api/organizations/${b().organizationId}/intelligence/threat-feeds`)
      .expect(200);
    expect(otherTenant.body.total).toBe(0);
  });

  it('derives reputation from metadata and matching indicators, never country alone', async () => {
    await admin.ipMetadata.create({
      data: {
        organizationId: a().organizationId,
        cidr: '203.0.113.0/24',
        asn: 'AS64500',
        asnOrganization: 'Example Transit (simulated)',
        country: 'United Kingdom',
        countryCode: 'GB',
        reputation: 62,
        confidence: 40,
        tags: ['simulated'],
        simulated: true,
      },
    });

    const lookup = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/reputation`)
      .query({ ip: '203.0.113.10' })
      .expect(200);
    expect(lookup.body).toMatchObject({
      ip: '203.0.113.10',
      reputation: 62,
      confidence: 40,
      simulated: true,
    });
    expect(lookup.body.metadata[0]).toMatchObject({
      country: 'United Kingdom',
      asn: 'AS64500',
      reputation: 62,
    });
    expect(lookup.body.indicators).toHaveLength(1);
    expect(lookup.body.indicators[0].value).toBe('203.0.113.0/24');
    expect(lookup.body.notice).toContain('enrichment only');

    const clean = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/reputation`)
      .query({ ip: '198.51.100.10' })
      .expect(200);
    expect(clean.body.reputation).toBe(0);
    expect(clean.body.indicators).toHaveLength(0);

    const invalid = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/reputation`)
      .query({ ip: 'not-an-ip' })
      .expect(422);
    expect(invalid.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('explains a stored event decision with recorded intel evidence', async () => {
    await admin.botException.create({
      data: {
        organizationId: a().organizationId,
        name: 'Investigation allowlist',
        matchType: 'CIDR',
        value: '203.0.113.0/24',
        reason: 'Known partner integration',
        enabled: true,
      },
    });
    const occurredAt = new Date('2026-12-21T10:15:00.000Z');
    const event = await admin.securityEvent.create({
      data: {
        eventId: crypto.randomUUID(),
        organizationId: a().organizationId,
        websiteId: state.websiteId!,
        occurredAt,
        receivedAt: occurredAt,
        requestId: 'req-phase10-investigation',
        gatewayId: 'gateway-phase10',
        schemaVersion: 2,
        sourceIp: '203.0.113.200',
        method: 'GET',
        path: '/products/1',
        statusCode: 429,
        ruleId: 'bot.frequency',
        category: 'Bot Activity',
        userAgent: 'Scrapy/2.11',
        action: 'LOG',
        severity: 'MEDIUM',
        simulated: false,
        metadata: {
          host: 'phase10.example.test',
          intel_action: 'RATE_LIMIT',
          intel_score: 72,
          intel_rule: 'bot.frequency',
          intel_reason: '40 requests in 60s exceeded the 30 request window',
          intel_exempt: false,
          intel_signals: [
            {
              id: 'bot.frequency',
              detail: '40 requests in 60s exceeded the 30 request window',
              weight: 72,
            },
          ],
          asn: 'AS64500',
          country: 'United Kingdom',
          country_code: 'GB',
          ip_metadata_simulated: true,
        },
      },
    });

    const response = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/intelligence/investigations/${event.eventId}`,
      );
    expect(response.status).toBe(200);
    expect(response.body.event).toMatchObject({
      eventId: event.eventId,
      sourceIp: '203.0.113.200',
      action: 'LOG',
    });
    expect(response.body.classification).toMatchObject({
      verdict: 'rate_limited',
      action: 'LOG',
      intelAction: 'RATE_LIMIT',
      score: 72,
      rule: 'bot.frequency',
      exempt: true,
    });
    expect(response.body.classification.reasons.join(' ')).toContain('bot.frequency');
    expect(response.body.evidence.map((item: { type: string }) => item.type)).toContain(
      'signal',
    );
    expect(response.body.context.matchingExceptions).toHaveLength(1);
    expect(response.body.context.matchedIndicators).toHaveLength(1);
    expect(response.body.notice).toContain('enrichment');

    const otherTenant = await b().agent.get(
      `/api/organizations/${b().organizationId}/intelligence/investigations/${event.eventId}`,
    );
    expect(otherTenant.status).toBe(404);
  });

  it('finds investigations by IP and requires a selector', async () => {
    const byIp = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/investigations`)
      .query({ ip: '203.0.113.200' })
      .expect(200);
    expect(byIp.body.event.sourceIp).toBe('203.0.113.200');

    const missing = await a()
      .agent.get(`/api/organizations/${a().organizationId}/intelligence/investigations`)
      .expect(422);
    expect(missing.body.error.code).toBe('VALIDATION_ERROR');
  });
});
