import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
import request, { type Agent } from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import { generateTotpCode } from '../src/common/crypto/totp';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';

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
});

const PASSWORD = 'ShieldX-Test-Password-20!';

interface OwnerBootstrap {
  agent: Agent;
  csrf: string;
  organizationId: string;
  userId: string;
}

let app: INestApplication;
let admin: PrismaClient;

function server() {
  return app.getHttpServer();
}

async function registerVerifiedUser(email: string, displayName: string): Promise<void> {
  const registration = await request(server())
    .post('/api/auth/register')
    .send({ email, displayName, password: PASSWORD })
    .expect(201);
  await request(server())
    .post('/api/auth/email/verify')
    .send({ token: registration.body.devToken as string })
    .expect(200);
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

async function bootstrapOwner(email: string, organizationName: string): Promise<OwnerBootstrap> {
  await registerVerifiedUser(email, organizationName);
  const agent = request.agent(server());
  const signedIn = await signIn(agent, email);
  const created = await agent
    .post('/api/organizations')
    .set('x-csrf-token', signedIn.csrf)
    .send({ name: organizationName })
    .expect(201);
  const organizationId = created.body.organization.id as string;
  const mfa = await enableMfa(agent, signedIn.csrf);
  const switched = await agent
    .post(`/api/organizations/${organizationId}/switch`)
    .set('x-csrf-token', mfa.csrf)
    .expect(200);
  const me = await agent.get('/api/auth/me').expect(200);
  return {
    agent,
    csrf: switched.body.csrfToken as string,
    organizationId,
    userId: me.body.user.id as string,
  };
}

beforeAll(async () => {
  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  await resetTestData(admin);

  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = moduleRef.createNestApplication({ logger: false });
  configureApplication(app, app.get(ConfigService));
  await app.init();
}, 120_000);

afterAll(async () => {
  await app?.close();
  if (admin) {
    await resetTestData(admin);
    await admin.$disconnect();
  }
});

jest.setTimeout(120_000);

describe('Phase 20 security performance impact analyzer', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    siteA1?: string;
    siteA2?: string;
    siteB?: string;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }
  function base(org = a().organizationId) {
    return `/api/organizations/${org}/performance`;
  }
  function iso(date: Date) {
    return date.toISOString();
  }

  const now = new Date();
  const currentFrom = new Date(now.getTime() - 60 * 60 * 1000);
  const currentTo = now;
  const previousFrom = new Date(now.getTime() - 120 * 60 * 1000);
  const previousTo = new Date(now.getTime() - 60 * 60 * 1000);

  function currentQuery(extra = '') {
    return `range=custom&from=${encodeURIComponent(iso(currentFrom))}&to=${encodeURIComponent(
      iso(currentTo),
    )}${extra}`;
  }
  function comparisonQuery(extra = '') {
    return `${currentQuery()}&compareFrom=${encodeURIComponent(
      iso(previousFrom),
    )}&compareTo=${encodeURIComponent(iso(previousTo))}${extra}`;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase20-owner-a@example.test', 'Phase 20 Tenant A');
    state.b = await bootstrapOwner('phase20-owner-b@example.test', 'Phase 20 Tenant B');

    const siteA1 = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Phase 20 Site A1', domain: 'phase20-a1.example.test' })
      .expect(201);
    state.siteA1 = siteA1.body.id as string;

    const siteA2 = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Phase 20 Site A2', domain: 'phase20-a2.example.test' })
      .expect(201);
    state.siteA2 = siteA2.body.id as string;

    const siteB = await b()
      .agent.post(`/api/organizations/${b().organizationId}/websites`)
      .set('x-csrf-token', b().csrf)
      .send({ name: 'Phase 20 Site B', domain: 'phase20-b.example.test' })
      .expect(201);
    state.siteB = siteB.body.id as string;

    const durations = [100, 200, 300, 400, 500, 600, 700, 800, 900, 1000];
    const at = new Date(now.getTime() - 10 * 60 * 1000);

    // Current window: 10 measured requests on A1/gateway-a with known
    // durations, 8 successes, one 4xx and one 5xx.
    await admin.activityLog.createMany({
      data: durations.map((durationMs, index) => ({
        organizationId: a().organizationId,
        websiteId: state.siteA1,
        requestId: `req-a1-${index}`,
        method: 'GET',
        path: `/orders/${index}?token=should-not-leak`,
        requestAt: new Date(at.getTime() - index * 1000),
        durationMs,
        statusCode: index === 8 ? 404 : index === 9 ? 500 : 200,
        respondingService: 'orders-api',
        dataSource: 'gateway',
        metadata: { gatewayId: 'gateway-a' },
      })),
    });

    await admin.activityLog.createMany({
      data: [
        {
          organizationId: a().organizationId,
          websiteId: state.siteA2,
          requestId: 'req-a2-0',
          method: 'POST',
          path: '/checkout',
          requestAt: new Date(at.getTime() - 20_000),
          durationMs: 50,
          statusCode: 201,
          respondingService: 'checkout-api',
          dataSource: 'gateway',
          metadata: { gatewayId: 'gateway-b' },
        },
        {
          organizationId: a().organizationId,
          websiteId: state.siteA2,
          requestId: 'req-a2-1',
          method: 'POST',
          path: '/checkout',
          requestAt: new Date(at.getTime() - 21_000),
          durationMs: 150,
          statusCode: 201,
          respondingService: 'checkout-api',
          dataSource: 'gateway',
          metadata: { gatewayId: 'gateway-b' },
        },
        // Unmeasured request: must never contribute to latency aggregates.
        {
          organizationId: a().organizationId,
          websiteId: state.siteA1,
          requestId: 'req-unmeasured',
          method: 'GET',
          path: '/health',
          requestAt: new Date(at.getTime() - 22_000),
          durationMs: null,
          statusCode: 200,
          dataSource: 'gateway',
          metadata: { gatewayId: 'gateway-a' },
        },
      ],
    });

    // Previous window: lower latency and fewer requests so changes are testable.
    await admin.activityLog.createMany({
      data: [100, 200, 300].map((durationMs, index) => ({
        organizationId: a().organizationId,
        websiteId: state.siteA1,
        requestId: `req-prev-${index}`,
        method: 'GET',
        path: `/orders/${index}`,
        requestAt: new Date(previousFrom.getTime() + (index + 1) * 60_000),
        durationMs,
        statusCode: 200,
        respondingService: 'orders-api',
        dataSource: 'gateway',
        metadata: { gatewayId: 'gateway-a' },
      })),
    });

    // Tenant B data must never appear in tenant A responses.
    await admin.activityLog.createMany({
      data: [5000, 6000, 7000].map((durationMs, index) => ({
        organizationId: b().organizationId,
        websiteId: state.siteB,
        requestId: `req-b-${index}`,
        method: 'GET',
        path: '/tenant-b',
        requestAt: new Date(at.getTime() - index * 1000),
        durationMs,
        statusCode: 500,
        dataSource: 'gateway',
        metadata: { gatewayId: 'gateway-b' },
      })),
    });
  });

  it('reports an honest empty state before telemetry exists', async () => {
    const emptyOrg = await bootstrapOwner('phase20-empty@example.test', 'Phase 20 Empty');
    const overview = await emptyOrg.agent
      .get(`${base(emptyOrg.organizationId)}/overview`)
      .expect(200);

    expect(overview.body.totals.requests).toBe(0);
    expect(overview.body.latency.totalRequest.avgMs).toBeNull();
    expect(overview.body.latency.totalRequest.p95Ms).toBeNull();
    expect(overview.body.errors.gatewayErrorRate).toBeNull();
    expect(overview.body.latency.gatewayProcessing.available).toBe(false);
    expect(overview.body.latency.upstreamResponse.available).toBe(false);
    expect(overview.body.totals.coverage).toBeNull();

    const timeline = await emptyOrg.agent
      .get(`${base(emptyOrg.organizationId)}/timeline?range=24h`)
      .expect(200);
    expect(timeline.body.points).toEqual([]);

    const slow = await emptyOrg.agent
      .get(`${base(emptyOrg.organizationId)}/slow-requests?range=24h`)
      .expect(200);
    expect(slow.body.items).toEqual([]);
    expect(slow.body.total).toBe(0);
  });

  it('computes requested, measured and percentile latency from stored durations', async () => {
    const response = await a()
      .agent.get(`${base()}/overview?${currentQuery(`&websiteId=${state.siteA1}`)}`)
      .expect(200);
    const body = response.body;

    // 10 measured requests plus one unmeasured request for the same website.
    expect(body.totals.requests).toBe(11);
    expect(body.totals.measuredDuration).toBe(10);
    expect(body.totals.unmeasuredDuration).toBe(1);
    expect(body.totals.coverage).toBeCloseTo(10 / 11, 5);
    expect(body.latency.totalRequest.avgMs).toBeCloseTo(550, 5);
    expect(body.latency.totalRequest.p50Ms).toBeCloseTo(550, 5);
    expect(body.latency.totalRequest.p95Ms).toBeCloseTo(955, 5);
    expect(body.latency.totalRequest.p99Ms).toBeCloseTo(991, 5);
    expect(body.errors.gatewayErrors).toBe(1);
    expect(body.errors.clientErrors).toBe(1);
    expect(body.errors.successResponses).toBe(9);
    expect(body.errors.gatewayErrorRate).toBeCloseTo(1 / 11, 5);
    expect(body.availability.gatewayProcessingDuration.available).toBe(false);
  });

  it('filters by website, gateway and explicit date range without mixing tenants', async () => {
    const gatewayA = await a()
      .agent.get(`${base()}/overview?${currentQuery('&gatewayId=gateway-a')}`)
      .expect(200);
    expect(gatewayA.body.totals.requests).toBe(11);
    expect(gatewayA.body.totals.measuredDuration).toBe(10);

    const gatewayB = await a()
      .agent.get(`${base()}/overview?${currentQuery('&gatewayId=gateway-b')}`)
      .expect(200);
    expect(gatewayB.body.totals.requests).toBe(2);
    expect(gatewayB.body.latency.totalRequest.avgMs).toBeCloseTo(100, 5);

    const siteA2 = await a()
      .agent.get(`${base()}/overview?${currentQuery(`&websiteId=${state.siteA2}`)}`)
      .expect(200);
    expect(siteA2.body.totals.requests).toBe(2);

    const beforeWindow = await a()
      .agent.get(
        `${base()}/overview?range=custom&from=${encodeURIComponent(
          iso(new Date(now.getTime() - 5 * 60 * 60 * 1000)),
        )}&to=${encodeURIComponent(iso(new Date(now.getTime() - 4 * 60 * 60 * 1000)))}`,
      )
      .expect(200);
    expect(beforeWindow.body.totals.requests).toBe(0);

    const other = await b()
      .agent.get(`${base(b().organizationId)}/overview?${currentQuery()}`)
      .expect(200);
    expect(other.body.totals.requests).toBe(3);
    expect(other.body.latency.totalRequest.avgMs).toBeCloseTo(6000, 5);
    expect(JSON.stringify(other.body)).not.toContain('gateway-a');
  });

  it('returns timeline buckets whose sums match the overview', async () => {
    const timeline = await a().agent.get(`${base()}/timeline?${currentQuery()}`).expect(200);
    expect(timeline.body.bucket).toBe('minute');
    const sum = timeline.body.points.reduce(
      (total: number, point: { requests: number }) => total + point.requests,
      0,
    );
    expect(sum).toBe(13);
    for (const point of timeline.body.points) {
      expect(point).toHaveProperty('avgMs');
      expect(point).toHaveProperty('p95Ms');
      expect(point).toHaveProperty('p99Ms');
      expect(point).toHaveProperty('gatewayErrorRate');
    }

    const longRange = await a().agent.get(`${base()}/timeline?range=30d`).expect(200);
    expect(longRange.body.bucket).toBe('day');
  });

  it('lists gateway performance with telemetry state and honest missing measurements', async () => {
    const response = await a().agent.get(`${base()}/gateways?${currentQuery()}`).expect(200);
    expect(response.body.items).toHaveLength(2);

    const gatewayA = response.body.items.find(
      (item: { gatewayId: string }) => item.gatewayId === 'gateway-a',
    );
    expect(gatewayA.metrics.requests).toBe(11);
    expect(gatewayA.metrics.measuredDuration).toBe(10);
    expect(gatewayA.metrics.p95Ms).toBeCloseTo(955, 5);
    // Website association is derived from observed activity even when no
    // verified gateway telemetry row exists.
    expect(gatewayA.websites.map((website: { id: string }) => website.id)).toEqual([state.siteA1]);
    expect(gatewayA.telemetry.available).toBe(false);
    expect(gatewayA.gatewayProcessing.available).toBe(false);
    expect(gatewayA.changes.p95Ms.available).toBe(false);

    const gatewayB = response.body.items.find(
      (item: { gatewayId: string }) => item.gatewayId === 'gateway-b',
    );
    expect(gatewayB.metrics.requests).toBe(2);

    // A gateway filter must not include other gateways from telemetry or logs.
    const filtered = await a()
      .agent.get(`${base()}/gateways?${currentQuery('&gatewayId=gateway-b')}`)
      .expect(200);
    expect(filtered.body.items.map((item: { gatewayId: string }) => item.gatewayId)).toEqual([
      'gateway-b',
    ]);
    expect(filtered.body.items[0].metrics.requests).toBe(2);
    expect(filtered.body.items[0].websites.map((website: { id: string }) => website.id)).toEqual([
      state.siteA2,
    ]);
  });

  it('lists every registered website, including websites with no traffic', async () => {
    const response = await a().agent.get(`${base()}/websites?${currentQuery()}`).expect(200);
    const ids = response.body.items.map((item: { websiteId: string }) => item.websiteId);
    expect(ids).toContain(state.siteA1);
    expect(ids).toContain(state.siteA2);

    const siteA1 = response.body.items.find(
      (item: { websiteId: string }) => item.websiteId === state.siteA1,
    );
    expect(siteA1.metrics.requests).toBe(11);
    expect(siteA1.statusDistribution).toEqual({
      success: 9,
      clientErrors: 1,
      serverErrors: 1,
      unknown: 0,
    });
    expect(siteA1.gatewayProcessing.available).toBe(false);
    expect(siteA1.upstreamResponse.available).toBe(false);

    const filtered = await a()
      .agent.get(`${base()}/websites?${currentQuery(`&websiteId=${state.siteA2}`)}`)
      .expect(200);
    expect(filtered.body.items).toHaveLength(1);
    expect(filtered.body.items[0].websiteId).toBe(state.siteA2);
  });

  it('returns slow measured requests without sensitive metadata or query strings', async () => {
    const response = await a()
      .agent.get(`${base()}/slow-requests?${currentQuery('&limit=3&minDurationMs=800')}`)
      .expect(200);
    expect(response.body.total).toBe(3);
    expect(response.body.items).toHaveLength(3);
    expect(response.body.items.map((item: { durationMs: number }) => item.durationMs)).toEqual([
      1000, 900, 800,
    ]);
    const top = response.body.items[0];
    expect(top.requestId).toBe('req-a1-9');
    expect(top.path).toBe('/orders/9');
    expect(top.statusCode).toBe(500);
    expect(top.gatewayId).toBe('gateway-a');
    expect(top.gatewayProcessingMs).toBeNull();
    expect(top).not.toHaveProperty('metadata');
    expect(JSON.stringify(response.body)).not.toContain('should-not-leak');
    expect(JSON.stringify(response.body)).not.toContain('token=');

    const belowThreshold = await a()
      .agent.get(`${base()}/slow-requests?${currentQuery('&minDurationMs=2000')}`)
      .expect(200);
    expect(belowThreshold.body.total).toBe(0);
  });

  it('does not treat total duration as gateway time in the breakdown', async () => {
    const response = await a().agent.get(`${base()}/breakdown?${currentQuery()}`).expect(200);
    expect(response.body.additive).toBe(false);
    const gateway = response.body.stages.find((stage: { key: string }) => stage.key === 'gateway');
    expect(gateway.available).toBe(false);
    expect(gateway.avgMs).toBeNull();
    const total = response.body.stages.find((stage: { key: string }) => stage.key === 'total');
    expect(total.available).toBe(true);
    const bucketTotal = response.body.durationBuckets.reduce(
      (sum: number, bucket: { count: number }) => sum + bucket.count,
      0,
    );
    expect(bucketTotal).toBe(12);
    expect(JSON.stringify(response.body)).not.toContain('overheadMs');
  });

  it('compares periods and publishes changes only with sufficient samples', async () => {
    const response = await a().agent.get(`${base()}/comparison?${comparisonQuery()}`).expect(200);

    expect(response.body.current.requests).toBe(13);
    expect(response.body.comparison.requests).toBe(3);
    expect(response.body.changes.p95Ms.available).toBe(false);
    expect(response.body.changes.p95Ms.reason).toMatch(/fewer than 5/i);
    expect(response.body.changes.volume.available).toBe(true);
    expect(response.body.changes.volume.percent).toBeCloseTo(((13 - 3) / 3) * 100, 5);

    // Same-period comparison with enough samples produces a real percentage.
    const samePeriod = await a()
      .agent.get(
        `${base()}/comparison?${currentQuery()}&compareFrom=${encodeURIComponent(
          iso(currentFrom),
        )}&compareTo=${encodeURIComponent(iso(currentTo))}`,
      )
      .expect(200);
    expect(samePeriod.body.changes.p95Ms.available).toBe(true);
    expect(samePeriod.body.changes.p95Ms.percent).toBeCloseTo(0, 5);

    // Comparison against a different website uses the comparison-side filter
    // over the current window, so the two sides describe different websites.
    const otherWebsite = await a()
      .agent.get(
        `${base()}/comparison?${currentQuery()}&compareFrom=${encodeURIComponent(
          iso(currentFrom),
        )}&compareTo=${encodeURIComponent(iso(currentTo))}&compareWebsiteId=${state.siteA2}`,
      )
      .expect(200);
    expect(otherWebsite.body.comparison.requests).toBe(2);
    expect(otherWebsite.body.comparisonWindow.websiteId).toBe(state.siteA2);
  });

  it('derives factual insights and refuses to blame the gateway', async () => {
    const response = await a().agent.get(`${base()}/insights?${comparisonQuery()}`).expect(200);
    const titles = response.body.insights.map((insight: { title: string }) => insight.title);
    expect(titles.join(' ')).toMatch(/request volume/i);
    expect(titles.join(' ')).toMatch(/gateway processing time is not measured/i);
    expect(titles.join(' ')).toMatch(/telemetry incomplete/i);
    expect(JSON.stringify(response.body)).not.toMatch(/gateway caused/i);

    // A zero movement must be described as unchanged, never as an increase.
    const samePeriod = await a()
      .agent.get(
        `${base()}/insights?${currentQuery()}&compareFrom=${encodeURIComponent(
          iso(currentFrom),
        )}&compareTo=${encodeURIComponent(iso(currentTo))}`,
      )
      .expect(200);
    const sameTitles = samePeriod.body.insights
      .map((insight: { title: string }) => insight.title)
      .join(' ');
    expect(sameTitles).toMatch(/unchanged/i);
    expect(sameTitles).not.toMatch(/increased 0\.0%/i);
  });

  it('validates custom ranges and rejects malformed filters', async () => {
    await a().agent.get(`${base()}/overview?range=custom`).expect(422);
    await a()
      .agent.get(
        `${base()}/overview?range=custom&from=${encodeURIComponent(
          iso(currentTo),
        )}&to=${encodeURIComponent(iso(currentFrom))}`,
      )
      .expect(422);
    await a().agent.get(`${base()}/overview?gatewayId=`).expect(422);
    await a()
      .agent.get(
        `${base()}/comparison?${currentQuery()}&compareFrom=${encodeURIComponent(iso(previousFrom))}`,
      )
      .expect(422);
  });
});
