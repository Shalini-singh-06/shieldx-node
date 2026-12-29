import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
import Redis from 'ioredis';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { generateTotpCode } from '../src/common/crypto/totp';
import { GatewayTelemetryService } from '../src/gateway-health/gateway-telemetry.service';
import { resetTestData } from './support/test-database';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';
const REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6379/15';
const INGEST_TOKEN = 'phase3-local-only-ingest-token-0123456789';
const STREAM_KEY = 'shieldx:test:phase3:stream';
const RETRY_KEY = 'shieldx:test:phase3:retry';
const DEAD_LETTER_KEY = 'shieldx:test:phase3:dead-letter';

Object.assign(process.env, {
  APP_ENV: 'test',
  LOG_LEVEL: 'fatal',
  SERVICE_VERSION: '0.1.0-test',
  DATABASE_URL: APP_DATABASE_URL,
  REDIS_URL,
  CORS_ORIGINS: 'http://localhost:5173',
  AUTH_EXPOSE_DEV_TOKENS: 'true',
  AUTH_LOGIN_MAX_IP_FAILURES: '1000',
  AUTH_SESSION_TTL_MINUTES: '60',
  AUTH_SESSION_IDLE_MINUTES: '60',
  GATEWAY_INTERNAL_URL: 'http://127.0.0.1:8080',
  WAF_TEST_TIMEOUT_MS: '1000',
  AI_ANALYSIS_ENABLED: 'false',
  SECURITY_HEALTH_REFRESH_ENABLED: 'false',
  INCIDENT_SLA_SWEEP_ENABLED: 'false',
  GATEWAY_ALERT_SWEEP_ENABLED: 'false',
  EVENT_INGEST_TOKEN: INGEST_TOKEN,
  EVENT_BUS_DRIVER: 'redis-streams',
  EVENT_STREAM_KEY: STREAM_KEY,
  EVENT_CONSUMER_GROUP: 'shieldx:test:phase3:group',
  EVENT_RETRY_KEY: RETRY_KEY,
  EVENT_DEAD_LETTER_KEY: DEAD_LETTER_KEY,
  EVENT_INGEST_RATE_LIMIT_PER_MINUTE: '100000',
  EVENT_INGEST_TENANT_RATE_LIMIT_PER_MINUTE: '100000',
  GATEWAY_HEALTHY_WITHIN_SECONDS: '300',
  GATEWAY_DELAYED_WITHIN_SECONDS: '3600',
  GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS: '86400',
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
let redis: Redis;
let telemetry: GatewayTelemetryService;

function server() {
  return app.getHttpServer();
}

async function clearBusKeys(): Promise<void> {
  await redis.del(STREAM_KEY, RETRY_KEY, DEAD_LETTER_KEY);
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

async function bootstrapOwner(email: string, organizationName: string): Promise<OwnerBootstrap> {
  await registerVerifiedUser(email, organizationName);
  const agent = request.agent(server());
  const login = await agent.post('/api/auth/login').send({ email, password: PASSWORD }).expect(200);
  const csrf = login.body.csrfToken as string;
  const created = await agent
    .post('/api/organizations')
    .set('x-csrf-token', csrf)
    .send({ name: organizationName })
    .expect(201);
  const organizationId = created.body.organization.id as string;
  const setup = await agent.post('/api/auth/mfa/setup').set('x-csrf-token', csrf).expect(200);
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', csrf)
    .send({ code: generateTotpCode(setup.body.secret) })
    .expect(200);
  const switched = await agent
    .post(`/api/organizations/${organizationId}/switch`)
    .set('x-csrf-token', enabled.body.csrfToken)
    .expect(200);
  const me = await agent.get('/api/auth/me').expect(200);
  return {
    agent,
    csrf: switched.body.csrfToken as string,
    organizationId,
    userId: me.body.user.id as string,
    email,
  };
}

function gatewaysUrl(owner: OwnerBootstrap, suffix = '') {
  return `/api/organizations/${owner.organizationId}/gateways${suffix}`;
}

function heartbeat(payload: object) {
  return request(server())
    .post('/api/internal/gateways/heartbeat')
    .set('authorization', `Bearer ${INGEST_TOKEN}`)
    .send(payload);
}

function ingest(payload: object) {
  return request(server())
    .post('/api/internal/events/ingest')
    .set('authorization', `Bearer ${INGEST_TOKEN}`)
    .send(payload);
}

function batchFor(input: {
  organizationId: string;
  websiteId: string;
  gatewayId: string;
  eventId?: string;
  batchId?: string;
  occurredAt?: string;
}) {
  return {
    schemaVersion: 2,
    batchId: input.batchId ?? crypto.randomUUID(),
    gatewayId: input.gatewayId,
    sentAt: new Date().toISOString(),
    events: [
      {
        schemaVersion: 2,
        eventId: input.eventId ?? crypto.randomUUID(),
        organizationId: input.organizationId,
        websiteId: input.websiteId,
        occurredAt: input.occurredAt ?? new Date().toISOString(),
        requestId: `req-${crypto.randomUUID().slice(0, 8)}`,
        sourceIp: '203.0.113.24',
        category: 'SQL Injection',
        ruleId: 'rule-phase3',
        severity: 'high',
        action: 'block',
        gatewayId: input.gatewayId,
        method: 'GET',
        path: '/login',
        statusCode: 403,
      },
    ],
  };
}

beforeAll(async () => {
  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 2 });
  await resetTestData(admin);
  await clearBusKeys();

  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = moduleRef.createNestApplication({ logger: false });
  configureApplication(app, app.get(ConfigService));
  await app.init();
  telemetry = app.get(GatewayTelemetryService);
}, 120_000);

afterAll(async () => {
  await clearBusKeys();
  await app?.close();
  await redis?.quit();
  if (admin) {
    await resetTestData(admin);
    await admin.$disconnect();
  }
});

jest.setTimeout(120_000);

describe('Phase 3 gateway health and telemetry', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    websiteA?: string;
    websiteB?: string;
  } = {};

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase3-gw-owner-a@example.test', 'Phase 3 Gateway Org A');
    state.b = await bootstrapOwner('phase3-gw-owner-b@example.test', 'Phase 3 Gateway Org B');
    const websiteA = await state.a.agent
      .post(`/api/organizations/${state.a.organizationId}/websites`)
      .set('x-csrf-token', state.a.csrf)
      .send({ name: 'Phase 3 Storefront', domain: 'phase3-storefront.example.test' })
      .expect(201);
    state.websiteA = websiteA.body.id as string;
    const websiteB = await state.b.agent
      .post(`/api/organizations/${state.b.organizationId}/websites`)
      .set('x-csrf-token', state.b.csrf)
      .send({ name: 'Phase 3 Partner', domain: 'phase3-partner.example.test' })
      .expect(201);
    state.websiteB = websiteB.body.id as string;
  });

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  it('rejects heartbeat without the ingest bearer token', async () => {
    await request(server())
      .post('/api/internal/gateways/heartbeat')
      .send({ organizationId: a().organizationId, gatewayId: 'gw-auth' })
      .expect(401);
    await request(server())
      .post('/api/internal/gateways/heartbeat')
      .set('authorization', 'Bearer wrong-token')
      .send({ organizationId: a().organizationId, gatewayId: 'gw-auth' })
      .expect(401);
  });

  it('accepts a heartbeat and reports the gateway as healthy', async () => {
    const response = await heartbeat({
      organizationId: a().organizationId,
      gatewayId: 'gw-heartbeat-a',
      gatewayVersion: '1.4.0',
    }).expect(202);
    expect(response.body.accepted).toBe(true);
    expect(typeof response.body.receivedAt).toBe('string');

    const list = await a().agent.get(gatewaysUrl(a())).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-heartbeat-a',
    );
    expect(item).toMatchObject({
      status: 'HEALTHY',
      heartbeatSupported: true,
      totalEventsReceived: 0,
    });
    expect(item.lastHeartbeatAt).toBeTruthy();
    expect(item.websites).toEqual([]);
    expect(item.alerts).toEqual([]);
    expect(list.body.summary.HEALTHY).toBeGreaterThanOrEqual(1);
  });

  it('shows telemetry unavailable before any event is received', async () => {
    const response = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.websiteA}/telemetry`,
      )
      .expect(200);

    expect(response.body.status).toBe('UNKNOWN');
    expect(response.body.verified).toBe(false);
    expect(response.body.totalEventsReceived).toBe(0);
    expect(response.body.message).toContain('No verified gateway telemetry');
  });

  it('records an accepted batch as an ingest signal and associates the website', async () => {
    const batch = batchFor({
      organizationId: a().organizationId,
      websiteId: state.websiteA!,
      gatewayId: 'gw-heartbeat-a',
    });
    const response = await ingest(batch).expect(202);
    expect(response.body).toMatchObject({ accepted: 1, duplicates: 0 });

    const list = await a().agent.get(gatewaysUrl(a())).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-heartbeat-a',
    );
    expect(item.status).toBe('HEALTHY');
    expect(item.totalEventsReceived).toBe(1);
    expect(item.lastIngestAt).toBeTruthy();
    expect(item.lastEventAt).toBeTruthy();
    expect(item.lastBatchId).toBe(batch.batchId);
    expect(item.lastBatchAccepted).toBe(1);
    expect(item.websites).toHaveLength(1);
    expect(item.websites[0]).toMatchObject({
      id: state.websiteA,
      name: 'Phase 3 Storefront',
    });

    const websiteTelemetry = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.websiteA}/telemetry`,
      )
      .expect(200);
    expect(websiteTelemetry.body).toMatchObject({
      status: 'HEALTHY',
      verified: true,
      gatewayId: 'gw-heartbeat-a',
      totalEventsReceived: 1,
      lastBatchId: batch.batchId,
    });
    expect(websiteTelemetry.body.gateways).toHaveLength(1);
  });

  it('does not count a duplicate batch twice', async () => {
    const batch = batchFor({
      organizationId: a().organizationId,
      websiteId: state.websiteA!,
      gatewayId: 'gw-heartbeat-a',
    });
    await ingest(batch).expect(202);
    const duplicate = await ingest(batch).expect(202);
    expect(duplicate.body).toMatchObject({ accepted: 0, duplicates: 1 });

    const list = await a().agent.get(gatewaysUrl(a())).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-heartbeat-a',
    );
    expect(item.totalEventsReceived).toBe(2);
  });

  it('records a rejected batch and surfaces an ingestion failure alert', async () => {
    // The website belongs to tenant B, so tenant A's batch is rejected.
    const batch = batchFor({
      organizationId: a().organizationId,
      websiteId: state.websiteB!,
      gatewayId: 'gw-heartbeat-a',
    });
    await ingest(batch).expect(422);

    const list = await a().agent.get(gatewaysUrl(a())).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-heartbeat-a',
    );
    expect(item.failedIngestAttempts).toBe(1);
    expect(item.lastFailureAt).toBeTruthy();
    expect(item.lastFailureReason).toContain('VALIDATION_ERROR');
    expect(item.alerts.map((alert: { kind: string }) => alert.kind)).toContain(
      'INGESTION_FAILURES',
    );
  });

  it('keeps tenant B isolated from tenant A gateways', async () => {
    const list = await b().agent.get(gatewaysUrl(b())).expect(200);
    expect(list.body.items).toEqual([]);
    expect(list.body.total).toBe(0);

    const detail = await b()
      .agent.get(gatewaysUrl(b(), '/gw-heartbeat-a'))
      .expect(404);
    expect(detail.body.error.code).toBe('NOT_FOUND');
  });

  it('reports OFFLINE from a stale verified signal', async () => {
    await heartbeat({
      organizationId: a().organizationId,
      gatewayId: 'gw-offline-a',
    }).expect(202);
    const stale = new Date(Date.now() - 3 * 3_600_000);
    await admin.gateway.update({
      where: {
        organizationId_gatewayId: {
          organizationId: a().organizationId,
          gatewayId: 'gw-offline-a',
        },
      },
      data: { lastHeartbeatAt: stale },
    });

    const list = await a().agent.get(gatewaysUrl(a(), '?status=OFFLINE')).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-offline-a',
    );
    expect(item.status).toBe('OFFLINE');
    expect(item.alerts).toEqual([
      expect.objectContaining({ kind: 'GATEWAY_OFFLINE', severity: 'critical' }),
    ]);
  });

  it('reports DELAYED between the healthy and delayed windows', async () => {
    await heartbeat({
      organizationId: a().organizationId,
      gatewayId: 'gw-delayed-a',
    }).expect(202);
    await admin.gateway.update({
      where: {
        organizationId_gatewayId: {
          organizationId: a().organizationId,
          gatewayId: 'gw-delayed-a',
        },
      },
      data: { lastHeartbeatAt: new Date(Date.now() - 20 * 60_000) },
    });

    const list = await a().agent.get(gatewaysUrl(a(), '?status=DELAYED')).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-delayed-a',
    );
    expect(item.status).toBe('DELAYED');
    expect(item.alerts.map((alert: { kind: string }) => alert.kind)).toContain(
      'DELAYED_PROCESSING',
    );
  });

  it('reports UNKNOWN for a gateway known only from historical events', async () => {
    await admin.gateway.create({
      data: {
        organizationId: a().organizationId,
        gatewayId: 'gw-historical-a',
        firstSeenAt: new Date(Date.now() - 5 * 24 * 3_600_000),
        lastEventAt: new Date(Date.now() - 2 * 24 * 3_600_000),
        totalEventsReceived: 12,
      },
    });

    const list = await a().agent.get(gatewaysUrl(a())).expect(200);
    const item = list.body.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-historical-a',
    );
    expect(item.status).toBe('UNKNOWN');
    expect(item.lastSignalAt).toBeNull();
    expect(item.alerts).toEqual([]);
    expect(item.totalEventsReceived).toBe(12);
  });

  it('filters by status and search without changing the summary', async () => {
    const filtered = await a()
      .agent.get(gatewaysUrl(a()))
      .query({ status: 'UNKNOWN', search: 'historical' })
      .expect(200);
    expect(filtered.body.items).toHaveLength(1);
    expect(filtered.body.items[0].gatewayId).toBe('gw-historical-a');
    expect(filtered.body.summary.UNKNOWN).toBeGreaterThanOrEqual(1);

    const none = await a()
      .agent.get(gatewaysUrl(a()))
      .query({ status: 'HEALTHY', search: 'historical' })
      .expect(200);
    expect(none.body.items).toEqual([]);
  });

  it('emits deduplicated notifications for offline gateways only', async () => {
    const first = await telemetry.sweepAlerts(a().organizationId, 3_600);
    expect(first.created).toBeGreaterThanOrEqual(1);

    const notifications = await admin.notification.findMany({
      where: { organizationId: a().organizationId, type: 'gateway_health' },
    });
    expect(
      notifications.some((notification) => notification.title.includes('gw-offline-a')),
    ).toBe(true);
    expect(
      notifications.some((notification) => notification.title.includes('gw-historical-a')),
    ).toBe(false);

    const second = await telemetry.sweepAlerts(a().organizationId, 3_600);
    expect(second.created).toBe(0);
  });

  it('downgrades protection when the reporting gateway is offline', async () => {
    const website = await admin.website.update({
      where: { id: state.websiteA! },
      data: {
        status: 'PROTECTED',
        onboardingState: 'protected',
        proxyStatus: 'routing',
        trafficVerifiedAt: new Date(),
      },
    });
    expect(website.id).toBe(state.websiteA);

    // The website's only gateway is healthy at this point, so protection stays.
    const healthy = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.websiteA}/security-status`,
      )
      .expect(200);
    expect(healthy.body.protection.key).toBe('protected');
    expect(healthy.body.telemetry.status).toBe('HEALTHY');

    await admin.gateway.update({
      where: {
        organizationId_gatewayId: {
          organizationId: a().organizationId,
          gatewayId: 'gw-heartbeat-a',
        },
      },
      data: { lastHeartbeatAt: new Date(Date.now() - 5 * 3_600_000), lastIngestAt: null },
    });

    const offline = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.websiteA}/security-status`,
      )
      .expect(200);
    expect(offline.body.telemetry.status).toBe('OFFLINE');
    expect(offline.body.protection.key).toBe('configuration_pending');
  });
});
