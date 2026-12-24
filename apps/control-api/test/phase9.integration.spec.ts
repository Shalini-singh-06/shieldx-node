import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
import Redis from 'ioredis';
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
const REDIS_URL = process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6379/15';
const INGEST_TOKEN = 'phase9-local-only-ingest-token-0123456789';
const STREAM_KEY = 'shieldx:test:phase9:stream';
const RETRY_KEY = 'shieldx:test:phase9:retry';
const DEAD_LETTER_KEY = 'shieldx:test:phase9:dead-letter';

// Must be set before AppModule (and therefore ConfigModule) is imported.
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
  EVENT_INGEST_TOKEN: INGEST_TOKEN,
  EVENT_BUS_DRIVER: 'redis-streams',
  EVENT_STREAM_KEY: STREAM_KEY,
  EVENT_CONSUMER_GROUP: 'shieldx:test:phase9:group',
  EVENT_RETRY_KEY: RETRY_KEY,
  EVENT_DEAD_LETTER_KEY: DEAD_LETTER_KEY,
  EVENT_INGEST_RATE_LIMIT_PER_MINUTE: '100000',
  EVENT_INGEST_TENANT_RATE_LIMIT_PER_MINUTE: '100000',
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
let redis: Redis;

function server() {
  return app.getHttpServer();
}

async function resetDatabase(): Promise<void> {
  await resetTestData(admin);
}

async function clearBusKeys(): Promise<void> {
  await redis.del(STREAM_KEY, RETRY_KEY, DEAD_LETTER_KEY);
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

function batchFor(
  organizationId: string,
  websiteId: string,
  overrides: Partial<{
    batchId: string;
    gatewayId: string;
    eventId: string;
    action: 'allow' | 'block' | 'challenge' | 'log';
    metadata: Record<string, unknown>;
  }> = {},
) {
  const gatewayId = overrides.gatewayId ?? 'gateway-phase9';
  return {
    schemaVersion: 2,
    batchId: overrides.batchId ?? crypto.randomUUID(),
    gatewayId,
    sentAt: new Date().toISOString(),
    events: [
      {
        schemaVersion: 2,
        eventId: overrides.eventId ?? crypto.randomUUID(),
        organizationId,
        websiteId,
        occurredAt: '2026-12-21T09:00:00.000Z',
        requestId: 'req-phase9-1',
        sourceIp: '203.0.113.10',
        category: 'SQL Injection',
        ruleId: 'CRS-942100',
        severity: 'high',
        action: overrides.action ?? 'block',
        gatewayId,
        method: 'POST',
        path: '/login',
        statusCode: 403,
        metadata:
          overrides.metadata ?? {
            host: 'phase9.example.test',
            note: 'kept',
            password: 'hunter2',
            cookie: 'session=secret',
          },
      },
    ],
  };
}

function ingest(payload: object) {
  return request(server())
    .post('/api/internal/events/ingest')
    .set('authorization', `Bearer ${INGEST_TOKEN}`)
    .send(payload);
}

beforeAll(async () => {
  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 2 });
  await resetDatabase();
  await clearBusKeys();

  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = moduleRef.createNestApplication({ logger: false });
  configureApplication(app, app.get(ConfigService));
  await app.init();
}, 120_000);

afterAll(async () => {
  await clearBusKeys();
  await app?.close();
  await redis?.quit();
  if (admin) {
    await resetDatabase();
    await admin.$disconnect();
  }
});

jest.setTimeout(120_000);

describe('Phase 9 event collector', () => {
  const state: { a?: OwnerBootstrap; b?: OwnerBootstrap; websiteId?: string } = {};

  beforeAll(async () => {
    const ownerA = await bootstrapOwner('phase9-owner-a@example.test', 'Phase 9 Tenant A');
    const ownerB = await bootstrapOwner('phase9-owner-b@example.test', 'Phase 9 Tenant B');
    state.a = ownerA;
    state.b = ownerB;

    const website = await ownerA.agent
      .post(`/api/organizations/${ownerA.organizationId}/websites`)
      .set('x-csrf-token', ownerA.csrf)
      .send({ name: 'Phase 9 Site', domain: 'phase9.example.test' })
      .expect(201);
    state.websiteId = website.body.id as string;
  });

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  it('rejects ingest without a valid bearer token', async () => {
    const payload = batchFor(a().organizationId, state.websiteId!);

    await request(server()).post('/api/internal/events/ingest').send(payload).expect(401);
    await request(server())
      .post('/api/internal/events/ingest')
      .set('authorization', 'Bearer not-the-token')
      .send(payload)
      .expect(401);
  });

  it('accepts a valid batch, sanitizes metadata and publishes to the bus', async () => {
    const payload = batchFor(a().organizationId, state.websiteId!);
    const response = await ingest(payload).expect(202);
    expect(response.body).toMatchObject({
      batchId: payload.batchId,
      accepted: 1,
      duplicates: 0,
    });

    const entries = await redis.xrange(STREAM_KEY, '-', '+');
    const accepted = entries
      .map(([, fields]) => JSON.parse(fields[1]!) as {
        eventId: string;
        organizationId: string;
        websiteId: string;
        gatewayId: string;
        action: string;
        metadata: Record<string, unknown>;
      })
      .find((event) => event.eventId === payload.events[0]!.eventId);
    expect(accepted).toBeDefined();
    expect(accepted).toMatchObject({
      organizationId: a().organizationId,
      websiteId: state.websiteId,
      gatewayId: 'gateway-phase9',
      action: 'block',
    });
    // Sensitive metadata is stripped before the event reaches the bus.
    expect(accepted!.metadata).toEqual({ host: 'phase9.example.test', note: 'kept' });
  });

  it('treats a repeated batch id as a duplicate instead of republishing', async () => {
    const payload = batchFor(a().organizationId, state.websiteId!);
    await ingest(payload).expect(202);
    const before = await redis.xlen(STREAM_KEY);

    const duplicate = await ingest(payload).expect(202);
    expect(duplicate.body).toMatchObject({
      batchId: payload.batchId,
      accepted: 0,
      duplicates: 1,
    });
    expect(await redis.xlen(STREAM_KEY)).toBe(before);
  });

  it('rejects events whose gatewayId does not match the batch', async () => {
    const payload = batchFor(a().organizationId, state.websiteId!);
    payload.events[0]!.gatewayId = 'other-gateway';

    const response = await ingest(payload).expect(422);
    expect(response.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('rejects unknown organizations and foreign websites', async () => {
    const unknownOrg = batchFor(crypto.randomUUID(), state.websiteId!);
    const unknownResponse = await ingest(unknownOrg).expect(422);
    expect(unknownResponse.body.error.code).toBe('VALIDATION_ERROR');

    const foreignWebsite = batchFor(b().organizationId, state.websiteId!);
    const foreignResponse = await ingest(foreignWebsite).expect(422);
    expect(foreignResponse.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('rejects contract-invalid events with the standard validation envelope', async () => {
    const payload = batchFor(a().organizationId, state.websiteId!);
    (payload.events[0]! as { action: string }).action = 'blocked';

    const response = await ingest(payload).expect(422);
    expect(response.body.error.code).toBe('VALIDATION_ERROR');
    expect(response.body.error.details[0].path).toContain('events');
  });

  it('keeps stored events tenant-scoped for the dashboard read path', async () => {
    // The collector only publishes to the bus. Insert one processed event for the
    // read-path assertion so this test does not depend on a running processor.
    const event = batchFor(a().organizationId, state.websiteId!).events[0]!;
    await admin.securityEvent.create({
      data: {
        eventId: event.eventId,
        organizationId: a().organizationId,
        websiteId: state.websiteId!,
        occurredAt: new Date(event.occurredAt),
        requestId: event.requestId,
        gatewayId: event.gatewayId,
        schemaVersion: 2,
        sourceIp: event.sourceIp,
        method: event.method,
        path: event.path,
        statusCode: event.statusCode,
        ruleId: event.ruleId,
        category: event.category,
        userAgent: '',
        action: 'BLOCK',
        severity: 'HIGH',
        simulated: false,
        metadata: {},
      },
    });

    const own = await a()
      .agent.get(`/api/organizations/${a().organizationId}/events`)
      .query({ requestId: event.requestId })
      .expect(200);
    expect(own.body.total).toBe(1);
    expect(own.body.items[0]).toMatchObject({
      eventId: event.eventId,
      organizationId: a().organizationId,
      websiteId: state.websiteId,
      gatewayId: 'gateway-phase9',
      action: 'BLOCK',
      severity: 'HIGH',
      category: 'SQL Injection',
    });

    const other = await b()
      .agent.get(`/api/organizations/${b().organizationId}/events`)
      .query({ requestId: event.requestId })
      .expect(200);
    expect(other.body.total).toBe(0);

    const crossTenant = await b()
      .agent.get(`/api/organizations/${a().organizationId}/events`);
    expect([403, 404]).toContain(crossTenant.status);
    expect(crossTenant.body.error.code).toBeTruthy();
  });
});
