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

const PASSWORD = 'ShieldX-Test-Password-19!';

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

function specDocument(version: string, paths: Record<string, unknown>) {
  return {
    openapi: '3.0.0',
    info: { title: 'Phase 19 Customer API', version },
    security: [{ bearerAuth: [] }],
    paths,
  };
}

const basePaths = {
  '/api/v1/customers': {
    get: {
      summary: 'List customers',
      operationId: 'listCustomers',
      tags: ['customers'],
      responses: { '200': { description: 'ok' } },
    },
    post: {
      summary: 'Create customer',
      operationId: 'createCustomer',
      tags: ['customers'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['name'],
              properties: { name: { type: 'string' } },
            },
          },
        },
      },
      responses: { '201': { description: 'created' } },
    },
  },
  '/api/v1/customers/{id}': {
    get: {
      summary: 'Read customer',
      operationId: 'getCustomer',
      tags: ['customers'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: { '200': { description: 'ok' } },
    },
  },
};

const changedPaths = {
  '/api/v1/customers': {
    get: {
      summary: 'List customers',
      operationId: 'listCustomers',
      tags: ['customers'],
      parameters: [
        { name: 'page', in: 'query', schema: { type: 'integer' } },
        { name: 'limit', in: 'query', schema: { type: 'integer' } },
      ],
      responses: { '200': { description: 'ok' } },
    },
    // POST removed from the second specification version.
  },
  '/api/v1/customers/{id}': {
    get: {
      summary: 'Read customer',
      operationId: 'getCustomer',
      tags: ['customers'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: { '200': { description: 'ok' } },
    },
  },
  '/api/v1/orders': {
    post: {
      summary: 'Create order',
      operationId: 'createOrder',
      tags: ['orders'],
      deprecated: true,
      responses: { '201': { description: 'created' } },
    },
  },
};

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

describe('Phase 19 API attack surface', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    websiteId?: string;
    endpoints?: Array<{ id: string; method: string; path: string; version: string }>;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }
  function base(org = a().organizationId) {
    return `/api/organizations/${org}/api-security/attack-surface`;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase19-owner-a@example.test', 'Phase 19 Tenant A');
    state.b = await bootstrapOwner('phase19-owner-b@example.test', 'Phase 19 Tenant B');
    const website = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Phase 19 Site', domain: 'phase19.example.test' })
      .expect(201);
    state.websiteId = website.body.id as string;
  });

  it('starts with an honest empty inventory for a new organization', async () => {
    const overview = await a().agent.get(`${base()}/overview`).expect(200);
    expect(overview.body.endpoints.total).toBe(0);
    expect(overview.body.telemetry.available).toBe(false);
    expect(overview.body.telemetry.note).toMatch(/coverage/i);

    const list = await a().agent.get(`${base()}/endpoints`).expect(200);
    expect(list.body.items).toEqual([]);
    expect(list.body.total).toBe(0);

    const sync = await a()
      .agent.post(`${base()}/sync-telemetry`)
      .set('x-csrf-token', a().csrf)
      .send({ days: 30 })
      .expect(200);
    expect(sync.body.scannedRequests).toBe(0);
    expect(sync.body.discovered).toBe(0);

    const afterSync = await a().agent.get(`${base()}/overview`).expect(200);
    expect(afterSync.body.endpoints.total).toBe(0);
  });

  it('rejects an empty or invalid specification without inventing endpoints', async () => {
    await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 19 Empty API',
        version: '1.0.0',
        document: { openapi: '3.0.0', info: { title: 'Empty' }, paths: {} },
      })
      .expect(422);

    const list = await a().agent.get(`${base()}/endpoints`).expect(200);
    expect(list.body.total).toBe(0);
  });

  it('imports an OpenAPI document with multiple methods, versions and path parameters', async () => {
    const imported = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 19 Customer API',
        version: '1.0.0',
        websiteId: state.websiteId,
        document: specDocument('1.0.0', basePaths),
      })
      .expect(201);
    expect(imported.body.added).toBe(3);
    expect(imported.body.changed).toBe(0);

    const list = await a()
      .agent.get(`${base()}/endpoints?websiteId=${state.websiteId}`)
      .expect(200);
    expect(list.body.total).toBe(3);
    state.endpoints = list.body.items;

    const getCustomers = list.body.items.find(
      (entry: { method: string; path: string }) =>
        entry.method === 'GET' && entry.path === '/api/v1/customers',
    );
    expect(getCustomers).toBeTruthy();
    expect(getCustomers.version).toBe('v1');
    expect(getCustomers.documented).toBe(true);
    expect(getCustomers.observed).toBe(false);
    expect(getCustomers.evidenceState).toBe('DOCUMENTED_ONLY');
    expect(getCustomers.discoverySource).toBe('OPENAPI_IMPORT');
    expect(getCustomers.confidence).toBe(95);
    expect(getCustomers.status).toBe('ACTIVE');

    const readCustomer = list.body.items.find(
      (entry: { path: string }) => entry.path === '/api/v1/customers/{id}',
    );
    expect(readCustomer.pathParameters).toEqual(['id']);
    expect(readCustomer.authScheme).toBe('bearerAuth');
    expect(readCustomer.requestContentTypes).toEqual([]);

    const createCustomer = list.body.items.find(
      (entry: { method: string }) => entry.method === 'POST',
    );
    expect(createCustomer.requestContentTypes).toEqual(['application/json']);
    expect(createCustomer.schemaStatus).toBe('VALID');

    const overview = await a().agent.get(`${base()}/overview`).expect(200);
    expect(overview.body.endpoints.documented).toBe(3);
    expect(overview.body.methods).toEqual(
      expect.arrayContaining([
        { method: 'GET', count: 2 },
        { method: 'POST', count: 1 },
      ]),
    );
    expect(overview.body.sources).toEqual([{ source: 'OPENAPI_IMPORT', count: 3 }]);
  });

  it('handles duplicate imports without duplicating endpoint records', async () => {
    const before = await a().agent.get(`${base()}/endpoints`).expect(200);
    const imported = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 19 Customer API copy',
        version: '1.0.0',
        websiteId: state.websiteId,
        document: specDocument('1.0.0', basePaths),
      })
      .expect(201);
    expect(imported.body.added).toBe(0);
    expect(imported.body.changed).toBe(0);

    const after = await a().agent.get(`${base()}/endpoints`).expect(200);
    expect(after.body.total).toBe(before.body.total);
  });

  it('detects confirmed schema changes and records an unverified specification removal', async () => {
    const imported = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 19 Customer API',
        version: '2.0.0',
        websiteId: state.websiteId,
        document: specDocument('2.0.0', changedPaths),
      })
      .expect(201);
    expect(imported.body.added).toBe(1);
    expect(imported.body.changed).toBe(1);
    expect(imported.body.removed).toBe(1);

    const list = await a()
      .agent.get(`${base()}/endpoints?websiteId=${state.websiteId}`)
      .expect(200);
    const getCustomers = list.body.items.find(
      (entry: { method: string; path: string }) =>
        entry.method === 'GET' && entry.path === '/api/v1/customers',
    );
    expect(getCustomers).toBeTruthy();

    const detail = await a()
      .agent.get(`${base()}/endpoints/${getCustomers.id}`)
      .expect(200);
    const parameterChange = detail.body.changes.find(
      (change: { changeType: string }) => change.changeType === 'PARAMETER_ADDED',
    );
    expect(parameterChange).toBeTruthy();
    expect(parameterChange.confidence).toBe('CONFIRMED_SCHEMA_CHANGE');
    expect(parameterChange.current.queryParameters).toEqual(['limit', 'page']);

    const removedPost = list.body.items.find(
      (entry: { method: string; path: string }) => entry.method === 'POST' && entry.path === '/api/v1/customers',
    );
    expect(removedPost.documented).toBe(false);
    const removedDetail = await a()
      .agent.get(`${base()}/endpoints/${removedPost.id}`)
      .expect(200);
    const removal = removedDetail.body.changes.find(
      (change: { changeType: string }) => change.changeType === 'ENDPOINT_REMOVED',
    );
    expect(removal).toBeTruthy();
    expect(removal.confidence).toBe('UNVERIFIED_REMOVAL');
    expect(removal.message).toMatch(/not verified/i);

    const orders = list.body.items.find(
      (entry: { path: string }) => entry.path === '/api/v1/orders',
    );
    expect(orders.status).toBe('DEPRECATED');
  });

  it('registers a manual endpoint and handles a duplicate honestly', async () => {
    const created = await a()
      .agent.post(`${base()}/endpoints`)
      .set('x-csrf-token', a().csrf)
      .send({
        websiteId: state.websiteId,
        method: 'put',
        path: '/api/v1/manual/{id}',
        version: 'v1',
        name: 'Manual update',
        authRequired: true,
        authScheme: 'bearerAuth',
      })
      .expect(201);
    expect(created.body.created).toBe(true);
    expect(created.body.endpoint.method).toBe('PUT');
    expect(created.body.endpoint.discoverySource).toBe('MANUAL_ENTRY');
    expect(created.body.endpoint.observed).toBe(false);
    expect(created.body.endpoint.documented).toBe(true);

    const duplicate = await a()
      .agent.post(`${base()}/endpoints`)
      .set('x-csrf-token', a().csrf)
      .send({ method: 'PUT', path: '/api/v1/manual/{id}', version: 'v1' })
      .expect(201);
    expect(duplicate.body.created).toBe(false);
    expect(duplicate.body.endpoint.id).toBe(created.body.endpoint.id);

    const all = await a().agent.get(`${base()}/endpoints?source=MANUAL_ENTRY`).expect(200);
    expect(all.body.total).toBe(1);
  });

  it('derives endpoint shapes from stored telemetry without storing query values', async () => {
    const now = new Date();
    await admin.activityLog.createMany({
      data: [
        {
          organizationId: a().organizationId,
          websiteId: state.websiteId,
          method: 'GET',
          path: '/api/v1/orders/42?token=super-secret',
          requestAt: now,
          statusCode: 200,
          dataSource: 'gateway',
        },
        {
          organizationId: a().organizationId,
          websiteId: state.websiteId,
          method: 'GET',
          path: '/api/v1/orders/99',
          requestAt: new Date(now.getTime() - 60_000),
          statusCode: 200,
          dataSource: 'gateway',
        },
        {
          organizationId: a().organizationId,
          websiteId: state.websiteId,
          method: 'PATCH',
          path: '/app.js',
          requestAt: now,
          statusCode: 200,
          dataSource: 'gateway',
        },
      ],
    });

    const sync = await a()
      .agent.post(`${base()}/sync-telemetry`)
      .set('x-csrf-token', a().csrf)
      .send({ websiteId: state.websiteId, days: 30 })
      .expect(200);
    expect(sync.body.scannedRequests).toBe(3);
    expect(sync.body.discovered).toBe(1);

    const observed = await a()
      .agent.get(`${base()}/endpoints?source=GATEWAY_TELEMETRY`)
      .expect(200);
    expect(observed.body.total).toBe(1);
    const endpoint = observed.body.items[0];
    expect(endpoint.method).toBe('GET');
    expect(endpoint.path).toBe('/api/v1/orders/{id}');
    expect(endpoint.path).not.toContain('token');
    expect(endpoint.observed).toBe(true);
    expect(endpoint.documented).toBe(false);
    expect(endpoint.evidenceState).toBe('OBSERVED_ONLY');
    expect(endpoint.requestCount).toBe(2);

    const detail = await a()
      .agent.get(`${base()}/endpoints/${endpoint.id}`)
      .expect(200);
    expect(detail.body.telemetry.hasTelemetrySource).toBe(true);
    expect(JSON.stringify(detail.body)).not.toContain('super-secret');
  });

  it('updates status and records the change in history', async () => {
    const list = await a()
      .agent.get(`${base()}/endpoints?source=GATEWAY_TELEMETRY`)
      .expect(200);
    const endpointId = list.body.items[0].id as string;

    await a()
      .agent.patch(`${base()}/endpoints/${endpointId}`)
      .set('x-csrf-token', a().csrf)
      .send({ status: 'INACTIVE' })
      .expect(200);

    const detail = await a().agent.get(`${base()}/endpoints/${endpointId}`).expect(200);
    expect(detail.body.endpoint.status).toBe('INACTIVE');
    const statusChange = detail.body.changes.find(
      (change: { changeType: string }) => change.changeType === 'STATUS_CHANGED',
    );
    expect(statusChange).toBeTruthy();
    expect(statusChange.confidence).toBe('MANUAL_OVERRIDE');
  });

  it('supports search and filters over the inventory', async () => {
    const search = await a().agent.get(`${base()}/endpoints?search=customers`).expect(200);
    expect(search.body.total).toBeGreaterThanOrEqual(2);

    const method = await a().agent.get(`${base()}/endpoints?method=PUT`).expect(200);
    expect(method.body.items.every((entry: { method: string }) => entry.method === 'PUT')).toBe(true);

    const status = await a().agent.get(`${base()}/endpoints?status=DEPRECATED`).expect(200);
    expect(status.body.total).toBe(1);
    expect(status.body.items[0].path).toBe('/api/v1/orders');

    const changed = await a().agent.get(`${base()}/endpoints?changed=true`).expect(200);
    expect(changed.body.total).toBeGreaterThan(0);

    const version = await a().agent.get(`${base()}/endpoints?version=v1`).expect(200);
    expect(version.body.total).toBeGreaterThan(0);

    const documented = await a().agent.get(`${base()}/endpoints?documented=true`).expect(200);
    expect(
      documented.body.items.every((entry: { documented: boolean }) => entry.documented),
    ).toBe(true);

    const none = await a().agent.get(`${base()}/endpoints?search=does-not-exist`).expect(200);
    expect(none.body.total).toBe(0);
    expect(none.body.items).toEqual([]);
  });

  it('isolates attack-surface data between organizations', async () => {
    const otherOverview = await b().agent.get(`${base(b().organizationId)}/overview`).expect(200);
    expect(otherOverview.body.endpoints.total).toBe(0);

    const otherList = await b().agent.get(`${base(b().organizationId)}/endpoints`).expect(200);
    expect(otherList.body.total).toBe(0);

    const endpointId = state.endpoints?.[0]?.id;
    expect(endpointId).toBeTruthy();
    await b()
      .agent.get(`${base(b().organizationId)}/endpoints/${endpointId}`)
      .expect(404);

    // Tenant B cannot use its own URL to mutate tenant A's endpoint.
    await b()
      .agent.patch(`${base(b().organizationId)}/endpoints/${endpointId}`)
      .set('x-csrf-token', b().csrf)
      .send({ status: 'INACTIVE' })
      .expect(404);
  });

  it('rejects unsupported methods and unsafe paths in manual registration', async () => {
    await a()
      .agent.post(`${base()}/endpoints`)
      .set('x-csrf-token', a().csrf)
      .send({ method: 'TRACE', path: '/api/v1/trace' })
      .expect(422);

    await a()
      .agent.post(`${base()}/endpoints`)
      .set('x-csrf-token', a().csrf)
      .send({ method: 'GET', path: 'api/v1/no-leading-slash' })
      .expect(422);
  });
});
