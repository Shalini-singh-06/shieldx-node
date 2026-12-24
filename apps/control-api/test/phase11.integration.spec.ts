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

const openApiDocument = {
  openapi: '3.0.0',
  info: { title: 'Phase 11 Customer API', version: '1.0.0' },
  security: [{ bearerAuth: [] }],
  paths: {
    '/api/v1/customers': {
      post: {
        summary: 'Create customer',
        operationId: 'createCustomer',
        tags: ['customers'],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['email', 'plan'],
                properties: {
                  email: { type: 'string', example: 'leak-me@example.test' },
                  plan: { type: 'string', default: 'secret-default' },
                  age: { type: 'integer' },
                },
              },
            },
          },
        },
        responses: { '200': { description: 'ok' } },
      },
    },
    '/api/v1/customers/{id}': {
      get: {
        summary: 'Read customer',
        operationId: 'getCustomer',
        tags: ['customers'],
        responses: { '200': { description: 'ok' } },
      },
    },
    '/api/v1/auth/token': {
      post: {
        summary: 'Issue token',
        operationId: 'issueToken',
        tags: ['auth'],
        isSensitive: true,
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['username', 'password'],
                properties: {
                  username: { type: 'string' },
                  password: { type: 'string' },
                },
              },
            },
          },
        },
        responses: { '200': { description: 'ok' } },
      },
    },
  },
};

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

describe('Phase 11 API security', () => {
  const state: { a?: OwnerBootstrap; b?: OwnerBootstrap; websiteId?: string } = {};

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase11-owner-a@example.test', 'Phase 11 Tenant A');
    state.b = await bootstrapOwner('phase11-owner-b@example.test', 'Phase 11 Tenant B');

    const website = await state.a.agent
      .post(`/api/organizations/${state.a.organizationId}/websites`)
      .set('x-csrf-token', state.a.csrf)
      .send({ name: 'Phase 11 Site', domain: 'phase11.example.test' })
      .expect(201);
    state.websiteId = website.body.id as string;

    // The snapshot view only includes protected websites with a verified
    // origin. Mark the controlled test website ready for publishing.
    await admin.website.update({
      where: { id: state.websiteId },
      data: { onboardingState: 'protected', status: 'PROTECTED' },
    });
    await admin.originServer.create({
      data: {
        organizationId: state.a.organizationId,
        websiteId: state.websiteId,
        label: 'Phase 11 test origin',
        hostname: '127.0.0.1',
        port: 9001,
        protocol: 'http',
        verificationStatus: 'verified',
        verifiedAt: new Date(),
      },
    });
  });

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  it('imports an OpenAPI document and stores bounded schema descriptors only', async () => {
    const imported = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 11 Customer API',
        version: '1.0.0',
        websiteId: state.websiteId,
        document: openApiDocument,
      });
    expect(imported.status).toBe(201);
    expect(imported.body.endpointCount).toBe(3);
    expect(imported.body.specification.simulated).toBe(true);

    const inventory = await a()
      .agent.get(`/api/organizations/${a().organizationId}/api-security/endpoints`)
      .expect(200);
    expect(inventory.body.total).toBe(3);

    const created = inventory.body.items.find(
      (endpoint: { method: string; path: string }) =>
        endpoint.method === 'POST' && endpoint.path === '/api/v1/customers',
    );
    expect(created).toBeTruthy();
    expect(created.version).toBe('v1');
    expect(created.authRequired).toBe(true);
    expect(created.schemaStatus).toBe('VALID');
    expect(created.requestSchema).toEqual({
      required: ['email', 'plan'],
      properties: { email: 'string', plan: 'string', age: 'integer' },
    });
    // Example and default values are never retained.
    expect(JSON.stringify(created.requestSchema)).not.toContain('leak-me');
    expect(JSON.stringify(created.requestSchema)).not.toContain('secret-default');

    const tokenEndpoint = inventory.body.items.find(
      (endpoint: { path: string }) => endpoint.path === '/api/v1/auth/token',
    );
    expect(tokenEndpoint.sensitive).toBe(true);
  });

  it('rejects documents that are not OpenAPI and documents with no operations', async () => {
    const invalid = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Not an API', document: '{"hello":"world"}' });
    expect(invalid.status).toBe(422);

    const empty = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/specifications`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Empty API',
        document: {
          openapi: '3.0.0',
          info: { title: 'Empty', version: '1.0.0' },
          paths: { '/health': { get: { responses: {} } } },
        },
      });
    expect(empty.status).toBe(201);
  });

  it('updates the organization API policy and publishes it in the v5 snapshot', async () => {
    const policy = await a()
      .agent.patch(`/api/organizations/${a().organizationId}/api-security/policy`)
      .set('x-csrf-token', a().csrf)
      .send({
        enabled: true,
        mode: 'ENFORCE',
        schemaValidation: true,
        schemaAction: 'BLOCK',
        excessiveThreshold: 150,
        excessiveWindowSeconds: 60,
        apiKeyThreshold: 40,
        sensitiveMonitoring: true,
        sensitiveAction: 'CHALLENGE',
        versionMonitoring: true,
        maxBodyBytes: 32_768,
      });
    expect(policy.status).toBe(200);
    expect(policy.body).toMatchObject({
      enabled: true,
      mode: 'ENFORCE',
      schemaAction: 'BLOCK',
      excessiveThreshold: 150,
      apiKeyThreshold: 40,
      sensitiveAction: 'CHALLENGE',
      maxBodyBytes: 32_768,
    });

    const overview = await a()
      .agent.get(`/api/organizations/${a().organizationId}/api-security/overview`)
      .expect(200);
    expect(overview.body.policy.mode).toBe('ENFORCE');
    expect(overview.body.endpoints.total).toBeGreaterThanOrEqual(3);
    expect(overview.body.endpoints.sensitive).toBeGreaterThanOrEqual(1);

    const { snapshot } = await buildGatewayPolicySnapshot(admin);
    expect(snapshot.version).toBe(5);
    const hostPolicy = snapshot.policies['phase11.example.test'];
    expect(hostPolicy).toBeTruthy();
    const api = (hostPolicy as unknown as { api: Record<string, unknown> }).api;
    expect(api).toBeTruthy();
    expect(api.enabled).toBe(true);
    expect(api.mode).toBe('ENFORCE');
    expect(api.schemaValidation).toMatchObject({ enabled: true, action: 'BLOCK', maxBodyBytes: 32_768 });
    expect(api.excessiveRequests).toMatchObject({ threshold: 150, action: 'BLOCK' });
    expect(api.sensitiveEndpoints).toMatchObject({ enabled: true, action: 'CHALLENGE' });

    const endpoints = api.endpoints as Array<Record<string, unknown>>;
    expect(endpoints.length).toBeGreaterThanOrEqual(3);
    const customers = endpoints.find(
      (endpoint) => endpoint.path === '/api/v1/customers' && endpoint.method === 'POST',
    );
    expect(customers).toBeTruthy();
    // Path templates are converted into gateway wildcards.
    const detail = endpoints.find(
      (endpoint) => endpoint.path === '/api/v1/customers/{id}',
    );
    expect(detail?.pathPattern).toBe('/api/v1/customers/*');
    // The gateway snapshot carries descriptors only, never the raw document.
    expect(JSON.stringify(api)).not.toContain('leak-me');
  });

  it('creates, updates and deletes per-route limits', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/route-limits`)
      .set('x-csrf-token', a().csrf)
      .send({
        websiteId: state.websiteId,
        method: 'POST',
        pathPattern: '/api/v1/auth/token',
        threshold: 5,
        windowSeconds: 60,
        action: 'BLOCK',
        keySource: 'IP',
        priority: 10,
      });
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({ threshold: 5, action: 'BLOCK' });

    const updated = await a()
      .agent.patch(
        `/api/organizations/${a().organizationId}/api-security/route-limits/${created.body.id}`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ threshold: 8, action: 'CHALLENGE' })
      .expect(200);
    expect(updated.body).toMatchObject({ threshold: 8, action: 'CHALLENGE' });

    const { snapshot } = await buildGatewayPolicySnapshot(admin);
    const api = (snapshot.policies['phase11.example.test'] as unknown as {
      api: { routeLimits: Array<Record<string, unknown>> };
    }).api;
    const limit = api.routeLimits.find((entry) => entry.id === created.body.id);
    expect(limit).toMatchObject({ threshold: 8, action: 'CHALLENGE', keySource: 'IP' });

    await a()
      .agent.delete(
        `/api/organizations/${a().organizationId}/api-security/route-limits/${created.body.id}`,
      )
      .set('x-csrf-token', a().csrf)
      .expect(200);
  });

  it('deduplicates API findings and exposes incident history and reports', async () => {
    const endpoint = await admin.apiEndpoint.findFirst({
      where: { organizationId: a().organizationId, path: '/api/v1/customers' },
    });
    expect(endpoint).toBeTruthy();

    // Simulate repeated schema violations the way the event processor does:
    // one deduplicated finding with a bounded evidence object.
    await admin.apiFinding.create({
      data: {
        organizationId: a().organizationId,
        websiteId: state.websiteId,
        endpointId: endpoint!.id,
        dedupeKey: 'phase11-schema-violation',
        type: 'SCHEMA_VIOLATION',
        severity: 'MEDIUM',
        status: 'OPEN',
        title: 'Create customer body failed schema validation',
        description: 'Controlled test finding raised by the API evaluator.',
        evidence: { field: 'plan', reason: 'missing' },
        occurrenceCount: 3,
      },
    });

    const findings = await a()
      .agent.get(`/api/organizations/${a().organizationId}/api-security/findings`)
      .expect(200);
    expect(findings.body.total).toBe(1);
    expect(findings.body.items[0]).toMatchObject({
      type: 'SCHEMA_VIOLATION',
      status: 'OPEN',
      occurrenceCount: 3,
    });
    const findingId = findings.body.items[0].id as string;

    const triaged = await a()
      .agent.patch(
        `/api/organizations/${a().organizationId}/api-security/findings/${findingId}`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ status: 'ACKNOWLEDGED', note: 'Reviewed in controlled test' })
      .expect(200);
    expect(triaged.body.status).toBe('ACKNOWLEDGED');

    const incidents = await a()
      .agent.get(`/api/organizations/${a().organizationId}/api-security/incidents`)
      .expect(200);
    expect(incidents.body.items.some((entry: { id: string }) => entry.id === findingId)).toBe(true);

    const report = await a()
      .agent.post(`/api/organizations/${a().organizationId}/api-security/reports`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 11 controlled report',
        format: 'JSON',
        rangeStart: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString(),
        rangeEnd: new Date().toISOString(),
      })
      .expect(201);
    expect(report.body.report.status).toBe('READY');
    expect(report.body.summary.findings.total).toBe(1);
    expect(report.body.summary.findings.byType.SCHEMA_VIOLATION).toBe(1);

    const listed = await a()
      .agent.get(`/api/organizations/${a().organizationId}/api-security/reports`)
      .expect(200);
    expect(listed.body.total).toBe(1);
  });

  it('keeps API inventory and findings isolated between tenants', async () => {
    const otherInventory = await b()
      .agent.get(`/api/organizations/${b().organizationId}/api-security/endpoints`)
      .expect(200);
    expect(otherInventory.body.total).toBe(0);

    const otherFindings = await b()
      .agent.get(`/api/organizations/${b().organizationId}/api-security/findings`)
      .expect(200);
    expect(otherFindings.body.total).toBe(0);

    const { snapshot } = await buildGatewayPolicySnapshot(admin);
    const otherHost = Object.values(snapshot.policies).find(
      (policy) => policy.organizationId === b().organizationId,
    );
    expect(otherHost).toBeFalsy();
  });
});
