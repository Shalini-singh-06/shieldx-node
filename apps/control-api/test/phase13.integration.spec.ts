import { randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, MembershipRole, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';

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
  await request(server())
    .post('/api/auth/email/verify')
    .send({ token: registration.body.devToken as string })
    .expect(200);
}

async function signIn(agent: Agent, email: string): Promise<string> {
  const login = await agent.post('/api/auth/login').send({ email, password: PASSWORD }).expect(200);
  return login.body.csrfToken as string;
}

async function bootstrapOwner(email: string, organizationName: string): Promise<OwnerBootstrap> {
  await registerVerifiedUser(email, organizationName);
  const agent = request.agent(server());
  const signedIn = await signIn(agent, email);
  const created = await agent
    .post('/api/organizations')
    .set('x-csrf-token', signedIn)
    .send({ name: organizationName })
    .expect(201);
  const organizationId = created.body.organization.id as string;

  const setup = await agent
    .post('/api/auth/mfa/setup')
    .set('x-csrf-token', signedIn)
    .expect(200);
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', signedIn)
    .send({
      code: (await import('../src/common/crypto/totp')).generateTotpCode(setup.body.secret),
    })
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

beforeAll(async () => {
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
    AI_ANALYSIS_ENABLED: 'false',
  });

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

describe('Phase 13 centralized security management', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    productionId?: string;
    stagingId?: string;
    developmentId?: string;
    policyId?: string;
    approvalId?: string;
    reportId?: string;
    viewer?: Agent;
    viewerCsrf?: string;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase13-owner-a@example.test', 'Phase 13 Tenant A');
    state.b = await bootstrapOwner('phase13-owner-b@example.test', 'Phase 13 Tenant B');
  });

  it('creates multiple websites in separate environments', async () => {
    const create = async (name: string, domain: string, environment: string) => {
      const response = await a()
        .agent.post(`/api/organizations/${a().organizationId}/websites`)
        .set('x-csrf-token', a().csrf)
        .send({ name, domain, environment })
        .expect(201);
      expect(response.body.environment).toBe(environment);
      return response.body.id as string;
    };

    state.productionId = await create('Prod Store', 'shop.example.test', 'PRODUCTION');
    state.stagingId = await create('Staging Store', 'staging.example.test', 'STAGING');
    state.developmentId = await create('Dev Store', 'dev.example.test', 'DEVELOPMENT');

    const list = await a()
      .agent.get(`/api/organizations/${a().organizationId}/websites`)
      .query({ environment: 'STAGING' })
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].id).toBe(state.stagingId);
  });

  it('derives website lifecycle status and only reports Protected when gateway-verified', async () => {
    // Production website: protection claimed but proxy not routing yet.
    await admin.website.update({
      where: { id: state.productionId! },
      data: {
        onboardingState: 'protected',
        proxyStatus: 'verifying',
        trafficVerifiedAt: null,
      },
    });
    const unverified = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.productionId}/security-status`,
      )
      .expect(200);
    expect(unverified.body.protection.key).toBe('configuration_pending');
    expect(unverified.body.protection.gatewayVerified).toBe(false);

    // Staging website: proxy verified as routing live traffic.
    await admin.website.update({
      where: { id: state.stagingId! },
      data: {
        onboardingState: 'protected',
        proxyStatus: 'routing',
        trafficVerifiedAt: new Date(),
      },
    });
    const verified = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.stagingId}/security-status`,
      )
      .expect(200);
    expect(verified.body.protection.key).toBe('protected');
    expect(verified.body.protection.gatewayVerified).toBe(true);
  });

  it('reflects domain verification status in website security detail', async () => {
    await admin.domainVerification.create({
      data: {
        organizationId: a().organizationId,
        websiteId: state.productionId!,
        domain: 'shop.example.test',
        method: 'TXT',
        token: 'shieldx-verify-token',
        status: 'VERIFIED',
        isPrimary: true,
        verifiedAt: new Date(),
      },
    });
    const detail = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/websites/${state.productionId}/security-status`,
      )
      .expect(200);
    expect(detail.body.domains).toHaveLength(1);
    expect(detail.body.domains[0].status).toBe('VERIFIED');
  });

  it('aggregates the organization security overview from stored rows', async () => {
    const now = new Date();
    await admin.securityEvent.create({
      data: {
        eventId: randomUUID(),
        organizationId: a().organizationId,
        websiteId: state.stagingId!,
        occurredAt: now,
        receivedAt: now,
        requestId: 'req-phase13',
        gatewayId: 'gateway-phase13',
        sourceIp: '198.51.100.10',
        country: 'US',
        method: 'GET',
        path: '/admin',
        statusCode: 403,
        ruleId: '942100',
        category: 'SQLInjection',
        userAgent: 'sqlmap/1.7',
        action: 'BLOCK',
        severity: 'HIGH',
        simulated: false,
        metadata: {},
      },
    });

    const overview = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-overview`)
      .expect(200);
    expect(overview.body.kpis.totalWebsites).toBe(3);
    expect(overview.body.kpis.protectedWebsites).toBe(1);
    expect(overview.body.kpis.totalBlockedRequests).toBe(1);
    expect(overview.body.kpis.totalOrganizations).toBe(1);
    expect(overview.body.attackCategories[0].category).toBe('SQLInjection');

    const environments = await a()
      .agent.get(`/api/organizations/${a().organizationId}/environments`)
      .expect(200);
    const staging = environments.body.items.find(
      (item: { environment: string }) => item.environment === 'STAGING',
    );
    expect(staging.websiteCount).toBe(1);
    expect(staging.eventCount).toBe(1);

    const comparison = await a()
      .agent.get(`/api/organizations/${a().organizationId}/environments/comparison`)
      .expect(200);
    expect(comparison.body.items).toHaveLength(3);
  });

  it('keeps tenants isolated across security endpoints and reports', async () => {
    const foreignStatus = await b()
      .agent.get(
        `/api/organizations/${b().organizationId}/websites/${state.productionId}/security-status`,
      )
      .expect(404);
    expect(foreignStatus.body.error.code).toBe('NOT_FOUND');

    const bOverview = await b()
      .agent.get(`/api/organizations/${b().organizationId}/security-overview`)
      .expect(200);
    expect(bOverview.body.kpis.totalWebsites).toBe(0);
    expect(bOverview.body.kpis.totalBlockedRequests).toBe(0);
  });

  it('creates a reusable policy and applies non-production assignments directly', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/policies`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Baseline WAF Policy', mode: 'ENFORCE', wafEnabled: true })
      .expect(201);
    state.policyId = created.body.id as string;

    const staging = await a()
      .agent.post(`/api/organizations/${a().organizationId}/policies/${state.policyId}/assign`)
      .set('x-csrf-token', a().csrf)
      .send({ websiteId: state.stagingId })
      .expect(200);
    expect(staging.body.applied).toBe(true);
    expect(staging.body.requiresApproval).toBe(false);

    const dev = await a()
      .agent.post(`/api/organizations/${a().organizationId}/policies/${state.policyId}/assign`)
      .set('x-csrf-token', a().csrf)
      .send({ websiteId: state.developmentId, mode: 'MONITOR' })
      .expect(200);
    expect(dev.body.applied).toBe(true);

    const assignments = await a()
      .agent.get(`/api/organizations/${a().organizationId}/policies/assignments`)
      .expect(200);
    expect(assignments.body.total).toBe(2);
  });

  it('stages production policy changes until an approver accepts them', async () => {
    const requested = await a()
      .agent.post(`/api/organizations/${a().organizationId}/policies/${state.policyId}/assign`)
      .set('x-csrf-token', a().csrf)
      .send({ websiteId: state.productionId, note: 'Apply baseline to production' })
      .expect(200);
    expect(requested.body.applied).toBe(false);
    expect(requested.body.requiresApproval).toBe(true);
    state.approvalId = requested.body.approval.id as string;

    // The assignment does not exist yet.
    const before = await a()
      .agent.get(`/api/organizations/${a().organizationId}/policies/assignments`)
      .query({ websiteId: state.productionId })
      .expect(200);
    expect(before.body.total).toBe(0);

    const pending = await a()
      .agent.get(`/api/organizations/${a().organizationId}/policies/approvals`)
      .query({ status: 'PENDING' })
      .expect(200);
    expect(pending.body.total).toBe(1);

    await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/policies/approvals/${state.approvalId}/approve`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ note: 'Approved for production' })
      .expect(200);

    const after = await a()
      .agent.get(`/api/organizations/${a().organizationId}/policies/assignments`)
      .query({ websiteId: state.productionId })
      .expect(200);
    expect(after.body.total).toBe(1);

    const audit = await admin.auditLog.findFirst({
      where: {
        organizationId: a().organizationId,
        action: 'policy.approval_granted',
        resourceId: state.approvalId,
      },
    });
    expect(audit).not.toBeNull();
  });

  it('generates downloadable CSV and PDF security reports', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/security-reports`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Weekly security report', format: 'CSV', scope: 'ORGANIZATION' })
      .expect(201);
    state.reportId = created.body.id as string;
    expect(created.body.status).toBe('READY');
    expect(created.body.rowCount).toBe(3);
    expect(created.body.summary.totals.websites).toBe(3);

    const csv = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/security-reports/${state.reportId}/download`,
      )
      .query({ format: 'csv' })
      .expect(200);
    expect(csv.headers['content-type']).toContain('text/csv');
    expect(csv.text).toContain('website,domain,environment,protection,gatewayVerified');

    const pdf = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/security-reports/${state.reportId}/download`,
      )
      .query({ format: 'pdf' })
      .expect(200);
    expect(pdf.headers['content-type']).toContain('application/pdf');
    expect(pdf.body.slice(0, 5).toString()).toBe('%PDF-');

    const list = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-reports`)
      .expect(200);
    expect(list.body.total).toBe(1);
  });

  it('enforces viewer permissions and request validation', async () => {
    const viewerEmail = 'phase13-viewer@example.test';
    const invitation = await a()
      .agent.post(`/api/organizations/${a().organizationId}/invitations`)
      .set('x-csrf-token', a().csrf)
      .send({ email: viewerEmail, role: MembershipRole.READ_ONLY_VIEWER })
      .expect(201);

    await registerVerifiedUser(viewerEmail, 'Phase 13 Viewer');
    const viewer = request.agent(server());
    const signedIn = await signIn(viewer, viewerEmail);
    const accepted = await viewer
      .post('/api/invitations/accept')
      .set('x-csrf-token', signedIn)
      .send({ token: invitation.body.devToken })
      .expect(200);
    state.viewer = viewer;
    state.viewerCsrf = accepted.body.csrfToken as string;

    // Viewers can read security data and reports.
    await viewer
      .get(`/api/organizations/${a().organizationId}/security-overview`)
      .expect(200);
    await viewer
      .get(`/api/organizations/${a().organizationId}/security-reports`)
      .expect(200);
    await viewer
      .get(`/api/organizations/${a().organizationId}/environments`)
      .expect(200);

    // Viewers cannot generate reports, assign policies or approve changes.
    await viewer
      .post(`/api/organizations/${a().organizationId}/security-reports`)
      .set('x-csrf-token', state.viewerCsrf!)
      .send({ name: 'Viewer report', format: 'CSV' })
      .expect(403);
    await viewer
      .post(`/api/organizations/${a().organizationId}/policies/${state.policyId}/assign`)
      .set('x-csrf-token', state.viewerCsrf!)
      .send({ websiteId: state.productionId })
      .expect(403);
    await viewer
      .post(
        `/api/organizations/${a().organizationId}/policies/approvals/${state.approvalId}/approve`,
      )
      .set('x-csrf-token', state.viewerCsrf!)
      .send({})
      .expect(403);

    // Malformed payloads are rejected before touching the database.
    await a()
      .agent.post(`/api/organizations/${a().organizationId}/security-reports`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'x' })
      .expect(422);
    await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-reports/not-a-uuid`)
      .expect(404);
    await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/security-reports/${state.reportId}/download`,
      )
      .query({ format: 'xlsx' })
      .expect(422);
  });
});
