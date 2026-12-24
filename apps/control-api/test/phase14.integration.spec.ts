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

  const setup = await agent.post('/api/auth/mfa/setup').set('x-csrf-token', signedIn).expect(200);
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', signedIn)
    .send({ code: (await import('../src/common/crypto/totp')).generateTotpCode(setup.body.secret) })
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

async function inviteAnalyst(owner: OwnerBootstrap, email: string) {
  const invitation = await owner.agent
    .post(`/api/organizations/${owner.organizationId}/invitations`)
    .set('x-csrf-token', owner.csrf)
    .send({ email, role: MembershipRole.SECURITY_ANALYST })
    .expect(201);
  await registerVerifiedUser(email, 'Phase 14 Analyst');
  const agent = request.agent(server());
  const signedIn = await signIn(agent, email);
  const accepted = await agent
    .post('/api/invitations/accept')
    .set('x-csrf-token', signedIn)
    .send({ token: invitation.body.devToken })
    .expect(200);
  return { agent, csrf: accepted.body.csrfToken as string };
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

describe('Phase 14 executive security dashboard', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    productionId?: string;
    analyst?: { agent: Agent; csrf: string };
    analystEmail?: string;
    controlId?: string;
    reportId?: string;
    recentIncidentId?: string;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase14-owner-a@example.test', 'Phase 14 Tenant A');
    state.b = await bootstrapOwner('phase14-owner-b@example.test', 'Phase 14 Tenant B');
  });

  it('creates a production website used for protection metrics', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Exec Store', domain: 'exec.example.test', environment: 'PRODUCTION' })
      .expect(201);
    state.productionId = created.body.id as string;
  });

  it('reports Insufficient Data instead of a hardcoded score when there is no data', async () => {
    // Tenant B has no registered website, incidents or controls, so the score
    // must be withheld rather than estimated.
    const risk = await b()
      .agent.get(`/api/organizations/${b().organizationId}/executive/risk-score`)
      .query({ days: 30 })
      .expect(200);

    expect(risk.body.available).toBe(false);
    expect(risk.body.score).toBeNull();
    expect(risk.body.dataCompleteness).toBe(0);
    expect(risk.body.factors.length).toBeGreaterThan(0);
    for (const factor of risk.body.factors) {
      expect(factor.score === null || typeof factor.score === 'number').toBe(true);
    }
  });

  it('serves the executive overview and all dashboard endpoints to an owner', async () => {
    const overview = await a()
      .agent.get(`/api/organizations/${a().organizationId}/executive/overview`)
      .query({ days: 30 })
      .expect(200);
    expect(overview.body.kpis.length).toBe(8);
    expect(overview.body.securityScore.dataCompleteness).toBeGreaterThan(0);
    expect(overview.body.securityScore.score).not.toBeNull();

    for (const endpoint of [
      'risk-score',
      'business-impact',
      'security-trends',
      'compliance',
      'recommendations',
      'incidents',
      'reports',
    ]) {
      await a()
        .agent.get(`/api/organizations/${a().organizationId}/executive/${endpoint}`)
        .query({ days: 7 })
        .expect(200);
    }
  });

  it('blocks analysts from executive views but keeps the security-team dashboard', async () => {
    state.analystEmail = 'phase14-analyst@example.test';
    state.analyst = await inviteAnalyst(a(), state.analystEmail);
    const analyst = state.analyst!;

    // Security-team dashboard remains available to an analyst.
    await analyst.agent
      .get(`/api/organizations/${a().organizationId}/security-overview`)
      .query({ days: 7 })
      .expect(200);

    // Executive views are refused.
    await analyst.agent
      .get(`/api/organizations/${a().organizationId}/executive/overview`)
      .expect(403);
    await analyst.agent
      .get(`/api/organizations/${a().organizationId}/executive/risk-score`)
      .expect(403);

    // Compliance read is allowed, compliance write is not.
    await analyst.agent
      .get(`/api/organizations/${a().organizationId}/compliance/summary`)
      .expect(200);
    await analyst.agent
      .post(`/api/organizations/${a().organizationId}/compliance/frameworks/initialize`)
      .set('x-csrf-token', analyst.csrf)
      .send({ framework: 'ISO_27001' })
      .expect(403);

    // An analyst cannot create or manage executive reports.
    await analyst.agent
      .post(`/api/organizations/${a().organizationId}/executive/reports`)
      .set('x-csrf-token', analyst.csrf)
      .send({ template: 'WEEKLY_SUMMARY', format: 'PDF', days: 7 })
      .expect(403);
  });

  it('tracks compliance control status and evidence without claiming certification', async () => {
    const initialized = await a()
      .agent.post(`/api/organizations/${a().organizationId}/compliance/frameworks/initialize`)
      .set('x-csrf-token', a().csrf)
      .send({ framework: 'ISO_27001' })
      .expect(201);
    expect(initialized.body.created).toBeGreaterThan(0);

    const summary = await a()
      .agent.get(`/api/organizations/${a().organizationId}/compliance/summary`)
      .expect(200);
    const iso = summary.body.frameworks.find(
      (framework: { framework: string }) => framework.framework === 'ISO_27001',
    );
    expect(iso.total).toBeGreaterThan(0);
    expect(iso.compliant).toBe(0);
    expect(iso.notAssessed).toBe(iso.total);

    const controls = await a()
      .agent.get(`/api/organizations/${a().organizationId}/compliance/controls`)
      .query({ framework: 'ISO_27001' })
      .expect(200);
    state.controlId = controls.body.items[0].id as string;

    await a()
      .agent.patch(
        `/api/organizations/${a().organizationId}/compliance/controls/${state.controlId}`,
      )
      .set('x-csrf-token', a().csrf)
      .send({
        status: 'COMPLIANT',
        evidenceUrl: 'https://evidence.example.test/iso-control',
        evidenceNotes: 'Policy document stored in the compliance drive',
      })
      .expect(200);

    const updated = await a()
      .agent.get(`/api/organizations/${a().organizationId}/executive/compliance`)
      .expect(200);
    const isoUpdated = updated.body.frameworks.find(
      (framework: { framework: string }) => framework.framework === 'ISO_27001',
    );
    expect(isoUpdated.compliant).toBe(1);
    expect(isoUpdated.coveragePercent).toBeGreaterThan(0);
    expect(updated.body.note.toLowerCase()).toContain('not');
  });

  it('builds business impact from recorded incidents and applies date filters', async () => {
    const createIncident = async (title: string, daysAgo: number) => {
      const detectedAt = new Date(Date.now() - daysAgo * 24 * 60 * 60 * 1000).toISOString();
      const response = await a()
        .agent.post(`/api/organizations/${a().organizationId}/incidents`)
        .set('x-csrf-token', a().csrf)
        .send({
          title,
          description: 'Recorded during the Phase 14 integration test.',
          severity: 'CRITICAL',
          websiteId: state.productionId,
          detectedAt,
        })
        .expect(201);
      return response.body.id as string;
    };

    state.recentIncidentId = await createIncident('Recent exec incident', 5);
    await createIncident('Old exec incident', 100);

    const recent = await a()
      .agent.get(`/api/organizations/${a().organizationId}/executive/business-impact`)
      .query({ days: 30, limit: 100 })
      .expect(200);
    const recentTitles = recent.body.items.map((item: { title: string }) => item.title);
    expect(recentTitles).toContain('Recent exec incident');
    expect(recentTitles).not.toContain('Old exec incident');

    const wide = await a()
      .agent.get(`/api/organizations/${a().organizationId}/executive/business-impact`)
      .query({ days: 365, limit: 100 })
      .expect(200);
    const wideTitles = wide.body.items.map((item: { title: string }) => item.title);
    expect(wideTitles).toContain('Recent exec incident');
    expect(wideTitles).toContain('Old exec incident');

    const item = wide.body.items.find(
      (entry: { title: string }) => entry.title === 'Recent exec incident',
    );
    expect(typeof item.potentialBusinessImpact).toBe('string');
    expect(item.customerImpact.toLowerCase()).toContain('not asserted');

    const detail = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/executive/incidents/${state.recentIncidentId}`,
      )
      .expect(200);
    expect(detail.body.title).toBe('Recent exec incident');
    expect(Array.isArray(detail.body.timeline)).toBe(true);
  });

  it('reflects incident data in the risk factors and trend series', async () => {
    const risk = await a()
      .agent.get(`/api/organizations/${a().organizationId}/executive/risk-score`)
      .query({ days: 30 })
      .expect(200);
    const incidentFactor = risk.body.factors.find(
      (factor: { key: string }) => factor.key === 'incidents',
    );
    expect(incidentFactor.score).not.toBeNull();
    expect(incidentFactor.evidence.length).toBeGreaterThan(0);

    const trends = await a()
      .agent.get(`/api/organizations/${a().organizationId}/executive/security-trends`)
      .query({ days: 30 })
      .expect(200);
    expect(trends.body.series.length).toBeGreaterThan(0);
    expect(trends.body.bucket).toBeDefined();
    expect(trends.body.totals.incidentsDetected).toBeGreaterThanOrEqual(1);
  });

  it('exports executive reports as PDF and CSV and hides them from security reports', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/executive/reports`)
      .set('x-csrf-token', a().csrf)
      .send({ template: 'WEEKLY_SUMMARY', format: 'PDF', days: 7 })
      .expect(201);
    state.reportId = created.body.id as string;
    expect(created.body.executiveTemplate).toBe('WEEKLY_SUMMARY');

    const pdf = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/executive/reports/${state.reportId}/download`,
      )
      .query({ format: 'pdf' })
      .expect(200);
    expect(pdf.headers['content-type']).toContain('application/pdf');
    expect(Number(pdf.headers['content-length'])).toBeGreaterThan(0);

    const csv = await a()
      .agent.get(
        `/api/organizations/${a().organizationId}/executive/reports/${state.reportId}/download`,
      )
      .query({ format: 'csv' })
      .expect(200);
    expect(csv.headers['content-type']).toContain('text/csv');
    expect(csv.text).toContain('Executive report');

    // Executive reports must not appear in the security report list.
    const securityReports = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-reports`)
      .expect(200);
    const ids = securityReports.body.items.map((report: { id: string }) => report.id);
    expect(ids).not.toContain(state.reportId);
  });

  it('keeps executive data isolated between organizations', async () => {
    const bOverview = await b()
      .agent.get(`/api/organizations/${b().organizationId}/executive/overview`)
      .query({ days: 30 })
      .expect(200);
    expect(bOverview.body.scope.organizationId).toBe(b().organizationId);

    const bImpact = await b()
      .agent.get(`/api/organizations/${b().organizationId}/executive/business-impact`)
      .query({ days: 365, limit: 100 })
      .expect(200);
    const bTitles = bImpact.body.items.map((item: { title: string }) => item.title);
    expect(bTitles).not.toContain('Recent exec incident');

    const bReports = await b()
      .agent.get(`/api/organizations/${b().organizationId}/executive/reports`)
      .expect(200);
    const bReportIds = bReports.body.items.map((report: { id: string }) => report.id);
    expect(bReportIds).not.toContain(state.reportId);

    // Tenant B cannot download tenant A's report even with the id.
    await b()
      .agent.get(
        `/api/organizations/${b().organizationId}/executive/reports/${state.reportId}/download`,
      )
      .query({ format: 'pdf' })
      .expect(404);

    // Tenant A cannot read tenant B's compliance controls.
    await a()
      .agent.get(`/api/organizations/${b().organizationId}/compliance/summary`)
      .expect(403);
  });
});
