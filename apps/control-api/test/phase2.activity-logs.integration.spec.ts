import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import {
  ActivityAction,
  createPrismaClient,
  EventAction,
  EventSeverity,
  MembershipRole,
  Prisma,
  type PrismaClient,
} from '@shieldx/database';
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
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const EVENT_ALPHA = '11111111-1111-4111-8111-111111111111';
const EVENT_BETA = '22222222-2222-4222-8222-222222222222';
const EVENT_GAMMA = '33333333-3333-4333-8333-333333333333';
const EVENT_DELTA = '44444444-4444-4444-8444-444444444444';
const EVENT_TODAY = '55555555-5555-4555-8555-555555555555';
const EVENT_OTHER = '66666666-6666-4666-8666-666666666666';

interface Session {
  agent: Agent;
  csrf: string;
  organizationId: string;
  userId: string;
  email: string;
}

interface Member {
  agent: Agent;
  csrf: string;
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

async function bootstrapOwner(email: string, organizationName: string): Promise<Session> {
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

async function inviteMember(
  owner: Session,
  email: string,
  role: MembershipRole,
): Promise<Member> {
  const invitation = await owner.agent
    .post(`/api/organizations/${owner.organizationId}/invitations`)
    .set('x-csrf-token', owner.csrf)
    .send({ email, role })
    .expect(201);
  await registerVerifiedUser(email, 'Phase 2 Member');
  const agent = request.agent(server());
  const signedIn = await signIn(agent, email);
  const accepted = await agent
    .post('/api/invitations/accept')
    .set('x-csrf-token', signedIn)
    .send({ token: invitation.body.devToken })
    .expect(200);
  const me = await agent.get('/api/auth/me').expect(200);
  return {
    agent,
    csrf: accepted.body.csrfToken as string,
    userId: me.body.user.id as string,
    email,
  };
}

function activityUrl(session: Session, suffix = '') {
  return `/api/organizations/${session.organizationId}/activity-logs${suffix}`;
}

function listQuery(session: Session, query: Record<string, string | number>) {
  return session.agent.get(activityUrl(session)).query(query);
}

beforeAll(async () => {
  Object.assign(process.env, {
    APP_ENV: 'test',
    LOG_LEVEL: 'fatal',
    SERVICE_VERSION: '0.1.0-test',
    DATABASE_URL: APP_DATABASE_URL,
    REDIS_URL: process.env.TEST_REDIS_URL ?? 'redis://127.0.0.1:6399/0',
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

describe('Phase 2 activity log search and investigation', () => {
  const state: {
    a?: Session;
    b?: Session;
    executive?: Member;
    websiteId?: string;
    otherWebsiteId?: string;
    incidentId?: string;
    alphaId?: string;
    betaId?: string;
    gammaId?: string;
    deltaId?: string;
    todayId?: string;
    otherId?: string;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase2-owner-a@example.test', 'Phase 2 Org A');
    state.b = await bootstrapOwner('phase2-owner-b@example.test', 'Phase 2 Org B');
    state.executive = await inviteMember(
      state.a,
      'phase2-executive-a@example.test',
      MembershipRole.EXECUTIVE,
    );

    const now = Date.now();
    const website = await admin.website.create({
      data: {
        organizationId: a().organizationId,
        name: 'Phase 2 Storefront',
        domain: 'phase2-storefront.example.test',
        status: 'MONITORING',
      },
    });
    state.websiteId = website.id;
    const otherWebsite = await admin.website.create({
      data: {
        organizationId: b().organizationId,
        name: 'Phase 2 Partner',
        domain: 'phase2-partner.example.test',
        status: 'MONITORING',
      },
    });
    state.otherWebsiteId = otherWebsite.id;

    const incident = await admin.incident.create({
      data: {
        organizationId: a().organizationId,
        websiteId: website.id,
        incidentNumber: 'INC-900001',
        title: 'SQL injection attempt on checkout',
        status: 'OPEN',
      },
    });
    state.incidentId = incident.id;

    const createRow = async (input: {
      organizationId: string;
      websiteId: string;
      eventId: string;
      requestId: string;
      method: string;
      path: string;
      requestAt: Date;
      occurredAt: Date;
      responseAt: Date;
      durationMs: number;
      statusCode: number;
      sourceIp: string;
      severity: EventSeverity;
      ruleId: string | null;
      action: ActivityAction;
      actionReason: string | null;
      respondingService: string;
      metadata?: Record<string, unknown>;
    }) =>
      admin.activityLog.create({
        data: {
          organizationId: input.organizationId,
          websiteId: input.websiteId,
          eventId: input.eventId,
          requestId: input.requestId,
          method: input.method,
          path: input.path,
          requestAt: input.requestAt,
          occurredAt: input.occurredAt,
          responseAt: input.responseAt,
          durationMs: input.durationMs,
          statusCode: input.statusCode,
          sourceIp: input.sourceIp,
          severity: input.severity,
          ruleId: input.ruleId,
          action: input.action,
          actionReason: input.actionReason,
          respondingService: input.respondingService,
          dataSource: 'gateway',
          metadata: (input.metadata ?? {}) as Prisma.InputJsonObject,
        },
      });

    const alpha = await createRow({
      organizationId: a().organizationId,
      websiteId: website.id,
      eventId: EVENT_ALPHA,
      requestId: 'req-search-alpha',
      method: 'GET',
      path: '/api/orders',
      requestAt: new Date(now - 2 * HOUR),
      occurredAt: new Date(now - 2 * HOUR),
      responseAt: new Date(now - 2 * HOUR + 120),
      durationMs: 120,
      statusCode: 200,
      sourceIp: '203.0.113.7',
      severity: EventSeverity.LOW,
      ruleId: null,
      action: ActivityAction.ALLOWED,
      actionReason: null,
      respondingService: 'shieldx-gateway',
      metadata: { gatewayId: 'gateway-phase2', category: 'Access' },
    });
    state.alphaId = alpha.id;

    const beta = await createRow({
      organizationId: a().organizationId,
      websiteId: website.id,
      eventId: EVENT_BETA,
      requestId: 'req-search-beta',
      method: 'POST',
      path: '/api/login',
      requestAt: new Date(now - 3 * DAY),
      occurredAt: new Date(now - 3 * DAY),
      responseAt: new Date(now - 3 * DAY + 45),
      durationMs: 45,
      statusCode: 403,
      sourceIp: '198.51.100.9',
      severity: EventSeverity.HIGH,
      ruleId: '942100',
      action: ActivityAction.BLOCKED,
      actionReason: 'SQL injection pattern matched CRS 942100',
      respondingService: 'shieldx-waf',
      metadata: { gatewayId: 'gateway-phase2', category: 'SQL Injection' },
    });
    state.betaId = beta.id;

    const gamma = await createRow({
      organizationId: a().organizationId,
      websiteId: website.id,
      eventId: EVENT_GAMMA,
      requestId: 'req-search-gamma',
      method: 'GET',
      path: '/pricing',
      requestAt: new Date(now - 20 * DAY),
      occurredAt: new Date(now - 20 * DAY),
      responseAt: new Date(now - 20 * DAY + 30),
      durationMs: 30,
      statusCode: 200,
      sourceIp: '203.0.113.7',
      severity: EventSeverity.INFO,
      ruleId: null,
      action: ActivityAction.ALLOWED,
      actionReason: null,
      respondingService: 'shieldx-gateway',
    });
    state.gammaId = gamma.id;

    const delta = await createRow({
      organizationId: a().organizationId,
      websiteId: website.id,
      eventId: EVENT_DELTA,
      requestId: 'req-search-delta',
      method: 'GET',
      path: '/legacy',
      requestAt: new Date(now - 31 * DAY),
      occurredAt: new Date(now - 31 * DAY),
      responseAt: new Date(now - 31 * DAY + 25),
      durationMs: 25,
      statusCode: 200,
      sourceIp: '192.0.2.50',
      severity: EventSeverity.LOW,
      ruleId: null,
      action: ActivityAction.LOGGED,
      actionReason: null,
      respondingService: 'shieldx-gateway',
    });
    state.deltaId = delta.id;

    const today = await createRow({
      organizationId: a().organizationId,
      websiteId: website.id,
      eventId: EVENT_TODAY,
      requestId: 'req-today',
      method: 'GET',
      path: '/',
      requestAt: new Date(now),
      occurredAt: new Date(now),
      responseAt: new Date(now + 10),
      durationMs: 10,
      statusCode: 200,
      sourceIp: '203.0.113.7',
      severity: EventSeverity.LOW,
      ruleId: null,
      action: ActivityAction.ALLOWED,
      actionReason: null,
      respondingService: 'shieldx-gateway',
    });
    state.todayId = today.id;

    const other = await createRow({
      organizationId: b().organizationId,
      websiteId: otherWebsite.id,
      eventId: EVENT_OTHER,
      requestId: 'req-other-org',
      method: 'GET',
      path: '/partner',
      requestAt: new Date(now - HOUR),
      occurredAt: new Date(now - HOUR),
      responseAt: new Date(now - HOUR + 15),
      durationMs: 15,
      statusCode: 200,
      sourceIp: '203.0.113.99',
      severity: EventSeverity.INFO,
      ruleId: null,
      action: ActivityAction.ALLOWED,
      actionReason: null,
      respondingService: 'shieldx-gateway',
    });
    state.otherId = other.id;

    await admin.securityEvent.create({
      data: {
        eventId: EVENT_ALPHA,
        organizationId: a().organizationId,
        websiteId: website.id,
        occurredAt: new Date(now - 2 * HOUR),
        receivedAt: new Date(now - 2 * HOUR + 500),
        requestId: 'req-search-alpha',
        gatewayId: 'gateway-phase2',
        sourceIp: '203.0.113.7',
        method: 'GET',
        path: '/api/orders',
        statusCode: 200,
        ruleId: '000000',
        category: 'Access',
        action: EventAction.ALLOW,
        severity: EventSeverity.LOW,
        metadata: { gatewayId: 'gateway-phase2', category: 'Access' },
      },
    });
    await admin.securityEvent.create({
      data: {
        eventId: EVENT_BETA,
        organizationId: a().organizationId,
        websiteId: website.id,
        occurredAt: new Date(now - 3 * DAY),
        receivedAt: new Date(now - 3 * DAY + 500),
        requestId: 'req-search-beta',
        gatewayId: 'gateway-phase2',
        sourceIp: '198.51.100.9',
        method: 'POST',
        path: '/api/login',
        statusCode: 403,
        ruleId: '942100',
        category: 'SQL Injection',
        action: EventAction.BLOCK,
        severity: EventSeverity.HIGH,
        metadata: { gatewayId: 'gateway-phase2', category: 'SQL Injection' },
      },
    });

    await admin.activityLog.update({
      where: { id: alpha.id },
      data: { incidentId: incident.id, incidentLinkedAt: new Date(now - 2 * HOUR + 900) },
    });
  }, 120_000);

  it('lists only the active tenant newest first and paginates', async () => {
    const first = await listQuery(a(), { limit: 2, offset: 0 }).expect(200);
    expect(first.body.total).toBe(5);
    expect(first.body.items).toHaveLength(2);
    expect(first.body.items[0].requestId).toBe('req-today');
    expect(first.body.timezone).toBe('UTC');
    expect(first.body.methods).toEqual(expect.arrayContaining(['GET', 'POST']));
    expect(first.body.respondingServices).toEqual(
      expect.arrayContaining(['shieldx-gateway', 'shieldx-waf']),
    );
    expect(first.body.items.map((row: { requestId: string }) => row.requestId)).not.toContain(
      'req-other-org',
    );

    const second = await listQuery(a(), { limit: 2, offset: 2 }).expect(200);
    expect(second.body.items).toHaveLength(2);
    const third = await listQuery(a(), { limit: 2, offset: 4 }).expect(200);
    expect(third.body.items).toHaveLength(1);
    expect(third.body.items[0].requestId).toBe('req-search-delta');
  });

  it('searches by request ID, event ID, source IP, website name and domain', async () => {
    const byRequest = await listQuery(a(), { search: 'req-search-beta' }).expect(200);
    expect(byRequest.body.total).toBe(1);
    expect(byRequest.body.items[0].requestId).toBe('req-search-beta');

    const byEvent = await listQuery(a(), { search: EVENT_BETA }).expect(200);
    expect(byEvent.body.total).toBe(1);
    expect(byEvent.body.items[0].eventId).toBe(EVENT_BETA);

    const byIp = await listQuery(a(), { search: '198.51.100.9' }).expect(200);
    expect(byIp.body.total).toBe(1);
    expect(byIp.body.items[0].sourceIp).toBe('198.51.100.9');

    const byName = await listQuery(a(), { search: 'Phase 2 Storefront' }).expect(200);
    expect(byName.body.total).toBe(5);

    const byDomain = await listQuery(a(), { search: 'phase2-storefront.example.test' }).expect(200);
    expect(byDomain.body.total).toBe(5);

    const empty = await listQuery(a(), { search: 'no-such-request' }).expect(200);
    expect(empty.body.total).toBe(0);
    expect(empty.body.items).toEqual([]);
  });

  it('applies website, status, action, severity, method and service filters', async () => {
    const byWebsite = await listQuery(a(), { websiteId: state.websiteId! }).expect(200);
    expect(byWebsite.body.total).toBe(5);

    const byStatus = await listQuery(a(), { status: 403 }).expect(200);
    expect(byStatus.body.items.map((row: { requestId: string }) => row.requestId)).toEqual([
      'req-search-beta',
    ]);

    const byAction = await listQuery(a(), { action: ActivityAction.BLOCKED }).expect(200);
    expect(byAction.body.total).toBe(1);

    const bySeverity = await listQuery(a(), { severity: EventSeverity.HIGH }).expect(200);
    expect(bySeverity.body.total).toBe(1);

    const byMethod = await listQuery(a(), { method: 'post' }).expect(200);
    expect(byMethod.body.total).toBe(1);
    expect(byMethod.body.items[0].requestId).toBe('req-search-beta');

    const byService = await listQuery(a(), { respondingService: 'shieldx-waf' }).expect(200);
    expect(byService.body.total).toBe(1);

    const combined = await listQuery(a(), {
      websiteId: state.websiteId!,
      action: ActivityAction.BLOCKED,
      method: 'POST',
    }).expect(200);
    expect(combined.body.total).toBe(1);
  });

  it('resolves date presets server-side and lets explicit dates take precedence', async () => {
    const last24h = await listQuery(a(), { range: '24h' }).expect(200);
    const last24hIds = last24h.body.items.map((row: { requestId: string }) => row.requestId);
    expect(last24hIds).toContain('req-today');
    expect(last24hIds).toContain('req-search-alpha');
    expect(last24hIds).not.toContain('req-search-beta');

    const last7d = await listQuery(a(), { range: '7d' }).expect(200);
    const last7dIds = last7d.body.items.map((row: { requestId: string }) => row.requestId);
    expect(last7dIds).toContain('req-search-beta');
    expect(last7dIds).not.toContain('req-search-gamma');

    const last30d = await listQuery(a(), { range: '30d' }).expect(200);
    const last30dIds = last30d.body.items.map((row: { requestId: string }) => row.requestId);
    expect(last30dIds).toContain('req-search-gamma');
    expect(last30dIds).not.toContain('req-search-delta');

    const today = await listQuery(a(), { range: 'today' }).expect(200);
    const todayIds = today.body.items.map((row: { requestId: string }) => row.requestId);
    expect(todayIds).toContain('req-today');
    expect(todayIds).not.toContain('req-search-delta');

    const explicit = await listQuery(a(), {
      range: '30d',
      from: new Date(Date.now() - 10 * DAY).toISOString(),
      to: new Date().toISOString(),
    }).expect(200);
    const explicitIds = explicit.body.items.map((row: { requestId: string }) => row.requestId);
    expect(explicitIds).toContain('req-search-beta');
    expect(explicitIds).not.toContain('req-search-gamma');
  });

  it('rejects an unknown range preset', async () => {
    const invalid = await listQuery(a(), { range: 'last-year' }).expect(422);
    expect(invalid.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('returns the full detail with the related security event and incident', async () => {
    const detail = await a().agent.get(activityUrl(a(), `/${state.alphaId}`)).expect(200);
    expect(detail.body.requestId).toBe('req-search-alpha');
    expect(detail.body.eventId).toBe(EVENT_ALPHA);
    expect(detail.body.occurredAt).toBeTruthy();
    expect(detail.body.securityEvent).toMatchObject({
      eventId: EVENT_ALPHA,
      gatewayId: 'gateway-phase2',
      category: 'Access',
      action: EventAction.ALLOW,
      severity: EventSeverity.LOW,
    });
    expect(detail.body.incident).toMatchObject({
      id: state.incidentId,
      incidentNumber: 'INC-900001',
    });
    expect(detail.body.incidentLinkedAt).toBeTruthy();
    expect(detail.body.metadata.gatewayId).toBe('gateway-phase2');
  });

  it('returns 404 for an unknown id and for another tenant record', async () => {
    await a()
      .agent.get(activityUrl(a(), '/00000000-0000-4000-8000-000000000000'))
      .expect(404);
    await b().agent.get(activityUrl(b(), `/${state.alphaId}`)).expect(404);
  });

  it('isolates tenants in the list response', async () => {
    const otherList = await listQuery(b(), {}).expect(200);
    expect(otherList.body.total).toBe(1);
    expect(otherList.body.items[0].requestId).toBe('req-other-org');
    expect(otherList.body.items[0].eventId).toBe(EVENT_OTHER);
  });

  it('requires authentication and the security_event:read permission', async () => {
    await request(server()).get(activityUrl(a())).expect(401);

    const forbidden = await state.executive!.agent.get(activityUrl(a())).expect(403);
    expect(forbidden.body.error.code).toBe('FORBIDDEN');
  });
});
