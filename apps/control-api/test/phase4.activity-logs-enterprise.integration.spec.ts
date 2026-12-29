import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import {
  ActivityAction,
  createPrismaClient,
  EventSeverity,
  MembershipRole,
  type PrismaClient,
} from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { ActivityLogsService } from '../src/activity-logs/activity-logs.service';
import { resetTestData } from './support/test-database';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';

const INGEST_TOKEN = 'phase4-local-only-ingest-token-0123456789';
const PASSWORD = 'LocalOnlyPass123!';
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

type Agent = ReturnType<typeof request.agent>;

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
  await registerVerifiedUser(email, 'Phase 4 Member');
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
    GATEWAY_ALERT_SWEEP_ENABLED: 'false',
    ACTIVITY_LOG_RETENTION_ENABLED: 'false',
    // Small cap so the export truncation path is exercised without seeding
    // tens of thousands of rows.
    ACTIVITY_EXPORT_MAX_ROWS: '5',
    EVENT_INGEST_TOKEN: INGEST_TOKEN,
  });

  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  await resetTestData(admin);

  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = moduleRef.createNestApplication({ logger: false });
  configureApplication(app, app.get(ConfigService));
  await app.init();
}, 180_000);

afterAll(async () => {
  await app?.close();
  if (admin) {
    await resetTestData(admin);
    await admin.$disconnect();
  }
});

jest.setTimeout(180_000);

describe('Phase 4 activity log enterprise reporting, export and retention', () => {
  const state: {
    a?: Session;
    b?: Session;
    c?: Session;
    d?: Session;
    analyst?: Member;
    executive?: Member;
    websiteA1?: string;
    websiteA2?: string;
    websiteB1?: string;
    websiteD1?: string;
    incidentD?: string;
    oldPlainD?: string;
    oldLinkedD?: string;
    recentD?: string;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }
  function c() {
    return state.c!;
  }
  function d() {
    return state.d!;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase4-owner-a@example.test', 'Phase 4 Org A');
    state.b = await bootstrapOwner('phase4-owner-b@example.test', 'Phase 4 Org B');
    state.c = await bootstrapOwner('phase4-owner-c@example.test', 'Phase 4 Org C Empty');
    state.d = await bootstrapOwner('phase4-owner-d@example.test', 'Phase 4 Org D Retention');
    state.analyst = await inviteMember(
      state.a,
      'phase4-analyst-a@example.test',
      MembershipRole.SECURITY_ANALYST,
    );
    state.executive = await inviteMember(
      state.a,
      'phase4-executive-a@example.test',
      MembershipRole.EXECUTIVE,
    );

    const websiteA1 = await admin.website.create({
      data: {
        organizationId: a().organizationId,
        name: 'Phase 4 Storefront',
        domain: 'phase4-storefront.example.test',
        status: 'MONITORING',
      },
    });
    const websiteA2 = await admin.website.create({
      data: {
        organizationId: a().organizationId,
        name: 'Phase 4 Partner API',
        domain: 'phase4-partner.example.test',
        status: 'MONITORING',
      },
    });
    state.websiteA1 = websiteA1.id;
    state.websiteA2 = websiteA2.id;

    const websiteB1 = await admin.website.create({
      data: {
        organizationId: b().organizationId,
        name: 'Phase 4 Other Tenant',
        domain: 'phase4-other.example.test',
        status: 'MONITORING',
      },
    });
    state.websiteB1 = websiteB1.id;

    const websiteD1 = await admin.website.create({
      data: {
        organizationId: d().organizationId,
        name: 'Phase 4 Retention Site',
        domain: 'phase4-retention.example.test',
        status: 'MONITORING',
      },
    });
    state.websiteD1 = websiteD1.id;

    const now = Date.now();

    const createRow = (input: {
      organizationId: string;
      websiteId: string | null;
      requestId: string;
      requestAt: Date;
      method?: string;
      path?: string;
      statusCode?: number | null;
      action: ActivityAction;
      actionReason?: string | null;
      severity?: EventSeverity | null;
      respondingService?: string | null;
      incidentId?: string | null;
    }) =>
      admin.activityLog.create({
        data: {
          organizationId: input.organizationId,
          websiteId: input.websiteId,
          eventId: `evt-${input.requestId}`,
          requestId: input.requestId,
          method: input.method ?? 'GET',
          path: input.path ?? '/',
          requestAt: input.requestAt,
          occurredAt: input.requestAt,
          responseAt: new Date(input.requestAt.getTime() + 40),
          durationMs: 40,
          statusCode: input.statusCode === undefined ? 200 : input.statusCode,
          sourceIp: '203.0.113.7',
          severity: input.severity === undefined ? EventSeverity.LOW : input.severity,
          ruleId: null,
          action: input.action,
          actionReason: input.actionReason ?? null,
          respondingService:
            input.respondingService === undefined ? 'shieldx-gateway' : input.respondingService,
          dataSource: 'gateway',
          incidentId: input.incidentId ?? null,
          metadata: { gatewayId: 'gw-phase4-a' },
        },
      });

    // Six records spread over the last six hours so "7d" covers all of them.
    await createRow({
      organizationId: a().organizationId,
      websiteId: websiteA1.id,
      requestId: 'req-phase4-r1',
      requestAt: new Date(now - 1 * HOUR),
      action: ActivityAction.ALLOWED,
      severity: EventSeverity.LOW,
    });
    await createRow({
      organizationId: a().organizationId,
      websiteId: websiteA1.id,
      requestId: 'req-phase4-r2',
      requestAt: new Date(now - 2 * HOUR),
      method: 'POST',
      path: '/api/login',
      statusCode: 403,
      action: ActivityAction.BLOCKED,
      actionReason: 'SQL injection pattern matched CRS 942100',
      severity: EventSeverity.HIGH,
      respondingService: 'shieldx-waf',
    });
    await createRow({
      organizationId: a().organizationId,
      websiteId: websiteA2.id,
      requestId: 'req-phase4-r3',
      requestAt: new Date(now - 3 * HOUR),
      path: '/partner/orders',
      statusCode: 429,
      action: ActivityAction.CHALLENGED,
      severity: EventSeverity.MEDIUM,
    });
    await createRow({
      organizationId: a().organizationId,
      websiteId: websiteA2.id,
      requestId: 'req-phase4-r4',
      requestAt: new Date(now - 4 * HOUR),
      path: '/partner/health',
      action: ActivityAction.LOGGED,
      severity: EventSeverity.INFO,
    });
    await createRow({
      organizationId: a().organizationId,
      websiteId: websiteA1.id,
      requestId: 'req-phase4-r5',
      requestAt: new Date(now - 5 * HOUR),
      path: '/admin',
      statusCode: 500,
      action: ActivityAction.UNKNOWN,
      actionReason: '=cmd|calc',
      severity: EventSeverity.CRITICAL,
    });
    await createRow({
      organizationId: a().organizationId,
      websiteId: null,
      requestId: 'req-phase4-r6',
      requestAt: new Date(now - 6 * HOUR),
      path: '/unassigned',
      action: ActivityAction.REPORTED,
      severity: null,
      respondingService: null,
    });

    // Other tenant: exactly one row, so any leak is obvious.
    await createRow({
      organizationId: b().organizationId,
      websiteId: websiteB1.id,
      requestId: 'req-phase4-other-org',
      requestAt: new Date(now - HOUR),
      action: ActivityAction.ALLOWED,
      severity: EventSeverity.LOW,
    });

    // Retention tenant: one expired plain row, one expired incident-linked row
    // that must survive, and one recent row that is inside the window.
    const incidentD = await admin.incident.create({
      data: {
        organizationId: d().organizationId,
        websiteId: websiteD1.id,
        incidentNumber: 'INC-P4-0001',
        title: 'Retention evidence test',
        status: 'OPEN',
      },
    });
    state.incidentD = incidentD.id;

    const oldPlain = await createRow({
      organizationId: d().organizationId,
      websiteId: websiteD1.id,
      requestId: 'req-phase4-d-old-plain',
      requestAt: new Date(now - 40 * DAY),
      action: ActivityAction.ALLOWED,
    });
    const oldLinked = await createRow({
      organizationId: d().organizationId,
      websiteId: websiteD1.id,
      requestId: 'req-phase4-d-old-linked',
      requestAt: new Date(now - 40 * DAY),
      action: ActivityAction.BLOCKED,
      incidentId: incidentD.id,
    });
    const recent = await createRow({
      organizationId: d().organizationId,
      websiteId: websiteD1.id,
      requestId: 'req-phase4-d-recent',
      requestAt: new Date(now - 1 * DAY),
      action: ActivityAction.ALLOWED,
    });
    state.oldPlainD = oldPlain.id;
    state.oldLinkedD = oldLinked.id;
    state.recentD = recent.id;

    // Verified telemetry: one gateway seen through an accepted ingest batch.
    await admin.gateway.create({
      data: {
        organizationId: a().organizationId,
        gatewayId: 'gw-phase4-a',
        websiteIds: [websiteA1.id],
        lastIngestAt: new Date(now - 30_000),
        lastEventAt: new Date(now - 1 * HOUR),
        totalEventsReceived: 6,
        lastBatchId: 'batch-phase4-1',
        lastBatchAccepted: 6,
      },
    });
  }, 180_000);

  it('summarises stored records: totals, action split, severity and freshness', async () => {
    const response = await a()
      .agent.get(activityUrl(a(), '/summary'))
      .query({ range: '7d' })
      .expect(200);

    expect(response.body.timezone).toBe('UTC');
    expect(response.body.total).toBe(6);
    expect(response.body.actions).toEqual({
      ALLOWED: 1,
      BLOCKED: 1,
      REPORTED: 1,
      CHALLENGED: 1,
      LOGGED: 1,
      UNKNOWN: 1,
    });
    expect(response.body.highSeverity).toBe(2);
    expect(response.body.criticalSeverity).toBe(1);
    expect(response.body.range.from).toBeTruthy();
    expect(response.body.range.to).toBeTruthy();

    expect(response.body.websiteActivity).toHaveLength(3);
    const storefront = response.body.websiteActivity.find(
      (row: { websiteId: string }) => row.websiteId === state.websiteA1,
    );
    expect(storefront).toMatchObject({
      name: 'Phase 4 Storefront',
      domain: 'phase4-storefront.example.test',
      total: 3,
      allowed: 1,
      blocked: 1,
      challenged: 0,
      logged: 0,
      highSeverity: 2,
    });
    const partner = response.body.websiteActivity.find(
      (row: { websiteId: string }) => row.websiteId === state.websiteA2,
    );
    expect(partner).toMatchObject({ total: 2, challenged: 1, logged: 1, highSeverity: 0 });
    const unassigned = response.body.websiteActivity.find(
      (row: { websiteId: string | null }) => row.websiteId === null,
    );
    expect(unassigned).toMatchObject({ total: 1, reported: 1, highSeverity: 0 });

    expect(response.body.freshness.latestRequestAt).toBeTruthy();
    expect(response.body.freshness.oldestRequestAt).toBeTruthy();
    expect(response.body.freshness.secondsSinceLatestRequest).toBeGreaterThanOrEqual(0);
  });

  it('reuses verified gateway telemetry instead of recomputing health', async () => {
    const summary = await a()
      .agent.get(activityUrl(a(), '/summary'))
      .query({ range: '7d' })
      .expect(200);
    const gateways = await a()
      .agent.get(`/api/organizations/${a().organizationId}/gateways`)
      .expect(200);

    expect(summary.body.gatewayTelemetry.summary).toEqual(gateways.body.summary);
    expect(summary.body.gatewayTelemetry.thresholds).toEqual(gateways.body.thresholds);

    const item = summary.body.gatewayTelemetry.items.find(
      (entry: { gatewayId: string }) => entry.gatewayId === 'gw-phase4-a',
    );
    expect(item).toMatchObject({
      gatewayId: 'gw-phase4-a',
      status: 'HEALTHY',
      totalEventsReceived: 6,
    });
    expect(item.websites).toEqual([
      expect.objectContaining({ id: state.websiteA1, name: 'Phase 4 Storefront' }),
    ]);
    expect(item.freshness.telemetryAvailable).toBe(true);
  });

  it('applies the same filters to the summary as the list', async () => {
    const summary = await a()
      .agent.get(activityUrl(a(), '/summary'))
      .query({ range: '7d', action: ActivityAction.BLOCKED })
      .expect(200);
    const list = await a()
      .agent.get(activityUrl(a()))
      .query({ range: '7d', action: ActivityAction.BLOCKED })
      .expect(200);

    expect(summary.body.total).toBe(list.body.total);
    expect(summary.body.total).toBe(1);
    expect(summary.body.actions.BLOCKED).toBe(1);
    expect(summary.body.websiteActivity).toHaveLength(1);
    expect(summary.body.websiteActivity[0].blocked).toBe(1);
    expect(summary.body.highSeverity).toBe(1);
  });

  it('exports the documented CSV columns for the filtered rows', async () => {
    const response = await a()
      .agent.get(activityUrl(a(), '/export'))
      .query({ range: '7d', action: ActivityAction.BLOCKED })
      .expect(200);

    expect(response.headers['content-type']).toContain('text/csv');
    expect(response.headers['content-disposition']).toContain('attachment; filename="activity-logs-');
    expect(response.headers['x-export-row-count']).toBe('1');
    expect(response.headers['x-export-total']).toBe('1');
    expect(response.headers['x-export-truncated']).toBe('false');
    expect(response.headers['x-export-max-rows']).toBe('5');

    const text = response.text;
    expect(text.charCodeAt(0)).toBe(0xfeff);
    const lines = text.replace(/^\uFEFF/, '').trimEnd().split('\r\n');
    expect(lines[0]).toBe(
      [
        'Timestamp',
        'Website',
        'Request ID',
        'Event ID',
        'Source IP',
        'HTTP method',
        'Path',
        'Status code',
        'Action',
        'Action reason',
        'Response timestamp',
        'Duration',
        'Responding service',
        'Severity',
        'Data source',
      ].join(','),
    );
    expect(lines).toHaveLength(2);
    expect(lines[1]).toContain('req-phase4-r2');
    expect(lines[1]).toContain('Phase 4 Storefront (phase4-storefront.example.test)');
    expect(lines[1]).toContain(',403,');
    expect(lines[1]).toContain(',Blocked,');
    expect(lines[1]).toContain(',SQL injection pattern matched CRS 942100,');
    expect(lines[1]).toContain(',High,');
  });

  it('caps the export, reports truncation and guards formula cells', async () => {
    const response = await a()
      .agent.get(activityUrl(a(), '/export'))
      .query({ range: '7d' })
      .expect(200);

    expect(response.headers['x-export-row-count']).toBe('5');
    expect(response.headers['x-export-total']).toBe('6');
    expect(response.headers['x-export-truncated']).toBe('true');
    expect(response.headers['x-export-max-rows']).toBe('5');

    const text = response.text;
    const lines = text.replace(/^\uFEFF/, '').trimEnd().split('\r\n');
    expect(lines).toHaveLength(6); // header + five newest rows
    expect(text).toContain('req-phase4-r1');
    expect(text).toContain('req-phase4-r5');
    expect(text).not.toContain('req-phase4-r6');
    // The dangerous reason is stored verbatim but neutralised for spreadsheets.
    expect(text).toContain("'=cmd|calc");
  });

  it('audits every export with the applied filters and row counts', async () => {
    await a()
      .agent.get(activityUrl(a(), '/export'))
      .query({ range: '7d', action: ActivityAction.BLOCKED })
      .expect(200);

    const audit = await admin.auditLog.findFirst({
      where: { organizationId: a().organizationId, action: 'activity_logs.exported' },
      orderBy: { createdAt: 'desc' },
    });
    expect(audit).not.toBeNull();
    expect(audit!.actorId).toBe(a().userId);
    expect(audit!.resourceType).toBe('activity_log');
    expect(audit!.metadata).toMatchObject({
      rowCount: 1,
      total: 1,
      truncated: false,
      filters: { action: ActivityAction.BLOCKED, range: '7d' },
    });
  });

  it('reports the current retention window and its impact', async () => {
    const response = await a().agent.get(activityUrl(a(), '/retention')).expect(200);
    expect(response.body).toMatchObject({
      retentionDays: 90,
      minDays: 7,
      maxDays: 3650,
      totalRecords: 6,
      eligibleForPurge: 0,
      preservedIncidentLinked: 0,
      sweepEnabled: false,
      sweepMinimumDays: 7,
    });
    expect(response.body.cutoff).toBeTruthy();
    expect(response.body.oldestRecordAt).toBeTruthy();
    expect(response.body.newestRecordAt).toBeTruthy();
  });

  it('updates retention for an authorised owner and audits the change', async () => {
    const response = await d()
      .agent.patch(activityUrl(d(), '/retention'))
      .set('x-csrf-token', d().csrf)
      .send({ retentionDays: 30 })
      .expect(200);
    expect(response.body.retentionDays).toBe(30);

    const stored = await admin.organization.findUnique({
      where: { id: d().organizationId },
      select: { dataRetentionDays: true },
    });
    expect(stored?.dataRetentionDays).toBe(30);

    const audit = await admin.auditLog.findFirst({
      where: { organizationId: d().organizationId, action: 'activity_logs.retention_updated' },
    });
    expect(audit).not.toBeNull();
    expect(audit!.actorId).toBe(d().userId);
    expect(audit!.resourceId).toBe(d().organizationId);
    expect(audit!.metadata).toMatchObject({ from: 90, to: 30 });
  });

  it('rejects out-of-range retention values before storing them', async () => {
    const tooShort = await d()
      .agent.patch(activityUrl(d(), '/retention'))
      .set('x-csrf-token', d().csrf)
      .send({ retentionDays: 3 })
      .expect(422);
    expect(tooShort.body.error.code).toBe('VALIDATION_ERROR');

    const tooLong = await d()
      .agent.patch(activityUrl(d(), '/retention'))
      .set('x-csrf-token', d().csrf)
      .send({ retentionDays: 4000 })
      .expect(422);
    expect(tooLong.body.error.code).toBe('VALIDATION_ERROR');

    const stored = await admin.organization.findUnique({
      where: { id: d().organizationId },
      select: { dataRetentionDays: true },
    });
    expect(stored?.dataRetentionDays).toBe(30);
  });

  it('purges expired records but preserves incident-linked evidence', async () => {
    const service = app.get(ActivityLogsService);

    const result = await service.purgeExpired(d().organizationId);
    expect(result.retentionDays).toBe(30);
    expect(result.deleted).toBe(1);

    const remaining = await admin.activityLog.findMany({
      where: { organizationId: d().organizationId },
      select: { id: true, requestId: true },
    });
    expect(remaining.map((row) => row.requestId).sort()).toEqual([
      'req-phase4-d-old-linked',
      'req-phase4-d-recent',
    ]);
    expect(remaining.map((row) => row.id)).not.toContain(state.oldPlainD);
    expect(remaining.map((row) => row.id)).toContain(state.oldLinkedD);
    expect(remaining.map((row) => row.id)).toContain(state.recentD);

    const audit = await admin.auditLog.findFirst({
      where: { organizationId: d().organizationId, action: 'activity_logs.retention_purged' },
    });
    expect(audit).not.toBeNull();
    expect(audit!.actorId).toBeNull();
    expect(audit!.metadata).toMatchObject({ deleted: 1, retentionDays: 30 });

    // A central safety floor can only widen the window, never narrow it.
    const floored = await service.purgeExpired(d().organizationId, 3650);
    expect(floored.retentionDays).toBe(3650);
    expect(floored.deleted).toBe(0);
  });

  it('keeps exports, summaries and retention scoped to the active tenant', async () => {
    const summary = await b()
      .agent.get(activityUrl(b(), '/summary'))
      .query({ range: '7d' })
      .expect(200);
    expect(summary.body.total).toBe(1);
    expect(summary.body.websiteActivity).toHaveLength(1);
    expect(summary.body.websiteActivity[0]).toMatchObject({
      websiteId: state.websiteB1,
      name: 'Phase 4 Other Tenant',
      total: 1,
    });

    const exportResponse = await b()
      .agent.get(activityUrl(b(), '/export'))
      .query({ range: '7d' })
      .expect(200);
    expect(exportResponse.text).toContain('req-phase4-other-org');
    expect(exportResponse.text).not.toContain('req-phase4-r1');
    expect(exportResponse.headers['x-export-row-count']).toBe('1');

    const retention = await b().agent.get(activityUrl(b(), '/retention')).expect(200);
    expect(retention.body.totalRecords).toBe(1);
  });

  it('returns an empty but well-formed summary and export for an empty tenant', async () => {
    const summary = await c()
      .agent.get(activityUrl(c(), '/summary'))
      .query({ range: '7d' })
      .expect(200);
    expect(summary.body.total).toBe(0);
    expect(summary.body.actions).toEqual({
      ALLOWED: 0,
      BLOCKED: 0,
      REPORTED: 0,
      CHALLENGED: 0,
      LOGGED: 0,
      UNKNOWN: 0,
    });
    expect(summary.body.highSeverity).toBe(0);
    expect(summary.body.websiteActivity).toEqual([]);
    expect(summary.body.freshness.latestRequestAt).toBeNull();
    expect(summary.body.freshness.secondsSinceLatestRequest).toBeNull();

    const exportResponse = await c()
      .agent.get(activityUrl(c(), '/export'))
      .query({ range: '7d' })
      .expect(200);
    expect(exportResponse.headers['x-export-row-count']).toBe('0');
    expect(exportResponse.headers['x-export-truncated']).toBe('false');
    const lines = exportResponse.text.replace(/^\uFEFF/, '').trimEnd().split('\r\n');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('Timestamp,Website,Request ID');

    const retention = await c().agent.get(activityUrl(c(), '/retention')).expect(200);
    expect(retention.body.totalRecords).toBe(0);
    expect(retention.body.eligibleForPurge).toBe(0);
    expect(retention.body.oldestRecordAt).toBeNull();
    expect(retention.body.lastPurgeAt).toBeNull();
  });

  it('requires authentication and the security_event:read permission', async () => {
    await request(server()).get(activityUrl(a(), '/summary')).expect(401);
    await request(server()).get(activityUrl(a(), '/export')).expect(401);
    await request(server()).get(activityUrl(a(), '/retention')).expect(401);

    const forbiddenSummary = await state.executive!.agent
      .get(activityUrl(a(), '/summary'))
      .expect(403);
    expect(forbiddenSummary.body.error.code).toBe('FORBIDDEN');
    await state.executive!.agent.get(activityUrl(a(), '/export')).expect(403);
    await state.executive!.agent.get(activityUrl(a(), '/retention')).expect(403);
  });

  it('lets an analyst read and export but not change retention', async () => {
    await state.analyst!.agent.get(activityUrl(a(), '/summary')).expect(200);
    await state.analyst!.agent.get(activityUrl(a(), '/export')).expect(200);
    await state.analyst!.agent.get(activityUrl(a(), '/retention')).expect(200);

    const forbidden = await state.analyst!.agent
      .patch(activityUrl(a(), '/retention'))
      .set('x-csrf-token', state.analyst!.csrf)
      .send({ retentionDays: 60 })
      .expect(403);
    expect(forbidden.body.error.code).toBe('FORBIDDEN');

    const stored = await admin.organization.findUnique({
      where: { id: a().organizationId },
      select: { dataRetentionDays: true },
    });
    expect(stored?.dataRetentionDays).toBe(90);
  });

  it('does not leak another tenant through a guessed organization id', async () => {
    const response = await b()
      .agent.get(`/api/organizations/${a().organizationId}/activity-logs/summary`)
      .expect(403);
    expect(response.body.error.code).toBeDefined();
  });
});
