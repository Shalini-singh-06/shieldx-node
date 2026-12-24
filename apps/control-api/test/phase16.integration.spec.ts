import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import {
  createPrismaClient,
  EventSeverity,
  IncidentAssignmentType,
  IncidentPriority,
  IncidentReportStatus,
  IncidentStatus,
  IncidentTaskStatus,
  MembershipRole,
  type PrismaClient,
} from '@shieldx/database';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { IncidentsService } from '../src/incidents/incidents.service';
import { resetTestData } from './support/test-database';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';

type Agent = ReturnType<typeof request.agent>;
const PASSWORD = 'LocalOnlyPass123!';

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
let evidenceDir: string;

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
  await registerVerifiedUser(email, 'Phase 16 Member');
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

function incidentUrl(session: Session, suffix = '') {
  return `/api/organizations/${session.organizationId}/incidents${suffix}`;
}

beforeAll(async () => {
  evidenceDir = await mkdtemp(path.join(tmpdir(), 'shieldx-phase16-evidence-'));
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
    SECURITY_HEALTH_REFRESH_ENABLED: 'false',
    INCIDENT_SLA_SWEEP_ENABLED: 'false',
    INCIDENT_EVIDENCE_DIR: evidenceDir,
    INCIDENT_EVIDENCE_SIGNING_SECRET: 'phase16-test-evidence-secret',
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
  if (evidenceDir) {
    await rm(evidenceDir, { recursive: true, force: true });
  }
});

jest.setTimeout(120_000);

describe('Phase 16 incident management API', () => {
  const state: {
    a?: Session;
    b?: Session;
    analyst?: Member;
    viewer?: Member;
    manager?: Member;
    executive?: Member;
    openIncidentId?: string;
    resolvedIncidentId?: string;
    reportId?: string;
    evidenceId?: string;
    structuralId?: string;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('owner-a@example.test', 'Phase 16 Org A');
    state.b = await bootstrapOwner('owner-b@example.test', 'Phase 16 Org B');
    state.analyst = await inviteMember(
      state.a,
      'analyst-a@example.test',
      MembershipRole.SECURITY_ANALYST,
    );
    state.viewer = await inviteMember(
      state.a,
      'viewer-a@example.test',
      MembershipRole.READ_ONLY_VIEWER,
    );
    state.manager = await inviteMember(
      state.a,
      'manager-a@example.test',
      MembershipRole.SECURITY_MANAGER,
    );
    state.executive = await inviteMember(
      state.a,
      'executive-a@example.test',
      MembershipRole.EXECUTIVE,
    );
  }, 120_000);

  it('creates incidents with sequential unique numbers and SLA targets', async () => {
    const first = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Suspicious login burst', description: 'Repeated failures' })
      .expect(201);
    const second = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'WAF rule anomaly', description: 'Unexpected allow' })
      .expect(201);

    expect(first.body.status).toBe(IncidentStatus.OPEN);
    expect(first.body.severity).toBe(EventSeverity.MEDIUM);
    expect(first.body.priority).toBe(IncidentPriority.P3);
    expect(first.body.incidentNumber).toMatch(/^INC-\d{6}$/);
    expect(second.body.incidentNumber).not.toBe(first.body.incidentNumber);
    expect(Number(second.body.incidentNumber.slice(4))).toBe(
      Number(first.body.incidentNumber.slice(4)) + 1,
    );
    expect(first.body.sla.policy.resolveMinutes).toBe(1440);
    expect(first.body.sla.acknowledgementDueAt).toBeTruthy();
    state.openIncidentId = first.body.id;
  });

  it('prevents duplicate detections through the dedup key', async () => {
    await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Duplicate probe', dedupKey: 'det-2026-0001' })
      .expect(201);
    const duplicate = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Duplicate probe again', dedupKey: 'det-2026-0001' })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');
  });

  it('assigns, reassigns and records assignment history', async () => {
    await a()
      .agent.post(incidentUrl(a(), `/${state.openIncidentId}/assign`))
      .set('x-csrf-token', a().csrf)
      .send({ assigneeId: state.analyst!.userId, assignmentType: IncidentAssignmentType.PRIMARY })
      .expect(200);

    const reassigned = await a()
      .agent.post(incidentUrl(a(), `/${state.openIncidentId}/assign`))
      .set('x-csrf-token', a().csrf)
      .send({
        assigneeId: state.manager!.userId,
        assignmentType: IncidentAssignmentType.PRIMARY,
        note: 'Escalated to duty manager',
      })
      .expect(200);
    expect(reassigned.body.assignedToId).toBe(state.manager!.userId);

    await a()
      .agent.post(incidentUrl(a(), `/${state.openIncidentId}/assign`))
      .set('x-csrf-token', a().csrf)
      .send({ assigneeId: state.analyst!.userId, assignmentType: IncidentAssignmentType.COLLABORATOR })
      .expect(200);

    const history = await a()
      .agent.get(incidentUrl(a(), `/${state.openIncidentId}/assignments`))
      .expect(200);
    expect(history.body.length).toBeGreaterThanOrEqual(3);
    expect(history.body[0].assignmentType).toBe(IncidentAssignmentType.COLLABORATOR);
    // Reassignment never replaces the primary owner with a collaborator.
    const detail = await a()
      .agent.get(incidentUrl(a(), `/${state.openIncidentId}`))
      .expect(200);
    expect(detail.body.assignedToId).toBe(state.manager!.userId);
  });

  it('requires reasons for severity and priority changes and audits them', async () => {
    await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/severity`))
      .set('x-csrf-token', a().csrf)
      .send({ severity: EventSeverity.HIGH })
      .expect(422);

    const escalated = await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/severity`))
      .set('x-csrf-token', a().csrf)
      .send({ severity: EventSeverity.HIGH, reason: 'Confirmed credential stuffing pattern' })
      .expect(200);
    expect(escalated.body.severity).toBe(EventSeverity.HIGH);

    const reprioritised = await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/priority`))
      .set('x-csrf-token', a().csrf)
      .send({ priority: IncidentPriority.P1, reason: 'Customer-facing auth outage risk' })
      .expect(200);
    expect(reprioritised.body.priority).toBe(IncidentPriority.P1);

    const audit = await a()
      .agent.get(`/api/organizations/${a().organizationId}/audit-logs`)
      .query({ action: 'incident.severity_changed' })
      .expect(200);
    expect(audit.body.total).toBeGreaterThanOrEqual(1);
  });

  it('enforces backend-validated status transitions and resolution fields', async () => {
    const missing = await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentStatus.RESOLVED })
      .expect(400);
    expect(missing.body.error.code).toBe('VALIDATION_ERROR');

    const acknowledged = await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentStatus.ACKNOWLEDGED })
      .expect(200);
    expect(acknowledged.body.status).toBe(IncidentStatus.ACKNOWLEDGED);
    expect(acknowledged.body.acknowledgedAt).toBeTruthy();

    const resolved = await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({
        status: IncidentStatus.RESOLVED,
        resolutionSummary: 'Blocked source range and reset affected credentials',
        rootCause: 'Credential stuffing against the login endpoint',
        actionsTaken: 'WAF rule added, accounts locked, passwords rotated',
        remainingRisks: 'Users may reuse breached passwords elsewhere',
        responsibleAnalystId: state.analyst!.userId,
      })
      .expect(200);
    expect(resolved.body.status).toBe(IncidentStatus.RESOLVED);
    expect(resolved.body.resolutionSummary).toContain('Blocked source range');
    expect(resolved.body.resolvedById).toBe(state.analyst!.userId);
    state.resolvedIncidentId = resolved.body.id;

    const invalid = await a()
      .agent.patch(incidentUrl(a(), `/${state.resolvedIncidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentStatus.INVESTIGATING })
      .expect(409);
    expect(invalid.body.error.code).toBe('CONFLICT');
  });

  it('keeps incidents isolated between organizations', async () => {
    await b()
      .agent.get(incidentUrl(b(), `/${state.openIncidentId}`))
      .expect(404);
    await b()
      .agent.patch(incidentUrl(b(), `/${state.openIncidentId}/status`))
      .set('x-csrf-token', b().csrf)
      .send({ status: IncidentStatus.ACKNOWLEDGED })
      .expect(404);
    const list = await b().agent.get(incidentUrl(b())).expect(200);
    expect(list.body.total).toBe(0);
  });

  it('enforces role-based permissions', async () => {
    await state.viewer!.agent
      .post(incidentUrl(a()))
      .set('x-csrf-token', state.viewer!.csrf)
      .send({ title: 'Viewer should not create' })
      .expect(403);

    await state.executive!.agent
      .post(incidentUrl(a()))
      .set('x-csrf-token', state.executive!.csrf)
      .send({ title: 'Executive should not create' })
      .expect(403);

    const analystResolved = await state.analyst!.agent
      .post(incidentUrl(a()))
      .set('x-csrf-token', state.analyst!.csrf)
      .send({ title: 'Analyst-created incident', severity: EventSeverity.LOW })
      .expect(201);
    await state.analyst!.agent
      .patch(incidentUrl(a(), `/${analystResolved.body.id}/status`))
      .set('x-csrf-token', state.analyst!.csrf)
      .send({
        status: IncidentStatus.RESOLVED,
        resolutionSummary: 'Analyst validated and resolved the alert',
        actionsTaken: 'Reviewed logs and confirmed benign configuration change',
      })
      .expect(200);
    // Analysts cannot close incidents.
    await state.analyst!.agent
      .patch(incidentUrl(a(), `/${analystResolved.body.id}/status`))
      .set('x-csrf-token', state.analyst!.csrf)
      .send({ status: IncidentStatus.CLOSED })
      .expect(403);
    // A manager can close.
    const closed = await state.manager!.agent
      .patch(incidentUrl(a(), `/${analystResolved.body.id}/status`))
      .set('x-csrf-token', state.manager!.csrf)
      .send({ status: IncidentStatus.CLOSED })
      .expect(200);
    expect(closed.body.status).toBe(IncidentStatus.CLOSED);

    // Executives have read-only visibility.
    await state.executive!.agent.get(incidentUrl(a())).expect(200);
  });

  it('stores evidence privately and requires signed links for access', async () => {
    const content = Buffer.from('triage log: source 203.0.113.9 blocked', 'utf8');
    const uploaded = await a()
      .agent.post(incidentUrl(a(), `/${state.resolvedIncidentId}/evidence`))
      .set('x-csrf-token', a().csrf)
      .send({
        fileName: 'triage.log',
        contentType: 'text/plain',
        sizeBytes: content.length,
        contentBase64: content.toString('base64'),
        retentionDays: 30,
        description: 'Gateway triage excerpt',
      })
      .expect(201);
    expect(uploaded.body.status).toBe('AVAILABLE');
    expect(uploaded.body.checksum).toMatch(/^[a-f0-9]{64}$/);
    state.evidenceId = uploaded.body.id;

    // Quarantined content cannot be linked or downloaded.
    const quarantined = await a()
      .agent.post(incidentUrl(a(), `/${state.resolvedIncidentId}/evidence`))
      .set('x-csrf-token', a().csrf)
      .send({
        fileName: 'secrets.txt',
        contentType: 'text/plain',
        sizeBytes: 64,
        contentBase64: Buffer.from('password: SuperSecretValue123').toString('base64'),
      })
      .expect(201);
    expect(quarantined.body.status).toBe('QUARANTINED');
    await a()
      .agent.post(
        incidentUrl(a(), `/${state.resolvedIncidentId}/evidence/${quarantined.body.id}/link`),
      )
      .set('x-csrf-token', a().csrf)
      .expect(403);

    // Active content is rejected outright.
    await a()
      .agent.post(incidentUrl(a(), `/${state.resolvedIncidentId}/evidence`))
      .set('x-csrf-token', a().csrf)
      .send({
        fileName: 'payload.exe',
        contentType: 'application/octet-stream',
        sizeBytes: 32,
        contentBase64: Buffer.from('MZ fake executable payload').toString('base64'),
      })
      .expect(400);

    const link = await a()
      .agent.post(
        incidentUrl(a(), `/${state.resolvedIncidentId}/evidence/${state.evidenceId}/link`),
      )
      .set('x-csrf-token', a().csrf)
      .expect(200);
    const parsed = new URL(link.body.url, 'http://localhost');
    const download = await a()
      .agent.get(parsed.pathname + parsed.search)
      .buffer(true)
      .parse((response, callback) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () => callback(null, Buffer.concat(chunks)));
      })
      .expect(200);
    expect(download.headers['x-content-sha256']).toBe(uploaded.body.checksum);
    expect(Buffer.from(download.body).toString('utf8')).toContain('203.0.113.9');

    // Tampered tokens are rejected.
    await a()
      .agent.get(
        incidentUrl(
          a(),
          `/${state.resolvedIncidentId}/evidence/${state.evidenceId}/content?expires=${parsed.searchParams.get(
            'expires',
          )}&token=deadbeef`,
        ),
      )
      .expect(403);

    // Viewers cannot upload or download evidence.
    await state.viewer!.agent
      .post(incidentUrl(a(), `/${state.resolvedIncidentId}/evidence`))
      .set('x-csrf-token', state.viewer!.csrf)
      .send({
        fileName: 'viewer.txt',
        contentType: 'text/plain',
        sizeBytes: 4,
        contentBase64: Buffer.from('nope').toString('base64'),
      })
      .expect(403);
    await state.viewer!.agent.get(parsed.pathname + parsed.search).expect(403);

    const list = await a()
      .agent.get(incidentUrl(a(), `/${state.resolvedIncidentId}/evidence`))
      .expect(200);
    expect(list.body.total).toBeGreaterThanOrEqual(2);
  });

  it('keeps the timeline append-only and hash-chain verified', async () => {
    const detail = await a()
      .agent.get(incidentUrl(a(), `/${state.openIncidentId}`))
      .expect(200);
    expect(detail.body.timeline.length).toBeGreaterThan(3);
    expect(detail.body.timelineIntegrity.verified).toBe(true);
    expect(detail.body.timelineIntegrity.checked).toBe(detail.body.timeline.length);

    const rows = await admin.$queryRawUnsafe<Array<{ id: string }>>(
      `SELECT id FROM "incident_timeline" WHERE "incidentId" = $1::uuid ORDER BY "occurredAt" ASC LIMIT 1`,
      state.openIncidentId,
    );
    const firstTimelineId = rows[0]!.id;
    await expect(
      admin.$executeRawUnsafe(
        `UPDATE "incident_timeline" SET "message" = 'tampered' WHERE id = $1::uuid`,
        firstTimelineId,
      ),
    ).rejects.toThrow(/append-only/);
    await expect(
      admin.$executeRawUnsafe(
        `DELETE FROM "incident_timeline" WHERE id = $1::uuid`,
        firstTimelineId,
      ),
    ).rejects.toThrow(/append-only/);

    // The deletion attempt must not have altered the verified chain.
    const after = await a()
      .agent.get(incidentUrl(a(), `/${state.openIncidentId}/timeline`))
      .expect(200);
    expect(after.body.integrity.verified).toBe(true);
  });

  it('applies configurable SLA policies with validation', async () => {
    const defaults = await a()
      .agent.get(incidentUrl(a(), '/sla-policies'))
      .expect(200);
    expect(defaults.body).toHaveLength(4);
    const p1 = defaults.body.find((row: { priority: string }) => row.priority === 'P1');
    expect(p1.ackMinutes).toBe(15);
    expect(p1.resolveMinutes).toBe(240);

    await a()
      .agent.patch(incidentUrl(a(), '/sla-policies'))
      .set('x-csrf-token', a().csrf)
      .send({ policies: [{ priority: 'P1', ackMinutes: 90, resolveMinutes: 60, enabled: true }] })
      .expect(400);

    await a()
      .agent.patch(incidentUrl(a(), '/sla-policies'))
      .set('x-csrf-token', a().csrf)
      .send({ policies: [{ priority: 'P1', ackMinutes: 5, resolveMinutes: 60, enabled: true }] })
      .expect(200);

    const detectedAt = new Date(Date.now() - 60 * 60_000);
    const incident = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({
        title: 'P1 SLA verification incident',
        priority: IncidentPriority.P1,
        severity: EventSeverity.CRITICAL,
        detectedAt: detectedAt.toISOString(),
      })
      .expect(201);
    expect(incident.body.sla.policy.ackMinutes).toBe(5);
    expect(incident.body.sla.policy.resolveMinutes).toBe(60);
    expect(new Date(incident.body.sla.acknowledgementDueAt).getTime()).toBe(
      detectedAt.getTime() + 5 * 60_000,
    );
    expect(new Date(incident.body.sla.resolutionDueAt).getTime()).toBe(
      detectedAt.getTime() + 60 * 60_000,
    );
    expect(incident.body.sla.acknowledgementBreached).toBe(true);
  });

  it('sweeps SLA clocks for approaching and breach notifications exactly once', async () => {
    await a()
      .agent.patch(incidentUrl(a(), '/sla-policies'))
      .set('x-csrf-token', a().csrf)
      .send({ policies: [{ priority: 'P2', ackMinutes: 10, resolveMinutes: 20, enabled: true }] })
      .expect(200);

    const approachingIncident = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({
        title: 'SLA approaching sweep incident',
        priority: IncidentPriority.P2,
        severity: EventSeverity.MEDIUM,
        detectedAt: new Date(Date.now() - 9 * 60_000).toISOString(),
      })
      .expect(201);

    const breachedIncident = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({
        title: 'SLA breached sweep incident',
        priority: IncidentPriority.P2,
        severity: EventSeverity.HIGH,
        detectedAt: new Date(Date.now() - 45 * 60_000).toISOString(),
      })
      .expect(201);

    const service = app.get(IncidentsService);
    const first = await service.sweepSla(a().organizationId);
    expect(first.approaching).toBeGreaterThanOrEqual(2);
    expect(first.breached).toBeGreaterThanOrEqual(2);

    const notifications = await a()
      .agent.get(incidentUrl(a(), '/notifications?limit=100'))
      .expect(200);
    const rows = notifications.body.items as Array<{
      incidentId: string;
      event: string;
      dedupeKey: string;
      payload: { simulated?: boolean };
    }>;
    const keysFor = (incidentId: string) =>
      rows.filter((row) => row.incidentId === incidentId).map((row) => row.dedupeKey);

    const approachingKeys = keysFor(approachingIncident.body.id);
    expect(approachingKeys).toEqual(
      expect.arrayContaining([
        expect.stringContaining(':sla:approaching:ack:'),
        expect.stringContaining(':sla:approaching:resolve:'),
      ]),
    );
    const breachedKeys = keysFor(breachedIncident.body.id);
    expect(breachedKeys).toEqual(
      expect.arrayContaining([
        expect.stringContaining(':sla:breach:ack:'),
        expect.stringContaining(':sla:breach:resolve:'),
      ]),
    );
    expect(rows.every((row) => row.payload.simulated === true)).toBe(true);

    const breachedDetail = await a()
      .agent.get(incidentUrl(a(), `/${breachedIncident.body.id}`))
      .expect(200);
    expect(breachedDetail.body.slaAckBreachedAt).toBeTruthy();
    expect(breachedDetail.body.slaResolveBreachedAt).toBeTruthy();
    const ackBreachedAt = breachedDetail.body.slaAckBreachedAt as string;

    // The sweep is idempotent: a second pass adds no notifications and does
    // not move the persisted breach timestamps.
    const second = await service.sweepSla(a().organizationId);
    expect(second).toEqual({ approaching: 0, breached: 0 });

    const after = await a()
      .agent.get(incidentUrl(a(), '/notifications?limit=100'))
      .expect(200);
    expect(after.body.total).toBe(notifications.body.total);

    const afterDetail = await a()
      .agent.get(incidentUrl(a(), `/${breachedIncident.body.id}`))
      .expect(200);
    expect(afterDetail.body.slaAckBreachedAt).toBe(ackBreachedAt);
  });

  it('generates, reviews, approves and exports post-incident reports', async () => {
    // Reports cannot be generated before resolution.
    const unresolved = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Still-open report guard incident' })
      .expect(201);
    await a()
      .agent.post(incidentUrl(a(), `/${unresolved.body.id}/reports`))
      .set('x-csrf-token', a().csrf)
      .send({})
      .expect(409);

    const report = await a()
      .agent.post(incidentUrl(a(), `/${state.resolvedIncidentId}/reports`))
      .set('x-csrf-token', a().csrf)
      .send({
        executiveSummary: 'Credential stuffing was contained within the SLA window.',
        lessonsLearned: 'Alerting for distributed credential stuffing was slow.',
        preventiveRecommendations: 'Add behavioural rate limiting on the login endpoint.',
      })
      .expect(201);
    expect(report.body.status).toBe(IncidentReportStatus.DRAFT);
    state.reportId = report.body.id;

    const review = await a()
      .agent.patch(incidentUrl(a(), `/reports/${state.reportId}/decision`))
      .set('x-csrf-token', a().csrf)
      .send({ decision: 'IN_REVIEW' })
      .expect(200);
    expect(review.body.status).toBe(IncidentReportStatus.IN_REVIEW);

    // The reviewer cannot approve their own report.
    await a()
      .agent.patch(incidentUrl(a(), `/reports/${state.reportId}/decision`))
      .set('x-csrf-token', a().csrf)
      .send({ decision: 'APPROVED' })
      .expect(403);

    const approved = await state.manager!.agent
      .patch(incidentUrl(a(), `/reports/${state.reportId}/decision`))
      .set('x-csrf-token', state.manager!.csrf)
      .send({ decision: 'APPROVED', note: 'Reviewed with the SOC lead' })
      .expect(200);
    expect(approved.body.status).toBe(IncidentReportStatus.APPROVED);

    const finalized = await state.manager!.agent
      .patch(incidentUrl(a(), `/reports/${state.reportId}/decision`))
      .set('x-csrf-token', state.manager!.csrf)
      .send({ decision: 'FINALIZED' })
      .expect(200);
    expect(finalized.body.status).toBe(IncidentReportStatus.FINALIZED);

    await state.manager!.agent
      .patch(incidentUrl(a(), `/reports/${state.reportId}/decision`))
      .set('x-csrf-token', state.manager!.csrf)
      .send({ decision: 'FINALIZED' })
      .expect(409);

    const csv = await a()
      .agent.get(incidentUrl(a(), `/reports/${state.reportId}/export`))
      .query({ format: 'csv' })
      .expect(200);
    expect(csv.headers['content-type']).toContain('text/csv');
    expect(csv.text.length).toBeGreaterThan(50);

    const pdf = await a()
      .agent.get(incidentUrl(a(), `/reports/${state.reportId}/export`))
      .query({ format: 'pdf' })
      .buffer(true)
      .parse((response, callback) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () => callback(null, Buffer.concat(chunks)));
      })
      .expect(200);
    expect(pdf.headers['content-type']).toContain('application/pdf');
    expect((pdf.body as Buffer).subarray(0, 5).toString('latin1')).toBe('%PDF-');
  });

  it('tracks notification delivery and supports retries', async () => {
    const critical = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({
        title: 'Critical exposure notification test',
        severity: EventSeverity.CRITICAL,
        priority: IncidentPriority.P1,
      })
      .expect(201);

    const notifications = await a()
      .agent.get(incidentUrl(a(), '/notifications'))
      .expect(200);
    expect(notifications.body.total).toBeGreaterThanOrEqual(4);
    const rows = notifications.body.items.filter(
      (row: { incidentId: string }) => row.incidentId === critical.body.id,
    );
    expect(rows.length).toBeGreaterThanOrEqual(4);
    expect(rows.every((row: { payload: { simulated?: boolean } }) => row.payload.simulated)).toBe(
      true,
    );

    // Members without notification-manage permission must not see delivery
    // targets or payloads.
    const redacted = await state.viewer!.agent
      .get(incidentUrl(a(), '/notifications'))
      .expect(200);
    expect(redacted.body.items.length).toBeGreaterThan(0);
    expect(
      redacted.body.items.every(
        (row: { recipient: string; payload: unknown }) =>
          row.recipient === 'redacted' && row.payload === null,
      ),
    ).toBe(true);

    await a()
      .agent.post(incidentUrl(a(), '/notifications/retry'))
      .set('x-csrf-token', a().csrf)
      .send({ ids: rows.slice(0, 2).map((row: { id: string }) => row.id) })
      .expect(200);
  });

  it('reopens resolved incidents with a reason and extends the SLA', async () => {
    await a()
      .agent.patch(incidentUrl(a(), `/${state.resolvedIncidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentStatus.REOPENED })
      .expect(400);

    const before = await a()
      .agent.get(incidentUrl(a(), `/${state.resolvedIncidentId}`))
      .expect(200);
    const dueBefore = new Date(before.body.sla.resolutionDueAt).getTime();

    const reopened = await a()
      .agent.patch(incidentUrl(a(), `/${state.resolvedIncidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({
        status: IncidentStatus.REOPENED,
        reason: 'New related login failures observed',
      })
      .expect(200);
    expect(reopened.body.status).toBe(IncidentStatus.REOPENED);
    expect(reopened.body.reopenCount).toBe(1);
    expect(reopened.body.resolvedAt).toBeNull();
    expect(new Date(reopened.body.sla.resolutionDueAt).getTime()).toBeGreaterThanOrEqual(dueBefore);
  });

  it('links and merges incidents while preserving history', async () => {
    const left = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Link source incident' })
      .expect(201);
    const right = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Link target incident' })
      .expect(201);

    const linked = await a()
      .agent.post(incidentUrl(a(), `/${left.body.id}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: right.body.id, relationType: 'LINK', reason: 'Same actor' })
      .expect(201);
    expect(linked.body.length).toBeGreaterThanOrEqual(1);
    const reciprocal = await a()
      .agent.get(incidentUrl(a(), `/${right.body.id}`))
      .expect(200);
    expect(
      reciprocal.body.relationsFrom.some(
        (relation: { relatedIncidentId: string }) => relation.relatedIncidentId === left.body.id,
      ),
    ).toBe(true);

    const merged = await a()
      .agent.post(incidentUrl(a(), `/${left.body.id}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: right.body.id, relationType: 'MERGE', reason: 'Duplicate cause' })
      .expect(201);
    expect(merged.body.some((relation: { relationType: string }) => relation.relationType === 'MERGE')).toBe(
      true,
    );
    const source = await a()
      .agent.get(incidentUrl(a(), `/${left.body.id}`))
      .expect(200);
    expect(source.body.status).toBe(IncidentStatus.CLOSED);
    expect(source.body.mergedIntoId).toBe(right.body.id);
  });

  it('records acknowledgement when an open incident is triaged directly', async () => {
    const created = await a()
      .agent.post(incidentUrl(a()))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Directly triaged incident' })
      .expect(201);
    expect(created.body.acknowledgedAt).toBeNull();

    const investigating = await a()
      .agent.patch(incidentUrl(a(), `/${created.body.id}/status`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentStatus.INVESTIGATING })
      .expect(200);
    expect(investigating.body.status).toBe(IncidentStatus.INVESTIGATING);
    expect(investigating.body.acknowledgedAt).toBeTruthy();
  });

  it('guards duplicate links and invalid merge relationships', async () => {
    const makeIncident = async (title: string) => {
      const response = await a()
        .agent.post(incidentUrl(a()))
        .set('x-csrf-token', a().csrf)
        .send({ title })
        .expect(201);
      return response.body.id as string;
    };

    const x = await makeIncident('Link guard X');
    const y = await makeIncident('Link guard Y');
    const z = await makeIncident('Link guard Z');

    await a()
      .agent.post(incidentUrl(a(), `/${x}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: y, relationType: 'LINK', reason: 'Initial link' })
      .expect(201);

    const duplicate = await a()
      .agent.post(incidentUrl(a(), `/${y}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: x, relationType: 'LINK', reason: 'Reciprocal duplicate' })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');

    const self = await a()
      .agent.post(incidentUrl(a(), `/${x}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: x, relationType: 'LINK', reason: 'Self link' })
      .expect(400);
    expect(self.body.error.code).toBe('VALIDATION_ERROR');

    await a()
      .agent.post(incidentUrl(a(), `/${x}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: z, relationType: 'MERGE', reason: 'Duplicate root cause' })
      .expect(201);

    const remergeSource = await a()
      .agent.post(incidentUrl(a(), `/${x}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: y, relationType: 'MERGE', reason: 'Merge again' })
      .expect(409);
    expect(remergeSource.body.error.code).toBe('CONFLICT');

    const mergeIntoMerged = await a()
      .agent.post(incidentUrl(a(), `/${y}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: x, relationType: 'MERGE', reason: 'Target already merged' })
      .expect(409);
    expect(mergeIntoMerged.body.error.code).toBe('CONFLICT');

    const closedSource = await makeIncident('Link guard closed source');
    const target = await makeIncident('Link guard target');
    await a()
      .agent.patch(incidentUrl(a(), `/${closedSource}/status`))
      .set('x-csrf-token', a().csrf)
      .send({
        status: IncidentStatus.RESOLVED,
        resolutionSummary: 'Resolved to validate merge guard',
        actionsTaken: 'No action required for guard coverage',
        responsibleAnalystId: state.analyst!.userId,
      })
      .expect(200);
    await a()
      .agent.patch(incidentUrl(a(), `/${closedSource}/status`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentStatus.CLOSED, reason: 'Closing to validate merge guard' })
      .expect(200);

    const mergeClosed = await a()
      .agent.post(incidentUrl(a(), `/${closedSource}/relations`))
      .set('x-csrf-token', a().csrf)
      .send({ relatedIncidentId: target, relationType: 'MERGE', reason: 'Closed source merge' })
      .expect(409);
    expect(mergeClosed.body.error.code).toBe('CONFLICT');
  });

  it('manages remediation tasks with completion evidence', async () => {
    const task = await a()
      .agent.post(incidentUrl(a(), `/${state.openIncidentId}/tasks`))
      .set('x-csrf-token', a().csrf)
      .send({
        title: 'Add login rate limiting',
        ownerId: state.analyst!.userId,
        priority: IncidentPriority.P2,
        dueAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      })
      .expect(201);

    await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/tasks/${task.body.id}`))
      .set('x-csrf-token', a().csrf)
      .send({ status: IncidentTaskStatus.COMPLETED })
      .expect(400);

    const completed = await a()
      .agent.patch(incidentUrl(a(), `/${state.openIncidentId}/tasks/${task.body.id}`))
      .set('x-csrf-token', a().csrf)
      .send({
        status: IncidentTaskStatus.COMPLETED,
        completionEvidence: 'Deployed rate-limit rule in staging and verified throttling',
      })
      .expect(200);
    expect(completed.body.status).toBe(IncidentTaskStatus.COMPLETED);
    expect(completed.body.completedAt).toBeTruthy();
  });

  it('reports analytics that match the stored incidents', async () => {
    const list = await a()
      .agent.get(incidentUrl(a()))
      .query({ limit: 100 })
      .expect(200);
    const analytics = await a()
      .agent.get(incidentUrl(a(), '/analytics'))
      .expect(200);
    expect(analytics.body.totals.all).toBe(list.body.total);
    expect(analytics.body.totals.active).toBeGreaterThanOrEqual(1);
    expect(analytics.body.byStatus[IncidentStatus.RESOLVED] ?? 0).toBeGreaterThanOrEqual(0);
    expect(analytics.body.trend).toHaveLength(14);
    expect(analytics.body.mttaMs === null || typeof analytics.body.mttaMs === 'number').toBe(true);
  });
});
