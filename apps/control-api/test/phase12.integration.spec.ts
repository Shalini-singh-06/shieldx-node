import { createServer, type Server } from 'node:http';
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import { DatabaseService } from '../src/database/database.service';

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
let stub: Server;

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

async function enableMfa(agent: Agent, csrf: string): Promise<string> {
  const setup = await agent.post('/api/auth/mfa/setup').set('x-csrf-token', csrf).expect(200);
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', csrf)
    .send({ code: (await import('../src/common/crypto/totp')).generateTotpCode(setup.body.secret) })
    .expect(200);
  return enabled.body.csrfToken as string;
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
  const mfaCsrf = await enableMfa(agent, signedIn);
  const switched = await agent
    .post(`/api/organizations/${organizationId}/switch`)
    .set('x-csrf-token', mfaCsrf)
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

interface StubEvent {
  id: string;
  occurredAt: string;
  category: string;
  action: string;
  severity: string;
  path: string;
}

/**
 * Deterministic stand-in for the Python AI service. It echoes supplied evidence
 * ids so the control plane can verify grounding, and returns an
 * INSUFFICIENT_EVIDENCE payload when no events were provided.
 */
function buildAnalysis(kind: string, body: Record<string, unknown>) {
  const events = (body.events as StubEvent[] | undefined) ?? [];
  const incident = body.incident as { id?: string } | undefined;
  const base = {
    id: randomUUID(),
    kind,
    summary: '',
    answer: null,
    confidence: 0,
    classifications: [] as unknown[],
    severityRecommendation: null,
    rootCauses: [] as unknown[],
    falsePositive: null,
    recommendations: [] as unknown[],
    timeline: [] as unknown[],
    evidence: [] as unknown[],
    missingEvidence: ['Security events were not supplied.'],
    caveats: ['Analysis is advisory and requires human review.'],
    injectionSignals: [] as string[],
    redactionCount: 0,
    simulated: true,
    usage: {
      inputTokens: 10,
      outputTokens: 5,
      totalTokens: 15,
      costUsd: 0,
      estimated: true,
      provider: 'local',
      model: 'local-rules-v1',
    },
    generatedAt: new Date().toISOString(),
  };

  if (events.length === 0) {
    return { ...base, status: 'INSUFFICIENT_EVIDENCE', summary: 'Insufficient evidence was supplied.' };
  }

  const first = events[0]!;
  const evidence = events.map((event) => ({
    id: event.id,
    kind: 'security_event',
    description: `${event.category} event on ${event.path}`,
    occurredAt: event.occurredAt,
    signal: event.category,
  }));
  if (incident?.id) {
    evidence.push({
      id: incident.id,
      kind: 'incident',
      description: 'Related incident',
      occurredAt: null as unknown as string,
      signal: 'incident',
    });
  }
  return {
    ...base,
    status: 'COMPLETED',
    summary: `${events.length} events were reviewed; the dominant category is ${first.category}.`,
    confidence: 0.72,
    classifications: [
      {
        category: first.category,
        confidence: 0.72,
        rationale: 'Observed repeatedly in the supplied window.',
        evidenceIds: [first.id],
      },
    ],
    severityRecommendation: {
      level: first.severity,
      confidence: 0.66,
      rationale: 'Highest observed severity.',
      evidenceIds: [first.id],
    },
    falsePositive: {
      verdict: 'LIKELY_TRUE_POSITIVE',
      confidence: 0.6,
      rationale: 'Events were blocked at high severity.',
      evidenceIds: [first.id],
    },
    recommendations: [
      {
        action: 'BLOCK_TEMPORARY',
        targetType: 'IP',
        targetRef: first.id,
        title: 'Temporarily block the source',
        rationale: 'Repeated blocked requests from the same source.',
        priority: 'high',
        confidence: 0.74,
        evidenceIds: [first.id],
        advisoryOnly: true,
        requiresHumanApproval: true,
      },
    ],
    timeline: [
      {
        occurredAt: first.occurredAt,
        title: `${first.category} observed`,
        description: `Request to ${first.path}`,
        evidenceIds: [first.id],
        significance: 'high',
      },
    ],
    evidence,
    missingEvidence: [],
  };
}

beforeAll(async () => {
  stub = createServer((incoming, response) => {
    let raw = '';
    incoming.on('data', (chunk) => {
      raw += chunk;
    });
    incoming.on('end', () => {
      if (incoming.url === '/v1/usage') {
        response
          .writeHead(200, { 'content-type': 'application/json' })
          .end(
            JSON.stringify({
              tenantId: 'stub',
              analyses: 1,
              inputTokens: 10,
              outputTokens: 5,
              totalTokens: 15,
              costUsd: 0,
              byKind: { INCIDENT_ANALYSIS: 1 },
              provider: 'local',
              simulated: true,
              notice: 'stub',
            }),
          );
        return;
      }
      const endpoint = (incoming.url ?? '').split('/').pop() ?? 'incident';
      const kindByEndpoint: Record<string, string> = {
        incident: 'INCIDENT_ANALYSIS',
        classify: 'CLASSIFICATION',
        correlate: 'CORRELATION',
        timeline: 'TIMELINE',
        daily: 'DAILY_REPORT',
        query: 'QUERY',
      };
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
      const payload = buildAnalysis(kindByEndpoint[endpoint] ?? 'INCIDENT_ANALYSIS', body);
      response
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify(payload));
    });
  });
  await new Promise<void>((resolve) => stub.listen(0, '127.0.0.1', resolve));
  const port = (stub.address() as AddressInfo).port;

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
    AI_SERVICE_URL: `http://127.0.0.1:${port}`,
    AI_SERVICE_TIMEOUT_MS: '4000',
    AI_ANALYSIS_ENABLED: 'true',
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
  if (stub) {
    await new Promise<void>((resolve) => stub.close(() => resolve()));
  }
});

jest.setTimeout(120_000);

describe('Phase 12 AI security analyst', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    websiteId?: string;
    incidentId?: string;
    analysisId?: string;
    recommendationId?: string;
    eventId?: string;
    insufficientAnalysisId?: string;
    insufficientRecommendationId?: string;
  } = {};

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase12-owner-a@example.test', 'Phase 12 Tenant A');
    state.b = await bootstrapOwner('phase12-owner-b@example.test', 'Phase 12 Tenant B');

    const website = await state.a.agent
      .post(`/api/organizations/${state.a.organizationId}/websites`)
      .set('x-csrf-token', state.a.csrf)
      .send({ name: 'Phase 12 Site', domain: 'phase12.example.test' })
      .expect(201);
    state.websiteId = website.body.id as string;

    const detectedAt = new Date('2026-12-21T10:00:00.000Z');
    const incident = await admin.incident.create({
      data: {
        organizationId: state.a.organizationId,
        websiteId: state.websiteId,
        incidentNumber: 'INC-900001',
        title: 'Repeated SQL injection attempts',
        description: 'Blocked injection attempts against the login endpoint.',
        severity: 'HIGH',
        status: 'OPEN',
        detectedAt,
      },
    });
    state.incidentId = incident.id;
    state.eventId = randomUUID();
    await admin.securityEvent.create({
      data: {
        eventId: state.eventId,
        organizationId: state.a.organizationId,
        websiteId: state.websiteId,
        occurredAt: detectedAt,
        receivedAt: detectedAt,
        requestId: 'req-phase12',
        gatewayId: 'gateway-phase12',
        sourceIp: '198.51.100.7',
        country: 'US',
        method: 'POST',
        path: '/api/login',
        statusCode: 403,
        ruleId: '942100',
        category: 'SQLInjection',
        userAgent: 'sqlmap/1.7',
        action: 'BLOCK',
        severity: 'HIGH',
        simulated: true,
        metadata: {},
      },
    });
  });

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  it('analyzes an incident, stores grounded evidence and a pending recommendation', async () => {
    const response = await a()
      .agent.post(`/api/organizations/${a().organizationId}/ai/analyses/incident`)
      .set('x-csrf-token', a().csrf)
      .send({ incidentId: state.incidentId });
    expect(response.status).toBe(201);
    expect(response.body.status).toBe('COMPLETED');
    expect(response.body.simulated).toBe(true);
    expect(response.body.advisoryOnly).toBe(true);
    expect(response.body.requiresHumanApproval).toBe(true);
    expect(response.body.evidence.length).toBeGreaterThan(0);

    expect(response.body.recommendations).toHaveLength(1);
    const recommendation = response.body.recommendations[0];
    expect(recommendation.status).toBe('PENDING_APPROVAL');
    expect(recommendation.policyValidated).toBe(true);
    expect(recommendation.policyIssues).toEqual([]);
    expect(recommendation.appliedAutomatically).toBe(false);
    expect(recommendation.evidenceIds).toContain(state.eventId);

    state.analysisId = response.body.id as string;
    state.recommendationId = recommendation.id as string;
  });

  it('enforces tenant isolation across analyses and recommendations', async () => {
    const foreign = await b()
      .agent.get(`/api/organizations/${b().organizationId}/ai/analyses/${state.analysisId}`)
      .expect(404);
    expect(foreign.body.error.code).toBe('NOT_FOUND');

    const database = app.get(DatabaseService);
    const leaked = await database.withOrganization(b().organizationId, b().userId, (tx) =>
      tx.aiAnalysis.findFirst({ where: { id: state.analysisId } }),
    );
    expect(leaked).toBeNull();

    const list = await b()
      .agent.get(`/api/organizations/${b().organizationId}/ai/analyses`)
      .expect(200);
    expect(list.body.total).toBe(0);
  });

  it('blocks approval of a recommendation that fails policy validation', async () => {
    const tampered = await admin.aiRecommendation.create({
      data: {
        organizationId: a().organizationId,
        analysisId: state.analysisId!,
        action: 'BLOCK_TEMPORARY',
        targetType: 'IP',
        targetRef: 'invented-id',
        title: 'Run powershell -c whoami to investigate',
        rationale: 'Cites evidence that was never supplied.',
        priority: 'critical',
        confidence: 0.9,
        evidenceIds: ['invented-id'],
        policyValidated: false,
      },
    });

    const validated = await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/ai/recommendations/${tampered.id}/validate`,
      )
      .set('x-csrf-token', a().csrf)
      .expect(201);
    expect(validated.body.policyValidated).toBe(false);
    expect(validated.body.policyIssues.length).toBeGreaterThan(0);

    const approval = await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/ai/recommendations/${tampered.id}/approve`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ note: 'Looks good' });
    expect(approval.status).toBe(409);
    expect(approval.body.error.code).toBe('CONFLICT');

    const stillPending = await admin.aiRecommendation.findUnique({ where: { id: tampered.id } });
    expect(stillPending?.status).toBe('PENDING_APPROVAL');
  });

  it('requires explicit human approval and only records the decision', async () => {
    const approved = await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/ai/recommendations/${state.recommendationId}/approve`,
      )
      .set('x-csrf-token', a().csrf)
      .send({ note: 'Approved for manual operator action' })
      .expect(201);
    expect(approved.body.status).toBe('APPROVED');
    expect(approved.body.appliedAutomatically).toBe(false);
    expect(approved.body.reviewedById).toBe(a().userId);

    // Approval is a recorded decision only: no gateway policy or rule changed.
    const policyVersions = await admin.policyVersion.count({
      where: { organizationId: a().organizationId },
    });
    expect(policyVersions).toBe(0);
    const temporaryBlocks = await admin.temporaryBlock.count({
      where: { organizationId: a().organizationId },
    });
    expect(temporaryBlocks).toBe(0);

    const audit = await admin.auditLog.findFirst({
      where: {
        organizationId: a().organizationId,
        action: 'ai.recommendation.approved',
        resourceId: state.recommendationId,
      },
    });
    expect(audit).not.toBeNull();
    expect((audit?.metadata as { appliedAutomatically?: boolean }).appliedAutomatically).toBe(false);

    const repeat = await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/ai/recommendations/${state.recommendationId}/approve`,
      )
      .set('x-csrf-token', a().csrf)
      .send({});
    expect(repeat.status).toBe(409);
  });

  it('returns INSUFFICIENT_EVIDENCE instead of inventing conclusions', async () => {
    const start = '2026-01-01T00:00:00.000Z';
    const end = '2026-01-02T00:00:00.000Z';
    const response = await a()
      .agent.post(`/api/organizations/${a().organizationId}/ai/analyses/report/daily`)
      .set('x-csrf-token', a().csrf)
      .send({ rangeStart: start, rangeEnd: end })
      .expect(201);
    expect(response.body.status).toBe('INSUFFICIENT_EVIDENCE');
    expect(response.body.confidence).toBe(0);
    expect(response.body.classifications).toEqual([]);
    expect(response.body.severityRecommendation).toBeNull();
    expect(response.body.recommendations).toEqual([]);
    expect(response.body.missingEvidence.length).toBeGreaterThan(0);
    state.insufficientAnalysisId = response.body.id as string;
  });

  it('refuses to approve a recommendation tied to an insufficient analysis', async () => {
    const record = await admin.aiRecommendation.create({
      data: {
        organizationId: a().organizationId,
        analysisId: state.insufficientAnalysisId!,
        action: 'INVESTIGATE',
        targetType: 'INCIDENT',
        targetRef: '',
        title: 'Investigate manually',
        rationale: 'Evidence was missing.',
        priority: 'medium',
        confidence: 0.2,
        evidenceIds: [],
        policyValidated: true,
        status: 'PENDING_APPROVAL',
      },
    });
    state.insufficientRecommendationId = record.id;

    const approval = await a()
      .agent.post(
        `/api/organizations/${a().organizationId}/ai/recommendations/${record.id}/approve`,
      )
      .set('x-csrf-token', a().csrf)
      .send({});
    expect(approval.status).toBe(409);
    expect(approval.body.error.code).toBe('CONFLICT');
  });

  it('aggregates durable usage per tenant and lists analyses', async () => {
    const usage = await a()
      .agent.get(`/api/organizations/${a().organizationId}/ai/usage`)
      .expect(200);
    expect(usage.body.analyses).toBe(2);
    expect(usage.body.inputTokens).toBe(20);
    expect(usage.body.outputTokens).toBe(10);
    expect(usage.body.byKind).toMatchObject({
      INCIDENT_ANALYSIS: 1,
      DAILY_REPORT: 1,
    });
    expect(usage.body.pendingRecommendations).toBe(2);
    expect(usage.body.notice).toContain('estimates');

    const other = await b()
      .agent.get(`/api/organizations/${b().organizationId}/ai/usage`)
      .expect(200);
    expect(other.body.analyses).toBe(0);

    const list = await a()
      .agent.get(`/api/organizations/${a().organizationId}/ai/analyses?kind=DAILY_REPORT`)
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].status).toBe('INSUFFICIENT_EVIDENCE');
  });

  it('records audit entries for analysis creation', async () => {
    const audit = await admin.auditLog.findFirst({
      where: {
        organizationId: a().organizationId,
        action: 'ai.analysis.created',
        resourceId: state.analysisId,
      },
    });
    expect(audit).not.toBeNull();
    expect((audit?.metadata as { simulated?: boolean }).simulated).toBe(true);
  });
});
