import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import {
  ApiFindingStatus,
  ApiFindingType,
  ApiSchemaStatus,
  ComplianceControlStatus,
  ComplianceFramework,
  createPrismaClient,
  EnvironmentType,
  EventSeverity,
  IncidentStatus,
  IntegrationStatus,
  MembershipRole,
  PolicyMode,
  ProxyStatus,
  SecurityScoreScope,
  SecurityScoreTrigger,
  SslStatus,
  type PrismaClient,
} from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import {
  DEFAULT_CATEGORY_WEIGHTS,
  DEFAULT_FRESHNESS_DAYS,
  DEFAULT_MINIMUM_COVERAGE,
  DEFAULT_POSTURE_THRESHOLDS,
  POSTURE_LABELS,
  evaluateSecurityHealth,
  postureFor,
  type HealthAssignment,
  type HealthCertificate,
  type HealthControl,
  type HealthEndpoint,
  type HealthFinding,
  type HealthIncident,
  type HealthWebsite,
  type ScoreConfig,
  type ScoreDataset,
} from '../src/security-health/scoring';
import { SecurityPosture, SecurityScoreCategoryKey, SecurityScoreStatus } from '@shieldx/database';
import { resetTestData } from './support/test-database';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';

type Agent = ReturnType<typeof request.agent>;
const PASSWORD = 'LocalOnlyPass123!';

// ---------------------------------------------------------------------------
// Pure scoring-engine tests
// ---------------------------------------------------------------------------

const NOW = new Date('2026-12-23T12:00:00.000Z');
const DAY = 86_400_000;

const config: ScoreConfig = {
  weights: { ...DEFAULT_CATEGORY_WEIGHTS },
  thresholds: DEFAULT_POSTURE_THRESHOLDS,
  minimumCoverage: DEFAULT_MINIMUM_COVERAGE,
  freshnessDays: DEFAULT_FRESHNESS_DAYS,
};

function healthyWebsite(overrides: Partial<HealthWebsite> = {}): HealthWebsite {
  return {
    id: '11111111-1111-1111-1111-111111111111',
    name: 'Healthy Store',
    domain: 'healthy.example.test',
    environment: EnvironmentType.PRODUCTION,
    proxyStatus: ProxyStatus.routing,
    trafficVerifiedAt: NOW,
    lastTrafficAt: NOW,
    ...overrides,
  };
}

function validCertificate(websiteId: string): HealthCertificate {
  return {
    websiteId,
    status: SslStatus.ACTIVE,
    expiresAt: new Date(NOW.getTime() + 365 * DAY),
  };
}

function enforcingAssignment(websiteId: string): HealthAssignment {
  return {
    websiteId,
    mode: null,
    enabled: true,
    policy: { enabled: true, mode: PolicyMode.ENFORCE, wafEnabled: true },
  };
}

function emptyDataset(overrides: Partial<ScoreDataset> = {}): ScoreDataset {
  return {
    websites: [],
    certificates: [],
    assignments: [],
    incidents: [],
    endpoints: [],
    apiPolicy: null,
    routeLimitCount: 0,
    findings: [],
    controls: [],
    integrations: [],
    ...overrides,
  };
}

function healthyEndpoint(overrides: Partial<HealthEndpoint> = {}): HealthEndpoint {
  return {
    id: '22222222-2222-2222-2222-222222222222',
    method: 'GET',
    path: '/v1/accounts',
    name: 'List accounts',
    websiteId: null,
    enabled: true,
    authRequired: true,
    rateLimited: true,
    sensitive: true,
    schemaStatus: ApiSchemaStatus.VALID,
    specificationId: 'spec-1',
    lastSeenAt: NOW,
    ...overrides,
  };
}

function apiDataset(findings: HealthFinding[]): ScoreDataset {
  return emptyDataset({
    endpoints: [healthyEndpoint()],
    apiPolicy: {
      enabled: true,
      mode: 'ENFORCE',
      schemaValidation: true,
      authAnomaly: true,
      excessiveRequests: true,
    },
    routeLimitCount: 1,
    findings,
  });
}

function finding(overrides: Partial<HealthFinding> = {}): HealthFinding {
  return {
    id: '33333333-3333-3333-3333-333333333333',
    title: 'Authentication anomaly on /v1/accounts',
    type: ApiFindingType.AUTH_ANOMALY,
    severity: EventSeverity.CRITICAL,
    status: ApiFindingStatus.OPEN,
    websiteId: null,
    endpointId: null,
    dedupeKey: 'duplicate-finding-key',
    occurrenceCount: 1,
    lastSeenAt: NOW,
    ...overrides,
  };
}

describe('Phase 15 scoring engine', () => {
  it('computes a weighted average and redistributes weight from missing categories', () => {
    const website = healthyWebsite();
    const evaluation = evaluateSecurityHealth(
      emptyDataset({
        websites: [website],
        certificates: [validCertificate(website.id)],
        assignments: [enforcingAssignment(website.id)],
      }),
      config,
      NOW,
    );

    // Only website protection (35) and incident management (15) are connected.
    expect(evaluation.connectedWeight).toBe(50);
    expect(evaluation.totalWeight).toBe(100);
    expect(evaluation.score).toBe(100);
    expect(evaluation.status).toBe(SecurityScoreStatus.AVAILABLE);

    const websiteCategory = evaluation.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.WEBSITE_PROTECTION,
    )!;
    const incidentCategory = evaluation.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
    )!;
    expect(websiteCategory.effectiveWeight).toBe(70);
    expect(incidentCategory.effectiveWeight).toBe(30);

    const missing = evaluation.categories.filter((category) => !category.connected);
    expect(missing.map((category) => category.key).sort()).toEqual(
      [SecurityScoreCategoryKey.API_SECURITY, SecurityScoreCategoryKey.CLOUD_COMPLIANCE].sort(),
    );
    // Missing categories are excluded, never treated as a pass.
    for (const category of missing) {
      expect(category.score).toBeNull();
      expect(category.effectiveWeight).toBe(0);
    }
    expect(evaluation.reasons.some((reason) => reason.includes('not connected'))).toBe(true);
  });

  it('maps posture thresholds at every documented boundary', () => {
    expect(postureFor(100, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.EXCELLENT);
    expect(postureFor(90, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.EXCELLENT);
    expect(postureFor(89, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.GOOD);
    expect(postureFor(75, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.GOOD);
    expect(postureFor(74, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.NEEDS_IMPROVEMENT);
    expect(postureFor(60, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.NEEDS_IMPROVEMENT);
    expect(postureFor(59, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.AT_RISK);
    expect(postureFor(40, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.AT_RISK);
    expect(postureFor(39, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.CRITICAL);
    expect(postureFor(0, DEFAULT_POSTURE_THRESHOLDS)).toBe(SecurityPosture.CRITICAL);
    expect(POSTURE_LABELS[SecurityPosture.NEEDS_IMPROVEMENT]).toBe('Needs Improvement');
  });

  it('withholds the overall score when evidence coverage is below the minimum', () => {
    const website = healthyWebsite({
      proxyStatus: ProxyStatus.not_configured,
      trafficVerifiedAt: null,
      lastTrafficAt: null,
    });
    const evaluation = evaluateSecurityHealth(
      emptyDataset({ websites: [website] }),
      config,
      NOW,
    );

    const websiteCategory = evaluation.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.WEBSITE_PROTECTION,
    )!;
    expect(websiteCategory.connected).toBe(true);
    expect(websiteCategory.score).toBe(0);
    expect(websiteCategory.coveragePercent).toBe(0);
    expect(
      websiteCategory.deductions.some(
        (deduction) => deduction.key.endsWith(':gateway') && deduction.status === 'MISSING',
      ),
    ).toBe(true);
    expect(
      websiteCategory.deductions.some(
        (deduction) => deduction.key.endsWith(':tls') && deduction.status === 'MISSING',
      ),
    ).toBe(true);

    expect(evaluation.coveragePercent).toBeLessThan(config.minimumCoverage);
    expect(evaluation.status).toBe(SecurityScoreStatus.INSUFFICIENT_DATA);
    expect(evaluation.score).toBeNull();
    expect(evaluation.posture).toBeNull();
    expect(
      evaluation.reasons.some((reason) => reason.includes('below the 50% minimum')),
    ).toBe(true);
  });

  it('deduplicates findings by dedupe key so one issue is penalised once', () => {
    const once = evaluateSecurityHealth(apiDataset([finding()]), config, NOW);
    const twice = evaluateSecurityHealth(
      apiDataset([
        finding(),
        finding({ id: '44444444-4444-4444-4444-444444444444', occurrenceCount: 12 }),
      ]),
      config,
      NOW,
    );

    const apiOnce = once.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    )!;
    const apiTwice = twice.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    )!;

    expect(apiOnce.score).toBe(88);
    expect(apiTwice.score).toBe(88);
    expect(apiTwice.deductions.filter((deduction) => deduction.key.startsWith('api:finding:'))).toHaveLength(1);
  });

  it('penalises critical findings more than high findings', () => {
    const critical = evaluateSecurityHealth(
      apiDataset([finding({ severity: EventSeverity.CRITICAL })]),
      config,
      NOW,
    );
    const high = evaluateSecurityHealth(
      apiDataset([finding({ severity: EventSeverity.HIGH })]),
      config,
      NOW,
    );

    const criticalApi = critical.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    )!;
    const highApi = high.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    )!;
    expect(criticalApi.score).toBe(88);
    expect(highApi.score).toBe(92);
    expect(criticalApi.score!).toBeLessThan(highApi.score!);
    expect(critical.score!).toBeLessThan(high.score!);
  });

  it('does not penalise findings or credit telemetry that is older than the freshness window', () => {
    const staleFinding = finding({ lastSeenAt: new Date(NOW.getTime() - 60 * DAY) });
    const evaluation = evaluateSecurityHealth(
      apiDataset([staleFinding]),
      config,
      NOW,
    );
    const apiCategory = evaluation.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    )!;
    expect(apiCategory.score).toBe(100);
    expect(apiCategory.coveragePercent).toBe(100);

    const staleTelemetry = evaluateSecurityHealth(
      emptyDataset({
        endpoints: [healthyEndpoint({ lastSeenAt: new Date(NOW.getTime() - 60 * DAY) })],
        apiPolicy: {
          enabled: true,
          mode: 'ENFORCE',
          schemaValidation: true,
          authAnomaly: true,
          excessiveRequests: true,
        },
        routeLimitCount: 1,
      }),
      config,
      NOW,
    );
    const staleTelemetryApi = staleTelemetry.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    )!;
    expect(staleTelemetryApi.coveragePercent).toBe(0);
    expect(staleTelemetryApi.score).toBe(100);
    // A connected-but-stale category still withholds the overall score.
    expect(staleTelemetry.status).toBe(SecurityScoreStatus.INSUFFICIENT_DATA);
    expect(staleTelemetry.score).toBeNull();
  });

  it('excludes cloud compliance when no cloud integration is connected', () => {
    const website = healthyWebsite();
    const evaluation = evaluateSecurityHealth(
      emptyDataset({
        websites: [website],
        certificates: [validCertificate(website.id)],
        assignments: [enforcingAssignment(website.id)],
        controls: [
          {
            id: 'c1',
            framework: ComplianceFramework.ISO_27001,
            code: 'A.5.1',
            title: 'Policies',
            status: ComplianceControlStatus.COMPLIANT,
            evidenceUpdatedAt: NOW,
            lastReviewedAt: NOW,
            nextReviewAt: null,
            ownerName: 'Security',
          } satisfies HealthControl,
        ],
      }),
      config,
      NOW,
    );
    const cloud = evaluation.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
    )!;
    expect(cloud.connected).toBe(false);
    expect(cloud.effectiveWeight).toBe(0);
    expect(cloud.summary).toContain('excluded');
  });

  it('scores an unresolved critical incident and its missing ownership', () => {
    const website = healthyWebsite();
    const incident: HealthIncident = {
      id: '55555555-5555-5555-5555-555555555555',
      title: 'Critical incident without an owner',
      severity: EventSeverity.CRITICAL,
      status: IncidentStatus.OPEN,
      websiteId: website.id,
      assignedToId: null,
      detectedAt: new Date(NOW.getTime() - 10 * 3_600_000),
      containedAt: null,
      resolvedAt: null,
      updatedAt: NOW,
    };
    const evaluation = evaluateSecurityHealth(
      emptyDataset({
        websites: [website],
        certificates: [validCertificate(website.id)],
        assignments: [enforcingAssignment(website.id)],
        incidents: [incident],
      }),
      config,
      NOW,
    );
    const incidentCategory = evaluation.categories.find(
      (category) => category.key === SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
    )!;
    expect(incidentCategory.connected).toBe(true);
    expect(incidentCategory.score!).toBeLessThan(100);
    expect(
      incidentCategory.deductions.some(
        (deduction) => deduction.key === `incident:${incident.id}:owner`,
      ),
    ).toBe(true);
    expect(
      incidentCategory.deductions.some(
        (deduction) => deduction.key === `incident:${incident.id}:triage`,
      ),
    ).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// HTTP integration tests
// ---------------------------------------------------------------------------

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
  await registerVerifiedUser(email, 'Phase 15 Analyst');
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
    SECURITY_HEALTH_REFRESH_ENABLED: 'false',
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

describe('Phase 15 security health API', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    websiteId?: string;
    stagingId?: string;
    analyst?: { agent: Agent; csrf: string };
    baselineScore?: number;
  } = {};

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  async function overview(owner: OwnerBootstrap, query: Record<string, string> = {}) {
    return owner.agent
      .get(`/api/organizations/${owner.organizationId}/security-health/overview`)
      .query(query)
      .expect(200);
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase15-owner-a@example.test', 'Phase 15 Tenant A');
    state.b = await bootstrapOwner('phase15-owner-b@example.test', 'Phase 15 Tenant B');

    const production = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Health Store', domain: 'health.example.test', environment: 'PRODUCTION' })
      .expect(201);
    state.websiteId = production.body.id as string;

    const staging = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Health Staging', domain: 'staging-health.example.test', environment: 'STAGING' })
      .expect(201);
    state.stagingId = staging.body.id as string;

    // Only the production site has full evidence, so scoping to STAGING must
    // produce Insufficient Data rather than borrowing production evidence.
    const websiteId = state.websiteId!;
    await admin.website.update({
      where: { id: websiteId },
      data: {
        proxyStatus: ProxyStatus.routing,
        trafficVerifiedAt: NOW,
        lastTrafficAt: NOW,
      },
    });
    await admin.sslCertificate.create({
      data: {
        organizationId: a().organizationId,
        websiteId,
        issuer: 'Phase 15 CA',
        serialNumber: 'phase15-serial-1',
        issuedAt: new Date(NOW.getTime() - 30 * DAY),
        expiresAt: new Date(NOW.getTime() + 365 * DAY),
        status: SslStatus.ACTIVE,
      },
    });
    const policy = await admin.policy.create({
      data: {
        organizationId: a().organizationId,
        websiteId,
        name: 'Phase 15 Enforce',
        mode: PolicyMode.ENFORCE,
        enabled: true,
        wafEnabled: true,
        environment: EnvironmentType.PRODUCTION,
      },
    });
    await admin.policyAssignment.create({
      data: {
        organizationId: a().organizationId,
        policyId: policy.id,
        websiteId,
        environment: EnvironmentType.PRODUCTION,
        enabled: true,
      },
    });

    await admin.apiPolicy.create({
      data: {
        organizationId: a().organizationId,
        enabled: true,
        mode: 'ENFORCE',
        schemaValidation: true,
        authAnomaly: true,
        excessiveRequests: true,
      },
    });
    const endpoint = await admin.apiEndpoint.create({
      data: {
        organizationId: a().organizationId,
        websiteId,
        method: 'GET',
        path: '/v1/health',
        name: 'Health check',
        authRequired: true,
        rateLimited: true,
        sensitive: false,
        schemaStatus: ApiSchemaStatus.VALID,
        lastSeenAt: NOW,
        firstSeenAt: NOW,
      },
    });
    await admin.apiFinding.create({
      data: {
        organizationId: a().organizationId,
        websiteId,
        endpointId: endpoint.id,
        dedupeKey: 'phase15-finding-1',
        type: ApiFindingType.AUTH_ANOMALY,
        severity: EventSeverity.HIGH,
        status: ApiFindingStatus.OPEN,
        title: 'Loopback endpoint observed without a specification',
        firstSeenAt: NOW,
        lastSeenAt: NOW,
      },
    });

    await admin.incident.create({
      data: {
        organizationId: a().organizationId,
        websiteId,
        incidentNumber: 'INC-900002',
        title: 'Phase 15 open critical incident',
        severity: EventSeverity.CRITICAL,
        status: IncidentStatus.OPEN,
        assignedToId: a().userId,
        detectedAt: nowDate(),
        containedAt: null,
      },
    });

    await admin.integration.create({
      data: {
        organizationId: a().organizationId,
        provider: 'aws',
        name: 'AWS',
        status: IntegrationStatus.HEALTHY,
        lastSyncAt: NOW,
      },
    });
    await admin.complianceControl.createMany({
      data: [
        {
          organizationId: a().organizationId,
          framework: ComplianceFramework.ISO_27001,
          code: 'A.5.1',
          title: 'Policies for information security',
          status: ComplianceControlStatus.COMPLIANT,
          evidenceUpdatedAt: NOW,
          lastReviewedAt: NOW,
        },
        {
          organizationId: a().organizationId,
          framework: ComplianceFramework.ISO_27001,
          code: 'A.8.1',
          title: 'User endpoint devices',
          status: ComplianceControlStatus.COMPLIANT,
          evidenceUpdatedAt: NOW,
          lastReviewedAt: NOW,
        },
      ],
    });
  });

  // The incident must be "fresh" relative to the recalculated `now`; a fixed
  // 2026 timestamp would otherwise be inside the triage window but its
  // resolved/updated timestamps would look stale. Use the real clock.
  function nowDate() {
    return new Date();
  }

  it('reports Insufficient Data for an organization with no evidence', async () => {
    const response = await overview(b());
    expect(response.body.available).toBe(false);
    expect(response.body.status).toBe(SecurityScoreStatus.INSUFFICIENT_DATA);
    expect(response.body.score).toBeNull();
    expect(response.body.posture).toBeNull();
    expect(response.body.coveragePercent).toBe(0);
    expect(response.body.reasons.length).toBeGreaterThan(0);
    for (const category of response.body.categories) {
      expect(category.connected).toBe(false);
      expect(category.score).toBeNull();
    }
  });

  it('returns an evidence-based score, categories and methodology', async () => {
    const response = await overview(a());
    const body = response.body;

    expect(body.available).toBe(true);
    expect(body.status).toBe(SecurityScoreStatus.AVAILABLE);
    expect(typeof body.score).toBe('number');
    expect(body.score).toBeGreaterThanOrEqual(0);
    expect(body.score).toBeLessThanOrEqual(100);
    expect(body.posture).not.toBeNull();
    expect(body.postureLabel).toBe(POSTURE_LABELS[body.posture as SecurityPosture]);
    expect(body.scoringVersion).toBe('1.0.0');
    expect(body.calculatedAt).toBeTruthy();
    expect(body.categories).toHaveLength(4);

    const weightSum = body.categories.reduce(
      (sum: number, category: { weight: number }) => sum + category.weight,
      0,
    );
    expect(weightSum).toBe(100);
    const connected = body.categories.filter((category: { connected: boolean }) => category.connected);
    expect(connected.length).toBeGreaterThanOrEqual(3);

    // Every category carries control-level evidence and a coverage figure.
    for (const category of body.categories) {
      expect(category.coveragePercent).toBeGreaterThanOrEqual(0);
      expect(category.controls.length).toBeGreaterThan(0);
      expect(category.summary).toBeTruthy();
    }

    expect(body.methodology.weights).toEqual(DEFAULT_CATEGORY_WEIGHTS);
    expect(body.methodology.minimumCoverage).toBe(DEFAULT_MINIMUM_COVERAGE);
    expect(body.methodology.freshnessDays).toBe(DEFAULT_FRESHNESS_DAYS);
    expect(body.methodology.formula).toContain('weight');
    expect(body.methodology.limitations.length).toBeGreaterThan(0);
    state.baselineScore = body.score;
  });

  it('keeps tenants isolated and never leaks another organization’s evidence', async () => {
    const tenantB = await overview(b());
    expect(tenantB.body.evidence.websites).toBe(0);
    expect(tenantB.body.evidence.endpoints).toBe(0);
    expect(tenantB.body.categories.every((category: { score: number | null }) => category.score === null)).toBe(true);

    const tenantAFactors = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-health/factors`)
      .expect(200);
    expect(tenantAFactors.body.total).toBeGreaterThan(0);

    const tenantBFactors = await b()
      .agent.get(`/api/organizations/${b().organizationId}/security-health/factors`)
      .expect(200);
    expect(tenantBFactors.body.total).toBe(0);
    expect(tenantBFactors.body.items).toHaveLength(0);
  });

  it('filters by website and environment without borrowing other evidence', async () => {
    const websiteScope = await overview(a(), { websiteId: state.websiteId! });
    expect(websiteScope.body.scope).toBe('WEBSITE');
    expect(websiteScope.body.websiteId).toBe(state.websiteId);
    expect(websiteScope.body.available).toBe(true);

    const cloud = websiteScope.body.categories.find(
      (category: { key: string }) => category.key === SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
    );
    // Cloud compliance is organization-scoped and is excluded for narrower scopes.
    expect(cloud.connected).toBe(false);
    expect(cloud.effectiveWeight).toBe(0);

    const production = await overview(a(), { environment: 'PRODUCTION' });
    expect(production.body.scope).toBe('ENVIRONMENT');
    expect(production.body.environment).toBe('PRODUCTION');
    expect(production.body.available).toBe(true);

    const staging = await overview(a(), { environment: 'STAGING' });
    expect(staging.body.scope).toBe('ENVIRONMENT');
    expect(staging.body.available).toBe(false);
    expect(staging.body.score).toBeNull();
  });

  it('returns a category breakdown and explainable deductions', async () => {
    const response = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-health/categories`)
      .expect(200);
    expect(response.body.categories).toHaveLength(4);
    const api = response.body.categories.find(
      (category: { key: string }) => category.key === SecurityScoreCategoryKey.API_SECURITY,
    );
    expect(api.connected).toBe(true);
    expect(Array.isArray(api.deductions)).toBe(true);
    for (const deduction of api.deductions) {
      expect(deduction.reason).toBeTruthy();
      expect(deduction.assetName).toBeTruthy();
      expect(deduction.evidenceSource).toBeTruthy();
      expect(typeof deduction.pointsDeducted).toBe('number');
    }
  });

  it('builds recommendations with owner, reason and calculable improvement', async () => {
    const overviewResponse = await overview(a());
    const recommendations = overviewResponse.body.recommendations;
    expect(recommendations.length).toBeGreaterThan(0);

    for (const item of recommendations) {
      expect(item.title).toBeTruthy();
      expect(item.reason).toBeTruthy();
      expect(item.action).toBeTruthy();
      expect(item.owner).toBeTruthy();
      expect(item.status).toBe('OPEN');
      expect(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']).toContain(item.severity);
      if (item.estimatedImprovement !== null) {
        expect(item.estimatedImprovement).toBeGreaterThan(0);
        expect(item.estimatedImprovement).toBeLessThanOrEqual(100);
      }
    }

    // A recommendation must line up with a stored factor.
    const factors = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-health/factors`)
      .expect(200);
    expect(factors.body.total).toBeGreaterThan(0);
    const factorKeys = new Set(
      factors.body.items.map((factor: { label: string }) => factor.label),
    );
    expect(recommendations.some((item: { title: string }) => factorKeys.has(item.title))).toBe(true);
  });

  it('stores history snapshots and computes deltas between them', async () => {
    // Recalculate so at least one MANUAL snapshot exists for the org scope.
    await a()
      .agent.post(`/api/organizations/${a().organizationId}/security-health/recalculate`)
      .set('x-csrf-token', a().csrf)
      .expect(201);

    // Insert an older comparison snapshot directly to exercise the delta logic.
    await admin.securityScoreSnapshot.create({
      data: {
        organizationId: a().organizationId,
        scope: SecurityScoreScope.ORGANIZATION,
        status: SecurityScoreStatus.AVAILABLE,
        score: Math.max(0, (state.baselineScore ?? 80) - 10),
        posture: SecurityPosture.GOOD,
        coveragePercent: 90,
        totalWeight: 100,
        connectedWeight: 100,
        scoringVersion: '1.0.0',
        trigger: SecurityScoreTrigger.SCHEDULED,
        calculatedAt: new Date(Date.now() - 2 * DAY),
      },
    });

    const history = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-health/history`)
      .query({ days: 30 })
      .expect(200);
    expect(history.body.total).toBeGreaterThanOrEqual(2);
    expect(history.body.points.length).toBe(history.body.total);
    expect(history.body.changes.length).toBe(history.body.total - 1);
    for (const change of history.body.changes) {
      expect(typeof change.reason).toBe('string');
      expect(change.reason.length).toBeGreaterThan(0);
    }
    const timestamps = history.body.points.map((point: { calculatedAt: string }) =>
      new Date(point.calculatedAt).getTime(),
    );
    expect([...timestamps].sort((left, right) => left - right)).toEqual(timestamps);
  });

  it('recalculates from current evidence and reflects degraded protection', async () => {
    const before = await overview(a());
    const beforeScore = before.body.score as number;
    expect(beforeScore).toBeGreaterThan(0);

    // Break gateway verification; the next calculation must drop the score.
    await admin.website.update({
      where: { id: state.websiteId! },
      data: {
        proxyStatus: ProxyStatus.bypassed,
        trafficVerifiedAt: new Date(),
        lastTrafficAt: new Date(),
      },
    });

    const after = await a()
      .agent.post(`/api/organizations/${a().organizationId}/security-health/recalculate`)
      .set('x-csrf-token', a().csrf)
      .expect(201);
    expect(after.body.available).toBe(true);
    expect(after.body.score).toBeLessThan(beforeScore);
    expect(
      after.body.categories
        .find((category: { key: string }) => category.key === SecurityScoreCategoryKey.WEBSITE_PROTECTION)
        .deductions.some((deduction: { key: string }) => deduction.key.endsWith(':gateway')),
    ).toBe(true);

    // Restore so later assertions stay deterministic.
    await admin.website.update({
      where: { id: state.websiteId! },
      data: { proxyStatus: ProxyStatus.routing, trafficVerifiedAt: new Date(), lastTrafficAt: new Date() },
    });
  });

  it('lets an analyst read evidence but not change scoring configuration', async () => {
    state.analyst = await inviteAnalyst(a(), 'phase15-analyst@example.test');
    const analyst = state.analyst!;

    await analyst.agent
      .get(`/api/organizations/${a().organizationId}/security-health/overview`)
      .expect(200);
    const factors = await analyst.agent
      .get(`/api/organizations/${a().organizationId}/security-health/factors`)
      .expect(200);
    expect(factors.body.detailAccess).toBe(true);

    await analyst.agent
      .patch(`/api/organizations/${a().organizationId}/security-health/config`)
      .set('x-csrf-token', analyst.csrf)
      .send({ minimumCoverage: 60 })
      .expect(403);

    await request(server())
      .get(`/api/organizations/${a().organizationId}/security-health/overview`)
      .expect(401);
  });

  it('lets an owner update and validate the scoring configuration with an audit trail', async () => {
    const before = await a()
      .agent.get(`/api/organizations/${a().organizationId}/security-health/config`)
      .expect(200);
    expect(before.body.scoringVersion).toBe('1.0.0');

    const updated = await a()
      .agent.patch(`/api/organizations/${a().organizationId}/security-health/config`)
      .set('x-csrf-token', a().csrf)
      .send({ minimumCoverage: 55, freshnessDays: 21 })
      .expect(200);
    expect(updated.body.minimumCoverage).toBe(55);
    expect(updated.body.freshnessDays).toBe(21);

    const invalid = await a()
      .agent.patch(`/api/organizations/${a().organizationId}/security-health/config`)
      .set('x-csrf-token', a().csrf)
      .send({ weights: { WEBSITE_PROTECTION: 10, API_SECURITY: 10, CLOUD_COMPLIANCE: 10, INCIDENT_MANAGEMENT: 10 } })
      .expect(400);
    expect(invalid.body.error.message).toBeTruthy();

    const audit = await a()
      .agent.get(`/api/organizations/${a().organizationId}/audit-logs`)
      .query({ action: 'security_health.config.update' })
      .expect(200);
    const entries = audit.body.items ?? audit.body.logs ?? [];
    expect(entries.length).toBeGreaterThan(0);
  });
});
