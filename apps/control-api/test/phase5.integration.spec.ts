import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, MembershipRole, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import { generateTotpCode } from '../src/common/crypto/totp';
import {
  NETWORK_PROBE,
  type DomainProbeInput,
  type DomainProbeResult,
  type NetworkProbe,
  type OriginBypassInput,
  type OriginBypassResult,
  type OriginProbeInput,
  type OriginProbeResult,
  type TrafficProbeInput,
  type TrafficProbeResult,
} from '../src/onboarding/network-probe';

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
  REDIS_URL: 'redis://127.0.0.1:6399/0',
  CORS_ORIGINS: 'http://localhost:5173',
  AUTH_EXPOSE_DEV_TOKENS: 'true',
  AUTH_LOGIN_MAX_IP_FAILURES: '1000',
  AUTH_SESSION_TTL_MINUTES: '60',
  AUTH_SESSION_IDLE_MINUTES: '60',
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

/**
 * Deterministic probe double. The production probe performs real DNS and HTTP
 * lookups behind the same interface; tests must never depend on external
 * network access or edit onboarding records directly.
 */
class FakeNetworkProbe implements NetworkProbe {
  domainVerified = false;
  originReachable = false;
  trafficVerified = false;
  readonly calls: string[] = [];
  lastDomainInput?: DomainProbeInput;

  async verifyDomain(input: DomainProbeInput): Promise<DomainProbeResult> {
    this.calls.push('verifyDomain');
    this.lastDomainInput = input;
    return {
      verified: this.domainVerified,
      method: input.method,
      records: this.domainVerified ? [`shieldx-verification=${input.token}`] : [],
      addresses: [],
      ...(this.domainVerified ? {} : { reason: 'Fake probe: TXT record not propagated yet' }),
    };
  }

  async verifyOrigin(_input: OriginProbeInput): Promise<OriginProbeResult> {
    this.calls.push('verifyOrigin');
    return this.originReachable
      ? {
          reachable: true,
          statusCode: 200,
          latencyMs: 24,
          resolvedIps: ['93.184.216.34'],
        }
      : {
          reachable: false,
          latencyMs: 0,
          resolvedIps: [],
          reason: 'Fake probe: origin connection refused',
        };
  }

  async verifyTraffic(input: TrafficProbeInput): Promise<TrafficProbeResult> {
    this.calls.push('verifyTraffic');
    return {
      verified: this.trafficVerified,
      cnameChain: this.trafficVerified ? [input.cnameTarget] : [],
      addresses: this.trafficVerified ? ['93.184.216.34'] : [],
      edgeReached: this.trafficVerified,
      ...(this.trafficVerified ? {} : { reason: 'Fake probe: CNAME still points at the origin' }),
    };
  }

  async diagnoseOriginBypass(_input: OriginBypassInput): Promise<OriginBypassResult> {
    this.calls.push('diagnoseOriginBypass');
    return {
      originReachable: this.originReachable,
      resolvedIps: this.originReachable ? ['93.184.216.34'] : [],
      risk: this.originReachable ? 'high' : 'low',
      findings: ['Fake probe diagnostic result'],
      recommendations: ['Restrict origin ingress to ShieldX egress ranges'],
    };
  }
}

let app: INestApplication;
let admin: PrismaClient;
let probe: FakeNetworkProbe;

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

async function signIn(
  agent: Agent,
  email: string,
  password: string,
): Promise<{ body: Record<string, unknown>; csrf: string }> {
  const login = await agent.post('/api/auth/login').send({ email, password }).expect(200);
  return { body: login.body, csrf: login.body.csrfToken as string };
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

async function bootstrapOwner(email: string, organizationName: string): Promise<OwnerBootstrap> {
  await registerVerifiedUser(email, organizationName);
  const agent = request.agent(server());
  const signedIn = await signIn(agent, email, PASSWORD);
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
  const csrf = switched.body.csrfToken as string;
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

beforeAll(async () => {
  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  await resetDatabase();

  probe = new FakeNetworkProbe();
  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(NETWORK_PROBE)
    .useValue(probe)
    .compile();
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

describe('Phase 5 website onboarding', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    websiteId?: string;
    domainId?: string;
    secondDomainId?: string;
    originId?: string;
    certificateId?: string;
  } = {};

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase5-owner-a@example.test', 'Phase 5 Tenant A');
    state.b = await bootstrapOwner('phase5-owner-b@example.test', 'Phase 5 Tenant B');
  });

  const a = () => state.a!;
  const b = () => state.b!;
  const base = (orgId: string) =>
    `/api/organizations/${orgId}/websites/${state.websiteId}/onboarding`;

  it('creates a website, starts onboarding and issues a DNS verification token', async () => {
    const created = await a()
      .agent.post(`/api/organizations/${a().organizationId}/websites`)
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Phase 5 Primary Site',
        domain: 'phase5-primary.example.test',
        protectionMode: 'BLOCK',
      })
      .expect(201);
    state.websiteId = created.body.id;
    expect(created.body.onboardingState).toBe('pending_verification');
    expect(created.body.status).toBe('MONITORING');

    const started = await a()
      .agent.post(`${base(a().organizationId)}/start`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(started.body.state).toBe('pending_verification');
    expect(started.body.requirements.domainVerified).toBe(false);
    expect(started.body.primaryDomain.status).toBe('PENDING');
    expect(started.body.primaryDomain.token).toHaveLength(48);
    expect(started.body.primaryDomain.isPrimary).toBe(true);
    expect(started.body.dns.verification.method).toBe('TXT');
    expect(started.body.dns.verification.name).toBe(
      '_shieldx-challenge.phase5-primary.example.test',
    );
    expect(started.body.dns.verification.value).toBe(
      `shieldx-verification=${started.body.primaryDomain.token}`,
    );
    expect(started.body.dns.cutover.value).toBe('edge.shieldx.local');
    state.domainId = started.body.primaryDomain.id;

    const status = await a().agent.get(base(a().organizationId)).expect(200);
    expect(status.body.nextStep).toBe('verify_domain');
    expect(status.body.simulation.tls).toBe(true);
  });

  it('never allows activation or origin configuration before verification', async () => {
    await a()
      .agent.post(`${base(a().organizationId)}/activate`)
      .set('x-csrf-token', a().csrf)
      .expect(409);

    const premature = await a()
      .agent.post(`${base(a().organizationId)}/origin`)
      .set('x-csrf-token', a().csrf)
      .send({ hostname: 'origin.phase5-provider.com', port: 443 })
      .expect(409);
    expect(premature.body.error.message).toContain('Verify domain ownership');

    await a()
      .agent.post(`${base(a().organizationId)}/certificate`)
      .set('x-csrf-token', a().csrf)
      .expect(409);
  });

  it('verifies domain ownership through the injected probe', async () => {
    await a()
      .agent.post(`${base(a().organizationId)}/verify-domain`)
      .set('x-csrf-token', a().csrf)
      .send({})
      .expect(200)
      .expect(({ body }) => {
        expect(body.state).toBe('failed');
        expect(body.primaryDomain.status).toBe('FAILED');
        expect(body.verification.verified).toBe(false);
      });

    probe.domainVerified = true;
    const verified = await a()
      .agent.post(`${base(a().organizationId)}/verify-domain`)
      .set('x-csrf-token', a().csrf)
      .send({ domainId: state.domainId })
      .expect(200);
    expect(verified.body.state).toBe('verified');
    expect(verified.body.primaryDomain.status).toBe('VERIFIED');
    expect(verified.body.requirements.domainVerified).toBe(true);
    expect(verified.body.primaryDomain.verificationAttempts).toBe(2);
    expect(probe.lastDomainInput?.token).toBe(verified.body.primaryDomain.token);
  });

  it('rejects SSRF targets and disallowed outbound ports', async () => {
    for (const hostname of ['127.0.0.1', 'localhost', '10.0.0.5']) {
      const rejected = await a()
        .agent.post(`${base(a().organizationId)}/origin`)
        .set('x-csrf-token', a().csrf)
        .send({ hostname, port: 443 })
        .expect(422);
      expect(rejected.body.error.code).toBe('VALIDATION_ERROR');
    }

    await a()
      .agent.post(`${base(a().organizationId)}/origin`)
      .set('x-csrf-token', a().csrf)
      .send({ hostname: 'origin.phase5-provider.com', port: 22 })
      .expect(422);

    await a()
      .agent.post(`${base(a().organizationId)}/origin`)
      .set('x-csrf-token', a().csrf)
      .send({ hostname: 'metadata.google.internal', port: 443 })
      .expect(422);
  });

  it('configures and validates an authenticated origin without leaking credentials', async () => {
    const configured = await a()
      .agent.post(`${base(a().organizationId)}/origin`)
      .set('x-csrf-token', a().csrf)
      .send({
        label: 'Primary application origin',
        hostname: 'origin.phase5-provider.com',
        port: 8443,
        protocol: 'https',
        tlsVerify: false,
        authType: 'basic',
        username: 'shieldx-probe',
        password: 'super-secret-origin-password',
      })
      .expect(200);
    expect(configured.body.state).toBe('origin_pending');
    expect(configured.body.nextStep).toBe('verify_origin');
    expect(configured.body.origin.verificationStatus).toBe('unverified');
    expect(configured.body.origin.hasCredentials).toBe(true);
    expect(configured.body.origin).not.toHaveProperty('encryptedCredentials');
    expect(JSON.stringify(configured.body)).not.toContain('super-secret-origin-password');
    state.originId = configured.body.origin.id;

    await a()
      .agent.post(`${base(a().organizationId)}/certificate`)
      .set('x-csrf-token', a().csrf)
      .expect(409);

    const failed = await a()
      .agent.post(`${base(a().organizationId)}/origin/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(failed.body.state).toBe('failed');
    expect(failed.body.origin.verificationStatus).toBe('failed');
    expect(failed.body.origin.health).toBe('down');
    expect(failed.body.connectivity.reachable).toBe(false);

    probe.originReachable = true;
    const verified = await a()
      .agent.post(`${base(a().organizationId)}/origin/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(verified.body.state).toBe('ssl_pending');
    expect(verified.body.origin.verificationStatus).toBe('verified');
    expect(verified.body.origin.resolvedIps).toEqual(['93.184.216.34']);
    expect(verified.body.requirements.originVerified).toBe(true);
  });

  it('provisions a clearly marked simulated certificate and returns cutover instructions', async () => {
    const provisioned = await a()
      .agent.post(`${base(a().organizationId)}/certificate`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(provisioned.body.state).toBe('ready_for_dns');
    expect(provisioned.body.certificate.status).toBe('ACTIVE');
    expect(provisioned.body.certificate.simulated).toBe(true);
    expect(provisioned.body.certificate.issuer).toContain('Simulated');
    expect(provisioned.body.simulation.tls).toBe(true);
    expect(provisioned.body.simulation.note).toContain('not publicly trusted');
    expect(provisioned.body.certificate.fingerprint).toMatch(/^[a-f0-9]{64}$/);
    state.certificateId = provisioned.body.certificate.id;

    const instructions = await a()
      .agent.get(`${base(a().organizationId)}/dns-instructions`)
      .expect(200);
    expect(instructions.body.instructions.verified).toBe(true);
    expect(instructions.body.instructions.cutover.type).toBe('CNAME');
    expect(instructions.body.instructions.cutover.value).toBe('edge.shieldx.local');
    expect(instructions.body.instructions.note).toContain('never changes your DNS');

    const status = await a()
      .agent.get(`${base(a().organizationId)}/proxy-status`)
      .expect(200);
    expect(status.body.proxy.status).toBe('pending');
    expect(status.body.nextStep).toBe('route_traffic');

    await a()
      .agent.post(`${base(a().organizationId)}/activate`)
      .set('x-csrf-token', a().csrf)
      .expect(409);
  });

  it('verifies traffic arrival and activates protection only afterwards', async () => {
    const waiting = await a()
      .agent.post(`${base(a().organizationId)}/traffic/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(waiting.body.state).toBe('proxy_verification');
    expect(waiting.body.trafficVerification.verified).toBe(false);
    expect(waiting.body.proxy.status).toBe('pending');
    expect(waiting.body.status).toBe('MONITORING');

    probe.trafficVerified = true;
    const protectedView = await a()
      .agent.post(`${base(a().organizationId)}/traffic/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(protectedView.body.state).toBe('protected');
    expect(protectedView.body.status).toBe('PROTECTED');
    expect(protectedView.body.nextStep).toBe('complete');
    expect(protectedView.body.trafficVerification.verified).toBe(true);
    expect(protectedView.body.requirements.trafficVerified).toBe(true);
    expect(protectedView.body.proxy.status).toBe('routing');
    expect(protectedView.body.proxy.protectionActivatedAt).toBeTruthy();

    const website = await a()
      .agent.get(`/api/organizations/${a().organizationId}/websites/${state.websiteId}`)
      .expect(200);
    expect(website.body.status).toBe('PROTECTED');
    expect(website.body.onboardingState).toBe('protected');

    const health = await a()
      .agent.get(`${base(a().organizationId)}/health`)
      .expect(200);
    expect(health.body.health.status).toBe('healthy');
    expect(health.body.origin.verificationStatus).toBe('verified');
    expect(health.body.certificate.id).toBe(state.certificateId);

    const diagnostics = await a()
      .agent.get(`${base(a().organizationId)}/diagnostics`)
      .expect(200);
    expect(diagnostics.body.originBypass.originReachable).toBe(true);
    expect(diagnostics.body.originBypass.risk).toBe('high');
    expect(diagnostics.body.origin).not.toHaveProperty('encryptedCredentials');
    expect(probe.calls).toEqual(
      expect.arrayContaining(['verifyDomain', 'verifyOrigin', 'verifyTraffic']),
    );
  });

  it('manages additional domains and blocks unsafe primary removal while protected', async () => {
    const added = await a()
      .agent.post(`${base(a().organizationId)}/domains`)
      .set('x-csrf-token', a().csrf)
      .send({ domain: 'phase5-alt.example.test', method: 'CNAME' })
      .expect(201);
    expect(added.body.domains).toHaveLength(2);
    const secondary = added.body.domains.find(
      (domain: { domain: string }) => domain.domain === 'phase5-alt.example.test',
    );
    expect(secondary.isPrimary).toBe(false);
    state.secondDomainId = secondary.id;

    const verified = await a()
      .agent.post(`${base(a().organizationId)}/domains/${state.secondDomainId}/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(
      verified.body.domains.find((domain: { id: string }) => domain.id === state.secondDomainId)
        .status,
    ).toBe('VERIFIED');
    expect(verified.body.state).toBe('protected');
    expect(verified.body.status).toBe('PROTECTED');

    probe.domainVerified = false;
    const tertiary = await a()
      .agent.post(`${base(a().organizationId)}/domains`)
      .set('x-csrf-token', a().csrf)
      .send({ domain: 'phase5-tertiary.example.test' })
      .expect(201);
    const tertiaryDomain = tertiary.body.domains.find(
      (domain: { domain: string }) => domain.domain === 'phase5-tertiary.example.test',
    );
    const failedSecondary = await a()
      .agent.post(`${base(a().organizationId)}/domains/${tertiaryDomain.id}/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(
      failedSecondary.body.domains.find((domain: { id: string }) => domain.id === tertiaryDomain.id)
        .status,
    ).toBe('FAILED');
    expect(failedSecondary.body.state).toBe('protected');
    expect(failedSecondary.body.status).toBe('PROTECTED');
    await a()
      .agent.delete(`${base(a().organizationId)}/domains/${tertiaryDomain.id}`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    probe.domainVerified = true;

    const removed = await a()
      .agent.delete(`${base(a().organizationId)}/domains/${state.secondDomainId}`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(removed.body.domains).toHaveLength(1);

    await a()
      .agent.delete(`${base(a().organizationId)}/domains/${state.domainId}`)
      .set('x-csrf-token', a().csrf)
      .expect(409);
  });

  it('suspends and resumes without losing the verified workflow state', async () => {
    const suspended = await a()
      .agent.post(`${base(a().organizationId)}/suspend`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(suspended.body.state).toBe('suspended');
    expect(suspended.body.status).toBe('PAUSED');

    await a()
      .agent.post(`${base(a().organizationId)}/traffic/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(409);

    const resumed = await a()
      .agent.post(`${base(a().organizationId)}/resume`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(resumed.body.state).toBe('protected');
    expect(resumed.body.status).toBe('PROTECTED');
  });

  it('isolates onboarding across tenants and denies viewers', async () => {
    await b()
      .agent.get(`/api/organizations/${b().organizationId}/websites/${state.websiteId}/onboarding`)
      .expect(404);
    await b()
      .agent.post(
        `/api/organizations/${b().organizationId}/websites/${state.websiteId}/onboarding/start`,
      )
      .set('x-csrf-token', b().csrf)
      .expect(404);
    await b()
      .agent.get(
        `/api/organizations/${b().organizationId}/websites/${state.websiteId}/onboarding/health`,
      )
      .expect(404);

    const viewerEmail = 'phase5-viewer@example.test';
    const invitation = await a()
      .agent.post(`/api/organizations/${a().organizationId}/invitations`)
      .set('x-csrf-token', a().csrf)
      .send({ email: viewerEmail, role: MembershipRole.READ_ONLY_VIEWER })
      .expect(201);

    await registerVerifiedUser(viewerEmail, 'Phase 5 Viewer');
    const viewer = request.agent(server());
    const signedIn = await signIn(viewer, viewerEmail, PASSWORD);
    const accepted = await viewer
      .post('/api/invitations/accept')
      .set('x-csrf-token', signedIn.csrf)
      .send({ token: invitation.body.devToken })
      .expect(200);
    const viewerCsrf = accepted.body.csrfToken as string;

    await viewer.get(base(a().organizationId)).expect(200);
    await viewer
      .post(`${base(a().organizationId)}/suspend`)
      .set('x-csrf-token', viewerCsrf)
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('FORBIDDEN'));
  });

  it('keeps protection through re-checks and deactivates it when the origin fails', async () => {
    probe.originReachable = true;
    const reverified = await a()
      .agent.post(`${base(a().organizationId)}/origin/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(reverified.body.state).toBe('protected');
    expect(reverified.body.status).toBe('PROTECTED');
    expect(reverified.body.proxy.status).toBe('routing');

    const reprovisioned = await a()
      .agent.post(`${base(a().organizationId)}/certificate`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(reprovisioned.body.state).toBe('protected');
    expect(reprovisioned.body.status).toBe('PROTECTED');

    probe.originReachable = false;
    const deactivated = await a()
      .agent.post(`${base(a().organizationId)}/origin/verify`)
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(deactivated.body.state).toBe('failed');
    expect(deactivated.body.status).toBe('MONITORING');
    expect(deactivated.body.origin.verificationStatus).toBe('failed');
    expect(deactivated.body.proxy.status).toBe('bypassed');
    expect(deactivated.body.proxy.protectionActivatedAt).toBeNull();

    const website = await a()
      .agent.get(`/api/organizations/${a().organizationId}/websites/${state.websiteId}`)
      .expect(200);
    expect(website.body.status).toBe('MONITORING');
    expect(website.body.onboardingState).toBe('failed');
  });
});
