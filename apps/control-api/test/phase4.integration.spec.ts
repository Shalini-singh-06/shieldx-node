import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, MembershipRole, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import { generateTotpCode } from '../src/common/crypto/totp';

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
  membershipId: string;
  userId: string;
  email: string;
  secret: string;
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

async function signIn(
  agent: Agent,
  email: string,
  password: string,
  mfaSecret?: string,
): Promise<{ body: Record<string, unknown>; csrf: string }> {
  const login = await agent.post('/api/auth/login').send({ email, password }).expect(200);
  if (login.body.mfaRequired) {
    expect(mfaSecret).toBeTruthy();
    const verified = await agent
      .post('/api/auth/mfa/verify')
      .send({ code: generateTotpCode(mfaSecret!) })
      .expect(200);
    return { body: verified.body, csrf: verified.body.csrfToken as string };
  }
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
  const signedIn = await signIn(agent, email, PASSWORD);
  const organizationId = await createOrganization(agent, signedIn.csrf, organizationName);
  const mfa = await enableMfa(agent, signedIn.csrf);
  const csrf = await switchOrganization(agent, mfa.csrf, organizationId);
  const members = await agent.get(`/api/organizations/${organizationId}/members`).expect(200);
  const me = await agent.get('/api/auth/me').expect(200);
  return {
    agent,
    csrf,
    organizationId,
    membershipId: members.body.members[0].id as string,
    userId: me.body.user.id as string,
    email,
    secret: mfa.secret,
  };
}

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

interface TenantState {
  owner: OwnerBootstrap;
  websiteId?: string;
  domainId?: string;
  originId?: string;
  policyId?: string;
  policyRuleId?: string;
  wafRuleId?: string;
  rateLimitId?: string;
  incidentId?: string;
  notificationId?: string;
  integrationId?: string;
  invoiceId?: string;
  roleId?: string;
}

describe('Phase 4 control-plane resources', () => {
  const state: { a?: TenantState; b?: TenantState; viewer?: Agent; viewerCsrf?: string } = {};

  beforeAll(async () => {
    state.a = {
      owner: await bootstrapOwner('phase4-owner-a@example.test', 'Phase 4 Tenant A'),
    };
    state.b = {
      owner: await bootstrapOwner('phase4-owner-b@example.test', 'Phase 4 Tenant B'),
    };
  });

  function a() {
    return state.a!.owner;
  }
  function b() {
    return state.b!.owner;
  }
  function url(orgId: string, path: string) {
    return `/api/organizations/${orgId}/${path}`;
  }

  it('exposes OpenAPI and versioned routes', async () => {
    await request(server()).get('/api/docs-json').expect(200);
    const versioned = await request(server())
      .get('/api/auth/me')
      .set('X-API-Version', '1')
      .expect(401);
    expect(versioned.body.error).toBeDefined();
    await request(server()).get('/api/auth/me').set('X-API-Version', '9').expect(404);
  });

  it('creates, lists, filters, updates and isolates websites', async () => {
    const created = await a()
      .agent.post(url(a().organizationId, 'websites'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'A Primary Site',
        domain: 'a-primary.example.test',
        protectionMode: 'BLOCK',
      })
      .expect(201);
    expect(created.body.organizationId).toBe(a().organizationId);
    state.a!.websiteId = created.body.id;

    const duplicate = await a()
      .agent.post(url(a().organizationId, 'websites'))
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Duplicate', domain: 'a-primary.example.test' })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');

    const list = await a()
      .agent.get(url(a().organizationId, 'websites'))
      .query({ search: 'primary', limit: 10 })
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].id).toBe(state.a!.websiteId);

    const filtered = await a()
      .agent.get(url(a().organizationId, 'websites'))
      .query({ protectionMode: 'MONITOR' })
      .expect(200);
    expect(filtered.body.items).toHaveLength(0);

    const updated = await a()
      .agent.patch(url(a().organizationId, `websites/${state.a!.websiteId}`))
      .set('x-csrf-token', a().csrf)
      .send({ name: 'A Renamed Site' })
      .expect(200);
    expect(updated.body.name).toBe('A Renamed Site');

    await b()
      .agent.get(url(b().organizationId, `websites/${state.a!.websiteId}`))
      .expect(404);
    await a().agent.get(url(a().organizationId, 'websites/not-a-uuid')).expect(404);
  });

  it('manages domain verifications and origin servers', async () => {
    const domain = await a()
      .agent.post(url(a().organizationId, 'domains'))
      .set('x-csrf-token', a().csrf)
      .send({ websiteId: state.a!.websiteId, domain: 'a-primary.example.test' })
      .expect(201);
    state.a!.domainId = domain.body.id;
    expect(domain.body.organizationId).toBe(a().organizationId);

    const domains = await a()
      .agent.get(url(a().organizationId, 'domains'))
      .query({ websiteId: state.a!.websiteId })
      .expect(200);
    expect(domains.body.total).toBe(1);

    const verified = await a()
      .agent.patch(url(a().organizationId, `domains/${state.a!.domainId}`))
      .set('x-csrf-token', a().csrf)
      .send({ status: 'VERIFIED', verifiedAt: new Date().toISOString() })
      .expect(200);
    expect(verified.body.status).toBe('VERIFIED');

    const origin = await a()
      .agent.post(url(a().organizationId, 'origins'))
      .set('x-csrf-token', a().csrf)
      .send({ websiteId: state.a!.websiteId, hostname: 'origin.example.test', port: 8443 })
      .expect(201);
    state.a!.originId = origin.body.id;

    // Phase 15 S-06: the control API must refuse unsafe origin targets at
    // write time instead of relying on the gateway to catch them later.
    for (const hostname of [
      '127.0.0.1',
      '169.254.169.254',
      '10.0.0.5',
      '100.64.0.1',
      '0.0.0.0',
      'metadata.google.internal',
      'localhost',
    ]) {
      await a()
        .agent.post(url(a().organizationId, 'origins'))
        .set('x-csrf-token', a().csrf)
        .send({ websiteId: state.a!.websiteId, hostname, port: 443 })
        .expect(422);
    }

    await a()
      .agent.patch(url(a().organizationId, `origins/${state.a!.originId}`))
      .set('x-csrf-token', a().csrf)
      .send({ hostname: '127.0.0.1' })
      .expect(422);

    const origins = await a()
      .agent.get(url(a().organizationId, 'origins'))
      .query({ websiteId: state.a!.websiteId })
      .expect(200);
    expect(origins.body.total).toBe(1);

    await b()
      .agent.get(url(b().organizationId, `domains/${state.a!.domainId}`))
      .expect(404);
    await b()
      .agent.patch(url(b().organizationId, `origins/${state.a!.originId}`))
      .set('x-csrf-token', b().csrf)
      .send({ port: 80 })
      .expect(404);
  });

  it('manages policies and nested policy rules', async () => {
    const policy = await a()
      .agent.post(url(a().organizationId, 'policies'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Primary Policy',
        description: 'Phase 4 test policy',
        websiteId: state.a!.websiteId,
      })
      .expect(201);
    state.a!.policyId = policy.body.id;

    const rule = await a()
      .agent.post(url(a().organizationId, `policies/${state.a!.policyId}/rules`))
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Block SQLi', expression: "http.request.uri contains 'union select'" })
      .expect(201);
    state.a!.policyRuleId = rule.body.id;

    const rules = await a()
      .agent.get(url(a().organizationId, `policies/${state.a!.policyId}/rules`))
      .expect(200);
    expect(rules.body.total).toBe(1);

    const updated = await a()
      .agent.patch(
        url(a().organizationId, `policies/${state.a!.policyId}/rules/${state.a!.policyRuleId}`),
      )
      .set('x-csrf-token', a().csrf)
      .send({ priority: 10 })
      .expect(200);
    expect(updated.body.priority).toBe(10);

    await b()
      .agent.get(url(b().organizationId, `policies/${state.a!.policyId}/rules`))
      .expect(404);
  });

  it('manages WAF rules, IP lists and rate limits', async () => {
    const rule = await a()
      .agent.post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Block XSS',
        pattern: '<script',
        websiteId: state.a!.websiteId,
      })
      .expect(201);
    state.a!.wafRuleId = rule.body.id;

    const wafList = await a()
      .agent.get(url(a().organizationId, 'waf-rules'))
      .query({ websiteId: state.a!.websiteId })
      .expect(200);
    expect(wafList.body.total).toBe(1);

    const ip = await a()
      .agent.post(url(a().organizationId, 'ip-lists'))
      .set('x-csrf-token', a().csrf)
      .send({ value: '203.0.113.10', reason: 'Phase 4 test' })
      .expect(201);
    expect(ip.body.value).toBe('203.0.113.10');

    const rateLimit = await a()
      .agent.post(url(a().organizationId, 'rate-limits'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Login limit',
        pathPattern: '/login',
        threshold: 20,
        windowSeconds: 60,
      })
      .expect(201);
    state.a!.rateLimitId = rateLimit.body.id;

    const rateLimits = await a().agent.get(url(a().organizationId, 'rate-limits')).expect(200);
    expect(rateLimits.body.total).toBe(1);

    await b()
      .agent.delete(url(b().organizationId, `waf-rules/${state.a!.wafRuleId}`))
      .set('x-csrf-token', b().csrf)
      .expect(404);
  });

  it('manages incidents and their timeline events', async () => {
    const incident = await a()
      .agent.post(url(a().organizationId, 'incidents'))
      .set('x-csrf-token', a().csrf)
      .send({
        title: 'Suspicious login burst',
        description: 'Detected in local test data',
        websiteId: state.a!.websiteId,
      })
      .expect(201);
    state.a!.incidentId = incident.body.id;
    expect(incident.body.status).toBe('OPEN');

    await a()
      .agent.post(url(a().organizationId, `incidents/${state.a!.incidentId}/events`))
      .set('x-csrf-token', a().csrf)
      .send({ type: 'note', message: 'Triaged by owner' })
      .expect(201);

    const detail = await a()
      .agent.get(url(a().organizationId, `incidents/${state.a!.incidentId}`))
      .expect(200);
    expect(detail.body.events.length).toBeGreaterThanOrEqual(2);

    const resolved = await a()
      .agent.patch(url(a().organizationId, `incidents/${state.a!.incidentId}/status`))
      .set('x-csrf-token', a().csrf)
      .send({
        status: 'RESOLVED',
        resolutionSummary: 'Login burst blocked and account secured',
        actionsTaken: 'Blocked source range, reset credentials, reviewed audit trail',
        responsibleAnalystId: a().userId,
      })
      .expect(200);
    expect(resolved.body.status).toBe('RESOLVED');

    const list = await a()
      .agent.get(url(a().organizationId, 'incidents'))
      .query({ status: 'RESOLVED' })
      .expect(200);
    expect(list.body.total).toBe(1);

    await b()
      .agent.get(url(b().organizationId, `incidents/${state.a!.incidentId}`))
      .expect(404);
  });

  it('serves analytics aggregated from stored events only', async () => {
    const overview = await a()
      .agent.get(url(a().organizationId, 'analytics/overview'))
      .query({ days: 30 })
      .expect(200);
    expect(overview.body.source).toBe('database');
    expect(overview.body.events.simulated).toBe(0);

    const timeseries = await a()
      .agent.get(url(a().organizationId, 'analytics/timeseries'))
      .expect(200);
    expect(Array.isArray(timeseries.body.buckets)).toBe(true);

    const byWebsite = await a()
      .agent.get(url(a().organizationId, 'analytics/websites'))
      .expect(200);
    expect(Array.isArray(byWebsite.body.items)).toBe(true);
  });

  it('manages notifications and read state per user', async () => {
    const created = await a()
      .agent.post(url(a().organizationId, 'notifications'))
      .set('x-csrf-token', a().csrf)
      .send({ title: 'Maintenance window', body: 'Local only' })
      .expect(201);
    state.a!.notificationId = created.body.id;

    const unread = await a()
      .agent.get(url(a().organizationId, 'notifications/unread-count'))
      .expect(200);
    expect(unread.body.unread).toBeGreaterThanOrEqual(1);

    await a()
      .agent.patch(url(a().organizationId, `notifications/${state.a!.notificationId}/read`))
      .set('x-csrf-token', a().csrf)
      .expect(200);

    const read = await a()
      .agent.get(url(a().organizationId, 'notifications'))
      .query({ unread: 'true' })
      .expect(200);
    expect(
      read.body.items.some((item: { id: string }) => item.id === state.a!.notificationId),
    ).toBe(false);

    await a()
      .agent.post(url(a().organizationId, 'notifications/read-all'))
      .set('x-csrf-token', a().csrf)
      .expect(200);
  });

  it('manages integrations without contacting external providers', async () => {
    const integration = await a()
      .agent.post(url(a().organizationId, 'integrations'))
      .set('x-csrf-token', a().csrf)
      .send({ provider: 'slack', name: 'Security Alerts' })
      .expect(201);
    state.a!.integrationId = integration.body.id;
    expect(integration.body.status).toBe('NOT_CONNECTED');

    const updated = await a()
      .agent.patch(url(a().organizationId, `integrations/${state.a!.integrationId}`))
      .set('x-csrf-token', a().csrf)
      .send({ status: 'HEALTHY', config: { channel: '#alerts' } })
      .expect(200);
    expect(updated.body.status).toBe('HEALTHY');

    const list = await a()
      .agent.get(url(a().organizationId, 'integrations'))
      .query({ provider: 'slack' })
      .expect(200);
    expect(list.body.total).toBe(1);

    await b()
      .agent.get(url(b().organizationId, `integrations/${state.a!.integrationId}`))
      .expect(404);
  });

  it('reads and updates billing records scoped to the tenant', async () => {
    const subscription = await a()
      .agent.get(url(a().organizationId, 'billing/subscription'))
      .expect(200);
    expect(subscription.body.organizationId).toBe(a().organizationId);

    const updated = await a()
      .agent.patch(url(a().organizationId, 'billing/subscription'))
      .set('x-csrf-token', a().csrf)
      .send({ plan: 'Business', seats: 12 })
      .expect(200);
    expect(updated.body.plan).toBe('Business');
    expect(updated.body.seats).toBe(12);

    const usage = await a()
      .agent.post(url(a().organizationId, 'billing/usage'))
      .set('x-csrf-token', a().csrf)
      .send({
        metric: 'requests',
        quantity: 1500,
        periodStart: new Date(Date.now() - 86_400_000).toISOString(),
        periodEnd: new Date().toISOString(),
      })
      .expect(201);
    expect(usage.body.organizationId).toBe(a().organizationId);

    const invoice = await a()
      .agent.post(url(a().organizationId, 'billing/invoices'))
      .set('x-csrf-token', a().csrf)
      .send({ number: 'INV-4-001', amountCents: 4900 })
      .expect(201);
    state.a!.invoiceId = invoice.body.id;

    const summary = await a().agent.get(url(a().organizationId, 'billing/summary')).expect(200);
    expect(summary.body.subscription.plan).toBe('Business');
    expect(summary.body.usage.records).toBe(1);

    await b()
      .agent.get(url(b().organizationId, `billing/invoices/${state.a!.invoiceId}`))
      .expect(404);
  });

  it('lists system roles and manages custom roles with permissions', async () => {
    const roles = await a()
      .agent.get(url(a().organizationId, 'roles'))
      .query({ includeSystem: 'true', limit: 50 })
      .expect(200);
    expect(roles.body.total).toBeGreaterThanOrEqual(6);

    const catalog = await a().agent.get(url(a().organizationId, 'roles/permissions')).expect(200);
    expect(catalog.body.permissions.length).toBeGreaterThanOrEqual(40);

    const created = await a()
      .agent.post(url(a().organizationId, 'roles'))
      .set('x-csrf-token', a().csrf)
      .send({
        key: 'PHASE4_AUDITOR',
        name: 'Phase 4 Auditor',
        permissions: ['website:read', 'incident:read', 'incident:write'],
      })
      .expect(201);
    state.a!.roleId = created.body.id;
    expect(created.body.permissions).toEqual(
      expect.arrayContaining(['website:read', 'incident:read', 'incident:write']),
    );

    const updated = await a()
      .agent.patch(url(a().organizationId, `roles/${state.a!.roleId}`))
      .set('x-csrf-token', a().csrf)
      .send({ permissions: ['website:read', 'incident:read'] })
      .expect(200);
    expect(updated.body.permissions).toEqual(
      expect.arrayContaining(['website:read', 'incident:read']),
    );
    expect(updated.body.permissions).not.toContain('incident:write');

    await b()
      .agent.delete(url(b().organizationId, `roles/${state.a!.roleId}`))
      .set('x-csrf-token', b().csrf)
      .expect(404);
  });

  it('lists tenant users without leaking credentials', async () => {
    const users = await a().agent.get(url(a().organizationId, 'users')).expect(200);
    expect(users.body.total).toBe(1);
    expect(users.body.items[0].user.email).toBe(a().email);
    expect(users.body.items[0].user).not.toHaveProperty('passwordHash');
    expect(users.body.items[0].role).toBe(MembershipRole.OWNER);

    await b()
      .agent.get(url(b().organizationId, `users/${a().userId}`))
      .expect(404);
  });

  it('records privileged changes in the audit log', async () => {
    const logs = await a()
      .agent.get(url(a().organizationId, 'audit-logs'))
      .query({ resourceType: 'website' })
      .expect(200);
    const actions = logs.body.logs.map((log: { action: string }) => log.action);
    expect(actions).toContain('website.created');
    expect(actions).toContain('website.updated');

    const other = await b().agent.get(url(b().organizationId, 'audit-logs')).expect(200);
    expect(
      other.body.logs.some((log: { resourceType: string }) => log.resourceType === 'website'),
    ).toBe(false);
  });

  it('enforces viewer permissions on Phase 4 resources', async () => {
    const viewerEmail = 'phase4-viewer@example.test';
    const invitation = await a()
      .agent.post(url(a().organizationId, 'invitations'))
      .set('x-csrf-token', a().csrf)
      .send({ email: viewerEmail, role: MembershipRole.READ_ONLY_VIEWER })
      .expect(201);

    await registerVerifiedUser(viewerEmail, 'Phase 4 Viewer');
    const agent = request.agent(server());
    const signedIn = await signIn(agent, viewerEmail, PASSWORD);
    const accepted = await agent
      .post('/api/invitations/accept')
      .set('x-csrf-token', signedIn.csrf)
      .send({ token: invitation.body.devToken })
      .expect(200);
    state.viewer = agent;
    state.viewerCsrf = accepted.body.csrfToken as string;

    await agent.get(url(a().organizationId, 'websites')).expect(200);
    await agent
      .post(url(a().organizationId, 'websites'))
      .set('x-csrf-token', state.viewerCsrf!)
      .send({ name: 'Viewer Site', domain: 'viewer.example.test' })
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('FORBIDDEN'));

    await agent.get(url(a().organizationId, 'billing/summary')).expect(403);
    await agent.get(url(a().organizationId, 'roles/permissions')).expect(200);
    await agent
      .post(url(a().organizationId, 'roles'))
      .set('x-csrf-token', state.viewerCsrf!)
      .send({ key: 'VIEWER_MADE', name: 'Viewer Made' })
      .expect(403);
    await agent.get(url(a().organizationId, 'audit-logs')).expect(200);
  });

  it('deletes tenant resources without affecting other tenants', async () => {
    await a()
      .agent.delete(
        url(a().organizationId, `policies/${state.a!.policyId}/rules/${state.a!.policyRuleId}`),
      )
      .set('x-csrf-token', a().csrf)
      .expect(200);
    await a()
      .agent.delete(url(a().organizationId, `policies/${state.a!.policyId}`))
      .set('x-csrf-token', a().csrf)
      .expect(200);
    await a()
      .agent.delete(url(a().organizationId, `waf-rules/${state.a!.wafRuleId}`))
      .set('x-csrf-token', a().csrf)
      .expect(200);
    await a()
      .agent.delete(url(a().organizationId, `integrations/${state.a!.integrationId}`))
      .set('x-csrf-token', a().csrf)
      .expect(200);
    await a()
      .agent.delete(url(a().organizationId, `roles/${state.a!.roleId}`))
      .set('x-csrf-token', a().csrf)
      .expect(200);
    await a()
      .agent.delete(url(a().organizationId, `websites/${state.a!.websiteId}`))
      .set('x-csrf-token', a().csrf)
      .expect(200);

    const remaining = await a().agent.get(url(a().organizationId, 'websites')).expect(200);
    expect(remaining.body.total).toBe(0);

    const bSites = await b().agent.get(url(b().organizationId, 'websites')).expect(200);
    expect(bSites.body.total).toBe(0);
  });
});
