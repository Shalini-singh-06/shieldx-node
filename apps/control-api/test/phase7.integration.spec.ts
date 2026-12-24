import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, MembershipRole, type PrismaClient } from '@shieldx/database';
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
  REDIS_URL: 'redis://127.0.0.1:6399/0',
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
  secret: string;
}

interface GatewayTestResponse {
  status: number;
  ok: boolean;
  text: () => Promise<string>;
}

let app: INestApplication;
let admin: PrismaClient;

// The control API calls the gateway's internal WAF test endpoint over fetch.
// These tests never need a live gateway; the transport is stubbed and the
// request payload is asserted instead.
const fetchMock = jest.fn();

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

function gatewayResponse(status: number, body: unknown): GatewayTestResponse {
  return {
    status,
    ok: status >= 200 && status < 300,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  };
}

beforeAll(async () => {
  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  await resetDatabase();

  globalThis.fetch = fetchMock as unknown as typeof fetch;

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
  websiteId: string;
  originId: string;
  policyId: string;
  orgRuleId: string;
  siteRuleId: string;
  suppressionId: string;
}

describe('Phase 7 WAF control plane', () => {
  const state: { a?: TenantState; b?: OwnerBootstrap } = {};

  beforeAll(async () => {
    const ownerA = await bootstrapOwner('phase7-owner-a@example.test', 'Phase 7 Tenant A');
    const ownerB = await bootstrapOwner('phase7-owner-b@example.test', 'Phase 7 Tenant B');
    state.b = ownerB;

    function url(path: string) {
      return `/api/organizations/${ownerA.organizationId}/${path}`;
    }

    const website = await ownerA.agent
      .post(url('websites'))
      .set('x-csrf-token', ownerA.csrf)
      .send({ name: 'Phase 7 Site', domain: 'phase7.example.test' })
      .expect(201);
    const websiteId = website.body.id as string;

    const origin = await ownerA.agent
      .post(url('origins'))
      .set('x-csrf-token', ownerA.csrf)
      .send({ websiteId, hostname: 'origin.example.test', port: 8443 })
      .expect(201);

    // The onboarding workflow owns these transitions; this test only needs the
    // gateway read model to consider the site protected and the origin verified.
    await admin.$executeRaw`
      UPDATE "websites"
      SET status = 'PROTECTED',
          "protectionMode" = 'BLOCK',
          "onboardingState" = 'protected',
          "protectionActivatedAt" = NOW(),
          "updatedAt" = NOW()
      WHERE id = ${websiteId}::uuid
    `;
    await admin.$executeRaw`
      UPDATE "origin_servers"
      SET "verificationStatus" = 'verified',
          "resolvedIps" = ARRAY['93.184.216.34']::text[],
          "updatedAt" = NOW()
      WHERE id = ${origin.body.id}::uuid
    `;

    const policy = await ownerA.agent
      .post(url('policies'))
      .set('x-csrf-token', ownerA.csrf)
      .send({
        name: 'Phase 7 WAF Policy',
        description: 'Phase 7 integration policy',
        mode: 'ENFORCE',
        websiteId,
        wafEnabled: true,
        wafParanoiaLevel: 1,
      })
      .expect(201);

    const orgRule = await ownerA.agent
      .post(url('waf-rules'))
      .set('x-csrf-token', ownerA.csrf)
      .send({
        name: 'Block union select',
        ruleKey: 'PHASE7-SQLI',
        category: 'sqli',
        severity: 'HIGH',
        conditions: [
          { variable: 'ARGS', operator: '@contains', pattern: 'union select' },
        ],
        action: 'BLOCK',
      })
      .expect(201);

    const siteRule = await ownerA.agent
      .post(url('waf-rules'))
      .set('x-csrf-token', ownerA.csrf)
      .send({
        name: 'Block scanner header',
        ruleKey: 'PHASE7-SCANNER',
        category: 'suspicious',
        severity: 'MEDIUM',
        websiteId,
        conditions: [
          {
            variable: 'REQUEST_HEADERS:X-Demo-Scanner',
            operator: '@contains',
            pattern: 'phase7-scanner',
          },
        ],
      })
      .expect(201);

    const suppression = await ownerA.agent
      .post(url('waf-false-positives'))
      .set('x-csrf-token', ownerA.csrf)
      .send({
        ruleId: '942100',
        pathPrefix: '/search',
        reason: 'Documented search payload format',
        websiteId,
      })
      .expect(201);

    state.a = {
      owner: ownerA,
      websiteId,
      originId: origin.body.id as string,
      policyId: policy.body.id as string,
      orgRuleId: orgRule.body.id as string,
      siteRuleId: siteRule.body.id as string,
      suppressionId: suppression.body.id as string,
    };
  });

  function a() {
    return state.a!.owner;
  }
  function b() {
    return state.b!;
  }
  function url(orgId: string, path: string) {
    return `/api/organizations/${orgId}/${path}`;
  }

  it('creates structured rules and derives keys and conditions', async () => {
    const created = await a()
      .agent.post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Block traversal',
        category: 'path_traversal',
        severity: 'HIGH',
        conditions: [
          { variable: 'REQUEST_URI', operator: '@contains', pattern: '../' },
          { variable: 'ARGS', operator: '@rx', pattern: '\\.\\.%2f' },
        ],
      })
      .expect(201);

    expect(created.body.ruleKey).toMatch(/^SX-[A-Z0-9]{12}$/);
    expect(created.body.severity).toBe('HIGH');
    expect(created.body.category).toBe('path_traversal');
    expect(created.body.version).toBe(1);
    expect(created.body.enabled).toBe(true);
    expect(created.body.conditions).toHaveLength(2);
    expect(created.body.conditions[0]).toEqual({
      variable: 'REQUEST_URI',
      operator: '@contains',
      pattern: '../',
    });

    // Legacy pattern-only input is converted into one structured condition.
    const legacy = await a()
      .agent.post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', a().csrf)
      .send({ name: 'Legacy pattern rule', pattern: '<script' })
      .expect(201);
    expect(legacy.body.conditions).toEqual([
      { variable: 'ARGS', operator: '@rx', pattern: '<script' },
    ]);

    const duplicate = await a()
      .agent.post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Duplicate key',
        ruleKey: 'PHASE7-SQLI',
        conditions: [{ variable: 'ARGS', operator: '@contains', pattern: 'x' }],
      })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');

    const invalid = await a()
      .agent.post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Invalid variable',
        conditions: [
          { variable: 'REQUEST_URI; SecRuleEngine Off', operator: '@contains', pattern: 'x' },
        ],
      })
      .expect(422);
    expect(invalid.body.error.code).toBe('VALIDATION_ERROR');

    const injection = await a()
      .agent.post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', a().csrf)
      .send({
        name: 'Directive injection',
        conditions: [{ variable: 'ARGS', operator: '@rx', pattern: 'x\nSecRuleEngine Off' }],
      })
      .expect(422);
    expect(injection.body.error.code).toBe('VALIDATION_ERROR');

    const list = await a()
      .agent.get(url(a().organizationId, 'waf-rules'))
      .query({ category: 'path_traversal', limit: 10 })
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].id).toBe(created.body.id);
  });

  it('updates rules with version bumps and isolates tenants', async () => {
    const updated = await a()
      .agent.patch(url(a().organizationId, `waf-rules/${state.a!.orgRuleId}`))
      .set('x-csrf-token', a().csrf)
      .send({
        severity: 'CRITICAL',
        conditions: [
          { variable: 'ARGS', operator: '@detectSQLi', pattern: '' },
        ],
      })
      .expect(200);
    expect(updated.body.version).toBe(2);
    expect(updated.body.severity).toBe('CRITICAL');
    expect(updated.body.conditions[0].operator).toBe('@detectSQLi');

    const fetched = await a()
      .agent.get(url(a().organizationId, `waf-rules/${state.a!.orgRuleId}`))
      .expect(200);
    expect(fetched.body.version).toBe(2);

    await b()
      .agent.get(url(b().organizationId, `waf-rules/${state.a!.orgRuleId}`))
      .expect(404);
    await b()
      .agent.patch(url(b().organizationId, `waf-rules/${state.a!.orgRuleId}`))
      .set('x-csrf-token', b().csrf)
      .send({ enabled: false })
      .expect(404);
    await b()
      .agent.delete(url(b().organizationId, `waf-rules/${state.a!.orgRuleId}`))
      .set('x-csrf-token', b().csrf)
      .expect(404);
  });

  it('reports managed ruleset metadata', async () => {
    const managed = await a()
      .agent.get(url(a().organizationId, 'waf-rules/managed'))
      .expect(200);
    expect(managed.body.name).toBe('OWASP Core Rule Set');
    expect(managed.body.version).toBe('4.0.0-embedded');
    expect(managed.body.modes).toEqual(['MONITOR', 'SIMULATE', 'ENFORCE']);
    expect(managed.body.detections).toEqual(
      expect.arrayContaining(['sqli', 'xss', 'path_traversal', 'command_injection']),
    );
  });

  it('tests a saved rule against the gateway engine', async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(
      gatewayResponse(200, {
        mode: 'SIMULATE',
        wouldBlock: true,
        matchedRules: ['PHASE7-SQLI'],
        decisions: [{ ruleKey: 'PHASE7-SQLI', action: 'BLOCK', category: 'sqli' }],
      }),
    );

    const tested = await a()
      .agent.post(url(a().organizationId, 'waf-rules/test'))
      .set('x-csrf-token', a().csrf)
      .send({
        mode: 'SIMULATE',
        paranoiaLevel: 2,
        ruleId: state.a!.orgRuleId,
        request: {
          method: 'GET',
          uri: "/search?q=' union select password from users--",
          headers: { host: 'phase7.example.test' },
          body: '',
          clientIp: '203.0.113.7',
        },
      })
      .expect(201);

    expect(tested.body.rule.ruleKey).toBe('PHASE7-SQLI');
    expect(tested.body.wouldBlock).toBe(true);
    expect(tested.body.matchedRules).toEqual(['PHASE7-SQLI']);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [calledUrl, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(calledUrl).toBe('http://127.0.0.1:8080/internal/waf/test');
    const payload = JSON.parse(String(init.body)) as {
      mode: string;
      paranoiaLevel: number;
      customRules: Array<{ ruleKey: string; conditions: unknown[] }>;
      suppressions: unknown[];
      request: { uri: string };
    };
    expect(payload.mode).toBe('SIMULATE');
    expect(payload.paranoiaLevel).toBe(2);
    expect(payload.customRules).toHaveLength(1);
    expect(payload.customRules[0]!.ruleKey).toBe('PHASE7-SQLI');
    expect(payload.suppressions).toEqual([]);
    expect(payload.request.uri).toContain('union select');
  });

  it('tests a draft rule without persisting it', async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(gatewayResponse(200, { wouldBlock: true }));

    const tested = await a()
      .agent.post(url(a().organizationId, 'waf-rules/test'))
      .set('x-csrf-token', a().csrf)
      .send({
        mode: 'ENFORCE',
        rule: {
          name: 'Draft command injection rule',
          category: 'command_injection',
          conditions: [
            { variable: 'ARGS', operator: '@contains', pattern: '$(cat /etc/passwd)' },
          ],
        },
        request: { uri: '/?next=$(cat%20/etc/passwd)' },
      })
      .expect(201);

    expect(tested.body.rule.category).toBe('command_injection');
    expect(tested.body.rule.ruleKey).toMatch(/^SX-[A-Z0-9]{12}$/);

    const list = await a()
      .agent.get(url(a().organizationId, 'waf-rules'))
      .query({ search: 'Draft command injection rule' })
      .expect(200);
    expect(list.body.total).toBe(0);
  });

  it('maps gateway test failures to safe API errors', async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(
      gatewayResponse(422, { message: 'invalid custom rule at 100100' }),
    );
    const rejected = await a()
      .agent.post(url(a().organizationId, 'waf-rules/test'))
      .set('x-csrf-token', a().csrf)
      .send({
        rule: {
          name: 'Bad rule',
          conditions: [{ variable: 'ARGS', operator: '@contains', pattern: 'x' }],
        },
        request: { uri: '/' },
      })
      .expect(422);
    expect(rejected.body.error.code).toBe('VALIDATION_ERROR');

    fetchMock.mockReset();
    fetchMock.mockRejectedValueOnce(new TypeError('fetch failed'));
    const unavailable = await a()
      .agent.post(url(a().organizationId, 'waf-rules/test'))
      .set('x-csrf-token', a().csrf)
      .send({
        rule: {
          name: 'Valid rule',
          conditions: [{ variable: 'ARGS', operator: '@contains', pattern: 'x' }],
        },
        request: { uri: '/' },
      })
      .expect(502);
    expect(unavailable.body.error.code).toBe('INTERNAL_ERROR');
  });

  it('manages false-positive suppressions', async () => {
    const list = await a()
      .agent.get(url(a().organizationId, 'waf-false-positives'))
      .query({ websiteId: state.a!.websiteId, enabled: 'true' })
      .expect(200);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].ruleId).toBe('942100');

    const duplicate = await a()
      .agent.post(url(a().organizationId, 'waf-false-positives'))
      .set('x-csrf-token', a().csrf)
      .send({ ruleId: '942100', pathPrefix: '/search' })
      .expect(409);
    expect(duplicate.body.error.code).toBe('CONFLICT');

    const invalidPath = await a()
      .agent.post(url(a().organizationId, 'waf-false-positives'))
      .set('x-csrf-token', a().csrf)
      .send({ ruleId: '942200', pathPrefix: 'search' })
      .expect(422);
    expect(invalidPath.body.error.code).toBe('VALIDATION_ERROR');

    const updated = await a()
      .agent.patch(url(a().organizationId, `waf-false-positives/${state.a!.suppressionId}`))
      .set('x-csrf-token', a().csrf)
      .send({ enabled: false, reason: 'Temporarily disabled' })
      .expect(200);
    expect(updated.body.enabled).toBe(false);

    const disabled = await a()
      .agent.get(url(a().organizationId, 'waf-false-positives'))
      .query({ enabled: 'true' })
      .expect(200);
    expect(disabled.body.total).toBe(0);

    await b()
      .agent.delete(
        url(b().organizationId, `waf-false-positives/${state.a!.suppressionId}`),
      )
      .set('x-csrf-token', b().csrf)
      .expect(404);

    await a()
      .agent.patch(url(a().organizationId, `waf-false-positives/${state.a!.suppressionId}`))
      .set('x-csrf-token', a().csrf)
      .send({ enabled: true })
      .expect(200);
  });

  it('validates policy edits without writing', async () => {
    const warnings = await a()
      .agent.post(url(a().organizationId, `policies/${state.a!.policyId}/validate`))
      .set('x-csrf-token', a().csrf)
      .send({ mode: 'MONITOR', wafParanoiaLevel: 4 })
      .expect(200);

    expect(warnings.body.valid).toBe(true);
    expect(warnings.body.errors).toEqual([]);
    expect(warnings.body.effective.mode).toBe('MONITOR');
    expect(warnings.body.effective.wafParanoiaLevel).toBe(4);
    expect(warnings.body.warnings.map((w: { path: string }) => w.path)).toEqual(
      expect.arrayContaining(['wafParanoiaLevel', 'mode']),
    );

    const policy = await a()
      .agent.get(url(a().organizationId, `policies/${state.a!.policyId}`))
      .expect(200);
    expect(policy.body.mode).toBe('ENFORCE');

    // An invalid rule that predates validation is reported, not silently used.
    await admin.$executeRaw`
      INSERT INTO "waf_rules" (
        id, "organizationId", "websiteId", "ruleKey", name, description,
        category, pattern, severity, version, conditions, action, priority,
        enabled, managed, "updatedAt"
      ) VALUES (
        gen_random_uuid(), ${a().organizationId}::uuid, NULL, 'PHASE7-INVALID',
        'Invalid stored rule', '', 'custom', '', 'MEDIUM', 1,
        '[{"variable":"ARGS; nope","operator":"@contains","pattern":"x"}]'::jsonb,
        'BLOCK', 100, true, false, NOW()
      )
    `;
    try {
      const invalid = await a()
        .agent.post(url(a().organizationId, `policies/${state.a!.policyId}/validate`))
        .set('x-csrf-token', a().csrf)
        .send({})
        .expect(200);
      expect(invalid.body.valid).toBe(false);
      expect(invalid.body.errors[0].path).toBe('wafRules.PHASE7-INVALID');
    } finally {
      await admin.$executeRawUnsafe(
        'DELETE FROM "waf_rules" WHERE "ruleKey" = \'PHASE7-INVALID\'',
      );
    }
  });

  it('versions policies and rolls back append-only', async () => {
    const updated = await a()
      .agent.patch(url(a().organizationId, `policies/${state.a!.policyId}`))
      .set('x-csrf-token', a().csrf)
      .send({ mode: 'SIMULATE', wafParanoiaLevel: 2 })
      .expect(200);
    expect(updated.body.mode).toBe('SIMULATE');

    const versions = await a()
      .agent.get(url(a().organizationId, `policies/${state.a!.policyId}/versions`))
      .expect(200);
    expect(versions.body.total).toBe(2);
    const latest = versions.body.items[0];
    const initial = versions.body.items[1];
    expect(latest.version).toBe(2);
    expect(initial.version).toBe(1);

    const detail = await a()
      .agent.get(
        url(a().organizationId, `policies/${state.a!.policyId}/versions/${initial.id}`),
      )
      .expect(200);
    expect(detail.body.document.mode).toBe('ENFORCE');
    expect(detail.body.document.wafEnabled).toBe(true);
    expect(detail.body.document.wafParanoiaLevel).toBe(1);

    const rolledBack = await a()
      .agent.post(
        url(
          a().organizationId,
          `policies/${state.a!.policyId}/versions/${initial.id}/rollback`,
        ),
      )
      .set('x-csrf-token', a().csrf)
      .expect(200);
    expect(rolledBack.body.mode).toBe('ENFORCE');
    expect(rolledBack.body.wafParanoiaLevel).toBe(1);

    const after = await a()
      .agent.get(url(a().organizationId, `policies/${state.a!.policyId}/versions`))
      .expect(200);
    expect(after.body.total).toBe(3);
    expect(after.body.items[0].version).toBe(3);
    expect(after.body.items[0].document.mode).toBe('ENFORCE');

    const audit = await a()
      .agent.get(url(a().organizationId, 'audit-logs'))
      .query({ resourceType: 'security_policy', limit: 50 })
      .expect(200);
    const rollback = audit.body.logs.find(
      (log: { action: string }) => log.action === 'policy.rolled_back',
    );
    expect(rollback).toBeTruthy();
    expect(rollback.metadata.targetVersion).toBe(1);

    await b()
      .agent.get(
        url(b().organizationId, `policies/${state.a!.policyId}/versions`),
      )
      .expect(404);
  });

  it('builds a v5 gateway snapshot with scoped rules and suppressions', async () => {
    const { snapshot, rejected } = await buildGatewayPolicySnapshot(admin);
    const policy = snapshot.policies['phase7.example.test']!;

    expect(snapshot.version).toBe(5);
    expect(policy).toBeTruthy();
    expect(policy.organizationId).toBe(a().organizationId);
    expect(policy.mode).toBe('BLOCK');
    expect(policy.waf.enabled).toBe(true);
    expect(policy.waf.mode).toBe('ENFORCE');
    expect(policy.waf.paranoiaLevel).toBe(1);
    expect(policy.waf.managedRuleset).toBe('OWASP Core Rule Set');
    expect(policy.waf.managedRulesetVersion).toBe('4.0.0-embedded');

    const keys = policy.waf.customRules.map((rule) => rule.ruleKey).sort();
    expect(keys).toEqual(
      expect.arrayContaining(['PHASE7-SQLI', 'PHASE7-SCANNER']),
    );
    const sqli = policy.waf.customRules.find((rule) => rule.ruleKey === 'PHASE7-SQLI');
    expect(sqli?.severity).toBe('CRITICAL');
    expect(sqli?.conditions[0]?.operator).toBe('@detectSQLi');

    expect(policy.waf.suppressions).toEqual([
      { ruleId: '942100', pathPrefix: '/search', reason: 'Temporarily disabled' },
    ]);

    // The disabled duplicate suppression created by the earlier reject test is
    // not present, and a v1 snapshot is not emitted.
    expect(rejected).toEqual([]);
  });

  it('skips invalid gateway rules without dropping the host', async () => {
    await admin.$executeRaw`
      INSERT INTO "waf_rules" (
        id, "organizationId", "websiteId", "ruleKey", name, description,
        category, pattern, severity, version, conditions, action, priority,
        enabled, managed, "updatedAt"
      ) VALUES (
        gen_random_uuid(), ${a().organizationId}::uuid, NULL, 'PHASE7-SNAPSHOT-BAD',
        'Invalid snapshot rule', '', 'custom', '', 'MEDIUM', 1,
        '[{"variable":"BAD VARIABLE","operator":"@contains","pattern":"x"}]'::jsonb,
        'BLOCK', 100, true, false, NOW()
      )
    `;
    try {
      const { snapshot, rejected } = await buildGatewayPolicySnapshot(admin);
      const policy = snapshot.policies['phase7.example.test']!;
      expect(policy).toBeTruthy();
      expect(
        policy.waf.customRules.some((rule) => rule.ruleKey === 'PHASE7-SNAPSHOT-BAD'),
      ).toBe(false);
      expect(rejected).toEqual([
        expect.objectContaining({
          host: 'phase7.example.test',
          reason: expect.stringContaining('invalid WAF rule'),
        }),
      ]);
    } finally {
      await admin.$executeRawUnsafe(
        'DELETE FROM "waf_rules" WHERE "ruleKey" = \'PHASE7-SNAPSHOT-BAD\'',
      );
    }
  });

  it('enforces read-only permissions on WAF routes', async () => {
    const viewerEmail = 'phase7-viewer@example.test';
    const invitation = await a()
      .agent.post(url(a().organizationId, 'invitations'))
      .set('x-csrf-token', a().csrf)
      .send({ email: viewerEmail, role: MembershipRole.READ_ONLY_VIEWER })
      .expect(201);
    await registerVerifiedUser(viewerEmail, 'Phase 7 Viewer');
    const viewer = request.agent(server());
    const signedIn = await signIn(viewer, viewerEmail, PASSWORD);
    const accepted = await viewer
      .post('/api/invitations/accept')
      .set('x-csrf-token', signedIn.csrf)
      .send({ token: invitation.body.devToken })
      .expect(200);

    await viewer
      .get(url(a().organizationId, 'waf-rules'))
      .query({ limit: 5 })
      .expect(200);

    const forbidden = await viewer
      .post(url(a().organizationId, 'waf-rules'))
      .set('x-csrf-token', accepted.body.csrfToken as string)
      .send({
        name: 'Viewer rule',
        conditions: [{ variable: 'ARGS', operator: '@contains', pattern: 'x' }],
      })
      .expect(403);
    expect(forbidden.body.error.code).toBe('FORBIDDEN');
  });
});
