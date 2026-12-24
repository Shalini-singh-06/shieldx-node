import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, type PrismaClient } from '@shieldx/database';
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
});

type Agent = ReturnType<typeof request.agent>;

const PASSWORD = 'LocalOnlyPass123!';
const EMAIL = 'phase17-onboarding@example.test';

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
  const token = registration.body.devToken as string;
  expect(token).toBeTruthy();
  await request(server()).post('/api/auth/email/verify').send({ token }).expect(200);
}

async function signIn(agent: Agent, email = EMAIL): Promise<string> {
  const login = await agent
    .post('/api/auth/login')
    .send({ email, password: PASSWORD })
    .expect(200);
  return login.body.csrfToken as string;
}

async function enableMfa(
  agent: Agent,
  csrf: string,
): Promise<{ csrf: string; secret: string }> {
  const setup = await agent.post('/api/auth/mfa/setup').set('x-csrf-token', csrf).expect(200);
  const secret = setup.body.secret as string;
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', csrf)
    .send({ code: generateTotpCode(secret) })
    .expect(200);
  return { csrf: enabled.body.csrfToken as string, secret };
}

beforeAll(async () => {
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

describe('Phase 17 customer onboarding', () => {
  it('runs the full journey and persists progress across sessions', async () => {
    await registerVerifiedUser(EMAIL, 'Onboarding Owner');
    const agent = request.agent(server());
    let csrf = await signIn(agent);

    // Organization creation carries the first-run fields and associates the
    // creator as OWNER.
    const created = await agent
      .post('/api/organizations')
      .set('x-csrf-token', csrf)
      .send({
        name: 'Phase 17 Security',
        organizationType: 'enterprise',
        companySize: '201-500',
        country: 'IN',
        timezone: 'Asia/Kolkata',
        industry: 'Financial Services',
        website: 'https://phase17.example.test',
        supportEmail: 'security@phase17.example.test',
      })
      .expect(201);
    const organizationId = created.body.organization.id as string;
    expect(created.body.role).toBe('OWNER');
    expect(created.body.organization.organizationType).toBe('enterprise');
    expect(created.body.organization.onboardingCompletedAt).toBeNull();

    // Privileged organization access still requires MFA; enabling it is part of
    // onboarding before the new organization becomes the active session.
    const mfa = await enableMfa(agent, csrf);
    csrf = mfa.csrf;
    const switched = await agent
      .post(`/api/organizations/${organizationId}/switch`)
      .set('x-csrf-token', csrf)
      .expect(200);
    csrf = switched.body.csrfToken as string;

    const base = `/api/organizations/${organizationId}`;

    let state = await agent.get(`${base}/onboarding`).expect(200);
    expect(state.body.completed).toBe(false);
    expect(state.body.steps.find((step: { id: string }) => step.id === 'account').status).toBe(
      'complete',
    );
    expect(
      state.body.steps.find((step: { id: string }) => step.id === 'organization').status,
    ).toBe('complete');
    expect(state.body.steps.find((step: { id: string }) => step.id === 'profile').status).toBe(
      'pending',
    );
    expect(state.body.nextStep).toBe('profile');

    // A mandatory step cannot be skipped.
    const skipProfile = await agent
      .post(`${base}/onboarding/steps/profile/skip`)
      .set('x-csrf-token', csrf)
      .expect(400);
    expect(skipProfile.body.error.code).toBe('ONBOARDING_STEP_REQUIRED');

    // Profile completion validates the required profile fields.
    const incompleteProfile = await agent
      .post(`${base}/onboarding/steps/profile/complete`)
      .set('x-csrf-token', csrf)
      .expect(400);
    expect(incompleteProfile.body.error.code).toBe('ONBOARDING_PROFILE_INCOMPLETE');

    // Profile is saved against the organization, so it survives a new session.
    await agent
      .patch(base)
      .set('x-csrf-token', csrf)
      .send({
        description: 'A security team protecting customer-facing financial workloads.',
        supportEmail: 'security@phase17.example.test',
        website: 'https://phase17.example.test',
        logoDataUrl:
          'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
      })
      .expect(200);

    const reloaded = await agent.get(base).expect(200);
    expect(reloaded.body.description).toContain('financial workloads');
    expect(reloaded.body.logoDataUrl).toMatch(/^data:image\/png;base64,/);
    expect(reloaded.body.onboarding.nextStep).toBe('profile');

    state = await agent
      .post(`${base}/onboarding/steps/profile/complete`)
      .set('x-csrf-token', csrf)
      .expect(200);
    expect(state.body.steps.find((step: { id: string }) => step.id === 'profile').status).toBe(
      'complete',
    );
    expect(state.body.nextStep).toBe('team');

    // Invite two members using existing enum roles.
    await agent
      .post(`${base}/invitations`)
      .set('x-csrf-token', csrf)
      .send({ email: 'phase17-analyst@example.test', role: 'SECURITY_ANALYST' })
      .expect(201);
    const invited = await agent
      .post(`${base}/invitations`)
      .set('x-csrf-token', csrf)
      .send({ email: 'phase17-viewer@example.test', role: 'READ_ONLY_VIEWER' })
      .expect(201);
    expect(invited.body.status).toBe('PENDING');

    const invitations = await agent.get(`${base}/invitations`).expect(200);
    expect(
      invitations.body.invitations.filter(
        (invitation: { email: string }) => invitation.email.startsWith('phase17-'),
      ),
    ).toHaveLength(2);
    expect(invitations.body.invitations[0].status).toBe('PENDING');

    state = await agent
      .post(`${base}/onboarding/steps/team/complete`)
      .set('x-csrf-token', csrf)
      .expect(200);
    expect(state.body.nextStep).toBe('preferences');

    // Preferences are optional: skipping keeps them out of completed steps.
    state = await agent
      .post(`${base}/onboarding/steps/preferences/skip`)
      .set('x-csrf-token', csrf)
      .expect(200);
    expect(state.body.steps.find((step: { id: string }) => step.id === 'preferences').status).toBe(
      'skipped',
    );
    expect(state.body.skippedSteps).toContain('preferences');
    expect(state.body.nextStep).toBeNull();

    state = await agent.post(`${base}/onboarding/complete`).set('x-csrf-token', csrf).expect(200);
    expect(state.body.completed).toBe(true);
    expect(state.body.completedAt).toBeTruthy();

    const me = await agent.get('/api/auth/me').expect(200);
    const active = me.body.organizations.find(
      (organization: { id: string }) => organization.id === organizationId,
    );
    expect(active.onboardingCompleted).toBe(true);

    // A returning customer signs in again and lands in the completed
    // organization without being forced through onboarding.
    const returning = request.agent(server());
    const returningLogin = await returning
      .post('/api/auth/login')
      .send({ email: EMAIL, password: PASSWORD })
      .expect(200);
    expect(returningLogin.body.mfaRequired).toBe(true);
    await returning
      .post('/api/auth/mfa/verify')
      .send({ code: generateTotpCode(mfa.secret) })
      .expect(200);
    const returningMe = await returning.get('/api/auth/me').expect(200);
    expect(returningMe.body.activeOrganization.id).toBe(organizationId);
    expect(returningMe.body.activeOrganization.onboardingCompleted).toBe(true);
    const returningState = await returning.get(`${base}/onboarding`).expect(200);
    expect(returningState.body.completed).toBe(true);
    expect(returningState.body.skippedSteps).toContain('preferences');
  });

  it('rejects invalid organization and invitation input', async () => {
    const validationEmail = 'phase17-validation@example.test';
    await registerVerifiedUser(validationEmail, 'Onboarding Validation');
    const agent = request.agent(server());
    let csrf = await signIn(agent, validationEmail);

    const badWebsite = await agent
      .post('/api/organizations')
      .set('x-csrf-token', csrf)
      .send({ name: 'Phase 17 Invalid', website: 'not-a-url' })
      .expect(422);
    expect(badWebsite.body.error.code).toBe('VALIDATION_ERROR');

    const badLogo = await agent
      .post('/api/organizations')
      .set('x-csrf-token', csrf)
      .send({ name: 'Phase 17 Invalid', logoDataUrl: 'javascript:alert(1)' })
      .expect(422);
    expect(badLogo.body.error.code).toBe('VALIDATION_ERROR');

    const created = await agent
      .post('/api/organizations')
      .set('x-csrf-token', csrf)
      .send({ name: 'Phase 17 Validation Org' })
      .expect(201);
    const organizationId = created.body.organization.id as string;
    const secondMfa = await enableMfa(agent, csrf);
    csrf = secondMfa.csrf;
    const switched = await agent
      .post(`/api/organizations/${organizationId}/switch`)
      .set('x-csrf-token', csrf)
      .expect(200);
    csrf = switched.body.csrfToken as string;

    const base = `/api/organizations/${organizationId}`;
    // The organization step is not complete without the first-run fields.
    const blocked = await agent
      .post(`${base}/onboarding/steps/profile/complete`)
      .set('x-csrf-token', csrf)
      .expect(400);
    expect(blocked.body.error.code).toBe('ONBOARDING_ORGANIZATION_INCOMPLETE');

    const badRole = await agent
      .post(`${base}/invitations`)
      .set('x-csrf-token', csrf)
      .send({ email: 'phase17-nope@example.test', role: 'SUPER_USER' })
      .expect(422);
    expect(badRole.body.error.code).toBe('VALIDATION_ERROR');
  });
});
