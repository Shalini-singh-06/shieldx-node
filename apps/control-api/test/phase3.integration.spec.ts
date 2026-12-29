import { randomUUID } from 'node:crypto';
import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { createPrismaClient, MembershipRole, type PrismaClient } from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { generateTotpCode } from '../src/common/crypto/totp';
import { DatabaseService } from '../src/database/database.service';
import { resetTestData } from './support/test-database';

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

async function enableMfa(
  agent: Agent,
  csrf: string,
): Promise<{ csrf: string; secret: string }> {
  const setup = await agent
    .post('/api/auth/mfa/setup')
    .set('x-csrf-token', csrf)
    .expect(200);
  const secret = setup.body.secret as string;
  const enabled = await agent
    .post('/api/auth/mfa/enable')
    .set('x-csrf-token', csrf)
    .send({ code: generateTotpCode(secret) })
    .expect(200);
  expect(enabled.body.recoveryCodes).toHaveLength(10);
  return { csrf: enabled.body.csrfToken as string, secret };
}

async function createOrganization(
  agent: Agent,
  csrf: string,
  name: string,
): Promise<string> {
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
  const members = await agent
    .get(`/api/organizations/${organizationId}/members`)
    .expect(200);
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

describe('Phase 3 authentication, authorization and tenant isolation', () => {
  const ownerA = {
    email: 'owner-a@example.test',
    displayName: 'Owner A',
  };
  const ownerB = {
    email: 'owner-b@example.test',
    displayName: 'Owner B',
  };
  const viewer = {
    email: 'viewer-a@example.test',
    displayName: 'Viewer A',
  };

  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    aSessionId?: string;
    viewerAgent?: Agent;
    viewerCsrf?: string;
  } = {};

  it('requires email verification and never reveals whether an email exists', async () => {
    const registration = await request(server())
      .post('/api/auth/register')
      .send({ email: ownerA.email, displayName: ownerA.displayName, password: PASSWORD })
      .expect(201);

    await request(server())
      .post('/api/auth/login')
      .send({ email: ownerA.email, password: PASSWORD })
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('EMAIL_NOT_VERIFIED'));

    // A duplicate registration must look identical to a fresh one: same 201,
    // same body shape, and no second verification token for the real owner.
    await request(server())
      .post('/api/auth/register')
      .send({
        email: ownerA.email,
        displayName: ownerA.displayName,
        password: PASSWORD,
      })
      .expect(201)
      .expect(({ body }) => {
        expect(body.verificationRequired).toBe(true);
        expect(body.user.email).toBe(ownerA.email);
        expect(body.devToken).toBeUndefined();
      });

    await request(server())
      .post('/api/auth/email/verify')
      .send({ token: registration.body.devToken })
      .expect(200);
  });

  it('rejects unsafe requests without a matching CSRF token', async () => {
    const agent = request.agent(server());
    const signedIn = await signIn(agent, ownerA.email, PASSWORD);

    await agent.post('/api/auth/logout').expect(403).expect(({ body }) => {
      expect(body.error.code).toBe('CSRF_INVALID');
    });

    // A forged header that does not match the cookie is also rejected.
    await agent
      .post('/api/auth/logout')
      .set('x-csrf-token', 'forged-token')
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('CSRF_INVALID'));

    // The session is still usable with the correct token.
    await agent
      .post('/api/auth/logout')
      .set('x-csrf-token', signedIn.csrf)
      .expect(200);
  });

  it('requires MFA for privileged organization access', async () => {
    const agent = request.agent(server());
    const signedIn = await signIn(agent, ownerA.email, PASSWORD);
    const organizationId = await createOrganization(agent, signedIn.csrf, 'Org A');

    await agent
      .get('/api/organizations')
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('MFA_REQUIRED'));

    await agent
      .post(`/api/organizations/${organizationId}/switch`)
      .set('x-csrf-token', signedIn.csrf)
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('MFA_REQUIRED'));

    const mfa = await enableMfa(agent, signedIn.csrf);
    const csrf = await switchOrganization(agent, mfa.csrf, organizationId);

    const me = await agent.get('/api/auth/me').expect(200);
    expect(me.body.activeOrganization.id).toBe(organizationId);
    expect(me.body.activeOrganization.role).toBe(MembershipRole.OWNER);

    const organization = await agent.get(`/api/organizations/${organizationId}`).expect(200);
    expect(organization.body.permissions).toEqual(
      expect.arrayContaining(['organization:delete', 'member:invite', 'session:revoke']),
    );

    state.a = {
      agent,
      csrf,
      organizationId,
      membershipId: '',
      userId: me.body.user.id,
      email: ownerA.email,
      secret: mfa.secret,
    };
    state.aSessionId = me.body.session.id;
  });

  it('creates a second organization that is fully isolated from the first', async () => {
    state.b = await bootstrapOwner(ownerB.email, 'Org B');

    const updated = await state.b.agent
      .patch(`/api/organizations/${state.b.organizationId}`)
      .set('x-csrf-token', state.b.csrf)
      .send({ name: 'Org B Renamed' })
      .expect(200);
    expect(updated.body.name).toBe('Org B Renamed');
  });

  it('denies cross-tenant organization access even with a valid session', async () => {
    const a = state.a!;
    const b = state.b!;

    await a.agent
      .get(`/api/organizations/${b.organizationId}`)
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('ORGANIZATION_CONTEXT_MISMATCH'));

    await a.agent
      .get(`/api/organizations/${b.organizationId}/members`)
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('ORGANIZATION_CONTEXT_MISMATCH'));

    await a.agent
      .get(`/api/organizations/${b.organizationId}/audit-logs`)
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('ORGANIZATION_CONTEXT_MISMATCH'));

    // A resource id from another tenant is not addressable through the caller's
    // own organization, and membership is revalidated from the database.
    await a.agent
      .delete(`/api/organizations/${a.organizationId}/members/${b.membershipId}`)
      .set('x-csrf-token', a.csrf)
      .expect(404)
      .expect(({ body }) => expect(body.error.code).toBe('NOT_FOUND'));
  });

  it('rejects a tampered active organization when the user has no membership', async () => {
    const a = state.a!;
    const b = state.b!;

    await admin.session.update({
      where: { id: state.aSessionId! },
      data: { activeOrganizationId: b.organizationId },
    });

    await a.agent
      .get(`/api/organizations/${b.organizationId}`)
      .expect(404)
      .expect(({ body }) => expect(body.error.code).toBe('ORGANIZATION_NOT_FOUND'));

    await admin.session.update({
      where: { id: state.aSessionId! },
      data: { activeOrganizationId: a.organizationId },
    });

    await a.agent.get(`/api/organizations/${a.organizationId}`).expect(200);
  });

  it('keeps audit logs scoped to the active organization', async () => {
    const a = state.a!;
    const b = state.b!;

    const logsA = await a.agent
      .get(`/api/organizations/${a.organizationId}/audit-logs`)
      .expect(200);
    const actionsA = logsA.body.logs.map((log: { action: string }) => log.action);
    expect(actionsA).toContain('organization.created');
    expect(actionsA).not.toContain('organization.updated');

    const logsB = await b.agent
      .get(`/api/organizations/${b.organizationId}/audit-logs`)
      .expect(200);
    const actionsB = logsB.body.logs.map((log: { action: string }) => log.action);
    expect(actionsB).toContain('organization.updated');
    expect(logsB.body.logs.every((log: { id: string }) => typeof log.id === 'string')).toBe(true);
  });

  it('enforces role permissions for invited viewers', async () => {
    const a = state.a!;

    const invitation = await a.agent
      .post(`/api/organizations/${a.organizationId}/invitations`)
      .set('x-csrf-token', a.csrf)
      .send({ email: viewer.email, role: MembershipRole.READ_ONLY_VIEWER })
      .expect(201);
    expect(invitation.body.devToken).toBeTruthy();

    await registerVerifiedUser(viewer.email, viewer.displayName);
    const agent = request.agent(server());
    const signedIn = await signIn(agent, viewer.email, PASSWORD);

    const accepted = await agent
      .post('/api/invitations/accept')
      .set('x-csrf-token', signedIn.csrf)
      .send({ token: invitation.body.devToken })
      .expect(200);
    expect(accepted.body.role).toBe(MembershipRole.READ_ONLY_VIEWER);

    state.viewerAgent = agent;
    state.viewerCsrf = accepted.body.csrfToken as string;

    await agent
      .get(`/api/organizations/${a.organizationId}/members`)
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('FORBIDDEN'));

    await agent
      .patch(`/api/organizations/${a.organizationId}`)
      .set('x-csrf-token', state.viewerCsrf!)
      .send({ name: 'Viewer Rename Attempt' })
      .expect(403)
      .expect(({ body }) => expect(body.error.code).toBe('FORBIDDEN'));

    const audit = await agent
      .get(`/api/organizations/${a.organizationId}/audit-logs`)
      .expect(200);
    expect(audit.body.logs.map((log: { action: string }) => log.action)).toContain(
      'invitation.accepted',
    );
  });

  it('refuses to revoke another tenant invitation', async () => {
    const a = state.a!;
    const b = state.b!;

    const invitation = await b.agent
      .post(`/api/organizations/${b.organizationId}/invitations`)
      .set('x-csrf-token', b.csrf)
      .send({ email: 'invitee-b@example.test', role: MembershipRole.READ_ONLY_VIEWER })
      .expect(201);

    await a.agent
      .delete(`/api/organizations/${a.organizationId}/invitations/${invitation.body.id}`)
      .set('x-csrf-token', a.csrf)
      .expect(404)
      .expect(({ body }) => expect(body.error.code).toBe('NOT_FOUND'));

    await b.agent
      .delete(`/api/organizations/${b.organizationId}/invitations/${invitation.body.id}`)
      .set('x-csrf-token', b.csrf)
      .expect(200);
  });

  it('revokes sessions and blocks cross-user session revocation', async () => {
    const a = state.a!;
    const b = state.b!;

    const secondAgent = request.agent(server());
    await signIn(secondAgent, a.email, PASSWORD, a.secret);
    const secondMe = await secondAgent.get('/api/auth/me').expect(200);
    const secondSessionId = secondMe.body.session.id as string;

    const meB = await b.agent.get('/api/auth/me').expect(200);
    const bSessionId = meB.body.session.id as string;

    await a.agent
      .delete(`/api/auth/sessions/${bSessionId}`)
      .set('x-csrf-token', a.csrf)
      .expect(404);

    const sessions = await a.agent.get('/api/auth/sessions').expect(200);
    const target = sessions.body.find(
      (session: { id: string }) => session.id === secondSessionId,
    );
    expect(target).toBeDefined();

    await a.agent
      .delete(`/api/auth/sessions/${secondSessionId}`)
      .set('x-csrf-token', a.csrf)
      .expect(200);

    await secondAgent.get('/api/auth/me').expect(401);
    await a.agent.get('/api/auth/me').expect(200);

    // Logging out the viewer invalidates their own session only.
    await state.viewerAgent!
      .post('/api/auth/logout')
      .set('x-csrf-token', state.viewerCsrf!)
      .expect(200);
    await state.viewerAgent!.get('/api/auth/me').expect(401);
    await a.agent.get('/api/auth/me').expect(200);
  });

  it('resets passwords, invalidates old sessions and accepts the new password', async () => {
    const email = 'reset-user@example.test';
    await registerVerifiedUser(email, 'Reset User');
    const agent = request.agent(server());
    await signIn(agent, email, PASSWORD);
    await agent.get('/api/auth/me').expect(200);

    const forgot = await request(server())
      .post('/api/auth/password/forgot')
      .send({ email })
      .expect(202);
    expect(forgot.body.devToken).toBeTruthy();

    const newPassword = 'BrandNewPass456!';
    await request(server())
      .post('/api/auth/password/reset')
      .send({ token: forgot.body.devToken, password: newPassword })
      .expect(200);

    await agent.get('/api/auth/me').expect(401);

    await request(server())
      .post('/api/auth/login')
      .send({ email, password: PASSWORD })
      .expect(401);
    const relogin = request.agent(server());
    await signIn(relogin, email, newPassword);
  });

  it('throttles repeated failed logins in the database', async () => {
    const email = 'throttle-target@example.test';
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await request(server())
        .post('/api/auth/login')
        .send({ email, password: 'WrongPassword123!' })
        .expect(401);
    }
    await request(server())
      .post('/api/auth/login')
      .send({ email, password: 'WrongPassword123!' })
      .expect(429)
      .expect(({ body }) => expect(body.error.code).toBe('LOGIN_THROTTLED'));
  });

  it('enforces PostgreSQL row-level security as defense in depth', async () => {
    const a = state.a!;
    const b = state.b!;
    const database = app.get(DatabaseService);

    const eventA = randomUUID();
    const eventB = randomUUID();
    await admin.securityEvent.createMany({
      data: [
        {
          id: eventA,
          organizationId: a.organizationId,
          occurredAt: new Date(),
          sourceIp: '203.0.113.10',
          method: 'GET',
          path: '/a',
          statusCode: 200,
          ruleId: 'rls-a',
          action: 'ALLOW',
          severity: 'INFO',
        },
        {
          id: eventB,
          organizationId: b.organizationId,
          occurredAt: new Date(),
          sourceIp: '203.0.113.11',
          method: 'GET',
          path: '/b',
          statusCode: 200,
          ruleId: 'rls-b',
          action: 'ALLOW',
          severity: 'INFO',
        },
      ],
    });

    const countA = await database.withOrganization(a.organizationId, a.userId, (tx) =>
      tx.securityEvent.count(),
    );
    expect(countA).toBe(1);

    // Without an organization context, tenant-scoped tables return nothing even
    // under the application role.
    const countWithoutContext = await database.client.securityEvent.count();
    expect(countWithoutContext).toBe(0);

    await expect(
      database.withOrganization(a.organizationId, a.userId, (tx) =>
        tx.securityEvent.create({
          data: {
            organizationId: b.organizationId,
            occurredAt: new Date(),
            sourceIp: '203.0.113.12',
            method: 'GET',
            path: '/cross',
            statusCode: 200,
            ruleId: 'rls-cross',
            action: 'ALLOW',
            severity: 'INFO',
          },
        }),
      ),
    ).rejects.toThrow(/row-level security/i);
  });
});
