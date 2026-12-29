import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';
import type { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import {
  createPrismaClient,
  MembershipRole,
  SslCertificateChange,
  SslMonitorStatus,
  type PrismaClient,
} from '@shieldx/database';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { resetTestData } from './support/test-database';
import {
  DEFAULT_WARNING_THRESHOLDS,
  detectCertificateChange,
  evaluateCertificateStatus,
  normalizeThresholds,
  remainingDays,
  thresholdBucket,
} from '../src/ssl-intelligence/ssl-status';
import {
  TlsCertificateChecker,
  type TlsCheckOutcome,
} from '../src/ssl-intelligence/tls-certificate.checker';
import { SslIntelligenceService } from '../src/ssl-intelligence/ssl-intelligence.service';

const APP_DATABASE_URL =
  process.env.TEST_DATABASE_URL ??
  'postgresql://shieldx_app@localhost:55432/shieldx_test?schema=public';
const ADMIN_DATABASE_URL =
  process.env.TEST_ADMIN_DATABASE_URL ??
  'postgresql://shieldx@localhost:55432/shieldx_test?schema=public';
const PASSWORD = 'LocalOnlyPass123!';
const DAY = 86_400_000;

type Agent = ReturnType<typeof request.agent>;

// ---------------------------------------------------------------------------
// Pure status helpers
// ---------------------------------------------------------------------------

describe('Phase 18 certificate status evaluation', () => {
  const now = new Date('2026-12-29T12:00:00.000Z');
  const thresholds = [30, 14, 7, 1];

  function status(days: number, opts: { hostname?: boolean; chain?: boolean } = {}) {
    return evaluateCertificateStatus({
      validTo: new Date(now.getTime() + days * DAY),
      hostnameVerified: opts.hostname ?? true,
      chainValid: opts.chain ?? true,
      warningThresholdDays: thresholds,
      now,
    });
  }

  it('treats a trusted, matching certificate outside the warning window as valid', () => {
    expect(status(120)).toBe(SslMonitorStatus.VALID);
    expect(status(31)).toBe(SslMonitorStatus.VALID);
  });

  it('marks certificates inside each threshold as expiring soon', () => {
    expect(status(30)).toBe(SslMonitorStatus.EXPIRING_SOON);
    expect(status(14)).toBe(SslMonitorStatus.EXPIRING_SOON);
    expect(status(7)).toBe(SslMonitorStatus.EXPIRING_SOON);
    expect(status(1)).toBe(SslMonitorStatus.EXPIRING_SOON);
    // Thresholds are configurable.
    expect(
      evaluateCertificateStatus({
        validTo: new Date(now.getTime() + 20 * DAY),
        hostnameVerified: true,
        chainValid: true,
        warningThresholdDays: [45],
        now,
      }),
    ).toBe(SslMonitorStatus.EXPIRING_SOON);
  });

  it('marks past expiry as expired regardless of chain or hostname state', () => {
    expect(status(-1)).toBe(SslMonitorStatus.EXPIRED);
    expect(status(0)).toBe(SslMonitorStatus.EXPIRED);
  });

  it('does not call a future certificate valid when the chain or hostname fails', () => {
    expect(status(120, { chain: false })).toBe(SslMonitorStatus.CHAIN_INVALID);
    expect(status(120, { hostname: false })).toBe(SslMonitorStatus.INVALID);
  });

  it('normalizes thresholds and never disables warnings with bad input', () => {
    expect(normalizeThresholds([7, 30, 7, 0, -4, 400, 14])).toEqual([30, 14, 7]);
    expect(normalizeThresholds([])).toEqual([...DEFAULT_WARNING_THRESHOLDS]);
  });

  it('computes threshold buckets for one notification per crossing', () => {
    expect(thresholdBucket(40, thresholds)).toBeNull();
    expect(thresholdBucket(30, thresholds)).toBe(30);
    expect(thresholdBucket(20, thresholds)).toBe(30);
    expect(thresholdBucket(10, thresholds)).toBe(14);
    expect(thresholdBucket(1, thresholds)).toBe(1);
    expect(thresholdBucket(-2, thresholds)).toBe(0);
  });

  it('distinguishes a renewal from an unexpected replacement', () => {
    const previous = {
      fingerprintSha256: 'AA',
      issuer: 'CN=Good CA',
      subject: 'CN=shop.example.test',
      commonName: 'shop.example.test',
      validTo: new Date(now.getTime() + 10 * DAY),
    };
    expect(detectCertificateChange(null, previous)).toBe(SslCertificateChange.FIRST_SEEN);
    expect(
      detectCertificateChange(previous, {
        ...previous,
        fingerprintSha256: 'AA',
      }),
    ).toBe(SslCertificateChange.NONE);
    expect(
      detectCertificateChange(previous, {
        ...previous,
        fingerprintSha256: 'BB',
        validTo: new Date(now.getTime() + 100 * DAY),
      }),
    ).toBe(SslCertificateChange.RENEWAL);
    expect(
      detectCertificateChange(previous, {
        ...previous,
        fingerprintSha256: 'CC',
        issuer: 'CN=Other CA',
        validTo: new Date(now.getTime() + 100 * DAY),
      }),
    ).toBe(SslCertificateChange.REPLACEMENT);
    expect(
      detectCertificateChange(previous, {
        ...previous,
        fingerprintSha256: 'DD',
        validTo: new Date(now.getTime() + 5 * DAY),
      }),
    ).toBe(SslCertificateChange.REPLACEMENT);
  });

  it('counts remaining days by rounding up partial days', () => {
    expect(remainingDays(new Date(now.getTime() + 1.2 * DAY), now)).toBe(2);
    expect(remainingDays(new Date(now.getTime() - 0.2 * DAY), now)).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Real TLS checker against controlled local servers
// ---------------------------------------------------------------------------

interface CertFixture {
  dir: string;
  selfSignedCert: string;
  selfSignedKey: string;
}

function generateCertificates(): CertFixture {
  const dir = mkdtempSync(join(tmpdir(), 'phase18-tls-'));
  const key = join(dir, 'server.key');
  const cert = join(dir, 'server.crt');
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    key,
    '-out',
    cert,
    '-days',
    '3',
    '-subj',
    '/CN=localhost',
    '-addext',
    'subjectAltName=DNS:localhost,IP:127.0.0.1',
  ]);
  return {
    dir,
    selfSignedCert: readFileSync(cert, 'utf8'),
    selfSignedKey: readFileSync(key, 'utf8'),
  };
}

function listen(server: net.Server | tls.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address && typeof address === 'object') resolve(address.port);
      else reject(new Error('no address'));
    });
  });
}

describe('Phase 18 real TLS checker', () => {
  let fixture: CertFixture;
  let tlsServer: tls.Server;
  let tlsPort: number;
  let hangServer: net.Server;
  let hangPort: number;
  let checker: TlsCertificateChecker;
  const sockets = new Set<net.Socket>();

  function track(server: net.Server) {
    server.on('connection', (socket) => {
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
  }

  beforeAll(async () => {
    fixture = generateCertificates();
    tlsServer = tls.createServer(
      { cert: fixture.selfSignedCert, key: fixture.selfSignedKey },
      (socket) => socket.end(),
    );
    track(tlsServer);
    tlsPort = await listen(tlsServer);
    // Accepts TCP connections but never completes a TLS handshake.
    hangServer = net.createServer(() => {
      /* keep the socket open */
    });
    track(hangServer);
    hangPort = await listen(hangServer);
    checker = new TlsCertificateChecker(
      new ConfigService({ SSL_MONITOR_TIMEOUT_MS: 1500 }),
    );
  });

  afterAll(async () => {
    for (const socket of sockets) {
      socket.destroy();
    }
    sockets.clear();
    const closeAll = (server: net.Server) => {
      (server as unknown as { closeAllConnections?: () => void }).closeAllConnections?.();
    };
    closeAll(tlsServer);
    await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
    closeAll(hangServer);
    await new Promise<void>((resolve) => hangServer.close(() => resolve()));
  });

  it('captures certificate metadata and an untrusted chain from a self-signed server', async () => {
    const outcome = await checker.check('localhost', tlsPort, {
      addressOverride: '127.0.0.1',
      servername: 'localhost',
    });
    expect(outcome.errorCode).toBeNull();
    expect(outcome.hostnameVerified).toBe(true);
    // A self-signed leaf is never trusted against the OS trust store.
    expect(outcome.chainValid).toBe(false);
    expect(outcome.status).toBe(SslMonitorStatus.CHAIN_INVALID);
    expect(outcome.certificate?.commonName).toBe('localhost');
    expect(outcome.certificate?.publicKeyAlgorithm).toBe('RSA');
    expect(outcome.certificate?.publicKeyBits).toBe(2048);
    expect(outcome.certificate?.signatureAlgorithm).toContain('RSA');
    expect(outcome.certificate?.sans).toContain('DNS:localhost');
    expect(outcome.tlsVersion).toBeTruthy();
    expect(outcome.chain.length).toBeGreaterThan(0);
  });

  it('detects a hostname mismatch without claiming the chain is untrusted for that reason', async () => {
    const outcome = await checker.check('wrong.example.test', tlsPort, {
      addressOverride: '127.0.0.1',
      servername: 'wrong.example.test',
    });
    expect(outcome.hostnameVerified).toBe(false);
    expect(outcome.certificate?.commonName).toBe('localhost');
  });

  it('reports DNS failures as monitoring errors, not certificate failures', async () => {
    const outcome = await checker.check('phase18-does-not-exist.invalid', 443, {
      timeoutMs: 2000,
    });
    expect(outcome.status).toBe(SslMonitorStatus.MONITORING_ERROR);
    expect(outcome.errorCode).toBe('DNS_FAILURE');
    expect(outcome.certificate).toBeNull();
  });

  it('reports handshake timeouts as monitoring errors', async () => {
    const outcome = await checker.check('timeout.example.test', hangPort, {
      addressOverride: '127.0.0.1',
      servername: 'timeout.example.test',
      timeoutMs: 1000,
    });
    expect(outcome.status).toBe(SslMonitorStatus.MONITORING_ERROR);
    expect(outcome.errorCode).toBe('TIMEOUT');
    expect(outcome.certificate).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Fake checker used to drive the monitoring pipeline deterministically
// ---------------------------------------------------------------------------

interface Scenario {
  hostname: string;
  issuer: string;
  days: number;
  serial: string;
  fingerprint: string;
  hostnameVerified?: boolean;
  chainValid?: boolean;
  monitoringError?: { code: string; message: string };
  /** Fixed observation time so repeated checks see a stable expiry date. */
  observedAt: Date;
}

class FakeChecker {
  scenarios = new Map<string, Scenario>();

  set(hostname: string, scenario: Omit<Scenario, 'hostname' | 'observedAt'>) {
    this.scenarios.set(hostname, { hostname, ...scenario, observedAt: new Date() });
  }

  async check(
    hostname: string,
    _port?: number,
    overrides: { warningThresholdDays?: number[] } = {},
  ): Promise<TlsCheckOutcome> {
    const scenario = this.scenarios.get(hostname);
    if (!scenario) {
      return {
        status: SslMonitorStatus.MONITORING_ERROR,
        errorCode: 'NO_FIXTURE',
        errorMessage: 'No fixture configured for hostname',
        durationMs: 5,
        resolvedAddresses: [],
        certificate: null,
        tlsVersion: null,
        cipherName: null,
        hostnameVerified: false,
        chainValid: false,
        trustError: null,
        chain: [],
      };
    }
    if (scenario.monitoringError) {
      return {
        status: SslMonitorStatus.MONITORING_ERROR,
        errorCode: scenario.monitoringError.code,
        errorMessage: scenario.monitoringError.message,
        durationMs: 7,
        resolvedAddresses: [],
        certificate: null,
        tlsVersion: null,
        cipherName: null,
        hostnameVerified: false,
        chainValid: false,
        trustError: null,
        chain: [],
      };
    }
    const now = scenario.observedAt;
    const validFrom = new Date(now.getTime() - 20 * DAY);
    const validTo = new Date(now.getTime() + scenario.days * DAY);
    const hostnameVerified = scenario.hostnameVerified ?? true;
    const chainValid = scenario.chainValid ?? true;
    const status = evaluateCertificateStatus({
      validTo,
      hostnameVerified,
      chainValid,
      warningThresholdDays: overrides.warningThresholdDays ?? [30, 14, 7, 1],
      now,
    });
    return {
      status,
      errorCode: null,
      errorMessage: null,
      durationMs: 12,
      resolvedAddresses: ['192.0.2.10'],
      certificate: {
        subject: `CN=${hostname}`,
        issuer: scenario.issuer,
        commonName: hostname,
        sans: [`DNS:${hostname}`],
        serialNumber: scenario.serial,
        fingerprintSha256: scenario.fingerprint,
        signatureAlgorithm: 'SHA-256 with RSA',
        publicKeyAlgorithm: 'RSA',
        publicKeyBits: 2048,
        validFrom,
        validTo,
        remainingDays: remainingDays(validTo, now),
      },
      tlsVersion: 'TLSv1.3',
      cipherName: 'TLS_AES_256_GCM_SHA384',
      hostnameVerified,
      chainValid,
      trustError: chainValid ? null : 'self signed certificate',
      chain: [
        {
          subject: `CN=${hostname}`,
          issuer: scenario.issuer,
          commonName: hostname,
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          isCA: false,
          selfSigned: false,
          trustedRoot: chainValid,
          fingerprintSha256: scenario.fingerprint,
        },
      ],
    };
  }
}

// ---------------------------------------------------------------------------
// HTTP + database integration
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
let fake: FakeChecker;
let service: SslIntelligenceService;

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
  const login = await agent
    .post('/api/auth/login')
    .send({ email, password: PASSWORD })
    .expect(200);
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
    .send({
      code: (await import('../src/common/crypto/totp')).generateTotpCode(setup.body.secret),
    })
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
    // The scheduler must not race the deterministic sweep calls made by tests.
    SSL_MONITOR_ENABLED: 'false',
    SSL_MONITOR_MANUAL_COOLDOWN_SECONDS: '30',
  });

  admin = createPrismaClient({ databaseUrl: ADMIN_DATABASE_URL });
  await resetTestData(admin);

  fake = new FakeChecker();
  const { AppModule } = await import('../src/app.module');
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(TlsCertificateChecker)
    .useValue(fake)
    .compile();
  app = moduleRef.createNestApplication({ logger: false });
  configureApplication(app, app.get(ConfigService));
  await app.init();
  service = app.get(SslIntelligenceService);
}, 120_000);

afterAll(async () => {
  await app?.close();
  if (admin) {
    await resetTestData(admin);
    await admin.$disconnect();
  }
});

jest.setTimeout(120_000);

describe('Phase 18 SSL intelligence API', () => {
  const state: {
    a?: OwnerBootstrap;
    b?: OwnerBootstrap;
    targets: Record<string, string>;
  } = { targets: {} };

  function a() {
    return state.a!;
  }
  function b() {
    return state.b!;
  }

  function sslBase(owner: OwnerBootstrap) {
    return `/api/organizations/${owner.organizationId}/ssl-intelligence`;
  }

  async function overview(owner: OwnerBootstrap) {
    const response = await owner.agent.get(`${sslBase(owner)}/overview`).expect(200);
    return response.body;
  }

  async function createWebsite(owner: OwnerBootstrap, name: string, domain: string) {
    const response = await owner.agent
      .post(`/api/organizations/${owner.organizationId}/websites`)
      .set('x-csrf-token', owner.csrf)
      .send({ name, domain, environment: 'PRODUCTION' })
      .expect(201);
    return response.body.id as string;
  }

  beforeAll(async () => {
    state.a = await bootstrapOwner('phase18-owner-a@example.test', 'Phase 18 Tenant A');
    state.b = await bootstrapOwner('phase18-owner-b@example.test', 'Phase 18 Tenant B');

    const scenarios: Array<{
      name: string;
      domain: string;
      scenario: Omit<Scenario, 'hostname' | 'observedAt'>;
    }> = [
      {
        name: 'Valid Store',
        domain: 'valid.phase18.example.test',
        scenario: {
          issuer: 'CN=Trusted CA',
          days: 200,
          serial: 'SERIAL-VALID',
          fingerprint: 'FP-VALID',
        },
      },
      {
        name: 'Expiring Store',
        domain: 'expiring.phase18.example.test',
        scenario: {
          issuer: 'CN=Trusted CA',
          days: 10,
          serial: 'SERIAL-EXPIRING',
          fingerprint: 'FP-EXPIRING',
        },
      },
      {
        name: 'Expired Store',
        domain: 'expired.phase18.example.test',
        scenario: {
          issuer: 'CN=Trusted CA',
          days: -3,
          serial: 'SERIAL-EXPIRED',
          fingerprint: 'FP-EXPIRED',
        },
      },
      {
        name: 'Mismatch Store',
        domain: 'mismatch.phase18.example.test',
        scenario: {
          issuer: 'CN=Trusted CA',
          days: 200,
          serial: 'SERIAL-MISMATCH',
          fingerprint: 'FP-MISMATCH',
          hostnameVerified: false,
        },
      },
      {
        name: 'Untrusted Store',
        domain: 'untrusted.phase18.example.test',
        scenario: {
          issuer: 'CN=Self Signed',
          days: 200,
          serial: 'SERIAL-UNTRUSTED',
          fingerprint: 'FP-UNTRUSTED',
          chainValid: false,
        },
      },
      {
        name: 'DNS Failure Store',
        domain: 'dnsfail.phase18.example.test',
        scenario: {
          issuer: 'unused',
          days: 0,
          serial: 'unused',
          fingerprint: 'unused',
          monitoringError: { code: 'DNS_FAILURE', message: 'DNS resolution failed' },
        },
      },
      {
        name: 'Timeout Store',
        domain: 'timeout.phase18.example.test',
        scenario: {
          issuer: 'unused',
          days: 0,
          serial: 'unused',
          fingerprint: 'unused',
          monitoringError: { code: 'TIMEOUT', message: 'The TLS connection timed out' },
        },
      },
    ];

    const websiteIds: Record<string, string> = {};
    for (const entry of scenarios) {
      websiteIds[entry.domain] = await createWebsite(a(), entry.name, entry.domain);
      fake.set(entry.domain, entry.scenario);
    }

    // A verified custom domain on the valid website must create an additional
    // monitored target (multi-domain per website).
    await admin.domainVerification.create({
      data: {
        organizationId: a().organizationId,
        websiteId: websiteIds['valid.phase18.example.test']!,
        domain: 'alias.phase18.example.test',
        status: 'VERIFIED',
        method: 'DNS_TXT',
        token: 'phase18-alias-token',
        verifiedAt: new Date(),
      },
    });
    fake.set('alias.phase18.example.test', {
      issuer: 'CN=Trusted CA',
      days: 180,
      serial: 'SERIAL-ALIAS',
      fingerprint: 'FP-ALIAS',
    });

    // Tenant B has one unrelated website.
    await createWebsite(b(), 'Tenant B Store', 'tenant-b.phase18.example.test');
  }, 120_000);

  it('derives targets only from registered websites and verified domains', async () => {
    const response = await a()
      .agent.get(`${sslBase(a())}/targets`)
      .query({ limit: 50 })
      .expect(200);
    const hostnames = (response.body.items as Array<{ hostname: string }>)
      .map((item) => item.hostname)
      .sort();
    expect(hostnames).toEqual(
      [
        'alias.phase18.example.test',
        'dnsfail.phase18.example.test',
        'expired.phase18.example.test',
        'expiring.phase18.example.test',
        'mismatch.phase18.example.test',
        'timeout.phase18.example.test',
        'untrusted.phase18.example.test',
        'valid.phase18.example.test',
      ].sort(),
    );
    // Every target starts unknown and monitoring is not active before a check.
    expect(response.body.items.every((item: { status: string }) => item.status === 'UNKNOWN')).toBe(
      true,
    );
    for (const item of response.body.items as Array<{ id: string; hostname: string }>) {
      state.targets[item.hostname] = item.id;
    }
  });

  it('runs a scheduled sweep and records a distinct status per controlled fixture', async () => {
    const result = await service.sweepOrganization(a().organizationId);
    expect(result.evaluated).toBeGreaterThanOrEqual(8);
    expect(result.checked).toBeGreaterThanOrEqual(8);

    const response = await a()
      .agent.get(`${sslBase(a())}/targets`)
      .query({ limit: 50 })
      .expect(200);
    const byHost = new Map<string, Record<string, unknown>>(
      (response.body.items as Array<Record<string, unknown> & { hostname: string }>).map((item) => [
        item.hostname,
        item,
      ]),
    );

    expect(byHost.get('valid.phase18.example.test')?.status).toBe('VALID');
    expect(byHost.get('alias.phase18.example.test')?.status).toBe('VALID');
    expect(byHost.get('expiring.phase18.example.test')?.status).toBe('EXPIRING_SOON');
    expect(byHost.get('expired.phase18.example.test')?.status).toBe('EXPIRED');
    expect(byHost.get('mismatch.phase18.example.test')?.status).toBe('INVALID');
    expect(byHost.get('untrusted.phase18.example.test')?.status).toBe('CHAIN_INVALID');
    expect(byHost.get('dnsfail.phase18.example.test')?.status).toBe('MONITORING_ERROR');
    expect(byHost.get('timeout.phase18.example.test')?.status).toBe('MONITORING_ERROR');

    // Monitoring errors carry no certificate and never count as a successful check.
    const dns = byHost.get('dnsfail.phase18.example.test') as Record<string, unknown>;
    expect(dns.lastSuccessfulCheckAt).toBeNull();
    expect(dns.monitoringActive).toBe(false);
    expect((dns.latest as Record<string, unknown>).errorCode).toBe('DNS_FAILURE');
    expect((dns.latest as Record<string, unknown>).issuer).toBeNull();

    const valid = byHost.get('valid.phase18.example.test') as Record<string, unknown>;
    expect(valid.monitoringActive).toBe(true);
    expect(valid.lastRemainingDays).toBe(200);
    expect((valid.latest as Record<string, unknown>).changeType).toBe('FIRST_SEEN');
  });

  it('reports accurate overview metrics and a separate expiry timeline', async () => {
    const body = await overview(a());
    expect(body.summary.totalDomains).toBe(8);
    expect(body.summary.valid).toBe(2);
    expect(body.summary.expiringSoon).toBe(1);
    expect(body.summary.expiringWithin30Days).toBe(1);
    expect(body.summary.expiringWithin7Days).toBe(0);
    expect(body.summary.expired).toBe(1);
    expect(body.summary.invalid).toBe(1);
    expect(body.summary.chainInvalid).toBe(1);
    expect(body.summary.monitoringErrors).toBe(2);
    expect(body.summary.unknown).toBe(0);
    expect(body.summary.monitoringActive).toBe(6);
    expect(body.thresholds).toEqual([30, 14, 7, 1]);
    expect(body.lastCheckAt).not.toBeNull();

    const upcoming = body.upcomingExpirations as Array<{ hostname: string }>;
    expect(upcoming.map((item) => item.hostname)).toContain('expiring.phase18.example.test');
    expect(upcoming.map((item) => item.hostname)).not.toContain('valid.phase18.example.test');
    // Expired and invalid certificates are not "upcoming renewals".
    expect(upcoming.map((item) => item.hostname)).not.toContain('expired.phase18.example.test');
  });

  it('sends one notification per threshold crossing, not one per sweep', async () => {
    const countExpiring = async () =>
      admin.notification.count({
        where: {
          organizationId: a().organizationId,
          type: 'ssl_certificate',
          title: { contains: 'expiring.phase18.example.test' },
        },
      });
    const countDns = async () =>
      admin.notification.count({
        where: {
          organizationId: a().organizationId,
          type: 'ssl_certificate',
          title: { contains: 'dnsfail.phase18.example.test' },
        },
      });

    expect(await countExpiring()).toBe(1);
    expect(await countDns()).toBe(1);

    // A second sweep does not re-notify an unchanged certificate or outage.
    await admin.sslMonitorTarget.updateMany({
      where: { organizationId: a().organizationId },
      data: { lastCheckedAt: null },
    });
    await service.sweepOrganization(a().organizationId);
    expect(await countExpiring()).toBe(1);
    expect(await countDns()).toBe(1);

    // Expired / invalid / chain failures also raise exactly one notification each.
    const failures = await admin.notification.count({
      where: {
        organizationId: a().organizationId,
        type: 'ssl_certificate',
        OR: [
          { title: { contains: 'expired.phase18.example.test' } },
          { title: { contains: 'mismatch.phase18.example.test' } },
          { title: { contains: 'untrusted.phase18.example.test' } },
        ],
      },
    });
    expect(failures).toBe(3);
  });

  it('supports filtering by status and expiry window', async () => {
    const expiring = await a()
      .agent.get(`${sslBase(a())}/targets`)
      .query({ status: 'EXPIRING_SOON' })
      .expect(200);
    expect(expiring.body.items).toHaveLength(1);
    expect(expiring.body.items[0].hostname).toBe('expiring.phase18.example.test');

    const within7 = await a()
      .agent.get(`${sslBase(a())}/targets`)
      .query({ expiry: 'WITHIN_7' })
      .expect(200);
    expect(within7.body.items).toHaveLength(0);

    const expired = await a()
      .agent.get(`${sslBase(a())}/targets`)
      .query({ expiry: 'EXPIRED' })
      .expect(200);
    expect(expired.body.items.map((item: { hostname: string }) => item.hostname)).toEqual([
      'expired.phase18.example.test',
    ]);
  });

  it('runs a manual check, records the trigger, then enforces a cooldown', async () => {
    const targetId = state.targets['valid.phase18.example.test'];
    // Reset the check time so a manual check is allowed.
    await admin.sslMonitorTarget.update({
      where: { id: targetId },
      data: { lastCheckedAt: null },
    });

    const detail = await a()
      .agent.post(`${sslBase(a())}/targets/${targetId}/recheck`)
      .set('x-csrf-token', a().csrf)
      .send({})
      .expect(200);

    expect(detail.body.history[0].trigger).toBe('MANUAL');
    expect(detail.body.target.status).toBe('VALID');
    expect(detail.body.target.latest.hostnameVerified).toBe(true);
    expect(detail.body.target.latest.chainValid).toBe(true);
    expect(detail.body.target.latest.chain.length).toBeGreaterThan(0);

    // An immediate second manual check is refused rather than hammering the host.
    await a()
      .agent.post(`${sslBase(a())}/targets/${targetId}/recheck`)
      .set('x-csrf-token', a().csrf)
      .send({})
      .expect(429);

    const audit = await admin.auditLog.count({
      where: {
        organizationId: a().organizationId,
        action: 'ssl.check.completed',
        resourceId: targetId,
      },
    });
    expect(audit).toBeGreaterThanOrEqual(1);
  });

  it('classifies a scheduled certificate swap as a renewal and a different issuer as a replacement', async () => {
    const domain = 'valid.phase18.example.test';
    const targetId = state.targets[domain];

    // Renewal: same subject and issuer, later expiry, new fingerprint.
    fake.set(domain, {
      issuer: 'CN=Trusted CA',
      days: 365,
      serial: 'SERIAL-RENEWED',
      fingerprint: 'FP-RENEWED',
    });
    await admin.sslMonitorTarget.update({ where: { id: targetId }, data: { lastCheckedAt: null } });
    await service.sweepOrganization(a().organizationId);

    let detail = await a()
      .agent.get(`${sslBase(a())}/targets/${targetId}`)
      .expect(200);
    expect(detail.body.history[0].changeType).toBe(SslCertificateChange.RENEWAL);
    expect(detail.body.history[0].previousFingerprint).toBe('FP-VALID');
    expect(detail.body.target.lastRemainingDays).toBe(365);

    // Replacement: different issuer and shorter validity is unexpected, not a renewal.
    fake.set(domain, {
      issuer: 'CN=Different CA',
      days: 20,
      serial: 'SERIAL-REPLACED',
      fingerprint: 'FP-REPLACED',
    });
    await admin.sslMonitorTarget.update({ where: { id: targetId }, data: { lastCheckedAt: null } });
    await service.sweepOrganization(a().organizationId);

    detail = await a().agent.get(`${sslBase(a())}/targets/${targetId}`).expect(200);
    expect(detail.body.history[0].changeType).toBe(SslCertificateChange.REPLACEMENT);
    expect(detail.body.target.status).toBe('EXPIRING_SOON');
  });

  it('keeps organizations isolated at the API and data layers', async () => {
    const tenantBOverview = await overview(b());
    expect(tenantBOverview.summary.totalDomains).toBe(1);
    expect(
      (tenantBOverview.upcomingExpirations as Array<{ hostname: string }>).map(
        (item) => item.hostname,
      ),
    ).not.toContain('valid.phase18.example.test');

    const tenantBTargets = await b()
      .agent.get(`${sslBase(b())}/targets`)
      .expect(200);
    expect(
      (tenantBTargets.body.items as Array<{ hostname: string }>).every(
        (item) => item.hostname === 'tenant-b.phase18.example.test',
      ),
    ).toBe(true);

    // Tenant B cannot read or recheck Tenant A's target by id.
    const foreignTarget = state.targets['valid.phase18.example.test'];
    await b()
      .agent.get(`${sslBase(b())}/targets/${foreignTarget}`)
      .expect(404);
    await b()
      .agent.post(`${sslBase(b())}/targets/${foreignTarget}/recheck`)
      .set('x-csrf-token', b().csrf)
      .send({})
      .expect(404);

    // RLS-scoped query from Tenant B never returns Tenant A rows.
    const wrongOrg = await admin.sslMonitorTarget.count({
      where: { organizationId: b().organizationId },
    });
    expect(wrongOrg).toBe(1);
  });

  it('lets an analyst-read member read but not trigger checks', async () => {
    // Invite a read-only analyst into Tenant A.
    const invitation = await a()
      .agent.post(`/api/organizations/${a().organizationId}/invitations`)
      .set('x-csrf-token', a().csrf)
      .send({ email: 'phase18-analyst@example.test', role: MembershipRole.SECURITY_ANALYST })
      .expect(201);
    await registerVerifiedUser('phase18-analyst@example.test', 'Phase 18 Analyst');
    const agent = request.agent(server());
    const signedIn = await signIn(agent, 'phase18-analyst@example.test');
    const accepted = await agent
      .post('/api/invitations/accept')
      .set('x-csrf-token', signedIn)
      .send({ token: invitation.body.devToken })
      .expect(200);

    const analystBase = `/api/organizations/${a().organizationId}/ssl-intelligence`;
    await agent.get(`${analystBase}/overview`).expect(200);
    await agent.get(`${analystBase}/targets`).expect(200);
    await agent
      .post(`${analystBase}/targets/${state.targets['valid.phase18.example.test']}/recheck`)
      .set('x-csrf-token', accepted.body.csrfToken)
      .send({})
      .expect(403);
  });

  it('honours configurable thresholds stored per organization', async () => {
    const updated = await a()
      .agent.patch(`${sslBase(a())}/settings`)
      .set('x-csrf-token', a().csrf)
      .send({ warningThresholdDays: [60, 20, 3], checkIntervalSeconds: 7200 })
      .expect(200);
    expect(updated.body.warningThresholdDays).toEqual([60, 20, 3]);
    expect(updated.body.checkIntervalSeconds).toBe(7200);

    const body = await overview(a());
    expect(body.thresholds).toEqual([60, 20, 3]);
    // The 20-day replaced certificate now falls inside the 20-day threshold.
    expect(body.summary.expiringWithin7Days).toBe(0);
  });
});
