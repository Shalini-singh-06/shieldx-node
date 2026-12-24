import type { INestApplication } from '@nestjs/common';
import { Controller, Get, Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import type { ExecutionContext } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { controlApiEnvSchema, parseEnv } from '@shieldx/shared-types';
import type { Request, Response } from 'express';
import request from 'supertest';
import { configureApplication } from '../src/app.setup';
import { AppException, errors } from '../src/common/errors/app-exception';
import { isDependencyUnavailable } from '../src/common/errors/dependency-errors';
import { GlobalRateLimitGuard } from '../src/common/guards/global-rate-limit.guard';
import { WafRulesService } from '../src/waf-rules/waf-rules.service';

@Controller('probe')
class ProbeController {
  @Get('dependency-outage')
  dependencyOutage() {
    throw errors.dependencyUnavailable(7);
  }
}

@Module({ controllers: [ProbeController] })
class ProbeModule {}

async function createProbeApp(env: Record<string, string>): Promise<INestApplication> {
  const moduleRef = await Test.createTestingModule({
    imports: [
      ConfigModule.forRoot({
        isGlobal: true,
        ignoreEnvFile: true,
        // Mirror production: values always go through the real env schema so
        // booleans and numbers arrive with their parsed types. Without this
        // the test would see the raw string 'true' and diverge from runtime.
        ignoreEnvVars: true,
        cache: false,
        validate: (raw) =>
          parseEnv(controlApiEnvSchema, {
            APP_ENV: 'test',
            LOG_LEVEL: 'fatal',
            DATABASE_URL: 'postgresql://shieldx@127.0.0.1:55432/shieldx_test',
            REDIS_URL: 'redis://127.0.0.1:6399/0',
            CONTROL_API_PORT: '3000',
            CORS_ORIGINS: 'http://localhost:5173',
            TRUST_PROXY: 'loopback',
            ...(raw as Record<string, string>),
            ...env,
          }),
      }),
      ProbeModule,
    ],
  }).compile();

  const app = moduleRef.createNestApplication();
  configureApplication(app, app.get(ConfigService));
  await app.init();
  return app;
}

describe('Phase 15 S-02 — API documentation is opt-in', () => {
  it('does not mount /api/docs by default', async () => {
    const app = await createProbeApp({});
    try {
      const response = await request(app.getHttpServer()).get('/api/docs');
      expect(response.status).toBe(404);
    } finally {
      await app.close();
    }
  });

  it('mounts /api/docs only when ENABLE_API_DOCS=true', async () => {
    const app = await createProbeApp({ ENABLE_API_DOCS: 'true' });
    try {
      const response = await request(app.getHttpServer()).get('/api/docs');
      expect(response.status).toBe(200);
    } finally {
      await app.close();
    }
  });
});

describe('Phase 15 S-05 — dependency outages return 503 with Retry-After', () => {
  it('sets Retry-After for dependency errors', async () => {
    const app = await createProbeApp({});
    try {
      const response = await request(app.getHttpServer()).get('/api/probe/dependency-outage');
      expect(response.status).toBe(503);
      expect(response.headers['retry-after']).toBe('7');
      expect(response.body.error.code).toBe('DEPENDENCY_UNAVAILABLE');
    } finally {
      await app.close();
    }
  });

  it('classifies infrastructure errors as unavailable and request errors as bugs', () => {
    const refused = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
    expect(isDependencyUnavailable(refused)).toBe(true);

    const prismaDown = Object.assign(new Error("Can't reach database server"), {
      code: 'P1001',
    });
    expect(isDependencyUnavailable(prismaDown)).toBe(true);

    const redisRetries = new Error('Reached the max retries per request limit');
    redisRetries.name = 'MaxRetriesPerRequestError';
    expect(isDependencyUnavailable(redisRetries)).toBe(true);

    expect(isDependencyUnavailable(new Error('unexpected programming bug'))).toBe(false);
    expect(isDependencyUnavailable(errors.validation([]))).toBe(false);
  });
});

describe('Phase 15 S-03 — global rate limit', () => {
  function buildGuard(options: {
    limit: number;
    windowSeconds: number;
    status?: string;
    count?: number;
    failWith?: Error;
  }) {
    const setHeader = jest.fn();
    const config = {
      get: <T>(key: string): T | undefined =>
        ({
          API_RATE_LIMIT_PER_MINUTE: options.limit,
          API_RATE_LIMIT_WINDOW_SECONDS: options.windowSeconds,
        })[key] as T | undefined,
    } as unknown as ConfigService;

    const redis = {
      client: {
        status: options.status ?? 'ready',
        pipeline: () => ({
          incr: jest.fn(),
          expire: jest.fn(),
          exec: async () => {
            if (options.failWith) {
              throw options.failWith;
            }
            return [[null, options.count ?? 1]];
          },
        }),
      },
    } as never;

    const logger = { warn: jest.fn() } as never;
    const guard = new GlobalRateLimitGuard(config, redis, logger);

    const context = {
      switchToHttp: () => ({
        getRequest: <T>(): T =>
          ({
            method: 'GET',
            originalUrl: '/api/websites',
            ip: '203.0.113.7',
            socket: { remoteAddress: '203.0.113.7' },
          }) as unknown as T,
        getResponse: <T>(): T => ({ setHeader }) as unknown as T,
      }),
    } as unknown as ExecutionContext;

    return { guard, context, setHeader, logger };
  }

  it('allows requests under the limit', async () => {
    const { guard, context } = buildGuard({ limit: 600, windowSeconds: 60, count: 12 });
    await expect(guard.canActivate(context)).resolves.toBe(true);
  });

  it('rejects with 429 and Retry-After once the limit is exceeded', async () => {
    const { guard, context, setHeader } = buildGuard({
      limit: 5,
      windowSeconds: 60,
      count: 6,
    });

    await expect(guard.canActivate(context)).rejects.toBeInstanceOf(AppException);
    try {
      await guard.canActivate(context);
    } catch (error) {
      const appError = error as AppException;
      expect(appError.getStatus()).toBe(429);
      expect(appError.code).toBe('RATE_LIMITED');
    }
    expect(setHeader).toHaveBeenCalledWith('retry-after', expect.any(String));
  });

  it('fails open when the counter store is unavailable', async () => {
    const { guard, context, logger } = buildGuard({
      limit: 5,
      windowSeconds: 60,
      failWith: new Error('Connection is closed.'),
    });
    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect((logger as unknown as { warn: jest.Mock }).warn).toHaveBeenCalled();
  });

  it('skips health probes and internal ingestion', async () => {
    const { guard } = buildGuard({ limit: 1, windowSeconds: 60, count: 99 });
    for (const path of ['/health/ready', '/api/internal/events/ingest']) {
      const context = {
        switchToHttp: () => ({
          getRequest: <T>(): T => ({ method: 'GET', originalUrl: path }) as unknown as T,
          getResponse: <T>(): T => ({ setHeader: jest.fn() }) as unknown as T,
        }),
      } as unknown as ExecutionContext;
      await expect(guard.canActivate(context)).resolves.toBe(true);
    }
  });

  it('skips when Redis has not connected yet', async () => {
    const { guard, context } = buildGuard({
      limit: 1,
      windowSeconds: 60,
      status: 'reconnecting',
      count: 99,
    });
    await expect(guard.canActivate(context)).resolves.toBe(true);
  });
});

describe('Phase 15 S-01 — gateway internal calls are authenticated', () => {
  function buildService(token?: string) {
    const config = {
      get: <T>(key: string): T | undefined =>
        ({
          GATEWAY_INTERNAL_URL: 'http://gateway.test:8080',
          GATEWAY_INTERNAL_TOKEN: token,
          WAF_TEST_TIMEOUT_MS: 1_000,
        })[key] as T | undefined,
    } as unknown as ConfigService;
    return new WafRulesService({} as never, config);
  }

  function mockGatewayResponse(): Awaited<ReturnType<typeof fetch>> {
    return {
      ok: true,
      status: 200,
      text: async () => '{"wouldBlock":false,"blocked":false,"detections":[]}',
    } as unknown as Awaited<ReturnType<typeof fetch>>;
  }

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('sends the shared service token to the gateway', async () => {
    const fetchMock = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(mockGatewayResponse());
    const service = buildService('test-internal-service-token');

    await (service as unknown as {
      callGatewayTest: (payload: unknown) => Promise<Record<string, unknown>>;
    }).callGatewayTest({ request: { uri: '/' } });

    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect((init.headers as Record<string, string>)['x-shieldx-internal-token']).toBe(
      'test-internal-service-token',
    );
  });

  it('does not send an empty token header', async () => {
    const fetchMock = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(mockGatewayResponse());
    const service = buildService(undefined);

    await (service as unknown as {
      callGatewayTest: (payload: unknown) => Promise<Record<string, unknown>>;
    }).callGatewayTest({ request: { uri: '/' } });

    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect((init.headers as Record<string, string>)['x-shieldx-internal-token']).toBeUndefined();
  });
});

void (null as unknown as Request);
void (null as unknown as Response);
