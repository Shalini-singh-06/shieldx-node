import { describe, expect, it } from 'vitest';
import { buildLiveness, buildReadiness } from '../src/health';

const env = { APP_ENV: 'test' as const, SERVICE_VERSION: '0.1.0' };

describe('event processor health', () => {
  it('reports liveness without dependency checks', () => {
    const result = buildLiveness(env, Date.now() - 5_000);
    expect(result.status).toBe('ok');
    expect(result.service).toBe('event-processor');
  });

  it('reports readiness using both probes', async () => {
    const result = await buildReadiness(
      env,
      {
        database: async () => ({ status: 'ok', latencyMs: 1 }),
        redis: async () => ({ status: 'ok', latencyMs: 1 }),
      },
      Date.now() - 5_000,
    );

    expect(result.status).toBe('ok');
    expect(result.checks?.database.status).toBe('ok');
    expect(result.checks?.redis.status).toBe('ok');
  });

  it('reports down when Redis is unavailable', async () => {
    const result = await buildReadiness(
      env,
      {
        database: async () => ({ status: 'ok' }),
        redis: async () => ({ status: 'down', message: 'Redis readiness ping failed' }),
      },
      Date.now(),
    );

    expect(result.status).toBe('down');
  });
});
