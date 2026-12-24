import type { ConfigService } from '@nestjs/config';
import type { ComponentHealth } from '@shieldx/shared-types';
import { HealthService, type HealthProbe } from '../src/health/health.service';

function createConfig(): ConfigService {
  const values: Record<string, string> = {
    SERVICE_VERSION: '9.9.9',
    APP_ENV: 'test',
  };
  return {
    get: (key: string) => values[key],
  } as unknown as ConfigService;
}

function probe(result: ComponentHealth): HealthProbe {
  return { check: jest.fn().mockResolvedValue(result) };
}

describe('HealthService', () => {
  it('reports liveness without dependency checks', () => {
    const database = probe({ status: 'down' });
    const cache = probe({ status: 'down' });
    const service = new HealthService(database, cache, createConfig());

    const result = service.liveness();

    expect(result.status).toBe('ok');
    expect(result.service).toBe('control-api');
    expect(result.version).toBe('9.9.9');
    expect(result.environment).toBe('test');
    expect(database.check).not.toHaveBeenCalled();
  });

  it('reports ready when both dependencies are healthy', async () => {
    const service = new HealthService(
      probe({ status: 'ok', latencyMs: 2 }),
      probe({ status: 'ok', latencyMs: 1 }),
      createConfig(),
    );

    const result = await service.readiness();

    expect(result.status).toBe('ok');
    expect(result.checks?.database?.status).toBe('ok');
    expect(result.checks?.redis?.status).toBe('ok');
  });

  it('reports down when either dependency fails', async () => {
    const service = new HealthService(
      probe({ status: 'ok' }),
      probe({ status: 'down', message: 'Redis readiness ping failed' }),
      createConfig(),
    );

    const result = await service.readiness();

    expect(result.status).toBe('down');
    expect(result.checks?.redis?.message).toBe('Redis readiness ping failed');
  });
});
