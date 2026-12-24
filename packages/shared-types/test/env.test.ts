import { describe, expect, it } from 'vitest';
import {
  EnvValidationError,
  buildHealthResponse,
  controlApiEnvSchema,
  eventProcessorEnvSchema,
  parseEnv,
} from '../src';

const datastore = {
  DATABASE_URL: 'postgresql://shieldx:local@localhost:5432/shieldx',
  REDIS_URL: 'redis://localhost:6379/0',
};

describe('controlApiEnvSchema', () => {
  it('parses valid configuration and splits CORS origins', () => {
    const env = parseEnv(controlApiEnvSchema, {
      ...datastore,
      CORS_ORIGINS: 'http://localhost:5173, http://localhost:8080',
    });

    expect(env.CONTROL_API_PORT).toBe(3000);
    expect(env.APP_ENV).toBe('development');
    expect(env.CORS_ORIGINS).toEqual(['http://localhost:5173', 'http://localhost:8080']);
  });

  it('rejects non-postgres database URLs', () => {
    expect(() =>
      parseEnv(controlApiEnvSchema, {
        ...datastore,
        DATABASE_URL: 'mysql://localhost/shieldx',
      }),
    ).toThrow(EnvValidationError);
  });

  it('rejects invalid ports', () => {
    expect(() =>
      parseEnv(controlApiEnvSchema, {
        ...datastore,
        CONTROL_API_PORT: '70000',
      }),
    ).toThrow(EnvValidationError);
  });
});

describe('eventProcessorEnvSchema', () => {
  it('applies queue defaults', () => {
    const env = parseEnv(eventProcessorEnvSchema, datastore);
    expect(env.EVENT_QUEUE_KEY).toBe('shieldx:security-events');
    expect(env.EVENT_PROCESSOR_PORT).toBe(3001);
  });

  it('defaults the consumer concurrency to 4 and rejects out-of-range values', () => {
    const env = parseEnv(eventProcessorEnvSchema, datastore);
    expect(env.EVENT_CONSUMER_CONCURRENCY).toBe(4);
    const configured = parseEnv(eventProcessorEnvSchema, {
      ...datastore,
      EVENT_CONSUMER_CONCURRENCY: '12',
    });
    expect(configured.EVENT_CONSUMER_CONCURRENCY).toBe(12);
    expect(() =>
      parseEnv(eventProcessorEnvSchema, {
        ...datastore,
        EVENT_CONSUMER_CONCURRENCY: '0',
      }),
    ).toThrow();
  });
});

describe('buildHealthResponse', () => {
  it('reports down when any dependency is down', () => {
    const response = buildHealthResponse({
      service: 'control-api',
      version: '0.1.0',
      environment: 'test',
      startedAt: 1_000,
      now: 2_500,
      checks: {
        database: { status: 'down' },
        redis: { status: 'ok', latencyMs: 3 },
      },
    });

    expect(response.status).toBe('down');
    expect(response.uptimeSeconds).toBe(2);
  });

  it('reports ok with healthy dependencies', () => {
    const response = buildHealthResponse({
      service: 'control-api',
      version: '0.1.0',
      environment: 'test',
      startedAt: 1_000,
      now: 2_000,
      checks: { database: { status: 'ok' } },
    });

    expect(response.status).toBe('ok');
  });
});
