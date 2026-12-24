import { controlApiEnvSchema, EnvValidationError, parseEnv } from '@shieldx/shared-types';

const validEnv = {
  DATABASE_URL: 'postgresql://shieldx:local@localhost:5432/shieldx',
  REDIS_URL: 'redis://localhost:6379/0',
};

describe('control API environment validation', () => {
  it('accepts local development values', () => {
    const env = parseEnv(controlApiEnvSchema, validEnv);
    expect(env.CONTROL_API_PORT).toBe(3000);
    expect(env.CORS_ORIGINS).toEqual(['http://localhost:5173']);
  });

  it('fails fast when the database URL is missing', () => {
    expect(() => parseEnv(controlApiEnvSchema, { REDIS_URL: validEnv.REDIS_URL })).toThrow(
      EnvValidationError,
    );
  });

  it('rejects an invalid Redis scheme', () => {
    expect(() =>
      parseEnv(controlApiEnvSchema, { ...validEnv, REDIS_URL: 'http://localhost:6379' }),
    ).toThrow(EnvValidationError);
  });
});
