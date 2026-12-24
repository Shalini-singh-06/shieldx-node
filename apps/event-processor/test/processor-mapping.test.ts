import { describe, expect, it } from 'vitest';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import { toSecurityEventCreateInput } from '../src/processor';

function event(overrides: Partial<SecurityEventV2> = {}): SecurityEventV2 {
  return {
    schemaVersion: 2,
    eventId: 'f1b85aed-5201-46f2-9ffb-325aa6864590',
    organizationId: '11111111-1111-4111-8111-111111111111',
    websiteId: '22222222-2222-4222-8222-222222222222',
    occurredAt: '2026-12-21T04:32:50.799Z',
    requestId: 'fb3a7d5a1052fc6631d02208f55becd8',
    sourceIp: '203.0.113.10',
    category: 'suspicious',
    ruleId: '913100',
    severity: 'critical',
    action: 'block',
    gatewayId: 'gateway-demo-local',
    method: 'GET',
    path: '/search',
    statusCode: 403,
    metadata: { host: 'demo.localhost', note: 'kept' },
    ...overrides,
  };
}

describe('v2 security event mapping', () => {
  it('keeps the canonical event identity and resolves the website', () => {
    const result = toSecurityEventCreateInput(
      event(),
      '22222222-2222-4222-8222-222222222222',
    );

    expect(result).toMatchObject({
      eventId: 'f1b85aed-5201-46f2-9ffb-325aa6864590',
      organizationId: '11111111-1111-4111-8111-111111111111',
      websiteId: '22222222-2222-4222-8222-222222222222',
      requestId: 'fb3a7d5a1052fc6631d02208f55becd8',
      gatewayId: 'gateway-demo-local',
      schemaVersion: 2,
      action: 'BLOCK',
      severity: 'CRITICAL',
    });
    expect(result.occurredAt).toBeInstanceOf(Date);
    expect(result.occurredAt.toISOString()).toBe('2026-12-21T04:32:50.799Z');
  });

  it('stores unverified websites without a website id and scrubs sensitive metadata', () => {
    const result = toSecurityEventCreateInput(
      event({
        metadata: {
          host: 'demo.localhost',
          note: 'kept',
          password: 'hunter2',
          cookie: 'session=secret',
          authorization: 'Bearer secret',
        },
      }),
      null,
    );

    expect(result.websiteId).toBeNull();
    expect(result.metadata).toEqual({ host: 'demo.localhost', note: 'kept' });
  });

  it('defaults absent request fields without inventing source values', () => {
    const result = toSecurityEventCreateInput(
      event({ method: undefined, path: undefined, statusCode: undefined }),
      null,
    );

    expect(result.method).toBe('GET');
    expect(result.path).toBe('/');
    expect(result.statusCode).toBe(0);
  });
});
