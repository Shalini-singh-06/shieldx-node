import { describe, expect, it } from 'vitest';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import {
  sourceReportedReason,
  toActivityLogCreateInput,
  toSecurityEventCreateInput,
} from '../src/processor';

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

describe('activity log mapping (Phase 17)', () => {
  it('stores a live gateway row with the source-reported action and reason', () => {
    const result = toActivityLogCreateInput(
      event({
        action: 'block',
        statusCode: 403,
        actionReason: 'SQL injection pattern matched CRS 942100',
        respondingService: 'shieldx-gateway',
      }),
      '22222222-2222-4222-8222-222222222222',
    );

    expect(result).toMatchObject({
      organizationId: '11111111-1111-4111-8111-111111111111',
      websiteId: '22222222-2222-4222-8222-222222222222',
      requestId: 'fb3a7d5a1052fc6631d02208f55becd8',
      statusCode: 403,
      action: 'BLOCKED',
      actionReason: 'SQL injection pattern matched CRS 942100',
      respondingService: 'shieldx-gateway',
      dataSource: 'gateway',
      sourceIp: '203.0.113.10',
      severity: 'CRITICAL',
      ruleId: '913100',
      eventId: 'f1b85aed-5201-46f2-9ffb-325aa6864590',
      occurredAt: new Date('2026-12-21T04:32:50.799Z'),
    });
    expect(result.metadata).toMatchObject({
      eventId: 'f1b85aed-5201-46f2-9ffb-325aa6864590',
      gatewayId: 'gateway-demo-local',
    });
  });

  it('keeps a logged request separate from a block even when the status is 403', () => {
    const result = toActivityLogCreateInput(
      event({ action: 'log', statusCode: 403 }),
      null,
    );

    expect(result.statusCode).toBe(403);
    expect(result.action).toBe('LOGGED');
  });

  it('distinguishes a challenge from a log without inventing an allow or block', () => {
    expect(toActivityLogCreateInput(event({ action: 'challenge' }), null).action).toBe(
      'CHALLENGED',
    );
    expect(toActivityLogCreateInput(event({ action: 'allow', statusCode: 200 }), null).action).toBe(
      'ALLOWED',
    );
  });

  it('keeps unreported fields empty instead of inventing values', () => {
    const result = toActivityLogCreateInput(
      event({
        action: 'allow',
        statusCode: undefined,
        method: undefined,
        path: undefined,
        metadata: {},
      }),
      null,
    );

    expect(result.action).toBe('ALLOWED');
    expect(result.statusCode).toBeNull();
    expect(result.actionReason).toBeNull();
    expect(result.respondingService).toBeNull();
    expect(result.responseAt).toBeNull();
    expect(result.durationMs).toBeNull();
    expect(result.requestAt.toISOString()).toBe('2026-12-21T04:32:50.799Z');
  });

  it('derives request time from the response time and measured duration', () => {
    const result = toActivityLogCreateInput(
      event({
        occurredAt: '2026-12-21T04:32:50.799Z',
        responseAt: '2026-12-21T04:32:50.799Z',
        durationMs: 125,
      }),
      null,
    );

    expect(result.responseAt?.toISOString()).toBe('2026-12-21T04:32:50.799Z');
    expect(result.durationMs).toBe(125);
    expect(result.requestAt.toISOString()).toBe('2026-12-21T04:32:50.674Z');
  });

  it('falls back to gateway-supplied metadata reasons only', () => {
    expect(sourceReportedReason(event({ actionReason: undefined, metadata: { reason: 'Reputation score above threshold' } })))
      .toBe('Reputation score above threshold');
    expect(sourceReportedReason(event({ actionReason: undefined, metadata: { rule_name: 'SQL Injection Attack' } })))
      .toBe('SQL Injection Attack');
    expect(sourceReportedReason(event({ actionReason: undefined, metadata: {} }))).toBeNull();
  });
});
