import { describe, expect, it } from 'vitest';
import {
  normalizeSecurityEvent,
  parseSecurityEventBatch,
  policyDocumentSchema,
  safeParseSecurityEvent,
  securityEventIngestSchema,
  securityEventV2Schema,
} from '../src';

const validEvent = {
  organizationId: '11111111-1111-4111-8111-111111111111',
  occurredAt: '2026-01-15T12:00:00.000Z',
  sourceIp: '203.0.113.10',
  method: 'POST',
  path: '/api/v1/login',
  statusCode: 403,
  ruleId: 'CRS-942100',
  action: 'block',
  severity: 'high',
  metadata: { matched: 'SQL_INJECTION' },
};

describe('securityEventIngestSchema', () => {
  it('accepts a well-formed blocked event', () => {
    const parsed = securityEventIngestSchema.parse(validEvent);
    expect(parsed.organizationId).toBe(validEvent.organizationId);
    expect(parsed.action).toBe('block');
  });

  it('rejects an invalid tenant id', () => {
    expect(safeParseSecurityEvent({ ...validEvent, organizationId: 'tenant-1' }).success).toBe(false);
  });

  it('rejects attacker-controlled unknown actions', () => {
    expect(safeParseSecurityEvent({ ...validEvent, action: 'executed' }).success).toBe(false);
  });

  it('defaults metadata to an empty object', () => {
    const { metadata: _metadata, ...withoutMetadata } = validEvent;
    const parsed = securityEventIngestSchema.parse(withoutMetadata);
    expect(parsed.metadata).toEqual({});
  });
});

describe('policyDocumentSchema', () => {
  const basePolicy = {
    schemaVersion: 1 as const,
    policyId: '22222222-2222-4222-8222-222222222222',
    organizationId: '11111111-1111-4111-8111-111111111111',
    name: 'Baseline protection',
    version: 1,
    mode: 'monitor' as const,
    createdAt: '2026-01-15T12:00:00.000Z',
    createdBy: 'security-admin',
    rules: [
      {
        id: 'block-sqli',
        description: 'Block SQL injection attempts',
        enabled: true,
        action: 'block' as const,
        match: { pathPattern: '/api/**', methods: ['POST' as const] },
        severity: 'high' as const,
      },
    ],
  };

  it('accepts a versioned policy', () => {
    expect(policyDocumentSchema.parse(basePolicy).version).toBe(1);
  });

  it('rejects duplicate rule identifiers', () => {
    const result = policyDocumentSchema.safeParse({
      ...basePolicy,
      rules: [basePolicy.rules[0], basePolicy.rules[0]],
    });
    expect(result.success).toBe(false);
  });
});

describe('securityEventV2Schema', () => {
  const v2Event = {
    schemaVersion: 2 as const,
    eventId: '33333333-3333-4333-8333-333333333333',
    organizationId: '11111111-1111-4111-8111-111111111111',
    websiteId: '22222222-2222-4222-8222-222222222222',
    occurredAt: '2026-01-15T12:00:00.000Z',
    requestId: 'req-123',
    sourceIp: '203.0.113.10',
    category: 'SQL Injection',
    ruleId: 'CRS-942100',
    severity: 'high' as const,
    action: 'block' as const,
    gatewayId: 'gateway-local',
    method: 'POST' as const,
    path: '/api/v1/login',
    statusCode: 403,
    metadata: { matched: 'SQL_INJECTION' },
  };

  it('accepts the standard Phase 9 event shape', () => {
    const parsed = securityEventV2Schema.parse(v2Event);
    expect(parsed.eventId).toBe(v2Event.eventId);
    expect(parsed.gatewayId).toBe('gateway-local');
  });

  it('strips sensitive payload metadata before storage', () => {
    const parsed = securityEventV2Schema.parse({
      ...v2Event,
      metadata: {
        matched: 'SQL_INJECTION',
        body: 'password=hunter2',
        headers: { authorization: 'Bearer secret' },
        token: 'abc',
        nested: { cookie: 'session=1', safe: 'yes' },
      },
    });
    expect(parsed.metadata).toEqual({ matched: 'SQL_INJECTION', nested: { safe: 'yes' } });
  });

  it('requires tenant, request, category and gateway identity fields', () => {
    const { gatewayId: _gatewayId, ...withoutGateway } = v2Event;
    expect(securityEventV2Schema.safeParse(withoutGateway).success).toBe(false);
  });

  it('rejects duplicate event ids inside a batch', () => {
    expect(() =>
      parseSecurityEventBatch({
        schemaVersion: 2,
        batchId: '44444444-4444-4444-8444-444444444444',
        gatewayId: 'gateway-local',
        sentAt: '2026-01-15T12:00:01.000Z',
        events: [v2Event, v2Event],
      }),
    ).toThrow();
  });

  it('normalizes legacy events into the v2 contract', () => {
    const normalized = normalizeSecurityEvent(validEvent);
    expect(normalized.schemaVersion).toBe(2);
    expect(normalized.eventId).toMatch(/^[0-9a-f-]{36}$/);
    expect(normalized.gatewayId).toBe('legacy-gateway');
    expect(normalized.action).toBe('block');
  });
});
