import { describe, expect, it } from 'vitest';
import { toSecurityEventCreateInput } from '../src/worker';

describe('security event mapping', () => {
  it('maps contract values to database enum values', () => {
    const result = toSecurityEventCreateInput({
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
    });

    expect(result.action).toBe('BLOCK');
    expect(result.severity).toBe('HIGH');
    expect(result.occurredAt).toBeInstanceOf(Date);
  });

  it('rejects contract-invalid events', () => {
    expect(() => toSecurityEventCreateInput({ action: 'blocked' })).toThrow();
  });
});
