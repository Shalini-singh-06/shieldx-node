import { describe, expect, it, vi } from 'vitest';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import {
  ClickHouseEventStore,
  InMemoryDeduplicator,
  correlateIncidents,
  withRetry,
} from '../src';

function event(overrides: Partial<SecurityEventV2> = {}): SecurityEventV2 {
  return {
    schemaVersion: 2,
    eventId: crypto.randomUUID(),
    organizationId: '11111111-1111-4111-8111-111111111111',
    websiteId: '22222222-2222-4222-8222-222222222222',
    occurredAt: '2026-01-15T12:00:00.000Z',
    requestId: 'req-1',
    sourceIp: '203.0.113.10',
    category: 'SQL Injection',
    ruleId: 'CRS-942100',
    severity: 'high',
    action: 'block',
    gatewayId: 'gateway-local',
    method: 'POST',
    path: '/api/login',
    statusCode: 403,
    metadata: {},
    ...overrides,
  };
}

describe('withRetry', () => {
  it('retries until the operation succeeds', async () => {
    const operation = vi
      .fn<() => Promise<string>>()
      .mockRejectedValueOnce(new Error('transient'))
      .mockResolvedValueOnce('ok');
    const result = await withRetry(operation, {
      attempts: 3,
      baseDelayMs: 1,
      sleep: async () => undefined,
    });
    expect(result).toBe('ok');
    expect(operation).toHaveBeenCalledTimes(2);
  });

  it('throws the last error after the final attempt', async () => {
    await expect(
      withRetry(
        async () => {
          throw new Error('still failing');
        },
        { attempts: 2, baseDelayMs: 1, sleep: async () => undefined },
      ),
    ).rejects.toThrow('still failing');
  });
});

describe('deduplication', () => {
  it('claims an event once and drops repeats', async () => {
    const dedup = new InMemoryDeduplicator();
    const first = event();
    expect(await dedup.claim([first, first])).toEqual(new Set([first.eventId]));
    expect(await dedup.claim([first])).toEqual(new Set());
  });

  it('scopes ids to a tenant', async () => {
    const dedup = new InMemoryDeduplicator();
    const sharedId = crypto.randomUUID();
    const one = event({ eventId: sharedId });
    const two = event({
      eventId: sharedId,
      organizationId: '99999999-9999-4999-8999-999999999999',
    });
    expect((await dedup.claim([one])).size).toBe(1);
    expect((await dedup.claim([two])).size).toBe(1);
  });
});

describe('incident correlation', () => {
  it('creates an incident when a rule crosses the threshold', () => {
    const events = Array.from({ length: 5 }, (_, index) =>
      event({ occurredAt: `2026-01-15T12:0${index}:00.000Z` }),
    );
    const candidates = correlateIncidents(events, {
      windowMs: 10 * 60_000,
      threshold: 5,
      criticalAlwaysCreatesIncident: true,
    });
    expect(candidates).toHaveLength(1);
    expect(candidates[0]?.eventCount).toBe(5);
    expect(candidates[0]?.severity).toBe('high');
  });

  it('ignores allowed log traffic and events outside the window', () => {
    expect(
      correlateIncidents([event({ action: 'allow', category: 'Noise' })], {
        windowMs: 1,
        threshold: 1,
        criticalAlwaysCreatesIncident: true,
      }),
    ).toHaveLength(0);
    const old = event({ occurredAt: '2026-01-15T10:00:00.000Z' });
    const recent = event({ occurredAt: '2026-01-15T12:00:00.000Z' });
    expect(
      correlateIncidents([old, recent], {
        windowMs: 60_000,
        threshold: 2,
        criticalAlwaysCreatesIncident: false,
      }),
    ).toHaveLength(0);
  });

  it('always opens an incident for a critical event when configured', () => {
    const candidates = correlateIncidents([event({ severity: 'critical' })], {
      windowMs: 60_000,
      threshold: 10,
      criticalAlwaysCreatesIncident: true,
    });
    expect(candidates).toHaveLength(1);
    expect(candidates[0]?.severity).toBe('critical');
  });
});

describe('ClickHouseEventStore', () => {
  it('creates a partitioned table with a retention TTL and inserts JSONEachRow', async () => {
    const requests: Array<{ url: string; body: string }> = [];
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      requests.push({ url: String(input), body: String(init?.body ?? '') });
      return new Response('', { status: 200 });
    });
    const store = new ClickHouseEventStore({
      url: 'http://clickhouse:8123',
      database: 'shieldx',
      table: 'security_events',
      retentionDays: 30,
      fetchImpl,
    });
    await store.insert([event()], new Date('2026-01-15T12:00:01.000Z'));

    expect(requests[0]?.body).toContain('PARTITION BY toYYYYMMDD(occurred_at)');
    expect(requests[0]?.body).toContain('INTERVAL 30 DAY');
    expect(requests[0]?.body).toContain('ORDER BY (organization_id, occurred_at, event_id)');
    const insert = requests[1]?.body ?? '';
    expect(insert).toContain('INSERT INTO shieldx.security_events FORMAT JSONEachRow');
    expect(insert).toContain('"organization_id":"11111111-1111-4111-8111-111111111111"');
    expect(insert).toContain('"occurred_at":"2026-01-15 12:00:00.000"');
  });

  it('retries a transient ClickHouse insert failure', async () => {
    let attempts = 0;
    const fetchImpl = vi.fn<typeof fetch>(async (_input, init) => {
      if (String(init?.body).startsWith('INSERT')) {
        attempts += 1;
        if (attempts === 1) return new Response('busy', { status: 503 });
        return new Response('', { status: 200 });
      }
      return new Response('', { status: 200 });
    });
    const store = new ClickHouseEventStore({
      url: 'http://clickhouse:8123',
      database: 'shieldx',
      table: 'security_events',
      retentionDays: 7,
      fetchImpl,
    });
    await store.insert([event()]);
    expect(attempts).toBe(2);
  });
});
