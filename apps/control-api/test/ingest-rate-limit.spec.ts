import type { ConfigService } from '@nestjs/config';
import type { SecurityEventBatch } from '@shieldx/security-contracts';
import type { Logger } from 'pino';
import type { DatabaseService } from '../src/database/database.service';
import type { RedisService } from '../src/database/redis.service';
import type { AppException } from '../src/common/errors/app-exception';
import { EventCollectorService } from '../src/events/ingest/event-collector.service';
import type { GatewayTelemetryService } from '../src/gateway-health/gateway-telemetry.service';

interface PipelineOp {
  key: string;
  kind: 'incrby' | 'expire';
  weight?: number;
}

function createHarness(limits: { global: number; tenant: number }) {
  const counters = new Map<string, number>();
  const pipelineCalls: PipelineOp[] = [];

  const client = {
    pipeline: () => {
      const ops: PipelineOp[] = [];
      const chain = {
        incrby(key: string, weight: number) {
          ops.push({ key, kind: 'incrby', weight });
          return chain;
        },
        expire(key: string) {
          ops.push({ key, kind: 'expire' });
          return chain;
        },
        async exec() {
          const results = ops.map((op) => {
            if (op.kind === 'expire') {
              return [null, 1] as [Error | null, unknown];
            }
            pipelineCalls.push(op);
            const next = (counters.get(op.key) ?? 0) + (op.weight ?? 0);
            counters.set(op.key, next);
            return [null, next] as [Error | null, unknown];
          });
          return results;
        },
      };
      return chain;
    },
    // Duplicate batch id: the collector returns before touching the database.
    set: jest.fn(async () => null),
  };

  const values: Record<string, string | number> = {
    EVENT_BUS_DRIVER: 'redis-streams',
    EVENT_INGEST_MAX_BATCH: 500,
    EVENT_INGEST_RATE_LIMIT_PER_MINUTE: limits.global,
    EVENT_INGEST_TENANT_RATE_LIMIT_PER_MINUTE: limits.tenant,
  };
  const config = {
    get: (key: string) => values[key],
  } as unknown as ConfigService;

  const logger = {
    info: jest.fn(),
    warn: jest.fn(),
    error: jest.fn(),
  } as unknown as Logger;

  const service = new EventCollectorService(
    config,
    { client: {} } as unknown as DatabaseService,
    { client } as unknown as RedisService,
    {
      recordIngestSuccess: jest.fn(async () => undefined),
      recordIngestFailure: jest.fn(async () => undefined),
    } as unknown as GatewayTelemetryService,
    logger,
  );

  return { service, counters, pipelineCalls };
}

function batch(organizationIds: string[]): SecurityEventBatch {
  return {
    batchId: `batch-${Math.random()}`,
    gatewayId: 'gateway-test',
    sentAt: new Date().toISOString(),
    events: organizationIds.map((organizationId, index) => ({
      schemaVersion: 2,
      eventId: `event-${index}`,
      organizationId,
      occurredAt: new Date().toISOString(),
      requestId: `req-${index}`,
      sourceIp: '203.0.113.10',
      category: 'SQL Injection',
      ruleId: 'CRS-942100',
      severity: 'high',
      action: 'block',
      gatewayId: 'gateway-test',
      method: 'POST',
      path: '/api/login',
      statusCode: 403,
      metadata: {},
    })),
  } as SecurityEventBatch;
}

function counterFor(
  counters: Map<string, number>,
  fragment: string,
): number | undefined {
  for (const [key, value] of counters) {
    if (key.includes(fragment)) {
      return value;
    }
  }
  return undefined;
}

describe('Phase 15 S-11 — ingest limits count events, not batches', () => {
  it('rejects a batch that exceeds the global event budget', async () => {
    const { service, counters } = createHarness({ global: 5, tenant: 100 });
    const request = batch(Array.from({ length: 6 }, () => 'org-a'));

    await expect(service.ingest(request)).rejects.toMatchObject({
      code: 'RATE_LIMITED',
    });
    expect(counterFor(counters, 'ingest:global:')).toBe(6);
    expect(counterFor(counters, 'tenant:org-a:')).toBe(6);
  });

  it('charges each organisation only for its own events', async () => {
    const { service, counters, pipelineCalls } = createHarness({
      global: 100,
      tenant: 3,
    });
    const request = batch(['org-a', 'org-b', 'org-a', 'org-b']);

    // `set` returns null, so the collector treats the batch as a duplicate;
    // what matters here is the rate-limit charging that happens first.
    await expect(service.ingest(request)).resolves.toMatchObject({
      accepted: 0,
      duplicates: 4,
    });

    expect(counterFor(counters, 'ingest:global:')).toBe(4);
    expect(counterFor(counters, 'tenant:org-a:')).toBe(2);
    expect(counterFor(counters, 'tenant:org-b:')).toBe(2);
    expect(pipelineCalls.every((op) => (op.weight ?? 0) >= 1)).toBe(true);
  });

  it('rejects when one organisation exceeds its tenant budget', async () => {
    const { service } = createHarness({ global: 1_000, tenant: 3 });
    const request = batch(['org-a', 'org-a', 'org-a', 'org-a']);

    const error = await service.ingest(request).catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: 'RATE_LIMITED' });
    expect((error as AppException).getStatus()).toBe(429);
    expect((error as AppException).details).toMatchObject({
      retryAfterSeconds: expect.any(Number),
    });
  });

  it('does not charge an empty batch', async () => {
    const { service, counters } = createHarness({ global: 1, tenant: 1 });
    await expect(service.ingest(batch([]))).resolves.toMatchObject({
      duplicates: 0,
    });
    expect(counters.size).toBe(0);
  });
});
