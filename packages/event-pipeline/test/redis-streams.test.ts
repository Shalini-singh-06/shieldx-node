import { describe, expect, it, vi } from 'vitest';
import type Redis from 'ioredis';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import { RedisStreamsEventBus } from '../src/bus/redis-streams';

const STREAM = 'shieldx:test:stream';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function event(eventId: string): SecurityEventV2 {
  return {
    schemaVersion: 2,
    eventId,
    organizationId: '11111111-1111-4111-8111-111111111111',
    websiteId: '22222222-2222-4222-8222-222222222222',
    occurredAt: '2026-01-15T12:00:00.000Z',
    requestId: `req-${eventId}`,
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
  };
}

interface Entry {
  id: string;
  fields: Record<string, string>;
}

function entry(id: string): Entry {
  return {
    id,
    fields: { event: JSON.stringify(event(`evt-${id}`)), attempt: '0' },
  };
}

function toWire(messages: Entry[]): unknown[] {
  return messages.map((message) => [
    message.id,
    Object.entries(message.fields).flat(),
  ]);
}

interface FakeOptions {
  pages?: Entry[][];
  autoclaim?: Array<{ cursor: string; messages: Entry[] }>;
}

/**
 * Minimal stand-in for the ioredis commands the stream bus uses. The blocking
 * connection is a separate object, mirroring the real dedicated connection.
 */
function createFakeRedis(options: FakeOptions = {}) {
  const state = { reads: 0, claims: 0 };
  const main = {
    status: 'ready',
    xgroup: vi.fn(async () => 'OK'),
    xack: vi.fn(async () => 1),
    xadd: vi.fn(async () => '1-0'),
    zadd: vi.fn(async () => 1),
    zrangebyscore: vi.fn(async () => []),
    zrem: vi.fn(async () => 0),
    ping: vi.fn(async () => 'PONG'),
    pipeline: vi.fn(() => ({
      xadd: vi.fn(),
      exec: vi.fn(async () => []),
    })),
    xautoclaim: vi.fn(async () => {
      const page = options.autoclaim?.[state.claims] ?? {
        cursor: '0-0',
        messages: [],
      };
      state.claims += 1;
      return [page.cursor, toWire(page.messages), []];
    }),
    duplicate: vi.fn(),
  };

  const blocking = {
    status: 'ready',
    on: vi.fn(),
    quit: vi.fn(async () => 'OK'),
    disconnect: vi.fn(),
    xreadgroup: vi.fn(async () => {
      const batch = options.pages?.[state.reads];
      if (!batch) {
        await sleep(5);
        return [];
      }
      state.reads += 1;
      return [[STREAM, toWire(batch)]];
    }),
  };

  main.duplicate.mockReturnValue(blocking);

  return {
    redis: main as unknown as Redis,
    blocking,
    raw: main,
  };
}

async function waitFor(
  predicate: () => boolean,
  timeoutMs = 2_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('Timed out waiting for condition');
    }
    await sleep(5);
  }
}

describe('Phase 15 S-09 — Redis Streams consumer throughput', () => {
  it('runs blocking reads on a dedicated duplicate connection', async () => {
    const fake = createFakeRedis({ pages: [[entry('1-0')]] });
    let processed = 0;
    const bus = new RedisStreamsEventBus({
      redis: fake.redis,
      streamKey: STREAM,
      group: 'g',
      consumer: 'c',
      deadLetterKey: 'dl',
      retryKey: 'retry',
      blockMs: 5,
      batchSize: 10,
    });

    await bus.start(async () => {
      processed += 1;
    });
    await waitFor(() => processed === 1);
    await bus.stop();

    expect(fake.raw.duplicate).toHaveBeenCalledTimes(1);
    expect(fake.blocking.xreadgroup).toHaveBeenCalled();
    expect(fake.raw.xack).toHaveBeenCalledWith(STREAM, 'g', '1-0');
    // The bus owns an auto-created blocking connection, so it closes it.
    expect(fake.blocking.quit).toHaveBeenCalled();
  });

  it('does not start consumer loops when stop() races the startup handshake', async () => {
    const fake = createFakeRedis({ pages: [[entry('1-0')]] });
    let releaseHandshake!: () => void;
    (fake.raw.xgroup as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      () =>
        new Promise((resolve) => {
          releaseHandshake = () => resolve('OK');
        }),
    );
    const bus = new RedisStreamsEventBus({
      redis: fake.redis,
      streamKey: STREAM,
      group: 'g',
      consumer: 'c',
      deadLetterKey: 'dl',
      retryKey: 'retry',
      blockMs: 5,
      batchSize: 10,
    });

    const starting = bus.start(async () => undefined);
    await sleep(5);
    const stopping = bus.stop();
    releaseHandshake();
    await starting;
    await stopping;
    await sleep(20);

    // The shutdown happened while XGROUP CREATE was in flight; the bus must
    // stay stopped instead of starting loops after stop() completed.
    expect(fake.blocking.xreadgroup).not.toHaveBeenCalled();
  });

  it('uses an explicitly supplied blocking connection and leaves it open', async () => {
    const fake = createFakeRedis();
    const bus = new RedisStreamsEventBus({
      redis: fake.redis,
      blockingRedis: fake.blocking as unknown as Redis,
      streamKey: STREAM,
      group: 'g',
      consumer: 'c',
      deadLetterKey: 'dl',
      retryKey: 'retry',
      blockMs: 5,
      batchSize: 10,
    });

    await bus.start(async () => undefined);
    await bus.stop();

    expect(fake.raw.duplicate).not.toHaveBeenCalled();
    expect(fake.blocking.xreadgroup).toHaveBeenCalled();
    expect(fake.blocking.quit).not.toHaveBeenCalled();
  });

  it('handles a batch with bounded concurrency', async () => {
    const messages = Array.from({ length: 8 }, (_, index) =>
      entry(`${index + 1}-0`),
    );
    const fake = createFakeRedis({ pages: [messages] });
    let active = 0;
    let maxActive = 0;
    let processed = 0;
    const bus = new RedisStreamsEventBus({
      redis: fake.redis,
      streamKey: STREAM,
      group: 'g',
      consumer: 'c',
      deadLetterKey: 'dl',
      retryKey: 'retry',
      blockMs: 5,
      batchSize: 100,
      concurrency: 3,
    });

    await bus.start(async () => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await sleep(10);
      processed += 1;
      active -= 1;
    });
    await waitFor(() => processed === messages.length);
    await bus.stop();

    expect(maxActive).toBe(3);
    expect(fake.raw.xack).toHaveBeenCalledTimes(messages.length);
  });

  it('drains every pending page instead of re-reading the first one', async () => {
    const fake = createFakeRedis({
      autoclaim: [
        { cursor: '10-0', messages: [entry('1-0'), entry('2-0')] },
        { cursor: '0-0', messages: [entry('3-0')] },
      ],
    });
    const seen: string[] = [];
    const bus = new RedisStreamsEventBus({
      redis: fake.redis,
      streamKey: STREAM,
      group: 'g',
      consumer: 'c',
      deadLetterKey: 'dl',
      retryKey: 'retry',
      blockMs: 5,
      batchSize: 2,
      concurrency: 2,
    });

    await bus.start(async (received) => {
      seen.push(received.eventId);
    });
    await waitFor(() => seen.length === 3);
    await bus.stop();

    expect(seen.sort()).toEqual(['evt-1-0', 'evt-2-0', 'evt-3-0']);
    expect(fake.raw.xautoclaim.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it('schedules a retry and acknowledges a failed message', async () => {
    const fake = createFakeRedis({ pages: [[entry('1-0')]] });
    const bus = new RedisStreamsEventBus({
      redis: fake.redis,
      streamKey: STREAM,
      group: 'g',
      consumer: 'c',
      deadLetterKey: 'dl',
      retryKey: 'retry',
      blockMs: 5,
      batchSize: 10,
    });

    const handler = vi
      .fn<() => Promise<void>>()
      .mockRejectedValueOnce(new Error('store unavailable'));
    await bus.start(handler);
    await waitFor(() => handler.mock.calls.length === 1);
    await bus.stop();

    expect(fake.raw.zadd).toHaveBeenCalledTimes(1);
    expect(fake.raw.xack).toHaveBeenCalledWith(STREAM, 'g', '1-0');
  });
});
