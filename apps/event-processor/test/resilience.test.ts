import { describe, expect, it, vi } from 'vitest';
import type { EventBus } from '@shieldx/event-pipeline';
import { RedisStreamsEventBus } from '@shieldx/event-pipeline';
import type { Logger } from 'pino';
import { createRedisClient } from '@shieldx/database';
import { EventProcessor } from '../src/processor';

const logger = {
  debug: vi.fn(),
  info: vi.fn(),
  warn: vi.fn(),
  error: vi.fn(),
} as unknown as Logger;

function buildProcessor(bus: EventBus): EventProcessor {
  return new EventProcessor({
    prisma: {} as never,
    bus,
    deduplicator: {} as never,
    logger,
    storeMode: 'postgres',
    clickhouseRequired: false,
    correlation: {
      windowMs: 60_000,
      threshold: 5,
      criticalAlwaysCreatesIncident: false,
    },
    notificationsEnabled: false,
    restartDelayMs: 1,
  });
}

describe('Phase 15 S-04 — event processor survives a Redis outage', () => {
  it('retries consumer startup until the bus becomes available', async () => {
    const start = vi
      .fn<() => Promise<void>>()
      .mockRejectedValueOnce(new Error('connect ECONNREFUSED 127.0.0.1:6379'))
      .mockRejectedValueOnce(new Error('connect ECONNREFUSED 127.0.0.1:6379'))
      .mockResolvedValue(undefined);
    const stop = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    const bus = { start, stop } as unknown as EventBus;

    await buildProcessor(bus).start();

    expect(start).toHaveBeenCalledTimes(3);
    expect(stop).not.toHaveBeenCalled();
  });

  it('stops retrying when shutdown is requested during an outage', async () => {
    const start = vi
      .fn<() => Promise<void>>()
      .mockRejectedValue(new Error('connect ECONNREFUSED 127.0.0.1:6379'));
    const stop = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    const processor = buildProcessor({ start, stop } as unknown as EventBus);

    const starting = processor.start();
    await new Promise((resolve) => setTimeout(resolve, 25));
    await processor.stop();
    await starting;

    const callsAtStop = start.mock.calls.length;
    await new Promise((resolve) => setTimeout(resolve, 25));
    expect(start.mock.calls.length).toBe(callsAtStop);
  });

  it('stops the bus again when shutdown races a successful startup handshake', async () => {
    let releaseStart!: () => void;
    const start = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          releaseStart = resolve;
        }),
    );
    const stop = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    const processor = buildProcessor({ start, stop } as unknown as EventBus);

    const starting = processor.start();
    await new Promise((resolve) => setTimeout(resolve, 5));
    await processor.stop();
    releaseStart();
    await starting;

    // First call comes from processor.stop(); the second cleans up the bus that
    // finished starting after shutdown was already requested.
    expect(stop).toHaveBeenCalledTimes(2);
  });

  it('never throws from an unhandled ioredis error event', () => {
    const onError = vi.fn();
    const redis = createRedisClient({
      url: 'redis://127.0.0.1:6399/0',
      onError,
    });

    expect(() => redis.emit('error', new Error('connect ECONNREFUSED'))).not.toThrow();
    expect(onError).toHaveBeenCalledTimes(1);
    redis.disconnect();
  });

  it('retries the stream handshake after a failed xgroup', async () => {
    let handshake = 0;
    const redis = {
      xgroup: vi.fn(async () => {
        handshake += 1;
        if (handshake === 1) {
          throw new Error('connect ECONNREFUSED 127.0.0.1:6379');
        }
        return 'OK';
      }),
      xreadgroup: vi.fn(async () => null),
      zrangebyscore: vi.fn(async () => []),
      xautoclaim: vi.fn(async () => []) ,
    };
    const bus = new RedisStreamsEventBus({
      redis: redis as never,
      streamKey: 'shieldx:test:stream',
      group: 'group',
      consumer: 'consumer',
      deadLetterKey: 'dlq',
      retryKey: 'retry',
    });

    await expect(bus.start(async () => undefined)).rejects.toThrow('ECONNREFUSED');
    await expect(bus.start(async () => undefined)).resolves.toBeUndefined();

    expect(handshake).toBe(2);
    await bus.stop();
  }, 15_000);
});
