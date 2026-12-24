import type { ComponentHealth } from '@shieldx/shared-types';
import Redis, { type RedisOptions } from 'ioredis';

export interface CreateRedisClientOptions extends RedisOptions {
  url: string;
  /**
   * Phase 15 S-04: ioredis emits `error` events for every failed reconnect.
   * Node's EventEmitter throws when an `error` event has no listener, which is
   * what crashed the event processor during a Redis outage. Callers can supply
   * an observer; a no-op listener is always installed as a safety net.
   */
  onError?: (error: Error) => void;
}

export function createRedisClient(options: CreateRedisClientOptions): Redis {
  const { url, onError, ...overrides } = options;
  const redis = new Redis(url, {
    lazyConnect: true,
    maxRetriesPerRequest: 2,
    enableReadyCheck: true,
    retryStrategy(times) {
      return Math.min(times * 200, 2_000);
    },
    ...overrides,
  });

  redis.on('error', (error: Error) => {
    // Never let a reconnect failure become an unhandled EventEmitter error.
    onError?.(error);
  });

  return redis;
}

export async function checkRedis(redis: Redis): Promise<ComponentHealth> {
  const startedAt = Date.now();
  try {
    if (redis.status === 'wait') {
      await redis.connect();
    }
    const response = await redis.ping();
    if (response !== 'PONG') {
      return {
        status: 'degraded',
        latencyMs: Date.now() - startedAt,
        message: 'Redis returned an unexpected ping response',
      };
    }
    return { status: 'ok', latencyMs: Date.now() - startedAt };
  } catch {
    return {
      status: 'down',
      latencyMs: Date.now() - startedAt,
      message: 'Redis readiness ping failed',
    };
  }
}

export async function closeRedis(redis: Redis): Promise<void> {
  if (redis.status === 'end') {
    return;
  }
  try {
    await redis.quit();
  } catch {
    redis.disconnect();
  }
}
