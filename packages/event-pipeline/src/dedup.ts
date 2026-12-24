import type Redis from 'ioredis';
import type { SecurityEventV2 } from '@shieldx/security-contracts';

export interface Deduplicator {
  /**
   * Reserves the event ids in this batch. Returns the ids that were newly seen.
   * A repeated id is dropped by the caller, which makes ingestion idempotent.
   */
  claim(events: SecurityEventV2[]): Promise<Set<string>>;
  /**
   * Gives a claim back when processing failed, so the redelivered event is
   * processed instead of being mistaken for a duplicate.
   */
  release(events: SecurityEventV2[]): Promise<void>;
}

const DEFAULT_PREFIX = 'shieldx:events:dedup';

export class RedisDeduplicator implements Deduplicator {
  constructor(
    private readonly redis: Redis,
    private readonly ttlSeconds: number,
    private readonly prefix = DEFAULT_PREFIX,
  ) {}

  async claim(events: SecurityEventV2[]): Promise<Set<string>> {
    if (events.length === 0) {
      return new Set();
    }
    const pipeline = this.redis.pipeline();
    for (const event of events) {
      // Tenant is part of the key so one tenant can never probe or suppress
      // another tenant's event ids.
      pipeline.set(
        `${this.prefix}:${event.organizationId}:${event.eventId}`,
        '1',
        'EX',
        this.ttlSeconds,
        'NX',
      );
    }
    const results = await pipeline.exec();
    const claimed = new Set<string>();
    results?.forEach(([error, value], index) => {
      if (!error && value === 'OK') {
        const event = events[index];
        if (event) {
          claimed.add(event.eventId);
        }
      }
    });
    return claimed;
  }

  async release(events: SecurityEventV2[]): Promise<void> {
    if (events.length === 0) {
      return;
    }
    const keys = events.map(
      (event) => `${this.prefix}:${event.organizationId}:${event.eventId}`,
    );
    await this.redis.del(...keys);
  }
}

export class InMemoryDeduplicator implements Deduplicator {
  readonly seen = new Map<string, number>();

  constructor(private readonly ttlMs = 15 * 60_000) {}

  async claim(events: SecurityEventV2[]): Promise<Set<string>> {
    const now = Date.now();
    const claimed = new Set<string>();
    for (const event of events) {
      const key = `${event.organizationId}:${event.eventId}`;
      const expiresAt = this.seen.get(key);
      if (expiresAt && expiresAt > now) {
        continue;
      }
      this.seen.set(key, now + this.ttlMs);
      claimed.add(event.eventId);
    }
    return claimed;
  }

  async release(events: SecurityEventV2[]): Promise<void> {
    for (const event of events) {
      this.seen.delete(`${event.organizationId}:${event.eventId}`);
    }
  }
}
