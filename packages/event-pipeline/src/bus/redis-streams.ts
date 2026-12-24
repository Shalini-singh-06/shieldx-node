import type Redis from 'ioredis';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import type { BusLogger, EventBus, EventHandler } from './types';
import { silentLogger } from './types';

export interface RedisStreamsBusOptions {
  redis: Redis;
  /**
   * Phase 15 S-09: dedicated connection for blocking `XREADGROUP`. A blocking
   * read monopolises an ioredis connection, so sharing it with acks, retries
   * and pending-message recovery collapses recovery throughput.
   */
  blockingRedis?: Redis;
  streamKey: string;
  group: string;
  consumer: string;
  deadLetterKey: string;
  retryKey: string;
  maxAttempts?: number;
  retryBackoffMs?: number;
  blockMs?: number;
  batchSize?: number;
  /** Messages processed concurrently within one batch. */
  concurrency?: number;
  /** Claims messages abandoned by a crashed consumer after this idle time. */
  claimIdleMs?: number;
  logger?: BusLogger;
}

interface StoredEnvelope {
  event: SecurityEventV2;
  attempt: number;
}

/**
 * Durable local event bus backed by Redis Streams.
 *
 * It provides the delivery semantics the Kafka/Kinesis drivers are built on:
 * consumer groups, per-event acknowledgement, bounded retries with exponential
 * delay, crash recovery and a dead-letter store. Redis Streams is the default
 * local driver because the development environment has no broker.
 */
export class RedisStreamsEventBus implements EventBus {
  private readonly redis: Redis;
  private readonly blockingRedis: Redis;
  private readonly ownsBlockingRedis: boolean;
  private readonly options: Required<
    Pick<
      RedisStreamsBusOptions,
      | 'streamKey'
      | 'group'
      | 'consumer'
      | 'deadLetterKey'
      | 'retryKey'
      | 'maxAttempts'
      | 'retryBackoffMs'
      | 'blockMs'
      | 'batchSize'
      | 'concurrency'
      | 'claimIdleMs'
    >
  >;
  private readonly logger: BusLogger;
  private running = false;
  private loops: Promise<void>[] = [];

  constructor(options: RedisStreamsBusOptions) {
    this.redis = options.redis;
    this.logger = options.logger ?? silentLogger;
    if (options.blockingRedis) {
      this.blockingRedis = options.blockingRedis;
      this.ownsBlockingRedis = false;
    } else if (typeof options.redis.duplicate === 'function') {
      // Keep the constructor safe for lightweight test doubles that do not
      // implement duplicate(); they fall back to the single connection.
      this.blockingRedis = options.redis.duplicate();
      this.ownsBlockingRedis = true;
      this.blockingRedis.on('error', (error: Error) => {
        this.logger.warn(
          { err: error.message },
          'Event stream blocking connection error; retrying',
        );
      });
    } else {
      this.blockingRedis = options.redis;
      this.ownsBlockingRedis = false;
    }
    this.options = {
      streamKey: options.streamKey,
      group: options.group,
      consumer: options.consumer,
      deadLetterKey: options.deadLetterKey,
      retryKey: options.retryKey,
      maxAttempts: options.maxAttempts ?? 5,
      retryBackoffMs: options.retryBackoffMs ?? 250,
      blockMs: options.blockMs ?? 2_000,
      batchSize: options.batchSize ?? 100,
      concurrency: Math.max(1, options.concurrency ?? 4),
      claimIdleMs: options.claimIdleMs ?? 60_000,
    };
  }

  async publish(events: SecurityEventV2[]): Promise<void> {
    if (events.length === 0) {
      return;
    }
    const pipeline = this.redis.pipeline();
    for (const event of events) {
      pipeline.xadd(
        this.options.streamKey,
        'MAXLEN',
        '~',
        1_000_000,
        '*',
        'event',
        JSON.stringify(event),
        'attempt',
        '0',
      );
    }
    await pipeline.exec();
  }

  async start(handler: EventHandler): Promise<void> {
    if (this.running) {
      return;
    }
    // Mark the consumer as running before the handshake so a concurrent stop()
    // during the `XGROUP CREATE` round-trip is not lost. Without this, start()
    // would flip `running` back on after stop() and leak live consumer loops
    // past a shutdown that already completed.
    this.running = true;
    try {
      await this.redis.xgroup(
        'CREATE',
        this.options.streamKey,
        this.options.group,
        '$',
        'MKSTREAM',
      );
    } catch (error) {
      if (!(error instanceof Error) || !error.message.includes('BUSYGROUP')) {
        // Leave `running` false so a caller can retry the startup handshake
        // once Redis is reachable again (Phase 15 S-04).
        this.running = false;
        throw error;
      }
    }
    if (!this.running) {
      return;
    }
    this.loops = [this.consumeLoop(handler), this.retryLoop(), this.claimLoop(handler)];
    this.logger.info(
      { stream: this.options.streamKey, group: this.options.group },
      'Event bus consumer started',
    );
  }

  async stop(): Promise<void> {
    this.running = false;
    await Promise.allSettled(this.loops);
    this.loops = [];
    if (this.ownsBlockingRedis) {
      try {
        await this.blockingRedis.quit();
      } catch {
        this.blockingRedis.disconnect();
      }
    }
  }

  async deadLetter(reason: string, payload: unknown, attempts: number): Promise<void> {
    const record = JSON.stringify({
      reason,
      attempts,
      failedAt: new Date().toISOString(),
      payload,
    });
    const pipeline = this.redis.pipeline();
    pipeline.lpush(this.options.deadLetterKey, record);
    pipeline.ltrim(this.options.deadLetterKey, 0, 9_999);
    await pipeline.exec();
    this.logger.error({ reason, attempts }, 'Event moved to the dead-letter queue');
  }

  async health(): Promise<{ driver: string; ok: boolean; detail: string }> {
    try {
      await this.redis.ping();
      return { driver: 'redis-streams', ok: true, detail: this.options.streamKey };
    } catch (error) {
      return {
        driver: 'redis-streams',
        ok: false,
        detail: error instanceof Error ? error.message : 'Redis ping failed',
      };
    }
  }

  private async consumeLoop(handler: EventHandler): Promise<void> {
    const { streamKey, group, consumer, blockMs, batchSize } = this.options;
    while (this.running) {
      let response: unknown;
      try {
        response = await this.blockingRedis.xreadgroup(
          'GROUP',
          group,
          consumer,
          'COUNT',
          batchSize,
          'BLOCK',
          blockMs,
          'STREAMS',
          streamKey,
          '>',
        );
      } catch (error) {
        if (!this.running) {
          break;
        }
        this.logger.error(
          { err: error instanceof Error ? error.message : String(error) },
          'Event stream read failed',
        );
        await new Promise((resolve) => setTimeout(resolve, 500));
        continue;
      }
      const messages = parseStreamResponse(response);
      await this.processBatch(messages, handler);
    }
  }

  /**
   * Processes one batch with bounded concurrency. Handlers already persist
   * per-event state and acknowledge individually, so cross-event ordering is
   * not required. Failures stay pending in the consumer group and are picked
   * up by the claim loop, so one bad message cannot stall a healthy batch.
   */
  private async processBatch(
    messages: ParsedMessage[],
    handler: EventHandler,
  ): Promise<void> {
    if (messages.length === 0) {
      return;
    }
    const workers = Math.min(this.options.concurrency, messages.length);
    let next = 0;
    const run = async (): Promise<void> => {
      while (true) {
        const index = next;
        next += 1;
        if (index >= messages.length) {
          return;
        }
        const message = messages[index];
        if (!message) {
          return;
        }
        try {
          await this.handleMessage(message, handler);
        } catch (error) {
          this.logger.error(
            {
              messageId: message.id,
              err: error instanceof Error ? error.message : String(error),
            },
            'Event message handling failed; leaving it pending for recovery',
          );
        }
      }
    };
    await Promise.all(Array.from({ length: workers }, run));
  }

  private async handleMessage(
    message: { id: string; fields: Record<string, string> },
    handler: EventHandler,
    attemptOverride?: number,
  ): Promise<void> {
    const envelope = parseEnvelope(message.fields);
    if (!envelope) {
      await this.deadLetter('Malformed envelope', message.fields, 0);
      await this.redis.xack(this.options.streamKey, this.options.group, message.id);
      return;
    }
    const attempt = attemptOverride ?? envelope.attempt;
    try {
      await handler(envelope.event, { messageId: message.id, attempt });
      await this.redis.xack(this.options.streamKey, this.options.group, message.id);
    } catch (error) {
      const nextAttempt = attempt + 1;
      const reason = error instanceof Error ? error.message : 'Unknown handler failure';
      if (nextAttempt >= this.options.maxAttempts) {
        await this.deadLetter(reason, envelope.event, nextAttempt);
      } else {
        const delay = Math.round(
          this.options.retryBackoffMs * 2 ** attempt * (0.5 + Math.random() * 0.5),
        );
        await this.redis.zadd(
          this.options.retryKey,
          Date.now() + delay,
          JSON.stringify({ event: envelope.event, attempt: nextAttempt }),
        );
        this.logger.warn(
          { eventId: envelope.event.eventId, attempt: nextAttempt, reason },
          'Event scheduled for retry',
        );
      }
      await this.redis.xack(this.options.streamKey, this.options.group, message.id);
    }
  }

  private async retryLoop(): Promise<void> {
    while (this.running) {
      try {
        const due = await this.redis.zrangebyscore(
          this.options.retryKey,
          '-inf',
          Date.now(),
          'LIMIT',
          0,
          100,
        );
        for (const member of due) {
          const removed = await this.redis.zrem(this.options.retryKey, member);
          if (removed !== 1) {
            continue;
          }
          const parsed = safeJson(member) as StoredEnvelope | null;
          if (!parsed?.event) {
            await this.deadLetter('Malformed retry record', member, 0);
            continue;
          }
          await this.redis.xadd(
            this.options.streamKey,
            '*',
            'event',
            JSON.stringify(parsed.event),
            'attempt',
            String(parsed.attempt),
          );
        }
      } catch (error) {
        this.logger.error(
          { err: error instanceof Error ? error.message : String(error) },
          'Event retry sweep failed',
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }

  private async claimLoop(handler: EventHandler): Promise<void> {
    while (this.running) {
      let recovered = 0;
      try {
        // Walk the whole pending list instead of re-reading the first page
        // forever: XAUTOCLAIM returns a cursor until it wraps back to '0-0'.
        let cursor = '0-0';
        do {
          const result = (await this.redis.xautoclaim(
            this.options.streamKey,
            this.options.group,
            this.options.consumer,
            this.options.claimIdleMs,
            cursor,
            'COUNT',
            this.options.batchSize,
          )) as unknown;
          const page = parseAutoClaimResult(result);
          cursor = page.cursor;
          recovered += page.messages.length;
          await this.processBatch(page.messages, handler);
        } while (this.running && cursor !== '0-0');
      } catch (error) {
        this.logger.error(
          { err: error instanceof Error ? error.message : String(error) },
          'Event pending-message recovery failed',
        );
      }
      if (recovered > 0) {
        this.logger.info(
          { recovered },
          'Recovered abandoned event messages',
        );
        // Keep draining immediately while there is a backlog; a fixed 5s
        // pause here was the main reason recovery crawled after an outage.
        continue;
      }
      await this.pause(5_000);
    }
  }

  /**
   * Sleeps in small slices so a shutdown does not have to wait for a full
   * recovery interval before the loop notices `running === false`.
   */
  private async pause(ms: number): Promise<void> {
    const deadline = Date.now() + ms;
    while (this.running) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        return;
      }
      await new Promise((resolve) =>
        setTimeout(resolve, Math.min(remaining, 100)),
      );
    }
  }
}

function parseEnvelope(fields: Record<string, string>): StoredEnvelope | null {
  const event = safeJson(fields.event ?? '');
  if (!event || typeof event !== 'object') {
    return null;
  }
  const attempt = Number.parseInt(fields.attempt ?? '0', 10);
  return {
    event: event as SecurityEventV2,
    attempt: Number.isFinite(attempt) ? attempt : 0,
  };
}

function safeJson(value: string): unknown {
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return null;
  }
}

interface ParsedMessage {
  id: string;
  fields: Record<string, string>;
}

function parseStreamResponse(response: unknown): ParsedMessage[] {
  if (!Array.isArray(response)) {
    return [];
  }
  const messages: ParsedMessage[] = [];
  for (const stream of response) {
    if (!Array.isArray(stream) || !Array.isArray(stream[1])) {
      continue;
    }
    for (const entry of stream[1]) {
      const parsed = parseEntry(entry);
      if (parsed) {
        messages.push(parsed);
      }
    }
  }
  return messages;
}

function parseAutoClaimResult(response: unknown): {
  cursor: string;
  messages: ParsedMessage[];
} {
  if (!Array.isArray(response)) {
    return { cursor: '0-0', messages: [] };
  }
  // XAUTOCLAIM returns [nextCursor, messages, deletedIds].
  const cursor = typeof response[0] === 'string' ? response[0] : '0-0';
  const entries = Array.isArray(response[1]) ? response[1] : [];
  const messages = entries
    .map((entry: unknown) => parseEntry(entry))
    .filter((entry: ParsedMessage | null): entry is ParsedMessage => entry !== null);
  return { cursor, messages };
}

function parseEntry(entry: unknown): ParsedMessage | null {
  if (!Array.isArray(entry) || typeof entry[0] !== 'string') {
    return null;
  }
  const rawFields = entry[1];
  const fields: Record<string, string> = {};
  if (Array.isArray(rawFields)) {
    for (let index = 0; index + 1 < rawFields.length; index += 2) {
      const key = rawFields[index];
      if (typeof key === 'string') {
        fields[key] = String(rawFields[index + 1]);
      }
    }
  }
  return { id: entry[0], fields };
}
