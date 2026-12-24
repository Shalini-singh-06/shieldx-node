import type { BusLogger, EventBus } from './types';
import { KafkaEventBus } from './kafka';
import { KinesisEventBus } from './kinesis';
import { RedisStreamsEventBus } from './redis-streams';
import type Redis from 'ioredis';
import type { KafkaConfig } from 'kafkajs';

export type EventBusDriver = 'redis-streams' | 'kafka' | 'kinesis';

export interface CreateEventBusOptions {
  driver: EventBusDriver;
  logger?: BusLogger;
  redis: {
    client: Redis;
    /**
     * Phase 15 S-09: separate connection used for blocking `XREADGROUP`.
     * When omitted the bus duplicates `client` itself.
     */
    blockingClient?: Redis;
    streamKey: string;
    group: string;
    consumer: string;
    deadLetterKey: string;
    retryKey: string;
    maxAttempts: number;
    retryBackoffMs: number;
    blockMs: number;
    batchSize: number;
    /** Messages processed concurrently within one consumed batch. */
    concurrency?: number;
    claimIdleMs: number;
  };
  kafka: {
    brokers: string[];
    topic: string;
    deadLetterTopic: string;
    clientId: string;
    groupId: string;
    ssl: boolean;
    sasl?: KafkaConfig['sasl'];
    maxAttempts: number;
    retryBackoffMs: number;
  };
  kinesis: {
    streamName: string;
    deadLetterStream: string;
    region: string;
    endpoint?: string;
    maxAttempts: number;
    retryBackoffMs: number;
  };
}

/** Builds the configured bus driver. The local default is Redis Streams. */
export function createEventBus(options: CreateEventBusOptions): EventBus {
  switch (options.driver) {
    case 'redis-streams':
      return new RedisStreamsEventBus({
        redis: options.redis.client,
        blockingRedis: options.redis.blockingClient,
        streamKey: options.redis.streamKey,
        group: options.redis.group,
        consumer: options.redis.consumer,
        deadLetterKey: options.redis.deadLetterKey,
        retryKey: options.redis.retryKey,
        maxAttempts: options.redis.maxAttempts,
        retryBackoffMs: options.redis.retryBackoffMs,
        blockMs: options.redis.blockMs,
        batchSize: options.redis.batchSize,
        concurrency: options.redis.concurrency,
        claimIdleMs: options.redis.claimIdleMs,
        logger: options.logger,
      });
    case 'kafka':
      return new KafkaEventBus({
        ...options.kafka,
        logger: options.logger,
      });
    case 'kinesis':
      return new KinesisEventBus({
        ...options.kinesis,
        logger: options.logger,
      });
    default: {
      const exhaustive: never = options.driver;
      throw new Error(`Unsupported event bus driver: ${String(exhaustive)}`);
    }
  }
}

export * from './types';
export * from './redis-streams';
export * from './kafka';
export * from './kinesis';
