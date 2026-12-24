import './telemetry';
import path from 'node:path';
import {
  checkDatabase,
  checkRedis,
  closeRedis,
  createPrismaClient,
  createRedisClient,
} from '@shieldx/database';
import {
  ClickHouseEventStore,
  RedisDeduplicator,
  createEventBus,
  type CreateEventBusOptions,
} from '@shieldx/event-pipeline';
import { createLogger } from '@shieldx/observability';
import { eventProcessorEnvSchema, parseEnv } from '@shieldx/shared-types';
import dotenv from 'dotenv';
import { createHealthServer } from './health-server';
import { StreamLagMonitor } from './lag-monitor';
import { EventProcessor } from './processor';
import { startQueueWorker } from './worker';

dotenv.config({ path: path.resolve(__dirname, '../../../.env') });
dotenv.config({ path: path.resolve(__dirname, '../.env') });

function optionalSasl(
  env: ReturnType<typeof parseEnv<typeof eventProcessorEnvSchema>>,
): CreateEventBusOptions['kafka']['sasl'] {
  if (
    !env.KAFKA_SASL_MECHANISM ||
    !env.KAFKA_SASL_USERNAME ||
    !env.KAFKA_SASL_PASSWORD
  ) {
    return undefined;
  }
  // The individual mechanism/credential pair is validated by the env schema;
  // kafkajs types each mechanism as a separate discriminated-union member.
  return {
    mechanism: env.KAFKA_SASL_MECHANISM,
    username: env.KAFKA_SASL_USERNAME,
    password: env.KAFKA_SASL_PASSWORD,
  } as CreateEventBusOptions['kafka']['sasl'];
}

async function main(): Promise<void> {
  const env = parseEnv(eventProcessorEnvSchema);
  const logger = createLogger({
    service: 'event-processor',
    environment: env.APP_ENV,
    version: env.SERVICE_VERSION,
    level: env.LOG_LEVEL,
  });

  const prisma = createPrismaClient({ databaseUrl: env.DATABASE_URL });
  const redis = createRedisClient({
    url: env.REDIS_URL,
    // Phase 15 S-04: log reconnect failures instead of letting an unhandled
    // ioredis `error` event terminate the process.
    onError: (error) => {
      logger.warn({ err: error.message }, 'Redis connection error; retrying');
    },
  });
  // Phase 15 S-09: blocking reads (XREADGROUP) and the legacy BLPOP worker
  // each need their own connection. Sharing one connection with the acks,
  // retry/claim loops serialised everything and collapsed throughput.
  const streamRedis = createRedisClient({
    url: env.REDIS_URL,
    onError: (error) => {
      logger.warn(
        { err: error.message },
        'Event stream Redis connection error; retrying',
      );
    },
  });
  const legacyRedis = createRedisClient({
    url: env.REDIS_URL,
    onError: (error) => {
      logger.warn(
        { err: error.message },
        'Legacy queue Redis connection error; retrying',
      );
    },
  });
  const startedAt = Date.now();

  const bus = createEventBus({
    driver: env.EVENT_BUS_DRIVER,
    logger: {
      info: (fields, message) => logger.info(fields, message),
      warn: (fields, message) => logger.warn(fields, message),
      error: (fields, message) => logger.error(fields, message),
    },
    redis: {
      client: redis,
      blockingClient: streamRedis,
      streamKey: env.EVENT_STREAM_KEY,
      group: env.EVENT_CONSUMER_GROUP,
      consumer: env.EVENT_CONSUMER_NAME,
      deadLetterKey: env.EVENT_DEAD_LETTER_KEY,
      retryKey: env.EVENT_RETRY_KEY,
      maxAttempts: env.EVENT_MAX_ATTEMPTS,
      retryBackoffMs: env.EVENT_RETRY_BACKOFF_MS,
      blockMs: env.EVENT_QUEUE_BLOCK_SECONDS * 1_000,
      batchSize: env.EVENT_BATCH_SIZE,
      concurrency: env.EVENT_CONSUMER_CONCURRENCY,
      claimIdleMs: env.EVENT_CLAIM_IDLE_MS,
    },
    kafka: {
      brokers: env.KAFKA_BROKERS,
      topic: env.KAFKA_TOPIC,
      deadLetterTopic: env.KAFKA_DLQ_TOPIC,
      clientId: env.KAFKA_CLIENT_ID,
      groupId: env.EVENT_CONSUMER_GROUP,
      ssl: env.KAFKA_SSL,
      sasl: optionalSasl(env),
      maxAttempts: env.EVENT_MAX_ATTEMPTS,
      retryBackoffMs: env.EVENT_RETRY_BACKOFF_MS,
    },
    kinesis: {
      streamName: env.KINESIS_STREAM_NAME,
      deadLetterStream: env.KINESIS_DLQ_STREAM_NAME,
      region: env.AWS_REGION,
      endpoint: env.AWS_ENDPOINT_URL,
      maxAttempts: env.EVENT_MAX_ATTEMPTS,
      retryBackoffMs: env.EVENT_RETRY_BACKOFF_MS,
    },
  });

  const clickhouse =
    env.EVENT_STORE_MODE === 'clickhouse+postgres'
      ? new ClickHouseEventStore({
          url: env.CLICKHOUSE_URL,
          database: env.CLICKHOUSE_DATABASE,
          table: env.CLICKHOUSE_TABLE,
          user: env.CLICKHOUSE_USER,
          password: env.CLICKHOUSE_PASSWORD,
          retentionDays: env.CLICKHOUSE_RETENTION_DAYS,
        })
      : undefined;

  const processor = new EventProcessor({
    prisma,
    bus,
    deduplicator: new RedisDeduplicator(redis, env.EVENT_DEDUP_TTL_SECONDS),
    logger,
    storeMode: env.EVENT_STORE_MODE,
    clickhouse,
    clickhouseRequired: env.CLICKHOUSE_REQUIRED,
    correlation: {
      windowMs: env.INCIDENT_CORRELATION_WINDOW_SECONDS * 1_000,
      threshold: env.INCIDENT_CORRELATION_THRESHOLD,
      criticalAlwaysCreatesIncident: env.INCIDENT_CRITICAL_ALWAYS,
    },
    notificationsEnabled: env.INCIDENT_NOTIFICATIONS_ENABLED,
  });

  const server = createHealthServer({
    host: env.EVENT_PROCESSOR_HOST,
    port: env.EVENT_PROCESSOR_PORT,
    env,
    logger,
    startedAt,
    probes: {
      database: () => checkDatabase(prisma),
      redis: () => checkRedis(redis),
      eventBus: async () => {
        const health = await bus.health();
        return {
          status: health.ok ? 'ok' : 'down',
          message: `${health.driver}: ${health.detail}`,
        };
      },
      clickhouse: clickhouse
        ? async () => {
            const health = await clickhouse.health();
            return {
              status: health.ok ? 'ok' : 'down',
              message: health.detail,
            };
          }
        : undefined,
    },
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(env.EVENT_PROCESSOR_PORT, env.EVENT_PROCESSOR_HOST, () => {
      server.off('error', reject);
      resolve();
    });
  });

  // The legacy Redis-list consumer stays enabled so events queued by older
  // gateway builds are not lost while the v2 stream rollout completes.
  // A holder object (rather than a `let`) keeps the shutdown closure safe when
  // a signal arrives while the worker is still starting up.
  const legacyWorker: { stop?: () => Promise<void> } = {};
  // Phase 15 S-12: the lag sampler only makes sense for the Redis Streams
  // driver. Kafka/Kinesis lag stays with their native CloudWatch metrics.
  let lagMonitor: StreamLagMonitor | undefined;

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info({ signal }, 'Shutting down event processor');

    await lagMonitor?.stop();
    await legacyWorker.stop?.();
    await processor.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await closeRedis(legacyRedis);
    await closeRedis(streamRedis);
    await closeRedis(redis);
    await prisma.$disconnect();

    logger.info('Event processor stopped');
  };

  // Register signal handlers before the long-running consumers start: while
  // Redis is unavailable `processor.start()` retries, and the task must still
  // shut down cleanly on SIGTERM during that window.
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, () => {
      void shutdown(signal)
        .then(() => {
          process.exitCode = 0;
        })
        .catch((error: unknown) => {
          logger.error({ err: error }, 'Graceful shutdown failed');
          process.exitCode = 1;
        });
    });
  }

  const stopLegacyWorker = await startQueueWorker({
    redis: legacyRedis,
    prisma,
    logger,
    queueKey: env.EVENT_QUEUE_KEY,
    deadLetterKey: env.EVENT_DEAD_LETTER_KEY,
    blockSeconds: env.EVENT_QUEUE_BLOCK_SECONDS,
  });

  if (shuttingDown) {
    // A signal arrived while the worker was starting, so the shutdown path saw
    // no stop function and could not stop it. Stop it here instead of leaking a
    // consumer that keeps the process alive.
    await stopLegacyWorker();
    return;
  }
  legacyWorker.stop = stopLegacyWorker;

  await processor.start();

  if (!shuttingDown && env.EVENT_BUS_DRIVER === 'redis-streams') {
    lagMonitor = new StreamLagMonitor({
      redis,
      streamKey: env.EVENT_STREAM_KEY,
      group: env.EVENT_CONSUMER_GROUP,
      logger,
    });
    lagMonitor.start();
  }

  if (shuttingDown) {
    return;
  }

  logger.info(
    {
      host: env.EVENT_PROCESSOR_HOST,
      port: env.EVENT_PROCESSOR_PORT,
      driver: env.EVENT_BUS_DRIVER,
      stream: env.EVENT_STREAM_KEY,
      store: env.EVENT_STORE_MODE,
    },
    'Event processor listening',
  );
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Unknown startup failure';
  process.stderr.write(
    `${JSON.stringify({ level: 'fatal', service: 'event-processor', message })}\n`,
  );
  process.exitCode = 1;
});
