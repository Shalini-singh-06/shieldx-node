import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { withOrganizationContext } from '@shieldx/database';
import type { SecurityEventBatch, SecurityEventV2 } from '@shieldx/security-contracts';
import {
  createEventBus,
  type CreateEventBusOptions,
  type EventBus,
} from '@shieldx/event-pipeline';
import type { Logger } from 'pino';
import { AppException, errors } from '../../common/errors/app-exception';
import { isDependencyUnavailable } from '../../common/errors/dependency-errors';
import { DatabaseService } from '../../database/database.service';
import { RedisService } from '../../database/redis.service';
import { GatewayTelemetryService } from '../../gateway-health/gateway-telemetry.service';
import { APP_LOGGER } from '../../logging/logger.provider';

const MINUTE_MS = 60_000;

export interface IngestResult {
  batchId: string;
  accepted: number;
  duplicates: number;
}

function optionalSasl(config: ConfigService): CreateEventBusOptions['kafka']['sasl'] {
  const mechanism = config.get<string>('KAFKA_SASL_MECHANISM');
  const username = config.get<string>('KAFKA_SASL_USERNAME');
  const password = config.get<string>('KAFKA_SASL_PASSWORD');
  if (!mechanism || !username || !password) {
    return undefined;
  }
  return {
    mechanism,
    username,
    password,
  } as CreateEventBusOptions['kafka']['sasl'];
}

/**
 * The shared env schema turns comma lists into arrays before ConfigService sees
 * them, but a raw env object may still hold a comma-separated string. Accept
 * both so the collector works under either configuration source.
 */
function normalizeList(value: string | string[] | undefined): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => item.trim()).filter(Boolean);
  }
  return (value ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseIntOr(config: ConfigService, key: string, fallback: number): number {
  const value = config.get<number | string>(key);
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  const parsed = typeof value === 'number' ? value : Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

/**
 * Authenticated, batched event collector.
 *
 * The collector is the only write path from the gateway into the pipeline. It
 * enforces batch size limits, tenant existence, gateway consistency, fixed
 * window rate limits and batch-level idempotency before publishing each event
 * individually to the configured bus. It never persists request payloads: the
 * v2 contract scrubs sensitive metadata before this service sees it.
 */
@Injectable()
export class EventCollectorService {
  private readonly bus: EventBus;
  private readonly maxBatch: number;
  private readonly globalLimit: number;
  private readonly tenantLimit: number;
  private readonly dedupTtlSeconds: number;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly redis: RedisService,
    private readonly telemetry: GatewayTelemetryService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    this.maxBatch = parseIntOr(config, 'EVENT_INGEST_MAX_BATCH', 500);
    this.globalLimit = parseIntOr(config, 'EVENT_INGEST_RATE_LIMIT_PER_MINUTE', 6_000);
    this.tenantLimit = parseIntOr(
      config,
      'EVENT_INGEST_TENANT_RATE_LIMIT_PER_MINUTE',
      3_000,
    );
    this.dedupTtlSeconds = parseIntOr(config, 'EVENT_DEDUP_TTL_SECONDS', 900);
    this.bus = createEventBus({
      driver: config.get<CreateEventBusOptions['driver']>('EVENT_BUS_DRIVER') ?? 'redis-streams',
      logger: {
        info: (fields, message) => this.logger.info(fields, message),
        warn: (fields, message) => this.logger.warn(fields, message),
        error: (fields, message) => this.logger.error(fields, message),
      },
      redis: {
        client: this.redis.client,
        streamKey: config.get<string>('EVENT_STREAM_KEY') ?? 'shieldx:security-events:stream',
        group: config.get<string>('EVENT_CONSUMER_GROUP') ?? 'shieldx-event-processor',
        consumer: 'control-api-collector',
        deadLetterKey:
          config.get<string>('EVENT_DEAD_LETTER_KEY') ??
          'shieldx:security-events:dead-letter',
        retryKey: config.get<string>('EVENT_RETRY_KEY') ?? 'shieldx:security-events:retry',
        maxAttempts: parseIntOr(config, 'EVENT_MAX_ATTEMPTS', 5),
        retryBackoffMs: parseIntOr(config, 'EVENT_RETRY_BACKOFF_MS', 250),
        blockMs: 2_000,
        batchSize: parseIntOr(config, 'EVENT_BATCH_SIZE', 100),
        claimIdleMs: parseIntOr(config, 'EVENT_CLAIM_IDLE_MS', 60_000),
      },
      kafka: {
        brokers: normalizeList(config.get<string | string[]>('KAFKA_BROKERS')),
        topic: config.get<string>('KAFKA_TOPIC') ?? 'shieldx.security-events',
        deadLetterTopic:
          config.get<string>('KAFKA_DLQ_TOPIC') ?? 'shieldx.security-events.dlq',
        clientId: config.get<string>('KAFKA_CLIENT_ID') ?? 'shieldx-event-processor',
        groupId: config.get<string>('EVENT_CONSUMER_GROUP') ?? 'shieldx-event-processor',
        ssl: config.get<boolean>('KAFKA_SSL') ?? false,
        sasl: optionalSasl(config),
        maxAttempts: parseIntOr(config, 'EVENT_MAX_ATTEMPTS', 5),
        retryBackoffMs: parseIntOr(config, 'EVENT_RETRY_BACKOFF_MS', 250),
      },
      kinesis: {
        streamName: config.get<string>('KINESIS_STREAM_NAME') ?? 'shieldx-security-events',
        deadLetterStream:
          config.get<string>('KINESIS_DLQ_STREAM_NAME') ?? 'shieldx-security-events-dlq',
        region: config.get<string>('AWS_REGION') ?? 'us-east-1',
        endpoint: config.get<string>('AWS_ENDPOINT_URL') || undefined,
        maxAttempts: parseIntOr(config, 'EVENT_MAX_ATTEMPTS', 5),
        retryBackoffMs: parseIntOr(config, 'EVENT_RETRY_BACKOFF_MS', 250),
      },
    });
  }

  async ingest(batch: SecurityEventBatch): Promise<IngestResult> {
    try {
      return await this.ingestBatch(batch);
    } catch (error) {
      // Phase 3: record rejected attempts for the gateway health view. This is
      // best effort and never replaces the real error returned to the caller.
      await this.telemetry.recordIngestFailure(batch, this.describeFailure(error));
      // Phase 15 S-05: a Redis/Postgres outage is a transient dependency
      // failure, not a server bug. Tell the gateway to retry with 503 +
      // Retry-After instead of a 500 that looks like a permanent rejection.
      if (isDependencyUnavailable(error)) {
        this.logger.warn(
          { err: error, batchId: batch.batchId, gatewayId: batch.gatewayId },
          'Event ingestion dependency unavailable, requesting client retry',
        );
        throw errors.dependencyUnavailable(5);
      }
      throw error;
    }
  }

  private describeFailure(error: unknown): string {
    if (error instanceof AppException) {
      return `${error.code}: ${error.message}`;
    }
    if (error instanceof Error) {
      return error.message;
    }
    return 'Unknown ingestion failure';
  }

  private async ingestBatch(batch: SecurityEventBatch): Promise<IngestResult> {
    if (batch.events.length > this.maxBatch) {
      throw errors.validation([
        {
          path: 'events',
          message: `A batch may contain at most ${this.maxBatch} events`,
        },
      ]);
    }

    const organizations = new Set(batch.events.map((event) => event.organizationId));
    for (const event of batch.events) {
      if (event.gatewayId !== batch.gatewayId) {
        throw errors.validation([
          {
            path: 'events',
            message: 'Every event gatewayId must match the batch gatewayId',
          },
        ]);
      }
    }

    await this.enforceRateLimits(batch.events);

    const dedupKey = `shieldx:events:batch:${batch.gatewayId}:${batch.batchId}`;
    const claimed = await this.redis.client.set(
      dedupKey,
      '1',
      'EX',
      this.dedupTtlSeconds,
      'NX',
    );
    if (claimed !== 'OK') {
      return { batchId: batch.batchId, accepted: 0, duplicates: batch.events.length };
    }

    try {
      await this.assertTenants(organizations, batch);
      await this.bus.publish(batch.events);
    } catch (error) {
      await this.redis.client.del(dedupKey);
      throw error;
    }

    this.logger.info(
      {
        batchId: batch.batchId,
        gatewayId: batch.gatewayId,
        accepted: batch.events.length,
        organizations: organizations.size,
      },
      'Security event batch accepted',
    );
    await this.telemetry.recordIngestSuccess(batch);
    return { batchId: batch.batchId, accepted: batch.events.length, duplicates: 0 };
  }

  /**
   * Phase 15 S-11: the documented limits are per **event**, not per request.
   * Charging one unit per batch let a tenant inject 500x the advertised
   * ceiling. Each counter is now charged by the number of events in the batch
   * (the organisation counters by that organisation's share), and a rejected
   * batch still consumes its window budget so callers cannot retry for free.
   */
  private async enforceRateLimits(events: SecurityEventV2[]): Promise<void> {
    if (events.length === 0) {
      return;
    }
    const minute = Math.floor(Date.now() / MINUTE_MS);
    const organizationWeights = new Map<string, number>();
    for (const event of events) {
      organizationWeights.set(
        event.organizationId,
        (organizationWeights.get(event.organizationId) ?? 0) + 1,
      );
    }

    const pipeline = this.redis.client.pipeline();
    const globalKey = `shieldx:events:ingest:global:${minute}`;
    pipeline.incrby(globalKey, events.length);
    pipeline.expire(globalKey, 120);
    const tenantKeys: string[] = [];
    for (const [organizationId, weight] of organizationWeights) {
      const key = `shieldx:events:ingest:tenant:${organizationId}:${minute}`;
      tenantKeys.push(key);
      pipeline.incrby(key, weight);
      pipeline.expire(key, 120);
    }
    const results = await pipeline.exec();

    const globalCount = Number(results?.[0]?.[1] ?? 0);
    if (globalCount > this.globalLimit) {
      throw errors.rateLimited(60 - Math.floor((Date.now() % MINUTE_MS) / 1_000));
    }
    tenantKeys.forEach((_key, index) => {
      // Each tenant adds an INCRBY followed by EXPIRE, so its INCRBY is at 2n.
      const count = Number(results?.[(index + 1) * 2]?.[1] ?? 0);
      if (count > this.tenantLimit) {
        throw errors.rateLimited(60 - Math.floor((Date.now() % MINUTE_MS) / 1_000));
      }
    });
  }

  private async assertTenants(
    organizations: Set<string>,
    batch: SecurityEventBatch,
  ): Promise<void> {
    for (const organizationId of organizations) {
      const organization = await this.database.client.organization.findUnique({
        where: { id: organizationId },
        select: { id: true },
      });
      if (!organization) {
        throw errors.validation([
          {
            path: 'events',
            message: `Unknown organizationId ${organizationId}`,
          },
        ]);
      }
    }

    const websitePairs = new Map<string, Set<string>>();
    for (const event of batch.events) {
      if (!event.websiteId) {
        continue;
      }
      const websites = websitePairs.get(event.organizationId) ?? new Set<string>();
      websites.add(event.websiteId);
      websitePairs.set(event.organizationId, websites);
    }

    for (const [organizationId, websiteIds] of websitePairs) {
      const rows = await withOrganizationContext(
        this.database.client,
        organizationId,
        null,
        (tx) =>
          tx.website.findMany({
            where: { organizationId, id: { in: [...websiteIds] } },
            select: { id: true },
          }),
      );
      if (rows.length !== websiteIds.size) {
        throw errors.validation([
          {
            path: 'events',
            message: 'One or more websiteId values do not belong to the organization',
          },
        ]);
      }
    }
  }
}
