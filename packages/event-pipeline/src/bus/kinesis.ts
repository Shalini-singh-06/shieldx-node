import {
  DescribeStreamSummaryCommand,
  GetRecordsCommand,
  GetShardIteratorCommand,
  KinesisClient,
  ListShardsCommand,
  PutRecordsCommand,
  type _Record,
} from '@aws-sdk/client-kinesis';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import { withRetry } from '../retry';
import type { BusLogger, EventBus, EventHandler } from './types';
import { silentLogger } from './types';

export interface KinesisBusOptions {
  streamName: string;
  deadLetterStream: string;
  region: string;
  endpoint?: string;
  maxAttempts?: number;
  retryBackoffMs?: number;
  logger?: BusLogger;
  /** Inject a configured client in tests. */
  client?: KinesisClient;
}

const PUT_RECORDS_LIMIT = 500;

/**
 * Amazon Kinesis driver.
 *
 * Producers use PutRecords and retry only the individual records Kinesis marks
 * as failed. The consumer polls every shard from LATEST, retries handler
 * failures and writes poison messages to a dead-letter stream.
 *
 * Shard coordination is deployment-owned: run one consumer per shard range or
 * use the Kinesis Client Library. The local development pipeline uses the
 * Redis Streams driver instead.
 */
export class KinesisEventBus implements EventBus {
  private readonly client: KinesisClient;
  private readonly logger: BusLogger;
  private readonly maxAttempts: number;
  private readonly retryBackoffMs: number;
  private running = false;
  private loops: Promise<void>[] = [];

  constructor(private readonly options: KinesisBusOptions) {
    this.client =
      options.client ??
      new KinesisClient({
        region: options.region,
        endpoint: options.endpoint,
      });
    this.logger = options.logger ?? silentLogger;
    this.maxAttempts = options.maxAttempts ?? 5;
    this.retryBackoffMs = options.retryBackoffMs ?? 250;
  }

  async publish(events: SecurityEventV2[]): Promise<void> {
    for (let offset = 0; offset < events.length; offset += PUT_RECORDS_LIMIT) {
      let pending = events.slice(offset, offset + PUT_RECORDS_LIMIT).map((event) => ({
        event,
        data: Buffer.from(JSON.stringify(event)),
        partitionKey: event.organizationId,
      }));
      for (let attempt = 0; pending.length > 0 && attempt < this.maxAttempts; attempt += 1) {
        const response = await this.client.send(
          new PutRecordsCommand({
            StreamName: this.options.streamName,
            Records: pending.map((item) => ({
              Data: item.data,
              PartitionKey: item.partitionKey,
            })),
          }),
        );
        const failed: typeof pending = [];
        response.Records?.forEach((record, index) => {
          if (record.ErrorCode && pending[index]) {
            failed.push(pending[index]);
          }
        });
        pending = failed;
        if (pending.length > 0) {
          await withRetry(
            () => new Promise((resolve) => setTimeout(resolve, this.retryBackoffMs * 2 ** attempt)),
            { attempts: 1, baseDelayMs: this.retryBackoffMs },
          );
        }
      }
      if (pending.length > 0) {
        throw new Error(`${pending.length} Kinesis record(s) failed after ${this.maxAttempts} attempts`);
      }
    }
  }

  async start(handler: EventHandler): Promise<void> {
    if (this.running) return;
    this.running = true;
    const shards = await this.listShardIds();
    this.loops = shards.map((shardId) => this.consumeShard(shardId, handler));
    this.logger.info(
      { stream: this.options.streamName, shards: shards.length },
      'Kinesis consumer started',
    );
  }

  private async listShardIds(): Promise<string[]> {
    const response = await this.client.send(
      new ListShardsCommand({ StreamName: this.options.streamName }),
    );
    return (response.Shards ?? [])
      .map((shard) => shard.ShardId)
      .filter((shardId): shardId is string => Boolean(shardId));
  }

  private async consumeShard(shardId: string, handler: EventHandler): Promise<void> {
    let iterator: string | undefined;
    while (this.running) {
      try {
        if (!iterator) {
          const response = await this.client.send(
            new GetShardIteratorCommand({
              StreamName: this.options.streamName,
              ShardId: shardId,
              ShardIteratorType: 'LATEST',
            }),
          );
          iterator = response.ShardIterator;
        }
        if (!iterator) {
          await delay(1_000);
          continue;
        }
        const response = await this.client.send(
          new GetRecordsCommand({ ShardIterator: iterator, Limit: 100 }),
        );
        iterator = response.NextShardIterator;
        for (const record of response.Records ?? []) {
          await this.processRecord(record, handler);
        }
        if (!response.Records || response.Records.length === 0) {
          await delay(500);
        }
      } catch (error) {
        this.logger.error(
          { shardId, err: error instanceof Error ? error.message : String(error) },
          'Kinesis shard poll failed',
        );
        iterator = undefined;
        await delay(1_000);
      }
    }
  }

  private async processRecord(record: _Record, handler: EventHandler): Promise<void> {
    if (!record.Data) return;
    let event: SecurityEventV2;
    try {
      event = JSON.parse(Buffer.from(record.Data).toString()) as SecurityEventV2;
    } catch {
      await this.deadLetter('Malformed Kinesis record', Buffer.from(record.Data).toString(), 0);
      return;
    }
    try {
      await withRetry(
        () =>
          handler(event, {
            messageId: `${record.SequenceNumber ?? 'unknown'}`,
            attempt: 0,
          }),
        {
          attempts: this.maxAttempts,
          baseDelayMs: this.retryBackoffMs,
          onRetry: (error, attempt, delay) => {
            this.logger.warn(
              {
                eventId: event.eventId,
                attempt,
                delayMs: delay,
                reason: error instanceof Error ? error.message : String(error),
              },
              'Kinesis event retry scheduled',
            );
          },
        },
      );
    } catch (error) {
      await this.deadLetter(
        error instanceof Error ? error.message : 'Kinesis handler failed',
        event,
        this.maxAttempts,
      );
    }
  }

  async stop(): Promise<void> {
    this.running = false;
    await Promise.allSettled(this.loops);
    this.loops = [];
  }

  async deadLetter(reason: string, payload: unknown, attempts: number): Promise<void> {
    try {
      await this.client.send(
        new PutRecordsCommand({
          StreamName: this.options.deadLetterStream,
          Records: [
            {
              Data: Buffer.from(
                JSON.stringify({
                  reason,
                  attempts,
                  failedAt: new Date().toISOString(),
                  payload,
                }),
              ),
              PartitionKey: 'dead-letter',
            },
          ],
        }),
      );
    } catch (error) {
      this.logger.error(
        { reason, attempts, err: error instanceof Error ? error.message : String(error) },
        'Failed to write the Kinesis dead-letter stream',
      );
      throw error;
    }
  }

  async health(): Promise<{ driver: string; ok: boolean; detail: string }> {
    try {
      const response = await this.client.send(
        new DescribeStreamSummaryCommand({ StreamName: this.options.streamName }),
      );
      return {
        driver: 'kinesis',
        ok: Boolean(response.StreamDescriptionSummary?.StreamStatus),
        detail: `${this.options.streamName} (${response.StreamDescriptionSummary?.StreamStatus ?? 'unknown'})`,
      };
    } catch (error) {
      return {
        driver: 'kinesis',
        ok: false,
        detail: error instanceof Error ? error.message : 'Kinesis describe failed',
      };
    }
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
