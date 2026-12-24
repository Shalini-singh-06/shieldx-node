import { Kafka, type Consumer, type KafkaConfig, type Producer } from 'kafkajs';
import type { SecurityEventV2 } from '@shieldx/security-contracts';
import { withRetry } from '../retry';
import type { BusLogger, EventBus, EventHandler } from './types';
import { silentLogger } from './types';

export interface KafkaBusOptions {
  brokers: string[];
  topic: string;
  deadLetterTopic: string;
  clientId: string;
  groupId: string;
  ssl?: boolean;
  sasl?: KafkaConfig['sasl'];
  maxAttempts?: number;
  retryBackoffMs?: number;
  logger?: BusLogger;
  /** Inject a configured client in tests. */
  kafka?: Kafka;
}

/**
 * Kafka driver. Producers publish one message per event keyed by tenant.
 * Consumers process with bounded retries and forward poison messages to the
 * dead-letter topic. Consumer offset commits remain Kafka's responsibility.
 */
export class KafkaEventBus implements EventBus {
  private readonly kafka: Kafka;
  private readonly producer: Producer;
  private readonly consumerClient: Consumer;
  private readonly logger: BusLogger;
  private readonly maxAttempts: number;
  private readonly retryBackoffMs: number;
  private running = false;

  constructor(private readonly options: KafkaBusOptions) {
    this.logger = options.logger ?? silentLogger;
    this.maxAttempts = options.maxAttempts ?? 5;
    this.retryBackoffMs = options.retryBackoffMs ?? 250;
    this.kafka =
      options.kafka ??
      new Kafka({
        clientId: options.clientId,
        brokers: options.brokers,
        ssl: options.ssl,
        sasl: options.sasl,
      });
    this.producer = this.kafka.producer();
    this.consumerClient = this.kafka.consumer({ groupId: options.groupId });
  }

  async publish(events: SecurityEventV2[]): Promise<void> {
    if (events.length === 0) return;
    await this.producer.connect();
    await this.producer.send({
      topic: this.options.topic,
      messages: events.map((event) => ({
        key: event.organizationId,
        value: JSON.stringify(event),
      })),
    });
  }

  async start(handler: EventHandler): Promise<void> {
    if (this.running) return;
    this.running = true;
    await this.producer.connect();
    await this.consumerClient.connect();
    await this.consumerClient.subscribe({ topic: this.options.topic, fromBeginning: false });
    await this.consumerClient.run({
      eachMessage: async ({ message, partition }) => {
        if (!message.value) return;
        let event: SecurityEventV2;
        try {
          event = JSON.parse(message.value.toString()) as SecurityEventV2;
        } catch {
          await this.deadLetter('Malformed Kafka message', message.value.toString(), 0);
          return;
        }
        let lastError: unknown;
        try {
          await withRetry(
            () =>
              handler(event, {
                messageId: `${partition}:${message.offset}`,
                attempt: 0,
              }),
            {
              attempts: this.maxAttempts,
              baseDelayMs: this.retryBackoffMs,
              onRetry: (error, attempt, delay) => {
                lastError = error;
                this.logger.warn(
                  {
                    eventId: event.eventId,
                    attempt,
                    delayMs: delay,
                    reason: error instanceof Error ? error.message : String(error),
                  },
                  'Kafka event retry scheduled',
                );
              },
            },
          );
        } catch (error) {
          lastError = error;
          await this.deadLetter(
            lastError instanceof Error ? lastError.message : 'Kafka handler failed',
            event,
            this.maxAttempts,
          );
        }
      },
    });
    this.logger.info({ topic: this.options.topic }, 'Kafka consumer started');
  }

  async stop(): Promise<void> {
    this.running = false;
    await Promise.allSettled([this.consumerClient.disconnect(), this.producer.disconnect()]);
  }

  async deadLetter(reason: string, payload: unknown, attempts: number): Promise<void> {
    try {
      await this.producer.send({
        topic: this.options.deadLetterTopic,
        messages: [
          {
            value: JSON.stringify({
              reason,
              attempts,
              failedAt: new Date().toISOString(),
              payload,
            }),
          },
        ],
      });
      this.logger.error({ reason, attempts }, 'Event moved to the Kafka dead-letter topic');
    } catch (error) {
      this.logger.error(
        {
          reason,
          attempts,
          err: error instanceof Error ? error.message : String(error),
        },
        'Failed to write the Kafka dead-letter topic',
      );
      throw error;
    }
  }

  async health(): Promise<{ driver: string; ok: boolean; detail: string }> {
    const admin = this.kafka.admin();
    try {
      await admin.connect();
      const clusters = await admin.describeCluster();
      return {
        driver: 'kafka',
        ok: clusterBrokerCount(clusters) > 0,
        detail: `${this.options.topic} on ${this.options.brokers.join(',')}`,
      };
    } catch (error) {
      return {
        driver: 'kafka',
        ok: false,
        detail: error instanceof Error ? error.message : 'Kafka admin check failed',
      };
    } finally {
      await admin.disconnect().catch(() => undefined);
    }
  }
}

function clusterBrokerCount(cluster: { brokers?: unknown[] }): number {
  return cluster.brokers?.length ?? 0;
}
