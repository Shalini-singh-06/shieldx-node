import {
  withOrganizationContext,
  type EventAction,
  type EventSeverity,
  type Prisma,
  type PrismaClient,
} from '@shieldx/database';
import { securityEventIngestSchema } from '@shieldx/security-contracts';
import type { Logger } from 'pino';
import type Redis from 'ioredis';

export interface WorkerOptions {
  redis: Redis;
  prisma: PrismaClient;
  logger: Logger;
  queueKey: string;
  deadLetterKey: string;
  blockSeconds: number;
}

export type ProcessOutcome = 'stored' | 'invalid' | 'failed';

export function toSecurityEventCreateInput(value: unknown): Prisma.SecurityEventUncheckedCreateInput {
  const event = securityEventIngestSchema.parse(value);
  return {
    organizationId: event.organizationId,
    occurredAt: new Date(event.occurredAt),
    sourceIp: event.sourceIp,
    method: event.method,
    path: event.path,
    statusCode: event.statusCode,
    ruleId: event.ruleId,
    action: event.action.toUpperCase() as EventAction,
    severity: event.severity.toUpperCase() as EventSeverity,
    metadata: event.metadata as Prisma.InputJsonValue,
  };
}

export async function processQueuePayload(
  rawPayload: string,
  options: Pick<WorkerOptions, 'redis' | 'prisma' | 'logger' | 'deadLetterKey'>,
): Promise<ProcessOutcome> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawPayload);
  } catch {
    options.logger.warn('Discarding malformed JSON event payload');
    await options.redis.lpush(options.deadLetterKey, rawPayload);
    return 'invalid';
  }

  try {
    const event = toSecurityEventCreateInput(parsed);
    const stored = await withOrganizationContext(
      options.prisma,
      event.organizationId,
      null,
      (tx) => tx.securityEvent.create({ data: event }),
    );
    options.logger.info(
      { eventId: stored.id, organizationId: stored.organizationId, action: stored.action },
      'Security event stored',
    );
    return 'stored';
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown event processing failure';
    options.logger.error({ err: error }, 'Security event processing failed');
    await options.redis.lpush(options.deadLetterKey, rawPayload);
    if (message.length > 0) {
      options.logger.debug({ reason: message }, 'Event moved to dead-letter queue');
    }
    return 'failed';
  }
}

export async function startQueueWorker(options: WorkerOptions): Promise<() => Promise<void>> {
  let running = true;

  const loop = async (): Promise<void> => {
    while (running) {
      try {
        // Phase 15 S-04: let ioredis own the connection lifecycle. Calling
        // connect() explicitly would reject here while Redis is down, before
        // the retry loop below could take over.
        const item = await options.redis.blpop(
          options.queueKey,
          options.blockSeconds,
        );
        if (!item) {
          continue;
        }

        const payload = item[1];
        await processQueuePayload(payload, options);
      } catch (error) {
        options.logger.error({ err: error }, 'Event queue worker loop failed');
        await new Promise((resolve) => setTimeout(resolve, 1_000));
      }
    }
  };

  void loop().catch((error: unknown) => {
    options.logger.fatal({ err: error }, 'Event queue worker stopped unexpectedly');
    process.exitCode = 1;
  });

  return async () => {
    running = false;
  };
}
