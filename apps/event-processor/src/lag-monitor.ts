import { SECURITY_SIGNALS } from '@shieldx/observability';
import type { Logger } from 'pino';

/**
 * Phase 15 S-12: periodic consumer-lag probe for the Redis Streams driver.
 *
 * The processor health endpoint only proves that Redis answers `PING`; it says
 * nothing about whether the consumer is keeping up. This monitor samples
 * `XINFO GROUPS`, logs a stable `consumer_lag` signal with numeric `lag` and
 * `pending` fields, and lets the CloudWatch metric filter + alarm page when the
 * backlog crosses its threshold.
 */

export interface LagMonitorRedis {
  xinfo(subcommand: 'GROUPS', key: string): Promise<unknown>;
}

export interface StreamLagSample {
  lag: number | null;
  pending: number;
  lastDeliveredId: string | null;
}

export interface StreamLagMonitorOptions {
  redis: LagMonitorRedis;
  streamKey: string;
  group: string;
  logger: Logger;
  intervalMs?: number;
}

const DEFAULT_INTERVAL_MS = 30_000;

function toNumber(value: unknown): number | null {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function toNullableString(value: unknown): string | null {
  return typeof value === 'string' && value !== '' ? value : null;
}

/**
 * ioredis returns each group as a flat `[key, value, ...]` array. Return the
 * sample for the configured group, or null when the group does not exist yet.
 */
export function parseStreamGroupInfo(raw: unknown, group: string): StreamLagSample | null {
  if (!Array.isArray(raw)) {
    return null;
  }
  for (const entry of raw) {
    if (!Array.isArray(entry)) {
      continue;
    }
    const fields = new Map<string, unknown>();
    for (let index = 0; index + 1 < entry.length; index += 2) {
      fields.set(String(entry[index]), entry[index + 1]);
    }
    if (fields.get('name') !== group) {
      continue;
    }
    return {
      lag: toNumber(fields.get('lag')),
      pending: toNumber(fields.get('pending')) ?? 0,
      lastDeliveredId: toNullableString(fields.get('last-delivered-id')),
    };
  }
  return null;
}

export class StreamLagMonitor {
  private readonly intervalMs: number;
  private timer?: NodeJS.Timeout;
  private running = false;
  private current?: Promise<void>;

  constructor(private readonly options: StreamLagMonitorOptions) {
    this.intervalMs = options.intervalMs ?? DEFAULT_INTERVAL_MS;
  }

  start(): void {
    if (this.running) {
      return;
    }
    this.running = true;
    void this.tick();
    this.timer = setInterval(() => {
      void this.tick();
    }, this.intervalMs);
    // A lag probe must never keep the process alive during shutdown.
    this.timer.unref();
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    await this.current;
  }

  async sampleOnce(): Promise<StreamLagSample | null> {
    try {
      const raw = await this.options.redis.xinfo('GROUPS', this.options.streamKey);
      const sample = parseStreamGroupInfo(raw, this.options.group);
      if (!sample) {
        this.options.logger.warn(
          {
            stream: this.options.streamKey,
            group: this.options.group,
          },
          'Event stream consumer group not found while sampling lag',
        );
        return null;
      }
      this.options.logger.info(
        {
          security_signal: SECURITY_SIGNALS.consumerLag,
          // -1 means Redis could not report lag; the alarm threshold ignores it.
          lag: sample.lag ?? -1,
          pending: sample.pending,
          last_delivered_id: sample.lastDeliveredId,
          stream: this.options.streamKey,
          group: this.options.group,
        },
        'Event stream consumer lag sample',
      );
      return sample;
    } catch (error) {
      this.options.logger.warn(
        {
          err: error instanceof Error ? error.message : String(error),
          stream: this.options.streamKey,
          group: this.options.group,
        },
        'Event stream consumer lag probe failed',
      );
      return null;
    }
  }

  private async tick(): Promise<void> {
    if (!this.running || this.current) {
      return;
    }
    this.current = this.sampleOnce().then(() => undefined);
    try {
      await this.current;
    } finally {
      this.current = undefined;
    }
  }
}
