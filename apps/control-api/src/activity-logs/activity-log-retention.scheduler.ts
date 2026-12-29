import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Logger } from 'pino';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import { ACTIVITY_RETENTION_MIN_DAYS } from './activity-log.retention';
import { ActivityLogsService } from './activity-logs.service';

/**
 * Deletes expired activity rows on a schedule. This is intentionally separate
 * from `EVENT_DEDUP_TTL_SECONDS`, which only controls batch deduplication in the
 * event processor and never removes stored rows.
 *
 * The sweep runs per organization in bounded batches, skips rows linked to an
 * incident and records an audit entry for every non-empty deletion. Set
 * ACTIVITY_LOG_RETENTION_ENABLED=false to disable it and
 * ACTIVITY_LOG_RETENTION_SWEEP_SECONDS to tune the interval.
 */
@Injectable()
export class ActivityLogRetentionScheduler implements OnModuleInit, OnModuleDestroy {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly intervalMs: number;
  private readonly enabled: boolean;
  private readonly minimumDays: number;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly activityLogs: ActivityLogsService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    const seconds = config.get<number>('ACTIVITY_LOG_RETENTION_SWEEP_SECONDS') ?? 21_600;
    this.intervalMs = Math.max(seconds, 300) * 1_000;
    this.enabled = config.get<boolean>('ACTIVITY_LOG_RETENTION_ENABLED') ?? true;
    this.minimumDays = Math.max(
      config.get<number>('ACTIVITY_LOG_RETENTION_MIN_DAYS') ?? ACTIVITY_RETENTION_MIN_DAYS,
      ACTIVITY_RETENTION_MIN_DAYS,
    );
  }

  onModuleInit(): void {
    if (!this.enabled) {
      this.logger.info('Activity log retention sweep disabled');
      return;
    }
    this.timer = setInterval(() => void this.sweepAll(), this.intervalMs);
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async sweepAll(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      const organizations = await this.database.client.organization.findMany({
        where: { activityLogs: { some: {} } },
        select: { id: true },
      });
      for (const organization of organizations) {
        try {
          const result = await this.activityLogs.purgeExpired(
            organization.id,
            this.minimumDays,
          );
          if (result.deleted > 0) {
            this.logger.info(
              {
                organizationId: organization.id,
                deleted: result.deleted,
                retentionDays: result.retentionDays,
                cutoff: result.cutoff,
              },
              'Activity log retention sweep deleted expired rows',
            );
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : 'unknown sweep failure';
          this.logger.warn(
            { organizationId: organization.id, reason: message },
            'Activity log retention sweep failed for organization',
          );
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown sweep failure';
      this.logger.warn({ reason: message }, 'Activity log retention sweep cycle failed');
    } finally {
      this.running = false;
    }
  }
}
