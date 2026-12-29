import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Logger } from 'pino';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import { SslIntelligenceService } from './ssl-intelligence.service';

/**
 * Runs scheduled TLS checks for every organization that has registered
 * websites. Targets are derived from registered website domains and verified
 * custom domains only; the sweep never probes arbitrary input. Per-target
 * cadence lives in ssl_monitoring_settings (default six hours) and this timer
 * is merely the polling floor.
 */
@Injectable()
export class SslMonitorScheduler implements OnModuleInit, OnModuleDestroy {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly intervalMs: number;
  private readonly enabled: boolean;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly ssl: SslIntelligenceService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    const seconds = config.get<number>('SSL_MONITOR_SWEEP_SECONDS') ?? 900;
    this.intervalMs = Math.max(seconds, 60) * 1_000;
    this.enabled = config.get<boolean>('SSL_MONITOR_ENABLED') ?? true;
  }

  onModuleInit(): void {
    if (!this.enabled) {
      this.logger.info('SSL certificate monitor scheduler disabled');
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
        where: { websites: { some: {} } },
        select: { id: true },
      });
      for (const organization of organizations) {
        try {
          const result = await this.ssl.sweepOrganization(organization.id);
          if (result.checked > 0 || result.failed > 0) {
            this.logger.info(
              {
                organizationId: organization.id,
                evaluated: result.evaluated,
                checked: result.checked,
                failed: result.failed,
              },
              'SSL certificate sweep completed',
            );
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : 'unknown sweep failure';
          this.logger.warn(
            { organizationId: organization.id, reason: message },
            'SSL certificate sweep failed for organization',
          );
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown sweep failure';
      this.logger.warn({ reason: message }, 'SSL certificate sweep cycle failed');
    } finally {
      this.running = false;
    }
  }
}
