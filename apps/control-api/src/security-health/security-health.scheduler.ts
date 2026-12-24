import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Logger } from 'pino';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import { SecurityHealthService } from './security-health.service';

/**
 * Recalculates and snapshots the security health score for every organization
 * on an interval. Scheduled refreshes keep freshness-based deductions current
 * (expired evidence, expiring certificates, aging incidents) even when nobody
 * opens the dashboard.
 *
 * Failures are logged and never block the API. The default interval is six
 * hours; set SECURITY_HEALTH_REFRESH_SECONDS to tune it and
 * SECURITY_HEALTH_REFRESH_ENABLED=false to disable it.
 */
@Injectable()
export class SecurityHealthScheduler implements OnModuleInit, OnModuleDestroy {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly intervalMs: number;
  private readonly enabled: boolean;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly securityHealth: SecurityHealthService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    const seconds = config.get<number>('SECURITY_HEALTH_REFRESH_SECONDS') ?? 21_600;
    this.intervalMs = Math.max(seconds, 60) * 1_000;
    this.enabled = config.get<boolean>('SECURITY_HEALTH_REFRESH_ENABLED') ?? true;
  }

  onModuleInit(): void {
    if (!this.enabled) {
      this.logger.info('Security health scheduler disabled');
      return;
    }
    this.timer = setInterval(() => void this.refreshAll(), this.intervalMs);
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async refreshAll(): Promise<void> {
    if (this.running) {
      return;
    }
    this.running = true;
    try {
      const organizations = await this.database.client.organization.findMany({
        select: { id: true },
      });
      for (const organization of organizations) {
        try {
          await this.securityHealth.refreshOrganization(organization.id);
        } catch (error) {
          const message = error instanceof Error ? error.message : 'unknown refresh failure';
          this.logger.warn(
            { organizationId: organization.id, reason: message },
            'Security health refresh failed for organization',
          );
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown refresh failure';
      this.logger.warn({ reason: message }, 'Security health refresh cycle failed');
    } finally {
      this.running = false;
    }
  }
}
