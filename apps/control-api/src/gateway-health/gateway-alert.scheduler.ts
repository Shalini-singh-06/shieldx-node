import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Logger } from 'pino';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import { GatewayTelemetryService } from './gateway-telemetry.service';

/**
 * Periodically turns gateway telemetry into notifications so offline gateways
 * and stopped telemetry surface even when nobody has the dashboard open.
 *
 * Dedupe is by notification title inside a configurable window, so a gateway
 * that stays offline does not spam the inbox. Gateways that never reported are
 * Unknown and never alert. Set GATEWAY_ALERT_SWEEP_SECONDS to tune the interval
 * and GATEWAY_ALERT_SWEEP_ENABLED=false to disable the sweep.
 */
@Injectable()
export class GatewayAlertScheduler implements OnModuleInit, OnModuleDestroy {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly intervalMs: number;
  private readonly dedupeSeconds: number;
  private readonly enabled: boolean;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly telemetry: GatewayTelemetryService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    const seconds = config.get<number>('GATEWAY_ALERT_SWEEP_SECONDS') ?? 300;
    this.intervalMs = Math.max(seconds, 30) * 1_000;
    this.dedupeSeconds = Math.max(
      config.get<number>('GATEWAY_ALERT_DEDUPE_SECONDS') ?? 21_600,
      this.intervalMs / 1_000,
    );
    this.enabled = config.get<boolean>('GATEWAY_ALERT_SWEEP_ENABLED') ?? true;
  }

  onModuleInit(): void {
    if (!this.enabled) {
      this.logger.info('Gateway alert sweep scheduler disabled');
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
    if (this.running) {
      return;
    }
    this.running = true;
    try {
      const organizations = await this.database.client.organization.findMany({
        where: { gateways: { some: {} } },
        select: { id: true },
      });
      for (const organization of organizations) {
        try {
          const result = await this.telemetry.sweepAlerts(
            organization.id,
            this.dedupeSeconds,
          );
          if (result.created > 0) {
            this.logger.info(
              {
                organizationId: organization.id,
                evaluated: result.evaluated,
                created: result.created,
              },
              'Gateway alert sweep produced notifications',
            );
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : 'unknown sweep failure';
          this.logger.warn(
            { organizationId: organization.id, reason: message },
            'Gateway alert sweep failed for organization',
          );
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown sweep failure';
      this.logger.warn({ reason: message }, 'Gateway alert sweep cycle failed');
    } finally {
      this.running = false;
    }
  }
}
