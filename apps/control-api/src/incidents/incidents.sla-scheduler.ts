import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Logger } from 'pino';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import { IncidentsService } from './incidents.service';

/**
 * Periodically evaluates incident SLA clocks so approaching and breach
 * notifications fire even when nobody has an incident page open.
 *
 * The sweep is idempotent: persisted breach timestamps stop repeat breach
 * handling, and notification dedupe keys stop repeat deliveries. This is an
 * in-process interval, not a durable or distributed job queue, so a single API
 * instance is expected to own it. Set INCIDENT_SLA_SWEEP_SECONDS to tune the
 * interval and INCIDENT_SLA_SWEEP_ENABLED=false to disable it.
 */
@Injectable()
export class IncidentSlaScheduler implements OnModuleInit, OnModuleDestroy {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly intervalMs: number;
  private readonly enabled: boolean;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly incidents: IncidentsService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    const seconds = config.get<number>('INCIDENT_SLA_SWEEP_SECONDS') ?? 60;
    this.intervalMs = Math.max(seconds, 30) * 1_000;
    this.enabled = config.get<boolean>('INCIDENT_SLA_SWEEP_ENABLED') ?? true;
  }

  onModuleInit(): void {
    if (!this.enabled) {
      this.logger.info('Incident SLA sweep scheduler disabled');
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
        select: { id: true },
      });
      for (const organization of organizations) {
        try {
          const result = await this.incidents.sweepSla(organization.id);
          if (result.approaching > 0 || result.breached > 0) {
            this.logger.info(
              {
                organizationId: organization.id,
                approaching: result.approaching,
                breached: result.breached,
              },
              'Incident SLA sweep produced notifications',
            );
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : 'unknown sweep failure';
          this.logger.warn(
            { organizationId: organization.id, reason: message },
            'Incident SLA sweep failed for organization',
          );
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown sweep failure';
      this.logger.warn({ reason: message }, 'Incident SLA sweep cycle failed');
    } finally {
      this.running = false;
    }
  }
}
