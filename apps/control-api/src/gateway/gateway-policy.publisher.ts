import { Inject, Injectable, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Logger } from 'pino';
import { DatabaseService } from '../database/database.service';
import { RedisService } from '../database/redis.service';
import { APP_LOGGER } from '../logging/logger.provider';
import { buildGatewayPolicySnapshot } from './gateway-policy.snapshot';

/**
 * Publishes the gateway routing snapshot to Redis on an interval. The gateway
 * only reads this snapshot from memory, so publishing failures degrade routing
 * freshness but never block control-plane requests.
 */
@Injectable()
export class GatewayPolicyPublisher implements OnModuleInit, OnModuleDestroy {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly key: string;
  private readonly intervalMs: number;
  private readonly enabled: boolean;

  constructor(
    config: ConfigService,
    private readonly database: DatabaseService,
    private readonly redis: RedisService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    this.key = config.get<string>('GATEWAY_POLICY_KEY') ?? 'shieldx:gateway:policy-snapshot';
    const seconds = config.get<number>('GATEWAY_POLICY_PUBLISH_SECONDS') ?? 5;
    this.intervalMs = seconds * 1_000;
    this.enabled = config.get<boolean>('GATEWAY_POLICY_PUBLISH_ENABLED') ?? true;
  }

  onModuleInit(): void {
    if (!this.enabled) {
      this.logger.info('Gateway policy publisher disabled');
      return;
    }
    void this.publish();
    this.timer = setInterval(() => void this.publish(), this.intervalMs);
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async publish(): Promise<void> {
    if (this.running) {
      return;
    }
    this.running = true;
    try {
      const { snapshot, rejected } = await buildGatewayPolicySnapshot(this.database.client);
      await this.redis.client.set(this.key, JSON.stringify(snapshot));
      if (rejected.length > 0) {
        this.logger.warn(
          { rejected: rejected.length, hosts: rejected.slice(0, 5).map((item) => item.host) },
          'Skipped invalid gateway routing rows',
        );
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'unknown publish failure';
      this.logger.warn({ reason: message }, 'Gateway policy snapshot publish failed');
    } finally {
      this.running = false;
    }
  }
}
