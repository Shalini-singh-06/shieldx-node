import { Injectable, type OnModuleDestroy } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { checkRedis, closeRedis, createRedisClient } from '@shieldx/database';
import type { ComponentHealth } from '@shieldx/shared-types';
import type Redis from 'ioredis';

@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly redis: Redis;

  constructor(config: ConfigService) {
    this.redis = createRedisClient({
      url: config.getOrThrow<string>('REDIS_URL'),
    });
  }

  get client(): Redis {
    return this.redis;
  }

  async check(): Promise<ComponentHealth> {
    return checkRedis(this.redis);
  }

  async onModuleDestroy(): Promise<void> {
    await closeRedis(this.redis);
  }
}