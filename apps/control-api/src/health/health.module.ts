import { Module } from '@nestjs/common';
import { DatabaseService } from '../database/database.service';
import { RedisService } from '../database/redis.service';
import { HealthController } from './health.controller';
import { DATABASE_PROBE, HealthService, REDIS_PROBE } from './health.service';

@Module({
  controllers: [HealthController],
  providers: [
    { provide: DATABASE_PROBE, useExisting: DatabaseService },
    { provide: REDIS_PROBE, useExisting: RedisService },
    HealthService,
  ],
})
export class HealthModule {}
