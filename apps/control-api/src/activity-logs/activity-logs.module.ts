import { Module } from '@nestjs/common';
import { GatewayHealthModule } from '../gateway-health/gateway-health.module';
import { ActivityLogRetentionScheduler } from './activity-log-retention.scheduler';
import { ActivityLogsController } from './activity-logs.controller';
import { ActivityLogsService } from './activity-logs.service';

@Module({
  imports: [GatewayHealthModule],
  controllers: [ActivityLogsController],
  providers: [ActivityLogsService, ActivityLogRetentionScheduler],
  exports: [ActivityLogsService],
})
export class ActivityLogsModule {}
