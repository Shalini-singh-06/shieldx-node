import { Module } from '@nestjs/common';
import { SecurityHealthController } from './security-health.controller';
import { SecurityHealthScheduler } from './security-health.scheduler';
import { SecurityHealthService } from './security-health.service';

@Module({
  controllers: [SecurityHealthController],
  providers: [SecurityHealthService, SecurityHealthScheduler],
  exports: [SecurityHealthService],
})
export class SecurityHealthModule {}
