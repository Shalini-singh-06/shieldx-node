import { Module } from '@nestjs/common';
import { GatewayHealthModule } from '../gateway-health/gateway-health.module';
import { ExecutiveController } from './executive.controller';
import { ExecutiveService } from './executive.service';

@Module({
  imports: [GatewayHealthModule],
  controllers: [ExecutiveController],
  providers: [ExecutiveService],
  exports: [ExecutiveService],
})
export class ExecutiveModule {}
