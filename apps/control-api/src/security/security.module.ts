import { Module } from '@nestjs/common';
import { GatewayHealthModule } from '../gateway-health/gateway-health.module';
import { SecurityController } from './security.controller';
import { SecurityService } from './security.service';

@Module({
  imports: [GatewayHealthModule],
  controllers: [SecurityController],
  providers: [SecurityService],
  exports: [SecurityService],
})
export class SecurityModule {}
