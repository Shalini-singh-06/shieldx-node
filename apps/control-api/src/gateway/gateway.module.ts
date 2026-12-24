import { Module } from '@nestjs/common';
import { GatewayPolicyPublisher } from './gateway-policy.publisher';

@Module({
  providers: [GatewayPolicyPublisher],
})
export class GatewayModule {}
