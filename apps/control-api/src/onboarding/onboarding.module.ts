import { Module } from '@nestjs/common';
import { NETWORK_PROBE, SystemNetworkProbe } from './network-probe';
import { OnboardingController } from './onboarding.controller';
import { OnboardingService } from './onboarding.service';

@Module({
  controllers: [OnboardingController],
  providers: [OnboardingService, { provide: NETWORK_PROBE, useClass: SystemNetworkProbe }],
  exports: [OnboardingService, NETWORK_PROBE],
})
export class OnboardingModule {}
