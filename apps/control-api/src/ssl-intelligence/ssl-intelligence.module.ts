import { Module } from '@nestjs/common';
import { SslIntelligenceController } from './ssl-intelligence.controller';
import { SslIntelligenceService } from './ssl-intelligence.service';
import { SslMonitorScheduler } from './ssl-monitor.scheduler';
import { TlsCertificateChecker } from './tls-certificate.checker';

@Module({
  controllers: [SslIntelligenceController],
  providers: [SslIntelligenceService, TlsCertificateChecker, SslMonitorScheduler],
  exports: [SslIntelligenceService],
})
export class SslIntelligenceModule {}
