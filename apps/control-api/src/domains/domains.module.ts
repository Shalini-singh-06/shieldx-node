import { Module } from '@nestjs/common';
import { CertificatesController, DomainsController } from './domains.controller';
import { DomainsService } from './domains.service';

@Module({
  controllers: [DomainsController, CertificatesController],
  providers: [DomainsService],
  exports: [DomainsService],
})
export class DomainsModule {}
