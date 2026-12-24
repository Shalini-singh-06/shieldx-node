import { Module } from '@nestjs/common';
import {
  AbuseRollbackController,
  IpListsController,
  IpMetadataController,
  RateLimitsController,
  TemporaryBlocksController,
  WafFalsePositivesController,
  WafRulesController,
} from './waf-rules.controller';
import { WafRulesService } from './waf-rules.service';

@Module({
  controllers: [
    WafRulesController,
    WafFalsePositivesController,
    IpListsController,
    RateLimitsController,
    TemporaryBlocksController,
    IpMetadataController,
    AbuseRollbackController,
  ],
  providers: [WafRulesService],
  exports: [WafRulesService],
})
export class WafRulesModule {}
