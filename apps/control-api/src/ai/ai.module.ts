import { Module } from '@nestjs/common';
import { AiClient } from './ai.client';
import { AiController } from './ai.controller';
import { AiService } from './ai.service';

@Module({
  controllers: [AiController],
  providers: [AiClient, AiService],
  exports: [AiService, AiClient],
})
export class AiModule {}
