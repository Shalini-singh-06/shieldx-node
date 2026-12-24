import { Body, Controller, HttpCode, Post, UseGuards } from '@nestjs/common';
import { Public } from '../../common/decorators/auth.decorators';
import type { SecurityEventBatch } from '@shieldx/security-contracts';
import { EventBatchPipe } from './event-batch.pipe';
import { EventCollectorService } from './event-collector.service';
import { EventIngestAuthGuard } from './event-ingest-auth.guard';

/**
 * Gateway-facing ingestion endpoint. It is session-free and CSRF-free by
 * design: the caller is a service authenticated with the ingest bearer token.
 */
@Controller('internal/events')
@Public()
@UseGuards(EventIngestAuthGuard)
export class EventIngestController {
  constructor(private readonly collector: EventCollectorService) {}

  @Post('ingest')
  @HttpCode(202)
  ingest(@Body(new EventBatchPipe()) batch: SecurityEventBatch) {
    return this.collector.ingest(batch);
  }
}
