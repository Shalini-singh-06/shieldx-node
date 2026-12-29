import { Module } from '@nestjs/common';
import { GatewayHealthModule } from '../gateway-health/gateway-health.module';
import { EventsController } from './events.controller';
import { EventsService } from './events.service';
import { EventCollectorService } from './ingest/event-collector.service';
import { EventIngestAuthGuard } from './ingest/event-ingest-auth.guard';
import { EventIngestController } from './ingest/event-ingest.controller';

@Module({
  imports: [GatewayHealthModule],
  controllers: [EventsController, EventIngestController],
  providers: [EventsService, EventCollectorService, EventIngestAuthGuard],
  exports: [EventsService],
})
export class EventsModule {}
