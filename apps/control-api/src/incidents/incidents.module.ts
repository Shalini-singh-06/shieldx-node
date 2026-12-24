import { Module } from '@nestjs/common';
import { IncidentsController } from './incidents.controller';
import { IncidentsService } from './incidents.service';
import { IncidentSlaScheduler } from './incidents.sla-scheduler';

@Module({
  controllers: [IncidentsController],
  providers: [IncidentsService, IncidentSlaScheduler],
  exports: [IncidentsService],
})
export class IncidentsModule {}
