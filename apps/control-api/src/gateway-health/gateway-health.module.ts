import { Module } from '@nestjs/common';
import { EventIngestAuthGuard } from '../events/ingest/event-ingest-auth.guard';
import { GatewayAlertScheduler } from './gateway-alert.scheduler';
import {
  GatewayHealthController,
  GatewayHeartbeatController,
  GatewayWebsiteTelemetryController,
} from './gateway-health.controller';
import { GatewayTelemetryService } from './gateway-telemetry.service';

@Module({
  controllers: [
    GatewayHealthController,
    GatewayWebsiteTelemetryController,
    GatewayHeartbeatController,
  ],
  providers: [GatewayTelemetryService, GatewayAlertScheduler, EventIngestAuthGuard],
  exports: [GatewayTelemetryService],
})
export class GatewayHealthModule {}
