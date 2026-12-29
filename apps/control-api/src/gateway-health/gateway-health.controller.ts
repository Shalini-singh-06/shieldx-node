import { Body, Controller, Get, HttpCode, Param, Post, Query, UseGuards } from '@nestjs/common';
import type { AuthContext } from '../auth/auth.types';
import { OrganizationContextGuard } from '../auth/guards/organization-context.guard';
import { Public } from '../common/decorators/auth.decorators';
import {
  CurrentAuth,
  CurrentOrganization,
  RequirePermission,
} from '../common/decorators/auth.decorators';
import type { OrganizationAccess } from '../common/http/request.types';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { EventIngestAuthGuard } from '../events/ingest/event-ingest-auth.guard';
import { PermissionsGuard } from '../rbac/permissions.guard';
import {
  gatewayHealthQuerySchema,
  gatewayHeartbeatSchema,
  type GatewayHealthQuery,
  type GatewayHeartbeatInput,
} from './dto/gateway-health.dto';
import { GatewayTelemetryService } from './gateway-telemetry.service';

@Controller('organizations/:orgId/gateways')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class GatewayHealthController {
  constructor(private readonly gateways: GatewayTelemetryService) {}

  @Get()
  @RequirePermission('security_event:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(gatewayHealthQuerySchema)) query: GatewayHealthQuery,
  ) {
    return this.gateways.list(access, auth, query);
  }

  @Get(':gatewayId')
  @RequirePermission('security_event:read')
  detail(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('gatewayId') gatewayId: string,
  ) {
    return this.gateways.detail(access, auth, gatewayId);
  }
}

@Controller('organizations/:orgId/websites')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class GatewayWebsiteTelemetryController {
  constructor(private readonly gateways: GatewayTelemetryService) {}

  @Get(':websiteId/telemetry')
  @RequirePermission('website:read')
  telemetry(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.gateways.websiteTelemetry(access, auth, websiteId);
  }
}

/**
 * Gateway-facing heartbeat. It uses the same service token as event ingestion
 * and does not require a browser session or CSRF token.
 */
@Controller('internal/gateways')
@Public()
@UseGuards(EventIngestAuthGuard)
export class GatewayHeartbeatController {
  constructor(private readonly gateways: GatewayTelemetryService) {}

  @Post('heartbeat')
  @HttpCode(202)
  heartbeat(
    @Body(new ZodValidationPipe(gatewayHeartbeatSchema)) input: GatewayHeartbeatInput,
  ) {
    return this.gateways.recordHeartbeat(input);
  }
}
