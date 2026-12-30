import {
  Body,
  Controller,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import type { AuthContext } from '../auth/auth.types';
import { OrganizationContextGuard } from '../auth/guards/organization-context.guard';
import {
  CurrentAuth,
  CurrentOrganization,
  RequirePermission,
} from '../common/decorators/auth.decorators';
import type { OrganizationAccess } from '../common/http/request.types';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { PermissionsGuard } from '../rbac/permissions.guard';
import { ApiAttackSurfaceService } from './api-attack-surface.service';
import {
  attackSurfaceEndpointQuerySchema,
  createManualEndpointSchema,
  syncTelemetrySchema,
  updateAttackSurfaceEndpointSchema,
  type AttackSurfaceEndpointQuery,
  type CreateManualEndpointInput,
  type SyncTelemetryInput,
  type UpdateAttackSurfaceEndpointInput,
} from './dto/api-attack-surface.dto';

@Controller('organizations/:orgId/api-security/attack-surface')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class ApiAttackSurfaceController {
  constructor(private readonly attackSurface: ApiAttackSurfaceService) {}

  @Get('overview')
  @RequirePermission('api_security:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.attackSurface.overview(access, auth);
  }

  @Get('endpoints')
  @RequirePermission('api_security:read')
  listEndpoints(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(attackSurfaceEndpointQuerySchema))
    query: AttackSurfaceEndpointQuery,
  ) {
    return this.attackSurface.listEndpoints(access, auth, query);
  }

  @Post('endpoints')
  @HttpCode(201)
  @RequirePermission('api_security:write')
  createEndpoint(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createManualEndpointSchema))
    input: CreateManualEndpointInput,
  ) {
    return this.attackSurface.createManualEndpoint(access, auth, input);
  }

  @Get('endpoints/:endpointId')
  @RequirePermission('api_security:read')
  getEndpoint(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('endpointId') endpointId: string,
  ) {
    return this.attackSurface.getEndpoint(access, auth, endpointId);
  }

  @Patch('endpoints/:endpointId')
  @RequirePermission('api_security:write')
  updateEndpoint(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('endpointId') endpointId: string,
    @Body(new ZodValidationPipe(updateAttackSurfaceEndpointSchema))
    input: UpdateAttackSurfaceEndpointInput,
  ) {
    return this.attackSurface.updateEndpoint(access, auth, endpointId, input);
  }

  @Post('sync-telemetry')
  @HttpCode(200)
  @RequirePermission('api_security:write')
  syncTelemetry(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(syncTelemetrySchema)) input: SyncTelemetryInput,
  ) {
    return this.attackSurface.syncTelemetry(access, auth, input);
  }
}
