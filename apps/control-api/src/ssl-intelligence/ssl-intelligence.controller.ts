import { Body, Controller, Get, HttpCode, Param, Patch, Post, Query, UseGuards } from '@nestjs/common';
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
import {
  recheckTargetsSchema,
  sslHistoryQuerySchema,
  sslTargetQuerySchema,
  updateSslSettingsSchema,
  type RecheckTargetsInput,
  type SslHistoryQuery,
  type SslTargetQuery,
  type UpdateSslSettingsInput,
} from './dto/ssl-intelligence.dto';
import { SslIntelligenceService } from './ssl-intelligence.service';

@Controller('organizations/:orgId/ssl-intelligence')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class SslIntelligenceController {
  constructor(private readonly ssl: SslIntelligenceService) {}

  @Get('overview')
  @RequirePermission('domain:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.ssl.overview(access, auth);
  }

  @Get('settings')
  @RequirePermission('domain:read')
  getSettings(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.ssl.getSettings(access, auth);
  }

  @Patch('settings')
  @RequirePermission('domain:write')
  updateSettings(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(updateSslSettingsSchema)) input: UpdateSslSettingsInput,
  ) {
    return this.ssl.updateSettings(access, auth, input);
  }

  @Get('targets')
  @RequirePermission('domain:read')
  listTargets(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(sslTargetQuerySchema)) query: SslTargetQuery,
  ) {
    return this.ssl.listTargets(access, auth, query);
  }

  @Post('recheck')
  @HttpCode(200)
  @RequirePermission('domain:write')
  recheckMany(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(recheckTargetsSchema)) input: RecheckTargetsInput,
  ) {
    return this.ssl.recheckMany(access, auth, input);
  }

  @Get('targets/:targetId/history')
  @RequirePermission('domain:read')
  history(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('targetId') targetId: string,
    @Query(new ZodValidationPipe(sslHistoryQuerySchema)) query: SslHistoryQuery,
  ) {
    return this.ssl.history(access, auth, targetId, query);
  }

  @Get('targets/:targetId')
  @RequirePermission('domain:read')
  detail(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('targetId') targetId: string,
    @Query(new ZodValidationPipe(sslHistoryQuerySchema)) query: SslHistoryQuery,
  ) {
    return this.ssl.detail(access, auth, targetId, query);
  }

  @Post('targets/:targetId/recheck')
  @HttpCode(200)
  @RequirePermission('domain:write')
  recheck(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('targetId') targetId: string,
  ) {
    return this.ssl.recheck(access, auth, targetId);
  }
}
