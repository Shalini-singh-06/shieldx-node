import { Controller, Get, Query, UseGuards } from '@nestjs/common';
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
import { AnalyticsService } from './analytics.service';
import {
  analyticsLiveSchema,
  analyticsRangeSchema,
  type AnalyticsLiveQuery,
  type AnalyticsRange,
} from './dto/analytics.dto';

@Controller('organizations/:orgId/analytics')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class AnalyticsController {
  constructor(private readonly analytics: AnalyticsService) {}

  @Get('overview')
  @RequirePermission('analytics:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(analyticsRangeSchema)) query: AnalyticsRange,
  ) {
    return this.analytics.overview(access, auth, query);
  }

  /**
   * Short-window metrics for the live dashboard. It reads stored events only:
   * no figures are fabricated and simulated events are reported separately.
   */
  @Get('live')
  @RequirePermission('analytics:read')
  live(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(analyticsLiveSchema)) query: AnalyticsLiveQuery,
  ) {
    return this.analytics.live(access, auth, query);
  }

  @Get('timeseries')
  @RequirePermission('analytics:read')
  timeseries(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(analyticsRangeSchema)) query: AnalyticsRange,
  ) {
    return this.analytics.timeseries(access, auth, query);
  }

  @Get('websites')
  @RequirePermission('analytics:read')
  byWebsite(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(analyticsRangeSchema)) query: AnalyticsRange,
  ) {
    return this.analytics.byWebsite(access, auth, query);
  }
}
