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
import {
  performanceComparisonQuerySchema,
  performanceQuerySchema,
  slowRequestQuerySchema,
  type PerformanceComparisonQuery,
  type PerformanceQuery,
  type SlowRequestQuery,
} from './dto/security-performance.dto';
import { SecurityPerformanceService } from './security-performance.service';

/**
 * Read-only performance analysis over stored activity telemetry. It does not
 * ingest or synthesize measurements, and it reuses the same organization RLS
 * context as Activity Logs and Analytics.
 */
@Controller('organizations/:orgId/performance')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class SecurityPerformanceController {
  constructor(private readonly performance: SecurityPerformanceService) {}

  @Get('overview')
  @RequirePermission('security_event:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceQuerySchema)) query: PerformanceQuery,
  ) {
    return this.performance.overview(access, auth, query);
  }

  @Get('timeline')
  @RequirePermission('security_event:read')
  timeline(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceQuerySchema)) query: PerformanceQuery,
  ) {
    return this.performance.timeline(access, auth, query);
  }

  @Get('gateways')
  @RequirePermission('security_event:read')
  gateways(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceQuerySchema)) query: PerformanceQuery,
  ) {
    return this.performance.gateways(access, auth, query);
  }

  @Get('websites')
  @RequirePermission('security_event:read')
  websites(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceQuerySchema)) query: PerformanceQuery,
  ) {
    return this.performance.websites(access, auth, query);
  }

  @Get('breakdown')
  @RequirePermission('security_event:read')
  breakdown(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceQuerySchema)) query: PerformanceQuery,
  ) {
    return this.performance.breakdown(access, auth, query);
  }

  @Get('slow-requests')
  @RequirePermission('security_event:read')
  slowRequests(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(slowRequestQuerySchema)) query: SlowRequestQuery,
  ) {
    return this.performance.slowRequests(access, auth, query);
  }

  @Get('comparison')
  @RequirePermission('security_event:read')
  comparison(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceComparisonQuerySchema))
    query: PerformanceComparisonQuery,
  ) {
    return this.performance.comparison(access, auth, query);
  }

  @Get('insights')
  @RequirePermission('security_event:read')
  insights(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(performanceComparisonQuerySchema))
    query: PerformanceComparisonQuery,
  ) {
    return this.performance.insights(access, auth, query);
  }
}
