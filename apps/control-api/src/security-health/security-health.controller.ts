import {
  Body,
  Controller,
  Get,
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
import {
  securityHealthConfigUpdateSchema,
  securityHealthFactorsQuerySchema,
  securityHealthHistoryQuerySchema,
  securityHealthOverviewQuerySchema,
  securityHealthRecalculateSchema,
  securityHealthRecommendationsQuerySchema,
  type SecurityHealthConfigUpdateInput,
  type SecurityHealthFactorsQuery,
  type SecurityHealthHistoryQuery,
  type SecurityHealthOverviewQuery,
  type SecurityHealthRecommendationsQuery,
} from './dto/security-health.dto';
import { SecurityHealthService } from './security-health.service';

@Controller('organizations/:orgId/security-health')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class SecurityHealthController {
  constructor(private readonly securityHealth: SecurityHealthService) {}

  @Get('overview')
  @RequirePermission('security_health:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityHealthOverviewQuerySchema))
    query: SecurityHealthOverviewQuery,
  ) {
    return this.securityHealth.overview(access, auth, query);
  }

  @Get('categories')
  @RequirePermission('security_health:read')
  categories(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityHealthOverviewQuerySchema))
    query: SecurityHealthOverviewQuery,
  ) {
    return this.securityHealth.categories(access, auth, query);
  }

  @Get('history')
  @RequirePermission('security_health:read')
  history(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityHealthHistoryQuerySchema))
    query: SecurityHealthHistoryQuery,
  ) {
    return this.securityHealth.history(access, auth, query);
  }

  @Get('factors')
  @RequirePermission('security_health:read')
  factors(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityHealthFactorsQuerySchema))
    query: SecurityHealthFactorsQuery,
  ) {
    return this.securityHealth.factors(access, auth, query);
  }

  @Get('recommendations')
  @RequirePermission('security_health:read')
  recommendations(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityHealthRecommendationsQuerySchema))
    query: SecurityHealthRecommendationsQuery,
  ) {
    return this.securityHealth.recommendations(access, auth, query);
  }

  @Post('recalculate')
  @RequirePermission('security_health:evidence')
  recalculate(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(securityHealthRecalculateSchema))
    body: SecurityHealthOverviewQuery,
  ) {
    return this.securityHealth.recalculate(access, auth, body);
  }

  @Get('config')
  @RequirePermission('security_health:read')
  getConfig(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.securityHealth.getConfig(access, auth);
  }

  @Patch('config')
  @RequirePermission('security_health:configure')
  updateConfig(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(securityHealthConfigUpdateSchema))
    body: SecurityHealthConfigUpdateInput,
  ) {
    return this.securityHealth.updateConfig(access, auth, body);
  }
}
