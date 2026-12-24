import {
  Body,
  Controller,
  Delete,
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
import { ApiSecurityService } from './api-security.service';
import {
  apiEndpointQuerySchema,
  apiFindingQuerySchema,
  apiIncidentQuerySchema,
  apiReportQuerySchema,
  apiRouteLimitQuerySchema,
  createApiReportSchema,
  createApiRouteLimitSchema,
  importApiSpecificationSchema,
  updateApiFindingSchema,
  updateApiPolicySchema,
  updateApiRouteLimitSchema,
  type ApiEndpointQuery,
  type ApiFindingQuery,
  type ApiIncidentQuery,
  type ApiReportQuery,
  type ApiRouteLimitQuery,
  type CreateApiReportInput,
  type CreateApiRouteLimitInput,
  type ImportApiSpecificationInput,
  type UpdateApiFindingInput,
  type UpdateApiPolicyInput,
  type UpdateApiRouteLimitInput,
} from './dto/api-security.dto';

@Controller('organizations/:orgId/api-security')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class ApiSecurityController {
  constructor(private readonly apiSecurity: ApiSecurityService) {}

  @Get('overview')
  @RequirePermission('api_security:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.apiSecurity.overview(access, auth);
  }

  // ---------------------------------------------------------------- inventory
  @Get('endpoints')
  @RequirePermission('api_security:read')
  listEndpoints(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(apiEndpointQuerySchema)) query: ApiEndpointQuery,
  ) {
    return this.apiSecurity.listEndpoints(access, auth, query);
  }

  @Get('endpoints/:endpointId')
  @RequirePermission('api_security:read')
  getEndpoint(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('endpointId') endpointId: string,
  ) {
    return this.apiSecurity.getEndpoint(access, auth, endpointId);
  }

  // ----------------------------------------------------------- specifications
  @Get('specifications')
  @RequirePermission('api_security:read')
  listSpecifications(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.apiSecurity.listSpecifications(access, auth);
  }

  @Post('specifications')
  @HttpCode(201)
  @RequirePermission('api_security:write')
  importSpecification(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(importApiSpecificationSchema))
    input: ImportApiSpecificationInput,
  ) {
    return this.apiSecurity.importSpecification(access, auth, input);
  }

  @Delete('specifications/:specificationId')
  @RequirePermission('api_security:write')
  deleteSpecification(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('specificationId') specificationId: string,
  ) {
    return this.apiSecurity.deleteSpecification(access, auth, specificationId);
  }

  // --------------------------------------------------------------- findings
  @Get('findings')
  @RequirePermission('api_security:read')
  listFindings(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(apiFindingQuerySchema)) query: ApiFindingQuery,
  ) {
    return this.apiSecurity.listFindings(access, auth, query);
  }

  @Patch('findings/:findingId')
  @RequirePermission('api_security:write')
  updateFinding(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('findingId') findingId: string,
    @Body(new ZodValidationPipe(updateApiFindingSchema)) input: UpdateApiFindingInput,
  ) {
    return this.apiSecurity.updateFinding(access, auth, findingId, input);
  }

  // ----------------------------------------------------------------- policy
  @Get('policy')
  @RequirePermission('api_security:read')
  getPolicy(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.apiSecurity.getPolicy(access, auth);
  }

  @Patch('policy')
  @RequirePermission('api_security:write')
  updatePolicy(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(updateApiPolicySchema)) input: UpdateApiPolicyInput,
  ) {
    return this.apiSecurity.updatePolicy(access, auth, input);
  }

  // ------------------------------------------------------------- route limits
  @Get('route-limits')
  @RequirePermission('api_security:read')
  listRouteLimits(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(apiRouteLimitQuerySchema)) query: ApiRouteLimitQuery,
  ) {
    return this.apiSecurity.listRouteLimits(access, auth, query);
  }

  @Post('route-limits')
  @HttpCode(201)
  @RequirePermission('api_security:write')
  createRouteLimit(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createApiRouteLimitSchema)) input: CreateApiRouteLimitInput,
  ) {
    return this.apiSecurity.createRouteLimit(access, auth, input);
  }

  @Patch('route-limits/:limitId')
  @RequirePermission('api_security:write')
  updateRouteLimit(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('limitId') limitId: string,
    @Body(new ZodValidationPipe(updateApiRouteLimitSchema)) input: UpdateApiRouteLimitInput,
  ) {
    return this.apiSecurity.updateRouteLimit(access, auth, limitId, input);
  }

  @Delete('route-limits/:limitId')
  @RequirePermission('api_security:write')
  deleteRouteLimit(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('limitId') limitId: string,
  ) {
    return this.apiSecurity.deleteRouteLimit(access, auth, limitId);
  }

  // -------------------------------------------------------------- incidents
  @Get('incidents')
  @RequirePermission('api_security:read')
  listIncidents(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(apiIncidentQuerySchema)) query: ApiIncidentQuery,
  ) {
    return this.apiSecurity.listIncidents(access, auth, query);
  }

  // ---------------------------------------------------------------- reports
  @Get('reports')
  @RequirePermission('api_security:read')
  listReports(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(apiReportQuerySchema)) query: ApiReportQuery,
  ) {
    return this.apiSecurity.listReports(access, auth, query);
  }

  @Post('reports')
  @HttpCode(201)
  @RequirePermission('api_security:write')
  createReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createApiReportSchema)) input: CreateApiReportInput,
  ) {
    return this.apiSecurity.createReport(access, auth, input);
  }

  @Get('reports/:reportId')
  @RequirePermission('api_security:read')
  getReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
  ) {
    return this.apiSecurity.getReport(access, auth, reportId);
  }
}
