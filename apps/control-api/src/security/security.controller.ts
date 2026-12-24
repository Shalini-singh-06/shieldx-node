import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Post,
  Query,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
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
  createSecurityReportSchema,
  environmentComparisonSchema,
  environmentQuerySchema,
  reportDownloadQuerySchema,
  securityEventsQuerySchema,
  securityOverviewSchema,
  securityReportQuerySchema,
  websiteSecurityQuerySchema,
  type CreateSecurityReportInput,
  type EnvironmentComparisonQuery,
  type EnvironmentQuery,
  type ReportDownloadQuery,
  type SecurityEventsQuery,
  type SecurityOverviewQuery,
  type SecurityReportQuery,
  type WebsiteSecurityQuery,
} from './dto/security.dto';
import { SecurityService } from './security.service';

@Controller('organizations/:orgId')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class SecurityController {
  constructor(private readonly security: SecurityService) {}

  @Get('security-overview')
  @RequirePermission('analytics:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityOverviewSchema)) query: SecurityOverviewQuery,
  ) {
    return this.security.overview(access, auth, query);
  }

  @Get('websites/:websiteId/security-status')
  @RequirePermission('website:read')
  websiteStatus(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Query(new ZodValidationPipe(websiteSecurityQuerySchema)) query: WebsiteSecurityQuery,
  ) {
    return this.security.websiteSecurityStatus(access, auth, websiteId, query);
  }

  @Get('websites/:websiteId/security-events')
  @RequirePermission('security_event:read')
  websiteEvents(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Query(new ZodValidationPipe(securityEventsQuerySchema)) query: SecurityEventsQuery,
  ) {
    return this.security.websiteSecurityEvents(access, auth, websiteId, query);
  }

  @Get('environments/comparison')
  @RequirePermission('environment:read')
  environmentComparison(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(environmentComparisonSchema)) query: EnvironmentComparisonQuery,
  ) {
    return this.security.environmentComparison(access, auth, query);
  }

  @Get('environments')
  @RequirePermission('environment:read')
  environments(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(environmentQuerySchema)) query: EnvironmentQuery,
  ) {
    return this.security.environments(access, auth, query);
  }

  @Get('security-reports')
  @RequirePermission('report:read')
  listReports(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(securityReportQuerySchema)) query: SecurityReportQuery,
  ) {
    return this.security.listReports(access, auth, query);
  }

  @Post('security-reports')
  @RequirePermission('report:write')
  createReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createSecurityReportSchema)) input: CreateSecurityReportInput,
  ) {
    return this.security.createReport(access, auth, input);
  }

  @Get('security-reports/:reportId')
  @RequirePermission('report:read')
  getReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
  ) {
    return this.security.getReport(access, auth, reportId);
  }

  @Delete('security-reports/:reportId')
  @RequirePermission('report:write')
  deleteReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
  ) {
    return this.security.deleteReport(access, auth, reportId);
  }

  @Get('security-reports/:reportId/download')
  @RequirePermission('report:read')
  async downloadReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
    @Query(new ZodValidationPipe(reportDownloadQuerySchema)) query: ReportDownloadQuery,
    @Res() response: Response,
  ): Promise<void> {
    const file = await this.security.downloadReport(access, auth, reportId, query);
    response.setHeader('Content-Type', file.contentType);
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${file.filename}"`,
    );
    response.setHeader('Content-Length', file.body.length);
    response.setHeader('Cache-Control', 'no-store');
    response.status(200).send(file.body);
  }
}
