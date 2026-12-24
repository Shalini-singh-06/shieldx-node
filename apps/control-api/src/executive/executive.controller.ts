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
  createExecutiveReportSchema,
  executiveComplianceQuerySchema,
  executiveIncidentQuerySchema,
  executiveRangeSchema,
  executiveReportDownloadSchema,
  executiveReportQuerySchema,
  type CreateExecutiveReportInput,
  type ExecutiveComplianceQuery,
  type ExecutiveIncidentQuery,
  type ExecutiveRange,
  type ExecutiveReportQuery,
} from './dto/executive.dto';
import { ExecutiveService } from './executive.service';

@Controller('organizations/:orgId/executive')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class ExecutiveController {
  constructor(private readonly executive: ExecutiveService) {}

  @Get('overview')
  @RequirePermission('executive:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveRangeSchema)) query: ExecutiveRange,
  ) {
    return this.executive.overview(access, auth, query);
  }

  @Get('risk-score')
  @RequirePermission('executive:read')
  riskScore(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveRangeSchema)) query: ExecutiveRange,
  ) {
    return this.executive.riskScore(access, auth, query);
  }

  @Get('business-impact')
  @RequirePermission('executive:read')
  businessImpact(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveIncidentQuerySchema)) query: ExecutiveIncidentQuery,
  ) {
    return this.executive.businessImpact(access, auth, query);
  }

  @Get('security-trends')
  @RequirePermission('executive:read')
  trends(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveRangeSchema)) query: ExecutiveRange,
  ) {
    return this.executive.trends(access, auth, query);
  }

  @Get('compliance')
  @RequirePermission('executive:read')
  compliance(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveComplianceQuerySchema))
    query: ExecutiveComplianceQuery,
  ) {
    return this.executive.compliance(access, auth, query);
  }

  @Get('recommendations')
  @RequirePermission('executive:read')
  recommendations(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveRangeSchema)) query: ExecutiveRange,
  ) {
    return this.executive.recommendations(access, auth, query);
  }

  @Get('incidents')
  @RequirePermission('executive:read')
  incidents(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveIncidentQuerySchema)) query: ExecutiveIncidentQuery,
  ) {
    return this.executive.incidents(access, auth, query);
  }

  @Get('incidents/:incidentId')
  @RequirePermission('executive:read')
  incidentDetail(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
  ) {
    return this.executive.incidentDetail(access, auth, incidentId);
  }

  @Get('reports')
  @RequirePermission('executive:read')
  listReports(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(executiveReportQuerySchema)) query: ExecutiveReportQuery,
  ) {
    return this.executive.listReports(access, auth, query);
  }

  @Post('reports')
  @RequirePermission('executive:read')
  createReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createExecutiveReportSchema))
    input: CreateExecutiveReportInput,
  ) {
    return this.executive.createReport(access, auth, input);
  }

  @Get('reports/:reportId')
  @RequirePermission('executive:read')
  getReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
  ) {
    return this.executive.getReport(access, auth, reportId);
  }

  @Get('reports/:reportId/download')
  @RequirePermission('executive:read')
  async downloadReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
    @Query(new ZodValidationPipe(executiveReportDownloadSchema))
    query: { format?: 'csv' | 'pdf' },
    @Res() response: Response,
  ): Promise<void> {
    const file = await this.executive.downloadReport(
      access,
      auth,
      reportId,
      query.format,
    );
    response.setHeader('Content-Type', file.contentType);
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${file.filename}"`,
    );
    response.setHeader('Content-Length', file.body.length);
    response.setHeader('Cache-Control', 'no-store');
    response.status(200).send(file.body);
  }

  @Delete('reports/:reportId')
  @RequirePermission('executive:read')
  deleteReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
  ) {
    return this.executive.deleteReport(access, auth, reportId);
  }
}
