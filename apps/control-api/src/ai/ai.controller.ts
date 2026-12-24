import { Body, Controller, Get, Param, Post, Query, UseGuards } from '@nestjs/common';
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
import { AiService } from './ai.service';
import {
  analysisQuerySchema,
  approvalDecisionSchema,
  dailyReportSchema,
  eventAnalysisSchema,
  incidentAnalysisSchema,
  queryAnalysisSchema,
  recommendationQuerySchema,
  type AnalysisQuery,
  type ApprovalDecisionInput,
  type DailyReportInput,
  type EventAnalysisInput,
  type IncidentAnalysisInput,
  type QueryAnalysisInput,
  type RecommendationQuery,
} from './dto/ai.dto';

@Controller('organizations/:orgId/ai')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class AiController {
  constructor(private readonly ai: AiService) {}

  @Get('overview')
  @RequirePermission('ai:read')
  overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.ai.overview(access, auth);
  }

  // -------------------------------------------------------------- analyses
  @Post('analyses/incident')
  @RequirePermission('ai:write')
  analyzeIncident(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(incidentAnalysisSchema)) input: IncidentAnalysisInput,
  ) {
    return this.ai.analyzeIncident(access, auth, input);
  }

  @Post('analyses/events')
  @RequirePermission('ai:write')
  analyzeEvents(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(eventAnalysisSchema)) input: EventAnalysisInput,
  ) {
    return this.ai.analyzeEvents(access, auth, input);
  }

  @Post('analyses/report/daily')
  @RequirePermission('ai:write')
  dailyReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(dailyReportSchema)) input: DailyReportInput,
  ) {
    return this.ai.dailyReport(access, auth, input);
  }

  @Post('analyses/query')
  @RequirePermission('ai:write')
  query(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(queryAnalysisSchema)) input: QueryAnalysisInput,
  ) {
    return this.ai.query(access, auth, input);
  }

  @Get('analyses')
  @RequirePermission('ai:read')
  listAnalyses(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(analysisQuerySchema)) query: AnalysisQuery,
  ) {
    return this.ai.listAnalyses(access, auth, query);
  }

  @Get('analyses/:analysisId')
  @RequirePermission('ai:read')
  getAnalysis(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('analysisId') analysisId: string,
  ) {
    return this.ai.getAnalysis(access, auth, analysisId);
  }

  // -------------------------------------------------------- recommendations
  @Get('recommendations')
  @RequirePermission('ai:read')
  listRecommendations(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(recommendationQuerySchema)) query: RecommendationQuery,
  ) {
    return this.ai.listRecommendations(access, auth, query);
  }

  @Post('recommendations/:recommendationId/validate')
  @RequirePermission('ai:write')
  validateRecommendation(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('recommendationId') recommendationId: string,
  ) {
    return this.ai.validateRecommendationById(access, auth, recommendationId);
  }

  @Post('recommendations/:recommendationId/approve')
  @RequirePermission('ai:approve')
  approveRecommendation(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('recommendationId') recommendationId: string,
    @Body(new ZodValidationPipe(approvalDecisionSchema)) input: ApprovalDecisionInput,
  ) {
    return this.ai.approveRecommendation(access, auth, recommendationId, input.note);
  }

  @Post('recommendations/:recommendationId/reject')
  @RequirePermission('ai:approve')
  rejectRecommendation(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('recommendationId') recommendationId: string,
    @Body(new ZodValidationPipe(approvalDecisionSchema)) input: ApprovalDecisionInput,
  ) {
    return this.ai.rejectRecommendation(access, auth, recommendationId, input.note);
  }

  // ---------------------------------------------------------------- usage
  @Get('usage')
  @RequirePermission('ai:read')
  usage(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.ai.usage(access, auth);
  }
}
