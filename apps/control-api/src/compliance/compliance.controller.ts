import {
  Body,
  Controller,
  Delete,
  Get,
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
import { ComplianceService } from './compliance.service';
import {
  complianceControlQuerySchema,
  complianceSummaryQuerySchema,
  createComplianceControlSchema,
  initializeFrameworkSchema,
  updateComplianceControlSchema,
  type ComplianceControlQuery,
  type ComplianceSummaryQuery,
  type CreateComplianceControlInput,
  type UpdateComplianceControlInput,
} from './dto/compliance.dto';

@Controller('organizations/:orgId/compliance')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class ComplianceController {
  constructor(private readonly compliance: ComplianceService) {}

  @Get('controls')
  @RequirePermission('compliance:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(complianceControlQuerySchema)) query: ComplianceControlQuery,
  ) {
    return this.compliance.list(access, auth, query);
  }

  @Get('summary')
  @RequirePermission('compliance:read')
  summary(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(complianceSummaryQuerySchema)) query: ComplianceSummaryQuery,
  ) {
    return this.compliance.summary(access, auth, query);
  }

  @Post('frameworks/initialize')
  @RequirePermission('compliance:write')
  initialize(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(initializeFrameworkSchema))
    input: { framework: CreateComplianceControlInput['framework'] },
  ) {
    return this.compliance.initialize(access, auth, input.framework);
  }

  @Post('controls')
  @RequirePermission('compliance:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createComplianceControlSchema))
    input: CreateComplianceControlInput,
  ) {
    return this.compliance.create(access, auth, input);
  }

  @Get('controls/:controlId')
  @RequirePermission('compliance:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('controlId') controlId: string,
  ) {
    return this.compliance.get(access, auth, controlId);
  }

  @Patch('controls/:controlId')
  @RequirePermission('compliance:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('controlId') controlId: string,
    @Body(new ZodValidationPipe(updateComplianceControlSchema))
    input: UpdateComplianceControlInput,
  ) {
    return this.compliance.update(access, auth, controlId, input);
  }

  @Delete('controls/:controlId')
  @RequirePermission('compliance:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('controlId') controlId: string,
  ) {
    return this.compliance.remove(access, auth, controlId);
  }
}
