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
import {
  listQuerySchema,
  type ListQuery,
} from '../common/tenancy/scoped.helpers';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { PermissionsGuard } from '../rbac/permissions.guard';
import {
  approvalDecisionSchema,
  approvalQuerySchema,
  assignPolicySchema,
  assignmentQuerySchema,
  createPolicyRuleSchema,
  createPolicySchema,
  policyQuerySchema,
  policyRuleQuerySchema,
  policyValidationSchema,
  promotePolicySchema,
  updateAssignmentSchema,
  updatePolicyRuleSchema,
  updatePolicySchema,
  type ApprovalDecisionInput,
  type ApprovalQuery,
  type AssignPolicyInput,
  type AssignmentQuery,
  type CreatePolicyInput,
  type CreatePolicyRuleInput,
  type PolicyQuery,
  type PolicyRuleQuery,
  type PolicyValidationInput,
  type PromotePolicyInput,
  type UpdateAssignmentInput,
  type UpdatePolicyInput,
  type UpdatePolicyRuleInput,
} from './dto/policy.dto';
import { PoliciesService } from './policies.service';

@Controller('organizations/:orgId/policies')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class PoliciesController {
  constructor(private readonly policies: PoliciesService) {}

  @Get()
  @RequirePermission('policy:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(policyQuerySchema)) query: PolicyQuery,
  ) {
    return this.policies.list(access, auth, query);
  }

  @Get('assignments')
  @RequirePermission('policy:read')
  listAssignments(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(assignmentQuerySchema)) query: AssignmentQuery,
  ) {
    return this.policies.listAssignments(access, auth, query);
  }

  @Patch('assignments/:assignmentId')
  @RequirePermission('policy:write')
  updateAssignment(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('assignmentId') assignmentId: string,
    @Body(new ZodValidationPipe(updateAssignmentSchema)) input: UpdateAssignmentInput,
  ) {
    return this.policies.updateAssignment(access, auth, assignmentId, input, input.note);
  }

  @Delete('assignments/:assignmentId')
  @RequirePermission('policy:write')
  removeAssignment(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('assignmentId') assignmentId: string,
    @Query('note') note?: string,
  ) {
    return this.policies.removeAssignment(
      access,
      auth,
      assignmentId,
      typeof note === 'string' ? note.slice(0, 1000) : '',
    );
  }

  @Get('approvals')
  @RequirePermission('policy:read')
  listApprovals(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(approvalQuerySchema)) query: ApprovalQuery,
  ) {
    return this.policies.listApprovals(access, auth, query);
  }

  @Post('approvals/:approvalId/approve')
  @HttpCode(200)
  @RequirePermission('policy:approve')
  approve(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('approvalId') approvalId: string,
    @Body(new ZodValidationPipe(approvalDecisionSchema)) input: ApprovalDecisionInput,
  ) {
    return this.policies.approve(access, auth, approvalId, input);
  }

  @Post('approvals/:approvalId/reject')
  @HttpCode(200)
  @RequirePermission('policy:approve')
  reject(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('approvalId') approvalId: string,
    @Body(new ZodValidationPipe(approvalDecisionSchema)) input: ApprovalDecisionInput,
  ) {
    return this.policies.reject(access, auth, approvalId, input);
  }

  @Post(':policyId/assign')
  @HttpCode(200)
  @RequirePermission('policy:write')
  assign(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Body(new ZodValidationPipe(assignPolicySchema)) input: AssignPolicyInput,
  ) {
    return this.policies.assign(access, auth, policyId, input, input.note);
  }

  @Post(':policyId/promote')
  @HttpCode(200)
  @RequirePermission('policy:write')
  promote(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Body(new ZodValidationPipe(promotePolicySchema)) input: PromotePolicyInput,
  ) {
    return this.policies.requestPromotion(access, auth, policyId, input);
  }

  @Get(':policyId')
  @RequirePermission('policy:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
  ) {
    return this.policies.get(access, auth, policyId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('policy:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createPolicySchema)) input: CreatePolicyInput,
  ) {
    return this.policies.create(access, auth, input);
  }

  @Patch(':policyId')
  @RequirePermission('policy:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Body(new ZodValidationPipe(updatePolicySchema)) input: UpdatePolicyInput,
  ) {
    return this.policies.update(access, auth, policyId, input);
  }

  @Delete(':policyId')
  @RequirePermission('policy:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
  ) {
    return this.policies.remove(access, auth, policyId);
  }

  @Post(':policyId/validate')
  @HttpCode(200)
  @RequirePermission('policy:read')
  validate(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Body(new ZodValidationPipe(policyValidationSchema)) input: PolicyValidationInput,
  ) {
    return this.policies.validate(access, auth, policyId, input);
  }

  @Get(':policyId/versions')
  @RequirePermission('policy:read')
  listVersions(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Query(new ZodValidationPipe(listQuerySchema)) query: ListQuery,
  ) {
    return this.policies.listVersions(access, auth, policyId, query);
  }

  @Get(':policyId/versions/:versionId')
  @RequirePermission('policy:read')
  getVersion(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Param('versionId') versionId: string,
  ) {
    return this.policies.getVersion(access, auth, policyId, versionId);
  }

  @Post(':policyId/versions/:versionId/rollback')
  @HttpCode(200)
  @RequirePermission('policy:write')
  rollback(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Param('versionId') versionId: string,
  ) {
    return this.policies.rollback(access, auth, policyId, versionId);
  }

  @Get(':policyId/rules')
  @RequirePermission('policy:read')
  listRules(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Query(new ZodValidationPipe(policyRuleQuerySchema)) query: PolicyRuleQuery,
  ) {
    return this.policies.listRules(access, auth, policyId, query);
  }

  @Post(':policyId/rules')
  @HttpCode(201)
  @RequirePermission('policy:write')
  createRule(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Body(new ZodValidationPipe(createPolicyRuleSchema)) input: CreatePolicyRuleInput,
  ) {
    return this.policies.createRule(access, auth, policyId, input);
  }

  @Patch(':policyId/rules/:ruleId')
  @RequirePermission('policy:write')
  updateRule(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Param('ruleId') ruleId: string,
    @Body(new ZodValidationPipe(updatePolicyRuleSchema)) input: UpdatePolicyRuleInput,
  ) {
    return this.policies.updateRule(access, auth, policyId, ruleId, input);
  }

  @Delete(':policyId/rules/:ruleId')
  @RequirePermission('policy:write')
  removeRule(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('policyId') policyId: string,
    @Param('ruleId') ruleId: string,
  ) {
    return this.policies.removeRule(access, auth, policyId, ruleId);
  }
}
