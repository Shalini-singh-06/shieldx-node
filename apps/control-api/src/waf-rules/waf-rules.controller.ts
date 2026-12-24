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
import {
  abuseRollbackSchema,
  createIpListSchema,
  createIpMetadataSchema,
  createRateLimitSchema,
  createTemporaryBlockSchema,
  createWafFalsePositiveSchema,
  createWafRuleSchema,
  ipListQuerySchema,
  ipMetadataQuerySchema,
  rateLimitQuerySchema,
  temporaryBlockQuerySchema,
  updateIpListSchema,
  updateIpMetadataSchema,
  updateRateLimitSchema,
  updateWafFalsePositiveSchema,
  updateWafRuleSchema,
  wafFalsePositiveQuerySchema,
  wafRuleQuerySchema,
  wafRuleTestSchema,
  type AbuseRollbackInput,
  type CreateIpListInput,
  type CreateIpMetadataInput,
  type CreateRateLimitInput,
  type CreateTemporaryBlockInput,
  type CreateWafFalsePositiveInput,
  type CreateWafRuleInput,
  type IpListQuery,
  type IpMetadataQuery,
  type RateLimitQuery,
  type TemporaryBlockQuery,
  type UpdateIpListInput,
  type UpdateIpMetadataInput,
  type UpdateRateLimitInput,
  type UpdateWafFalsePositiveInput,
  type UpdateWafRuleInput,
  type WafFalsePositiveQuery,
  type WafRuleQuery,
  type WafRuleTestInput,
} from './dto/waf-rule.dto';
import { WafRulesService } from './waf-rules.service';

@Controller('organizations/:orgId/waf-rules')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class WafRulesController {
  constructor(private readonly rules: WafRulesService) {}

  @Get()
  @RequirePermission('waf_rule:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(wafRuleQuerySchema)) query: WafRuleQuery,
  ) {
    return this.rules.listRules(access, auth, query);
  }

  @Get('managed')
  @RequirePermission('waf_rule:read')
  managed() {
    return this.rules.getManagedRuleset();
  }

  @Post('test')
  @RequirePermission('waf_rule:write')
  test(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(wafRuleTestSchema)) input: WafRuleTestInput,
  ) {
    return this.rules.testRule(access, auth, input);
  }

  @Get(':ruleId')
  @RequirePermission('waf_rule:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('ruleId') ruleId: string,
  ) {
    return this.rules.getRule(access, auth, ruleId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('waf_rule:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createWafRuleSchema)) input: CreateWafRuleInput,
  ) {
    return this.rules.createRule(access, auth, input);
  }

  @Patch(':ruleId')
  @RequirePermission('waf_rule:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('ruleId') ruleId: string,
    @Body(new ZodValidationPipe(updateWafRuleSchema)) input: UpdateWafRuleInput,
  ) {
    return this.rules.updateRule(access, auth, ruleId, input);
  }

  @Delete(':ruleId')
  @RequirePermission('waf_rule:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('ruleId') ruleId: string,
  ) {
    return this.rules.removeRule(access, auth, ruleId);
  }
}

@Controller('organizations/:orgId/waf-false-positives')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class WafFalsePositivesController {
  constructor(private readonly rules: WafRulesService) {}

  @Get()
  @RequirePermission('waf_rule:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(wafFalsePositiveQuerySchema)) query: WafFalsePositiveQuery,
  ) {
    return this.rules.listFalsePositives(access, auth, query);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('waf_rule:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createWafFalsePositiveSchema))
    input: CreateWafFalsePositiveInput,
  ) {
    return this.rules.createFalsePositive(access, auth, input);
  }

  @Patch(':id')
  @RequirePermission('waf_rule:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
    @Body(new ZodValidationPipe(updateWafFalsePositiveSchema))
    input: UpdateWafFalsePositiveInput,
  ) {
    return this.rules.updateFalsePositive(access, auth, id, input);
  }

  @Delete(':id')
  @RequirePermission('waf_rule:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.rules.removeFalsePositive(access, auth, id);
  }
}

@Controller('organizations/:orgId/ip-lists')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class IpListsController {
  constructor(private readonly rules: WafRulesService) {}

  @Get()
  @RequirePermission('ip_list:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(ipListQuerySchema)) query: IpListQuery,
  ) {
    return this.rules.listIps(access, auth, query);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('ip_list:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createIpListSchema)) input: CreateIpListInput,
  ) {
    return this.rules.createIp(access, auth, input);
  }

  @Patch(':ipId')
  @RequirePermission('ip_list:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('ipId') ipId: string,
    @Body(new ZodValidationPipe(updateIpListSchema)) input: UpdateIpListInput,
  ) {
    return this.rules.updateIp(access, auth, ipId, input);
  }

  @Delete(':ipId')
  @RequirePermission('ip_list:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('ipId') ipId: string,
  ) {
    return this.rules.removeIp(access, auth, ipId);
  }
}

@Controller('organizations/:orgId/rate-limits')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class RateLimitsController {
  constructor(private readonly rules: WafRulesService) {}

  @Get()
  @RequirePermission('rate_limit:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(rateLimitQuerySchema)) query: RateLimitQuery,
  ) {
    return this.rules.listRateLimits(access, auth, query);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('rate_limit:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createRateLimitSchema)) input: CreateRateLimitInput,
  ) {
    return this.rules.createRateLimit(access, auth, input);
  }

  @Patch(':rateLimitId')
  @RequirePermission('rate_limit:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('rateLimitId') rateLimitId: string,
    @Body(new ZodValidationPipe(updateRateLimitSchema)) input: UpdateRateLimitInput,
  ) {
    return this.rules.updateRateLimit(access, auth, rateLimitId, input);
  }

  @Delete(':rateLimitId')
  @RequirePermission('rate_limit:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('rateLimitId') rateLimitId: string,
  ) {
    return this.rules.removeRateLimit(access, auth, rateLimitId);
  }
}
@Controller('organizations/:orgId/temporary-blocks')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class TemporaryBlocksController {
  constructor(private readonly rules: WafRulesService) {}

  @Get()
  @RequirePermission('ip_list:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(temporaryBlockQuerySchema))
    query: TemporaryBlockQuery,
  ) {
    return this.rules.listTemporaryBlocks(access, auth, query);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('ip_list:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createTemporaryBlockSchema))
    input: CreateTemporaryBlockInput,
  ) {
    return this.rules.createTemporaryBlock(access, auth, input);
  }

  @Delete(':blockId')
  @RequirePermission('ip_list:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('blockId') blockId: string,
  ) {
    return this.rules.removeTemporaryBlock(access, auth, blockId);
  }
}

@Controller('organizations/:orgId/ip-metadata')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class IpMetadataController {
  constructor(private readonly rules: WafRulesService) {}

  @Get()
  @RequirePermission('ip_list:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(ipMetadataQuerySchema)) query: IpMetadataQuery,
  ) {
    return this.rules.listIpMetadata(access, auth, query);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('ip_list:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createIpMetadataSchema))
    input: CreateIpMetadataInput,
  ) {
    return this.rules.createIpMetadata(access, auth, input);
  }

  @Patch(':metadataId')
  @RequirePermission('ip_list:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('metadataId') metadataId: string,
    @Body(new ZodValidationPipe(updateIpMetadataSchema))
    input: UpdateIpMetadataInput,
  ) {
    return this.rules.updateIpMetadata(access, auth, metadataId, input);
  }

  @Delete(':metadataId')
  @RequirePermission('ip_list:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('metadataId') metadataId: string,
  ) {
    return this.rules.removeIpMetadata(access, auth, metadataId);
  }
}

@Controller('organizations/:orgId/abuse')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class AbuseRollbackController {
  constructor(private readonly rules: WafRulesService) {}

  @Post('rollback')
  @HttpCode(200)
  @RequirePermission('ip_list:write')
  rollback(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(abuseRollbackSchema)) input: AbuseRollbackInput,
  ) {
    return this.rules.rollbackAbuse(access, auth, input);
  }
}
