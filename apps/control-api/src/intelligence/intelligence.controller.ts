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
  botExceptionQuerySchema,
  botExceptionSchema,
  botPolicyQuerySchema,
  botSourceQuerySchema,
  createBotPolicySchema,
  createBotSourceSchema,
  createThreatFeedSchema,
  createThreatIndicatorSchema,
  investigationQuerySchema,
  reputationQuerySchema,
  threatFeedQuerySchema,
  threatIndicatorQuerySchema,
  updateBotExceptionSchema,
  updateBotPolicySchema,
  updateBotSourceSchema,
  updateThreatFeedSchema,
  updateThreatIndicatorSchema,
  type BotExceptionQuery,
  type BotPolicyQuery,
  type BotSourceQuery,
  type CreateBotExceptionInput,
  type CreateBotPolicyInput,
  type CreateBotSourceInput,
  type CreateThreatFeedInput,
  type CreateThreatIndicatorInput,
  type InvestigationQuery,
  type ReputationQuery,
  type ThreatFeedQuery,
  type ThreatIndicatorQuery,
  type UpdateBotExceptionInput,
  type UpdateBotPolicyInput,
  type UpdateBotSourceInput,
  type UpdateThreatFeedInput,
  type UpdateThreatIndicatorInput,
} from './dto/intelligence.dto';
import { IntelligenceService } from './intelligence.service';

@Controller('organizations/:orgId/intelligence')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class IntelligenceController {
  constructor(private readonly intelligence: IntelligenceService) {}

  // ---------------------------------------------------------------- overview
  @Get('overview')
  @RequirePermission('bot:read')
  async overview(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    const [freshness, bots, feeds] = await Promise.all([
      this.intelligence.feedFreshness(access, auth),
      this.intelligence.listBotPolicies(access, auth, {
        limit: 5,
        offset: 0,
      } as BotPolicyQuery),
      this.intelligence.listThreatFeeds(access, auth, {
        limit: 5,
        offset: 0,
      } as ThreatFeedQuery),
    ]);
    return {
      bot: {
        totalPolicies: bots.total,
        recentPolicies: bots.items,
      },
      threat: {
        staleFeeds: freshness.staleCount,
        totalFeeds: freshness.total,
        recentFeeds: feeds.items,
      },
      freshness,
      simulated: true,
    };
  }

  // --------------------------------------------------------------- bot rules
  @Get('bot-policies')
  @RequirePermission('bot:read')
  listBotPolicies(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(botPolicyQuerySchema)) query: BotPolicyQuery,
  ) {
    return this.intelligence.listBotPolicies(access, auth, query);
  }

  @Post('bot-policies')
  @HttpCode(201)
  @RequirePermission('bot:write')
  createBotPolicy(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createBotPolicySchema)) input: CreateBotPolicyInput,
  ) {
    return this.intelligence.createBotPolicy(access, auth, input);
  }

  @Patch('bot-policies/:id')
  @RequirePermission('bot:write')
  updateBotPolicy(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
    @Body(new ZodValidationPipe(updateBotPolicySchema)) input: UpdateBotPolicyInput,
  ) {
    return this.intelligence.updateBotPolicy(access, auth, id, input);
  }

  @Delete('bot-policies/:id')
  @RequirePermission('bot:write')
  deleteBotPolicy(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.intelligence.deleteBotPolicy(access, auth, id);
  }

  // ------------------------------------------------------------- bot sources
  @Get('bot-sources')
  @RequirePermission('bot:read')
  listBotSources(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(botSourceQuerySchema)) query: BotSourceQuery,
  ) {
    return this.intelligence.listBotSources(access, auth, query);
  }

  @Post('bot-sources')
  @HttpCode(201)
  @RequirePermission('bot:write')
  createBotSource(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createBotSourceSchema)) input: CreateBotSourceInput,
  ) {
    return this.intelligence.createBotSource(access, auth, input);
  }

  @Patch('bot-sources/:id')
  @RequirePermission('bot:write')
  updateBotSource(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
    @Body(new ZodValidationPipe(updateBotSourceSchema)) input: UpdateBotSourceInput,
  ) {
    return this.intelligence.updateBotSource(access, auth, id, input);
  }

  @Delete('bot-sources/:id')
  @RequirePermission('bot:write')
  deleteBotSource(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.intelligence.deleteBotSource(access, auth, id);
  }

  // ----------------------------------------------------------- bot exceptions
  @Get('bot-exceptions')
  @RequirePermission('bot:read')
  listBotExceptions(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(botExceptionQuerySchema)) query: BotExceptionQuery,
  ) {
    return this.intelligence.listBotExceptions(access, auth, query);
  }

  @Post('bot-exceptions')
  @HttpCode(201)
  @RequirePermission('bot:write')
  createBotException(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(botExceptionSchema)) input: CreateBotExceptionInput,
  ) {
    return this.intelligence.createBotException(access, auth, input);
  }

  @Patch('bot-exceptions/:id')
  @RequirePermission('bot:write')
  updateBotException(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
    @Body(new ZodValidationPipe(updateBotExceptionSchema)) input: UpdateBotExceptionInput,
  ) {
    return this.intelligence.updateBotException(access, auth, id, input);
  }

  @Delete('bot-exceptions/:id')
  @RequirePermission('bot:write')
  deleteBotException(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.intelligence.deleteBotException(access, auth, id);
  }

  // ------------------------------------------------------------ threat feeds
  @Get('threat-feeds')
  @RequirePermission('threat_intel:read')
  listThreatFeeds(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(threatFeedQuerySchema)) query: ThreatFeedQuery,
  ) {
    return this.intelligence.listThreatFeeds(access, auth, query);
  }

  @Get('feed-freshness')
  @RequirePermission('threat_intel:read')
  feedFreshness(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.intelligence.feedFreshness(access, auth);
  }

  @Post('threat-feeds')
  @HttpCode(201)
  @RequirePermission('threat_intel:write')
  createThreatFeed(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createThreatFeedSchema)) input: CreateThreatFeedInput,
  ) {
    return this.intelligence.createThreatFeed(access, auth, input);
  }

  @Patch('threat-feeds/:id')
  @RequirePermission('threat_intel:write')
  updateThreatFeed(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
    @Body(new ZodValidationPipe(updateThreatFeedSchema)) input: UpdateThreatFeedInput,
  ) {
    return this.intelligence.updateThreatFeed(access, auth, id, input);
  }

  @Post('threat-feeds/:id/refresh')
  @HttpCode(200)
  @RequirePermission('threat_intel:write')
  refreshThreatFeed(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.intelligence.refreshThreatFeed(access, auth, id);
  }

  @Delete('threat-feeds/:id')
  @RequirePermission('threat_intel:write')
  deleteThreatFeed(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.intelligence.deleteThreatFeed(access, auth, id);
  }

  // ------------------------------------------------------- threat indicators
  @Get('threat-indicators')
  @RequirePermission('threat_intel:read')
  listThreatIndicators(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(threatIndicatorQuerySchema)) query: ThreatIndicatorQuery,
  ) {
    return this.intelligence.listThreatIndicators(access, auth, query);
  }

  @Post('threat-indicators')
  @HttpCode(201)
  @RequirePermission('threat_intel:write')
  createThreatIndicator(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createThreatIndicatorSchema)) input: CreateThreatIndicatorInput,
  ) {
    return this.intelligence.createThreatIndicator(access, auth, input);
  }

  @Patch('threat-indicators/:id')
  @RequirePermission('threat_intel:write')
  updateThreatIndicator(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
    @Body(new ZodValidationPipe(updateThreatIndicatorSchema)) input: UpdateThreatIndicatorInput,
  ) {
    return this.intelligence.updateThreatIndicator(access, auth, id, input);
  }

  @Delete('threat-indicators/:id')
  @RequirePermission('threat_intel:write')
  deleteThreatIndicator(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('id') id: string,
  ) {
    return this.intelligence.deleteThreatIndicator(access, auth, id);
  }

  // ------------------------------------------------------------- reputation
  @Get('reputation')
  @RequirePermission('threat_intel:read')
  reputation(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(reputationQuerySchema)) query: ReputationQuery,
  ) {
    return this.intelligence.reputation(access, auth, query);
  }

  // ---------------------------------------------------------- investigations
  @Get('investigations')
  @RequirePermission('security_event:read')
  investigateByIndicator(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(investigationQuerySchema)) query: InvestigationQuery,
  ) {
    return this.intelligence.investigateByIndicator(access, auth, query);
  }

  @Get('investigations/:eventId')
  @RequirePermission('security_event:read')
  investigate(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('eventId') eventId: string,
    @Query(new ZodValidationPipe(investigationQuerySchema)) query: InvestigationQuery,
  ) {
    return this.intelligence.investigate(access, auth, eventId, query);
  }
}
