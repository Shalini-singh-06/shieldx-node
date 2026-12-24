import { Body, Controller, Delete, Get, HttpCode, Param, Post, UseGuards } from '@nestjs/common';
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
  addDomainSchema,
  configureOriginSchema,
  verifyDomainSchema,
  type AddDomainInput,
  type ConfigureOriginInput,
  type VerifyDomainInput,
} from './dto/onboarding.dto';
import { OnboardingService } from './onboarding.service';

@Controller('organizations/:orgId/websites/:websiteId/onboarding')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class OnboardingController {
  constructor(private readonly onboarding: OnboardingService) {}

  @Get()
  @RequirePermission('website:read')
  status(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.getStatus(access, auth, websiteId);
  }

  @Post('start')
  @HttpCode(200)
  @RequirePermission('website:write')
  start(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.start(access, auth, websiteId);
  }

  @Post('verify-domain')
  @HttpCode(200)
  @RequirePermission('website:write')
  verifyDomain(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Body(new ZodValidationPipe(verifyDomainSchema)) input: VerifyDomainInput,
  ) {
    return this.onboarding.verifyDomain(access, auth, websiteId, input.domainId);
  }

  @Post('origin')
  @HttpCode(200)
  @RequirePermission('website:write')
  configureOrigin(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Body(new ZodValidationPipe(configureOriginSchema)) input: ConfigureOriginInput,
  ) {
    return this.onboarding.configureOrigin(access, auth, websiteId, input);
  }

  @Post('origin/verify')
  @HttpCode(200)
  @RequirePermission('website:write')
  verifyOrigin(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.verifyOrigin(access, auth, websiteId);
  }

  @Post('certificate')
  @HttpCode(200)
  @RequirePermission('website:write')
  provisionCertificate(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.provisionCertificate(access, auth, websiteId);
  }

  @Get('dns-instructions')
  @RequirePermission('website:read')
  dnsInstructions(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.getDnsInstructions(access, auth, websiteId);
  }

  @Post('traffic/verify')
  @HttpCode(200)
  @RequirePermission('website:write')
  verifyTraffic(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.verifyTraffic(access, auth, websiteId);
  }

  @Post('activate')
  @HttpCode(200)
  @RequirePermission('website:write')
  activate(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.activate(access, auth, websiteId);
  }

  @Post('suspend')
  @HttpCode(200)
  @RequirePermission('website:write')
  suspend(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.suspend(access, auth, websiteId);
  }

  @Post('resume')
  @HttpCode(200)
  @RequirePermission('website:write')
  resume(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.resume(access, auth, websiteId);
  }

  @Get('health')
  @RequirePermission('website:read')
  health(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.health(access, auth, websiteId);
  }

  @Get('proxy-status')
  @RequirePermission('website:read')
  proxyStatus(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.proxyStatus(access, auth, websiteId);
  }

  @Get('diagnostics')
  @RequirePermission('website:read')
  diagnostics(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.diagnostics(access, auth, websiteId);
  }

  @Get('domains')
  @RequirePermission('domain:read')
  listDomains(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.onboarding.listDomains(access, auth, websiteId);
  }

  @Post('domains')
  @HttpCode(201)
  @RequirePermission('domain:write')
  addDomain(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Body(new ZodValidationPipe(addDomainSchema)) input: AddDomainInput,
  ) {
    return this.onboarding.addDomain(access, auth, websiteId, input);
  }

  @Post('domains/:domainId/verify')
  @HttpCode(200)
  @RequirePermission('domain:write')
  verifyDomainById(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Param('domainId') domainId: string,
  ) {
    return this.onboarding.verifyDomain(access, auth, websiteId, domainId);
  }

  @Delete('domains/:domainId')
  @RequirePermission('domain:write')
  removeDomain(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Param('domainId') domainId: string,
  ) {
    return this.onboarding.removeDomain(access, auth, websiteId, domainId);
  }
}
