import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  CurrentAuth,
  CurrentOrganization,
  RequirePermission,
} from '../common/decorators/auth.decorators';
import { errors } from '../common/errors/app-exception';
import type { AuthContext } from '../auth/auth.types';
import { OrganizationContextGuard } from '../auth/guards/organization-context.guard';
import { SessionService } from '../auth/session.service';
import { PermissionsGuard } from '../rbac/permissions.guard';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { isUuid } from '../common/validation/uuid';
import {
  createOrganizationSchema,
  onboardingStepSchema,
  updateOrganizationSchema,
  type CreateOrganizationInput,
  type OnboardingStepId,
  type UpdateOrganizationInput,
} from './dto/organization.dto';
import { OrganizationsService } from './organizations.service';

@Controller('organizations')
export class OrganizationsController {
  constructor(
    private readonly organizations: OrganizationsService,
    private readonly sessions: SessionService,
  ) {}
  @Get()
  async list(@CurrentAuth() auth: AuthContext) {
    return { organizations: await this.organizations.list(auth.user.id) };
  }
  @Post()
  @HttpCode(201)
  create(@CurrentAuth() auth: AuthContext, @Body(new ZodValidationPipe(createOrganizationSchema)) input: CreateOrganizationInput) {
    return this.organizations.create(auth.user, input);
  }
  @Post(':orgId/switch')
  @HttpCode(200)
  async switch(
    @CurrentAuth() auth: AuthContext,
    @Param('orgId') orgId: string,
    @Res({ passthrough: true }) response: Response,
  ) {
    if (!isUuid(orgId)) {
      throw errors.organizationNotFound();
    }
    const result = await this.organizations.switchOrganization(auth, orgId, auth.session.id);
    this.sessions.cookies.setSession(response, result.token, result.csrfToken, result.expiresAt);
    return {
      organization: result.organization,
      role: result.role,
      permissions: result.permissions,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    };
  }
}

@Controller('organizations/:orgId')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class OrganizationScopedController {
  constructor(private readonly organizations: OrganizationsService) {}
  @Get()
  @RequirePermission('organization:read')
  get(@CurrentAuth() auth: AuthContext, @CurrentOrganization() access: OrganizationAccess) {
    return this.organizations.get(access, auth);
  }
  @Patch()
  @RequirePermission('organization:update')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(updateOrganizationSchema)) input: UpdateOrganizationInput,
  ) {
    return this.organizations.update(access, auth, input);
  }
  @Delete()
  @RequirePermission('organization:delete')
  remove(@CurrentAuth() auth: AuthContext, @CurrentOrganization() access: OrganizationAccess) {
    return this.organizations.remove(access, auth);
  }
  @Get('permissions')
  @RequirePermission('organization:read')
  permissions(@CurrentOrganization() access: OrganizationAccess) {
    return {
      role: access.role,
      permissions: this.organizations.permissionsFor(access.role),
    };
  }
  @Get('sessions')
  @RequirePermission('session:revoke')
  async listSessions(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return { sessions: await this.organizations.listSessions(access, auth) };
  }
  @Delete('sessions/:sessionId')
  @RequirePermission('session:revoke')
  revokeSession(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('sessionId') sessionId: string,
  ) {
    if (!isUuid(sessionId)) {
      throw errors.notFound('Session not found');
    }
    return this.organizations.revokeSession(access, auth, sessionId);
  }
}

@Controller('organizations/:orgId/onboarding')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class OrganizationOnboardingController {
  constructor(private readonly organizations: OrganizationsService) {}

  private parseStep(value: string): OnboardingStepId {
    const parsed = onboardingStepSchema.safeParse(value);
    if (!parsed.success) {
      throw errors.notFound('Onboarding step not found');
    }
    return parsed.data;
  }

  @Get()
  @RequirePermission('organization:read')
  state(@CurrentAuth() auth: AuthContext, @CurrentOrganization() access: OrganizationAccess) {
    return this.organizations.onboardingState(access, auth);
  }

  @Post('steps/:step/complete')
  @HttpCode(200)
  @RequirePermission('organization:update')
  completeStep(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('step') step: string,
  ) {
    return this.organizations.completeOnboardingStep(access, auth, this.parseStep(step));
  }

  @Post('steps/:step/skip')
  @HttpCode(200)
  @RequirePermission('organization:update')
  skipStep(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('step') step: string,
  ) {
    return this.organizations.skipOnboardingStep(access, auth, this.parseStep(step));
  }

  @Post('complete')
  @HttpCode(200)
  @RequirePermission('organization:update')
  complete(@CurrentAuth() auth: AuthContext, @CurrentOrganization() access: OrganizationAccess) {
    return this.organizations.finishOnboarding(access, auth);
  }
}
