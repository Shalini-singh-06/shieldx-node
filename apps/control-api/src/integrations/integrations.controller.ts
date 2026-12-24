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
  createIntegrationSchema,
  integrationQuerySchema,
  updateIntegrationSchema,
  type CreateIntegrationInput,
  type IntegrationQuery,
  type UpdateIntegrationInput,
} from './dto/integration.dto';
import { IntegrationsService } from './integrations.service';

@Controller('organizations/:orgId/integrations')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class IntegrationsController {
  constructor(private readonly integrations: IntegrationsService) {}

  @Get()
  @RequirePermission('integration:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(integrationQuerySchema)) query: IntegrationQuery,
  ) {
    return this.integrations.list(access, auth, query);
  }

  @Get(':integrationId')
  @RequirePermission('integration:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('integrationId') integrationId: string,
  ) {
    return this.integrations.get(access, auth, integrationId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('integration:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createIntegrationSchema)) input: CreateIntegrationInput,
  ) {
    return this.integrations.create(access, auth, input);
  }

  @Patch(':integrationId')
  @RequirePermission('integration:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('integrationId') integrationId: string,
    @Body(new ZodValidationPipe(updateIntegrationSchema)) input: UpdateIntegrationInput,
  ) {
    return this.integrations.update(access, auth, integrationId, input);
  }

  @Delete(':integrationId')
  @RequirePermission('integration:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('integrationId') integrationId: string,
  ) {
    return this.integrations.remove(access, auth, integrationId);
  }
}
