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
  createWebsiteSchema,
  updateWebsiteSchema,
  websiteQuerySchema,
  type CreateWebsiteInput,
  type UpdateWebsiteInput,
  type WebsiteQuery,
} from './dto/website.dto';
import { WebsitesService } from './websites.service';

@Controller('organizations/:orgId/websites')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class WebsitesController {
  constructor(private readonly websites: WebsitesService) {}

  @Get()
  @RequirePermission('website:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(websiteQuerySchema)) query: WebsiteQuery,
  ) {
    return this.websites.list(access, auth, query);
  }

  @Get(':websiteId')
  @RequirePermission('website:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.websites.get(access, auth, websiteId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('website:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createWebsiteSchema)) input: CreateWebsiteInput,
  ) {
    return this.websites.create(access, auth, input);
  }

  @Patch(':websiteId')
  @RequirePermission('website:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
    @Body(new ZodValidationPipe(updateWebsiteSchema)) input: UpdateWebsiteInput,
  ) {
    return this.websites.update(access, auth, websiteId, input);
  }

  @Delete(':websiteId')
  @RequirePermission('website:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('websiteId') websiteId: string,
  ) {
    return this.websites.remove(access, auth, websiteId);
  }
}
