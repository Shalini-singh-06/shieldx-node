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
  createOriginSchema,
  originQuerySchema,
  updateOriginSchema,
  type CreateOriginInput,
  type OriginQuery,
  type UpdateOriginInput,
} from './dto/origin.dto';
import { OriginsService } from './origins.service';

@Controller('organizations/:orgId/origins')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class OriginsController {
  constructor(private readonly origins: OriginsService) {}

  @Get()
  @RequirePermission('origin:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(originQuerySchema)) query: OriginQuery,
  ) {
    return this.origins.list(access, auth, query);
  }

  @Get(':originId')
  @RequirePermission('origin:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('originId') originId: string,
  ) {
    return this.origins.get(access, auth, originId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('origin:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createOriginSchema)) input: CreateOriginInput,
  ) {
    return this.origins.create(access, auth, input);
  }

  @Patch(':originId')
  @RequirePermission('origin:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('originId') originId: string,
    @Body(new ZodValidationPipe(updateOriginSchema)) input: UpdateOriginInput,
  ) {
    return this.origins.update(access, auth, originId, input);
  }

  @Delete(':originId')
  @RequirePermission('origin:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('originId') originId: string,
  ) {
    return this.origins.remove(access, auth, originId);
  }
}
