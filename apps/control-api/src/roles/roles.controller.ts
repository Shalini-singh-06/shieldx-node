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
  createRoleSchema,
  roleQuerySchema,
  updateRoleSchema,
  type CreateRoleInput,
  type RoleQuery,
  type UpdateRoleInput,
} from './dto/role.dto';
import { RolesService } from './roles.service';

@Controller('organizations/:orgId/roles')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class RolesController {
  constructor(private readonly roles: RolesService) {}

  @Get()
  @RequirePermission('role:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(roleQuerySchema)) query: RoleQuery,
  ) {
    return this.roles.list(access, auth, query);
  }

  @Get('permissions')
  @RequirePermission('role:read')
  permissions(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.roles.catalog(access, auth);
  }

  @Get(':roleId')
  @RequirePermission('role:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('roleId') roleId: string,
  ) {
    return this.roles.get(access, auth, roleId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('role:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createRoleSchema)) input: CreateRoleInput,
  ) {
    return this.roles.create(access, auth, input);
  }

  @Patch(':roleId')
  @RequirePermission('role:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('roleId') roleId: string,
    @Body(new ZodValidationPipe(updateRoleSchema)) input: UpdateRoleInput,
  ) {
    return this.roles.update(access, auth, roleId, input);
  }

  @Delete(':roleId')
  @RequirePermission('role:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('roleId') roleId: string,
  ) {
    return this.roles.remove(access, auth, roleId);
  }
}
