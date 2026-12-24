import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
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
import { userQuerySchema, type UserQuery } from './dto/user.dto';
import { UsersService } from './users.service';

@Controller('organizations/:orgId/users')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get()
  @RequirePermission('user:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(userQuerySchema)) query: UserQuery,
  ) {
    return this.users.list(access, auth, query);
  }

  @Get(':userId')
  @RequirePermission('user:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('userId') userId: string,
  ) {
    return this.users.get(access, auth, userId);
  }
}
