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
import { MembershipRole } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { OrganizationContextGuard } from '../auth/guards/organization-context.guard';
import {
  CurrentAuth,
  CurrentOrganization,
  RequirePermission,
} from '../common/decorators/auth.decorators';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { isUuid } from '../common/validation/uuid';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import {
  inviteMemberSchema,
  paginationSchema,
  updateMemberSchema,
  type InviteMemberInput,
} from '../organizations/dto/organization.dto';
import { OrganizationsService } from '../organizations/organizations.service';
import { PermissionsGuard } from '../rbac/permissions.guard';

@Controller('organizations/:orgId/members')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class MembersController {
  constructor(private readonly organizations: OrganizationsService) {}

  @Get()
  @RequirePermission('member:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(paginationSchema)) query: { limit: number; offset: number },
  ) {
    return this.organizations.listMembers(access, auth, query.limit, query.offset);
  }

  @Patch(':membershipId')
  @RequirePermission('member:update_role')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('membershipId') membershipId: string,
    @Body(new ZodValidationPipe(updateMemberSchema)) input: { role: MembershipRole },
  ) {
    if (!isUuid(membershipId)) {
      throw errors.notFound('Membership not found');
    }
    return this.organizations.updateMemberRole(access, auth, membershipId, input.role);
  }

  @Delete(':membershipId')
  @RequirePermission('member:remove')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('membershipId') membershipId: string,
  ) {
    if (!isUuid(membershipId)) {
      throw errors.notFound('Membership not found');
    }
    return this.organizations.removeMember(access, auth, membershipId);
  }
}

@Controller('organizations/:orgId/invitations')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class InvitationsController {
  constructor(private readonly organizations: OrganizationsService) {}

  @Get()
  @RequirePermission('invitation:read')
  async list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return { invitations: await this.organizations.listInvitations(access, auth) };
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('member:invite')
  invite(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(inviteMemberSchema)) input: InviteMemberInput,
  ) {
    return this.organizations.invite(access, auth, input);
  }

  @Delete(':invitationId')
  @RequirePermission('invitation:revoke')
  revoke(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('invitationId') invitationId: string,
  ) {
    if (!isUuid(invitationId)) {
      throw errors.notFound('Invitation not found');
    }
    return this.organizations.revokeInvitation(access, auth, invitationId);
  }
}
