import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { MembershipRole, MembershipStatus } from '@shieldx/database';
import { errors } from '../../common/errors/app-exception';
import type { RequestWithAuth } from '../../common/http/request.types';
import { isUuid } from '../../common/validation/uuid';
import { DatabaseService } from '../../database/database.service';
import { isPrivilegedRole } from '../../rbac/permissions';
import { isMfaBypassEnabled } from '../mfa-policy';

/**
 * Validates that:
 *  1. the route's organizationId is a UUID,
 *  2. it matches the session's active organization (strict context),
 *  3. the authenticated user has an active membership in that organization,
 *  4. privileged members have satisfied MFA.
 *
 * The membership lookup runs inside the organization's RLS context.
 */
@Injectable()
export class OrganizationContextGuard implements CanActivate {
  constructor(private readonly database: DatabaseService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<RequestWithAuth>();
    const auth = request.auth;
    if (!auth) {
      throw errors.authenticationRequired();
    }
    const organizationId = request.params.orgId ?? request.params.organizationId;
    if (typeof organizationId !== 'string' || !isUuid(organizationId)) {
      throw errors.organizationNotFound();
    }
    if (auth.session.activeOrganizationId !== organizationId) {
      throw errors.contextMismatch();
    }

    const membership = await this.database.withOrganization(
      organizationId,
      auth.user.id,
      (tx) =>
        tx.membership.findUnique({
          where: {
            organizationId_userId: {
              organizationId,
              userId: auth.user.id,
            },
          },
          include: { organization: { select: { slug: true } } },
        }),
    );

    if (!membership) {
      throw errors.organizationNotFound();
    }
    if (membership.status !== MembershipStatus.ACTIVE) {
      throw errors.membershipSuspended();
    }
    if (
      !isMfaBypassEnabled() &&
      isPrivilegedRole(membership.role) &&
      (!auth.user.mfaEnabled || !auth.session.mfaVerified)
    ) {
      throw errors.mfaRequired();
    }

    request.organizationAccess = {
      organizationId,
      organizationSlug: membership.organization.slug,
      membershipId: membership.id,
      role: membership.role as MembershipRole,
    };
    return true;
  }
}
