import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { MembershipRole, MembershipStatus } from '@shieldx/database';
import {
  ALLOW_PARTIAL_SESSION_KEY,
  IS_PUBLIC_KEY,
} from '../../common/decorators/auth.decorators';
import { errors } from '../../common/errors/app-exception';
import type { RequestWithAuth } from '../../common/http/request.types';
import { DatabaseService } from '../../database/database.service';
import { isMfaBypassEnabled } from '../mfa-policy';

const PRIVILEGED_ROLES: MembershipRole[] = [MembershipRole.OWNER, MembershipRole.ADMIN];

/**
 * Enforces MFA for platform super admins and for users holding a privileged
 * organization role. Partial sessions are only accepted by routes explicitly
 * marked with @AllowPartialSession (MFA bootstrap, logout, /auth/me).
 */
@Injectable()
export class MfaEnforcementGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly database: DatabaseService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) {
      return true;
    }
    if (this.reflector.getAllAndOverride<boolean>(ALLOW_PARTIAL_SESSION_KEY, targets)) {
      return true;
    }

    const request = context.switchToHttp().getRequest<RequestWithAuth>();
    const auth = request.auth;
    if (!auth) {
      throw errors.authenticationRequired();
    }

    const privileged = await this.isPrivileged(auth.user.id, auth.user.platformRole);
    if (!privileged || isMfaBypassEnabled()) {
      return true;
    }
    if (!auth.user.mfaEnabled || !auth.session.mfaVerified) {
      throw errors.mfaRequired();
    }
    return true;
  }

  private async isPrivileged(userId: string, platformRole: string | null): Promise<boolean> {
    if (platformRole) {
      return true;
    }
    const membership = await this.database.withUser(userId, (tx) =>
      tx.membership.findFirst({
        where: {
          userId,
          status: MembershipStatus.ACTIVE,
          role: { in: PRIVILEGED_ROLES },
        },
        select: { id: true },
      }),
    );
    return membership !== null;
  }
}
