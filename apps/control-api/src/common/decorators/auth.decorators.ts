import { SetMetadata, createParamDecorator, type ExecutionContext } from '@nestjs/common';
import type { AuthContext } from '../../auth/auth.types';
import type { OrganizationAccess } from '../http/request.types';

export const IS_PUBLIC_KEY = 'shieldx:isPublic';
export const ALLOW_PARTIAL_SESSION_KEY = 'shieldx:allowPartialSession';
export const REQUIRED_PERMISSION_KEY = 'shieldx:requiredPermission';

/** Route does not require an authenticated session. */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);

/**
 * Route is reachable with a session that has not completed MFA. Only used for
 * the MFA bootstrap flow, logout, session inspection and email verification.
 */
export const AllowPartialSession = () => SetMetadata(ALLOW_PARTIAL_SESSION_KEY, true);

export const RequirePermission = (permission: string) =>
  SetMetadata(REQUIRED_PERMISSION_KEY, permission);

export const CurrentAuth = createParamDecorator(
  (_data: unknown, context: ExecutionContext): AuthContext => {
    const request = context.switchToHttp().getRequest<{ auth?: AuthContext }>();
    if (!request.auth) {
      throw new Error('CurrentAuth used on an unauthenticated route');
    }
    return request.auth;
  },
);

export const CurrentOrganization = createParamDecorator(
  (_data: unknown, context: ExecutionContext): OrganizationAccess => {
    const request = context
      .switchToHttp()
      .getRequest<{ organizationAccess?: OrganizationAccess }>();
    if (!request.organizationAccess) {
      throw new Error('CurrentOrganization used without OrganizationContextGuard');
    }
    return request.organizationAccess;
  },
);
