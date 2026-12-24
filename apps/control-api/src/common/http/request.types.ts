import type { MembershipRole } from '@shieldx/database';
import type { Request } from 'express';
import type { AuthContext } from '../../auth/auth.types';

export interface OrganizationAccess {
  organizationId: string;
  organizationSlug: string;
  membershipId: string;
  role: MembershipRole;
}

export interface RequestWithAuth extends Request {
  auth?: AuthContext;
  organizationAccess?: OrganizationAccess;
}
