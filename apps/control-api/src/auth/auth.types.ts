import type { MembershipRole } from '@shieldx/database';

export interface AuthSession {
  id: string;
  userId: string;
  activeOrganizationId: string | null;
  mfaVerified: boolean;
  csrfHash: string;
  expiresAt: Date;
  lastUsedAt: Date;
}

export interface AuthenticatedUser {
  id: string;
  email: string;
  displayName: string;
  platformRole: string | null;
  mfaEnabled: boolean;
  emailVerifiedAt: Date | null;
}

export interface AuthContext {
  user: AuthenticatedUser;
  session: AuthSession;
  ipAddress: string | null;
  userAgent: string | null;
}

export interface OrganizationAccess {
  organizationId: string;
  membershipId: string;
  role: MembershipRole;
}
