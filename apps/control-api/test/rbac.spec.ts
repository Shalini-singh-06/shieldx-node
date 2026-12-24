import { MembershipRole } from '@shieldx/database';
import {
  canAssignRole,
  hasPermission,
  isPrivilegedRole,
  permissionsForRole,
} from '../src/rbac/permissions';

describe('RBAC permission matrix', () => {
  it('gives owners every permission', () => {
    expect(permissionsForRole(MembershipRole.OWNER)).toEqual(
      expect.arrayContaining([
        'organization:delete',
        'member:invite',
        'member:update_role',
        'billing:write',
        'session:revoke',
      ]),
    );
  });

  it('does not let viewers modify members, policies or billing', () => {
    expect(hasPermission(MembershipRole.READ_ONLY_VIEWER, 'audit:read')).toBe(true);
    expect(hasPermission(MembershipRole.READ_ONLY_VIEWER, 'member:read')).toBe(false);
    expect(hasPermission(MembershipRole.READ_ONLY_VIEWER, 'policy:write')).toBe(false);
    expect(hasPermission(MembershipRole.READ_ONLY_VIEWER, 'billing:read')).toBe(false);
  });

  it('scopes billing managers to billing and organization read', () => {
    expect(hasPermission(MembershipRole.BILLING_MANAGER, 'billing:write')).toBe(true);
    expect(hasPermission(MembershipRole.BILLING_MANAGER, 'member:read')).toBe(false);
    expect(hasPermission(MembershipRole.BILLING_MANAGER, 'security_event:read')).toBe(false);
  });

  it('limits analysts and operators appropriately', () => {
    expect(hasPermission(MembershipRole.SECURITY_ANALYST, 'policy:write')).toBe(true);
    expect(hasPermission(MembershipRole.SECURITY_ANALYST, 'member:invite')).toBe(false);
    expect(hasPermission(MembershipRole.SECURITY_OPERATOR, 'policy:write')).toBe(false);
    expect(hasPermission(MembershipRole.SECURITY_OPERATOR, 'security_event:read')).toBe(true);
  });
});

describe('privileged roles and assignment', () => {
  it('treats only owners and admins as privileged', () => {
    expect(isPrivilegedRole(MembershipRole.OWNER)).toBe(true);
    expect(isPrivilegedRole(MembershipRole.ADMIN)).toBe(true);
    expect(isPrivilegedRole(MembershipRole.SECURITY_ANALYST)).toBe(false);
    expect(isPrivilegedRole(MembershipRole.BILLING_MANAGER)).toBe(false);
  });

  it('prevents admins from granting or modifying owner roles', () => {
    expect(canAssignRole(MembershipRole.OWNER, MembershipRole.OWNER)).toBe(true);
    expect(canAssignRole(MembershipRole.ADMIN, MembershipRole.OWNER)).toBe(false);
    expect(canAssignRole(MembershipRole.ADMIN, MembershipRole.ADMIN)).toBe(true);
    expect(canAssignRole(MembershipRole.SECURITY_ANALYST, MembershipRole.READ_ONLY_VIEWER)).toBe(
      false,
    );
  });
});
