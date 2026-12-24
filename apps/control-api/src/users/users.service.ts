import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, present } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { UserQuery } from './dto/user.dto';

const userSelect = {
  id: true,
  email: true,
  displayName: true,
  platformRole: true,
  mfaEnabled: true,
  emailVerifiedAt: true,
  disabledAt: true,
  lastLoginAt: true,
  createdAt: true,
} as const;

@Injectable()
export class UsersService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: UserQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.MembershipWhereInput = {
        organizationId: access.organizationId,
        ...(query.role ? { role: query.role } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.search
          ? {
              user: {
                OR: [
                  { email: { contains: query.search, mode: 'insensitive' } },
                  { displayName: { contains: query.search, mode: 'insensitive' } },
                ],
              },
            }
          : {}),
      };
      const [rows, total] = await Promise.all([
        tx.membership.findMany({
          where,
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            user: { select: userSelect },
            roleRef: { select: { id: true, key: true, name: true } },
          },
        }),
        tx.membership.count({ where }),
      ]);
      const items = rows.map((row) => ({
        membershipId: row.id,
        role: row.role,
        roleId: row.roleId,
        roleRef: row.roleRef,
        status: row.status,
        joinedAt: row.createdAt,
        user: {
          ...row.user,
          emailVerified: row.user.emailVerifiedAt !== null,
        },
      }));
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, userId: string) {
    assertValidId(userId);
    return this.run(access, auth, async (tx) => {
      const membership = await tx.membership.findFirst({
        where: { organizationId: access.organizationId, userId },
        include: {
          user: { select: userSelect },
          roleRef: { select: { id: true, key: true, name: true } },
        },
      });
      present(membership, 'User not found');
      return {
        membershipId: membership.id,
        role: membership.role,
        roleId: membership.roleId,
        roleRef: membership.roleRef,
        status: membership.status,
        joinedAt: membership.createdAt,
        user: {
          ...membership.user,
          emailVerified: membership.user.emailVerifiedAt !== null,
        },
      };
    });
  }
}
