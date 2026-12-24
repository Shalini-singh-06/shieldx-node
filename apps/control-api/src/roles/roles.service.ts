import { Injectable } from '@nestjs/common';
import { Prisma, type DatabaseTransaction } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
  presentValue,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import {
  RESERVED_ROLE_KEYS,
  type CreateRoleInput,
  type RoleQuery,
  type UpdateRoleInput,
} from './dto/role.dto';

interface RoleWithPermissions {
  id: string;
  organizationId: string | null;
  key: string;
  name: string;
  description: string;
  isSystem: boolean;
  createdAt: Date;
  updatedAt: Date;
  permissions: Array<{
    permission: {
      id: string;
      key: string;
      name: string;
      description: string;
      category: string;
    };
  }>;
  _count?: { memberships: number };
}

function presentRole(role: RoleWithPermissions) {
  return {
    id: role.id,
    organizationId: role.organizationId,
    key: role.key,
    name: role.name,
    description: role.description,
    isSystem: role.isSystem,
    createdAt: role.createdAt,
    updatedAt: role.updatedAt,
    memberCount: role._count?.memberships ?? undefined,
    permissions: role.permissions.map((entry) => entry.permission.key),
    permissionDetails: role.permissions.map((entry) => entry.permission),
  };
}

@Injectable()
export class RolesService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  private async permissionIds(
    tx: DatabaseTransaction,
    keys: string[],
  ): Promise<Array<{ id: string; key: string }>> {
    const uniqueKeys = [...new Set(keys)];
    const permissions = await tx.permission.findMany({
      where: { key: { in: uniqueKeys } },
      select: { id: true, key: true },
    });
    if (permissions.length !== uniqueKeys.length) {
      const found = new Set(permissions.map((permission) => permission.key));
      throw errors.validation({
        unknownPermissions: uniqueKeys.filter((key) => !found.has(key)),
      });
    }
    return permissions;
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: RoleQuery) {
    return this.run(access, auth, async (tx) => {
      const includeSystem = query.includeSystem ?? true;
      const where: Prisma.RoleWhereInput = {
        ...(includeSystem
          ? {
              OR: [
                { organizationId: access.organizationId },
                { organizationId: null, isSystem: true },
              ],
            }
          : { organizationId: access.organizationId }),
        ...(query.search
          ? {
              AND: [
                {
                  OR: [
                    { name: { contains: query.search, mode: 'insensitive' } },
                    { key: { contains: query.search, mode: 'insensitive' } },
                  ],
                },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.role.findMany({
          where,
          orderBy: [{ isSystem: 'desc' }, { name: 'asc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            permissions: { include: { permission: true } },
            _count: { select: { memberships: true } },
          },
        }),
        tx.role.count({ where }),
      ]);
      const mapped = items.map((role) =>
        presentRole(role as unknown as RoleWithPermissions),
      );
      return { ...page(mapped, total, query) };
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const role = await tx.role.findFirst({
        where: {
          id,
          OR: [
            { organizationId: access.organizationId },
            { organizationId: null, isSystem: true },
          ],
        },
        include: {
          permissions: { include: { permission: true } },
          _count: { select: { memberships: true } },
        },
      });
      return presentRole(
        presentValue(role, 'Role not found') as unknown as RoleWithPermissions,
      );
    });
  }

  async catalog(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const permissions = await tx.permission.findMany({
        orderBy: [{ category: 'asc' }, { key: 'asc' }],
      });
      const categories = new Map<string, typeof permissions>();
      for (const permission of permissions) {
        const bucket = categories.get(permission.category) ?? [];
        bucket.push(permission);
        categories.set(permission.category, bucket);
      }
      return {
        permissions,
        categories: [...categories.entries()].map(([category, items]) => ({
          category,
          permissions: items,
        })),
      };
    });
  }

  async create(access: OrganizationAccess, auth: AuthContext, input: CreateRoleInput) {
    return this.run(access, auth, async (tx) => {
      if (RESERVED_ROLE_KEYS.has(input.key)) {
        throw errors.conflict('This role key is reserved for a system role');
      }
      const duplicate = await tx.role.findFirst({
        where: { organizationId: access.organizationId, key: input.key },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A role with this key already exists');
      }
      const permissions = await this.permissionIds(tx, input.permissions);
      const role = await tx.role.create({
        data: {
          organizationId: access.organizationId,
          key: input.key,
          name: input.name,
          description: input.description,
          isSystem: false,
        },
      });
      if (permissions.length > 0) {
        await tx.rolePermission.createMany({
          data: permissions.map((permission) => ({
            roleId: role.id,
            permissionId: permission.id,
          })),
        });
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'role.created',
        'role',
        role.id,
        { key: role.key, permissions: input.permissions },
      );
      const result = await tx.role.findUniqueOrThrow({
        where: { id: role.id },
        include: {
          permissions: { include: { permission: true } },
          _count: { select: { memberships: true } },
        },
      });
      return presentRole(result as unknown as RoleWithPermissions);
    });
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateRoleInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.role.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Role not found');
      if (existing.isSystem) {
        throw errors.forbidden('System roles cannot be modified');
      }
      const permissions =
        input.permissions === undefined
          ? null
          : await this.permissionIds(tx, input.permissions);
      await tx.role.update({
        where: { id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.description === undefined
            ? {}
            : { description: input.description }),
        },
      });
      if (permissions) {
        await tx.rolePermission.deleteMany({ where: { roleId: id } });
        if (permissions.length > 0) {
          await tx.rolePermission.createMany({
            data: permissions.map((permission) => ({
              roleId: id,
              permissionId: permission.id,
            })),
          });
        }
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'role.updated',
        'role',
        id,
        {
          fields: Object.keys(input),
          ...(input.permissions === undefined
            ? {}
            : { permissions: input.permissions }),
        },
      );
      const result = await tx.role.findUniqueOrThrow({
        where: { id },
        include: {
          permissions: { include: { permission: true } },
          _count: { select: { memberships: true } },
        },
      });
      return presentRole(result as unknown as RoleWithPermissions);
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.role.findFirst({
        where: { id, organizationId: access.organizationId },
        include: { _count: { select: { memberships: true } } },
      });
      present(existing, 'Role not found');
      if (existing.isSystem) {
        throw errors.forbidden('System roles cannot be deleted');
      }
      if (existing._count.memberships > 0) {
        throw errors.conflict('Reassign members before deleting this role');
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'role.deleted',
        'role',
        id,
        { key: existing.key },
      );
      await tx.role.delete({ where: { id } });
      return { deleted: true };
    });
  }
}
