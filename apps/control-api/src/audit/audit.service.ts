import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { AuditQuery } from './dto/audit.dto';

@Injectable()
export class AuditService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: AuditQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.AuditLogWhereInput = {
        organizationId: access.organizationId,
        ...(query.action
          ? { action: { contains: query.action, mode: 'insensitive' } }
          : {}),
        ...(query.resourceType
          ? { resourceType: { contains: query.resourceType, mode: 'insensitive' } }
          : {}),
        ...(query.resourceId ? { resourceId: query.resourceId } : {}),
        ...(query.actorId ? { actorId: query.actorId } : {}),
        ...(query.from || query.to
          ? {
              createdAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? {
              OR: [
                { action: { contains: query.search, mode: 'insensitive' } },
                { resourceType: { contains: query.search, mode: 'insensitive' } },
                { resourceId: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [rows, total] = await Promise.all([
        tx.auditLog.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            actor: { select: { id: true, email: true, displayName: true } },
          },
        }),
        tx.auditLog.count({ where }),
      ]);
      return {
        total,
        limit: query.limit,
        offset: query.offset,
        logs: rows,
      };
    });
  }
}
