import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { EventQuery } from './dto/event.dto';

@Injectable()
export class EventsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: EventQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.action ? { action: query.action } : {}),
        ...(query.category ? { category: { equals: query.category, mode: 'insensitive' } } : {}),
        ...(query.ruleId ? { ruleId: query.ruleId } : {}),
        ...(query.sourceIp ? { sourceIp: query.sourceIp } : {}),
        ...(query.requestId ? { requestId: query.requestId } : {}),
        ...(query.gatewayId ? { gatewayId: query.gatewayId } : {}),
        ...(query.simulated === undefined ? {} : { simulated: query.simulated }),
        ...(query.from || query.to
          ? {
              occurredAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? {
              OR: [
                { path: { contains: query.search, mode: 'insensitive' } },
                { ruleId: { contains: query.search, mode: 'insensitive' } },
                { sourceIp: { contains: query.search, mode: 'insensitive' } },
                { country: { contains: query.search, mode: 'insensitive' } },
                { requestId: { contains: query.search, mode: 'insensitive' } },
                { gatewayId: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.securityEvent.findMany({
          where,
          orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: { website: { select: { id: true, name: true, domain: true } } },
        }),
        tx.securityEvent.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const event = await tx.securityEvent.findFirst({
        where: { id, organizationId: access.organizationId },
        include: { website: { select: { id: true, name: true, domain: true } } },
      });
      return presentValue(event, 'Security event not found');
    });
  }
}
