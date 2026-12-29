import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { ActivityLogQuery } from './dto/activity-log.dto';

/**
 * Website activity is only what a connected source explicitly reported. The
 * service never derives an action from the status code: a 403 is not reported
 * as "blocked" unless the source stored that action, and unknown fields stay
 * null so the UI can render "Not available".
 */
@Injectable()
export class ActivityLogsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: ActivityLogQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ActivityLogWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.status === undefined ? {} : { statusCode: query.status }),
        ...(query.action ? { action: query.action } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.dataSource ? { dataSource: query.dataSource } : {}),
        ...(query.from || query.to
          ? {
              requestAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? {
              OR: [
                { requestId: { contains: query.search, mode: 'insensitive' } },
                { path: { contains: query.search, mode: 'insensitive' } },
                { sourceIp: { contains: query.search, mode: 'insensitive' } },
                { ruleId: { contains: query.search, mode: 'insensitive' } },
                { respondingService: { contains: query.search, mode: 'insensitive' } },
                { dataSource: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };

      const [items, total, sources, organization] = await Promise.all([
        tx.activityLog.findMany({
          where,
          orderBy: [{ requestAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            website: { select: { id: true, name: true, domain: true } },
            incident: {
              select: { id: true, incidentNumber: true, title: true, status: true },
            },
          },
        }),
        tx.activityLog.count({ where }),
        tx.activityLog.findMany({
          where: { organizationId: access.organizationId },
          distinct: ['dataSource'],
          select: { dataSource: true },
          orderBy: { dataSource: 'asc' },
        }),
        tx.organization.findUnique({
          where: { id: access.organizationId },
          select: { timezone: true },
        }),
      ]);

      return {
        ...page(items, total, query),
        timezone: organization?.timezone ?? 'UTC',
        dataSources: sources.map((entry) => entry.dataSource),
      };
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Activity log not found');
    return this.run(access, auth, async (tx) => {
      const log = await tx.activityLog.findFirst({
        where: { id, organizationId: access.organizationId },
        include: {
          website: { select: { id: true, name: true, domain: true } },
          incident: {
            select: { id: true, incidentNumber: true, title: true, status: true },
          },
        },
      });
      return presentValue(log, 'Activity log not found');
    });
  }
}
