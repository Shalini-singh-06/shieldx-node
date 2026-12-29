import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { resolveActivityRange } from './activity-range';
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
      const organization = await tx.organization.findUnique({
        where: { id: access.organizationId },
        select: { timezone: true },
      });
      const timezone = organization?.timezone ?? 'UTC';
      const preset = query.range ? resolveActivityRange(query.range, timezone) : null;
      const from = query.from ?? preset?.from;
      const to = query.to ?? preset?.to;

      const where: Prisma.ActivityLogWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.status === undefined ? {} : { statusCode: query.status }),
        ...(query.action ? { action: query.action } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.method
          ? { method: { equals: query.method, mode: 'insensitive' } }
          : {}),
        ...(query.respondingService
          ? {
              respondingService: {
                equals: query.respondingService,
                mode: 'insensitive',
              },
            }
          : {}),
        ...(query.dataSource ? { dataSource: query.dataSource } : {}),
        ...(from || to
          ? {
              requestAt: {
                ...(from ? { gte: from } : {}),
                ...(to ? { lte: to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? {
              OR: [
                { requestId: { contains: query.search, mode: 'insensitive' } },
                { eventId: { contains: query.search, mode: 'insensitive' } },
                { path: { contains: query.search, mode: 'insensitive' } },
                { sourceIp: { contains: query.search, mode: 'insensitive' } },
                { ruleId: { contains: query.search, mode: 'insensitive' } },
                {
                  respondingService: {
                    contains: query.search,
                    mode: 'insensitive',
                  },
                },
                { dataSource: { contains: query.search, mode: 'insensitive' } },
                {
                  website: {
                    is: {
                      OR: [
                        { name: { contains: query.search, mode: 'insensitive' } },
                        { domain: { contains: query.search, mode: 'insensitive' } },
                      ],
                    },
                  },
                },
              ],
            }
          : {}),
      };

      const [items, total, sources, methods, services] = await Promise.all([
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
        tx.activityLog.findMany({
          where: { organizationId: access.organizationId, method: { not: '' } },
          distinct: ['method'],
          select: { method: true },
          orderBy: { method: 'asc' },
        }),
        tx.activityLog.findMany({
          where: {
            organizationId: access.organizationId,
            respondingService: { not: null },
          },
          distinct: ['respondingService'],
          select: { respondingService: true },
          orderBy: { respondingService: 'asc' },
        }),
      ]);

      return {
        ...page(items, total, query),
        timezone,
        dataSources: sources.map((entry) => entry.dataSource),
        methods: methods.map((entry) => entry.method),
        respondingServices: services
          .map((entry) => entry.respondingService)
          .filter((value): value is string => Boolean(value)),
      };
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Activity log not found');
    return this.run(access, auth, async (tx) => {
      const log = presentValue(
        await tx.activityLog.findFirst({
          where: { id, organizationId: access.organizationId },
          include: {
            website: { select: { id: true, name: true, domain: true } },
            incident: {
              select: { id: true, incidentNumber: true, title: true, status: true },
            },
          },
        }),
        'Activity log not found',
      );

      const eventId = log.eventId ?? metadataEventId(log.metadata);
      const securityEvent = eventId
        ? await tx.securityEvent.findFirst({
            where: { organizationId: access.organizationId, eventId },
            select: {
              id: true,
              eventId: true,
              occurredAt: true,
              receivedAt: true,
              gatewayId: true,
              requestId: true,
              sourceIp: true,
              method: true,
              path: true,
              statusCode: true,
              ruleId: true,
              category: true,
              severity: true,
              action: true,
              metadata: true,
            },
          })
        : null;

      return { ...log, securityEvent };
    });
  }
}

function metadataEventId(metadata: Prisma.JsonValue): string | null {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    return null;
  }
  const value = (metadata as Prisma.JsonObject).eventId;
  return typeof value === 'string' && value.length > 0 ? value : null;
}
