import { Prisma } from '@shieldx/database';
import { resolveActivityRange } from './activity-range';
import type { ActivityLogQuery } from './dto/activity-log.dto';

export interface ActivityWindow {
  from?: Date;
  to?: Date;
}

/**
 * Resolves the request-time window once so list, summary and export always
 * cover exactly the same records. Explicit `from`/`to` values win over a preset.
 */
export function resolveActivityWindow(
  query: Pick<ActivityLogQuery, 'range' | 'from' | 'to'>,
  timeZone: string,
  now: Date = new Date(),
): ActivityWindow {
  const preset = query.range ? resolveActivityRange(query.range, timeZone, now) : null;
  return {
    from: query.from ?? preset?.from,
    to: query.to ?? preset?.to,
  };
}

/**
 * The single filter builder shared by the list, CSV export and summary
 * endpoints. Keeping one implementation means an export can never include rows
 * the table is hiding, and a summary can never count a different population.
 */
export function buildActivityWhere(
  organizationId: string,
  query: ActivityLogQuery,
  timeZone: string,
  now: Date = new Date(),
): Prisma.ActivityLogWhereInput {
  const { from, to } = resolveActivityWindow(query, timeZone, now);
  return {
    organizationId,
    ...(query.websiteId ? { websiteId: query.websiteId } : {}),
    ...(query.status === undefined ? {} : { statusCode: query.status }),
    ...(query.action ? { action: query.action } : {}),
    ...(query.severity ? { severity: query.severity } : {}),
    ...(query.method ? { method: { equals: query.method, mode: 'insensitive' } } : {}),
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
}
