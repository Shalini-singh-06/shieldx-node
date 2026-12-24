import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { AnalyticsLiveQuery, AnalyticsRange } from './dto/analytics.dto';

interface TimeseriesRow {
  day: Date;
  total: number;
  blocked: number;
  challenged: number;
}

interface LiveBucketRow {
  minute: Date;
  total: number;
  blocked: number;
  challenged: number;
}

@Injectable()
export class AnalyticsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  private resolveRange(query: AnalyticsRange): { from: Date; to: Date } {
    const to = query.to ?? new Date();
    const from =
      query.from ??
      new Date(to.getTime() - query.days * 24 * 60 * 60 * 1000);
    return { from, to };
  }

  async overview(access: OrganizationAccess, auth: AuthContext, query: AnalyticsRange) {
    const { from, to } = this.resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const where: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        occurredAt: { gte: from, lte: to },
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
      };

      const [
        actions,
        severities,
        categories,
        rules,
        countries,
        simulatedCount,
        incidents,
        websites,
      ] = await Promise.all([
        tx.securityEvent.groupBy({
          by: ['action'],
          where,
          _count: { _all: true },
        }),
        tx.securityEvent.groupBy({
          by: ['severity'],
          where,
          _count: { _all: true },
        }),
        tx.securityEvent.groupBy({
          by: ['category'],
          where,
          _count: { _all: true },
          orderBy: { _count: { category: 'desc' } },
          take: 10,
        }),
        tx.securityEvent.groupBy({
          by: ['ruleId'],
          where,
          _count: { _all: true },
          orderBy: { _count: { ruleId: 'desc' } },
          take: 10,
        }),
        tx.securityEvent.groupBy({
          by: ['country'],
          where,
          _count: { _all: true },
          orderBy: { _count: { country: 'desc' } },
          take: 10,
        }),
        tx.securityEvent.count({ where: { ...where, simulated: true } }),
        tx.incident.groupBy({
          by: ['status'],
          where: {
            organizationId: access.organizationId,
            ...(query.websiteId ? { websiteId: query.websiteId } : {}),
          },
          _count: { _all: true },
        }),
        tx.website.groupBy({
          by: ['status'],
          where: { organizationId: access.organizationId },
          _count: { _all: true },
        }),
      ]);

      const actionCounts = Object.fromEntries(
        actions.map((row) => [row.action, row._count._all]),
      ) as Record<string, number>;
      const severityCounts = Object.fromEntries(
        severities.map((row) => [row.severity, row._count._all]),
      ) as Record<string, number>;
      const totalEvents = actions.reduce((sum, row) => sum + row._count._all, 0);

      return {
        range: { from, to },
        source: 'database',
        note:
          'All figures are aggregated from stored security events for this organization. Simulated events are counted separately and are never presented as live traffic.',
        events: {
          total: totalEvents,
          simulated: simulatedCount,
          observed: totalEvents - simulatedCount,
          byAction: actionCounts,
          bySeverity: severityCounts,
          topCategories: categories.map((row) => ({
            category: row.category,
            count: row._count._all,
          })),
          topRules: rules.map((row) => ({
            ruleId: row.ruleId,
            count: row._count._all,
          })),
          topCountries: countries.map((row) => ({
            country: row.country,
            count: row._count._all,
          })),
        },
        incidents: Object.fromEntries(
          incidents.map((row) => [row.status, row._count._all]),
        ),
        websites: Object.fromEntries(
          websites.map((row) => [row.status, row._count._all]),
        ),
      };
    });
  }

  async timeseries(access: OrganizationAccess, auth: AuthContext, query: AnalyticsRange) {
    const { from, to } = this.resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const websiteFilter = query.websiteId
        ? Prisma.sql`AND "websiteId" = ${query.websiteId}::uuid`
        : Prisma.empty;
      const rows = await tx.$queryRaw<TimeseriesRow[]>(Prisma.sql`
        SELECT date_trunc('day', "occurredAt") AS day,
               count(*)::int AS total,
               count(*) FILTER (WHERE "action" = 'BLOCK')::int AS blocked,
               count(*) FILTER (WHERE "action" = 'CHALLENGE')::int AS challenged
        FROM "security_events"
        WHERE "organizationId" = ${access.organizationId}::uuid
          AND "occurredAt" >= ${from}
          AND "occurredAt" <= ${to}
          ${websiteFilter}
        GROUP BY 1
        ORDER BY 1 ASC
      `);
      return {
        range: { from, to },
        buckets: rows.map((row) => ({
          day: row.day,
          total: Number(row.total),
          blocked: Number(row.blocked),
          challenged: Number(row.challenged),
        })),
      };
    });
  }

  /**
   * Returns stored-event metrics for a short recent window. The dashboard polls
   * this endpoint to show nearly real-time figures; events that arrive after a
   * poll simply appear in the next one. Nothing here is synthesized: when no
   * events exist the counters are zero and `latestEventAt` is null.
   */
  async live(access: OrganizationAccess, auth: AuthContext, query: AnalyticsLiveQuery) {
    const to = new Date();
    const from = new Date(to.getTime() - query.windowMinutes * 60_000);
    return this.run(access, auth, async (tx) => {
      const where: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        occurredAt: { gte: from, lte: to },
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
      };
      const websiteFilter = query.websiteId
        ? Prisma.sql`AND "websiteId" = ${query.websiteId}::uuid`
        : Prisma.empty;

      const [
        actions,
        severities,
        categories,
        rules,
        simulatedCount,
        latest,
        buckets,
      ] = await Promise.all([
        tx.securityEvent.groupBy({
          by: ['action'],
          where,
          _count: { _all: true },
        }),
        tx.securityEvent.groupBy({
          by: ['severity'],
          where,
          _count: { _all: true },
        }),
        tx.securityEvent.groupBy({
          by: ['category'],
          where,
          _count: { _all: true },
          orderBy: { _count: { category: 'desc' } },
          take: 5,
        }),
        tx.securityEvent.groupBy({
          by: ['ruleId'],
          where,
          _count: { _all: true },
          orderBy: { _count: { ruleId: 'desc' } },
          take: 5,
        }),
        tx.securityEvent.count({ where: { ...where, simulated: true } }),
        tx.securityEvent.aggregate({ where, _max: { occurredAt: true } }),
        tx.$queryRaw<LiveBucketRow[]>(Prisma.sql`
          SELECT date_trunc('minute', "occurredAt") AS minute,
                 count(*)::int AS total,
                 count(*) FILTER (WHERE "action" = 'BLOCK')::int AS blocked,
                 count(*) FILTER (WHERE "action" = 'CHALLENGE')::int AS challenged
          FROM "security_events"
          WHERE "organizationId" = ${access.organizationId}::uuid
            AND "occurredAt" >= ${from}
            AND "occurredAt" <= ${to}
            ${websiteFilter}
          GROUP BY 1
          ORDER BY 1 ASC
        `),
      ]);

      const actionCounts = Object.fromEntries(
        actions.map((row) => [row.action, row._count._all]),
      ) as Record<string, number>;
      const severityCounts = Object.fromEntries(
        severities.map((row) => [row.severity, row._count._all]),
      ) as Record<string, number>;
      const totalEvents = actions.reduce((sum, row) => sum + row._count._all, 0);

      return {
        window: { from, to, minutes: query.windowMinutes },
        generatedAt: new Date(),
        source: 'database',
        latestEventAt: latest._max.occurredAt ?? null,
        note:
          'Live figures are aggregated from security events already stored for this organization. ' +
          'Simulated events are counted separately and are never presented as observed traffic.',
        events: {
          total: totalEvents,
          simulated: simulatedCount,
          observed: totalEvents - simulatedCount,
          byAction: actionCounts,
          bySeverity: severityCounts,
          topCategories: categories.map((row) => ({
            category: row.category,
            count: row._count._all,
          })),
          topRules: rules.map((row) => ({
            ruleId: row.ruleId,
            count: row._count._all,
          })),
        },
        buckets: buckets.map((row) => ({
          minute: row.minute,
          total: Number(row.total),
          blocked: Number(row.blocked),
          challenged: Number(row.challenged),
        })),
      };
    });
  }

  async byWebsite(access: OrganizationAccess, auth: AuthContext, query: AnalyticsRange) {
    const { from, to } = this.resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const events = await tx.securityEvent.groupBy({
        by: ['websiteId'],
        where: {
          organizationId: access.organizationId,
          occurredAt: { gte: from, lte: to },
        },
        _count: { _all: true },
      });
      const websites = await tx.website.findMany({
        where: { organizationId: access.organizationId },
        select: { id: true, name: true, domain: true, status: true },
      });
      const byId = new Map(websites.map((website) => [website.id, website]));
      return {
        range: { from, to },
        items: events
          .map((row) => ({
            websiteId: row.websiteId,
            website: row.websiteId ? byId.get(row.websiteId) ?? null : null,
            eventCount: row._count._all,
          }))
          .sort((a, b) => b.eventCount - a.eventCount),
      };
    });
  }
}
