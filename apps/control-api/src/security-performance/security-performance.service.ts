import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type {
  PerformanceComparisonQuery,
  PerformanceQuery,
  SlowRequestQuery,
} from './dto/security-performance.dto';

const PRESET_MS: Record<Exclude<PerformanceQuery['range'], 'custom'>, number> = {
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

/** Minimum measured requests before a percentage change is published. */
const MIN_COMPARISON_SAMPLES = 5;

const GATEWAY_ERROR_DEFINITION =
  'Gateway error rate is the share of observed requests that returned an HTTP 5xx response. ' +
  'It is a response-outcome signal, not a measurement of gateway processing failures. ' +
  'Gateway ingest failures are reported separately from gateway telemetry.';

interface Range {
  from: Date;
  to: Date;
}

interface AggregateRow {
  total: number;
  measured: number;
  avgMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  p99Ms: number | null;
  errors: number;
  clientErrors: number;
  success: number;
  firstSeenAt: Date | null;
  lastSeenAt: Date | null;
}

interface GroupedAggregateRow extends AggregateRow {
  key: string | null;
}

interface TimelineRow extends AggregateRow {
  bucket: Date;
}

interface BucketRow {
  under100: number;
  from100To300: number;
  from300To1000: number;
  from1000To3000: number;
  over3000: number;
}

export interface PerformanceMetricSummary {
  requests: number;
  measuredDuration: number;
  unmeasuredDuration: number;
  coverage: number | null;
  avgMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  p99Ms: number | null;
  gatewayErrors: number;
  clientErrors: number;
  successResponses: number;
  gatewayErrorRate: number | null;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
}

@Injectable()
export class SecurityPerformanceService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  // -------------------------------------------------------------------------
  // Window and filter helpers
  // -------------------------------------------------------------------------

  private resolveWindow(query: PerformanceQuery, now = new Date()): Range {
    if (query.range === 'custom') {
      return { from: query.from!, to: query.to! };
    }
    const to = query.to ?? now;
    const from = query.from ?? new Date(to.getTime() - PRESET_MS[query.range]);
    return { from, to };
  }

  private resolveComparisonWindow(query: PerformanceComparisonQuery, current: Range): Range {
    if (query.compareFrom && query.compareTo) {
      return { from: query.compareFrom, to: query.compareTo };
    }
    const length = Math.max(current.to.getTime() - current.from.getTime(), 1);
    return {
      from: new Date(current.from.getTime() - length),
      to: new Date(current.from.getTime()),
    };
  }

  private filterSql(
    organizationId: string,
    range: Range,
    filters: { websiteId?: string; gatewayId?: string },
  ): Prisma.Sql {
    const websiteFilter = filters.websiteId
      ? Prisma.sql`AND "websiteId" = ${filters.websiteId}::uuid`
      : Prisma.empty;
    // Gateway attribution is written into ActivityLog.metadata by the event
    // processor; there is no dedicated gateway column on activity logs.
    const gatewayFilter = filters.gatewayId
      ? Prisma.sql`AND "metadata"->>'gatewayId' = ${filters.gatewayId}`
      : Prisma.empty;
    // ActivityLog timestamps are stored as `timestamp without time zone` in
    // UTC. Compare against an explicit UTC wall-clock value so the result does
    // not depend on the database session timezone.
    return Prisma.sql`
      WHERE "organizationId" = ${organizationId}::uuid
        AND "requestAt" >= ${utcTimestamp(range.from)}
        AND "requestAt" <= ${utcTimestamp(range.to)}
        ${websiteFilter}
        ${gatewayFilter}
    `;
  }

  private aggregateSql(filter: Prisma.Sql, extraWhere: Prisma.Sql = Prisma.empty): Prisma.Sql {
    return Prisma.sql`
      SELECT
        count(*)::int AS "total",
        count("durationMs")::int AS "measured",
        avg("durationMs")::float8 AS "avgMs",
        percentile_cont(0.5) WITHIN GROUP (ORDER BY "durationMs") AS "p50Ms",
        percentile_cont(0.95) WITHIN GROUP (ORDER BY "durationMs") AS "p95Ms",
        percentile_cont(0.99) WITHIN GROUP (ORDER BY "durationMs") AS "p99Ms",
        count(*) FILTER (WHERE "statusCode" >= 500)::int AS "errors",
        count(*) FILTER (WHERE "statusCode" >= 400 AND "statusCode" < 500)::int AS "clientErrors",
        count(*) FILTER (WHERE "statusCode" >= 200 AND "statusCode" < 400)::int AS "success",
        min("requestAt") AS "firstSeenAt",
        max("requestAt") AS "lastSeenAt"
      FROM "activity_logs"
      ${filter}
      ${extraWhere}
    `;
  }

  private async aggregate(
    tx: Prisma.TransactionClient,
    organizationId: string,
    range: Range,
    filters: { websiteId?: string; gatewayId?: string },
  ): Promise<AggregateRow> {
    const rows = await tx.$queryRaw<AggregateRow[]>(
      this.aggregateSql(this.filterSql(organizationId, range, filters)),
    );
    return rows[0] ?? emptyAggregate();
  }

  private async aggregateBy(
    tx: Prisma.TransactionClient,
    organizationId: string,
    range: Range,
    filters: { websiteId?: string; gatewayId?: string },
    dimension: 'gateway' | 'website',
  ): Promise<Map<string, AggregateRow>> {
    const filter = this.filterSql(organizationId, range, filters);
    const key =
      dimension === 'gateway'
        ? Prisma.sql`"metadata"->>'gatewayId'`
        : Prisma.sql`"websiteId"::text`;
    const extra =
      dimension === 'gateway'
        ? Prisma.sql`AND "metadata"->>'gatewayId' IS NOT NULL AND "metadata"->>'gatewayId' <> ''`
        : Prisma.sql`AND "websiteId" IS NOT NULL`;

    const rows = await tx.$queryRaw<GroupedAggregateRow[]>(Prisma.sql`
      SELECT
        ${key} AS "key",
        count(*)::int AS "total",
        count("durationMs")::int AS "measured",
        avg("durationMs")::float8 AS "avgMs",
        percentile_cont(0.5) WITHIN GROUP (ORDER BY "durationMs") AS "p50Ms",
        percentile_cont(0.95) WITHIN GROUP (ORDER BY "durationMs") AS "p95Ms",
        percentile_cont(0.99) WITHIN GROUP (ORDER BY "durationMs") AS "p99Ms",
        count(*) FILTER (WHERE "statusCode" >= 500)::int AS "errors",
        count(*) FILTER (WHERE "statusCode" >= 400 AND "statusCode" < 500)::int AS "clientErrors",
        count(*) FILTER (WHERE "statusCode" >= 200 AND "statusCode" < 400)::int AS "success",
        min("requestAt") AS "firstSeenAt",
        max("requestAt") AS "lastSeenAt"
      FROM "activity_logs"
      ${filter}
      ${extra}
      GROUP BY 1
    `);

    const map = new Map<string, AggregateRow>();
    for (const row of rows) {
      if (row.key) map.set(row.key, row);
    }
    return map;
  }

  private toSummary(row: AggregateRow | undefined): PerformanceMetricSummary {
    const value = row ?? emptyAggregate();
    const total = Number(value.total);
    const measured = Number(value.measured);
    return {
      requests: total,
      measuredDuration: measured,
      unmeasuredDuration: Math.max(total - measured, 0),
      coverage: total > 0 ? measured / total : null,
      avgMs: numberOrNull(value.avgMs),
      p50Ms: numberOrNull(value.p50Ms),
      p95Ms: numberOrNull(value.p95Ms),
      p99Ms: numberOrNull(value.p99Ms),
      gatewayErrors: Number(value.errors),
      clientErrors: Number(value.clientErrors),
      successResponses: Number(value.success),
      gatewayErrorRate: total > 0 ? Number(value.errors) / total : null,
      firstSeenAt: value.firstSeenAt ? new Date(value.firstSeenAt).toISOString() : null,
      lastSeenAt: value.lastSeenAt ? new Date(value.lastSeenAt).toISOString() : null,
    };
  }

  private rangeBody(range: Range, query: PerformanceQuery) {
    return {
      from: range.from.toISOString(),
      to: range.to.toISOString(),
      preset: query.range,
      websiteId: query.websiteId ?? null,
      gatewayId: query.gatewayId ?? null,
    };
  }

  private availability() {
    return {
      totalRequestDuration: {
        available: true,
        source: 'ActivityLog.durationMs',
        note: 'Total request duration reported by the source and stored with the activity record.',
      },
      gatewayProcessingDuration: {
        available: false,
        source: null,
        note: 'No separate gateway processing measurement is stored. Total request duration must not be relabelled as gateway time.',
      },
      upstreamResponseDuration: {
        available: false,
        source: null,
        note: 'No separate upstream/application timing measurement is stored.',
      },
    };
  }

  // -------------------------------------------------------------------------
  // Overview
  // -------------------------------------------------------------------------

  async overview(access: OrganizationAccess, auth: AuthContext, query: PerformanceQuery) {
    const now = new Date();
    const range = this.resolveWindow(query, now);
    return this.run(access, auth, async (tx) => {
      const row = await this.aggregate(tx, access.organizationId, range, {
        websiteId: query.websiteId,
        gatewayId: query.gatewayId,
      });
      const summary = this.toSummary(row);

      return {
        range: this.rangeBody(range, query),
        generatedAt: now.toISOString(),
        source: 'activity_logs',
        totals: {
          requests: summary.requests,
          measuredDuration: summary.measuredDuration,
          unmeasuredDuration: summary.unmeasuredDuration,
          coverage: summary.coverage,
          firstSeenAt: summary.firstSeenAt,
          lastSeenAt: summary.lastSeenAt,
        },
        latency: {
          totalRequest: {
            avgMs: summary.avgMs,
            p50Ms: summary.p50Ms,
            p95Ms: summary.p95Ms,
            p99Ms: summary.p99Ms,
          },
          gatewayProcessing: {
            available: false,
            avgMs: null,
            reason: 'Not stored: no gateway processing timestamp or duration field exists.',
          },
          upstreamResponse: {
            available: false,
            avgMs: null,
            reason: 'Not stored: no upstream/application timing field exists.',
          },
        },
        errors: {
          gatewayErrors: summary.gatewayErrors,
          clientErrors: summary.clientErrors,
          successResponses: summary.successResponses,
          gatewayErrorRate: summary.gatewayErrorRate,
          definition: GATEWAY_ERROR_DEFINITION,
        },
        availability: this.availability(),
        note: 'Every figure is aggregated from stored activity logs for this organization. Missing duration measurements are excluded from latency aggregates and reported as unmeasured rather than estimated.',
      };
    });
  }

  // -------------------------------------------------------------------------
  // Timeline
  // -------------------------------------------------------------------------

  private bucketUnit(range: Range): 'minute' | 'hour' | 'day' | 'week' {
    const duration = range.to.getTime() - range.from.getTime();
    const hour = 60 * 60 * 1000;
    if (duration <= 2 * hour) return 'minute';
    if (duration <= 48 * hour) return 'hour';
    if (duration <= 45 * 24 * hour) return 'day';
    return 'week';
  }

  async timeline(access: OrganizationAccess, auth: AuthContext, query: PerformanceQuery) {
    const now = new Date();
    const range = this.resolveWindow(query, now);
    const unit = this.bucketUnit(range);
    return this.run(access, auth, async (tx) => {
      const filter = this.filterSql(access.organizationId, range, {
        websiteId: query.websiteId,
        gatewayId: query.gatewayId,
      });
      const rows = await tx.$queryRaw<TimelineRow[]>(Prisma.sql`
        SELECT
          date_trunc(${unit}, "requestAt") AS "bucket",
          count(*)::int AS "total",
          count("durationMs")::int AS "measured",
          avg("durationMs")::float8 AS "avgMs",
          percentile_cont(0.5) WITHIN GROUP (ORDER BY "durationMs") AS "p50Ms",
          percentile_cont(0.95) WITHIN GROUP (ORDER BY "durationMs") AS "p95Ms",
          percentile_cont(0.99) WITHIN GROUP (ORDER BY "durationMs") AS "p99Ms",
          count(*) FILTER (WHERE "statusCode" >= 500)::int AS "errors",
          count(*) FILTER (WHERE "statusCode" >= 400 AND "statusCode" < 500)::int AS "clientErrors",
          count(*) FILTER (WHERE "statusCode" >= 200 AND "statusCode" < 400)::int AS "success",
          min("requestAt") AS "firstSeenAt",
          max("requestAt") AS "lastSeenAt"
        FROM "activity_logs"
        ${filter}
        GROUP BY 1
        ORDER BY 1 ASC
      `);

      return {
        range: this.rangeBody(range, query),
        bucket: unit,
        generatedAt: now.toISOString(),
        points: rows.map((row) => {
          const summary = this.toSummary(row);
          return {
            bucket: new Date(row.bucket).toISOString(),
            requests: summary.requests,
            measuredDuration: summary.measuredDuration,
            avgMs: summary.avgMs,
            p50Ms: summary.p50Ms,
            p95Ms: summary.p95Ms,
            p99Ms: summary.p99Ms,
            gatewayErrors: summary.gatewayErrors,
            gatewayErrorRate: summary.gatewayErrorRate,
          };
        }),
        note: 'Gateway processing and upstream durations are not plotted because they are not measured.',
      };
    });
  }

  // -------------------------------------------------------------------------
  // Gateways
  // -------------------------------------------------------------------------

  async gateways(access: OrganizationAccess, auth: AuthContext, query: PerformanceQuery) {
    const now = new Date();
    const range = this.resolveWindow(query, now);
    const previous = this.resolveComparisonWindow(
      { ...query, range: query.range } as PerformanceComparisonQuery,
      range,
    );
    return this.run(access, auth, async (tx) => {
      const [current, prior, gatewayRows, websiteRows, activityWebsiteRows] = await Promise.all([
        this.aggregateBy(
          tx,
          access.organizationId,
          range,
          {
            websiteId: query.websiteId,
            gatewayId: query.gatewayId,
          },
          'gateway',
        ),
        this.aggregateBy(
          tx,
          access.organizationId,
          previous,
          {
            websiteId: query.websiteId,
            gatewayId: query.gatewayId,
          },
          'gateway',
        ),
        tx.gateway.findMany({
          where: { organizationId: access.organizationId },
          select: {
            gatewayId: true,
            websiteIds: true,
            lastIngestAt: true,
            lastEventAt: true,
            lastEventOccurredAt: true,
            totalEventsReceived: true,
            failedIngestAttempts: true,
            lastFailureAt: true,
            lastFailureReason: true,
            firstSeenAt: true,
          },
        }),
        tx.website.findMany({
          where: { organizationId: access.organizationId },
          select: { id: true, name: true, domain: true },
        }),
        // Activity rows can identify which websites a gateway served even when
        // no verified Gateway telemetry row exists for that gateway id.
        tx.$queryRaw<Array<{ gatewayId: string; websiteId: string }>>(Prisma.sql`
          SELECT
            "metadata"->>'gatewayId' AS "gatewayId",
            "websiteId"::text AS "websiteId"
          FROM "activity_logs"
          ${this.filterSql(access.organizationId, range, {
            websiteId: query.websiteId,
            gatewayId: query.gatewayId,
          })}
            AND "metadata"->>'gatewayId' IS NOT NULL
            AND "metadata"->>'gatewayId' <> ''
            AND "websiteId" IS NOT NULL
          GROUP BY 1, 2
        `),
      ]);

      const websiteMap = new Map(websiteRows.map((website) => [website.id, website]));
      const activityWebsiteMap = new Map<string, Set<string>>();
      for (const row of activityWebsiteRows) {
        const ids = activityWebsiteMap.get(row.gatewayId) ?? new Set<string>();
        ids.add(row.websiteId);
        activityWebsiteMap.set(row.gatewayId, ids);
      }
      // Apply the requested filters to the verified telemetry rows too, so a
      // gateway filter never leaks unrelated gateways into the response.
      const visibleTelemetry = gatewayRows.filter((row) => {
        if (query.gatewayId && row.gatewayId !== query.gatewayId) return false;
        if (
          query.websiteId &&
          !row.websiteIds.includes(query.websiteId) &&
          !current.has(row.gatewayId)
        ) {
          return false;
        }
        return true;
      });
      const telemetryMap = new Map(visibleTelemetry.map((row) => [row.gatewayId, row]));
      const keys = new Set<string>([...telemetryMap.keys(), ...current.keys()]);

      const items = [...keys]
        .map((gatewayId) => {
          const summary = this.toSummary(current.get(gatewayId));
          const priorSummary = this.toSummary(prior.get(gatewayId));
          const telemetry = telemetryMap.get(gatewayId) ?? null;
          const websiteIds = [
            ...new Set([
              ...(telemetry?.websiteIds ?? []),
              ...(activityWebsiteMap.get(gatewayId) ?? []),
            ]),
          ].filter((id) => !query.websiteId || id === query.websiteId);
          return {
            gatewayId,
            // Verified telemetry and observed activity are merged so the
            // gateway row always names the website(s) it actually served.
            websites: websiteIds
              .map((id) => websiteMap.get(id))
              .filter((website): website is { id: string; name: string; domain: string } =>
                Boolean(website),
              ),
            metrics: summary,
            previous: priorSummary,
            changes: {
              volume: percentChange(
                summary.requests,
                priorSummary.requests,
                summary.requests,
                priorSummary.requests,
                1,
              ),
              avgMs: percentChange(
                summary.avgMs,
                priorSummary.avgMs,
                summary.measuredDuration,
                priorSummary.measuredDuration,
              ),
              p95Ms: percentChange(
                summary.p95Ms,
                priorSummary.p95Ms,
                summary.measuredDuration,
                priorSummary.measuredDuration,
              ),
              gatewayErrorRate: percentChange(
                summary.gatewayErrorRate,
                priorSummary.gatewayErrorRate,
                summary.requests,
                priorSummary.requests,
              ),
            },
            telemetry: telemetry
              ? {
                  available: true,
                  lastIngestAt: isoOrNull(telemetry.lastIngestAt),
                  lastEventAt: isoOrNull(telemetry.lastEventAt),
                  lastEventOccurredAt: isoOrNull(telemetry.lastEventOccurredAt),
                  totalEventsReceived: telemetry.totalEventsReceived,
                  failedIngestAttempts: telemetry.failedIngestAttempts,
                  lastFailureAt: isoOrNull(telemetry.lastFailureAt),
                  lastFailureReason: telemetry.lastFailureReason,
                  firstSeenAt: isoOrNull(telemetry.firstSeenAt),
                  note: 'Ingest failures are a telemetry delivery signal and are not request processing errors.',
                }
              : {
                  available: false,
                  lastIngestAt: null,
                  lastEventAt: null,
                  lastEventOccurredAt: null,
                  totalEventsReceived: 0,
                  failedIngestAttempts: 0,
                  lastFailureAt: null,
                  lastFailureReason: null,
                  firstSeenAt: null,
                  note: 'No verified gateway telemetry row exists for this gateway id.',
                },
            gatewayProcessing: {
              available: false,
              avgMs: null,
              p50Ms: null,
              p95Ms: null,
              p99Ms: null,
              reason: 'No separate gateway processing duration is stored.',
            },
          };
        })
        .sort(
          (a, b) =>
            b.metrics.requests - a.metrics.requests || a.gatewayId.localeCompare(b.gatewayId),
        );

      return {
        range: this.rangeBody(range, query),
        generatedAt: now.toISOString(),
        items,
        totals: {
          gateways: items.length,
          requests: items.reduce((sum, item) => sum + item.metrics.requests, 0),
        },
        comparisonWindow: {
          from: previous.from.toISOString(),
          to: previous.to.toISOString(),
        },
        note: 'Processing latency columns are intentionally unavailable: activity logs record only total request duration. Ingest failures come from verified gateway telemetry and are not processing errors.',
      };
    });
  }

  // -------------------------------------------------------------------------
  // Websites
  // -------------------------------------------------------------------------

  async websites(access: OrganizationAccess, auth: AuthContext, query: PerformanceQuery) {
    const now = new Date();
    const range = this.resolveWindow(query, now);
    const previous = this.resolveComparisonWindow(
      { ...query, range: query.range } as PerformanceComparisonQuery,
      range,
    );
    return this.run(access, auth, async (tx) => {
      const [current, prior, websiteRows] = await Promise.all([
        this.aggregateBy(
          tx,
          access.organizationId,
          range,
          {
            websiteId: query.websiteId,
            gatewayId: query.gatewayId,
          },
          'website',
        ),
        this.aggregateBy(
          tx,
          access.organizationId,
          previous,
          {
            websiteId: query.websiteId,
            gatewayId: query.gatewayId,
          },
          'website',
        ),
        tx.website.findMany({
          where: {
            organizationId: access.organizationId,
            ...(query.websiteId ? { id: query.websiteId } : {}),
          },
          select: { id: true, name: true, domain: true, status: true },
          orderBy: { name: 'asc' },
        }),
      ]);

      const items = websiteRows.map((website) => {
        const summary = this.toSummary(current.get(website.id));
        const priorSummary = this.toSummary(prior.get(website.id));
        const unknown = Math.max(
          summary.requests -
            summary.successResponses -
            summary.clientErrors -
            summary.gatewayErrors,
          0,
        );
        return {
          websiteId: website.id,
          name: website.name,
          domain: website.domain,
          status: website.status,
          metrics: summary,
          statusDistribution: {
            success: summary.successResponses,
            clientErrors: summary.clientErrors,
            serverErrors: summary.gatewayErrors,
            unknown,
          },
          previous: priorSummary,
          changes: {
            volume: percentChange(
              summary.requests,
              priorSummary.requests,
              summary.requests,
              priorSummary.requests,
              1,
            ),
            avgMs: percentChange(
              summary.avgMs,
              priorSummary.avgMs,
              summary.measuredDuration,
              priorSummary.measuredDuration,
            ),
            p95Ms: percentChange(
              summary.p95Ms,
              priorSummary.p95Ms,
              summary.measuredDuration,
              priorSummary.measuredDuration,
            ),
            gatewayErrorRate: percentChange(
              summary.gatewayErrorRate,
              priorSummary.gatewayErrorRate,
              summary.requests,
              priorSummary.requests,
            ),
          },
          gatewayProcessing: {
            available: false,
            avgMs: null,
            p50Ms: null,
            p95Ms: null,
            p99Ms: null,
            reason: 'No separate gateway processing duration is stored.',
          },
          upstreamResponse: {
            available: false,
            avgMs: null,
            reason: 'No separate upstream/application duration is stored.',
          },
        };
      });

      return {
        range: this.rangeBody(range, query),
        generatedAt: now.toISOString(),
        items,
        totals: {
          websites: items.length,
          requests: items.reduce((sum, item) => sum + item.metrics.requests, 0),
        },
        comparisonWindow: {
          from: previous.from.toISOString(),
          to: previous.to.toISOString(),
        },
        note: 'All registered websites are listed. Websites with no activity in the window show zero requests rather than hidden or estimated values.',
      };
    });
  }

  // -------------------------------------------------------------------------
  // Breakdown
  // -------------------------------------------------------------------------

  async breakdown(access: OrganizationAccess, auth: AuthContext, query: PerformanceQuery) {
    const now = new Date();
    const range = this.resolveWindow(query, now);
    return this.run(access, auth, async (tx) => {
      const filter = this.filterSql(access.organizationId, range, {
        websiteId: query.websiteId,
        gatewayId: query.gatewayId,
      });
      const [aggregate, bucketRows] = await Promise.all([
        this.aggregate(tx, access.organizationId, range, {
          websiteId: query.websiteId,
          gatewayId: query.gatewayId,
        }),
        tx.$queryRaw<BucketRow[]>(Prisma.sql`
          SELECT
            count(*) FILTER (WHERE "durationMs" < 100)::int AS "under100",
            count(*) FILTER (WHERE "durationMs" >= 100 AND "durationMs" < 300)::int AS "from100To300",
            count(*) FILTER (WHERE "durationMs" >= 300 AND "durationMs" < 1000)::int AS "from300To1000",
            count(*) FILTER (WHERE "durationMs" >= 1000 AND "durationMs" < 3000)::int AS "from1000To3000",
            count(*) FILTER (WHERE "durationMs" >= 3000)::int AS "over3000"
          FROM "activity_logs"
          ${filter}
          AND "durationMs" IS NOT NULL
        `),
      ]);
      const summary = this.toSummary(aggregate);
      const buckets = bucketRows[0];

      return {
        range: this.rangeBody(range, query),
        generatedAt: now.toISOString(),
        totalRequestDuration: {
          available: true,
          avgMs: summary.avgMs,
          p50Ms: summary.p50Ms,
          p95Ms: summary.p95Ms,
          p99Ms: summary.p99Ms,
          measuredRequests: summary.measuredDuration,
        },
        stages: [
          {
            key: 'total',
            label: 'Total request duration',
            available: true,
            avgMs: summary.avgMs,
            p50Ms: summary.p50Ms,
            p95Ms: summary.p95Ms,
            p99Ms: summary.p99Ms,
            note: 'Measured end-to-end request duration reported by the source.',
          },
          {
            key: 'gateway',
            label: 'Gateway processing duration',
            available: false,
            avgMs: null,
            p50Ms: null,
            p95Ms: null,
            p99Ms: null,
            note: 'Not measured. No gateway processing timestamp or duration is stored.',
          },
          {
            key: 'upstream',
            label: 'Upstream/application duration',
            available: false,
            avgMs: null,
            p50Ms: null,
            p95Ms: null,
            p99Ms: null,
            note: 'Not measured. No upstream timing is stored.',
          },
        ],
        additive: false,
        durationBuckets: buckets
          ? [
              { label: '< 100 ms', count: Number(buckets.under100) },
              { label: '100–299 ms', count: Number(buckets.from100To300) },
              { label: '300–999 ms', count: Number(buckets.from300To1000) },
              { label: '1–3 s', count: Number(buckets.from1000To3000) },
              { label: '≥ 3 s', count: Number(buckets.over3000) },
            ]
          : [],
        note: 'Stage boundaries are not defined in the stored telemetry, so stages are not additive and no gateway overhead is derived from the difference.',
      };
    });
  }

  // -------------------------------------------------------------------------
  // Slow requests
  // -------------------------------------------------------------------------

  async slowRequests(access: OrganizationAccess, auth: AuthContext, query: SlowRequestQuery) {
    const now = new Date();
    const range = this.resolveWindow(query, now);
    const gatewayJson = query.gatewayId
      ? { path: ['gatewayId'], equals: query.gatewayId }
      : undefined;
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ActivityLogWhereInput = {
        organizationId: access.organizationId,
        requestAt: { gte: range.from, lte: range.to },
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(gatewayJson ? { metadata: gatewayJson } : {}),
        durationMs:
          query.minDurationMs === undefined ? { not: null } : { gte: query.minDurationMs },
      };

      const [total, rows] = await Promise.all([
        tx.activityLog.count({ where }),
        tx.activityLog.findMany({
          where,
          orderBy: [{ durationMs: 'desc' }, { requestAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          select: {
            id: true,
            requestId: true,
            websiteId: true,
            method: true,
            path: true,
            statusCode: true,
            durationMs: true,
            requestAt: true,
            occurredAt: true,
            responseAt: true,
            respondingService: true,
            action: true,
            dataSource: true,
            metadata: true,
            website: { select: { id: true, name: true, domain: true } },
          },
        }),
      ]);

      return {
        range: this.rangeBody(range, query),
        generatedAt: now.toISOString(),
        total,
        limit: query.limit,
        offset: query.offset,
        thresholdMs: query.minDurationMs ?? null,
        items: rows.map((row) => ({
          id: row.id,
          requestId: row.requestId,
          website: row.website,
          websiteId: row.websiteId,
          method: row.method,
          // Query strings can carry tokens or credentials; keep only the path.
          path: row.path.split('?')[0],
          statusCode: row.statusCode,
          durationMs: row.durationMs,
          requestAt: row.requestAt.toISOString(),
          occurredAt: isoOrNull(row.occurredAt),
          responseAt: isoOrNull(row.responseAt),
          respondingService: row.respondingService,
          action: row.action,
          dataSource: row.dataSource,
          gatewayId: gatewayIdFromMetadata(row.metadata),
          gatewayProcessingMs: null,
        })),
        note: 'Only measured request durations can appear. Request bodies, cookies, authorization headers and credentials are never selected.',
      };
    });
  }

  // -------------------------------------------------------------------------
  // Comparison
  // -------------------------------------------------------------------------

  async comparison(
    access: OrganizationAccess,
    auth: AuthContext,
    query: PerformanceComparisonQuery,
  ) {
    const now = new Date();
    const currentRange = this.resolveWindow(query, now);
    const comparisonRange = this.resolveComparisonWindow(query, currentRange);
    return this.run(access, auth, async (tx) => {
      const [currentRow, comparisonRow] = await Promise.all([
        this.aggregate(tx, access.organizationId, currentRange, {
          websiteId: query.websiteId,
          gatewayId: query.gatewayId,
        }),
        this.aggregate(tx, access.organizationId, comparisonRange, {
          websiteId: query.compareWebsiteId ?? query.websiteId,
          gatewayId: query.compareGatewayId ?? query.gatewayId,
        }),
      ]);
      const current = this.toSummary(currentRow);
      const comparison = this.toSummary(comparisonRow);

      return {
        currentWindow: {
          ...this.rangeBody(currentRange, query),
          websiteId: query.websiteId ?? null,
          gatewayId: query.gatewayId ?? null,
        },
        comparisonWindow: {
          from: comparisonRange.from.toISOString(),
          to: comparisonRange.to.toISOString(),
          websiteId: query.compareWebsiteId ?? query.websiteId ?? null,
          gatewayId: query.compareGatewayId ?? query.gatewayId ?? null,
        },
        current,
        comparison,
        changes: {
          volume: percentChange(
            current.requests,
            comparison.requests,
            current.requests,
            comparison.requests,
            1,
          ),
          avgMs: percentChange(
            current.avgMs,
            comparison.avgMs,
            current.measuredDuration,
            comparison.measuredDuration,
          ),
          p50Ms: percentChange(
            current.p50Ms,
            comparison.p50Ms,
            current.measuredDuration,
            comparison.measuredDuration,
          ),
          p95Ms: percentChange(
            current.p95Ms,
            comparison.p95Ms,
            current.measuredDuration,
            comparison.measuredDuration,
          ),
          p99Ms: percentChange(
            current.p99Ms,
            comparison.p99Ms,
            current.measuredDuration,
            comparison.measuredDuration,
          ),
          gatewayErrorRate: percentChange(
            current.gatewayErrorRate,
            comparison.gatewayErrorRate,
            current.requests,
            comparison.requests,
          ),
        },
        methodology: `Percentage changes require at least ${MIN_COMPARISON_SAMPLES} measured requests on both sides; otherwise the change is reported as unavailable with a reason.`,
        generatedAt: now.toISOString(),
      };
    });
  }

  // -------------------------------------------------------------------------
  // Insights
  // -------------------------------------------------------------------------

  async insights(access: OrganizationAccess, auth: AuthContext, query: PerformanceComparisonQuery) {
    const now = new Date();
    const currentRange = this.resolveWindow(query, now);
    const comparisonRange = this.resolveComparisonWindow(query, currentRange);
    return this.run(access, auth, async (tx) => {
      const [currentRow, comparisonRow] = await Promise.all([
        this.aggregate(tx, access.organizationId, currentRange, {
          websiteId: query.websiteId,
          gatewayId: query.gatewayId,
        }),
        this.aggregate(tx, access.organizationId, comparisonRange, {
          websiteId: query.compareWebsiteId ?? query.websiteId,
          gatewayId: query.compareGatewayId ?? query.gatewayId,
        }),
      ]);
      const current = this.toSummary(currentRow);
      const comparison = this.toSummary(comparisonRow);

      return {
        currentWindow: this.rangeBody(currentRange, query),
        comparisonWindow: {
          from: comparisonRange.from.toISOString(),
          to: comparisonRange.to.toISOString(),
        },
        generatedAt: now.toISOString(),
        insights: buildInsights(current, comparison),
        note: 'Insights describe measured changes only. They never attribute a change to the security gateway unless the corresponding gateway measurement exists.',
      };
    });
  }
}

// ---------------------------------------------------------------------------
// Local helpers
// ---------------------------------------------------------------------------

function utcTimestamp(value: Date): Prisma.Sql {
  return Prisma.sql`${value.toISOString()}::timestamptz AT TIME ZONE 'UTC'`;
}

function emptyAggregate(): AggregateRow {
  return {
    total: 0,
    measured: 0,
    avgMs: null,
    p50Ms: null,
    p95Ms: null,
    p99Ms: null,
    errors: 0,
    clientErrors: 0,
    success: 0,
    firstSeenAt: null,
    lastSeenAt: null,
  };
}

function numberOrNull(value: number | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function isoOrNull(value: Date | null | undefined): string | null {
  return value ? new Date(value).toISOString() : null;
}

function gatewayIdFromMetadata(metadata: Prisma.JsonValue): string | null {
  if (metadata && typeof metadata === 'object' && !Array.isArray(metadata)) {
    const value = (metadata as Record<string, unknown>).gatewayId;
    return typeof value === 'string' && value.length > 0 ? value : null;
  }
  return null;
}

export interface ChangeResult {
  available: boolean;
  percent: number | null;
  reason: string | null;
}

function percentChange(
  current: number | null,
  previous: number | null,
  currentSamples: number,
  previousSamples: number,
  minimumSamples = MIN_COMPARISON_SAMPLES,
): ChangeResult {
  if (current === null || previous === null) {
    return {
      available: false,
      percent: null,
      reason: 'A measurement is missing on one side of the comparison.',
    };
  }
  if (currentSamples < minimumSamples || previousSamples < minimumSamples) {
    return {
      available: false,
      percent: null,
      reason: `Fewer than ${minimumSamples} valid samples on one side of the comparison.`,
    };
  }
  if (previous === 0) {
    return {
      available: false,
      percent: null,
      reason: 'The comparison value is zero, so a percentage change is undefined.',
    };
  }
  return { available: true, percent: ((current - previous) / previous) * 100, reason: null };
}

function formatMs(value: number | null): string {
  return value === null ? 'not available' : `${value.toFixed(1)} ms`;
}

/**
 * Keep insight wording factual near zero: a 0.00% movement is unchanged,
 * not an increase. Tiny rounding-level movements are described the same way
 * so the title never contradicts the displayed values.
 */
function changePhrase(percent: number): string {
  if (Math.abs(percent) < 0.05) return 'unchanged';
  return `${percent > 0 ? 'increased' : 'decreased'} ${Math.abs(percent).toFixed(1)}%`;
}

function buildInsights(
  current: PerformanceMetricSummary,
  comparison: PerformanceMetricSummary,
): Array<{ severity: 'info' | 'warning' | 'positive'; title: string; detail: string }> {
  const insights: Array<{
    severity: 'info' | 'warning' | 'positive';
    title: string;
    detail: string;
  }> = [];

  const p95 = percentChange(
    current.p95Ms,
    comparison.p95Ms,
    current.measuredDuration,
    comparison.measuredDuration,
  );
  if (p95.available && p95.percent !== null) {
    insights.push({
      severity: p95.percent > 10 ? 'warning' : p95.percent < -10 ? 'positive' : 'info',
      title: `P95 latency ${changePhrase(p95.percent)}`,
      detail: `P95 total request duration moved from ${formatMs(comparison.p95Ms)} to ${formatMs(current.p95Ms)} across the two measured windows.`,
    });
  } else {
    insights.push({
      severity: 'info',
      title: 'P95 latency change unavailable',
      detail: p95.reason ?? 'Insufficient measured data to compare P95 latency.',
    });
  }

  const avg = percentChange(
    current.avgMs,
    comparison.avgMs,
    current.measuredDuration,
    comparison.measuredDuration,
  );
  if (avg.available && avg.percent !== null) {
    insights.push({
      severity: avg.percent > 10 ? 'warning' : avg.percent < -10 ? 'positive' : 'info',
      title: `Average latency ${changePhrase(avg.percent)}`,
      detail: `Average total request duration moved from ${formatMs(comparison.avgMs)} to ${formatMs(current.avgMs)}.`,
    });
  }

  const volume = percentChange(
    current.requests,
    comparison.requests,
    current.requests,
    comparison.requests,
    1,
  );
  if (volume.available && volume.percent !== null) {
    insights.push({
      severity: 'info',
      title: `Request volume ${changePhrase(volume.percent)}`,
      detail: `Observed requests moved from ${comparison.requests.toLocaleString()} to ${current.requests.toLocaleString()}.`,
    });
  }

  const errorRate = percentChange(
    current.gatewayErrorRate,
    comparison.gatewayErrorRate,
    current.requests,
    comparison.requests,
  );
  if (errorRate.available && errorRate.percent !== null && current.gatewayErrorRate !== null) {
    insights.push({
      severity:
        current.gatewayErrorRate > 0.05 ? 'warning' : errorRate.percent > 20 ? 'warning' : 'info',
      title: `HTTP 5xx error rate ${changePhrase(errorRate.percent)}`,
      detail: `Current 5xx rate is ${(current.gatewayErrorRate * 100).toFixed(2)}% (${current.gatewayErrors} of ${current.requests} requests). This is a response-outcome signal, not a gateway processing measurement.`,
    });
  }

  if (current.coverage !== null && current.coverage < 1) {
    insights.push({
      severity: current.coverage < 0.5 ? 'warning' : 'info',
      title: 'Telemetry incomplete for duration metrics',
      detail: `${current.measuredDuration} of ${current.requests} requests in the current window have a measured duration. Latency figures describe measured requests only.`,
    });
  }

  if (current.requests === 0 && comparison.requests === 0) {
    insights.push({
      severity: 'info',
      title: 'No activity in either window',
      detail:
        'No stored activity records match the selected filters, so no performance conclusion can be drawn.',
    });
  }

  insights.push({
    severity: 'info',
    title: 'Gateway processing time is not measured',
    detail:
      'Activity telemetry stores total request duration only. Gateway processing and upstream durations cannot be compared, and no gateway overhead is inferred.',
  });

  return insights;
}
