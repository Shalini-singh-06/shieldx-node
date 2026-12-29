import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  ActivityAction,
  EventSeverity,
  Prisma,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, audit, page, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { GatewayTelemetryService } from '../gateway-health/gateway-telemetry.service';
import { buildActivityWhere, resolveActivityWindow } from './activity-log.filters';
import { buildActivityCsv, type ActivityCsvRow } from './activity-log.csv';
import {
  ACTIVITY_RETENTION_DEFAULT_DAYS,
  ACTIVITY_RETENTION_MAX_DAYS,
  ACTIVITY_RETENTION_MIN_DAYS,
  clampRetentionDays,
  retentionCutoff,
} from './activity-log.retention';
import type { ActivityLogQuery, UpdateActivityRetentionInput } from './dto/activity-log.dto';

const DEFAULT_EXPORT_MAX_ROWS = 50_000;
const DEFAULT_RETENTION_BATCH_SIZE = 5_000;
const HIGH_SEVERITIES: EventSeverity[] = [EventSeverity.HIGH, EventSeverity.CRITICAL];

export interface ActivityExportFile {
  body: Buffer;
  filename: string;
  contentType: string;
  rowCount: number;
  total: number;
  truncated: boolean;
  maxRows: number;
}

/**
 * Website activity is only what a connected source explicitly reported. The
 * service never derives an action from the status code: a 403 is not reported
 * as "blocked" unless the source stored that action, and unknown fields stay
 * null so the UI can render "Not available".
 */
@Injectable()
export class ActivityLogsService extends ScopedService {
  private readonly exportMaxRows: number;
  private readonly retentionBatchSize: number;

  constructor(
    database: DatabaseService,
    private readonly config: ConfigService,
    private readonly gateways: GatewayTelemetryService,
  ) {
    super(database);
    this.exportMaxRows = Math.max(
      config.get<number>('ACTIVITY_EXPORT_MAX_ROWS') ?? DEFAULT_EXPORT_MAX_ROWS,
      1,
    );
    this.retentionBatchSize = Math.max(
      config.get<number>('ACTIVITY_LOG_RETENTION_BATCH_SIZE') ?? DEFAULT_RETENTION_BATCH_SIZE,
      1,
    );
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: ActivityLogQuery) {
    return this.run(access, auth, async (tx) => {
      const timezone = await this.organizationTimezone(tx, access.organizationId);
      const where = buildActivityWhere(access.organizationId, query, timezone);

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

  /**
   * Exports exactly the rows the list endpoint would show for the same filters.
   * Rows are capped at ACTIVITY_EXPORT_MAX_ROWS; the response headers tell the
   * caller when the file is truncated. The export itself is audited.
   */
  async exportCsv(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ActivityLogQuery,
  ): Promise<ActivityExportFile> {
    return this.run(access, auth, async (tx) => {
      const timezone = await this.organizationTimezone(tx, access.organizationId);
      const where = buildActivityWhere(access.organizationId, query, timezone);

      const [total, rows] = await Promise.all([
        tx.activityLog.count({ where }),
        tx.activityLog.findMany({
          where,
          orderBy: [{ requestAt: 'desc' }, { id: 'desc' }],
          take: this.exportMaxRows,
          include: { website: { select: { name: true, domain: true } } },
        }),
      ]);

      const csvRows: ActivityCsvRow[] = rows.map((row) => ({
        requestAt: row.requestAt,
        website: row.website,
        requestId: row.requestId,
        eventId: row.eventId ?? metadataEventId(row.metadata),
        sourceIp: row.sourceIp,
        method: row.method,
        path: row.path,
        statusCode: row.statusCode,
        action: row.action,
        actionReason: row.actionReason,
        responseAt: row.responseAt,
        durationMs: row.durationMs,
        respondingService: row.respondingService,
        severity: row.severity,
        dataSource: row.dataSource,
      }));

      const csv = buildActivityCsv(csvRows);
      const truncated = total > rows.length;

      await this.recordAudit(
        tx,
        access,
        auth,
        'activity_logs.exported',
        'activity_log',
        null,
        {
          rowCount: rows.length,
          total,
          truncated,
          maxRows: this.exportMaxRows,
          filters: {
            websiteId: query.websiteId ?? null,
            status: query.status ?? null,
            action: query.action ?? null,
            severity: query.severity ?? null,
            method: query.method ?? null,
            respondingService: query.respondingService ?? null,
            dataSource: query.dataSource ?? null,
            range: query.range ?? null,
            from: query.from?.toISOString() ?? null,
            to: query.to?.toISOString() ?? null,
            hasSearch: Boolean(query.search),
          },
        },
      );

      return {
        body: Buffer.from(csv, 'utf8'),
        filename: `activity-logs-${new Date().toISOString().replace(/[:.]/g, '-')}.csv`,
        contentType: 'text/csv; charset=utf-8',
        rowCount: rows.length,
        total,
        truncated,
        maxRows: this.exportMaxRows,
      };
    });
  }

  /**
   * Enterprise activity summary. Every figure is aggregated from stored rows
   * using the same filters as the list. Gateway telemetry is reused from the
   * verified gateway-health service rather than recomputed here.
   */
  async summary(access: OrganizationAccess, auth: AuthContext, query: ActivityLogQuery) {
    const now = new Date();
    const metrics = await this.run(access, auth, async (tx) => {
      const timezone = await this.organizationTimezone(tx, access.organizationId);
      const where = buildActivityWhere(access.organizationId, query, timezone, now);
      const { from, to } = resolveActivityWindow(query, timezone, now);

      const [total, byAction, byWebsiteAction, byWebsiteSeverity, bounds, highSeverity, critical] =
        await Promise.all([
          tx.activityLog.count({ where }),
          tx.activityLog.groupBy({
            by: ['action'],
            where,
            _count: { _all: true },
          }),
          tx.activityLog.groupBy({
            by: ['websiteId', 'action'],
            where,
            _count: { _all: true },
          }),
          tx.activityLog.groupBy({
            by: ['websiteId', 'severity'],
            where,
            _count: { _all: true },
          }),
          tx.activityLog.aggregate({
            where,
            _min: { requestAt: true },
            _max: { requestAt: true, createdAt: true },
          }),
          tx.activityLog.count({
            where: { AND: [where, { severity: { in: HIGH_SEVERITIES } }] },
          }),
          tx.activityLog.count({
            where: { AND: [where, { severity: EventSeverity.CRITICAL }] },
          }),
        ]);

      const actionCounts = emptyActionCounts();
      for (const entry of byAction) {
        actionCounts[entry.action] = entry._count._all;
      }

      const websiteIds = new Set<string>();
      for (const entry of byWebsiteAction) {
        if (entry.websiteId) websiteIds.add(entry.websiteId);
      }
      const websites = websiteIds.size
        ? await tx.website.findMany({
            where: { organizationId: access.organizationId, id: { in: [...websiteIds] } },
            select: { id: true, name: true, domain: true },
          })
        : [];
      const websiteMap = new Map(websites.map((website) => [website.id, website]));

      const websiteRows = new Map<string, WebsiteActivityRow>();
      const ensureWebsiteRow = (websiteId: string | null): WebsiteActivityRow => {
        const key = websiteId ?? 'unassigned';
        const existing = websiteRows.get(key);
        if (existing) return existing;
        const website = websiteId ? websiteMap.get(websiteId) : undefined;
        const row: WebsiteActivityRow = {
          websiteId,
          name: website?.name ?? null,
          domain: website?.domain ?? null,
          total: 0,
          allowed: 0,
          blocked: 0,
          challenged: 0,
          logged: 0,
          reported: 0,
          unknown: 0,
          highSeverity: 0,
        };
        websiteRows.set(key, row);
        return row;
      };
      for (const entry of byWebsiteAction) {
        const row = ensureWebsiteRow(entry.websiteId);
        row.total += entry._count._all;
        if (entry.action === ActivityAction.ALLOWED) row.allowed += entry._count._all;
        else if (entry.action === ActivityAction.BLOCKED) row.blocked += entry._count._all;
        else if (entry.action === ActivityAction.CHALLENGED) row.challenged += entry._count._all;
        else if (entry.action === ActivityAction.LOGGED) row.logged += entry._count._all;
        else if (entry.action === ActivityAction.REPORTED) row.reported += entry._count._all;
        else row.unknown += entry._count._all;
      }
      for (const entry of byWebsiteSeverity) {
        if (entry.severity === EventSeverity.HIGH || entry.severity === EventSeverity.CRITICAL) {
          ensureWebsiteRow(entry.websiteId).highSeverity += entry._count._all;
        }
      }

      const websiteActivity = [...websiteRows.values()].sort((a, b) => b.total - a.total);

      return {
        timezone,
        range: {
          from: from?.toISOString() ?? null,
          to: to?.toISOString() ?? null,
        },
        total,
        actions: actionCounts,
        highSeverity,
        criticalSeverity: critical,
        websiteActivity,
        freshness: {
          oldestRequestAt: bounds._min.requestAt?.toISOString() ?? null,
          latestRequestAt: bounds._max.requestAt?.toISOString() ?? null,
          latestIngestedAt: bounds._max.createdAt?.toISOString() ?? null,
          secondsSinceLatestRequest:
            bounds._max.requestAt === null
              ? null
              : Math.max(0, Math.round((now.getTime() - bounds._max.requestAt.getTime()) / 1_000)),
        },
      };
    });

    const telemetry = await this.gateways.list(access, auth, { limit: 200, offset: 0 });
    const gatewayTelemetry = {
      summary: telemetry.summary,
      thresholds: telemetry.thresholds,
      generatedAt: telemetry.generatedAt,
      items: telemetry.items.map((item) => ({
        gatewayId: item.gatewayId,
        status: item.status,
        statusReason: item.statusReason,
        lastSignalAt: item.lastSignalAt,
        lastEventAt: item.lastEventAt,
        totalEventsReceived: item.totalEventsReceived,
        websites: item.websites.map((website) => ({
          id: website.id,
          name: website.name,
          domain: website.domain,
          lastEventAt: website.lastEventAt,
        })),
        freshness: item.freshness,
      })),
    };

    return {
      ...metrics,
      gatewayTelemetry,
      generatedAt: now.toISOString(),
    };
  }

  /** Current retention configuration plus the impact of the next sweep. */
  async retention(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, (tx) =>
      this.retentionOverview(tx, access.organizationId),
    );
  }

  async updateRetention(
    access: OrganizationAccess,
    auth: AuthContext,
    input: UpdateActivityRetentionInput,
  ) {
    const requested = clampRetentionDays(input.retentionDays);
    return this.run(access, auth, async (tx) => {
      const organization = presentValue(
        await tx.organization.findUnique({
          where: { id: access.organizationId },
          select: { dataRetentionDays: true },
        }),
        'Organization not found',
      );
      const previous = clampRetentionDays(organization.dataRetentionDays);
      if (requested !== organization.dataRetentionDays) {
        await tx.organization.update({
          where: { id: access.organizationId },
          data: { dataRetentionDays: requested },
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'activity_logs.retention_updated',
          'organization',
          access.organizationId,
          { from: previous, to: requested },
        );
      }
      return this.retentionOverview(tx, access.organizationId);
    });
  }

  /**
   * Deletes expired activity rows for one organization. Rows linked to an
   * incident are always preserved so evidence is never destroyed by a routine
   * retention sweep. Runs without a user session, in bounded batches.
   */
  async purgeExpired(
    organizationId: string,
    minimumDays: number = ACTIVITY_RETENTION_MIN_DAYS,
  ): Promise<RetentionPurgeResult> {
    return this.database.withOrganization(organizationId, null, async (tx) => {
      const organization = await tx.organization.findUnique({
        where: { id: organizationId },
        select: { dataRetentionDays: true },
      });
      const configuredDays = clampRetentionDays(
        organization?.dataRetentionDays ?? ACTIVITY_RETENTION_DEFAULT_DAYS,
      );
      // The scheduler may impose a longer safety floor than the organization
      // configured, so an operator can pause aggressive deletion centrally.
      const retentionDays = Math.max(configuredDays, clampRetentionDays(minimumDays));
      const cutoff = retentionCutoff(new Date(), retentionDays);

      let deleted = 0;
      for (;;) {
        const batch = await tx.activityLog.findMany({
          where: {
            organizationId,
            incidentId: null,
            requestAt: { lt: cutoff },
          },
          select: { id: true },
          orderBy: { requestAt: 'asc' },
          take: this.retentionBatchSize,
        });
        if (batch.length === 0) break;
        const result = await tx.activityLog.deleteMany({
          where: {
            organizationId,
            incidentId: null,
            id: { in: batch.map((row) => row.id) },
          },
        });
        deleted += result.count;
        if (batch.length < this.retentionBatchSize) break;
      }

      if (deleted > 0) {
        await audit(tx, {
          organizationId,
          actorId: null,
          action: 'activity_logs.retention_purged',
          resourceType: 'activity_log',
          resourceId: null,
          metadata: {
            deleted,
            retentionDays,
            cutoff: cutoff.toISOString(),
          },
        });
      }

      return {
        organizationId,
        retentionDays,
        cutoff: cutoff.toISOString(),
        deleted,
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

  private async organizationTimezone(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<string> {
    const organization = await tx.organization.findUnique({
      where: { id: organizationId },
      select: { timezone: true },
    });
    return organization?.timezone ?? 'UTC';
  }

  private async retentionOverview(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<RetentionOverview> {
    const organization = presentValue(
      await tx.organization.findUnique({
        where: { id: organizationId },
        select: { dataRetentionDays: true },
      }),
      'Organization not found',
    );
    const retentionDays = clampRetentionDays(organization.dataRetentionDays);
    const cutoff = retentionCutoff(new Date(), retentionDays);

    const [totalRecords, eligibleForPurge, preservedIncidentLinked, bounds, lastPurge] =
      await Promise.all([
        tx.activityLog.count({ where: { organizationId } }),
        tx.activityLog.count({
          where: { organizationId, incidentId: null, requestAt: { lt: cutoff } },
        }),
        tx.activityLog.count({
          where: { organizationId, incidentId: { not: null }, requestAt: { lt: cutoff } },
        }),
        tx.activityLog.aggregate({
          where: { organizationId },
          _min: { requestAt: true },
          _max: { requestAt: true },
        }),
        tx.auditLog.findFirst({
          where: { organizationId, action: 'activity_logs.retention_purged' },
          orderBy: { createdAt: 'desc' },
          select: { createdAt: true, metadata: true },
        }),
      ]);

    return {
      retentionDays,
      minDays: ACTIVITY_RETENTION_MIN_DAYS,
      maxDays: ACTIVITY_RETENTION_MAX_DAYS,
      cutoff: cutoff.toISOString(),
      totalRecords,
      eligibleForPurge,
      preservedIncidentLinked,
      oldestRecordAt: bounds._min.requestAt?.toISOString() ?? null,
      newestRecordAt: bounds._max.requestAt?.toISOString() ?? null,
      lastPurgeAt: lastPurge?.createdAt.toISOString() ?? null,
      lastPurgeDeleted: purgeDeletedCount(lastPurge?.metadata ?? null),
      sweepEnabled: this.configBoolean('ACTIVITY_LOG_RETENTION_ENABLED', true),
      sweepIntervalSeconds: Math.max(
        this.configNumber('ACTIVITY_LOG_RETENTION_SWEEP_SECONDS', 21_600),
        300,
      ),
      sweepMinimumDays: Math.max(
        clampRetentionDays(
          this.configNumber('ACTIVITY_LOG_RETENTION_MIN_DAYS', ACTIVITY_RETENTION_MIN_DAYS),
        ),
        ACTIVITY_RETENTION_MIN_DAYS,
      ),
    };
  }

  private configBoolean(key: string, fallback: boolean): boolean {
    const value = this.config.get<boolean>(key);
    return value ?? fallback;
  }

  private configNumber(key: string, fallback: number): number {
    return this.config.get<number>(key) ?? fallback;
  }
}

export interface WebsiteActivityRow {
  websiteId: string | null;
  name: string | null;
  domain: string | null;
  total: number;
  allowed: number;
  blocked: number;
  challenged: number;
  logged: number;
  reported: number;
  unknown: number;
  highSeverity: number;
}

export interface RetentionOverview {
  retentionDays: number;
  minDays: number;
  maxDays: number;
  cutoff: string;
  totalRecords: number;
  eligibleForPurge: number;
  preservedIncidentLinked: number;
  oldestRecordAt: string | null;
  newestRecordAt: string | null;
  lastPurgeAt: string | null;
  lastPurgeDeleted: number | null;
  sweepEnabled: boolean;
  sweepIntervalSeconds: number;
  sweepMinimumDays: number;
}

export interface RetentionPurgeResult {
  organizationId: string;
  retentionDays: number;
  cutoff: string;
  deleted: number;
}

function emptyActionCounts(): Record<ActivityAction, number> {
  return {
    ALLOWED: 0,
    BLOCKED: 0,
    REPORTED: 0,
    CHALLENGED: 0,
    LOGGED: 0,
    UNKNOWN: 0,
  };
}

function purgeDeletedCount(metadata: Prisma.JsonValue | null): number | null {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) return null;
  const value = (metadata as Prisma.JsonObject).deleted;
  return typeof value === 'number' ? value : null;
}

function metadataEventId(metadata: Prisma.JsonValue): string | null {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    return null;
  }
  const value = (metadata as Prisma.JsonObject).eventId;
  return typeof value === 'string' && value.length > 0 ? value : null;
}
