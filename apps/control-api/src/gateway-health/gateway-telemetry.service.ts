import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  withOrganizationContext,
  type DatabaseTransaction,
  type Gateway,
  type Prisma,
} from '@shieldx/database';
import type { SecurityEventBatch } from '@shieldx/security-contracts';
import type { Logger } from 'pino';
import type { AuthContext } from '../auth/auth.types';
import { AppException, errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { page } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import type { GatewayHealthQuery, GatewayHeartbeatInput } from './dto/gateway-health.dto';
import {
  aggregateWebsiteTelemetry,
  buildGatewayAlerts,
  buildGatewayFreshness,
  computeGatewayHealth,
  lastVerifiedSignal,
  resolveThresholds,
  type GatewayAlert,
  type GatewayFreshness,
  type GatewayHealth,
  type GatewayHealthStatus,
  type GatewayThresholds,
} from './gateway-health';

const MAX_FAILURE_REASON_LENGTH = 500;
const NOTIFICATION_TYPE = 'gateway_health';

interface AssociatedWebsite {
  id: string;
  name: string;
  domain: string;
  lastEventAt: string | null;
}

export interface PresentedGateway {
  id: string;
  gatewayId: string;
  organizationId: string;
  status: GatewayHealthStatus;
  statusReason: string;
  heartbeatSupported: true;
  lastHeartbeatAt: string | null;
  lastIngestAt: string | null;
  lastSignalAt: string | null;
  lastSignalAgeSeconds: number | null;
  lastEventAt: string | null;
  lastEventOccurredAt: string | null;
  totalEventsReceived: number;
  lastBatchId: string | null;
  lastBatchAccepted: number;
  failedIngestAttempts: number;
  lastFailureAt: string | null;
  lastFailureReason: string | null;
  firstSeenAt: string;
  websites: AssociatedWebsite[];
  freshness: GatewayFreshness;
  alerts: GatewayAlert[];
}

export interface WebsiteTelemetry {
  status: GatewayHealthStatus;
  verified: boolean;
  message: string;
  gatewayId: string | null;
  lastHeartbeatAt: string | null;
  lastIngestAt: string | null;
  lastSignalAt: string | null;
  lastEventAt: string | null;
  secondsSinceLastEvent: number | null;
  lastSuccessfulBatchAt: string | null;
  lastBatchId: string | null;
  lastBatchAccepted: number;
  totalEventsReceived: number;
  failedIngestAttempts: number;
  lastFailureAt: string | null;
  lastFailureReason: string | null;
  alerts: GatewayAlert[];
  gateways: Array<{
    gatewayId: string;
    status: GatewayHealthStatus;
    statusReason: string;
    lastSignalAt: string | null;
    lastEventAt: string | null;
    totalEventsReceived: number;
  }>;
  thresholds: GatewayThresholds;
  generatedAt: string;
}

/**
 * Gateway telemetry reads and writes.
 *
 * Writes happen outside a user session (heartbeat and ingest are service
 * callers), so they open a tenant-scoped transaction explicitly. Reads run
 * through the normal organization-scoped service base so RLS applies.
 */
@Injectable()
export class GatewayTelemetryService extends ScopedService {
  private readonly thresholds: GatewayThresholds;

  constructor(
    config: ConfigService,
    database: DatabaseService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    super(database);
    this.thresholds = resolveThresholds({
      GATEWAY_HEALTHY_WITHIN_SECONDS: config.get<number>('GATEWAY_HEALTHY_WITHIN_SECONDS'),
      GATEWAY_DELAYED_WITHIN_SECONDS: config.get<number>('GATEWAY_DELAYED_WITHIN_SECONDS'),
      GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS: config.get<number>(
        'GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS',
      ),
      GATEWAY_FAILURE_WINDOW_SECONDS: config.get<number>('GATEWAY_FAILURE_WINDOW_SECONDS'),
    });
  }

  getThresholds(): GatewayThresholds {
    return { ...this.thresholds };
  }

  /**
   * Records a gateway heartbeat. The server receive time is the signal; a
   * caller-supplied `sentAt` is deliberately ignored for health purposes.
   */
  async recordHeartbeat(
    input: GatewayHeartbeatInput,
  ): Promise<{ accepted: true; receivedAt: string }> {
    const now = new Date();
    try {
      await withOrganizationContext(
        this.database.client,
        input.organizationId,
        null,
        async (tx) => {
          const organization = await tx.organization.findUnique({
            where: { id: input.organizationId },
            select: { id: true },
          });
          if (!organization) {
            throw errors.validation([
              { path: 'organizationId', message: 'Unknown organizationId' },
            ]);
          }
          await tx.gateway.upsert({
            where: {
              organizationId_gatewayId: {
                organizationId: input.organizationId,
                gatewayId: input.gatewayId,
              },
            },
            create: {
              organizationId: input.organizationId,
              gatewayId: input.gatewayId,
              firstSeenAt: now,
              lastHeartbeatAt: now,
            },
            update: { lastHeartbeatAt: now },
          });
        },
      );
    } catch (error) {
      if (error instanceof AppException) {
        throw error;
      }
      this.logger.warn(
        { err: error, organizationId: input.organizationId, gatewayId: input.gatewayId },
        'Gateway heartbeat could not be recorded',
      );
      throw error;
    }
    return { accepted: true, receivedAt: now.toISOString() };
  }

  /**
   * Records an accepted batch. This is best effort: a telemetry write failure
   * must never turn a successful ingestion into a client-visible error.
   */
  async recordIngestSuccess(batch: SecurityEventBatch): Promise<void> {
    const now = new Date();
    const byOrganization = new Map<
      string,
      { count: number; latestOccurredAt: Date | null; websiteIds: Set<string> }
    >();
    for (const event of batch.events) {
      const entry = byOrganization.get(event.organizationId) ?? {
        count: 0,
        latestOccurredAt: null,
        websiteIds: new Set<string>(),
      };
      entry.count += 1;
      if (event.websiteId) {
        entry.websiteIds.add(event.websiteId);
      }
      const occurredAt = new Date(event.occurredAt);
      if (
        !entry.latestOccurredAt ||
        occurredAt.getTime() > entry.latestOccurredAt.getTime()
      ) {
        entry.latestOccurredAt = occurredAt;
      }
      byOrganization.set(event.organizationId, entry);
    }

    for (const [organizationId, entry] of byOrganization) {
      try {
        await withOrganizationContext(this.database.client, organizationId, null, async (tx) => {
          const existing = await tx.gateway.findUnique({
            where: {
              organizationId_gatewayId: { organizationId, gatewayId: batch.gatewayId },
            },
            select: { lastEventOccurredAt: true, websiteIds: true },
          });
          const nextOccurredAt =
            existing?.lastEventOccurredAt && entry.latestOccurredAt
              ? existing.lastEventOccurredAt.getTime() >= entry.latestOccurredAt.getTime()
                ? existing.lastEventOccurredAt
                : entry.latestOccurredAt
              : (entry.latestOccurredAt ?? existing?.lastEventOccurredAt ?? null);
          // Union reported website ids so association survives event retention
          // and is visible immediately, before the async event processor runs.
          const nextWebsiteIds = [
            ...new Set([...(existing?.websiteIds ?? []), ...entry.websiteIds]),
          ];

          await tx.gateway.upsert({
            where: {
              organizationId_gatewayId: { organizationId, gatewayId: batch.gatewayId },
            },
            create: {
              organizationId,
              gatewayId: batch.gatewayId,
              websiteIds: nextWebsiteIds,
              firstSeenAt: now,
              lastIngestAt: now,
              lastEventAt: now,
              lastEventOccurredAt: nextOccurredAt,
              totalEventsReceived: entry.count,
              lastBatchId: batch.batchId,
              lastBatchAccepted: entry.count,
            },
            update: {
              websiteIds: nextWebsiteIds,
              lastIngestAt: now,
              lastEventAt: now,
              lastEventOccurredAt: nextOccurredAt,
              totalEventsReceived: { increment: entry.count },
              lastBatchId: batch.batchId,
              lastBatchAccepted: entry.count,
            },
          });
        });
      } catch (error) {
        this.logger.warn(
          { err: error, organizationId, gatewayId: batch.gatewayId },
          'Accepted batch telemetry could not be recorded',
        );
      }
    }
  }

  /**
   * Records a rejected batch attempt for every organization in the batch. This
   * is also best effort and never rethrows, because it runs on the error path
   * of ingestion where the real error must win.
   */
  async recordIngestFailure(batch: SecurityEventBatch, reason: string): Promise<void> {
    const now = new Date();
    const organizationIds = [...new Set(batch.events.map((event) => event.organizationId))];
    if (organizationIds.length === 0) {
      return;
    }
    const safeReason = this.sanitizeFailureReason(reason);
    try {
      const knownOrganizations = await this.database.client.organization.findMany({
        where: { id: { in: organizationIds } },
        select: { id: true },
      });
      for (const organization of knownOrganizations) {
        try {
          await withOrganizationContext(
            this.database.client,
            organization.id,
            null,
            (tx) =>
              tx.gateway.upsert({
                where: {
                  organizationId_gatewayId: {
                    organizationId: organization.id,
                    gatewayId: batch.gatewayId,
                  },
                },
                create: {
                  organizationId: organization.id,
                  gatewayId: batch.gatewayId,
                  firstSeenAt: now,
                  failedIngestAttempts: 1,
                  lastFailureAt: now,
                  lastFailureReason: safeReason,
                },
                update: {
                  failedIngestAttempts: { increment: 1 },
                  lastFailureAt: now,
                  lastFailureReason: safeReason,
                },
              }),
          );
        } catch (error) {
          this.logger.warn(
            { err: error, organizationId: organization.id, gatewayId: batch.gatewayId },
            'Failed ingest telemetry could not be recorded',
          );
        }
      }
    } catch (error) {
      this.logger.warn(
        { err: error, gatewayId: batch.gatewayId },
        'Failed ingest telemetry lookup failed',
      );
    }
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: GatewayHealthQuery) {
    return this.run(access, auth, async (tx) => {
      const now = new Date();
      const where: Prisma.GatewayWhereInput = {
        organizationId: access.organizationId,
        ...(query.search
          ? { gatewayId: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const rows = await tx.gateway.findMany({
        where,
        orderBy: [{ lastIngestAt: 'desc' }, { lastHeartbeatAt: 'desc' }, { gatewayId: 'asc' }],
      });
      const websites = await this.associatedWebsites(
        tx,
        access.organizationId,
        rows.map((row) => row.gatewayId),
      );
      const presented = rows.map((row) =>
        this.present(row, websites.get(row.gatewayId) ?? [], now),
      );
      const summary = { HEALTHY: 0, DELAYED: 0, OFFLINE: 0, UNKNOWN: 0 };
      for (const item of presented) {
        summary[item.status] += 1;
      }
      const filtered = query.status
        ? presented.filter((item) => item.status === query.status)
        : presented;
      return {
        ...page(filtered.slice(query.offset, query.offset + query.limit), filtered.length, query),
        summary,
        thresholds: this.thresholds,
        generatedAt: now.toISOString(),
      };
    });
  }

  async detail(access: OrganizationAccess, auth: AuthContext, gatewayId: string) {
    return this.run(access, auth, async (tx) => {
      const now = new Date();
      const row = await tx.gateway.findUnique({
        where: {
          organizationId_gatewayId: {
            organizationId: access.organizationId,
            gatewayId,
          },
        },
      });
      if (!row) {
        throw errors.notFound('Gateway not found');
      }
      const websites = await this.associatedWebsites(tx, access.organizationId, [row.gatewayId]);
      return {
        gateway: this.present(row, websites.get(row.gatewayId) ?? [], now),
        thresholds: this.thresholds,
        generatedAt: now.toISOString(),
      };
    });
  }

  async websiteTelemetry(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
  ): Promise<WebsiteTelemetry> {
    return this.run(access, auth, (tx) =>
      this.websiteTelemetryInTransaction(tx, access.organizationId, websiteId),
    );
  }

  /**
   * Website telemetry inside an existing tenant transaction. The website
   * security status endpoint calls this so its telemetry block and protection
   * state see the same snapshot.
   */
  async websiteTelemetryInTransaction(
    tx: DatabaseTransaction,
    organizationId: string,
    websiteId: string,
    now: Date = new Date(),
  ): Promise<WebsiteTelemetry> {
    const groups = await tx.securityEvent.groupBy({
      by: ['gatewayId'],
      where: {
        organizationId,
        websiteId,
        gatewayId: { not: '' },
      },
      _max: { receivedAt: true, occurredAt: true },
      _count: { _all: true },
    });
    const groupByGateway = new Map(groups.map((group) => [group.gatewayId, group]));

    // Gateways associated through a reported website id are included even when
    // their events have aged out of retention. A heartbeat-only gateway has no
    // events, so it is only discovered this way.
    const associated = await tx.gateway.findMany({
      where: { organizationId, websiteIds: { has: websiteId } },
      select: { gatewayId: true },
    });
    const gatewayIds = [
      ...new Set([
        ...groups.map((group) => group.gatewayId),
        ...associated.map((row) => row.gatewayId),
      ]),
    ];
    const rows = gatewayIds.length
      ? await tx.gateway.findMany({
          where: { organizationId, gatewayId: { in: gatewayIds } },
        })
      : [];
    const byGateway = new Map(rows.map((row) => [row.gatewayId, row]));

    const entries = gatewayIds.map((gatewayId) => {
      const row = byGateway.get(gatewayId);
      const group = groupByGateway.get(gatewayId);
      const facts = {
        gatewayId,
        firstSeenAt: row?.firstSeenAt ?? group?._max.receivedAt ?? now,
        lastHeartbeatAt: row?.lastHeartbeatAt ?? null,
        lastIngestAt: row?.lastIngestAt ?? null,
        // Prefer the per-website event time so the card reflects this website,
        // not activity on another site behind the same gateway.
        lastEventAt: group?._max.receivedAt ?? row?.lastEventAt ?? null,
        lastEventOccurredAt: group?._max.occurredAt ?? row?.lastEventOccurredAt ?? null,
        totalEventsReceived: row?.totalEventsReceived ?? group?._count._all ?? 0,
        lastBatchId: row?.lastBatchId ?? null,
        lastBatchAccepted: row?.lastBatchAccepted ?? 0,
        failedIngestAttempts: row?.failedIngestAttempts ?? 0,
        lastFailureAt: row?.lastFailureAt ?? null,
        lastFailureReason: row?.lastFailureReason ?? null,
      };
      const health = computeGatewayHealth(facts, this.thresholds, now);
      const alerts = buildGatewayAlerts(facts, health, this.thresholds, now);
      return { facts, health, alerts };
    });

    const summary = aggregateWebsiteTelemetry(entries);
    entries.sort((a, b) => {
      const aSignal = lastVerifiedSignal(a.facts)?.getTime() ?? 0;
      const bSignal = lastVerifiedSignal(b.facts)?.getTime() ?? 0;
      if (aSignal !== bSignal) return bSignal - aSignal;
      const aEvent = a.facts.lastEventAt?.getTime() ?? 0;
      const bEvent = b.facts.lastEventAt?.getTime() ?? 0;
      return bEvent - aEvent;
    });
    const primary = entries[0];
    const freshness = primary
      ? buildGatewayFreshness(primary.facts, primary.health, this.thresholds, now)
      : null;

    return {
      status: summary.status,
      verified: summary.verified,
      message:
        summary.status === 'UNKNOWN'
          ? 'No verified gateway telemetry has been received for this website yet.'
          : primary?.health.statusReason ?? 'Telemetry is available.',
      gatewayId: primary?.facts.gatewayId ?? null,
      lastHeartbeatAt: primary?.facts.lastHeartbeatAt?.toISOString() ?? null,
      lastIngestAt: primary?.facts.lastIngestAt?.toISOString() ?? null,
      lastSignalAt: primary?.health.lastSignalAt?.toISOString() ?? null,
      lastEventAt: primary?.facts.lastEventAt?.toISOString() ?? null,
      secondsSinceLastEvent: freshness?.secondsSinceLastEvent ?? null,
      lastSuccessfulBatchAt: freshness?.lastSuccessfulBatchAt ?? null,
      lastBatchId: freshness?.lastBatchId ?? null,
      lastBatchAccepted: freshness?.lastBatchAccepted ?? 0,
      totalEventsReceived: primary?.facts.totalEventsReceived ?? 0,
      failedIngestAttempts: primary?.facts.failedIngestAttempts ?? 0,
      lastFailureAt: primary?.facts.lastFailureAt?.toISOString() ?? null,
      lastFailureReason: primary?.facts.lastFailureReason ?? null,
      alerts: entries.flatMap((entry) => entry.alerts),
      gateways: entries.map((entry) => ({
        gatewayId: entry.facts.gatewayId,
        status: entry.health.status,
        statusReason: entry.health.statusReason,
        lastSignalAt: entry.health.lastSignalAt?.toISOString() ?? null,
        lastEventAt: entry.facts.lastEventAt?.toISOString() ?? null,
        totalEventsReceived: entry.facts.totalEventsReceived,
      })),
      thresholds: this.thresholds,
      generatedAt: now.toISOString(),
    };
  }

  /**
   * Evaluates every gateway in one organization and emits deduplicated
   * notifications for evidence-backed alerts. Gateways that never reported are
   * UNKNOWN and produce no alert.
   */
  async sweepAlerts(
    organizationId: string,
    dedupeSeconds: number,
  ): Promise<{ evaluated: number; created: number }> {
    const now = new Date();
    const dedupeSince = new Date(now.getTime() - dedupeSeconds * 1_000);
    return this.database.withOrganization(organizationId, null, async (tx) => {
      const rows = await tx.gateway.findMany({ where: { organizationId } });
      let created = 0;
      for (const row of rows) {
        const facts = {
          gatewayId: row.gatewayId,
          firstSeenAt: row.firstSeenAt,
          lastHeartbeatAt: row.lastHeartbeatAt,
          lastIngestAt: row.lastIngestAt,
          lastEventAt: row.lastEventAt,
          lastEventOccurredAt: row.lastEventOccurredAt,
          totalEventsReceived: row.totalEventsReceived,
          lastBatchId: row.lastBatchId,
          lastBatchAccepted: row.lastBatchAccepted,
          failedIngestAttempts: row.failedIngestAttempts,
          lastFailureAt: row.lastFailureAt,
          lastFailureReason: row.lastFailureReason,
        };
        const health = computeGatewayHealth(facts, this.thresholds, now);
        const alerts = buildGatewayAlerts(facts, health, this.thresholds, now);
        for (const alert of alerts) {
          const existing = await tx.notification.findFirst({
            where: {
              organizationId,
              type: NOTIFICATION_TYPE,
              title: alert.title,
              createdAt: { gte: dedupeSince },
            },
            select: { id: true },
          });
          if (existing) {
            continue;
          }
          await tx.notification.create({
            data: {
              organizationId,
              userId: null,
              type: NOTIFICATION_TYPE,
              title: alert.title,
              body: alert.message,
            },
          });
          created += 1;
        }
      }
      return { evaluated: rows.length, created };
    });
  }

  private present(
    row: Gateway,
    websites: AssociatedWebsite[],
    now: Date,
  ): PresentedGateway {
    const facts = {
      gatewayId: row.gatewayId,
      firstSeenAt: row.firstSeenAt,
      lastHeartbeatAt: row.lastHeartbeatAt,
      lastIngestAt: row.lastIngestAt,
      lastEventAt: row.lastEventAt,
      lastEventOccurredAt: row.lastEventOccurredAt,
      totalEventsReceived: row.totalEventsReceived,
      lastBatchId: row.lastBatchId,
      lastBatchAccepted: row.lastBatchAccepted,
      failedIngestAttempts: row.failedIngestAttempts,
      lastFailureAt: row.lastFailureAt,
      lastFailureReason: row.lastFailureReason,
    };
    const health = computeGatewayHealth(facts, this.thresholds, now);
    return {
      id: row.id,
      gatewayId: row.gatewayId,
      organizationId: row.organizationId,
      status: health.status,
      statusReason: health.statusReason,
      heartbeatSupported: true,
      lastHeartbeatAt: row.lastHeartbeatAt?.toISOString() ?? null,
      lastIngestAt: row.lastIngestAt?.toISOString() ?? null,
      lastSignalAt: health.lastSignalAt?.toISOString() ?? null,
      lastSignalAgeSeconds: health.lastSignalAgeSeconds,
      lastEventAt: row.lastEventAt?.toISOString() ?? null,
      lastEventOccurredAt: row.lastEventOccurredAt?.toISOString() ?? null,
      totalEventsReceived: row.totalEventsReceived,
      lastBatchId: row.lastBatchId,
      lastBatchAccepted: row.lastBatchAccepted,
      failedIngestAttempts: row.failedIngestAttempts,
      lastFailureAt: row.lastFailureAt?.toISOString() ?? null,
      lastFailureReason: row.lastFailureReason,
      firstSeenAt: row.firstSeenAt.toISOString(),
      websites,
      freshness: buildGatewayFreshness(facts, health, this.thresholds, now),
      alerts: buildGatewayAlerts(facts, health, this.thresholds, now),
    };
  }

  private async associatedWebsites(
    tx: DatabaseTransaction,
    organizationId: string,
    gatewayIds: string[],
  ): Promise<Map<string, AssociatedWebsite[]>> {
    const result = new Map<string, AssociatedWebsite[]>();
    if (gatewayIds.length === 0) {
      return result;
    }
    // Association comes from two honest sources: the website ids the gateway
    // reported in accepted batches (stored immediately) and historical events
    // that still exist. Stored ids keep the link after event retention.
    const rows = await tx.gateway.findMany({
      where: { organizationId, gatewayId: { in: gatewayIds } },
      select: { gatewayId: true, websiteIds: true },
    });
    const groups = await tx.securityEvent.groupBy({
      by: ['gatewayId', 'websiteId'],
      where: {
        organizationId,
        gatewayId: { in: gatewayIds },
        websiteId: { not: null },
      },
      _max: { receivedAt: true },
    });

    const links = new Map<string, Map<string, string | null>>();
    const link = (gatewayId: string, websiteId: string, lastEventAt: string | null) => {
      const perGateway = links.get(gatewayId) ?? new Map<string, string | null>();
      const existing = perGateway.get(websiteId) ?? null;
      if (!existing || (lastEventAt && lastEventAt > existing)) {
        perGateway.set(websiteId, lastEventAt ?? existing);
      } else {
        perGateway.set(websiteId, existing);
      }
      links.set(gatewayId, perGateway);
    };

    for (const row of rows) {
      for (const websiteId of row.websiteIds) {
        link(row.gatewayId, websiteId, null);
      }
    }
    for (const group of groups) {
      if (!group.websiteId) continue;
      link(group.gatewayId, group.websiteId, group._max.receivedAt?.toISOString() ?? null);
    }

    const websiteIds = [
      ...new Set(
        [...links.values()].flatMap((perGateway) => [...perGateway.keys()]),
      ),
    ];
    const websites = websiteIds.length
      ? await tx.website.findMany({
          where: { organizationId, id: { in: websiteIds } },
          select: { id: true, name: true, domain: true },
        })
      : [];
    const websiteById = new Map(websites.map((website) => [website.id, website]));
    for (const [gatewayId, perGateway] of links) {
      const list: AssociatedWebsite[] = [];
      for (const [websiteId, lastEventAt] of perGateway) {
        const website = websiteById.get(websiteId);
        if (!website) continue;
        list.push({ ...website, lastEventAt });
      }
      list.sort((a, b) => (b.lastEventAt ?? '').localeCompare(a.lastEventAt ?? ''));
      result.set(gatewayId, list);
    }
    return result;
  }

  private sanitizeFailureReason(reason: string): string {
    const withoutToken = reason.replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [redacted]');
    return withoutToken.slice(0, MAX_FAILURE_REASON_LENGTH);
  }
}
