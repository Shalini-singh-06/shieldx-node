import { Injectable } from '@nestjs/common';
import {
  EnvironmentType,
  EventAction,
  EventSeverity,
  IncidentStatus,
  Prisma,
  ReportScope,
  ReportStatus,
  SslStatus,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { GatewayTelemetryService } from '../gateway-health/gateway-telemetry.service';
import type {
  CreateSecurityReportInput,
  EnvironmentComparisonQuery,
  EnvironmentQuery,
  ReportDownloadQuery,
  SecurityEventsQuery,
  SecurityOverviewQuery,
  SecurityReportQuery,
  WebsiteSecurityQuery,
} from './dto/security.dto';
import { buildPdf } from './pdf';

export type ProtectionStateKey =
  | 'pending_verification'
  | 'verified'
  | 'ssl_pending'
  | 'configuration_pending'
  | 'protected'
  | 'failed'
  | 'suspended';

export interface ProtectionState {
  key: ProtectionStateKey;
  label: string;
  tone: 'amber' | 'sky' | 'emerald' | 'rose' | 'slate';
  gatewayVerified: boolean;
}

const PROTECTION_LABELS: Record<ProtectionStateKey, ProtectionState['label']> = {
  pending_verification: 'Pending Verification',
  verified: 'Verified',
  ssl_pending: 'SSL Pending',
  configuration_pending: 'Configuration Pending',
  protected: 'Protected',
  failed: 'Failed',
  suspended: 'Suspended',
};

const PROTECTION_TONES: Record<ProtectionStateKey, ProtectionState['tone']> = {
  pending_verification: 'amber',
  verified: 'sky',
  ssl_pending: 'amber',
  configuration_pending: 'amber',
  protected: 'emerald',
  failed: 'rose',
  suspended: 'slate',
};

/** Derived lifecycle state. "Protected" requires gateway-verified traffic. */
export function deriveProtectionState(
  website: {
    status: string;
    onboardingState: string;
    proxyStatus: string;
    trafficVerifiedAt: Date | null;
  },
  telemetry?: { status: string } | null,
): ProtectionState {
  // A verified gateway that has gone offline cannot be enforcing protection.
  // An unverified gateway (UNKNOWN) does not erase a stored traffic
  // verification, but it is never shown as Protected on its own.
  const telemetryOffline = telemetry?.status === 'OFFLINE';
  const gatewayVerified =
    website.onboardingState === 'protected' &&
    website.proxyStatus === 'routing' &&
    website.trafficVerifiedAt !== null &&
    !telemetryOffline;

  let key: ProtectionStateKey;
  if (website.onboardingState === 'suspended' || website.status === 'PAUSED') {
    key = 'suspended';
  } else if (website.onboardingState === 'failed') {
    key = 'failed';
  } else if (gatewayVerified) {
    key = 'protected';
  } else if (website.onboardingState === 'ssl_pending') {
    key = 'ssl_pending';
  } else if (website.onboardingState === 'verified') {
    key = 'verified';
  } else if (
    website.onboardingState === 'origin_pending' ||
    website.onboardingState === 'ready_for_dns' ||
    website.onboardingState === 'proxy_verification' ||
    website.onboardingState === 'protected'
  ) {
    // "protected" without verified gateway traffic is not yet protected.
    key = 'configuration_pending';
  } else {
    key = 'pending_verification';
  }

  return {
    key,
    label: PROTECTION_LABELS[key],
    tone: PROTECTION_TONES[key],
    gatewayVerified,
  };
}

function resolveRange(query: { from?: Date; to?: Date; days: number }) {
  const to = query.to ?? new Date();
  const from = query.from ?? new Date(to.getTime() - query.days * 24 * 60 * 60 * 1000);
  return { from, to };
}

function toCsv(rows: Array<Array<string | number>>): string {
  return rows
    .map((row) =>
      row
        .map((cell) => {
          const value = String(cell ?? '');
          return /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
        })
        .join(','),
    )
    .join('\r\n');
}

@Injectable()
export class SecurityService extends ScopedService {
  constructor(
    database: DatabaseService,
    private readonly gateways: GatewayTelemetryService,
  ) {
    super(database);
  }

  /**
   * Organization-wide security posture. Every figure is aggregated from stored
   * rows; nothing is synthesized. `protectedWebsites` only counts websites whose
   * gateway proxy is verified as routing live traffic.
   */
  async overview(access: OrganizationAccess, auth: AuthContext, query: SecurityOverviewQuery) {
    const { from, to } = resolveRange(query);
    const totalOrganizations = await this.database.withUser(auth.user.id, (tx) =>
      tx.membership.count({ where: { userId: auth.user.id } }),
    );

    return this.run(access, auth, async (tx) => {
      const websiteWhere: Prisma.WebsiteWhereInput = {
        organizationId: access.organizationId,
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.websiteId ? { id: query.websiteId } : {}),
      };
      const eventWhere: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        occurredAt: { gte: from, lte: to },
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.environment
          ? { website: { environment: query.environment } }
          : {}),
      };

      const [
        websites,
        actionGroups,
        categories,
        incidents,
        sslGroups,
        expiringSsl,
        simulatedCount,
        eventTotal,
      ] = await Promise.all([
        tx.website.findMany({
          where: websiteWhere,
          select: {
            id: true,
            name: true,
            domain: true,
            status: true,
            environment: true,
            onboardingState: true,
            proxyStatus: true,
            trafficVerifiedAt: true,
            lastTrafficAt: true,
            health: true,
          },
          orderBy: { name: 'asc' },
        }),
        tx.securityEvent.groupBy({
          by: ['action'],
          where: eventWhere,
          _count: { _all: true },
        }),
        tx.securityEvent.groupBy({
          by: ['category'],
          where: eventWhere,
          _count: { _all: true },
          orderBy: { _count: { category: 'desc' } },
          take: 10,
        }),
        tx.incident.groupBy({
          by: ['status'],
          where: {
            organizationId: access.organizationId,
            ...(query.websiteId ? { websiteId: query.websiteId } : {}),
          },
          _count: { _all: true },
        }),
        tx.sslCertificate.groupBy({
          by: ['status'],
          where: { organizationId: access.organizationId },
          _count: { _all: true },
        }),
        tx.sslCertificate.count({
          where: {
            organizationId: access.organizationId,
            status: SslStatus.ACTIVE,
            expiresAt: {
              gte: new Date(),
              lte: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
            },
          },
        }),
        tx.securityEvent.count({ where: { ...eventWhere, simulated: true } }),
        tx.securityEvent.count({ where: eventWhere }),
      ]);

      const actionCounts = Object.fromEntries(
        actionGroups.map((row) => [row.action, row._count._all]),
      ) as Record<string, number>;
      // Protection is derived from each website's own telemetry snapshot, the
      // same source the website detail page uses. Otherwise a verified site
      // whose gateway has gone offline would still be counted as protected here
      // while its detail page reports Configuration Pending.
      const telemetryByWebsite = new Map<string, { status: string }>();
      for (const website of websites) {
        telemetryByWebsite.set(
          website.id,
          await this.gateways.websiteTelemetryInTransaction(tx, access.organizationId, website.id),
        );
      }
      const derived = websites.map((website) => ({
        ...website,
        protection: deriveProtectionState(website, telemetryByWebsite.get(website.id)),
      }));

      const environmentSummary = (Object.values(EnvironmentType) as EnvironmentType[]).map(
        (environment) => {
          const inEnv = derived.filter((website) => website.environment === environment);
          return {
            environment,
            websites: inEnv.length,
            protectedWebsites: inEnv.filter((website) => website.protection.key === 'protected')
              .length,
            pending: inEnv.filter(
              (website) =>
                website.protection.key === 'pending_verification' ||
                website.protection.key === 'verified' ||
                website.protection.key === 'ssl_pending' ||
                website.protection.key === 'configuration_pending',
            ).length,
            failed: inEnv.filter((website) => website.protection.key === 'failed').length,
            suspended: inEnv.filter((website) => website.protection.key === 'suspended').length,
          };
        },
      );

      const sslByStatus = Object.fromEntries(
        sslGroups.map((row) => [row.status, row._count._all]),
      ) as Record<string, number>;

      return {
        range: { from, to },
        generatedAt: new Date(),
        source: 'database',
        note:
          'All figures are aggregated from stored websites, SSL certificates and security events for this organization. ' +
          'A website is only counted as protected when its gateway proxy is verified as routing live traffic.',
        kpis: {
          totalOrganizations,
          totalWebsites: websites.length,
          protectedWebsites: derived.filter((website) => website.protection.key === 'protected')
            .length,
          pendingVerification: derived.filter(
            (website) => website.protection.key === 'pending_verification',
          ).length,
          configurationPending: derived.filter(
            (website) => website.protection.key === 'configuration_pending',
          ).length,
          sslPending: derived.filter((website) => website.protection.key === 'ssl_pending').length,
          failedWebsites: derived.filter((website) => website.protection.key === 'failed').length,
          suspendedWebsites: derived.filter((website) => website.protection.key === 'suspended')
            .length,
          activeIncidents: incidents
            .filter((row) =>
              row.status === IncidentStatus.OPEN ||
              row.status === IncidentStatus.ACKNOWLEDGED ||
              row.status === IncidentStatus.INVESTIGATING ||
              row.status === IncidentStatus.CONTAINED ||
              row.status === IncidentStatus.REOPENED,
            )
            .reduce((sum, row) => sum + row._count._all, 0),
          totalBlockedRequests: actionCounts[EventAction.BLOCK] ?? 0,
          totalAllowedRequests: actionCounts[EventAction.ALLOW] ?? 0,
          totalChallengedRequests: actionCounts[EventAction.CHALLENGE] ?? 0,
          totalEvents: eventTotal,
          simulatedEvents: simulatedCount,
          observedEvents: eventTotal - simulatedCount,
        },
        attackCategories: categories.map((row) => ({
          category: row.category,
          count: row._count._all,
        })),
        traffic: {
          total: eventTotal,
          blocked: actionCounts[EventAction.BLOCK] ?? 0,
          allowed: actionCounts[EventAction.ALLOW] ?? 0,
          challenged: actionCounts[EventAction.CHALLENGE] ?? 0,
          logged: actionCounts[EventAction.LOG] ?? 0,
          simulated: simulatedCount,
        },
        incidents: Object.fromEntries(incidents.map((row) => [row.status, row._count._all])),
        ssl: {
          byStatus: {
            active: sslByStatus[SslStatus.ACTIVE] ?? 0,
            pending: sslByStatus[SslStatus.PENDING] ?? 0,
            expired: sslByStatus[SslStatus.EXPIRED] ?? 0,
          },
          expiringSoon: expiringSsl,
          total: sslGroups.reduce((sum, row) => sum + row._count._all, 0),
        },
        environments: environmentSummary,
        websites: derived.map((website) => ({
          id: website.id,
          name: website.name,
          domain: website.domain,
          environment: website.environment,
          health: website.health,
          lastTrafficAt: website.lastTrafficAt,
          protection: website.protection,
        })),
      };
    });
  }

  async websiteSecurityStatus(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    query: WebsiteSecurityQuery,
  ) {
    assertValidId(websiteId);
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
      });
      present(website, 'Website not found');

      const telemetry = await this.gateways.websiteTelemetryInTransaction(
        tx,
        access.organizationId,
        websiteId,
      );

      const [domains, ssl, actionGroups, categories, incidents, assignments] =
        await Promise.all([
          tx.domainVerification.findMany({
            where: { websiteId, organizationId: access.organizationId },
            orderBy: [{ isPrimary: 'desc' }, { createdAt: 'asc' }],
          }),
          tx.sslCertificate.findMany({
            where: { websiteId, organizationId: access.organizationId },
            orderBy: { expiresAt: 'desc' },
            take: 5,
          }),
          tx.securityEvent.groupBy({
            by: ['action'],
            where: {
              organizationId: access.organizationId,
              websiteId,
              occurredAt: { gte: from, lte: to },
            },
            _count: { _all: true },
          }),
          tx.securityEvent.groupBy({
            by: ['category'],
            where: {
              organizationId: access.organizationId,
              websiteId,
              occurredAt: { gte: from, lte: to },
            },
            _count: { _all: true },
            orderBy: { _count: { category: 'desc' } },
            take: 8,
          }),
          tx.incident.groupBy({
            by: ['status'],
            where: { organizationId: access.organizationId, websiteId },
            _count: { _all: true },
          }),
          tx.policyAssignment.findMany({
            where: { organizationId: access.organizationId, websiteId },
            include: {
              policy: { select: { id: true, name: true, mode: true, enabled: true } },
            },
            orderBy: { createdAt: 'asc' },
          }),
        ]);

      const actionCounts = Object.fromEntries(
        actionGroups.map((row) => [row.action, row._count._all]),
      ) as Record<string, number>;

      return {
        range: { from, to },
        website: {
          id: website.id,
          name: website.name,
          domain: website.domain,
          status: website.status,
          environment: website.environment,
          protectionMode: website.protectionMode,
          onboardingState: website.onboardingState,
          proxyStatus: website.proxyStatus,
          proxyStatusDetail: website.proxyStatusDetail,
          health: website.health,
          healthMessage: website.healthMessage,
          lastHealthCheckAt: website.lastHealthCheckAt,
          lastTrafficAt: website.lastTrafficAt,
          trafficVerifiedAt: website.trafficVerifiedAt,
          protectionActivatedAt: website.protectionActivatedAt,
        },
        protection: deriveProtectionState(website, telemetry),
        telemetry,
        domains: domains.map((domain) => ({
          id: domain.id,
          domain: domain.domain,
          method: domain.method,
          status: domain.status,
          isPrimary: domain.isPrimary,
          verifiedAt: domain.verifiedAt,
          lastCheckedAt: domain.lastCheckedAt,
          failureReason: domain.failureReason,
        })),
        ssl: ssl.map((certificate) => ({
          id: certificate.id,
          issuer: certificate.issuer,
          status: certificate.status,
          issuedAt: certificate.issuedAt,
          expiresAt: certificate.expiresAt,
          autoRenew: certificate.autoRenew,
          simulated: certificate.simulated,
        })),
        traffic: {
          total: actionGroups.reduce((sum, row) => sum + row._count._all, 0),
          blocked: actionCounts[EventAction.BLOCK] ?? 0,
          allowed: actionCounts[EventAction.ALLOW] ?? 0,
          challenged: actionCounts[EventAction.CHALLENGE] ?? 0,
        },
        attackCategories: categories.map((row) => ({
          category: row.category,
          count: row._count._all,
        })),
        incidents: Object.fromEntries(incidents.map((row) => [row.status, row._count._all])),
        policies: assignments.map((assignment) => ({
          assignmentId: assignment.id,
          policyId: assignment.policy.id,
          name: assignment.policy.name,
          mode: assignment.mode ?? assignment.policy.mode,
          enabled: assignment.enabled && assignment.policy.enabled,
          overrides: assignment.overrides,
        })),
      };
    });
  }

  async websiteSecurityEvents(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    query: SecurityEventsQuery,
  ) {
    assertValidId(websiteId);
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(website, 'Website not found');
      const where: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        websiteId,
        occurredAt: { gte: from, lte: to },
        ...(query.severity ? { severity: query.severity as EventSeverity } : {}),
        ...(query.action ? { action: query.action as EventAction } : {}),
        ...(query.category
          ? { category: { equals: query.category, mode: 'insensitive' } }
          : {}),
        ...(query.simulated === undefined ? {} : { simulated: query.simulated }),
      };
      const [items, total] = await Promise.all([
        tx.securityEvent.findMany({
          where,
          orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.securityEvent.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  /**
   * Environment rollup. Environments are represented as separate Website rows,
   * so this groups the existing records rather than inventing a second store.
   */
  async environments(access: OrganizationAccess, auth: AuthContext, query: EnvironmentQuery) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const [websites, policyGroups, assignmentGroups, eventGroups] = await Promise.all([
        tx.website.findMany({
          where: { organizationId: access.organizationId },
          select: {
            id: true,
            name: true,
            domain: true,
            status: true,
            environment: true,
            onboardingState: true,
            proxyStatus: true,
            trafficVerifiedAt: true,
            lastTrafficAt: true,
          },
          orderBy: { name: 'asc' },
        }),
        tx.policy.groupBy({
          by: ['environment'],
          where: { organizationId: access.organizationId },
          _count: { _all: true },
        }),
        tx.policyAssignment.groupBy({
          by: ['environment'],
          where: { organizationId: access.organizationId },
          _count: { _all: true },
        }),
        tx.securityEvent.groupBy({
          by: ['websiteId'],
          where: {
            organizationId: access.organizationId,
            occurredAt: { gte: from, lte: to },
          },
          _count: { _all: true },
        }),
      ]);

      const policyByEnv = new Map(
        policyGroups.map((row) => [row.environment, row._count._all]),
      );
      const assignmentByEnv = new Map(
        assignmentGroups.map((row) => [row.environment, row._count._all]),
      );
      const eventsByWebsite = new Map(
        eventGroups.map((row) => [row.websiteId, row._count._all]),
      );

      const items = (Object.values(EnvironmentType) as EnvironmentType[]).map(
        (environment) => {
          const inEnv = websites.filter((website) => website.environment === environment);
          const derived = inEnv.map((website) => ({
            ...website,
            protection: deriveProtectionState(website),
            eventCount: eventsByWebsite.get(website.id) ?? 0,
          }));
          return {
            environment,
            websites: derived.map((website) => ({
              id: website.id,
              name: website.name,
              domain: website.domain,
              eventCount: website.eventCount,
              lastTrafficAt: website.lastTrafficAt,
              protection: website.protection,
            })),
            websiteCount: inEnv.length,
            protectedCount: derived.filter((website) => website.protection.key === 'protected')
              .length,
            policyCount: policyByEnv.get(environment) ?? 0,
            assignmentCount: assignmentByEnv.get(environment) ?? 0,
            eventCount: derived.reduce((sum, website) => sum + website.eventCount, 0),
          };
        },
      );

      return { range: { from, to }, items };
    });
  }

  async environmentComparison(
    access: OrganizationAccess,
    auth: AuthContext,
    query: EnvironmentComparisonQuery,
  ) {
    const { from, to } = resolveRange(query);
    const selected = query.environments?.length
      ? query.environments
      : (Object.values(EnvironmentType) as EnvironmentType[]);
    return this.run(access, auth, async (tx) => {
      const websites = await tx.website.findMany({
        where: {
          organizationId: access.organizationId,
          environment: { in: selected },
        },
        select: {
          id: true,
          name: true,
          environment: true,
          status: true,
          onboardingState: true,
          proxyStatus: true,
          trafficVerifiedAt: true,
        },
      });
      const eventGroups = await tx.securityEvent.groupBy({
        by: ['websiteId', 'action'],
        where: {
          organizationId: access.organizationId,
          occurredAt: { gte: from, lte: to },
          websiteId: { in: websites.map((website) => website.id) },
        },
        _count: { _all: true },
      });
      const perWebsite = new Map<string, { total: number; blocked: number }>();
      for (const row of eventGroups) {
        if (!row.websiteId) {
          continue;
        }
        const entry = perWebsite.get(row.websiteId) ?? { total: 0, blocked: 0 };
        entry.total += row._count._all;
        if (row.action === EventAction.BLOCK) {
          entry.blocked += row._count._all;
        }
        perWebsite.set(row.websiteId, entry);
      }

      const items = selected.map((environment) => {
        const inEnv = websites.filter((website) => website.environment === environment);
        const derived = inEnv.map((website) => ({
          ...website,
          protection: deriveProtectionState(website),
        }));
        const totals = inEnv.reduce(
          (sum, website) => {
            const entry = perWebsite.get(website.id) ?? { total: 0, blocked: 0 };
            return { total: sum.total + entry.total, blocked: sum.blocked + entry.blocked };
          },
          { total: 0, blocked: 0 },
        );
        return {
          environment,
          websiteCount: inEnv.length,
          protectedCount: derived.filter((website) => website.protection.key === 'protected')
            .length,
          pendingCount: derived.filter(
            (website) => website.protection.key !== 'protected' && website.protection.key !== 'failed' && website.protection.key !== 'suspended',
          ).length,
          totalEvents: totals.total,
          blockedEvents: totals.blocked,
          websites: derived.map((website) => ({
            id: website.id,
            name: website.name,
            protection: website.protection,
            eventCount: perWebsite.get(website.id)?.total ?? 0,
          })),
        };
      });

      return { range: { from, to }, items };
    });
  }

  // --------------------------------------------------------------- reports

  async listReports(access: OrganizationAccess, auth: AuthContext, query: SecurityReportQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ReportWhereInput = {
        organizationId: access.organizationId,
        // Executive reports are listed and downloaded through the executive
        // module only, where the executive:read permission is enforced.
        executiveTemplate: null,
        ...(query.scope ? { scope: query.scope } : {}),
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.search ? { name: { contains: query.search, mode: 'insensitive' } } : {}),
      };
      const [items, total] = await Promise.all([
        tx.report.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          select: {
            id: true,
            name: true,
            format: true,
            status: true,
            scope: true,
            environment: true,
            websiteId: true,
            rangeStart: true,
            rangeEnd: true,
            rowCount: true,
            generatedAt: true,
            createdAt: true,
          },
        }),
        tx.report.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async getReport(access: OrganizationAccess, auth: AuthContext, reportId: string) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const report = await tx.report.findFirst({
        where: {
          id: reportId,
          organizationId: access.organizationId,
          executiveTemplate: null,
        },
      });
      present(report, 'Report not found');
      return report;
    });
  }

  /**
   * Builds the report summary from stored rows in the requested window. The
   * summary is persisted as JSON so a download always reflects the data that
   * was captured at generation time, not a later re-query.
   */
  private async buildReportData(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    input: {
      scope: ReportScope;
      websiteId: string | null;
      environment: EnvironmentType | null;
      from: Date;
      to: Date;
    },
  ) {
    const websiteWhere: Prisma.WebsiteWhereInput = {
      organizationId: access.organizationId,
      ...(input.websiteId ? { id: input.websiteId } : {}),
      ...(input.environment ? { environment: input.environment } : {}),
    };
    const eventScope: Prisma.SecurityEventWhereInput = {
      organizationId: access.organizationId,
      occurredAt: { gte: input.from, lte: input.to },
      ...(input.websiteId ? { websiteId: input.websiteId } : {}),
      ...(input.environment ? { website: { environment: input.environment } } : {}),
    };

    const [websites, actionGroups, categories, incidents] = await Promise.all([
      tx.website.findMany({
        where: websiteWhere,
        select: {
          id: true,
          name: true,
          domain: true,
          environment: true,
          status: true,
          onboardingState: true,
          proxyStatus: true,
          trafficVerifiedAt: true,
        },
        orderBy: { name: 'asc' },
      }),
      tx.securityEvent.groupBy({
        by: ['action'],
        where: eventScope,
        _count: { _all: true },
      }),
      tx.securityEvent.groupBy({
        by: ['category'],
        where: eventScope,
        _count: { _all: true },
        orderBy: { _count: { category: 'desc' } },
        take: 10,
      }),
      tx.incident.groupBy({
        by: ['status'],
        where: {
          organizationId: access.organizationId,
          ...(input.websiteId ? { websiteId: input.websiteId } : {}),
        },
        _count: { _all: true },
      }),
    ]);

    const actionCounts = Object.fromEntries(
      actionGroups.map((row) => [row.action, row._count._all]),
    ) as Record<string, number>;
    const derived = websites.map((website) => ({
      ...website,
      protection: deriveProtectionState(website),
    }));

    const rows = derived.map((website) => ({
      website: website.name,
      domain: website.domain,
      environment: website.environment,
      protection: website.protection.label,
      gatewayVerified: website.protection.gatewayVerified,
    }));

    return {
      range: { from: input.from, to: input.to },
      scope: input.scope,
      totals: {
        websites: websites.length,
        protectedWebsites: derived.filter((website) => website.protection.key === 'protected')
          .length,
        totalEvents: actionGroups.reduce((sum, row) => sum + row._count._all, 0),
        blocked: actionCounts[EventAction.BLOCK] ?? 0,
        allowed: actionCounts[EventAction.ALLOW] ?? 0,
        challenged: actionCounts[EventAction.CHALLENGE] ?? 0,
        activeIncidents: incidents
          .filter(
            (row) =>
              row.status !== IncidentStatus.RESOLVED &&
              row.status !== IncidentStatus.CLOSED &&
              row.status !== IncidentStatus.FALSE_POSITIVE,
          )
          .reduce((sum, row) => sum + row._count._all, 0),
      },
      attackCategories: categories.map((row) => ({
        category: row.category,
        count: row._count._all,
      })),
      incidents: Object.fromEntries(incidents.map((row) => [row.status, row._count._all])),
      rows,
    };
  }

  async createReport(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateSecurityReportInput,
  ) {
    const rangeEnd = input.rangeEnd ?? new Date();
    const rangeStart =
      input.rangeStart ?? new Date(rangeEnd.getTime() - input.days * 24 * 60 * 60 * 1000);

    return this.run(access, auth, async (tx) => {
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }

      const report = await tx.report.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
          format: input.format,
          scope: input.scope,
          environment: input.environment ?? null,
          status: ReportStatus.GENERATING,
          rangeStart,
          rangeEnd,
          filters: {
            scope: input.scope,
            websiteId: input.websiteId ?? null,
            environment: input.environment ?? null,
          },
          createdById: auth.user.id,
        },
      });

      // Reports are generated synchronously from stored rows; there is no
      // background worker. A failure rolls the whole transaction back.
      const summary = await this.buildReportData(tx, access, {
        scope: input.scope,
        websiteId: input.websiteId ?? null,
        environment: input.environment ?? null,
        from: rangeStart,
        to: rangeEnd,
      });

      const ready = await tx.report.update({
        where: { id: report.id },
        data: {
          status: ReportStatus.READY,
          summary: summary as unknown as Prisma.InputJsonValue,
          rowCount: summary.rows.length,
          generatedAt: new Date(),
        },
      });

      await this.recordAudit(tx, access, auth, 'report.generated', 'report', ready.id, {
        scope: input.scope,
        format: input.format,
        websiteId: input.websiteId ?? null,
        environment: input.environment ?? null,
      });

      return ready;
    });
  }

  async deleteReport(access: OrganizationAccess, auth: AuthContext, reportId: string) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const report = await tx.report.findFirst({
        where: {
          id: reportId,
          organizationId: access.organizationId,
          executiveTemplate: null,
        },
        select: { id: true },
      });
      present(report, 'Report not found');
      await this.recordAudit(tx, access, auth, 'report.deleted', 'report', reportId);
      await tx.report.delete({ where: { id: reportId } });
      return { deleted: true };
    });
  }

  async downloadReport(
    access: OrganizationAccess,
    auth: AuthContext,
    reportId: string,
    query: ReportDownloadQuery,
  ) {
    const report = await this.getReport(access, auth, reportId);
    if (report.status !== ReportStatus.READY) {
      throw errors.conflict('This report is not ready for download yet');
    }
    const summary = (report.summary ?? {}) as {
      range?: { from?: string; to?: string };
      totals?: Record<string, number>;
      attackCategories?: Array<{ category: string; count: number }>;
      rows?: Array<Record<string, string | number | boolean>>;
    };
    const rows = summary.rows ?? [];
    const preferredHeader = ['website', 'domain', 'environment', 'protection', 'gatewayVerified'];
    const rowKeys = rows.length > 0 ? Object.keys(rows[0] ?? {}) : [];
    const header =
      rowKeys.length > 0
        ? [
            ...preferredHeader.filter((key) => rowKeys.includes(key)),
            ...rowKeys.filter((key) => !preferredHeader.includes(key)),
          ]
        : preferredHeader;

    if (query.format === 'pdf') {
      const lines: string[] = [];
      lines.push(`Report: ${report.name}`);
      lines.push(
        `Range: ${report.rangeStart.toISOString()} to ${report.rangeEnd.toISOString()}`,
      );
      lines.push(`Scope: ${report.scope}${report.environment ? ` / ${report.environment}` : ''}`);
      lines.push('');
      lines.push('Totals');
      for (const [key, value] of Object.entries(summary.totals ?? {})) {
        lines.push(`  ${key}: ${value}`);
      }
      lines.push('');
      lines.push('Attack categories');
      for (const category of summary.attackCategories ?? []) {
        lines.push(`  ${category.category}: ${category.count}`);
      }
      lines.push('');
      lines.push('Websites');
      lines.push(header.join(' | '));
      for (const row of rows) {
        lines.push(header.map((key) => String(row[key] ?? '')).join(' | '));
      }
      const pdf = buildPdf({
        title: report.name,
        subtitle: `ShieldX security report · ${report.scope}`,
        lines,
      });
      return {
        filename: `${report.name.replace(/[^a-z0-9-_]+/gi, '-').toLowerCase()}.pdf`,
        contentType: 'application/pdf',
        body: pdf,
      };
    }

    const csvRows: Array<Array<string | number>> = [header];
    for (const row of rows) {
      csvRows.push(header.map((key) => String(row[key] ?? '')));
    }
    const csv = toCsv(csvRows);
    return {
      filename: `${report.name.replace(/[^a-z0-9-_]+/gi, '-').toLowerCase()}.csv`,
      contentType: 'text/csv; charset=utf-8',
      body: Buffer.from(csv, 'utf8'),
    };
  }
}
