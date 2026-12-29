import { Injectable } from '@nestjs/common';
import type { DatabaseTransaction } from '@shieldx/database';
import { DatabaseService } from '../database/database.service';

const DAY_MS = 24 * 60 * 60 * 1000;
const TENANT_CONCURRENCY = 8;

function dayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

interface TenantSnapshot {
  memberships: { total: number; active: number; suspended: number };
  websites: number;
  incidents: { total: number; open: number };
  securityEvents: { total: number; recent: number };
  subscriptions: {
    byPlan: Array<{ plan: string; count: number }>;
    byStatus: Array<{ status: string; count: number }>;
  };
}

@Injectable()
export class PlatformService {
  constructor(private readonly database: DatabaseService) {}

  async listOrganizations() {
    // `organizations` is a global identity table (no RLS), so the directory
    // itself is readable. Everything attached to an organization is tenant
    // scoped and is counted inside that organization's RLS transaction.
    const organizations = await this.database.client.organization.findMany({
      orderBy: { createdAt: 'desc' },
      take: 200,
      select: { id: true, slug: true, name: true, createdAt: true },
    });
    const counts = await this.mapWithTenantContext(
      organizations.map((organization) => organization.id),
      (tx) =>
        Promise.all([
          tx.membership.count(),
          tx.policy.count(),
          tx.invitation.count(),
        ]).then(([memberships, policies, invitations]) => ({
          memberships,
          policies,
          invitations,
        })),
    );
    return organizations.map((organization, index) => ({
      id: organization.id,
      slug: organization.slug,
      name: organization.name,
      createdAt: organization.createdAt,
      counts: counts[index] ?? { memberships: 0, policies: 0, invitations: 0 },
    }));
  }

  async listUsers() {
    // Users and sessions are global identity tables; they are intentionally not
    // behind RLS because authentication happens before a tenant is selected.
    // Memberships are tenant scoped (`organization_members` has RLS), so the
    // relation count is computed per organization below instead of through the
    // relation, which would silently report zero under an RLS-enforcing role.
    const users = await this.database.client.user.findMany({
      orderBy: { createdAt: 'desc' },
      take: 200,
      select: {
        id: true,
        email: true,
        displayName: true,
        platformRole: true,
        mfaEnabled: true,
        emailVerifiedAt: true,
        disabledAt: true,
        createdAt: true,
        lastLoginAt: true,
        _count: { select: { sessions: true } },
      },
    });
    const membershipCounts = await this.membershipCountsByUser();
    return users.map((user) => ({
      ...user,
      _count: {
        memberships: membershipCounts.get(user.id) ?? 0,
        sessions: user._count.sessions,
      },
    }));
  }

  private async membershipCountsByUser(): Promise<Map<string, number>> {
    const organizationIds = (
      await this.database.client.organization.findMany({ select: { id: true } })
    ).map((organization) => organization.id);
    const perOrganization = await this.mapWithTenantContext(organizationIds, (tx) =>
      tx.membership.groupBy({ by: ['userId'], _count: { _all: true } }),
    );
    const counts = new Map<string, number>();
    for (const rows of perOrganization) {
      for (const row of rows) {
        counts.set(row.userId, (counts.get(row.userId) ?? 0) + row._count._all);
      }
    }
    return counts;
  }

  /**
   * Cross-tenant product metrics for platform super admins only.
   * Every number is a live aggregate; nothing here is simulated.
   *
   * Tenant-scoped tables are summed one organization at a time inside that
   * organization's RLS transaction. Querying them directly as the platform
   * admin returned zeros as soon as row-level security was enforced, because
   * the connection had no `app.current_organization` set.
   */
  async analytics() {
    const client = this.database.client;
    const now = new Date();
    const since30 = new Date(now.getTime() - 30 * DAY_MS);

    const organizationIds = (
      await client.organization.findMany({ select: { id: true } })
    ).map((organization) => organization.id);

    const snapshots = await this.mapWithTenantContext(organizationIds, (tx) =>
      this.tenantSnapshot(tx, since30),
    );

    const membershipsTotal = snapshots.reduce((sum, row) => sum + row.memberships.total, 0);
    const membershipsActive = snapshots.reduce((sum, row) => sum + row.memberships.active, 0);
    const membershipsSuspended = snapshots.reduce(
      (sum, row) => sum + row.memberships.suspended,
      0,
    );
    const websitesTotal = snapshots.reduce((sum, row) => sum + row.websites, 0);
    const incidentsTotal = snapshots.reduce((sum, row) => sum + row.incidents.total, 0);
    const incidentsOpen = snapshots.reduce((sum, row) => sum + row.incidents.open, 0);
    const securityEventsTotal = snapshots.reduce((sum, row) => sum + row.securityEvents.total, 0);
    const securityEventsRecent = snapshots.reduce(
      (sum, row) => sum + row.securityEvents.recent,
      0,
    );
    const subscriptionPlanMap = new Map<string, number>();
    const subscriptionStatusMap = new Map<string, number>();
    for (const snapshot of snapshots) {
      for (const row of snapshot.subscriptions.byPlan) {
        subscriptionPlanMap.set(row.plan, (subscriptionPlanMap.get(row.plan) ?? 0) + row.count);
      }
      for (const row of snapshot.subscriptions.byStatus) {
        subscriptionStatusMap.set(
          row.status,
          (subscriptionStatusMap.get(row.status) ?? 0) + row.count,
        );
      }
    }

    const [
      organizationsTotal,
      organizationsRecent,
      usersTotal,
      usersVerified,
      usersMfa,
      usersDisabled,
      usersSuperAdmins,
      usersRecent,
      sessionsTotal,
      sessionsActive,
      recentOrganizations,
      recentUsers,
    ] = await Promise.all([
      client.organization.count(),
      client.organization.count({ where: { createdAt: { gte: since30 } } }),
      client.user.count(),
      client.user.count({ where: { emailVerifiedAt: { not: null } } }),
      client.user.count({ where: { mfaEnabled: true } }),
      client.user.count({ where: { disabledAt: { not: null } } }),
      client.user.count({ where: { platformRole: 'SUPER_ADMIN' } }),
      client.user.count({ where: { createdAt: { gte: since30 } } }),
      client.session.count(),
      client.session.count({ where: { expiresAt: { gt: now }, revokedAt: null } }),
      client.organization.findMany({
        where: { createdAt: { gte: since30 } },
        select: { createdAt: true },
      }),
      client.user.findMany({
        where: { createdAt: { gte: since30 } },
        select: { createdAt: true },
      }),
    ]);

    const subscriptionsTotal = [...subscriptionStatusMap.values()].reduce(
      (sum, count) => sum + count,
      0,
    );

    const trendMap = new Map<string, { organizations: number; users: number }>();
    for (let index = 29; index >= 0; index -= 1) {
      trendMap.set(dayKey(new Date(now.getTime() - index * DAY_MS)), {
        organizations: 0,
        users: 0,
      });
    }
    for (const row of recentOrganizations) {
      const entry = trendMap.get(dayKey(row.createdAt));
      if (entry) entry.organizations += 1;
    }
    for (const row of recentUsers) {
      const entry = trendMap.get(dayKey(row.createdAt));
      if (entry) entry.users += 1;
    }

    return {
      generatedAt: now.toISOString(),
      organizations: {
        total: organizationsTotal,
        newLast30Days: organizationsRecent,
      },
      users: {
        total: usersTotal,
        verified: usersVerified,
        mfaEnabled: usersMfa,
        disabled: usersDisabled,
        superAdmins: usersSuperAdmins,
        newLast30Days: usersRecent,
      },
      memberships: {
        total: membershipsTotal,
        active: membershipsActive,
        suspended: membershipsSuspended,
      },
      sessions: {
        total: sessionsTotal,
        active: sessionsActive,
      },
      websites: { total: websitesTotal },
      incidents: {
        total: incidentsTotal,
        open: incidentsOpen,
      },
      securityEvents: {
        total: securityEventsTotal,
        last30Days: securityEventsRecent,
      },
      subscriptions: {
        total: subscriptionsTotal,
        byPlan: [...subscriptionPlanMap.entries()]
          .map(([plan, count]) => ({ plan, count }))
          .sort((a, b) => b.count - a.count),
        byStatus: [...subscriptionStatusMap.entries()]
          .map(([status, count]) => ({ status, count }))
          .sort((a, b) => b.count - a.count),
      },
      signupTrend: [...trendMap.entries()].map(([date, counts]) => ({ date, ...counts })),
    };
  }

  private async tenantSnapshot(
    tx: DatabaseTransaction,
    since30: Date,
  ): Promise<TenantSnapshot> {
    const openIncidentStatuses = [
      'OPEN',
      'ACKNOWLEDGED',
      'INVESTIGATING',
      'CONTAINED',
      'REOPENED',
    ] as const;
    const [
      membershipsTotal,
      membershipsActive,
      membershipsSuspended,
      websites,
      incidents,
      incidentsOpen,
      securityEvents,
      securityEventsRecent,
      subscriptionsByPlan,
      subscriptionsByStatus,
    ] = await Promise.all([
      tx.membership.count(),
      tx.membership.count({ where: { status: 'ACTIVE' } }),
      tx.membership.count({ where: { status: 'SUSPENDED' } }),
      tx.website.count(),
      tx.incident.count(),
      tx.incident.count({ where: { status: { in: [...openIncidentStatuses] } } }),
      tx.securityEvent.count(),
      tx.securityEvent.count({ where: { receivedAt: { gte: since30 } } }),
      tx.subscription.groupBy({ by: ['plan'], _count: { _all: true } }),
      tx.subscription.groupBy({ by: ['status'], _count: { _all: true } }),
    ]);

    const subscriptions: TenantSnapshot['subscriptions'] = {
      byPlan: subscriptionsByPlan.map((row) => ({
        plan: row.plan,
        count: row._count._all,
      })),
      byStatus: subscriptionsByStatus.map((row) => ({
        status: row.status,
        count: row._count._all,
      })),
    };

    return {
      memberships: {
        total: membershipsTotal,
        active: membershipsActive,
        suspended: membershipsSuspended,
      },
      websites,
      incidents: { total: incidents, open: incidentsOpen },
      securityEvents: { total: securityEvents, recent: securityEventsRecent },
      subscriptions,
    };
  }

  /**
   * Runs `work` once per organization inside that organization's RLS
   * transaction, with a small concurrency cap to avoid opening hundreds of
   * pooled connections at once.
   */
  private async mapWithTenantContext<T>(
    organizationIds: string[],
    work: (tx: DatabaseTransaction, organizationId: string) => Promise<T>,
  ): Promise<T[]> {
    const results: T[] = [];
    for (let index = 0; index < organizationIds.length; index += TENANT_CONCURRENCY) {
      const batch = organizationIds.slice(index, index + TENANT_CONCURRENCY);
      const batchResults = await Promise.all(
        batch.map((organizationId) =>
          this.database.withOrganization(organizationId, null, (tx) =>
            work(tx, organizationId),
          ),
        ),
      );
      results.push(...batchResults);
    }
    return results;
  }
}
