import { Injectable } from '@nestjs/common';
import { DatabaseService } from '../database/database.service';

const DAY_MS = 24 * 60 * 60 * 1000;

function dayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

@Injectable()
export class PlatformService {
  constructor(private readonly database: DatabaseService) {}

  async listOrganizations() {
    const organizations = await this.database.client.organization.findMany({
      orderBy: { createdAt: 'desc' },
      take: 200,
      include: {
        _count: { select: { memberships: true, policies: true, invitations: true } },
      },
    });
    return organizations.map((organization) => ({
      id: organization.id,
      slug: organization.slug,
      name: organization.name,
      createdAt: organization.createdAt,
      counts: organization._count,
    }));
  }

  async listUsers() {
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
        _count: { select: { memberships: true, sessions: true } },
      },
    });
    return users;
  }

  /**
   * Cross-tenant product metrics for platform super admins only.
   * Every number is a live aggregate; nothing here is simulated.
   */
  async analytics() {
    const client = this.database.client;
    const now = new Date();
    const since30 = new Date(now.getTime() - 30 * DAY_MS);

    const openIncidentStatuses = [
      'OPEN',
      'ACKNOWLEDGED',
      'INVESTIGATING',
      'CONTAINED',
      'REOPENED',
    ] as const;

    const [
      organizationsTotal,
      organizationsRecent,
      usersTotal,
      usersVerified,
      usersMfa,
      usersDisabled,
      usersSuperAdmins,
      usersRecent,
      membershipsTotal,
      membershipsActive,
      membershipsSuspended,
      sessionsTotal,
      sessionsActive,
      websitesTotal,
      incidentsTotal,
      incidentsOpen,
      securityEventsTotal,
      securityEventsRecent,
      subscriptionsByPlan,
      subscriptionsByStatus,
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
      client.membership.count(),
      client.membership.count({ where: { status: 'ACTIVE' } }),
      client.membership.count({ where: { status: 'SUSPENDED' } }),
      client.session.count(),
      client.session.count({ where: { expiresAt: { gt: now }, revokedAt: null } }),
      client.website.count(),
      client.incident.count(),
      client.incident.count({ where: { status: { in: [...openIncidentStatuses] } } }),
      client.securityEvent.count(),
      client.securityEvent.count({ where: { receivedAt: { gte: since30 } } }),
      client.subscription.groupBy({ by: ['plan'], _count: { _all: true } }),
      client.subscription.groupBy({ by: ['status'], _count: { _all: true } }),
      client.organization.findMany({
        where: { createdAt: { gte: since30 } },
        select: { createdAt: true },
      }),
      client.user.findMany({
        where: { createdAt: { gte: since30 } },
        select: { createdAt: true },
      }),
    ]);

    const subscriptionsTotal = subscriptionsByPlan.reduce(
      (sum, row) => sum + row._count._all,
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
        byPlan: subscriptionsByPlan
          .map((row) => ({ plan: row.plan, count: row._count._all }))
          .sort((a, b) => b.count - a.count),
        byStatus: subscriptionsByStatus
          .map((row) => ({ status: row.status, count: row._count._all }))
          .sort((a, b) => b.count - a.count),
      },
      signupTrend: [...trendMap.entries()].map(([date, counts]) => ({ date, ...counts })),
    };
  }
}
