import { Injectable } from '@nestjs/common';
import { DatabaseService } from '../database/database.service';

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
}
