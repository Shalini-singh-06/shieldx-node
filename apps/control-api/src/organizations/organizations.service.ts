import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  InvitationStatus,
  MembershipRole,
  MembershipStatus,
  Prisma,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { Logger } from 'pino';
import { errors, AppException } from '../common/errors/app-exception';
import { randomToken } from '../common/crypto/tokens';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import {
  canAssignRole,
  permissionsForRole,
  type Permission,
} from '../rbac/permissions';
import type { OrganizationAccess } from '../common/http/request.types';
import { systemRoleId } from '../common/tenancy/scoped.helpers';
import type { AuthContext } from '../auth/auth.types';
import { SessionService } from '../auth/session.service';
import { AuthService } from '../auth/auth.service';
import type {
  CreateOrganizationInput,
  InviteMemberInput,
  UpdateOrganizationInput,
} from './dto/organization.dto';

export interface OrganizationSummary {
  id: string;
  slug: string;
  name: string;
  createdAt: Date;
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

@Injectable()
export class OrganizationsService {
  private readonly exposeDevTokens: boolean;
  private readonly invitationTtlMs: number;

  constructor(
    private readonly database: DatabaseService,
    private readonly sessions: SessionService,
    private readonly auth: AuthService,
    config: ConfigService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    this.exposeDevTokens =
      config.get<boolean>('AUTH_EXPOSE_DEV_TOKENS') === true &&
      config.get<string>('APP_ENV') !== 'production';
    this.invitationTtlMs =
      config.getOrThrow<number>('AUTH_INVITATION_TTL_HOURS') * 3_600_000;
  }

  private hashToken(token: string): string {
    return this.sessions.hash(token);
  }

  private async audit(
    tx: DatabaseTransaction,
    organizationId: string,
    actorId: string | null,
    action: string,
    resourceType: string,
    resourceId: string | null,
    metadata: Prisma.InputJsonValue = {},
  ): Promise<void> {
    await tx.auditLog.create({
      data: {
        organizationId,
        actorId,
        action,
        resourceType,
        resourceId,
        metadata,
      },
    });
  }

  async list(userId: string) {
    return this.auth.listOrganizations(userId);
  }

  async create(user: AuthContext['user'], input: CreateOrganizationInput) {
    const organizationId = randomUUID();
    let slug = input.slug ?? slugify(input.name);
    if (!slug || slug.length < 2) {
      slug = `org-${randomUUID().slice(0, 8)}`;
    }
    if (input.slug) {
      const existing = await this.database.client.organization.findUnique({
        where: { slug },
        select: { id: true },
      });
      if (existing) {
        throw new AppException('SLUG_ALREADY_TAKEN', 'Organization slug is already taken', 409);
      }
    } else {
      const taken = await this.database.client.organization.findUnique({
        where: { slug },
        select: { id: true },
      });
      if (taken) {
        slug = `${slug.slice(0, 52)}-${randomUUID().slice(0, 6)}`;
      }
    }

    const result = await this.database.withOrganization(organizationId, user.id, async (tx) => {
      const organization = await tx.organization.create({
        data: {
          id: organizationId,
          slug,
          name: input.name,
          createdById: user.id,
        },
      });
      const membership = await tx.membership.create({
        data: {
          organizationId,
          userId: user.id,
          role: MembershipRole.OWNER,
          roleId: await systemRoleId(tx, MembershipRole.OWNER),
          status: MembershipStatus.ACTIVE,
        },
      });
      await this.audit(tx, organizationId, user.id, 'organization.created', 'organization', organizationId, {
        slug: organization.slug,
      });
      return { organization, membership };
    });

    this.logger.info(
      { organizationId, userId: user.id },
      'Organization created with owner membership',
    );
    return {
      organization: result.organization,
      role: result.membership.role,
      permissions: permissionsForRole(result.membership.role),
    };
  }

  async switchOrganization(
    auth: AuthContext,
    organizationId: string,
    sessionId: string,
  ) {
    const membership = await this.database.withUser(auth.user.id, (tx) =>
      tx.membership.findUnique({
        where: {
          organizationId_userId: { organizationId, userId: auth.user.id },
        },
        include: { organization: true },
      }),
    );
    if (!membership || membership.status !== MembershipStatus.ACTIVE) {
      throw errors.organizationNotFound();
    }
    if (
      (membership.role === MembershipRole.OWNER ||
        membership.role === MembershipRole.ADMIN) &&
      (!auth.user.mfaEnabled || !auth.session.mfaVerified)
    ) {
      throw errors.mfaRequired();
    }
    const issued = await this.sessions.rotate(sessionId, {
      activeOrganizationId: organizationId,
    });
    this.logger.info(
      { userId: auth.user.id, organizationId },
      'Active organization switched',
    );
    return {
      organization: membership.organization,
      role: membership.role,
      permissions: permissionsForRole(membership.role),
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
    };
  }

  async get(access: OrganizationAccess, auth: AuthContext) {
    const organization = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      async (tx) => {
        const record = await tx.organization.findUnique({
          where: { id: access.organizationId },
          include: {
            _count: { select: { memberships: true, invitations: true, policies: true } },
          },
        });
        if (!record) {
          throw errors.organizationNotFound();
        }
        return record;
      },
    );
    return {
      id: organization.id,
      slug: organization.slug,
      name: organization.name,
      createdAt: organization.createdAt,
      updatedAt: organization.updatedAt,
      role: access.role,
      permissions: permissionsForRole(access.role),
      counts: organization._count,
    };
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    input: UpdateOrganizationInput,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      if (input.slug) {
        const conflict = await tx.organization.findFirst({
          where: { slug: input.slug, id: { not: access.organizationId } },
          select: { id: true },
        });
        if (conflict) {
          throw new AppException('SLUG_ALREADY_TAKEN', 'Organization slug is already taken', 409);
        }
      }
      const organization = await tx.organization.update({
        where: { id: access.organizationId },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.slug === undefined ? {} : { slug: input.slug }),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'organization.updated',
        'organization',
        access.organizationId,
        { fields: Object.keys(input) },
      );
      return organization;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext) {
    await this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'organization.deleted',
        'organization',
        access.organizationId,
      );
      await tx.organization.delete({ where: { id: access.organizationId } });
    });
    this.logger.warn(
      { organizationId: access.organizationId, userId: auth.user.id },
      'Organization deleted',
    );
    return { deleted: true };
  }

  async listMembers(access: OrganizationAccess, auth: AuthContext, limit: number, offset: number) {
    const [members, total] = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      async (tx) =>
        Promise.all([
          tx.membership.findMany({
            where: { organizationId: access.organizationId },
            orderBy: [{ role: 'asc' }, { createdAt: 'asc' }],
            take: limit,
            skip: offset,
            include: {
              user: {
                select: {
                  id: true,
                  email: true,
                  displayName: true,
                  mfaEnabled: true,
                  emailVerifiedAt: true,
                  lastLoginAt: true,
                },
              },
            },
          }),
          tx.membership.count({ where: { organizationId: access.organizationId } }),
        ]),
    );
    return {
      total,
      limit,
      offset,
      members: members.map((membership) => ({
        id: membership.id,
        userId: membership.user.id,
        email: membership.user.email,
        displayName: membership.user.displayName,
        role: membership.role,
        status: membership.status,
        mfaEnabled: membership.user.mfaEnabled,
        emailVerified: membership.user.emailVerifiedAt !== null,
        lastLoginAt: membership.user.lastLoginAt,
        joinedAt: membership.createdAt,
      })),
    };
  }

  async updateMemberRole(
    access: OrganizationAccess,
    auth: AuthContext,
    membershipId: string,
    nextRole: MembershipRole,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const target = await tx.membership.findFirst({
        where: { id: membershipId, organizationId: access.organizationId },
      });
      if (!target) {
        throw errors.notFound('Membership not found');
      }
      if (
        !canAssignRole(access.role, target.role) ||
        !canAssignRole(access.role, nextRole)
      ) {
        throw errors.forbidden('You may not grant or modify this role');
      }
      if (target.role === MembershipRole.OWNER && nextRole !== MembershipRole.OWNER) {
        await this.assertNotLastOwner(tx, access.organizationId);
      }
      const updated = await tx.membership.update({
        where: { id: target.id },
        data: {
          role: nextRole,
          roleId: await systemRoleId(tx, nextRole),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'member.role_updated',
        'membership',
        target.id,
        { previousRole: target.role, nextRole },
      );
      return {
        id: updated.id,
        userId: updated.userId,
        role: updated.role,
        status: updated.status,
      };
    });
  }

  async removeMember(access: OrganizationAccess, auth: AuthContext, membershipId: string) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const target = await tx.membership.findFirst({
        where: { id: membershipId, organizationId: access.organizationId },
      });
      if (!target) {
        throw errors.notFound('Membership not found');
      }
      if (!canAssignRole(access.role, target.role)) {
        throw errors.forbidden('You may not remove this member');
      }
      if (target.role === MembershipRole.OWNER) {
        await this.assertNotLastOwner(tx, access.organizationId);
      }
      await tx.membership.delete({ where: { id: target.id } });
      await tx.session.updateMany({
        where: {
          userId: target.userId,
          activeOrganizationId: access.organizationId,
          revokedAt: null,
        },
        data: { revokedAt: new Date(), revokedReason: 'membership_removed' },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'member.removed',
        'membership',
        target.id,
        { removedUserId: target.userId, role: target.role },
      );
      return { removed: true };
    });
  }

  async listInvitations(access: OrganizationAccess, auth: AuthContext) {
    const invitations = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      (tx) =>
        tx.invitation.findMany({
          where: { organizationId: access.organizationId },
          orderBy: { createdAt: 'desc' },
          take: 100,
          include: {
            invitedBy: { select: { id: true, email: true, displayName: true } },
          },
        }),
    );
    return invitations.map((invitation) => ({
      id: invitation.id,
      email: invitation.email,
      role: invitation.role,
      status: invitation.status,
      expiresAt: invitation.expiresAt,
      acceptedAt: invitation.acceptedAt,
      createdAt: invitation.createdAt,
      invitedBy: invitation.invitedBy,
    }));
  }

  async invite(
    access: OrganizationAccess,
    auth: AuthContext,
    input: InviteMemberInput,
  ) {
    if (!canAssignRole(access.role, input.role)) {
      throw errors.forbidden('You may not grant this role');
    }
    const rawToken = randomToken(32);
    const result = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      async (tx) => {
        const existing = await tx.membership.findFirst({
          where: {
            organizationId: access.organizationId,
            user: { email: input.email },
          },
          select: { id: true },
        });
        if (existing) {
          throw errors.conflict('This user is already a member of the organization');
        }
        const pending = await tx.invitation.findFirst({
          where: {
            organizationId: access.organizationId,
            email: input.email,
            status: InvitationStatus.PENDING,
          },
          select: { id: true },
        });
        if (pending) {
          throw errors.conflict('A pending invitation already exists for this email');
        }
        const invitation = await tx.invitation.create({
          data: {
            organizationId: access.organizationId,
            email: input.email,
            role: input.role,
            tokenHash: this.hashToken(rawToken),
            invitedById: auth.user.id,
            expiresAt: new Date(Date.now() + this.invitationTtlMs),
          },
        });
        await this.audit(
          tx,
          access.organizationId,
          auth.user.id,
          'invitation.created',
          'invitation',
          invitation.id,
          { email: input.email, role: input.role },
        );
        return invitation;
      },
    );
    if (this.exposeDevTokens) {
      this.logger.warn(
        { invitationId: result.id, token: rawToken },
        'Development invitation token emitted',
      );
    }
    return {
      id: result.id,
      email: result.email,
      role: result.role,
      status: result.status,
      expiresAt: result.expiresAt,
      ...(this.exposeDevTokens ? { devToken: rawToken } : {}),
    };
  }

  async revokeInvitation(
    access: OrganizationAccess,
    auth: AuthContext,
    invitationId: string,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const updated = await tx.invitation.updateMany({
        where: {
          id: invitationId,
          organizationId: access.organizationId,
          status: InvitationStatus.PENDING,
        },
        data: { status: InvitationStatus.REVOKED },
      });
      if (updated.count === 0) {
        throw errors.notFound('Invitation not found');
      }
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'invitation.revoked',
        'invitation',
        invitationId,
      );
      return { revoked: true };
    });
  }

  async acceptInvitation(auth: AuthContext, sessionId: string, token: string) {
    const tokenHash = this.hashToken(token);
    const invitation = await this.database.withContext(
      { userId: auth.user.id, invitationTokenHash: tokenHash },
      (tx) => tx.invitation.findUnique({ where: { tokenHash } }),
    );
    if (!invitation) {
      throw errors.invitationInvalid();
    }
    if (invitation.status !== InvitationStatus.PENDING) {
      throw errors.invitationInvalid();
    }
    if (invitation.expiresAt.getTime() <= Date.now()) {
      await this.database.withOrganization(
        invitation.organizationId,
        auth.user.id,
        (tx) =>
          tx.invitation.update({
            where: { id: invitation.id },
            data: { status: InvitationStatus.EXPIRED },
          }),
      );
      throw errors.invitationInvalid();
    }
    if (invitation.email !== auth.user.email) {
      throw new AppException(
        'INVITATION_EMAIL_MISMATCH',
        'This invitation was issued to a different email address',
        403,
      );
    }

    const membership = await this.database.withOrganization(
      invitation.organizationId,
      auth.user.id,
      async (tx) => {
        const existing = await tx.membership.findUnique({
          where: {
            organizationId_userId: {
              organizationId: invitation.organizationId,
              userId: auth.user.id,
            },
          },
        });
        if (existing) {
          await tx.invitation.update({
            where: { id: invitation.id },
            data: { status: InvitationStatus.ACCEPTED, acceptedAt: new Date() },
          });
          return existing;
        }
        const created = await tx.membership.create({
          data: {
            organizationId: invitation.organizationId,
            userId: auth.user.id,
            role: invitation.role,
            roleId: await systemRoleId(tx, invitation.role),
            status: MembershipStatus.ACTIVE,
            invitedById: invitation.invitedById,
          },
        });
        await tx.invitation.update({
          where: { id: invitation.id },
          data: { status: InvitationStatus.ACCEPTED, acceptedAt: new Date() },
        });
        await this.audit(
          tx,
          invitation.organizationId,
          auth.user.id,
          'invitation.accepted',
          'membership',
          created.id,
          { invitationId: invitation.id, role: invitation.role },
        );
        return created;
      },
    );

    const organization = await this.database.client.organization.findUniqueOrThrow({
      where: { id: invitation.organizationId },
    });
    const issued = await this.sessions.rotate(sessionId, {
      activeOrganizationId: invitation.organizationId,
    });
    return {
      organization,
      role: membership.role,
      permissions: permissionsForRole(membership.role),
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
    };
  }

  async listAuditLogs(
    access: OrganizationAccess,
    auth: AuthContext,
    limit: number,
    offset: number,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const [logs, total] = await Promise.all([
        tx.auditLog.findMany({
          where: { organizationId: access.organizationId },
          orderBy: { createdAt: 'desc' },
          take: limit,
          skip: offset,
          include: {
            actor: { select: { id: true, email: true, displayName: true } },
          },
        }),
        tx.auditLog.count({ where: { organizationId: access.organizationId } }),
      ]);
      return {
        total,
        limit,
        offset,
        logs: logs.map((log) => ({
          id: log.id,
          action: log.action,
          resourceType: log.resourceType,
          resourceId: log.resourceId,
          metadata: log.metadata,
          createdAt: log.createdAt,
          actor: log.actor,
        })),
      };
    });
  }

  permissionsFor(role: MembershipRole): readonly Permission[] {
    return permissionsForRole(role);
  }

  async listSessions(access: OrganizationAccess, auth: AuthContext) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const sessions = await tx.session.findMany({
        where: {
          activeOrganizationId: access.organizationId,
          revokedAt: null,
          expiresAt: { gt: new Date() },
        },
        orderBy: { lastUsedAt: 'desc' },
        take: 100,
        include: {
          user: { select: { id: true, email: true, displayName: true } },
        },
      });
      return sessions.map((session) => ({
        id: session.id,
        user: session.user,
        current: session.id === auth.session.id,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        createdAt: session.createdAt,
        lastUsedAt: session.lastUsedAt,
        expiresAt: session.expiresAt,
      }));
    });
  }

  async revokeSession(
    access: OrganizationAccess,
    auth: AuthContext,
    sessionId: string,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const session = await tx.session.findUnique({ where: { id: sessionId } });
      if (!session) {
        throw errors.notFound('Session not found');
      }
      const membership = await tx.membership.findUnique({
        where: {
          organizationId_userId: {
            organizationId: access.organizationId,
            userId: session.userId,
          },
        },
        select: { id: true },
      });
      if (!membership) {
        throw errors.notFound('Session not found');
      }
      await tx.session.updateMany({
        where: { id: sessionId, revokedAt: null },
        data: { revokedAt: new Date(), revokedReason: 'admin_revoked' },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'session.revoked',
        'session',
        sessionId,
        { userId: session.userId },
      );
      return { revoked: true };
    });
  }

  private async assertNotLastOwner(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<void> {
    const owners = await tx.membership.count({
      where: {
        organizationId,
        role: MembershipRole.OWNER,
        status: MembershipStatus.ACTIVE,
      },
    });
    if (owners <= 1) {
      throw errors.lastOwner();
    }
  }
}
