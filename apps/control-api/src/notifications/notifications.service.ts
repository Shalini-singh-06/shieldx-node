import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type {
  CreateNotificationInput,
  NotificationQuery,
} from './dto/notification.dto';

@Injectable()
export class NotificationsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  private visibleTo(userId: string): Prisma.NotificationWhereInput {
    return { OR: [{ userId }, { userId: null }] };
  }

  async list(
    access: OrganizationAccess,
    auth: AuthContext,
    query: NotificationQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.NotificationWhereInput = {
        organizationId: access.organizationId,
        AND: [
          this.visibleTo(auth.user.id),
          ...(query.unread ? [{ readAt: null }] : []),
          ...(query.type ? [{ type: query.type }] : []),
          ...(query.search
            ? [
                {
                  OR: [
                    { title: { contains: query.search, mode: 'insensitive' as const } },
                    { body: { contains: query.search, mode: 'insensitive' as const } },
                  ],
                },
              ]
            : []),
        ],
      };
      const [items, total] = await Promise.all([
        tx.notification.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.notification.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async unreadCount(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const count = await tx.notification.count({
        where: {
          organizationId: access.organizationId,
          readAt: null,
          ...this.visibleTo(auth.user.id),
        },
      });
      return { unread: count };
    });
  }

  async create(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateNotificationInput,
  ) {
    return this.run(access, auth, async (tx) => {
      if (input.userId) {
        const membership = await tx.membership.findUnique({
          where: {
            organizationId_userId: {
              organizationId: access.organizationId,
              userId: input.userId,
            },
          },
          select: { id: true },
        });
        present(membership, 'Recipient is not a member of this organization');
      }
      const notification = await tx.notification.create({
        data: {
          organizationId: access.organizationId,
          userId: input.userId ?? null,
          type: input.type,
          title: input.title,
          body: input.body,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'notification.created',
        'notification',
        notification.id,
        { type: notification.type },
      );
      return notification;
    });
  }

  async markRead(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const notification = await tx.notification.findFirst({
        where: {
          id,
          organizationId: access.organizationId,
          ...this.visibleTo(auth.user.id),
        },
      });
      present(notification, 'Notification not found');
      const updated = await tx.notification.update({
        where: { id },
        data: { readAt: notification.readAt ?? new Date() },
      });
      return updated;
    });
  }

  async markAllRead(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const result = await tx.notification.updateMany({
        where: {
          organizationId: access.organizationId,
          readAt: null,
          ...this.visibleTo(auth.user.id),
        },
        data: { readAt: new Date() },
      });
      return { updated: result.count };
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const notification = await tx.notification.findFirst({
        where: {
          id,
          organizationId: access.organizationId,
          ...this.visibleTo(auth.user.id),
        },
        select: { id: true },
      });
      present(notification, 'Notification not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'notification.deleted',
        'notification',
        id,
      );
      await tx.notification.delete({ where: { id } });
      return { deleted: true };
    });
  }
}
