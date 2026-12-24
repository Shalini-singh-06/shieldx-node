import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import type { AuthContext } from '../auth/auth.types';
import { OrganizationContextGuard } from '../auth/guards/organization-context.guard';
import {
  CurrentAuth,
  CurrentOrganization,
  RequirePermission,
} from '../common/decorators/auth.decorators';
import type { OrganizationAccess } from '../common/http/request.types';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { PermissionsGuard } from '../rbac/permissions.guard';
import {
  createNotificationSchema,
  notificationQuerySchema,
  type CreateNotificationInput,
  type NotificationQuery,
} from './dto/notification.dto';
import { NotificationsService } from './notifications.service';

@Controller('organizations/:orgId/notifications')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class NotificationsController {
  constructor(private readonly notifications: NotificationsService) {}

  @Get()
  @RequirePermission('notification:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(notificationQuerySchema)) query: NotificationQuery,
  ) {
    return this.notifications.list(access, auth, query);
  }

  @Get('unread-count')
  @RequirePermission('notification:read')
  unreadCount(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.notifications.unreadCount(access, auth);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('notification:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createNotificationSchema)) input: CreateNotificationInput,
  ) {
    return this.notifications.create(access, auth, input);
  }

  @Patch(':notificationId/read')
  @RequirePermission('notification:read')
  markRead(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('notificationId') notificationId: string,
  ) {
    return this.notifications.markRead(access, auth, notificationId);
  }

  @Post('read-all')
  @HttpCode(200)
  @RequirePermission('notification:read')
  markAllRead(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.notifications.markAllRead(access, auth);
  }

  @Delete(':notificationId')
  @RequirePermission('notification:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('notificationId') notificationId: string,
  ) {
    return this.notifications.remove(access, auth, notificationId);
  }
}
