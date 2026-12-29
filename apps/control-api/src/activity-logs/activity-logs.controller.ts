import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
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
import { ActivityLogsService } from './activity-logs.service';
import { activityLogQuerySchema, type ActivityLogQuery } from './dto/activity-log.dto';

@Controller('organizations/:orgId/activity-logs')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class ActivityLogsController {
  constructor(private readonly activityLogs: ActivityLogsService) {}

  @Get()
  @RequirePermission('security_event:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(activityLogQuerySchema)) query: ActivityLogQuery,
  ) {
    return this.activityLogs.list(access, auth, query);
  }

  @Get(':activityLogId')
  @RequirePermission('security_event:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('activityLogId') activityLogId: string,
  ) {
    return this.activityLogs.get(access, auth, activityLogId);
  }
}
