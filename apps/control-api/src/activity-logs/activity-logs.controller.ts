import {
  Body,
  Controller,
  Get,
  Param,
  Patch,
  Query,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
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
import {
  activityLogQuerySchema,
  updateActivityRetentionSchema,
  type ActivityLogQuery,
  type UpdateActivityRetentionInput,
} from './dto/activity-log.dto';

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

  /**
   * Static routes are declared before `:activityLogId` so Nest does not treat
   * "export", "summary" or "retention" as an activity id.
   */
  @Get('export')
  @RequirePermission('security_event:read')
  async export(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(activityLogQuerySchema)) query: ActivityLogQuery,
    @Res() response: Response,
  ): Promise<void> {
    const file = await this.activityLogs.exportCsv(access, auth, query);
    response.setHeader('Content-Type', file.contentType);
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${file.filename}"`,
    );
    response.setHeader('Content-Length', file.body.length);
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Export-Row-Count', String(file.rowCount));
    response.setHeader('X-Export-Total', String(file.total));
    response.setHeader('X-Export-Truncated', String(file.truncated));
    response.setHeader('X-Export-Max-Rows', String(file.maxRows));
    response.status(200).send(file.body);
  }

  @Get('summary')
  @RequirePermission('security_event:read')
  summary(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(activityLogQuerySchema)) query: ActivityLogQuery,
  ) {
    return this.activityLogs.summary(access, auth, query);
  }

  @Get('retention')
  @RequirePermission('security_event:read')
  retention(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.activityLogs.retention(access, auth);
  }

  @Patch('retention')
  @RequirePermission('organization:update')
  updateRetention(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(updateActivityRetentionSchema))
    body: UpdateActivityRetentionInput,
  ) {
    return this.activityLogs.updateRetention(access, auth, body);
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
