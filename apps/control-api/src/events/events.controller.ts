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
import { eventQuerySchema, type EventQuery } from './dto/event.dto';
import { EventsService } from './events.service';

@Controller('organizations/:orgId/events')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class EventsController {
  constructor(private readonly events: EventsService) {}

  @Get()
  @RequirePermission('security_event:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(eventQuerySchema)) query: EventQuery,
  ) {
    return this.events.list(access, auth, query);
  }

  @Get(':eventId')
  @RequirePermission('security_event:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('eventId') eventId: string,
  ) {
    return this.events.get(access, auth, eventId);
  }
}
