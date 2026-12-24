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
import {
  analyticsQuerySchema,
  assignIncidentSchema,
  changeStatusSchema,
  createIncidentEventSchema,
  createIncidentSchema,
  createNoteSchema,
  createTaskSchema,
  createTeamSchema,
  evidenceLinkQuerySchema,
  evidenceQuerySchema,
  evidenceUploadSchema,
  generateReportSchema,
  incidentEventQuerySchema,
  incidentQuerySchema,
  linkEventsSchema,
  notificationQuerySchema,
  relateIncidentSchema,
  reportDecisionSchema,
  reportExportQuerySchema,
  reportQuerySchema,
  retryNotificationsSchema,
  slaPolicyUpdateSchema,
  updateIncidentSchema,
  updateNoteSchema,
  updatePrioritySchema,
  updateSeveritySchema,
  updateTaskSchema,
  updateTeamSchema,
  type AnalyticsQuery,
  type AssignIncidentInput,
  type ChangeStatusInput,
  type CreateIncidentEventInput,
  type CreateIncidentInput,
  type CreateNoteInput,
  type CreateTaskInput,
  type CreateTeamInput,
  type EvidenceLinkQuery,
  type EvidenceQuery,
  type EvidenceUploadInput,
  type GenerateReportInput,
  type IncidentEventQuery,
  type IncidentQuery,
  type LinkEventsInput,
  type NotificationQuery,
  type RelateIncidentInput,
  type ReportDecisionInput,
  type ReportExportQuery,
  type ReportQuery,
  type RetryNotificationsInput,
  type SlaPolicyUpdateInput,
  type UpdateIncidentInput,
  type UpdateNoteInput,
  type UpdatePriorityInput,
  type UpdateSeverityInput,
  type UpdateTaskInput,
  type UpdateTeamInput,
} from './dto/incident.dto';
import { IncidentsService } from './incidents.service';

@Controller('organizations/:orgId/incidents')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class IncidentsController {
  constructor(private readonly incidents: IncidentsService) {}

  @Get()
  @RequirePermission('incident:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(incidentQuerySchema)) query: IncidentQuery,
  ) {
    return this.incidents.list(access, auth, query);
  }

  // ---------------------------------------------------------- SLA settings

  @Get('sla-policies')
  @RequirePermission('incident:read')
  getSlaPolicies(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.incidents.getSlaPolicies(access, auth);
  }

  @Patch('sla-policies')
  @RequirePermission('incident:sla:configure')
  updateSlaPolicies(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(slaPolicyUpdateSchema)) input: SlaPolicyUpdateInput,
  ) {
    return this.incidents.updateSlaPolicies(access, auth, input);
  }

  // ------------------------------------------------------------------ teams

  @Get('teams')
  @RequirePermission('incident:read')
  listTeams(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.incidents.listTeams(access, auth);
  }

  @Post('teams')
  @HttpCode(201)
  @RequirePermission('incident:team:manage')
  createTeam(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createTeamSchema)) input: CreateTeamInput,
  ) {
    return this.incidents.createTeam(access, auth, input);
  }

  @Patch('teams/:teamId')
  @RequirePermission('incident:team:manage')
  updateTeam(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('teamId') teamId: string,
    @Body(new ZodValidationPipe(updateTeamSchema)) input: UpdateTeamInput,
  ) {
    return this.incidents.updateTeam(access, auth, teamId, input);
  }

  @Delete('teams/:teamId')
  @RequirePermission('incident:team:manage')
  deleteTeam(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('teamId') teamId: string,
  ) {
    return this.incidents.deleteTeam(access, auth, teamId);
  }

  // ---------------------------------------------------------------- reports

  @Get('reports')
  @RequirePermission('incident:read')
  listReports(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(reportQuerySchema)) query: ReportQuery,
  ) {
    return this.incidents.listReports(access, auth, query);
  }

  @Get('reports/:reportId')
  @RequirePermission('incident:read')
  getReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
  ) {
    return this.incidents.getReport(access, auth, reportId);
  }

  @Patch('reports/:reportId/decision')
  @RequirePermission('incident:report')
  decideReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
    @Body(new ZodValidationPipe(reportDecisionSchema)) input: ReportDecisionInput,
  ) {
    return this.incidents.decideReport(access, auth, reportId, input);
  }

  @Get('reports/:reportId/export')
  @RequirePermission('incident:report')
  async exportReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('reportId') reportId: string,
    @Query(new ZodValidationPipe(reportExportQuerySchema)) query: ReportExportQuery,
    @Res() response: Response,
  ) {
    const file = await this.incidents.exportReport(access, auth, reportId, query.format);
    response.setHeader('Content-Type', file.contentType);
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${file.fileName}"`,
    );
    response.setHeader('Content-Length', String(file.body.length));
    response.send(file.body);
  }

  // ---------------------------------------------------------- notifications

  @Get('notifications')
  @RequirePermission('incident:read')
  listNotifications(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(notificationQuerySchema)) query: NotificationQuery,
  ) {
    return this.incidents.listNotifications(access, auth, query);
  }

  @Post('notifications/retry')
  @HttpCode(200)
  @RequirePermission('incident:notification:manage')
  retryNotifications(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(retryNotificationsSchema)) input: RetryNotificationsInput,
  ) {
    return this.incidents.retryNotifications(access, auth, input.ids);
  }

  // --------------------------------------------------------------- evidence

  @Post('evidence/purge')
  @HttpCode(200)
  @RequirePermission('incident:close')
  purgeExpiredEvidence(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.incidents.purgeExpiredEvidence(access, auth);
  }

  // -------------------------------------------------------------- analytics

  @Get('analytics')
  @RequirePermission('incident:read')
  analytics(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(analyticsQuerySchema)) query: AnalyticsQuery,
  ) {
    return this.incidents.analytics(access, auth, query);
  }

  // ------------------------------------------------------------ one incident

  @Get(':incidentId')
  @RequirePermission('incident:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
  ) {
    return this.incidents.get(access, auth, incidentId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('incident:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createIncidentSchema)) input: CreateIncidentInput,
  ) {
    return this.incidents.create(access, auth, input);
  }

  @Patch(':incidentId')
  @RequirePermission('incident:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(updateIncidentSchema)) input: UpdateIncidentInput,
  ) {
    return this.incidents.update(access, auth, incidentId, input);
  }

  @Patch(':incidentId/severity')
  @RequirePermission('incident:write')
  updateSeverity(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(updateSeveritySchema)) input: UpdateSeverityInput,
  ) {
    return this.incidents.updateSeverity(access, auth, incidentId, input);
  }

  @Patch(':incidentId/priority')
  @RequirePermission('incident:write')
  updatePriority(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(updatePrioritySchema)) input: UpdatePriorityInput,
  ) {
    return this.incidents.updatePriority(access, auth, incidentId, input);
  }

  @Patch(':incidentId/status')
  @RequirePermission('incident:write')
  changeStatus(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(changeStatusSchema)) input: ChangeStatusInput,
  ) {
    return this.incidents.changeStatus(access, auth, incidentId, input);
  }

  @Delete(':incidentId')
  @RequirePermission('incident:close')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
  ) {
    return this.incidents.remove(access, auth, incidentId);
  }

  // ------------------------------------------------------------- assignment

  @Post(':incidentId/assign')
  @HttpCode(200)
  @RequirePermission('incident:assign')
  assign(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(assignIncidentSchema)) input: AssignIncidentInput,
  ) {
    return this.incidents.assign(access, auth, incidentId, input);
  }

  @Get(':incidentId/assignments')
  @RequirePermission('incident:read')
  assignmentHistory(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
  ) {
    return this.incidents.assignmentHistory(access, auth, incidentId);
  }

  // ------------------------------------------------------------------ notes

  @Get(':incidentId/notes')
  @RequirePermission('incident:read')
  listNotes(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
  ) {
    return this.incidents.listNotes(access, auth, incidentId);
  }

  @Post(':incidentId/notes')
  @HttpCode(201)
  @RequirePermission('incident:write')
  addNote(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(createNoteSchema)) input: CreateNoteInput,
  ) {
    return this.incidents.addNote(access, auth, incidentId, input);
  }

  @Patch(':incidentId/notes/:noteId')
  @RequirePermission('incident:write')
  updateNote(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('noteId') noteId: string,
    @Body(new ZodValidationPipe(updateNoteSchema)) input: UpdateNoteInput,
  ) {
    return this.incidents.updateNote(access, auth, incidentId, noteId, input);
  }

  // --------------------------------------------------------------- evidence

  @Get(':incidentId/evidence')
  @RequirePermission('incident:read')
  listEvidence(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Query(new ZodValidationPipe(evidenceQuerySchema)) query: EvidenceQuery,
  ) {
    return this.incidents.listEvidence(access, auth, incidentId, query);
  }

  @Post(':incidentId/evidence')
  @HttpCode(201)
  @RequirePermission('incident:evidence')
  uploadEvidence(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(evidenceUploadSchema)) input: EvidenceUploadInput,
  ) {
    return this.incidents.uploadEvidence(access, auth, incidentId, input);
  }

  @Post(':incidentId/evidence/:evidenceId/link')
  @HttpCode(200)
  @RequirePermission('incident:evidence')
  evidenceLink(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('evidenceId') evidenceId: string,
  ) {
    return this.incidents.evidenceLink(access, auth, incidentId, evidenceId);
  }

  @Get(':incidentId/evidence/:evidenceId/content')
  @RequirePermission('incident:evidence')
  async downloadEvidence(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('evidenceId') evidenceId: string,
    @Query(new ZodValidationPipe(evidenceLinkQuerySchema)) query: EvidenceLinkQuery,
    @Res() response: Response,
  ) {
    const file = await this.incidents.downloadEvidence(
      access,
      auth,
      incidentId,
      evidenceId,
      query.expires,
      query.token,
    );
    response.setHeader('Content-Type', file.contentType);
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${file.fileName.replace(/"/g, '')}"`,
    );
    response.setHeader('Content-Length', String(file.content.length));
    response.setHeader('X-Content-SHA256', file.checksum);
    response.send(file.content);
  }

  @Delete(':incidentId/evidence/:evidenceId')
  @RequirePermission('incident:evidence')
  deleteEvidence(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('evidenceId') evidenceId: string,
  ) {
    return this.incidents.deleteEvidence(access, auth, incidentId, evidenceId);
  }

  // ------------------------------------------------------------------ tasks

  @Get(':incidentId/tasks')
  @RequirePermission('incident:read')
  listTasks(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
  ) {
    return this.incidents.listTasks(access, auth, incidentId);
  }

  @Post(':incidentId/tasks')
  @HttpCode(201)
  @RequirePermission('incident:write')
  createTask(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(createTaskSchema)) input: CreateTaskInput,
  ) {
    return this.incidents.createTask(access, auth, incidentId, input);
  }

  @Patch(':incidentId/tasks/:taskId')
  @RequirePermission('incident:write')
  updateTask(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('taskId') taskId: string,
    @Body(new ZodValidationPipe(updateTaskSchema)) input: UpdateTaskInput,
  ) {
    return this.incidents.updateTask(access, auth, incidentId, taskId, input);
  }

  @Delete(':incidentId/tasks/:taskId')
  @RequirePermission('incident:write')
  deleteTask(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('taskId') taskId: string,
  ) {
    return this.incidents.deleteTask(access, auth, incidentId, taskId);
  }

  // --------------------------------------------------------------- timeline

  @Get(':incidentId/timeline')
  @RequirePermission('incident:read')
  timeline(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Query(new ZodValidationPipe(incidentEventQuerySchema)) query: IncidentEventQuery,
  ) {
    return this.incidents.timeline(access, auth, incidentId, query);
  }

  // --------------------------------------------------------------- reports

  @Post(':incidentId/reports')
  @HttpCode(201)
  @RequirePermission('incident:report')
  generateReport(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(generateReportSchema)) input: GenerateReportInput,
  ) {
    return this.incidents.generateReport(access, auth, incidentId, input);
  }

  // ------------------------------------------------------------- relations

  @Post(':incidentId/relations')
  @HttpCode(201)
  @RequirePermission('incident:write')
  relate(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(relateIncidentSchema)) input: RelateIncidentInput,
  ) {
    return this.incidents.relate(access, auth, incidentId, input);
  }

  @Delete(':incidentId/relations/:relationId')
  @RequirePermission('incident:write')
  unlink(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('relationId') relationId: string,
  ) {
    return this.incidents.unlink(access, auth, incidentId, relationId);
  }

  @Post(':incidentId/events/link')
  @HttpCode(200)
  @RequirePermission('incident:write')
  linkEvents(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(linkEventsSchema)) input: LinkEventsInput,
  ) {
    return this.incidents.linkEvents(access, auth, incidentId, input);
  }

  @Delete(':incidentId/events/link/:linkId')
  @RequirePermission('incident:write')
  unlinkEvent(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Param('linkId') linkId: string,
  ) {
    return this.incidents.unlinkEvent(access, auth, incidentId, linkId);
  }

  // --------------------------------------------------------- legacy events

  @Get(':incidentId/events')
  @RequirePermission('incident:read')
  listEvents(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Query(new ZodValidationPipe(incidentEventQuerySchema)) query: IncidentEventQuery,
  ) {
    return this.incidents.listEvents(access, auth, incidentId, query);
  }

  @Post(':incidentId/events')
  @HttpCode(201)
  @RequirePermission('incident:write')
  addEvent(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('incidentId') incidentId: string,
    @Body(new ZodValidationPipe(createIncidentEventSchema)) input: CreateIncidentEventInput,
  ) {
    return this.incidents.addEvent(access, auth, incidentId, input);
  }
}
