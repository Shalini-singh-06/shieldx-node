import { Injectable } from '@nestjs/common';
import {
  IncidentAssignmentType,
  IncidentEvidenceStatus,
  IncidentPriority,
  IncidentRelationType,
  IncidentReportStatus,
  IncidentStatus,
  IncidentTaskStatus,
  MembershipRole,
  Prisma,
  type Incident,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
  presentValue,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { hasPermission, type Permission } from '../rbac/permissions';
import { DatabaseService } from '../database/database.service';
import {
  readEvidence,
  removeEvidence,
  signEvidenceLink,
  storeEvidence,
  verifyEvidenceLink,
} from './incident-evidence.storage';
import { dispatchIncidentEvent, retryIncidentNotifications } from './incident-notifications';
import {
  reportToCsv,
  reportToPdf,
  type ExportableReport,
} from './incident-report.export';
import {
  ACTIVE_STATUSES,
  DEFAULT_SLA_POLICIES,
  PRIORITY_RANK,
  addMinutes,
  canTransition,
  computeSla,
  formatIncidentNumber,
  targetFor,
  type SlaView,
} from './incident-sla';
import { appendTimeline, stableStringify } from './incident-timeline';
import { createHash } from 'node:crypto';
import type {
  AnalyticsQuery,
  AssignIncidentInput,
  ChangeStatusInput,
  CreateIncidentEventInput,
  CreateIncidentInput,
  CreateNoteInput,
  CreateTaskInput,
  CreateTeamInput,
  EvidenceQuery,
  EvidenceUploadInput,
  GenerateReportInput,
  IncidentEventQuery,
  IncidentQuery,
  LinkEventsInput,
  NotificationQuery,
  RelateIncidentInput,
  ReportDecisionInput,
  ReportQuery,
  SlaPolicyUpdateInput,
  UpdateIncidentInput,
  UpdateNoteInput,
  UpdatePriorityInput,
  UpdateSeverityInput,
  UpdateTaskInput,
  UpdateTeamInput,
} from './dto/incident.dto';

const USER_SELECT = {
  id: true,
  email: true,
  displayName: true,
} satisfies Prisma.UserSelect;

const INCIDENT_CHANNEL_EVENTS = {
  critical: 'new_critical_incident',
  assigned: 'incident_assigned',
  severity: 'severity_changed',
  breached: 'sla_breached',
  resolved: 'incident_resolved',
  reopened: 'incident_reopened',
} as const;

@Injectable()
export class IncidentsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  // ---------------------------------------------------------------- helpers

  private require(auth: AuthContext, permission: Permission, access: OrganizationAccess): void {
    if (!hasPermission(access.role, permission)) {
      throw errors.forbidden(`Missing permission: ${permission}`);
    }
    void auth;
  }

  private async assertWebsite(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    websiteId: string | null | undefined,
  ): Promise<void> {
    if (!websiteId) return;
    const website = await tx.website.findFirst({
      where: { id: websiteId, organizationId: access.organizationId },
      select: { id: true },
    });
    present(website, 'Website not found');
  }

  private async assertMember(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    userId: string | null | undefined,
  ): Promise<void> {
    if (!userId) return;
    const membership = await tx.membership.findUnique({
      where: {
        organizationId_userId: {
          organizationId: access.organizationId,
          userId,
        },
      },
      select: { id: true },
    });
    present(membership, 'Assignee is not a member of this organization');
  }

  private async assertTeam(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    teamId: string | null | undefined,
  ): Promise<void> {
    if (!teamId) return;
    const team = await tx.securityTeam.findFirst({
      where: { id: teamId, organizationId: access.organizationId },
      select: { id: true },
    });
    present(team, 'Security team not found');
  }

  private async policies(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<Map<IncidentPriority, { ackMinutes: number; resolveMinutes: number; enabled: boolean }>> {
    const rows = await tx.incidentSlaPolicy.findMany({ where: { organizationId } });
    const map = new Map<
      IncidentPriority,
      { ackMinutes: number; resolveMinutes: number; enabled: boolean }
    >();
    // Missing rows fall back to the documented defaults so a newly provisioned
    // organization still gets SLA sweeping before anyone opens the settings page.
    for (const priority of Object.values(IncidentPriority)) {
      const fallback = DEFAULT_SLA_POLICIES[priority];
      map.set(priority, { ...fallback, enabled: true });
    }
    for (const row of rows) {
      map.set(row.priority, {
        ackMinutes: row.ackMinutes,
        resolveMinutes: row.resolveMinutes,
        enabled: row.enabled,
      });
    }
    return map;
  }

  private slaView(
    incident: Pick<
      Incident,
      | 'detectedAt'
      | 'acknowledgedAt'
      | 'resolvedAt'
      | 'closedAt'
      | 'priority'
      | 'status'
      | 'slaPausedMs'
    >,
    policy: { ackMinutes: number; resolveMinutes: number; enabled: boolean } | undefined,
    now = new Date(),
  ): SlaView {
    return computeSla(incident, policy, now);
  }

  private async nextIncidentNumber(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<string> {
    const rows = await tx.$queryRaw<Array<{ lastValue: number }>>`
      INSERT INTO "incident_counters" ("organizationId", "lastValue", "updatedAt")
      VALUES (${organizationId}::uuid, 1, now())
      ON CONFLICT ("organizationId")
      DO UPDATE SET "lastValue" = "incident_counters"."lastValue" + 1, "updatedAt" = now()
      RETURNING "lastValue"
    `;
    return formatIncidentNumber(rows[0]?.lastValue ?? 1);
  }

  private async recordTimeline(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
    type: string,
    message: string,
    metadata: Prisma.InputJsonValue = {},
  ) {
    return appendTimeline(tx, {
      organizationId: access.organizationId,
      incidentId,
      type,
      message,
      actorId: auth.user.id,
      metadata,
    });
  }

  /** Legacy event row plus the new hash-chained timeline entry. */
  private async appendEvent(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
    type: string,
    message: string,
    metadata: Prisma.InputJsonValue = {},
  ): Promise<void> {
    await tx.incidentEvent.create({
      data: {
        organizationId: access.organizationId,
        incidentId,
        type,
        message,
        actorId: auth.user.id,
      },
    });
    await this.recordTimeline(tx, access, auth, incidentId, type, message, metadata);
  }

  private async statusHistory(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
    fromStatus: IncidentStatus | null,
    toStatus: IncidentStatus,
    reason: string,
  ): Promise<void> {
    await tx.incidentStatusHistory.create({
      data: {
        organizationId: access.organizationId,
        incidentId,
        fromStatus,
        toStatus,
        reason,
        actorId: auth.user.id,
      },
    });
  }

  private async responderRecipients(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
  ) {
    const memberships = await tx.membership.findMany({
      where: {
        organizationId: access.organizationId,
        status: 'ACTIVE',
        role: {
          in: [
            MembershipRole.OWNER,
            MembershipRole.ADMIN,
            MembershipRole.SECURITY_MANAGER,
            MembershipRole.SECURITY_ANALYST,
          ],
        },
      },
      include: { user: { select: USER_SELECT } },
    });
    return memberships.map((membership) => ({
      userId: membership.userId,
      email: membership.user.email,
      displayName: membership.user.displayName,
    }));
  }

  private async recipientFor(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    userId: string | null | undefined,
  ) {
    if (!userId) return [];
    const user = await tx.user.findFirst({
      where: {
        id: userId,
        memberships: { some: { organizationId: access.organizationId, status: 'ACTIVE' } },
      },
      select: USER_SELECT,
    });
    return user
      ? [{ userId: user.id, email: user.email, displayName: user.displayName }]
      : [];
  }

  private async dispatch(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    incident: { id: string; incidentNumber: string; title: string },
    event: string,
    title: string,
    body: string,
    recipients: Array<{ userId: string | null; email: string | null; displayName: string }>,
    payload: Prisma.InputJsonValue = {},
    dedupeKey?: string,
  ) {
    return dispatchIncidentEvent(tx, {
      organizationId: access.organizationId,
      incidentId: incident.id,
      incidentNumber: incident.incidentNumber,
      incidentTitle: incident.title,
      event,
      title,
      body,
      recipients,
      payload,
      dedupeKey,
    });
  }

  private async loadIncident(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    id: string,
  ) {
    const incident = await tx.incident.findFirst({
      where: { id, organizationId: access.organizationId },
    });
    return presentValue(incident, 'Incident not found');
  }

  private detailInclude(): Prisma.IncidentInclude {
    return {
      website: { select: { id: true, name: true, domain: true } },
      assignedTo: { select: USER_SELECT },
      team: { select: { id: true, name: true } },
      createdBy: { select: USER_SELECT },
      resolvedBy: { select: USER_SELECT },
      mergedInto: {
        select: { id: true, incidentNumber: true, title: true, status: true },
      },
      assignments: {
        orderBy: { createdAt: 'desc' },
        include: {
          assignee: { select: USER_SELECT },
          assignedBy: { select: USER_SELECT },
          team: { select: { id: true, name: true } },
        },
      },
      notes: {
        orderBy: { createdAt: 'desc' },
        include: {
          author: { select: USER_SELECT },
          editedBy: { select: USER_SELECT },
        },
      },
      events: {
        orderBy: { createdAt: 'asc' },
        include: { actor: { select: USER_SELECT } },
      },
      evidence: { orderBy: { createdAt: 'desc' } },
      tasks: {
        orderBy: [{ status: 'asc' }, { dueAt: 'asc' }],
        include: { owner: { select: USER_SELECT } },
      },
      statusHistory: {
        orderBy: { createdAt: 'asc' },
        include: { actor: { select: USER_SELECT } },
      },
      reports: { orderBy: { createdAt: 'desc' } },
      relationsFrom: {
        include: {
          related: {
            select: { id: true, incidentNumber: true, title: true, status: true, severity: true },
          },
        },
      },
      relationsTo: {
        include: {
          incident: {
            select: { id: true, incidentNumber: true, title: true, status: true, severity: true },
          },
        },
      },
      eventLinks: {
        include: {
          securityEvent: {
            select: {
              id: true,
              eventId: true,
              occurredAt: true,
              category: true,
              severity: true,
              action: true,
              path: true,
              sourceIp: true,
              country: true,
            },
          },
        },
        orderBy: { createdAt: 'desc' },
      },
      mergedFrom: {
        select: { id: true, incidentNumber: true, title: true, status: true },
      },
      _count: { select: { events: true, timeline: true } },
    };
  }

  private withSla<T extends Incident>(
    incident: T,
    policies: Map<IncidentPriority, { ackMinutes: number; resolveMinutes: number; enabled: boolean }>,
    now = new Date(),
  ) {
    return { ...incident, sla: this.slaView(incident, policies.get(incident.priority), now) };
  }

  // ------------------------------------------------------------------- list

  async list(access: OrganizationAccess, auth: AuthContext, query: IncidentQuery) {
    return this.run(access, auth, async (tx) => {
      const policyMap = await this.policies(tx, access.organizationId);
      const where: Prisma.IncidentWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.priority ? { priority: query.priority } : {}),
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.assignedToId ? { assignedToId: query.assignedToId } : {}),
        ...(query.teamId ? { teamId: query.teamId } : {}),
        ...(query.unassigned ? { assignedToId: null } : {}),
        ...(query.from || query.to
          ? {
              detectedAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? {
              OR: [
                { title: { contains: query.search, mode: 'insensitive' } },
                { description: { contains: query.search, mode: 'insensitive' } },
                { incidentNumber: { contains: query.search, mode: 'insensitive' } },
                { correlationKey: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };

      // SLA filtering happens in memory because breach status depends on
      // per-priority policy plus paused time, not on a stored boolean.
      const all = await tx.incident.findMany({
        where,
        take: 2000,
        include: {
          website: { select: { id: true, name: true, domain: true } },
          assignedTo: { select: USER_SELECT },
          team: { select: { id: true, name: true } },
          _count: { select: { events: true, timeline: true, evidence: true, tasks: true } },
        },
      });
      const now = new Date();
      const enriched = all.map((incident) => this.withSla(incident, policyMap, now));
      const filtered = query.slaBreached
        ? enriched.filter(
            (incident) =>
              incident.sla.acknowledgementBreached || incident.sla.resolutionBreached,
          )
        : enriched;

      const direction = query.sortDir === 'asc' ? 1 : -1;
      const field = query.sortBy;
      const priorityValue = (priority: IncidentPriority) => PRIORITY_RANK[priority];
      filtered.sort((left, right) => {
        let comparison = 0;
        switch (field) {
          case 'severity':
            comparison = severityRank(left.severity) - severityRank(right.severity);
            break;
          case 'priority':
            comparison = priorityValue(left.priority) - priorityValue(right.priority);
            break;
          case 'status':
            comparison = statusRank(left.status) - statusRank(right.status);
            break;
          case 'incidentNumber':
            comparison = left.incidentNumber.localeCompare(right.incidentNumber);
            break;
          case 'updatedAt':
            comparison = left.updatedAt.getTime() - right.updatedAt.getTime();
            break;
          case 'detectedAt':
          default:
            comparison = left.detectedAt.getTime() - right.detectedAt.getTime();
            break;
        }
        if (comparison === 0) {
          comparison = left.id.localeCompare(right.id);
        }
        return comparison * direction;
      });

      return page(
        filtered.slice(query.offset, query.offset + query.limit),
        filtered.length,
        query,
      );
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const policyMap = await this.policies(tx, access.organizationId);
      const incident = await tx.incident.findFirst({
        where: { id, organizationId: access.organizationId },
        include: this.detailInclude(),
      });
      const found = presentValue(incident, 'Incident not found');
      const timeline = await tx.incidentTimelineEntry.findMany({
        where: { incidentId: id },
        orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
        include: { actor: { select: USER_SELECT } },
      });
      return {
        ...this.withSla(found, policyMap),
        timeline,
        timelineIntegrity: verifyTimeline(timeline),
      };
    });
  }

  // ----------------------------------------------------------------- create

  async create(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateIncidentInput,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId);
      await this.assertMember(tx, access, input.assignedToId);
      await this.assertTeam(tx, access, input.teamId);

      if (input.dedupKey) {
        const duplicate = await tx.incident.findFirst({
          where: {
            organizationId: access.organizationId,
            dedupKey: input.dedupKey,
          },
          select: { id: true, incidentNumber: true, status: true },
        });
        if (duplicate) {
          throw errors.conflict(
            `Duplicate incident: this detection is already tracked as ${duplicate.incidentNumber}`,
          );
        }
      }

      const policyMap = await this.policies(tx, access.organizationId);
      const target = targetFor(policyMap.get(input.priority), input.priority);
      const detectedAt = input.detectedAt ?? new Date();
      const slaAckDueAt = addMinutes(detectedAt, target.ackMinutes);
      const slaResolveDueAt = addMinutes(detectedAt, target.resolveMinutes);
      const incidentNumber = await this.nextIncidentNumber(tx, access.organizationId);

      const incident = await (async () => {
        try {
          return await tx.incident.create({
            data: {
              organizationId: access.organizationId,
              incidentNumber,
              title: input.title,
              description: input.description,
              severity: input.severity,
              priority: input.priority,
              status: IncidentStatus.OPEN,
              environment: input.environment ?? null,
              detectionSource: input.detectionSource,
              correlationKey: input.correlationKey ?? null,
              dedupKey: input.dedupKey ?? null,
              websiteId: input.websiteId ?? null,
              assignedToId: input.assignedToId ?? null,
              teamId: input.teamId ?? null,
              createdById: auth.user.id,
              detectedAt,
              slaAckDueAt,
              slaResolveDueAt,
            },
          });
        } catch (error) {
          // A concurrent creator can win the race between the pre-check and insert.
          if (
            error instanceof Prisma.PrismaClientKnownRequestError &&
            error.code === 'P2002'
          ) {
            throw errors.conflict(
              'Duplicate incident: this detection is already tracked by another incident',
            );
          }
          throw error;
        }
      })();

      await this.statusHistory(
        tx,
        access,
        auth,
        incident.id,
        null,
        IncidentStatus.OPEN,
        `Incident opened (${input.detectionSource})`,
      );
      await this.appendEvent(
        tx,
        access,
        auth,
        incident.id,
        'created',
        `Incident ${incident.incidentNumber} opened with ${incident.severity} severity and ${incident.priority} priority`,
        { detectionSource: input.detectionSource, priority: input.priority },
      );

      if (input.assignedToId || input.teamId) {
        await tx.incidentAssignment.create({
          data: {
            organizationId: access.organizationId,
            incidentId: incident.id,
            assigneeId: input.assignedToId ?? null,
            teamId: input.teamId ?? null,
            assignmentType: input.teamId
              ? IncidentAssignmentType.TEAM
              : IncidentAssignmentType.PRIMARY,
            action: 'assigned',
            assignedById: auth.user.id,
          },
        });
      }

      if (input.relatedEventIds?.length) {
        await this.linkEventsInternal(
          tx,
          access,
          auth,
          incident.id,
          input.relatedEventIds,
        );
      }

      const responders = await this.responderRecipients(tx, access);
      const isCritical =
        incident.severity === 'CRITICAL' || incident.priority === IncidentPriority.P1;
      if (isCritical) {
        await this.dispatch(
          tx,
          access,
          incident,
          INCIDENT_CHANNEL_EVENTS.critical,
          `[${incident.priority}] New critical incident ${incident.incidentNumber}`,
          `${incident.title}\nSeverity ${incident.severity}, detected ${detectedAt.toISOString()}`,
          responders,
          { severity: incident.severity, priority: incident.priority },
        );
      }
      if (input.assignedToId) {
        const recipients = await this.recipientFor(tx, access, input.assignedToId);
        await this.dispatch(
          tx,
          access,
          incident,
          INCIDENT_CHANNEL_EVENTS.assigned,
          `Incident ${incident.incidentNumber} assigned to you`,
          incident.title,
          recipients,
          { assignedToId: input.assignedToId },
        );
      }

      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.created',
        'security_incident',
        incident.id,
        {
          incidentNumber: incident.incidentNumber,
          title: incident.title,
          severity: incident.severity,
          priority: incident.priority,
        },
      );
      return {
        ...this.withSla(incident, policyMap),
      };
    });
  }

  // ----------------------------------------------------------------- update

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateIncidentInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await this.loadIncident(tx, access, id);
      await this.assertWebsite(tx, access, input.websiteId);
      await this.assertMember(tx, access, input.assignedToId);
      await this.assertTeam(tx, access, input.teamId);

      const changingAssignment =
        (input.assignedToId !== undefined && input.assignedToId !== existing.assignedToId) ||
        (input.teamId !== undefined && input.teamId !== existing.teamId);
      if (changingAssignment) {
        this.require(auth, 'incident:assign', access);
      }

      const incident = await tx.incident.update({
        where: { id },
        data: {
          ...(input.title === undefined ? {} : { title: input.title }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
          ...(input.environment === undefined ? {} : { environment: input.environment }),
          ...(input.correlationKey === undefined
            ? {}
            : { correlationKey: input.correlationKey }),
          ...(input.assignedToId === undefined
            ? {}
            : { assignedToId: input.assignedToId }),
          ...(input.teamId === undefined ? {} : { teamId: input.teamId }),
          updatedById: auth.user.id,
        },
      });

      if (
        input.assignedToId !== undefined &&
        input.assignedToId !== existing.assignedToId
      ) {
        await tx.incidentAssignment.create({
          data: {
            organizationId: access.organizationId,
            incidentId: id,
            assigneeId: input.assignedToId,
            assignmentType: IncidentAssignmentType.PRIMARY,
            action: input.assignedToId ? 'reassigned' : 'unassigned',
            assignedById: auth.user.id,
          },
        });
        await this.appendEvent(
          tx,
          access,
          auth,
          id,
          'assignment_changed',
          input.assignedToId
            ? `Primary owner changed to ${input.assignedToId}`
            : 'Primary owner cleared',
          { assigneeId: input.assignedToId },
        );
        if (input.assignedToId) {
          const recipients = await this.recipientFor(tx, access, input.assignedToId);
          await this.dispatch(
            tx,
            access,
            incident,
            INCIDENT_CHANNEL_EVENTS.assigned,
            `Incident ${incident.incidentNumber} assigned to you`,
            incident.title,
            recipients,
            { assignedToId: input.assignedToId },
          );
        }
      }
      if (input.teamId !== undefined && input.teamId !== existing.teamId) {
        await this.appendEvent(
          tx,
          access,
          auth,
          id,
          'team_changed',
          input.teamId ? `Assigned team changed to ${input.teamId}` : 'Team assignment cleared',
          { teamId: input.teamId },
        );
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.updated',
        'security_incident',
        incident.id,
        { fields: Object.keys(input) },
      );
      const policyMap = await this.policies(tx, access.organizationId);
      return this.withSla(incident, policyMap);
    });
  }

  async updateSeverity(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateSeverityInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await this.loadIncident(tx, access, id);
      if (existing.severity === input.severity) {
        throw errors.badRequest('Severity is unchanged');
      }
      const incident = await tx.incident.update({
        where: { id },
        data: { severity: input.severity, updatedById: auth.user.id },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'severity_changed',
        `Severity changed from ${existing.severity} to ${input.severity}: ${input.reason}`,
        { from: existing.severity, to: input.severity, reason: input.reason },
      );
      if (input.severity === 'CRITICAL') {
        const incidentRow = await this.loadIncident(tx, access, id);
        const responders = await this.responderRecipients(tx, access);
        await this.dispatch(
          tx,
          access,
          incidentRow,
          INCIDENT_CHANNEL_EVENTS.severity,
          `Incident ${incidentRow.incidentNumber} escalated to CRITICAL`,
          `${incidentRow.title}\nReason: ${input.reason}`,
          responders,
          { severity: input.severity, reason: input.reason },
          `severity:${Date.now()}:${input.severity}`,
        );
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.severity_changed',
        'security_incident',
        id,
        { from: existing.severity, to: input.severity, reason: input.reason },
      );
      const policyMap = await this.policies(tx, access.organizationId);
      return this.withSla(incident, policyMap);
    });
  }

  async updatePriority(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdatePriorityInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await this.loadIncident(tx, access, id);
      if (existing.priority === input.priority) {
        throw errors.badRequest('Priority is unchanged');
      }
      const policyMap = await this.policies(tx, access.organizationId);
      const target = targetFor(policyMap.get(input.priority), input.priority);
      const slaResolveDueAt = new Date(
        addMinutes(existing.detectedAt, target.resolveMinutes).getTime() +
          existing.slaPausedMs,
      );
      const incident = await tx.incident.update({
        where: { id },
        data: {
          priority: input.priority,
          updatedById: auth.user.id,
          slaAckDueAt: addMinutes(existing.detectedAt, target.ackMinutes),
          slaResolveDueAt,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'priority_changed',
        `Priority changed from ${existing.priority} to ${input.priority}: ${input.reason}`,
        { from: existing.priority, to: input.priority, reason: input.reason },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.priority_changed',
        'security_incident',
        id,
        { from: existing.priority, to: input.priority, reason: input.reason },
      );
      return this.withSla(incident, policyMap);
    });
  }

  // ----------------------------------------------------------------- status

  async changeStatus(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: ChangeStatusInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await this.loadIncident(tx, access, id);
      const from = existing.status;
      const to = input.status;

      if (from === to) {
        throw errors.badRequest(`Incident is already ${to}`);
      }
      if (!canTransition(from, to)) {
        throw errors.conflict(`Cannot change status from ${from} to ${to}`);
      }
      if (to === IncidentStatus.CLOSED) {
        this.require(auth, 'incident:close', access);
      }
      if (to === IncidentStatus.REOPENED) {
        this.require(auth, 'incident:reopen', access);
      }
      if (to === IncidentStatus.RESOLVED || to === IncidentStatus.FALSE_POSITIVE) {
        this.require(auth, 'incident:resolve', access);
      }

      const now = new Date();
      const policyMap = await this.policies(tx, access.organizationId);

      if (to === IncidentStatus.RESOLVED) {
        const summary = input.resolutionSummary?.trim() ?? '';
        const actions = input.actionsTaken?.trim() ?? '';
        const analystId = input.responsibleAnalystId ?? existing.assignedToId ?? auth.user.id;
        await this.assertMember(tx, access, analystId);
        if (summary.length < 3) {
          throw errors.badRequest('A resolution summary is required to resolve an incident');
        }
        if (actions.length < 3) {
          throw errors.badRequest('Actions taken are required to resolve an incident');
        }
        void analystId;
      }
      if (to === IncidentStatus.FALSE_POSITIVE) {
        if (!input.falsePositiveReason || input.falsePositiveReason.trim().length < 3) {
          throw errors.badRequest('A false-positive reason is required');
        }
      }
      if (to === IncidentStatus.REOPENED && !input.reason) {
        throw errors.badRequest('A reason is required to reopen an incident');
      }

      const sla = this.slaView(existing, policyMap.get(existing.priority), now);
      let slaPausedMs = existing.slaPausedMs;
      let slaPausedAt = existing.slaPausedAt;
      if (to === IncidentStatus.REOPENED) {
        if (existing.resolvedAt) {
          slaPausedMs += Math.max(0, now.getTime() - existing.resolvedAt.getTime());
        }
        // The column is a 32-bit Int; clamp so very old resolved incidents
        // cannot overflow it when reopened.
        slaPausedMs = Math.min(slaPausedMs, 2_000_000_000);
        slaPausedAt = null;
      }

      const resolvedAt =
        to === IncidentStatus.RESOLVED || to === IncidentStatus.FALSE_POSITIVE
          ? existing.resolvedAt ?? now
          : to === IncidentStatus.REOPENED
            ? null
            : existing.resolvedAt;
      const closedAt =
        to === IncidentStatus.CLOSED
          ? existing.closedAt ?? now
          : to === IncidentStatus.REOPENED
            ? null
            : existing.closedAt;
      const containedAt =
        to === IncidentStatus.CONTAINED
          ? existing.containedAt ?? now
          : existing.containedAt;
      const acknowledgedAt =
        !existing.acknowledgedAt && from === IncidentStatus.OPEN
          ? now
          : existing.acknowledgedAt;

      const target = targetFor(policyMap.get(existing.priority), existing.priority);
      const resolveDue = new Date(
        addMinutes(existing.detectedAt, target.resolveMinutes).getTime() + slaPausedMs,
      );
      const ackDue = addMinutes(existing.detectedAt, target.ackMinutes);

      const incident = await tx.incident.update({
        where: { id },
        data: {
          status: to,
          updatedById: auth.user.id,
          acknowledgedAt,
          containedAt,
          resolvedAt,
          closedAt,
          reopenedAt: to === IncidentStatus.REOPENED ? now : existing.reopenedAt,
          reopenCount:
            to === IncidentStatus.REOPENED ? existing.reopenCount + 1 : existing.reopenCount,
          slaPausedMs,
          slaPausedAt,
          slaAckDueAt: ackDue,
          slaResolveDueAt: resolveDue,
          slaAckBreachedAt:
            existing.slaAckBreachedAt ??
            (sla.acknowledgementBreached ? now : null),
          slaResolveBreachedAt:
            to === IncidentStatus.REOPENED
              ? null
              : existing.slaResolveBreachedAt ?? (sla.resolutionBreached ? now : null),
          ...(to === IncidentStatus.REOPENED ? { mergedIntoId: null } : {}),
          ...(to === IncidentStatus.RESOLVED
            ? {
                resolutionSummary: input.resolutionSummary ?? existing.resolutionSummary,
                rootCause: input.rootCause ?? existing.rootCause,
                actionsTaken: input.actionsTaken ?? existing.actionsTaken,
                remainingRisks: input.remainingRisks ?? existing.remainingRisks,
                resolvedById:
                  input.responsibleAnalystId ??
                  existing.assignedToId ??
                  auth.user.id,
              }
            : {}),
          ...(to === IncidentStatus.FALSE_POSITIVE
            ? {
                falsePositiveReason: input.falsePositiveReason,
                resolutionSummary:
                  input.resolutionSummary ||
                  `Marked false positive: ${input.falsePositiveReason}`,
                resolvedById: auth.user.id,
              }
            : {}),
        },
      });

      await this.statusHistory(
        tx,
        access,
        auth,
        id,
        from,
        to,
        input.reason ?? input.falsePositiveReason ?? input.resolutionSummary ?? '',
      );
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'status_changed',
        `Status changed from ${from} to ${to}${
          input.reason ? `: ${input.reason}` : ''
        }`,
        {
          from,
          to,
          ...(input.reason ? { reason: input.reason } : {}),
          ...(input.falsePositiveReason
            ? { falsePositiveReason: input.falsePositiveReason }
            : {}),
        },
      );

      if (to === IncidentStatus.RESOLVED) {
        const recipients = await this.responderRecipients(tx, access);
        await this.dispatch(
          tx,
          access,
          incident,
          INCIDENT_CHANNEL_EVENTS.resolved,
          `Incident ${incident.incidentNumber} resolved`,
          incident.resolutionSummary,
          recipients,
          { resolutionSummary: incident.resolutionSummary },
        );
      }
      if (to === IncidentStatus.REOPENED) {
        const recipients = await this.responderRecipients(tx, access);
        await this.dispatch(
          tx,
          access,
          incident,
          `${INCIDENT_CHANNEL_EVENTS.reopened}:${incident.reopenCount}`,
          `Incident ${incident.incidentNumber} reopened`,
          input.reason ?? '',
          recipients,
          { reason: input.reason ?? '' },
        );
      }
      if (
        !existing.slaAckBreachedAt &&
        incident.slaAckBreachedAt
      ) {
        const recipients = await this.responderRecipients(tx, access);
        await this.dispatch(
          tx,
          access,
          incident,
          `${INCIDENT_CHANNEL_EVENTS.breached}:ack`,
          `SLA acknowledgement breached for ${incident.incidentNumber}`,
          incident.title,
          recipients,
        );
      }
      if (
        !existing.slaResolveBreachedAt &&
        incident.slaResolveBreachedAt
      ) {
        const recipients = await this.responderRecipients(tx, access);
        await this.dispatch(
          tx,
          access,
          incident,
          `${INCIDENT_CHANNEL_EVENTS.breached}:resolve`,
          `SLA resolution breached for ${incident.incidentNumber}`,
          incident.title,
          recipients,
        );
      }

      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.status_changed',
        'security_incident',
        id,
        {
          from,
          to,
          ...(input.reason ? { reason: input.reason } : {}),
        },
      );
      return this.withSla(incident, policyMap);
    });
  }

  // ------------------------------------------------------------- assignment

  async assign(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: AssignIncidentInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await this.loadIncident(tx, access, id);
      await this.assertMember(tx, access, input.assigneeId);
      await this.assertTeam(tx, access, input.teamId);

      const changesPrimary =
        input.assignmentType === IncidentAssignmentType.PRIMARY ||
        input.assignmentType === IncidentAssignmentType.TEAM;
      const incident = await tx.incident.update({
        where: { id },
        data: {
          ...(managementUpdate(input, changesPrimary)),
          updatedById: auth.user.id,
        },
      });
      await tx.incidentAssignment.create({
        data: {
          organizationId: access.organizationId,
          incidentId: id,
          assigneeId: input.assigneeId ?? null,
          teamId: input.teamId ?? null,
          assignmentType: input.assignmentType,
          action: existing.assignedToId ? 'reassigned' : 'assigned',
          note: input.note,
          assignedById: auth.user.id,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        changesPrimary ? 'assignment_changed' : 'collaborator_added',
        changesPrimary
          ? `Assignment changed${input.assigneeId ? ` to user ${input.assigneeId}` : ''}${
              input.teamId ? ` team ${input.teamId}` : ''
            }${input.note ? `: ${input.note}` : ''}`
          : `Collaborator ${input.assigneeId ?? input.teamId} added`,
        {
          assignmentType: input.assignmentType,
          assigneeId: input.assigneeId ?? null,
          teamId: input.teamId ?? null,
        },
      );
      if (input.assigneeId) {
        const recipients = await this.recipientFor(tx, access, input.assigneeId);
        await this.dispatch(
          tx,
          access,
          incident,
          INCIDENT_CHANNEL_EVENTS.assigned,
          `Incident ${incident.incidentNumber} assigned to you`,
          `${incident.title}${input.note ? `\n${input.note}` : ''}`,
          recipients,
          { assignedToId: input.assigneeId },
          `assigned:${Date.now()}:${input.assigneeId}`,
        );
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.assigned',
        'security_incident',
        id,
        {
          assigneeId: input.assigneeId ?? null,
          teamId: input.teamId ?? null,
          assignmentType: input.assignmentType,
        },
      );
      const policyMap = await this.policies(tx, access.organizationId);
      return this.withSla(incident, policyMap);
    });
  }

  async assignmentHistory(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      return tx.incidentAssignment.findMany({
        where: { organizationId: access.organizationId, incidentId: id },
        orderBy: { createdAt: 'desc' },
        include: {
          assignee: { select: USER_SELECT },
          assignedBy: { select: USER_SELECT },
          team: { select: { id: true, name: true } },
        },
      });
    });
  }

  // ------------------------------------------------------------------ notes

  async listNotes(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      return tx.incidentNote.findMany({
        where: { organizationId: access.organizationId, incidentId: id },
        orderBy: { createdAt: 'desc' },
        include: { author: { select: USER_SELECT }, editedBy: { select: USER_SELECT } },
      });
    });
  }

  async addNote(access: OrganizationAccess, auth: AuthContext, id: string, input: CreateNoteInput) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const incident = await this.loadIncident(tx, access, id);
      const note = await tx.incidentNote.create({
        data: {
          organizationId: access.organizationId,
          incidentId: id,
          authorId: auth.user.id,
          content: input.content,
          evidenceRefs: input.evidenceRefs as Prisma.InputJsonValue,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'note_added',
        `Investigation note added (${note.id})`,
        { noteId: note.id, evidenceRefs: input.evidenceRefs },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.note_added',
        'incident_note',
        note.id,
        { incidentId: incident.id },
      );
      return note;
    });
  }

  async updateNote(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    noteId: string,
    input: UpdateNoteInput,
  ) {
    assertValidId(id);
    assertValidId(noteId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const existing = await tx.incidentNote.findFirst({
        where: { id: noteId, incidentId: id, organizationId: access.organizationId },
      });
      present(existing, 'Note not found');
      const note = await tx.incidentNote.update({
        where: { id: noteId },
        data: {
          content: input.content,
          ...(input.evidenceRefs === undefined
            ? {}
            : { evidenceRefs: input.evidenceRefs as Prisma.InputJsonValue }),
          editedAt: new Date(),
          editedById: auth.user.id,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'note_edited',
        `Investigation note ${noteId} edited${input.reason ? `: ${input.reason}` : ''}`,
        { noteId, reason: input.reason ?? '' },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.note_edited',
        'incident_note',
        noteId,
        { incidentId: id, reason: input.reason ?? '' },
      );
      return note;
    });
  }

  // --------------------------------------------------------------- evidence

  async listEvidence(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    query: EvidenceQuery,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const where: Prisma.IncidentEvidenceWhereInput = {
        organizationId: access.organizationId,
        incidentId: id,
        ...(query.search
          ? { fileName: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.incidentEvidence.findMany({
          where,
          orderBy: { createdAt: 'desc' },
          take: query.limit,
          skip: query.offset,
          include: { uploadedBy: { select: USER_SELECT } },
        }),
        tx.incidentEvidence.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async uploadEvidence(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: EvidenceUploadInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      let stored;
      try {
        stored = await storeEvidence({
          organizationId: access.organizationId,
          incidentId: id,
          fileName: input.fileName,
          contentType: input.contentType,
          contentBase64: input.contentBase64,
        });
      } catch (error) {
        throw errors.badRequest(
          error instanceof Error ? error.message : 'Evidence could not be stored',
        );
      }
      if (
        stored.status === IncidentEvidenceStatus.AVAILABLE &&
        stored.sizeBytes !== input.sizeBytes
      ) {
        await removeEvidence(stored.storageKey);
        throw errors.badRequest('Declared evidence size does not match the uploaded content');
      }
      const retentionUntil = new Date(
        Date.now() + (input.retentionDays ?? 365) * 24 * 60 * 60 * 1000,
      );
      const evidence = await tx.incidentEvidence.create({
        data: {
          organizationId: access.organizationId,
          incidentId: id,
          uploadedById: auth.user.id,
          fileName: input.fileName,
          contentType: input.contentType,
          sizeBytes: stored.sizeBytes,
          storageKey: stored.storageKey,
          checksum: stored.checksum,
          status: stored.status,
          scanResult: stored.scanResult,
          metadata: {
            description: input.description ?? '',
            sha256: stored.checksum,
            originalName: input.fileName,
          },
          retentionUntil,
          availableAt:
            stored.status === IncidentEvidenceStatus.AVAILABLE ? new Date() : null,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'evidence_uploaded',
        `Evidence uploaded: ${evidence.fileName} (${evidence.status})`,
        {
          evidenceId: evidence.id,
          status: evidence.status,
          checksum: evidence.checksum,
          scanResult: evidence.scanResult,
        },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.evidence_uploaded',
        'incident_evidence',
        evidence.id,
        {
          incidentId: id,
          status: evidence.status,
          sizeBytes: evidence.sizeBytes,
        },
      );
      return evidence;
    });
  }

  async evidenceLink(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    evidenceId: string,
  ) {
    assertValidId(id);
    assertValidId(evidenceId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const evidence = await tx.incidentEvidence.findFirst({
        where: {
          id: evidenceId,
          incidentId: id,
          organizationId: access.organizationId,
        },
      });
      present(evidence, 'Evidence not found');
      if (evidence.status !== IncidentEvidenceStatus.AVAILABLE) {
        throw errors.forbidden('Evidence is not available until its scan passes');
      }
      const link = signEvidenceLink(
        evidence.id,
        `${access.organizationId}:${auth.user.id}`,
        300,
      );
      return {
        evidenceId: evidence.id,
        fileName: evidence.fileName,
        expiresAt: link.expiresAt,
        url: `/api/organizations/${access.organizationId}/incidents/${id}/evidence/${evidence.id}/content?expires=${Math.floor(
          new Date(link.expiresAt).getTime() / 1000,
        )}&token=${link.token}`,
      };
    });
  }

  async downloadEvidence(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    evidenceId: string,
    expires: number,
    token: string,
  ) {
    assertValidId(id);
    assertValidId(evidenceId);
    if (
      !verifyEvidenceLink(
        evidenceId,
        `${access.organizationId}:${auth.user.id}`,
        expires,
        token,
      )
    ) {
      throw errors.forbidden('Evidence link is invalid or expired');
    }
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const evidence = await tx.incidentEvidence.findFirst({
        where: {
          id: evidenceId,
          incidentId: id,
          organizationId: access.organizationId,
        },
      });
      const found = presentValue(evidence, 'Evidence not found');
      if (found.status !== IncidentEvidenceStatus.AVAILABLE) {
        throw errors.forbidden('Evidence is not available until its scan passes');
      }
      const content = await readEvidence(found.storageKey);
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.evidence_downloaded',
        'incident_evidence',
        found.id,
        { incidentId: id },
      );
      return {
        fileName: found.fileName,
        contentType: found.contentType,
        checksum: found.checksum,
        sizeBytes: found.sizeBytes,
        content,
      };
    });
  }

  async deleteEvidence(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    evidenceId: string,
  ) {
    assertValidId(id);
    assertValidId(evidenceId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const evidence = await tx.incidentEvidence.findFirst({
        where: {
          id: evidenceId,
          incidentId: id,
          organizationId: access.organizationId,
        },
      });
      const found = presentValue(evidence, 'Evidence not found');
      await tx.incidentEvidence.delete({ where: { id: found.id } });
      await removeEvidence(found.storageKey);
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'evidence_deleted',
        `Evidence removed: ${found.fileName}`,
        { evidenceId: found.id, fileName: found.fileName },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.evidence_deleted',
        'incident_evidence',
        found.id,
        { incidentId: id, fileName: found.fileName },
      );
      return { deleted: true };
    });
  }

  async purgeExpiredEvidence(access: OrganizationAccess, auth: AuthContext) {
    this.require(auth, 'incident:evidence', access);
    return this.run(access, auth, async (tx) => {
      const expired = await tx.incidentEvidence.findMany({
        where: {
          organizationId: access.organizationId,
          retentionUntil: { lt: new Date() },
        },
      });
      for (const evidence of expired) {
        await tx.incidentEvidence.delete({ where: { id: evidence.id } });
        await removeEvidence(evidence.storageKey);
        await appendTimeline(tx, {
          organizationId: access.organizationId,
          incidentId: evidence.incidentId,
          type: 'evidence_retention_purged',
          message: `Evidence ${evidence.fileName} purged after retention expiry`,
          actorId: auth.user.id,
          metadata: { evidenceId: evidence.id },
        });
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.evidence_purged',
        'incident_evidence',
        null,
        { purged: expired.length },
      );
      return { purged: expired.length };
    });
  }

  // ------------------------------------------------------------------ tasks

  async listTasks(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      return tx.incidentTask.findMany({
        where: { organizationId: access.organizationId, incidentId: id },
        orderBy: [{ status: 'asc' }, { dueAt: 'asc' }],
        include: { owner: { select: USER_SELECT } },
      });
    });
  }

  async createTask(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: CreateTaskInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      await this.assertMember(tx, access, input.ownerId);
      const task = await tx.incidentTask.create({
        data: {
          organizationId: access.organizationId,
          incidentId: id,
          title: input.title,
          description: input.description,
          ownerId: input.ownerId ?? null,
          priority: input.priority,
          dueAt: input.dueAt ?? null,
          createdById: auth.user.id,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'task_created',
        `Remediation task created: ${task.title}`,
        { taskId: task.id, ownerId: task.ownerId },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.task_created',
        'incident_task',
        task.id,
        { incidentId: id },
      );
      return task;
    });
  }

  async updateTask(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    taskId: string,
    input: UpdateTaskInput,
  ) {
    assertValidId(id);
    assertValidId(taskId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      await this.assertMember(tx, access, input.ownerId);
      const existing = await tx.incidentTask.findFirst({
        where: { id: taskId, incidentId: id, organizationId: access.organizationId },
      });
      present(existing, 'Task not found');
      if (
        input.status === IncidentTaskStatus.COMPLETED &&
        !(input.completionEvidence ?? existing.completionEvidence).trim()
      ) {
        throw errors.badRequest(
          'Record completion evidence before marking a remediation task completed',
        );
      }
      const task = await tx.incidentTask.update({
        where: { id: taskId },
        data: {
          ...(input.title === undefined ? {} : { title: input.title }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.ownerId === undefined ? {} : { ownerId: input.ownerId }),
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          ...(input.dueAt === undefined ? {} : { dueAt: input.dueAt }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.completionEvidence === undefined
            ? {}
            : { completionEvidence: input.completionEvidence }),
          ...(input.status === undefined
            ? {}
            : {
                completedAt:
                  input.status === IncidentTaskStatus.COMPLETED
                    ? existing.completedAt ?? new Date()
                    : null,
              }),
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'task_updated',
        `Remediation task updated: ${task.title} (${task.status})`,
        {
          taskId: task.id,
          status: task.status,
          ...(existing.status !== task.status
            ? { fromStatus: existing.status, toStatus: task.status }
            : {}),
        },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.task_updated',
        'incident_task',
        task.id,
        { incidentId: id, status: task.status },
      );
      return task;
    });
  }

  async deleteTask(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    taskId: string,
  ) {
    assertValidId(id);
    assertValidId(taskId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const existing = await tx.incidentTask.findFirst({
        where: { id: taskId, incidentId: id, organizationId: access.organizationId },
      });
      present(existing, 'Task not found');
      await tx.incidentTask.delete({ where: { id: taskId } });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'task_deleted',
        `Remediation task deleted: ${existing.title}`,
        { taskId, title: existing.title },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.task_deleted',
        'incident_task',
        taskId,
        { incidentId: id },
      );
      return { deleted: true };
    });
  }

  // ---------------------------------------------------------------- timeline

  async timeline(access: OrganizationAccess, auth: AuthContext, id: string, query: IncidentEventQuery) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const where: Prisma.IncidentTimelineEntryWhereInput = {
        organizationId: access.organizationId,
        incidentId: id,
      };
      const [items, total, predecessor] = await Promise.all([
        tx.incidentTimelineEntry.findMany({
          where,
          orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
          take: query.limit,
          skip: query.offset,
          include: { actor: { select: USER_SELECT } },
        }),
        tx.incidentTimelineEntry.count({ where }),
        query.offset > 0
          ? tx.incidentTimelineEntry.findFirst({
              where,
              orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
              skip: query.offset - 1,
              select: { hash: true },
            })
          : null,
      ]);
      return {
        ...page(items, total, query),
        integrity: verifyTimeline(items, predecessor?.hash ?? ''),
      };
    });
  }

  // ----------------------------------------------------------------- reports

  async listReports(access: OrganizationAccess, auth: AuthContext, query: ReportQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.IncidentReportWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status } : {}),
        ...(query.incidentId ? { incidentId: query.incidentId } : {}),
        ...(query.from || query.to
          ? {
              createdAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? {
              incident: {
                OR: [
                  { title: { contains: query.search, mode: 'insensitive' } },
                  { incidentNumber: { contains: query.search, mode: 'insensitive' } },
                ],
              },
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.incidentReport.findMany({
          where,
          orderBy: { createdAt: 'desc' },
          take: query.limit,
          skip: query.offset,
          include: {
            incident: {
              select: {
                id: true,
                incidentNumber: true,
                title: true,
                severity: true,
                status: true,
              },
            },
            createdBy: { select: USER_SELECT },
            approvedBy: { select: USER_SELECT },
          },
        }),
        tx.incidentReport.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async getReport(access: OrganizationAccess, auth: AuthContext, reportId: string) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const report = await tx.incidentReport.findFirst({
        where: { id: reportId, organizationId: access.organizationId },
        include: {
          incident: true,
          createdBy: { select: USER_SELECT },
          reviewedBy: { select: USER_SELECT },
          approvedBy: { select: USER_SELECT },
        },
      });
      return presentValue(report, 'Report not found');
    });
  }

  async generateReport(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: GenerateReportInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const incident = await this.loadIncident(tx, access, id);
      const reportableStatuses: IncidentStatus[] = [
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
        IncidentStatus.FALSE_POSITIVE,
      ];
      if (!reportableStatuses.includes(incident.status)) {
        throw errors.conflict(
          'A post-incident report can only be generated after resolution or false-positive disposition',
        );
      }
      const [timeline, tasks, evidence, assignmentHistory] = await Promise.all([
        tx.incidentTimelineEntry.findMany({
          where: { incidentId: id },
          orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
          include: { actor: { select: USER_SELECT } },
        }),
        tx.incidentTask.findMany({
          where: { incidentId: id },
          include: { owner: { select: USER_SELECT } },
        }),
        tx.incidentEvidence.findMany({
          where: { incidentId: id },
          orderBy: { createdAt: 'asc' },
        }),
        tx.incidentAssignment.findMany({
          where: { incidentId: id },
          orderBy: { createdAt: 'asc' },
          include: {
            assignee: { select: USER_SELECT },
            team: { select: { name: true } },
          },
        }),
      ]);
      const content = {
        incidentOverview: {
          incidentNumber: incident.incidentNumber,
          title: incident.title,
          description: incident.description,
          severity: incident.severity,
          priority: incident.priority,
          status: incident.status,
          detectionSource: incident.detectionSource,
          detectedAt: incident.detectedAt.toISOString(),
          acknowledgedAt: incident.acknowledgedAt?.toISOString() ?? null,
          containedAt: incident.containedAt?.toISOString() ?? null,
          resolvedAt: incident.resolvedAt?.toISOString() ?? null,
          closedAt: incident.closedAt?.toISOString() ?? null,
          reopenCount: incident.reopenCount,
        },
        rootCause: incident.rootCause,
        resolutionSummary: incident.resolutionSummary,
        actionsTaken: incident.actionsTaken,
        remainingRisks: incident.remainingRisks,
        lessonsLearned: input.lessonsLearned ?? '',
        preventiveRecommendations: input.preventiveRecommendations ?? '',
        followUpTasks: input.followUpTasks ?? [],
        evidenceManifest: evidence.map((item) => ({
          id: item.id,
          fileName: item.fileName,
          contentType: item.contentType,
          sizeBytes: item.sizeBytes,
          checksum: item.checksum,
          status: item.status,
          scanResult: item.scanResult,
          uploadedAt: item.createdAt.toISOString(),
          retentionUntil: item.retentionUntil?.toISOString() ?? null,
        })),
        remediationTasks: tasks.map((task) => ({
          id: task.id,
          title: task.title,
          status: task.status,
          owner: task.owner?.displayName ?? null,
          dueAt: task.dueAt?.toISOString() ?? null,
          completionEvidence: task.completionEvidence,
        })),
        assignmentHistory: assignmentHistory.map((assignment) => ({
          action: assignment.action,
          assignee: assignment.assignee?.displayName ?? null,
          team: assignment.team?.name ?? null,
          at: assignment.createdAt.toISOString(),
        })),
        timeline: timeline.map((entry) => ({
          type: entry.type,
          message: entry.message,
          actor: entry.actor?.displayName ?? 'system',
          occurredAt: entry.occurredAt.toISOString(),
          hash: entry.hash,
        })),
        timelineIntegrity: verifyTimeline(timeline),
        generatedAt: new Date().toISOString(),
      };
      const report = await tx.incidentReport.create({
        data: {
          organizationId: access.organizationId,
          incidentId: id,
          status: IncidentReportStatus.DRAFT,
          executiveSummary: input.executiveSummary ?? buildExecutiveSummary(incident),
          content: content as Prisma.InputJsonValue,
          createdById: auth.user.id,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'report_generated',
        `Post-incident report draft generated (${report.id})`,
        { reportId: report.id },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.report_generated',
        'incident_report',
        report.id,
        { incidentId: id },
      );
      return report;
    });
  }

  async decideReport(
    access: OrganizationAccess,
    auth: AuthContext,
    reportId: string,
    input: ReportDecisionInput,
  ) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.incidentReport.findFirst({
        where: { id: reportId, organizationId: access.organizationId },
        include: { incident: { select: { id: true, incidentNumber: true } } },
      });
      const report = presentValue(existing, 'Report not found');
      if (report.status === IncidentReportStatus.FINALIZED) {
        throw errors.conflict('Finalized reports are immutable');
      }
      const allowed: Record<IncidentReportStatus, IncidentReportStatus[]> = {
        [IncidentReportStatus.DRAFT]: [IncidentReportStatus.IN_REVIEW],
        [IncidentReportStatus.IN_REVIEW]: [IncidentReportStatus.APPROVED],
        [IncidentReportStatus.APPROVED]: [IncidentReportStatus.FINALIZED],
        [IncidentReportStatus.FINALIZED]: [],
      };
      if (!allowed[report.status].includes(input.decision)) {
        throw errors.conflict(
          `Cannot move report from ${report.status} to ${input.decision}`,
        );
      }
      if (
        input.decision === IncidentReportStatus.FINALIZED &&
        !hasPermission(access.role, 'incident:close')
      ) {
        throw errors.forbidden('Only a security manager or administrator may finalize a report');
      }
      if (
        input.decision === IncidentReportStatus.APPROVED &&
        report.reviewedById === auth.user.id
      ) {
        throw errors.forbidden('A different reviewer must approve the post-incident report');
      }
      const now = new Date();
      const updated = await tx.incidentReport.update({
        where: { id: reportId },
        data: {
          status: input.decision,
          ...(input.decision === IncidentReportStatus.IN_REVIEW
            ? { reviewedById: auth.user.id, reviewedAt: now }
            : {}),
          ...(input.decision === IncidentReportStatus.APPROVED
            ? { approvedById: auth.user.id, approvedAt: now }
            : {}),
          ...(input.decision === IncidentReportStatus.FINALIZED
            ? { finalizedAt: now }
            : {}),
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        report.incident.id,
        'report_status_changed',
        `Post-incident report ${reportId} moved to ${input.decision}${
          input.note ? `: ${input.note}` : ''
        }`,
        { reportId, decision: input.decision, note: input.note ?? '' },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.report_status_changed',
        'incident_report',
        reportId,
        { decision: input.decision, note: input.note ?? '' },
      );
      return updated;
    });
  }

  async exportReport(
    access: OrganizationAccess,
    auth: AuthContext,
    reportId: string,
    format: 'csv' | 'pdf',
  ) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const report = await tx.incidentReport.findFirst({
        where: { id: reportId, organizationId: access.organizationId },
        include: {
          incident: {
            include: {
              assignedTo: { select: USER_SELECT },
              timeline: {
                orderBy: [{ occurredAt: 'asc' }, { id: 'asc' }],
                include: { actor: { select: USER_SELECT } },
              },
              tasks: { include: { owner: { select: USER_SELECT } } },
            },
          },
        },
      });
      const found = presentValue(report, 'Report not found');
      const content = (found.content ?? {}) as Record<string, unknown>;
      const exportable: ExportableReport = {
        incidentNumber: found.incident.incidentNumber,
        incidentTitle: found.incident.title,
        incidentStatus: found.incident.status,
        severity: found.incident.severity,
        priority: found.incident.priority,
        detectedAt: found.incident.detectedAt,
        resolvedAt: found.incident.resolvedAt,
        closedAt: found.incident.closedAt,
        resolutionSummary: found.incident.resolutionSummary,
        rootCause: found.incident.rootCause,
        actionsTaken: found.incident.actionsTaken,
        remainingRisks: found.incident.remainingRisks,
        executiveSummary: found.executiveSummary,
        lessonsLearned: String(content.lessonsLearned ?? ''),
        preventiveRecommendations: String(content.preventiveRecommendations ?? ''),
        timeline: found.incident.timeline.map((entry) => ({
          occurredAt: entry.occurredAt,
          type: entry.type,
          message: entry.message,
          actor: entry.actor?.displayName ?? 'system',
        })),
        tasks: found.incident.tasks.map((task) => ({
          title: task.title,
          status: task.status,
          owner: task.owner?.displayName ?? '',
          dueAt: task.dueAt,
        })),
        reportStatus: found.status,
        generatedAt: found.createdAt,
      };
      const fileName = `${found.incident.incidentNumber}-post-incident-report.${format}`;
      const body =
        format === 'csv'
          ? Buffer.from(reportToCsv(exportable), 'utf8')
          : reportToPdf(exportable);
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.report_exported',
        'incident_report',
        reportId,
        { format },
      );
      return {
        fileName,
        contentType: format === 'csv' ? 'text/csv; charset=utf-8' : 'application/pdf',
        body,
      };
    });
  }

  // ------------------------------------------------------------------ SLA

  private async ensurePolicies(tx: DatabaseTransaction, organizationId: string) {
    for (const priority of Object.values(IncidentPriority)) {
      const fallback = DEFAULT_SLA_POLICIES[priority];
      await tx.incidentSlaPolicy.upsert({
        where: {
          organizationId_priority: { organizationId, priority },
        },
        update: {},
        create: {
          organizationId,
          priority,
          ackMinutes: fallback.ackMinutes,
          resolveMinutes: fallback.resolveMinutes,
        },
      });
    }
  }

  /**
   * Evaluates SLA clocks for active incidents in one organization. Called by
   * the scheduler so approaching and breach notifications fire even when
   * nobody is viewing the incident. The sweep is idempotent: notification
   * dedupe keys and persisted breach timestamps prevent duplicates.
   */
  async sweepSla(organizationId: string): Promise<{ approaching: number; breached: number }> {
    return this.database.withOrganization(organizationId, null, async (tx) => {
      const policyMap = await this.policies(tx, organizationId);
      const incidents = await tx.incident.findMany({
        where: { organizationId, status: { in: [...ACTIVE_STATUSES] } },
      });
      const access = { organizationId } as OrganizationAccess;
      const now = new Date();
      const recipients = await this.responderRecipients(tx, access);
      let approaching = 0;
      let breached = 0;

      for (const incident of incidents) {
        const policy = policyMap.get(incident.priority);
        if (!policy?.enabled) continue;
        const sla = computeSla(incident, policy, now);
        const data: Prisma.IncidentUpdateInput = {};

        if (
          !incident.acknowledgedAt &&
          sla.acknowledgementRemainingMs !== null &&
          sla.acknowledgementRemainingMs > 0 &&
          sla.acknowledgementRemainingMs <=
            Math.max(5 * 60_000, policy.ackMinutes * 60_000 * 0.2)
        ) {
          const result = await this.dispatch(
            tx,
            access,
            incident,
            `${INCIDENT_CHANNEL_EVENTS.breached}:ack:approaching`,
            `Acknowledgement SLA approaching for ${incident.incidentNumber}`,
            `${incident.title}\nDue in ${Math.ceil(sla.acknowledgementRemainingMs / 60_000)} minute(s)`,
            recipients,
            { dueAt: sla.acknowledgementDueAt },
            'sla:approaching:ack',
          );
          if (result.created) approaching += 1;
        }

        if (
          sla.resolutionRemainingMs !== null &&
          sla.resolutionRemainingMs > 0 &&
          sla.resolutionRemainingMs <=
            Math.max(30 * 60_000, policy.resolveMinutes * 60_000 * 0.1)
        ) {
          const result = await this.dispatch(
            tx,
            access,
            incident,
            `${INCIDENT_CHANNEL_EVENTS.breached}:resolve:approaching`,
            `Resolution SLA approaching for ${incident.incidentNumber}`,
            `${incident.title}\nDue in ${Math.ceil(sla.resolutionRemainingMs / 60_000)} minute(s)`,
            recipients,
            { dueAt: sla.resolutionDueAt },
            'sla:approaching:resolve',
          );
          if (result.created) approaching += 1;
        }

        if (!incident.slaAckBreachedAt && sla.acknowledgementBreached) {
          data.slaAckBreachedAt = now;
          const result = await this.dispatch(
            tx,
            access,
            incident,
            `${INCIDENT_CHANNEL_EVENTS.breached}:ack:due`,
            `SLA acknowledgement breached for ${incident.incidentNumber}`,
            incident.title,
            recipients,
            { dueAt: sla.acknowledgementDueAt },
            'sla:breach:ack',
          );
          if (result.created) breached += 1;
        }

        if (!incident.slaResolveBreachedAt && sla.resolutionBreached) {
          data.slaResolveBreachedAt = now;
          const result = await this.dispatch(
            tx,
            access,
            incident,
            `${INCIDENT_CHANNEL_EVENTS.breached}:resolve:due`,
            `SLA resolution breached for ${incident.incidentNumber}`,
            incident.title,
            recipients,
            { dueAt: sla.resolutionDueAt },
            'sla:breach:resolve',
          );
          if (result.created) breached += 1;
        }

        if (Object.keys(data).length > 0) {
          await tx.incident.update({ where: { id: incident.id }, data });
        }
      }

      return { approaching, breached };
    });
  }

  async getSlaPolicies(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const rows = await tx.incidentSlaPolicy.findMany({
        where: { organizationId: access.organizationId },
      });
      const byPriority = new Map(rows.map((row) => [row.priority, row]));
      return Object.values(IncidentPriority).map((priority) => {
        const row = byPriority.get(priority);
        const fallback = DEFAULT_SLA_POLICIES[priority];
        return (
          row ?? {
            priority,
            ackMinutes: fallback.ackMinutes,
            resolveMinutes: fallback.resolveMinutes,
            enabled: true,
            source: 'DEFAULT',
          }
        );
      });
    });
  }

  async updateSlaPolicies(
    access: OrganizationAccess,
    auth: AuthContext,
    input: SlaPolicyUpdateInput,
  ) {
    this.require(auth, 'incident:sla:configure', access);
    for (const policy of input.policies) {
      if (policy.ackMinutes > policy.resolveMinutes) {
        throw errors.badRequest(
          `Acknowledgement target cannot exceed resolution target for ${policy.priority}`,
        );
      }
    }
    return this.run(access, auth, async (tx) => {
      await this.ensurePolicies(tx, access.organizationId);
      for (const policy of input.policies) {
        await tx.incidentSlaPolicy.update({
          where: {
            organizationId_priority: {
              organizationId: access.organizationId,
              priority: policy.priority,
            },
          },
          data: {
            ackMinutes: policy.ackMinutes,
            resolveMinutes: policy.resolveMinutes,
            enabled: policy.enabled,
          },
        });
      }
      // Active incidents adopt the new targets; resolved history is untouched.
      const active = await tx.incident.findMany({
        where: {
          organizationId: access.organizationId,
          status: { in: [...ACTIVE_STATUSES] },
        },
      });
      for (const incident of active) {
        const policy = input.policies.find((item) => item.priority === incident.priority);
        if (!policy) continue;
        await tx.incident.update({
          where: { id: incident.id },
          data: {
            slaAckDueAt: addMinutes(incident.detectedAt, policy.ackMinutes),
            slaResolveDueAt: new Date(
              addMinutes(incident.detectedAt, policy.resolveMinutes).getTime() +
                incident.slaPausedMs,
            ),
          },
        });
        await appendTimeline(tx, {
          organizationId: access.organizationId,
          incidentId: incident.id,
          type: 'sla_policy_updated',
          message: `SLA targets updated for ${incident.priority}: ${policy.ackMinutes}m acknowledgement / ${policy.resolveMinutes}m resolution`,
          actorId: auth.user.id,
          metadata: {
            ackMinutes: policy.ackMinutes,
            resolveMinutes: policy.resolveMinutes,
          },
        });
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.sla_policies_updated',
        'incident_sla_policy',
        null,
        { policies: input.policies },
      );
      const rows = await tx.incidentSlaPolicy.findMany({
        where: { organizationId: access.organizationId },
      });
      return rows;
    });
  }

  // ------------------------------------------------------------------ teams

  async listTeams(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      return tx.securityTeam.findMany({
        where: { organizationId: access.organizationId },
        orderBy: { name: 'asc' },
        include: { _count: { select: { incidents: true } } },
      });
    });
  }

  async createTeam(access: OrganizationAccess, auth: AuthContext, input: CreateTeamInput) {
    this.require(auth, 'incident:team:manage', access);
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.securityTeam.findFirst({
        where: { organizationId: access.organizationId, name: input.name },
        select: { id: true },
      });
      if (duplicate) throw errors.conflict('A team with this name already exists');
      const team = await tx.securityTeam.create({
        data: {
          organizationId: access.organizationId,
          name: input.name,
          description: input.description,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.team_created',
        'security_team',
        team.id,
        { name: team.name },
      );
      return team;
    });
  }

  async updateTeam(
    access: OrganizationAccess,
    auth: AuthContext,
    teamId: string,
    input: UpdateTeamInput,
  ) {
    this.require(auth, 'incident:team:manage', access);
    assertValidId(teamId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.securityTeam.findFirst({
        where: { id: teamId, organizationId: access.organizationId },
      });
      present(existing, 'Security team not found');
      if (input.name && input.name !== existing.name) {
        const duplicate = await tx.securityTeam.findFirst({
          where: { organizationId: access.organizationId, name: input.name },
          select: { id: true },
        });
        if (duplicate) throw errors.conflict('A team with this name already exists');
      }
      const team = await tx.securityTeam.update({
        where: { id: teamId },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.description === undefined ? {} : { description: input.description }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.team_updated',
        'security_team',
        teamId,
        { fields: Object.keys(input) },
      );
      return team;
    });
  }

  async deleteTeam(access: OrganizationAccess, auth: AuthContext, teamId: string) {
    this.require(auth, 'incident:team:manage', access);
    assertValidId(teamId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.securityTeam.findFirst({
        where: { id: teamId, organizationId: access.organizationId },
      });
      present(existing, 'Security team not found');
      const active = await tx.incident.count({
        where: {
          organizationId: access.organizationId,
          teamId,
          status: { in: [...ACTIVE_STATUSES] },
        },
      });
      if (active > 0) {
        throw errors.conflict(
          `Team has ${active} active incident(s); reassign them before deleting the team`,
        );
      }
      await tx.securityTeam.delete({ where: { id: teamId } });
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.team_deleted',
        'security_team',
        teamId,
        { name: existing.name },
      );
      return { deleted: true };
    });
  }

  // -------------------------------------------------------------- relations

  async relate(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: RelateIncidentInput,
  ) {
    assertValidId(id);
    assertValidId(input.relatedIncidentId);
    if (id === input.relatedIncidentId) {
      throw errors.badRequest('An incident cannot be related to itself');
    }
    if (input.relationType === IncidentRelationType.MERGE) {
      this.require(auth, 'incident:merge', access);
      // Merging closes the source incident, so it must not be a way to bypass
      // the dedicated incident:close permission.
      this.require(auth, 'incident:close', access);
    }
    return this.run(access, auth, async (tx) => {
      const source = await this.loadIncident(tx, access, id);
      const target = await tx.incident.findFirst({
        where: { id: input.relatedIncidentId, organizationId: access.organizationId },
      });
      present(target, 'Related incident not found');

      if (input.relationType === IncidentRelationType.MERGE) {
        if (source.mergedIntoId) {
          throw errors.conflict('This incident is already merged into another incident');
        }
        if (target.mergedIntoId) {
          throw errors.conflict('The target incident is itself merged into another incident');
        }
        if (target.status === IncidentStatus.CLOSED || target.status === IncidentStatus.FALSE_POSITIVE) {
          throw errors.conflict('Cannot merge into a closed or false-positive incident');
        }
        if (source.status === IncidentStatus.CLOSED) {
          throw errors.conflict('Closed incidents cannot be merged; reopen the incident first');
        }
      } else {
        const existingLink = await tx.incidentRelation.findFirst({
          where: {
            organizationId: access.organizationId,
            relationType: IncidentRelationType.LINK,
            OR: [
              { incidentId: id, relatedIncidentId: target.id },
              { incidentId: target.id, relatedIncidentId: id },
            ],
          },
          select: { id: true },
        });
        if (existingLink) {
          throw errors.conflict('These incidents are already linked');
        }
      }
      await tx.incidentRelation.create({
        data: {
          organizationId: access.organizationId,
          incidentId: id,
          relatedIncidentId: input.relatedIncidentId,
          relationType: input.relationType,
          reason: input.reason,
          createdById: auth.user.id,
        },
      });
      if (input.relationType === IncidentRelationType.LINK) {
        await tx.incidentRelation.create({
          data: {
            organizationId: access.organizationId,
            incidentId: input.relatedIncidentId,
            relatedIncidentId: id,
            relationType: IncidentRelationType.LINK,
            reason: input.reason,
            createdById: auth.user.id,
          },
        });
        await this.appendEvent(
          tx,
          access,
          auth,
          id,
          'incident_linked',
          `Linked to ${target.incidentNumber}${input.reason ? `: ${input.reason}` : ''}`,
          { relatedIncidentId: target.id, relationType: input.relationType },
        );
        await appendTimeline(tx, {
          organizationId: access.organizationId,
          incidentId: target.id,
          type: 'incident_linked',
          message: `Linked to ${source.incidentNumber}${input.reason ? `: ${input.reason}` : ''}`,
          actorId: auth.user.id,
          metadata: { relatedIncidentId: source.id, relationType: input.relationType },
        });
      } else {
        await tx.incident.update({
          where: { id },
          data: {
            mergedIntoId: target.id,
            status: IncidentStatus.CLOSED,
            closedAt: source.closedAt ?? new Date(),
            updatedById: auth.user.id,
          },
        });
        await this.statusHistory(
          tx,
          access,
          auth,
          id,
          source.status,
          IncidentStatus.CLOSED,
          `Merged into ${target.incidentNumber}: ${input.reason}`,
        );
        await this.appendEvent(
          tx,
          access,
          auth,
          id,
          'incident_merged',
          `Merged into ${target.incidentNumber}${input.reason ? `: ${input.reason}` : ''}`,
          { mergedIntoId: target.id, reason: input.reason },
        );
        await appendTimeline(tx, {
          organizationId: access.organizationId,
          incidentId: target.id,
          type: 'incident_merge_received',
          message: `${source.incidentNumber} merged into this incident${input.reason ? `: ${input.reason}` : ''}`,
          actorId: auth.user.id,
          metadata: { mergedIncidentId: source.id },
        });
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        input.relationType === IncidentRelationType.MERGE
          ? 'incident.merged'
          : 'incident.linked',
        'security_incident',
        id,
        { relatedIncidentId: target.id, reason: input.reason },
      );
      return tx.incidentRelation.findMany({
        where: { organizationId: access.organizationId, incidentId: id },
        include: {
          related: {
            select: { id: true, incidentNumber: true, title: true, status: true },
          },
        },
      });
    });
  }

  async unlink(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    relationId: string,
  ) {
    assertValidId(id);
    assertValidId(relationId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const relation = await tx.incidentRelation.findFirst({
        where: { id: relationId, incidentId: id, organizationId: access.organizationId },
      });
      const found = presentValue(relation, 'Relation not found');
      if (found.relationType === IncidentRelationType.MERGE) {
        throw errors.badRequest('Merged incidents cannot be unlinked; reopen the incident instead');
      }
      await tx.incidentRelation.delete({ where: { id: relationId } });
      await tx.incidentRelation.deleteMany({
        where: {
          organizationId: access.organizationId,
          incidentId: found.relatedIncidentId,
          relatedIncidentId: id,
          relationType: IncidentRelationType.LINK,
        },
      });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'incident_unlinked',
        `Removed link to incident ${found.relatedIncidentId}`,
        { relationId, relatedIncidentId: found.relatedIncidentId },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.unlinked',
        'security_incident',
        id,
        { relationId },
      );
      return { deleted: true };
    });
  }

  private async linkEventsInternal(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
    securityEventIds: string[],
  ) {
    const events = await tx.securityEvent.findMany({
      where: {
        organizationId: access.organizationId,
        id: { in: securityEventIds },
      },
      select: { id: true },
    });
    if (events.length !== new Set(securityEventIds).size) {
      throw errors.badRequest('One or more security events were not found in this organization');
    }
    let linked = 0;
    for (const event of events) {
      try {
        await tx.incidentEventLink.create({
          data: {
            organizationId: access.organizationId,
            incidentId,
            securityEventId: event.id,
            createdById: auth.user.id,
          },
        });
        linked += 1;
      } catch (error) {
        if (
          !(error instanceof Prisma.PrismaClientKnownRequestError) ||
          error.code !== 'P2002'
        ) {
          throw error;
        }
      }
    }
    if (linked > 0) {
      await this.appendEvent(
        tx,
        access,
        auth,
        incidentId,
        'events_linked',
        `${linked} security event(s) linked to this incident`,
        { linked },
      );
    }
    return linked;
  }

  async linkEvents(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: LinkEventsInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const linked = await this.linkEventsInternal(
        tx,
        access,
        auth,
        id,
        input.securityEventIds,
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.events_linked',
        'security_incident',
        id,
        { linked },
      );
      return { linked };
    });
  }

  async unlinkEvent(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    linkId: string,
  ) {
    assertValidId(id);
    assertValidId(linkId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, id);
      const link = await tx.incidentEventLink.findFirst({
        where: { id: linkId, incidentId: id, organizationId: access.organizationId },
      });
      const found = presentValue(link, 'Linked event not found');
      await tx.incidentEventLink.delete({ where: { id: linkId } });
      await this.appendEvent(
        tx,
        access,
        auth,
        id,
        'event_unlinked',
        `Security event ${found.securityEventId} unlinked`,
        { securityEventId: found.securityEventId },
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.event_unlinked',
        'security_incident',
        id,
        { linkId },
      );
      return { deleted: true };
    });
  }

  // ------------------------------------------------------------ notifications

  async listNotifications(
    access: OrganizationAccess,
    auth: AuthContext,
    query: NotificationQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.IncidentNotificationWhereInput = {
        organizationId: access.organizationId,
        ...(query.channel ? { channel: query.channel } : {}),
        ...(query.search
          ? {
              OR: [
                { event: { contains: query.search, mode: 'insensitive' } },
                { recipient: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [rows, total] = await Promise.all([
        tx.incidentNotification.findMany({
          where,
          orderBy: { createdAt: 'desc' },
          take: query.limit,
          skip: query.offset,
        }),
        tx.incidentNotification.count({ where }),
      ]);
      // Delivery targets can contain integration webhook URLs/credentials.
      // Only notification managers may see them.
      const canManage = hasPermission(access.role, 'incident:notification:manage');
      const items = canManage
        ? rows
        : rows.map(({ recipient: _recipient, payload: _payload, ...rest }) => ({
            ...rest,
            recipient: 'redacted',
            payload: null,
          }));
      return page(items, total, query);
    });
  }

  async retryNotifications(
    access: OrganizationAccess,
    auth: AuthContext,
    ids: string[],
  ) {
    this.require(auth, 'incident:notification:manage', access);
    return this.run(access, auth, async (tx) => {
      const result = await retryIncidentNotifications(tx, access.organizationId, ids);
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.notifications_retried',
        'incident_notification',
        null,
        result,
      );
      return result;
    });
  }

  // --------------------------------------------------------------- analytics

  async analytics(access: OrganizationAccess, auth: AuthContext, query: AnalyticsQuery) {
    return this.run(access, auth, async (tx) => {
      const policyMap = await this.policies(tx, access.organizationId);
      const where: Prisma.IncidentWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.from || query.to
          ? {
              detectedAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
      };
      const incidents = await tx.incident.findMany({
        where,
        include: { assignedTo: { select: USER_SELECT }, team: { select: { name: true } } },
      });
      const now = new Date();
      const enriched = incidents.map((incident) => ({
        incident,
        sla: this.slaView(incident, policyMap.get(incident.priority), now),
      }));

      const byStatus: Record<string, number> = {};
      const bySeverity: Record<string, number> = {};
      const byPriority: Record<string, number> = {};
      const byDetectionSource: Record<string, number> = {};
      const byAssignee: Record<string, number> = {};
      for (const incident of incidents) {
        byStatus[incident.status] = (byStatus[incident.status] ?? 0) + 1;
        bySeverity[incident.severity] = (bySeverity[incident.severity] ?? 0) + 1;
        byPriority[incident.priority] = (byPriority[incident.priority] ?? 0) + 1;
        byDetectionSource[incident.detectionSource] =
          (byDetectionSource[incident.detectionSource] ?? 0) + 1;
        if (incident.assignedTo) {
          byAssignee[incident.assignedTo.displayName] =
            (byAssignee[incident.assignedTo.displayName] ?? 0) + 1;
        }
      }
      const acknowledged = incidents.filter((incident) => incident.acknowledgedAt);
      const resolved = incidents.filter((incident) => incident.resolvedAt);
      const mttaMs =
        acknowledged.length > 0
          ? Math.round(
              acknowledged.reduce(
                (sum, incident) =>
                  sum +
                  Math.max(
                    0,
                    (incident.acknowledgedAt as Date).getTime() -
                      incident.detectedAt.getTime(),
                  ),
                0,
              ) / acknowledged.length,
            )
          : null;
      const mttrMs =
        resolved.length > 0
          ? Math.round(
              resolved.reduce(
                (sum, incident) =>
                  sum +
                  Math.max(
                    0,
                    (incident.resolvedAt as Date).getTime() -
                      incident.detectedAt.getTime() -
                      incident.slaPausedMs,
                  ),
                0,
              ) / resolved.length,
            )
          : null;
      const ackEvaluated = enriched.filter(
        ({ incident }) => incident.acknowledgedAt || incident.status !== IncidentStatus.CLOSED,
      );
      const ackBreached = enriched.filter(
        ({ sla }) => sla.acknowledgementBreached,
      ).length;
      const resolutionBreached = enriched.filter(
        ({ sla }) => sla.resolutionBreached,
      ).length;

      const trendDays = 14;
      const trend = Array.from({ length: trendDays }, (_, index) => {
        const day = new Date(now);
        day.setUTCHours(0, 0, 0, 0);
        day.setUTCDate(day.getUTCDate() - (trendDays - 1 - index));
        const next = new Date(day.getTime() + 24 * 60 * 60 * 1000);
        return {
          date: day.toISOString().slice(0, 10),
          detected: incidents.filter(
            (incident) =>
              incident.detectedAt >= day && incident.detectedAt < next,
          ).length,
          resolved: incidents.filter(
            (incident) =>
              incident.resolvedAt && incident.resolvedAt >= day && incident.resolvedAt < next,
          ).length,
        };
      });

      return {
        generatedAt: now.toISOString(),
        totals: {
          all: incidents.length,
          active: incidents.filter((incident) =>
            ACTIVE_STATUSES.includes(incident.status),
          ).length,
          unassigned: incidents.filter(
            (incident) =>
              ACTIVE_STATUSES.includes(incident.status) && !incident.assignedToId,
          ).length,
          reopened: incidents.filter((incident) => incident.reopenCount > 0).length,
          falsePositive: incidents.filter(
            (incident) => incident.status === IncidentStatus.FALSE_POSITIVE,
          ).length,
        },
        byStatus,
        bySeverity,
        byPriority,
        byDetectionSource,
        byAssignee,
        sla: {
          acknowledgementBreached: ackBreached,
          resolutionBreached,
          acknowledgementCompliancePercent:
            ackEvaluated.length > 0
              ? Math.round(((ackEvaluated.length - ackBreached) / ackEvaluated.length) * 100)
              : null,
          resolutionCompliancePercent:
            enriched.length > 0
              ? Math.round(((enriched.length - resolutionBreached) / enriched.length) * 100)
              : null,
        },
        mttaMs,
        mttrMs,
        trend,
      };
    });
  }

  // -------------------------------------------------------------- removal

  async remove(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.incident.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, incidentNumber: true, title: true },
      });
      present(existing, 'Incident not found');
      const timelineEntries = await tx.incidentTimelineEntry.count({ where: { incidentId: id } });
      if (timelineEntries > 0) {
        throw errors.conflict(
          'Incidents with investigation history cannot be deleted; close or merge the incident instead',
        );
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.deleted',
        'security_incident',
        id,
        { incidentNumber: existing.incidentNumber, title: existing.title },
      );
      await tx.incident.delete({ where: { id } });
      return { deleted: true };
    });
  }

  // ---------------------------------------------------------- legacy events

  async listEvents(
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
    query: IncidentEventQuery,
  ) {
    assertValidId(incidentId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, incidentId);
      const where: Prisma.IncidentEventWhereInput = {
        organizationId: access.organizationId,
        incidentId,
      };
      const [items, total] = await Promise.all([
        tx.incidentEvent.findMany({
          where,
          orderBy: { createdAt: 'asc' },
          take: query.limit,
          skip: query.offset,
          include: { actor: { select: USER_SELECT } },
        }),
        tx.incidentEvent.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async addEvent(
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
    input: CreateIncidentEventInput,
  ) {
    assertValidId(incidentId);
    return this.run(access, auth, async (tx) => {
      await this.loadIncident(tx, access, incidentId);
      const event = await tx.incidentEvent.create({
        data: {
          organizationId: access.organizationId,
          incidentId,
          type: input.type,
          message: input.message,
          actorId: auth.user.id,
        },
      });
      await this.recordTimeline(
        tx,
        access,
        auth,
        incidentId,
        input.type,
        input.message,
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'incident.event_added',
        'incident_event',
        event.id,
        { incidentId, type: event.type },
      );
      return event;
    });
  }
}

// ------------------------------------------------------------------ helpers

const SEVERITY_RANK: Record<string, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function severityRank(severity: string): number {
  return SEVERITY_RANK[severity] ?? 0;
}

function statusRank(status: IncidentStatus): number {
  return [
    IncidentStatus.OPEN,
    IncidentStatus.ACKNOWLEDGED,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
    IncidentStatus.REOPENED,
    IncidentStatus.RESOLVED,
    IncidentStatus.FALSE_POSITIVE,
    IncidentStatus.CLOSED,
  ].indexOf(status);
}

function managementUpdate(
  input: AssignIncidentInput,
  changesPrimary: boolean,
): Prisma.IncidentUncheckedUpdateInput {
  if (!changesPrimary) {
    return {};
  }
  return {
    ...(input.teamId !== undefined
      ? { teamId: input.teamId }
      : input.assigneeId !== undefined
        ? { teamId: null }
        : {}),
    ...(input.assigneeId !== undefined
      ? { assignedToId: input.assigneeId }
      : input.teamId !== undefined
        ? { assignedToId: null }
        : {}),
  };
}

function buildExecutiveSummary(incident: Incident): string {
  return [
    `${incident.incidentNumber} (${incident.severity}/${incident.priority}) — ${incident.title}.`,
    incident.resolutionSummary || 'Resolution summary not recorded.',
    incident.rootCause ? `Root cause: ${incident.rootCause}` : 'Root cause: not yet established.',
  ].join(' ');
}

export function verifyTimeline(
  entries: Array<{
    id: string;
    organizationId: string;
    incidentId: string;
    type: string;
    message: string;
    actorId: string | null;
    metadata: Prisma.JsonValue;
    previousHash: string;
    hash: string;
    occurredAt: Date;
  }>,
  previousHashSeed = '',
): { verified: boolean; checked: number; brokenAtId: string | null } {
  let previousHash = previousHashSeed;
  for (const entry of entries) {
    const expected = createHash('sha256')
      .update(
        stableStringify({
          previousHash,
          organizationId: entry.organizationId,
          incidentId: entry.incidentId,
          type: entry.type,
          message: entry.message,
          actorId: entry.actorId,
          metadata: entry.metadata,
          occurredAt: entry.occurredAt.toISOString(),
        }),
      )
      .digest('hex');
    if (entry.previousHash !== previousHash || entry.hash !== expected) {
      return { verified: false, checked: entries.indexOf(entry), brokenAtId: entry.id };
    }
    previousHash = entry.hash;
  }
  return { verified: true, checked: entries.length, brokenAtId: null };
}
