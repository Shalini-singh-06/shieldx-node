import {
  ActivityAction,
  withOrganizationContext,
  type DatabaseTransaction,
  type EventAction,
  type EventSeverity,
  type IncidentStatus,
  type Prisma,
  type PrismaClient,
} from '@shieldx/database';
import {
  correlateIncidents,
  type ClickHouseEventStore,
  type CorrelationOptions,
  type Deduplicator,
  type EventBus,
  type IncidentCandidate,
} from '@shieldx/event-pipeline';
import {
  sanitizeEventMetadata,
  securityEventV2Schema,
  type SecurityEventV2,
} from '@shieldx/security-contracts';
import type { Logger } from 'pino';

export interface EventProcessorOptions {
  prisma: PrismaClient;
  bus: EventBus;
  deduplicator: Deduplicator;
  logger: Logger;
  storeMode: 'clickhouse+postgres' | 'postgres';
  clickhouse?: ClickHouseEventStore;
  clickhouseRequired: boolean;
  correlation: CorrelationOptions;
  notificationsEnabled: boolean;
  /** Delay between consumer-startup retries while the bus is unavailable. */
  restartDelayMs?: number;
}

const OPEN_INCIDENT_STATUSES: IncidentStatus[] = [
  'OPEN',
  'ACKNOWLEDGED',
  'INVESTIGATING',
  'CONTAINED',
  'REOPENED',
];

/** Mirrors the control API's `INC-000124` format for correlated detections. */
function formatIncidentNumber(value: number): string {
  return `INC-${String(value).padStart(6, '0')}`;
}

const severityRank: Record<EventSeverity, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function toDbAction(action: SecurityEventV2['action']): EventAction {
  return action.toUpperCase() as EventAction;
}

function toDbSeverity(severity: SecurityEventV2['severity']): EventSeverity {
  return severity.toUpperCase() as EventSeverity;
}

function toContractSeverity(severity: EventSeverity): SecurityEventV2['severity'] {
  return severity.toLowerCase() as SecurityEventV2['severity'];
}

function toContractAction(action: EventAction): SecurityEventV2['action'] {
  return action.toLowerCase() as SecurityEventV2['action'];
}

export function toSecurityEventCreateInput(
  event: SecurityEventV2,
  websiteId: string | null,
): Prisma.SecurityEventUncheckedCreateInput {
  const occurredAt = new Date(event.occurredAt);
  return {
    eventId: event.eventId,
    organizationId: event.organizationId,
    websiteId,
    occurredAt,
    requestId: event.requestId,
    gatewayId: event.gatewayId,
    schemaVersion: event.schemaVersion,
    sourceIp: event.sourceIp,
    method: event.method ?? 'GET',
    path: event.path ?? '/',
    statusCode: event.statusCode ?? 0,
    ruleId: event.ruleId,
    category: event.category,
    action: toDbAction(event.action),
    severity: toDbSeverity(event.severity),
    metadata: sanitizeEventMetadata(event.metadata) as Prisma.InputJsonValue,
  };
}

/**
 * Maps the source-reported event action onto the activity action shown on the
 * Activity Logs screen. This is a translation of the producer's own decision,
 * never a guess from the HTTP status code: a 403 stays REPORTED unless the
 * source said "block".
 */
export function toActivityAction(action: SecurityEventV2['action']): ActivityAction {
  switch (action) {
    case 'allow':
      return ActivityAction.ALLOWED;
    case 'block':
      return ActivityAction.BLOCKED;
    case 'challenge':
      return ActivityAction.CHALLENGED;
    case 'log':
      return ActivityAction.LOGGED;
    default:
      return ActivityAction.UNKNOWN;
  }
}

/**
 * Returns the reason the producer reported, if any. Falls back to the
 * source-supplied `reason`/`rule_name` metadata used by the gateway; it never
 * synthesizes a reason from the status code or the action.
 */
export function sourceReportedReason(event: SecurityEventV2): string | null {
  const candidates: unknown[] = [
    event.actionReason,
    event.metadata?.reason,
    event.metadata?.rule_name,
  ];
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') {
      continue;
    }
    const reason = candidate.trim();
    if (reason.length > 0) {
      return reason.slice(0, 500);
    }
  }
  return null;
}

/**
 * Phase 17: builds the Activity Logs row for a canonical gateway event. Fields
 * the producer did not report stay null/empty so the UI can render
 * "Not available" instead of inventing request details.
 */
export function toActivityLogCreateInput(
  event: SecurityEventV2,
  websiteId: string | null,
): Prisma.ActivityLogUncheckedCreateInput {
  const occurredAt = new Date(event.occurredAt);
  const responseAt = event.responseAt ? new Date(event.responseAt) : null;
  const durationMs = event.durationMs ?? null;
  const responseOrRecordedAt = responseAt ?? occurredAt;
  const requestAt =
    durationMs === null
      ? occurredAt
      : new Date(responseOrRecordedAt.getTime() - durationMs);

  return {
    organizationId: event.organizationId,
    websiteId,
    eventId: event.eventId,
    requestId: event.requestId,
    method: event.method ?? '',
    path: event.path ?? '',
    requestAt,
    occurredAt,
    responseAt,
    durationMs,
    statusCode: event.statusCode ?? null,
    sourceIp: event.sourceIp,
    severity: toDbSeverity(event.severity),
    ruleId: event.ruleId,
    action: toActivityAction(event.action),
    actionReason: sourceReportedReason(event),
    respondingService: event.respondingService ?? null,
    dataSource: 'gateway',
    metadata: {
      eventId: event.eventId,
      gatewayId: event.gatewayId,
      ruleId: event.ruleId,
      category: event.category,
    },
  };
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { code?: string }).code === 'P2002'
  );
}

/**
 * Consumes canonical v2 events from the configured bus.
 *
 * Each event is validated again on the consumer side, deduplicated by tenant
 * and event id, written to PostgreSQL (the control-plane read model and local
 * fallback) and optionally appended to ClickHouse. Security-relevant events are
 * then correlated into incidents and, when configured, surfaced as in-app
 * notifications. A failed write releases the dedup claim so the bus retry is not
 * mistaken for a duplicate.
 */
export class EventProcessor {
  private stopping = false;

  constructor(private readonly options: EventProcessorOptions) {}

  async start(): Promise<void> {
    const handler = async (event: SecurityEventV2): Promise<void> => {
      await this.processEvent(event);
    };

    // Phase 15 S-04: a Redis outage at boot must not terminate the process.
    // Keep retrying the consumer handshake with a bounded backoff so the same
    // task recovers as soon as the dependency returns.
    while (!this.stopping) {
      try {
        await this.options.bus.start(handler);
        // stop() may have run while the handshake was in flight; stop the bus
        // again so a shutdown that already completed cannot leave consumers
        // running and keep the process alive.
        if (this.stopping) {
          await this.options.bus.stop();
        }
        return;
      } catch (error) {
        this.options.logger.warn(
          { err: error instanceof Error ? error.message : String(error) },
          'Event bus unavailable; retrying consumer startup',
        );
        await new Promise((resolve) =>
          setTimeout(resolve, this.options.restartDelayMs ?? 2_000),
        );
      }
    }
  }

  async stop(): Promise<void> {
    this.stopping = true;
    await this.options.bus.stop();
  }

  async processEvent(rawEvent: SecurityEventV2): Promise<void> {
    // Producers are validated at the collector, but a bus message is untrusted
    // input: re-validate so a malformed payload can be dead-lettered by the bus
    // instead of reaching storage.
    const event = securityEventV2Schema.parse(rawEvent);
    const claimed = await this.options.deduplicator.claim([event]);
    if (!claimed.has(event.eventId)) {
      this.options.logger.debug(
        { eventId: event.eventId, organizationId: event.organizationId },
        'Duplicate security event ignored',
      );
      return;
    }

    try {
      const inserted = await this.storeInPostgres(event);
      // A duplicate Postgres row means a previous attempt may have failed after
      // insert but before the downstream steps, so correlation must still run.
      // ClickHouse is append-only, so only write it when the row is new.
      if (inserted) {
        await this.storeInClickHouse(event);
      }
      if (event.action !== 'allow') {
        await this.correlateAndNotify(event);
      }
    } catch (error) {
      await this.options.deduplicator.release([event]);
      throw error;
    }
  }

  private async storeInPostgres(event: SecurityEventV2): Promise<boolean> {
    return withOrganizationContext(
      this.options.prisma,
      event.organizationId,
      null,
      async (tx) => {
        const websiteId = await this.resolveWebsite(tx, event);
        try {
          await tx.securityEvent.create({
            data: toSecurityEventCreateInput(event, websiteId),
          });
          // Phase 17: the same event is the source of truth for the website
          // activity log, written in the same transaction as the security event.
          await tx.activityLog.create({
            data: toActivityLogCreateInput(event, websiteId),
          });
          return true;
        } catch (error) {
          if (isUniqueViolation(error)) {
            this.options.logger.debug(
              { eventId: event.eventId },
              'Security event already stored',
            );
            return false;
          }
          throw error;
        }
      },
    );
  }

  private async resolveWebsite(
    tx: DatabaseTransaction,
    event: SecurityEventV2,
  ): Promise<string | null> {
    if (!event.websiteId) {
      return null;
    }
    const website = await tx.website.findFirst({
      where: { id: event.websiteId, organizationId: event.organizationId },
      select: { id: true },
    });
    if (!website) {
      this.options.logger.warn(
        { eventId: event.eventId, websiteId: event.websiteId },
        'Security event references an unknown website; storing without a website',
      );
    }
    return website?.id ?? null;
  }

  private async storeInClickHouse(event: SecurityEventV2): Promise<void> {
    if (this.options.storeMode !== 'clickhouse+postgres' || !this.options.clickhouse) {
      return;
    }
    try {
      await this.options.clickhouse.insert([event]);
    } catch (error) {
      if (this.options.clickhouseRequired) {
        throw error;
      }
      this.options.logger.error(
        { err: error, eventId: event.eventId },
        'ClickHouse insert failed; event remains in PostgreSQL',
      );
    }
  }

  private async correlateAndNotify(event: SecurityEventV2): Promise<void> {
    const options = this.options.correlation;
    const eventTime = new Date(event.occurredAt);
    const windowStart = new Date(eventTime.getTime() - options.windowMs);

    const recent = await withOrganizationContext(
      this.options.prisma,
      event.organizationId,
      null,
      (tx) =>
        tx.securityEvent.findMany({
          where: {
            organizationId: event.organizationId,
            websiteId: event.websiteId ?? null,
            category: event.category,
            ruleId: event.ruleId,
            action: { not: 'ALLOW' },
            occurredAt: { gte: windowStart, lte: eventTime },
          },
          orderBy: { occurredAt: 'asc' },
          take: 1_000,
          select: {
            eventId: true,
            occurredAt: true,
            severity: true,
            action: true,
            category: true,
            ruleId: true,
            websiteId: true,
          },
        }),
    );

    if (recent.length === 0) {
      return;
    }

    const candidates = correlateIncidents(
      recent.map((row) => ({
        schemaVersion: 2 as const,
        eventId: row.eventId,
        organizationId: event.organizationId,
        websiteId: row.websiteId,
        occurredAt: row.occurredAt.toISOString(),
        requestId: '',
        sourceIp: '0.0.0.0',
        category: row.category,
        ruleId: row.ruleId,
        severity: toContractSeverity(row.severity),
        action: toContractAction(row.action),
        gatewayId: '',
        metadata: {},
      })),
      options,
    );

    const key = [
      event.organizationId,
      event.websiteId ?? 'no-website',
      event.category,
      event.ruleId,
    ].join('|');
    const candidate = candidates.find((item) => item.key === key);
    if (!candidate) {
      return;
    }

    const incidentId = await withOrganizationContext(
      this.options.prisma,
      event.organizationId,
      null,
      (tx) => this.upsertIncident(tx, candidate),
    );

    await withOrganizationContext(
      this.options.prisma,
      event.organizationId,
      null,
      (tx) => this.linkActivityLogs(tx, event.organizationId, candidate.eventIds, incidentId),
    );
  }

  /**
   * Phase 17: activity rows already exist for the contributing events, so the
   * related incident is linked by the event id stored in each row's metadata.
   */
  private async linkActivityLogs(
    tx: DatabaseTransaction,
    organizationId: string,
    eventIds: string[],
    incidentId: string,
  ): Promise<void> {
    if (eventIds.length === 0) {
      return;
    }
    await tx.activityLog.updateMany({
      where: {
        organizationId,
        incidentId: null,
        OR: [
          { eventId: { in: eventIds } },
          ...eventIds.map((eventId) => ({
            metadata: { path: ['eventId'], equals: eventId },
          })),
        ],
      },
      data: { incidentId, incidentLinkedAt: new Date() },
    });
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

  private async upsertIncident(
    tx: DatabaseTransaction,
    candidate: IncidentCandidate,
  ): Promise<string> {
    const existing = await tx.incident.findFirst({
      where: {
        organizationId: candidate.organizationId,
        correlationKey: candidate.key,
        status: { in: OPEN_INCIDENT_STATUSES },
      },
      orderBy: { detectedAt: 'desc' },
      select: { id: true, severity: true, description: true },
    });

    const severity = toDbSeverity(candidate.severity);

    if (!existing) {
      const incidentNumber = await this.nextIncidentNumber(tx, candidate.organizationId);
      const incident = await tx.incident.create({
        data: {
          organizationId: candidate.organizationId,
          incidentNumber,
          websiteId: candidate.websiteId,
          title: candidate.title,
          description: candidate.description,
          severity,
          status: 'OPEN',
          correlationKey: candidate.key,
          detectedAt: candidate.lastSeenAt,
        },
      });
      await tx.incidentEvent.create({
        data: {
          organizationId: candidate.organizationId,
          incidentId: incident.id,
          type: 'DETECTED',
          message:
            `Correlated ${candidate.eventCount} event(s) for rule ${candidate.ruleId} ` +
            `within the configured window.`,
        },
      });
      if (this.options.notificationsEnabled) {
        await tx.notification.create({
          data: {
            organizationId: candidate.organizationId,
            type: 'incident',
            title: candidate.title,
            body: candidate.description,
          },
        });
      }
      this.options.logger.info(
        {
          incidentId: incident.id,
          correlationKey: candidate.key,
          severity: candidate.severity,
          eventCount: candidate.eventCount,
        },
        'Incident created from correlated security events',
      );
      return incident.id;
    }

    if (severityRank[severity] > severityRank[existing.severity]) {
      await tx.incident.update({
        where: { id: existing.id },
        data: { severity, description: candidate.description },
      });
    }

    // Link each contributing event once, which keeps redelivery idempotent.
    const message =
      `Event ${candidate.eventIds[0] ?? 'unknown'} matched ${candidate.category} ` +
      `rule ${candidate.ruleId}; burst now at ${candidate.eventCount} event(s).`;
    const linked = await tx.incidentEvent.findFirst({
      where: { incidentId: existing.id, type: 'SECURITY_EVENT', message },
      select: { id: true },
    });
    if (!linked) {
      await tx.incidentEvent.create({
        data: {
          organizationId: candidate.organizationId,
          incidentId: existing.id,
          type: 'SECURITY_EVENT',
          message,
        },
      });
    }
    return existing.id;
  }
}
