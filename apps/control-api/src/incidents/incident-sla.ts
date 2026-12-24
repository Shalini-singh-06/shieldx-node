import {
  IncidentPriority,
  IncidentStatus,
  type Incident,
  type IncidentSlaPolicy,
} from '@shieldx/database';

export interface SlaTarget {
  ackMinutes: number;
  resolveMinutes: number;
}

/**
 * Default targets. Organizations may override these in
 * `incident_sla_policies`; these are fallbacks only, never hard requirements.
 */
export const DEFAULT_SLA_POLICIES: Record<IncidentPriority, SlaTarget> = {
  [IncidentPriority.P1]: { ackMinutes: 15, resolveMinutes: 240 },
  [IncidentPriority.P2]: { ackMinutes: 30, resolveMinutes: 480 },
  [IncidentPriority.P3]: { ackMinutes: 240, resolveMinutes: 1440 },
  [IncidentPriority.P4]: { ackMinutes: 1440, resolveMinutes: 4320 },
};

export const PRIORITY_RANK: Record<IncidentPriority, number> = {
  [IncidentPriority.P1]: 1,
  [IncidentPriority.P2]: 2,
  [IncidentPriority.P3]: 3,
  [IncidentPriority.P4]: 4,
};

/**
 * Backend-enforced lifecycle. `OPEN` is rendered as "New" in the UI so the
 * existing enum value keeps working while the richer states are additive.
 */
export const ALLOWED_TRANSITIONS: Record<IncidentStatus, readonly IncidentStatus[]> = {
  [IncidentStatus.OPEN]: [
    IncidentStatus.ACKNOWLEDGED,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
    IncidentStatus.RESOLVED,
    IncidentStatus.FALSE_POSITIVE,
  ],
  [IncidentStatus.ACKNOWLEDGED]: [
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
    IncidentStatus.RESOLVED,
    IncidentStatus.FALSE_POSITIVE,
  ],
  [IncidentStatus.INVESTIGATING]: [
    IncidentStatus.CONTAINED,
    IncidentStatus.RESOLVED,
    IncidentStatus.FALSE_POSITIVE,
  ],
  [IncidentStatus.CONTAINED]: [
    IncidentStatus.INVESTIGATING,
    IncidentStatus.RESOLVED,
    IncidentStatus.FALSE_POSITIVE,
  ],
  [IncidentStatus.RESOLVED]: [IncidentStatus.CLOSED, IncidentStatus.REOPENED],
  [IncidentStatus.CLOSED]: [IncidentStatus.REOPENED],
  [IncidentStatus.REOPENED]: [
    IncidentStatus.ACKNOWLEDGED,
    IncidentStatus.INVESTIGATING,
    IncidentStatus.CONTAINED,
    IncidentStatus.RESOLVED,
  ],
  [IncidentStatus.FALSE_POSITIVE]: [IncidentStatus.CLOSED, IncidentStatus.REOPENED],
};

export const ACTIVE_STATUSES: readonly IncidentStatus[] = [
  IncidentStatus.OPEN,
  IncidentStatus.ACKNOWLEDGED,
  IncidentStatus.INVESTIGATING,
  IncidentStatus.CONTAINED,
  IncidentStatus.REOPENED,
];

export function isActiveStatus(status: IncidentStatus): boolean {
  return ACTIVE_STATUSES.includes(status);
}

export function canTransition(from: IncidentStatus, to: IncidentStatus): boolean {
  if (from === to) return false;
  return ALLOWED_TRANSITIONS[from].includes(to);
}

export function targetFor(
  policy: Pick<IncidentSlaPolicy, 'ackMinutes' | 'resolveMinutes'> | undefined,
  priority: IncidentPriority,
): SlaTarget {
  return policy ?? DEFAULT_SLA_POLICIES[priority];
}

export function addMinutes(date: Date, minutes: number): Date {
  return new Date(date.getTime() + minutes * 60_000);
}

export interface SlaView {
  policy: SlaTarget & { enabled: boolean; source: 'CONFIGURED' | 'DEFAULT' };
  detectedAt: string;
  acknowledgementDueAt: string | null;
  resolutionDueAt: string | null;
  acknowledgedAt: string | null;
  resolvedAt: string | null;
  timeToAcknowledgeMs: number | null;
  timeToResolveMs: number | null;
  elapsedMs: number;
  acknowledgementRemainingMs: number | null;
  resolutionRemainingMs: number | null;
  acknowledgementBreached: boolean;
  resolutionBreached: boolean;
  pausedMs: number;
  state: 'ON_TRACK' | 'AT_RISK' | 'BREACHED' | 'MET' | 'CLOSED';
}

/**
 * SLA accounting rules (documented in docs/security/phase16-incident-management.md):
 * - Achievement is measured from `detectedAt`, not from assignment.
 * - Reassignment never resets or pauses the clock.
 * - Time spent resolved/closed before a reopening is added to `slaPausedMs`
 *   and the resolution target is extended by the same amount, so an incident
 *   cannot "earn" extra time by being closed prematurely.
 * - Acknowledgement is recorded once and is not reset by reopening.
 */
export function computeSla(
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
  policy: Pick<IncidentSlaPolicy, 'ackMinutes' | 'resolveMinutes' | 'enabled'> | undefined,
  now: Date = new Date(),
): SlaView {
  const target = policy
    ? { ackMinutes: policy.ackMinutes, resolveMinutes: policy.resolveMinutes }
    : DEFAULT_SLA_POLICIES[incident.priority];
  const enabled = policy?.enabled ?? true;
  const pausedMs = incident.slaPausedMs;
  const ackDue = addMinutes(incident.detectedAt, target.ackMinutes);
  const resolveDue = new Date(
    addMinutes(incident.detectedAt, target.resolveMinutes).getTime() + pausedMs,
  );
  const elapsedEnd =
    incident.resolvedAt ?? incident.closedAt ?? now;
  const elapsedMs = Math.max(0, elapsedEnd.getTime() - incident.detectedAt.getTime() - 0);
  const timeToAcknowledgeMs = incident.acknowledgedAt
    ? Math.max(0, incident.acknowledgedAt.getTime() - incident.detectedAt.getTime())
    : null;
  const timeToResolveMs = incident.resolvedAt
    ? Math.max(0, incident.resolvedAt.getTime() - incident.detectedAt.getTime() - pausedMs)
    : null;

  const ackBreached =
    enabled &&
    (incident.acknowledgedAt ? incident.acknowledgedAt.getTime() > ackDue.getTime() : now.getTime() > ackDue.getTime());
  const resolvedStatuses: IncidentStatus[] = [
    IncidentStatus.RESOLVED,
    IncidentStatus.CLOSED,
  ];
  const resolveBreached =
    enabled &&
    (incident.resolvedAt
      ? incident.resolvedAt.getTime() > resolveDue.getTime()
      : !resolvedStatuses.includes(incident.status) && now.getTime() > resolveDue.getTime());

  const acknowledgementRemainingMs = incident.acknowledgedAt
    ? null
    : Math.max(0, ackDue.getTime() - now.getTime());
  const resolutionRemainingMs = incident.resolvedAt
    ? null
    : Math.max(0, resolveDue.getTime() - now.getTime());

  let state: SlaView['state'];
  if (incident.status === IncidentStatus.CLOSED) {
    state = ackBreached || resolveBreached ? 'BREACHED' : 'MET';
  } else if (incident.status === IncidentStatus.RESOLVED) {
    state = ackBreached || resolveBreached ? 'BREACHED' : 'MET';
  } else if (ackBreached || resolveBreached) {
    state = 'BREACHED';
  } else if (
    (acknowledgementRemainingMs !== null && acknowledgementRemainingMs <= 15 * 60_000) ||
    (resolutionRemainingMs !== null && resolutionRemainingMs <= 60 * 60_000)
  ) {
    state = 'AT_RISK';
  } else {
    state = 'ON_TRACK';
  }

  return {
    policy: { ...target, enabled, source: policy ? 'CONFIGURED' : 'DEFAULT' },
    detectedAt: incident.detectedAt.toISOString(),
    acknowledgementDueAt: enabled ? ackDue.toISOString() : null,
    resolutionDueAt: enabled ? resolveDue.toISOString() : null,
    acknowledgedAt: incident.acknowledgedAt?.toISOString() ?? null,
    resolvedAt: incident.resolvedAt?.toISOString() ?? null,
    timeToAcknowledgeMs,
    timeToResolveMs,
    elapsedMs,
    acknowledgementRemainingMs,
    resolutionRemainingMs,
    acknowledgementBreached: ackBreached,
    resolutionBreached: resolveBreached,
    pausedMs,
    state,
  };
}

export function formatIncidentNumber(value: number): string {
  return `INC-${String(value).padStart(6, '0')}`;
}
