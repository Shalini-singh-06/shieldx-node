/**
 * Phase 3 gateway health rules.
 *
 * Health is derived only from a verified signal: a heartbeat the gateway sent,
 * or an ingest batch the collector accepted. Historical security events are
 * never used as a health signal, so a gateway that stopped reporting cannot
 * look healthy because old rows still exist.
 */

export type GatewayHealthStatus = 'HEALTHY' | 'DELAYED' | 'OFFLINE' | 'UNKNOWN';

export type GatewayAlertKind =
  | 'GATEWAY_OFFLINE'
  | 'TELEMETRY_STOPPED'
  | 'INGESTION_FAILURES'
  | 'DELAYED_PROCESSING';

export type GatewayAlertSeverity = 'warning' | 'critical';

export interface GatewayAlert {
  kind: GatewayAlertKind;
  severity: GatewayAlertSeverity;
  title: string;
  message: string;
  since: string | null;
}

export interface GatewayThresholds {
  healthyWithinSeconds: number;
  delayedWithinSeconds: number;
  telemetryStopWithinSeconds: number;
  failureWindowSeconds: number;
}

export interface GatewaySignalFacts {
  gatewayId: string;
  firstSeenAt: Date;
  lastHeartbeatAt: Date | null;
  lastIngestAt: Date | null;
  lastEventAt: Date | null;
  lastEventOccurredAt: Date | null;
  totalEventsReceived: number;
  lastBatchId: string | null;
  lastBatchAccepted: number;
  failedIngestAttempts: number;
  lastFailureAt: Date | null;
  lastFailureReason: string | null;
}

export interface GatewayHealth {
  status: GatewayHealthStatus;
  statusReason: string;
  lastSignalAt: Date | null;
  lastSignalAgeSeconds: number | null;
  heartbeatVerified: boolean;
  ingestVerified: boolean;
}

export interface GatewayFreshness {
  lastEventAt: string | null;
  secondsSinceLastEvent: number | null;
  lastSuccessfulBatchAt: string | null;
  lastBatchId: string | null;
  lastBatchAccepted: number;
  telemetryAvailable: boolean;
  delayed: boolean;
  warning: string | null;
}

const DEFAULT_THRESHOLDS: GatewayThresholds = {
  healthyWithinSeconds: 300,
  delayedWithinSeconds: 3_600,
  telemetryStopWithinSeconds: 86_400,
  failureWindowSeconds: 3_600,
};

function clampPositive(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return fallback;
  }
  return Math.floor(value);
}

/**
 * Reads thresholds from the parsed environment and keeps them consistent:
 * the healthy window can never exceed the delayed window.
 */
export function resolveThresholds(source: {
  GATEWAY_HEALTHY_WITHIN_SECONDS?: number;
  GATEWAY_DELAYED_WITHIN_SECONDS?: number;
  GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS?: number;
  GATEWAY_FAILURE_WINDOW_SECONDS?: number;
}): GatewayThresholds {
  const healthy = clampPositive(
    source.GATEWAY_HEALTHY_WITHIN_SECONDS,
    DEFAULT_THRESHOLDS.healthyWithinSeconds,
  );
  const delayed = Math.max(
    clampPositive(source.GATEWAY_DELAYED_WITHIN_SECONDS, DEFAULT_THRESHOLDS.delayedWithinSeconds),
    healthy,
  );
  return {
    healthyWithinSeconds: healthy,
    delayedWithinSeconds: delayed,
    telemetryStopWithinSeconds: Math.max(
      clampPositive(
        source.GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS,
        DEFAULT_THRESHOLDS.telemetryStopWithinSeconds,
      ),
      delayed,
    ),
    failureWindowSeconds: clampPositive(
      source.GATEWAY_FAILURE_WINDOW_SECONDS,
      DEFAULT_THRESHOLDS.failureWindowSeconds,
    ),
  };
}

function maxDate(a: Date | null, b: Date | null): Date | null {
  if (!a) return b;
  if (!b) return a;
  return a.getTime() >= b.getTime() ? a : b;
}

function secondsBetween(now: Date, then: Date): number {
  return Math.max(0, Math.floor((now.getTime() - then.getTime()) / 1_000));
}

export function lastVerifiedSignal(facts: Pick<GatewaySignalFacts, 'lastHeartbeatAt' | 'lastIngestAt'>): Date | null {
  return maxDate(facts.lastHeartbeatAt, facts.lastIngestAt);
}

/**
 * Computes status from verified signals only. No signal at all is UNKNOWN, not
 * OFFLINE: a gateway that has never reported is unverified, not proven down.
 */
export function computeGatewayHealth(
  facts: Pick<GatewaySignalFacts, 'lastHeartbeatAt' | 'lastIngestAt'>,
  thresholds: GatewayThresholds,
  now: Date,
): GatewayHealth {
  const lastSignalAt = lastVerifiedSignal(facts);
  const heartbeatVerified = facts.lastHeartbeatAt !== null;
  const ingestVerified = facts.lastIngestAt !== null;

  if (!lastSignalAt) {
    return {
      status: 'UNKNOWN',
      statusReason:
        'No verified heartbeat or accepted ingest batch has been received from this gateway yet.',
      lastSignalAt: null,
      lastSignalAgeSeconds: null,
      heartbeatVerified,
      ingestVerified,
    };
  }

  const age = secondsBetween(now, lastSignalAt);
  if (age <= thresholds.healthyWithinSeconds) {
    return {
      status: 'HEALTHY',
      statusReason: `Last verified signal received ${formatDuration(age)} ago.`,
      lastSignalAt,
      lastSignalAgeSeconds: age,
      heartbeatVerified,
      ingestVerified,
    };
  }
  if (age <= thresholds.delayedWithinSeconds) {
    return {
      status: 'DELAYED',
      statusReason: `Last verified signal is ${formatDuration(age)} old, past the ${formatDuration(
        thresholds.healthyWithinSeconds,
      )} healthy window.`,
      lastSignalAt,
      lastSignalAgeSeconds: age,
      heartbeatVerified,
      ingestVerified,
    };
  }
  return {
    status: 'OFFLINE',
    statusReason: `No verified signal for ${formatDuration(age)}. The gateway is treated as offline.`,
    lastSignalAt,
    lastSignalAgeSeconds: age,
    heartbeatVerified,
    ingestVerified,
  };
}

export function buildGatewayFreshness(
  facts: Pick<
    GatewaySignalFacts,
    | 'lastEventAt'
    | 'lastIngestAt'
    | 'lastBatchId'
    | 'lastBatchAccepted'
    | 'totalEventsReceived'
  >,
  health: GatewayHealth,
  thresholds: GatewayThresholds,
  now: Date,
): GatewayFreshness {
  const secondsSinceLastEvent = facts.lastEventAt
    ? secondsBetween(now, facts.lastEventAt)
    : null;
  const telemetryStopped =
    facts.totalEventsReceived > 0 &&
    facts.lastEventAt !== null &&
    secondsSinceLastEvent !== null &&
    secondsSinceLastEvent > thresholds.telemetryStopWithinSeconds;

  let warning: string | null = null;
  if (health.status === 'OFFLINE') {
    warning = 'Gateway is offline, so new activity is not reaching ShieldX.';
  } else if (health.status === 'DELAYED') {
    warning = 'Telemetry is arriving later than expected.';
  } else if (telemetryStopped) {
    warning = `No events received for ${formatDuration(
      secondsSinceLastEvent ?? 0,
    )} even though this gateway reported before.`;
  } else if (facts.totalEventsReceived === 0) {
    warning = null;
  }

  return {
    lastEventAt: facts.lastEventAt?.toISOString() ?? null,
    secondsSinceLastEvent,
    lastSuccessfulBatchAt: facts.lastIngestAt?.toISOString() ?? null,
    lastBatchId: facts.lastBatchId,
    lastBatchAccepted: facts.lastBatchAccepted,
    telemetryAvailable: facts.totalEventsReceived > 0,
    delayed: health.status === 'DELAYED' || health.status === 'OFFLINE',
    warning,
  };
}

/**
 * Alerts are only raised from evidence. A gateway that never sent anything is
 * UNKNOWN and stays quiet, and a website with legitimately no traffic is not
 * treated as broken.
 */
export function buildGatewayAlerts(
  facts: Pick<
    GatewaySignalFacts,
    | 'gatewayId'
    | 'lastEventAt'
    | 'totalEventsReceived'
    | 'failedIngestAttempts'
    | 'lastFailureAt'
  >,
  health: GatewayHealth,
  thresholds: GatewayThresholds,
  now: Date,
): GatewayAlert[] {
  const alerts: GatewayAlert[] = [];

  if (health.status === 'OFFLINE') {
    alerts.push({
      kind: 'GATEWAY_OFFLINE',
      severity: 'critical',
      title: `Gateway ${facts.gatewayId} is offline`,
      message: 'No heartbeat or accepted ingest batch has arrived within the expected window.',
      since: health.lastSignalAt?.toISOString() ?? null,
    });
  } else if (health.status === 'DELAYED') {
    alerts.push({
      kind: 'DELAYED_PROCESSING',
      severity: 'warning',
      title: `Gateway ${facts.gatewayId} is delayed`,
      message: 'Telemetry is arriving later than the healthy window allows.',
      since: health.lastSignalAt?.toISOString() ?? null,
    });
  }

  if (
    health.status !== 'OFFLINE' &&
    health.lastSignalAt !== null &&
    facts.totalEventsReceived > 0 &&
    facts.lastEventAt
  ) {
    const sinceEvent = secondsBetween(now, facts.lastEventAt);
    if (sinceEvent > thresholds.telemetryStopWithinSeconds) {
      alerts.push({
        kind: 'TELEMETRY_STOPPED',
        severity: 'warning',
        title: `Telemetry stopped for gateway ${facts.gatewayId}`,
        message: `The gateway is still reachable but no events have been received for ${formatDuration(
          sinceEvent,
        )}.`,
        since: facts.lastEventAt.toISOString(),
      });
    }
  }

  if (
    facts.failedIngestAttempts > 0 &&
    facts.lastFailureAt &&
    secondsBetween(now, facts.lastFailureAt) <= thresholds.failureWindowSeconds
  ) {
    alerts.push({
      kind: 'INGESTION_FAILURES',
      severity: 'warning',
      title: `Ingestion failures from gateway ${facts.gatewayId}`,
      message: `${facts.failedIngestAttempts} rejected ingest attempt(s) recorded recently.`,
      since: facts.lastFailureAt.toISOString(),
    });
  }

  return alerts;
}

/**
 * Website-level summary. Multiple gateways can report for one website; the most
 * recent verified signal decides the headline, and any alert from a reporting
 * gateway is surfaced.
 */
export function aggregateWebsiteTelemetry(
  entries: Array<{ health: GatewayHealth; alerts: GatewayAlert[] }>,
): { status: GatewayHealthStatus; verified: boolean; alertCount: number } {
  if (entries.length === 0) {
    return { status: 'UNKNOWN', verified: false, alertCount: 0 };
  }
  const rank: Record<GatewayHealthStatus, number> = {
    HEALTHY: 3,
    DELAYED: 2,
    OFFLINE: 1,
    UNKNOWN: 0,
  };
  let best: GatewayHealthStatus = 'UNKNOWN';
  for (const entry of entries) {
    if (rank[entry.health.status] > rank[best]) {
      best = entry.health.status;
    }
  }
  const verified = entries.some((entry) => entry.health.lastSignalAt !== null);
  return {
    status: best,
    verified,
    alertCount: entries.reduce((sum, entry) => sum + entry.alerts.length, 0),
  };
}

export function formatDuration(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes}m`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    return `${hours}h`;
  }
  return `${Math.floor(hours / 24)}d`;
}
