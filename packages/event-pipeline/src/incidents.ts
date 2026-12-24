import type { SecurityEventV2, EventSeverity } from '@shieldx/security-contracts';

export interface CorrelationOptions {
  windowMs: number;
  threshold: number;
  criticalAlwaysCreatesIncident: boolean;
}

export interface IncidentCandidate {
  key: string;
  organizationId: string;
  websiteId: string | null;
  title: string;
  description: string;
  severity: EventSeverity;
  category: string;
  ruleId: string;
  eventIds: string[];
  firstSeenAt: Date;
  lastSeenAt: Date;
  eventCount: number;
}

export const defaultCorrelationOptions: CorrelationOptions = {
  windowMs: 5 * 60_000,
  threshold: 5,
  criticalAlwaysCreatesIncident: true,
};

const severityRank: Record<EventSeverity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function maxSeverity(left: EventSeverity, right: EventSeverity): EventSeverity {
  return severityRank[left] >= severityRank[right] ? left : right;
}

function escalate(base: EventSeverity, count: number, threshold: number): EventSeverity {
  if (count >= threshold * 3) return 'critical';
  if (count >= threshold * 2) return maxSeverity(base, 'high');
  return base;
}

/**
 * Correlates a batch of already-validated events into incident candidates.
 *
 * Correlation is deterministic and tenant-scoped: events are grouped by
 * organization, website, category and rule, and a group only becomes a candidate
 * when it crosses the configured threshold inside the sliding window. All events
 * in a group must carry security actions; allowed log-only traffic is ignored.
 */
export function correlateIncidents(
  events: SecurityEventV2[],
  options: CorrelationOptions = defaultCorrelationOptions,
): IncidentCandidate[] {
  const groups = new Map<string, SecurityEventV2[]>();
  for (const event of events) {
    if (event.action === 'allow') {
      continue;
    }
    const key = [
      event.organizationId,
      event.websiteId ?? 'no-website',
      event.category,
      event.ruleId,
    ].join('|');
    const bucket = groups.get(key);
    if (bucket) {
      bucket.push(event);
    } else {
      groups.set(key, [event]);
    }
  }

  const candidates: IncidentCandidate[] = [];
  for (const [key, group] of groups) {
    const sorted = [...group].sort(
      (left, right) => new Date(left.occurredAt).getTime() - new Date(right.occurredAt).getTime(),
    );
    const windowed: SecurityEventV2[] = [];
    let windowStart = 0;
    for (let index = 0; index < sorted.length; index += 1) {
      const current = sorted[index];
      if (!current) continue;
      const currentTime = new Date(current.occurredAt).getTime();
      while (
        windowStart < index &&
        currentTime - new Date(sorted[windowStart]?.occurredAt ?? current.occurredAt).getTime() >
          options.windowMs
      ) {
        windowStart += 1;
      }
      const slice = sorted.slice(windowStart, index + 1);
      if (slice.length > windowed.length) {
        windowed.splice(0, windowed.length, ...slice);
      }
    }

    const hasCritical = windowed.some((event) => event.severity === 'critical');
    if (windowed.length < options.threshold && !(options.criticalAlwaysCreatesIncident && hasCritical)) {
      continue;
    }
    const first = windowed[0];
    const last = windowed[windowed.length - 1];
    if (!first || !last) continue;
    const baseSeverity = windowed.reduce<EventSeverity>(
      (current, event) => maxSeverity(current, event.severity),
      'info',
    );
    candidates.push({
      key,
      organizationId: first.organizationId,
      websiteId: first.websiteId ?? null,
      title: `${first.category} activity detected`,
      description:
        `${windowed.length} ${first.category} event(s) matched rule ${first.ruleId} ` +
        `within ${Math.round(options.windowMs / 60_000)} minute(s). ` +
        `Actions: ${[...new Set(windowed.map((event) => event.action))].join(', ')}.`,
      severity: escalate(baseSeverity, windowed.length, options.threshold),
      category: first.category,
      ruleId: first.ruleId,
      eventIds: windowed.map((event) => event.eventId),
      firstSeenAt: new Date(first.occurredAt),
      lastSeenAt: new Date(last.occurredAt),
      eventCount: windowed.length,
    });
  }
  return candidates;
}
