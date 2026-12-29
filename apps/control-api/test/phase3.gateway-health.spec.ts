import {
  aggregateWebsiteTelemetry,
  buildGatewayAlerts,
  buildGatewayFreshness,
  computeGatewayHealth,
  formatDuration,
  resolveThresholds,
  type GatewaySignalFacts,
} from '../src/gateway-health/gateway-health';

const NOW = new Date('2026-12-29T12:00:00.000Z');
const THRESHOLDS = resolveThresholds({
  GATEWAY_HEALTHY_WITHIN_SECONDS: 300,
  GATEWAY_DELAYED_WITHIN_SECONDS: 3_600,
  GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS: 86_400,
  GATEWAY_FAILURE_WINDOW_SECONDS: 3_600,
});

function facts(overrides: Partial<GatewaySignalFacts> = {}): GatewaySignalFacts {
  return {
    gatewayId: 'gw-test',
    firstSeenAt: new Date('2026-12-01T00:00:00.000Z'),
    lastHeartbeatAt: null,
    lastIngestAt: null,
    lastEventAt: null,
    lastEventOccurredAt: null,
    totalEventsReceived: 0,
    lastBatchId: null,
    lastBatchAccepted: 0,
    failedIngestAttempts: 0,
    lastFailureAt: null,
    lastFailureReason: null,
    ...overrides,
  };
}

describe('Phase 3 gateway health rules', () => {
  it('reports UNKNOWN and stays quiet when no verified signal exists', () => {
    const input = facts({ lastEventAt: new Date('2026-12-28T00:00:00.000Z'), totalEventsReceived: 10 });
    const health = computeGatewayHealth(input, THRESHOLDS, NOW);
    const alerts = buildGatewayAlerts(input, health, THRESHOLDS, NOW);
    const freshness = buildGatewayFreshness(input, health, THRESHOLDS, NOW);

    expect(health.status).toBe('UNKNOWN');
    expect(health.lastSignalAt).toBeNull();
    expect(alerts).toEqual([]);
    expect(freshness.telemetryAvailable).toBe(true);
  });

  it('reports HEALTHY for a recent accepted batch', () => {
    const input = facts({
      lastIngestAt: new Date(NOW.getTime() - 60_000),
      lastEventAt: new Date(NOW.getTime() - 60_000),
      totalEventsReceived: 25,
    });
    const health = computeGatewayHealth(input, THRESHOLDS, NOW);

    expect(health.status).toBe('HEALTHY');
    expect(health.ingestVerified).toBe(true);
    expect(buildGatewayAlerts(input, health, THRESHOLDS, NOW)).toEqual([]);
  });

  it('reports DELAYED between the healthy and delayed windows', () => {
    const input = facts({
      lastIngestAt: new Date(NOW.getTime() - 20 * 60_000),
      lastEventAt: new Date(NOW.getTime() - 20 * 60_000),
      totalEventsReceived: 5,
    });
    const health = computeGatewayHealth(input, THRESHOLDS, NOW);
    const alerts = buildGatewayAlerts(input, health, THRESHOLDS, NOW);

    expect(health.status).toBe('DELAYED');
    expect(alerts.map((alert) => alert.kind)).toContain('DELAYED_PROCESSING');
  });

  it('reports OFFLINE and raises a critical alert beyond the delayed window', () => {
    const input = facts({
      lastHeartbeatAt: new Date(NOW.getTime() - 3 * 3_600_000),
      lastIngestAt: new Date(NOW.getTime() - 3 * 3_600_000),
      lastEventAt: new Date(NOW.getTime() - 3 * 3_600_000),
      totalEventsReceived: 100,
    });
    const health = computeGatewayHealth(input, THRESHOLDS, NOW);
    const alerts = buildGatewayAlerts(input, health, THRESHOLDS, NOW);

    expect(health.status).toBe('OFFLINE');
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ kind: 'GATEWAY_OFFLINE', severity: 'critical' });
  });

  it('keeps a heartbeating gateway healthy but warns when telemetry stops', () => {
    const input = facts({
      lastHeartbeatAt: new Date(NOW.getTime() - 60_000),
      lastIngestAt: new Date(NOW.getTime() - 2 * 86_400_000),
      lastEventAt: new Date(NOW.getTime() - 2 * 86_400_000),
      totalEventsReceived: 40,
    });
    const health = computeGatewayHealth(input, THRESHOLDS, NOW);
    const alerts = buildGatewayAlerts(input, health, THRESHOLDS, NOW);

    expect(health.status).toBe('HEALTHY');
    expect(alerts.map((alert) => alert.kind)).toEqual(['TELEMETRY_STOPPED']);
  });

  it('warns about recent ingestion failures but ignores stale ones', () => {
    const recent = facts({
      lastIngestAt: new Date(NOW.getTime() - 60_000),
      lastEventAt: new Date(NOW.getTime() - 60_000),
      totalEventsReceived: 1,
      failedIngestAttempts: 3,
      lastFailureAt: new Date(NOW.getTime() - 10 * 60_000),
    });
    const recentHealth = computeGatewayHealth(recent, THRESHOLDS, NOW);
    expect(
      buildGatewayAlerts(recent, recentHealth, THRESHOLDS, NOW).map((alert) => alert.kind),
    ).toContain('INGESTION_FAILURES');

    const stale = {
      ...recent,
      lastFailureAt: new Date(NOW.getTime() - 2 * 86_400_000),
    };
    const staleHealth = computeGatewayHealth(stale, THRESHOLDS, NOW);
    expect(
      buildGatewayAlerts(stale, staleHealth, THRESHOLDS, NOW).map((alert) => alert.kind),
    ).not.toContain('INGESTION_FAILURES');
  });

  it('does not warn about stopped telemetry when a gateway never sent events', () => {
    const input = facts({
      lastHeartbeatAt: new Date(NOW.getTime() - 60_000),
      lastEventAt: null,
      totalEventsReceived: 0,
    });
    const health = computeGatewayHealth(input, THRESHOLDS, NOW);
    const alerts = buildGatewayAlerts(input, health, THRESHOLDS, NOW);
    const freshness = buildGatewayFreshness(input, health, THRESHOLDS, NOW);

    expect(alerts).toEqual([]);
    expect(freshness.telemetryAvailable).toBe(false);
    expect(freshness.warning).toBeNull();
  });

  it('clamps a healthy window that is configured above the delayed window', () => {
    const resolved = resolveThresholds({
      GATEWAY_HEALTHY_WITHIN_SECONDS: 7_200,
      GATEWAY_DELAYED_WITHIN_SECONDS: 600,
    });
    expect(resolved.delayedWithinSeconds).toBeGreaterThanOrEqual(
      resolved.healthyWithinSeconds,
    );
  });

  it('picks the healthiest verified gateway for a website summary', () => {
    const summary = aggregateWebsiteTelemetry([
      { health: computeGatewayHealth(facts({ lastIngestAt: new Date(NOW.getTime() - 3 * 3_600_000) }), THRESHOLDS, NOW), alerts: [] },
      { health: computeGatewayHealth(facts({ lastIngestAt: new Date(NOW.getTime() - 30_000) }), THRESHOLDS, NOW), alerts: [] },
      { health: computeGatewayHealth(facts(), THRESHOLDS, NOW), alerts: [] },
    ]);

    expect(summary.status).toBe('HEALTHY');
    expect(summary.verified).toBe(true);
  });

  it('formats durations for operator messages', () => {
    expect(formatDuration(30)).toBe('30s');
    expect(formatDuration(600)).toBe('10m');
    expect(formatDuration(7_200)).toBe('2h');
    expect(formatDuration(3 * 86_400)).toBe('3d');
  });
});
