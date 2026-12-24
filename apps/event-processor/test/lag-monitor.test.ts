import { describe, expect, it, vi } from 'vitest';
import type { Logger } from 'pino';
import {
  parseStreamGroupInfo,
  StreamLagMonitor,
  type LagMonitorRedis,
} from '../src/lag-monitor';

function createLogger() {
  return {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
  } as unknown as Logger;
}

function groupInfo(overrides: Record<string, string> = {}): unknown[] {
  const fields: Record<string, string> = {
    name: 'shieldx-event-processor',
    consumers: '1',
    pending: '7',
    'last-delivered-id': '1700000000000-4',
    'entries-read': '42',
    lag: '11',
    ...overrides,
  };
  return [Object.entries(fields).flat()];
}

describe('parseStreamGroupInfo', () => {
  it('parses pending, lag and last delivered id for the configured group', () => {
    expect(
      parseStreamGroupInfo(groupInfo(), 'shieldx-event-processor'),
    ).toEqual({
      lag: 11,
      pending: 7,
      lastDeliveredId: '1700000000000-4',
    });
  });

  it('returns null when the group is missing or lag is not reported', () => {
    expect(parseStreamGroupInfo(groupInfo(), 'another-group')).toBeNull();
    expect(parseStreamGroupInfo('unexpected', 'shieldx-event-processor')).toBeNull();
    expect(
      parseStreamGroupInfo(groupInfo({ lag: '' }), 'shieldx-event-processor'),
    ).toEqual({
      lag: null,
      pending: 7,
      lastDeliveredId: '1700000000000-4',
    });
  });
});

describe('StreamLagMonitor', () => {
  it('emits a consumer_lag signal with numeric lag and pending fields', async () => {
    const logger = createLogger();
    const redis: LagMonitorRedis = {
      xinfo: vi.fn().mockResolvedValue(groupInfo()),
    };
    const monitor = new StreamLagMonitor({
      redis,
      streamKey: 'shieldx:security-events:stream',
      group: 'shieldx-event-processor',
      logger,
    });

    await expect(monitor.sampleOnce()).resolves.toMatchObject({ lag: 11, pending: 7 });
    expect(redis.xinfo).toHaveBeenCalledWith(
      'GROUPS',
      'shieldx:security-events:stream',
    );
    expect(logger.info).toHaveBeenCalledWith(
      expect.objectContaining({
        security_signal: 'consumer_lag',
        lag: 11,
        pending: 7,
        group: 'shieldx-event-processor',
      }),
      'Event stream consumer lag sample',
    );
  });

  it('logs -1 when Redis cannot report lag so the alarm stays quiet', async () => {
    const logger = createLogger();
    const monitor = new StreamLagMonitor({
      redis: { xinfo: vi.fn().mockResolvedValue(groupInfo({ lag: '' })) },
      streamKey: 'stream',
      group: 'shieldx-event-processor',
      logger,
    });

    await monitor.sampleOnce();
    expect(logger.info).toHaveBeenCalledWith(
      expect.objectContaining({ security_signal: 'consumer_lag', lag: -1, pending: 7 }),
      'Event stream consumer lag sample',
    );
  });

  it('does not throw when the probe fails and stops its interval', async () => {
    const logger = createLogger();
    const monitor = new StreamLagMonitor({
      redis: { xinfo: vi.fn().mockRejectedValue(new Error('redis down')) },
      streamKey: 'stream',
      group: 'shieldx-event-processor',
      logger,
      intervalMs: 5,
    });

    monitor.start();
    await vi.waitFor(() => expect(logger.warn).toHaveBeenCalled());
    await monitor.stop();
    expect(logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ err: 'redis down' }),
      'Event stream consumer lag probe failed',
    );
  });
});
