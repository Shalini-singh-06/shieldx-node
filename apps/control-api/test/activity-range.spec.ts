import { resolveActivityRange, startOfDayInZone } from '../src/activity-logs/activity-range';

describe('activity range resolution', () => {
  it('starts today at local midnight in UTC', () => {
    const now = new Date('2026-12-29T10:30:00.000Z');
    expect(startOfDayInZone(now, 'UTC').toISOString()).toBe('2026-12-29T00:00:00.000Z');
  });

  it('starts today at local midnight for a positive offset zone', () => {
    const now = new Date('2026-12-29T10:30:00.000Z');
    expect(startOfDayInZone(now, 'Europe/Berlin').toISOString()).toBe(
      '2026-12-28T23:00:00.000Z',
    );
  });

  it('starts today at local midnight for a negative offset zone', () => {
    const now = new Date('2026-12-29T10:30:00.000Z');
    expect(startOfDayInZone(now, 'America/New_York').toISOString()).toBe(
      '2026-12-29T05:00:00.000Z',
    );
  });

  it('uses the summer offset on a daylight-saving day', () => {
    const now = new Date('2026-07-01T12:00:00.000Z');
    expect(startOfDayInZone(now, 'Europe/Berlin').toISOString()).toBe(
      '2026-06-30T22:00:00.000Z',
    );
  });

  it('handles the spring-forward transition day', () => {
    // Berlin switches from CET (+01:00) to CEST (+02:00) at 02:00 local time.
    const now = new Date('2026-03-29T12:00:00.000Z');
    expect(startOfDayInZone(now, 'Europe/Berlin').toISOString()).toBe(
      '2026-03-28T23:00:00.000Z',
    );
  });

  it('falls back to UTC for an unknown timezone', () => {
    const now = new Date('2026-12-29T10:30:00.000Z');
    expect(startOfDayInZone(now, 'Not/AZone').toISOString()).toBe(
      '2026-12-29T00:00:00.000Z',
    );
  });

  it('resolves today to local midnight up to now', () => {
    const now = new Date('2026-12-29T10:30:00.000Z');
    const range = resolveActivityRange('today', 'Europe/Berlin', now);
    expect(range.from.toISOString()).toBe('2026-12-28T23:00:00.000Z');
    expect(range.to.toISOString()).toBe(now.toISOString());
  });

  it.each([
    ['24h', 24],
    ['7d', 7 * 24],
    ['30d', 30 * 24],
    ['90d', 90 * 24],
  ] as const)('resolves %s as a rolling window', (key, hours) => {
    const now = new Date('2026-12-29T10:30:00.000Z');
    const range = resolveActivityRange(key, 'UTC', now);
    expect(range.to.toISOString()).toBe(now.toISOString());
    expect(range.from.toISOString()).toBe(
      new Date(now.getTime() - hours * 3_600_000).toISOString(),
    );
  });
});
