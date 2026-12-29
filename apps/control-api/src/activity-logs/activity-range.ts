export type ActivityRangeKey = 'today' | '24h' | '7d' | '30d' | '90d';

const RANGE_HOURS: Record<Exclude<ActivityRangeKey, 'today'>, number> = {
  '24h': 24,
  '7d': 7 * 24,
  '30d': 30 * 24,
  '90d': 90 * 24,
};

function safeTimeZone(timeZone: string): string {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone }).format(new Date());
    return timeZone;
  } catch {
    return 'UTC';
  }
}

function zonedDateParts(date: Date, timeZone: string) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(date);
  const read = (type: 'year' | 'month' | 'day') =>
    Number(parts.find((part) => part.type === type)?.value ?? 0);
  return { year: read('year'), month: read('month'), day: read('day') };
}

function zoneOffsetMs(date: Date, timeZone: string): number {
  const name =
    new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'longOffset' })
      .formatToParts(date)
      .find((part) => part.type === 'timeZoneName')?.value ?? 'GMT';
  if (name === 'GMT') {
    return 0;
  }
  const match = /^GMT([+-])(\d{2}):(\d{2})$/.exec(name);
  if (!match) {
    return 0;
  }
  const sign = match[1] === '-' ? -1 : 1;
  return sign * (Number(match[2]) * 60 + Number(match[3])) * 60_000;
}

/**
 * Midnight at the start of the current day in the organization's timezone.
 * The offset is read at the candidate instant and refined once, so the result
 * stays correct on daylight-saving transition days.
 */
export function startOfDayInZone(now: Date, timeZone: string): Date {
  const zone = safeTimeZone(timeZone);
  const { year, month, day } = zonedDateParts(now, zone);
  const midnightUtc = Date.UTC(year, month - 1, day, 0, 0, 0, 0);
  const firstGuess = midnightUtc - zoneOffsetMs(new Date(midnightUtc), zone);
  return new Date(midnightUtc - zoneOffsetMs(new Date(firstGuess), zone));
}

/**
 * Resolves a preset range. "Today" starts at local midnight; the rolling
 * windows are exact hour offsets from now. Explicit `from`/`to` query values
 * take precedence in the service.
 */
export function resolveActivityRange(
  range: ActivityRangeKey,
  timeZone: string,
  now: Date = new Date(),
): { from: Date; to: Date } {
  if (range === 'today') {
    return { from: startOfDayInZone(now, timeZone), to: now };
  }
  return {
    from: new Date(now.getTime() - RANGE_HOURS[range] * 3_600_000),
    to: now,
  };
}
