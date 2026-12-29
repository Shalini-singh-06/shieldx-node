/**
 * Activity log retention is separate from `EVENT_DEDUP_TTL_SECONDS`. The dedup
 * TTL only controls how long the event processor remembers a batch id; it never
 * deletes stored activity rows. Retention here deletes activity rows that are
 * older than the organization's configured window and are not linked to an
 * incident.
 */

export const ACTIVITY_RETENTION_MIN_DAYS = 7;
export const ACTIVITY_RETENTION_MAX_DAYS = 3_650;
export const ACTIVITY_RETENTION_DEFAULT_DAYS = 90;

/** Clamps a configured value into the supported range. */
export function clampRetentionDays(value: number): number {
  if (!Number.isFinite(value)) return ACTIVITY_RETENTION_DEFAULT_DAYS;
  return Math.min(
    ACTIVITY_RETENTION_MAX_DAYS,
    Math.max(ACTIVITY_RETENTION_MIN_DAYS, Math.trunc(value)),
  );
}

/** The oldest request time that is still inside the retention window. */
export function retentionCutoff(now: Date, days: number): Date {
  return new Date(now.getTime() - clampRetentionDays(days) * 24 * 60 * 60 * 1_000);
}
