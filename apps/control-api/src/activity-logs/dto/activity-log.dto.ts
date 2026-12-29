import { ActivityAction, EventSeverity } from '@shieldx/database';
import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

/** Presets are resolved in the organization's timezone by the service. */
export const activityRangeSchema = z.enum(['today', '24h', '7d', '30d', '90d']);

export const activityLogQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  status: z.coerce.number().int().min(100).max(599).optional(),
  action: z.nativeEnum(ActivityAction).optional(),
  severity: z.nativeEnum(EventSeverity).optional(),
  method: z.string().trim().min(1).max(16).optional(),
  respondingService: z.string().trim().min(1).max(160).optional(),
  dataSource: z.string().trim().max(64).optional(),
  range: activityRangeSchema.optional(),
  ...dateRangeShape(),
});

export type ActivityLogQuery = z.infer<typeof activityLogQuerySchema>;

/**
 * Retention is configured per organization. The schema enforces the supported
 * range so the service never stores an out-of-range value even if the UI is
 * bypassed. The service clamps again for defense in depth.
 */
export const updateActivityRetentionSchema = z.object({
  retentionDays: z.coerce
    .number()
    .int()
    .min(7, 'Retention must be at least 7 days')
    .max(3650, 'Retention cannot exceed 3650 days'),
});

export type UpdateActivityRetentionInput = z.infer<typeof updateActivityRetentionSchema>;
