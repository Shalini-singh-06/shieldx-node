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
