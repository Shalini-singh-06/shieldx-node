import { ActivityAction, EventSeverity } from '@shieldx/database';
import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

export const activityLogQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  status: z.coerce.number().int().min(100).max(599).optional(),
  action: z.nativeEnum(ActivityAction).optional(),
  severity: z.nativeEnum(EventSeverity).optional(),
  dataSource: z.string().trim().max(64).optional(),
  ...dateRangeShape(),
});

export type ActivityLogQuery = z.infer<typeof activityLogQuerySchema>;
