import { EventAction, EventSeverity } from '@shieldx/database';
import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

export const eventQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  severity: z.nativeEnum(EventSeverity).optional(),
  action: z.nativeEnum(EventAction).optional(),
  category: z.string().trim().max(120).optional(),
  ruleId: z.string().trim().max(128).optional(),
  sourceIp: z.string().trim().max(45).optional(),
  requestId: z.string().trim().max(128).optional(),
  gatewayId: z.string().trim().max(128).optional(),
  simulated: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
  ...dateRangeShape(),
});

export type EventQuery = z.infer<typeof eventQuerySchema>;
