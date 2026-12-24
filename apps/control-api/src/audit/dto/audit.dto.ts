import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

export const auditQuerySchema = listQuerySchema
  .extend({
    action: z.string().trim().max(128).optional(),
    resourceType: z.string().trim().max(128).optional(),
    resourceId: z.string().trim().max(128).optional(),
    actorId: uuidSchema.optional(),
    ...dateRangeShape(),
  })
  .refine(
    (value) =>
      value.from === undefined ||
      value.to === undefined ||
      value.from.getTime() <= value.to.getTime(),
    { message: 'from must be before to', path: ['from'] },
  );

export type AuditQuery = z.infer<typeof auditQuerySchema>;
