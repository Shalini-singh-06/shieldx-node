import { z } from 'zod';
import { uuidSchema } from '../../common/tenancy/scoped.helpers';

export const analyticsRangeSchema = z
  .object({
    from: z.coerce.date().optional(),
    to: z.coerce.date().optional(),
    days: z.coerce.number().int().min(1).max(365).default(7),
    websiteId: uuidSchema.optional(),
  })
  .refine(
    (value) =>
      value.from === undefined ||
      value.to === undefined ||
      value.from.getTime() <= value.to.getTime(),
    { message: 'from must be before to', path: ['from'] },
  );

export type AnalyticsRange = z.infer<typeof analyticsRangeSchema>;

export const analyticsLiveSchema = z
  .object({
    windowMinutes: z.coerce.number().int().min(1).max(60).default(15),
    websiteId: uuidSchema.optional(),
  })
  .strict();

export type AnalyticsLiveQuery = z.infer<typeof analyticsLiveSchema>;
