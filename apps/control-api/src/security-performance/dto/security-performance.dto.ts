import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

/**
 * Performance presets are resolved against the server clock at request time.
 * `custom` requires an explicit `from`/`to` pair so the window is never
 * guessed. Everything is expressed as an absolute request-time window.
 */
export const performanceRangeSchema = z.enum(['1h', '24h', '7d', '30d', 'custom']);

const windowShape = {
  range: performanceRangeSchema.default('24h'),
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
  websiteId: uuidSchema.optional(),
  gatewayId: z.string().trim().min(1).max(128).optional(),
};

function requireConsistentWindow(value: {
  range: z.infer<typeof performanceRangeSchema>;
  from?: Date;
  to?: Date;
}): boolean {
  if (value.from && value.to && value.from.getTime() > value.to.getTime()) {
    return false;
  }
  if (value.range === 'custom') {
    return Boolean(value.from && value.to);
  }
  return true;
}

export const performanceQuerySchema = z.object(windowShape).refine(requireConsistentWindow, {
  message: 'from must be before to, and custom ranges require both from and to',
  path: ['from'],
});

export type PerformanceQuery = z.infer<typeof performanceQuerySchema>;

export const slowRequestQuerySchema = z
  .object({
    ...windowShape,
    limit: z.coerce.number().int().min(1).max(100).default(25),
    offset: z.coerce.number().int().min(0).default(0),
    /** Only return requests at or above this measured duration. */
    minDurationMs: z.coerce.number().int().min(0).max(3_600_000).optional(),
  })
  .refine(requireConsistentWindow, {
    message: 'from must be before to, and custom ranges require both from and to',
    path: ['from'],
  });

export type SlowRequestQuery = z.infer<typeof slowRequestQuerySchema>;

/**
 * Comparison accepts an explicit comparison window. When neither comparison
 * bound is supplied the service compares against the immediately preceding
 * window of the same length. A different website or gateway can be selected
 * for the comparison side without changing the current-side filters.
 */
export const performanceComparisonQuerySchema = z
  .object({
    ...windowShape,
    compareFrom: z.coerce.date().optional(),
    compareTo: z.coerce.date().optional(),
    compareWebsiteId: uuidSchema.optional(),
    compareGatewayId: z.string().trim().min(1).max(128).optional(),
  })
  .refine(requireConsistentWindow, {
    message: 'from must be before to, and custom ranges require both from and to',
    path: ['from'],
  })
  .refine(
    (value) =>
      value.compareFrom === undefined ||
      value.compareTo === undefined ||
      value.compareFrom.getTime() <= value.compareTo.getTime(),
    { message: 'compareFrom must be before compareTo', path: ['compareFrom'] },
  )
  .refine((value) => (value.compareFrom === undefined) === (value.compareTo === undefined), {
    message: 'compareFrom and compareTo must be supplied together',
    path: ['compareFrom'],
  });

export type PerformanceComparisonQuery = z.infer<typeof performanceComparisonQuerySchema>;

/** Slow requests reuse the standard pagination shape for future filters. */
export const slowRequestListShape = listQuerySchema.pick({
  limit: true,
  offset: true,
});
