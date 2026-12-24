import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const hostnameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(255)
  .regex(/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/, 'Enter a valid hostname');

export const createOriginSchema = z.object({
  websiteId: uuidSchema,
  hostname: hostnameSchema,
  port: z.coerce.number().int().min(1).max(65535).default(443),
  protocol: z.enum(['http', 'https']).default('https'),
});

export const updateOriginSchema = z
  .object({
    hostname: hostnameSchema.optional(),
    port: z.coerce.number().int().min(1).max(65535).optional(),
    protocol: z.enum(['http', 'https']).optional(),
    health: z.enum(['unknown', 'healthy', 'degraded', 'down']).optional(),
    latencyMs: z.coerce.number().int().min(0).nullable().optional(),
    lastCheckedAt: z.coerce.date().nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const originQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  health: z.enum(['unknown', 'healthy', 'degraded', 'down']).optional(),
});

export type CreateOriginInput = z.infer<typeof createOriginSchema>;
export type UpdateOriginInput = z.infer<typeof updateOriginSchema>;
export type OriginQuery = z.infer<typeof originQuerySchema>;
