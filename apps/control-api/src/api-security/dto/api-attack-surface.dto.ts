import {
  ApiDiscoverySource,
  ApiEndpointStatus,
} from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const booleanQuery = z
  .enum(['true', 'false'])
  .transform((value) => value === 'true')
  .optional();

const nameList = z
  .array(z.string().trim().min(1).max(120))
  .max(64)
  .optional();

export const attackSurfaceEndpointQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  method: z.string().trim().max(16).optional(),
  version: z.string().trim().max(32).optional(),
  source: z.nativeEnum(ApiDiscoverySource).optional(),
  status: z.nativeEnum(ApiEndpointStatus).optional(),
  documented: booleanQuery,
  observed: booleanQuery,
  newlyDiscovered: booleanQuery,
  changed: booleanQuery,
  authRequired: booleanQuery,
  minConfidence: z.coerce.number().int().min(0).max(100).optional(),
});

export const createManualEndpointSchema = z.object({
  websiteId: uuidSchema.nullable().optional(),
  method: z
    .string()
    .trim()
    .min(1)
    .max(16)
    .transform((value) => value.toUpperCase()),
  path: z
    .string()
    .trim()
    .min(1)
    .max(500)
    .refine((value) => value.startsWith('/'), {
      message: 'Path must start with /',
    }),
  version: z.string().trim().min(1).max(32).optional(),
  name: z.string().trim().max(200).optional(),
  description: z.string().trim().max(500).optional(),
  authRequired: z.boolean().default(true),
  authScheme: z.string().trim().max(64).nullable().optional(),
  deprecated: z.boolean().default(false),
  queryParameters: nameList,
  pathParameters: nameList,
  requestContentTypes: nameList,
  responseContentTypes: nameList,
});

export const updateAttackSurfaceEndpointSchema = z
  .object({
    status: z.nativeEnum(ApiEndpointStatus).optional(),
    deprecated: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const syncTelemetrySchema = z.object({
  websiteId: uuidSchema.optional(),
  days: z.coerce.number().int().min(1).max(90).default(30),
});

export type AttackSurfaceEndpointQuery = z.infer<typeof attackSurfaceEndpointQuerySchema>;
export type CreateManualEndpointInput = z.infer<typeof createManualEndpointSchema>;
export type UpdateAttackSurfaceEndpointInput = z.infer<
  typeof updateAttackSurfaceEndpointSchema
>;
export type SyncTelemetryInput = z.infer<typeof syncTelemetrySchema>;
