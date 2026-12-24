import { IntegrationStatus } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const configSchema = z.record(z.string(), z.unknown()).default({});

export const createIntegrationSchema = z.object({
  provider: z.string().trim().toLowerCase().min(2).max(64),
  name: z.string().trim().min(2).max(160),
  status: z.nativeEnum(IntegrationStatus).default(IntegrationStatus.NOT_CONNECTED),
  config: configSchema,
});

export const updateIntegrationSchema = z
  .object({
    name: z.string().trim().min(2).max(160).optional(),
    status: z.nativeEnum(IntegrationStatus).optional(),
    config: z.record(z.string(), z.unknown()).optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const integrationQuerySchema = listQuerySchema.extend({
  provider: z.string().trim().max(64).optional(),
  status: z.nativeEnum(IntegrationStatus).optional(),
});

export type CreateIntegrationInput = z.infer<typeof createIntegrationSchema>;
export type UpdateIntegrationInput = z.infer<typeof updateIntegrationSchema>;
export type IntegrationQuery = z.infer<typeof integrationQuerySchema>;

export const integrationIdSchema = uuidSchema;
