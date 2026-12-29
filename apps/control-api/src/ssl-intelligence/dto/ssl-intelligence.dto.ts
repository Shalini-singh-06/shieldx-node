import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

export const sslStatusValues = [
  'VALID',
  'EXPIRING_SOON',
  'EXPIRED',
  'INVALID',
  'CHAIN_INVALID',
  'MONITORING_ERROR',
  'UNKNOWN',
] as const;

export const sslExpiryFilters = ['ALL', 'EXPIRED', 'WITHIN_7', 'WITHIN_14', 'WITHIN_30'] as const;

export const sslTargetQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  status: z.enum(sslStatusValues).optional(),
  expiry: z.enum(sslExpiryFilters).default('ALL'),
  issuer: z.string().trim().max(200).optional(),
});

export const sslHistoryQuerySchema = listQuerySchema.pick({ limit: true, offset: true });

export const updateSslSettingsSchema = z
  .object({
    warningThresholdDays: z
      .array(z.coerce.number().int().min(1).max(365))
      .min(1)
      .max(6)
      .optional(),
    checkIntervalSeconds: z.coerce.number().int().min(300).max(604_800).optional(),
    notificationsEnabled: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one setting must be provided',
  });

export const recheckTargetsSchema = z.object({
  websiteId: uuidSchema.optional(),
  targetIds: z.array(uuidSchema).max(25).optional(),
});

export type SslTargetQuery = z.infer<typeof sslTargetQuerySchema>;
export type SslHistoryQuery = z.infer<typeof sslHistoryQuerySchema>;
export type UpdateSslSettingsInput = z.infer<typeof updateSslSettingsSchema>;
export type RecheckTargetsInput = z.infer<typeof recheckTargetsSchema>;
