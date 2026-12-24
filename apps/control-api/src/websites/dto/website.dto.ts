import { EnvironmentType, ProtectionMode, WebsiteStatus } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema } from '../../common/tenancy/scoped.helpers';

const domainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(320)
  .regex(
    /^(?=.{3,320}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
    'Enter a valid domain name',
  );

export const createWebsiteSchema = z.object({
  name: z.string().trim().min(2).max(160),
  domain: domainSchema,
  status: z.nativeEnum(WebsiteStatus).default(WebsiteStatus.MONITORING),
  protectionMode: z.nativeEnum(ProtectionMode).default(ProtectionMode.MONITOR),
  environment: z.nativeEnum(EnvironmentType).default(EnvironmentType.PRODUCTION),
  region: z.string().trim().min(1).max(64).default('US East'),
});

export const updateWebsiteSchema = createWebsiteSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const websiteQuerySchema = listQuerySchema.extend({
  status: z.nativeEnum(WebsiteStatus).optional(),
  protectionMode: z.nativeEnum(ProtectionMode).optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
});

export type CreateWebsiteInput = z.infer<typeof createWebsiteSchema>;
export type UpdateWebsiteInput = z.infer<typeof updateWebsiteSchema>;
export type WebsiteQuery = z.infer<typeof websiteQuerySchema>;
