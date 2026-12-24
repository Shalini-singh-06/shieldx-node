import { MembershipRole } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const permissionKeySchema = z.string().trim().min(1).max(80);

export const roleQuerySchema = listQuerySchema.extend({
  includeSystem: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});

export const createRoleSchema = z.object({
  key: z
    .string()
    .trim()
    .toUpperCase()
    .min(2)
    .max(64)
    .regex(
      /^[A-Z][A-Z0-9_]*$/,
      'Role key may contain uppercase letters, numbers and underscores',
    ),
  name: z.string().trim().min(2).max(120),
  description: z.string().trim().max(500).default(''),
  permissions: z.array(permissionKeySchema).max(200).default([]),
});

export const updateRoleSchema = z
  .object({
    name: z.string().trim().min(2).max(120).optional(),
    description: z.string().trim().max(500).optional(),
    permissions: z.array(permissionKeySchema).max(200).optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const roleIdSchema = uuidSchema;

export const RESERVED_ROLE_KEYS: ReadonlySet<string> = new Set(
  Object.values(MembershipRole),
);

export type RoleQuery = z.infer<typeof roleQuerySchema>;
export type CreateRoleInput = z.infer<typeof createRoleSchema>;
export type UpdateRoleInput = z.infer<typeof updateRoleSchema>;
