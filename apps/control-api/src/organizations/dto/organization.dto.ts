import { MembershipRole } from '@shieldx/database';
import { z } from 'zod';
import { emailSchema } from '../../auth/dto/auth.dto';

export const slugSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(2, 'Slug must be at least 2 characters')
  .max(64, 'Slug must be at most 64 characters')
  .regex(
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])$/,
    'Slug may contain lowercase letters, numbers and hyphens',
  );

export const roleSchema = z.nativeEnum(MembershipRole);

export const createOrganizationSchema = z.object({
  name: z.string().trim().min(2).max(200),
  slug: slugSchema.optional(),
});

export const updateOrganizationSchema = z
  .object({
    name: z.string().trim().min(2).max(200).optional(),
    slug: slugSchema.optional(),
  })
  .refine((value) => value.name !== undefined || value.slug !== undefined, {
    message: 'At least one field must be provided',
  });

export const inviteMemberSchema = z.object({
  email: emailSchema,
  role: roleSchema,
});

export const updateMemberSchema = z.object({
  role: roleSchema,
});

export const acceptInvitationSchema = z.object({
  token: z.string().min(20).max(500),
});

export const paginationSchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export type CreateOrganizationInput = z.infer<typeof createOrganizationSchema>;
export type UpdateOrganizationInput = z.infer<typeof updateOrganizationSchema>;
export type InviteMemberInput = z.infer<typeof inviteMemberSchema>;
