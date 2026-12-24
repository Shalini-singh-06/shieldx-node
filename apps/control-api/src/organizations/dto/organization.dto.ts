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

const optionalText = (max: number) => z.string().trim().max(max).optional();

const organizationTypeSchema = z
  .string()
  .trim()
  .max(64, 'Organization type is too long')
  .optional();

const companySizeSchema = z.string().trim().max(64, 'Company size is too long').optional();

const countrySchema = z.string().trim().max(64, 'Country is too long').optional();

const timezoneSchema = z.string().trim().max(64, 'Time zone is too long').optional();

const websiteSchema = z
  .string()
  .trim()
  .max(320, 'Website is too long')
  .refine(
    (value) => value === '' || /^https?:\/\/[^\s]+\.[^\s]+$/i.test(value),
    'Enter a full URL starting with http:// or https://',
  )
  .optional();

const supportEmailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .max(320)
  .refine(
    (value) => value === '' || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value),
    'Enter a valid contact email address',
  )
  .optional();

const LOGO_DATA_URL_PATTERN = /^data:image\/(png|jpeg|jpg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=\s]+$/i;
const MAX_LOGO_DATA_URL_LENGTH = 400_000;

const logoDataUrlSchema = z
  .string()
  .max(MAX_LOGO_DATA_URL_LENGTH, 'Logo must be smaller than 300 KB')
  .refine(
    (value) => value === '' || LOGO_DATA_URL_PATTERN.test(value),
    'Logo must be a PNG, JPEG, WEBP, GIF or SVG image',
  )
  .optional();

const organizationProfileFields = {
  name: z.string().trim().min(2, 'Organization name is required').max(200).optional(),
  slug: slugSchema.optional(),
  organizationType: organizationTypeSchema,
  companySize: companySizeSchema,
  country: countrySchema,
  timezone: timezoneSchema,
  industry: optionalText(120),
  website: websiteSchema,
  supportEmail: supportEmailSchema,
  description: optionalText(1000),
  logoDataUrl: logoDataUrlSchema,
  securityAlerts: z.boolean().optional(),
  productUpdates: z.boolean().optional(),
  weeklyDigest: z.boolean().optional(),
  marketingOptIn: z.boolean().optional(),
};

export const createOrganizationSchema = z.object({
  name: z.string().trim().min(2, 'Organization name is required').max(200),
  slug: slugSchema.optional(),
  organizationType: organizationTypeSchema,
  companySize: companySizeSchema,
  country: countrySchema,
  timezone: timezoneSchema,
  industry: optionalText(120),
  website: websiteSchema,
  supportEmail: supportEmailSchema,
  description: optionalText(1000),
  logoDataUrl: logoDataUrlSchema,
});

export const updateOrganizationSchema = z
  .object(organizationProfileFields)
  .refine((value) => Object.values(value).some((field) => field !== undefined), {
    message: 'At least one field must be provided',
  });

export const inviteMemberSchema = z.object({
  email: emailSchema,
  role: roleSchema,
});

/** The only steps a client can explicitly complete or skip. */
export const onboardingStepSchema = z.enum(['profile', 'team', 'preferences']);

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
export type OnboardingStepId = z.infer<typeof onboardingStepSchema>;
export type UpdateMemberInput = z.infer<typeof updateMemberSchema>;
export type AcceptInvitationInput = z.infer<typeof acceptInvitationSchema>;
