import { DomainVerificationStatus, SslStatus } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

export const createDomainSchema = z.object({
  websiteId: uuidSchema,
  domain: z.string().trim().toLowerCase().min(3).max(320),
  method: z.enum(['TXT', 'CNAME', 'HTTP']).default('TXT'),
  token: z.string().trim().min(8).max(128).optional(),
});

export const updateDomainSchema = z
  .object({
    status: z.nativeEnum(DomainVerificationStatus).optional(),
    lastCheckedAt: z.coerce.date().optional(),
    verifiedAt: z.coerce.date().nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const domainQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  status: z.nativeEnum(DomainVerificationStatus).optional(),
});

export const createCertificateSchema = z.object({
  websiteId: uuidSchema,
  issuer: z.string().trim().min(1).max(160),
  serialNumber: z.string().trim().min(1).max(160),
  issuedAt: z.coerce.date(),
  expiresAt: z.coerce.date(),
  status: z.nativeEnum(SslStatus).default(SslStatus.PENDING),
  autoRenew: z.boolean().default(true),
});

export const updateCertificateSchema = z
  .object({
    status: z.nativeEnum(SslStatus).optional(),
    expiresAt: z.coerce.date().optional(),
    autoRenew: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const certificateQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  status: z.nativeEnum(SslStatus).optional(),
});

export type CreateDomainInput = z.infer<typeof createDomainSchema>;
export type UpdateDomainInput = z.infer<typeof updateDomainSchema>;
export type DomainQuery = z.infer<typeof domainQuerySchema>;
export type CreateCertificateInput = z.infer<typeof createCertificateSchema>;
export type UpdateCertificateInput = z.infer<typeof updateCertificateSchema>;
export type CertificateQuery = z.infer<typeof certificateQuerySchema>;
