import { ComplianceControlStatus, ComplianceFramework } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const evidenceUrlSchema = z
  .string()
  .trim()
  .max(1000)
  .refine(
    (value) => value === '' || /^https?:\/\//i.test(value),
    'Evidence links must start with http:// or https://',
  );

export const complianceControlQuerySchema = listQuerySchema.extend({
  framework: z.nativeEnum(ComplianceFramework).optional(),
  status: z.nativeEnum(ComplianceControlStatus).optional(),
});

export const createComplianceControlSchema = z.object({
  framework: z.nativeEnum(ComplianceFramework),
  code: z.string().trim().min(1).max(32),
  title: z.string().trim().min(3).max(240),
  description: z.string().trim().max(5000).default(''),
  status: z.nativeEnum(ComplianceControlStatus).default(ComplianceControlStatus.NOT_ASSESSED),
  ownerId: uuidSchema.nullable().optional(),
  ownerName: z.string().trim().max(200).default(''),
  evidenceUrl: evidenceUrlSchema.nullable().optional(),
  evidenceNotes: z.string().trim().max(5000).default(''),
  lastReviewedAt: z.coerce.date().optional(),
  nextReviewAt: z.coerce.date().optional(),
});

export const updateComplianceControlSchema = z
  .object({
    title: z.string().trim().min(3).max(240).optional(),
    description: z.string().trim().max(5000).optional(),
    status: z.nativeEnum(ComplianceControlStatus).optional(),
    ownerId: uuidSchema.nullable().optional(),
    ownerName: z.string().trim().max(200).optional(),
    evidenceUrl: evidenceUrlSchema.nullable().optional(),
    evidenceNotes: z.string().trim().max(5000).optional(),
    lastReviewedAt: z.coerce.date().nullable().optional(),
    nextReviewAt: z.coerce.date().nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const initializeFrameworkSchema = z.object({
  framework: z.nativeEnum(ComplianceFramework),
});

export const complianceSummaryQuerySchema = z.object({
  framework: z.nativeEnum(ComplianceFramework).optional(),
});

export type ComplianceControlQuery = z.infer<typeof complianceControlQuerySchema>;
export type CreateComplianceControlInput = z.infer<typeof createComplianceControlSchema>;
export type UpdateComplianceControlInput = z.infer<typeof updateComplianceControlSchema>;
export type ComplianceSummaryQuery = z.infer<typeof complianceSummaryQuerySchema>;
