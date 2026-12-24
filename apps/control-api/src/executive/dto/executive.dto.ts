import {
  ComplianceFramework,
  EnvironmentType,
  EventSeverity,
  ExecutiveReportTemplate,
  IncidentStatus,
  ReportFormat,
} from '@shieldx/database';
import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

const rangeBase = z.object({
  ...dateRangeShape(),
  days: z.coerce.number().int().min(1).max(365).default(30),
  websiteId: uuidSchema.optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
});

export const executiveRangeSchema = rangeBase;

export const executiveIncidentQuerySchema = rangeBase.extend({
  limit: z.coerce.number().int().min(1).max(100).default(25),
  offset: z.coerce.number().int().min(0).default(0),
  severity: z.nativeEnum(EventSeverity).optional(),
  status: z.nativeEnum(IncidentStatus).optional(),
  attentionOnly: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});

export const executiveComplianceQuerySchema = z.object({
  framework: z.nativeEnum(ComplianceFramework).optional(),
});

export const executiveReportQuerySchema = z.object({
  ...listQuerySchema.shape,
  template: z.nativeEnum(ExecutiveReportTemplate).optional(),
});

export const createExecutiveReportSchema = z
  .object({
    template: z.nativeEnum(ExecutiveReportTemplate),
    name: z.string().trim().min(3).max(160).optional(),
    format: z.nativeEnum(ReportFormat).default(ReportFormat.PDF),
    websiteId: uuidSchema.nullable().optional(),
    environment: z.nativeEnum(EnvironmentType).nullable().optional(),
    rangeStart: z.coerce.date().optional(),
    rangeEnd: z.coerce.date().optional(),
    days: z.coerce.number().int().min(1).max(365).default(30),
  })
  .refine(
    (value) =>
      !value.rangeStart ||
      !value.rangeEnd ||
      value.rangeStart.getTime() <= value.rangeEnd.getTime(),
    { message: 'rangeStart must be before rangeEnd', path: ['rangeStart'] },
  );

export const executiveReportDownloadSchema = z.object({
  format: z.enum(['csv', 'pdf']).optional(),
});

export type ExecutiveRange = z.infer<typeof executiveRangeSchema>;
export type ExecutiveIncidentQuery = z.infer<typeof executiveIncidentQuerySchema>;
export type ExecutiveComplianceQuery = z.infer<typeof executiveComplianceQuerySchema>;
export type ExecutiveReportQuery = z.infer<typeof executiveReportQuerySchema>;
export type CreateExecutiveReportInput = z.infer<typeof createExecutiveReportSchema>;
