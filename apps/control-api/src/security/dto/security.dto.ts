import { EnvironmentType, ReportFormat, ReportScope } from '@shieldx/database';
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

export const securityOverviewSchema = rangeBase;

export const websiteSecurityQuerySchema = z.object({
  ...dateRangeShape(),
  days: z.coerce.number().int().min(1).max(365).default(30),
});

export const securityEventsQuerySchema = z.object({
  ...dateRangeShape(),
  days: z.coerce.number().int().min(1).max(365).default(30),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
  severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  action: z.enum(['ALLOW', 'CHALLENGE', 'BLOCK', 'LOG']).optional(),
  category: z.string().trim().max(120).optional(),
  simulated: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const environmentQuerySchema = z.object({
  ...dateRangeShape(),
  days: z.coerce.number().int().min(1).max(365).default(30),
});

export const environmentComparisonSchema = z.object({
  ...dateRangeShape(),
  days: z.coerce.number().int().min(1).max(365).default(30),
  environments: z
    .array(z.nativeEnum(EnvironmentType))
    .max(3)
    .optional(),
});

export const createSecurityReportSchema = z
  .object({
    name: z.string().trim().min(3).max(160),
    format: z.nativeEnum(ReportFormat).default(ReportFormat.CSV),
    scope: z.nativeEnum(ReportScope).default(ReportScope.ORGANIZATION),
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

export const securityReportQuerySchema = listQuerySchema.extend({
  scope: z.nativeEnum(ReportScope).optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
  websiteId: uuidSchema.optional(),
});

export const reportDownloadQuerySchema = z.object({
  format: z.enum(['csv', 'pdf']).default('csv'),
});

export type SecurityOverviewQuery = z.infer<typeof securityOverviewSchema>;
export type WebsiteSecurityQuery = z.infer<typeof websiteSecurityQuerySchema>;
export type SecurityEventsQuery = z.infer<typeof securityEventsQuerySchema>;
export type EnvironmentQuery = z.infer<typeof environmentQuerySchema>;
export type EnvironmentComparisonQuery = z.infer<typeof environmentComparisonSchema>;
export type CreateSecurityReportInput = z.infer<typeof createSecurityReportSchema>;
export type SecurityReportQuery = z.infer<typeof securityReportQuerySchema>;
export type ReportDownloadQuery = z.infer<typeof reportDownloadQuerySchema>;
