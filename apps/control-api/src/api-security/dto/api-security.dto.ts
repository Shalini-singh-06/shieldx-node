import {
  ApiAction,
  ApiFindingStatus,
  ApiFindingType,
  ApiPolicyMode,
  ApiSchemaStatus,
  EventSeverity,
  ReportFormat,
} from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const booleanQuery = z
  .enum(['true', 'false'])
  .transform((value) => value === 'true')
  .optional();

export const apiEndpointQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  method: z.string().trim().max(16).optional(),
  version: z.string().trim().max(32).optional(),
  sensitive: booleanQuery,
  schemaStatus: z.nativeEnum(ApiSchemaStatus).optional(),
});

export const apiFindingQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  type: z.nativeEnum(ApiFindingType).optional(),
  status: z.nativeEnum(ApiFindingStatus).optional(),
  severity: z.nativeEnum(EventSeverity).optional(),
});

export const apiRouteLimitQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  enabled: booleanQuery,
});

export const apiIncidentQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  type: z.nativeEnum(ApiFindingType).optional(),
  status: z.nativeEnum(ApiFindingStatus).optional(),
});

export const apiReportQuerySchema = listQuerySchema.extend({
  format: z.nativeEnum(ReportFormat).optional(),
});

export const updateApiFindingSchema = z.object({
  status: z.nativeEnum(ApiFindingStatus),
  note: z.string().trim().max(500).optional(),
});

const apiAction = z.nativeEnum(ApiAction);

export const apiPolicySchema = z.object({
  enabled: z.boolean().optional(),
  mode: z.nativeEnum(ApiPolicyMode).optional(),
  schemaValidation: z.boolean().optional(),
  schemaAction: apiAction.optional(),
  authAnomaly: z.boolean().optional(),
  authThreshold: z.coerce.number().int().min(1).max(1_000_000).optional(),
  authWindowSeconds: z.coerce.number().int().min(1).max(86_400).optional(),
  authAction: apiAction.optional(),
  excessiveRequests: z.boolean().optional(),
  excessiveThreshold: z.coerce.number().int().min(1).max(1_000_000).optional(),
  excessiveWindowSeconds: z.coerce.number().int().min(1).max(86_400).optional(),
  excessiveAction: apiAction.optional(),
  apiKeyAbuse: z.boolean().optional(),
  apiKeyThreshold: z.coerce.number().int().min(1).max(1_000_000).optional(),
  apiKeyWindowSeconds: z.coerce.number().int().min(1).max(86_400).optional(),
  apiKeyMaxRoutes: z.coerce.number().int().min(1).max(10_000).optional(),
  apiKeyAction: apiAction.optional(),
  sensitiveMonitoring: z.boolean().optional(),
  sensitiveAction: apiAction.optional(),
  versionMonitoring: z.boolean().optional(),
  versionAction: apiAction.optional(),
  responsePatterns: z.boolean().optional(),
  responseErrorRate: z.coerce.number().int().min(1).max(100).optional(),
  responseMinRequests: z.coerce.number().int().min(1).max(1_000_000).optional(),
  responseWindowSeconds: z.coerce.number().int().min(1).max(86_400).optional(),
  bodyInspectionEnabled: z.boolean().optional(),
  maxBodyBytes: z.coerce.number().int().min(1_024).max(1_048_576).optional(),
});

export const updateApiPolicySchema = apiPolicySchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

const pathPatternSchema = z
  .string()
  .trim()
  .min(1)
  .max(500)
  .refine((value) => value.startsWith('/') || value === '*', {
    message: 'Path pattern must start with /',
  });

export const createApiRouteLimitSchema = z.object({
  websiteId: uuidSchema.nullable().optional(),
  method: z
    .string()
    .trim()
    .max(16)
    .transform((value) => value.toUpperCase())
    .default('*'),
  pathPattern: pathPatternSchema,
  threshold: z.coerce.number().int().min(1).max(1_000_000).default(100),
  windowSeconds: z.coerce.number().int().min(1).max(86_400).default(60),
  action: apiAction.default(ApiAction.BLOCK),
  keySource: z.enum(['IP', 'API_KEY', 'ROUTE']).default('IP'),
  priority: z.coerce.number().int().min(0).max(100_000).default(100),
  enabled: z.boolean().default(true),
});

export const updateApiRouteLimitSchema = createApiRouteLimitSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

const openApiDocumentSchema = z.union([
  z.record(z.string(), z.unknown()),
  z.string().trim().min(2).max(2_000_000),
]);

export const importApiSpecificationSchema = z.object({
  name: z.string().trim().min(2).max(160),
  version: z.string().trim().min(1).max(32).default('1.0.0'),
  websiteId: uuidSchema.nullable().optional(),
  // The raw document is retained as control-plane data only; it is never
  // published into the gateway snapshot.
  document: openApiDocumentSchema,
  simulated: z.boolean().default(true),
});

export const createApiReportSchema = z
  .object({
    name: z.string().trim().min(2).max(160),
    format: z.nativeEnum(ReportFormat).default(ReportFormat.JSON),
    rangeStart: z.coerce.date(),
    rangeEnd: z.coerce.date(),
  })
  .refine((value) => value.rangeEnd > value.rangeStart, {
    message: 'rangeEnd must be after rangeStart',
    path: ['rangeEnd'],
  });

export type ApiEndpointQuery = z.infer<typeof apiEndpointQuerySchema>;
export type ApiFindingQuery = z.infer<typeof apiFindingQuerySchema>;
export type ApiRouteLimitQuery = z.infer<typeof apiRouteLimitQuerySchema>;
export type ApiIncidentQuery = z.infer<typeof apiIncidentQuerySchema>;
export type ApiReportQuery = z.infer<typeof apiReportQuerySchema>;
export type UpdateApiFindingInput = z.infer<typeof updateApiFindingSchema>;
export type UpdateApiPolicyInput = z.infer<typeof updateApiPolicySchema>;
export type CreateApiRouteLimitInput = z.infer<typeof createApiRouteLimitSchema>;
export type UpdateApiRouteLimitInput = z.infer<typeof updateApiRouteLimitSchema>;
export type ImportApiSpecificationInput = z.infer<typeof importApiSpecificationSchema>;
export type CreateApiReportInput = z.infer<typeof createApiReportSchema>;
