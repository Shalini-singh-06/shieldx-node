import {
  EnvironmentType,
  EventSeverity,
  IncidentAssignmentType,
  IncidentNotificationChannel,
  IncidentPriority,
  IncidentRelationType,
  IncidentReportStatus,
  IncidentStatus,
  IncidentTaskStatus,
} from '@shieldx/database';
import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

export const severitySchema = z.nativeEnum(EventSeverity);
export const prioritySchema = z.nativeEnum(IncidentPriority);
export const statusSchema = z.nativeEnum(IncidentStatus);
export const environmentSchema = z.nativeEnum(EnvironmentType);

const reason = z.string().trim().min(3).max(2000);

/** Query strings are text; `Boolean('false')` is true, so coerce explicitly. */
const booleanQuery = z.preprocess((value) => {
  if (value === undefined || typeof value === 'boolean') return value;
  if (value === 'true' || value === '1') return true;
  if (value === 'false' || value === '0') return false;
  return value;
}, z.boolean().optional());

export const createIncidentSchema = z.object({
  title: z.string().trim().min(3).max(240),
  description: z.string().trim().max(20000).default(''),
  severity: severitySchema.default(EventSeverity.MEDIUM),
  priority: prioritySchema.default(IncidentPriority.P3),
  websiteId: uuidSchema.nullable().optional(),
  environment: environmentSchema.nullable().optional(),
  detectionSource: z.string().trim().min(1).max(64).default('MANUAL'),
  correlationKey: z.string().trim().max(320).nullable().optional(),
  dedupKey: z.string().trim().max(320).nullable().optional(),
  assignedToId: uuidSchema.nullable().optional(),
  teamId: uuidSchema.nullable().optional(),
  detectedAt: z.coerce.date().optional(),
  relatedEventIds: z.array(uuidSchema).max(200).optional(),
});

export const updateIncidentSchema = z
  .object({
    title: z.string().trim().min(3).max(240).optional(),
    description: z.string().trim().max(20000).optional(),
    websiteId: uuidSchema.nullable().optional(),
    environment: environmentSchema.nullable().optional(),
    correlationKey: z.string().trim().max(320).nullable().optional(),
    assignedToId: uuidSchema.nullable().optional(),
    teamId: uuidSchema.nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

/** Severity changes are security decisions and require an explicit reason. */
export const updateSeveritySchema = z.object({
  severity: severitySchema,
  reason,
});

/** Priority changes require an explicit reason and are audited. */
export const updatePrioritySchema = z.object({
  priority: prioritySchema,
  reason,
});

export const incidentQuerySchema = listQuerySchema.extend({
  status: statusSchema.optional(),
  severity: severitySchema.optional(),
  priority: prioritySchema.optional(),
  websiteId: uuidSchema.optional(),
  environment: environmentSchema.optional(),
  assignedToId: uuidSchema.optional(),
  teamId: uuidSchema.optional(),
  unassigned: booleanQuery,
  slaBreached: booleanQuery,
  sortBy: z
    .enum(['detectedAt', 'updatedAt', 'severity', 'priority', 'status', 'incidentNumber'])
    .default('detectedAt'),
  sortDir: z.enum(['asc', 'desc']).default('desc'),
  ...dateRangeShape(),
});

export const createIncidentEventSchema = z.object({
  type: z.string().trim().min(1).max(64).default('note'),
  message: z.string().trim().min(1).max(10000),
});

export const incidentEventQuerySchema = listQuerySchema;

export const assignIncidentSchema = z
  .object({
    assigneeId: uuidSchema.nullable().optional(),
    teamId: uuidSchema.nullable().optional(),
    assignmentType: z.nativeEnum(IncidentAssignmentType).default(IncidentAssignmentType.PRIMARY),
    note: z.string().trim().max(500).default(''),
  })
  .refine((value) => value.assigneeId !== undefined || value.teamId !== undefined, {
    message: 'Provide an assigneeId or teamId',
  });

export const changeStatusSchema = z.object({
  status: statusSchema,
  reason: z.string().trim().max(2000).optional(),
  resolutionSummary: z.string().trim().max(20000).optional(),
  rootCause: z.string().trim().max(20000).optional(),
  actionsTaken: z.string().trim().max(20000).optional(),
  remainingRisks: z.string().trim().max(20000).optional(),
  responsibleAnalystId: uuidSchema.optional(),
  falsePositiveReason: z.string().trim().max(2000).optional(),
});

export const createNoteSchema = z.object({
  content: z.string().trim().min(1).max(20000),
  evidenceRefs: z.array(z.string().trim().min(1).max(200)).max(50).default([]),
});

export const updateNoteSchema = z.object({
  content: z.string().trim().min(1).max(20000),
  evidenceRefs: z.array(z.string().trim().min(1).max(200)).max(50).optional(),
  reason: z.string().trim().max(500).optional(),
});

export const evidenceUploadSchema = z.object({
  fileName: z.string().trim().min(1).max(255),
  contentType: z.string().trim().min(1).max(160),
  sizeBytes: z.number().int().positive().max(10 * 1024 * 1024),
  contentBase64: z.string().min(1).max(14_000_000),
  description: z.string().trim().max(500).optional(),
  retentionDays: z.number().int().min(1).max(3650).optional(),
});

export const evidenceQuerySchema = listQuerySchema;

export const createTaskSchema = z.object({
  title: z.string().trim().min(3).max(240),
  description: z.string().trim().max(20000).default(''),
  ownerId: uuidSchema.nullable().optional(),
  priority: prioritySchema.default(IncidentPriority.P3),
  dueAt: z.coerce.date().nullable().optional(),
});

export const updateTaskSchema = z
  .object({
    title: z.string().trim().min(3).max(240).optional(),
    description: z.string().trim().max(20000).optional(),
    ownerId: uuidSchema.nullable().optional(),
    priority: prioritySchema.optional(),
    dueAt: z.coerce.date().nullable().optional(),
    status: z.nativeEnum(IncidentTaskStatus).optional(),
    completionEvidence: z.string().trim().max(20000).optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const generateReportSchema = z.object({
  executiveSummary: z.string().trim().max(20000).optional(),
  lessonsLearned: z.string().trim().max(20000).optional(),
  preventiveRecommendations: z.string().trim().max(20000).optional(),
  followUpTasks: z.array(z.string().trim().min(1).max(500)).max(50).optional(),
});

export const reportDecisionSchema = z.object({
  decision: z.enum(['IN_REVIEW', 'APPROVED', 'FINALIZED']),
  note: z.string().trim().max(2000).optional(),
});

export const reportQuerySchema = listQuerySchema.extend({
  status: z.nativeEnum(IncidentReportStatus).optional(),
  incidentId: uuidSchema.optional(),
  ...dateRangeShape(),
});

export const slaPolicyUpdateSchema = z.object({
  policies: z
    .array(
      z.object({
        priority: prioritySchema,
        ackMinutes: z.number().int().min(1).max(525600),
        resolveMinutes: z.number().int().min(1).max(525600),
        enabled: z.boolean().default(true),
      }),
    )
    .min(1)
    .max(4),
});

export const relateIncidentSchema = z.object({
  relatedIncidentId: uuidSchema,
  relationType: z.nativeEnum(IncidentRelationType).default(IncidentRelationType.LINK),
  reason: z.string().trim().max(500).default(''),
});

export const linkEventsSchema = z.object({
  securityEventIds: z.array(uuidSchema).min(1).max(200),
});

export const analyticsQuerySchema = z.object({
  websiteId: uuidSchema.optional(),
  environment: environmentSchema.optional(),
  ...dateRangeShape(),
});

export const createTeamSchema = z.object({
  name: z.string().trim().min(2).max(120),
  description: z.string().trim().max(500).default(''),
});

export const updateTeamSchema = createTeamSchema.partial().refine(
  (value) => Object.keys(value).length > 0,
  { message: 'At least one field must be provided' },
);

export const notificationQuerySchema = listQuerySchema.extend({
  channel: z.nativeEnum(IncidentNotificationChannel).optional(),
});

export const retryNotificationsSchema = z.object({
  ids: z.array(uuidSchema).min(1).max(100),
});

export const evidenceLinkQuerySchema = z.object({
  expires: z.coerce.number().int().nonnegative(),
  token: z.string().trim().min(1).max(256),
});

export const reportExportQuerySchema = z.object({
  format: z.enum(['csv', 'pdf']).default('pdf'),
});

export type CreateIncidentInput = z.infer<typeof createIncidentSchema>;
export type UpdateIncidentInput = z.infer<typeof updateIncidentSchema>;
export type UpdateSeverityInput = z.infer<typeof updateSeveritySchema>;
export type UpdatePriorityInput = z.infer<typeof updatePrioritySchema>;
export type IncidentQuery = z.infer<typeof incidentQuerySchema>;
export type CreateIncidentEventInput = z.infer<typeof createIncidentEventSchema>;
export type IncidentEventQuery = z.infer<typeof incidentEventQuerySchema>;
export type AssignIncidentInput = z.infer<typeof assignIncidentSchema>;
export type ChangeStatusInput = z.infer<typeof changeStatusSchema>;
export type CreateNoteInput = z.infer<typeof createNoteSchema>;
export type UpdateNoteInput = z.infer<typeof updateNoteSchema>;
export type EvidenceUploadInput = z.infer<typeof evidenceUploadSchema>;
export type EvidenceQuery = z.infer<typeof evidenceQuerySchema>;
export type CreateTaskInput = z.infer<typeof createTaskSchema>;
export type UpdateTaskInput = z.infer<typeof updateTaskSchema>;
export type GenerateReportInput = z.infer<typeof generateReportSchema>;
export type ReportDecisionInput = z.infer<typeof reportDecisionSchema>;
export type ReportQuery = z.infer<typeof reportQuerySchema>;
export type SlaPolicyUpdateInput = z.infer<typeof slaPolicyUpdateSchema>;
export type RelateIncidentInput = z.infer<typeof relateIncidentSchema>;
export type LinkEventsInput = z.infer<typeof linkEventsSchema>;
export type AnalyticsQuery = z.infer<typeof analyticsQuerySchema>;
export type CreateTeamInput = z.infer<typeof createTeamSchema>;
export type UpdateTeamInput = z.infer<typeof updateTeamSchema>;
export type NotificationQuery = z.infer<typeof notificationQuerySchema>;
export type RetryNotificationsInput = z.infer<typeof retryNotificationsSchema>;
export type EvidenceLinkQuery = z.infer<typeof evidenceLinkQuerySchema>;
export type ReportExportQuery = z.infer<typeof reportExportQuerySchema>;
