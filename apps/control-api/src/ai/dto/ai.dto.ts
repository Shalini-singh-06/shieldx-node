import { AiAnalysisKind, AiAnalysisStatus, EventSeverity } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

/**
 * Phase 12 request and response contracts.
 *
 * The AI service returns structured JSON that has already been schema
 * validated, but the control plane validates again before persisting. Defence
 * in depth matters here because this data drives an operator-facing approval
 * workflow.
 */

export const aiAnalysisKindSchema = z.nativeEnum(AiAnalysisKind);
export const aiAnalysisStatusSchema = z.nativeEnum(AiAnalysisStatus);

const dateRange = {
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
};

export const incidentAnalysisSchema = z.object({
  incidentId: uuidSchema,
  windowMinutes: z.coerce.number().int().min(1).max(10_080).optional(),
  eventLimit: z.coerce.number().int().min(1).max(500).optional(),
});

export const eventAnalysisSchema = z.object({
  kind: z.enum([
    AiAnalysisKind.CLASSIFICATION,
    AiAnalysisKind.CORRELATION,
    AiAnalysisKind.TIMELINE,
  ]),
  eventIds: z.array(z.string().trim().min(1).max(128)).min(1).max(500),
  incidentId: uuidSchema.optional(),
});

export const dailyReportSchema = z.object({
  websiteId: uuidSchema.optional(),
  rangeStart: z.coerce.date(),
  rangeEnd: z.coerce.date(),
});

export const queryAnalysisSchema = z.object({
  question: z.string().trim().min(3).max(2_000),
  websiteId: uuidSchema.optional(),
  eventIds: z.array(z.string().trim().min(1).max(128)).max(200).optional(),
  incidentIds: z.array(uuidSchema).max(20).optional(),
});

export const analysisQuerySchema = listQuerySchema.extend({
  kind: aiAnalysisKindSchema.optional(),
  status: aiAnalysisStatusSchema.optional(),
  websiteId: uuidSchema.optional(),
  incidentId: uuidSchema.optional(),
  ...dateRange,
});

export const recommendationQuerySchema = listQuerySchema.extend({
  status: z.enum(['PENDING_APPROVAL', 'APPROVED', 'REJECTED']).optional(),
  action: z
    .enum([
      'MONITOR',
      'BLOCK_TEMPORARY',
      'ADD_RATE_LIMIT',
      'ENABLE_CHALLENGE',
      'TUNE_RULE',
      'REVIEW_RULE',
      'INVESTIGATE',
      'NO_ACTION',
    ])
    .optional(),
  analysisId: uuidSchema.optional(),
});

export const approvalDecisionSchema = z.object({
  note: z.string().trim().max(1_000).optional(),
});

export type IncidentAnalysisInput = z.infer<typeof incidentAnalysisSchema>;
export type EventAnalysisInput = z.infer<typeof eventAnalysisSchema>;
export type DailyReportInput = z.infer<typeof dailyReportSchema>;
export type QueryAnalysisInput = z.infer<typeof queryAnalysisSchema>;
export type AnalysisQuery = z.infer<typeof analysisQuerySchema>;
export type RecommendationQuery = z.infer<typeof recommendationQuerySchema>;
export type ApprovalDecisionInput = z.infer<typeof approvalDecisionSchema>;

// --- AI service response -------------------------------------------------

const severitySchema = z.nativeEnum(EventSeverity);

export const recommendationResultSchema = z.object({
  action: z.enum([
    'MONITOR',
    'BLOCK_TEMPORARY',
    'ADD_RATE_LIMIT',
    'ENABLE_CHALLENGE',
    'TUNE_RULE',
    'REVIEW_RULE',
    'INVESTIGATE',
    'NO_ACTION',
  ]),
  targetType: z
    .enum(['IP', 'ROUTE', 'WAF_RULE', 'POLICY', 'ENDPOINT', 'INCIDENT', 'NONE'])
    .default('NONE'),
  targetRef: z.string().max(128).default(''),
  title: z.string().trim().min(1).max(240),
  rationale: z.string().max(1_500).default(''),
  priority: z.enum(['low', 'medium', 'high', 'critical']).default('medium'),
  confidence: z.number().min(0).max(1),
  evidenceIds: z.array(z.string().max(128)).max(50).default([]),
  advisoryOnly: z.literal(true),
  requiresHumanApproval: z.literal(true),
});

export const aiAnalysisResultSchema = z.object({
  id: z.string().min(1).max(128),
  kind: aiAnalysisKindSchema,
  status: aiAnalysisStatusSchema,
  summary: z.string().min(1).max(4_000),
  answer: z.string().max(4_000).nullable().optional(),
  confidence: z.number().min(0).max(1),
  classifications: z
    .array(
      z.object({
        category: z.string().max(120),
        confidence: z.number().min(0).max(1),
        rationale: z.string().max(1_000).default(''),
        evidenceIds: z.array(z.string().max(128)).max(50).default([]),
      }),
    )
    .max(20)
    .default([]),
  severityRecommendation: z
    .object({
      level: severitySchema,
      confidence: z.number().min(0).max(1),
      rationale: z.string().max(1_000).default(''),
      evidenceIds: z.array(z.string().max(128)).max(50).default([]),
    })
    .nullable()
    .optional(),
  rootCauses: z
    .array(
      z.object({
        hypothesis: z.string().max(500),
        confidence: z.number().min(0).max(1),
        rationale: z.string().max(1_000).default(''),
        evidenceIds: z.array(z.string().max(128)).max(50).default([]),
      }),
    )
    .max(10)
    .default([]),
  falsePositive: z
    .object({
      verdict: z.enum(['LIKELY_FALSE_POSITIVE', 'LIKELY_TRUE_POSITIVE', 'INCONCLUSIVE']),
      confidence: z.number().min(0).max(1),
      rationale: z.string().max(1_000).default(''),
      evidenceIds: z.array(z.string().max(128)).max(50).default([]),
    })
    .nullable()
    .optional(),
  recommendations: z.array(recommendationResultSchema).max(20).default([]),
  timeline: z
    .array(
      z.object({
        occurredAt: z.string().datetime({ offset: true }),
        title: z.string().max(240),
        description: z.string().max(1_000).default(''),
        evidenceIds: z.array(z.string().max(128)).max(50).default([]),
        significance: z.enum(['low', 'medium', 'high']).default('medium'),
      }),
    )
    .max(100)
    .default([]),
  evidence: z
    .array(
      z.object({
        id: z.string().max(128),
        kind: z.enum(['security_event', 'incident']).default('security_event'),
        description: z.string().max(500).default(''),
        occurredAt: z.string().datetime({ offset: true }).nullable().optional(),
        signal: z.string().max(120).default(''),
      }),
    )
    .max(500)
    .default([]),
  missingEvidence: z.array(z.string().max(500)).max(20).default([]),
  caveats: z.array(z.string().max(500)).max(20).default([]),
  injectionSignals: z.array(z.string().max(120)).max(20).default([]),
  redactionCount: z.number().int().min(0).default(0),
  simulated: z.boolean(),
  usage: z.object({
    inputTokens: z.number().int().min(0).default(0),
    outputTokens: z.number().int().min(0).default(0),
    totalTokens: z.number().int().min(0).default(0),
    costUsd: z.number().min(0).default(0),
    estimated: z.boolean().default(true),
    provider: z.string().max(64),
    model: z.string().max(128),
  }),
  generatedAt: z.string().datetime({ offset: true }),
});

export type AiAnalysisResult = z.infer<typeof aiAnalysisResultSchema>;
export type AiRecommendationResult = z.infer<typeof recommendationResultSchema>;
