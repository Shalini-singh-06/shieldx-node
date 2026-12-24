import {
  BotAction,
  EventSeverity,
  ThreatFeedStatus,
  ThreatIndicatorType,
} from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

export const botActionSchema = z.nativeEnum(BotAction);

export const botPolicyQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  action: botActionSchema.optional(),
  category: z.string().trim().max(64).optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const createBotPolicySchema = z.object({
  name: z.string().trim().min(2).max(160),
  description: z.string().trim().max(500).default(''),
  category: z.string().trim().min(1).max(64).default('automation'),
  action: botActionSchema.default(BotAction.CHALLENGE),
  userAgentPattern: z.string().trim().max(500).default(''),
  pathPattern: z.string().trim().max(500).default('*'),
  score: z.coerce.number().int().min(0).max(100).default(30),
  priority: z.coerce.number().int().min(0).max(100000).default(100),
  enabled: z.boolean().default(true),
  websiteId: uuidSchema.nullable().optional(),
});

export const updateBotPolicySchema = createBotPolicySchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const botSourceQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  category: z.string().trim().max(64).optional(),
  verified: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const ipRangeListSchema = z
  .array(z.string().trim().min(2).max(64))
  .max(200)
  .default([]);

export const createBotSourceSchema = z.object({
  name: z.string().trim().min(2).max(160),
  category: z.string().trim().max(64).default('unverified'),
  userAgentPattern: z.string().trim().max(500).default(''),
  ipRanges: ipRangeListSchema,
  verifyMode: z.enum(['published_ranges', 'none']).default('published_ranges'),
  action: botActionSchema.default(BotAction.ALLOW),
  reputation: z.coerce.number().int().min(0).max(100).default(50),
  verified: z.boolean().default(false),
  websiteId: uuidSchema.nullable().optional(),
});

export const updateBotSourceSchema = createBotSourceSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const botExceptionQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  matchType: z.string().trim().max(32).optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const botExceptionSchema = z.object({
  name: z.string().trim().min(2).max(160),
  matchType: z.enum(['IP', 'CIDR', 'ASN', 'USER_AGENT', 'PATH', 'DOMAIN']),
  value: z.string().trim().min(1).max(500),
  reason: z.string().trim().max(500).default(''),
  enabled: z.boolean().default(true),
  expiresAt: z.coerce.date().nullable().optional(),
  websiteId: uuidSchema.nullable().optional(),
});

export const updateBotExceptionSchema = botExceptionSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const threatFeedQuerySchema = listQuerySchema.extend({
  status: z.nativeEnum(ThreatFeedStatus).optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const createThreatFeedSchema = z.object({
  name: z.string().trim().min(2).max(160),
  provider: z.string().trim().max(120).default('simulated'),
  kind: z.string().trim().max(32).default('simulated'),
  description: z.string().trim().max(500).default(''),
  status: z.nativeEnum(ThreatFeedStatus).default(ThreatFeedStatus.ACTIVE),
  enabled: z.boolean().default(true),
  freshnessSeconds: z.coerce.number().int().min(60).max(2592000).default(86400),
  // This environment has no live provider integration. Feed data is always
  // cached/simulated unless an operator explicitly imports it.
  simulated: z.boolean().default(true),
});

export const updateThreatFeedSchema = createThreatFeedSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const threatIndicatorQuerySchema = listQuerySchema.extend({
  feedId: uuidSchema.optional(),
  type: z.nativeEnum(ThreatIndicatorType).optional(),
  severity: z.nativeEnum(EventSeverity).optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const createThreatIndicatorSchema = z.object({
  feedId: uuidSchema.nullable().optional(),
  type: z.nativeEnum(ThreatIndicatorType),
  value: z.string().trim().min(1).max(500),
  severity: z.nativeEnum(EventSeverity).default(EventSeverity.MEDIUM),
  confidence: z.coerce.number().int().min(0).max(100).default(50),
  source: z.string().trim().max(120).default('manual'),
  description: z.string().trim().max(500).default(''),
  enabled: z.boolean().default(true),
  expiresAt: z.coerce.date().nullable().optional(),
});

export const updateThreatIndicatorSchema = createThreatIndicatorSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const reputationQuerySchema = z.object({
  ip: z.string().trim().min(2).max(64),
  websiteId: uuidSchema.optional(),
});

export const investigationQuerySchema = z.object({
  ip: z.string().trim().min(2).max(64).optional(),
  requestId: z.string().trim().max(128).optional(),
  websiteId: uuidSchema.optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
});

export type BotPolicyQuery = z.infer<typeof botPolicyQuerySchema>;
export type CreateBotPolicyInput = z.infer<typeof createBotPolicySchema>;
export type UpdateBotPolicyInput = z.infer<typeof updateBotPolicySchema>;
export type BotSourceQuery = z.infer<typeof botSourceQuerySchema>;
export type CreateBotSourceInput = z.infer<typeof createBotSourceSchema>;
export type UpdateBotSourceInput = z.infer<typeof updateBotSourceSchema>;
export type BotExceptionQuery = z.infer<typeof botExceptionQuerySchema>;
export type CreateBotExceptionInput = z.infer<typeof botExceptionSchema>;
export type UpdateBotExceptionInput = z.infer<typeof updateBotExceptionSchema>;
export type ThreatFeedQuery = z.infer<typeof threatFeedQuerySchema>;
export type CreateThreatFeedInput = z.infer<typeof createThreatFeedSchema>;
export type UpdateThreatFeedInput = z.infer<typeof updateThreatFeedSchema>;
export type ThreatIndicatorQuery = z.infer<typeof threatIndicatorQuerySchema>;
export type CreateThreatIndicatorInput = z.infer<typeof createThreatIndicatorSchema>;
export type UpdateThreatIndicatorInput = z.infer<typeof updateThreatIndicatorSchema>;
export type ReputationQuery = z.infer<typeof reputationQuerySchema>;
export type InvestigationQuery = z.infer<typeof investigationQuerySchema>;
