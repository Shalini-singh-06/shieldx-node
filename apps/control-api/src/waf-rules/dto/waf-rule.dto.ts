import {
  IpActionType,
  RateLimitScope,
  TrafficAction,
  WafRuleAction,
} from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';
import {
  normalizeAddress,
  overlapsProtectedInfrastructure,
} from '../abuse-validation';

export const wafConditionSchema = z.object({
  variable: z.string().trim().min(1).max(120),
  operator: z.string().trim().min(1).max(40),
  pattern: z.string().max(2048).default(''),
});

export const wafSeveritySchema = z.enum(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

export const wafCategorySchema = z.enum([
  'sqli',
  'xss',
  'path_traversal',
  'command_injection',
  'lfi',
  'rfi',
  'protocol_anomaly',
  'suspicious',
  'custom',
]);

const wafRuleKeySchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9._:-]{1,64}$/, 'Use 1-64 letters, digits, dot, underscore, colon or dash');

export const createWafRuleSchema = z
  .object({
    // Omit ruleKey to have the API generate a stable one. It is never derived
    // from user-controlled text.
    ruleKey: wafRuleKeySchema.optional(),
    name: z.string().trim().min(2).max(160),
    description: z.string().trim().max(500).default(''),
    category: wafCategorySchema.default('custom'),
    severity: wafSeveritySchema.default('MEDIUM'),
    version: z.coerce.number().int().min(1).max(1_000_000).default(1),
    conditions: z.array(wafConditionSchema).min(1).max(10).optional(),
    // Legacy single-pattern field. When conditions are omitted it is converted
    // into one structured ARGS condition.
    pattern: z.string().trim().min(1).max(2048).optional(),
    action: z.nativeEnum(WafRuleAction).default(WafRuleAction.BLOCK),
    priority: z.coerce.number().int().min(0).max(100000).default(100),
    enabled: z.boolean().default(true),
    websiteId: uuidSchema.nullable().optional(),
  })
  .refine((value) => (value.conditions?.length ?? 0) > 0 || Boolean(value.pattern), {
    message: 'Provide structured conditions or a legacy pattern',
    path: ['conditions'],
  });

export const updateWafRuleSchema = z
  .object({
    ruleKey: wafRuleKeySchema.optional(),
    name: z.string().trim().min(2).max(160).optional(),
    description: z.string().trim().max(500).optional(),
    category: wafCategorySchema.optional(),
    severity: wafSeveritySchema.optional(),
    version: z.coerce.number().int().min(1).max(1_000_000).optional(),
    conditions: z.array(wafConditionSchema).min(1).max(10).optional(),
    pattern: z.string().trim().min(1).max(2048).optional(),
    action: z.nativeEnum(WafRuleAction).optional(),
    priority: z.coerce.number().int().min(0).max(100000).optional(),
    enabled: z.boolean().optional(),
    websiteId: uuidSchema.nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const wafRuleQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  action: z.nativeEnum(WafRuleAction).optional(),
  category: wafCategorySchema.optional(),
  severity: wafSeveritySchema.optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const wafRuleTestSchema = z.object({
  mode: z.enum(['MONITOR', 'SIMULATE', 'ENFORCE']).default('SIMULATE'),
  paranoiaLevel: z.coerce.number().int().min(1).max(4).default(1),
  ruleId: uuidSchema.optional(),
  rule: createWafRuleSchema.optional(),
  request: z.object({
    method: z.string().trim().max(16).default('GET'),
    uri: z.string().max(2048).default('/'),
    headers: z.record(z.string(), z.string().max(256)).default({}),
    body: z.string().max(64 * 1024).default(''),
    clientIp: z.string().trim().max(64).default('127.0.0.1'),
  }),
});

export const createWafFalsePositiveSchema = z.object({
  ruleId: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9._:-]{1,64}$/, 'Use a CRS rule id or a customer rule key'),
  pathPrefix: z
    .string()
    .trim()
    .max(512)
    .refine((value) => value === '' || value.startsWith('/'), {
      message: 'Path prefix must start with /',
    })
    .default(''),
  reason: z.string().trim().max(500).default(''),
  websiteId: uuidSchema.nullable().optional(),
  enabled: z.boolean().default(true),
});

export const updateWafFalsePositiveSchema = z
  .object({
    pathPrefix: z
      .string()
      .trim()
      .max(512)
      .refine((value) => value === '' || value.startsWith('/'), {
        message: 'Path prefix must start with /',
      })
      .optional(),
    reason: z.string().trim().max(500).optional(),
    websiteId: uuidSchema.nullable().optional(),
    enabled: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const wafFalsePositiveQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  ruleId: z.string().trim().max(64).optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const ipValueSchema = z
  .string()
  .trim()
  .min(2)
  .max(64)
  .refine((value) => normalizeAddress(value) !== null, {
    message: 'Use a valid IPv4/IPv6 address or CIDR block',
  });

export const trafficActionSchema = z.nativeEnum(TrafficAction);

const keySourcePattern = /^(?:header:[A-Za-z0-9._-]{1,80}|cookie:[A-Za-z0-9._-]{1,80}|bearer)?$/;

function actionFromLegacyType(type: IpActionType): TrafficAction {
  switch (type) {
    case IpActionType.ALLOW:
      return TrafficAction.ALLOW;
    case IpActionType.MONITOR:
      return TrafficAction.LOG;
    default:
      return TrafficAction.BLOCK;
  }
}

function legacyTypeFromAction(action: TrafficAction): IpActionType {
  switch (action) {
    case TrafficAction.ALLOW:
      return IpActionType.ALLOW;
    case TrafficAction.LOG:
      return IpActionType.MONITOR;
    default:
      return IpActionType.BLOCK;
  }
}

function isBlockingAction(action: TrafficAction): boolean {
  return action === TrafficAction.BLOCK || action === TrafficAction.TEMPORARY_BLOCK;
}

function denyRangeRefinement(
  value: { action?: TrafficAction; type?: IpActionType; value?: string },
  context: z.RefinementCtx,
): void {
  if (!value.value) {
    return;
  }
  const action = value.action ?? (value.type ? actionFromLegacyType(value.type) : undefined);
  if (action && isBlockingAction(action) && overlapsProtectedInfrastructure(value.value)) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['value'],
      message:
        'This range belongs to protected infrastructure (loopback, private, link-local or carrier NAT). Use an allow entry or add a trusted infrastructure exemption instead.',
    });
  }
}

export const createIpListSchema = z
  .object({
    value: ipValueSchema,
    // Phase 4 compatibility: type is still accepted and mirrored into action.
    type: z.nativeEnum(IpActionType).optional(),
    action: trafficActionSchema.optional(),
    websiteId: uuidSchema.nullable().optional(),
    reason: z.string().trim().max(500).default(''),
    expiresAt: z.coerce.date().nullable().optional(),
  })
  .transform((value) => {
    const action = value.action ?? actionFromLegacyType(value.type ?? IpActionType.BLOCK);
    return {
      ...value,
      action,
      type: legacyTypeFromAction(action),
    };
  })
  .superRefine(denyRangeRefinement);

export const updateIpListSchema = z
  .object({
    type: z.nativeEnum(IpActionType).optional(),
    action: trafficActionSchema.optional(),
    websiteId: uuidSchema.nullable().optional(),
    reason: z.string().trim().max(500).optional(),
    expiresAt: z.coerce.date().nullable().optional(),
  })
  .transform((value) => {
    if (value.action === undefined && value.type === undefined) {
      return value;
    }
    const action = value.action ?? actionFromLegacyType(value.type as IpActionType);
    return { ...value, action, type: legacyTypeFromAction(action) };
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const ipListQuerySchema = listQuerySchema.extend({
  type: z.nativeEnum(IpActionType).optional(),
  action: trafficActionSchema.optional(),
  websiteId: uuidSchema.optional(),
});

export const rateLimitBaseShape = {
  name: z.string().trim().min(2).max(160),
  websiteId: uuidSchema.nullable().optional(),
  pathPattern: z
    .string()
    .trim()
    .min(1)
    .max(500)
    .refine((value) => value === '*' || value.startsWith('/'), {
      message: 'Path pattern must be * or start with /',
    }),
  scope: z.nativeEnum(RateLimitScope),
  keySource: z
    .string()
    .trim()
    .max(120)
    .refine((value) => keySourcePattern.test(value), {
      message: 'Use header:<name>, cookie:<name>, bearer, or leave empty',
    }),
  threshold: z.coerce.number().int().min(1).max(1_000_000),
  windowSeconds: z.coerce.number().int().min(1).max(86_400),
  action: trafficActionSchema,
  temporaryBlockSeconds: z.coerce.number().int().min(1).max(86_400),
  priority: z.coerce.number().int().min(0).max(100_000),
  enabled: z.boolean(),
} as const;

// Defaults live only on create. A PATCH must not reset omitted fields (for
// example scope back to IP) just because the create schema defines defaults.
export const rateLimitObjectSchema = z.object({
  ...rateLimitBaseShape,
  pathPattern: rateLimitBaseShape.pathPattern.default('*'),
  scope: rateLimitBaseShape.scope.default(RateLimitScope.IP),
  keySource: rateLimitBaseShape.keySource.default(''),
  threshold: rateLimitBaseShape.threshold.default(100),
  windowSeconds: rateLimitBaseShape.windowSeconds.default(60),
  action: rateLimitBaseShape.action.default(TrafficAction.CHALLENGE),
  temporaryBlockSeconds: rateLimitBaseShape.temporaryBlockSeconds.default(300),
  priority: rateLimitBaseShape.priority.default(100),
  enabled: rateLimitBaseShape.enabled.default(true),
});

export const createRateLimitSchema = rateLimitObjectSchema.superRefine((value, context) => {
  if (
    (value.scope === RateLimitScope.USER || value.scope === RateLimitScope.API_KEY) &&
    value.keySource === ''
  ) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['keySource'],
      message: 'USER and API_KEY scopes require an identity source',
    });
  }
});

export const updateRateLimitSchema = z
  .object(rateLimitBaseShape)
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const rateLimitQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
  action: trafficActionSchema.optional(),
  scope: z.nativeEnum(RateLimitScope).optional(),
});

export const createTemporaryBlockSchema = z
  .object({
    value: ipValueSchema,
    websiteId: uuidSchema.nullable().optional(),
    reason: z.string().trim().max(500).default(''),
    durationSeconds: z.coerce.number().int().min(30).max(86_400).optional(),
    expiresAt: z.coerce.date().optional(),
  })
  .refine((value) => value.expiresAt !== undefined || value.durationSeconds !== undefined, {
    message: 'Provide expiresAt or durationSeconds',
    path: ['expiresAt'],
  })
  .superRefine(denyRangeRefinement);

export const temporaryBlockQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  active: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

export const ipMetadataBaseShape = {
  cidr: ipValueSchema,
  asn: z
    .string()
    .trim()
    .max(32)
    .refine((value) => value === '' || /^[A-Za-z0-9-]+$/.test(value), {
      message: 'ASN must contain letters, digits or dash',
    }),
  asnOrganization: z.string().trim().max(200),
  country: z.string().trim().max(80),
  countryCode: z
    .string()
    .trim()
    .max(8)
    .transform((value) => value.toUpperCase()),
  region: z.string().trim().max(100),
  city: z.string().trim().max(100),
  // Phase 8 ships no commercial GeoIP database. Rows default to simulated and
  // the gateway exposes that flag in events and health output.
  simulated: z.boolean(),
} as const;

export const createIpMetadataSchema = z.object({
  ...ipMetadataBaseShape,
  asn: ipMetadataBaseShape.asn.default(''),
  asnOrganization: ipMetadataBaseShape.asnOrganization.default(''),
  country: ipMetadataBaseShape.country.default(''),
  countryCode: ipMetadataBaseShape.countryCode.default(''),
  region: ipMetadataBaseShape.region.default(''),
  city: ipMetadataBaseShape.city.default(''),
  simulated: ipMetadataBaseShape.simulated.default(true),
});

// As with rate limits, PATCH must not re-apply create defaults and wipe fields
// the client did not send.
export const updateIpMetadataSchema = z
  .object(ipMetadataBaseShape)
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const ipMetadataQuerySchema = listQuerySchema.extend({
  search: z.string().trim().max(120).optional(),
});

export const abuseRollbackSchema = z.object({
  auditId: uuidSchema,
});

export type CreateWafRuleInput = z.infer<typeof createWafRuleSchema>;
export type UpdateWafRuleInput = z.infer<typeof updateWafRuleSchema>;
export type WafRuleQuery = z.infer<typeof wafRuleQuerySchema>;
export type WafRuleTestInput = z.infer<typeof wafRuleTestSchema>;
export type CreateWafFalsePositiveInput = z.infer<typeof createWafFalsePositiveSchema>;
export type UpdateWafFalsePositiveInput = z.infer<typeof updateWafFalsePositiveSchema>;
export type WafFalsePositiveQuery = z.infer<typeof wafFalsePositiveQuerySchema>;
export type CreateIpListInput = z.infer<typeof createIpListSchema>;
export type UpdateIpListInput = z.infer<typeof updateIpListSchema>;
export type IpListQuery = z.infer<typeof ipListQuerySchema>;
export type CreateRateLimitInput = z.infer<typeof createRateLimitSchema>;
export type UpdateRateLimitInput = z.infer<typeof updateRateLimitSchema>;
export type RateLimitQuery = z.infer<typeof rateLimitQuerySchema>;
export type CreateTemporaryBlockInput = z.infer<typeof createTemporaryBlockSchema>;
export type TemporaryBlockQuery = z.infer<typeof temporaryBlockQuerySchema>;
export type CreateIpMetadataInput = z.infer<typeof createIpMetadataSchema>;
export type UpdateIpMetadataInput = z.infer<typeof updateIpMetadataSchema>;
export type IpMetadataQuery = z.infer<typeof ipMetadataQuerySchema>;
export type AbuseRollbackInput = z.infer<typeof abuseRollbackSchema>;
