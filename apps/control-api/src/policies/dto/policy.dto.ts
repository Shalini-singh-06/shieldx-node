import { EnvironmentType, PolicyMode, WafRuleAction } from '@shieldx/database';
import { z } from 'zod';
import { listQuerySchema, uuidSchema } from '../../common/tenancy/scoped.helpers';

const wafManagedRulesetSchema = z.literal('OWASP Core Rule Set');
const wafManagedRulesetVersionSchema = z.literal('4.0.0-embedded');

// Fields without defaults, used for partial updates and dry-run validation.
// Defaults belong only to creation: a PATCH that changes `mode` must not reset
// unrelated WAF settings to their create-time defaults.
const policyFieldShape = {
  name: z.string().trim().min(2).max(128),
  description: z.string().trim().max(500),
  mode: z.nativeEnum(PolicyMode),
  enabled: z.boolean(),
  environment: z.nativeEnum(EnvironmentType).nullable(),
  websiteId: uuidSchema.nullable(),
  wafEnabled: z.boolean(),
  wafParanoiaLevel: z.coerce.number().int().min(1).max(4),
  wafManagedRuleset: wafManagedRulesetSchema,
  wafManagedRulesetVersion: wafManagedRulesetVersionSchema,
  // Phase 8 traffic-abuse settings. Thresholds are reputation scores; the
  // gateway compares them against Redis counters and never against live data
  // the control plane has not published.
  trafficProtectionEnabled: z.boolean(),
  reputationChallengeScore: z.coerce.number().int().min(1).max(1000),
  reputationBlockScore: z.coerce.number().int().min(1).max(1000),
  reputationTtlSeconds: z.coerce.number().int().min(30).max(604800),
  challengeDifficulty: z.coerce.number().int().min(1).max(6),
  challengeTtlSeconds: z.coerce.number().int().min(60).max(86400),
};

export const createPolicySchema = z.object({
  ...policyFieldShape,
  description: policyFieldShape.description.default(''),
  mode: policyFieldShape.mode.default(PolicyMode.MONITOR),
  enabled: policyFieldShape.enabled.default(true),
  environment: policyFieldShape.environment.optional(),
  websiteId: policyFieldShape.websiteId.optional(),
  wafEnabled: policyFieldShape.wafEnabled.default(false),
  wafParanoiaLevel: policyFieldShape.wafParanoiaLevel.default(1),
  wafManagedRuleset: policyFieldShape.wafManagedRuleset.default('OWASP Core Rule Set'),
  wafManagedRulesetVersion: policyFieldShape.wafManagedRulesetVersion.default(
    '4.0.0-embedded',
  ),
  trafficProtectionEnabled: policyFieldShape.trafficProtectionEnabled.default(false),
  reputationChallengeScore: policyFieldShape.reputationChallengeScore.default(60),
  reputationBlockScore: policyFieldShape.reputationBlockScore.default(85),
  reputationTtlSeconds: policyFieldShape.reputationTtlSeconds.default(3600),
  challengeDifficulty: policyFieldShape.challengeDifficulty.default(3),
  challengeTtlSeconds: policyFieldShape.challengeTtlSeconds.default(900),
});

export const updatePolicySchema = z
  .object(policyFieldShape)
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const policyQuerySchema = listQuerySchema.extend({
  mode: z.nativeEnum(PolicyMode).optional(),
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
  websiteId: uuidSchema.optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
});

const policyOverridesSchema = z
  .object({
    rateLimit: z
      .object({
        enabled: z.boolean(),
        requestsPerMinute: z.coerce.number().int().min(1).max(100000).optional(),
      })
      .strict()
      .optional(),
    botProtection: z.object({ enabled: z.boolean() }).strict().optional(),
    apiProtection: z.object({ enabled: z.boolean() }).strict().optional(),
    ipAllowlist: z.array(z.string().trim().max(64)).max(100).optional(),
    ipBlocklist: z.array(z.string().trim().max(64)).max(100).optional(),
  })
  .strict();

export const assignPolicySchema = z.object({
  websiteId: uuidSchema,
  mode: z.nativeEnum(PolicyMode).nullable().optional(),
  enabled: z.boolean().default(true),
  overrides: policyOverridesSchema.default({}),
  note: z.string().trim().max(1000).default(''),
});

export const updateAssignmentSchema = z
  .object({
    mode: z.nativeEnum(PolicyMode).nullable().optional(),
    enabled: z.boolean().optional(),
    overrides: policyOverridesSchema.optional(),
    note: z.string().trim().max(1000).default(''),
  })
  .refine(
    (value) =>
      value.mode !== undefined ||
      value.enabled !== undefined ||
      value.overrides !== undefined,
    {
      message: 'At least one field must be provided',
    },
  );

export const promotePolicySchema = z
  .object({
    fromEnvironment: z.nativeEnum(EnvironmentType),
    toEnvironment: z.nativeEnum(EnvironmentType),
    targetWebsiteIds: z.array(uuidSchema).min(1).max(50),
    note: z.string().trim().max(1000).default(''),
  })
  .refine((value) => value.fromEnvironment !== value.toEnvironment, {
    message: 'Source and target environments must differ',
    path: ['toEnvironment'],
  })
  .refine((value) => value.toEnvironment === EnvironmentType.PRODUCTION, {
    message: 'Only promotion into PRODUCTION requires this approval workflow',
    path: ['toEnvironment'],
  });

export const approvalDecisionSchema = z.object({
  note: z.string().trim().max(1000).default(''),
});

export const approvalQuerySchema = listQuerySchema.extend({
  status: z.enum(['PENDING', 'APPROVED', 'REJECTED', 'CANCELLED']).optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
  policyId: uuidSchema.optional(),
});

export const assignmentQuerySchema = listQuerySchema.extend({
  websiteId: uuidSchema.optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
});

export const createPolicyRuleSchema = z.object({
  name: z.string().trim().min(2).max(160),
  expression: z.string().trim().min(1).max(4000),
  action: z.nativeEnum(WafRuleAction).default(WafRuleAction.BLOCK),
  priority: z.coerce.number().int().min(0).max(100000).default(100),
  enabled: z.boolean().default(true),
  wafRuleId: uuidSchema.nullable().optional(),
});

export const updatePolicyRuleSchema = createPolicyRuleSchema
  .partial()
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const policyRuleQuerySchema = listQuerySchema.extend({
  enabled: z.enum(['true', 'false']).transform((value) => value === 'true').optional(),
});

// An empty object validates the stored policy as-is.
export const policyValidationSchema = z.object(policyFieldShape).partial();

export type CreatePolicyInput = z.infer<typeof createPolicySchema>;
export type PolicyValidationInput = z.infer<typeof policyValidationSchema>;
export type UpdatePolicyInput = z.infer<typeof updatePolicySchema>;
export type PolicyQuery = z.infer<typeof policyQuerySchema>;
export type CreatePolicyRuleInput = z.infer<typeof createPolicyRuleSchema>;
export type UpdatePolicyRuleInput = z.infer<typeof updatePolicyRuleSchema>;
export type PolicyRuleQuery = z.infer<typeof policyRuleQuerySchema>;
export type AssignPolicyInput = z.infer<typeof assignPolicySchema>;
export type UpdateAssignmentInput = z.infer<typeof updateAssignmentSchema>;
export type PromotePolicyInput = z.infer<typeof promotePolicySchema>;
export type ApprovalDecisionInput = z.infer<typeof approvalDecisionSchema>;
export type ApprovalQuery = z.infer<typeof approvalQuerySchema>;
export type AssignmentQuery = z.infer<typeof assignmentQuerySchema>;
