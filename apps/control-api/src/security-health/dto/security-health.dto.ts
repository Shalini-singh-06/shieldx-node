import {
  EnvironmentType,
  SecurityPosture,
  SecurityScoreCategoryKey,
} from '@shieldx/database';
import { z } from 'zod';
import { uuidSchema } from '../../common/tenancy/scoped.helpers';

const scopeShape = {
  websiteId: uuidSchema.optional(),
  environment: z.nativeEnum(EnvironmentType).optional(),
};

export const securityHealthOverviewQuerySchema = z
  .object(scopeShape)
  .refine((value) => !(value.websiteId && value.environment), {
    message: 'Choose either a website or an environment, not both',
    path: ['websiteId'],
  });

export const securityHealthHistoryQuerySchema = z
  .object({
    ...scopeShape,
    days: z.coerce.number().int().min(1).max(365).default(30),
    from: z.coerce.date().optional(),
    to: z.coerce.date().optional(),
  })
  .refine((value) => !(value.websiteId && value.environment), {
    message: 'Choose either a website or an environment, not both',
    path: ['websiteId'],
  })
  .refine((value) => !value.from || !value.to || value.from <= value.to, {
    message: '`from` must be before `to`',
    path: ['from'],
  });

export const securityHealthFactorsQuerySchema = z.object({
  ...scopeShape,
  category: z.nativeEnum(SecurityScoreCategoryKey).optional(),
});

export const securityHealthRecommendationsQuerySchema = z.object({
  ...scopeShape,
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

// An empty body is valid: recalculation defaults to the organization scope.
export const securityHealthRecalculateSchema = z.object(scopeShape).default({});

const weightValue = z.number().int().min(0).max(100);

export const securityHealthConfigUpdateSchema = z
  .object({
    weights: z
      .object({
        [SecurityScoreCategoryKey.WEBSITE_PROTECTION]: weightValue.optional(),
        [SecurityScoreCategoryKey.API_SECURITY]: weightValue.optional(),
        [SecurityScoreCategoryKey.CLOUD_COMPLIANCE]: weightValue.optional(),
        [SecurityScoreCategoryKey.INCIDENT_MANAGEMENT]: weightValue.optional(),
      })
      .refine((value) => Object.keys(value).length > 0, {
        message: 'Provide at least one category weight',
      })
      .optional(),
    thresholds: z
      .array(
        z.object({
          posture: z.nativeEnum(SecurityPosture),
          minimumScore: z.number().min(0).max(100),
        }),
      )
      .min(2)
      .max(10)
      .optional(),
    minimumCoverage: z.number().min(0).max(100).optional(),
    freshnessDays: z.number().int().min(1).max(365).optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one configuration field must be provided',
  });

export type SecurityHealthOverviewQuery = z.infer<typeof securityHealthOverviewQuerySchema>;
export type SecurityHealthHistoryQuery = z.infer<typeof securityHealthHistoryQuerySchema>;
export type SecurityHealthFactorsQuery = z.infer<typeof securityHealthFactorsQuerySchema>;
export type SecurityHealthRecommendationsQuery = z.infer<
  typeof securityHealthRecommendationsQuerySchema
>;
export type SecurityHealthConfigUpdateInput = z.infer<
  typeof securityHealthConfigUpdateSchema
>;
