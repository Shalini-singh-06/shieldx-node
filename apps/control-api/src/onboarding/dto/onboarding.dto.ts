import { OriginAuthType } from '@shieldx/database';
import { z } from 'zod';
import { uuidSchema } from '../../common/tenancy/scoped.helpers';

export const onboardingDomainSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(320)
  .regex(
    /^(?=.{3,320}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
    'Enter a valid domain name',
  );

const hostnameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(255)
  .regex(/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/, 'Enter a valid hostname');

export const configureOriginSchema = z
  .object({
    label: z.string().trim().min(1).max(160).default('Primary origin'),
    hostname: hostnameSchema,
    port: z.coerce.number().int().min(1).max(65535).default(443),
    protocol: z.enum(['http', 'https']).default('https'),
    tlsVerify: z.boolean().default(true),
    tlsServerName: hostnameSchema.optional(),
    authType: z.nativeEnum(OriginAuthType).default(OriginAuthType.none),
    username: z.string().trim().min(1).max(320).optional(),
    password: z.string().min(1).max(512).optional(),
    token: z.string().min(1).max(2048).optional(),
  })
  .superRefine((value, context) => {
    if (value.authType === OriginAuthType.basic) {
      if (!value.username) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['username'],
          message: 'Username is required for basic origin authentication',
        });
      }
      if (!value.password) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['password'],
          message: 'Password is required for basic origin authentication',
        });
      }
    }
    if (value.authType === OriginAuthType.bearer && !value.token) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['token'],
        message: 'Token is required for bearer origin authentication',
      });
    }
  });

export const verifyDomainSchema = z.object({
  domainId: uuidSchema.optional(),
});

export const addDomainSchema = z.object({
  domain: onboardingDomainSchema,
  method: z.enum(['TXT', 'CNAME']).default('TXT'),
});

export const emptySchema = z.object({});

export type ConfigureOriginInput = z.infer<typeof configureOriginSchema>;
export type VerifyDomainInput = z.infer<typeof verifyDomainSchema>;
export type AddDomainInput = z.infer<typeof addDomainSchema>;
