import { InvoiceStatus, SubscriptionStatus } from '@shieldx/database';
import { z } from 'zod';
import {
  dateRangeShape,
  listQuerySchema,
  uuidSchema,
} from '../../common/tenancy/scoped.helpers';

const planSchema = z.string().trim().min(1).max(64);
const currencySchema = z.string().trim().toUpperCase().length(3);

export const updateSubscriptionSchema = z
  .object({
    plan: planSchema.optional(),
    status: z.nativeEnum(SubscriptionStatus).optional(),
    seats: z.coerce.number().int().min(1).max(100_000).optional(),
    pricePerSeatCents: z.coerce.number().int().min(0).max(100_000_000).optional(),
    currency: currencySchema.optional(),
    currentPeriodStart: z.coerce.date().optional(),
    currentPeriodEnd: z.coerce.date().optional(),
    cancelAtPeriodEnd: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  })
  .refine(
    (value) =>
      value.currentPeriodStart === undefined ||
      value.currentPeriodEnd === undefined ||
      value.currentPeriodStart.getTime() <= value.currentPeriodEnd.getTime(),
    { message: 'currentPeriodStart must be before currentPeriodEnd' },
  );

export const usageQuerySchema = listQuerySchema
  .extend({
    metric: z.string().trim().max(64).optional(),
    ...dateRangeShape(),
  })
  .refine(
    (value) =>
      value.from === undefined ||
      value.to === undefined ||
      value.from.getTime() <= value.to.getTime(),
    { message: 'from must be before to', path: ['from'] },
  );

export const createUsageSchema = z
  .object({
    metric: z.string().trim().min(1).max(64),
    quantity: z.coerce.number().int().min(0).max(1_000_000_000),
    periodStart: z.coerce.date(),
    periodEnd: z.coerce.date(),
  })
  .refine((value) => value.periodStart.getTime() <= value.periodEnd.getTime(), {
    message: 'periodStart must be before periodEnd',
  });

export const invoiceQuerySchema = listQuerySchema.extend({
  status: z.nativeEnum(InvoiceStatus).optional(),
  ...dateRangeShape(),
});

export const createInvoiceSchema = z
  .object({
    number: z.string().trim().min(1).max(64),
    amountCents: z.coerce.number().int().min(0).max(1_000_000_000),
    currency: currencySchema.default('USD'),
    status: z.nativeEnum(InvoiceStatus).default(InvoiceStatus.DUE),
    issuedAt: z.coerce.date().optional(),
    dueAt: z.coerce.date().nullable().optional(),
    paidAt: z.coerce.date().nullable().optional(),
  })
  .refine(
    (value) =>
      value.dueAt == null ||
      value.issuedAt == null ||
      value.dueAt.getTime() >= value.issuedAt.getTime(),
    { message: 'dueAt must not be before issuedAt', path: ['dueAt'] },
  );

export const updateInvoiceSchema = z
  .object({
    number: z.string().trim().min(1).max(64).optional(),
    amountCents: z.coerce.number().int().min(0).max(1_000_000_000).optional(),
    currency: currencySchema.optional(),
    status: z.nativeEnum(InvoiceStatus).optional(),
    issuedAt: z.coerce.date().optional(),
    dueAt: z.coerce.date().nullable().optional(),
    paidAt: z.coerce.date().nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'At least one field must be provided',
  });

export const billingTargetSchema = z.object({
  invoiceId: uuidSchema.optional(),
});

export type UpdateSubscriptionInput = z.infer<typeof updateSubscriptionSchema>;
export type UsageQuery = z.infer<typeof usageQuerySchema>;
export type CreateUsageInput = z.infer<typeof createUsageSchema>;
export type InvoiceQuery = z.infer<typeof invoiceQuerySchema>;
export type CreateInvoiceInput = z.infer<typeof createInvoiceSchema>;
export type UpdateInvoiceInput = z.infer<typeof updateInvoiceSchema>;
