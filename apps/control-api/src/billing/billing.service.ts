import { Injectable } from '@nestjs/common';
import {
  InvoiceStatus,
  Prisma,
  SubscriptionStatus,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
  presentValue,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type {
  CreateInvoiceInput,
  CreateUsageInput,
  InvoiceQuery,
  UpdateInvoiceInput,
  UpdateSubscriptionInput,
  UsageQuery,
} from './dto/billing.dto';

const DEFAULT_PERIOD_MS = 30 * 24 * 60 * 60 * 1000;

@Injectable()
export class BillingService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async subscription(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const existing = await tx.subscription.findUnique({
        where: { organizationId: access.organizationId },
      });
      if (existing) {
        return existing;
      }
      const organization = await tx.organization.findUnique({
        where: { id: access.organizationId },
        select: { plan: true, seats: true },
      });
      present(organization, 'Organization not found');
      return tx.subscription.create({
        data: {
          organizationId: access.organizationId,
          plan: organization.plan,
          seats: organization.seats,
          status: SubscriptionStatus.TRIALING,
          currentPeriodEnd: new Date(Date.now() + DEFAULT_PERIOD_MS),
        },
      });
    });
  }

  async updateSubscription(
    access: OrganizationAccess,
    auth: AuthContext,
    input: UpdateSubscriptionInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const existing = await tx.subscription.findUnique({
        where: { organizationId: access.organizationId },
      });
      const subscription = existing
        ? await tx.subscription.update({
            where: { organizationId: access.organizationId },
            data: {
              ...(input.plan === undefined ? {} : { plan: input.plan }),
              ...(input.status === undefined ? {} : { status: input.status }),
              ...(input.seats === undefined ? {} : { seats: input.seats }),
              ...(input.pricePerSeatCents === undefined
                ? {}
                : { pricePerSeatCents: input.pricePerSeatCents }),
              ...(input.currency === undefined ? {} : { currency: input.currency }),
              ...(input.currentPeriodStart === undefined
                ? {}
                : { currentPeriodStart: input.currentPeriodStart }),
              ...(input.currentPeriodEnd === undefined
                ? {}
                : { currentPeriodEnd: input.currentPeriodEnd }),
              ...(input.cancelAtPeriodEnd === undefined
                ? {}
                : { cancelAtPeriodEnd: input.cancelAtPeriodEnd }),
            },
          })
        : await tx.subscription.create({
            data: {
              organizationId: access.organizationId,
              plan: input.plan ?? 'Trial',
              status: input.status ?? SubscriptionStatus.TRIALING,
              seats: input.seats ?? 5,
              pricePerSeatCents: input.pricePerSeatCents ?? 0,
              currency: input.currency ?? 'USD',
              currentPeriodStart: input.currentPeriodStart ?? new Date(),
              currentPeriodEnd:
                input.currentPeriodEnd ?? new Date(Date.now() + DEFAULT_PERIOD_MS),
              cancelAtPeriodEnd: input.cancelAtPeriodEnd ?? false,
            },
          });
      await this.recordAudit(
        tx,
        access,
        auth,
        'billing.subscription_updated',
        'subscription',
        subscription.id,
        { fields: Object.keys(input) },
      );
      return subscription;
    });
  }

  async listUsage(access: OrganizationAccess, auth: AuthContext, query: UsageQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.UsageRecordWhereInput = {
        organizationId: access.organizationId,
        ...(query.metric ? { metric: query.metric } : {}),
        ...(query.from || query.to
          ? {
              periodStart: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? { metric: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.usageRecord.findMany({
          where,
          orderBy: [{ periodStart: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.usageRecord.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createUsage(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateUsageInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.usageRecord.findFirst({
        where: {
          organizationId: access.organizationId,
          metric: input.metric,
          periodStart: input.periodStart,
        },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A usage record already exists for this metric and period');
      }
      const record = await tx.usageRecord.create({
        data: {
          organizationId: access.organizationId,
          metric: input.metric,
          quantity: input.quantity,
          periodStart: input.periodStart,
          periodEnd: input.periodEnd,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'billing.usage_created',
        'usage_record',
        record.id,
        { metric: record.metric, quantity: record.quantity },
      );
      return record;
    });
  }

  async removeUsage(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.usageRecord.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, metric: true },
      });
      present(existing, 'Usage record not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'billing.usage_deleted',
        'usage_record',
        id,
        { metric: existing.metric },
      );
      await tx.usageRecord.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async listInvoices(access: OrganizationAccess, auth: AuthContext, query: InvoiceQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.InvoiceWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status } : {}),
        ...(query.from || query.to
          ? {
              issuedAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? { number: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.invoice.findMany({
          where,
          orderBy: [{ issuedAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.invoice.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async getInvoice(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const invoice = await tx.invoice.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      return presentValue(invoice, 'Invoice not found');
    });
  }

  async createInvoice(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateInvoiceInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.invoice.findFirst({
        where: { organizationId: access.organizationId, number: input.number },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('An invoice with this number already exists');
      }
      const invoice = await tx.invoice.create({
        data: {
          organizationId: access.organizationId,
          number: input.number,
          amountCents: input.amountCents,
          currency: input.currency,
          status: input.status,
          issuedAt: input.issuedAt ?? new Date(),
          dueAt: input.dueAt ?? null,
          paidAt:
            input.paidAt ??
            (input.status === InvoiceStatus.PAID ? new Date() : null),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'billing.invoice_created',
        'invoice',
        invoice.id,
        { number: invoice.number, amountCents: invoice.amountCents },
      );
      return invoice;
    });
  }

  async updateInvoice(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateInvoiceInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.invoice.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Invoice not found');
      if (input.number && input.number !== existing.number) {
        const duplicate = await tx.invoice.findFirst({
          where: {
            organizationId: access.organizationId,
            number: input.number,
            id: { not: id },
          },
          select: { id: true },
        });
        if (duplicate) {
          throw errors.conflict('An invoice with this number already exists');
        }
      }
      const paidAt =
        input.paidAt === undefined
          ? input.status === InvoiceStatus.PAID && existing.paidAt === null
            ? new Date()
            : existing.paidAt
          : input.paidAt;
      const invoice = await tx.invoice.update({
        where: { id },
        data: {
          ...(input.number === undefined ? {} : { number: input.number }),
          ...(input.amountCents === undefined
            ? {}
            : { amountCents: input.amountCents }),
          ...(input.currency === undefined ? {} : { currency: input.currency }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.issuedAt === undefined ? {} : { issuedAt: input.issuedAt }),
          ...(input.dueAt === undefined ? {} : { dueAt: input.dueAt }),
          ...(input.status === undefined && input.paidAt === undefined
            ? {}
            : { paidAt }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'billing.invoice_updated',
        'invoice',
        invoice.id,
        { fields: Object.keys(input) },
      );
      return invoice;
    });
  }

  async removeInvoice(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.invoice.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, number: true },
      });
      present(existing, 'Invoice not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'billing.invoice_deleted',
        'invoice',
        id,
        { number: existing.number },
      );
      await tx.invoice.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async summary(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const [subscription, usage, invoices] = await Promise.all([
        tx.subscription.findUnique({
          where: { organizationId: access.organizationId },
        }),
        tx.usageRecord.aggregate({
          where: { organizationId: access.organizationId },
          _sum: { quantity: true },
          _count: { _all: true },
        }),
        tx.invoice.groupBy({
          by: ['status'],
          where: { organizationId: access.organizationId },
          _sum: { amountCents: true },
          _count: { _all: true },
        }),
      ]);
      return {
        subscription,
        usage: {
          records: usage._count._all,
          totalQuantity: usage._sum.quantity ?? 0,
        },
        invoices: invoices.map((row) => ({
          status: row.status,
          count: row._count._all,
          amountCents: row._sum.amountCents ?? 0,
        })),
        note: 'Billing figures are derived from records stored for this organization; no external payment processor is contacted.',
      };
    });
  }
}
