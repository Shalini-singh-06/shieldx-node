import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import type { AuthContext } from '../auth/auth.types';
import { OrganizationContextGuard } from '../auth/guards/organization-context.guard';
import {
  CurrentAuth,
  CurrentOrganization,
  RequirePermission,
} from '../common/decorators/auth.decorators';
import type { OrganizationAccess } from '../common/http/request.types';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { PermissionsGuard } from '../rbac/permissions.guard';
import { BillingService } from './billing.service';
import {
  createInvoiceSchema,
  createUsageSchema,
  invoiceQuerySchema,
  updateInvoiceSchema,
  updateSubscriptionSchema,
  usageQuerySchema,
  type CreateInvoiceInput,
  type CreateUsageInput,
  type InvoiceQuery,
  type UpdateInvoiceInput,
  type UpdateSubscriptionInput,
  type UsageQuery,
} from './dto/billing.dto';

@Controller('organizations/:orgId/billing')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class BillingController {
  constructor(private readonly billing: BillingService) {}

  @Get('summary')
  @RequirePermission('billing:read')
  summary(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.billing.summary(access, auth);
  }

  @Get('subscription')
  @RequirePermission('billing:read')
  subscription(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
  ) {
    return this.billing.subscription(access, auth);
  }

  @Patch('subscription')
  @RequirePermission('billing:write')
  updateSubscription(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(updateSubscriptionSchema)) input: UpdateSubscriptionInput,
  ) {
    return this.billing.updateSubscription(access, auth, input);
  }

  @Get('usage')
  @RequirePermission('billing:read')
  listUsage(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(usageQuerySchema)) query: UsageQuery,
  ) {
    return this.billing.listUsage(access, auth, query);
  }

  @Post('usage')
  @HttpCode(201)
  @RequirePermission('billing:write')
  createUsage(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createUsageSchema)) input: CreateUsageInput,
  ) {
    return this.billing.createUsage(access, auth, input);
  }

  @Delete('usage/:usageId')
  @RequirePermission('billing:write')
  removeUsage(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('usageId') usageId: string,
  ) {
    return this.billing.removeUsage(access, auth, usageId);
  }

  @Get('invoices')
  @RequirePermission('billing:read')
  listInvoices(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(invoiceQuerySchema)) query: InvoiceQuery,
  ) {
    return this.billing.listInvoices(access, auth, query);
  }

  @Get('invoices/:invoiceId')
  @RequirePermission('billing:read')
  getInvoice(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('invoiceId') invoiceId: string,
  ) {
    return this.billing.getInvoice(access, auth, invoiceId);
  }

  @Post('invoices')
  @HttpCode(201)
  @RequirePermission('billing:write')
  createInvoice(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createInvoiceSchema)) input: CreateInvoiceInput,
  ) {
    return this.billing.createInvoice(access, auth, input);
  }

  @Patch('invoices/:invoiceId')
  @RequirePermission('billing:write')
  updateInvoice(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('invoiceId') invoiceId: string,
    @Body(new ZodValidationPipe(updateInvoiceSchema)) input: UpdateInvoiceInput,
  ) {
    return this.billing.updateInvoice(access, auth, invoiceId, input);
  }

  @Delete('invoices/:invoiceId')
  @RequirePermission('billing:write')
  removeInvoice(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('invoiceId') invoiceId: string,
  ) {
    return this.billing.removeInvoice(access, auth, invoiceId);
  }
}
