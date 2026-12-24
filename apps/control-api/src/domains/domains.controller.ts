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
import {
  certificateQuerySchema,
  createCertificateSchema,
  createDomainSchema,
  domainQuerySchema,
  updateCertificateSchema,
  updateDomainSchema,
  type CertificateQuery,
  type CreateCertificateInput,
  type CreateDomainInput,
  type DomainQuery,
  type UpdateCertificateInput,
  type UpdateDomainInput,
} from './dto/domain.dto';
import { DomainsService } from './domains.service';

@Controller('organizations/:orgId/domains')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class DomainsController {
  constructor(private readonly domains: DomainsService) {}

  @Get()
  @RequirePermission('domain:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(domainQuerySchema)) query: DomainQuery,
  ) {
    return this.domains.listDomains(access, auth, query);
  }

  @Get(':domainId')
  @RequirePermission('domain:read')
  get(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('domainId') domainId: string,
  ) {
    return this.domains.getDomain(access, auth, domainId);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('domain:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createDomainSchema)) input: CreateDomainInput,
  ) {
    return this.domains.createDomain(access, auth, input);
  }

  @Patch(':domainId')
  @RequirePermission('domain:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('domainId') domainId: string,
    @Body(new ZodValidationPipe(updateDomainSchema)) input: UpdateDomainInput,
  ) {
    return this.domains.updateDomain(access, auth, domainId, input);
  }

  @Delete(':domainId')
  @RequirePermission('domain:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('domainId') domainId: string,
  ) {
    return this.domains.removeDomain(access, auth, domainId);
  }
}

@Controller('organizations/:orgId/certificates')
@UseGuards(OrganizationContextGuard, PermissionsGuard)
export class CertificatesController {
  constructor(private readonly domains: DomainsService) {}

  @Get()
  @RequirePermission('domain:read')
  list(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Query(new ZodValidationPipe(certificateQuerySchema)) query: CertificateQuery,
  ) {
    return this.domains.listCertificates(access, auth, query);
  }

  @Post()
  @HttpCode(201)
  @RequirePermission('domain:write')
  create(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Body(new ZodValidationPipe(createCertificateSchema)) input: CreateCertificateInput,
  ) {
    return this.domains.createCertificate(access, auth, input);
  }

  @Patch(':certificateId')
  @RequirePermission('domain:write')
  update(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('certificateId') certificateId: string,
    @Body(new ZodValidationPipe(updateCertificateSchema)) input: UpdateCertificateInput,
  ) {
    return this.domains.updateCertificate(access, auth, certificateId, input);
  }

  @Delete(':certificateId')
  @RequirePermission('domain:write')
  remove(
    @CurrentAuth() auth: AuthContext,
    @CurrentOrganization() access: OrganizationAccess,
    @Param('certificateId') certificateId: string,
  ) {
    return this.domains.removeCertificate(access, auth, certificateId);
  }
}
