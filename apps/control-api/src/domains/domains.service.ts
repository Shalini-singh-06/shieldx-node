import { randomBytes } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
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
  CertificateQuery,
  CreateCertificateInput,
  CreateDomainInput,
  DomainQuery,
  UpdateCertificateInput,
  UpdateDomainInput,
} from './dto/domain.dto';

@Injectable()
export class DomainsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async listDomains(access: OrganizationAccess, auth: AuthContext, query: DomainQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.DomainVerificationWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.search
          ? { domain: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.domainVerification.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.domainVerification.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async getDomain(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const domain = await tx.domainVerification.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      return presentValue(domain, 'Domain verification not found');
    });
  }

  async createDomain(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateDomainInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: input.websiteId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(website, 'Website not found');
      const duplicate = await tx.domainVerification.findFirst({
        where: { websiteId: input.websiteId, domain: input.domain },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('This domain is already registered for the website');
      }
      const record = await tx.domainVerification.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId,
          domain: input.domain,
          method: input.method,
          token: input.token ?? randomBytes(24).toString('hex'),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'domain.created',
        'domain_verification',
        record.id,
        { domain: record.domain, method: record.method },
      );
      return record;
    });
  }

  async updateDomain(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateDomainInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.domainVerification.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Domain verification not found');
      const record = await tx.domainVerification.update({
        where: { id },
        data: {
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.lastCheckedAt === undefined
            ? {}
            : { lastCheckedAt: input.lastCheckedAt }),
          ...(input.verifiedAt === undefined ? {} : { verifiedAt: input.verifiedAt }),
          ...(input.status === 'VERIFIED' && input.verifiedAt === undefined
            ? { verifiedAt: new Date() }
            : {}),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'domain.updated',
        'domain_verification',
        record.id,
        { status: record.status },
      );
      return record;
    });
  }

  async removeDomain(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.domainVerification.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, domain: true },
      });
      present(existing, 'Domain verification not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'domain.deleted',
        'domain_verification',
        id,
        { domain: existing.domain },
      );
      await tx.domainVerification.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async listCertificates(
    access: OrganizationAccess,
    auth: AuthContext,
    query: CertificateQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.SslCertificateWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.search
          ? { issuer: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.sslCertificate.findMany({
          where,
          orderBy: [{ expiresAt: 'asc' }, { id: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.sslCertificate.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createCertificate(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateCertificateInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: input.websiteId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(website, 'Website not found');
      const duplicate = await tx.sslCertificate.findFirst({
        where: {
          websiteId: input.websiteId,
          serialNumber: input.serialNumber,
        },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A certificate with this serial number already exists');
      }
      const record = await tx.sslCertificate.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId,
          issuer: input.issuer,
          serialNumber: input.serialNumber,
          issuedAt: input.issuedAt,
          expiresAt: input.expiresAt,
          status: input.status,
          autoRenew: input.autoRenew,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'certificate.created',
        'ssl_certificate',
        record.id,
        { issuer: record.issuer, expiresAt: record.expiresAt.toISOString() },
      );
      return record;
    });
  }

  async updateCertificate(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateCertificateInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.sslCertificate.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true },
      });
      present(existing, 'Certificate not found');
      const record = await tx.sslCertificate.update({
        where: { id },
        data: {
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt }),
          ...(input.autoRenew === undefined ? {} : { autoRenew: input.autoRenew }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'certificate.updated',
        'ssl_certificate',
        record.id,
        { fields: Object.keys(input) },
      );
      return record;
    });
  }

  async removeCertificate(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.sslCertificate.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true },
      });
      present(existing, 'Certificate not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'certificate.deleted',
        'ssl_certificate',
        id,
      );
      await tx.sslCertificate.delete({ where: { id } });
      return { deleted: true };
    });
  }
}
