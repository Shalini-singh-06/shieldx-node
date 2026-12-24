import { Injectable } from '@nestjs/common';
import { Prisma } from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, present, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type { CreateWebsiteInput, UpdateWebsiteInput, WebsiteQuery } from './dto/website.dto';

@Injectable()
export class WebsitesService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: WebsiteQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.WebsiteWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status } : {}),
        ...(query.protectionMode ? { protectionMode: query.protectionMode } : {}),
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { domain: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.website.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.website.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    assertValidId(websiteId);
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        include: {
          _count: {
            select: {
              domains: true,
              origins: true,
              wafRules: true,
              incidents: true,
            },
          },
        },
      });
      return presentValue(website, 'Website not found');
    });
  }

  async create(access: OrganizationAccess, auth: AuthContext, input: CreateWebsiteInput) {
    if (input.status === 'PROTECTED') {
      throw errors.conflict('Protection must be activated through the website onboarding workflow');
    }
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.website.findFirst({
        where: { organizationId: access.organizationId, domain: input.domain },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A website with this domain already exists');
      }
      const website = await tx.website.create({
        data: {
          organizationId: access.organizationId,
          name: input.name,
          domain: input.domain,
          status: input.status,
          protectionMode: input.protectionMode,
          environment: input.environment,
          region: input.region,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(tx, access, auth, 'website.created', 'website', website.id, {
        domain: website.domain,
      });
      return website;
    });
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    websiteId: string,
    input: UpdateWebsiteInput,
  ) {
    assertValidId(websiteId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
      });
      present(existing, 'Website not found');
      if (input.status === 'PROTECTED' && existing.onboardingState !== 'protected') {
        throw errors.conflict(
          'Protection must be activated through the website onboarding workflow',
        );
      }
      if (input.domain && input.domain !== existing.domain) {
        const duplicate = await tx.website.findFirst({
          where: {
            organizationId: access.organizationId,
            domain: input.domain,
            id: { not: websiteId },
          },
          select: { id: true },
        });
        if (duplicate) {
          throw errors.conflict('A website with this domain already exists');
        }
      }
      const website = await tx.website.update({
        where: { id: websiteId },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.domain === undefined ? {} : { domain: input.domain }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.protectionMode === undefined ? {} : { protectionMode: input.protectionMode }),
          ...(input.environment === undefined ? {} : { environment: input.environment }),
          ...(input.region === undefined ? {} : { region: input.region }),
        },
      });
      await this.recordAudit(tx, access, auth, 'website.updated', 'website', website.id, {
        fields: Object.keys(input),
      });
      return website;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, websiteId: string) {
    assertValidId(websiteId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.website.findFirst({
        where: { id: websiteId, organizationId: access.organizationId },
        select: { id: true, domain: true },
      });
      present(existing, 'Website not found');
      await this.recordAudit(tx, access, auth, 'website.deleted', 'website', websiteId, {
        domain: existing.domain,
      });
      await tx.website.delete({ where: { id: websiteId } });
      return { deleted: true };
    });
  }
}
