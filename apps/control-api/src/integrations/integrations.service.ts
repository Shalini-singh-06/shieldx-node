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
  CreateIntegrationInput,
  IntegrationQuery,
  UpdateIntegrationInput,
} from './dto/integration.dto';

@Injectable()
export class IntegrationsService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(
    access: OrganizationAccess,
    auth: AuthContext,
    query: IntegrationQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.IntegrationWhereInput = {
        organizationId: access.organizationId,
        ...(query.provider ? { provider: query.provider } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.search
          ? { name: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.integration.findMany({
          where,
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.integration.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const integration = await tx.integration.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      return presentValue(integration, 'Integration not found');
    });
  }

  async create(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateIntegrationInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.integration.findFirst({
        where: {
          organizationId: access.organizationId,
          provider: input.provider,
        },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('An integration for this provider already exists');
      }
      const integration = await tx.integration.create({
        data: {
          organizationId: access.organizationId,
          provider: input.provider,
          name: input.name,
          status: input.status,
          config: input.config as Prisma.InputJsonValue,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'integration.created',
        'integration',
        integration.id,
        { provider: integration.provider },
      );
      return integration;
    });
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateIntegrationInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.integration.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true },
      });
      present(existing, 'Integration not found');
      const integration = await tx.integration.update({
        where: { id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.config === undefined
            ? {}
            : { config: input.config as Prisma.InputJsonValue }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'integration.updated',
        'integration',
        integration.id,
        { fields: Object.keys(input) },
      );
      return integration;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.integration.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, provider: true },
      });
      present(existing, 'Integration not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'integration.deleted',
        'integration',
        id,
        { provider: existing.provider },
      );
      await tx.integration.delete({ where: { id } });
      return { deleted: true };
    });
  }
}
