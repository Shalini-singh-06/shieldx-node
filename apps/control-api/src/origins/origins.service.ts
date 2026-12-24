import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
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
import { UnsafeTargetError } from '../onboarding/ssrf';
import type {
  CreateOriginInput,
  OriginQuery,
  UpdateOriginInput,
} from './dto/origin.dto';
import {
  buildOriginTargetPolicy,
  validateOriginTarget,
  type OriginTargetPolicy,
  type ValidatedOriginTarget,
} from './origin-target';

const DEFAULT_ORIGIN_PORTS = [80, 443, 8080, 8443];

@Injectable()
export class OriginsService extends ScopedService {
  private readonly targetPolicy: OriginTargetPolicy;

  constructor(database: DatabaseService, config: ConfigService) {
    super(database);
    this.targetPolicy = buildOriginTargetPolicy({
      allowedPorts: config.get<number[]>('ORIGIN_ALLOWED_PORTS') ?? DEFAULT_ORIGIN_PORTS,
      allowPrivateHosts: config.get<string[]>('ORIGIN_ALLOW_PRIVATE_HOSTS') ?? [],
    });
  }

  private validateTarget(hostname: string, port: number): ValidatedOriginTarget {
    try {
      return validateOriginTarget(hostname, port, this.targetPolicy);
    } catch (error) {
      if (error instanceof UnsafeTargetError) {
        throw errors.validation({ hostname: error.reason });
      }
      throw error;
    }
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: OriginQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.OriginServerWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.health ? { health: query.health } : {}),
        ...(query.search
          ? { hostname: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.originServer.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.originServer.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const origin = await tx.originServer.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      return presentValue(origin, 'Origin server not found');
    });
  }

  async create(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateOriginInput,
  ) {
    const target = this.validateTarget(input.hostname, input.port);
    return this.run(access, auth, async (tx) => {
      const website = await tx.website.findFirst({
        where: { id: input.websiteId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(website, 'Website not found');
      const duplicate = await tx.originServer.findFirst({
        where: {
          websiteId: input.websiteId,
          hostname: target.hostname,
          port: target.port,
        },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('This origin server is already registered');
      }
      const origin = await tx.originServer.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId,
          hostname: target.hostname,
          port: target.port,
          protocol: input.protocol,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'origin.created',
        'origin_server',
        origin.id,
        {
          hostname: origin.hostname,
          port: origin.port,
          ...(target.allowlistedPrivateHost ? { privateOrigin: true } : {}),
        },
      );
      return origin;
    });
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateOriginInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.originServer.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Origin server not found');

      // Validate only when the network target changes: status/health updates
      // must keep working for legacy rows, while no new unsafe target can be
      // written (Phase 15 S-06).
      const target =
        input.hostname === undefined && input.port === undefined
          ? null
          : this.validateTarget(input.hostname ?? existing.hostname, input.port ?? existing.port);
      const origin = await tx.originServer.update({
        where: { id },
        data: {
          ...(target === null ? {} : { hostname: target.hostname, port: target.port }),
          ...(input.protocol === undefined ? {} : { protocol: input.protocol }),
          ...(input.health === undefined ? {} : { health: input.health }),
          ...(input.latencyMs === undefined ? {} : { latencyMs: input.latencyMs }),
          ...(input.lastCheckedAt === undefined
            ? {}
            : { lastCheckedAt: input.lastCheckedAt }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'origin.updated',
        'origin_server',
        origin.id,
        {
          fields: Object.keys(input),
          ...(target?.allowlistedPrivateHost ? { privateOrigin: true } : {}),
        },
      );
      return origin;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.originServer.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true },
      });
      present(existing, 'Origin server not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'origin.deleted',
        'origin_server',
        id,
      );
      await tx.originServer.delete({ where: { id } });
      return { deleted: true };
    });
  }
}
