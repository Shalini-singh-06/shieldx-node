import { Injectable } from '@nestjs/common';
import {
  ApiChangeConfidence,
  ApiChangeType,
  ApiDiscoverySource,
  ApiEndpointStatus,
  Prisma,
  type ApiEndpointSource,
  type ApiSchemaStatus,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, presentValue } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import {
  API_HTTP_METHODS,
  ATTACK_SURFACE_WINDOW_DAYS,
  RISK_DISCLAIMER,
  SOURCE_CONFIDENCE,
  buildRiskIndicators,
  definitionHash,
  deriveStatus,
  endpointDefinition,
  isFresh,
  normalizeObservedPath,
  versionFromPath,
} from './api-attack-surface.shared';
import type {
  AttackSurfaceEndpointQuery,
  CreateManualEndpointInput,
  SyncTelemetryInput,
  UpdateAttackSurfaceEndpointInput,
} from './dto/api-attack-surface.dto';

const METHOD_SET = new Set<string>(API_HTTP_METHODS);
const TELEMETRY_ROW_LIMIT = 5_000;
const TELEMETRY_ENDPOINT_LIMIT = 2_000;
const SNAPSHOT_MIN_INTERVAL_MS = 24 * 60 * 60 * 1000;

interface EndpointWithEvidence {
  id: string;
  organizationId: string;
  websiteId: string | null;
  method: string;
  path: string;
  name: string;
  description: string;
  version: string;
  authRequired: boolean;
  authScheme: string | null;
  sensitive: boolean;
  deprecated: boolean;
  documented: boolean;
  observed: boolean;
  status: ApiEndpointStatus;
  confidence: number;
  discoverySource: ApiDiscoverySource;
  queryParameters: string[];
  pathParameters: string[];
  requestContentTypes: string[];
  responseContentTypes: string[];
  requestSchema: unknown;
  responseSchema: unknown;
  tags: string[];
  schemaStatus: ApiSchemaStatus;
  requestCount: number;
  lastSeenAt: Date | null;
  firstSeenAt: Date | null;
  firstDiscoveredAt: Date;
  lastChangedAt: Date | null;
  website?: { id: string; name: string; domain: string } | null;
  sources?: ApiEndpointSource[];
}

interface Observation {
  method: string;
  path: string;
  version: string;
  websiteId: string | null;
  count: number;
  first: Date;
  last: Date;
}

@Injectable()
export class ApiAttackSurfaceService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  // ----------------------------------------------------------------- overview
  async overview(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const organizationId = access.organizationId;
      const now = new Date();
      const recent = new Date(now.getTime() - ATTACK_SURFACE_WINDOW_DAYS * 86_400_000);
      const where = { organizationId };

      const [
        total,
        paths,
        active,
        inactive,
        deprecated,
        unverified,
        documented,
        observed,
        newlyDiscovered,
        changed,
        missingTelemetry,
        methodGroups,
        websiteGroups,
        sourceGroups,
        lastChange,
        changeTotal,
        lastActivity,
        lastEvent,
        websites,
      ] = await Promise.all([
        tx.apiEndpoint.count({ where }),
        tx.apiEndpoint.findMany({ where, distinct: ['path'], select: { path: true } }),
        tx.apiEndpoint.count({ where: { ...where, status: ApiEndpointStatus.ACTIVE } }),
        tx.apiEndpoint.count({ where: { ...where, status: ApiEndpointStatus.INACTIVE } }),
        tx.apiEndpoint.count({ where: { ...where, status: ApiEndpointStatus.DEPRECATED } }),
        tx.apiEndpoint.count({ where: { ...where, status: ApiEndpointStatus.UNVERIFIED } }),
        tx.apiEndpoint.count({ where: { ...where, documented: true } }),
        tx.apiEndpoint.count({ where: { ...where, observed: true } }),
        tx.apiEndpoint.count({ where: { ...where, firstDiscoveredAt: { gte: recent } } }),
        tx.apiEndpoint.count({
          where: {
            ...where,
            OR: [
              { lastChangedAt: { gte: recent } },
              { changes: { some: { detectedAt: { gte: recent } } } },
            ],
          },
        }),
        tx.apiEndpoint.count({ where: { ...where, documented: true, observed: false } }),
        tx.apiEndpoint.groupBy({
          by: ['method'],
          where,
          _count: { _all: true },
          orderBy: { method: 'asc' },
        }),
        tx.apiEndpoint.groupBy({
          by: ['websiteId'],
          where,
          _count: { _all: true },
        }),
        tx.apiEndpointSource.groupBy({
          by: ['source'],
          where,
          _count: { _all: true },
          orderBy: { source: 'asc' },
        }),
        tx.apiEndpointChange.findFirst({
          where,
          orderBy: [{ detectedAt: 'desc' }],
          select: { detectedAt: true },
        }),
        tx.apiEndpointChange.count({ where }),
        tx.activityLog.findFirst({
          where,
          orderBy: [{ requestAt: 'desc' }],
          select: { requestAt: true },
        }),
        tx.securityEvent.findFirst({
          where,
          orderBy: [{ occurredAt: 'desc' }],
          select: { occurredAt: true },
        }),
        tx.website.findMany({
          where,
          select: { id: true, name: true, domain: true },
          orderBy: { name: 'asc' },
        }),
      ]);

      const websiteNames = new Map(websites.map((website) => [website.id, website]));
      const lastTelemetryAt = [lastActivity?.requestAt, lastEvent?.occurredAt]
        .filter((entry): entry is Date => Boolean(entry))
        .sort((left, right) => right.getTime() - left.getTime())[0] ?? null;

      return {
        generatedAt: now,
        windowDays: ATTACK_SURFACE_WINDOW_DAYS,
        endpoints: {
          total,
          uniquePaths: paths.length,
          active,
          inactive,
          deprecated,
          unverified,
          newlyDiscovered,
          changed,
          documented,
          observed,
          missingTelemetry,
        },
        methods: methodGroups.map((entry) => ({ method: entry.method, count: entry._count._all })),
        websites: websiteGroups
          .map((entry) => {
            const website = entry.websiteId ? websiteNames.get(entry.websiteId) : null;
            return {
              websiteId: entry.websiteId,
              name: website?.name ?? (entry.websiteId ? 'Unknown website' : 'Unassigned'),
              domain: website?.domain ?? null,
              count: entry._count._all,
            };
          })
          .sort((left, right) => right.count - left.count),
        sources: sourceGroups.map((entry) => ({ source: entry.source, count: entry._count._all })),
        changes: {
          total: changeTotal,
          lastDetectedAt: lastChange?.detectedAt ?? null,
        },
        telemetry: {
          lastActivityAt: lastActivity?.requestAt ?? null,
          lastSecurityEventAt: lastEvent?.occurredAt ?? null,
          lastTelemetryAt,
          available: lastTelemetryAt !== null,
          note:
            lastTelemetryAt === null
              ? 'No gateway or activity telemetry has been recorded for this organization, so observed coverage is unknown.'
              : 'Telemetry coverage reflects only traffic reported by connected sources. It is not proof of complete API discovery.',
        },
        simulated: false,
        dataFidelity: 'live-control-plane',
      };
    });
  }

  // ---------------------------------------------------------------- inventory
  async listEndpoints(
    access: OrganizationAccess,
    auth: AuthContext,
    query: AttackSurfaceEndpointQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const now = new Date();
      const recent = new Date(now.getTime() - ATTACK_SURFACE_WINDOW_DAYS * 86_400_000);
      const conditions: Prisma.ApiEndpointWhereInput[] = [
        { organizationId: access.organizationId },
      ];
      if (query.websiteId) conditions.push({ websiteId: query.websiteId });
      if (query.method) conditions.push({ method: query.method.toUpperCase() });
      if (query.version) conditions.push({ version: query.version });
      if (query.status) conditions.push({ status: query.status });
      if (query.documented !== undefined) conditions.push({ documented: query.documented });
      if (query.observed !== undefined) conditions.push({ observed: query.observed });
      if (query.authRequired !== undefined) conditions.push({ authRequired: query.authRequired });
      if (query.minConfidence !== undefined) {
        conditions.push({ confidence: { gte: query.minConfidence } });
      }
      if (query.newlyDiscovered) conditions.push({ firstDiscoveredAt: { gte: recent } });
      if (query.changed) {
        conditions.push({
          OR: [
            { lastChangedAt: { gte: recent } },
            { changes: { some: { detectedAt: { gte: recent } } } },
          ],
        });
      }
      if (query.source) {
        conditions.push({
          OR: [{ discoverySource: query.source }, { sources: { some: { source: query.source } } }],
        });
      }
      if (query.search) {
        conditions.push({
          OR: [
            { path: { contains: query.search, mode: 'insensitive' } },
            { name: { contains: query.search, mode: 'insensitive' } },
            { operationId: { contains: query.search, mode: 'insensitive' } },
            { description: { contains: query.search, mode: 'insensitive' } },
          ],
        });
      }
      const where: Prisma.ApiEndpointWhereInput = { AND: conditions };

      const [items, total] = await Promise.all([
        tx.apiEndpoint.findMany({
          where,
          orderBy: [{ path: 'asc' }, { method: 'asc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            website: { select: { id: true, name: true, domain: true } },
            sources: { orderBy: { confidence: 'desc' } },
          },
        }),
        tx.apiEndpoint.count({ where }),
      ]);

      return {
        ...page(
          items.map((item) => this.presentEndpoint(item)),
          total,
          query,
        ),
        riskDisclaimer: RISK_DISCLAIMER,
        windowDays: ATTACK_SURFACE_WINDOW_DAYS,
      };
    });
  }

  async getEndpoint(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'API endpoint not found');
    return this.run(access, auth, async (tx) => {
      const endpoint = presentValue(
        await tx.apiEndpoint.findFirst({
          where: { id, organizationId: access.organizationId },
          include: {
            website: { select: { id: true, name: true, domain: true } },
            sources: { orderBy: { confidence: 'desc' } },
          },
        }),
        'API endpoint not found',
      );
      const [changes, snapshots, lastActivity, lastEvent, telemetrySource] = await Promise.all([
        tx.apiEndpointChange.findMany({
          where: { organizationId: access.organizationId, endpointId: endpoint.id },
          orderBy: [{ detectedAt: 'desc' }],
          take: 100,
        }),
        tx.apiEndpointSnapshot.findMany({
          where: { organizationId: access.organizationId, endpointId: endpoint.id },
          orderBy: [{ capturedAt: 'desc' }],
          take: 50,
        }),
        tx.activityLog.findFirst({
          where: { organizationId: access.organizationId },
          orderBy: [{ requestAt: 'desc' }],
          select: { requestAt: true },
        }),
        tx.securityEvent.findFirst({
          where: { organizationId: access.organizationId },
          orderBy: [{ occurredAt: 'desc' }],
          select: { occurredAt: true },
        }),
        tx.apiEndpointSource.findFirst({
          where: {
            organizationId: access.organizationId,
            endpointId: endpoint.id,
            source: ApiDiscoverySource.GATEWAY_TELEMETRY,
          },
          select: { lastObservedAt: true, evidence: true },
        }),
      ]);

      const lastTelemetryAt = [lastActivity?.requestAt, lastEvent?.occurredAt]
        .filter((entry): entry is Date => Boolean(entry))
        .sort((left, right) => right.getTime() - left.getTime())[0] ?? null;

      return {
        endpoint: this.presentEndpoint(endpoint),
        changes,
        snapshots,
        riskDisclaimer: RISK_DISCLAIMER,
        telemetry: {
          lastOrgTelemetryAt: lastTelemetryAt,
          lastObservedAt: telemetrySource?.lastObservedAt ?? endpoint.lastSeenAt,
          sourceEvidence: telemetrySource?.evidence ?? {},
          hasTelemetrySource: Boolean(telemetrySource),
          fresh: isFresh(endpoint.lastSeenAt),
          note:
            telemetrySource || endpoint.observed
              ? 'The endpoint has been observed in reported traffic. Absence of recent traffic is not treated as removal.'
              : lastTelemetryAt === null
                ? 'No telemetry is available for this organization, so this endpoint has not been observed.'
                : 'Telemetry is available, but this endpoint has not been observed in it. It may be undocumented traffic or inactive.',
        },
      };
    });
  }

  // ----------------------------------------------------------- manual entry
  async createManualEndpoint(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateManualEndpointInput,
  ) {
    const method = input.method.toUpperCase();
    if (!METHOD_SET.has(method)) {
      throw errors.validation([{ path: 'method', message: 'Unsupported HTTP method' }]);
    }
    const path = input.path.trim();
    const version = input.version?.trim() || versionFromPath(path);
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const key = {
        organizationId_method_path_version: {
          organizationId: access.organizationId,
          method,
          path,
          version,
        },
      };
      const now = new Date();
      const existing = await tx.apiEndpoint.findUnique({ where: key });
      if (existing) {
        await tx.apiEndpointSource.upsert({
          where: {
            endpointId_source: { endpointId: existing.id, source: ApiDiscoverySource.MANUAL_ENTRY },
          },
          create: {
            organizationId: access.organizationId,
            endpointId: existing.id,
            source: ApiDiscoverySource.MANUAL_ENTRY,
            confidence: SOURCE_CONFIDENCE.MANUAL_ENTRY,
            firstObservedAt: now,
            lastObservedAt: now,
            evidence: { registeredBy: auth.user.id },
          },
          update: {
            lastObservedAt: now,
            evidence: { registeredBy: auth.user.id },
          },
        });
        await this.recordAudit(tx, access, auth, 'api_endpoint.manual_duplicate', 'api_endpoint', existing.id, {
          method,
          path,
          version,
        });
        return {
          created: false,
          endpoint: this.presentEndpoint(existing),
          message: 'An endpoint with this method, path and version already exists; its sources were updated.',
        };
      }

      const deprecated = input.deprecated;
      const status = deriveStatus({
        deprecated,
        documented: true,
        observed: false,
        lastSeenAt: null,
        now,
      });
      const record = await tx.apiEndpoint.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          method,
          path,
          version,
          name: input.name?.trim() || `${method} ${path}`,
          description: input.description ?? '',
          authRequired: input.authRequired,
          authScheme: input.authScheme ?? null,
          deprecated,
          documented: true,
          observed: false,
          discoverySource: ApiDiscoverySource.MANUAL_ENTRY,
          confidence: SOURCE_CONFIDENCE.MANUAL_ENTRY,
          status,
          queryParameters: input.queryParameters ?? [],
          pathParameters: input.pathParameters ?? [],
          requestContentTypes: input.requestContentTypes ?? [],
          responseContentTypes: input.responseContentTypes ?? [],
          firstDiscoveredAt: now,
          firstSeenAt: now,
        },
      });
      const definition = endpointDefinition(record);
      await tx.apiEndpointSource.create({
        data: {
          organizationId: access.organizationId,
          endpointId: record.id,
          source: ApiDiscoverySource.MANUAL_ENTRY,
          confidence: SOURCE_CONFIDENCE.MANUAL_ENTRY,
          firstObservedAt: now,
          lastObservedAt: now,
          evidence: { registeredBy: auth.user.id },
        },
      });
      await tx.apiEndpointSnapshot.create({
        data: {
          organizationId: access.organizationId,
          endpointId: record.id,
          websiteId: record.websiteId,
          specificationId: null,
          source: ApiDiscoverySource.MANUAL_ENTRY,
          method: record.method,
          path: record.path,
          version: record.version,
          definition: definition as unknown as Prisma.InputJsonValue,
          contentHash: definitionHash(definition),
          capturedAt: now,
        },
      });
      await tx.apiEndpointChange.create({
        data: {
          organizationId: access.organizationId,
          endpointId: record.id,
          websiteId: record.websiteId,
          specificationId: null,
          changeType: ApiChangeType.ENDPOINT_ADDED,
          confidence: ApiChangeConfidence.MANUAL_OVERRIDE,
          message: 'Endpoint registered manually by an authorized operator.',
          previous: {},
          current: definition as unknown as Prisma.InputJsonValue,
          detectedAt: now,
        },
      });
      await this.recordAudit(tx, access, auth, 'api_endpoint.manual_create', 'api_endpoint', record.id, {
        method,
        path,
        version,
        websiteId: record.websiteId,
      });
      return {
        created: true,
        endpoint: this.presentEndpoint(record),
        message: 'Manual endpoint registered. It is marked as manual entry, not observed traffic.',
      };
    });
  }

  async updateEndpoint(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateAttackSurfaceEndpointInput,
  ) {
    assertValidId(id, 'API endpoint not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.apiEndpoint.findFirst({
          where: { id, organizationId: access.organizationId },
          include: { sources: { orderBy: { confidence: 'desc' } } },
        }),
        'API endpoint not found',
      );
      const deprecated =
        input.deprecated ?? (input.status ? input.status === ApiEndpointStatus.DEPRECATED : existing.deprecated);
      const status =
        input.status ??
        deriveStatus({
          deprecated,
          documented: existing.documented,
          observed: existing.observed,
          lastSeenAt: existing.lastSeenAt,
        });
      const now = new Date();
      const record = await tx.apiEndpoint.update({
        where: { id: existing.id },
        data: { status, deprecated, lastChangedAt: now },
        include: {
          website: { select: { id: true, name: true, domain: true } },
          sources: { orderBy: { confidence: 'desc' } },
        },
      });
      if (status !== existing.status || deprecated !== existing.deprecated) {
        await tx.apiEndpointChange.create({
          data: {
            organizationId: access.organizationId,
            endpointId: existing.id,
            websiteId: existing.websiteId,
            specificationId: existing.specificationId,
            changeType: ApiChangeType.STATUS_CHANGED,
            confidence: ApiChangeConfidence.MANUAL_OVERRIDE,
            message: 'Endpoint status updated by an authorized operator.',
            previous: { status: existing.status, deprecated: existing.deprecated },
            current: { status, deprecated },
            detectedAt: now,
          },
        });
      }
      await this.recordAudit(tx, access, auth, 'api_endpoint.status_update', 'api_endpoint', record.id, {
        previousStatus: existing.status,
        status,
        deprecated,
      });
      return this.presentEndpoint(record);
    });
  }

  // ------------------------------------------------------- telemetry ingress
  /**
   * Derives endpoint shapes from traffic that connected sources already
   * reported. This is passive inventory only: it never sends probes, never
   * stores query values, and cannot prove complete discovery.
   */
  async syncTelemetry(
    access: OrganizationAccess,
    auth: AuthContext,
    input: SyncTelemetryInput,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const now = new Date();
      const since = new Date(now.getTime() - input.days * 86_400_000);
      const websiteFilter = input.websiteId ? { websiteId: input.websiteId } : {};

      const [activities, events] = await Promise.all([
        tx.activityLog.findMany({
          where: {
            organizationId: access.organizationId,
            requestAt: { gte: since },
            method: { not: '' },
            ...websiteFilter,
          },
          select: { method: true, path: true, websiteId: true, requestAt: true },
          orderBy: [{ requestAt: 'desc' }],
          take: TELEMETRY_ROW_LIMIT,
        }),
        tx.securityEvent.findMany({
          where: {
            organizationId: access.organizationId,
            occurredAt: { gte: since },
            ...websiteFilter,
          },
          select: { method: true, path: true, websiteId: true, occurredAt: true },
          orderBy: [{ occurredAt: 'desc' }],
          take: TELEMETRY_ROW_LIMIT,
        }),
      ]);

      const observations = new Map<string, Observation>();
      const consume = (
        method: string,
        rawPath: string,
        websiteId: string | null,
        observedAt: Date,
      ) => {
        const normalized = rawPath ? normalizeObservedPath(rawPath) : null;
        const upper = method.trim().toUpperCase();
        if (!normalized || !METHOD_SET.has(upper)) return;
        const version = versionFromPath(normalized);
        const key = `${upper} ${normalized} ${version}`;
        const current = observations.get(key);
        if (current) {
          current.count += 1;
          if (observedAt < current.first) current.first = observedAt;
          if (observedAt > current.last) current.last = observedAt;
          if (!current.websiteId && websiteId) current.websiteId = websiteId;
        } else if (observations.size < TELEMETRY_ENDPOINT_LIMIT) {
          observations.set(key, {
            method: upper,
            path: normalized,
            version,
            websiteId,
            count: 1,
            first: observedAt,
            last: observedAt,
          });
        }
      };

      for (const row of activities) {
        consume(row.method, row.path, row.websiteId, row.requestAt);
      }
      for (const row of events) {
        consume(row.method, row.path, row.websiteId, row.occurredAt);
      }

      let discovered = 0;
      let updated = 0;
      for (const observation of observations.values()) {
        const key = {
          organizationId_method_path_version: {
            organizationId: access.organizationId,
            method: observation.method,
            path: observation.path,
            version: observation.version,
          },
        };
        const existing = await tx.apiEndpoint.findUnique({ where: key });
        const lastSeenAt = existing?.lastSeenAt && existing.lastSeenAt > observation.last
          ? existing.lastSeenAt
          : observation.last;
        const firstSeenAt = existing?.firstSeenAt && existing.firstSeenAt < observation.first
          ? existing.firstSeenAt
          : observation.first;
        const status = deriveStatus({
          deprecated: existing?.deprecated ?? false,
          documented: existing?.documented ?? false,
          observed: true,
          lastSeenAt,
          now,
        });

        if (!existing) {
          discovered += 1;
          const record = await tx.apiEndpoint.create({
            data: {
              organizationId: access.organizationId,
              websiteId: observation.websiteId,
              method: observation.method,
              path: observation.path,
              version: observation.version,
              name: `${observation.method} ${observation.path}`,
              description: '',
              authRequired: true,
              authScheme: null,
              documented: false,
              observed: true,
              discoverySource: ApiDiscoverySource.GATEWAY_TELEMETRY,
              confidence: SOURCE_CONFIDENCE.GATEWAY_TELEMETRY,
              status,
              requestCount: observation.count,
              firstDiscoveredAt: observation.first,
              firstSeenAt,
              lastSeenAt,
            },
          });
          const definition = endpointDefinition(record);
          await tx.apiEndpointSource.create({
            data: {
              organizationId: access.organizationId,
              endpointId: record.id,
              source: ApiDiscoverySource.GATEWAY_TELEMETRY,
              confidence: SOURCE_CONFIDENCE.GATEWAY_TELEMETRY,
              firstObservedAt: observation.first,
              lastObservedAt: observation.last,
              evidence: {
                observations: observation.count,
                windowDays: input.days,
              },
            },
          });
          await tx.apiEndpointSnapshot.create({
            data: {
              organizationId: access.organizationId,
              endpointId: record.id,
              websiteId: record.websiteId,
              specificationId: null,
              source: ApiDiscoverySource.GATEWAY_TELEMETRY,
              method: record.method,
              path: record.path,
              version: record.version,
              definition: definition as unknown as Prisma.InputJsonValue,
              contentHash: definitionHash(definition),
              capturedAt: now,
            },
          });
          await tx.apiEndpointChange.create({
            data: {
              organizationId: access.organizationId,
              endpointId: record.id,
              websiteId: record.websiteId,
              specificationId: null,
              changeType: ApiChangeType.ENDPOINT_ADDED,
              confidence: ApiChangeConfidence.OBSERVED_TRAFFIC_CHANGE,
              message: `Endpoint shape derived from ${observation.count} reported request(s); it is not documented.`,
              previous: {},
              current: {
                method: record.method,
                path: record.path,
                version: record.version,
                observations: observation.count,
                firstObservedAt: observation.first,
                lastObservedAt: observation.last,
              } as unknown as Prisma.InputJsonValue,
              detectedAt: now,
            },
          });
          continue;
        }

        updated += 1;
        const record = await tx.apiEndpoint.update({
          where: { id: existing.id },
          data: {
            observed: true,
            status,
            confidence: Math.max(existing.confidence, SOURCE_CONFIDENCE.GATEWAY_TELEMETRY),
            websiteId: existing.websiteId ?? observation.websiteId,
            firstSeenAt,
            lastSeenAt,
            requestCount: { increment: observation.count },
            lastChangedAt: status !== existing.status ? now : existing.lastChangedAt,
          },
        });
        await tx.apiEndpointSource.upsert({
          where: {
            endpointId_source: {
              endpointId: record.id,
              source: ApiDiscoverySource.GATEWAY_TELEMETRY,
            },
          },
          create: {
            organizationId: access.organizationId,
            endpointId: record.id,
            source: ApiDiscoverySource.GATEWAY_TELEMETRY,
            confidence: SOURCE_CONFIDENCE.GATEWAY_TELEMETRY,
            firstObservedAt: observation.first,
            lastObservedAt: observation.last,
            evidence: { observations: observation.count, windowDays: input.days },
          },
          update: {
            lastObservedAt: observation.last,
            evidence: { observations: observation.count, windowDays: input.days },
          },
        });
        if (!existing.observed) {
          await tx.apiEndpointChange.create({
            data: {
              organizationId: access.organizationId,
              endpointId: record.id,
              websiteId: record.websiteId,
              specificationId: record.specificationId,
              changeType: ApiChangeType.TRAFFIC_OBSERVED,
              confidence: ApiChangeConfidence.OBSERVED_TRAFFIC_CHANGE,
              message: 'Endpoint was first observed in reported traffic. This does not change its documented schema.',
              previous: { observed: false },
              current: {
                observed: true,
                observations: observation.count,
                lastObservedAt: observation.last,
              } as unknown as Prisma.InputJsonValue,
              detectedAt: now,
            },
          });
        }
        if (status !== existing.status) {
          await tx.apiEndpointChange.create({
            data: {
              organizationId: access.organizationId,
              endpointId: record.id,
              websiteId: record.websiteId,
              specificationId: record.specificationId,
              changeType: ApiChangeType.STATUS_CHANGED,
              confidence: ApiChangeConfidence.OBSERVED_TRAFFIC_CHANGE,
              message: `Status changed to ${status} after telemetry sync.`,
              previous: { status: existing.status },
              current: { status },
              detectedAt: now,
            },
          });
        }
        const recentSnapshot = await tx.apiEndpointSnapshot.findFirst({
          where: {
            organizationId: access.organizationId,
            endpointId: record.id,
            source: ApiDiscoverySource.GATEWAY_TELEMETRY,
            capturedAt: { gte: new Date(now.getTime() - SNAPSHOT_MIN_INTERVAL_MS) },
          },
          select: { id: true },
        });
        if (!recentSnapshot) {
          const definition = endpointDefinition(record);
          await tx.apiEndpointSnapshot.create({
            data: {
              organizationId: access.organizationId,
              endpointId: record.id,
              websiteId: record.websiteId,
              specificationId: record.specificationId,
              source: ApiDiscoverySource.GATEWAY_TELEMETRY,
              method: record.method,
              path: record.path,
              version: record.version,
              definition: definition as unknown as Prisma.InputJsonValue,
              contentHash: definitionHash(definition),
              capturedAt: now,
            },
          });
        }
      }

      await this.recordAudit(tx, access, auth, 'api_endpoint.telemetry_sync', 'api_endpoint', null, {
        windowDays: input.days,
        scanned: activities.length + events.length,
        discovered,
        updated,
        websiteId: input.websiteId ?? null,
      });

      return {
        windowDays: input.days,
        scannedRequests: activities.length + events.length,
        distinctEndpoints: observations.size,
        discovered,
        updated,
        telemetrySource: 'gateway_activity',
        notice:
          'Passive inventory only. Paths are normalized and query values are discarded. Complete API discovery cannot be claimed from telemetry alone.',
      };
    });
  }

  // ----------------------------------------------------------------- helpers
  private presentEndpoint(endpoint: EndpointWithEvidence) {
    const definition = endpointDefinition(endpoint);
    return {
      ...endpoint,
      ...definition,
      website: endpoint.website ?? null,
      sources: (endpoint.sources ?? []).map((source) => ({
        source: source.source,
        confidence: source.confidence,
        firstObservedAt: source.firstObservedAt,
        lastObservedAt: source.lastObservedAt,
        evidence: source.evidence,
      })),
      riskIndicators: buildRiskIndicators({
        ...endpoint,
        schemaStatus: endpoint.schemaStatus,
      }),
      evidenceState: endpoint.documented && endpoint.observed
        ? 'DOCUMENTED_AND_OBSERVED'
        : endpoint.documented
          ? 'DOCUMENTED_ONLY'
          : endpoint.observed
            ? 'OBSERVED_ONLY'
            : 'UNVERIFIED',
    };
  }

  private async assertWebsite(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    websiteId: string | null,
  ): Promise<void> {
    if (!websiteId) return;
    const website = await tx.website.findFirst({
      where: { id: websiteId, organizationId: access.organizationId },
      select: { id: true },
    });
    if (!website) {
      throw errors.notFound('Website not found');
    }
  }
}
