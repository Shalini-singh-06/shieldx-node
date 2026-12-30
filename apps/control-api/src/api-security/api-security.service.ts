import { createHash } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import {
  ApiAction,
  ApiChangeConfidence,
  ApiChangeType,
  ApiDiscoverySource,
  ApiEndpointStatus,
  ApiFindingStatus,
  ApiFindingType,
  ApiPolicyMode,
  ApiSchemaStatus,
  EventSeverity,
  Prisma,
  ReportStatus,
  type ApiPolicy,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  presentValue,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import {
  SOURCE_CONFIDENCE,
  canonicalJson,
  deriveStatus,
  endpointDefinition,
  definitionHash,
  isFresh,
} from './api-attack-surface.shared';
import type {
  ApiEndpointQuery,
  ApiFindingQuery,
  ApiIncidentQuery,
  ApiReportQuery,
  ApiRouteLimitQuery,
  CreateApiReportInput,
  CreateApiRouteLimitInput,
  ImportApiSpecificationInput,
  UpdateApiFindingInput,
  UpdateApiPolicyInput,
  UpdateApiRouteLimitInput,
} from './dto/api-security.dto';

const SENSITIVE_PATH = /(?:^|\/)(?:auth|oauth|login|token|password|billing|payment|admin|credential|secret|session)(?:\/|$)/i;
const API_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head'] as const;

const DEFAULT_POLICY = {
  enabled: true,
  mode: ApiPolicyMode.MONITOR,
  schemaValidation: true,
  schemaAction: ApiAction.LOG,
  authAnomaly: true,
  authThreshold: 10,
  authWindowSeconds: 300,
  authAction: ApiAction.LOG,
  excessiveRequests: true,
  excessiveThreshold: 600,
  excessiveWindowSeconds: 60,
  excessiveAction: ApiAction.BLOCK,
  apiKeyAbuse: true,
  apiKeyThreshold: 300,
  apiKeyWindowSeconds: 60,
  apiKeyMaxRoutes: 20,
  apiKeyAction: ApiAction.BLOCK,
  sensitiveMonitoring: true,
  sensitiveAction: ApiAction.LOG,
  versionMonitoring: true,
  versionAction: ApiAction.LOG,
  responsePatterns: true,
  responseErrorRate: 50,
  responseMinRequests: 20,
  responseWindowSeconds: 300,
  bodyInspectionEnabled: true,
  maxBodyBytes: 65_536,
} as const;

interface ParsedEndpoint {
  method: string;
  path: string;
  name: string;
  description: string;
  version: string;
  operationId: string;
  authRequired: boolean;
  authScheme: string | null;
  sensitive: boolean;
  deprecated: boolean;
  tags: string[];
  queryParameters: string[];
  pathParameters: string[];
  requestContentTypes: string[];
  responseContentTypes: string[];
  requestSchema: Prisma.InputJsonValue;
  responseSchema: Prisma.InputJsonValue;
  schemaStatus: ApiSchemaStatus;
}

interface ParsedSpecification {
  endpoints: ParsedEndpoint[];
  title: string;
  version: string;
  contentHash: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return null;
  }
  return value as Record<string, unknown>;
}

function normalizeType(raw: unknown): string {
  const value = String(raw ?? '')
    .trim()
    .toLowerCase();
  switch (value) {
    case 'string':
    case 'number':
    case 'integer':
    case 'boolean':
    case 'array':
    case 'object':
      return value;
    default:
      return 'string';
  }
}

/** Extracts only bounded field descriptors, never example or default values. */
function describeSchema(value: unknown): Prisma.InputJsonValue {
  const record = asRecord(value);
  if (!record) {
    return {};
  }
  const result: Record<string, unknown> = {};
  if (Array.isArray(record.required)) {
    result.required = record.required
      .filter((entry): entry is string => typeof entry === 'string')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0 && entry.length <= 120)
      .slice(0, 64);
  }
  const properties = asRecord(record.properties);
  if (properties) {
    const mapped: Record<string, string> = {};
    for (const [key, raw] of Object.entries(properties)) {
      const field = key.trim();
      if (!field || field.length > 120 || Object.keys(mapped).length >= 64) {
        continue;
      }
      const property = asRecord(raw);
      mapped[field] = normalizeType(property?.type);
    }
    result.properties = mapped;
  }
  return result as Prisma.InputJsonValue;
}

function normalizeDocument(document: unknown): Record<string, unknown> {
  let parsed: unknown = document;
  if (typeof document === 'string') {
    try {
      parsed = JSON.parse(document);
    } catch {
      throw errors.validation([{ path: 'document', message: 'Document must be valid JSON' }]);
    }
  }
  const record = asRecord(parsed);
  if (!record) {
    throw errors.validation([{ path: 'document', message: 'Document must be a JSON object' }]);
  }
  const isOpenApi = typeof record.openapi === 'string' || typeof record.swagger === 'string';
  if (!isOpenApi) {
    throw errors.validation([
      { path: 'document', message: 'Expected an OpenAPI 2.x or 3.x document' },
    ]);
  }
  if (!asRecord(record.paths)) {
    throw errors.validation([{ path: 'document.paths', message: 'Document has no paths' }]);
  }
  return record;
}

function pathVersion(path: string, fallback: string): string {
  const match = /(?:^|\/)(v[0-9][0-9A-Za-z._-]{0,15})(?:\/|$)/.exec(path);
  if (match?.[1]) {
    return match[1];
  }
  return fallback || 'v1';
}

function isSensitivePath(path: string, tags: string[]): boolean {
  if (SENSITIVE_PATH.test(path)) {
    return true;
  }
  return tags.some((tag) => SENSITIVE_PATH.test(`/${tag}`));
}

const MAX_MEDIA_TYPES = 12;
const MAX_PARAMETERS = 64;
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+*-]+$/i;

function stringList(value: unknown, limit: number): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const seen = new Set<string>();
  for (const entry of value) {
    if (typeof entry !== 'string') continue;
    const trimmed = entry.trim();
    if (!trimmed || trimmed.length > 120) continue;
    seen.add(trimmed);
    if (seen.size >= limit) break;
  }
  return [...seen];
}

function mediaTypes(value: unknown): string[] {
  const record = asRecord(value);
  if (!record) {
    return [];
  }
  return Object.keys(record)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length <= 120 && MEDIA_TYPE.test(entry))
    .slice(0, MAX_MEDIA_TYPES);
}

/** Picks application/json when present, otherwise the first media type. */
function preferredMedia(value: unknown): Record<string, unknown> | null {
  const record = asRecord(value);
  if (!record) {
    return null;
  }
  return (
    asRecord(record['application/json']) ??
    asRecord(record['application/*+json']) ??
    asRecord(Object.values(record)[0])
  );
}

function collectParameters(
  pathItem: Record<string, unknown>,
  operation: Record<string, unknown>,
  path: string,
): { query: string[]; path: string[] } {
  const query = new Set<string>();
  const pathParameters = new Set<string>();
  const sources = [pathItem.parameters, operation.parameters];
  for (const source of sources) {
    if (!Array.isArray(source)) continue;
    for (const raw of source) {
      const parameter = asRecord(raw);
      if (!parameter) continue;
      const name = String(parameter.name ?? '').trim();
      const location = String(parameter.in ?? '').trim().toLowerCase();
      if (!name || name.length > 120) continue;
      if (location === 'query' && query.size < MAX_PARAMETERS) query.add(name);
      if (location === 'path' && pathParameters.size < MAX_PARAMETERS) pathParameters.add(name);
    }
  }
  // OpenAPI path templates are authoritative for path parameter names even
  // when the parameters array is incomplete.
  for (const name of templateParameters(path)) {
    if (pathParameters.size >= MAX_PARAMETERS) break;
    pathParameters.add(name);
  }
  return { query: [...query], path: [...pathParameters] };
}

function securityScheme(
  operation: Record<string, unknown>,
  document: Record<string, unknown>,
): { required: boolean; scheme: string | null } {
  const security = Array.isArray(operation.security)
    ? operation.security
    : Array.isArray(document.security)
      ? document.security
      : null;
  if (!security) {
    // No security block at all: required by default, scheme unknown.
    return { required: true, scheme: null };
  }
  if (security.length === 0) {
    return { required: false, scheme: null };
  }
  for (const requirement of security) {
    const record = asRecord(requirement);
    const scheme = Object.keys(record ?? {})[0];
    if (scheme) {
      return { required: true, scheme: scheme.trim().slice(0, 64) };
    }
  }
  return { required: true, scheme: null };
}

function templateParameters(path: string): string[] {
  return [...path.matchAll(/\{([^}/]{1,120})\}/g)]
    .map((match) => (match[1] ?? '').trim())
    .filter((name) => name.length > 0)
    .slice(0, MAX_PARAMETERS);
}

function parseSpecification(document: Record<string, unknown>): ParsedSpecification {
  const info = asRecord(document.info) ?? {};
  const title = String(info.title ?? '').trim().slice(0, 160);
  const documentVersion = String(info.version ?? '1.0.0').trim().slice(0, 32) || '1.0.0';
  const paths = asRecord(document.paths) ?? {};
  const endpoints: ParsedEndpoint[] = [];
  const seen = new Set<string>();

  for (const [rawPath, rawItem] of Object.entries(paths)) {
    const path = rawPath.trim();
    if (!path || path.length > 500 || !path.startsWith('/')) {
      continue;
    }
    const item = asRecord(rawItem);
    if (!item) {
      continue;
    }
    const version = pathVersion(path, documentVersion);
    for (const method of API_METHODS) {
      const operation = asRecord(item[method]);
      if (!operation) {
        continue;
      }
      const dedupeKey = `${method.toUpperCase()} ${path} ${version}`;
      if (seen.has(dedupeKey)) {
        continue;
      }
      seen.add(dedupeKey);
      const tags = Array.isArray(operation.tags)
        ? operation.tags
            .filter((entry): entry is string => typeof entry === 'string')
            .map((entry) => entry.trim())
            .filter((entry) => entry.length > 0 && entry.length <= 64)
            .slice(0, 20)
        : [];
      const requestBody = asRecord(operation.requestBody);
      const requestContent = asRecord(requestBody?.content);
      const requestMedia = preferredMedia(requestBody?.content);
      const requestSchema = describeSchema(requestMedia?.schema);
      const parameters = collectParameters(item, operation, path);
      const v2Body = Array.isArray(operation.parameters)
        ? operation.parameters
            .map((entry) => asRecord(entry))
            .find((entry) => String(entry?.in ?? '').toLowerCase() === 'body')
        : null;
      if (!requestMedia && v2Body) {
        const described = describeSchema(v2Body.schema);
        if (Object.keys(described as object).length > 0) {
          Object.assign(requestSchema as object, described as object);
        }
      }

      const responses = asRecord(operation.responses) ?? {};
      const successResponse =
        asRecord(responses['200']) ??
        asRecord(responses['201']) ??
        asRecord(responses['2XX']) ??
        asRecord(responses['default']);
      const responseMedia = preferredMedia(successResponse?.content);
      const responseSchema = describeSchema(responseMedia?.schema);
      const requestMediaTypes = requestContent
        ? mediaTypes(requestContent)
        : stringList(operation.consumes ?? document.consumes, MAX_MEDIA_TYPES);
      const responseContent = asRecord(successResponse?.content);
      const responseMediaTypes = responseContent
        ? mediaTypes(responseContent)
        : stringList(operation.produces ?? document.produces, MAX_MEDIA_TYPES);

      const auth = securityScheme(operation, document);
      const deprecated = operation.deprecated === true;

      endpoints.push({
        method: method.toUpperCase(),
        path,
        name: String(operation.summary ?? operation.operationId ?? `${method.toUpperCase()} ${path}`)
          .trim()
          .slice(0, 200),
        description: String(operation.description ?? '')
          .trim()
          .slice(0, 500),
        version,
        operationId: String(operation.operationId ?? '')
          .trim()
          .slice(0, 200),
        authRequired: auth.required,
        authScheme: auth.scheme,
        sensitive: isSensitivePath(path, tags),
        deprecated,
        tags,
        queryParameters: parameters.query,
        pathParameters: parameters.path,
        requestContentTypes: requestMediaTypes,
        responseContentTypes: responseMediaTypes,
        requestSchema,
        responseSchema: asRecord(responseSchema)
          ? (responseSchema as Prisma.InputJsonValue)
          : ({} as Prisma.InputJsonValue),
        schemaStatus:
          asRecord(requestSchema) && Object.keys(requestSchema as object).length > 0
            ? ApiSchemaStatus.VALID
            : ApiSchemaStatus.UNKNOWN,
      });
      if (endpoints.length >= 1000) {
        break;
      }
    }
    if (endpoints.length >= 1000) {
      break;
    }
  }

  return {
    endpoints,
    title: title || 'Imported API',
    version: documentVersion,
    contentHash: createHash('sha256').update(JSON.stringify(document)).digest('hex'),
  };
}

function presentPolicy(row: ApiPolicy | null, organizationId: string) {
  if (!row) {
    return {
      id: null,
      organizationId,
      ...DEFAULT_POLICY,
      createdAt: null,
      updatedAt: null,
      persisted: false,
    };
  }
  return { ...row, persisted: true };
}

interface ChangeDraft {
  changeType: ApiChangeType;
  message: string;
  previous: Prisma.InputJsonValue;
  current: Prisma.InputJsonValue;
}

interface ComparableEndpoint {
  authRequired: boolean;
  authScheme: string | null;
  deprecated: boolean;
  queryParameters: string[];
  pathParameters: string[];
  requestContentTypes: string[];
  responseContentTypes: string[];
  requestSchema: unknown;
  responseSchema: unknown;
}

function diffEndpointDefinitions(
  existing: ComparableEndpoint,
  next: ReturnType<typeof endpointDefinition>,
): ChangeDraft[] {
  const drafts: ChangeDraft[] = [];
  if (existing.authRequired !== next.authRequired || (existing.authScheme ?? null) !== next.authScheme) {
    drafts.push({
      changeType: ApiChangeType.AUTH_CHANGED,
      message: 'Authentication requirement or scheme changed in the specification.',
      previous: {
        authRequired: existing.authRequired,
        authScheme: existing.authScheme,
      },
      current: { authRequired: next.authRequired, authScheme: next.authScheme },
    });
  }
  const previousParameters = {
    queryParameters: [...existing.queryParameters].sort(),
    pathParameters: [...existing.pathParameters].sort(),
  };
  const currentParameters = {
    queryParameters: next.queryParameters,
    pathParameters: next.pathParameters,
  };
  const addedParameters = [
    ...currentParameters.queryParameters.filter(
      (name) => !previousParameters.queryParameters.includes(name),
    ),
    ...currentParameters.pathParameters.filter(
      (name) => !previousParameters.pathParameters.includes(name),
    ),
  ];
  const removedParameters = [
    ...previousParameters.queryParameters.filter(
      (name) => !currentParameters.queryParameters.includes(name),
    ),
    ...previousParameters.pathParameters.filter(
      (name) => !currentParameters.pathParameters.includes(name),
    ),
  ];
  if (addedParameters.length > 0) {
    drafts.push({
      changeType: ApiChangeType.PARAMETER_ADDED,
      message: `Parameter added: ${addedParameters.slice(0, 10).join(', ')}.`,
      previous: previousParameters,
      current: currentParameters,
    });
  }
  if (removedParameters.length > 0) {
    drafts.push({
      changeType: ApiChangeType.PARAMETER_REMOVED,
      message: `Parameter removed: ${removedParameters.slice(0, 10).join(', ')}.`,
      previous: previousParameters,
      current: currentParameters,
    });
  }
  if (
    canonicalJson(existing.requestSchema) !== canonicalJson(next.requestSchema) ||
    canonicalJson([...existing.requestContentTypes].sort()) !==
      canonicalJson(next.requestContentTypes)
  ) {
    drafts.push({
      changeType: ApiChangeType.REQUEST_SCHEMA_CHANGED,
      message: 'Request schema or request content types changed in the specification.',
      previous: {
        schema: existing.requestSchema,
        contentTypes: [...existing.requestContentTypes].sort(),
      } as unknown as Prisma.InputJsonValue,
      current: {
        schema: next.requestSchema,
        contentTypes: next.requestContentTypes,
      } as unknown as Prisma.InputJsonValue,
    });
  }
  if (
    canonicalJson(existing.responseSchema) !== canonicalJson(next.responseSchema) ||
    canonicalJson([...existing.responseContentTypes].sort()) !==
      canonicalJson(next.responseContentTypes)
  ) {
    drafts.push({
      changeType: ApiChangeType.RESPONSE_SCHEMA_CHANGED,
      message: 'Response schema or response content types changed in the specification.',
      previous: {
        schema: existing.responseSchema,
        contentTypes: [...existing.responseContentTypes].sort(),
      } as unknown as Prisma.InputJsonValue,
      current: {
        schema: next.responseSchema,
        contentTypes: next.responseContentTypes,
      } as unknown as Prisma.InputJsonValue,
    });
  }
  if (existing.deprecated !== next.deprecated) {
    drafts.push({
      changeType: ApiChangeType.STATUS_CHANGED,
      message: next.deprecated
        ? 'The specification now marks this operation as deprecated.'
        : 'The specification no longer marks this operation as deprecated.',
      previous: { deprecated: existing.deprecated },
      current: { deprecated: next.deprecated },
    });
  }
  return drafts;
}

@Injectable()
export class ApiSecurityService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  // ----------------------------------------------------------------- overview
  async overview(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const where = { organizationId: access.organizationId };
      const openWindow = Date.now() - 24 * 60 * 60 * 1000;
      const [
        policy,
        endpoints,
        sensitiveEndpoints,
        schemaIssues,
        specifications,
        routeLimits,
        openFindings,
        acknowledgedFindings,
        resolvedFindings,
        criticalFindings,
        recentFindings,
        recentEvents,
      ] = await Promise.all([
        tx.apiPolicy.findUnique({ where: { organizationId: access.organizationId } }),
        tx.apiEndpoint.count({ where }),
        tx.apiEndpoint.count({ where: { ...where, sensitive: true } }),
        tx.apiEndpoint.count({
          where: { ...where, schemaStatus: ApiSchemaStatus.INVALID },
        }),
        tx.apiSpecification.count({ where }),
        tx.apiRouteLimit.count({ where }),
        tx.apiFinding.count({ where: { ...where, status: ApiFindingStatus.OPEN } }),
        tx.apiFinding.count({ where: { ...where, status: ApiFindingStatus.ACKNOWLEDGED } }),
        tx.apiFinding.count({
          where: {
            ...where,
            status: { in: [ApiFindingStatus.RESOLVED, ApiFindingStatus.FALSE_POSITIVE] },
          },
        }),
        tx.apiFinding.count({
          where: {
            ...where,
            severity: EventSeverity.CRITICAL,
            status: { in: [ApiFindingStatus.OPEN, ApiFindingStatus.ACKNOWLEDGED] },
          },
        }),
        tx.apiFinding.findMany({
          where,
          orderBy: [{ lastSeenAt: 'desc' }],
          take: 10,
        }),
        tx.securityEvent.findMany({
          where: {
            ...where,
            category: 'API Security',
            occurredAt: { gte: new Date(openWindow) },
          },
          orderBy: [{ occurredAt: 'desc' }],
          take: 10,
        }),
      ]);

      return {
        policy: presentPolicy(policy, access.organizationId),
        endpoints: {
          total: endpoints,
          sensitive: sensitiveEndpoints,
          schemaIssues,
        },
        specifications: { total: specifications },
        routeLimits: { total: routeLimits },
        findings: {
          open: openFindings,
          acknowledged: acknowledgedFindings,
          resolved: resolvedFindings,
          critical: criticalFindings,
          recent: recentFindings,
        },
        recentEvents: recentEvents.map((event) => this.presentEvent(event)),
        window: { hours: 24 },
        simulated: false,
        dataFidelity: 'live-control-plane',
        notice:
          'API decisions run in the gateway from the cached policy snapshot. Findings and events shown here come from the control plane; request bodies are never retained.',
      };
    });
  }

  // --------------------------------------------------------------- endpoints
  async listEndpoints(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ApiEndpointQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ApiEndpointWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.method ? { method: query.method.toUpperCase() } : {}),
        ...(query.version ? { version: query.version } : {}),
        ...(query.sensitive === undefined ? {} : { sensitive: query.sensitive }),
        ...(query.schemaStatus ? { schemaStatus: query.schemaStatus } : {}),
        ...(query.search
          ? {
              OR: [
                { path: { contains: query.search, mode: 'insensitive' } },
                { name: { contains: query.search, mode: 'insensitive' } },
                { operationId: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.apiEndpoint.findMany({
          where,
          orderBy: [{ path: 'asc' }, { method: 'asc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            _count: {
              select: {
                findings: {
                  where: {
                    status: { in: [ApiFindingStatus.OPEN, ApiFindingStatus.ACKNOWLEDGED] },
                  },
                },
              },
            },
          },
        }),
        tx.apiEndpoint.count({ where }),
      ]);
      return page(
        items.map((item) => ({
          ...item,
          openFindings: item._count.findings,
          _count: undefined,
        })),
        total,
        query,
      );
    });
  }

  async getEndpoint(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'API endpoint not found');
    return this.run(access, auth, async (tx) => {
      const endpoint = presentValue(
        await tx.apiEndpoint.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'API endpoint not found',
      );
      const [findings, events] = await Promise.all([
        tx.apiFinding.findMany({
          where: { organizationId: access.organizationId, endpointId: endpoint.id },
          orderBy: [{ lastSeenAt: 'desc' }],
          take: 25,
        }),
        tx.securityEvent.findMany({
          where: {
            organizationId: access.organizationId,
            category: 'API Security',
            path: { contains: endpoint.path.replace(/\{[^}]+\}/g, '') },
          },
          orderBy: [{ occurredAt: 'desc' }],
          take: 25,
        }),
      ]);
      return {
        endpoint,
        findings,
        recentEvents: events.map((event) => this.presentEvent(event)),
      };
    });
  }

  // --------------------------------------------------------- specifications
  async listSpecifications(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const where = { organizationId: access.organizationId };
      const [items, total] = await Promise.all([
        tx.apiSpecification.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
          select: {
            id: true,
            name: true,
            version: true,
            format: true,
            endpointCount: true,
            contentHash: true,
            simulated: true,
            websiteId: true,
            importedById: true,
            createdAt: true,
            updatedAt: true,
          },
        }),
        tx.apiSpecification.count({ where }),
      ]);
      return { total, items };
    });
  }

  async importSpecification(
    access: OrganizationAccess,
    auth: AuthContext,
    input: ImportApiSpecificationInput,
  ) {
    const document = normalizeDocument(input.document);
    const parsed = parseSpecification(document);
    if (parsed.endpoints.length === 0) {
      throw errors.validation([
        { path: 'document.paths', message: 'No supported API operations were found' },
      ]);
    }
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const previousSpecification = await tx.apiSpecification.findFirst({
        where: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
        },
        orderBy: [{ createdAt: 'desc' }],
      });
      const specification = await tx.apiSpecification.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
          version: input.version,
          format: 'openapi-json',
          endpointCount: parsed.endpoints.length,
          contentHash: parsed.contentHash,
          document: document as Prisma.InputJsonValue,
          simulated: input.simulated,
          importedById: auth.user.id,
        },
      });

      const now = new Date();
      let added = 0;
      let changed = 0;

      for (const endpoint of parsed.endpoints) {
        const definition = endpointDefinition(endpoint);
        const key = {
          organizationId_method_path_version: {
            organizationId: access.organizationId,
            method: endpoint.method,
            path: endpoint.path,
            version: endpoint.version,
          },
        };
        const existing = await tx.apiEndpoint.findUnique({ where: key });
        const status = deriveStatus({
          deprecated: endpoint.deprecated,
          documented: true,
          observed: existing?.observed ?? false,
          lastSeenAt: existing?.lastSeenAt ?? null,
          now,
        });
        const record = existing
          ? await tx.apiEndpoint.update({
              where: { id: existing.id },
              data: {
                specificationId: specification.id,
                websiteId: input.websiteId ?? null,
                name: endpoint.name,
                description: endpoint.description,
                operationId: endpoint.operationId,
                authRequired: endpoint.authRequired,
                authScheme: endpoint.authScheme,
                sensitive: endpoint.sensitive,
                schemaStatus: endpoint.schemaStatus,
                requestSchema: endpoint.requestSchema,
                responseSchema: endpoint.responseSchema,
                tags: endpoint.tags,
                queryParameters: endpoint.queryParameters,
                pathParameters: endpoint.pathParameters,
                requestContentTypes: endpoint.requestContentTypes,
                responseContentTypes: endpoint.responseContentTypes,
                deprecated: endpoint.deprecated,
                documented: true,
                discoverySource:
                  existing.discoverySource === ApiDiscoverySource.OPENAPI_IMPORT
                    ? ApiDiscoverySource.OPENAPI_IMPORT
                    : existing.discoverySource,
                confidence: Math.max(existing.confidence, SOURCE_CONFIDENCE.OPENAPI_IMPORT),
                status,
              },
            })
          : await tx.apiEndpoint.create({
              data: {
                organizationId: access.organizationId,
                websiteId: input.websiteId ?? null,
                specificationId: specification.id,
                method: endpoint.method,
                path: endpoint.path,
                name: endpoint.name,
                description: endpoint.description,
                version: endpoint.version,
                operationId: endpoint.operationId,
                authRequired: endpoint.authRequired,
                authScheme: endpoint.authScheme,
                sensitive: endpoint.sensitive,
                schemaStatus: endpoint.schemaStatus,
                requestSchema: endpoint.requestSchema,
                responseSchema: endpoint.responseSchema,
                tags: endpoint.tags,
                queryParameters: endpoint.queryParameters,
                pathParameters: endpoint.pathParameters,
                requestContentTypes: endpoint.requestContentTypes,
                responseContentTypes: endpoint.responseContentTypes,
                deprecated: endpoint.deprecated,
                documented: true,
                observed: false,
                discoverySource: ApiDiscoverySource.OPENAPI_IMPORT,
                confidence: SOURCE_CONFIDENCE.OPENAPI_IMPORT,
                status,
                firstDiscoveredAt: now,
                firstSeenAt: now,
              },
            });

        if (!existing) {
          added += 1;
          await this.recordEndpointChange(tx, {
            organizationId: access.organizationId,
            endpointId: record.id,
            websiteId: record.websiteId,
            specificationId: specification.id,
            changeType: ApiChangeType.ENDPOINT_ADDED,
            confidence: ApiChangeConfidence.CONFIRMED_SCHEMA_CHANGE,
            message: `${endpoint.method} ${endpoint.path} was added to the imported specification.`,
            previous: {},
            current: definition as unknown as Prisma.InputJsonValue,
            detectedAt: now,
          });
        } else {
          const drafts = diffEndpointDefinitions(existing, definition);
          if (drafts.length > 0) {
            changed += 1;
            await tx.apiEndpoint.update({
              where: { id: record.id },
              data: { lastChangedAt: now },
            });
            for (const draft of drafts) {
              await this.recordEndpointChange(tx, {
                organizationId: access.organizationId,
                endpointId: record.id,
                websiteId: record.websiteId,
                specificationId: specification.id,
                changeType: draft.changeType,
                confidence: ApiChangeConfidence.CONFIRMED_SCHEMA_CHANGE,
                message: draft.message,
                previous: draft.previous,
                current: draft.current,
                detectedAt: now,
              });
            }
          }
        }

        await tx.apiEndpointSource.upsert({
          where: { endpointId_source: { endpointId: record.id, source: ApiDiscoverySource.OPENAPI_IMPORT } },
          create: {
            organizationId: access.organizationId,
            endpointId: record.id,
            source: ApiDiscoverySource.OPENAPI_IMPORT,
            confidence: SOURCE_CONFIDENCE.OPENAPI_IMPORT,
            firstObservedAt: now,
            lastObservedAt: now,
            evidence: { specificationId: specification.id, specificationVersion: specification.version },
          },
          update: {
            confidence: SOURCE_CONFIDENCE.OPENAPI_IMPORT,
            lastObservedAt: now,
            evidence: { specificationId: specification.id, specificationVersion: specification.version },
          },
        });

        await tx.apiEndpointSnapshot.create({
          data: {
            organizationId: access.organizationId,
            endpointId: record.id,
            websiteId: record.websiteId,
            specificationId: specification.id,
            source: ApiDiscoverySource.OPENAPI_IMPORT,
            method: record.method,
            path: record.path,
            version: record.version,
            definition: definition as unknown as Prisma.InputJsonValue,
            contentHash: definitionHash(definition),
            capturedAt: now,
          },
        });
      }

      // A previous version of the same named specification is the only safe
      // source for "removed from specification" detection. Runtime removal is
      // never inferred from this diff.
      let removed = 0;
      if (previousSpecification) {
        const previousSnapshots = await tx.apiEndpointSnapshot.findMany({
          where: {
            organizationId: access.organizationId,
            specificationId: previousSpecification.id,
          },
          orderBy: [{ capturedAt: 'desc' }],
        });
        const present = new Set(
          parsed.endpoints.map((endpoint) => `${endpoint.method} ${endpoint.path} ${endpoint.version}`),
        );
        const handled = new Set<string>();
        for (const snapshot of previousSnapshots) {
          const key = `${snapshot.method} ${snapshot.path} ${snapshot.version}`;
          if (present.has(key) || handled.has(key)) {
            continue;
          }
          handled.add(key);
          const endpoint = await tx.apiEndpoint.findFirst({
            where: {
              organizationId: access.organizationId,
              method: snapshot.method,
              path: snapshot.path,
              version: snapshot.version,
            },
          });
          if (!endpoint) continue;
          removed += 1;
          const status = deriveStatus({
            deprecated: endpoint.deprecated,
            documented: false,
            observed: endpoint.observed,
            lastSeenAt: endpoint.lastSeenAt,
            now,
          });
          await tx.apiEndpoint.update({
            where: { id: endpoint.id },
            data: { documented: false, status, lastChangedAt: now },
          });
          await this.recordEndpointChange(tx, {
            organizationId: access.organizationId,
            endpointId: endpoint.id,
            websiteId: endpoint.websiteId,
            specificationId: specification.id,
            changeType: ApiChangeType.ENDPOINT_REMOVED,
            confidence: isFresh(endpoint.lastSeenAt, now)
              ? ApiChangeConfidence.OBSERVED_TRAFFIC_CHANGE
              : ApiChangeConfidence.UNVERIFIED_REMOVAL,
            message: isFresh(endpoint.lastSeenAt, now)
              ? `${snapshot.method} ${snapshot.path} was removed from the specification but still has recent telemetry.`
              : `${snapshot.method} ${snapshot.path} was removed from the specification; runtime removal is not verified.`,
            previous: snapshot.definition as Prisma.InputJsonValue,
            current: {},
            detectedAt: now,
          });
        }
      }

      await this.recordAudit(
        tx,
        access,
        auth,
        'api_specification.import',
        'api_specification',
        specification.id,
        {
          name: specification.name,
          version: specification.version,
          endpointCount: specification.endpointCount,
          added,
          changed,
          removed,
        },
      );

      return { specification, endpointCount: parsed.endpoints.length, added, changed, removed };
    });
  }

  private recordEndpointChange(
    tx: DatabaseTransaction,
    data: {
      organizationId: string;
      endpointId: string | null;
      websiteId: string | null;
      specificationId: string | null;
      changeType: ApiChangeType;
      confidence: ApiChangeConfidence;
      message: string;
      previous: Prisma.InputJsonValue;
      current: Prisma.InputJsonValue;
      detectedAt: Date;
    },
  ) {
    return tx.apiEndpointChange.create({ data });
  }

  async deleteSpecification(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
  ) {
    assertValidId(id, 'API specification not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.apiSpecification.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'API specification not found',
      );
      await tx.apiSpecification.delete({ where: { id: existing.id } });
      await this.recordAudit(
        tx,
        access,
        auth,
        'api_specification.delete',
        'api_specification',
        id,
        { name: existing.name },
      );
      return { deleted: true, id };
    });
  }

  // ---------------------------------------------------------------- findings
  async listFindings(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ApiFindingQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ApiFindingWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.type ? { type: query.type } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
      };
      const [items, total] = await Promise.all([
        tx.apiFinding.findMany({
          where,
          orderBy: [{ lastSeenAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            endpoint: { select: { id: true, method: true, path: true, version: true } },
          },
        }),
        tx.apiFinding.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async updateFinding(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateApiFindingInput,
  ) {
    assertValidId(id, 'API finding not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.apiFinding.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'API finding not found',
      );
      const now = new Date();
      const record = await tx.apiFinding.update({
        where: { id: existing.id },
        data: {
          status: input.status,
          acknowledgedAt:
            input.status === ApiFindingStatus.ACKNOWLEDGED ? now : existing.acknowledgedAt,
          resolvedAt:
            input.status === ApiFindingStatus.RESOLVED ||
            input.status === ApiFindingStatus.FALSE_POSITIVE
              ? now
              : null,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'api_finding.update',
        'api_finding',
        record.id,
        {
          status: record.status,
          type: record.type,
          ...(input.note ? { note: input.note } : {}),
        },
      );
      return record;
    });
  }

  // ------------------------------------------------------------------ policy
  async getPolicy(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const policy = await tx.apiPolicy.findUnique({
        where: { organizationId: access.organizationId },
      });
      return presentPolicy(policy, access.organizationId);
    });
  }

  async updatePolicy(
    access: OrganizationAccess,
    auth: AuthContext,
    input: UpdateApiPolicyInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const policy = await tx.apiPolicy.upsert({
        where: { organizationId: access.organizationId },
        create: { organizationId: access.organizationId, ...input },
        update: input,
      });
      await this.recordAudit(tx, access, auth, 'api_policy.update', 'api_policy', policy.id, {
        mode: policy.mode,
        enabled: policy.enabled,
      });
      return { ...policy, persisted: true };
    });
  }

  // ------------------------------------------------------------- route limits
  async listRouteLimits(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ApiRouteLimitQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ApiRouteLimitWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
      };
      const [items, total] = await Promise.all([
        tx.apiRouteLimit.findMany({
          where,
          orderBy: [{ priority: 'asc' }, { createdAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.apiRouteLimit.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createRouteLimit(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateApiRouteLimitInput,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const record = await tx.apiRouteLimit.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          method: input.method,
          pathPattern: input.pathPattern,
          threshold: input.threshold,
          windowSeconds: input.windowSeconds,
          action: input.action,
          keySource: input.keySource,
          priority: input.priority,
          enabled: input.enabled,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'api_route_limit.create',
        'api_route_limit',
        record.id,
        { pathPattern: record.pathPattern, method: record.method },
      );
      return record;
    });
  }

  async updateRouteLimit(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateApiRouteLimitInput,
  ) {
    assertValidId(id, 'API route limit not found');
    return this.run(access, auth, async (tx) => {
      if (input.websiteId !== undefined) {
        await this.assertWebsite(tx, access, input.websiteId ?? null);
      }
      const existing = presentValue(
        await tx.apiRouteLimit.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'API route limit not found',
      );
      const record = await tx.apiRouteLimit.update({
        where: { id: existing.id },
        data: {
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId ?? null }),
          ...(input.method === undefined ? {} : { method: input.method }),
          ...(input.pathPattern === undefined ? {} : { pathPattern: input.pathPattern }),
          ...(input.threshold === undefined ? {} : { threshold: input.threshold }),
          ...(input.windowSeconds === undefined ? {} : { windowSeconds: input.windowSeconds }),
          ...(input.action === undefined ? {} : { action: input.action }),
          ...(input.keySource === undefined ? {} : { keySource: input.keySource }),
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'api_route_limit.update',
        'api_route_limit',
        record.id,
        { pathPattern: record.pathPattern, method: record.method },
      );
      return record;
    });
  }

  async deleteRouteLimit(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'API route limit not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.apiRouteLimit.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'API route limit not found',
      );
      await tx.apiRouteLimit.delete({ where: { id: existing.id } });
      await this.recordAudit(
        tx,
        access,
        auth,
        'api_route_limit.delete',
        'api_route_limit',
        id,
        { pathPattern: existing.pathPattern },
      );
      return { deleted: true, id };
    });
  }

  // --------------------------------------------------------------- incidents
  /**
   * Incident history is derived from persisted findings plus recent API
   * security events. No fabricated incidents are created when neither exists.
   */
  async listIncidents(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ApiIncidentQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const findingWhere: Prisma.ApiFindingWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.type ? { type: query.type } : {}),
        ...(query.status ? { status: query.status } : {}),
      };
      const eventWhere: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        category: 'API Security',
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
      };
      const [findings, findingsTotal, events, eventsTotal] = await Promise.all([
        tx.apiFinding.findMany({
          where: findingWhere,
          orderBy: [{ lastSeenAt: 'desc' }],
          take: query.limit + query.offset,
        }),
        tx.apiFinding.count({ where: findingWhere }),
        tx.securityEvent.findMany({
          where: eventWhere,
          orderBy: [{ occurredAt: 'desc' }],
          take: query.limit + query.offset,
        }),
        tx.securityEvent.count({ where: eventWhere }),
      ]);

      const items = [
        ...findings.map((finding) => ({
          id: finding.id,
          source: 'finding' as const,
          type: finding.type,
          severity: finding.severity,
          status: finding.status,
          title: finding.title,
          description: finding.description,
          websiteId: finding.websiteId,
          endpointId: finding.endpointId,
          occurrenceCount: finding.occurrenceCount,
          timestamp: finding.lastSeenAt,
          firstSeenAt: finding.firstSeenAt,
        })),
        ...events.map((event) => ({
          id: event.id,
          source: 'event' as const,
          type: this.eventFindingType(event.metadata),
          severity: event.severity,
          status: 'OBSERVED' as const,
          title: event.ruleId,
          description: `${event.method} ${event.path}`,
          websiteId: event.websiteId,
          endpointId: null,
          occurrenceCount: 1,
          timestamp: event.occurredAt,
          firstSeenAt: event.occurredAt,
        })),
      ]
        .sort((left, right) => right.timestamp.getTime() - left.timestamp.getTime())
        .slice(query.offset, query.offset + query.limit);

      return {
        total: findingsTotal + eventsTotal,
        limit: query.limit,
        offset: query.offset,
        items,
      };
    });
  }

  // ----------------------------------------------------------------- reports
  async listReports(access: OrganizationAccess, auth: AuthContext, query: ApiReportQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ReportWhereInput = {
        organizationId: access.organizationId,
        ...(query.format ? { format: query.format } : {}),
      };
      const [items, total] = await Promise.all([
        tx.report.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.report.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createReport(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateApiReportInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const summary = await this.buildSummary(tx, access, input.rangeStart, input.rangeEnd);
      const report = await tx.report.create({
        data: {
          organizationId: access.organizationId,
          name: input.name,
          format: input.format,
          status: ReportStatus.READY,
          rangeStart: input.rangeStart,
          rangeEnd: input.rangeEnd,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(tx, access, auth, 'api_report.create', 'report', report.id, {
        name: report.name,
        format: report.format,
      });
      return { report, summary };
    });
  }

  async getReport(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Report not found');
    return this.run(access, auth, async (tx) => {
      const report = presentValue(
        await tx.report.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Report not found',
      );
      const summary = await this.buildSummary(tx, access, report.rangeStart, report.rangeEnd);
      return { report, summary };
    });
  }

  // ----------------------------------------------------------------- helpers
  private async buildSummary(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    rangeStart: Date,
    rangeEnd: Date,
  ) {
    const window = { gte: rangeStart, lte: rangeEnd };
    const [findings, events, endpoints, findingsByType] = await Promise.all([
      tx.apiFinding.findMany({
        where: {
          organizationId: access.organizationId,
          lastSeenAt: window,
        },
        select: { type: true, severity: true, status: true },
      }),
      tx.securityEvent.findMany({
        where: {
          organizationId: access.organizationId,
          category: 'API Security',
          occurredAt: window,
        },
        select: { action: true, severity: true },
      }),
      tx.apiEndpoint.count({ where: { organizationId: access.organizationId } }),
      tx.apiFinding.groupBy({
        by: ['type'],
        where: { organizationId: access.organizationId, lastSeenAt: window },
        _count: { _all: true },
      }),
    ]);

    const bySeverity: Record<string, number> = {};
    for (const finding of findings) {
      bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
    }
    const blocked = events.filter((event) => event.action === 'BLOCK').length;

    return {
      rangeStart,
      rangeEnd,
      endpoints,
      findings: {
        total: findings.length,
        open: findings.filter((finding) => finding.status === ApiFindingStatus.OPEN).length,
        bySeverity,
        byType: Object.fromEntries(
          findingsByType.map((entry) => [entry.type, entry._count._all]),
        ),
      },
      events: {
        total: events.length,
        blocked,
      },
      simulated: false,
      notice:
        'Counts are derived from control-plane findings and API security events in the requested range. No values are fabricated.',
    };
  }

  private presentEvent(event: {
    id: string;
    occurredAt: Date;
    method: string;
    path: string;
    statusCode: number;
    ruleId: string;
    category: string;
    action: string;
    severity: string;
    sourceIp: string;
    websiteId: string | null;
    metadata: unknown;
  }) {
    return {
      id: event.id,
      occurredAt: event.occurredAt,
      method: event.method,
      path: event.path,
      statusCode: event.statusCode,
      ruleId: event.ruleId,
      category: event.category,
      action: event.action,
      severity: event.severity,
      sourceIp: event.sourceIp,
      websiteId: event.websiteId,
      type: this.eventFindingType(event.metadata),
    };
  }

  private eventFindingType(metadata: unknown): ApiFindingType | null {
    const record = asRecord(metadata);
    const raw = String(record?.api_type ?? '')
      .trim()
      .toUpperCase();
    return Object.values(ApiFindingType).includes(raw as ApiFindingType)
      ? (raw as ApiFindingType)
      : null;
  }

  private async assertWebsite(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    websiteId: string | null,
  ): Promise<void> {
    if (!websiteId) {
      return;
    }
    const website = await tx.website.findFirst({
      where: { id: websiteId, organizationId: access.organizationId },
      select: { id: true },
    });
    if (!website) {
      throw errors.notFound('Website not found');
    }
  }
}
