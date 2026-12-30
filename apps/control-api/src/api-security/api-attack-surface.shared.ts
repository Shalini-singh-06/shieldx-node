import { createHash } from 'node:crypto';
import {
  ApiDiscoverySource,
  ApiEndpointStatus,
  type ApiSchemaStatus,
} from '@shieldx/database';

/** A new/changed endpoint stays highlighted for this many days. */
export const ATTACK_SURFACE_WINDOW_DAYS = 30;
/** Passive observations older than this are not treated as "recent traffic". */
export const OBSERVATION_FRESH_DAYS = 30;

export const API_HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'] as const;

export const SOURCE_CONFIDENCE: Record<ApiDiscoverySource, number> = {
  [ApiDiscoverySource.OPENAPI_IMPORT]: 95,
  [ApiDiscoverySource.GATEWAY_TELEMETRY]: 80,
  [ApiDiscoverySource.MANUAL_ENTRY]: 70,
  [ApiDiscoverySource.APPLICATION_INVENTORY]: 60,
};

export const SOURCE_LABELS: Record<ApiDiscoverySource, string> = {
  [ApiDiscoverySource.OPENAPI_IMPORT]: 'OpenAPI import',
  [ApiDiscoverySource.GATEWAY_TELEMETRY]: 'Gateway telemetry',
  [ApiDiscoverySource.MANUAL_ENTRY]: 'Manual entry',
  [ApiDiscoverySource.APPLICATION_INVENTORY]: 'Application inventory',
};

/** Names only. Values, examples and request bodies are never persisted. */
export interface EndpointDefinition {
  method: string;
  path: string;
  version: string;
  name: string;
  description: string;
  authRequired: boolean;
  authScheme: string | null;
  deprecated: boolean;
  queryParameters: string[];
  pathParameters: string[];
  requestContentTypes: string[];
  responseContentTypes: string[];
  requestSchema: unknown;
  responseSchema: unknown;
  tags: string[];
  schemaStatus: ApiSchemaStatus;
}

export interface DefinitionSource {
  method: string;
  path: string;
  version: string;
  name: string;
  description: string;
  authRequired: boolean;
  authScheme: string | null;
  deprecated: boolean;
  queryParameters: string[];
  pathParameters: string[];
  requestContentTypes: string[];
  responseContentTypes: string[];
  requestSchema: unknown;
  responseSchema: unknown;
  tags: string[];
  schemaStatus: ApiSchemaStatus;
}

export function endpointDefinition(endpoint: DefinitionSource): EndpointDefinition {
  return {
    method: endpoint.method,
    path: endpoint.path,
    version: endpoint.version,
    name: endpoint.name,
    description: endpoint.description,
    authRequired: endpoint.authRequired,
    authScheme: endpoint.authScheme,
    deprecated: endpoint.deprecated,
    queryParameters: [...endpoint.queryParameters].sort(),
    pathParameters: [...endpoint.pathParameters].sort(),
    requestContentTypes: [...endpoint.requestContentTypes].sort(),
    responseContentTypes: [...endpoint.responseContentTypes].sort(),
    requestSchema: endpoint.requestSchema,
    responseSchema: endpoint.responseSchema,
    tags: [...endpoint.tags].sort(),
    schemaStatus: endpoint.schemaStatus,
  };
}

/** Stable JSON so content hashes only change when the definition changes. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalJson(entry)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}

export function definitionHash(definition: unknown): string {
  return createHash('sha256').update(canonicalJson(definition)).digest('hex');
}

const UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_SEGMENT = /^[0-9a-f]{16,}$/i;
const NUMERIC_SEGMENT = /^\d+$/;
const STATIC_ASSET = /\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|txt|xml|webp|avif|mp4|pdf)$/i;

/**
 * Groups observed traffic by a bounded path shape. Identifier-looking segments
 * become `{id}` so one resource does not create thousands of inventory rows.
 * Query strings are discarded, so query values are never stored.
 */
export function normalizeObservedPath(raw: string): string | null {
  const withoutQuery = raw.split(/[?#]/, 1)[0]?.trim() ?? '';
  if (!withoutQuery.startsWith('/') || withoutQuery.length > 500) {
    return null;
  }
  if (STATIC_ASSET.test(withoutQuery)) {
    return null;
  }
  const segments = withoutQuery.split('/').map((segment) => {
    if (UUID_SEGMENT.test(segment) || HEX_SEGMENT.test(segment) || NUMERIC_SEGMENT.test(segment)) {
      return '{id}';
    }
    return segment;
  });
  const normalized = segments.join('/') || '/';
  return normalized.length > 500 ? null : normalized;
}

export function versionFromPath(path: string, fallback = 'v1'): string {
  const match = /(?:^|\/)(v[0-9][0-9A-Za-z._-]{0,15})(?:\/|$)/.exec(path);
  if (match?.[1]) {
    return match[1];
  }
  return fallback || 'v1';
}

export function isFresh(date: Date | null | undefined, now = new Date()): boolean {
  if (!date) return false;
  return now.getTime() - date.getTime() <= OBSERVATION_FRESH_DAYS * 86_400_000;
}

/**
 * Status describes evidence, not security. A documented endpoint that has no
 * recent telemetry stays ACTIVE (the spec says it exists); a specification
 * removal with no traffic becomes INACTIVE but is never deleted.
 */
export function deriveStatus(input: {
  deprecated: boolean;
  documented: boolean;
  observed: boolean;
  lastSeenAt: Date | null;
  now?: Date;
}): ApiEndpointStatus {
  if (input.deprecated) {
    return ApiEndpointStatus.DEPRECATED;
  }
  if (input.documented || isFresh(input.lastSeenAt, input.now)) {
    return ApiEndpointStatus.ACTIVE;
  }
  if (input.observed || input.lastSeenAt) {
    return ApiEndpointStatus.INACTIVE;
  }
  return ApiEndpointStatus.UNVERIFIED;
}

export type RiskSeverity = 'info' | 'low' | 'medium';

export interface RiskIndicator {
  code: string;
  severity: RiskSeverity;
  label: string;
  recommendation: string;
  evidence: string;
}

const SENSITIVE_PARAMETER = /(?:pass(?:word)?|secret|token|api[_-]?key|access[_-]?key|credential|auth|session|cookie|signature|otp|pin)/i;

/**
 * Review recommendations derived only from stored metadata. These are never
 * reported as confirmed vulnerabilities.
 */
export function buildRiskIndicators(endpoint: {
  documented: boolean;
  observed: boolean;
  deprecated: boolean;
  status: ApiEndpointStatus;
  authRequired: boolean;
  authScheme: string | null;
  queryParameters: string[];
  pathParameters: string[];
  schemaStatus: ApiSchemaStatus;
}): RiskIndicator[] {
  const indicators: RiskIndicator[] = [];
  if (!endpoint.documented) {
    indicators.push({
      code: 'MISSING_DOCUMENTATION',
      severity: 'low',
      label: 'No imported specification',
      recommendation:
        'Import an authorized OpenAPI/Swagger document or register the endpoint manually to record its intended contract.',
      evidence: endpoint.observed
        ? 'Observed in gateway telemetry without a matching specification.'
        : 'Inventory record has no linked specification.',
    });
  }
  if (endpoint.documented && endpoint.authRequired === false) {
    indicators.push({
      code: 'NO_AUTH_DECLARED',
      severity: 'medium',
      label: 'No authentication declared',
      recommendation:
        'Confirm whether this operation is intentionally public. If not, declare its security requirement in the specification.',
      evidence: 'The specification declares no security requirement for this operation.',
    });
  }
  if (endpoint.documented && endpoint.authRequired && !endpoint.authScheme) {
    indicators.push({
      code: 'AUTH_SCHEME_UNKNOWN',
      severity: 'info',
      label: 'Authentication scheme not named',
      recommendation:
        'Name the security scheme in the specification so reviewers can verify the mechanism.',
      evidence: 'Authentication is required but the scheme name could not be derived.',
    });
  }
  if (endpoint.deprecated || endpoint.status === ApiEndpointStatus.DEPRECATED) {
    indicators.push({
      code: 'DEPRECATED_ENDPOINT',
      severity: 'info',
      label: 'Deprecated endpoint',
      recommendation: 'Confirm a retirement plan and remove the operation from documentation when it is gone.',
      evidence: 'The endpoint is flagged as deprecated.',
    });
  }
  const sensitiveNames = [...endpoint.queryParameters, ...endpoint.pathParameters].filter((name) =>
    SENSITIVE_PARAMETER.test(name),
  );
  if (sensitiveNames.length > 0) {
    indicators.push({
      code: 'SENSITIVE_PARAMETER_NAME',
      severity: 'info',
      label: 'Sensitive-looking parameter names',
      recommendation:
        'Review how these parameters are handled. Never place credentials or tokens in URLs or logs.',
      evidence: `Parameter names: ${sensitiveNames.slice(0, 8).join(', ')}`,
    });
  }
  if (endpoint.schemaStatus === 'UNKNOWN') {
    indicators.push({
      code: 'SCHEMA_NOT_DESCRIBED',
      severity: 'info',
      label: 'Request schema not described',
      recommendation: 'Add a bounded request schema to the specification so schema validation can be enabled.',
      evidence: 'No request schema descriptors were recorded.',
    });
  }
  return indicators;
}

export const RISK_DISCLAIMER =
  'These indicators are review recommendations derived from stored metadata. They are not confirmed vulnerabilities and do not affect gateway enforcement automatically.';
