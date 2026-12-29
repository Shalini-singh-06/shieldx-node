import { randomUUID } from 'node:crypto';
import { z } from 'zod';

export const organizationIdSchema = z.string().uuid('organizationId must be a UUID');
export const eventIdSchema = z.string().uuid('eventId must be a UUID');

export const eventActionSchema = z.enum(['allow', 'block', 'challenge', 'log']);
export type EventAction = z.infer<typeof eventActionSchema>;

export const eventSeveritySchema = z.enum(['info', 'low', 'medium', 'high', 'critical']);
export type EventSeverity = z.infer<typeof eventSeveritySchema>;

export const httpMethodSchema = z.enum([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
]);

export const securityEventIngestSchema = z.object({
  organizationId: organizationIdSchema,
  occurredAt: z.string().datetime({ offset: true }),
  sourceIp: z.union([z.ipv4(), z.ipv6()], {
    message: 'sourceIp must be a valid IPv4 or IPv6 address',
  }),
  method: httpMethodSchema,
  path: z.string().min(1).max(2048),
  statusCode: z.number().int().min(100).max(599),
  ruleId: z.string().min(1).max(128),
  action: eventActionSchema,
  severity: eventSeveritySchema,
  metadata: z.record(z.string(), z.unknown()).default({}),
});
export type SecurityEventIngest = z.infer<typeof securityEventIngestSchema>;

export const securityEventSchema = securityEventIngestSchema.extend({
  eventId: eventIdSchema,
  receivedAt: z.string().datetime({ offset: true }),
});
export type SecurityEvent = z.infer<typeof securityEventSchema>;

export const policyModeSchema = z.enum(['monitor', 'enforce']);
export const policyRuleSchema = z.object({
  id: z.string().min(1).max(64),
  description: z.string().min(1).max(500),
  enabled: z.boolean(),
  action: eventActionSchema,
  match: z.object({
    pathPattern: z.string().min(1).max(512),
    methods: z.array(httpMethodSchema).min(1).optional(),
  }),
  severity: eventSeveritySchema.default('medium'),
});
export type PolicyRule = z.infer<typeof policyRuleSchema>;

export const policyDocumentSchema = z
  .object({
    schemaVersion: z.literal(1),
    policyId: z.string().uuid(),
    organizationId: organizationIdSchema,
    name: z.string().min(1).max(128),
    version: z.number().int().positive(),
    mode: policyModeSchema,
    rules: z.array(policyRuleSchema),
    createdAt: z.string().datetime({ offset: true }),
    createdBy: z.string().min(1).max(128),
  })
  .superRefine((policy, context) => {
    const ids = new Set<string>();
    for (const rule of policy.rules) {
      if (ids.has(rule.id)) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['rules'],
          message: `Duplicate policy rule id: ${rule.id}`,
        });
      }
      ids.add(rule.id);
    }
  });
export type PolicyDocument = z.infer<typeof policyDocumentSchema>;

export function parseSecurityEvent(value: unknown): SecurityEventIngest {
  return securityEventIngestSchema.parse(value);
}

export function safeParseSecurityEvent(value: unknown) {
  return securityEventIngestSchema.safeParse(value);
}

// ---------------------------------------------------------------------------
// Phase 9 security event contract (v2)
// ---------------------------------------------------------------------------
//
// v2 is the canonical event shape produced by the gateway and consumed by the
// event collector and processor. The legacy v1 schema above remains exported so
// old producers keep working while they are migrated; every legacy event is
// normalized into a v2 event before it reaches storage.
//
// Request payloads are deliberately absent from the contract. `metadata` is
// scrubbed on the way in so a producer cannot accidentally persist headers,
// cookies, bodies or credentials.

const MAX_METADATA_DEPTH = 4;
const MAX_METADATA_KEYS = 64;
const MAX_METADATA_ARRAY = 64;
const MAX_METADATA_STRING = 1024;

const sensitiveMetadataKeyPattern =
  /^(authorization|proxy-authorization|cookie|cookies|set-cookie|password|passwd|pass|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|session|session[_-]?id|api[_-]?key|private[_-]?key|body|raw[_-]?body|request[_-]?body|requestbody|payload|headers|query|querystring|form|formdata|credentials)$/i;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Returns a JSON-safe, bounded copy of event metadata with common sensitive
 * fields removed. This runs before validation so oversized or cyclic values
 * cannot be stored by mistake.
 */
export function sanitizeEventMetadata(value: unknown, depth = 0): Record<string, unknown> {
  if (!isPlainObject(value) || depth > MAX_METADATA_DEPTH) {
    return {};
  }
  const result: Record<string, unknown> = {};
  let keys = 0;
  for (const [key, entry] of Object.entries(value)) {
    if (keys >= MAX_METADATA_KEYS) {
      break;
    }
    if (sensitiveMetadataKeyPattern.test(key)) {
      continue;
    }
    const cleanKey = key.slice(0, 120);
    if (cleanKey.length === 0) {
      continue;
    }
    if (typeof entry === 'string') {
      result[cleanKey] = entry.length > MAX_METADATA_STRING ? entry.slice(0, MAX_METADATA_STRING) : entry;
    } else if (typeof entry === 'number' || typeof entry === 'boolean' || entry === null) {
      result[cleanKey] = entry;
    } else if (Array.isArray(entry)) {
      result[cleanKey] = entry
        .slice(0, MAX_METADATA_ARRAY)
        .map((item) => {
          if (typeof item === 'string') {
            return item.length > MAX_METADATA_STRING ? item.slice(0, MAX_METADATA_STRING) : item;
          }
          if (typeof item === 'number' || typeof item === 'boolean' || item === null) {
            return item;
          }
          return sanitizeEventMetadata(item, depth + 1);
        });
    } else if (isPlainObject(entry)) {
      result[cleanKey] = sanitizeEventMetadata(entry, depth + 1);
    }
    keys += 1;
  }
  return result;
}

export const eventCategorySchema = z.string().trim().min(1).max(120);
export const requestIdSchema = z.string().trim().min(1).max(128);
export const gatewayIdSchema = z.string().trim().min(1).max(128);

const eventMetadataSchema = z
  .record(z.string(), z.unknown())
  .default({})
  .transform((value) => sanitizeEventMetadata(value));

export const securityEventV2Schema = z.object({
  schemaVersion: z.literal(2).default(2),
  eventId: eventIdSchema,
  organizationId: organizationIdSchema,
  websiteId: z.string().uuid('websiteId must be a UUID').nullable().optional(),
  occurredAt: z.string().datetime({ offset: true }),
  requestId: requestIdSchema,
  sourceIp: z.union([z.ipv4(), z.ipv6()], {
    message: 'sourceIp must be a valid IPv4 or IPv6 address',
  }),
  category: eventCategorySchema.default('Uncategorized'),
  ruleId: z.string().trim().min(1).max(128),
  severity: eventSeveritySchema,
  action: eventActionSchema,
  gatewayId: gatewayIdSchema,
  method: httpMethodSchema.optional(),
  path: z.string().min(1).max(2048).optional(),
  statusCode: z.number().int().min(100).max(599).optional(),
  /**
   * Phase 17: the source's own short explanation for the reported action.
   * Absent means the source did not report one, never "no reason occurred".
   */
  actionReason: z.string().trim().min(1).max(500).optional(),
  /** When the response was completed, if the producer measured it. */
  responseAt: z.string().datetime({ offset: true }).optional(),
  /** Observed request duration in milliseconds, if measured by the producer. */
  durationMs: z.number().int().min(0).max(600_000).optional(),
  /** Service that produced the response, if the producer knows it. */
  respondingService: z.string().trim().min(1).max(160).optional(),
  metadata: eventMetadataSchema,
});
export type SecurityEventV2 = z.infer<typeof securityEventV2Schema>;

export const MAX_EVENT_BATCH_SIZE = 500;

export const securityEventBatchSchema = z.object({
  schemaVersion: z.literal(2).default(2),
  batchId: z.string().uuid('batchId must be a UUID'),
  gatewayId: gatewayIdSchema,
  sentAt: z.string().datetime({ offset: true }),
  events: z.array(securityEventV2Schema).min(1).max(MAX_EVENT_BATCH_SIZE),
});
export type SecurityEventBatch = z.infer<typeof securityEventBatchSchema>;

/**
 * Normalizes either a v1 gateway event or a v2 event into the v2 shape.
 * Legacy events are assigned a fresh event id and a synthetic request id; they
 * carry no gateway identifier so a stable `legacy` marker is used instead.
 */
export function normalizeSecurityEvent(value: unknown): SecurityEventV2 {
  if (isPlainObject(value) && value.schemaVersion === 2) {
    return securityEventV2Schema.parse(value);
  }
  const legacy = securityEventIngestSchema.parse(value);
  return securityEventV2Schema.parse({
    schemaVersion: 2,
    eventId: randomUUID(),
    organizationId: legacy.organizationId,
    websiteId: null,
    occurredAt: legacy.occurredAt,
    requestId: isPlainObject(value) && typeof value.requestId === 'string'
      ? value.requestId
      : `legacy-${randomUUID()}`,
    sourceIp: legacy.sourceIp,
    category: isPlainObject(value) && typeof value.category === 'string'
      ? value.category
      : 'Uncategorized',
    ruleId: legacy.ruleId,
    severity: legacy.severity,
    action: legacy.action,
    gatewayId: isPlainObject(value) && typeof value.gatewayId === 'string'
      ? value.gatewayId
      : 'legacy-gateway',
    method: legacy.method,
    path: legacy.path,
    statusCode: legacy.statusCode,
    metadata: legacy.metadata,
  });
}

export function safeParseSecurityEventV2(value: unknown) {
  return securityEventV2Schema.safeParse(value);
}

export function parseSecurityEventBatch(value: unknown): SecurityEventBatch {
  const batch = securityEventBatchSchema.parse(value);
  const batchIds = new Set(batch.events.map((event: SecurityEventV2) => event.eventId));
  if (batchIds.size !== batch.events.length) {
    throw new z.ZodError([
      {
        code: z.ZodIssueCode.custom,
        path: ['events'],
        message: 'Duplicate eventId values are not allowed inside a batch',
      },
    ]);
  }
  return batch;
}
