import { z } from 'zod';

export const appEnvSchema = z.enum(['development', 'test', 'staging', 'production']);
export type AppEnv = z.infer<typeof appEnvSchema>;

export const logLevelSchema = z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']);
export type LogLevel = z.infer<typeof logLevelSchema>;

const portSchema = (fallback: number) =>
  z.coerce
    .number()
    .int()
    .min(1, 'Port must be greater than 0')
    .max(65535, 'Port must be 65535 or lower')
    .default(fallback);

const postgresUrlSchema = z
  .string()
  .min(1)
  .refine(
    (value) => value.startsWith('postgresql://') || value.startsWith('postgres://'),
    'Expected a postgresql:// or postgres:// connection string',
  );

const redisUrlSchema = z
  .string()
  .min(1)
  .refine(
    (value) => value.startsWith('redis://') || value.startsWith('rediss://'),
    'Expected a redis:// or rediss:// connection string',
  );

export const baseServiceEnvSchema = z.object({
  APP_ENV: appEnvSchema.default('development'),
  LOG_LEVEL: logLevelSchema.default('info'),
  SERVICE_VERSION: z.string().min(1).default('0.1.0'),
});

export const datastoreEnvSchema = baseServiceEnvSchema.extend({
  DATABASE_URL: postgresUrlSchema,
  REDIS_URL: redisUrlSchema,
});

const booleanStringSchema = z
  .enum(['true', 'false'])
  .optional()
  .transform((value) => value === 'true');

const booleanFlagSchema = (fallback: boolean) =>
  z
    .enum(['true', 'false'])
    .default(fallback ? 'true' : 'false')
    .transform((value) => value === 'true');

const portListSchema = z
  .string()
  .default('80,443,8080,8443')
  .transform((value) =>
    value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
      .map((item) => Number(item)),
  )
  .refine(
    (ports) =>
      ports.length > 0 &&
      ports.every((port) => Number.isInteger(port) && port >= 1 && port <= 65535),
    'ONBOARDING_ALLOWED_PORTS must be a comma-separated list of valid ports',
  );

const eventBusDriverSchema = z.enum(['redis-streams', 'kafka', 'kinesis']).default('redis-streams');

const csvListSchema = z
  .string()
  .default('')
  .transform((value) =>
    value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean),
  );

/**
 * Message-bus settings shared by the collector (producer) and the event
 * processor (consumer). Redis Streams is the local default because this
 * environment has no Kafka or Kinesis broker; the Kafka and Kinesis drivers
 * activate when EVENT_BUS_DRIVER selects them and their endpoint settings are
 * supplied.
 */
export const eventBusEnvSchema = z.object({
  EVENT_BUS_DRIVER: eventBusDriverSchema,
  EVENT_STREAM_KEY: z.string().min(1).default('shieldx:security-events:stream'),
  EVENT_CONSUMER_GROUP: z.string().min(1).default('shieldx-event-processor'),
  EVENT_CONSUMER_NAME: z.string().min(1).default('processor-local'),
  EVENT_RETRY_KEY: z.string().min(1).default('shieldx:security-events:retry'),
  EVENT_MAX_ATTEMPTS: z.coerce.number().int().min(1).max(100).default(5),
  EVENT_RETRY_BACKOFF_MS: z.coerce.number().int().min(1).max(60_000).default(250),
  EVENT_BATCH_SIZE: z.coerce.number().int().min(1).max(1_000).default(100),
  EVENT_CONSUMER_CONCURRENCY: z.coerce.number().int().min(1).max(64).default(4),
  EVENT_CLAIM_IDLE_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),

  KAFKA_BROKERS: csvListSchema,
  KAFKA_TOPIC: z.string().min(1).default('shieldx.security-events'),
  KAFKA_DLQ_TOPIC: z.string().min(1).default('shieldx.security-events.dlq'),
  KAFKA_CLIENT_ID: z.string().min(1).default('shieldx-event-processor'),
  KAFKA_SSL: booleanFlagSchema(false),
  KAFKA_SASL_MECHANISM: z.enum(['plain', 'scram-sha-256', 'scram-sha-512']).optional(),
  KAFKA_SASL_USERNAME: z.string().optional(),
  KAFKA_SASL_PASSWORD: z.string().optional(),

  KINESIS_STREAM_NAME: z.string().min(1).default('shieldx-security-events'),
  KINESIS_DLQ_STREAM_NAME: z.string().min(1).default('shieldx-security-events-dlq'),
  AWS_REGION: z.string().min(1).default('us-east-1'),
  AWS_ENDPOINT_URL: z.string().url().optional(),
});

const INSECURE_SECRET_MARKER = 'dev-only-insecure';

interface ProductionSecretEnv {
  APP_ENV: AppEnv;
  AUTH_MFA_ENCRYPTION_KEY: string;
  AUTH_TOKEN_PEPPER: string;
  ONBOARDING_ORIGIN_CREDENTIAL_KEY: string;
  EVENT_INGEST_TOKEN: string;
  AUTH_EXPOSE_DEV_TOKENS: boolean;
  AUTH_MFA_DISABLED: boolean;
}

/**
 * The schema still ships development defaults so `APP_ENV=development` works
 * out of the box, but a production deployment must never boot with a known
 * default secret. Otherwise a missing env var silently makes session hashes
 * forgeable, MFA seeds decryptable, evidence links forgeable and gateway event
 * ingestion injectable.
 */
function assertProductionSecrets(env: ProductionSecretEnv, ctx: z.RefinementCtx): void {
  if (env.APP_ENV !== 'production') {
    return;
  }
  const secretKeys = [
    'AUTH_MFA_ENCRYPTION_KEY',
    'AUTH_TOKEN_PEPPER',
    'ONBOARDING_ORIGIN_CREDENTIAL_KEY',
    'EVENT_INGEST_TOKEN',
  ] as const;
  for (const key of secretKeys) {
    const value = env[key];
    if (!value || value.includes(INSECURE_SECRET_MARKER)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [key],
        message: `${key} must be set to a real secret when APP_ENV=production`,
      });
    }
  }
  if (env.AUTH_EXPOSE_DEV_TOKENS) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['AUTH_EXPOSE_DEV_TOKENS'],
      message: 'AUTH_EXPOSE_DEV_TOKENS must be false when APP_ENV=production',
    });
  }
  if (env.AUTH_MFA_DISABLED) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['AUTH_MFA_DISABLED'],
      message: 'AUTH_MFA_DISABLED must be false when APP_ENV=production',
    });
  }
}

export const controlApiEnvSchema = datastoreEnvSchema.extend({
  CONTROL_API_HOST: z.string().min(1).default('0.0.0.0'),
  CONTROL_API_PORT: portSchema(3000),
  CORS_ORIGINS: z
    .string()
    .default('http://localhost:5173')
    .transform((value) =>
      value
        .split(',')
        .map((origin) => origin.trim())
        .filter(Boolean),
    ),
  TRUST_PROXY: z.string().min(1).default('loopback'),
  // Phase 15 S-02: API documentation must be opt-in, never mounted by default.
  ENABLE_API_DOCS: booleanFlagSchema(false),
  // Phase 15 S-03: global request rate limit applied to every API route.
  API_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(1).max(1_000_000).default(600),
  API_RATE_LIMIT_WINDOW_SECONDS: z.coerce.number().int().min(1).max(3_600).default(60),

  // --- Phase 3 authentication and session security -------------------------
  AUTH_SESSION_COOKIE_NAME: z.string().min(1).default('shieldx_session'),
  AUTH_CSRF_COOKIE_NAME: z.string().min(1).default('shieldx_csrf'),
  AUTH_SESSION_TTL_MINUTES: z.coerce.number().int().min(5).max(43_200).default(720),
  AUTH_SESSION_IDLE_MINUTES: z.coerce.number().int().min(1).max(1_440).default(60),
  AUTH_MFA_ISSUER: z.string().min(1).default('ShieldX'),
  AUTH_MFA_ENCRYPTION_KEY: z
    .string()
    .min(32)
    .default('dev-only-insecure-mfa-encryption-key-change-me'),
  AUTH_MFA_CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(60).max(900).default(300),
  AUTH_TOKEN_PEPPER: z.string().min(32).default('dev-only-insecure-auth-token-pepper-change-me'),
  AUTH_EMAIL_VERIFICATION_TTL_MINUTES: z.coerce.number().int().min(5).default(1_440),
  AUTH_PASSWORD_RESET_TTL_MINUTES: z.coerce.number().int().min(5).default(60),
  AUTH_INVITATION_TTL_HOURS: z.coerce.number().int().min(1).default(72),
  AUTH_LOGIN_MAX_FAILURES: z.coerce.number().int().min(1).max(100).default(5),
  AUTH_LOGIN_MAX_IP_FAILURES: z.coerce.number().int().min(1).max(1_000).default(25),
  AUTH_LOGIN_WINDOW_MINUTES: z.coerce.number().int().min(1).max(1_440).default(15),
  AUTH_EXPOSE_DEV_TOKENS: booleanStringSchema,
  // Local development/demo escape hatch; ignored when APP_ENV=production.
  AUTH_MFA_DISABLED: booleanStringSchema,

  // --- Phase 5 website onboarding and outbound probe guardrails ------------
  ONBOARDING_CNAME_TARGET: z.string().min(1).default('edge.shieldx.local'),
  ONBOARDING_PROBE_TIMEOUT_MS: z.coerce.number().int().min(250).max(30_000).default(5_000),
  ONBOARDING_ALLOWED_PORTS: portListSchema,
  ONBOARDING_ORIGIN_CREDENTIAL_KEY: z
    .string()
    .min(32)
    .default('dev-only-insecure-origin-credential-key-change-me'),
  ONBOARDING_TLS_ISSUER: z
    .string()
    .min(1)
    .default('ShieldX Local Simulated CA (not publicly trusted)'),
  ONBOARDING_SIMULATED_TLS: booleanFlagSchema(true),
  ONBOARDING_TLS_VALIDITY_DAYS: z.coerce.number().int().min(1).max(825).default(90),
  ONBOARDING_TLS_RENEWAL_DAYS: z.coerce.number().int().min(1).max(824).default(60),

  // --- Phase 15 S-06 origin write-time SSRF guard ---------------------------
  // Applied when an origin server is created or its target changes. Defaults
  // match the gateway's GATEWAY_ALLOWED_ORIGIN_PORTS so a stored origin is also
  // reachable after policy publication.
  ORIGIN_ALLOWED_PORTS: portListSchema,
  // Explicit, audited allow-list for private/loopback/link-local origins. Keep
  // empty in production unless a reviewed internal origin needs onboarding;
  // when set, also set GATEWAY_ALLOW_PRIVATE_ORIGINS=true on the gateway.
  ORIGIN_ALLOW_PRIVATE_HOSTS: csvListSchema,

  // --- Phase 6 gateway policy publishing ------------------------------------
  GATEWAY_POLICY_PUBLISH_ENABLED: booleanFlagSchema(true),
  GATEWAY_POLICY_KEY: z.string().min(1).default('shieldx:gateway:policy-snapshot'),
  GATEWAY_POLICY_PUBLISH_SECONDS: z.coerce.number().int().min(1).max(300).default(5),

  // --- Phase 7 WAF control-plane integration --------------------------------
  // Internal base URL used by the control API to test draft WAF rules against
  // the gateway's /internal/waf/test endpoint. This is never customer traffic.
  GATEWAY_INTERNAL_URL: z.string().url().default('http://localhost:8080'),
  // Phase 15 S-01: shared service token for the gateway's internal routes.
  // Empty means the gateway rejects those routes, so keep it in sync with the
  // gateway deployment (GATEWAY_INTERNAL_TOKEN).
  GATEWAY_INTERNAL_TOKEN: z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? undefined : value),
    z.string().min(16).optional(),
  ),
  WAF_TEST_TIMEOUT_MS: z.coerce.number().int().min(250).max(30_000).default(5_000),

  // --- Phase 12 AI security analyst ---------------------------------------
  // The AI service is an internal, stateless dependency. The control plane is
  // the only caller and persists every validated result. AI output is advisory
  // and cannot change gateway policy without policy validation plus human
  // approval.
  AI_SERVICE_URL: z.string().url().default('http://localhost:9001'),
  AI_SERVICE_TIMEOUT_MS: z.coerce.number().int().min(250).max(60_000).default(15_000),
  AI_SERVICE_TOKEN: z.string().default(''),
  AI_MAX_EVENTS_PER_ANALYSIS: z.coerce.number().int().min(1).max(500).default(200),
  AI_DEFAULT_WINDOW_MINUTES: z.coerce.number().int().min(1).max(43_200).default(120),
  AI_ANALYSIS_ENABLED: booleanFlagSchema(true),

  // --- Phase 9 event collector ---------------------------------------------
  // The gateway authenticates to the collector with a bearer service token.
  // This is a local-only shared secret; per-gateway credentials are the
  // production replacement and are deliberately not simulated here.
  EVENT_INGEST_TOKEN: z
    .string()
    .min(32)
    .default('dev-only-insecure-event-ingest-token-change-me'),
  EVENT_INGEST_MAX_BATCH: z.coerce.number().int().min(1).max(500).default(500),
  EVENT_INGEST_RATE_LIMIT_PER_MINUTE: z.coerce
    .number()
    .int()
    .min(1)
    .max(1_000_000)
    .default(6_000),
  EVENT_INGEST_TENANT_RATE_LIMIT_PER_MINUTE: z.coerce
    .number()
    .int()
    .min(1)
    .max(1_000_000)
    .default(3_000),
  EVENT_DEDUP_TTL_SECONDS: z.coerce.number().int().min(60).max(604_800).default(900),

  // --- Phase 16 incident SLA sweep ----------------------------------------
  INCIDENT_SLA_SWEEP_ENABLED: booleanFlagSchema(true),
  INCIDENT_SLA_SWEEP_SECONDS: z.coerce.number().int().min(30).max(3_600).default(60),

  // --- Phase 3 gateway health ---------------------------------------------
  // Status uses only verified signals (heartbeat or accepted ingestion). The
  // healthy window must stay below the delayed window; the service clamps the
  // pair if an operator configures them the other way round.
  GATEWAY_HEALTHY_WITHIN_SECONDS: z.coerce
    .number()
    .int()
    .min(30)
    .max(86_400)
    .default(300),
  GATEWAY_DELAYED_WITHIN_SECONDS: z.coerce
    .number()
    .int()
    .min(60)
    .max(604_800)
    .default(3_600),
  // A gateway can keep heartbeating while forwarding no events (for example a
  // collector outage). This window decides when that becomes a "telemetry
  // stopped" warning instead of normal quiet traffic.
  GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS: z.coerce
    .number()
    .int()
    .min(300)
    .max(2_592_000)
    .default(86_400),
  // Failed ingest attempts older than this window no longer raise an alert.
  GATEWAY_FAILURE_WINDOW_SECONDS: z.coerce
    .number()
    .int()
    .min(60)
    .max(604_800)
    .default(3_600),
  GATEWAY_ALERT_SWEEP_ENABLED: booleanFlagSchema(true),
  GATEWAY_ALERT_SWEEP_SECONDS: z.coerce.number().int().min(30).max(3_600).default(300),
  GATEWAY_ALERT_DEDUPE_SECONDS: z.coerce
    .number()
    .int()
    .min(300)
    .max(604_800)
    .default(21_600),

  // --- Phase 17 activity log export and retention -------------------------
  // Row cap for CSV export. The response reports X-Export-Truncated when the
  // matching set is larger, so a huge tenant cannot exhaust API memory.
  ACTIVITY_EXPORT_MAX_ROWS: z.coerce
    .number()
    .int()
    .min(1)
    .max(1_000_000)
    .default(50_000),
  // Retention deletion is opt-out and never runs more often than every 5 min.
  // ACTIVITY_LOG_RETENTION_MIN_DAYS is a central safety floor: an organization
  // may configure a longer window, but never a shorter one than this.
  ACTIVITY_LOG_RETENTION_ENABLED: booleanFlagSchema(true),
  ACTIVITY_LOG_RETENTION_SWEEP_SECONDS: z.coerce
    .number()
    .int()
    .min(300)
    .max(604_800)
    .default(21_600),
  ACTIVITY_LOG_RETENTION_BATCH_SIZE: z.coerce
    .number()
    .int()
    .min(100)
    .max(50_000)
    .default(5_000),
  ACTIVITY_LOG_RETENTION_MIN_DAYS: z.coerce
    .number()
    .int()
    .min(7)
    .max(3_650)
    .default(7),

  // --- Phase 18 SSL & certificate intelligence ----------------------------
  // Scheduled TLS checks only ever probe domains the organization has
  // registered. The sweep interval is a floor; per-target cadence is stored in
  // ssl_monitoring_settings and defaults to six hours.
  SSL_MONITOR_ENABLED: booleanFlagSchema(true),
  SSL_MONITOR_SWEEP_SECONDS: z.coerce
    .number()
    .int()
    .min(60)
    .max(86_400)
    .default(900),
  SSL_MONITOR_INTERVAL_SECONDS: z.coerce
    .number()
    .int()
    .min(300)
    .max(604_800)
    .default(21_600),
  SSL_MONITOR_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(1_000)
    .max(60_000)
    .default(10_000),
  // Manual rechecks for a target are refused inside this window unless the
  // caller is retrying a failed check.
  SSL_MONITOR_MANUAL_COOLDOWN_SECONDS: z.coerce
    .number()
    .int()
    .min(5)
    .max(3_600)
    .default(30),
  SSL_MONITOR_MAX_CONCURRENT: z.coerce
    .number()
    .int()
    .min(1)
    .max(20)
    .default(4),
  SSL_MONITOR_MAX_TARGETS_PER_SWEEP: z.coerce
    .number()
    .int()
    .min(1)
    .max(5_000)
    .default(250),
}).merge(eventBusEnvSchema).superRefine(assertProductionSecrets);

export const eventProcessorEnvSchema = datastoreEnvSchema.extend({
  EVENT_PROCESSOR_HOST: z.string().min(1).default('0.0.0.0'),
  EVENT_PROCESSOR_PORT: portSchema(3001),
  EVENT_QUEUE_KEY: z.string().min(1).default('shieldx:security-events'),
  EVENT_DEAD_LETTER_KEY: z.string().min(1).default('shieldx:security-events:dead-letter'),
  EVENT_QUEUE_BLOCK_SECONDS: z.coerce.number().int().min(1).max(60).default(5),

  // --- Phase 9 event pipeline ----------------------------------------------
  EVENT_DEDUP_TTL_SECONDS: z.coerce.number().int().min(60).max(604_800).default(900),
  EVENT_STORE_MODE: z.enum(['clickhouse+postgres', 'postgres']).default('postgres'),
  CLICKHOUSE_URL: z.string().url().default('http://localhost:8123'),
  CLICKHOUSE_DATABASE: z.string().min(1).default('shieldx'),
  CLICKHOUSE_TABLE: z.string().min(1).default('security_events'),
  CLICKHOUSE_USER: z.string().default('default'),
  CLICKHOUSE_PASSWORD: z.string().default(''),
  CLICKHOUSE_RETENTION_DAYS: z.coerce.number().int().min(1).max(3_650).default(90),
  CLICKHOUSE_REQUIRED: booleanFlagSchema(false),
  INCIDENT_CORRELATION_WINDOW_SECONDS: z.coerce
    .number()
    .int()
    .min(30)
    .max(86_400)
    .default(300),
  INCIDENT_CORRELATION_THRESHOLD: z.coerce.number().int().min(1).max(1_000).default(5),
  INCIDENT_CRITICAL_ALWAYS: booleanFlagSchema(true),
  INCIDENT_NOTIFICATIONS_ENABLED: booleanFlagSchema(true),
}).merge(eventBusEnvSchema);

export type ControlApiEnv = z.infer<typeof controlApiEnvSchema>;
export type EventProcessorEnv = z.infer<typeof eventProcessorEnvSchema>;
export type BaseServiceEnv = z.infer<typeof baseServiceEnvSchema>;

export interface EnvIssue {
  path: string;
  message: string;
}

export class EnvValidationError extends Error {
  readonly issues: EnvIssue[];

  constructor(issues: EnvIssue[]) {
    const details = issues.map((issue) => `${issue.path}: ${issue.message}`).join('; ');
    super(`Invalid environment configuration: ${details}`);
    this.name = 'EnvValidationError';
    this.issues = issues;
  }
}

export function parseEnv<TSchema extends z.ZodTypeAny>(
  schema: TSchema,
  source: Record<string, string | undefined> = process.env,
): z.infer<TSchema> {
  const result = schema.safeParse(source);
  if (!result.success) {
    throw new EnvValidationError(
      result.error.issues.map((issue) => ({
        path: issue.path.join('.') || '(root)',
        message: issue.message,
      })),
    );
  }
  return result.data;
}
