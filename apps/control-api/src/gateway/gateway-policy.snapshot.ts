import type { PrismaClient } from '@shieldx/database';
import {
  normalizeAddress,
  overlapsProtectedInfrastructure,
} from '../waf-rules/abuse-validation';
import {
  WAF_MANAGED_RULESET_NAME,
  WAF_MANAGED_RULESET_VERSION,
  defaultRuleKey,
  isWafMode,
  normalizeWafRule,
  type NormalizedWafRule,
  type WafCondition,
} from '../waf-rules/waf-validation';

/**
 * Gateway policy snapshot contract. Keep this in sync with the Go types in
 * apps/gateway/internal/policy. The snapshot is the only data the gateway reads
 * from Redis, and it never contains a request-path database query.
 *
 * Version 2 adds the per-host WAF policy, custom rules and false-positive
 * suppressions. Version 3 adds the per-host traffic-abuse block: IP lists,
 * distributed rate limits, manual temporary blocks, operator-supplied
 * simulated ASN/geo metadata, reputation thresholds and challenge settings.
 * Version 4 adds bot classification (rules, verified crawler sources,
 * exceptions, frequency/scraping limits) and cached threat intelligence.
 * Version 5 adds API inventory, schema descriptors, per-route limits and the
 * API security controls. Gateways still accept versions 1-4 during rollout; an
 * older policy is treated as API-disabled.
 */
export interface GatewayPolicySnapshot {
  version: 5;
  generatedAt: string;
  policies: Record<string, GatewayPolicy>;
}

export interface GatewayPolicyOrigin {
  scheme: 'http' | 'https';
  hostname: string;
  port: number;
  tlsVerify: boolean;
  tlsServerName?: string;
  authType: 'none' | 'basic' | 'bearer';
  username?: string;
  encryptedCredentials?: string;
}

export type GatewayWafMode = 'MONITOR' | 'SIMULATE' | 'ENFORCE';

export interface GatewayWafPolicy {
  enabled: boolean;
  mode: GatewayWafMode;
  paranoiaLevel: number;
  managedRuleset: string;
  managedRulesetVersion: string;
  customRules: NormalizedWafRule[];
  suppressions: Array<{ ruleId: string; pathPrefix?: string; reason?: string }>;
}

export interface GatewayAbuseIpEntry {
  value: string;
  action: 'ALLOW' | 'LOG' | 'CHALLENGE' | 'BLOCK' | 'TEMPORARY_BLOCK';
  reason?: string;
  expiresAt?: string;
}

export interface GatewayAbuseRateLimit {
  id: string;
  name: string;
  pathPattern: string;
  scope: 'IP' | 'ROUTE' | 'TENANT' | 'USER' | 'API_KEY';
  keySource?: string;
  threshold: number;
  windowSeconds: number;
  action: 'ALLOW' | 'LOG' | 'CHALLENGE' | 'BLOCK' | 'TEMPORARY_BLOCK';
  temporaryBlockSeconds: number;
  priority: number;
}

export interface GatewayAbuseMetadata {
  cidr: string;
  asn: string;
  asnOrganization: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  reputation: number;
  confidence: number;
  tags: string[];
  simulated: boolean;
}

export interface GatewayAbusePolicy {
  enabled: boolean;
  allowList: GatewayAbuseIpEntry[];
  denyList: GatewayAbuseIpEntry[];
  temporaryBlocks: GatewayAbuseIpEntry[];
  rateLimits: GatewayAbuseRateLimit[];
  metadata: GatewayAbuseMetadata[];
  reputation: {
    enabled: boolean;
    challengeScore: number;
    blockScore: number;
    ttlSeconds: number;
  };
  challenge: { enabled: boolean; difficulty: number; ttlSeconds: number };
  trustedInfrastructure: string[];
}

export interface GatewayBotPolicyRule {
  id: string;
  name: string;
  category: string;
  action: 'ALLOW' | 'MONITOR' | 'CHALLENGE' | 'RATE_LIMIT' | 'BLOCK';
  userAgentPattern: string;
  pathPattern: string;
  score: number;
  priority: number;
}

export interface GatewayBotSource {
  id: string;
  name: string;
  category: string;
  userAgentPattern: string;
  ipRanges: string[];
  verifyMode: 'published_ranges' | 'none';
  action: 'ALLOW' | 'MONITOR' | 'CHALLENGE' | 'RATE_LIMIT' | 'BLOCK';
  reputation: number;
  verified: boolean;
  siteScoped: boolean;
}

export interface GatewayBotException {
  id: string;
  name: string;
  matchType: 'IP' | 'CIDR' | 'ASN' | 'USER_AGENT' | 'PATH' | 'DOMAIN';
  value: string;
  reason: string;
  expiresAt?: string;
}

export interface GatewayBotPolicy {
  enabled: boolean;
  policies: GatewayBotPolicyRule[];
  sources: GatewayBotSource[];
  exceptions: GatewayBotException[];
  frequency: {
    enabled: boolean;
    windowSeconds: number;
    requestThreshold: number;
    rateLimitScore: number;
    scrapePathCount: number;
    scrapeWindowSeconds: number;
  };
  monitorThreshold: number;
  challengeScore: number;
  blockScore: number;
}

export interface GatewayThreatIndicator {
  id: string;
  type: 'IP' | 'CIDR' | 'ASN' | 'USER_AGENT' | 'DOMAIN';
  value: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  source: string;
  description: string;
  feedId?: string;
  expiresAt?: string;
  simulated: boolean;
}

export interface GatewayThreatFeed {
  id: string;
  name: string;
  provider: string;
  kind: string;
  status: 'ACTIVE' | 'STALE' | 'DISABLED' | 'ERROR';
  freshnessSeconds: number;
  lastRefreshedAt?: string;
  simulated: boolean;
}

export interface GatewayThreatPolicy {
  enabled: boolean;
  indicators: GatewayThreatIndicator[];
  feeds: GatewayThreatFeed[];
  cacheTtlSeconds: number;
}

export interface GatewayApiSchema {
  requiredFields: string[];
  properties: Record<string, string>;
  maxBodyBytes: number;
}

export interface GatewayApiEndpoint {
  id: string;
  method: string;
  path: string;
  pathPattern: string;
  version: string;
  authRequired: boolean;
  sensitive: boolean;
  enabled: boolean;
  schema: GatewayApiSchema;
}

export interface GatewayApiRouteLimit {
  id: string;
  method: string;
  pathPattern: string;
  threshold: number;
  windowSeconds: number;
  action: 'LOG' | 'CHALLENGE' | 'BLOCK';
  keySource: 'IP' | 'API_KEY' | 'ROUTE';
  priority: number;
}

export interface GatewayApiPolicy {
  enabled: boolean;
  mode: 'MONITOR' | 'ENFORCE';
  endpoints: GatewayApiEndpoint[];
  routeLimits: GatewayApiRouteLimit[];
  schemaValidation: {
    enabled: boolean;
    action: 'LOG' | 'CHALLENGE' | 'BLOCK';
    maxBodyBytes: number;
  };
  authAnomaly: {
    enabled: boolean;
    action: 'LOG' | 'CHALLENGE' | 'BLOCK';
    threshold: number;
    windowSeconds: number;
  };
  excessiveRequests: {
    enabled: boolean;
    action: 'LOG' | 'CHALLENGE' | 'BLOCK';
    threshold: number;
    windowSeconds: number;
  };
  apiKeyAbuse: {
    enabled: boolean;
    action: 'LOG' | 'CHALLENGE' | 'BLOCK';
    threshold: number;
    windowSeconds: number;
    maxRoutes: number;
  };
  sensitiveEndpoints: { enabled: boolean; action: 'LOG' | 'CHALLENGE' | 'BLOCK' };
  versionMonitoring: {
    enabled: boolean;
    action: 'LOG' | 'CHALLENGE' | 'BLOCK';
    allowedVersions: string[];
  };
  responsePatterns: {
    enabled: boolean;
    action: 'LOG' | 'CHALLENGE' | 'BLOCK';
    errorRate: number;
    minRequests: number;
    windowSeconds: number;
  };
}

export interface GatewayPolicy {
  host: string;
  organizationId: string;
  websiteId: string;
  mode: 'BLOCK' | 'MONITOR';
  waf: GatewayWafPolicy;
  abuse: GatewayAbusePolicy;
  bot: GatewayBotPolicy;
  threat: GatewayThreatPolicy;
  api: GatewayApiPolicy;
  origin: GatewayPolicyOrigin;
  updatedAt: string;
}

export interface GatewayPolicyRow {
  websiteId: string;
  organizationId: string;
  host: string;
  mode: string;
  originHostname: string;
  originPort: number;
  originScheme: string;
  tlsVerify: boolean;
  tlsServerName: string | null;
  authType: string;
  originUsername: string | null;
  originEncryptedCredentials: string | null;
  updatedAt: Date;
  wafEnabled: boolean | null;
  wafMode: string | null;
  wafParanoiaLevel: number | null;
  wafManagedRuleset: string | null;
  wafManagedRulesetVersion: string | null;
  trafficProtectionEnabled: boolean | null;
  reputationChallengeScore: number | null;
  reputationBlockScore: number | null;
  reputationTtlSeconds: number | null;
  challengeDifficulty: number | null;
  challengeTtlSeconds: number | null;
}

interface GatewayIpListRow {
  organizationId: string;
  websiteId: string | null;
  value: string;
  action: string;
  reason: string | null;
  expiresAt: Date | null;
}

interface GatewayRateLimitRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  name: string;
  pathPattern: string;
  scope: string;
  keySource: string;
  threshold: number;
  windowSeconds: number;
  action: string;
  temporaryBlockSeconds: number;
  priority: number;
}

interface GatewayTemporaryBlockRow {
  organizationId: string;
  websiteId: string | null;
  value: string;
  reason: string | null;
  expiresAt: Date;
}

interface GatewayIpMetadataRow {
  organizationId: string;
  cidr: string;
  asn: string;
  asnOrganization: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  reputation: number;
  confidence: number;
  tags: unknown;
  simulated: boolean;
}

interface GatewayBotPolicyRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  name: string;
  description: string;
  category: string;
  action: string;
  userAgentPattern: string;
  pathPattern: string;
  score: number;
  priority: number;
}

interface GatewayBotSourceRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  name: string;
  category: string;
  userAgentPattern: string;
  ipRanges: unknown;
  verifyMode: string;
  action: string;
  reputation: number;
  verified: boolean;
  lastVerifiedAt: Date | null;
}

interface GatewayBotExceptionRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  name: string;
  matchType: string;
  value: string;
  reason: string;
  expiresAt: Date | null;
}

interface GatewayThreatFeedRow {
  id: string;
  organizationId: string;
  name: string;
  provider: string;
  kind: string;
  description: string;
  status: string;
  freshnessSeconds: number;
  lastRefreshedAt: Date | null;
  simulated: boolean;
}

interface GatewayThreatIndicatorRow {
  id: string;
  organizationId: string;
  feedId: string | null;
  type: string;
  value: string;
  severity: string;
  confidence: number;
  source: string;
  description: string;
  expiresAt: Date | null;
  lastSeenAt: Date | null;
}

interface GatewayWafRuleRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  ruleKey: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  conditions: unknown;
  action: string;
  version: number;
  enabled: boolean;
}

interface GatewayWafSuppressionRow {
  organizationId: string;
  websiteId: string | null;
  ruleId: string;
  pathPrefix: string;
  reason: string;
}

interface GatewayApiPolicyRow {
  organizationId: string;
  enabled: boolean;
  mode: string;
  schemaValidation: boolean;
  schemaAction: string;
  authAnomaly: boolean;
  authThreshold: number;
  authWindowSeconds: number;
  authAction: string;
  excessiveRequests: boolean;
  excessiveThreshold: number;
  excessiveWindowSeconds: number;
  excessiveAction: string;
  apiKeyAbuse: boolean;
  apiKeyThreshold: number;
  apiKeyWindowSeconds: number;
  apiKeyMaxRoutes: number;
  apiKeyAction: string;
  sensitiveMonitoring: boolean;
  sensitiveAction: string;
  versionMonitoring: boolean;
  versionAction: string;
  responsePatterns: boolean;
  responseErrorRate: number;
  responseMinRequests: number;
  responseWindowSeconds: number;
  bodyInspectionEnabled: boolean;
  maxBodyBytes: number;
}

interface GatewayApiEndpointRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  method: string;
  path: string;
  version: string;
  authRequired: boolean;
  sensitive: boolean;
  requestSchema: unknown;
}

interface GatewayApiRouteLimitRow {
  id: string;
  organizationId: string;
  websiteId: string | null;
  method: string;
  pathPattern: string;
  threshold: number;
  windowSeconds: number;
  action: string;
  keySource: string;
  priority: number;
}

export interface SnapshotBuildResult {
  snapshot: GatewayPolicySnapshot;
  rejected: Array<{ host: string; reason: string }>;
}

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SUPPRESSION_RULE_ID = /^[A-Za-z0-9._:-]{1,64}$/;

export function normalizeGatewayHost(raw: string): string | null {
  const host = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253) {
    return null;
  }
  if (/[/\\@?#:%\s]/.test(host)) {
    return null;
  }
  const labels = host.split('.');
  for (const label of labels) {
    if (!HOST_LABEL.test(label)) {
      return null;
    }
  }
  return host;
}

function toOrigin(row: GatewayPolicyRow): GatewayPolicyOrigin | null {
  const scheme = row.originScheme.trim().toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return null;
  }
  if (!Number.isInteger(row.originPort) || row.originPort < 1 || row.originPort > 65_535) {
    return null;
  }
  const hostname = row.originHostname.trim().toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    return null;
  }
  const authType = row.authType.trim().toLowerCase();
  if (authType !== 'none' && authType !== 'basic' && authType !== 'bearer') {
    return null;
  }
  if (authType !== 'none' && !row.originEncryptedCredentials) {
    return null;
  }

  const origin: GatewayPolicyOrigin = {
    scheme,
    hostname,
    port: row.originPort,
    tlsVerify: row.tlsVerify,
    authType,
  };
  if (row.tlsServerName) {
    origin.tlsServerName = row.tlsServerName.trim().toLowerCase();
  }
  if (row.originUsername) {
    origin.username = row.originUsername;
  }
  if (row.originEncryptedCredentials) {
    origin.encryptedCredentials = row.originEncryptedCredentials;
  }
  return origin;
}

function scopeKey(organizationId: string, websiteId: string | null): string {
  return `${organizationId}|${websiteId ?? ''}`;
}

function toConditions(value: unknown): WafCondition[] | null {
  if (!Array.isArray(value)) {
    return null;
  }
  const conditions: WafCondition[] = [];
  for (const entry of value) {
    if (!entry || typeof entry !== 'object') {
      return null;
    }
    const record = entry as Record<string, unknown>;
    conditions.push({
      variable: String(record.variable ?? ''),
      operator: String(record.operator ?? ''),
      pattern: String(record.pattern ?? ''),
    });
  }
  return conditions;
}

function normalizeWafMode(raw: string | null): GatewayWafMode {
  const mode = String(raw ?? '').trim().toUpperCase();
  return isWafMode(mode) ? mode : 'MONITOR';
}

function normalizeParanoiaLevel(raw: number | null): number {
  if (!Number.isInteger(raw) || (raw as number) < 1 || (raw as number) > 4) {
    return 1;
  }
  return raw as number;
}

const ABUSE_ACTIONS = new Set([
  'ALLOW',
  'LOG',
  'CHALLENGE',
  'BLOCK',
  'TEMPORARY_BLOCK',
]);

const RATE_LIMIT_SCOPES = new Set(['IP', 'ROUTE', 'TENANT', 'USER', 'API_KEY']);

const KEY_SOURCE = /^(?:header:[A-Za-z0-9._-]{1,80}|cookie:[A-Za-z0-9._-]{1,80}|bearer)?$/;

type AbuseAction = GatewayAbuseIpEntry['action'];

function normalizeAbuseAction(raw: string | undefined): AbuseAction | null {
  const action = String(raw ?? '').trim().toUpperCase();
  return ABUSE_ACTIONS.has(action) ? (action as AbuseAction) : null;
}

function toIpEntry(
  row: {
    value: string;
    action?: string;
    reason?: string | null;
    expiresAt?: Date | null;
  },
  forcedAction?: AbuseAction,
): GatewayAbuseIpEntry | null {
  const value = normalizeAddress(String(row.value ?? ''));
  if (!value) {
    return null;
  }
  const action = forcedAction ?? normalizeAbuseAction(row.action);
  if (!action) {
    return null;
  }
  const reason = String(row.reason ?? '').trim().slice(0, 500);
  const expiresAt = row.expiresAt ? row.expiresAt.toISOString() : undefined;
  return {
    value,
    action,
    ...(reason ? { reason } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}

function toRateLimit(row: GatewayRateLimitRow): GatewayAbuseRateLimit | null {
  const name = String(row.name ?? '').trim();
  if (name === '' || name.length > 160) {
    return null;
  }
  const pathPattern = String(row.pathPattern ?? '').trim() || '*';
  if (pathPattern !== '*' && !pathPattern.startsWith('/')) {
    return null;
  }
  if (pathPattern.length > 500) {
    return null;
  }
  const scope = String(row.scope ?? 'IP').trim().toUpperCase();
  if (!RATE_LIMIT_SCOPES.has(scope)) {
    return null;
  }
  const keySource = String(row.keySource ?? '').trim();
  if (!KEY_SOURCE.test(keySource)) {
    return null;
  }
  if ((scope === 'USER' || scope === 'API_KEY') && keySource === '') {
    return null;
  }
  const action = normalizeAbuseAction(row.action) ?? 'CHALLENGE';
  if (!Number.isInteger(row.threshold) || row.threshold < 1 || row.threshold > 1_000_000) {
    return null;
  }
  if (
    !Number.isInteger(row.windowSeconds) ||
    row.windowSeconds < 1 ||
    row.windowSeconds > 86_400
  ) {
    return null;
  }
  const temporary =
    Number.isInteger(row.temporaryBlockSeconds) && row.temporaryBlockSeconds > 0
      ? row.temporaryBlockSeconds
      : 300;
  if (temporary > 86_400) {
    return null;
  }
  const priority = Number.isInteger(row.priority) ? row.priority : 100;
  if (priority < 0 || priority > 100_000) {
    return null;
  }
  return {
    id: String(row.id ?? ''),
    name,
    pathPattern,
    scope: scope as GatewayAbuseRateLimit['scope'],
    ...(keySource ? { keySource } : {}),
    threshold: row.threshold,
    windowSeconds: row.windowSeconds,
    action,
    temporaryBlockSeconds: temporary,
    priority,
  };
}

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const result: string[] = [];
  for (const entry of value) {
    if (typeof entry !== 'string') {
      continue;
    }
    const trimmed = entry.trim();
    if (!trimmed || trimmed.length > 64) {
      continue;
    }
    if (result.length >= 20) {
      break;
    }
    result.push(trimmed);
  }
  return result;
}

function toMetadata(row: GatewayIpMetadataRow): GatewayAbuseMetadata | null {
  const cidr = normalizeAddress(String(row.cidr ?? ''));
  if (!cidr) {
    return null;
  }
  const entry: GatewayAbuseMetadata = {
    cidr,
    asn: String(row.asn ?? '').trim().slice(0, 32),
    asnOrganization: String(row.asnOrganization ?? '').trim().slice(0, 200),
    country: String(row.country ?? '').trim().slice(0, 80),
    countryCode: String(row.countryCode ?? '')
      .trim()
      .toUpperCase()
      .slice(0, 8),
    region: String(row.region ?? '').trim().slice(0, 100),
    city: String(row.city ?? '').trim().slice(0, 100),
    reputation: boundedInteger(row.reputation, 0, 0, 100),
    confidence: boundedInteger(row.confidence, 0, 0, 100),
    tags: toStringArray(row.tags),
    // No commercial GeoIP database ships with this phase: always present the
    // operator-supplied flag, defaulting to simulated.
    simulated: row.simulated !== false,
  };
  return entry;
}

function boundedInteger(
  value: number | null,
  fallback: number,
  min: number,
  max: number,
): number {
  if (!Number.isInteger(value) || (value as number) < min || (value as number) > max) {
    return fallback;
  }
  return value as number;
}

function appendScope<T extends { organizationId: string; websiteId: string | null }>(
  map: Map<string, T[]>,
  row: T,
): void {
  const key = scopeKey(row.organizationId, row.websiteId ?? null);
  const bucket = map.get(key);
  if (bucket) {
    bucket.push(row);
  } else {
    map.set(key, [row]);
  }
}

const BOT_ACTIONS = new Set(['ALLOW', 'MONITOR', 'CHALLENGE', 'RATE_LIMIT', 'BLOCK']);
const BOT_EXCEPTION_TYPES = new Set(['IP', 'CIDR', 'ASN', 'USER_AGENT', 'PATH', 'DOMAIN']);
const THREAT_TYPES = new Set(['IP', 'CIDR', 'ASN', 'USER_AGENT', 'DOMAIN']);
const THREAT_SEVERITIES = new Set(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const THREAT_FEED_STATUSES = new Set(['ACTIVE', 'STALE', 'DISABLED', 'ERROR']);

type BotAction = GatewayBotPolicyRule['action'];

function normalizeBotAction(raw: string | undefined): BotAction | null {
  const action = String(raw ?? '').trim().toUpperCase();
  return BOT_ACTIONS.has(action) ? (action as BotAction) : null;
}

function toBotRule(row: GatewayBotPolicyRow): GatewayBotPolicyRule | null {
  const name = String(row.name ?? '').trim();
  if (!name || name.length > 160) {
    return null;
  }
  const action = normalizeBotAction(row.action);
  if (!action) {
    return null;
  }
  if (String(row.userAgentPattern ?? '').length > 500 || String(row.pathPattern ?? '').length > 500) {
    return null;
  }
  const score = boundedInteger(row.score, 30, 0, 100);
  const priority = boundedInteger(row.priority, 100, 0, 100_000);
  return {
    id: String(row.id ?? ''),
    name,
    category: String(row.category ?? '').trim().slice(0, 64),
    action,
    userAgentPattern: String(row.userAgentPattern ?? '').trim(),
    pathPattern: String(row.pathPattern ?? '').trim() || '*',
    score,
    priority,
  };
}

function toBotSource(row: GatewayBotSourceRow): GatewayBotSource | null {
  const name = String(row.name ?? '').trim();
  if (!name || name.length > 160) {
    return null;
  }
  const action = normalizeBotAction(row.action) ?? 'ALLOW';
  const verifyMode = String(row.verifyMode ?? '').trim().toLowerCase();
  const ipRanges: string[] = [];
  if (Array.isArray(row.ipRanges)) {
    for (const entry of row.ipRanges) {
      const value = normalizeAddress(String(entry ?? ''));
      if (value) {
        ipRanges.push(value);
      }
    }
  }
  return {
    id: String(row.id ?? ''),
    name,
    category: String(row.category ?? '').trim().slice(0, 64),
    userAgentPattern: String(row.userAgentPattern ?? '').trim().slice(0, 500),
    ipRanges,
    verifyMode: verifyMode === 'none' ? 'none' : 'published_ranges',
    action,
    reputation: boundedInteger(row.reputation, 50, 0, 100),
    verified: Boolean(row.verified),
    siteScoped: Boolean(row.websiteId),
  };
}

function toBotException(row: GatewayBotExceptionRow): GatewayBotException | null {
  const name = String(row.name ?? '').trim();
  if (!name || name.length > 160) {
    return null;
  }
  const matchType = String(row.matchType ?? '').trim().toUpperCase();
  if (!BOT_EXCEPTION_TYPES.has(matchType)) {
    return null;
  }
  let value = String(row.value ?? '').trim();
  if (!value || value.length > 500) {
    return null;
  }
  if (matchType === 'IP' || matchType === 'CIDR') {
    const normalized = normalizeAddress(value);
    if (!normalized) {
      return null;
    }
    value = normalized;
  }
  const reason = String(row.reason ?? '').trim().slice(0, 500);
  return {
    id: String(row.id ?? ''),
    name,
    matchType: matchType as GatewayBotException['matchType'],
    value,
    reason,
    ...(row.expiresAt ? { expiresAt: row.expiresAt.toISOString() } : {}),
  };
}

function toThreatFeed(row: GatewayThreatFeedRow): GatewayThreatFeed | null {
  const name = String(row.name ?? '').trim();
  if (!name || name.length > 160) {
    return null;
  }
  const status = String(row.status ?? '').trim().toUpperCase();
  return {
    id: String(row.id ?? ''),
    name,
    provider: String(row.provider ?? '').trim().slice(0, 120),
    kind: String(row.kind ?? '').trim().slice(0, 32),
    status: (THREAT_FEED_STATUSES.has(status) ? status : 'ACTIVE') as GatewayThreatFeed['status'],
    freshnessSeconds: boundedInteger(row.freshnessSeconds, 86_400, 60, 2_592_000),
    ...(row.lastRefreshedAt ? { lastRefreshedAt: row.lastRefreshedAt.toISOString() } : {}),
    simulated: row.simulated !== false,
  };
}

function toThreatIndicator(
  row: GatewayThreatIndicatorRow,
  feedSimulated: Map<string, boolean>,
): GatewayThreatIndicator | null {
  const type = String(row.type ?? '').trim().toUpperCase();
  if (!THREAT_TYPES.has(type)) {
    return null;
  }
  let value = String(row.value ?? '').trim();
  if (!value || value.length > 500) {
    return null;
  }
  if (type === 'IP' || type === 'CIDR') {
    const normalized = normalizeAddress(value);
    if (!normalized) {
      return null;
    }
    value = normalized;
  } else {
    value = value.toLowerCase();
  }
  const severity = String(row.severity ?? '').trim().toUpperCase();
  const feedId = row.feedId ? String(row.feedId) : undefined;
  const simulated =
    row.feedId && feedSimulated.has(String(row.feedId))
      ? Boolean(feedSimulated.get(String(row.feedId)))
      : true;
  return {
    id: String(row.id ?? ''),
    type: type as GatewayThreatIndicator['type'],
    value,
    severity: (THREAT_SEVERITIES.has(severity)
      ? severity
      : 'MEDIUM') as GatewayThreatIndicator['severity'],
    confidence: boundedInteger(row.confidence, 50, 0, 100),
    source: String(row.source ?? '').trim().slice(0, 120),
    description: String(row.description ?? '').trim().slice(0, 500),
    ...(feedId ? { feedId } : {}),
    ...(row.expiresAt ? { expiresAt: row.expiresAt.toISOString() } : {}),
    simulated,
  };
}

const API_ACTIONS = new Set(['LOG', 'CHALLENGE', 'BLOCK']);
const API_MODES = new Set(['MONITOR', 'ENFORCE']);
const API_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const API_KEY_SOURCES = new Set(['IP', 'API_KEY', 'ROUTE']);
const API_PROPERTY_TYPES = new Set([
  'string',
  'number',
  'integer',
  'boolean',
  'array',
  'object',
  'null',
]);

type ApiAction = 'LOG' | 'CHALLENGE' | 'BLOCK';

function normalizeApiAction(raw: string | undefined, fallback: ApiAction): ApiAction {
  const action = String(raw ?? '').trim().toUpperCase();
  return API_ACTIONS.has(action) ? (action as ApiAction) : fallback;
}

// pathPattern converts OpenAPI path templates into the gateway wildcard form:
// /users/{id} -> /users/*.
function apiPathPattern(path: string): string {
  return path
    .split('/')
    .map((segment) => (/^\{[^/]+\}$/.test(segment) ? '*' : segment))
    .join('/');
}

function toApiSchema(value: unknown): GatewayApiSchema {
  const schema: GatewayApiSchema = {
    requiredFields: [],
    properties: {},
    maxBodyBytes: 0,
  };
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return schema;
  }
  const record = value as Record<string, unknown>;
  if (Array.isArray(record.required)) {
    const seen = new Set<string>();
    for (const entry of record.required) {
      if (typeof entry !== 'string') {
        continue;
      }
      const field = entry.trim();
      if (!field || field.length > 120 || seen.has(field)) {
        continue;
      }
      seen.add(field);
      schema.requiredFields.push(field);
      if (schema.requiredFields.length >= 64) {
        break;
      }
    }
  }
  if (record.properties && typeof record.properties === 'object' && !Array.isArray(record.properties)) {
    for (const [key, rawType] of Object.entries(record.properties as Record<string, unknown>)) {
      const field = key.trim();
      if (!field || field.length > 120 || Object.keys(schema.properties).length >= 64) {
        continue;
      }
      let type = 'string';
      if (typeof rawType === 'string') {
        type = rawType.trim().toLowerCase();
      } else if (rawType && typeof rawType === 'object' && !Array.isArray(rawType)) {
        const typeRecord = rawType as Record<string, unknown>;
        type = String(typeRecord.type ?? 'string')
          .trim()
          .toLowerCase();
      }
      if (!API_PROPERTY_TYPES.has(type)) {
        type = 'string';
      }
      schema.properties[field] = type;
    }
  }
  if (Number.isInteger(record.maxBodyBytes)) {
    schema.maxBodyBytes = boundedInteger(record.maxBodyBytes as number, 0, 0, 1_048_576);
  }
  return schema;
}

function toApiEndpoint(row: GatewayApiEndpointRow): GatewayApiEndpoint | null {
  const id = String(row.id ?? '').trim();
  if (!id) {
    return null;
  }
  const method = String(row.method ?? '').trim().toUpperCase();
  if (!API_METHODS.has(method) && method !== '*') {
    return null;
  }
  const path = String(row.path ?? '').trim();
  // eslint-disable-next-line no-control-regex -- reject NUL in attacker-supplied paths
  if (!path || path.length > 500 || !path.startsWith('/') || /[\r\n\x00]/.test(path)) {
    return null;
  }
  const version = String(row.version ?? '').trim().slice(0, 32);
  return {
    id,
    method,
    path,
    pathPattern: apiPathPattern(path),
    version,
    authRequired: row.authRequired !== false,
    sensitive: Boolean(row.sensitive),
    enabled: true,
    schema: toApiSchema(row.requestSchema),
  };
}

function toApiRouteLimit(row: GatewayApiRouteLimitRow): GatewayApiRouteLimit | null {
  const id = String(row.id ?? '').trim();
  if (!id) {
    return null;
  }
  const method = String(row.method ?? '').trim().toUpperCase();
  if (method !== '*' && !API_METHODS.has(method)) {
    return null;
  }
  const pathPattern = String(row.pathPattern ?? '').trim();
  if (!pathPattern || pathPattern.length > 500 || !pathPattern.startsWith('/')) {
    return null;
  }
  const keySource = String(row.keySource ?? '').trim().toUpperCase();
  return {
    id,
    method,
    pathPattern,
    threshold: boundedInteger(row.threshold, 100, 1, 1_000_000),
    windowSeconds: boundedInteger(row.windowSeconds, 60, 1, 86_400),
    action: normalizeApiAction(row.action, 'BLOCK'),
    keySource: (API_KEY_SOURCES.has(keySource) ? keySource : 'IP') as GatewayApiRouteLimit['keySource'],
    priority: boundedInteger(row.priority, 100, 0, 100_000),
  };
}

function buildApiPolicy(
  policyRow: GatewayApiPolicyRow | undefined,
  endpointRows: GatewayApiEndpointRow[],
  routeLimitRows: GatewayApiRouteLimitRow[],
): GatewayApiPolicy {
  const endpoints: GatewayApiEndpoint[] = [];
  const seenEndpoints = new Set<string>();
  const allowedVersions = new Set<string>();
  for (const row of endpointRows) {
    const endpoint = toApiEndpoint(row);
    if (!endpoint) {
      continue;
    }
    const key = `${endpoint.method} ${endpoint.pathPattern}`;
    if (seenEndpoints.has(key)) {
      continue;
    }
    seenEndpoints.add(key);
    endpoints.push(endpoint);
    if (endpoint.version) {
      allowedVersions.add(endpoint.version);
    }
  }
  endpoints.sort((left, right) =>
    left.pathPattern === right.pathPattern
      ? left.method.localeCompare(right.method)
      : left.pathPattern.localeCompare(right.pathPattern),
  );

  const routeLimits: GatewayApiRouteLimit[] = [];
  const seenLimits = new Set<string>();
  for (const row of routeLimitRows) {
    const limit = toApiRouteLimit(row);
    if (!limit || seenLimits.has(limit.id)) {
      continue;
    }
    seenLimits.add(limit.id);
    routeLimits.push(limit);
  }
  routeLimits.sort((left, right) =>
    left.priority === right.priority
      ? left.id.localeCompare(right.id)
      : left.priority - right.priority,
  );

  const enabled = Boolean(policyRow?.enabled) && (endpoints.length > 0 || routeLimits.length > 0);
  const mode = String(policyRow?.mode ?? '')
    .trim()
    .toUpperCase();
  return {
    enabled,
    mode: (API_MODES.has(mode) ? mode : 'MONITOR') as GatewayApiPolicy['mode'],
    endpoints,
    routeLimits,
    schemaValidation: {
      enabled: Boolean(policyRow?.schemaValidation) && policyRow?.bodyInspectionEnabled !== false,
      action: normalizeApiAction(policyRow?.schemaAction, 'LOG'),
      maxBodyBytes: boundedInteger(policyRow?.maxBodyBytes ?? null, 65_536, 1_024, 1_048_576),
    },
    authAnomaly: {
      enabled: Boolean(policyRow?.authAnomaly),
      action: normalizeApiAction(policyRow?.authAction, 'LOG'),
      threshold: boundedInteger(policyRow?.authThreshold ?? null, 10, 1, 1_000_000),
      windowSeconds: boundedInteger(policyRow?.authWindowSeconds ?? null, 300, 1, 86_400),
    },
    excessiveRequests: {
      enabled: Boolean(policyRow?.excessiveRequests),
      action: normalizeApiAction(policyRow?.excessiveAction, 'BLOCK'),
      threshold: boundedInteger(policyRow?.excessiveThreshold ?? null, 600, 1, 1_000_000),
      windowSeconds: boundedInteger(policyRow?.excessiveWindowSeconds ?? null, 60, 1, 86_400),
    },
    apiKeyAbuse: {
      enabled: Boolean(policyRow?.apiKeyAbuse),
      action: normalizeApiAction(policyRow?.apiKeyAction, 'BLOCK'),
      threshold: boundedInteger(policyRow?.apiKeyThreshold ?? null, 300, 1, 1_000_000),
      windowSeconds: boundedInteger(policyRow?.apiKeyWindowSeconds ?? null, 60, 1, 86_400),
      maxRoutes: boundedInteger(policyRow?.apiKeyMaxRoutes ?? null, 20, 1, 10_000),
    },
    sensitiveEndpoints: {
      enabled: Boolean(policyRow?.sensitiveMonitoring),
      action: normalizeApiAction(policyRow?.sensitiveAction, 'LOG'),
    },
    versionMonitoring: {
      enabled: Boolean(policyRow?.versionMonitoring),
      action: normalizeApiAction(policyRow?.versionAction, 'LOG'),
      allowedVersions: [...allowedVersions],
    },
    responsePatterns: {
      enabled: Boolean(policyRow?.responsePatterns),
      action: 'LOG',
      errorRate: boundedInteger(policyRow?.responseErrorRate ?? null, 50, 1, 100),
      minRequests: boundedInteger(policyRow?.responseMinRequests ?? null, 20, 1, 1_000_000),
      windowSeconds: boundedInteger(policyRow?.responseWindowSeconds ?? null, 300, 1, 86_400),
    },
  };
}

/**
 * Reads the scoped gateway read models and builds a validated snapshot. Rows
 * with invalid routing data are skipped and reported, never partially
 * published. Invalid custom rules or suppressions are skipped individually so a
 * single bad rule cannot take a host out of protection.
 */
export async function buildGatewayPolicySnapshot(
  prisma: PrismaClient,
): Promise<SnapshotBuildResult> {
  const [
    rows,
    ruleRows,
    suppressionRows,
    ipListRows,
    rateLimitRows,
    temporaryBlockRows,
    metadataRows,
    botPolicyRows,
    botSourceRows,
    botExceptionRows,
    threatFeedRows,
    threatIndicatorRows,
    apiPolicyRows,
    apiEndpointRows,
    apiRouteLimitRows,
  ] = await Promise.all([
    prisma.$queryRaw<GatewayPolicyRow[]>`
      SELECT
        "websiteId",
        "organizationId",
        "host",
        "mode",
        "originHostname",
        "originPort",
        "originScheme",
        "tlsVerify",
        "tlsServerName",
        "authType",
        "originUsername",
        "originEncryptedCredentials",
        "updatedAt",
        "wafEnabled",
        "wafMode",
        "wafParanoiaLevel",
        "wafManagedRuleset",
        "wafManagedRulesetVersion",
        "trafficProtectionEnabled",
        "reputationChallengeScore",
        "reputationBlockScore",
        "reputationTtlSeconds",
        "challengeDifficulty",
        "challengeTtlSeconds"
      FROM "gateway_policy_routing"
    `,
    prisma.$queryRaw<GatewayWafRuleRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "ruleKey",
        "name",
        "description",
        "category",
        "severity",
        "conditions",
        "action",
        "version",
        "enabled"
      FROM "gateway_waf_rules"
    `,
    prisma.$queryRaw<GatewayWafSuppressionRow[]>`
      SELECT
        "organizationId",
        "websiteId",
        "ruleId",
        "pathPrefix",
        "reason"
      FROM "gateway_waf_suppressions"
    `,
    prisma.$queryRaw<GatewayIpListRow[]>`
      SELECT "organizationId", "websiteId", "value", "action", "reason", "expiresAt"
      FROM "gateway_ip_lists"
    `,
    prisma.$queryRaw<GatewayRateLimitRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "name",
        "pathPattern",
        "scope",
        "keySource",
        "threshold",
        "windowSeconds",
        "action",
        "temporaryBlockSeconds",
        "priority"
      FROM "gateway_rate_limits"
    `,
    prisma.$queryRaw<GatewayTemporaryBlockRow[]>`
      SELECT "organizationId", "websiteId", "value", "reason", "expiresAt"
      FROM "gateway_temporary_blocks"
    `,
    prisma.$queryRaw<GatewayIpMetadataRow[]>`
      SELECT
        "organizationId",
        "cidr",
        "asn",
        "asnOrganization",
        "country",
        "countryCode",
        "region",
        "city",
        "reputation",
        "confidence",
        "tags",
        "simulated"
      FROM "gateway_ip_metadata"
    `,
    prisma.$queryRaw<GatewayBotPolicyRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "name",
        "description",
        "category",
        "action",
        "userAgentPattern",
        "pathPattern",
        "score",
        "priority"
      FROM "gateway_bot_policies"
    `,
    prisma.$queryRaw<GatewayBotSourceRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "name",
        "category",
        "userAgentPattern",
        "ipRanges",
        "verifyMode",
        "action",
        "reputation",
        "verified",
        "lastVerifiedAt"
      FROM "gateway_bot_sources"
    `,
    prisma.$queryRaw<GatewayBotExceptionRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "name",
        "matchType",
        "value",
        "reason",
        "expiresAt"
      FROM "gateway_bot_exceptions"
    `,
    prisma.$queryRaw<GatewayThreatFeedRow[]>`
      SELECT
        "id",
        "organizationId",
        "name",
        "provider",
        "kind",
        "description",
        "status",
        "freshnessSeconds",
        "lastRefreshedAt",
        "simulated"
      FROM "gateway_threat_feeds"
    `,
    prisma.$queryRaw<GatewayThreatIndicatorRow[]>`
      SELECT
        "id",
        "organizationId",
        "feedId",
        "type",
        "value",
        "severity",
        "confidence",
        "source",
        "description",
        "expiresAt",
        "lastSeenAt"
      FROM "gateway_threat_indicators"
    `,
    prisma.$queryRaw<GatewayApiPolicyRow[]>`
      SELECT
        "organizationId",
        "enabled",
        "mode",
        "schemaValidation",
        "schemaAction",
        "authAnomaly",
        "authThreshold",
        "authWindowSeconds",
        "authAction",
        "excessiveRequests",
        "excessiveThreshold",
        "excessiveWindowSeconds",
        "excessiveAction",
        "apiKeyAbuse",
        "apiKeyThreshold",
        "apiKeyWindowSeconds",
        "apiKeyMaxRoutes",
        "apiKeyAction",
        "sensitiveMonitoring",
        "sensitiveAction",
        "versionMonitoring",
        "versionAction",
        "responsePatterns",
        "responseErrorRate",
        "responseMinRequests",
        "responseWindowSeconds",
        "bodyInspectionEnabled",
        "maxBodyBytes"
      FROM "gateway_api_policies"
    `,
    prisma.$queryRaw<GatewayApiEndpointRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "method",
        "path",
        "version",
        "authRequired",
        "sensitive",
        "requestSchema"
      FROM "gateway_api_endpoints"
    `,
    prisma.$queryRaw<GatewayApiRouteLimitRow[]>`
      SELECT
        "id",
        "organizationId",
        "websiteId",
        "method",
        "pathPattern",
        "threshold",
        "windowSeconds",
        "action",
        "keySource",
        "priority"
      FROM "gateway_api_route_limits"
    `,
  ]);

  const rulesByScope = new Map<string, GatewayWafRuleRow[]>();
  for (const rule of ruleRows) {
    const key = scopeKey(rule.organizationId, rule.websiteId ?? null);
    const bucket = rulesByScope.get(key);
    if (bucket) {
      bucket.push(rule);
    } else {
      rulesByScope.set(key, [rule]);
    }
  }

  const suppressionsByScope = new Map<string, GatewayWafSuppressionRow[]>();
  for (const suppression of suppressionRows) {
    const key = scopeKey(suppression.organizationId, suppression.websiteId ?? null);
    const bucket = suppressionsByScope.get(key);
    if (bucket) {
      bucket.push(suppression);
    } else {
      suppressionsByScope.set(key, [suppression]);
    }
  }

  const ipListsByScope = new Map<string, GatewayIpListRow[]>();
  for (const row of ipListRows) {
    appendScope(ipListsByScope, row);
  }

  const rateLimitsByScope = new Map<string, GatewayRateLimitRow[]>();
  for (const row of rateLimitRows) {
    appendScope(rateLimitsByScope, row);
  }

  const temporaryBlocksByScope = new Map<string, GatewayTemporaryBlockRow[]>();
  for (const row of temporaryBlockRows) {
    appendScope(temporaryBlocksByScope, row);
  }

  const metadataByOrganization = new Map<string, GatewayIpMetadataRow[]>();
  for (const row of metadataRows) {
    const bucket = metadataByOrganization.get(row.organizationId);
    if (bucket) {
      bucket.push(row);
    } else {
      metadataByOrganization.set(row.organizationId, [row]);
    }
  }

  const botPoliciesByScope = new Map<string, GatewayBotPolicyRow[]>();
  for (const row of botPolicyRows) {
    appendScope(botPoliciesByScope, row);
  }

  const botSourcesByScope = new Map<string, GatewayBotSourceRow[]>();
  for (const row of botSourceRows) {
    appendScope(botSourcesByScope, row);
  }

  const botExceptionsByScope = new Map<string, GatewayBotExceptionRow[]>();
  for (const row of botExceptionRows) {
    appendScope(botExceptionsByScope, row);
  }

  const threatFeedsByOrganization = new Map<string, GatewayThreatFeed[]>();
  const feedSimulatedByOrganization = new Map<string, Map<string, boolean>>();
  for (const row of threatFeedRows) {
    const feed = toThreatFeed(row);
    if (!feed) {
      continue;
    }
    const bucket = threatFeedsByOrganization.get(row.organizationId);
    if (bucket) {
      bucket.push(feed);
    } else {
      threatFeedsByOrganization.set(row.organizationId, [feed]);
    }
    let simulated = feedSimulatedByOrganization.get(row.organizationId);
    if (!simulated) {
      simulated = new Map<string, boolean>();
      feedSimulatedByOrganization.set(row.organizationId, simulated);
    }
    simulated.set(row.id, feed.simulated);
  }

  const threatIndicatorsByOrganization = new Map<string, GatewayThreatIndicator[]>();
  for (const row of threatIndicatorRows) {
    const indicator = toThreatIndicator(
      row,
      feedSimulatedByOrganization.get(row.organizationId) ?? new Map<string, boolean>(),
    );
    if (!indicator) {
      continue;
    }
    const bucket = threatIndicatorsByOrganization.get(row.organizationId);
    if (bucket) {
      bucket.push(indicator);
    } else {
      threatIndicatorsByOrganization.set(row.organizationId, [indicator]);
    }
  }

  const apiPoliciesByOrganization = new Map<string, GatewayApiPolicyRow>();
  for (const row of apiPolicyRows) {
    if (!apiPoliciesByOrganization.has(row.organizationId)) {
      apiPoliciesByOrganization.set(row.organizationId, row);
    }
  }

  const apiEndpointsByScope = new Map<string, GatewayApiEndpointRow[]>();
  for (const row of apiEndpointRows) {
    appendScope(apiEndpointsByScope, row);
  }

  const apiRouteLimitsByScope = new Map<string, GatewayApiRouteLimitRow[]>();
  for (const row of apiRouteLimitRows) {
    appendScope(apiRouteLimitsByScope, row);
  }

  const policies: Record<string, GatewayPolicy> = {};
  const rejected: Array<{ host: string; reason: string }> = [];

  for (const row of rows) {
    const host = normalizeGatewayHost(row.host ?? '');
    if (!host) {
      rejected.push({ host: String(row.host ?? ''), reason: 'invalid host' });
      continue;
    }
    const origin = toOrigin(row);
    if (!origin) {
      rejected.push({ host, reason: 'invalid origin' });
      continue;
    }
    const mode = row.mode.trim().toUpperCase();
    if (mode !== 'BLOCK' && mode !== 'MONITOR') {
      rejected.push({ host, reason: 'invalid protection mode' });
      continue;
    }

    const enabled = Boolean(row.wafEnabled);
    const scopeRules = [
      ...(rulesByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(rulesByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ];
    const customRules: NormalizedWafRule[] = [];
    const seenRuleKeys = new Set<string>();
    for (const ruleRow of scopeRules) {
      const normalized = normalizeWafRule(
        {
          ruleKey: ruleRow.ruleKey || defaultRuleKey(ruleRow.id),
          name: ruleRow.name,
          category: ruleRow.category,
          severity: ruleRow.severity,
          description: ruleRow.description,
          conditions: toConditions(ruleRow.conditions) ?? [],
          action: ruleRow.action,
          version: ruleRow.version,
          enabled: ruleRow.enabled,
        },
        defaultRuleKey(ruleRow.id),
      );
      if ('error' in normalized) {
        rejected.push({ host, reason: `invalid WAF rule: ${normalized.error}` });
        continue;
      }
      if (seenRuleKeys.has(normalized.rule.ruleKey)) {
        rejected.push({
          host,
          reason: `duplicate WAF rule key ${normalized.rule.ruleKey}`,
        });
        continue;
      }
      seenRuleKeys.add(normalized.rule.ruleKey);
      customRules.push(normalized.rule);
    }

    const scopeSuppressions = [
      ...(suppressionsByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(suppressionsByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ];
    const suppressions: GatewayWafPolicy['suppressions'] = [];
    const seenSuppressions = new Set<string>();
    for (const suppressionRow of scopeSuppressions) {
      const ruleId = String(suppressionRow.ruleId ?? '').trim();
      const pathPrefix = String(suppressionRow.pathPrefix ?? '').trim();
      if (!SUPPRESSION_RULE_ID.test(ruleId)) {
        rejected.push({ host, reason: 'invalid WAF suppression rule id' });
        continue;
      }
      if (pathPrefix !== '' && (!pathPrefix.startsWith('/') || pathPrefix.length > 512)) {
        rejected.push({ host, reason: 'invalid WAF suppression path prefix' });
        continue;
      }
      const dedupeKey = `${ruleId}|${pathPrefix}`;
      if (seenSuppressions.has(dedupeKey)) {
        continue;
      }
      seenSuppressions.add(dedupeKey);
      const reason = String(suppressionRow.reason ?? '').trim().slice(0, 500);
      suppressions.push({
        ruleId,
        ...(pathPrefix ? { pathPrefix } : {}),
        ...(reason ? { reason } : {}),
      });
    }

    const managedRuleset =
      row.wafManagedRuleset === WAF_MANAGED_RULESET_NAME
        ? WAF_MANAGED_RULESET_NAME
        : WAF_MANAGED_RULESET_NAME;
    const managedRulesetVersion =
      row.wafManagedRulesetVersion === WAF_MANAGED_RULESET_VERSION
        ? WAF_MANAGED_RULESET_VERSION
        : WAF_MANAGED_RULESET_VERSION;

    const orgAndWebsiteIpLists = [
      ...(ipListsByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(ipListsByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ];
    const allowList: GatewayAbuseIpEntry[] = [];
    const denyList: GatewayAbuseIpEntry[] = [];
    const seenAllow = new Set<string>();
    const seenDeny = new Set<string>();
    for (const ipRow of orgAndWebsiteIpLists) {
      const entry = toIpEntry(ipRow);
      if (!entry) {
        rejected.push({ host, reason: 'invalid IP list entry' });
        continue;
      }
      if (entry.action === 'ALLOW') {
        if (seenAllow.has(entry.value)) {
          continue;
        }
        seenAllow.add(entry.value);
        allowList.push(entry);
        continue;
      }
      // Defence in depth: the write API rejects these ranges, but a stale row
      // must never be published as a deny entry either.
      if (
        (entry.action === 'BLOCK' || entry.action === 'TEMPORARY_BLOCK') &&
        overlapsProtectedInfrastructure(entry.value)
      ) {
        rejected.push({
          host,
          reason: `skipped protected infrastructure deny entry ${entry.value}`,
        });
        continue;
      }
      if (seenDeny.has(entry.value)) {
        continue;
      }
      seenDeny.add(entry.value);
      denyList.push(entry);
    }

    const temporaryBlocks: GatewayAbuseIpEntry[] = [];
    const seenTemporary = new Set<string>();
    for (const blockRow of [
      ...(temporaryBlocksByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(temporaryBlocksByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ]) {
      const entry = toIpEntry(blockRow, 'TEMPORARY_BLOCK');
      if (!entry || overlapsProtectedInfrastructure(entry.value)) {
        continue;
      }
      if (seenTemporary.has(entry.value)) {
        continue;
      }
      seenTemporary.add(entry.value);
      temporaryBlocks.push(entry);
    }

    const rateLimits: GatewayAbuseRateLimit[] = [];
    for (const limitRow of [
      ...(rateLimitsByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(rateLimitsByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ]) {
      const limit = toRateLimit(limitRow);
      if (!limit) {
        rejected.push({ host, reason: 'invalid rate limit rule' });
        continue;
      }
      rateLimits.push(limit);
    }
    rateLimits.sort((left, right) =>
      left.priority === right.priority
        ? left.id.localeCompare(right.id)
        : left.priority - right.priority,
    );

    const metadata: GatewayAbuseMetadata[] = [];
    for (const metadataRow of metadataByOrganization.get(row.organizationId) ?? []) {
      const entry = toMetadata(metadataRow);
      if (entry) {
        metadata.push(entry);
      }
    }

    const abuse: GatewayAbusePolicy = {
      enabled: Boolean(row.trafficProtectionEnabled),
      allowList,
      denyList,
      temporaryBlocks,
      rateLimits,
      metadata,
      reputation: {
        // Reputation scoring is always available in the gateway; the enabled
        // flag only controls whether it can raise a challenge/block.
        enabled: Boolean(row.trafficProtectionEnabled),
        challengeScore: boundedInteger(row.reputationChallengeScore, 60, 1, 1000),
        blockScore: boundedInteger(row.reputationBlockScore, 85, 1, 1000),
        ttlSeconds: boundedInteger(row.reputationTtlSeconds, 3600, 30, 604_800),
      },
      challenge: {
        enabled: Boolean(row.trafficProtectionEnabled),
        difficulty: boundedInteger(row.challengeDifficulty, 3, 1, 6),
        ttlSeconds: boundedInteger(row.challengeTtlSeconds, 900, 60, 86_400),
      },
      // Trusted infrastructure is deployment-local (GATEWAY_TRUSTED_INFRASTRUCTURE)
      // so customer policy cannot accidentally remove the operator's own ranges.
      trustedInfrastructure: [],
    };
    if (abuse.reputation.blockScore < abuse.reputation.challengeScore) {
      abuse.reputation.blockScore = abuse.reputation.challengeScore;
    }

    const botRules: GatewayBotPolicyRule[] = [];
    const seenBotRuleIds = new Set<string>();
    for (const botRow of [
      ...(botPoliciesByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(botPoliciesByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ]) {
      const rule = toBotRule(botRow);
      if (!rule) {
        rejected.push({ host, reason: 'invalid bot policy rule' });
        continue;
      }
      if (seenBotRuleIds.has(rule.id)) {
        continue;
      }
      seenBotRuleIds.add(rule.id);
      botRules.push(rule);
    }
    botRules.sort((left, right) =>
      left.priority === right.priority
        ? left.id.localeCompare(right.id)
        : left.priority - right.priority,
    );

    const botSources: GatewayBotSource[] = [];
    const seenSourceIds = new Set<string>();
    for (const sourceRow of [
      ...(botSourcesByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(botSourcesByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ]) {
      const source = toBotSource(sourceRow);
      if (!source) {
        rejected.push({ host, reason: 'invalid bot source' });
        continue;
      }
      if (seenSourceIds.has(source.id)) {
        continue;
      }
      seenSourceIds.add(source.id);
      botSources.push(source);
    }

    const botExceptions: GatewayBotException[] = [];
    const seenExceptionKeys = new Set<string>();
    for (const exceptionRow of [
      ...(botExceptionsByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(botExceptionsByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ]) {
      const exception = toBotException(exceptionRow);
      if (!exception) {
        rejected.push({ host, reason: 'invalid bot exception' });
        continue;
      }
      const dedupeKey = `${exception.matchType}|${exception.value}`;
      if (seenExceptionKeys.has(dedupeKey)) {
        continue;
      }
      seenExceptionKeys.add(dedupeKey);
      botExceptions.push(exception);
    }

    const challengeScore = Math.min(
      100,
      Math.max(30, Math.round(boundedInteger(row.reputationChallengeScore, 60, 1, 1000) / 10)),
    );
    const blockScore = Math.min(
      100,
      Math.max(
        challengeScore,
        Math.round(boundedInteger(row.reputationBlockScore, 85, 1, 1000) / 10),
      ),
    );
    const bot: GatewayBotPolicy = {
      // Bot protection engages when the host has explicit bot configuration or
      // traffic protection is enabled. A host with no bot data keeps the exact
      // pre-Phase-10 behaviour.
      enabled:
        Boolean(row.trafficProtectionEnabled) ||
        botRules.length > 0 ||
        botSources.length > 0 ||
        botExceptions.length > 0,
      policies: botRules,
      sources: botSources,
      exceptions: botExceptions,
      frequency: {
        enabled: true,
        windowSeconds: 60,
        requestThreshold: 300,
        rateLimitScore: 55,
        scrapePathCount: 80,
        scrapeWindowSeconds: 60,
      },
      monitorThreshold: 30,
      challengeScore,
      blockScore,
    };

    const threatFeeds = threatFeedsByOrganization.get(row.organizationId) ?? [];
    const threatIndicators = threatIndicatorsByOrganization.get(row.organizationId) ?? [];
    const threat: GatewayThreatPolicy = {
      enabled: threatFeeds.length > 0 || threatIndicators.length > 0,
      indicators: threatIndicators,
      feeds: threatFeeds,
      cacheTtlSeconds: 300,
    };

    const apiEndpoints = [
      ...(apiEndpointsByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(apiEndpointsByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ];
    const apiRouteLimits = [
      ...(apiRouteLimitsByScope.get(scopeKey(row.organizationId, null)) ?? []),
      ...(apiRouteLimitsByScope.get(scopeKey(row.organizationId, row.websiteId)) ?? []),
    ];
    const api = buildApiPolicy(
      apiPoliciesByOrganization.get(row.organizationId),
      apiEndpoints,
      apiRouteLimits,
    );

    const candidate: GatewayPolicy = {
      host,
      organizationId: row.organizationId,
      websiteId: row.websiteId,
      mode,
      waf: {
        enabled,
        mode: normalizeWafMode(row.wafMode),
        paranoiaLevel: normalizeParanoiaLevel(row.wafParanoiaLevel),
        managedRuleset,
        managedRulesetVersion,
        customRules,
        suppressions,
      },
      abuse,
      bot,
      threat,
      api,
      origin,
      updatedAt: row.updatedAt.toISOString(),
    };
    const existing = policies[host];
    if (!existing || candidate.updatedAt > existing.updatedAt) {
      policies[host] = candidate;
    }
  }

  return {
    snapshot: {
      version: 5,
      generatedAt: new Date().toISOString(),
      policies,
    },
    rejected,
  };
}
