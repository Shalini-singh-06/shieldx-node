import { randomUUID } from 'node:crypto';

/**
 * Structured WAF rule validation shared by the rule service and the gateway
 * snapshot builder. The gateway compiles these same structured conditions into
 * Coraza directives, so the control API must reject anything the gateway would
 * reject. Raw SecRule text is never accepted.
 */

export const WAF_RULE_KEY_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;
export const WAF_CONDITION_VARIABLE =
  /^(ARGS(?::[A-Za-z0-9_.[\]-]{1,64})?|ARGS_NAMES|REQUEST_URI|REQUEST_FILENAME|REQUEST_BASENAME|REQUEST_METHOD|REQUEST_PROTOCOL|QUERY_STRING|REQUEST_BODY|REQUEST_HEADERS(?::[A-Za-z0-9-]{1,64})?|REQUEST_HEADERS_NAMES|REQUEST_COOKIES(?::[A-Za-z0-9_-]{1,64})?|REQUEST_COOKIES_NAMES|REMOTE_ADDR)$/;
export const WAF_CONDITION_OPERATOR =
  /^@(rx|contains|beginsWith|endsWith|eq|pm|detectSQLi|detectXSS|ipMatch)$/;

export const WAF_CATEGORIES = new Set([
  'sqli',
  'xss',
  'path_traversal',
  'command_injection',
  'lfi',
  'rfi',
  'protocol_anomaly',
  'suspicious',
  'custom',
]);

export const WAF_SEVERITIES = new Set(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
export const WAF_RULE_ACTIONS = new Set(['BLOCK', 'LOG', 'CHALLENGE']);
export const WAF_MODES = new Set(['MONITOR', 'SIMULATE', 'ENFORCE']);

export const WAF_MANAGED_RULESET_NAME = 'OWASP Core Rule Set';
export const WAF_MANAGED_RULESET_VERSION = '4.0.0-embedded';

export interface WafCondition {
  variable: string;
  operator: string;
  pattern: string;
}

export interface NormalizedWafRule {
  ruleKey: string;
  name: string;
  category: string;
  severity: string;
  description: string;
  conditions: WafCondition[];
  action: 'BLOCK' | 'LOG' | 'CHALLENGE';
  version: number;
  enabled: boolean;
}

export interface WafRuleInputShape {
  ruleKey?: string | null;
  name: string;
  category?: string | null;
  severity?: string | null;
  description?: string | null;
  conditions?: WafCondition[] | null;
  action?: string | null;
  version?: number | null;
  enabled?: boolean | null;
}

export function isWafMode(value: string): value is 'MONITOR' | 'SIMULATE' | 'ENFORCE' {
  return WAF_MODES.has(value);
}

export function defaultRuleKey(id: string): string {
  return `SX-${id.replace(/-/g, '').slice(0, 12).toUpperCase()}`;
}

export function newRuleId(): string {
  return randomUUID();
}

/** Legacy rules stored a single regex pattern; keep them working after the
 * structured-condition migration by deriving one ARGS condition. */
export function conditionsFromPattern(pattern: string): WafCondition[] {
  return [{ variable: 'ARGS', operator: '@rx', pattern }];
}

function normalizeCondition(
  candidate: WafCondition,
  ruleKey: string,
): { condition: WafCondition } | { error: string } {
  const variable = String(candidate.variable ?? '').trim();
  const operator = String(candidate.operator ?? '').trim();
  const pattern = candidate.pattern === undefined || candidate.pattern === null
    ? ''
    : String(candidate.pattern);
  if (!WAF_CONDITION_VARIABLE.test(variable)) {
    return { error: `WAF rule ${ruleKey} has an unsupported variable` };
  }
  if (!WAF_CONDITION_OPERATOR.test(operator)) {
    return { error: `WAF rule ${ruleKey} has an unsupported operator` };
  }
  if (/[\r\n\0]/.test(pattern)) {
    return { error: `WAF rule ${ruleKey} pattern contains control characters` };
  }
  if (operator !== '@detectSQLi' && operator !== '@detectXSS' && pattern.trim() === '') {
    return { error: `WAF rule ${ruleKey} pattern is required` };
  }
  if (pattern.length > 2048) {
    return { error: `WAF rule ${ruleKey} pattern is too long` };
  }
  return { condition: { variable, operator, pattern } };
}

/**
 * Normalizes and validates a customer rule. Returns a structured error instead
 * of throwing so callers can decide whether to reject a request or skip an
 * invalid row while building the gateway snapshot.
 */
export function normalizeWafRule(
  input: WafRuleInputShape,
  fallbackKey?: string,
): { rule: NormalizedWafRule } | { error: string } {
  const ruleKey = String(input.ruleKey ?? '').trim() || (fallbackKey ?? '');
  if (!WAF_RULE_KEY_PATTERN.test(ruleKey)) {
    return { error: 'WAF rule key is invalid' };
  }
  const name = String(input.name ?? '').trim();
  if (name.length < 2 || name.length > 160) {
    return { error: `WAF rule ${ruleKey} name must be 2-160 characters` };
  }
  const category = String(input.category ?? 'custom').trim().toLowerCase() || 'custom';
  if (!WAF_CATEGORIES.has(category)) {
    return { error: `WAF rule ${ruleKey} has an unsupported category` };
  }
  const severity = (String(input.severity ?? 'MEDIUM').trim().toUpperCase() || 'MEDIUM');
  if (!WAF_SEVERITIES.has(severity)) {
    return { error: `WAF rule ${ruleKey} has an invalid severity` };
  }
  const action = (String(input.action ?? 'BLOCK').trim().toUpperCase() || 'BLOCK') as
    | 'BLOCK'
    | 'LOG'
    | 'CHALLENGE';
  if (!WAF_RULE_ACTIONS.has(action)) {
    return { error: `WAF rule ${ruleKey} has an invalid action` };
  }
  const version = Number.isInteger(input.version) && (input.version as number) >= 1
    ? (input.version as number)
    : 1;
  const description = String(input.description ?? '').trim();
  if (description.length > 500) {
    return { error: `WAF rule ${ruleKey} description is too long` };
  }
  const rawConditions = input.conditions ?? [];
  if (rawConditions.length === 0 || rawConditions.length > 10) {
    return { error: `WAF rule ${ruleKey} must have 1-10 conditions` };
  }
  const conditions: WafCondition[] = [];
  for (const candidate of rawConditions) {
    const normalized = normalizeCondition(candidate, ruleKey);
    if ('error' in normalized) {
      return normalized;
    }
    conditions.push(normalized.condition);
  }
  return {
    rule: {
      ruleKey,
      name,
      category,
      severity,
      description,
      conditions,
      action,
      version,
      enabled: input.enabled !== false,
    },
  };
}

/** Stable representation stored in the legacy `pattern` column so tooling that
 * still reads it keeps working. The structured conditions remain canonical. */
export function legacyPattern(conditions: WafCondition[]): string {
  return conditions[0]?.pattern ?? '';
}
