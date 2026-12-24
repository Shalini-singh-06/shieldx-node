import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  Prisma,
  RateLimitScope,
  TrafficAction,
  WafRuleAction,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { AppException, errors } from '../common/errors/app-exception';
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
  AbuseRollbackInput,
  CreateIpListInput,
  CreateIpMetadataInput,
  CreateRateLimitInput,
  CreateTemporaryBlockInput,
  CreateWafFalsePositiveInput,
  CreateWafRuleInput,
  IpListQuery,
  IpMetadataQuery,
  RateLimitQuery,
  TemporaryBlockQuery,
  UpdateIpListInput,
  UpdateIpMetadataInput,
  UpdateRateLimitInput,
  UpdateWafFalsePositiveInput,
  UpdateWafRuleInput,
  WafFalsePositiveQuery,
  WafRuleQuery,
  WafRuleTestInput,
} from './dto/waf-rule.dto';
import { overlapsProtectedInfrastructure } from './abuse-validation';
import {
  WAF_MANAGED_RULESET_NAME,
  WAF_MANAGED_RULESET_VERSION,
  conditionsFromPattern,
  defaultRuleKey,
  legacyPattern,
  newRuleId,
  normalizeWafRule,
  type NormalizedWafRule,
  type WafCondition,
} from './waf-validation';

interface WafRuleRecord {
  id: string;
  ruleKey: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  conditions: unknown;
  action: string;
  version: number;
  priority: number;
  enabled: boolean;
  websiteId: string | null;
}

function readConditions(value: unknown): WafCondition[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map((entry) => {
    const record = (entry ?? {}) as Record<string, unknown>;
    return {
      variable: String(record.variable ?? ''),
      operator: String(record.operator ?? ''),
      pattern: String(record.pattern ?? ''),
    };
  });
}

function normalizeOrThrow(
  input: Parameters<typeof normalizeWafRule>[0],
  fallbackKey?: string,
): NormalizedWafRule {
  const result = normalizeWafRule(input, fallbackKey);
  if ('error' in result) {
    throw errors.validation([{ path: 'conditions', message: result.error }]);
  }
  return result.rule;
}

@Injectable()
export class WafRulesService extends ScopedService {
  private readonly gatewayInternalUrl: string;
  private readonly gatewayInternalToken: string;
  private readonly testTimeoutMs: number;

  constructor(
    database: DatabaseService,
    config: ConfigService,
  ) {
    super(database);
    this.gatewayInternalUrl =
      config.get<string>('GATEWAY_INTERNAL_URL') ?? 'http://localhost:8080';
    this.gatewayInternalToken = (config.get<string>('GATEWAY_INTERNAL_TOKEN') ?? '').trim();
    this.testTimeoutMs = config.get<number>('WAF_TEST_TIMEOUT_MS') ?? 5_000;
  }

  async listRules(access: OrganizationAccess, auth: AuthContext, query: WafRuleQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.WafRuleWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.action ? { action: query.action } : {}),
        ...(query.category ? { category: query.category } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { description: { contains: query.search, mode: 'insensitive' } },
                { ruleKey: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.wafRule.findMany({
          where,
          orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.wafRule.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async getRule(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const rule = await tx.wafRule.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      return presentValue(rule, 'WAF rule not found');
    });
  }

  getManagedRuleset() {
    return {
      name: WAF_MANAGED_RULESET_NAME,
      version: WAF_MANAGED_RULESET_VERSION,
      engine: 'coraza',
      updateStrategy: 'pinned-embedded',
      // The gateway ships the rule set embedded in the binary. Updating it
      // requires rebuilding the gateway with a new pinned version; this is
      // intentionally not a remote rule download.
      updateRequiresGatewayRebuild: true,
      modes: ['MONITOR', 'SIMULATE', 'ENFORCE'],
      detections: [
        'sqli',
        'xss',
        'path_traversal',
        'command_injection',
        'lfi',
        'rfi',
        'protocol_anomaly',
        'suspicious',
      ],
    };
  }

  async createRule(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateWafRuleInput,
  ) {
    return this.run(access, auth, async (tx) => {
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }
      const id = newRuleId();
      const fallbackKey = defaultRuleKey(id);
      const rule = normalizeOrThrow(
        {
          ruleKey: input.ruleKey ?? fallbackKey,
          name: input.name,
          description: input.description,
          category: input.category,
          severity: input.severity,
          conditions: input.conditions ?? conditionsFromPattern(input.pattern ?? ''),
          action: input.action,
          version: input.version,
          enabled: input.enabled,
        },
        fallbackKey,
      );
      const duplicate = await tx.wafRule.findFirst({
        where: { organizationId: access.organizationId, ruleKey: rule.ruleKey },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A WAF rule with this key already exists');
      }
      const created = await tx.wafRule.create({
        data: {
          id,
          organizationId: access.organizationId,
          ruleKey: rule.ruleKey,
          name: rule.name,
          description: rule.description,
          category: rule.category,
          severity: rule.severity,
          version: rule.version,
          conditions: rule.conditions as unknown as Prisma.InputJsonValue,
          pattern: legacyPattern(rule.conditions),
          action: rule.action as WafRuleAction,
          priority: input.priority,
          enabled: rule.enabled,
          websiteId: input.websiteId ?? null,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'waf_rule.created',
        'waf_rule',
        created.id,
        { ruleKey: created.ruleKey, name: created.name, action: created.action },
      );
      return created;
    });
  }

  async updateRule(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateWafRuleInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.wafRule.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      const record = presentValue(existing, 'WAF rule not found') as WafRuleRecord;
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }

      const conditions = input.conditions
        ?? (input.pattern ? conditionsFromPattern(input.pattern) : readConditions(record.conditions));
      const rule = normalizeOrThrow({
        ruleKey: input.ruleKey ?? record.ruleKey,
        name: input.name ?? record.name,
        description: input.description ?? record.description,
        category: input.category ?? record.category,
        severity: input.severity ?? record.severity,
        conditions,
        action: input.action ?? record.action,
        // Every config change advances the rule version unless the caller
        // deliberately pins one (for example when importing a known revision).
        version: input.version ?? record.version + 1,
        enabled: input.enabled ?? record.enabled,
      });

      if (rule.ruleKey !== record.ruleKey) {
        const duplicate = await tx.wafRule.findFirst({
          where: {
            organizationId: access.organizationId,
            ruleKey: rule.ruleKey,
            id: { not: id },
          },
          select: { id: true },
        });
        if (duplicate) {
          throw errors.conflict('A WAF rule with this key already exists');
        }
      }

      const updated = await tx.wafRule.update({
        where: { id },
        data: {
          ruleKey: rule.ruleKey,
          name: rule.name,
          description: rule.description,
          category: rule.category,
          severity: rule.severity,
          version: rule.version,
          conditions: rule.conditions as unknown as Prisma.InputJsonValue,
          pattern: legacyPattern(rule.conditions),
          action: rule.action as WafRuleAction,
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          enabled: rule.enabled,
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'waf_rule.updated',
        'waf_rule',
        updated.id,
        { ruleKey: updated.ruleKey, version: updated.version, fields: Object.keys(input) },
      );
      return updated;
    });
  }

  async removeRule(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.wafRule.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, name: true, ruleKey: true },
      });
      present(existing, 'WAF rule not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'waf_rule.deleted',
        'waf_rule',
        id,
        { name: existing.name, ruleKey: existing.ruleKey },
      );
      await tx.wafRule.delete({ where: { id } });
      return { deleted: true };
    });
  }

  /**
   * Evaluates a saved or draft rule against the gateway's real Coraza engine.
   * The gateway endpoint is internal-only and nothing is cached or published.
   */
  async testRule(
    access: OrganizationAccess,
    auth: AuthContext,
    input: WafRuleTestInput,
  ) {
    const rule = await this.run(access, auth, async (tx) => {
      if (input.ruleId) {
        assertValidId(input.ruleId);
        const existing = await tx.wafRule.findFirst({
          where: { id: input.ruleId, organizationId: access.organizationId },
        });
        const record = presentValue(existing, 'WAF rule not found') as WafRuleRecord;
        return normalizeOrThrow({
          ruleKey: record.ruleKey,
          name: record.name,
          description: record.description,
          category: record.category,
          severity: record.severity,
          conditions: readConditions(record.conditions),
          action: record.action,
          version: record.version,
          enabled: record.enabled,
        });
      }
      if (input.rule) {
        return normalizeOrThrow(
          {
            ruleKey: input.rule.ruleKey ?? defaultRuleKey(newRuleId()),
            name: input.rule.name,
            description: input.rule.description,
            category: input.rule.category,
            severity: input.rule.severity,
            conditions:
              input.rule.conditions ?? conditionsFromPattern(input.rule.pattern ?? ''),
            action: input.rule.action,
            version: input.rule.version,
            enabled: input.rule.enabled,
          },
          defaultRuleKey(newRuleId()),
        );
      }
      throw errors.validation([{ path: 'rule', message: 'Provide ruleId or rule' }]);
    });

    const payload = {
      mode: input.mode,
      paranoiaLevel: input.paranoiaLevel,
      customRules: [
        {
          ruleKey: rule.ruleKey,
          name: rule.name,
          category: rule.category,
          severity: rule.severity,
          description: rule.description,
          conditions: rule.conditions,
          action: rule.action,
          version: rule.version,
          enabled: true,
        },
      ],
      suppressions: [],
      request: input.request,
    };

    const response = await this.callGatewayTest(payload);
    return {
      rule,
      ...response,
    };
  }

  private async callGatewayTest(payload: unknown): Promise<Record<string, unknown>> {
    let url: string;
    try {
      url = new URL('/internal/waf/test', this.gatewayInternalUrl).toString();
    } catch {
      throw new AppException('INTERNAL_ERROR', 'Gateway internal URL is invalid', 500);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.testTimeoutMs);
    try {
      const result = await fetch(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(this.gatewayInternalToken
            ? { 'x-shieldx-internal-token': this.gatewayInternalToken }
            : {}),
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      const text = await result.text();
      let body: Record<string, unknown> = {};
      if (text) {
        try {
          body = JSON.parse(text) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      if (result.status === 422) {
        throw errors.validation([
          {
            path: 'rule',
            message:
              typeof body.message === 'string'
                ? body.message
                : 'The gateway rejected this rule',
          },
        ]);
      }
      if (!result.ok) {
        throw new AppException(
          'INTERNAL_ERROR',
          `WAF test gateway returned ${result.status}`,
          502,
        );
      }
      return body;
    } catch (error) {
      if (error instanceof AppException) {
        throw error;
      }
      if (error instanceof Error && error.name === 'AbortError') {
        throw new AppException('INTERNAL_ERROR', 'WAF test gateway timed out', 504);
      }
      throw new AppException('INTERNAL_ERROR', 'WAF test gateway unavailable', 502);
    } finally {
      clearTimeout(timer);
    }
  }

  async listFalsePositives(
    access: OrganizationAccess,
    auth: AuthContext,
    query: WafFalsePositiveQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.WafFalsePositiveWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.ruleId ? { ruleId: query.ruleId } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.search
          ? {
              OR: [
                { ruleId: { contains: query.search, mode: 'insensitive' } },
                { reason: { contains: query.search, mode: 'insensitive' } },
                { pathPrefix: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.wafFalsePositive.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.wafFalsePositive.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createFalsePositive(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateWafFalsePositiveInput,
  ) {
    return this.run(access, auth, async (tx) => {
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }
      const duplicate = await tx.wafFalsePositive.findFirst({
        where: {
          organizationId: access.organizationId,
          ruleId: input.ruleId,
          pathPrefix: input.pathPrefix,
        },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A suppression for this rule and path already exists');
      }
      const record = await tx.wafFalsePositive.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          ruleId: input.ruleId,
          pathPrefix: input.pathPrefix,
          reason: input.reason,
          enabled: input.enabled,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'waf_false_positive.created',
        'waf_false_positive',
        record.id,
        { ruleId: record.ruleId, pathPrefix: record.pathPrefix },
      );
      return record;
    });
  }

  async updateFalsePositive(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateWafFalsePositiveInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.wafFalsePositive.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Suppression not found');
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }
      const record = await tx.wafFalsePositive.update({
        where: { id },
        data: {
          ...(input.pathPrefix === undefined ? {} : { pathPrefix: input.pathPrefix }),
          ...(input.reason === undefined ? {} : { reason: input.reason }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'waf_false_positive.updated',
        'waf_false_positive',
        record.id,
        { fields: Object.keys(input) },
      );
      return record;
    });
  }

  async removeFalsePositive(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.wafFalsePositive.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, ruleId: true, pathPrefix: true },
      });
      present(existing, 'Suppression not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'waf_false_positive.deleted',
        'waf_false_positive',
        id,
        { ruleId: existing.ruleId, pathPrefix: existing.pathPrefix },
      );
      await tx.wafFalsePositive.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async listIps(access: OrganizationAccess, auth: AuthContext, query: IpListQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.IpListWhereInput = {
        organizationId: access.organizationId,
        ...(query.type ? { type: query.type } : {}),
        ...(query.action ? { action: query.action } : {}),
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.search
          ? { value: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.ipList.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.ipList.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createIp(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateIpListInput,
  ) {
    return this.run(access, auth, async (tx) => {
      if (input.websiteId) {
        await this.requireWebsite(tx, access.organizationId, input.websiteId);
      }
      this.rejectProtectedBlock(input.value, input.action);
      const duplicate = await tx.ipList.findFirst({
        where: {
          organizationId: access.organizationId,
          type: input.type,
          value: input.value,
        },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('This IP entry already exists for the selected action');
      }
      const record = await tx.ipList.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          value: input.value,
          type: input.type,
          action: input.action,
          reason: input.reason,
          expiresAt: input.expiresAt ?? null,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'ip_list.created',
        'ip_list',
        record.id,
        { after: auditDocument(record) },
      );
      return record;
    });
  }

  async updateIp(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateIpListInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.ipList.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'IP entry not found');
      if (input.websiteId) {
        await this.requireWebsite(tx, access.organizationId, input.websiteId);
      }
      // The stored value cannot change through PATCH, but the action can. A
      // previously allowed infrastructure range must not become a deny entry.
      if (input.action !== undefined) {
        this.rejectProtectedBlock(existing.value, input.action);
      }
      const record = await tx.ipList.update({
        where: { id },
        data: {
          ...(input.type === undefined ? {} : { type: input.type }),
          ...(input.action === undefined ? {} : { action: input.action }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
          ...(input.reason === undefined ? {} : { reason: input.reason }),
          ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'ip_list.updated',
        'ip_list',
        record.id,
        { before: auditDocument(existing), after: auditDocument(record) },
      );
      return record;
    });
  }

  async removeIp(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.ipList.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'IP entry not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'ip_list.deleted',
        'ip_list',
        id,
        { before: auditDocument(existing) },
      );
      await tx.ipList.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async listRateLimits(
    access: OrganizationAccess,
    auth: AuthContext,
    query: RateLimitQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.RateLimitRuleWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.action ? { action: query.action } : {}),
        ...(query.scope ? { scope: query.scope } : {}),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { pathPattern: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.rateLimitRule.findMany({
          where,
          orderBy: [{ priority: 'asc' }, { createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.rateLimitRule.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createRateLimit(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateRateLimitInput,
  ) {
    return this.run(access, auth, async (tx) => {
      if (input.websiteId) {
        await this.requireWebsite(tx, access.organizationId, input.websiteId);
      }
      assertIdentitySource(input.scope, input.keySource);
      const record = await tx.rateLimitRule.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
          pathPattern: input.pathPattern,
          scope: input.scope,
          keySource: input.keySource,
          threshold: input.threshold,
          windowSeconds: input.windowSeconds,
          action: input.action,
          temporaryBlockSeconds: input.temporaryBlockSeconds,
          priority: input.priority,
          enabled: input.enabled,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'rate_limit.created',
        'rate_limit_rule',
        record.id,
        { after: auditDocument(record) },
      );
      return record;
    });
  }

  async updateRateLimit(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateRateLimitInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.rateLimitRule.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Rate limit not found');
      if (input.websiteId) {
        await this.requireWebsite(tx, access.organizationId, input.websiteId);
      }
      assertIdentitySource(
        input.scope ?? existing.scope,
        input.keySource ?? existing.keySource,
      );
      const record = await tx.rateLimitRule.update({
        where: { id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
          ...(input.pathPattern === undefined
            ? {}
            : { pathPattern: input.pathPattern }),
          ...(input.scope === undefined ? {} : { scope: input.scope }),
          ...(input.keySource === undefined ? {} : { keySource: input.keySource }),
          ...(input.threshold === undefined ? {} : { threshold: input.threshold }),
          ...(input.windowSeconds === undefined
            ? {}
            : { windowSeconds: input.windowSeconds }),
          ...(input.action === undefined ? {} : { action: input.action }),
          ...(input.temporaryBlockSeconds === undefined
            ? {}
            : { temporaryBlockSeconds: input.temporaryBlockSeconds }),
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'rate_limit.updated',
        'rate_limit_rule',
        record.id,
        { before: auditDocument(existing), after: auditDocument(record) },
      );
      return record;
    });
  }

  async removeRateLimit(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.rateLimitRule.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Rate limit not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'rate_limit.deleted',
        'rate_limit_rule',
        id,
        { before: auditDocument(existing) },
      );
      await tx.rateLimitRule.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async listTemporaryBlocks(
    access: OrganizationAccess,
    auth: AuthContext,
    query: TemporaryBlockQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const now = new Date();
      const where: Prisma.TemporaryBlockWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.search
          ? { value: { contains: query.search, mode: 'insensitive' } }
          : {}),
        ...(query.active === undefined
          ? {}
          : query.active
            ? { expiresAt: { gt: now } }
            : { expiresAt: { lte: now } }),
      };
      const [items, total] = await Promise.all([
        tx.temporaryBlock.findMany({
          where,
          orderBy: [{ expiresAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.temporaryBlock.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createTemporaryBlock(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateTemporaryBlockInput,
  ) {
    return this.run(access, auth, async (tx) => {
      if (input.websiteId) {
        await this.requireWebsite(tx, access.organizationId, input.websiteId);
      }
      this.rejectProtectedBlock(input.value, TrafficAction.TEMPORARY_BLOCK);
      const expiresAt =
        input.expiresAt ??
        new Date(Date.now() + (input.durationSeconds ?? 300) * 1000);
      if (expiresAt.getTime() <= Date.now()) {
        throw errors.validation([
          { path: 'expiresAt', message: 'Expiry must be in the future' },
        ]);
      }
      const record = await tx.temporaryBlock.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          value: input.value,
          reason: input.reason,
          expiresAt,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'temporary_block.created',
        'temporary_block',
        record.id,
        { after: auditDocument(record) },
      );
      return record;
    });
  }

  async removeTemporaryBlock(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.temporaryBlock.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Temporary block not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'temporary_block.deleted',
        'temporary_block',
        id,
        { before: auditDocument(existing) },
      );
      await tx.temporaryBlock.delete({ where: { id } });
      return { deleted: true };
    });
  }

  async listIpMetadata(
    access: OrganizationAccess,
    auth: AuthContext,
    query: IpMetadataQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.IpMetadataWhereInput = {
        organizationId: access.organizationId,
        ...(query.search
          ? {
              OR: [
                { cidr: { contains: query.search, mode: 'insensitive' } },
                { asn: { contains: query.search, mode: 'insensitive' } },
                {
                  asnOrganization: {
                    contains: query.search,
                    mode: 'insensitive',
                  },
                },
                { country: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.ipMetadata.findMany({
          where,
          orderBy: [{ cidr: 'asc' }, { id: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.ipMetadata.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createIpMetadata(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateIpMetadataInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.ipMetadata.findFirst({
        where: { organizationId: access.organizationId, cidr: input.cidr },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('Metadata already exists for this CIDR');
      }
      const record = await tx.ipMetadata.create({
        data: {
          organizationId: access.organizationId,
          cidr: input.cidr,
          asn: input.asn,
          asnOrganization: input.asnOrganization,
          country: input.country,
          countryCode: input.countryCode,
          region: input.region,
          city: input.city,
          simulated: input.simulated,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'ip_metadata.created',
        'ip_metadata',
        record.id,
        { after: auditDocument(record) },
      );
      return record;
    });
  }

  async updateIpMetadata(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateIpMetadataInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.ipMetadata.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'IP metadata not found');
      const record = await tx.ipMetadata.update({
        where: { id },
        data: {
          ...(input.cidr === undefined ? {} : { cidr: input.cidr }),
          ...(input.asn === undefined ? {} : { asn: input.asn }),
          ...(input.asnOrganization === undefined
            ? {}
            : { asnOrganization: input.asnOrganization }),
          ...(input.country === undefined ? {} : { country: input.country }),
          ...(input.countryCode === undefined
            ? {}
            : { countryCode: input.countryCode }),
          ...(input.region === undefined ? {} : { region: input.region }),
          ...(input.city === undefined ? {} : { city: input.city }),
          ...(input.simulated === undefined ? {} : { simulated: input.simulated }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'ip_metadata.updated',
        'ip_metadata',
        record.id,
        { before: auditDocument(existing), after: auditDocument(record) },
      );
      return record;
    });
  }

  async removeIpMetadata(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.ipMetadata.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'IP metadata not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'ip_metadata.deleted',
        'ip_metadata',
        id,
        { before: auditDocument(existing) },
      );
      await tx.ipMetadata.delete({ where: { id } });
      return { deleted: true };
    });
  }

  /**
   * Restores the before-image (or removes an entry created) by an audited abuse
   * change. The restoration itself is audited, so a rollback can be rolled
   * back by using the audit entry it produces.
   */
  async rollbackAbuse(
    access: OrganizationAccess,
    auth: AuthContext,
    input: AbuseRollbackInput,
  ) {
    assertValidId(input.auditId);
    return this.run(access, auth, async (tx) => {
      const entry = await tx.auditLog.findFirst({
        where: { id: input.auditId, organizationId: access.organizationId },
      });
      present(entry, 'Audit entry not found');
      const metadata = (entry.metadata ?? {}) as Record<string, unknown>;
      const before = readAuditDocument(metadata.before);
      const after = readAuditDocument(metadata.after);
      if (!before && !after) {
        throw errors.validation([
          {
            path: 'auditId',
            message: 'This audit entry does not contain a restorable change',
          },
        ]);
      }
      if (!ABUSE_RESOURCE_TYPES.has(entry.resourceType)) {
        throw errors.validation([
          { path: 'auditId', message: 'This resource type cannot be rolled back' },
        ]);
      }

      let result: Record<string, unknown> = {};
      switch (entry.resourceType) {
        case 'ip_list':
          result = await this.rollbackIpList(tx, access.organizationId, before, after);
          break;
        case 'rate_limit_rule':
          result = await this.rollbackRateLimit(
            tx,
            access.organizationId,
            before,
            after,
          );
          break;
        case 'temporary_block':
          result = await this.rollbackTemporaryBlock(
            tx,
            access.organizationId,
            before,
            after,
          );
          break;
        case 'ip_metadata':
          result = await this.rollbackIpMetadata(
            tx,
            access.organizationId,
            before,
            after,
          );
          break;
      }

      await this.recordAudit(
        tx,
        access,
        auth,
        'abuse.rollback',
        entry.resourceType,
        entry.resourceId,
        {
          rolledBackAuditId: entry.id,
          originalAction: entry.action,
          restored: JSON.parse(JSON.stringify(result)) as Prisma.InputJsonValue,
        },
      );
      return { rolledBack: true, ...result };
    });
  }

  private async rollbackIpList(
    tx: DatabaseTransaction,
    organizationId: string,
    before: AuditDocument | null,
    after: AuditDocument | null,
  ): Promise<Record<string, unknown>> {
    const currentId = typeof after?.id === 'string' ? after.id : undefined;
    if (!before) {
      if (currentId) {
        await tx.ipList.deleteMany({ where: { id: currentId, organizationId } });
      }
      return { id: currentId ?? null, action: 'deleted' };
    }
    const data = {
      websiteId: asString(before.websiteId) || null,
      value: asString(before.value),
      type: before.type as Prisma.IpListUncheckedCreateInput['type'],
      action: before.action as Prisma.IpListUncheckedCreateInput['action'],
      reason: asString(before.reason),
      expiresAt: asDate(before.expiresAt),
      createdById: asString(before.createdById) || null,
    };
    if (currentId) {
      await tx.ipList.updateMany({
        where: { id: currentId, organizationId },
        data,
      });
      return { id: currentId, action: 'restored' };
    }
    const created = await tx.ipList.create({
      data: { ...data, organizationId },
    });
    return { id: created.id, action: 'recreated' };
  }

  private async rollbackRateLimit(
    tx: DatabaseTransaction,
    organizationId: string,
    before: AuditDocument | null,
    after: AuditDocument | null,
  ): Promise<Record<string, unknown>> {
    const currentId = typeof after?.id === 'string' ? after.id : undefined;
    if (!before) {
      if (currentId) {
        await tx.rateLimitRule.deleteMany({
          where: { id: currentId, organizationId },
        });
      }
      return { id: currentId ?? null, action: 'deleted' };
    }
    const data = {
      websiteId: asString(before.websiteId) || null,
      name: asString(before.name),
      pathPattern: asString(before.pathPattern) || '*',
      scope: before.scope as Prisma.RateLimitRuleUncheckedCreateInput['scope'],
      keySource: asString(before.keySource),
      threshold: Number(before.threshold ?? 100),
      windowSeconds: Number(before.windowSeconds ?? 60),
      action:
        before.action as Prisma.RateLimitRuleUncheckedCreateInput['action'],
      temporaryBlockSeconds: Number(before.temporaryBlockSeconds ?? 300),
      priority: Number(before.priority ?? 100),
      enabled: Boolean(before.enabled ?? true),
    };
    if (currentId) {
      await tx.rateLimitRule.updateMany({
        where: { id: currentId, organizationId },
        data,
      });
      return { id: currentId, action: 'restored' };
    }
    const created = await tx.rateLimitRule.create({
      data: { ...data, organizationId },
    });
    return { id: created.id, action: 'recreated' };
  }

  private async rollbackTemporaryBlock(
    tx: DatabaseTransaction,
    organizationId: string,
    before: AuditDocument | null,
    after: AuditDocument | null,
  ): Promise<Record<string, unknown>> {
    const currentId = typeof after?.id === 'string' ? after.id : undefined;
    if (!before) {
      if (currentId) {
        await tx.temporaryBlock.deleteMany({
          where: { id: currentId, organizationId },
        });
      }
      return { id: currentId ?? null, action: 'deleted' };
    }
    const data = {
      websiteId: asString(before.websiteId) || null,
      value: asString(before.value),
      reason: asString(before.reason),
      expiresAt: asDate(before.expiresAt) ?? new Date(),
      createdById: asString(before.createdById) || null,
    };
    if (currentId) {
      await tx.temporaryBlock.updateMany({
        where: { id: currentId, organizationId },
        data,
      });
      return { id: currentId, action: 'restored' };
    }
    const created = await tx.temporaryBlock.create({
      data: { ...data, organizationId },
    });
    return { id: created.id, action: 'recreated' };
  }

  private async rollbackIpMetadata(
    tx: DatabaseTransaction,
    organizationId: string,
    before: AuditDocument | null,
    after: AuditDocument | null,
  ): Promise<Record<string, unknown>> {
    const currentId = typeof after?.id === 'string' ? after.id : undefined;
    if (!before) {
      if (currentId) {
        await tx.ipMetadata.deleteMany({
          where: { id: currentId, organizationId },
        });
      }
      return { id: currentId ?? null, action: 'deleted' };
    }
    const data = {
      cidr: asString(before.cidr),
      asn: asString(before.asn),
      asnOrganization: asString(before.asnOrganization),
      country: asString(before.country),
      countryCode: asString(before.countryCode),
      region: asString(before.region),
      city: asString(before.city),
      simulated: Boolean(before.simulated ?? true),
    };
    if (currentId) {
      await tx.ipMetadata.updateMany({
        where: { id: currentId, organizationId },
        data,
      });
      return { id: currentId, action: 'restored' };
    }
    const created = await tx.ipMetadata.create({
      data: { ...data, organizationId },
    });
    return { id: created.id, action: 'recreated' };
  }

  private async requireWebsite(
    tx: DatabaseTransaction,
    organizationId: string,
    websiteId: string,
  ): Promise<void> {
    const website = await tx.website.findFirst({
      where: { id: websiteId, organizationId },
      select: { id: true },
    });
    present(website, 'Website not found');
  }

  private rejectProtectedBlock(
    value: string,
    action: TrafficAction | undefined,
  ): void {
    if (
      (action === TrafficAction.BLOCK ||
        action === TrafficAction.TEMPORARY_BLOCK) &&
      overlapsProtectedInfrastructure(value)
    ) {
      throw errors.validation([
        {
          path: 'value',
          message:
            'This range belongs to protected infrastructure (loopback, private, link-local or carrier NAT). Use an allow entry or a trusted infrastructure exemption instead.',
        },
      ]);
    }
  }
}

const ABUSE_RESOURCE_TYPES = new Set([
  'ip_list',
  'rate_limit_rule',
  'temporary_block',
  'ip_metadata',
]);

type AuditDocument = Record<string, unknown>;

function auditDocument(value: unknown): Prisma.InputJsonValue {
  // Prisma's Json input does not accept Date instances. Round-tripping through
  // JSON produces the same stable representation stored by the snapshot and
  // keeps before/after images replayable.
  return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue;
}

function readAuditDocument(value: unknown): AuditDocument | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return null;
  }
  return value as AuditDocument;
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function asDate(value: unknown): Date | null {
  if (typeof value !== 'string' && !(value instanceof Date)) {
    return null;
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function assertIdentitySource(scope: RateLimitScope, keySource: string): void {
  if (
    (scope === RateLimitScope.USER || scope === RateLimitScope.API_KEY) &&
    keySource.trim() === ''
  ) {
    throw errors.validation([
      {
        path: 'keySource',
        message: 'USER and API_KEY scopes require an identity source',
      },
    ]);
  }
}
