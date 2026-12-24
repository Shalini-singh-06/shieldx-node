import { Injectable } from '@nestjs/common';
import {
  EnvironmentType,
  MembershipRole,
  PolicyApprovalStatus,
  PolicyApprovalType,
  PolicyMode,
  Prisma,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
  presentValue,
  type ListQuery,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import {
  defaultRuleKey,
  normalizeWafRule,
  type WafCondition,
} from '../waf-rules/waf-validation';
import type {
  ApprovalQuery,
  AssignPolicyInput,
  AssignmentQuery,
  CreatePolicyInput,
  CreatePolicyRuleInput,
  PolicyQuery,
  PolicyRuleQuery,
  PolicyValidationInput,
  PromotePolicyInput,
  UpdateAssignmentInput,
  UpdatePolicyInput,
  UpdatePolicyRuleInput,
} from './dto/policy.dto';

export interface PolicyDocument {
  name: string;
  description: string;
  mode: PolicyMode;
  enabled: boolean;
  environment: EnvironmentType | null;
  websiteId: string | null;
  wafEnabled: boolean;
  wafParanoiaLevel: number;
  wafManagedRuleset: string;
  wafManagedRulesetVersion: string;
  trafficProtectionEnabled: boolean;
  reputationChallengeScore: number;
  reputationBlockScore: number;
  reputationTtlSeconds: number;
  challengeDifficulty: number;
  challengeTtlSeconds: number;
}

interface PolicyRecord extends PolicyDocument {
  id: string;
  organizationId: string;
}

interface AssignmentPayload {
  websiteId: string;
  mode: PolicyMode | null;
  enabled: boolean;
  overrides: Record<string, unknown>;
}

interface PromotionPayload {
  fromEnvironment: EnvironmentType;
  targetWebsiteIds: string[];
}

interface AssignmentUpdatePayload {
  assignmentId: string;
  action: 'update' | 'remove';
  changes?: {
    mode?: PolicyMode | null;
    enabled?: boolean;
    overrides?: Record<string, unknown>;
  };
}

function json(value: unknown): Prisma.InputJsonValue {
  return (value ?? {}) as Prisma.InputJsonValue;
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

function toPolicyDocument(policy: PolicyRecord): PolicyDocument {
  return {
    name: policy.name,
    description: policy.description,
    mode: policy.mode,
    enabled: policy.enabled,
    environment: policy.environment,
    websiteId: policy.websiteId,
    wafEnabled: policy.wafEnabled,
    wafParanoiaLevel: policy.wafParanoiaLevel,
    wafManagedRuleset: policy.wafManagedRuleset,
    wafManagedRulesetVersion: policy.wafManagedRulesetVersion,
    trafficProtectionEnabled: policy.trafficProtectionEnabled,
    reputationChallengeScore: policy.reputationChallengeScore,
    reputationBlockScore: policy.reputationBlockScore,
    reputationTtlSeconds: policy.reputationTtlSeconds,
    challengeDifficulty: policy.challengeDifficulty,
    challengeTtlSeconds: policy.challengeTtlSeconds,
  };
}

@Injectable()
export class PoliciesService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  private async snapshot(
    tx: DatabaseTransaction,
    policy: PolicyRecord,
    createdBy: string,
  ): Promise<void> {
    const latest = await tx.policyVersion.findFirst({
      where: { policyId: policy.id },
      orderBy: { version: 'desc' },
      select: { version: true },
    });
    await tx.policyVersion.create({
      data: {
        organizationId: policy.organizationId,
        policyId: policy.id,
        version: (latest?.version ?? 0) + 1,
        mode: policy.mode,
        document: toPolicyDocument(policy) as unknown as Prisma.InputJsonValue,
        createdBy,
      },
    });
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: PolicyQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.PolicyWhereInput = {
        organizationId: access.organizationId,
        ...(query.mode ? { mode: query.mode } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { description: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.policy.findMany({
          where,
          orderBy: [{ updatedAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: { _count: { select: { rules: true, versions: true, assignments: true } } },
        }),
        tx.policy.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const policy = await tx.policy.findFirst({
        where: { id, organizationId: access.organizationId },
        include: {
          rules: { orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }] },
          website: { select: { id: true, name: true, domain: true } },
          assignments: {
            orderBy: { createdAt: 'asc' },
            include: {
              website: {
                select: { id: true, name: true, domain: true, environment: true },
              },
            },
          },
          _count: { select: { versions: true, assignments: true } },
        },
      });
      return presentValue(policy, 'Policy not found');
    });
  }

  async create(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreatePolicyInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const duplicate = await tx.policy.findFirst({
        where: { organizationId: access.organizationId, name: input.name },
        select: { id: true },
      });
      if (duplicate) {
        throw errors.conflict('A policy with this name already exists');
      }
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }
      const policy = await tx.policy.create({
        data: {
          organizationId: access.organizationId,
          name: input.name,
          description: input.description,
          mode: input.mode,
          enabled: input.enabled,
          environment: input.environment ?? null,
          websiteId: input.websiteId ?? null,
          wafEnabled: input.wafEnabled,
          wafParanoiaLevel: input.wafParanoiaLevel,
          wafManagedRuleset: input.wafManagedRuleset,
          wafManagedRulesetVersion: input.wafManagedRulesetVersion,
          trafficProtectionEnabled: input.trafficProtectionEnabled,
          reputationChallengeScore: input.reputationChallengeScore,
          reputationBlockScore: input.reputationBlockScore,
          reputationTtlSeconds: input.reputationTtlSeconds,
          challengeDifficulty: input.challengeDifficulty,
          challengeTtlSeconds: input.challengeTtlSeconds,
          createdById: auth.user.id,
        },
      });
      await this.snapshot(tx, policy, auth.user.email);
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.created',
        'security_policy',
        policy.id,
        { name: policy.name, mode: policy.mode, wafEnabled: policy.wafEnabled },
      );
      return policy;
    });
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdatePolicyInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.policy.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      present(existing, 'Policy not found');
      if (input.name && input.name !== existing.name) {
        const duplicate = await tx.policy.findFirst({
          where: {
            organizationId: access.organizationId,
            name: input.name,
            id: { not: id },
          },
          select: { id: true },
        });
        if (duplicate) {
          throw errors.conflict('A policy with this name already exists');
        }
      }
      if (input.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: input.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(website, 'Website not found');
      }
      const policy = await tx.policy.update({
        where: { id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.description === undefined
            ? {}
            : { description: input.description }),
          ...(input.mode === undefined ? {} : { mode: input.mode }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.environment === undefined ? {} : { environment: input.environment }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
          ...(input.wafEnabled === undefined ? {} : { wafEnabled: input.wafEnabled }),
          ...(input.wafParanoiaLevel === undefined
            ? {}
            : { wafParanoiaLevel: input.wafParanoiaLevel }),
          ...(input.wafManagedRuleset === undefined
            ? {}
            : { wafManagedRuleset: input.wafManagedRuleset }),
          ...(input.wafManagedRulesetVersion === undefined
            ? {}
            : { wafManagedRulesetVersion: input.wafManagedRulesetVersion }),
          ...(input.trafficProtectionEnabled === undefined
            ? {}
            : { trafficProtectionEnabled: input.trafficProtectionEnabled }),
          ...(input.reputationChallengeScore === undefined
            ? {}
            : { reputationChallengeScore: input.reputationChallengeScore }),
          ...(input.reputationBlockScore === undefined
            ? {}
            : { reputationBlockScore: input.reputationBlockScore }),
          ...(input.reputationTtlSeconds === undefined
            ? {}
            : { reputationTtlSeconds: input.reputationTtlSeconds }),
          ...(input.challengeDifficulty === undefined
            ? {}
            : { challengeDifficulty: input.challengeDifficulty }),
          ...(input.challengeTtlSeconds === undefined
            ? {}
            : { challengeTtlSeconds: input.challengeTtlSeconds }),
        },
      });
      await this.snapshot(tx, policy, auth.user.email);
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.updated',
        'security_policy',
        policy.id,
        { fields: Object.keys(input) },
      );
      return policy;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.policy.findFirst({
        where: { id, organizationId: access.organizationId },
        select: { id: true, name: true },
      });
      present(existing, 'Policy not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.deleted',
        'security_policy',
        id,
        { name: existing.name },
      );
      await tx.policy.delete({ where: { id } });
      return { deleted: true };
    });
  }

  /**
   * Dry-run validation of a policy edit. It never writes. The gateway applies
   * the same constraints, so this is the authoritative pre-publish check.
   */
  async validate(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: PolicyValidationInput,
  ) {
    assertValidId(id);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.policy.findFirst({
        where: { id, organizationId: access.organizationId },
      });
      const policy = presentValue(existing, 'Policy not found') as PolicyRecord;
      const effective: PolicyDocument = {
        ...toPolicyDocument(policy),
        ...(input.name === undefined ? {} : { name: input.name }),
        ...(input.description === undefined ? {} : { description: input.description }),
        ...(input.mode === undefined ? {} : { mode: input.mode }),
        ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
        ...(input.environment === undefined ? {} : { environment: input.environment }),
        ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId }),
        ...(input.wafEnabled === undefined ? {} : { wafEnabled: input.wafEnabled }),
        ...(input.wafParanoiaLevel === undefined
          ? {}
          : { wafParanoiaLevel: input.wafParanoiaLevel }),
        ...(input.wafManagedRuleset === undefined
          ? {}
          : { wafManagedRuleset: input.wafManagedRuleset }),
        ...(input.wafManagedRulesetVersion === undefined
          ? {}
          : { wafManagedRulesetVersion: input.wafManagedRulesetVersion }),
        ...(input.trafficProtectionEnabled === undefined
          ? {}
          : { trafficProtectionEnabled: input.trafficProtectionEnabled }),
        ...(input.reputationChallengeScore === undefined
          ? {}
          : { reputationChallengeScore: input.reputationChallengeScore }),
        ...(input.reputationBlockScore === undefined
          ? {}
          : { reputationBlockScore: input.reputationBlockScore }),
        ...(input.reputationTtlSeconds === undefined
          ? {}
          : { reputationTtlSeconds: input.reputationTtlSeconds }),
        ...(input.challengeDifficulty === undefined
          ? {}
          : { challengeDifficulty: input.challengeDifficulty }),
        ...(input.challengeTtlSeconds === undefined
          ? {}
          : { challengeTtlSeconds: input.challengeTtlSeconds }),
      };

      const issues: Array<{ path: string; message: string }> = [];
      const warnings: Array<{ path: string; message: string }> = [];

      if (effective.websiteId) {
        const website = await tx.website.findFirst({
          where: { id: effective.websiteId, organizationId: access.organizationId },
          select: { id: true },
        });
        if (!website) {
          issues.push({ path: 'websiteId', message: 'Website not found' });
        }
      }

      const rules = await tx.wafRule.findMany({
        where: {
          organizationId: access.organizationId,
          enabled: true,
          OR: [
            { websiteId: null },
            ...(effective.websiteId ? [{ websiteId: effective.websiteId }] : []),
          ],
        },
        select: {
          id: true,
          ruleKey: true,
          name: true,
          description: true,
          category: true,
          severity: true,
          conditions: true,
          action: true,
          version: true,
          enabled: true,
        },
      });
      const seen = new Set<string>();
      for (const rule of rules) {
        const normalized = normalizeWafRule(
          {
            ruleKey: rule.ruleKey || defaultRuleKey(rule.id),
            name: rule.name,
            description: rule.description,
            category: rule.category,
            severity: rule.severity,
            conditions: readConditions(rule.conditions),
            action: rule.action,
            version: rule.version,
            enabled: rule.enabled,
          },
          defaultRuleKey(rule.id),
        );
        if ('error' in normalized) {
          issues.push({ path: `wafRules.${rule.ruleKey || rule.id}`, message: normalized.error });
          continue;
        }
        if (seen.has(normalized.rule.ruleKey)) {
          issues.push({
            path: `wafRules.${normalized.rule.ruleKey}`,
            message: 'Duplicate WAF rule key',
          });
        }
        seen.add(normalized.rule.ruleKey);
      }

      if (effective.wafEnabled && effective.wafParanoiaLevel > 2) {
        warnings.push({
          path: 'wafParanoiaLevel',
          message:
            'Paranoia level above 2 can produce false positives; validate with Simulate first.',
        });
      }
      if (effective.wafEnabled && effective.mode === PolicyMode.MONITOR) {
        warnings.push({
          path: 'mode',
          message: 'WAF is enabled but the policy mode is MONITOR; no request will be blocked.',
        });
      }
      if (!effective.wafEnabled) {
        warnings.push({
          path: 'wafEnabled',
          message: 'WAF is disabled for this policy; managed and custom rules will not run.',
        });
      }

      if (effective.reputationBlockScore < effective.reputationChallengeScore) {
        issues.push({
          path: 'reputationBlockScore',
          message: 'Block score must be greater than or equal to the challenge score',
        });
      }
      if (!effective.trafficProtectionEnabled) {
        warnings.push({
          path: 'trafficProtectionEnabled',
          message:
            'Traffic-abuse protection is disabled for this policy; IP lists, rate limits, temporary blocks and challenges will not run.',
        });
      }

      return {
        valid: issues.length === 0,
        errors: issues,
        warnings,
        effective,
      };
    });
  }

  async listVersions(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    query: ListQuery,
  ) {
    assertValidId(policyId);
    return this.run(access, auth, async (tx) => {
      const policy = await tx.policy.findFirst({
        where: { id: policyId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(policy, 'Policy not found');
      const [items, total] = await Promise.all([
        tx.policyVersion.findMany({
          where: { policyId, organizationId: access.organizationId },
          orderBy: [{ version: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.policyVersion.count({
          where: { policyId, organizationId: access.organizationId },
        }),
      ]);
      return page(items, total, query);
    });
  }

  async getVersion(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    versionId: string,
  ) {
    assertValidId(policyId);
    assertValidId(versionId);
    return this.run(access, auth, async (tx) => {
      const version = await tx.policyVersion.findFirst({
        where: {
          id: versionId,
          policyId,
          organizationId: access.organizationId,
        },
      });
      return presentValue(version, 'Policy version not found');
    });
  }

  /**
   * Rollback creates a new policy version that restores the selected document.
   * History is append-only, so a rollback is always auditable and reversible.
   */
  async rollback(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    versionId: string,
  ) {
    assertValidId(policyId);
    assertValidId(versionId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.policy.findFirst({
        where: { id: policyId, organizationId: access.organizationId },
      });
      const policy = presentValue(existing, 'Policy not found') as PolicyRecord;
      const version = await tx.policyVersion.findFirst({
        where: {
          id: versionId,
          policyId,
          organizationId: access.organizationId,
        },
      });
      const target = presentValue(version, 'Policy version not found');
      const document = (target.document ?? {}) as Record<string, unknown>;

      const nextName =
        typeof document.name === 'string' && document.name.trim().length >= 2
          ? document.name.trim()
          : policy.name;
      if (nextName !== policy.name) {
        const duplicate = await tx.policy.findFirst({
          where: {
            organizationId: access.organizationId,
            name: nextName,
            id: { not: policyId },
          },
          select: { id: true },
        });
        if (duplicate) {
          throw errors.conflict(
            'The version name conflicts with another policy; rename it before rollback',
          );
        }
      }

      const restored = await tx.policy.update({
        where: { id: policyId },
        data: {
          name: nextName,
          description:
            typeof document.description === 'string'
              ? document.description
              : policy.description,
          mode: (document.mode as PolicyMode | undefined) ?? policy.mode,
          enabled:
            typeof document.enabled === 'boolean' ? document.enabled : policy.enabled,
          environment:
            document.environment === null
              ? null
              : typeof document.environment === 'string'
                ? (document.environment as EnvironmentType)
                : policy.environment,
          websiteId:
            document.websiteId === null
              ? null
              : typeof document.websiteId === 'string'
                ? document.websiteId
                : policy.websiteId,
          wafEnabled:
            typeof document.wafEnabled === 'boolean'
              ? document.wafEnabled
              : policy.wafEnabled,
          wafParanoiaLevel:
            typeof document.wafParanoiaLevel === 'number'
              ? document.wafParanoiaLevel
              : policy.wafParanoiaLevel,
          wafManagedRuleset:
            typeof document.wafManagedRuleset === 'string'
              ? document.wafManagedRuleset
              : policy.wafManagedRuleset,
          wafManagedRulesetVersion:
            typeof document.wafManagedRulesetVersion === 'string'
              ? document.wafManagedRulesetVersion
              : policy.wafManagedRulesetVersion,
          trafficProtectionEnabled:
            typeof document.trafficProtectionEnabled === 'boolean'
              ? document.trafficProtectionEnabled
              : policy.trafficProtectionEnabled,
          reputationChallengeScore:
            typeof document.reputationChallengeScore === 'number'
              ? document.reputationChallengeScore
              : policy.reputationChallengeScore,
          reputationBlockScore:
            typeof document.reputationBlockScore === 'number'
              ? document.reputationBlockScore
              : policy.reputationBlockScore,
          reputationTtlSeconds:
            typeof document.reputationTtlSeconds === 'number'
              ? document.reputationTtlSeconds
              : policy.reputationTtlSeconds,
          challengeDifficulty:
            typeof document.challengeDifficulty === 'number'
              ? document.challengeDifficulty
              : policy.challengeDifficulty,
          challengeTtlSeconds:
            typeof document.challengeTtlSeconds === 'number'
              ? document.challengeTtlSeconds
              : policy.challengeTtlSeconds,
        },
      });
      await this.snapshot(tx, restored, auth.user.email);
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.rolled_back',
        'security_policy',
        policyId,
        { targetVersion: target.version, targetVersionId: target.id },
      );
      return restored;
    });
  }

  async listRules(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    query: PolicyRuleQuery,
  ) {
    assertValidId(policyId);
    return this.run(access, auth, async (tx) => {
      const policy = await tx.policy.findFirst({
        where: { id: policyId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(policy, 'Policy not found');
      const where: Prisma.PolicyRuleWhereInput = {
        organizationId: access.organizationId,
        policyId,
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { expression: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.policyRule.findMany({
          where,
          orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.policyRule.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createRule(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    input: CreatePolicyRuleInput,
  ) {
    assertValidId(policyId);
    return this.run(access, auth, async (tx) => {
      const policy = await tx.policy.findFirst({
        where: { id: policyId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(policy, 'Policy not found');
      if (input.wafRuleId) {
        const rule = await tx.wafRule.findFirst({
          where: { id: input.wafRuleId, organizationId: access.organizationId },
          select: { id: true },
        });
        present(rule, 'WAF rule not found');
      }
      const rule = await tx.policyRule.create({
        data: {
          organizationId: access.organizationId,
          policyId,
          name: input.name,
          expression: input.expression,
          action: input.action,
          priority: input.priority,
          enabled: input.enabled,
          wafRuleId: input.wafRuleId ?? null,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.rule_created',
        'policy_rule',
        rule.id,
        { policyId },
      );
      return rule;
    });
  }

  async updateRule(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    ruleId: string,
    input: UpdatePolicyRuleInput,
  ) {
    assertValidId(policyId);
    assertValidId(ruleId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.policyRule.findFirst({
        where: {
          id: ruleId,
          policyId,
          organizationId: access.organizationId,
        },
      });
      present(existing, 'Policy rule not found');
      const rule = await tx.policyRule.update({
        where: { id: ruleId },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.expression === undefined ? {} : { expression: input.expression }),
          ...(input.action === undefined ? {} : { action: input.action }),
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.wafRuleId === undefined ? {} : { wafRuleId: input.wafRuleId }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.rule_updated',
        'policy_rule',
        rule.id,
        { policyId, fields: Object.keys(input) },
      );
      return rule;
    });
  }

  async removeRule(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    ruleId: string,
  ) {
    assertValidId(policyId);
    assertValidId(ruleId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.policyRule.findFirst({
        where: {
          id: ruleId,
          policyId,
          organizationId: access.organizationId,
        },
        select: { id: true },
      });
      present(existing, 'Policy rule not found');
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.rule_deleted',
        'policy_rule',
        ruleId,
        { policyId },
      );
      await tx.policyRule.delete({ where: { id: ruleId } });
      return { deleted: true };
    });
  }

  // ------------------------------------------------------------ assignments

  async listAssignments(
    access: OrganizationAccess,
    auth: AuthContext,
    query: AssignmentQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.PolicyAssignmentWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.environment ? { environment: query.environment } : {}),
      };
      const [items, total] = await Promise.all([
        tx.policyAssignment.findMany({
          where,
          orderBy: [{ updatedAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            policy: {
              select: { id: true, name: true, mode: true, enabled: true, environment: true },
            },
            website: {
              select: { id: true, name: true, domain: true, environment: true },
            },
          },
        }),
        tx.policyAssignment.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  private async upsertAssignment(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    payload: AssignmentPayload,
  ) {
    const website = await tx.website.findFirst({
      where: { id: payload.websiteId, organizationId: access.organizationId },
      select: { id: true, environment: true },
    });
    present(website, 'Website not found');
    const assignment = await tx.policyAssignment.upsert({
      where: {
        policyId_websiteId: { policyId, websiteId: payload.websiteId },
      },
      create: {
        organizationId: access.organizationId,
        policyId,
        websiteId: payload.websiteId,
        environment: website.environment,
        mode: payload.mode,
        enabled: payload.enabled,
        overrides: json(payload.overrides),
        assignedById: auth.user.id,
      },
      update: {
        environment: website.environment,
        mode: payload.mode,
        enabled: payload.enabled,
        overrides: json(payload.overrides),
        assignedById: auth.user.id,
      },
    });
    return assignment;
  }

  /**
   * Assigns a reusable policy to a website. Validation always runs first.
   * Production assignments never apply directly: they become an approval
   * request that an authorized approver must accept.
   */
  async assign(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    input: AssignPolicyInput,
    note = '',
  ) {
    assertValidId(policyId);
    const validation = await this.validate(access, auth, policyId, {});
    if (!validation.valid) {
      throw errors.validation(validation);
    }
    return this.run(access, auth, async (tx) => {
      const policy = await tx.policy.findFirst({
        where: { id: policyId, organizationId: access.organizationId },
        select: { id: true, name: true },
      });
      present(policy, 'Policy not found');
      const website = await tx.website.findFirst({
        where: { id: input.websiteId, organizationId: access.organizationId },
        select: { id: true, name: true, domain: true, environment: true },
      });
      present(website, 'Website not found');

      const payload: AssignmentPayload = {
        websiteId: input.websiteId,
        mode: input.mode ?? null,
        enabled: input.enabled,
        overrides: input.overrides,
      };

      if (website.environment === EnvironmentType.PRODUCTION) {
        const pending = await tx.policyApproval.findFirst({
          where: {
            organizationId: access.organizationId,
            policyId,
            websiteId: input.websiteId,
            type: PolicyApprovalType.ASSIGN,
            status: PolicyApprovalStatus.PENDING,
          },
          select: { id: true },
        });
        if (pending) {
          throw errors.conflict(
            'A production assignment approval is already pending for this website',
          );
        }
        const approval = await tx.policyApproval.create({
          data: {
            organizationId: access.organizationId,
            policyId,
            websiteId: input.websiteId,
            environment: website.environment,
            type: PolicyApprovalType.ASSIGN,
            payload: json(payload),
            validation: json(validation),
            note,
            requestedById: auth.user.id,
          },
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'policy.assignment_requested',
          'policy_approval',
          approval.id,
          { policyId, websiteId: input.websiteId, environment: website.environment },
        );
        return {
          applied: false,
          requiresApproval: true,
          environment: website.environment,
          approval,
          validation,
        };
      }

      const assignment = await this.upsertAssignment(
        tx,
        access,
        auth,
        policyId,
        payload,
      );
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.assigned',
        'policy_assignment',
        assignment.id,
        { policyId, websiteId: input.websiteId, environment: website.environment },
      );
      return {
        applied: true,
        requiresApproval: false,
        environment: website.environment,
        assignment,
        validation,
      };
    });
  }

  async updateAssignment(
    access: OrganizationAccess,
    auth: AuthContext,
    assignmentId: string,
    input: UpdateAssignmentInput,
    note = '',
  ) {
    assertValidId(assignmentId);
    return this.run(access, auth, async (tx) => {
      const assignment = await tx.policyAssignment.findFirst({
        where: { id: assignmentId, organizationId: access.organizationId },
      });
      present(assignment, 'Policy assignment not found');
      const payload: AssignmentUpdatePayload = {
        assignmentId,
        action: 'update',
        changes: {
          ...(input.mode === undefined ? {} : { mode: input.mode }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.overrides === undefined ? {} : { overrides: input.overrides }),
        },
      };
      if (assignment.environment === EnvironmentType.PRODUCTION) {
        const approval = await tx.policyApproval.create({
          data: {
            organizationId: access.organizationId,
            policyId: assignment.policyId,
            websiteId: assignment.websiteId,
            environment: assignment.environment,
            type: PolicyApprovalType.UPDATE,
            payload: json(payload),
            validation: json({ valid: true, errors: [], warnings: [] }),
            note,
            requestedById: auth.user.id,
          },
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'policy.assignment_update_requested',
          'policy_approval',
          approval.id,
          { assignmentId, fields: Object.keys(input) },
        );
        return { applied: false, requiresApproval: true, approval };
      }
      const updated = await tx.policyAssignment.update({
        where: { id: assignmentId },
        data: {
          ...(input.mode === undefined ? {} : { mode: input.mode }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.overrides === undefined ? {} : { overrides: json(input.overrides) }),
          assignedById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.assignment_updated',
        'policy_assignment',
        assignmentId,
        { fields: Object.keys(input) },
      );
      return { applied: true, requiresApproval: false, assignment: updated };
    });
  }

  async removeAssignment(
    access: OrganizationAccess,
    auth: AuthContext,
    assignmentId: string,
    note = '',
  ) {
    assertValidId(assignmentId);
    return this.run(access, auth, async (tx) => {
      const assignment = await tx.policyAssignment.findFirst({
        where: { id: assignmentId, organizationId: access.organizationId },
      });
      present(assignment, 'Policy assignment not found');
      if (assignment.environment === EnvironmentType.PRODUCTION) {
        const approval = await tx.policyApproval.create({
          data: {
            organizationId: access.organizationId,
            policyId: assignment.policyId,
            websiteId: assignment.websiteId,
            environment: assignment.environment,
            type: PolicyApprovalType.UPDATE,
            payload: json({ assignmentId, action: 'remove' }),
            validation: json({ valid: true, errors: [], warnings: [] }),
            note,
            requestedById: auth.user.id,
          },
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'policy.assignment_removal_requested',
          'policy_approval',
          approval.id,
          { assignmentId },
        );
        return { applied: false, requiresApproval: true, approval };
      }
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.assignment_removed',
        'policy_assignment',
        assignmentId,
        { policyId: assignment.policyId, websiteId: assignment.websiteId },
      );
      await tx.policyAssignment.delete({ where: { id: assignmentId } });
      return { applied: true, requiresApproval: false, deleted: true };
    });
  }

  // -------------------------------------------------------------- approvals

  async requestPromotion(
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    input: PromotePolicyInput,
  ) {
    assertValidId(policyId);
    const validation = await this.validate(access, auth, policyId, {});
    if (!validation.valid) {
      throw errors.validation(validation);
    }
    return this.run(access, auth, async (tx) => {
      const policy = await tx.policy.findFirst({
        where: { id: policyId, organizationId: access.organizationId },
        select: { id: true, name: true, environment: true },
      });
      present(policy, 'Policy not found');
      if (
        policy.environment &&
        policy.environment !== input.fromEnvironment
      ) {
        throw errors.conflict(
          `This policy is scoped to ${policy.environment} and cannot be promoted from ${input.fromEnvironment}`,
        );
      }
      const websites = await tx.website.findMany({
        where: {
          id: { in: input.targetWebsiteIds },
          organizationId: access.organizationId,
        },
        select: { id: true, environment: true },
      });
      if (websites.length !== new Set(input.targetWebsiteIds).size) {
        throw errors.notFound('One or more target websites were not found');
      }
      const wrongEnvironment = websites.find(
        (website) => website.environment !== EnvironmentType.PRODUCTION,
      );
      if (wrongEnvironment) {
        throw errors.conflict('All promotion targets must be in the PRODUCTION environment');
      }
      const payload: PromotionPayload = {
        fromEnvironment: input.fromEnvironment,
        targetWebsiteIds: [...new Set(input.targetWebsiteIds)],
      };
      const approval = await tx.policyApproval.create({
        data: {
          organizationId: access.organizationId,
          policyId,
          environment: EnvironmentType.PRODUCTION,
          type: PolicyApprovalType.PROMOTE,
          payload: json(payload),
          validation: json(validation),
          note: input.note,
          requestedById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.promotion_requested',
        'policy_approval',
        approval.id,
        {
          policyId,
          fromEnvironment: input.fromEnvironment,
          targets: payload.targetWebsiteIds,
        },
      );
      return { applied: false, requiresApproval: true, approval, validation };
    });
  }

  async listApprovals(access: OrganizationAccess, auth: AuthContext, query: ApprovalQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.PolicyApprovalWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status } : {}),
        ...(query.environment ? { environment: query.environment } : {}),
        ...(query.policyId ? { policyId: query.policyId } : {}),
      };
      const [items, total] = await Promise.all([
        tx.policyApproval.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: {
            policy: { select: { id: true, name: true, mode: true } },
            website: { select: { id: true, name: true, domain: true } },
          },
        }),
        tx.policyApproval.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  private async approveAssignmentPayload(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    policyId: string,
    payload: AssignmentPayload,
  ) {
    const website = await tx.website.findFirst({
      where: { id: payload.websiteId, organizationId: access.organizationId },
      select: { id: true, environment: true },
    });
    present(website, 'Website not found');
    if (website.environment !== EnvironmentType.PRODUCTION) {
      throw errors.conflict(
        'The website is no longer in the PRODUCTION environment; re-request the change',
      );
    }
    return this.upsertAssignment(tx, access, auth, policyId, payload);
  }

  async approve(
    access: OrganizationAccess,
    auth: AuthContext,
    approvalId: string,
    input: { note: string },
  ) {
    assertValidId(approvalId);
    return this.run(access, auth, async (tx) => {
      const approval = await tx.policyApproval.findFirst({
        where: { id: approvalId, organizationId: access.organizationId },
      });
      present(approval, 'Approval request not found');
      if (approval.status !== PolicyApprovalStatus.PENDING) {
        throw errors.conflict('This approval request has already been decided');
      }
      if (
        approval.requestedById === auth.user.id &&
        access.role !== MembershipRole.OWNER
      ) {
        throw errors.forbidden('A different approver is required for this change');
      }

      let resultSummary: Record<string, unknown> = {};
      if (approval.type === PolicyApprovalType.ASSIGN) {
        const payload = approval.payload as unknown as AssignmentPayload;
        const assignment = await this.approveAssignmentPayload(
          tx,
          access,
          auth,
          approval.policyId,
          payload,
        );
        resultSummary = { assignmentId: assignment.id };
      } else if (approval.type === PolicyApprovalType.PROMOTE) {
        const payload = approval.payload as unknown as PromotionPayload;
        const applied: string[] = [];
        for (const websiteId of payload.targetWebsiteIds) {
          const assignment = await this.approveAssignmentPayload(
            tx,
            access,
            auth,
            approval.policyId,
            {
              websiteId,
              mode: null,
              enabled: true,
              overrides: {},
            },
          );
          applied.push(assignment.id);
        }
        resultSummary = { assignmentIds: applied };
      } else {
        const payload = approval.payload as unknown as AssignmentUpdatePayload;
        const assignment = await tx.policyAssignment.findFirst({
          where: { id: payload.assignmentId, organizationId: access.organizationId },
        });
        present(assignment, 'Policy assignment not found');
        if (payload.action === 'remove') {
          await tx.policyAssignment.delete({ where: { id: assignment.id } });
          resultSummary = { removed: assignment.id };
        } else {
          const updated = await tx.policyAssignment.update({
            where: { id: assignment.id },
            data: {
              ...(payload.changes?.mode === undefined
                ? {}
                : { mode: payload.changes.mode }),
              ...(payload.changes?.enabled === undefined
                ? {}
                : { enabled: payload.changes.enabled }),
              ...(payload.changes?.overrides === undefined
                ? {}
                : { overrides: json(payload.changes.overrides) }),
              assignedById: auth.user.id,
            },
          });
          resultSummary = { updated: updated.id };
        }
      }

      const decided = await tx.policyApproval.update({
        where: { id: approval.id },
        data: {
          status: PolicyApprovalStatus.APPROVED,
          decidedById: auth.user.id,
          decidedAt: new Date(),
          note: [approval.note, input.note].filter(Boolean).join('\n').slice(0, 1000),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.approval_granted',
        'policy_approval',
        approval.id,
        { policyId: approval.policyId, type: approval.type, ...resultSummary },
      );
      return { approval: decided, applied: resultSummary };
    });
  }

  async reject(
    access: OrganizationAccess,
    auth: AuthContext,
    approvalId: string,
    input: { note: string },
  ) {
    assertValidId(approvalId);
    return this.run(access, auth, async (tx) => {
      const approval = await tx.policyApproval.findFirst({
        where: { id: approvalId, organizationId: access.organizationId },
      });
      present(approval, 'Approval request not found');
      if (approval.status !== PolicyApprovalStatus.PENDING) {
        throw errors.conflict('This approval request has already been decided');
      }
      const decided = await tx.policyApproval.update({
        where: { id: approval.id },
        data: {
          status: PolicyApprovalStatus.REJECTED,
          decidedById: auth.user.id,
          decidedAt: new Date(),
          note: [approval.note, input.note].filter(Boolean).join('\n').slice(0, 1000),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'policy.approval_rejected',
        'policy_approval',
        approval.id,
        { policyId: approval.policyId, type: approval.type },
      );
      return { approval: decided };
    });
  }
}
