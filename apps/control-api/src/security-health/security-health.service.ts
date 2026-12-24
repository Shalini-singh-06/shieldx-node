import { Injectable } from '@nestjs/common';
import {
  EnvironmentType,
  EventSeverity,
  Prisma,
  SecurityPosture,
  SecurityScoreCategoryKey,
  SecurityScoreFactorStatus,
  SecurityScoreRecommendationStatus,
  SecurityScoreScope,
  SecurityScoreStatus,
  SecurityScoreTrigger,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, present } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { ROLE_PERMISSIONS } from '../rbac/permissions';
import type {
  SecurityHealthConfigUpdateInput,
  SecurityHealthFactorsQuery,
  SecurityHealthHistoryQuery,
  SecurityHealthOverviewQuery,
  SecurityHealthRecommendationsQuery,
} from './dto/security-health.dto';
import {
  CATEGORY_LABELS,
  DEFAULT_CATEGORY_WEIGHTS,
  DEFAULT_FRESHNESS_DAYS,
  DEFAULT_MINIMUM_COVERAGE,
  DEFAULT_POSTURE_THRESHOLDS,
  POSTURE_LABELS,
  SCORING_VERSION,
  evaluateSecurityHealth,
  round,
  type CategoryEvaluation,
  type Deduction,
  type ScoreConfig,
  type ScoreDataset,
  type SecurityHealthEvaluation,
} from './scoring';

const PERSIST_INTERVAL_MS = 30_000;

interface ScopeInput {
  websiteId?: string;
  environment?: EnvironmentType;
}

interface ResolvedScope {
  scope: SecurityScoreScope;
  websiteId: string | null;
  environment: EnvironmentType | null;
  websiteIds: string[] | null;
}

interface ConfigResult {
  config: ScoreConfig;
  rules: Awaited<ReturnType<DatabaseTransaction['securityScoringRule']['findMany']>>;
}

interface BuildResult {
  evaluation: SecurityHealthEvaluation;
  config: ScoreConfig;
  snapshotId: string;
  calculatedAt: Date;
  previous: {
    score: number | null;
    posture: SecurityPosture | null;
    calculatedAt: Date;
    coveragePercent: number;
  } | null;
}

export interface FactorView {
  id: string;
  categoryKey: SecurityScoreCategoryKey;
  categoryLabel: string;
  key: string;
  label: string;
  status: SecurityScoreFactorStatus;
  severity: EventSeverity | null;
  pointsDeducted: number;
  reason: string;
  assetType: string;
  assetId: string | null;
  assetName: string;
  evidenceSource: string;
  evidenceAt: string | null;
  metadata: Record<string, unknown> | null;
  href: string | null;
}

export interface RecommendationView {
  id: string;
  categoryKey: SecurityScoreCategoryKey;
  categoryLabel: string;
  severity: EventSeverity;
  title: string;
  assetType: string;
  assetId: string | null;
  assetName: string;
  reason: string;
  action: string;
  owner: string;
  status: SecurityScoreRecommendationStatus;
  estimatedImprovement: number | null;
  href: string | null;
  evidence: Record<string, unknown>;
}

function scopeOf(query: ScopeInput): ResolvedScope {
  if (query.websiteId) {
    return {
      scope: SecurityScoreScope.WEBSITE,
      websiteId: query.websiteId,
      environment: null,
      websiteIds: null,
    };
  }
  if (query.environment) {
    return {
      scope: SecurityScoreScope.ENVIRONMENT,
      websiteId: null,
      environment: query.environment,
      websiteIds: null,
    };
  }
  return {
    scope: SecurityScoreScope.ORGANIZATION,
    websiteId: null,
    environment: null,
    websiteIds: null,
  };
}

function canViewEvidence(access: OrganizationAccess): boolean {
  return (ROLE_PERMISSIONS[access.role] ?? []).includes('security_health:evidence');
}

function assetHref(assetType: string, assetId: string | null): string | null {
  if (!assetId) {
    return assetType === 'organization' ? '/security-health' : null;
  }
  switch (assetType) {
    case 'website':
      return `/websites/${assetId}/security`;
    case 'incident':
      return `/incidents?incidentId=${assetId}`;
    case 'api_endpoint':
      return '/api-security';
    case 'compliance_control':
      return '/executive/compliance';
    case 'integration':
      return '/integrations';
    default:
      return '/security-health';
  }
}

function recommendationAction(deduction: Deduction): {
  action: string;
  owner: string;
} {
  const category = deduction.categoryKey;
  if (category === SecurityScoreCategoryKey.WEBSITE_PROTECTION) {
    return {
      action:
        'Open the website protection settings and close the verified gateway, WAF, TLS or enforcement gap. Nothing is changed automatically.',
      owner: 'Security Operations',
    };
  }
  if (category === SecurityScoreCategoryKey.API_SECURITY) {
    return {
      action:
        'Open API Security, confirm inventory, authentication, schema validation and rate-limit coverage, then remediate the linked finding through the normal review process.',
      owner: 'API Security Team',
    };
  }
  if (category === SecurityScoreCategoryKey.CLOUD_COMPLIANCE) {
    return {
      action:
        'Open Compliance Overview, assess the mapped control and attach current evidence. No cloud configuration is changed by ShieldX.',
      owner: deduction.assetType === 'compliance_control' ? 'Compliance' : 'Cloud Operations',
    };
  }
  return {
    action:
      'Open the incident, assign an owner, record containment and resolution, and confirm monitoring evidence for the affected asset.',
    owner: 'Incident Response',
  };
}

@Injectable()
export class SecurityHealthService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  // ------------------------------------------------------------------ config

  private async loadConfig(
    tx: DatabaseTransaction,
    organizationId: string,
    actorId: string | null,
  ): Promise<ConfigResult> {
    let rules = await tx.securityScoringRule.findMany({
      where: { organizationId },
      orderBy: { key: 'asc' },
    });
    if (rules.length === 0) {
      await tx.securityScoringRule.createMany({
        data: defaultRules(organizationId, actorId),
        skipDuplicates: true,
      });
      rules = await tx.securityScoringRule.findMany({
        where: { organizationId },
        orderBy: { key: 'asc' },
      });
    }

    const weights = { ...DEFAULT_CATEGORY_WEIGHTS };
    const thresholds: Array<{ posture: SecurityPosture; minimumScore: number }> = [];
    let minimumCoverage = DEFAULT_MINIMUM_COVERAGE;
    let freshnessDays = DEFAULT_FRESHNESS_DAYS;

    for (const rule of rules) {
      if (!rule.enabled) continue;
      if (rule.kind === 'CATEGORY_WEIGHT' && rule.categoryKey && rule.weight !== null) {
        weights[rule.categoryKey] = rule.weight;
      } else if (rule.kind === 'POSTURE_THRESHOLD' && rule.threshold !== null) {
        const posture = (rule.config as { posture?: SecurityPosture } | null)?.posture;
        if (posture) thresholds.push({ posture, minimumScore: rule.threshold });
      } else if (rule.kind === 'MINIMUM_EVIDENCE' && rule.threshold !== null) {
        minimumCoverage = rule.threshold;
      } else if (rule.kind === 'EVIDENCE_FRESHNESS' && rule.threshold !== null) {
        freshnessDays = rule.threshold;
      }
    }

    const weightSum = Object.values(weights).reduce((sum, value) => sum + value, 0);
    if (weightSum <= 0) {
      Object.assign(weights, DEFAULT_CATEGORY_WEIGHTS);
    }

    return {
      config: {
        weights,
        thresholds:
          thresholds.length >= 2 ? thresholds : DEFAULT_POSTURE_THRESHOLDS,
        minimumCoverage,
        freshnessDays,
      },
      rules,
    };
  }

  async getConfig(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const { config, rules } = await this.loadConfig(tx, access.organizationId, auth.user.id);
      return this.presentConfig(config, rules);
    });
  }

  async updateConfig(
    access: OrganizationAccess,
    auth: AuthContext,
    input: SecurityHealthConfigUpdateInput,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.loadConfig(tx, access.organizationId, auth.user.id);
      const nextWeights = { ...DEFAULT_CATEGORY_WEIGHTS };
      const existing = await tx.securityScoringRule.findMany({
        where: { organizationId: access.organizationId },
      });
      for (const rule of existing) {
        if (rule.kind === 'CATEGORY_WEIGHT' && rule.categoryKey && rule.weight !== null) {
          nextWeights[rule.categoryKey] = rule.weight;
        }
      }
      if (input.weights) {
        for (const category of Object.keys(input.weights) as SecurityScoreCategoryKey[]) {
          const value = input.weights[category];
          if (value !== undefined) nextWeights[category] = value;
        }
      }
      if (input.weights) {
        const total = Object.values(nextWeights).reduce((sum, value) => sum + value, 0);
        if (total !== 100) {
          throw errors.badRequest('Category weights must total 100');
        }
      }

      if (input.thresholds) {
        const postures = new Set(input.thresholds.map((entry) => entry.posture));
        if (postures.size !== input.thresholds.length) {
          throw errors.badRequest('Each posture threshold may be configured once');
        }
        if (!postures.has(SecurityPosture.CRITICAL)) {
          throw errors.badRequest('A critical posture threshold is required');
        }
        const sorted = [...input.thresholds].sort((a, b) => b.minimumScore - a.minimumScore);
        if (sorted[0]!.minimumScore > 100) {
          throw errors.badRequest('Thresholds must be between 0 and 100');
        }
      }

      const now = new Date();
      if (input.weights) {
        for (const category of Object.keys(input.weights) as SecurityScoreCategoryKey[]) {
          const value = input.weights[category];
          if (value === undefined) continue;
          await tx.securityScoringRule.update({
            where: {
              organizationId_key: {
                organizationId: access.organizationId,
                key: `weight.${category}`,
              },
            },
            data: {
              weight: value,
              version: { increment: 1 },
              updatedById: auth.user.id,
            },
          });
        }
      }

      if (input.thresholds) {
        await tx.securityScoringRule.deleteMany({
          where: {
            organizationId: access.organizationId,
            kind: 'POSTURE_THRESHOLD',
          },
        });
        await tx.securityScoringRule.createMany({
          data: input.thresholds.map((entry) => ({
            organizationId: access.organizationId,
            kind: 'POSTURE_THRESHOLD',
            key: `posture.${entry.posture}`,
            label: `${POSTURE_LABELS[entry.posture]} threshold`,
            description: `${POSTURE_LABELS[entry.posture]} posture applies at or above this score.`,
            threshold: entry.minimumScore,
            config: { posture: entry.posture },
            version: 1,
            updatedById: auth.user.id,
          })),
        });
      }

      if (input.minimumCoverage !== undefined) {
        await tx.securityScoringRule.update({
          where: {
            organizationId_key: {
              organizationId: access.organizationId,
              key: 'minimum_evidence',
            },
          },
          data: {
            threshold: input.minimumCoverage,
            version: { increment: 1 },
            updatedById: auth.user.id,
          },
        });
      }

      if (input.freshnessDays !== undefined) {
        await tx.securityScoringRule.update({
          where: {
            organizationId_key: {
              organizationId: access.organizationId,
              key: 'evidence_freshness',
            },
          },
          data: {
            threshold: input.freshnessDays,
            version: { increment: 1 },
            updatedById: auth.user.id,
          },
        });
      }

      await this.recordAudit(
        tx,
        access,
        auth,
        'security_health.config.update',
        'security_scoring_rules',
        null,
        {
          changes: input as unknown as Prisma.InputJsonValue,
          scoringVersion: SCORING_VERSION,
          at: now.toISOString(),
        },
      );

      const refreshed = await this.loadConfig(tx, access.organizationId, auth.user.id);
      return this.presentConfig(refreshed.config, refreshed.rules);
    });
  }

  private presentConfig(
    config: ScoreConfig,
    rules: ConfigResult['rules'],
  ) {
    return {
      scoringVersion: SCORING_VERSION,
      weights: config.weights,
      thresholds: [...config.thresholds].sort(
        (a, b) => b.minimumScore - a.minimumScore,
      ),
      minimumCoverage: config.minimumCoverage,
      freshnessDays: config.freshnessDays,
      formula:
        'Overall = Σ (category score × effective weight) / 100, where effective weight re-normalises the configured weights across connected categories.',
      missingCategoryPolicy:
        'A category that is not connected is excluded and its weight is redistributed. It is never treated as a passing control.',
      coverageDefinition:
        'Coverage measures how much of the required evidence exists and is fresh. It is reported separately from the health score.',
      rules: rules.map((rule) => ({
        id: rule.id,
        kind: rule.kind,
        key: rule.key,
        categoryKey: rule.categoryKey,
        label: rule.label,
        description: rule.description,
        weight: rule.weight,
        threshold: rule.threshold,
        enabled: rule.enabled,
        version: rule.version,
        updatedAt: rule.updatedAt.toISOString(),
      })),
    };
  }

  // ----------------------------------------------------------------- dataset

  private async resolveScope(
    tx: DatabaseTransaction,
    organizationId: string,
    input: ScopeInput,
  ): Promise<ResolvedScope> {
    const scope = scopeOf(input);
    if (scope.websiteId) {
      assertValidId(scope.websiteId);
      const website = await tx.website.findFirst({
        where: { organizationId, id: scope.websiteId },
        select: { id: true },
      });
      present(website, 'Website not found');
      scope.websiteIds = [scope.websiteId];
    } else if (scope.environment) {
      const rows = await tx.website.findMany({
        where: { organizationId, environment: scope.environment },
        select: { id: true },
      });
      scope.websiteIds = rows.map((row) => row.id);
    }
    return scope;
  }

  private async loadDataset(
    tx: DatabaseTransaction,
    organizationId: string,
    scope: ResolvedScope,
    now: Date,
  ): Promise<ScoreDataset> {
    const websiteWhere: Prisma.WebsiteWhereInput = {
      organizationId,
      ...(scope.websiteId ? { id: scope.websiteId } : {}),
      ...(scope.environment ? { environment: scope.environment } : {}),
    };
    const websiteIds = scope.websiteIds;
    const scopeFilter = scope.websiteId
      ? { websiteId: scope.websiteId }
      : websiteIds
        ? { websiteId: { in: websiteIds } }
        : {};
    const websiteIdFilter = websiteIds ? { in: websiteIds } : undefined;

    const [
      websites,
      certificates,
      assignments,
      incidents,
      findings,
      endpoints,
      apiPolicy,
      routeLimitCount,
      controls,
      integrations,
    ] = await Promise.all([
      tx.website.findMany({
        where: websiteWhere,
        select: {
          id: true,
          name: true,
          domain: true,
          environment: true,
          proxyStatus: true,
          trafficVerifiedAt: true,
          lastTrafficAt: true,
        },
        orderBy: { name: 'asc' },
      }),
      tx.sslCertificate.findMany({
        where: {
          organizationId,
          ...(websiteIdFilter ? { websiteId: websiteIdFilter } : {}),
        },
        select: { websiteId: true, status: true, expiresAt: true },
      }),
      tx.policyAssignment.findMany({
        where: {
          organizationId,
          enabled: true,
          policy: { enabled: true },
          ...(websiteIdFilter ? { websiteId: websiteIdFilter } : {}),
        },
        select: {
          websiteId: true,
          mode: true,
          enabled: true,
          policy: { select: { enabled: true, mode: true, wafEnabled: true } },
        },
      }),
      tx.incident.findMany({
        where: {
          organizationId,
          detectedAt: { lte: now },
          ...scopeFilter,
        },
        select: {
          id: true,
          title: true,
          severity: true,
          status: true,
          websiteId: true,
          assignedToId: true,
          detectedAt: true,
          containedAt: true,
          resolvedAt: true,
          updatedAt: true,
        },
        orderBy: { detectedAt: 'desc' },
        take: 5000,
      }),
      tx.apiFinding.findMany({
        where: {
          organizationId,
          firstSeenAt: { lte: now },
          ...scopeFilter,
        },
        select: {
          id: true,
          title: true,
          type: true,
          severity: true,
          status: true,
          websiteId: true,
          endpointId: true,
          dedupeKey: true,
          occurrenceCount: true,
          lastSeenAt: true,
        },
        orderBy: { lastSeenAt: 'desc' },
        take: 5000,
      }),
      tx.apiEndpoint.findMany({
        where: {
          organizationId,
          ...(websiteIdFilter ? { websiteId: websiteIdFilter } : {}),
        },
        select: {
          id: true,
          method: true,
          path: true,
          name: true,
          websiteId: true,
          enabled: true,
          authRequired: true,
          rateLimited: true,
          sensitive: true,
          schemaStatus: true,
          specificationId: true,
          lastSeenAt: true,
        },
        orderBy: { path: 'asc' },
        take: 10_000,
      }),
      tx.apiPolicy.findUnique({
        where: { organizationId },
        select: {
          enabled: true,
          mode: true,
          schemaValidation: true,
          authAnomaly: true,
          excessiveRequests: true,
        },
      }),
      tx.apiRouteLimit.count({
        where: {
          organizationId,
          enabled: true,
          ...(websiteIdFilter ? { websiteId: websiteIdFilter } : {}),
        },
      }),
      tx.complianceControl.findMany({
        where: { organizationId },
        select: {
          id: true,
          framework: true,
          code: true,
          title: true,
          status: true,
          evidenceUpdatedAt: true,
          lastReviewedAt: true,
          nextReviewAt: true,
          ownerName: true,
        },
        orderBy: [{ framework: 'asc' }, { code: 'asc' }],
      }),
      tx.integration.findMany({
        where: { organizationId },
        select: { provider: true, status: true, lastSyncAt: true },
      }),
    ]);

    // Cloud Compliance is organization-scoped: control and integration rows are
    // not attributable to a single website or environment, so those scopes
    // exclude the category instead of inventing an attribution.
    const orgScoped = scope.scope === SecurityScoreScope.ORGANIZATION;

    return {
      websites,
      certificates,
      assignments,
      incidents,
      findings,
      endpoints,
      apiPolicy,
      routeLimitCount,
      controls: orgScoped ? controls : [],
      integrations: orgScoped ? integrations : [],
    };
  }

  // ---------------------------------------------------------------- building

  private async build(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    input: ScopeInput,
    trigger: SecurityScoreTrigger,
  ): Promise<BuildResult> {
    const now = new Date();
    const scope = await this.resolveScope(tx, access.organizationId, input);
    const { config } = await this.loadConfig(
      tx,
      access.organizationId,
      auth.user.id || null,
    );
    const dataset = await this.loadDataset(tx, access.organizationId, scope, now);
    const evaluation = evaluateSecurityHealth(dataset, config, now);

    const latest = await tx.securityScoreSnapshot.findFirst({
      where: {
        organizationId: access.organizationId,
        scope: scope.scope,
        websiteId: scope.websiteId,
        environment: scope.environment,
      },
      orderBy: { calculatedAt: 'desc' },
    });

    const persist =
      latest === null ||
      now.getTime() - latest.calculatedAt.getTime() >= PERSIST_INTERVAL_MS ||
      (evaluation.sourceUpdatedAt !== null &&
        evaluation.sourceUpdatedAt.getTime() > latest.calculatedAt.getTime());

    let snapshotId = latest?.id ?? '';
    let calculatedAt = latest?.calculatedAt ?? evaluation.calculatedAt;

    if (persist || !latest) {
      const snapshot = await tx.securityScoreSnapshot.create({
        data: {
          organizationId: access.organizationId,
          websiteId: scope.websiteId,
          environment: scope.environment,
          scope: scope.scope,
          status: evaluation.status,
          score: evaluation.score,
          posture: evaluation.posture,
          coveragePercent: evaluation.coveragePercent,
          minimumCoverage: evaluation.minimumCoverage,
          totalWeight: evaluation.totalWeight,
          connectedWeight: evaluation.connectedWeight,
          scoringVersion: evaluation.scoringVersion,
          trigger,
          evidence: evaluation.evidence as Prisma.InputJsonValue,
          reasons: evaluation.reasons as Prisma.InputJsonValue,
          sourceUpdatedAt: evaluation.sourceUpdatedAt,
          calculatedAt: evaluation.calculatedAt,
          createdById: auth.user.id || null,
        },
      });
      snapshotId = snapshot.id;
      calculatedAt = snapshot.calculatedAt;

      await tx.securityScoreCategory.createMany({
        data: evaluation.categories.map((category) => ({
          snapshotId: snapshot.id,
          organizationId: access.organizationId,
          key: category.key,
          weight: category.weight,
          connected: category.connected,
          status: category.status,
          score: category.score,
          coveragePercent: category.coveragePercent,
          passedControls: category.passedControls,
          failedControls: category.failedControls,
          missingEvidence: category.missingEvidence,
          staleEvidence: category.staleEvidence,
          controls: category.controls as unknown as Prisma.InputJsonValue,
          deductions: category.deductions as unknown as Prisma.InputJsonValue,
          evidence: category.evidence as Prisma.InputJsonValue,
          summary: category.summary,
        })),
      });

      const factorRows = evaluation.categories.flatMap((category) =>
        category.deductions.map((deduction) => ({
          snapshotId: snapshot.id,
          organizationId: access.organizationId,
          categoryKey: category.key,
          key: deduction.key,
          label: deduction.label,
          status: deduction.status,
          severity: deduction.severity,
          pointsDeducted: deduction.points,
          reason: deduction.reason,
          assetType: deduction.assetType,
          assetId: deduction.assetId,
          assetName: deduction.assetName,
          evidenceSource: deduction.evidenceSource,
          evidenceAt: deduction.evidenceAt ? new Date(deduction.evidenceAt) : null,
          metadata: deduction.metadata as Prisma.InputJsonValue,
        })),
      );
      if (factorRows.length > 0) {
        await tx.securityScoreFactor.createMany({ data: factorRows });
      }

      const recommendationRows = buildRecommendations(evaluation).map((item) => ({
        organizationId: access.organizationId,
        snapshotId: snapshot.id,
        dedupeKey: item.dedupeKey,
        categoryKey: item.categoryKey,
        severity: item.severity,
        title: item.title,
        assetType: item.assetType,
        assetId: item.assetId,
        assetName: item.assetName,
        reason: item.reason,
        action: item.action,
        owner: item.owner,
        status: SecurityScoreRecommendationStatus.OPEN,
        estimatedImprovement: item.estimatedImprovement,
        evidence: item.evidence as Prisma.InputJsonValue,
      }));
      if (recommendationRows.length > 0) {
        await tx.securityScoreRecommendation.createMany({ data: recommendationRows });
      }
    }

    return {
      evaluation,
      config,
      snapshotId,
      calculatedAt,
      previous:
        latest === null
          ? null
          : {
              score: latest.score,
              posture: latest.posture,
              calculatedAt: latest.calculatedAt,
              coveragePercent: latest.coveragePercent,
            },
    };
  }

  // --------------------------------------------------------------- responses

  async overview(
    access: OrganizationAccess,
    auth: AuthContext,
    query: SecurityHealthOverviewQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const result = await this.build(
        tx,
        access,
        auth,
        query,
        SecurityScoreTrigger.REQUEST,
      );
      return this.presentOverview(result, query, canViewEvidence(access));
    });
  }

  async categories(
    access: OrganizationAccess,
    auth: AuthContext,
    query: SecurityHealthOverviewQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const result = await this.build(
        tx,
        access,
        auth,
        query,
        SecurityScoreTrigger.REQUEST,
      );
      return {
        scoringVersion: result.evaluation.scoringVersion,
        scope: scopeOf(query).scope,
        status: result.evaluation.status,
        coveragePercent: result.evaluation.coveragePercent,
        minimumCoverage: result.evaluation.minimumCoverage,
        categories: result.evaluation.categories.map((category) =>
          this.presentCategory(category, result.evaluation, canViewEvidence(access)),
        ),
        reasons: result.evaluation.reasons,
        calculatedAt: result.evaluation.calculatedAt.toISOString(),
      };
    });
  }

  async factors(
    access: OrganizationAccess,
    auth: AuthContext,
    query: SecurityHealthFactorsQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const result = await this.build(
        tx,
        access,
        auth,
        query,
        SecurityScoreTrigger.REQUEST,
      );
      const detail = canViewEvidence(access);
      const factors = await tx.securityScoreFactor.findMany({
        where: {
          snapshotId: result.snapshotId,
          ...(query.category ? { categoryKey: query.category } : {}),
        },
        orderBy: [{ pointsDeducted: 'desc' }, { createdAt: 'asc' }],
      });
      const items: FactorView[] = factors.map((factor) => ({
        id: factor.id,
        categoryKey: factor.categoryKey,
        categoryLabel: CATEGORY_LABELS[factor.categoryKey],
        key: factor.key,
        label: factor.label,
        status: factor.status,
        severity: factor.severity,
        pointsDeducted: round(factor.pointsDeducted, 2),
        reason: factor.reason,
        assetType: factor.assetType,
        assetId: factor.assetId,
        assetName: factor.assetName,
        evidenceSource: factor.evidenceSource,
        evidenceAt: factor.evidenceAt?.toISOString() ?? null,
        metadata: detail
          ? ((factor.metadata ?? {}) as Record<string, unknown>)
          : null,
        href: assetHref(factor.assetType, factor.assetId),
      }));
      return {
        snapshotId: result.snapshotId,
        scoringVersion: result.evaluation.scoringVersion,
        status: result.evaluation.status,
        detailAccess: detail,
        total: items.length,
        items,
      };
    });
  }

  async recommendations(
    access: OrganizationAccess,
    auth: AuthContext,
    query: SecurityHealthRecommendationsQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const result = await this.build(
        tx,
        access,
        auth,
        query,
        SecurityScoreTrigger.REQUEST,
      );
      const rows = await tx.securityScoreRecommendation.findMany({
        where: { snapshotId: result.snapshotId },
        orderBy: [{ estimatedImprovement: 'desc' }, { createdAt: 'asc' }],
        take: query.limit,
      });
      const items: RecommendationView[] = rows.map((row) => ({
        id: row.id,
        categoryKey: row.categoryKey,
        categoryLabel: CATEGORY_LABELS[row.categoryKey],
        severity: row.severity,
        title: row.title,
        assetType: row.assetType,
        assetId: row.assetId,
        assetName: row.assetName,
        reason: row.reason,
        action: row.action,
        owner: row.owner,
        status: row.status,
        estimatedImprovement: row.estimatedImprovement,
        href: assetHref(row.assetType, row.assetId),
        evidence: (row.evidence ?? {}) as Record<string, unknown>,
      }));
      return {
        snapshotId: result.snapshotId,
        scoringVersion: result.evaluation.scoringVersion,
        status: result.evaluation.status,
        total: items.length,
        items,
      };
    });
  }

  async history(
    access: OrganizationAccess,
    auth: AuthContext,
    query: SecurityHealthHistoryQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const now = new Date();
      const to = query.to ?? now;
      const from = query.from ?? new Date(to.getTime() - query.days * 86_400_000);
      if (from > to) {
        throw errors.badRequest('`from` must be before `to`');
      }
      const scope = scopeOf(query);
      const snapshots = await tx.securityScoreSnapshot.findMany({
        where: {
          organizationId: access.organizationId,
          scope: scope.scope,
          websiteId: scope.websiteId,
          environment: scope.environment,
          calculatedAt: { gte: from, lte: to },
        },
        include: {
          categories: {
            select: {
              key: true,
              score: true,
              coveragePercent: true,
              connected: true,
            },
          },
        },
        orderBy: { calculatedAt: 'asc' },
        take: 5000,
      });

      const points = snapshots.map((snapshot) => ({
        snapshotId: snapshot.id,
        calculatedAt: snapshot.calculatedAt.toISOString(),
        status: snapshot.status,
        score: snapshot.score,
        posture: snapshot.posture,
        postureLabel: snapshot.posture ? POSTURE_LABELS[snapshot.posture] : null,
        coveragePercent: snapshot.coveragePercent,
        scoringVersion: snapshot.scoringVersion,
        categories: snapshot.categories.map((category) => ({
          key: category.key,
          label: CATEGORY_LABELS[category.key],
          connected: category.connected,
          score: category.score,
          coveragePercent: category.coveragePercent,
        })),
      }));

      const changes: Array<{
        from: string;
        to: string;
        delta: number | null;
        reason: string;
      }> = [];
      for (let index = 1; index < snapshots.length; index += 1) {
        const previous = snapshots[index - 1];
        const current = snapshots[index];
        if (!previous || !current) continue;
        const delta =
          previous.score !== null && current.score !== null
            ? round(current.score - previous.score, 1)
            : null;
        const reasons = (current.reasons as unknown as string[] | null) ?? [];
        changes.push({
          from: previous.calculatedAt.toISOString(),
          to: current.calculatedAt.toISOString(),
          delta,
          reason:
            reasons[0] ??
            (delta === null
              ? 'A comparable score was not available in one of the periods.'
              : delta === 0
                ? 'No measurable change in the weighted categories.'
                : `${delta > 0 ? 'Improved' : 'Declined'} by ${Math.abs(delta)} points across the weighted categories.`),
        });
      }

      return {
        range: { from: from.toISOString(), to: to.toISOString() },
        scoringVersion: SCORING_VERSION,
        total: points.length,
        points,
        changes,
        generatedAt: now.toISOString(),
      };
    });
  }

  async recalculate(
    access: OrganizationAccess,
    auth: AuthContext,
    input: ScopeInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const result = await this.build(
        tx,
        access,
        auth,
        input,
        SecurityScoreTrigger.MANUAL,
      );
      return this.presentOverview(result, input, canViewEvidence(access));
    });
  }

  /** Used by the scheduled freshness refresher (no interactive user). */
  async refreshOrganization(organizationId: string): Promise<void> {
    await this.database.withOrganization(organizationId, null, async (tx) => {
      const access: OrganizationAccess = {
        organizationId,
        organizationSlug: '',
        membershipId: '',
        role: 'OWNER',
      } as unknown as OrganizationAccess;
      const auth: AuthContext = {
        user: {
          id: '',
          email: '',
          displayName: 'Scheduled refresh',
          platformRole: null,
          mfaEnabled: false,
          emailVerifiedAt: null,
        },
        session: {
          id: '',
          userId: '',
          activeOrganizationId: organizationId,
          mfaVerified: false,
          csrfHash: '',
          expiresAt: new Date(),
          lastUsedAt: new Date(),
        },
        ipAddress: null,
        userAgent: null,
      };
      await this.build(
        tx,
        access,
        auth,
        {},
        SecurityScoreTrigger.SCHEDULED,
      );
    });
  }

  private presentOverview(
    result: BuildResult,
    query: ScopeInput,
    detailAccess: boolean,
  ) {
    const { evaluation, previous } = result;
    const available = evaluation.status === SecurityScoreStatus.AVAILABLE;
    const delta =
      available && previous?.score !== null && previous?.score !== undefined && evaluation.score !== null
        ? round(evaluation.score - previous.score, 1)
        : null;
    const scope = scopeOf(query);
    return {
      scope: scope.scope,
      websiteId: scope.websiteId,
      environment: scope.environment,
      scoringVersion: evaluation.scoringVersion,
      status: evaluation.status,
      available,
      score: evaluation.score,
      posture: evaluation.posture,
      postureLabel: evaluation.posture ? POSTURE_LABELS[evaluation.posture] : null,
      coveragePercent: evaluation.coveragePercent,
      minimumCoverage: evaluation.minimumCoverage,
      totalWeight: evaluation.totalWeight,
      connectedWeight: evaluation.connectedWeight,
      previous: previous
        ? {
            score: previous.score,
            posture: previous.posture,
            postureLabel: previous.posture ? POSTURE_LABELS[previous.posture] : null,
            calculatedAt: previous.calculatedAt.toISOString(),
            coveragePercent: previous.coveragePercent,
            delta,
          }
        : null,
      categories: evaluation.categories.map((category) =>
        this.presentCategory(category, evaluation, detailAccess),
      ),
      recommendations: buildRecommendations(evaluation)
        .slice(0, 6)
        .map((item) => ({
          id: item.dedupeKey,
          categoryKey: item.categoryKey,
          categoryLabel: CATEGORY_LABELS[item.categoryKey],
          severity: item.severity,
          title: item.title,
          assetType: item.assetType,
          assetId: item.assetId,
          assetName: item.assetName,
          reason: item.reason,
          action: item.action,
          owner: item.owner,
          status: SecurityScoreRecommendationStatus.OPEN,
          estimatedImprovement: item.estimatedImprovement,
          href: assetHref(item.assetType, item.assetId),
          evidence: item.evidence,
        })),
      reasons: evaluation.reasons,
      evidence: evaluation.evidence,
      sourceUpdatedAt: evaluation.sourceUpdatedAt?.toISOString() ?? null,
      calculatedAt: evaluation.calculatedAt.toISOString(),
      lastCalculatedAt: result.calculatedAt.toISOString(),
      detailAccess,
      simulated: false,
      methodology: {
        weights: result.config.weights,
        thresholds: [...result.config.thresholds].sort(
          (a, b) => b.minimumScore - a.minimumScore,
        ),
        minimumCoverage: result.config.minimumCoverage,
        freshnessDays: result.config.freshnessDays,
        formula:
          'Overall = Σ (category score × effective weight) / 100, where effective weight re-normalises the configured weights across connected categories.',
        coverageDefinition:
          'Coverage measures evidence presence and freshness. It is reported separately and can withhold the overall score.',
        limitations: [
          'Cloud Compliance is scored only when a cloud provider integration is connected and is excluded from website and environment scopes.',
          'A category that is not connected is excluded and its weight is redistributed; it is never treated as a passing control.',
          'API findings and configuration controls can describe related gaps; findings are deduplicated by dedupeKey but are otherwise independent evidence.',
          'Absence of detected incidents is not treated as proof of security; monitoring evidence is required.',
          'No raw logs, request bodies, credentials or secrets are stored in score snapshots.',
        ],
      },
      note: 'Calculated from stored ShieldX evidence. This is not a certification or a penetration-test result.',
    };
  }

  private presentCategory(
    category: CategoryEvaluation,
    evaluation: SecurityHealthEvaluation,
    detailAccess: boolean,
  ) {
    return {
      key: category.key,
      label: category.label,
      weight: category.weight,
      effectiveWeight: category.effectiveWeight,
      connected: category.connected,
      status: category.connected
        ? SecurityScoreStatus.AVAILABLE
        : SecurityScoreStatus.INSUFFICIENT_DATA,
      score: category.score,
      coveragePercent: category.coveragePercent,
      passedControls: category.passedControls,
      failedControls: category.failedControls,
      missingEvidence: category.missingEvidence,
      staleEvidence: category.staleEvidence,
      summary: category.summary,
      controls: category.controls,
      evidence: category.evidence,
      impactedOverallPoints: category.connected
        ? round(
            category.deductions.reduce((sum, item) => sum + item.points, 0) *
              (category.effectiveWeight / 100),
            1,
          )
        : null,
      deductions: category.deductions
        .slice()
        .sort((a, b) => b.points - a.points)
        .slice(0, detailAccess ? 100 : 10)
        .map((deduction) => ({
          key: deduction.key,
          label: deduction.label,
          status: deduction.status,
          severity: deduction.severity,
          pointsDeducted: round(deduction.points, 2),
          reason: deduction.reason,
          assetType: deduction.assetType,
          assetId: deduction.assetId,
          assetName: deduction.assetName,
          evidenceSource: deduction.evidenceSource,
          evidenceAt: deduction.evidenceAt,
          href: assetHref(deduction.assetType, deduction.assetId),
          metadata: detailAccess ? deduction.metadata : {},
        })),
      overallStatus: evaluation.status,
    };
  }
}

function defaultRules(
  organizationId: string,
  actorId: string | null,
): Prisma.SecurityScoringRuleCreateManyInput[] {
  const data: Prisma.SecurityScoringRuleCreateManyInput[] = [];
  for (const category of Object.keys(DEFAULT_CATEGORY_WEIGHTS) as SecurityScoreCategoryKey[]) {
    data.push({
      organizationId,
      kind: 'CATEGORY_WEIGHT',
      key: `weight.${category}`,
      categoryKey: category,
      label: `${CATEGORY_LABELS[category]} weight`,
      description: `Configured weight for ${CATEGORY_LABELS[category]}.`,
      weight: DEFAULT_CATEGORY_WEIGHTS[category],
      updatedById: actorId,
    });
  }
  for (const threshold of DEFAULT_POSTURE_THRESHOLDS) {
    data.push({
      organizationId,
      kind: 'POSTURE_THRESHOLD',
      key: `posture.${threshold.posture}`,
      label: `${POSTURE_LABELS[threshold.posture]} threshold`,
      description: `${POSTURE_LABELS[threshold.posture]} posture applies at or above this score.`,
      threshold: threshold.minimumScore,
      config: { posture: threshold.posture },
      updatedById: actorId,
    });
  }
  data.push({
    organizationId,
    kind: 'MINIMUM_EVIDENCE',
    key: 'minimum_evidence',
    label: 'Minimum evidence coverage',
    description: 'Overall score is withheld below this coverage percentage.',
    threshold: DEFAULT_MINIMUM_COVERAGE,
    updatedById: actorId,
  });
  data.push({
    organizationId,
    kind: 'EVIDENCE_FRESHNESS',
    key: 'evidence_freshness',
    label: 'Evidence freshness window',
    description: 'Evidence older than this many days is considered stale.',
    threshold: DEFAULT_FRESHNESS_DAYS,
    updatedById: actorId,
  });
  return data;
}

interface RecommendationSeed {
  dedupeKey: string;
  categoryKey: SecurityScoreCategoryKey;
  severity: EventSeverity;
  title: string;
  assetType: string;
  assetId: string | null;
  assetName: string;
  reason: string;
  action: string;
  owner: string;
  estimatedImprovement: number | null;
  evidence: Record<string, unknown>;
}

function buildRecommendations(evaluation: SecurityHealthEvaluation): RecommendationSeed[] {
  const available = evaluation.status === SecurityScoreStatus.AVAILABLE;
  const seen = new Set<string>();
  const seeds: RecommendationSeed[] = [];
  for (const category of evaluation.categories) {
    if (!category.connected) continue;
    for (const deduction of category.deductions) {
      if (seen.has(deduction.key)) continue;
      seen.add(deduction.key);
      const guidance = recommendationAction(deduction);
      const improvement =
        available && category.effectiveWeight > 0
          ? round(deduction.points * (category.effectiveWeight / 100), 2)
          : null;
      seeds.push({
        dedupeKey: deduction.key,
        categoryKey: category.key,
        severity: deduction.severity,
        title: deduction.label,
        assetType: deduction.assetType,
        assetId: deduction.assetId,
        assetName: deduction.assetName,
        reason: deduction.reason,
        action: guidance.action,
        owner: guidance.owner,
        estimatedImprovement: improvement,
        evidence: {
          category: category.key,
          status: deduction.status,
          evidenceSource: deduction.evidenceSource,
          evidenceAt: deduction.evidenceAt,
          pointsDeducted: round(deduction.points, 2),
          metadata: deduction.metadata,
        },
      });
    }
  }
  return seeds.sort((a, b) => {
    const order: EventSeverity[] = [
      EventSeverity.CRITICAL,
      EventSeverity.HIGH,
      EventSeverity.MEDIUM,
      EventSeverity.LOW,
      EventSeverity.INFO,
    ];
    const severityDelta = order.indexOf(a.severity) - order.indexOf(b.severity);
    if (severityDelta !== 0) return severityDelta;
    return (b.estimatedImprovement ?? 0) - (a.estimatedImprovement ?? 0);
  });
}
