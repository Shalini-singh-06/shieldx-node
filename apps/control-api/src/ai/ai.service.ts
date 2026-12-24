import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  AiRecommendationStatus,
  type AiRecommendationAction,
  type AiRecommendationStatus as RecommendationStatus,
  type DatabaseTransaction,
  type EventSeverity,
  Prisma,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
  presentValue,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { AiClient, type AiServiceEvent, type AiServiceIncident } from './ai.client';
import { validateRecommendation } from './ai-policy';
import type {
  AiAnalysisResult,
  AnalysisQuery,
  DailyReportInput,
  EventAnalysisInput,
  IncidentAnalysisInput,
  QueryAnalysisInput,
  RecommendationQuery,
} from './dto/ai.dto';

interface GatheredEvidence {
  events: AiServiceEvent[];
  incident: AiServiceIncident | null;
  incidents: AiServiceIncident[];
  websiteId: string | null;
  incidentId: string | null;
  rangeStart: Date | null;
  rangeEnd: Date | null;
}

function decimalToNumber(value: Prisma.Decimal | number | string): number {
  return typeof value === 'number' ? value : Number(value);
}

@Injectable()
export class AiService extends ScopedService {
  private readonly maxEvents: number;
  private readonly defaultWindowMinutes: number;

  constructor(
    database: DatabaseService,
    private readonly client: AiClient,
    config: ConfigService,
  ) {
    super(database);
    this.maxEvents = config.get<number>('AI_MAX_EVENTS_PER_ANALYSIS') ?? 200;
    this.defaultWindowMinutes = config.get<number>('AI_DEFAULT_WINDOW_MINUTES') ?? 120;
  }

  // ------------------------------------------------------------- evidence

  private mapEvent(event: {
    eventId: string;
    occurredAt: Date;
    category: string;
    action: string;
    severity: string;
    method: string;
    path: string;
    statusCode: number | null;
    ruleId: string;
    sourceIp: string;
    country: string;
    userAgent: string;
    requestId: string;
    gatewayId: string;
    simulated: boolean;
    metadata: Prisma.JsonValue;
  }): AiServiceEvent {
    return {
      id: event.eventId,
      occurredAt: event.occurredAt.toISOString(),
      category: event.category,
      action: event.action,
      severity: event.severity,
      method: event.method,
      path: event.path,
      statusCode: event.statusCode,
      ruleId: event.ruleId,
      sourceIp: event.sourceIp,
      country: event.country,
      userAgent: event.userAgent,
      requestId: event.requestId,
      gatewayId: event.gatewayId,
      simulated: event.simulated,
      metadata:
        event.metadata && typeof event.metadata === 'object'
          ? (event.metadata as Record<string, unknown>)
          : {},
    };
  }

  private mapIncident(incident: {
    id: string;
    title: string;
    description: string;
    severity: EventSeverity;
    status: string;
    detectedAt: Date;
    websiteId: string | null;
    correlationKey: string | null;
    website?: { domain: string } | null;
  }): AiServiceIncident {
    return {
      id: incident.id,
      title: incident.title,
      description: incident.description,
      severity: incident.severity,
      status: incident.status,
      detectedAt: incident.detectedAt.toISOString(),
      websiteId: incident.websiteId,
      websiteDomain: incident.website?.domain ?? null,
      correlationKey: incident.correlationKey,
    };
  }

  private async gatherIncident(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    input: IncidentAnalysisInput,
  ): Promise<GatheredEvidence> {
    assertValidId(input.incidentId, 'Incident not found');
    const incident = await tx.incident.findFirst({
      where: { id: input.incidentId, organizationId: access.organizationId },
      include: { website: { select: { domain: true } } },
    });
    present(incident, 'Incident not found');

    const windowMinutes = input.windowMinutes ?? this.defaultWindowMinutes;
    const start = new Date(incident.detectedAt.getTime() - windowMinutes * 60_000);
    const end = new Date(incident.detectedAt.getTime() + windowMinutes * 60_000);
    const limit = Math.min(input.eventLimit ?? this.maxEvents, this.maxEvents);
    const events = await tx.securityEvent.findMany({
      where: {
        organizationId: access.organizationId,
        occurredAt: { gte: start, lte: end },
        ...(incident.websiteId ? { websiteId: incident.websiteId } : {}),
      },
      orderBy: { occurredAt: 'asc' },
      take: limit,
    });

    return {
      events: events.map((event) => this.mapEvent(event)),
      incident: this.mapIncident(incident),
      incidents: [],
      websiteId: incident.websiteId,
      incidentId: incident.id,
      rangeStart: start,
      rangeEnd: end,
    };
  }

  private async gatherEvents(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    eventIds: string[],
    incidentId?: string,
  ): Promise<GatheredEvidence> {
    const unique = [...new Set(eventIds)].slice(0, this.maxEvents);
    const events = await tx.securityEvent.findMany({
      where: { organizationId: access.organizationId, eventId: { in: unique } },
      orderBy: { occurredAt: 'asc' },
      take: this.maxEvents,
    });
    if (events.length === 0) {
      throw errors.notFound('No matching security events were found');
    }

    let incident: AiServiceIncident | null = null;
    if (incidentId) {
      assertValidId(incidentId, 'Incident not found');
      const record = await tx.incident.findFirst({
        where: { id: incidentId, organizationId: access.organizationId },
        include: { website: { select: { domain: true } } },
      });
      present(record, 'Incident not found');
      incident = this.mapIncident(record);
    }

    return {
      events: events.map((event) => this.mapEvent(event)),
      incident,
      incidents: [],
      websiteId: events[0]?.websiteId ?? null,
      incidentId: incident?.id ?? null,
      rangeStart: events[0]?.occurredAt ?? null,
      rangeEnd: events[events.length - 1]?.occurredAt ?? null,
    };
  }

  private async gatherDailyReport(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    input: DailyReportInput,
  ): Promise<GatheredEvidence> {
    if (input.rangeEnd <= input.rangeStart) {
      throw errors.validation({ reason: 'rangeEnd must be after rangeStart' });
    }
    const websiteFilter = input.websiteId ? { websiteId: input.websiteId } : {};
    if (input.websiteId) {
      const website = await tx.website.findFirst({
        where: { id: input.websiteId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(website, 'Website not found');
    }
    const events = await tx.securityEvent.findMany({
      where: {
        organizationId: access.organizationId,
        occurredAt: { gte: input.rangeStart, lte: input.rangeEnd },
        ...websiteFilter,
      },
      orderBy: { occurredAt: 'asc' },
      take: this.maxEvents,
    });
    const incidents = await tx.incident.findMany({
      where: {
        organizationId: access.organizationId,
        detectedAt: { gte: input.rangeStart, lte: input.rangeEnd },
        ...websiteFilter,
      },
      include: { website: { select: { domain: true } } },
      orderBy: { detectedAt: 'desc' },
      take: 50,
    });

    return {
      events: events.map((event) => this.mapEvent(event)),
      incident: null,
      incidents: incidents.map((incident) => this.mapIncident(incident)),
      websiteId: input.websiteId ?? null,
      incidentId: null,
      rangeStart: input.rangeStart,
      rangeEnd: input.rangeEnd,
    };
  }

  private async gatherQuery(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    input: QueryAnalysisInput,
  ): Promise<GatheredEvidence> {
    const websiteFilter = input.websiteId ? { websiteId: input.websiteId } : {};
    let events;
    if (input.eventIds?.length) {
      events = await tx.securityEvent.findMany({
        where: {
          organizationId: access.organizationId,
          eventId: { in: [...new Set(input.eventIds)].slice(0, this.maxEvents) },
          ...websiteFilter,
        },
        orderBy: { occurredAt: 'asc' },
        take: this.maxEvents,
      });
    } else {
      events = await tx.securityEvent.findMany({
        where: {
          organizationId: access.organizationId,
          occurredAt: { gte: new Date(Date.now() - 7 * 24 * 60 * 60 * 1_000) },
          ...websiteFilter,
        },
        orderBy: { occurredAt: 'desc' },
        take: Math.min(this.maxEvents, 200),
      });
    }

    const incidents = await tx.incident.findMany({
      where: {
        organizationId: access.organizationId,
        ...(input.incidentIds?.length
          ? { id: { in: input.incidentIds } }
          : { status: { in: ['OPEN', 'INVESTIGATING'] } }),
        ...websiteFilter,
      },
      include: { website: { select: { domain: true } } },
      orderBy: { detectedAt: 'desc' },
      take: 20,
    });

    return {
      events: events.map((event) => this.mapEvent(event)),
      incident: null,
      incidents: incidents.map((incident) => this.mapIncident(incident)),
      websiteId: input.websiteId ?? null,
      incidentId: null,
      rangeStart: null,
      rangeEnd: null,
    };
  }

  // ------------------------------------------------------------ analyses

  private async persist(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    result: AiAnalysisResult,
    evidence: GatheredEvidence,
  ): Promise<Record<string, unknown>> {
    const allowedEvidenceIds = new Set<string>([
      ...evidence.events.map((event) => event.id),
      ...evidence.incidents.map((incident) => incident.id),
      ...(evidence.incident ? [evidence.incident.id] : []),
    ]);

    const recommendations = result.recommendations.map((recommendation) => {
      const validation = validateRecommendation(recommendation, {
        allowedEvidenceIds,
        analysisStatus: result.status,
      });
      return {
        organizationId: access.organizationId,
        action: recommendation.action as AiRecommendationAction,
        targetType: recommendation.targetType,
        targetRef: recommendation.targetRef,
        title: recommendation.title,
        rationale: recommendation.rationale,
        priority: recommendation.priority,
        confidence: recommendation.confidence,
        evidenceIds: recommendation.evidenceIds as Prisma.InputJsonValue,
        status: AiRecommendationStatus.PENDING_APPROVAL,
        advisoryOnly: true,
        policyValidated: validation.valid,
        policyIssues: validation.issues as Prisma.InputJsonValue,
      };
    });

    const analysis = await tx.aiAnalysis.create({
      data: {
        organizationId: access.organizationId,
        websiteId: evidence.websiteId,
        incidentId: evidence.incidentId,
        kind: result.kind,
        status: result.status,
        summary: result.summary,
        answer: result.answer ?? null,
        confidence: result.confidence,
        severity: (result.severityRecommendation?.level as EventSeverity | undefined) ?? null,
        falsePositiveVerdict: result.falsePositive?.verdict ?? null,
        classifications: result.classifications as Prisma.InputJsonValue,
        ...(result.severityRecommendation
          ? {
              severityRecommendation:
                result.severityRecommendation as unknown as Prisma.InputJsonValue,
            }
          : {}),
        rootCauses: result.rootCauses as Prisma.InputJsonValue,
        ...(result.falsePositive
          ? { falsePositive: result.falsePositive as unknown as Prisma.InputJsonValue }
          : {}),
        timeline: result.timeline as unknown as Prisma.InputJsonValue,
        evidence: result.evidence as unknown as Prisma.InputJsonValue,
        missingEvidence: result.missingEvidence as Prisma.InputJsonValue,
        caveats: result.caveats as Prisma.InputJsonValue,
        injectionSignals: result.injectionSignals as Prisma.InputJsonValue,
        redactionCount: result.redactionCount,
        simulated: result.simulated,
        provider: result.usage.provider,
        model: result.usage.model,
        inputTokens: result.usage.inputTokens,
        outputTokens: result.usage.outputTokens,
        costUsd: result.usage.costUsd,
        requestedById: auth.user.id,
        recommendations: { create: recommendations },
      },
      include: { recommendations: true },
    });

    await this.recordAudit(tx, access, auth, 'ai.analysis.created', 'ai_analysis', analysis.id, {
      kind: result.kind,
      status: result.status,
      provider: result.usage.provider,
      simulated: result.simulated,
      recommendations: recommendations.length,
    });

    return this.presentAnalysis(analysis, true);
  }

  async analyzeIncident(
    access: OrganizationAccess,
    auth: AuthContext,
    input: IncidentAnalysisInput,
  ): Promise<Record<string, unknown>> {
    const evidence = await this.run(access, auth, (tx) =>
      this.gatherIncident(tx, access, input),
    );
    const result = await this.client.analyze(access.organizationId, {
      endpoint: 'incident',
      body: { incident: evidence.incident!, events: evidence.events },
    });
    return this.run(access, auth, (tx) => this.persist(tx, access, auth, result, evidence));
  }

  async analyzeEvents(
    access: OrganizationAccess,
    auth: AuthContext,
    input: EventAnalysisInput,
  ): Promise<Record<string, unknown>> {
    const evidence = await this.run(access, auth, (tx) =>
      this.gatherEvents(tx, access, input.eventIds, input.incidentId),
    );
    const endpoint =
      input.kind === 'CLASSIFICATION'
        ? 'classify'
        : input.kind === 'CORRELATION'
          ? 'correlate'
          : 'timeline';
    const result = await this.client.analyze(access.organizationId, {
      endpoint,
      body: {
        events: evidence.events,
        ...(evidence.incident ? { incident: evidence.incident } : {}),
      },
    });
    return this.run(access, auth, (tx) => this.persist(tx, access, auth, result, evidence));
  }

  async dailyReport(
    access: OrganizationAccess,
    auth: AuthContext,
    input: DailyReportInput,
  ): Promise<Record<string, unknown>> {
    const evidence = await this.run(access, auth, (tx) =>
      this.gatherDailyReport(tx, access, input),
    );
    const result = await this.client.analyze(access.organizationId, {
      endpoint: 'report/daily',
      body: {
        rangeStart: input.rangeStart.toISOString(),
        rangeEnd: input.rangeEnd.toISOString(),
        events: evidence.events,
        incidents: evidence.incidents,
      },
    });
    return this.run(access, auth, (tx) => this.persist(tx, access, auth, result, evidence));
  }

  async query(
    access: OrganizationAccess,
    auth: AuthContext,
    input: QueryAnalysisInput,
  ): Promise<Record<string, unknown>> {
    const evidence = await this.run(access, auth, (tx) =>
      this.gatherQuery(tx, access, input),
    );
    const result = await this.client.analyze(access.organizationId, {
      endpoint: 'query',
      body: {
        question: input.question,
        events: evidence.events,
        incidents: evidence.incidents,
      },
    });
    return this.run(access, auth, (tx) => this.persist(tx, access, auth, result, evidence));
  }

  // ------------------------------------------------------------- listing

  async listAnalyses(access: OrganizationAccess, auth: AuthContext, query: AnalysisQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.AiAnalysisWhereInput = {
        organizationId: access.organizationId,
        ...(query.kind ? { kind: query.kind } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.incidentId ? { incidentId: query.incidentId } : {}),
        ...(query.from || query.to
          ? {
              createdAt: {
                ...(query.from ? { gte: query.from } : {}),
                ...(query.to ? { lte: query.to } : {}),
              },
            }
          : {}),
        ...(query.search
          ? { summary: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.aiAnalysis.findMany({
          where,
          orderBy: { createdAt: 'desc' },
          take: query.limit,
          skip: query.offset,
          include: { _count: { select: { recommendations: true } } },
        }),
        tx.aiAnalysis.count({ where }),
      ]);
      return page(
        items.map((item) => this.presentAnalysis(item, false)),
        total,
        query,
      );
    });
  }

  async getAnalysis(access: OrganizationAccess, auth: AuthContext, analysisId: string) {
    return this.run(access, auth, async (tx) => {
      assertValidId(analysisId, 'Analysis not found');
      const analysis = await tx.aiAnalysis.findFirst({
        where: { id: analysisId, organizationId: access.organizationId },
        include: { recommendations: { orderBy: { createdAt: 'asc' } } },
      });
      return this.presentAnalysis(presentValue(analysis, 'Analysis not found'), true);
    });
  }

  async listRecommendations(
    access: OrganizationAccess,
    auth: AuthContext,
    query: RecommendationQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.AiRecommendationWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status as RecommendationStatus } : {}),
        ...(query.action ? { action: query.action as AiRecommendationAction } : {}),
        ...(query.analysisId ? { analysisId: query.analysisId } : {}),
        ...(query.search
          ? { title: { contains: query.search, mode: 'insensitive' } }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.aiRecommendation.findMany({
          where,
          orderBy: { createdAt: 'desc' },
          take: query.limit,
          skip: query.offset,
        }),
        tx.aiRecommendation.count({ where }),
      ]);
      return page(items.map((item) => this.presentRecommendation(item)), total, query);
    });
  }

  // -------------------------------------------------- validation/approval

  async validateRecommendationById(
    access: OrganizationAccess,
    auth: AuthContext,
    recommendationId: string,
  ) {
    return this.run(access, auth, async (tx) => {
      assertValidId(recommendationId, 'Recommendation not found');
      const record = await tx.aiRecommendation.findFirst({
        where: { id: recommendationId, organizationId: access.organizationId },
        include: { analysis: { select: { status: true, evidence: true } } },
      });
      present(record, 'Recommendation not found');

      const allowedEvidenceIds = new Set(
        (record.analysis.evidence as Array<{ id?: string }>)
          .map((item) => item?.id)
          .filter((value): value is string => typeof value === 'string'),
      );
      const validation = validateRecommendation(
        {
          action: record.action,
          targetType: record.targetType as
            | 'IP'
            | 'ROUTE'
            | 'WAF_RULE'
            | 'POLICY'
            | 'ENDPOINT'
            | 'INCIDENT'
            | 'NONE',
          targetRef: record.targetRef,
          title: record.title,
          rationale: record.rationale,
          priority: record.priority as 'low' | 'medium' | 'high' | 'critical',
          confidence: record.confidence,
          evidenceIds: (record.evidenceIds as string[]) ?? [],
          advisoryOnly: true,
          requiresHumanApproval: true,
        },
        { allowedEvidenceIds, analysisStatus: record.analysis.status },
      );

      const updated = await tx.aiRecommendation.update({
        where: { id: record.id },
        data: {
          policyValidated: validation.valid,
          policyIssues: validation.issues as Prisma.InputJsonValue,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'ai.recommendation.validated',
        'ai_recommendation',
        updated.id,
        { valid: validation.valid, issues: validation.issues },
      );
      return this.presentRecommendation(updated);
    });
  }

  private async decide(
    access: OrganizationAccess,
    auth: AuthContext,
    recommendationId: string,
    status: 'APPROVED' | 'REJECTED',
    note: string | undefined,
  ) {
    return this.run(access, auth, async (tx) => {
      assertValidId(recommendationId, 'Recommendation not found');
      const record = await tx.aiRecommendation.findFirst({
        where: { id: recommendationId, organizationId: access.organizationId },
        include: { analysis: { select: { status: true, evidence: true } } },
      });
      present(record, 'Recommendation not found');
      if (record.status !== AiRecommendationStatus.PENDING_APPROVAL) {
        throw errors.conflict('Recommendation has already been reviewed');
      }
      if (status === 'APPROVED') {
        // Re-run the deterministic policy gate at decision time. A stored
        // validation flag is never trusted on its own because evidence,
        // analysis status or recommendation text may have changed.
        const allowedEvidenceIds = new Set(
          (record.analysis.evidence as Array<{ id?: string }>)
            .map((item) => item?.id)
            .filter((value): value is string => typeof value === 'string'),
        );
        const validation = validateRecommendation(
          {
            action: record.action,
            targetType: record.targetType as
              | 'IP'
              | 'ROUTE'
              | 'WAF_RULE'
              | 'POLICY'
              | 'ENDPOINT'
              | 'INCIDENT'
              | 'NONE',
            targetRef: record.targetRef,
            title: record.title,
            rationale: record.rationale,
            priority: record.priority as 'low' | 'medium' | 'high' | 'critical',
            confidence: record.confidence,
            evidenceIds: (record.evidenceIds as string[]) ?? [],
            advisoryOnly: true,
            requiresHumanApproval: true,
          },
          { allowedEvidenceIds, analysisStatus: record.analysis.status },
        );
        if (!validation.valid) {
          throw errors.conflict(
            `Recommendation failed policy validation: ${validation.issues[0] ?? 'unknown issue'}`,
          );
        }
        if (record.analysis.status !== 'COMPLETED') {
          throw errors.conflict(
            'Recommendation cannot be approved when the analysis had insufficient evidence',
          );
        }
      }

      const updated = await tx.aiRecommendation.update({
        where: { id: record.id },
        data: {
          status:
            status === 'APPROVED'
              ? AiRecommendationStatus.APPROVED
              : AiRecommendationStatus.REJECTED,
          ...(status === 'APPROVED' ? { policyValidated: true, policyIssues: [] } : {}),
          reviewedById: auth.user.id,
          reviewedAt: new Date(),
          decisionNote: note ?? '',
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        status === 'APPROVED' ? 'ai.recommendation.approved' : 'ai.recommendation.rejected',
        'ai_recommendation',
        updated.id,
        { note: note ?? '', appliedAutomatically: false },
      );
      return this.presentRecommendation(updated);
    });
  }

  approveRecommendation(
    access: OrganizationAccess,
    auth: AuthContext,
    recommendationId: string,
    note?: string,
  ) {
    return this.decide(access, auth, recommendationId, 'APPROVED', note);
  }

  rejectRecommendation(
    access: OrganizationAccess,
    auth: AuthContext,
    recommendationId: string,
    note?: string,
  ) {
    return this.decide(access, auth, recommendationId, 'REJECTED', note);
  }

  // --------------------------------------------------------------- usage

  async usage(access: OrganizationAccess, auth: AuthContext) {
    const durable = await this.run(access, auth, async (tx) => {
      const [aggregate, pending, byKind] = await Promise.all([
        tx.aiAnalysis.aggregate({
          where: { organizationId: access.organizationId },
          _count: { _all: true },
          _sum: { inputTokens: true, outputTokens: true, costUsd: true },
        }),
        tx.aiRecommendation.count({
          where: {
            organizationId: access.organizationId,
            status: AiRecommendationStatus.PENDING_APPROVAL,
          },
        }),
        tx.aiAnalysis.groupBy({
          by: ['kind'],
          where: { organizationId: access.organizationId },
          _count: { _all: true },
        }),
      ]);
      return {
        analyses: aggregate._count._all,
        inputTokens: aggregate._sum.inputTokens ?? 0,
        outputTokens: aggregate._sum.outputTokens ?? 0,
        costUsd: decimalToNumber(aggregate._sum.costUsd ?? 0),
        pendingRecommendations: pending,
        byKind: Object.fromEntries(
          byKind.map((entry) => [entry.kind, entry._count._all]),
        ),
      };
    });

    let serviceUsage: Awaited<ReturnType<AiClient['usage']>> | null = null;
    try {
      serviceUsage = await this.client.usage(access.organizationId);
    } catch {
      serviceUsage = null;
    }

    return {
      ...durable,
      service: serviceUsage,
      notice:
        'Cost figures are estimates from token usage, not invoices. In-process service usage is ephemeral; durable totals come from stored analyses.',
    };
  }

  async overview(access: OrganizationAccess, auth: AuthContext) {
    const usage = await this.usage(access, auth);
    const recent = await this.run(access, auth, async (tx) =>
      tx.aiAnalysis.findMany({
        where: { organizationId: access.organizationId },
        orderBy: { createdAt: 'desc' },
        take: 5,
        include: { _count: { select: { recommendations: true } } },
      }),
    );
    return {
      ...usage,
      recentAnalyses: recent.map((item) => this.presentAnalysis(item, false)),
      providerNotice:
        'AI findings are advisory. Policy validation and explicit human approval are required before any control change.',
    };
  }

  // ------------------------------------------------------------ presenters

  private presentAnalysis(
    analysis: {
      id: string;
      organizationId: string;
      websiteId: string | null;
      incidentId: string | null;
      kind: string;
      status: string;
      summary: string;
      answer: string | null;
      confidence: number;
      severity: EventSeverity | null;
      falsePositiveVerdict: string | null;
      classifications: Prisma.JsonValue;
      severityRecommendation: Prisma.JsonValue | null;
      rootCauses: Prisma.JsonValue;
      falsePositive: Prisma.JsonValue | null;
      timeline: Prisma.JsonValue;
      evidence: Prisma.JsonValue;
      missingEvidence: Prisma.JsonValue;
      caveats: Prisma.JsonValue;
      injectionSignals: Prisma.JsonValue;
      redactionCount: number;
      simulated: boolean;
      provider: string;
      model: string;
      inputTokens: number;
      outputTokens: number;
      costUsd: Prisma.Decimal | number;
      requestedById: string | null;
      createdAt: Date;
      recommendations?: unknown[];
      _count?: { recommendations: number };
    },
    includeRecommendations: boolean,
  ): Record<string, unknown> {
    return {
      id: analysis.id,
      organizationId: analysis.organizationId,
      websiteId: analysis.websiteId,
      incidentId: analysis.incidentId,
      kind: analysis.kind,
      status: analysis.status,
      summary: analysis.summary,
      answer: analysis.answer,
      confidence: analysis.confidence,
      severity: analysis.severity,
      falsePositiveVerdict: analysis.falsePositiveVerdict,
      classifications: analysis.classifications,
      severityRecommendation: analysis.severityRecommendation,
      rootCauses: analysis.rootCauses,
      falsePositive: analysis.falsePositive,
      timeline: analysis.timeline,
      evidence: analysis.evidence,
      missingEvidence: analysis.missingEvidence,
      caveats: analysis.caveats,
      injectionSignals: analysis.injectionSignals,
      redactionCount: analysis.redactionCount,
      simulated: analysis.simulated,
      provider: analysis.provider,
      model: analysis.model,
      usage: {
        inputTokens: analysis.inputTokens,
        outputTokens: analysis.outputTokens,
        totalTokens: analysis.inputTokens + analysis.outputTokens,
        costUsd: decimalToNumber(analysis.costUsd),
        estimated: true,
      },
      requestedById: analysis.requestedById,
      createdAt: analysis.createdAt,
      recommendationCount:
        analysis._count?.recommendations ??
        (Array.isArray(analysis.recommendations) ? analysis.recommendations.length : 0),
      ...(includeRecommendations && Array.isArray(analysis.recommendations)
        ? {
            recommendations: analysis.recommendations.map((item) =>
              this.presentRecommendation(
                item as Parameters<AiService['presentRecommendation']>[0],
              ),
            ),
          }
        : {}),
      advisoryOnly: true,
      requiresHumanApproval: true,
    };
  }

  private presentRecommendation(record: {
    id: string;
    organizationId: string;
    analysisId: string;
    action: AiRecommendationAction;
    targetType: string;
    targetRef: string;
    title: string;
    rationale: string;
    priority: string;
    confidence: number;
    evidenceIds: Prisma.JsonValue;
    status: RecommendationStatus;
    advisoryOnly: boolean;
    policyValidated: boolean;
    policyIssues: Prisma.JsonValue;
    reviewedById: string | null;
    reviewedAt: Date | null;
    decisionNote: string;
    createdAt: Date;
    updatedAt: Date;
  }): Record<string, unknown> {
    return {
      id: record.id,
      organizationId: record.organizationId,
      analysisId: record.analysisId,
      action: record.action,
      targetType: record.targetType,
      targetRef: record.targetRef,
      title: record.title,
      rationale: record.rationale,
      priority: record.priority,
      confidence: record.confidence,
      evidenceIds: record.evidenceIds,
      status: record.status,
      advisoryOnly: record.advisoryOnly,
      policyValidated: record.policyValidated,
      policyIssues: record.policyIssues,
      reviewedById: record.reviewedById,
      reviewedAt: record.reviewedAt,
      decisionNote: record.decisionNote,
      appliedAutomatically: false,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
    };
  }
}
