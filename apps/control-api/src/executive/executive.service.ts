import { Injectable } from '@nestjs/common';
import {
  ApiFindingStatus,
  ComplianceControlStatus,
  EnvironmentType,
  EventSeverity,
  ExecutiveReportTemplate,
  IncidentStatus,
  Prisma,
  ReportFormat,
  ReportScope,
  ReportStatus,
  type ComplianceControl,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import { assertValidId, page, present } from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import {
  FRAMEWORK_LABELS,
  summarizeCompliance,
  type ComplianceSummaryResult,
} from '../compliance/compliance.service';
import { DatabaseService } from '../database/database.service';
import { GatewayTelemetryService } from '../gateway-health/gateway-telemetry.service';
import { buildPdf } from '../security/pdf';
import type {
  CreateExecutiveReportInput,
  ExecutiveComplianceQuery,
  ExecutiveIncidentQuery,
  ExecutiveRange,
  ExecutiveReportQuery,
} from './dto/executive.dto';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type WebsiteRow = {
  id: string;
  name: string;
  domain: string;
  environment: EnvironmentType;
  status: string;
  onboardingState: string;
  proxyStatus: string;
  trafficVerifiedAt: Date | null;
  health: string;
  lastTrafficAt: Date | null;
  lastHealthCheckAt: Date | null;
  onboardingFailureReason: string | null;
  createdAt: Date;
  updatedAt: Date;
  /** Current gateway telemetry status, populated only for live (as-of-now) views. */
  telemetryStatus?: string;
};

type IncidentRow = {
  id: string;
  title: string;
  description: string;
  severity: EventSeverity;
  status: IncidentStatus;
  websiteId: string | null;
  assignedToId: string | null;
  detectedAt: Date;
  containedAt: Date | null;
  resolvedAt: Date | null;
  updatedAt: Date;
};

type FindingRow = {
  id: string;
  title: string;
  description: string;
  type: string;
  severity: EventSeverity;
  status: ApiFindingStatus;
  websiteId: string | null;
  endpointId: string | null;
  firstSeenAt: Date;
  lastSeenAt: Date;
  resolvedAt: Date | null;
  occurrenceCount: number;
};

type CertificateRow = {
  id: string;
  websiteId: string;
  issuer: string;
  expiresAt: Date;
  status: string;
};

interface Snapshot {
  websites: WebsiteRow[];
  incidents: IncidentRow[];
  findings: FindingRow[];
  controls: ComplianceControl[];
  certificates: CertificateRow[];
  endpointTotal: number;
  endpointRateLimited: number;
  productionWebsites: number;
  productionEnforced: number;
  latestDataAt: Date | null;
}

interface OpenCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

interface ScoreInputs {
  websitesTotal: number;
  websitesProtected: number;
  incidentsOpen: OpenCounts;
  findingsOpen: OpenCounts;
  controls: ComplianceControl[];
  configurationIssues: number;
  configurationFailure: number;
  resolvedCount: number;
  averageResolutionHours: number | null;
  sitesWithCertificates: number;
  expiringCertificates: number;
  expiredCertificates: number;
  hasEvidence: boolean;
}

export interface RiskFactor {
  key: string;
  label: string;
  weight: number;
  score: number | null;
  contribution: number | null;
  status: 'healthy' | 'elevated' | 'critical' | 'no_data';
  explanation: string;
  increasesRisk: boolean | null;
  evidence: Array<{ label: string; value: string }>;
}

export interface Recommendation {
  id: string;
  category: string;
  priority: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  riskLevel: EventSeverity;
  title: string;
  businessReason: string;
  action: string;
  assetType: 'website' | 'incident' | 'finding' | 'compliance' | 'certificate' | 'organization';
  assetId: string | null;
  assetName: string;
  owner: string;
  status: 'OPEN';
  evidence: Array<{ label: string; value: string }>;
}

export interface RiskScoreResult {
  available: boolean;
  score: number | null;
  grade: string | null;
  riskLevel: string | null;
  formula: string;
  weights: Record<string, number>;
  factors: RiskFactor[];
  dataCompleteness: number;
  previous: {
    score: number | null;
    from: string;
    to: string;
    delta: number | null;
  };
  direction: 'improving' | 'declining' | 'stable' | 'unknown';
  factorsIncreasingRisk: RiskFactor[];
  factorsReducingRisk: RiskFactor[];
  dataFreshness: string | null;
  generatedAt: string;
  limitations: string[];
}

export interface Kpi {
  key: string;
  label: string;
  display: string;
  value: number | null;
  unit: string;
  available: boolean;
  status: 'good' | 'warning' | 'critical' | 'unknown';
  detail: string;
  evidence: Array<{ label: string; value: string; href?: string }>;
  period: { from: string; to: string };
  lastUpdated: string | null;
  drillDown: string;
}

const FACTOR_WEIGHTS = {
  incidents: 25,
  findings: 20,
  protection: 20,
  compliance: 15,
  configuration: 10,
  resolution: 10,
} as const;

const FACTOR_LABELS: Record<keyof typeof FACTOR_WEIGHTS, string> = {
  incidents: 'Unresolved security incidents',
  findings: 'Open high-risk findings',
  protection: 'Verified website protection',
  compliance: 'Compliance control coverage',
  configuration: 'Configuration weaknesses',
  resolution: 'Incident resolution time',
};

const OPEN_STATUSES: readonly IncidentStatus[] = [
  IncidentStatus.OPEN,
  IncidentStatus.ACKNOWLEDGED,
  IncidentStatus.INVESTIGATING,
  IncidentStatus.CONTAINED,
  IncidentStatus.REOPENED,
];

const SEVERITY_ORDER: EventSeverity[] = [
  EventSeverity.CRITICAL,
  EventSeverity.HIGH,
  EventSeverity.MEDIUM,
  EventSeverity.LOW,
];

const TEMPLATE_LABELS: Record<ExecutiveReportTemplate, string> = {
  [ExecutiveReportTemplate.WEEKLY_SUMMARY]: 'Weekly Security Summary',
  [ExecutiveReportTemplate.MONTHLY_REPORT]: 'Monthly Security Report',
  [ExecutiveReportTemplate.QUARTERLY_REVIEW]: 'Quarterly Security Review',
  [ExecutiveReportTemplate.SECURITY_POSTURE]: 'Organization Security Posture Report',
  [ExecutiveReportTemplate.COMPLIANCE_SUMMARY]: 'Compliance Summary',
  [ExecutiveReportTemplate.CRITICAL_INCIDENT]: 'Critical Incident Report',
};

const STATUS_LABELS: Record<IncidentStatus, string> = {
  [IncidentStatus.OPEN]: 'Open',
  [IncidentStatus.ACKNOWLEDGED]: 'Acknowledged',
  [IncidentStatus.INVESTIGATING]: 'Investigating',
  [IncidentStatus.CONTAINED]: 'Contained',
  [IncidentStatus.RESOLVED]: 'Resolved',
  [IncidentStatus.CLOSED]: 'Closed',
  [IncidentStatus.REOPENED]: 'Reopened',
  [IncidentStatus.FALSE_POSITIVE]: 'False positive',
};

const SEVERITY_LABELS: Record<EventSeverity, string> = {
  [EventSeverity.CRITICAL]: 'Critical',
  [EventSeverity.HIGH]: 'High',
  [EventSeverity.MEDIUM]: 'Medium',
  [EventSeverity.LOW]: 'Low',
  [EventSeverity.INFO]: 'Informational',
};

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

function clamp(value: number, min = 0, max = 100): number {
  return Math.min(max, Math.max(min, value));
}

function round(value: number, digits = 0): number {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function resolveRange(query: {
  from?: Date;
  to?: Date;
  days: number;
}): { from: Date; to: Date } {
  const to = query.to ?? new Date();
  const from = query.from ?? new Date(to.getTime() - query.days * 24 * 60 * 60 * 1000);
  return { from, to };
}

function isGatewayVerified(website: WebsiteRow): boolean {
  return (
    website.onboardingState === 'protected' &&
    website.proxyStatus === 'routing' &&
    website.trafficVerifiedAt !== null &&
    // A verified gateway that has since gone offline is not enforcing
    // protection right now. Historical views leave this undefined.
    website.telemetryStatus !== 'OFFLINE'
  );
}

function openIncidentsAt(rows: IncidentRow[], asOf: Date): IncidentRow[] {
  return rows.filter((row) => {
    if (row.detectedAt.getTime() > asOf.getTime()) {
      return false;
    }
    if (row.resolvedAt) {
      return row.resolvedAt.getTime() > asOf.getTime();
    }
    return (
      row.status !== IncidentStatus.RESOLVED &&
      row.status !== IncidentStatus.CLOSED &&
      row.status !== IncidentStatus.FALSE_POSITIVE
    );
  });
}

function openFindingsAt(rows: FindingRow[], asOf: Date): FindingRow[] {
  return rows.filter((row) => {
    if (row.firstSeenAt.getTime() > asOf.getTime()) {
      return false;
    }
    if (row.resolvedAt) {
      return row.resolvedAt.getTime() > asOf.getTime();
    }
    return (
      row.status !== ApiFindingStatus.RESOLVED &&
      row.status !== ApiFindingStatus.FALSE_POSITIVE
    );
  });
}

function countSeverity(
  rows: Array<{ severity: EventSeverity }>,
): OpenCounts {
  const counts: OpenCounts = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  for (const row of rows) {
    switch (row.severity) {
      case EventSeverity.CRITICAL:
        counts.critical += 1;
        break;
      case EventSeverity.HIGH:
        counts.high += 1;
        break;
      case EventSeverity.MEDIUM:
        counts.medium += 1;
        break;
      case EventSeverity.LOW:
        counts.low += 1;
        break;
      default:
        break;
    }
    counts.total += 1;
  }
  return counts;
}

function scoreGrade(score: number): { grade: string; riskLevel: string } {
  if (score >= 90) return { grade: 'A', riskLevel: 'Low' };
  if (score >= 80) return { grade: 'B', riskLevel: 'Low' };
  if (score >= 70) return { grade: 'C', riskLevel: 'Moderate' };
  if (score >= 55) return { grade: 'D', riskLevel: 'Elevated' };
  if (score >= 35) return { grade: 'E', riskLevel: 'High' };
  return { grade: 'F', riskLevel: 'Critical' };
}

function buildScore(inputs: ScoreInputs): {
  available: boolean;
  score: number | null;
  factors: RiskFactor[];
  dataCompleteness: number;
} {
  const { incidentsOpen, findingsOpen } = inputs;
  const factors: RiskFactor[] = [];

  const monitored =
    inputs.websitesTotal > 0 ||
    inputs.incidentsOpen.total > 0 ||
    inputs.findingsOpen.total > 0 ||
    inputs.controls.length > 0;

  const incidentScore =
    monitored
      ? clamp(
          100 -
            incidentsOpen.critical * 22 -
            incidentsOpen.high * 10 -
            incidentsOpen.medium * 4 -
            incidentsOpen.low,
        )
      : null;

  const findingScore =
    monitored
      ? clamp(
          100 -
            findingsOpen.critical * 16 -
            findingsOpen.high * 7 -
            findingsOpen.medium * 2 -
            findingsOpen.low * 0.5,
        )
      : null;

  const protectionScore =
    inputs.websitesTotal > 0
      ? clamp((inputs.websitesProtected / inputs.websitesTotal) * 100)
      : null;

  const complianceScore =
    inputs.controls.length > 0
      ? clamp(
          ((inputs.controls.filter((c) => c.status === ComplianceControlStatus.COMPLIANT).length +
            inputs.controls.filter(
              (c) => c.status === ComplianceControlStatus.PARTIALLY_COMPLIANT,
            ).length *
              0.5) /
            inputs.controls.length) *
            100,
        )
      : null;

  const configurationScore =
    inputs.websitesTotal > 0
      ? clamp(100 - inputs.configurationIssues * 6 - inputs.configurationFailure * 15)
      : null;

  const resolutionScore =
    inputs.averageResolutionHours === null
      ? null
      : inputs.averageResolutionHours <= 24
        ? 100
        : inputs.averageResolutionHours <= 72
          ? 75
          : inputs.averageResolutionHours <= 168
            ? 45
            : 15;

  const push = (
    key: keyof typeof FACTOR_WEIGHTS,
    score: number | null,
    explanation: string,
    evidence: Array<{ label: string; value: string }>,
  ) => {
    factors.push({
      key,
      label: FACTOR_LABELS[key],
      weight: FACTOR_WEIGHTS[key],
      score: score === null ? null : round(score, 1),
      contribution: null,
      status:
        score === null
          ? 'no_data'
          : score >= 80
            ? 'healthy'
            : score >= 55
              ? 'elevated'
              : 'critical',
      explanation,
      increasesRisk: score === null ? null : score < 70,
      evidence,
    });
  };

  push(
    'incidents',
    incidentScore,
    incidentsOpen.total === 0
      ? 'No unresolved incidents were recorded for this organization.'
      : `${incidentsOpen.total} unresolved incident(s): ${incidentsOpen.critical} critical, ${incidentsOpen.high} high, ${incidentsOpen.medium} medium, ${incidentsOpen.low} low.`,
    [
      { label: 'Open critical', value: String(incidentsOpen.critical) },
      { label: 'Open high', value: String(incidentsOpen.high) },
      { label: 'Open medium', value: String(incidentsOpen.medium) },
    ],
  );

  push(
    'findings',
    findingScore,
    findingsOpen.total === 0
      ? 'No open API findings are recorded.'
      : `${findingsOpen.total} open API finding(s): ${findingsOpen.critical} critical, ${findingsOpen.high} high.`,
    [
      { label: 'Open critical', value: String(findingsOpen.critical) },
      { label: 'Open high', value: String(findingsOpen.high) },
    ],
  );

  push(
    'protection',
    protectionScore,
    inputs.websitesTotal === 0
      ? 'No websites are registered.'
      : `${inputs.websitesProtected} of ${inputs.websitesTotal} website(s) have verified gateway routing and traffic.`,
    [
      { label: 'Verified protection', value: String(inputs.websitesProtected) },
      { label: 'Total websites', value: String(inputs.websitesTotal) },
    ],
  );

  push(
    'compliance',
    complianceScore,
    inputs.controls.length === 0
      ? 'No compliance controls have been initialized.'
      : `${inputs.controls.filter((c) => c.status === ComplianceControlStatus.COMPLIANT).length} of ${inputs.controls.length} tracked control(s) are recorded as compliant.`,
    [
      {
        label: 'Compliant',
        value: String(
          inputs.controls.filter((c) => c.status === ComplianceControlStatus.COMPLIANT).length,
        ),
      },
      {
        label: 'Partially compliant',
        value: String(
          inputs.controls.filter(
            (c) => c.status === ComplianceControlStatus.PARTIALLY_COMPLIANT,
          ).length,
        ),
      },
      {
        label: 'Not assessed',
        value: String(
          inputs.controls.filter((c) => c.status === ComplianceControlStatus.NOT_ASSESSED).length,
        ),
      },
    ],
  );

  push(
    'configuration',
    configurationScore,
    inputs.websitesTotal === 0
      ? 'No websites are registered.'
      : `${inputs.configurationIssues} configuration weakness(es) and ${inputs.configurationFailure} failed onboarding state(s) detected.`,
    [
      { label: 'Configuration weaknesses', value: String(inputs.configurationIssues) },
      { label: 'Failed onboarding', value: String(inputs.configurationFailure) },
      { label: 'Expired certificates', value: String(inputs.expiredCertificates) },
    ],
  );

  push(
    'resolution',
    resolutionScore,
    inputs.averageResolutionHours === null
      ? 'No incidents were resolved in the comparison period.'
      : `Average resolution time is ${round(inputs.averageResolutionHours, 1)} hours across ${inputs.resolvedCount} resolved incident(s).`,
    [
      { label: 'Resolved incidents', value: String(inputs.resolvedCount) },
      {
        label: 'Average resolution',
        value:
          inputs.averageResolutionHours === null
            ? 'Not available'
            : `${round(inputs.averageResolutionHours, 1)} h`,
      },
    ],
  );

  const availableFactors = factors.filter((factor) => factor.score !== null);
  const availableWeight = availableFactors.reduce((sum, factor) => sum + factor.weight, 0);
  if (availableWeight === 0) {
    return { available: false, score: null, factors, dataCompleteness: 0 };
  }

  let weighted = 0;
  for (const factor of availableFactors) {
    const effectiveWeight = (factor.weight / availableWeight) * 100;
    factor.contribution = round((factor.score as number) * (effectiveWeight / 100), 1);
    weighted += (factor.score as number) * (effectiveWeight / 100);
  }

  return {
    available: true,
    score: round(weighted, 1),
    factors,
    dataCompleteness: round(availableWeight, 0),
  };
}

function detectConfigurationIssues(websites: WebsiteRow[], certificates: CertificateRow[], now: Date) {
  let issues = 0;
  let failure = 0;
  let expiredCertificates = 0;
  let expiringCertificates = 0;
  const soon = now.getTime() + 30 * 24 * 60 * 60 * 1000;

  for (const website of websites) {
    if (website.health === 'down' || website.health === 'degraded') issues += 1;
    if (website.onboardingState === 'failed') {
      failure += 1;
      issues += 1;
    }
    if (website.onboardingState === 'suspended' || website.status === 'PAUSED') issues += 1;
  }
  for (const certificate of certificates) {
    if (certificate.status === 'EXPIRED' || certificate.expiresAt.getTime() <= now.getTime()) {
      expiredCertificates += 1;
      issues += 1;
    } else if (certificate.expiresAt.getTime() <= soon) {
      expiringCertificates += 1;
      issues += 1;
    }
  }
  return { issues, failure, expiredCertificates, expiringCertificates };
}

function averageResolutionHours(incidents: IncidentRow[], from: Date, to: Date): {
  count: number;
  average: number | null;
} {
  const resolved = incidents.filter(
    (incident) =>
      incident.resolvedAt !== null &&
      incident.resolvedAt.getTime() >= from.getTime() &&
      incident.resolvedAt.getTime() <= to.getTime(),
  );
  if (resolved.length === 0) return { count: 0, average: null };
  const total = resolved.reduce(
    (sum, incident) =>
      sum + ((incident.resolvedAt as Date).getTime() - incident.detectedAt.getTime()),
    0,
  );
  return { count: resolved.length, average: total / resolved.length / 3600000 };
}

function riskFactors(
  scoreResult: ReturnType<typeof buildScore>,
  previousScore: number | null,
): {
  direction: 'improving' | 'declining' | 'stable' | 'unknown';
  delta: number | null;
} {
  if (scoreResult.score === null || previousScore === null) {
    return { direction: 'unknown', delta: null };
  }
  const delta = round(scoreResult.score - previousScore, 1);
  if (delta > 2) return { direction: 'improving', delta };
  if (delta < -2) return { direction: 'declining', delta };
  return { direction: 'stable', delta };
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

@Injectable()
export class ExecutiveService extends ScopedService {
  constructor(
    database: DatabaseService,
    private readonly gateways: GatewayTelemetryService,
  ) {
    super(database);
  }

  // ------------------------------------------------------------------ shared

  private async loadSnapshot(
    tx: DatabaseTransaction,
    organizationId: string,
    to: Date,
    websiteId?: string,
  ): Promise<Snapshot> {
    const websiteWhere: Prisma.WebsiteWhereInput = {
      organizationId,
      ...(websiteId ? { id: websiteId } : {}),
    };
    const websiteFilter = websiteId ? { websiteId } : {};

    const [websites, incidents, findings, controls, certificates, endpointTotal, endpointRateLimited, assignments] =
      await Promise.all([
        tx.website.findMany({
          where: websiteWhere,
          select: {
            id: true,
            name: true,
            domain: true,
            environment: true,
            status: true,
            onboardingState: true,
            proxyStatus: true,
            trafficVerifiedAt: true,
            health: true,
            lastTrafficAt: true,
            lastHealthCheckAt: true,
            onboardingFailureReason: true,
            createdAt: true,
            updatedAt: true,
          },
          orderBy: { name: 'asc' },
        }),
        tx.incident.findMany({
          where: {
            organizationId,
            detectedAt: { lte: to },
            ...websiteFilter,
          },
          select: {
            id: true,
            title: true,
            description: true,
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
            firstSeenAt: { lte: to },
            ...websiteFilter,
          },
          select: {
            id: true,
            title: true,
            description: true,
            type: true,
            severity: true,
            status: true,
            websiteId: true,
            endpointId: true,
            firstSeenAt: true,
            lastSeenAt: true,
            resolvedAt: true,
            occurrenceCount: true,
          },
          orderBy: { lastSeenAt: 'desc' },
          take: 5000,
        }),
        tx.complianceControl.findMany({
          where: { organizationId },
          orderBy: [{ framework: 'asc' }, { code: 'asc' }],
        }),
        tx.sslCertificate.findMany({
          where: { organizationId, ...websiteFilter },
          select: {
            id: true,
            websiteId: true,
            issuer: true,
            expiresAt: true,
            status: true,
          },
        }),
        tx.apiEndpoint.count({ where: { organizationId, ...websiteFilter } }),
        tx.apiEndpoint.count({
          where: { organizationId, ...websiteFilter, enabled: true, rateLimited: true },
        }),
        tx.policyAssignment.findMany({
          where: {
            organizationId,
            enabled: true,
            policy: { enabled: true },
            ...(websiteId ? { websiteId } : {}),
          },
          select: {
            websiteId: true,
            mode: true,
            policy: { select: { mode: true } },
          },
        }),
      ]);

    // Live views use current gateway telemetry so an offline gateway cannot
    // keep reporting as protected. Historical views keep the stored
    // verification timestamp because telemetry is not retained per snapshot.
    const websiteRows = websites as WebsiteRow[];
    if (Math.abs(Date.now() - to.getTime()) <= 5 * 60 * 1000) {
      for (const website of websiteRows) {
        const telemetry = await this.gateways.websiteTelemetryInTransaction(
          tx,
          organizationId,
          website.id,
        );
        website.telemetryStatus = telemetry.status;
      }
    }

    const productionWebsites = websiteRows.filter(
      (website) => website.environment === EnvironmentType.PRODUCTION,
    );
    const productionIds = new Set(productionWebsites.map((website) => website.id));
    const enforcedSites = new Set(
      assignments
        .filter((assignment) => productionIds.has(assignment.websiteId))
        .filter((assignment) => (assignment.mode ?? assignment.policy.mode) === 'ENFORCE')
        .map((assignment) => assignment.websiteId),
    );

    let latestDataAt: Date | null = null;
    const consider = (value: Date | null | undefined) => {
      if (value && (!latestDataAt || value > latestDataAt)) latestDataAt = value;
    };
    for (const website of websiteRows) consider(website.lastTrafficAt);
    for (const incident of incidents) consider(incident.updatedAt);
    for (const finding of findings) consider(finding.lastSeenAt);
    for (const control of controls) consider(control.updatedAt);

    return {
      websites: websiteRows,
      incidents: incidents as IncidentRow[],
      findings: findings as FindingRow[],
      controls,
      certificates,
      endpointTotal,
      endpointRateLimited,
      productionWebsites: productionWebsites.length,
      productionEnforced: enforcedSites.size,
      latestDataAt,
    };
  }

  private buildScoreInputs(
    snapshot: Snapshot,
    asOf: Date,
    from: Date,
    to: Date,
    options: { includeCompliance?: boolean } = {},
  ): ScoreInputs {
    const openIncidents = openIncidentsAt(snapshot.incidents, asOf);
    const openFindings = openFindingsAt(snapshot.findings, asOf);
    const websitesAt = snapshot.websites.filter(
      (website) => website.createdAt.getTime() <= asOf.getTime(),
    );
    const protectedAt = websitesAt.filter(
      (website) =>
        isGatewayVerified(website) &&
        website.trafficVerifiedAt !== null &&
        website.trafficVerifiedAt.getTime() <= asOf.getTime(),
    );
    const configAt = detectConfigurationIssues(
      websitesAt,
      snapshot.certificates.filter((certificate) =>
        websitesAt.some((website) => website.id === certificate.websiteId),
      ),
      asOf,
    );
    const resolution = averageResolutionHours(snapshot.incidents, from, to);

    return {
      websitesTotal: websitesAt.length,
      websitesProtected: protectedAt.length,
      incidentsOpen: countSeverity(openIncidents),
      findingsOpen: countSeverity(openFindings),
      controls: options.includeCompliance === false ? [] : snapshot.controls,
      configurationIssues: configAt.issues,
      configurationFailure: configAt.failure,
      resolvedCount: resolution.count,
      averageResolutionHours: resolution.average,
      sitesWithCertificates: new Set(snapshot.certificates.map((c) => c.websiteId)).size,
      expiringCertificates: configAt.expiringCertificates,
      expiredCertificates: configAt.expiredCertificates,
      hasEvidence:
        snapshot.websites.length > 0 ||
        snapshot.incidents.length > 0 ||
        snapshot.findings.length > 0 ||
        snapshot.controls.length > 0,
    };
  }

  private recommendationUniverse(snapshot: Snapshot, now: Date): Recommendation[] {
    const recommendations: Recommendation[] = [];
    const websiteName = new Map(snapshot.websites.map((website) => [website.id, website.name]));
    const websiteDomain = new Map(snapshot.websites.map((website) => [website.id, website.domain]));
    const config = detectConfigurationIssues(snapshot.websites, snapshot.certificates, now);

    for (const website of snapshot.websites) {
      if (isGatewayVerified(website)) continue;
      const production = website.environment === EnvironmentType.PRODUCTION;
      recommendations.push({
        id: `unprotected-${website.id}`,
        category: 'website_protection',
        priority: production ? 'HIGH' : 'MEDIUM',
        riskLevel: production ? EventSeverity.HIGH : EventSeverity.MEDIUM,
        title: `Complete verified protection for ${website.name}`,
        businessReason:
          'Traffic for this website is not yet confirmed to pass through the ShieldX gateway, so protection and monitoring cannot be verified.',
        action:
          'Complete onboarding and confirm gateway traffic verification before treating this asset as protected.',
        assetType: 'website',
        assetId: website.id,
        assetName: `${website.name} (${website.domain})`,
        owner: 'Security Operations',
        status: 'OPEN',
        evidence: [
          { label: 'Environment', value: website.environment },
          { label: 'Onboarding state', value: website.onboardingState },
          { label: 'Proxy status', value: website.proxyStatus },
          {
            label: 'Traffic verified',
            value: website.trafficVerifiedAt
              ? website.trafficVerifiedAt.toISOString()
              : 'Never',
          },
        ],
      });
    }

    for (const incident of openIncidentsAt(snapshot.incidents, now)) {
      if (incident.severity !== EventSeverity.CRITICAL && incident.severity !== EventSeverity.HIGH) {
        continue;
      }
      recommendations.push({
        id: `incident-${incident.id}`,
        category: 'active_incident',
        priority: incident.severity === EventSeverity.CRITICAL ? 'CRITICAL' : 'HIGH',
        riskLevel: incident.severity,
        title: `Resolve active ${SEVERITY_LABELS[incident.severity].toLowerCase()} incident: ${incident.title}`,
        businessReason:
          'An unresolved high-severity incident can affect service availability and requires management visibility.',
        action:
          'Assign an owner, confirm containment, and record the resolution and lessons learned in the incident timeline.',
        assetType: 'incident',
        assetId: incident.id,
        assetName: incident.title,
        owner: 'Incident Response',
        status: 'OPEN',
        evidence: [
          { label: 'Severity', value: SEVERITY_LABELS[incident.severity] },
          { label: 'Status', value: STATUS_LABELS[incident.status] },
          { label: 'Detected', value: incident.detectedAt.toISOString() },
          {
            label: 'Website',
            value: incident.websiteId ? websiteName.get(incident.websiteId) ?? 'Unknown' : 'Organization-wide',
          },
        ],
      });
    }

    for (const finding of openFindingsAt(snapshot.findings, now)) {
      if (finding.severity !== EventSeverity.CRITICAL && finding.severity !== EventSeverity.HIGH) {
        continue;
      }
      recommendations.push({
        id: `finding-${finding.id}`,
        category: 'api_finding',
        priority: finding.severity === EventSeverity.CRITICAL ? 'CRITICAL' : 'HIGH',
        riskLevel: finding.severity,
        title: `Review ${SEVERITY_LABELS[finding.severity].toLowerCase()} API finding: ${finding.title}`,
        businessReason:
          'An unresolved API security finding may expose sensitive business functionality or data flows.',
        action:
          'Validate the finding, apply the documented remediation, and record the outcome in API Security.',
        assetType: 'finding',
        assetId: finding.id,
        assetName: finding.title,
        owner: 'Application Security',
        status: 'OPEN',
        evidence: [
          { label: 'Finding type', value: finding.type },
          { label: 'Occurrences', value: String(finding.occurrenceCount) },
          { label: 'First seen', value: finding.firstSeenAt.toISOString() },
          {
            label: 'Website',
            value: finding.websiteId ? websiteName.get(finding.websiteId) ?? 'Unknown' : 'Organization-wide',
          },
        ],
      });
    }

    for (const control of snapshot.controls) {
      if (
        control.status !== ComplianceControlStatus.NON_COMPLIANT &&
        control.status !== ComplianceControlStatus.NEEDS_REVIEW
      ) {
        continue;
      }
      recommendations.push({
        id: `compliance-${control.id}`,
        category: 'compliance_gap',
        priority: control.status === ComplianceControlStatus.NON_COMPLIANT ? 'HIGH' : 'MEDIUM',
        riskLevel:
          control.status === ComplianceControlStatus.NON_COMPLIANT
            ? EventSeverity.HIGH
            : EventSeverity.MEDIUM,
        title: `${FRAMEWORK_LABELS[control.framework]} ${control.code}: ${control.title}`,
        businessReason:
          'An unresolved control gap can affect audit readiness and the organization\'s ability to evidence compliance.',
        action:
          'Assign an owner, remediate the gap, and attach supporting evidence with a review date.',
        assetType: 'compliance',
        assetId: control.id,
        assetName: `${FRAMEWORK_LABELS[control.framework]} ${control.code}`,
        owner: control.ownerName || 'Compliance Owner',
        status: 'OPEN',
        evidence: [
          { label: 'Framework', value: FRAMEWORK_LABELS[control.framework] },
          { label: 'Status', value: control.status },
          { label: 'Evidence', value: control.evidenceUrl ? 'Linked' : 'Missing' },
        ],
      });
    }

    const soon = now.getTime() + 30 * 24 * 60 * 60 * 1000;
    for (const certificate of snapshot.certificates) {
      const expired =
        certificate.status === 'EXPIRED' || certificate.expiresAt.getTime() <= now.getTime();
      const expiring = !expired && certificate.expiresAt.getTime() <= soon;
      if (!expired && !expiring) continue;
      recommendations.push({
        id: `certificate-${certificate.id}`,
        category: 'certificate',
        priority: expired ? 'HIGH' : 'MEDIUM',
        riskLevel: expired ? EventSeverity.HIGH : EventSeverity.MEDIUM,
        title: `${expired ? 'Renew expired' : 'Review expiring'} TLS certificate for ${websiteName.get(certificate.websiteId) ?? 'website'}`,
        businessReason:
          'An expired or expiring certificate can interrupt secure access to the affected website.',
        action:
          'Renew or replace the certificate and confirm the new certificate is active.',
        assetType: 'certificate',
        assetId: certificate.id,
        assetName: websiteDomain.get(certificate.websiteId) ?? certificate.websiteId,
        owner: 'Security Operations',
        status: 'OPEN',
        evidence: [
          { label: 'Issuer', value: certificate.issuer },
          { label: 'Expires', value: certificate.expiresAt.toISOString() },
          { label: 'Status', value: certificate.status },
        ],
      });
    }

    if (config.issues === 0 && snapshot.websites.length > 0) {
      // No synthetic recommendation when configuration is clean.
    }

    const order: Record<Recommendation['priority'], number> = {
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 2,
      LOW: 3,
    };
    return recommendations.sort(
      (left, right) =>
        order[left.priority] - order[right.priority] || left.title.localeCompare(right.title),
    );
  }

  private async generateRisk(
    snapshot: Snapshot,
    from: Date,
    to: Date,
    previousFrom: Date,
    previousTo: Date,
  ): Promise<RiskScoreResult> {
    const currentInputs = this.buildScoreInputs(snapshot, to, from, to);
    const previousInputs = this.buildScoreInputs(snapshot, previousTo, previousFrom, previousTo);
    const current = buildScore(currentInputs);
    const previous = buildScore(previousInputs);
    const { direction, delta } = riskFactors(current, previous.score);
    const grade = current.score === null ? null : scoreGrade(current.score);

    const factorsIncreasingRisk = current.factors
      .filter((factor) => factor.score !== null && factor.score < 70)
      .sort((left, right) => (left.score as number) - (right.score as number));
    const factorsReducingRisk = current.factors
      .filter((factor) => factor.score !== null && factor.score >= 80)
      .sort((left, right) => (right.score as number) - (left.score as number));

    return {
      available: current.available,
      score: current.score,
      grade: grade?.grade ?? null,
      riskLevel: grade?.riskLevel ?? null,
      formula:
        'Score = weighted average of six factor scores (100 = strongest posture). ' +
        'Factor weights: incidents 25, findings 20, protection 20, compliance 15, configuration 10, resolution 10. ' +
        'Weights are redistributed across factors that have data. A factor without underlying data is excluded and lowers data completeness.',
      weights: { ...FACTOR_WEIGHTS },
      factors: current.factors,
      dataCompleteness: current.dataCompleteness,
      previous: {
        score: previous.score,
        from: previousFrom.toISOString(),
        to: previousTo.toISOString(),
        delta,
      },
      direction,
      factorsIncreasingRisk,
      factorsReducingRisk,
      dataFreshness: snapshot.latestDataAt ? snapshot.latestDataAt.toISOString() : null,
      generatedAt: new Date().toISOString(),
      limitations: [
        'Protection and configuration factors use the current website configuration; historical configuration snapshots are not stored.',
        'Compliance status reflects organization-recorded control status only and does not certify a framework.',
        'An unavailable factor is excluded from the score and is not treated as a zero.',
      ],
    };
  }

  // ----------------------------------------------------------------- overview

  async overview(access: OrganizationAccess, auth: AuthContext, query: ExecutiveRange) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const snapshot = await this.loadSnapshot(tx, access.organizationId, to, query.websiteId);
      if (query.environment) {
        snapshot.websites = snapshot.websites.filter(
          (website) => website.environment === query.environment,
        );
        const ids = new Set(snapshot.websites.map((website) => website.id));
        snapshot.incidents = snapshot.incidents.filter(
          (incident) => !incident.websiteId || ids.has(incident.websiteId),
        );
        snapshot.findings = snapshot.findings.filter(
          (finding) => !finding.websiteId || ids.has(finding.websiteId),
        );
        snapshot.certificates = snapshot.certificates.filter((certificate) =>
          ids.has(certificate.websiteId),
        );
      }

      const previousTo = new Date(from.getTime() - 1);
      const previousFrom = new Date(previousTo.getTime() - (to.getTime() - from.getTime()));
      const risk = await this.generateRisk(snapshot, from, to, previousFrom, previousTo);
      const compliance = summarizeCompliance(snapshot.controls, to);
      const recommendations = this.recommendationUniverse(snapshot, to);

      const now = to;
      const activeIncidents = snapshot.incidents.filter(
        (incident) =>
          OPEN_STATUSES.includes(incident.status) &&
          incident.detectedAt.getTime() <= now.getTime(),
      );
      const openFindings = openFindingsAt(snapshot.findings, now);
      const protectedWebsites = snapshot.websites.filter(isGatewayVerified);
      const apiCoverage =
        snapshot.endpointTotal === 0
          ? null
          : round((snapshot.endpointRateLimited / snapshot.endpointTotal) * 100, 1);
      const policyCoverage =
        snapshot.productionWebsites === 0
          ? null
          : round((snapshot.productionEnforced / snapshot.productionWebsites) * 100, 1);
      const assessment = summarizeCompliance(snapshot.controls, to);
      const complianceScore =
        assessment.totals.assessed === 0
          ? null
          : round(
              ((assessment.totals.compliant + assessment.totals.partiallyCompliant * 0.5) /
                assessment.totals.total) *
                100,
              1,
            );

      const period = { from: from.toISOString(), to: to.toISOString() };
      const freshness = snapshot.latestDataAt ? snapshot.latestDataAt.toISOString() : null;

      const criticalRisks = activeIncidents.filter(
        (incident) => incident.severity === EventSeverity.CRITICAL,
      ).length;
      const criticalFindings = openFindings.filter(
        (finding) => finding.severity === EventSeverity.CRITICAL,
      ).length;

      const kpis: Kpi[] = [
        {
          key: 'security_score',
          label: 'Overall Security Score',
          display: risk.score === null ? 'Insufficient Data' : `${risk.score.toFixed(1)} / 100`,
          value: risk.score,
          unit: 'score',
          available: risk.available,
          status:
            risk.score === null
              ? 'unknown'
              : risk.score >= 80
                ? 'good'
                : risk.score >= 55
                  ? 'warning'
                  : 'critical',
          detail:
            risk.score === null
              ? 'Not enough stored security data to calculate a score.'
              : `${risk.riskLevel} risk posture (grade ${risk.grade}). ${risk.direction === 'unknown' ? 'No previous-period comparison is available.' : `Trend is ${risk.direction} by ${Math.abs(risk.previous.delta ?? 0).toFixed(1)} points.`}`,
          evidence: [
            { label: 'Data completeness', value: `${risk.dataCompleteness}% of factor weight` },
            { label: 'Previous period score', value: risk.previous.score === null ? 'Not available' : String(risk.previous.score) },
            { label: 'Formula', value: 'Weighted six-factor model (see Risk & Posture)' },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'risk',
        },
        {
          key: 'critical_risks',
          label: 'Critical Security Risks',
          display: String(criticalRisks + criticalFindings),
          value: criticalRisks + criticalFindings,
          unit: 'count',
          available: true,
          status: criticalRisks + criticalFindings > 0 ? 'critical' : 'good',
          detail: `${criticalRisks} active critical incident(s) and ${criticalFindings} open critical API finding(s).`,
          evidence: [
            { label: 'Active critical incidents', value: String(criticalRisks) },
            { label: 'Open critical findings', value: String(criticalFindings) },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'incidents',
        },
        {
          key: 'active_incidents',
          label: 'Active Security Incidents',
          display: String(activeIncidents.length),
          value: activeIncidents.length,
          unit: 'count',
          available: true,
          status: activeIncidents.length > 0 ? 'warning' : 'good',
          detail: `${activeIncidents.filter((i) => i.severity === EventSeverity.HIGH).length} high-severity incident(s) among the active set.`,
          evidence: [
            { label: 'Open', value: String(activeIncidents.filter((i) => i.status === IncidentStatus.OPEN).length) },
            { label: 'Investigating', value: String(activeIncidents.filter((i) => i.status === IncidentStatus.INVESTIGATING).length) },
            { label: 'Contained', value: String(activeIncidents.filter((i) => i.status === IncidentStatus.CONTAINED).length) },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'incidents',
        },
        {
          key: 'protected_websites',
          label: 'Protected Websites',
          display: `${protectedWebsites.length} / ${snapshot.websites.length}`,
          value: protectedWebsites.length,
          unit: 'websites',
          available: snapshot.websites.length > 0,
          status:
            snapshot.websites.length === 0
              ? 'unknown'
              : protectedWebsites.length === snapshot.websites.length
                ? 'good'
                : protectedWebsites.length > 0
                  ? 'warning'
                  : 'critical',
          detail:
            snapshot.websites.length === 0
              ? 'No websites are registered.'
              : `${snapshot.websites.length - protectedWebsites.length} website(s) are not gateway-verified.`,
          evidence: [
            { label: 'Verified gateway routing', value: String(protectedWebsites.length) },
            { label: 'Total websites', value: String(snapshot.websites.length) },
            { label: 'Production websites', value: String(snapshot.productionWebsites) },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'websites',
        },
        {
          key: 'api_protection',
          label: 'API Protection Coverage',
          display: apiCoverage === null ? 'Insufficient Data' : `${apiCoverage}%`,
          value: apiCoverage,
          unit: 'percent',
          available: apiCoverage !== null,
          status:
            apiCoverage === null
              ? 'unknown'
              : apiCoverage >= 80
                ? 'good'
                : apiCoverage >= 50
                  ? 'warning'
                  : 'critical',
          detail:
            apiCoverage === null
              ? 'No API endpoints are registered.'
              : `${snapshot.endpointRateLimited} of ${snapshot.endpointTotal} endpoint(s) have rate limiting enabled.`,
          evidence: [
            { label: 'Endpoints with rate limiting', value: String(snapshot.endpointRateLimited) },
            { label: 'Total endpoints', value: String(snapshot.endpointTotal) },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'api-security',
        },
        {
          key: 'compliance_posture',
          label: 'Compliance Posture',
          display:
            complianceScore === null ? 'Insufficient Data' : `${complianceScore}%`,
          value: complianceScore,
          unit: 'percent',
          available: complianceScore !== null,
          status:
            complianceScore === null
              ? 'unknown'
              : complianceScore >= 80
                ? 'good'
                : complianceScore >= 50
                  ? 'warning'
                  : 'critical',
          detail:
            complianceScore === null
              ? 'No compliance controls have been initialized.'
              : `${compliance.totals.compliant} compliant and ${compliance.totals.partiallyCompliant} partially compliant of ${compliance.totals.total} tracked control(s).`,
          evidence: [
            { label: 'Compliant', value: String(compliance.totals.compliant) },
            { label: 'Partially compliant', value: String(compliance.totals.partiallyCompliant) },
            { label: 'Non-compliant', value: String(compliance.totals.nonCompliant) },
            { label: 'Controls not assessed', value: String(compliance.totals.notAssessed) },
          ],
          period,
          lastUpdated: compliance.totals.lastUpdatedAt,
          drillDown: 'compliance',
        },
        {
          key: 'high_risk_findings',
          label: 'Unresolved High-Risk Findings',
          display: String(
            openFindings.filter(
              (finding) =>
                finding.severity === EventSeverity.CRITICAL ||
                finding.severity === EventSeverity.HIGH,
            ).length,
          ),
          value: openFindings.filter(
            (finding) =>
              finding.severity === EventSeverity.CRITICAL || finding.severity === EventSeverity.HIGH,
          ).length,
          unit: 'count',
          available: true,
          status:
            openFindings.filter(
              (finding) =>
                finding.severity === EventSeverity.CRITICAL || finding.severity === EventSeverity.HIGH,
            ).length > 0
              ? 'warning'
              : 'good',
          detail: `${openFindings.length} open API finding(s) in total, including medium and low severity.`,
          evidence: [
            { label: 'Open critical', value: String(countSeverity(openFindings).critical) },
            { label: 'Open high', value: String(countSeverity(openFindings).high) },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'api-security',
        },
        {
          key: 'policy_compliance',
          label: 'Security Policy Compliance',
          display: policyCoverage === null ? 'Insufficient Data' : `${policyCoverage}%`,
          value: policyCoverage,
          unit: 'percent',
          available: policyCoverage !== null,
          status:
            policyCoverage === null
              ? 'unknown'
              : policyCoverage >= 80
                ? 'good'
                : policyCoverage >= 50
                  ? 'warning'
                  : 'critical',
          detail:
            policyCoverage === null
              ? 'No production websites are registered.'
              : `${snapshot.productionEnforced} of ${snapshot.productionWebsites} production website(s) have an enabled ENFORCE policy assignment.`,
          evidence: [
            { label: 'Production sites enforced', value: String(snapshot.productionEnforced) },
            { label: 'Production sites', value: String(snapshot.productionWebsites) },
          ],
          period,
          lastUpdated: freshness,
          drillDown: 'policies',
        },
      ];

      return {
        generatedAt: new Date().toISOString(),
        dataFreshness: freshness,
        scope: {
          organizationId: access.organizationId,
          websiteId: query.websiteId ?? null,
          environment: query.environment ?? null,
          from: from.toISOString(),
          to: to.toISOString(),
        },
        securityScore: {
          available: risk.available,
          score: risk.score,
          grade: risk.grade,
          riskLevel: risk.riskLevel,
          previousScore: risk.previous.score,
          delta: risk.previous.delta,
          direction: risk.direction,
          dataCompleteness: risk.dataCompleteness,
        },
        kpis,
        recommendations: {
          total: recommendations.length,
          top: recommendations.slice(0, 5),
        },
        compliance: {
          totals: compliance.totals,
          frameworks: compliance.frameworks,
        },
        note:
          'Every metric is derived from stored ShieldX data for this organization. ' +
          'Missing data is shown as Insufficient Data rather than estimated.',
      };
    });
  }

  // --------------------------------------------------------------- risk score

  async riskScore(access: OrganizationAccess, auth: AuthContext, query: ExecutiveRange) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const snapshot = await this.loadSnapshot(tx, access.organizationId, to, query.websiteId);
      const previousTo = new Date(from.getTime() - 1);
      const previousFrom = new Date(previousTo.getTime() - (to.getTime() - from.getTime()));
      const risk = await this.generateRisk(snapshot, from, to, previousFrom, previousTo);
      const recommendations = this.recommendationUniverse(snapshot, to);
      return {
        ...risk,
        recommendations: recommendations.slice(0, 12),
        period: { from: from.toISOString(), to: to.toISOString() },
        note:
          'The score is computed from stored incidents, API findings, website verification state, ' +
          'compliance controls, configuration state and incident resolution time. It is not a certification.',
      };
    });
  }

  // ----------------------------------------------------------- business impact

  private describeIncident(
    incident: IncidentRow,
    snapshot: Snapshot,
  ): Record<string, unknown> {
    const website = incident.websiteId
      ? snapshot.websites.find((row) => row.id === incident.websiteId)
      : null;
    const name = website?.name ?? 'Organization-wide';
    const durationHours = incident.resolvedAt
      ? round((incident.resolvedAt.getTime() - incident.detectedAt.getTime()) / 3600000, 1)
      : null;

    const potential =
      incident.severity === EventSeverity.CRITICAL
        ? 'Potential disruption to the affected service, with possible exposure of business functionality. Impact has not been confirmed by evidence in this view.'
        : incident.severity === EventSeverity.HIGH
          ? 'Potential risk to service availability or account integrity if the activity is confirmed. Impact has not been confirmed.'
          : 'Potentially limited operational impact. Investigation determines whether the activity is malicious.';

    const operational = incident.resolvedAt
      ? `The incident was marked resolved after ${durationHours} hours. No ongoing operational impact is recorded.`
      : incident.status === IncidentStatus.CONTAINED
        ? 'The incident is contained. Some operational follow-up may still be required.'
        : 'The incident is still active. Operational impact should be confirmed with the responsible team.';

    return {
      id: incident.id,
      title: incident.title,
      websiteId: incident.websiteId,
      websiteName: name,
      domain: website?.domain ?? null,
      environment: website?.environment ?? null,
      severity: incident.severity,
      severityLabel: SEVERITY_LABELS[incident.severity],
      status: incident.status,
      statusLabel: STATUS_LABELS[incident.status],
      detectedAt: incident.detectedAt.toISOString(),
      containedAt: incident.containedAt ? incident.containedAt.toISOString() : null,
      resolvedAt: incident.resolvedAt ? incident.resolvedAt.toISOString() : null,
      durationHours,
      executiveSummary: `${incident.title}. Detected ${incident.detectedAt.toISOString()}. Current status: ${STATUS_LABELS[incident.status]}.`,
      potentialBusinessImpact: potential,
      operationalImpact: operational,
      customerImpact:
        'Customer data exposure or financial loss is not asserted unless confirmed by recorded evidence. Review the investigation timeline before external communication.',
      investigationStatus: STATUS_LABELS[incident.status],
      resolutionStatus: incident.resolvedAt
        ? `Resolved ${incident.resolvedAt.toISOString()}`
        : 'Not resolved',
      recommendedNextSteps: incident.resolvedAt
        ? [
            'Record the root cause and lessons learned in the incident timeline.',
            'Confirm that the remediation is reflected in current protection settings.',
          ]
        : [
            'Confirm an accountable owner and current investigation status.',
            'Contain the activity and record actions in the incident timeline.',
            'Communicate confirmed impact only after evidence is reviewed.',
          ],
      recommendedActions: incident.resolvedAt
        ? ['Close the loop with a short post-incident summary.']
        : [
            'Assign an owner if the incident is unassigned.',
            'Contain affected assets and verify gateway protection.',
            'Record containment and resolution in the timeline.',
          ],
      evidence: [
        { label: 'Detected', value: incident.detectedAt.toISOString() },
        {
          label: 'Assigned',
          value: incident.assignedToId ? 'Assigned' : 'Unassigned',
        },
        {
          label: 'Website',
          value: website ? `${website.name} (${website.domain})` : 'Organization-wide',
        },
      ],
    };
  }

  async businessImpact(access: OrganizationAccess, auth: AuthContext, query: ExecutiveIncidentQuery) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const snapshot = await this.loadSnapshot(tx, access.organizationId, to, query.websiteId);
      const where = {
        organizationId: access.organizationId,
        detectedAt: { gte: from, lte: to },
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.status ? { status: query.status } : {}),
      };
      const [items, total] = await Promise.all([
        tx.incident.findMany({
          where,
          orderBy: [{ severity: 'asc' }, { detectedAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
          select: {
            id: true,
            title: true,
            description: true,
            severity: true,
            status: true,
            websiteId: true,
            assignedToId: true,
            detectedAt: true,
            containedAt: true,
            resolvedAt: true,
            updatedAt: true,
          },
        }),
        tx.incident.count({ where }),
      ]);

      const severityRank = new Map(SEVERITY_ORDER.map((severity, index) => [severity, index]));
      const ordered = [...(items as IncidentRow[])].sort(
        (left, right) =>
          (severityRank.get(left.severity) ?? 9) - (severityRank.get(right.severity) ?? 9) ||
          right.detectedAt.getTime() - left.detectedAt.getTime(),
      );

      return {
        generatedAt: new Date().toISOString(),
        period: { from: from.toISOString(), to: to.toISOString() },
        total,
        limit: query.limit,
        offset: query.offset,
        items: ordered.map((incident) => this.describeIncident(incident, snapshot)),
        note:
          'Business impact is derived from recorded incident status and affected assets. ' +
          'Financial loss, data exposure and breach claims require verified evidence and are not inferred.',
      };
    });
  }

  // --------------------------------------------------------------- incidents

  async incidents(access: OrganizationAccess, auth: AuthContext, query: ExecutiveIncidentQuery) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const snapshot = await this.loadSnapshot(tx, access.organizationId, to, query.websiteId);
      const where: Prisma.IncidentWhereInput = {
        organizationId: access.organizationId,
        detectedAt: { gte: from, lte: to },
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.status ? { status: query.status } : {}),
      };
      const [items, total, severityGroups, statusGroups, resolvedInPeriod] = await Promise.all([
        tx.incident.findMany({
          where,
          orderBy: { detectedAt: 'desc' },
          take: query.limit,
          skip: query.offset,
          select: {
            id: true,
            title: true,
            description: true,
            severity: true,
            status: true,
            websiteId: true,
            assignedToId: true,
            detectedAt: true,
            containedAt: true,
            resolvedAt: true,
            updatedAt: true,
          },
        }),
        tx.incident.count({ where }),
        tx.incident.groupBy({
          by: ['severity'],
          where: { organizationId: access.organizationId, detectedAt: { gte: from, lte: to } },
          _count: { _all: true },
        }),
        tx.incident.groupBy({
          by: ['status'],
          where: { organizationId: access.organizationId, detectedAt: { gte: from, lte: to } },
          _count: { _all: true },
        }),
        tx.incident.findMany({
          where: {
            organizationId: access.organizationId,
            resolvedAt: { gte: from, lte: to },
            ...(query.websiteId ? { websiteId: query.websiteId } : {}),
          },
          select: { detectedAt: true, resolvedAt: true },
        }),
      ]);

      const resolutionHours =
        resolvedInPeriod.length === 0
          ? null
          : round(
              resolvedInPeriod.reduce(
                (sum, incident) =>
                  sum +
                  ((incident.resolvedAt as Date).getTime() - incident.detectedAt.getTime()),
                0,
              ) /
                resolvedInPeriod.length /
                3600000,
              1,
            );

      const severityCounts: Record<string, number> = {};
      for (const group of severityGroups) {
        severityCounts[group.severity] = group._count._all;
      }
      const statusCounts: Record<string, number> = {};
      for (const group of statusGroups) {
        statusCounts[group.status] = group._count._all;
      }

      const attention = items
        .filter(
          (incident) =>
            OPEN_STATUSES.includes(incident.status) &&
            (incident.severity === EventSeverity.CRITICAL ||
              incident.severity === EventSeverity.HIGH ||
              incident.detectedAt.getTime() <
                to.getTime() - 48 * 60 * 60 * 1000),
        )
        .map((incident) => this.describeIncident(incident as IncidentRow, snapshot));

      return {
        generatedAt: new Date().toISOString(),
        period: { from: from.toISOString(), to: to.toISOString() },
        summary: {
          critical: severityCounts[EventSeverity.CRITICAL] ?? 0,
          high: severityCounts[EventSeverity.HIGH] ?? 0,
          open: statusCounts[IncidentStatus.OPEN] ?? 0,
          investigating: statusCounts[IncidentStatus.INVESTIGATING] ?? 0,
          contained: statusCounts[IncidentStatus.CONTAINED] ?? 0,
          resolved: statusCounts[IncidentStatus.RESOLVED] ?? 0,
          resolvedInPeriod: resolvedInPeriod.length,
          averageResolutionHours: resolutionHours,
          attentionNeeded: attention.length,
        },
        severityCounts,
        statusCounts,
        attention,
        total,
        limit: query.limit,
        offset: query.offset,
        items: (items as IncidentRow[]).map((incident) =>
          this.describeIncident(incident, snapshot),
        ),
      };
    });
  }

  async incidentDetail(
    access: OrganizationAccess,
    auth: AuthContext,
    incidentId: string,
  ) {
    assertValidId(incidentId);
    return this.run(access, auth, async (tx) => {
      const incident = await tx.incident.findFirst({
        where: { id: incidentId, organizationId: access.organizationId },
        select: {
          id: true,
          title: true,
          description: true,
          severity: true,
          status: true,
          websiteId: true,
          assignedToId: true,
          detectedAt: true,
          containedAt: true,
          resolvedAt: true,
          updatedAt: true,
        },
      });
      present(incident, 'Incident not found');
      const snapshot = await this.loadSnapshot(
        tx,
        access.organizationId,
        new Date(),
        incident.websiteId ?? undefined,
      );
      const timeline = await tx.incidentEvent.findMany({
        where: { incidentId, organizationId: access.organizationId },
        orderBy: { createdAt: 'asc' },
        select: { id: true, type: true, message: true, createdAt: true, actorId: true },
      });
      const described = this.describeIncident(incident as IncidentRow, snapshot);
      return {
        ...described,
        description: incident.description,
        timeline: timeline.map((event) => ({
          id: event.id,
          type: event.type,
          message: event.message,
          createdAt: event.createdAt.toISOString(),
          actor: event.actorId ? 'Team member' : 'System',
        })),
        dataFreshness: snapshot.latestDataAt ? snapshot.latestDataAt.toISOString() : null,
      };
    });
  }

  // ------------------------------------------------------------------- trends

  private bucketUnit(from: Date, to: Date): { unit: 'hour' | 'day' | 'week'; stepMs: number } {
    const hours = (to.getTime() - from.getTime()) / 3600000;
    if (hours <= 26) return { unit: 'hour', stepMs: 3600000 };
    if (hours <= 24 * 31) return { unit: 'day', stepMs: 24 * 3600000 };
    return { unit: 'week', stepMs: 7 * 24 * 3600000 };
  }

  private alignBucket(date: Date, unit: 'hour' | 'day' | 'week'): Date {
    const copy = new Date(date);
    copy.setUTCMinutes(0, 0, 0);
    if (unit !== 'hour') {
      copy.setUTCHours(0, 0, 0, 0);
    }
    if (unit === 'week') {
      const day = copy.getUTCDay();
      const diff = day === 0 ? 6 : day - 1;
      copy.setUTCDate(copy.getUTCDate() - diff);
    }
    return copy;
  }

  async trends(access: OrganizationAccess, auth: AuthContext, query: ExecutiveRange) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const snapshot = await this.loadSnapshot(tx, access.organizationId, to, query.websiteId);
      const { unit, stepMs } = this.bucketUnit(from, to);
      const firstBucket = this.alignBucket(from, unit);
      const buckets: Date[] = [];
      for (let cursor = firstBucket.getTime(); cursor <= to.getTime(); cursor += stepMs) {
        buckets.push(new Date(cursor));
      }
      if (buckets.length === 0) buckets.push(firstBucket);
      const index = new Map<number, number>();
      buckets.forEach((bucket, position) => index.set(bucket.getTime(), position));

      const eventRows = await tx.$queryRaw<
        Array<{ bucket: Date; action: string; count: bigint }>
      >(Prisma.sql`
        SELECT date_trunc(${unit}, "occurredAt") AS bucket,
               "action"::text AS action,
               COUNT(*)::bigint AS count
        FROM "security_events"
        WHERE "organizationId" = ${access.organizationId}::uuid
          AND "occurredAt" >= ${from}
          AND "occurredAt" <= ${to}
          ${query.websiteId ? Prisma.sql`AND "websiteId" = ${query.websiteId}::uuid` : Prisma.empty}
        GROUP BY 1, 2
        ORDER BY 1
      `);

      const events = buckets.map(() => ({
        attacks: 0,
        blocked: 0,
        allowed: 0,
        challenged: 0,
        total: 0,
      }));
      for (const row of eventRows) {
        const position = index.get(this.alignBucket(new Date(row.bucket), unit).getTime());
        if (position === undefined) continue;
        const target = events[position];
        if (!target) continue;
        const count = Number(row.count);
        target.total += count;
        if (row.action === 'BLOCK') {
          target.blocked += count;
          target.attacks += count;
        } else if (row.action === 'CHALLENGE') {
          target.challenged += count;
          target.attacks += count;
        } else {
          target.allowed += count;
        }
      }

      const incidentBuckets = buckets.map((bucket) => {
        const end = new Date(Math.min(bucket.getTime() + stepMs, to.getTime()));
        const detected = snapshot.incidents.filter(
          (incident) =>
            incident.detectedAt.getTime() >= bucket.getTime() &&
            incident.detectedAt.getTime() < end.getTime(),
        );
        const resolved = snapshot.incidents.filter(
          (incident) =>
            incident.resolvedAt !== null &&
            incident.resolvedAt.getTime() >= bucket.getTime() &&
            incident.resolvedAt.getTime() < end.getTime(),
        );
        return {
          critical: detected.filter((i) => i.severity === EventSeverity.CRITICAL).length,
          high: detected.filter((i) => i.severity === EventSeverity.HIGH).length,
          medium: detected.filter((i) => i.severity === EventSeverity.MEDIUM).length,
          low: detected.filter((i) => i.severity === EventSeverity.LOW).length,
          detected: detected.length,
          resolved: resolved.length,
          averageResolutionHours:
            resolved.length === 0
              ? null
              : round(
                  resolved.reduce(
                    (sum, i) =>
                      sum +
                      ((i.resolvedAt as Date).getTime() - i.detectedAt.getTime()),
                    0,
                  ) /
                    resolved.length /
                    3600000,
                  1,
                ),
        };
      });

      const series = buckets.map((bucket, position) => {
        const end = new Date(Math.min(bucket.getTime() + stepMs, to.getTime()));
        const websitesAt = snapshot.websites.filter(
          (website) => website.createdAt.getTime() <= end.getTime(),
        );
        const verifiedAt = websitesAt.filter(
          (website) =>
            isGatewayVerified(website) &&
            website.trafficVerifiedAt !== null &&
            website.trafficVerifiedAt.getTime() <= end.getTime(),
        );
        const protectionCoverage =
          websitesAt.length === 0
            ? null
            : round((verifiedAt.length / websitesAt.length) * 100, 1);
        const risk = buildScore(
          this.buildScoreInputs(snapshot, end, bucket, end),
        ).score;
        const openHighRiskFindings = openFindingsAt(snapshot.findings, end).filter(
          (finding) =>
            finding.severity === EventSeverity.CRITICAL ||
            finding.severity === EventSeverity.HIGH,
        ).length;

        const eventBucket = events[position]!;
        const incidentBucket = incidentBuckets[position]!;
        return {
          bucket: bucket.toISOString(),
          bucketEnd: end.toISOString(),
          label:
            unit === 'hour'
              ? `${bucket.toISOString().slice(0, 13)}:00Z`
              : unit === 'day'
                ? bucket.toISOString().slice(0, 10)
                : `w/c ${bucket.toISOString().slice(0, 10)}`,
          riskScore: risk,
          attacks: eventBucket.attacks,
          blockedRequests: eventBucket.blocked,
          challengedRequests: eventBucket.challenged,
          allowedRequests: eventBucket.allowed + eventBucket.challenged,
          totalRequests: eventBucket.total,
          incidents: incidentBucket,
          protectionCoverage,
          highRiskFindings: openHighRiskFindings,
          averageResolutionHours: incidentBucket.averageResolutionHours,
        };
      });

      const totalAttacks = series.reduce((sum, point) => sum + point.attacks, 0);
      const totalBlocked = series.reduce((sum, point) => sum + point.blockedRequests, 0);
      const totalAllowed = series.reduce((sum, point) => sum + point.allowedRequests, 0);

      return {
        generatedAt: new Date().toISOString(),
        period: { from: from.toISOString(), to: to.toISOString() },
        bucket: unit,
        websiteId: query.websiteId ?? null,
        series,
        totals: {
          attacks: totalAttacks,
          blockedRequests: totalBlocked,
          allowedRequests: totalAllowed,
          incidentsDetected: series.reduce((sum, point) => sum + point.incidents.detected, 0),
          incidentsResolved: series.reduce((sum, point) => sum + point.incidents.resolved, 0),
        },
        note:
          'Attacks count blocked and challenged requests recorded by the gateway. ' +
          'Allowed includes allowed and logged requests. Risk points reuse the documented six-factor model.',
      };
    });
  }

  // -------------------------------------------------------------- compliance

  async compliance(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ExecutiveComplianceQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const rows = await tx.complianceControl.findMany({
        where: {
          organizationId: access.organizationId,
          ...(query.framework ? { framework: query.framework } : {}),
        },
      });
      const summary: ComplianceSummaryResult = summarizeCompliance(rows);
      return {
        ...summary,
        frameworkLabels: FRAMEWORK_LABELS,
        note:
          'Compliance status reflects only organization-recorded controls and evidence links. ' +
          'ShieldX does not automatically certify an organization or guarantee compliance.',
      };
    });
  }

  // --------------------------------------------------------- recommendations

  async recommendations(access: OrganizationAccess, auth: AuthContext, query: ExecutiveRange) {
    const { from, to } = resolveRange(query);
    return this.run(access, auth, async (tx) => {
      const snapshot = await this.loadSnapshot(tx, access.organizationId, to, query.websiteId);
      const items = this.recommendationUniverse(snapshot, to);
      const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      for (const item of items) counts[item.priority] += 1;
      return {
        generatedAt: new Date().toISOString(),
        period: { from: from.toISOString(), to: to.toISOString() },
        total: items.length,
        countsByPriority: counts,
        items,
        note:
          'Recommendations are advisory and derived from stored gaps. ' +
          'ShieldX does not change production security configuration automatically.',
      };
    });
  }

  // ----------------------------------------------------------------- reports

  async listReports(access: OrganizationAccess, auth: AuthContext, query: ExecutiveReportQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ReportWhereInput = {
        organizationId: access.organizationId,
        executiveTemplate: { not: null },
        ...(query.template ? { executiveTemplate: query.template } : {}),
        ...(query.search ? { name: { contains: query.search, mode: 'insensitive' } } : {}),
      };
      const [items, total] = await Promise.all([
        tx.report.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: query.limit,
          skip: query.offset,
          select: {
            id: true,
            name: true,
            format: true,
            status: true,
            scope: true,
            environment: true,
            websiteId: true,
            executiveTemplate: true,
            rangeStart: true,
            rangeEnd: true,
            rowCount: true,
            generatedAt: true,
            createdAt: true,
          },
        }),
        tx.report.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async getReport(access: OrganizationAccess, auth: AuthContext, reportId: string) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const report = await tx.report.findFirst({
        where: {
          id: reportId,
          organizationId: access.organizationId,
          executiveTemplate: { not: null },
        },
      });
      present(report, 'Executive report not found');
      return report;
    });
  }

  /**
   * Builds and stores an executive report. The stored summary is a frozen
   * snapshot of the metrics at generation time, including the risk formula and
   * the evidence behind each KPI.
   */
  async createReport(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateExecutiveReportInput,
  ) {
    const to = input.rangeEnd ?? new Date();
    const from =
      input.rangeStart ??
      new Date(to.getTime() - input.days * 24 * 60 * 60 * 1000);
    if (from.getTime() > to.getTime()) {
      throw errors.validation({ message: 'rangeStart must be before rangeEnd' });
    }
    const range: ExecutiveRange = {
      from,
      to,
      days: input.days,
      websiteId: input.websiteId ?? undefined,
      environment: input.environment ?? undefined,
    };
    const [overview, impact, complianceResult, trends, recommendations] = await Promise.all([
      this.overview(access, auth, range),
      this.businessImpact(access, auth, {
        ...range,
        limit: 20,
        offset: 0,
      }),
      this.compliance(access, auth, {}),
      this.trends(access, auth, range),
      this.recommendations(access, auth, range),
    ]);

    const templateLabel = TEMPLATE_LABELS[input.template];
    const name =
      input.name?.trim() ||
      `${templateLabel} — ${from.toISOString().slice(0, 10)} to ${to.toISOString().slice(0, 10)}`;

    const kpiRows = overview.kpis.map((kpi) => ({
      kpi: kpi.label,
      value: kpi.display,
      available: String(kpi.available),
    }));
    const incidentRows = impact.items.map((incident) => ({
      title: String(incident.title),
      severity: String(incident.severityLabel),
      status: String(incident.statusLabel),
      website: String(incident.websiteName),
      detectedAt: String(incident.detectedAt),
    }));

    const summary = {
      template: input.template,
      templateLabel,
      period: { from: from.toISOString(), to: to.toISOString() },
      scope: {
        websiteId: input.websiteId ?? null,
        environment: input.environment ?? null,
      },
      securityScore: overview.securityScore,
      kpis: kpiRows,
      risk: {
        formula: 'See /executive/risk-score for the documented six-factor model.',
        note: 'Stored report keeps KPI evidence and the calculated score at generation time.',
      },
      incidents: {
        summary: impact.total,
        major: incidentRows,
      },
      businessImpact: impact.items.map((incident) => ({
        title: incident.title,
        potentialBusinessImpact: incident.potentialBusinessImpact,
        operationalImpact: incident.operationalImpact,
        customerImpact: incident.customerImpact,
      })),
      trends: {
        points: trends.series,
        bucket: trends.bucket,
      },
      compliance: {
        totals: complianceResult.totals,
        frameworks: complianceResult.frameworks,
      },
      priorities: recommendations.items.slice(0, 10),
      limitations: [
        'Business impact statements are limited to recorded incident data; financial loss and data exposure are not inferred.',
        'Compliance status reflects organization-recorded controls only and is not a certification.',
        'Historical configuration snapshots are not stored; posture trend uses available verification timestamps.',
      ],
      rows: kpiRows,
      incidentRows,
    };

    return this.run(access, auth, async (tx) => {
      const rowCount = kpiRows.length + incidentRows.length + recommendations.items.length;
      const report = await tx.report.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name,
          format: input.format,
          status: ReportStatus.READY,
          scope: input.websiteId ? ReportScope.WEBSITE : ReportScope.ORGANIZATION,
          environment: input.environment ?? null,
          executiveTemplate: input.template,
          rangeStart: from,
          rangeEnd: to,
          filters: {
            websiteId: input.websiteId ?? null,
            environment: input.environment ?? null,
            template: input.template,
          },
          summary: summary as unknown as Prisma.InputJsonValue,
          rowCount,
          generatedAt: new Date(),
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'executive.report.created',
        'report',
        report.id,
        { template: input.template, format: input.format },
      );
      return report;
    });
  }

  async deleteReport(access: OrganizationAccess, auth: AuthContext, reportId: string) {
    assertValidId(reportId);
    return this.run(access, auth, async (tx) => {
      const report = await tx.report.findFirst({
        where: {
          id: reportId,
          organizationId: access.organizationId,
          executiveTemplate: { not: null },
        },
        select: { id: true },
      });
      present(report, 'Executive report not found');
      await tx.report.delete({ where: { id: report.id } });
      await this.recordAudit(
        tx,
        access,
        auth,
        'executive.report.deleted',
        'report',
        report.id,
      );
      return { id: report.id, deleted: true };
    });
  }

  async downloadReport(
    access: OrganizationAccess,
    auth: AuthContext,
    reportId: string,
    requestedFormat?: 'csv' | 'pdf',
  ) {
    const report = await this.getReport(access, auth, reportId);
    if (report.status !== ReportStatus.READY) {
      throw errors.conflict('This report is not ready for download yet');
    }
    const format =
      requestedFormat ?? (report.format === ReportFormat.CSV ? 'csv' : 'pdf');
    const summary = (report.summary ?? {}) as {
      templateLabel?: string;
      period?: { from?: string; to?: string };
      securityScore?: {
        score?: number | null;
        grade?: string | null;
        riskLevel?: string | null;
        previousScore?: number | null;
        delta?: number | null;
        available?: boolean;
      };
      kpis?: Array<{ kpi: string; value: string }>;
      incidentRows?: Array<Record<string, string>>;
      businessImpact?: Array<{
        title: string;
        potentialBusinessImpact: string;
        operationalImpact: string;
        customerImpact: string;
      }>;
      trends?: { points?: Array<Record<string, unknown>>; bucket?: string };
      compliance?: {
        totals?: Record<string, number | string | null>;
        frameworks?: Array<Record<string, unknown>>;
      };
      priorities?: Recommendation[];
      limitations?: string[];
    };

    const score = summary.securityScore;
    const periodText =
      summary.period?.from && summary.period?.to
        ? `${summary.period.from} to ${summary.period.to}`
        : `${report.rangeStart.toISOString()} to ${report.rangeEnd.toISOString()}`;

    if (format === 'csv') {
      const rows: Array<Array<string | number>> = [];
      rows.push(['Executive report', report.name]);
      rows.push(['Template', summary.templateLabel ?? report.executiveTemplate ?? '']);
      rows.push(['Period', periodText]);
      rows.push([]);
      rows.push(['Overall security score', score?.score ?? 'Insufficient Data']);
      rows.push(['Risk level', score?.riskLevel ?? 'Not available']);
      rows.push(['Previous period score', score?.previousScore ?? 'Not available']);
      rows.push(['Score change', score?.delta ?? 'Not available']);
      rows.push([]);
      rows.push(['KPI', 'Value']);
      for (const kpi of summary.kpis ?? []) {
        rows.push([kpi.kpi, kpi.value]);
      }
      rows.push([]);
      rows.push(['Compliance totals', 'Value']);
      for (const [key, value] of Object.entries(summary.compliance?.totals ?? {})) {
        rows.push([key, value ?? 'Not available']);
      }
      rows.push([]);
      rows.push(['Priority', 'Risk', 'Recommendation', 'Owner', 'Status']);
      for (const item of summary.priorities ?? []) {
        rows.push([item.priority, item.riskLevel, item.title, item.owner, item.status]);
      }
      rows.push([]);
      rows.push(['Incident', 'Severity', 'Status', 'Website', 'Detected']);
      for (const incident of summary.incidentRows ?? []) {
        rows.push([
          incident.title ?? '',
          incident.severity ?? '',
          incident.status ?? '',
          incident.website ?? '',
          incident.detectedAt ?? '',
        ]);
      }
      rows.push([]);
      rows.push(['Business impact']);
      for (const impact of summary.businessImpact ?? []) {
        rows.push([impact.title, impact.potentialBusinessImpact]);
      }
      const csv = rows
        .map((row) =>
          row
            .map((cell) => {
              const value = String(cell ?? '');
              return /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
            })
            .join(','),
        )
        .join('\r\n');
      return {
        filename: this.reportFilename(report.name, report.id, 'csv'),
        contentType: 'text/csv; charset=utf-8',
        body: Buffer.from(`\uFEFF${csv}`, 'utf8'),
      };
    }

    const lines: string[] = [];
    lines.push(`Report: ${report.name}`);
    lines.push(`Period: ${periodText}`);
    lines.push('');
    lines.push('Overall security score');
    lines.push(
      score?.available && score?.score !== null && score?.score !== undefined
        ? `${score.score} / 100 (grade ${score.grade ?? 'n/a'}, ${score.riskLevel ?? 'n/a'} risk)`
        : 'Insufficient Data',
    );
    lines.push(
      `Previous period: ${score?.previousScore ?? 'Not available'} · Change: ${score?.delta ?? 'Not available'}`,
    );
    lines.push('');
    lines.push('Key performance indicators');
    for (const kpi of summary.kpis ?? []) {
      lines.push(`- ${kpi.kpi}: ${kpi.value}`);
    }
    lines.push('');
    lines.push('Compliance status');
    const totals = summary.compliance?.totals ?? {};
    lines.push(
      `Controls: ${totals.total ?? 0} total · ${totals.compliant ?? 0} compliant · ` +
        `${totals.partiallyCompliant ?? 0} partial · ${totals.nonCompliant ?? 0} non-compliant · ` +
        `${totals.notAssessed ?? 0} not assessed`,
    );
    lines.push('ShieldX does not certify a framework or guarantee compliance.');
    lines.push('');
    lines.push('Recommended priorities');
    for (const item of summary.priorities ?? []) {
      lines.push(`- [${item.priority}] ${item.title} (owner: ${item.owner})`);
    }
    lines.push('');
    lines.push('Major incidents');
    for (const incident of summary.incidentRows ?? []) {
      lines.push(
        `- ${incident.title ?? 'Incident'} · ${incident.severity ?? ''} · ${incident.status ?? ''} · ${incident.website ?? ''}`,
      );
    }
    lines.push('');
    lines.push('Business impact');
    for (const impact of summary.businessImpact ?? []) {
      lines.push(`- ${impact.title}: ${impact.potentialBusinessImpact}`);
    }
    lines.push('');
    lines.push('Data limitations');
    for (const limitation of summary.limitations ?? []) {
      lines.push(`- ${limitation}`);
    }
    lines.push('');
    lines.push(`Generated: ${report.generatedAt?.toISOString() ?? new Date().toISOString()}`);

    return {
      filename: this.reportFilename(report.name, report.id, 'pdf'),
      contentType: 'application/pdf',
      body: buildPdf({ title: report.name, lines }),
    };
  }

  private reportFilename(name: string, reportId: string, extension: string): string {
    const slug = name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 60);
    return `${slug || 'executive-report'}-${reportId.slice(0, 8)}.${extension}`;
  }
}
