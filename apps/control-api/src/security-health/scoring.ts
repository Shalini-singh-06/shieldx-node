import {
  ApiSchemaStatus,
  ComplianceControlStatus,
  EnvironmentType,
  EventSeverity,
  IntegrationStatus,
  SecurityPosture,
  SecurityScoreCategoryKey,
  SecurityScoreFactorStatus,
  SecurityScoreStatus,
  type ApiFindingStatus,
  type ApiPolicyMode,
  type IncidentStatus,
  type PolicyMode,
  type ProxyStatus,
} from '@shieldx/database';

/**
 * Security Health Score methodology version. Bump this whenever a measurable
 * rule, weight interpretation or evidence threshold changes so stored snapshots
 * remain explainable.
 */
export const SCORING_VERSION = '1.0.0';

export const CATEGORY_LABELS: Record<SecurityScoreCategoryKey, string> = {
  [SecurityScoreCategoryKey.WEBSITE_PROTECTION]: 'Website Protection',
  [SecurityScoreCategoryKey.API_SECURITY]: 'API Security',
  [SecurityScoreCategoryKey.CLOUD_COMPLIANCE]: 'Cloud Compliance',
  [SecurityScoreCategoryKey.INCIDENT_MANAGEMENT]: 'Incident Management',
};

export const DEFAULT_CATEGORY_WEIGHTS: Record<SecurityScoreCategoryKey, number> = {
  [SecurityScoreCategoryKey.WEBSITE_PROTECTION]: 35,
  [SecurityScoreCategoryKey.API_SECURITY]: 30,
  [SecurityScoreCategoryKey.CLOUD_COMPLIANCE]: 20,
  [SecurityScoreCategoryKey.INCIDENT_MANAGEMENT]: 15,
};

export const POSTURE_LABELS: Record<SecurityPosture, string> = {
  [SecurityPosture.EXCELLENT]: 'Excellent',
  [SecurityPosture.GOOD]: 'Good',
  [SecurityPosture.NEEDS_IMPROVEMENT]: 'Needs Improvement',
  [SecurityPosture.AT_RISK]: 'At Risk',
  [SecurityPosture.CRITICAL]: 'Critical',
};

export const POSTURE_ORDER: SecurityPosture[] = [
  SecurityPosture.EXCELLENT,
  SecurityPosture.GOOD,
  SecurityPosture.NEEDS_IMPROVEMENT,
  SecurityPosture.AT_RISK,
  SecurityPosture.CRITICAL,
];

export const DEFAULT_POSTURE_THRESHOLDS: Array<{
  posture: SecurityPosture;
  minimumScore: number;
}> = [
  { posture: SecurityPosture.EXCELLENT, minimumScore: 90 },
  { posture: SecurityPosture.GOOD, minimumScore: 75 },
  { posture: SecurityPosture.NEEDS_IMPROVEMENT, minimumScore: 60 },
  { posture: SecurityPosture.AT_RISK, minimumScore: 40 },
  { posture: SecurityPosture.CRITICAL, minimumScore: 0 },
];

export const DEFAULT_MINIMUM_COVERAGE = 50;
export const DEFAULT_FRESHNESS_DAYS = 30;
/** TLS certificates expiring inside this window are treated as a risk. */
export const CERTIFICATE_WARNING_DAYS = 30;

const SEVERITY_ORDER: EventSeverity[] = [
  EventSeverity.CRITICAL,
  EventSeverity.HIGH,
  EventSeverity.MEDIUM,
  EventSeverity.LOW,
  EventSeverity.INFO,
];

const FINDING_POINTS: Record<EventSeverity, number> = {
  [EventSeverity.CRITICAL]: 12,
  [EventSeverity.HIGH]: 8,
  [EventSeverity.MEDIUM]: 4,
  [EventSeverity.LOW]: 1,
  [EventSeverity.INFO]: 0.5,
};

const OPEN_FINDING_STATUSES: ApiFindingStatus[] = ['OPEN', 'ACKNOWLEDGED'];
const OPEN_INCIDENT_STATUSES: IncidentStatus[] = [
  'OPEN',
  'ACKNOWLEDGED',
  'INVESTIGATING',
  'CONTAINED',
  'REOPENED',
];
const CLOUD_PROVIDERS = ['aws', 'azure', 'gcp', 'google-cloud'];

// ---------------------------------------------------------------------------
// Input types
// ---------------------------------------------------------------------------

export interface HealthWebsite {
  id: string;
  name: string;
  domain: string;
  environment: EnvironmentType;
  proxyStatus: ProxyStatus;
  trafficVerifiedAt: Date | null;
  lastTrafficAt: Date | null;
}

export interface HealthCertificate {
  websiteId: string;
  status: string;
  expiresAt: Date;
}

export interface HealthAssignment {
  websiteId: string;
  mode: PolicyMode | null;
  enabled: boolean;
  policy: { enabled: boolean; mode: PolicyMode; wafEnabled: boolean };
}

export interface HealthIncident {
  id: string;
  title: string;
  severity: EventSeverity;
  status: IncidentStatus;
  websiteId: string | null;
  assignedToId: string | null;
  detectedAt: Date;
  containedAt: Date | null;
  resolvedAt: Date | null;
  updatedAt: Date;
}

export interface HealthEndpoint {
  id: string;
  method: string;
  path: string;
  name: string;
  websiteId: string | null;
  enabled: boolean;
  authRequired: boolean;
  rateLimited: boolean;
  sensitive: boolean;
  schemaStatus: ApiSchemaStatus;
  specificationId: string | null;
  lastSeenAt: Date | null;
}

export interface HealthApiPolicy {
  enabled: boolean;
  mode: ApiPolicyMode;
  schemaValidation: boolean;
  authAnomaly: boolean;
  excessiveRequests: boolean;
}

export interface HealthFinding {
  id: string;
  title: string;
  type: string;
  severity: EventSeverity;
  status: ApiFindingStatus;
  websiteId: string | null;
  endpointId: string | null;
  dedupeKey: string;
  occurrenceCount: number;
  lastSeenAt: Date;
}

export interface HealthControl {
  id: string;
  framework: string;
  code: string;
  title: string;
  status: ComplianceControlStatus;
  evidenceUpdatedAt: Date | null;
  lastReviewedAt: Date | null;
  nextReviewAt: Date | null;
  ownerName: string;
}

export interface HealthIntegration {
  provider: string;
  status: IntegrationStatus;
  lastSyncAt: Date | null;
}

export interface ScoreDataset {
  websites: HealthWebsite[];
  certificates: HealthCertificate[];
  assignments: HealthAssignment[];
  incidents: HealthIncident[];
  endpoints: HealthEndpoint[];
  apiPolicy: HealthApiPolicy | null;
  routeLimitCount: number;
  findings: HealthFinding[];
  controls: HealthControl[];
  integrations: HealthIntegration[];
}

export interface ScoreConfig {
  weights: Record<SecurityScoreCategoryKey, number>;
  thresholds: Array<{ posture: SecurityPosture; minimumScore: number }>;
  minimumCoverage: number;
  freshnessDays: number;
}

export interface ControlEvaluation {
  key: string;
  label: string;
  status: SecurityScoreFactorStatus;
  points: number;
  earned: number;
  detail: string;
  evidenceSource: string;
  evidenceAt: string | null;
}

export interface Deduction {
  key: string;
  categoryKey: SecurityScoreCategoryKey;
  label: string;
  status: SecurityScoreFactorStatus;
  severity: EventSeverity;
  points: number;
  reason: string;
  assetType: 'website' | 'api_endpoint' | 'incident' | 'compliance_control' | 'integration' | 'organization';
  assetId: string | null;
  assetName: string;
  evidenceSource: string;
  evidenceAt: string | null;
  metadata: Record<string, unknown>;
}

export interface CategoryEvaluation {
  key: SecurityScoreCategoryKey;
  label: string;
  weight: number;
  effectiveWeight: number;
  connected: boolean;
  status: SecurityScoreStatus;
  score: number | null;
  coveragePercent: number;
  passedControls: number;
  failedControls: number;
  missingEvidence: number;
  staleEvidence: number;
  controls: ControlEvaluation[];
  deductions: Deduction[];
  evidence: Record<string, unknown>;
  summary: string;
}

export interface SecurityHealthEvaluation {
  scoringVersion: string;
  status: SecurityScoreStatus;
  score: number | null;
  posture: SecurityPosture | null;
  coveragePercent: number;
  minimumCoverage: number;
  totalWeight: number;
  connectedWeight: number;
  categories: CategoryEvaluation[];
  reasons: string[];
  evidence: Record<string, unknown>;
  sourceUpdatedAt: Date | null;
  calculatedAt: Date;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export function clamp(value: number, min = 0, max = 100): number {
  return Math.min(max, Math.max(min, value));
}

export function round(value: number, digits = 1): number {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

export function postureFor(
  score: number,
  thresholds: Array<{ posture: SecurityPosture; minimumScore: number }>,
): SecurityPosture {
  const sorted = [...thresholds].sort((a, b) => b.minimumScore - a.minimumScore);
  for (const entry of sorted) {
    if (score >= entry.minimumScore) return entry.posture;
  }
  return SecurityPosture.CRITICAL;
}

export function severityAtLeast(severity: EventSeverity, minimum: EventSeverity): boolean {
  return SEVERITY_ORDER.indexOf(severity) <= SEVERITY_ORDER.indexOf(minimum);
}

function isGatewayVerified(website: HealthWebsite): boolean {
  return website.proxyStatus === 'routing' && website.trafficVerifiedAt !== null;
}

function effectiveMode(assignment: HealthAssignment): PolicyMode {
  return assignment.mode ?? assignment.policy.mode;
}

function dedupeFindings(findings: HealthFinding[]): HealthFinding[] {
  const seen = new Set<string>();
  const result: HealthFinding[] = [];
  for (const finding of findings) {
    const key = finding.dedupeKey || finding.id;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(finding);
  }
  return result;
}

function statusCounts(controls: ControlEvaluation[]) {
  return {
    passedControls: controls.filter((control) => control.status === SecurityScoreFactorStatus.PASS).length,
    failedControls: controls.filter((control) => control.status === SecurityScoreFactorStatus.FAIL).length,
    missingEvidence: controls.filter((control) => control.status === SecurityScoreFactorStatus.MISSING).length,
    staleEvidence: controls.filter((control) => control.status === SecurityScoreFactorStatus.STALE).length,
  };
}

// ---------------------------------------------------------------------------
// Category evaluators
// ---------------------------------------------------------------------------

function evaluateWebsiteProtection(
  dataset: ScoreDataset,
  weight: number,
  now: Date,
): CategoryEvaluation {
  const websites = dataset.websites;
  const n = websites.length;
  const connected = n > 0;
  const controls: ControlEvaluation[] = [];
  const deductions: Deduction[] = [];

  if (!connected) {
    return {
      key: SecurityScoreCategoryKey.WEBSITE_PROTECTION,
      label: CATEGORY_LABELS[SecurityScoreCategoryKey.WEBSITE_PROTECTION],
      weight,
      effectiveWeight: 0,
      connected: false,
      status: SecurityScoreStatus.INSUFFICIENT_DATA,
      score: null,
      coveragePercent: 0,
      passedControls: 0,
      failedControls: 0,
      missingEvidence: 0,
      staleEvidence: 0,
      controls: [],
      deductions: [],
      evidence: { websites: 0 },
      summary: 'No websites are in scope, so website protection cannot be scored. Not connected.',
    };
  }

  const certificateByWebsite = new Map<string, HealthCertificate>();
  for (const certificate of dataset.certificates) {
    if (!certificateByWebsite.has(certificate.websiteId)) {
      certificateByWebsite.set(certificate.websiteId, certificate);
    }
  }
  const assignmentByWebsite = new Map<string, HealthAssignment>();
  for (const assignment of dataset.assignments) {
    if (!assignment.enabled || !assignment.policy.enabled) continue;
    if (!assignmentByWebsite.has(assignment.websiteId)) {
      assignmentByWebsite.set(assignment.websiteId, assignment);
    }
  }

  const perControlPoints = 100 / 4;
  const perSitePoints = perControlPoints / n;
  let verified = 0;
  let wafCovered = 0;
  let tlsHealthy = 0;
  let enforced = 0;

  for (const website of websites) {
    const production = website.environment === EnvironmentType.PRODUCTION;
    const gateway = isGatewayVerified(website);
    if (gateway) verified += 1;
    else {
      deductions.push({
        key: `website:${website.id}:gateway`,
        categoryKey: SecurityScoreCategoryKey.WEBSITE_PROTECTION,
        label: `Gateway protection not verified: ${website.name}`,
        status: website.trafficVerifiedAt
          ? SecurityScoreFactorStatus.FAIL
          : SecurityScoreFactorStatus.MISSING,
        severity: production ? EventSeverity.HIGH : EventSeverity.MEDIUM,
        points: perSitePoints,
        reason: website.trafficVerifiedAt
          ? 'Traffic is not currently routed through the ShieldX gateway even though verification ran previously.'
          : 'No verified gateway traffic has been recorded for this website. Missing evidence is not treated as a pass.',
        assetType: 'website',
        assetId: website.id,
        assetName: `${website.name} (${website.domain})`,
        evidenceSource: 'websites.proxyStatus/trafficVerifiedAt',
        evidenceAt: website.trafficVerifiedAt?.toISOString() ?? null,
        metadata: { proxyStatus: website.proxyStatus, environment: website.environment },
      });
    }

    const assignment = assignmentByWebsite.get(website.id);
    if (assignment?.policy.wafEnabled) wafCovered += 1;
    else {
      deductions.push({
        key: `website:${website.id}:waf`,
        categoryKey: SecurityScoreCategoryKey.WEBSITE_PROTECTION,
        label: `WAF not enabled: ${website.name}`,
        status: SecurityScoreFactorStatus.FAIL,
        severity: production ? EventSeverity.HIGH : EventSeverity.MEDIUM,
        points: perSitePoints,
        reason: assignment
          ? 'The assigned policy is active but its managed WAF ruleset is disabled.'
          : 'No enabled security policy with a WAF ruleset is assigned to this website.',
        assetType: 'website',
        assetId: website.id,
        assetName: `${website.name} (${website.domain})`,
        evidenceSource: 'policy_assignments/policies.wafEnabled',
        evidenceAt: null,
        metadata: { environment: website.environment },
      });
    }

    const certificate = certificateByWebsite.get(website.id);
    const tlsValid =
      certificate !== undefined &&
      certificate.status === 'ACTIVE' &&
      certificate.expiresAt.getTime() > now.getTime();
    const tlsExpiring =
      tlsValid && certificate.expiresAt.getTime() <= now.getTime() + CERTIFICATE_WARNING_DAYS * 86_400_000;
    if (tlsValid && !tlsExpiring) tlsHealthy += 1;
    else {
      deductions.push({
        key: `website:${website.id}:tls`,
        categoryKey: SecurityScoreCategoryKey.WEBSITE_PROTECTION,
        label: `TLS health issue: ${website.name}`,
        status: certificate ? SecurityScoreFactorStatus.FAIL : SecurityScoreFactorStatus.MISSING,
        severity: production ? EventSeverity.HIGH : EventSeverity.MEDIUM,
        points: perSitePoints,
        reason: !certificate
          ? 'No TLS certificate evidence is recorded for this website.'
          : tlsExpiring
            ? `The certificate expires within ${CERTIFICATE_WARNING_DAYS} days.`
            : 'The certificate is expired or not in a valid state.',
        assetType: 'website',
        assetId: website.id,
        assetName: `${website.name} (${website.domain})`,
        evidenceSource: 'ssl_certificates',
        evidenceAt: certificate?.expiresAt.toISOString() ?? null,
        metadata: {
          status: certificate?.status ?? 'MISSING',
          expiresAt: certificate?.expiresAt.toISOString() ?? null,
        },
      });
    }

    const enforce = assignment !== undefined && effectiveMode(assignment) === 'ENFORCE';
    if (enforce) enforced += 1;
    else {
      deductions.push({
        key: `website:${website.id}:enforcement`,
        categoryKey: SecurityScoreCategoryKey.WEBSITE_PROTECTION,
        label: `Policy not enforcing: ${website.name}`,
        status: SecurityScoreFactorStatus.FAIL,
        severity: production ? EventSeverity.MEDIUM : EventSeverity.LOW,
        points: perSitePoints,
        reason: assignment
          ? 'The assigned policy runs in monitor or simulate mode, so violations are not blocked.'
          : 'No enabled policy assignment exists, so enforcement cannot be verified.',
        assetType: 'website',
        assetId: website.id,
        assetName: `${website.name} (${website.domain})`,
        evidenceSource: 'policy_assignments.mode',
        evidenceAt: null,
        metadata: { mode: assignment ? effectiveMode(assignment) : 'MISSING' },
      });
    }
  }

  const ratioControl = (
    key: string,
    label: string,
    passed: number,
    detailPass: string,
    detailFail: string,
  ): ControlEvaluation => ({
    key,
    label,
    status: passed === n ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.FAIL,
    points: perControlPoints,
    earned: round((perControlPoints * passed) / n),
    detail: passed === n ? detailPass : `${detailFail} (${passed}/${n} websites)`,
    evidenceSource: 'websites/policy_assignments/policies',
    evidenceAt: null,
  });

  controls.push(
    ratioControl(
      'website.gateway_verified',
      'Verified gateway protection',
      verified,
      'All websites route traffic through the verified ShieldX gateway.',
      'Gateway protection is not verified for every website',
    ),
    ratioControl(
      'website.waf_coverage',
      'WAF coverage',
      wafCovered,
      'Every website has an enabled WAF policy.',
      'WAF coverage is incomplete',
    ),
    ratioControl(
      'website.tls_health',
      'TLS certificate health',
      tlsHealthy,
      'Every website has a valid, non-expiring certificate.',
      'TLS coverage is incomplete',
    ),
    ratioControl(
      'website.policy_enforcement',
      'Policy enforcement',
      enforced,
      'Every website has an enforcing policy.',
      'Policy enforcement is incomplete',
    ),
  );

  const sitesWithCertificates = websites.filter((website) => certificateByWebsite.has(website.id)).length;
  const coveragePercent = round(((sitesWithCertificates + verified) / (2 * n)) * 100);
  const score = round(clamp(100 - deductions.reduce((sum, item) => sum + item.points, 0)));
  const counts = statusCounts(controls);

  return {
    key: SecurityScoreCategoryKey.WEBSITE_PROTECTION,
    label: CATEGORY_LABELS[SecurityScoreCategoryKey.WEBSITE_PROTECTION],
    weight,
    effectiveWeight: 0,
    connected: true,
    status: SecurityScoreStatus.AVAILABLE,
    score,
    coveragePercent,
    ...counts,
    controls,
    deductions,
    evidence: {
      websites: n,
      gatewayVerified: verified,
      wafCovered,
      tlsHealthy,
      enforced,
      certificates: sitesWithCertificates,
    },
    summary:
      score >= 90
        ? 'Gateway, WAF, TLS and policy enforcement are largely verified.'
        : 'One or more websites have unverified protection, WAF, TLS or enforcement gaps.',
  };
}

function evaluateApiSecurity(
  dataset: ScoreDataset,
  weight: number,
  now: Date,
  freshnessDays: number,
): CategoryEvaluation {
  const endpoints = dataset.endpoints;
  const policy = dataset.apiPolicy;
  const n = endpoints.length;
  const connected = n > 0 || policy !== null;
  const controls: ControlEvaluation[] = [];
  const deductions: Deduction[] = [];

  if (!connected) {
    return {
      key: SecurityScoreCategoryKey.API_SECURITY,
      label: CATEGORY_LABELS[SecurityScoreCategoryKey.API_SECURITY],
      weight,
      effectiveWeight: 0,
      connected: false,
      status: SecurityScoreStatus.INSUFFICIENT_DATA,
      score: null,
      coveragePercent: 0,
      passedControls: 0,
      failedControls: 0,
      missingEvidence: 0,
      staleEvidence: 0,
      controls: [],
      deductions: [],
      evidence: { endpoints: 0 },
      summary: 'No API inventory or API policy is present. Not connected.',
    };
  }

  const perControlPoints = 100 / 4;
  const perEndpointPoints = n > 0 ? perControlPoints / n : 0;

  if (n === 0) {
    for (const [key, label] of [
      ['api.inventory', 'API inventory coverage'],
      ['api.authentication', 'Authentication controls'],
      ['api.schema_validation', 'Schema validation'],
      ['api.rate_limit', 'Rate-limit coverage'],
    ] as const) {
      controls.push({
        key,
        label,
        status: SecurityScoreFactorStatus.MISSING,
        points: perControlPoints,
        earned: 0,
        detail: 'No API endpoints have been inventoried, so this control cannot be verified.',
        evidenceSource: 'api_endpoints',
        evidenceAt: null,
      });
    }
    deductions.push({
      key: 'api:inventory:missing',
      categoryKey: SecurityScoreCategoryKey.API_SECURITY,
      label: 'API inventory is empty',
      status: SecurityScoreFactorStatus.MISSING,
      severity: EventSeverity.HIGH,
      points: perControlPoints,
      reason: 'An API policy exists but no endpoints are inventoried. Coverage and controls cannot be evidenced.',
      assetType: 'organization',
      assetId: null,
      assetName: 'API inventory',
      evidenceSource: 'api_endpoints',
      evidenceAt: null,
      metadata: {},
    });
  }

  let documented = 0;
  let authenticated = 0;
  let schemaValid = 0;
  let rateLimited = 0;
  const schemaEnforced = policy?.enabled === true && policy.schemaValidation === true;
  const rateLimitConfigured = policy?.enabled === true && policy.excessiveRequests === true;

  for (const endpoint of endpoints) {
    const label = `${endpoint.method} ${endpoint.path}`;
    if (endpoint.specificationId) documented += 1;
    else {
      deductions.push({
        key: `api:${endpoint.id}:inventory`,
        categoryKey: SecurityScoreCategoryKey.API_SECURITY,
        label: `Endpoint not documented: ${label}`,
        status: SecurityScoreFactorStatus.FAIL,
        severity: EventSeverity.LOW,
        points: perEndpointPoints,
        reason: 'The endpoint was observed but is not linked to an imported API specification.',
        assetType: 'api_endpoint',
        assetId: endpoint.id,
        assetName: label,
        evidenceSource: 'api_endpoints.specificationId',
        evidenceAt: endpoint.lastSeenAt?.toISOString() ?? null,
        metadata: { method: endpoint.method, path: endpoint.path },
      });
    }

    if (endpoint.authRequired) authenticated += 1;
    else {
      deductions.push({
        key: `api:${endpoint.id}:auth`,
        categoryKey: SecurityScoreCategoryKey.API_SECURITY,
        label: `Authentication not required: ${label}`,
        status: SecurityScoreFactorStatus.FAIL,
        severity: endpoint.sensitive ? EventSeverity.HIGH : EventSeverity.MEDIUM,
        points: perEndpointPoints,
        reason: endpoint.sensitive
          ? 'A sensitive endpoint is configured without authentication enforcement.'
          : 'The endpoint is configured without authentication enforcement.',
        assetType: 'api_endpoint',
        assetId: endpoint.id,
        assetName: label,
        evidenceSource: 'api_endpoints.authRequired',
        evidenceAt: endpoint.lastSeenAt?.toISOString() ?? null,
        metadata: { sensitive: endpoint.sensitive },
      });
    }

    if (schemaEnforced && endpoint.schemaStatus === ApiSchemaStatus.VALID) schemaValid += 1;
    else {
      deductions.push({
        key: `api:${endpoint.id}:schema`,
        categoryKey: SecurityScoreCategoryKey.API_SECURITY,
        label: `Schema not validated: ${label}`,
        status: schemaEnforced ? SecurityScoreFactorStatus.FAIL : SecurityScoreFactorStatus.MISSING,
        severity: EventSeverity.MEDIUM,
        points: perEndpointPoints,
        reason: schemaEnforced
          ? `Schema status is ${endpoint.schemaStatus}; only valid schemas are treated as passing.`
          : 'Schema validation is disabled in the API policy, so request and response shape is not enforced.',
        assetType: 'api_endpoint',
        assetId: endpoint.id,
        assetName: label,
        evidenceSource: 'api_endpoints.schemaStatus/api_policies.schemaValidation',
        evidenceAt: endpoint.lastSeenAt?.toISOString() ?? null,
        metadata: { schemaStatus: endpoint.schemaStatus, schemaEnforced },
      });
    }

    if (endpoint.rateLimited || rateLimitConfigured || dataset.routeLimitCount > 0) rateLimited += 1;
    else {
      deductions.push({
        key: `api:${endpoint.id}:rate_limit`,
        categoryKey: SecurityScoreCategoryKey.API_SECURITY,
        label: `No rate limit: ${label}`,
        status: SecurityScoreFactorStatus.FAIL,
        severity: EventSeverity.MEDIUM,
        points: perEndpointPoints,
        reason: 'No endpoint or route limit is recorded, so request volume is not bounded for this operation.',
        assetType: 'api_endpoint',
        assetId: endpoint.id,
        assetName: label,
        evidenceSource: 'api_endpoints.rateLimited/api_route_limits',
        evidenceAt: null,
        metadata: {},
      });
    }
  }

  if (n > 0) {
    const make = (
      key: string,
      label: string,
      passed: number,
      detailPass: string,
      detailFail: string,
      source: string,
    ): ControlEvaluation => ({
      key,
      label,
      status: passed === n ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.FAIL,
      points: perControlPoints,
      earned: round((perControlPoints * passed) / n),
      detail: passed === n ? detailPass : `${detailFail} (${passed}/${n} endpoints)`,
      evidenceSource: source,
      evidenceAt: null,
    });
    controls.push(
      make(
        'api.inventory',
        'API inventory coverage',
        documented,
        'Every inventoried endpoint is documented by a specification.',
        'Some endpoints are not documented',
        'api_endpoints.specificationId',
      ),
      make(
        'api.authentication',
        'Authentication controls',
        authenticated,
        'Every endpoint enforces authentication.',
        'Some endpoints do not enforce authentication',
        'api_endpoints.authRequired',
      ),
      make(
        'api.schema_validation',
        'Schema validation',
        schemaValid,
        'Schema validation is enforced for every endpoint.',
        'Schema validation is missing or invalid',
        'api_policies.schemaValidation',
      ),
      make(
        'api.rate_limit',
        'Rate-limit coverage',
        rateLimited,
        'Every endpoint has a request limit.',
        'Some endpoints have no request limit',
        'api_policies/api_route_limits',
      ),
    );
  }

  // Findings are deduplicated by `dedupeKey` so one issue can only be
  // penalised once, even when it is re-reported many times.
  const seenFindings = new Set<string>();
  for (const finding of dedupeFindings(dataset.findings)) {
    if (!OPEN_FINDING_STATUSES.includes(finding.status)) continue;
    const stale = finding.lastSeenAt.getTime() < now.getTime() - freshnessDays * 86_400_000;
    if (stale) continue;
    const key = `api:finding:${finding.dedupeKey || finding.id}`;
    if (seenFindings.has(key)) continue;
    seenFindings.add(key);
    deductions.push({
      key,
      categoryKey: SecurityScoreCategoryKey.API_SECURITY,
      label: finding.title,
      status: SecurityScoreFactorStatus.FAIL,
      severity: finding.severity,
      points: FINDING_POINTS[finding.severity],
      reason: `An unresolved ${finding.severity.toLowerCase()} API finding is present (${finding.type.replaceAll('_', ' ').toLowerCase()}).`,
      assetType: finding.endpointId ? 'api_endpoint' : finding.websiteId ? 'website' : 'organization',
      assetId: finding.endpointId ?? finding.websiteId ?? null,
      assetName: finding.title,
      evidenceSource: 'api_findings',
      evidenceAt: finding.lastSeenAt.toISOString(),
      metadata: {
        findingId: finding.id,
        occurrenceCount: finding.occurrenceCount,
        type: finding.type,
      },
    });
  }

  const score = round(clamp(100 - deductions.reduce((sum, item) => sum + item.points, 0)));
  // Coverage only counts telemetry that is inside the freshness window; stale
  // endpoint sightings must not be credited as current evidence.
  const freshnessCutoff = now.getTime() - freshnessDays * 86_400_000;
  const telemetry = endpoints.filter(
    (endpoint) =>
      endpoint.lastSeenAt !== null && endpoint.lastSeenAt.getTime() >= freshnessCutoff,
  ).length;
  const coveragePercent = n > 0 ? round((telemetry / n) * 100) : 0;
  const counts = statusCounts(controls);

  return {
    key: SecurityScoreCategoryKey.API_SECURITY,
    label: CATEGORY_LABELS[SecurityScoreCategoryKey.API_SECURITY],
    weight,
    effectiveWeight: 0,
    connected: true,
    status: SecurityScoreStatus.AVAILABLE,
    score,
    coveragePercent,
    ...counts,
    controls,
    deductions,
    evidence: {
      endpoints: n,
      documented,
      authenticated,
      schemaValid,
      rateLimited,
      telemetry,
      findings: dataset.findings.length,
    },
    summary:
      score >= 90
        ? 'API inventory, authentication, schema validation and rate limits are largely covered.'
        : 'API inventory or control coverage has gaps, or unresolved findings are affecting the score.',
  };
}

function evaluateCloudCompliance(
  dataset: ScoreDataset,
  weight: number,
  now: Date,
  freshnessDays: number,
): CategoryEvaluation {
  const connectedIntegrations = dataset.integrations.filter(
    (integration) =>
      CLOUD_PROVIDERS.includes(integration.provider.toLowerCase()) &&
      integration.status !== IntegrationStatus.NOT_CONNECTED,
  );
  const connected = connectedIntegrations.length > 0;
  const controlsTotal = dataset.controls.length;
  const controls: ControlEvaluation[] = [];
  const deductions: Deduction[] = [];

  if (!connected) {
    return {
      key: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
      label: CATEGORY_LABELS[SecurityScoreCategoryKey.CLOUD_COMPLIANCE],
      weight,
      effectiveWeight: 0,
      connected: false,
      status: SecurityScoreStatus.INSUFFICIENT_DATA,
      score: null,
      coveragePercent: 0,
      passedControls: 0,
      failedControls: 0,
      missingEvidence: 0,
      staleEvidence: 0,
      controls: [],
      deductions: [],
      evidence: { cloudIntegrations: 0, controls: controlsTotal },
      summary:
        'No cloud provider integration is connected. Cloud Compliance is excluded from the weighted score instead of being treated as failing.',
    };
  }

  const assessed = dataset.controls.filter(
    (control) => control.status !== ComplianceControlStatus.NOT_ASSESSED,
  );
  const compliant = dataset.controls.filter(
    (control) => control.status === ComplianceControlStatus.COMPLIANT,
  ).length;
  const partial = dataset.controls.filter(
    (control) => control.status === ComplianceControlStatus.PARTIALLY_COMPLIANT,
  ).length;
  const nonCompliant = dataset.controls.filter(
    (control) => control.status === ComplianceControlStatus.NON_COMPLIANT,
  ).length;
  const needsReview = dataset.controls.filter(
    (control) => control.status === ComplianceControlStatus.NEEDS_REVIEW,
  ).length;

  const mappingPoints = 25;
  const passPoints = 35;
  const evidencePoints = 25;
  const syncPoints = 15;
  const perControl = controlsTotal > 0 ? 1 / controlsTotal : 0;

  if (controlsTotal === 0) {
    controls.push(
      {
        key: 'cloud.control_mapping',
        label: 'Mapped compliance controls',
        status: SecurityScoreFactorStatus.MISSING,
        points: mappingPoints,
        earned: 0,
        detail: 'No compliance controls are mapped, so cloud posture cannot be evidenced.',
        evidenceSource: 'compliance_controls',
        evidenceAt: null,
      },
      {
        key: 'cloud.pass_rate',
        label: 'Control pass rate',
        status: SecurityScoreFactorStatus.MISSING,
        points: passPoints,
        earned: 0,
        detail: 'No assessed controls are available.',
        evidenceSource: 'compliance_controls.status',
        evidenceAt: null,
      },
      {
        key: 'cloud.evidence_freshness',
        label: 'Evidence freshness',
        status: SecurityScoreFactorStatus.MISSING,
        points: evidencePoints,
        earned: 0,
        detail: 'No control evidence is recorded.',
        evidenceSource: 'compliance_controls',
        evidenceAt: null,
      },
    );
    deductions.push({
      key: 'cloud:controls:missing',
      categoryKey: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
      label: 'No mapped compliance controls',
      status: SecurityScoreFactorStatus.MISSING,
      severity: EventSeverity.HIGH,
      points: mappingPoints + passPoints + evidencePoints,
      reason: 'A cloud integration is connected but no controls or evidence are mapped, so compliance cannot be evidenced.',
      assetType: 'organization',
      assetId: null,
      assetName: 'Cloud compliance controls',
      evidenceSource: 'compliance_controls',
      evidenceAt: null,
      metadata: {},
    });
  } else {
    controls.push({
      key: 'cloud.control_mapping',
      label: 'Mapped compliance controls',
      status: assessed.length === controlsTotal ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.FAIL,
      points: mappingPoints,
      earned: round((mappingPoints * assessed.length) / controlsTotal),
      detail: `${assessed.length}/${controlsTotal} mapped controls have an assessment.`,
      evidenceSource: 'compliance_controls',
      evidenceAt: null,
    });
    for (const control of dataset.controls) {
      if (control.status !== ComplianceControlStatus.NOT_ASSESSED) continue;
      deductions.push({
        key: `cloud:${control.id}:unassessed`,
        categoryKey: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
        label: `Control not assessed: ${control.code} ${control.title}`,
        status: SecurityScoreFactorStatus.MISSING,
        severity: EventSeverity.MEDIUM,
        points: mappingPoints * perControl,
        reason: 'The mapped control has no assessment, so it is not treated as passing.',
        assetType: 'compliance_control',
        assetId: control.id,
        assetName: `${control.code} ${control.title}`,
        evidenceSource: 'compliance_controls.status',
        evidenceAt: control.lastReviewedAt?.toISOString() ?? null,
        metadata: { framework: control.framework },
      });
    }
  }

  const passEarned =
    assessed.length > 0 ? (compliant + partial * 0.5) / assessed.length : 0;
  controls.push({
    key: 'cloud.pass_rate',
    label: 'Control pass rate',
    status:
      assessed.length === 0
        ? SecurityScoreFactorStatus.MISSING
        : passEarned === 1
          ? SecurityScoreFactorStatus.PASS
          : SecurityScoreFactorStatus.FAIL,
    points: passPoints,
    earned: round(passPoints * passEarned),
    detail:
      assessed.length === 0
        ? 'No assessed controls are available.'
        : `${compliant} compliant, ${partial} partially compliant, ${nonCompliant} non-compliant, ${needsReview} need review.`,
    evidenceSource: 'compliance_controls.status',
    evidenceAt: null,
  });
  for (const control of dataset.controls) {
    if (control.status === ComplianceControlStatus.COMPLIANT) continue;
    if (control.status === ComplianceControlStatus.NOT_ASSESSED) continue;
    const fraction =
      control.status === ComplianceControlStatus.PARTIALLY_COMPLIANT
        ? 0.5
        : 1;
    deductions.push({
      key: `cloud:${control.id}:status`,
      categoryKey: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
      label: `Control ${control.status.replaceAll('_', ' ').toLowerCase()}: ${control.code} ${control.title}`,
      status: SecurityScoreFactorStatus.FAIL,
      severity:
        control.status === ComplianceControlStatus.NON_COMPLIANT
          ? EventSeverity.HIGH
          : EventSeverity.MEDIUM,
      points: controlsTotal > 0 ? (passPoints / assessed.length) * fraction : passPoints,
      reason: 'The mapped control is not fully compliant, so part of the compliance score is deducted.',
      assetType: 'compliance_control',
      assetId: control.id,
      assetName: `${control.code} ${control.title}`,
      evidenceSource: 'compliance_controls.status',
      evidenceAt: control.lastReviewedAt?.toISOString() ?? null,
      metadata: { status: control.status, framework: control.framework },
    });
  }

  // Evidence freshness is measured only across assessed controls. Unassessed
  // controls are already deducted by the mapping control above, so they are not
  // penalised a second time here.
  let freshEvidence = 0;
  for (const control of assessed) {
    const evidenceAt = control.evidenceUpdatedAt ?? control.lastReviewedAt;
    const fresh =
      evidenceAt !== null && evidenceAt.getTime() >= now.getTime() - freshnessDays * 86_400_000;
    if (fresh) freshEvidence += 1;
    else {
      deductions.push({
        key: `cloud:${control.id}:evidence`,
        categoryKey: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
        label: `Evidence missing or stale: ${control.code} ${control.title}`,
        status: evidenceAt ? SecurityScoreFactorStatus.STALE : SecurityScoreFactorStatus.MISSING,
        severity: EventSeverity.MEDIUM,
        points: assessed.length > 0 ? evidencePoints / assessed.length : evidencePoints,
        reason: `No evidence has been recorded within the ${freshnessDays}-day freshness window.`,
        assetType: 'compliance_control',
        assetId: control.id,
        assetName: `${control.code} ${control.title}`,
        evidenceSource: 'compliance_controls.evidenceUpdatedAt/lastReviewedAt',
        evidenceAt: evidenceAt?.toISOString() ?? null,
        metadata: { framework: control.framework },
      });
    }
  }
  controls.push({
    key: 'cloud.evidence_freshness',
    label: 'Evidence freshness',
    status:
      assessed.length === 0
        ? SecurityScoreFactorStatus.MISSING
        : freshEvidence === assessed.length
          ? SecurityScoreFactorStatus.PASS
          : freshEvidence === 0
            ? SecurityScoreFactorStatus.MISSING
            : SecurityScoreFactorStatus.STALE,
    points: evidencePoints,
    earned: assessed.length > 0 ? round((evidencePoints * freshEvidence) / assessed.length) : 0,
    detail:
      assessed.length === 0
        ? 'No assessed controls have evidence to check.'
        : `${freshEvidence}/${assessed.length} assessed controls have evidence within ${freshnessDays} days.`,
    evidenceSource: 'compliance_controls',
    evidenceAt: null,
  });

  const lastSync = connectedIntegrations
    .map((integration) => integration.lastSyncAt)
    .filter((value): value is Date => value !== null)
    .sort((a, b) => b.getTime() - a.getTime())[0];
  const syncFresh =
    lastSync !== undefined && lastSync.getTime() >= now.getTime() - freshnessDays * 86_400_000;
  controls.push({
    key: 'cloud.integration_sync',
    label: 'Cloud integration sync',
    status: syncFresh ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.STALE,
    points: syncPoints,
    earned: syncFresh ? syncPoints : 0,
    detail: syncFresh
      ? `Cloud integration synced ${lastSync?.toISOString()}.`
      : 'No cloud integration sync is recorded inside the freshness window.',
    evidenceSource: 'integrations.lastSyncAt',
    evidenceAt: lastSync?.toISOString() ?? null,
  });
  if (!syncFresh) {
    deductions.push({
      key: 'cloud:integration:sync',
      categoryKey: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
      label: 'Cloud integration evidence is stale',
      status: lastSync ? SecurityScoreFactorStatus.STALE : SecurityScoreFactorStatus.MISSING,
      severity: EventSeverity.MEDIUM,
      points: syncPoints,
      reason: `The connected cloud integration has not synced within ${freshnessDays} days.`,
      assetType: 'integration',
      assetId: null,
      assetName: connectedIntegrations[0]?.provider ?? 'Cloud integration',
      evidenceSource: 'integrations.lastSyncAt',
      evidenceAt: lastSync?.toISOString() ?? null,
      metadata: {},
    });
  }

  const score = round(clamp(100 - deductions.reduce((sum, item) => sum + item.points, 0)));
  const coveragePercent =
    controlsTotal > 0 ? round((freshEvidence / controlsTotal) * 100) : 0;
  const counts = statusCounts(controls);

  return {
    key: SecurityScoreCategoryKey.CLOUD_COMPLIANCE,
    label: CATEGORY_LABELS[SecurityScoreCategoryKey.CLOUD_COMPLIANCE],
    weight,
    effectiveWeight: 0,
    connected: true,
    status: SecurityScoreStatus.AVAILABLE,
    score,
    coveragePercent,
    ...counts,
    controls,
    deductions,
    evidence: {
      cloudIntegrations: connectedIntegrations.length,
      controls: controlsTotal,
      assessed: assessed.length,
      compliant,
      partial,
      nonCompliant,
      needsReview,
      freshEvidence,
      lastSyncAt: lastSync?.toISOString() ?? null,
    },
    summary:
      score >= 90
        ? 'Mapped cloud controls are assessed with fresh evidence.'
        : 'Cloud controls or evidence freshness have gaps.',
  };
}

function evaluateIncidentManagement(
  dataset: ScoreDataset,
  weight: number,
  now: Date,
): CategoryEvaluation {
  const websites = dataset.websites;
  const n = websites.length;
  const connected = n > 0 || dataset.incidents.length > 0;
  const controls: ControlEvaluation[] = [];
  const deductions: Deduction[] = [];

  if (!connected) {
    return {
      key: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
      label: CATEGORY_LABELS[SecurityScoreCategoryKey.INCIDENT_MANAGEMENT],
      weight,
      effectiveWeight: 0,
      connected: false,
      status: SecurityScoreStatus.INSUFFICIENT_DATA,
      score: null,
      coveragePercent: 0,
      passedControls: 0,
      failedControls: 0,
      missingEvidence: 0,
      staleEvidence: 0,
      controls: [],
      deductions: [],
      evidence: { incidents: 0, websites: 0 },
      summary: 'No websites or incidents are in scope. Not connected.',
    };
  }

  const open = dataset.incidents.filter((incident) =>
    OPEN_INCIDENT_STATUSES.includes(incident.status),
  );
  const resolvedInWindow = dataset.incidents.filter(
    (incident) =>
      incident.status === 'RESOLVED' &&
      incident.resolvedAt !== null &&
      incident.resolvedAt.getTime() >= now.getTime() - 30 * 86_400_000,
  );

  const monitoring = websites.filter(
    (website) => website.trafficVerifiedAt !== null || website.lastTrafficAt !== null,
  ).length;
  const monitoringPoints = 20;
  const ownershipPoints = 20;
  const triagePoints = 20;
  const remediationPoints = 20;
  const severityPoints = 20;

  controls.push({
    key: 'incident.monitoring',
    label: 'Monitoring evidence',
    status: n === 0 ? SecurityScoreFactorStatus.MISSING : monitoring === n ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.FAIL,
    points: monitoringPoints,
    earned: n > 0 ? round((monitoringPoints * monitoring) / n) : 0,
    detail:
      n === 0
        ? 'No websites are in scope to evidence monitoring.'
        : `${monitoring}/${n} websites have verified traffic or recent telemetry.`,
    evidenceSource: 'websites.trafficVerifiedAt/lastTrafficAt',
    evidenceAt: null,
  });
  if (n > 0) {
    for (const website of websites) {
      if (website.trafficVerifiedAt !== null || website.lastTrafficAt !== null) continue;
      deductions.push({
        key: `incident:${website.id}:monitoring`,
        categoryKey: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
        label: `No monitoring evidence: ${website.name}`,
        status: SecurityScoreFactorStatus.MISSING,
        severity: EventSeverity.MEDIUM,
        points: monitoringPoints / n,
        reason: 'No verified traffic or recent telemetry is recorded. A lack of detected attacks is not treated as proof of security.',
        assetType: 'website',
        assetId: website.id,
        assetName: `${website.name} (${website.domain})`,
        evidenceSource: 'websites.trafficVerifiedAt/lastTrafficAt',
        evidenceAt: null,
        metadata: { environment: website.environment },
      });
    }
  }

  const owned = open.filter((incident) => incident.assignedToId !== null).length;
  controls.push({
    key: 'incident.ownership',
    label: 'Incident ownership',
    status: open.length === 0 || owned === open.length ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.FAIL,
    points: ownershipPoints,
    earned: open.length === 0 ? ownershipPoints : round((ownershipPoints * owned) / open.length),
    detail:
      open.length === 0
        ? 'No unresolved incidents require an owner.'
        : `${owned}/${open.length} unresolved incidents have an assigned owner.`,
    evidenceSource: 'security_incidents.assignedToId',
    evidenceAt: null,
  });
  for (const incident of open) {
    if (incident.assignedToId) continue;
    deductions.push({
      key: `incident:${incident.id}:owner`,
      categoryKey: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
      label: `Incident has no owner: ${incident.title}`,
      status: SecurityScoreFactorStatus.FAIL,
      severity: incident.severity,
      points: ownershipPoints / open.length,
      reason: 'An unresolved incident has no assigned owner, so accountability is unverified.',
      assetType: 'incident',
      assetId: incident.id,
      assetName: incident.title,
      evidenceSource: 'security_incidents.assignedToId',
      evidenceAt: incident.updatedAt.toISOString(),
      metadata: { severity: incident.severity, status: incident.status },
    });
  }

  const overdue = open.filter((incident) => {
    const ageHours = (now.getTime() - incident.detectedAt.getTime()) / 3_600_000;
    const limit =
      incident.severity === EventSeverity.CRITICAL
        ? 4
        : incident.severity === EventSeverity.HIGH
          ? 24
          : 72;
    return incident.containedAt === null && ageHours > limit;
  }).length;
  controls.push({
    key: 'incident.triage',
    label: 'Triage timeliness',
    status: open.length === 0 || overdue === 0 ? SecurityScoreFactorStatus.PASS : SecurityScoreFactorStatus.FAIL,
    points: triagePoints,
    earned: open.length === 0 ? triagePoints : round((triagePoints * (open.length - overdue)) / open.length),
    detail:
      open.length === 0
        ? 'No unresolved incidents are awaiting triage.'
        : `${open.length - overdue}/${open.length} unresolved incidents are within their triage window.`,
    evidenceSource: 'security_incidents.detectedAt/containedAt',
    evidenceAt: null,
  });
  for (const incident of open) {
    const ageHours = (now.getTime() - incident.detectedAt.getTime()) / 3_600_000;
    const limit =
      incident.severity === EventSeverity.CRITICAL
        ? 4
        : incident.severity === EventSeverity.HIGH
          ? 24
          : 72;
    if (incident.containedAt !== null || ageHours <= limit) continue;
    deductions.push({
      key: `incident:${incident.id}:triage`,
      categoryKey: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
      label: `Incident outside triage window: ${incident.title}`,
      status: SecurityScoreFactorStatus.FAIL,
      severity: incident.severity,
      points: triagePoints / open.length,
      reason: `The incident has been open for ${Math.round(ageHours)} hours without containment; the target is ${limit} hours.`,
      assetType: 'incident',
      assetId: incident.id,
      assetName: incident.title,
      evidenceSource: 'security_incidents.detectedAt/containedAt',
      evidenceAt: incident.detectedAt.toISOString(),
      metadata: { ageHours: Math.round(ageHours), limitHours: limit },
    });
  }

  const remediationRatio =
    open.length + resolvedInWindow.length === 0
      ? 0
      : open.length / (open.length + resolvedInWindow.length);
  controls.push({
    key: 'incident.remediation',
    label: 'Remediation progress',
    status:
      open.length + resolvedInWindow.length === 0
        ? SecurityScoreFactorStatus.PASS
        : remediationRatio === 0
          ? SecurityScoreFactorStatus.PASS
          : remediationRatio < 0.5
            ? SecurityScoreFactorStatus.FAIL
            : SecurityScoreFactorStatus.STALE,
    points: remediationPoints,
    earned: round(remediationPoints * (1 - remediationRatio)),
    detail:
      open.length + resolvedInWindow.length === 0
        ? 'No incidents in the review window; nothing is outstanding.'
        : `${open.length} unresolved vs ${resolvedInWindow.length} resolved in the last 30 days.`,
    evidenceSource: 'security_incidents.status/resolvedAt',
    evidenceAt: null,
  });
  if (open.length > 0 && remediationRatio > 0) {
    deductions.push({
      key: 'incident:remediation:open',
      categoryKey: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
      label: 'Unresolved incident backlog',
      status: SecurityScoreFactorStatus.FAIL,
      severity: open.some((incident) => incident.severity === EventSeverity.CRITICAL)
        ? EventSeverity.HIGH
        : EventSeverity.MEDIUM,
      points: remediationPoints * remediationRatio,
      reason: `${open.length} incident(s) remain unresolved relative to recent resolution progress.`,
      assetType: 'organization',
      assetId: null,
      assetName: 'Incident backlog',
      evidenceSource: 'security_incidents',
      evidenceAt: null,
      metadata: { open: open.length, resolvedInWindow: resolvedInWindow.length },
    });
  }

  let severityLoad = 0;
  for (const incident of open) {
    severityLoad +=
      incident.severity === EventSeverity.CRITICAL
        ? 3
        : incident.severity === EventSeverity.HIGH
          ? 2
          : incident.severity === EventSeverity.MEDIUM
            ? 1
            : 0.5;
  }
  const severityDeduction = Math.min(severityPoints, severityLoad * 2);
  controls.push({
    key: 'incident.severity_load',
    label: 'Unresolved severity load',
    status:
      open.length === 0
        ? SecurityScoreFactorStatus.PASS
        : SecurityScoreFactorStatus.FAIL,
    points: severityPoints,
    earned: round(severityPoints - severityDeduction),
    detail:
      open.length === 0
        ? 'No unresolved incidents are recorded.'
        : `${open.length} unresolved incident(s) carry a weighted severity load of ${round(severityLoad)}.`,
    evidenceSource: 'security_incidents.severity/status',
    evidenceAt: null,
  });
  // Distribute the control's severity deduction across the high/critical
  // incidents that caused it. The allocated points never exceed the control's
  // 20-point budget, so one incident cannot be counted twice.
  const highSeverity = open.filter(
    (incident) =>
      incident.severity === EventSeverity.CRITICAL || incident.severity === EventSeverity.HIGH,
  );
  const highWeight = highSeverity.reduce(
    (sum, incident) => sum + (incident.severity === EventSeverity.CRITICAL ? 3 : 2),
    0,
  );
  if (severityDeduction > 0 && highWeight > 0) {
    for (const incident of highSeverity) {
      const share = incident.severity === EventSeverity.CRITICAL ? 3 : 2;
      deductions.push({
        key: `incident:${incident.id}:severity`,
        categoryKey: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
        label: `Unresolved ${incident.severity.toLowerCase()} incident: ${incident.title}`,
        status: SecurityScoreFactorStatus.FAIL,
        severity: incident.severity,
        points: round((severityDeduction * share) / highWeight, 2),
        reason: 'An unresolved high-severity incident reduces the incident management score.',
        assetType: 'incident',
        assetId: incident.id,
        assetName: incident.title,
        evidenceSource: 'security_incidents',
        evidenceAt: incident.detectedAt.toISOString(),
        metadata: { severity: incident.severity, status: incident.status },
      });
    }
  } else if (severityDeduction > 0) {
    deductions.push({
      key: 'incident:severity:backlog',
      categoryKey: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
      label: 'Accumulated unresolved severity load',
      status: SecurityScoreFactorStatus.FAIL,
      severity: EventSeverity.MEDIUM,
      points: severityDeduction,
      reason: 'Unresolved medium or low severity incidents accumulate into a measurable severity load.',
      assetType: 'organization',
      assetId: null,
      assetName: 'Incident backlog',
      evidenceSource: 'security_incidents',
      evidenceAt: null,
      metadata: {},
    });
  }

  const score = round(clamp(100 - deductions.reduce((sum, item) => sum + item.points, 0)));
  const coveragePercent =
    n > 0 ? round((monitoring / n) * 100) : dataset.incidents.length > 0 ? 100 : 0;
  const counts = statusCounts(controls);

  return {
    key: SecurityScoreCategoryKey.INCIDENT_MANAGEMENT,
    label: CATEGORY_LABELS[SecurityScoreCategoryKey.INCIDENT_MANAGEMENT],
    weight,
    effectiveWeight: 0,
    connected: true,
    status: SecurityScoreStatus.AVAILABLE,
    score,
    coveragePercent,
    ...counts,
    controls,
    deductions,
    evidence: {
      openIncidents: open.length,
      resolvedInWindow: resolvedInWindow.length,
      monitoredWebsites: monitoring,
      websites: n,
      severityLoad: round(severityLoad),
    },
    summary:
      score >= 90
        ? 'Incidents are owned, triaged and remediated within target windows.'
        : 'Unresolved incidents, ownership gaps or missing monitoring evidence reduce the score.',
  };
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

export function evaluateSecurityHealth(
  dataset: ScoreDataset,
  config: ScoreConfig,
  now: Date,
): SecurityHealthEvaluation {
  const weights = config.weights;
  const categories: CategoryEvaluation[] = [
    evaluateWebsiteProtection(dataset, weights[SecurityScoreCategoryKey.WEBSITE_PROTECTION], now),
    evaluateApiSecurity(dataset, weights[SecurityScoreCategoryKey.API_SECURITY], now, config.freshnessDays),
    evaluateCloudCompliance(dataset, weights[SecurityScoreCategoryKey.CLOUD_COMPLIANCE], now, config.freshnessDays),
    evaluateIncidentManagement(dataset, weights[SecurityScoreCategoryKey.INCIDENT_MANAGEMENT], now),
  ];

  const totalWeight = categories.reduce((sum, category) => sum + category.weight, 0);
  const connected = categories.filter((category) => category.connected);
  const connectedWeight = connected.reduce((sum, category) => sum + category.weight, 0);
  for (const category of categories) {
    category.effectiveWeight =
      category.connected && connectedWeight > 0
        ? round((category.weight / connectedWeight) * 100)
        : 0;
  }

  const reasons: string[] = [];
  for (const category of categories) {
    if (category.connected) continue;
    reasons.push(
      `${category.label} is not connected, so its ${category.weight}% weight is excluded and redistributed across connected categories rather than scored as a pass.`,
    );
  }

  const coveragePercent =
    connectedWeight > 0
      ? round(
          connected.reduce(
            (sum, category) => sum + category.coveragePercent * category.effectiveWeight,
            0,
          ) / 100,
        )
      : 0;

  const score =
    connectedWeight > 0
      ? round(
          connected.reduce(
            (sum, category) => sum + (category.score ?? 0) * category.effectiveWeight,
            0,
          ) / 100,
        )
      : null;

  const available = score !== null && coveragePercent >= config.minimumCoverage;
  if (!available && score !== null) {
    reasons.push(
      `Evidence coverage is ${coveragePercent}%, below the ${config.minimumCoverage}% minimum. The overall score is withheld as Insufficient Data.`,
    );
  }
  if (connected.length === 0) {
    reasons.push('No scoring category has connected evidence, so no score can be published.');
  }

  const sourceUpdatedAt = latestSourceUpdate(dataset);

  return {
    scoringVersion: SCORING_VERSION,
    status: available ? SecurityScoreStatus.AVAILABLE : SecurityScoreStatus.INSUFFICIENT_DATA,
    score: available ? score : null,
    posture: available && score !== null ? postureFor(score, config.thresholds) : null,
    coveragePercent,
    minimumCoverage: config.minimumCoverage,
    totalWeight,
    connectedWeight,
    categories,
    reasons,
    evidence: {
      websites: dataset.websites.length,
      incidents: dataset.incidents.length,
      endpoints: dataset.endpoints.length,
      findings: dataset.findings.length,
      complianceControls: dataset.controls.length,
      cloudIntegrations: dataset.integrations.length,
      routeLimits: dataset.routeLimitCount,
      connectedCategories: connected.map((category) => category.key),
    },
    sourceUpdatedAt,
    calculatedAt: now,
  };
}

function latestSourceUpdate(dataset: ScoreDataset): Date | null {
  let latest: Date | null = null;
  const consider = (value: Date | null | undefined) => {
    if (value && (latest === null || value.getTime() > latest.getTime())) latest = value;
  };
  for (const website of dataset.websites) {
    consider(website.lastTrafficAt);
    consider(website.trafficVerifiedAt);
  }
  for (const incident of dataset.incidents) consider(incident.updatedAt);
  for (const finding of dataset.findings) consider(finding.lastSeenAt);
  for (const control of dataset.controls) {
    consider(control.evidenceUpdatedAt);
    consider(control.lastReviewedAt);
  }
  for (const integration of dataset.integrations) consider(integration.lastSyncAt);
  return latest;
}
