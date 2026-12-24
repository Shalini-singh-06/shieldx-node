import { Injectable } from '@nestjs/common';
import {
  ComplianceControlStatus,
  ComplianceFramework,
  Prisma,
  type ComplianceControl,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  present,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type {
  ComplianceControlQuery,
  ComplianceSummaryQuery,
  CreateComplianceControlInput,
  UpdateComplianceControlInput,
} from './dto/compliance.dto';

export const FRAMEWORK_LABELS: Record<ComplianceFramework, string> = {
  [ComplianceFramework.ISO_27001]: 'ISO/IEC 27001',
  [ComplianceFramework.SOC_2]: 'SOC 2',
  [ComplianceFramework.GDPR]: 'GDPR',
};

export const STATUS_LABELS: Record<ComplianceControlStatus, string> = {
  [ComplianceControlStatus.NOT_ASSESSED]: 'Not assessed',
  [ComplianceControlStatus.COMPLIANT]: 'Compliant',
  [ComplianceControlStatus.PARTIALLY_COMPLIANT]: 'Partially compliant',
  [ComplianceControlStatus.NON_COMPLIANT]: 'Non-compliant',
  [ComplianceControlStatus.NEEDS_REVIEW]: 'Needs review',
};

/**
 * Starter control stubs created when an organization initializes a framework.
 * They are deliberately generic and marked NOT_ASSESSED: ShieldX does not
 * assert that any of these controls are met until the organization records a
 * status and supporting evidence itself.
 */
export const DEFAULT_CONTROLS: Record<
  ComplianceFramework,
  Array<{ code: string; title: string; description: string }>
> = {
  [ComplianceFramework.ISO_27001]: [
    { code: 'A.5.1', title: 'Policies for information security', description: 'Security policy set is defined, approved and reviewed.' },
    { code: 'A.5.7', title: 'Threat intelligence', description: 'Threat intelligence is collected and used to inform controls.' },
    { code: 'A.5.24', title: 'Information security incident management', description: 'Incident response responsibilities and procedures are established.' },
    { code: 'A.5.29', title: 'Information security during disruption', description: 'Continuity arrangements are planned and tested.' },
    { code: 'A.8.8', title: 'Management of technical vulnerabilities', description: 'Technical vulnerabilities are identified and remediated on a defined timeline.' },
    { code: 'A.8.16', title: 'Monitoring activities', description: 'Networks, systems and applications are monitored for anomalies.' },
    { code: 'A.8.20', title: 'Networks security', description: 'Networks are protected, monitored and controlled.' },
    { code: 'A.8.24', title: 'Use of cryptography', description: 'Cryptographic controls and key management follow policy.' },
    { code: 'A.8.32', title: 'Change management', description: 'Changes to information processing facilities are controlled.' },
  ],
  [ComplianceFramework.SOC_2]: [
    { code: 'CC6.1', title: 'Logical access controls', description: 'Access is restricted to authorized users through defined controls.' },
    { code: 'CC6.6', title: 'Boundary protection', description: 'System boundaries are protected against unauthorized access.' },
    { code: 'CC6.7', title: 'Data transmission protection', description: 'Data in transit is protected against unauthorized disclosure.' },
    { code: 'CC7.1', title: 'Configuration and vulnerability monitoring', description: 'Configurations and vulnerabilities are monitored for changes.' },
    { code: 'CC7.2', title: 'Anomaly detection', description: 'Security events are monitored and anomalies detected.' },
    { code: 'CC7.3', title: 'Security incident evaluation', description: 'Security events are evaluated to determine whether they are incidents.' },
    { code: 'CC7.4', title: 'Incident response', description: 'Incidents are contained, remediated and communicated.' },
    { code: 'CC8.1', title: 'Change management', description: 'Infrastructure and software changes are authorized and tested.' },
  ],
  [ComplianceFramework.GDPR]: [
    { code: 'Art.5', title: 'Principles of processing', description: 'Personal data is processed lawfully, fairly and transparently.' },
    { code: 'Art.25', title: 'Data protection by design', description: 'Technical and organizational measures implement data protection principles.' },
    { code: 'Art.30', title: 'Records of processing activities', description: 'Processing activities are documented and maintained.' },
    { code: 'Art.32', title: 'Security of processing', description: 'Appropriate technical and organizational security measures are applied.' },
    { code: 'Art.33', title: 'Breach notification to supervisory authority', description: 'A process exists to notify breaches within required timeframes.' },
    { code: 'Art.34', title: 'Communication to data subjects', description: 'A process exists to communicate high-risk breaches to affected people.' },
    { code: 'Art.35', title: 'Data protection impact assessment', description: 'High-risk processing is assessed before it begins.' },
  ],
};

export interface ComplianceFrameworkSummary {
  framework: ComplianceFramework;
  label: string;
  total: number;
  assessed: number;
  compliant: number;
  partiallyCompliant: number;
  nonCompliant: number;
  needsReview: number;
  notAssessed: number;
  missingEvidence: number;
  reviewOverdue: number;
  coveragePercent: number | null;
  evidencePercent: number | null;
  lastUpdatedAt: string | null;
}

export interface ComplianceSummaryResult {
  generatedAt: string;
  frameworks: ComplianceFrameworkSummary[];
  totals: Omit<ComplianceFrameworkSummary, 'framework' | 'label' | 'lastUpdatedAt'> & {
    lastUpdatedAt: string | null;
  };
  gaps: Array<{
    id: string;
    framework: ComplianceFramework;
    frameworkLabel: string;
    code: string;
    title: string;
    status: ComplianceControlStatus;
    evidenceMissing: boolean;
    reviewOverdue: boolean;
    ownerName: string;
  }>;
  note: string;
}

function statusCounts(rows: ComplianceControl[]) {
  const counts = {
    compliant: 0,
    partiallyCompliant: 0,
    nonCompliant: 0,
    needsReview: 0,
    notAssessed: 0,
  };
  for (const row of rows) {
    switch (row.status) {
      case ComplianceControlStatus.COMPLIANT:
        counts.compliant += 1;
        break;
      case ComplianceControlStatus.PARTIALLY_COMPLIANT:
        counts.partiallyCompliant += 1;
        break;
      case ComplianceControlStatus.NON_COMPLIANT:
        counts.nonCompliant += 1;
        break;
      case ComplianceControlStatus.NEEDS_REVIEW:
        counts.needsReview += 1;
        break;
      default:
        counts.notAssessed += 1;
    }
  }
  return counts;
}

/**
 * Builds the executive compliance roll-up from stored control rows only.
 * "Coverage" is the share of controls the organization has assessed; it is not
 * a certification or a guarantee of compliance.
 */
export function summarizeCompliance(
  rows: ComplianceControl[],
  now: Date = new Date(),
): ComplianceSummaryResult {
  const byFramework = new Map<ComplianceFramework, ComplianceControl[]>();
  for (const framework of Object.values(ComplianceFramework)) {
    byFramework.set(framework, []);
  }
  for (const row of rows) {
    byFramework.get(row.framework)?.push(row);
  }

  const frameworks: ComplianceFrameworkSummary[] = [];
  let lastUpdated: Date | null = null;

  for (const [framework, controls] of byFramework) {
    const counts = statusCounts(controls);
    const assessed =
      counts.compliant + counts.partiallyCompliant + counts.nonCompliant + counts.needsReview;
    const missingEvidence = controls.filter(
      (control) =>
        control.status !== ComplianceControlStatus.NOT_ASSESSED && !control.evidenceUrl,
    ).length;
    const reviewOverdue = controls.filter(
      (control) =>
        control.status !== ComplianceControlStatus.NOT_ASSESSED &&
        control.nextReviewAt !== null &&
        control.nextReviewAt.getTime() < now.getTime(),
    ).length;
    const updatedAt = controls.reduce<Date | null>((latest, control) => {
      if (!latest || control.updatedAt > latest) {
        return control.updatedAt;
      }
      return latest;
    }, null);
    if (updatedAt && (!lastUpdated || updatedAt > lastUpdated)) {
      lastUpdated = updatedAt;
    }

    frameworks.push({
      framework,
      label: FRAMEWORK_LABELS[framework] ?? framework,
      total: controls.length,
      assessed,
      ...counts,
      missingEvidence,
      reviewOverdue,
      coveragePercent:
        controls.length === 0 ? null : Math.round((assessed / controls.length) * 100),
      evidencePercent:
        assessed === 0
          ? null
          : Math.round(((assessed - missingEvidence) / assessed) * 100),
      lastUpdatedAt: updatedAt ? updatedAt.toISOString() : null,
    });
  }

  const totals = {
    total: rows.length,
    assessed: 0,
    compliant: 0,
    partiallyCompliant: 0,
    nonCompliant: 0,
    needsReview: 0,
    notAssessed: 0,
    missingEvidence: 0,
    reviewOverdue: 0,
    coveragePercent: null as number | null,
    evidencePercent: null as number | null,
    lastUpdatedAt: lastUpdated ? lastUpdated.toISOString() : null,
  };
  for (const framework of frameworks) {
    totals.assessed += framework.assessed;
    totals.compliant += framework.compliant;
    totals.partiallyCompliant += framework.partiallyCompliant;
    totals.nonCompliant += framework.nonCompliant;
    totals.needsReview += framework.needsReview;
    totals.notAssessed += framework.notAssessed;
    totals.missingEvidence += framework.missingEvidence;
    totals.reviewOverdue += framework.reviewOverdue;
  }
  totals.coveragePercent =
    totals.total === 0 ? null : Math.round((totals.assessed / totals.total) * 100);
  totals.evidencePercent =
    totals.assessed === 0
      ? null
      : Math.round(((totals.assessed - totals.missingEvidence) / totals.assessed) * 100);

  const gaps = rows
    .filter(
      (control) =>
        control.status === ComplianceControlStatus.NON_COMPLIANT ||
        control.status === ComplianceControlStatus.NEEDS_REVIEW ||
        (control.status !== ComplianceControlStatus.NOT_ASSESSED && !control.evidenceUrl),
    )
    .sort((left, right) => {
      const rank = (status: ComplianceControlStatus) =>
        status === ComplianceControlStatus.NON_COMPLIANT
          ? 0
          : status === ComplianceControlStatus.NEEDS_REVIEW
            ? 1
            : 2;
      return rank(left.status) - rank(right.status) || left.code.localeCompare(right.code);
    })
    .slice(0, 25)
    .map((control) => ({
      id: control.id,
      framework: control.framework,
      frameworkLabel: FRAMEWORK_LABELS[control.framework] ?? control.framework,
      code: control.code,
      title: control.title,
      status: control.status,
      evidenceMissing:
        control.status !== ComplianceControlStatus.NOT_ASSESSED && !control.evidenceUrl,
      reviewOverdue:
        control.nextReviewAt !== null && control.nextReviewAt.getTime() < now.getTime(),
      ownerName: control.ownerName,
    }));

  return {
    generatedAt: now.toISOString(),
    frameworks,
    totals,
    gaps,
    note:
      'Status reflects only controls your organization recorded in ShieldX. ' +
      'ShieldX does not certify a framework or guarantee compliance.',
  };
}

@Injectable()
export class ComplianceService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  async list(access: OrganizationAccess, auth: AuthContext, query: ComplianceControlQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ComplianceControlWhereInput = {
        organizationId: access.organizationId,
        ...(query.framework ? { framework: query.framework } : {}),
        ...(query.status ? { status: query.status } : {}),
        ...(query.search
          ? {
              OR: [
                { code: { contains: query.search, mode: 'insensitive' } },
                { title: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.complianceControl.findMany({
          where,
          orderBy: [{ framework: 'asc' }, { code: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.complianceControl.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async get(access: OrganizationAccess, auth: AuthContext, controlId: string) {
    assertValidId(controlId);
    return this.run(access, auth, async (tx) => {
      const control = await tx.complianceControl.findFirst({
        where: { id: controlId, organizationId: access.organizationId },
      });
      present(control, 'Compliance control not found');
      return control;
    });
  }

  async create(access: OrganizationAccess, auth: AuthContext, input: CreateComplianceControlInput) {
    return this.run(access, auth, async (tx) => {
      const existing = await tx.complianceControl.findFirst({
        where: {
          organizationId: access.organizationId,
          framework: input.framework,
          code: input.code,
        },
        select: { id: true },
      });
      if (existing) {
        throw errors.conflict('A control with this code already exists for the framework');
      }
      const now = new Date();
      const evidenceUrl = input.evidenceUrl ?? null;
      const control = await tx.complianceControl.create({
        data: {
          organizationId: access.organizationId,
          framework: input.framework,
          code: input.code,
          title: input.title,
          description: input.description,
          status: input.status,
          ownerId: input.ownerId ?? null,
          ownerName: input.ownerName ?? '',
          evidenceUrl,
          evidenceNotes: input.evidenceNotes,
          evidenceUpdatedAt: evidenceUrl ? now : null,
          lastReviewedAt: input.lastReviewedAt ?? null,
          nextReviewAt: input.nextReviewAt ?? null,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'compliance.control.created',
        'compliance_control',
        control.id,
        { framework: control.framework, code: control.code },
      );
      return control;
    });
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    controlId: string,
    input: UpdateComplianceControlInput,
  ) {
    assertValidId(controlId);
    return this.run(access, auth, async (tx) => {
      const existing = await tx.complianceControl.findFirst({
        where: { id: controlId, organizationId: access.organizationId },
      });
      present(existing, 'Compliance control not found');

      const evidenceChanged =
        input.evidenceUrl !== undefined && (input.evidenceUrl ?? null) !== existing.evidenceUrl;
      const control = await tx.complianceControl.update({
        where: { id: existing.id },
        data: {
          ...(input.title !== undefined ? { title: input.title } : {}),
          ...(input.description !== undefined ? { description: input.description } : {}),
          ...(input.status !== undefined ? { status: input.status } : {}),
          ...(input.ownerId !== undefined ? { ownerId: input.ownerId } : {}),
          ...(input.ownerName !== undefined ? { ownerName: input.ownerName } : {}),
          ...(input.evidenceUrl !== undefined ? { evidenceUrl: input.evidenceUrl } : {}),
          ...(input.evidenceNotes !== undefined ? { evidenceNotes: input.evidenceNotes } : {}),
          ...(evidenceChanged ? { evidenceUpdatedAt: new Date() } : {}),
          ...(input.lastReviewedAt !== undefined
            ? { lastReviewedAt: input.lastReviewedAt }
            : {}),
          ...(input.nextReviewAt !== undefined ? { nextReviewAt: input.nextReviewAt } : {}),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'compliance.control.updated',
        'compliance_control',
        control.id,
        { status: control.status },
      );
      return control;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext, controlId: string) {
    assertValidId(controlId);
    return this.run(access, auth, async (tx) => {
      const control = await tx.complianceControl.findFirst({
        where: { id: controlId, organizationId: access.organizationId },
      });
      present(control, 'Compliance control not found');
      await tx.complianceControl.delete({ where: { id: control.id } });
      await this.recordAudit(
        tx,
        access,
        auth,
        'compliance.control.deleted',
        'compliance_control',
        control.id,
        { framework: control.framework, code: control.code },
      );
      return { id: control.id, deleted: true };
    });
  }

  /**
   * Creates the framework's starter control stubs that do not exist yet.
   * Existing controls are never overwritten, so recorded evidence is preserved.
   */
  async initialize(access: OrganizationAccess, auth: AuthContext, framework: ComplianceFramework) {
    return this.run(access, auth, async (tx) => {
      const existing = await tx.complianceControl.findMany({
        where: { organizationId: access.organizationId, framework },
        select: { code: true },
      });
      const existingCodes = new Set(existing.map((row) => row.code));
      const stubs = (DEFAULT_CONTROLS[framework] ?? []).filter((row) => !existingCodes.has(row.code));
      if (stubs.length > 0) {
        await tx.complianceControl.createMany({
          data: stubs.map((row) => ({
            organizationId: access.organizationId,
            framework,
            code: row.code,
            title: row.title,
            description: row.description,
            status: ComplianceControlStatus.NOT_ASSESSED,
            createdById: auth.user.id,
          })),
        });
        await this.recordAudit(
          tx,
          access,
          auth,
          'compliance.framework.initialized',
          'compliance_framework',
          null,
          { framework, created: stubs.length },
        );
      }
      const rows = await tx.complianceControl.findMany({
        where: { organizationId: access.organizationId, framework },
      });
      return {
        framework,
        created: stubs.length,
        summary: summarizeCompliance(rows).frameworks[0] ?? null,
      };
    });
  }

  async summary(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ComplianceSummaryQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const rows = await tx.complianceControl.findMany({
        where: {
          organizationId: access.organizationId,
          ...(query.framework ? { framework: query.framework } : {}),
        },
      });
      return {
        ...summarizeCompliance(rows),
        frameworkLabels: FRAMEWORK_LABELS,
        statusLabels: STATUS_LABELS,
      };
    });
  }
}
