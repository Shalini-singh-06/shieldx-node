import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  Prisma,
  SslCertificateChange,
  SslCheckTrigger,
  SslMonitorStatus,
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
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import type {
  RecheckTargetsInput,
  SslHistoryQuery,
  SslTargetQuery,
  UpdateSslSettingsInput,
} from './dto/ssl-intelligence.dto';
import {
  DEFAULT_WARNING_THRESHOLDS,
  detectCertificateChange,
  normalizeThresholds,
  thresholdBucket,
} from './ssl-status';
import {
  TlsCertificateChecker,
  type TlsCheckOutcome,
} from './tls-certificate.checker';

const STATUS_LABELS: Record<SslMonitorStatus, string> = {
  VALID: 'Valid',
  EXPIRING_SOON: 'Expiring soon',
  EXPIRED: 'Expired',
  INVALID: 'Invalid certificate',
  CHAIN_INVALID: 'Chain validation failed',
  MONITORING_ERROR: 'Monitoring error',
  UNKNOWN: 'Unknown',
};

const CERTIFICATE_ISSUES = new Set<SslMonitorStatus>([
  SslMonitorStatus.EXPIRED,
  SslMonitorStatus.INVALID,
  SslMonitorStatus.CHAIN_INVALID,
]);

export interface WebsiteSummary {
  id: string;
  name: string;
  domain: string;
  environment: string;
}

export interface TargetRecord {
  id: string;
  organizationId: string;
  websiteId: string;
  hostname: string;
  port: number;
  enabled: boolean;
  source: string;
  lastStatus: SslMonitorStatus;
  lastCheckedAt: Date | null;
  lastSuccessfulCheckAt: Date | null;
  lastIssuer: string | null;
  lastValidTo: Date | null;
  lastRemainingDays: number | null;
  lastChangeType: SslCertificateChange;
  consecutiveFailures: number;
  website: WebsiteSummary;
}

export interface ResultRecord {
  id: string;
  trigger: SslCheckTrigger;
  status: SslMonitorStatus;
  errorCode: string | null;
  errorMessage: string | null;
  checkedAt: Date;
  durationMs: number | null;
  resolvedAddresses: string[];
  hostname: string;
  port: number;
  subject: string | null;
  issuer: string | null;
  commonName: string | null;
  sans: string[];
  serialNumber: string | null;
  fingerprintSha256: string | null;
  signatureAlgorithm: string | null;
  publicKeyAlgorithm: string | null;
  publicKeyBits: number | null;
  validFrom: Date | null;
  validTo: Date | null;
  remainingDays: number | null;
  tlsVersion: string | null;
  cipherName: string | null;
  hostnameVerified: boolean;
  chainValid: boolean;
  trustError: string | null;
  chain: Prisma.JsonValue | null;
  changeType: SslCertificateChange;
  previousFingerprint: string | null;
}

function normalizeHostname(input: string): string | null {
  let value = input.trim().toLowerCase();
  if (!value) return null;
  try {
    if (value.includes('://')) {
      value = new URL(value).hostname;
    }
  } catch {
    return null;
  }
  value = value
    .replace(/^\/+/, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
  if (!value || value.length > 253 || value.includes('*')) return null;
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(value)) return null;
  return value;
}

function presentResult(result: ResultRecord) {
  return {
    id: result.id,
    trigger: result.trigger,
    status: result.status,
    errorCode: result.errorCode,
    errorMessage: result.errorMessage,
    checkedAt: result.checkedAt,
    durationMs: result.durationMs,
    resolvedAddresses: result.resolvedAddresses,
    hostname: result.hostname,
    port: result.port,
    subject: result.subject,
    issuer: result.issuer,
    commonName: result.commonName,
    sans: result.sans,
    serialNumber: result.serialNumber,
    fingerprintSha256: result.fingerprintSha256,
    signatureAlgorithm: result.signatureAlgorithm,
    publicKeyAlgorithm: result.publicKeyAlgorithm,
    publicKeyBits: result.publicKeyBits,
    validFrom: result.validFrom,
    validTo: result.validTo,
    remainingDays: result.remainingDays,
    tlsVersion: result.tlsVersion,
    cipherName: result.cipherName,
    hostnameVerified: result.hostnameVerified,
    chainValid: result.chainValid,
    trustError: result.trustError,
    chain: Array.isArray(result.chain) ? result.chain : [],
    changeType: result.changeType,
    previousFingerprint: result.previousFingerprint,
  };
}

function presentTarget(target: TargetRecord, latest: ResultRecord | null) {
  return {
    id: target.id,
    hostname: target.hostname,
    port: target.port,
    enabled: target.enabled,
    source: target.source,
    status: target.lastStatus,
    website: target.website,
    lastCheckedAt: target.lastCheckedAt,
    lastSuccessfulCheckAt: target.lastSuccessfulCheckAt,
    lastIssuer: target.lastIssuer,
    lastValidTo: target.lastValidTo,
    lastRemainingDays: target.lastRemainingDays,
    lastChangeType: target.lastChangeType,
    consecutiveFailures: target.consecutiveFailures,
    monitoringActive: target.lastSuccessfulCheckAt !== null,
    latest: latest ? presentResult(latest) : null,
  };
}

@Injectable()
export class SslIntelligenceService extends ScopedService {
  private readonly manualCooldownSeconds: number;
  private readonly maxConcurrent: number;
  private readonly maxTargetsPerSweep: number;
  private readonly inFlight = new Set<string>();

  constructor(
    database: DatabaseService,
    private readonly checker: TlsCertificateChecker,
    config: ConfigService,
  ) {
    super(database);
    this.manualCooldownSeconds =
      config.get<number>('SSL_MONITOR_MANUAL_COOLDOWN_SECONDS') ?? 30;
    this.maxConcurrent = config.get<number>('SSL_MONITOR_MAX_CONCURRENT') ?? 4;
    this.maxTargetsPerSweep =
      config.get<number>('SSL_MONITOR_MAX_TARGETS_PER_SWEEP') ?? 250;
  }

  async listTargets(
    access: OrganizationAccess,
    auth: AuthContext,
    query: SslTargetQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.ensureTargets(tx, access.organizationId);
      const where: Prisma.SslMonitorTargetWhereInput = {
        organizationId: access.organizationId,
        enabled: true,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.status ? { lastStatus: query.status } : {}),
        ...(query.issuer
          ? { lastIssuer: { contains: query.issuer, mode: 'insensitive' } }
          : {}),
        ...this.expiryWhere(query.expiry),
        ...(query.search
          ? {
              OR: [
                { hostname: { contains: query.search, mode: 'insensitive' } },
                {
                  website: {
                    name: { contains: query.search, mode: 'insensitive' },
                  },
                },
                {
                  website: {
                    domain: { contains: query.search, mode: 'insensitive' },
                  },
                },
              ],
            }
          : {}),
      };

      const [targets, total] = await Promise.all([
        tx.sslMonitorTarget.findMany({
          where,
          include: {
            website: {
              select: { id: true, name: true, domain: true, environment: true },
            },
            results: { orderBy: { checkedAt: 'desc' }, take: 1 },
          },
          orderBy: [{ lastRemainingDays: 'asc' }, { hostname: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.sslMonitorTarget.count({ where }),
      ]);

      return page(
        targets.map((target) =>
          presentTarget(
            target as unknown as TargetRecord,
            (target.results[0] as ResultRecord | undefined) ?? null,
          ),
        ),
        total,
        query,
      );
    });
  }

  private expiryWhere(expiry: SslTargetQuery['expiry']): Prisma.SslMonitorTargetWhereInput {
    if (expiry === 'ALL') return {};
    if (expiry === 'EXPIRED') {
      return { lastStatus: SslMonitorStatus.EXPIRED };
    }
    const days = Number(expiry.replace('WITHIN_', ''));
    return {
      lastStatus: { in: [SslMonitorStatus.VALID, SslMonitorStatus.EXPIRING_SOON] },
      lastRemainingDays: { gte: 0, lte: days },
    };
  }

  async overview(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      await this.ensureTargets(tx, access.organizationId);
      const settings = await this.ensureSettings(tx, access.organizationId);
      const thresholds = normalizeThresholds(settings.warningThresholdDays);

      const grouped = await tx.sslMonitorTarget.groupBy({
        by: ['lastStatus'],
        where: { organizationId: access.organizationId, enabled: true },
        _count: { _all: true },
      });
      const byStatus = new Map<SslMonitorStatus, number>();
      for (const row of grouped) {
        byStatus.set(row.lastStatus, row._count._all);
      }

      const base = { organizationId: access.organizationId, enabled: true };
      const [
        total,
        expiring30,
        expiring7,
        monitoringActive,
        lastSweep,
        upcoming,
      ] = await Promise.all([
        tx.sslMonitorTarget.count({ where: base }),
        tx.sslMonitorTarget.count({
          where: {
            ...base,
            lastStatus: {
              in: [SslMonitorStatus.VALID, SslMonitorStatus.EXPIRING_SOON],
            },
            lastRemainingDays: { gte: 0, lte: 30 },
          },
        }),
        tx.sslMonitorTarget.count({
          where: {
            ...base,
            lastStatus: {
              in: [SslMonitorStatus.VALID, SslMonitorStatus.EXPIRING_SOON],
            },
            lastRemainingDays: { gte: 0, lte: 7 },
          },
        }),
        tx.sslMonitorTarget.count({
          where: { ...base, lastSuccessfulCheckAt: { not: null } },
        }),
        tx.sslCheckResult.findFirst({
          where: { organizationId: access.organizationId },
          orderBy: { checkedAt: 'desc' },
          select: { checkedAt: true },
        }),
        tx.sslMonitorTarget.findMany({
          where: {
            ...base,
            lastStatus: {
              in: [SslMonitorStatus.VALID, SslMonitorStatus.EXPIRING_SOON],
            },
            lastRemainingDays: { gte: 0, lte: Math.max(...thresholds) },
          },
          include: {
            website: {
              select: { id: true, name: true, domain: true, environment: true },
            },
            results: { orderBy: { checkedAt: 'desc' }, take: 1 },
          },
          orderBy: [{ lastRemainingDays: 'asc' }, { hostname: 'asc' }],
          take: 25,
        }),
      ]);

      return {
        summary: {
          totalDomains: total,
          valid: byStatus.get(SslMonitorStatus.VALID) ?? 0,
          expiringSoon:
            byStatus.get(SslMonitorStatus.EXPIRING_SOON) ?? 0,
          expiringWithin30Days: expiring30,
          expiringWithin7Days: expiring7,
          expired: byStatus.get(SslMonitorStatus.EXPIRED) ?? 0,
          invalid: byStatus.get(SslMonitorStatus.INVALID) ?? 0,
          chainInvalid: byStatus.get(SslMonitorStatus.CHAIN_INVALID) ?? 0,
          monitoringErrors:
            byStatus.get(SslMonitorStatus.MONITORING_ERROR) ?? 0,
          unknown: byStatus.get(SslMonitorStatus.UNKNOWN) ?? 0,
          monitoringActive,
        },
        thresholds,
        lastCheckAt: lastSweep?.checkedAt ?? null,
        settings: {
          warningThresholdDays: thresholds,
          checkIntervalSeconds: settings.checkIntervalSeconds,
          notificationsEnabled: settings.notificationsEnabled,
        },
        upcomingExpirations: upcoming.map((target) =>
          presentTarget(
            target as unknown as TargetRecord,
            (target.results[0] as ResultRecord | undefined) ?? null,
          ),
        ),
      };
    });
  }

  async detail(
    access: OrganizationAccess,
    auth: AuthContext,
    targetId: string,
    historyQuery: SslHistoryQuery = { limit: 50, offset: 0 },
  ) {
    assertValidId(targetId);
    return this.run(access, auth, async (tx) => {
      await this.ensureTargets(tx, access.organizationId);
      const settings = await this.ensureSettings(tx, access.organizationId);
      const target = await tx.sslMonitorTarget.findFirst({
        where: {
          id: targetId,
          organizationId: access.organizationId,
          enabled: true,
        },
        include: {
          website: {
            select: { id: true, name: true, domain: true, environment: true },
          },
        },
      });
      present(target, 'Certificate target not found');

      const [history, total, previous] = await Promise.all([
        tx.sslCheckResult.findMany({
          where: { targetId, organizationId: access.organizationId },
          orderBy: { checkedAt: 'desc' },
          take: historyQuery.limit,
          skip: historyQuery.offset,
        }),
        tx.sslCheckResult.count({
          where: { targetId, organizationId: access.organizationId },
        }),
        tx.sslCheckResult.findFirst({
          where: {
            targetId,
            organizationId: access.organizationId,
            fingerprintSha256: { not: null },
          },
          orderBy: { checkedAt: 'desc' },
        }),
      ]);

      const records = history as unknown as ResultRecord[];
      return {
        target: presentTarget(target as unknown as TargetRecord, records[0] ?? null),
        history: records.map(presentResult),
        historyTotal: total,
        previousCertificate: previous
          ? {
              issuer: previous.issuer,
              subject: previous.subject,
              commonName: previous.commonName,
              validFrom: previous.validFrom,
              validTo: previous.validTo,
              fingerprintSha256: previous.fingerprintSha256,
              checkedAt: previous.checkedAt,
            }
          : null,
        thresholds: normalizeThresholds(settings.warningThresholdDays),
        settings: {
          warningThresholdDays: normalizeThresholds(settings.warningThresholdDays),
          checkIntervalSeconds: settings.checkIntervalSeconds,
          notificationsEnabled: settings.notificationsEnabled,
        },
      };
    });
  }

  async history(
    access: OrganizationAccess,
    auth: AuthContext,
    targetId: string,
    query: SslHistoryQuery,
  ) {
    assertValidId(targetId);
    return this.run(access, auth, async (tx) => {
      const target = await tx.sslMonitorTarget.findFirst({
        where: { id: targetId, organizationId: access.organizationId },
        select: { id: true },
      });
      present(target, 'Certificate target not found');
      const where = { targetId, organizationId: access.organizationId };
      const [items, total] = await Promise.all([
        tx.sslCheckResult.findMany({
          where,
          orderBy: { checkedAt: 'desc' },
          take: query.limit,
          skip: query.offset,
        }),
        tx.sslCheckResult.count({ where }),
      ]);
      return page((items as unknown as ResultRecord[]).map(presentResult), total, query);
    });
  }

  async recheck(access: OrganizationAccess, auth: AuthContext, targetId: string) {
    assertValidId(targetId);
    const loaded = await this.run(access, auth, async (tx) => {
      await this.ensureTargets(tx, access.organizationId);
      const target = await tx.sslMonitorTarget.findFirst({
        where: {
          id: targetId,
          organizationId: access.organizationId,
          enabled: true,
        },
        select: {
          id: true,
          hostname: true,
          port: true,
          lastCheckedAt: true,
          lastStatus: true,
        },
      });
      return presentValue(target, 'Certificate target not found');
    });

    if (this.inFlight.has(loaded.id)) {
      throw errors.conflict('A check for this certificate is already running');
    }
    if (
      loaded.lastCheckedAt &&
      loaded.lastStatus !== SslMonitorStatus.MONITORING_ERROR &&
      Date.now() - loaded.lastCheckedAt.getTime() < this.manualCooldownSeconds * 1_000
    ) {
      const retryAfter = Math.ceil(
        (this.manualCooldownSeconds * 1_000 -
          (Date.now() - loaded.lastCheckedAt.getTime())) /
          1_000,
      );
      throw errors.rateLimited(
        Math.max(1, retryAfter),
        'This certificate was checked recently; wait before rechecking',
      );
    }

    await this.performCheck(
      access.organizationId,
      loaded.id,
      SslCheckTrigger.MANUAL,
      auth.user.id,
    );
    return this.detail(access, auth, targetId, { limit: 50, offset: 0 });
  }

  async recheckMany(
    access: OrganizationAccess,
    auth: AuthContext,
    input: RecheckTargetsInput,
  ) {
    const targets = await this.run(access, auth, async (tx) => {
      await this.ensureTargets(tx, access.organizationId);
      return tx.sslMonitorTarget.findMany({
        where: {
          organizationId: access.organizationId,
          enabled: true,
          ...(input.websiteId ? { websiteId: input.websiteId } : {}),
          ...(input.targetIds && input.targetIds.length > 0
            ? { id: { in: input.targetIds } }
            : {}),
        },
        select: { id: true, hostname: true },
        orderBy: { lastCheckedAt: 'asc' },
        take: 25,
      });
    });

    const outcomes: Array<{
      id: string;
      hostname: string;
      ok: boolean;
      status?: SslMonitorStatus;
      error?: string;
    }> = [];
    await this.mapWithConcurrency(targets, this.maxConcurrent, async (target) => {
      try {
        const result = await this.performCheck(
          access.organizationId,
          target.id,
          SslCheckTrigger.MANUAL,
          auth.user.id,
        );
        outcomes.push({
          id: target.id,
          hostname: target.hostname,
          ok: true,
          status: result.status,
        });
      } catch (error) {
        outcomes.push({
          id: target.id,
          hostname: target.hostname,
          ok: false,
          error: error instanceof Error ? error.message : 'Check failed',
        });
      }
    });

    return {
      requested: targets.length,
      completed: outcomes.filter((entry) => entry.ok).length,
      results: outcomes,
    };
  }

  async getSettings(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const settings = await this.ensureSettings(tx, access.organizationId);
      return {
        warningThresholdDays: normalizeThresholds(settings.warningThresholdDays),
        checkIntervalSeconds: settings.checkIntervalSeconds,
        notificationsEnabled: settings.notificationsEnabled,
      };
    });
  }

  async updateSettings(
    access: OrganizationAccess,
    auth: AuthContext,
    input: UpdateSslSettingsInput,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.ensureSettings(tx, access.organizationId);
      const settings = await tx.sslMonitoringSettings.update({
        where: { organizationId: access.organizationId },
        data: {
          ...(input.warningThresholdDays
            ? {
                warningThresholdDays: normalizeThresholds(input.warningThresholdDays),
              }
            : {}),
          ...(input.checkIntervalSeconds === undefined
            ? {}
            : { checkIntervalSeconds: input.checkIntervalSeconds }),
          ...(input.notificationsEnabled === undefined
            ? {}
            : { notificationsEnabled: input.notificationsEnabled }),
        },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'ssl.settings.updated',
        'ssl_monitoring_settings',
        null,
        {
          warningThresholdDays: settings.warningThresholdDays,
          checkIntervalSeconds: settings.checkIntervalSeconds,
          notificationsEnabled: settings.notificationsEnabled,
        },
      );
      return {
        warningThresholdDays: normalizeThresholds(settings.warningThresholdDays),
        checkIntervalSeconds: settings.checkIntervalSeconds,
        notificationsEnabled: settings.notificationsEnabled,
      };
    });
  }

  /**
   * Scheduled sweep entry point used by the scheduler (no user session). All
   * reads and writes still run inside an organization transaction so RLS
   * applies. Checks run outside the transaction to avoid holding a connection
   * for the TLS timeout.
   */
  async sweepOrganization(organizationId: string): Promise<{
    evaluated: number;
    checked: number;
    failed: number;
  }> {
    const due = await this.database.withOrganization(organizationId, null, async (tx) => {
      await this.ensureTargets(tx, organizationId);
      const settings = await this.ensureSettings(tx, organizationId);
      const cutoff = new Date(Date.now() - settings.checkIntervalSeconds * 1_000);
      return tx.sslMonitorTarget.findMany({
        where: {
          organizationId,
          enabled: true,
          OR: [{ lastCheckedAt: null }, { lastCheckedAt: { lte: cutoff } }],
        },
        select: { id: true, hostname: true },
        orderBy: [{ lastCheckedAt: 'asc' }, { hostname: 'asc' }],
        take: this.maxTargetsPerSweep,
      });
    });

    let checked = 0;
    let failed = 0;
    await this.mapWithConcurrency(due, this.maxConcurrent, async (target) => {
      try {
        await this.performCheck(organizationId, target.id, SslCheckTrigger.SCHEDULED, null);
        checked += 1;
      } catch {
        failed += 1;
      }
    });
    return { evaluated: due.length, checked, failed };
  }

  private async performCheck(
    organizationId: string,
    targetId: string,
    trigger: SslCheckTrigger,
    actorId: string | null,
  ): Promise<{ status: SslMonitorStatus }> {
    if (this.inFlight.has(targetId)) {
      throw errors.conflict('A check for this certificate is already running');
    }
    this.inFlight.add(targetId);
    try {
      const context = await this.database.withOrganization(
        organizationId,
        actorId,
        async (tx) => {
          const target = await tx.sslMonitorTarget.findFirst({
            where: { id: targetId, organizationId, enabled: true },
          });
          present(target, 'Certificate target not found');
          const settings = await this.ensureSettings(tx, organizationId);
          const previous = await tx.sslCheckResult.findFirst({
            where: {
              targetId,
              organizationId,
              fingerprintSha256: { not: null },
            },
            orderBy: { checkedAt: 'desc' },
          });
          return {
            target,
            thresholds: normalizeThresholds(settings.warningThresholdDays),
            notificationsEnabled: settings.notificationsEnabled,
            previous: previous as unknown as ResultRecord | null,
          };
        },
      );

      const outcome = await this.checker.check(
        context.target.hostname,
        context.target.port,
        { warningThresholdDays: context.thresholds },
      );

      await this.database.withOrganization(organizationId, actorId, async (tx) => {
        await this.persistOutcome(
          tx,
          organizationId,
          context.target,
          context.previous,
          outcome,
          trigger,
          context.thresholds,
          context.notificationsEnabled,
        );
        if (trigger === SslCheckTrigger.MANUAL && actorId) {
          await tx.auditLog.create({
            data: {
              organizationId,
              actorId,
              action: 'ssl.check.completed',
              resourceType: 'ssl_monitor_target',
              resourceId: targetId,
              metadata: {
                status: outcome.status,
                trigger,
                durationMs: outcome.durationMs,
              },
            },
          });
        }
      });

      return { status: outcome.status };
    } finally {
      this.inFlight.delete(targetId);
    }
  }

  private async persistOutcome(
    tx: DatabaseTransaction,
    organizationId: string,
    target: {
      id: string;
      hostname: string;
      port: number;
      lastStatus: SslMonitorStatus;
      lastRemainingDays: number | null;
      lastValidTo: Date | null;
    },
    previous: ResultRecord | null,
    outcome: TlsCheckOutcome,
    trigger: SslCheckTrigger,
    thresholds: number[],
    notificationsEnabled: boolean,
  ): Promise<void> {
    const certificate = outcome.certificate;
    const changeType = certificate
      ? detectCertificateChange(
          previous
            ? {
                fingerprintSha256: previous.fingerprintSha256,
                issuer: previous.issuer,
                subject: previous.subject,
                commonName: previous.commonName,
                validTo: previous.validTo,
              }
            : null,
          {
            fingerprintSha256: certificate.fingerprintSha256,
            issuer: certificate.issuer,
            subject: certificate.subject,
            commonName: certificate.commonName,
            validTo: certificate.validTo,
          },
        )
      : SslCertificateChange.NONE;

    const checkedAt = new Date();
    await tx.sslCheckResult.create({
      data: {
        organizationId,
        targetId: target.id,
        trigger,
        status: outcome.status,
        errorCode: outcome.errorCode,
        errorMessage: outcome.errorMessage,
        checkedAt,
        durationMs: outcome.durationMs,
        resolvedAddresses: outcome.resolvedAddresses,
        hostname: target.hostname,
        port: target.port,
        subject: certificate?.subject ?? null,
        issuer: certificate?.issuer ?? null,
        commonName: certificate?.commonName ?? null,
        sans: certificate?.sans ?? [],
        serialNumber: certificate?.serialNumber ?? null,
        fingerprintSha256: certificate?.fingerprintSha256 ?? null,
        signatureAlgorithm: certificate?.signatureAlgorithm ?? null,
        publicKeyAlgorithm: certificate?.publicKeyAlgorithm ?? null,
        publicKeyBits: certificate?.publicKeyBits ?? null,
        validFrom: certificate?.validFrom ?? null,
        validTo: certificate?.validTo ?? null,
        remainingDays: certificate?.remainingDays ?? null,
        tlsVersion: outcome.tlsVersion,
        cipherName: outcome.cipherName,
        hostnameVerified: outcome.hostnameVerified,
        chainValid: outcome.chainValid,
        trustError: outcome.trustError,
        chain: outcome.chain as unknown as Prisma.InputJsonValue,
        changeType,
        previousFingerprint: previous?.fingerprintSha256 ?? null,
      },
    });

    await tx.sslMonitorTarget.update({
      where: { id: target.id },
      data: {
        lastStatus: outcome.status,
        lastCheckedAt: checkedAt,
        ...(certificate
          ? {
              lastSuccessfulCheckAt: checkedAt,
              lastIssuer: certificate.issuer,
              lastValidTo: certificate.validTo,
              lastRemainingDays: certificate.remainingDays,
              lastChangeType: changeType,
              consecutiveFailures: 0,
            }
          : { consecutiveFailures: { increment: 1 } }),
      },
    });

    if (notificationsEnabled) {
      const notification = this.buildNotification(
        target,
        previous,
        outcome,
        thresholds,
      );
      if (notification) {
        await tx.notification.create({
          data: {
            organizationId,
            userId: null,
            type: 'ssl_certificate',
            title: notification.title,
            body: notification.body,
          },
        });
      }
    }
  }

  private buildNotification(
    target: {
      hostname: string;
      lastStatus: SslMonitorStatus;
      lastRemainingDays: number | null;
      lastValidTo: Date | null;
    },
    previous: ResultRecord | null,
    outcome: TlsCheckOutcome,
    thresholds: number[],
  ): { title: string; body: string } | null {
    const status = outcome.status;
    const previousStatus = target.lastStatus;
    const certificate = outcome.certificate;
    const expiry = certificate?.validTo ?? null;
    const expiryChanged =
      expiry !== null &&
      target.lastValidTo !== null &&
      expiry.getTime() !== target.lastValidTo.getTime();

    if (status === SslMonitorStatus.EXPIRING_SOON && certificate) {
      const bucket = thresholdBucket(certificate.remainingDays, thresholds);
      const previousBucket = thresholdBucket(
        target.lastRemainingDays ?? Number.MAX_SAFE_INTEGER,
        thresholds,
      );
      const crossed =
        previousStatus !== SslMonitorStatus.EXPIRING_SOON ||
        expiryChanged ||
        (bucket !== null && (previousBucket === null || bucket < previousBucket));
      if (!crossed) return null;
      return {
        title: `SSL certificate expires in ${certificate.remainingDays} day${
          certificate.remainingDays === 1 ? '' : 's'
        }: ${target.hostname}`,
        body: `The certificate presented by ${target.hostname} expires on ${certificate.validTo.toISOString()}. Renew it before the ${bucket}-day threshold.`,
      };
    }

    if (status === SslMonitorStatus.EXPIRED) {
      if (previousStatus === SslMonitorStatus.EXPIRED && !expiryChanged) return null;
      return {
        title: `SSL certificate expired: ${target.hostname}`,
        body: `The certificate presented by ${target.hostname} expired${
          expiry ? ` on ${expiry.toISOString()}` : ''
        }. Browsers will reject the connection until it is renewed.`,
      };
    }

    if (CERTIFICATE_ISSUES.has(status)) {
      if (previousStatus === status && !expiryChanged) return null;
      const reason =
        status === SslMonitorStatus.INVALID
          ? outcome.hostnameVerified
            ? 'certificate verification failed'
            : 'the certificate does not match the hostname'
          : status === SslMonitorStatus.CHAIN_INVALID
            ? outcome.trustError ?? 'the certificate chain is not trusted'
            : 'the certificate is not valid';
      return {
        title: `SSL certificate ${(STATUS_LABELS[status] ?? 'issue').toLowerCase()}: ${target.hostname}`,
        body: `The certificate presented by ${target.hostname} is not trusted: ${reason}.`,
      };
    }

    if (status === SslMonitorStatus.MONITORING_ERROR) {
      if (previousStatus === SslMonitorStatus.MONITORING_ERROR) return null;
      return {
        title: `SSL monitoring failed: ${target.hostname}`,
        body: `ShieldX could not complete a TLS check for ${target.hostname}: ${
          outcome.errorMessage ?? outcome.errorCode ?? 'unknown error'
        }. This is a monitoring or network error, not a certificate verdict.`,
      };
    }

    if (
      status === SslMonitorStatus.VALID &&
      previous &&
      previousStatus !== SslMonitorStatus.VALID &&
      previousStatus !== SslMonitorStatus.UNKNOWN
    ) {
      return {
        title: `SSL certificate valid again: ${target.hostname}`,
        body: `The certificate for ${target.hostname} now validates successfully${
          expiry ? ` and expires on ${expiry.toISOString()}` : ''
        }.`,
      };
    }

    return null;
  }

  private async ensureTargets(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<void> {
    const [websites, verifiedDomains] = await Promise.all([
      tx.website.findMany({
        where: { organizationId },
        select: { id: true, domain: true },
      }),
      tx.domainVerification.findMany({
        where: { organizationId, status: 'VERIFIED' },
        select: { websiteId: true, domain: true },
      }),
    ]);

    const websiteIds = new Set(websites.map((website) => website.id));
    const desired = new Map<
      string,
      { websiteId: string; hostname: string; source: 'WEBSITE' | 'DOMAIN_VERIFICATION' }
    >();
    for (const website of websites) {
      const hostname = normalizeHostname(website.domain);
      if (!hostname) continue;
      const key = `${hostname}:443`;
      if (!desired.has(key)) {
        desired.set(key, { websiteId: website.id, hostname, source: 'WEBSITE' });
      }
    }
    for (const domain of verifiedDomains) {
      if (!websiteIds.has(domain.websiteId)) continue;
      const hostname = normalizeHostname(domain.domain);
      if (!hostname) continue;
      const key = `${hostname}:443`;
      if (!desired.has(key)) {
        desired.set(key, {
          websiteId: domain.websiteId,
          hostname,
          source: 'DOMAIN_VERIFICATION',
        });
      }
    }

    for (const entry of desired.values()) {
      await tx.sslMonitorTarget.upsert({
        where: {
          organizationId_hostname_port: {
            organizationId,
            hostname: entry.hostname,
            port: 443,
          },
        },
        update: {
          websiteId: entry.websiteId,
          source: entry.source,
          enabled: true,
        },
        create: {
          organizationId,
          websiteId: entry.websiteId,
          hostname: entry.hostname,
          port: 443,
          source: entry.source,
        },
      });
    }

    await tx.sslMonitorTarget.updateMany({
      where: {
        organizationId,
        ...(desired.size > 0
          ? { hostname: { notIn: [...desired.values()].map((entry) => entry.hostname) } }
          : {}),
      },
      data: { enabled: false },
    });
  }

  private async ensureSettings(tx: DatabaseTransaction, organizationId: string) {
    return tx.sslMonitoringSettings.upsert({
      where: { organizationId },
      update: {},
      create: {
        organizationId,
        warningThresholdDays: [...DEFAULT_WARNING_THRESHOLDS],
      },
    });
  }

  private async mapWithConcurrency<T>(
    items: T[],
    limit: number,
    worker: (item: T) => Promise<void>,
  ): Promise<void> {
    const queue = [...items];
    const workers = Array.from(
      { length: Math.max(1, Math.min(limit, queue.length)) },
      async () => {
        while (queue.length > 0) {
          const item = queue.shift();
          if (item === undefined) return;
          await worker(item);
        }
      },
    );
    await Promise.all(workers);
  }
}
