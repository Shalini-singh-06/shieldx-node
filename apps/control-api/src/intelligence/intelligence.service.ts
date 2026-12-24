import { Injectable } from '@nestjs/common';
import {
  Prisma,
  type BotException,
  type DatabaseTransaction,
  type SecurityEvent,
  type ThreatFeed,
} from '@shieldx/database';
import type { AuthContext } from '../auth/auth.types';
import { errors } from '../common/errors/app-exception';
import type { OrganizationAccess } from '../common/http/request.types';
import {
  assertValidId,
  page,
  presentValue,
} from '../common/tenancy/scoped.helpers';
import { ScopedService } from '../common/tenancy/scoped.service';
import { DatabaseService } from '../database/database.service';
import { normalizeAddress } from '../waf-rules/abuse-validation';
import type {
  BotExceptionQuery,
  BotPolicyQuery,
  BotSourceQuery,
  CreateBotExceptionInput,
  CreateBotPolicyInput,
  CreateBotSourceInput,
  CreateThreatFeedInput,
  CreateThreatIndicatorInput,
  InvestigationQuery,
  ReputationQuery,
  ThreatFeedQuery,
  ThreatIndicatorQuery,
  UpdateBotExceptionInput,
  UpdateBotPolicyInput,
  UpdateBotSourceInput,
  UpdateThreatFeedInput,
  UpdateThreatIndicatorInput,
} from './dto/intelligence.dto';

interface IntelSignal {
  id: string;
  detail: string;
  weight: number;
  simulated: boolean;
}

interface InvestigationEvidence {
  id: string;
  type: string;
  summary: string;
  detail: string;
  simulated: boolean;
}

function readStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((entry): entry is string => typeof entry === 'string')
    .map((entry) => entry.trim())
    .filter(Boolean)
    .slice(0, 200);
}

function readMetadata(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return {};
  }
  return value as Record<string, unknown>;
}

function readSignals(metadata: Record<string, unknown>): IntelSignal[] {
  const raw = metadata.intel_signals;
  if (!Array.isArray(raw)) {
    return [];
  }
  const signals: IntelSignal[] = [];
  for (const entry of raw) {
    const record = readMetadata(entry);
    const id = String(record.id ?? '').trim();
    if (!id) {
      continue;
    }
    signals.push({
      id,
      detail: String(record.detail ?? '').slice(0, 500),
      weight: Number(record.weight ?? 0) || 0,
      simulated: Boolean(record.simulated),
    });
  }
  return signals;
}

/** Converts an IPv4/IPv6 literal into a comparable big integer. */
function ipToBigInt(value: string): { value: bigint; version: 4 | 6 } | null {
  const address = normalizeAddress(value);
  if (!address) {
    return null;
  }
  if (!address.includes(':')) {
    const parts = address.split('.').map((part) => Number(part));
    if (parts.length !== 4 || parts.some((part) => Number.isNaN(part))) {
      return null;
    }
    let result = 0n;
    for (const part of parts) {
      result = (result << 8n) + BigInt(part);
    }
    return { value: result, version: 4 };
  }
  const [head = '', tail = ''] = (address.split('%')[0] ?? '').split('::');
  const headParts = head ? head.split(':').filter(Boolean) : [];
  const tailParts = tail ? tail.split(':').filter(Boolean) : [];
  const fill = 8 - headParts.length - tailParts.length;
  if (fill < 0) {
    return null;
  }
  const groups = [...headParts, ...Array(fill).fill('0'), ...tailParts];
  if (groups.length !== 8) {
    return null;
  }
  let result = 0n;
  for (const group of groups) {
    const parsed = Number.parseInt(group, 16);
    if (Number.isNaN(parsed) || parsed < 0 || parsed > 0xffff) {
      return null;
    }
    result = (result << 16n) + BigInt(parsed);
  }
  return { value: result, version: 6 };
}

function ipInCidr(ip: string, cidr: string): boolean {
  const target = ipToBigInt(ip);
  if (!target) {
    return false;
  }
  const normalized = normalizeAddress(cidr);
  if (!normalized) {
    return false;
  }
  if (!normalized.includes('/')) {
    const single = ipToBigInt(normalized);
    return Boolean(single && single.version === target.version && single.value === target.value);
  }
  const [networkPart = '', prefixPart = ''] = normalized.split('/');
  const network = ipToBigInt(networkPart);
  const prefix = Number(prefixPart);
  if (!network || network.version !== target.version || Number.isNaN(prefix)) {
    return false;
  }
  const bits = network.version === 4 ? 32 : 128;
  if (prefix < 0 || prefix > bits) {
    return false;
  }
  const shift = BigInt(bits - prefix);
  return network.value >> shift === target.value >> shift;
}

/** Glob/regex user-agent matching mirrors the gateway's bot pattern rules. */
function userAgentMatches(pattern: string, userAgent: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed || trimmed === '*') {
    return true;
  }
  if (!userAgent) {
    return false;
  }
  try {
    if (/[\^$.*+?()[\]{}|\\]/.test(trimmed)) {
      return new RegExp(trimmed, 'i').test(userAgent);
    }
  } catch {
    return userAgent.toLowerCase().includes(trimmed.toLowerCase());
  }
  return trimmed === '*' || userAgent.toLowerCase().includes(trimmed.toLowerCase());
}

function pathMatches(pattern: string, requestPath: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed || trimmed === '*') {
    return true;
  }
  const target = requestPath || '/';
  if (trimmed.endsWith('/**')) {
    const base = trimmed.slice(0, -3);
    return target === base || target.startsWith(`${base}/`);
  }
  if (trimmed.endsWith('/*')) {
    const base = trimmed.slice(0, -2);
    return target === base || target.startsWith(`${base}/`);
  }
  if (trimmed.endsWith('*')) {
    return target.startsWith(trimmed.slice(0, -1));
  }
  return target === trimmed;
}

@Injectable()
export class IntelligenceService extends ScopedService {
  constructor(database: DatabaseService) {
    super(database);
  }

  // ---------------------------------------------------------------- bot rules
  async listBotPolicies(access: OrganizationAccess, auth: AuthContext, query: BotPolicyQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.BotPolicyWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.action ? { action: query.action } : {}),
        ...(query.category ? { category: query.category } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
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
        tx.botPolicy.findMany({
          where,
          orderBy: [{ priority: 'asc' }, { createdAt: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.botPolicy.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createBotPolicy(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateBotPolicyInput,
  ) {
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const record = await tx.botPolicy.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
          description: input.description,
          category: input.category,
          action: input.action,
          userAgentPattern: input.userAgentPattern,
          pathPattern: input.pathPattern || '*',
          score: input.score,
          priority: input.priority,
          enabled: input.enabled,
        },
      });
      await this.recordAudit(tx, access, auth, 'bot_policy.create', 'bot_policy', record.id, {
        name: record.name,
        action: record.action,
      });
      return record;
    });
  }

  async updateBotPolicy(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateBotPolicyInput,
  ) {
    assertValidId(id, 'Bot policy not found');
    return this.run(access, auth, async (tx) => {
      if (input.websiteId !== undefined) {
        await this.assertWebsite(tx, access, input.websiteId ?? null);
      }
      const existing = presentValue(
        await tx.botPolicy.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Bot policy not found',
      );
      const record = await tx.botPolicy.update({
        where: { id: existing.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.category === undefined ? {} : { category: input.category }),
          ...(input.action === undefined ? {} : { action: input.action }),
          ...(input.userAgentPattern === undefined
            ? {}
            : { userAgentPattern: input.userAgentPattern }),
          ...(input.pathPattern === undefined
            ? {}
            : { pathPattern: input.pathPattern || '*' }),
          ...(input.score === undefined ? {} : { score: input.score }),
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId ?? null }),
        },
      });
      await this.recordAudit(tx, access, auth, 'bot_policy.update', 'bot_policy', record.id, {
        name: record.name,
      });
      return record;
    });
  }

  async deleteBotPolicy(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Bot policy not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.botPolicy.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Bot policy not found',
      );
      await tx.botPolicy.delete({ where: { id: existing.id } });
      await this.recordAudit(tx, access, auth, 'bot_policy.delete', 'bot_policy', id, {
        name: existing.name,
      });
      return { deleted: true, id };
    });
  }

  // ------------------------------------------------------------ bot sources
  async listBotSources(access: OrganizationAccess, auth: AuthContext, query: BotSourceQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.BotSourceWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.category ? { category: query.category } : {}),
        ...(query.verified === undefined ? {} : { verified: query.verified }),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { userAgentPattern: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.botSource.findMany({
          where,
          orderBy: [{ name: 'asc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.botSource.count({ where }),
      ]);
      return page(
        items.map((item) => ({ ...item, ipRanges: readStringArray(item.ipRanges) })),
        total,
        query,
      );
    });
  }

  async createBotSource(access: OrganizationAccess, auth: AuthContext, input: CreateBotSourceInput) {
    const ipRanges = this.normalizeRanges(input.ipRanges);
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const record = await tx.botSource.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
          category: input.category,
          userAgentPattern: input.userAgentPattern,
          ipRanges: ipRanges as Prisma.InputJsonValue,
          verifyMode: input.verifyMode,
          action: input.action,
          reputation: input.reputation,
          verified: input.verified && ipRanges.length > 0,
          lastVerifiedAt: input.verified && ipRanges.length > 0 ? new Date() : null,
        },
      });
      await this.recordAudit(tx, access, auth, 'bot_source.create', 'bot_source', record.id, {
        name: record.name,
        verified: record.verified,
      });
      return { ...record, ipRanges: readStringArray(record.ipRanges) };
    });
  }

  async updateBotSource(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateBotSourceInput,
  ) {
    assertValidId(id, 'Bot source not found');
    const ipRanges = input.ipRanges === undefined ? undefined : this.normalizeRanges(input.ipRanges);
    return this.run(access, auth, async (tx) => {
      if (input.websiteId !== undefined) {
        await this.assertWebsite(tx, access, input.websiteId ?? null);
      }
      const existing = presentValue(
        await tx.botSource.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Bot source not found',
      );
      const verified =
        input.verified === undefined ? existing.verified : input.verified && (ipRanges?.length ?? 0) > 0;
      const record = await tx.botSource.update({
        where: { id: existing.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.category === undefined ? {} : { category: input.category }),
          ...(input.userAgentPattern === undefined
            ? {}
            : { userAgentPattern: input.userAgentPattern }),
          ...(ipRanges === undefined ? {} : { ipRanges: ipRanges as Prisma.InputJsonValue }),
          ...(input.verifyMode === undefined ? {} : { verifyMode: input.verifyMode }),
          ...(input.action === undefined ? {} : { action: input.action }),
          ...(input.reputation === undefined ? {} : { reputation: input.reputation }),
          verified,
          ...(verified ? { lastVerifiedAt: new Date() } : {}),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId ?? null }),
        },
      });
      await this.recordAudit(tx, access, auth, 'bot_source.update', 'bot_source', record.id, {
        name: record.name,
      });
      return { ...record, ipRanges: readStringArray(record.ipRanges) };
    });
  }

  async deleteBotSource(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Bot source not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.botSource.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Bot source not found',
      );
      await tx.botSource.delete({ where: { id: existing.id } });
      await this.recordAudit(tx, access, auth, 'bot_source.delete', 'bot_source', id, {
        name: existing.name,
      });
      return { deleted: true, id };
    });
  }

  // --------------------------------------------------------- bot exceptions
  async listBotExceptions(
    access: OrganizationAccess,
    auth: AuthContext,
    query: BotExceptionQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.BotExceptionWhereInput = {
        organizationId: access.organizationId,
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
        ...(query.matchType ? { matchType: query.matchType } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { value: { contains: query.search, mode: 'insensitive' } },
                { reason: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.botException.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.botException.count({ where }),
      ]);
      return page(items, total, query);
    });
  }

  async createBotException(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateBotExceptionInput,
  ) {
    const value = this.normalizeExceptionValue(input.matchType, input.value);
    return this.run(access, auth, async (tx) => {
      await this.assertWebsite(tx, access, input.websiteId ?? null);
      const record = await tx.botException.create({
        data: {
          organizationId: access.organizationId,
          websiteId: input.websiteId ?? null,
          name: input.name,
          matchType: input.matchType,
          value,
          reason: input.reason,
          enabled: input.enabled,
          expiresAt: input.expiresAt ?? null,
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(tx, access, auth, 'bot_exception.create', 'bot_exception', record.id, {
        name: record.name,
        matchType: record.matchType,
      });
      return record;
    });
  }

  async updateBotException(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateBotExceptionInput,
  ) {
    assertValidId(id, 'Bot exception not found');
    return this.run(access, auth, async (tx) => {
      if (input.websiteId !== undefined) {
        await this.assertWebsite(tx, access, input.websiteId ?? null);
      }
      const existing = presentValue(
        await tx.botException.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Bot exception not found',
      );
      const matchType = input.matchType ?? (existing.matchType as CreateBotExceptionInput['matchType']);
      const value =
        input.value === undefined
          ? existing.value
          : this.normalizeExceptionValue(matchType, input.value);
      const record = await tx.botException.update({
        where: { id: existing.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.matchType === undefined ? {} : { matchType: input.matchType }),
          ...(input.value === undefined ? {} : { value }),
          ...(input.reason === undefined ? {} : { reason: input.reason }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt ?? null }),
          ...(input.websiteId === undefined ? {} : { websiteId: input.websiteId ?? null }),
        },
      });
      await this.recordAudit(tx, access, auth, 'bot_exception.update', 'bot_exception', record.id, {
        name: record.name,
      });
      return record;
    });
  }

  async deleteBotException(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Bot exception not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.botException.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Bot exception not found',
      );
      await tx.botException.delete({ where: { id: existing.id } });
      await this.recordAudit(tx, access, auth, 'bot_exception.delete', 'bot_exception', id, {
        name: existing.name,
      });
      return { deleted: true, id };
    });
  }

  // ------------------------------------------------------------ threat feeds
  async listThreatFeeds(access: OrganizationAccess, auth: AuthContext, query: ThreatFeedQuery) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ThreatFeedWhereInput = {
        organizationId: access.organizationId,
        ...(query.status ? { status: query.status } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.search
          ? {
              OR: [
                { name: { contains: query.search, mode: 'insensitive' } },
                { provider: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.threatFeed.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
        }),
        tx.threatFeed.count({ where }),
      ]);
      return page(items.map((item) => this.presentFeed(item)), total, query);
    });
  }

  async feedFreshness(access: OrganizationAccess, auth: AuthContext) {
    return this.run(access, auth, async (tx) => {
      const feeds = await tx.threatFeed.findMany({
        where: { organizationId: access.organizationId },
        orderBy: [{ name: 'asc' }],
      });
      const now = Date.now();
      const items = feeds.map((feed) => {
        const result = this.presentFeed(feed, now);
        return {
          id: result.id,
          name: result.name,
          provider: result.provider,
          status: result.status,
          enabled: result.enabled,
          freshnessSeconds: result.freshnessSeconds,
          lastRefreshedAt: result.lastRefreshedAt,
          ageSeconds: result.ageSeconds,
          stale: result.stale,
          simulated: result.simulated,
        };
      });
      const staleCount = items.filter((item) => item.stale).length;
      return {
        generatedAt: new Date(now).toISOString(),
        staleCount,
        total: items.length,
        simulated: true,
        notice:
          'Threat-feed data in this environment is cached/simulated. Feed freshness is computed from the stored refresh timestamp and is not a live provider status.',
        items,
      };
    });
  }

  async createThreatFeed(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateThreatFeedInput,
  ) {
    return this.run(access, auth, async (tx) => {
      const record = await tx.threatFeed.create({
        data: {
          organizationId: access.organizationId,
          name: input.name,
          provider: input.provider,
          kind: input.kind,
          description: input.description,
          status: input.status,
          enabled: input.enabled,
          freshnessSeconds: input.freshnessSeconds,
          simulated: input.simulated,
          lastRefreshedAt: new Date(),
          createdById: auth.user.id,
        },
      });
      await this.recordAudit(tx, access, auth, 'threat_feed.create', 'threat_feed', record.id, {
        name: record.name,
        simulated: record.simulated,
      });
      return this.presentFeed(record);
    });
  }

  async updateThreatFeed(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateThreatFeedInput,
  ) {
    assertValidId(id, 'Threat feed not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.threatFeed.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Threat feed not found',
      );
      const record = await tx.threatFeed.update({
        where: { id: existing.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.provider === undefined ? {} : { provider: input.provider }),
          ...(input.kind === undefined ? {} : { kind: input.kind }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.freshnessSeconds === undefined
            ? {}
            : { freshnessSeconds: input.freshnessSeconds }),
          ...(input.simulated === undefined ? {} : { simulated: input.simulated }),
        },
      });
      await this.recordAudit(tx, access, auth, 'threat_feed.update', 'threat_feed', record.id, {
        name: record.name,
      });
      return this.presentFeed(record);
    });
  }

  async deleteThreatFeed(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Threat feed not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.threatFeed.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Threat feed not found',
      );
      await tx.threatFeed.delete({ where: { id: existing.id } });
      await this.recordAudit(tx, access, auth, 'threat_feed.delete', 'threat_feed', id, {
        name: existing.name,
      });
      return { deleted: true, id };
    });
  }

  /** Re-marks a cached feed as refreshed now. No provider call is made. */
  async refreshThreatFeed(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Threat feed not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.threatFeed.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Threat feed not found',
      );
      const record = await tx.threatFeed.update({
        where: { id: existing.id },
        data: {
          lastRefreshedAt: new Date(),
          status: existing.status === 'ERROR' ? 'ACTIVE' : existing.status,
        },
      });
      await this.recordAudit(tx, access, auth, 'threat_feed.refresh', 'threat_feed', record.id, {
        simulated: record.simulated,
      });
      return {
        ...this.presentFeed(record),
        refreshed: true,
        notice: 'Cached feed marked refreshed; no live provider request was made in this environment.',
      };
    });
  }

  // ------------------------------------------------------- threat indicators
  async listThreatIndicators(
    access: OrganizationAccess,
    auth: AuthContext,
    query: ThreatIndicatorQuery,
  ) {
    return this.run(access, auth, async (tx) => {
      const where: Prisma.ThreatIndicatorWhereInput = {
        organizationId: access.organizationId,
        ...(query.feedId ? { feedId: query.feedId } : {}),
        ...(query.type ? { type: query.type } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.enabled === undefined ? {} : { enabled: query.enabled }),
        ...(query.search
          ? {
              OR: [
                { value: { contains: query.search, mode: 'insensitive' } },
                { description: { contains: query.search, mode: 'insensitive' } },
                { source: { contains: query.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };
      const [items, total] = await Promise.all([
        tx.threatIndicator.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
          take: query.limit,
          skip: query.offset,
          include: { feed: { select: { id: true, name: true, simulated: true } } },
        }),
        tx.threatIndicator.count({ where }),
      ]);
      return page(
        items.map((item) => ({
          ...item,
          simulated: item.feed?.simulated ?? true,
        })),
        total,
        query,
      );
    });
  }

  async createThreatIndicator(
    access: OrganizationAccess,
    auth: AuthContext,
    input: CreateThreatIndicatorInput,
  ) {
    const value = this.normalizeIndicatorValue(input.type, input.value);
    return this.run(access, auth, async (tx) => {
      if (input.feedId) {
        presentValue(
          await tx.threatFeed.findFirst({
            where: { id: input.feedId, organizationId: access.organizationId },
            select: { id: true },
          }),
          'Threat feed not found',
        );
      }
      const record = await tx.threatIndicator.create({
        data: {
          organizationId: access.organizationId,
          feedId: input.feedId ?? null,
          type: input.type,
          value,
          severity: input.severity,
          confidence: input.confidence,
          source: input.source,
          description: input.description,
          enabled: input.enabled,
          expiresAt: input.expiresAt ?? null,
          lastSeenAt: new Date(),
        },
        include: { feed: { select: { id: true, name: true, simulated: true } } },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'threat_indicator.create',
        'threat_indicator',
        record.id,
        { type: record.type, value: record.value },
      );
      return { ...record, simulated: record.feed?.simulated ?? true };
    });
  }

  async updateThreatIndicator(
    access: OrganizationAccess,
    auth: AuthContext,
    id: string,
    input: UpdateThreatIndicatorInput,
  ) {
    assertValidId(id, 'Threat indicator not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.threatIndicator.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Threat indicator not found',
      );
      const value =
        input.value === undefined
          ? existing.value
          : this.normalizeIndicatorValue(input.type ?? existing.type, input.value);
      if (input.feedId) {
        presentValue(
          await tx.threatFeed.findFirst({
            where: { id: input.feedId, organizationId: access.organizationId },
            select: { id: true },
          }),
          'Threat feed not found',
        );
      }
      const record = await tx.threatIndicator.update({
        where: { id: existing.id },
        data: {
          ...(input.feedId === undefined ? {} : { feedId: input.feedId ?? null }),
          ...(input.type === undefined ? {} : { type: input.type }),
          ...(input.value === undefined ? {} : { value }),
          ...(input.severity === undefined ? {} : { severity: input.severity }),
          ...(input.confidence === undefined ? {} : { confidence: input.confidence }),
          ...(input.source === undefined ? {} : { source: input.source }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
          ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt ?? null }),
        },
        include: { feed: { select: { id: true, name: true, simulated: true } } },
      });
      await this.recordAudit(
        tx,
        access,
        auth,
        'threat_indicator.update',
        'threat_indicator',
        record.id,
        { type: record.type },
      );
      return { ...record, simulated: record.feed?.simulated ?? true };
    });
  }

  async deleteThreatIndicator(access: OrganizationAccess, auth: AuthContext, id: string) {
    assertValidId(id, 'Threat indicator not found');
    return this.run(access, auth, async (tx) => {
      const existing = presentValue(
        await tx.threatIndicator.findFirst({
          where: { id, organizationId: access.organizationId },
        }),
        'Threat indicator not found',
      );
      await tx.threatIndicator.delete({ where: { id: existing.id } });
      await this.recordAudit(tx, access, auth, 'threat_indicator.delete', 'threat_indicator', id, {
        type: existing.type,
        value: existing.value,
      });
      return { deleted: true, id };
    });
  }

  // --------------------------------------------------------------- reputation
  async reputation(access: OrganizationAccess, auth: AuthContext, query: ReputationQuery) {
    const address = normalizeAddress(query.ip);
    if (!address) {
      throw errors.validation([{ path: 'ip', message: 'Use a valid IPv4/IPv6 address' }]);
    }
    return this.run(access, auth, async (tx) => {
      const [metadataRows, indicators, sources] = await Promise.all([
        tx.ipMetadata.findMany({ where: { organizationId: access.organizationId } }),
        tx.threatIndicator.findMany({
          where: {
            organizationId: access.organizationId,
            enabled: true,
            ...(query.websiteId ? {} : {}),
          },
          include: { feed: { select: { id: true, name: true, simulated: true } } },
        }),
        tx.botSource.findMany({ where: { organizationId: access.organizationId } }),
      ]);
      const metadata = metadataRows
        .filter((row) => ipInCidr(address, row.cidr))
        .map((row) => ({
          cidr: row.cidr,
          asn: row.asn,
          asnOrganization: row.asnOrganization,
          country: row.country,
          countryCode: row.countryCode,
          region: row.region,
          city: row.city,
          reputation: row.reputation,
          confidence: row.confidence,
          tags: readStringArray(row.tags),
          simulated: row.simulated,
        }));
      const matches = indicators
        .filter((indicator) => {
          if (indicator.expiresAt && indicator.expiresAt.getTime() <= Date.now()) {
            return false;
          }
          if (indicator.type === 'IP' || indicator.type === 'CIDR') {
            return ipInCidr(address, indicator.value);
          }
          if (indicator.type === 'ASN') {
            return metadata.some((entry) =>
              entry.asn ? entry.asn.toUpperCase().replace(/^AS/, '') === indicator.value.toUpperCase().replace(/^AS/, '') : false,
            );
          }
          return false;
        })
        .map((indicator) => ({
          id: indicator.id,
          type: indicator.type,
          value: indicator.value,
          severity: indicator.severity,
          confidence: indicator.confidence,
          source: indicator.source,
          simulated: indicator.feed?.simulated ?? true,
          feed: indicator.feed ? { id: indicator.feed.id, name: indicator.feed.name } : null,
        }));
      const verifiedSources = sources
        .filter((source) => {
          if (!source.verified) {
            return false;
          }
          const ranges = readStringArray(source.ipRanges);
          return ranges.some((cidr) => ipInCidr(address, cidr));
        })
        .map((source) => ({ id: source.id, name: source.name, category: source.category }));

      const reputationScore = metadata.reduce(
        (best, entry) => (entry.reputation > best ? entry.reputation : best),
        0,
      );
      return {
        ip: address,
        reputation: reputationScore,
        confidence: metadata.reduce(
          (best, entry) => (entry.confidence > best ? entry.confidence : best),
          0,
        ),
        metadata,
        indicators: matches,
        verifiedSources,
        simulated: true,
        notice:
          'IP reputation here is derived from operator-supplied simulated metadata and cached indicators. Country and ASN values are enrichment only and are never malicious by themselves.',
      };
    });
  }

  // ------------------------------------------------------------ investigation
  async investigate(
    access: OrganizationAccess,
    auth: AuthContext,
    eventId: string,
    query: InvestigationQuery,
  ) {
    assertValidId(eventId, 'Security event not found');
    return this.run(access, auth, async (tx) => {
      const event = presentValue(
        await tx.securityEvent.findFirst({
          where: {
            organizationId: access.organizationId,
            OR: [{ id: eventId }, { eventId }],
          },
          include: { website: { select: { id: true, name: true, domain: true } } },
        }),
        'Security event not found',
      );
      return this.buildInvestigation(tx, access, event, query);
    });
  }

  async investigateByIndicator(
    access: OrganizationAccess,
    auth: AuthContext,
    query: InvestigationQuery,
  ) {
    if (!query.ip && !query.requestId) {
      throw errors.validation([
        { path: 'ip', message: 'Provide an ip or requestId to investigate' },
      ]);
    }
    return this.run(access, auth, async (tx) => {
      const where: Prisma.SecurityEventWhereInput = {
        organizationId: access.organizationId,
        ...(query.ip ? { sourceIp: query.ip } : {}),
        ...(query.requestId ? { requestId: query.requestId } : {}),
        ...(query.websiteId ? { websiteId: query.websiteId } : {}),
      };
      const event = await tx.securityEvent.findFirst({
        where,
        orderBy: [{ occurredAt: 'desc' }],
        include: { website: { select: { id: true, name: true, domain: true } } },
      });
      if (!event) {
        throw errors.notFound('No matching security event found');
      }
      return this.buildInvestigation(tx, access, event, query);
    });
  }

  private async buildInvestigation(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    event: SecurityEvent & { website?: { id: string; name: string; domain: string } | null },
    query: InvestigationQuery,
  ): Promise<Record<string, unknown>> {
    const metadata = readMetadata(event.metadata);
    const intel = readMetadata(metadata.intel);
    const signals = readSignals(intel);
    const detectedSignals = readSignals(metadata);
    const allSignals = signals.length > 0 ? signals : detectedSignals;

    const since = new Date(event.occurredAt.getTime() - 60 * 60 * 1000);
    const until = new Date(event.occurredAt.getTime() + 60 * 60 * 1000);
    const [related, metadataRows, botPolicies, botSources, botExceptions, indicators] =
      await Promise.all([
        tx.securityEvent.findMany({
          where: {
            organizationId: access.organizationId,
            id: { not: event.id },
            occurredAt: { gte: since, lte: until },
            ...(event.requestId ? { requestId: event.requestId } : { sourceIp: event.sourceIp }),
          },
          orderBy: [{ occurredAt: 'desc' }],
          take: query.limit,
        }),
        tx.ipMetadata.findMany({ where: { organizationId: access.organizationId } }),
        tx.botPolicy.findMany({ where: { organizationId: access.organizationId, enabled: true } }),
        tx.botSource.findMany({ where: { organizationId: access.organizationId } }),
        tx.botException.findMany({ where: { organizationId: access.organizationId, enabled: true } }),
        tx.threatIndicator.findMany({
          where: { organizationId: access.organizationId, enabled: true },
          include: { feed: { select: { id: true, name: true, simulated: true } } },
        }),
      ]);

    const ipMetadata = metadataRows
      .filter((row) => ipInCidr(event.sourceIp, row.cidr))
      .map((row) => ({
        cidr: row.cidr,
        asn: row.asn,
        asnOrganization: row.asnOrganization,
        country: row.country,
        countryCode: row.countryCode,
        reputation: row.reputation,
        confidence: row.confidence,
        tags: readStringArray(row.tags),
        simulated: row.simulated,
      }));

    const userAgent = event.userAgent || String(metadata.user_agent ?? metadata.userAgent ?? '');
    const requestPath = event.path ?? '/';
    const requestHost =
      event.website?.domain ?? String(metadata.host ?? '').toLowerCase();

    const matchedPolicies = botPolicies.filter(
      (rule) =>
        userAgentMatches(rule.userAgentPattern, userAgent) &&
        pathMatches(rule.pathPattern, requestPath),
    );
    const matchedSources = botSources.filter(
      (source) =>
        source.userAgentPattern !== '' &&
        userAgent !== '' &&
        userAgentMatches(source.userAgentPattern, userAgent),
    );
    const matchingExceptions = botExceptions.filter((exception) =>
      this.matchesException(exception, event.sourceIp, userAgent, requestHost, ipMetadata),
    );
    const matchedIndicators = indicators.filter((indicator) => {
      if (indicator.expiresAt && indicator.expiresAt.getTime() <= Date.now()) {
        return false;
      }
      if (indicator.type === 'IP' || indicator.type === 'CIDR') {
        return ipInCidr(event.sourceIp, indicator.value);
      }
      if (indicator.type === 'USER_AGENT') {
        return userAgent !== '' && userAgentMatches(indicator.value, userAgent);
      }
      if (indicator.type === 'ASN') {
        return ipMetadata.some(
          (entry) =>
            entry.asn !== '' &&
            entry.asn.toUpperCase().replace(/^AS/, '') ===
              indicator.value.toUpperCase().replace(/^AS/, ''),
        );
      }
      if (indicator.type === 'DOMAIN') {
        const domain = indicator.value.toLowerCase();
        return requestHost === domain || requestHost.endsWith(`.${domain}`);
      }
      return false;
    });

    const evidence: InvestigationEvidence[] = allSignals.map((signal) => ({
      id: signal.id,
      type: 'signal',
      summary: signal.detail,
      detail: `Weight ${signal.weight}`,
      simulated: signal.simulated,
    }));
    for (const rule of matchedPolicies) {
      evidence.push({
        id: rule.id,
        type: 'bot_policy',
        summary: `Bot policy "${rule.name}" matched`,
        detail: `Action ${rule.action}, score ${rule.score}`,
        simulated: false,
      });
    }
    for (const source of matchedSources) {
      evidence.push({
        id: source.id,
        type: 'bot_source',
        summary: `${source.verified ? 'Verified' : 'Claimed'} crawler "${source.name}"`,
        detail: `${source.category}, action ${source.action}`,
        simulated: false,
      });
    }
    for (const indicator of matchedIndicators) {
      evidence.push({
        id: indicator.id,
        type: 'threat_indicator',
        summary: `${indicator.type} indicator ${indicator.value}`,
        detail: `${indicator.severity} confidence ${indicator.confidence}`,
        simulated: indicator.feed?.simulated ?? true,
      });
    }
    for (const exception of matchingExceptions) {
      evidence.push({
        id: exception.id,
        type: 'exception',
        summary: `Customer exception "${exception.name}" applies`,
        detail: `${exception.matchType} ${exception.value}`,
        simulated: false,
      });
    }

    const action = String(event.action ?? metadata.action ?? 'log');
    const intelAction = String(intel.intel_action ?? metadata.intel_action ?? '');
    const actionLc = action.toLowerCase();
    const intelActionLc = intelAction.toLowerCase();
    const score = Number(intel.intel_score ?? metadata.intel_score ?? 0) || 0;
    const rule = String(intel.intel_rule ?? metadata.intel_rule ?? event.ruleId ?? '');
    const exempt = Boolean(intel.intel_exempt ?? metadata.intel_exempt ?? false);
    const primarySignals = allSignals.filter(
      (signal) => !signal.id.startsWith('intel.ip_metadata') && !signal.id.startsWith('asn.'),
    );

    let verdict = 'benign';
    if (actionLc === 'block' || intelActionLc === 'block') {
      verdict = 'blocked';
    } else if (actionLc === 'challenge' || intelActionLc === 'challenge') {
      verdict = 'challenged';
    } else if (intelActionLc === 'rate_limit') {
      verdict = 'rate_limited';
    } else if (actionLc === 'log' || intelActionLc === 'monitor' || score > 0) {
      verdict = 'suspicious';
    }

    const blockedByWaf = verdict === 'blocked' && rule !== '';
    if (blockedByWaf) {
      evidence.push({
        id: `waf:${rule}`,
        type: 'waf_rule',
        summary: `WAF rule ${rule} matched and blocked the request`,
        detail: `Action BLOCK, mode ${String(metadata.waf_mode ?? 'ENFORCE')}`,
        simulated: false,
      });
    }

    const reasons: string[] = [];
    if (exempt || matchingExceptions.length > 0) {
      reasons.push(
        'A customer exception or false-positive override applies; traffic is explicitly allowed.',
      );
    }
    for (const signal of primarySignals) {
      reasons.push(`${signal.id}: ${signal.detail}`);
    }
    if (reasons.length === 0 && blockedByWaf) {
      reasons.push(
        `The request was blocked at the edge by WAF rule ${rule}; the protected origin never received it.`,
      );
    }
    if (reasons.length === 0) {
      reasons.push(
        'No behavioural, frequency, crawler-verification or threat-indicator signal was recorded for this event.',
      );
    }
    if (ipMetadata.some((entry) => entry.simulated)) {
      reasons.push(
        'ASN/country/reputation values are simulated enrichment only and were not used as the sole reason for classification.',
      );
    }

    const recommendations: string[] = [];
    if (exempt || matchingExceptions.length > 0) {
      recommendations.push(
        'Review the customer exception if this traffic should no longer be exempt.',
      );
    } else if (verdict === 'blocked' || verdict === 'challenged') {
      recommendations.push(
        'Confirm the matched evidence; add a scoped bot exception if this is a known partner or false positive.',
      );
    } else if (verdict === 'suspicious') {
      recommendations.push(
        'Monitor related requests for escalation, or create a bot policy if the pattern recurs.',
      );
    } else {
      recommendations.push('No action required. Country and IP address alone are never treated as malicious.');
    }

    return {
      event: {
        id: event.id,
        eventId: event.eventId,
        occurredAt: event.occurredAt,
        receivedAt: event.receivedAt,
        requestId: event.requestId,
        gatewayId: event.gatewayId,
        sourceIp: event.sourceIp,
        country: event.country,
        method: event.method,
        path: event.path,
        statusCode: event.statusCode,
        severity: event.severity,
        action: event.action,
        category: event.category,
        ruleId: event.ruleId,
        simulated: event.simulated,
        website: event.website ?? null,
      },
      classification: {
        verdict,
        action,
        intelAction: intelAction || null,
        score,
        rule: rule || null,
        exempt: exempt || matchingExceptions.length > 0,
        primarySignalCount: primarySignals.length,
        reasons,
        recommendations,
      },
      evidence,
      relatedEvents: related.map((item) => ({
        id: item.id,
        occurredAt: item.occurredAt,
        sourceIp: item.sourceIp,
        path: item.path,
        action: item.action,
        severity: item.severity,
        ruleId: item.ruleId,
      })),
      context: {
        ipMetadata,
        matchedBotPolicies: matchedPolicies.map((rule) => ({
          id: rule.id,
          name: rule.name,
          action: rule.action,
          score: rule.score,
        })),
        matchedBotSources: matchedSources.map((source) => ({
          id: source.id,
          name: source.name,
          verified: source.verified,
        })),
        matchingExceptions: matchingExceptions.map((exception) => ({
          id: exception.id,
          name: exception.name,
          matchType: exception.matchType,
          value: exception.value,
        })),
        matchedIndicators: matchedIndicators.map((indicator) => ({
          id: indicator.id,
          type: indicator.type,
          value: indicator.value,
          severity: indicator.severity,
          confidence: indicator.confidence,
          simulated: indicator.feed?.simulated ?? true,
        })),
      },
      simulated: true,
      notice:
        'This investigation view explains the recorded evidence from the cached policy snapshot. Metadata-based enrichment is simulated in this environment.',
    };
  }

  private matchesException(
    exception: BotException,
    sourceIp: string,
    userAgent: string,
    host: string,
    metadata: Array<{ asn: string }>,
  ): boolean {
    if (exception.expiresAt && exception.expiresAt.getTime() <= Date.now()) {
      return false;
    }
    switch (exception.matchType) {
      case 'IP':
      case 'CIDR':
        return ipInCidr(sourceIp, exception.value);
      case 'ASN':
        return metadata.some(
          (entry) =>
            entry.asn !== '' &&
            entry.asn.toUpperCase().replace(/^AS/, '') ===
              exception.value.toUpperCase().replace(/^AS/, ''),
        );
      case 'USER_AGENT':
        return userAgent !== '' && userAgentMatches(exception.value, userAgent);
      case 'PATH':
        return pathMatches(exception.value, host);
      case 'DOMAIN':
        return host.toLowerCase() === exception.value.toLowerCase() ||
          host.toLowerCase().endsWith(`.${exception.value.toLowerCase()}`);
      default:
        return false;
    }
  }

  // ----------------------------------------------------------------- helpers
  private presentFeed(feed: ThreatFeed, now = Date.now()) {
    const ageSeconds = feed.lastRefreshedAt
      ? Math.max(0, Math.floor((now - feed.lastRefreshedAt.getTime()) / 1000))
      : null;
    const stale =
      feed.enabled &&
      feed.status !== 'DISABLED' &&
      (ageSeconds === null || ageSeconds > feed.freshnessSeconds);
    return {
      id: feed.id,
      name: feed.name,
      provider: feed.provider,
      kind: feed.kind,
      description: feed.description,
      status: feed.status,
      enabled: feed.enabled,
      freshnessSeconds: feed.freshnessSeconds,
      lastRefreshedAt: feed.lastRefreshedAt,
      ageSeconds,
      stale,
      simulated: feed.simulated,
      createdAt: feed.createdAt,
      updatedAt: feed.updatedAt,
    };
  }

  private normalizeRanges(values: string[]): string[] {
    const result: string[] = [];
    for (const value of values) {
      const normalized = normalizeAddress(value);
      if (!normalized) {
        throw errors.validation([
          { path: 'ipRanges', message: `Invalid IP or CIDR: ${value}` },
        ]);
      }
      if (result.length >= 200) {
        break;
      }
      result.push(normalized);
    }
    return result;
  }

  private normalizeExceptionValue(matchType: string, value: string): string {
    const trimmed = value.trim();
    if (matchType === 'IP' || matchType === 'CIDR') {
      const normalized = normalizeAddress(trimmed);
      if (!normalized) {
        throw errors.validation([
          { path: 'value', message: 'Use a valid IPv4/IPv6 address or CIDR block' },
        ]);
      }
      return normalized;
    }
    if (matchType === 'ASN') {
      return `AS${trimmed.toUpperCase().replace(/^AS/, '')}`;
    }
    return trimmed;
  }

  private normalizeIndicatorValue(type: string, value: string): string {
    const trimmed = value.trim();
    if (type === 'IP' || type === 'CIDR') {
      const normalized = normalizeAddress(trimmed);
      if (!normalized) {
        throw errors.validation([
          { path: 'value', message: 'Use a valid IPv4/IPv6 address or CIDR block' },
        ]);
      }
      return normalized;
    }
    if (type === 'ASN') {
      return `AS${trimmed.toUpperCase().replace(/^AS/, '')}`;
    }
    return trimmed;
  }

  private async assertWebsite(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    websiteId: string | null,
  ): Promise<void> {
    if (!websiteId) {
      return;
    }
    const website = await tx.website.findFirst({
      where: { id: websiteId, organizationId: access.organizationId },
      select: { id: true },
    });
    if (!website) {
      throw errors.notFound('Website not found');
    }
  }
}
