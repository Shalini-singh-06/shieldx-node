import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  InvitationStatus,
  MembershipRole,
  MembershipStatus,
  Prisma,
  type DatabaseTransaction,
} from '@shieldx/database';
import type { Logger } from 'pino';
import { errors, AppException } from '../common/errors/app-exception';
import { randomToken } from '../common/crypto/tokens';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import {
  canAssignRole,
  permissionsForRole,
  type Permission,
} from '../rbac/permissions';
import type { OrganizationAccess } from '../common/http/request.types';
import { systemRoleId } from '../common/tenancy/scoped.helpers';
import type { AuthContext } from '../auth/auth.types';
import { SessionService } from '../auth/session.service';
import { AuthService } from '../auth/auth.service';
import { isMfaBypassEnabled } from '../auth/mfa-policy';
import type {
  CreateOrganizationInput,
  InviteMemberInput,
  OnboardingStepId,
  UpdateOrganizationInput,
} from './dto/organization.dto';

export interface OrganizationSummary {
  id: string;
  slug: string;
  name: string;
  createdAt: Date;
}

/** Steps tracked by the first-run journey. `account` is implicit (the user is signed in). */
const ONBOARDING_STEPS = ['organization', 'profile', 'team', 'preferences'] as const;
type OnboardingStepKey = (typeof ONBOARDING_STEPS)[number];
const MANDATORY_ONBOARDING_STEPS: readonly OnboardingStepKey[] = ['organization', 'profile'];

function hasOrganizationIdentity(organization: {
  organizationType: string;
  companySize: string;
  country: string;
  timezone: string;
  industry: string;
}): boolean {
  return Boolean(
    organization.organizationType.trim() &&
      organization.companySize.trim() &&
      organization.country.trim() &&
      organization.timezone.trim() &&
      organization.industry.trim(),
  );
}

function profileIsComplete(organization: {
  description: string;
  supportEmail: string;
  industry: string;
}): boolean {
  return (
    organization.description.trim().length >= 10 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(organization.supportEmail) &&
    organization.industry.trim().length > 0
  );
}

function withSet(target: string[], value: string): string[] {
  return target.includes(value) ? target : [...target, value];
}

function withoutValue(target: string[], value: string): string[] {
  return target.filter((entry) => entry !== value);
}


function slugify(value: string): string {
  return value
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

@Injectable()
export class OrganizationsService {
  private readonly exposeDevTokens: boolean;
  private readonly invitationTtlMs: number;

  constructor(
    private readonly database: DatabaseService,
    private readonly sessions: SessionService,
    private readonly auth: AuthService,
    config: ConfigService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    this.exposeDevTokens =
      config.get<boolean>('AUTH_EXPOSE_DEV_TOKENS') === true &&
      config.get<string>('APP_ENV') !== 'production';
    this.invitationTtlMs =
      config.getOrThrow<number>('AUTH_INVITATION_TTL_HOURS') * 3_600_000;
  }

  private hashToken(token: string): string {
    return this.sessions.hash(token);
  }

  private async audit(
    tx: DatabaseTransaction,
    organizationId: string,
    actorId: string | null,
    action: string,
    resourceType: string,
    resourceId: string | null,
    metadata: Prisma.InputJsonValue = {},
  ): Promise<void> {
    await tx.auditLog.create({
      data: {
        organizationId,
        actorId,
        action,
        resourceType,
        resourceId,
        metadata,
      },
    });
  }

  async list(userId: string) {
    return this.auth.listOrganizations(userId);
  }

  async create(user: AuthContext['user'], input: CreateOrganizationInput) {
    const organizationId = randomUUID();
    let slug = input.slug ?? slugify(input.name);
    if (!slug || slug.length < 2) {
      slug = `org-${randomUUID().slice(0, 8)}`;
    }
    if (input.slug) {
      const existing = await this.database.client.organization.findUnique({
        where: { slug },
        select: { id: true },
      });
      if (existing) {
        throw new AppException('SLUG_ALREADY_TAKEN', 'Organization slug is already taken', 409);
      }
    } else {
      const taken = await this.database.client.organization.findUnique({
        where: { slug },
        select: { id: true },
      });
      if (taken) {
        slug = `${slug.slice(0, 52)}-${randomUUID().slice(0, 6)}`;
      }
    }

    const result = await this.database.withOrganization(organizationId, user.id, async (tx) => {
      const organization = await tx.organization.create({
        data: {
          id: organizationId,
          slug,
          name: input.name,
          createdById: user.id,
          organizationType: input.organizationType ?? '',
          companySize: input.companySize ?? '',
          country: input.country ?? '',
          industry: input.industry ?? '',
          website: input.website ?? '',
          supportEmail: input.supportEmail ?? '',
          description: input.description ?? '',
          logoDataUrl: input.logoDataUrl ?? '',
          ...(input.timezone === undefined ? {} : { timezone: input.timezone }),
          onboardingStartedAt: new Date(),
        },
      });
      const membership = await tx.membership.create({
        data: {
          organizationId,
          userId: user.id,
          role: MembershipRole.OWNER,
          roleId: await systemRoleId(tx, MembershipRole.OWNER),
          status: MembershipStatus.ACTIVE,
        },
      });
      await this.audit(tx, organizationId, user.id, 'organization.created', 'organization', organizationId, {
        slug: organization.slug,
      });
      return { organization, membership };
    });

    this.logger.info(
      { organizationId, userId: user.id },
      'Organization created with owner membership',
    );
    return {
      organization: result.organization,
      role: result.membership.role,
      permissions: permissionsForRole(result.membership.role),
    };
  }

  async switchOrganization(
    auth: AuthContext,
    organizationId: string,
    sessionId: string,
  ) {
    const membership = await this.database.withUser(auth.user.id, (tx) =>
      tx.membership.findUnique({
        where: {
          organizationId_userId: { organizationId, userId: auth.user.id },
        },
        include: { organization: true },
      }),
    );
    if (!membership || membership.status !== MembershipStatus.ACTIVE) {
      throw errors.organizationNotFound();
    }
    if (
      !isMfaBypassEnabled() &&
      (membership.role === MembershipRole.OWNER ||
        membership.role === MembershipRole.ADMIN) &&
      (!auth.user.mfaEnabled || !auth.session.mfaVerified)
    ) {
      throw errors.mfaRequired();
    }
    const issued = await this.sessions.rotate(sessionId, {
      activeOrganizationId: organizationId,
    });
    this.logger.info(
      { userId: auth.user.id, organizationId },
      'Active organization switched',
    );
    return {
      organization: membership.organization,
      role: membership.role,
      permissions: permissionsForRole(membership.role),
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
    };
  }

  async get(access: OrganizationAccess, auth: AuthContext) {
    const organization = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      async (tx) => {
        const record = await tx.organization.findUnique({
          where: { id: access.organizationId },
          include: {
            _count: { select: { memberships: true, invitations: true, policies: true } },
          },
        });
        if (!record) {
          throw errors.organizationNotFound();
        }
        return record;
      },
    );
    return {
      id: organization.id,
      slug: organization.slug,
      name: organization.name,
      organizationType: organization.organizationType,
      companySize: organization.companySize,
      country: organization.country,
      timezone: organization.timezone,
      industry: organization.industry,
      website: organization.website,
      supportEmail: organization.supportEmail,
      description: organization.description,
      logoDataUrl: organization.logoDataUrl,
      securityAlerts: organization.securityAlerts,
      productUpdates: organization.productUpdates,
      weeklyDigest: organization.weeklyDigest,
      marketingOptIn: organization.marketingOptIn,
      onboardingStartedAt: organization.onboardingStartedAt,
      onboardingCompletedAt: organization.onboardingCompletedAt,
      onboardingCompletedSteps: organization.onboardingCompletedSteps,
      onboardingSkippedSteps: organization.onboardingSkippedSteps,
      onboarding: this.buildOnboardingState(organization),
      createdAt: organization.createdAt,
      updatedAt: organization.updatedAt,
      role: access.role,
      permissions: permissionsForRole(access.role),
      counts: organization._count,
    };
  }

  private buildOnboardingState(organization: {
    organizationType: string;
    companySize: string;
    country: string;
    timezone: string;
    industry: string;
    description: string;
    supportEmail: string;
    onboardingStartedAt: Date | null;
    onboardingCompletedAt: Date | null;
    onboardingCompletedSteps: string[];
    onboardingSkippedSteps: string[];
  }) {
    const completedSteps = organization.onboardingCompletedSteps;
    const skippedSteps = organization.onboardingSkippedSteps;
    const organizationComplete =
      completedSteps.includes('organization') || hasOrganizationIdentity(organization);
    const profileComplete = completedSteps.includes('profile') && profileIsComplete(organization);
    const statusFor = (step: OnboardingStepKey): 'complete' | 'skipped' | 'pending' => {
      if (step === 'organization') return organizationComplete ? 'complete' : 'pending';
      if (step === 'profile') return profileComplete ? 'complete' : 'pending';
      if (skippedSteps.includes(step)) return 'skipped';
      if (completedSteps.includes(step)) return 'complete';
      return 'pending';
    };
    const steps = ONBOARDING_STEPS.map((step) => ({ id: step, status: statusFor(step) }));
    const nextStep = steps.find((step) => step.status === 'pending')?.id ?? null;
    return {
      startedAt: organization.onboardingStartedAt,
      completedAt: organization.onboardingCompletedAt,
      completed: organization.onboardingCompletedAt !== null,
      completedSteps: completedSteps.filter((step) => ONBOARDING_STEPS.includes(step as OnboardingStepKey)),
      skippedSteps: skippedSteps.filter((step) => ONBOARDING_STEPS.includes(step as OnboardingStepKey)),
      steps: [{ id: 'account', status: 'complete' as const }, ...steps],
      nextStep,
    };
  }

  async onboardingState(access: OrganizationAccess, auth: AuthContext) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const organization = await tx.organization.findUnique({
        where: { id: access.organizationId },
      });
      if (!organization) {
        throw errors.organizationNotFound();
      }
      return {
        organizationId: organization.id,
        name: organization.name,
        ...this.buildOnboardingState(organization),
      };
    });
  }

  private assertCanCompleteProfile(organization: {
    description: string;
    supportEmail: string;
    industry: string;
  }): void {
    if (profileIsComplete(organization)) return;
    const details: string[] = [];
    if (organization.description.trim().length < 10) {
      details.push('Add an organization description of at least 10 characters');
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(organization.supportEmail)) {
      details.push('Add a valid contact email');
    }
    if (!organization.industry.trim()) {
      details.push('Select an industry');
    }
    throw new AppException(
      'ONBOARDING_PROFILE_INCOMPLETE',
      `Complete the organization profile before continuing. ${details.join('. ')}.`,
      400,
      { step: 'profile' },
    );
  }

  async completeOnboardingStep(
    access: OrganizationAccess,
    auth: AuthContext,
    step: OnboardingStepId,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const organization = await tx.organization.findUnique({
        where: { id: access.organizationId },
      });
      if (!organization) {
        throw errors.organizationNotFound();
      }
      if (!hasOrganizationIdentity(organization)) {
        throw new AppException(
          'ONBOARDING_ORGANIZATION_INCOMPLETE',
          'Complete the organization details before continuing.',
          400,
          { step: 'organization' },
        );
      }
      if (step === 'profile') {
        this.assertCanCompleteProfile(organization);
      }
      const updated = await tx.organization.update({
        where: { id: access.organizationId },
        data: {
          onboardingCompletedSteps: withSet(organization.onboardingCompletedSteps, step),
          onboardingSkippedSteps: withoutValue(organization.onboardingSkippedSteps, step),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'onboarding.step_completed',
        'organization',
        access.organizationId,
        { step },
      );
      return this.onboardingStateFromRecord(access.organizationId, organization.name, updated);
    });
  }

  async skipOnboardingStep(
    access: OrganizationAccess,
    auth: AuthContext,
    step: OnboardingStepId,
  ) {
    if (MANDATORY_ONBOARDING_STEPS.includes(step as OnboardingStepKey)) {
      throw new AppException(
        'ONBOARDING_STEP_REQUIRED',
        'This onboarding step is required and cannot be skipped.',
        400,
        { step },
      );
    }
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const organization = await tx.organization.findUnique({
        where: { id: access.organizationId },
      });
      if (!organization) {
        throw errors.organizationNotFound();
      }
      const updated = await tx.organization.update({
        where: { id: access.organizationId },
        data: {
          onboardingSkippedSteps: withSet(organization.onboardingSkippedSteps, step),
          onboardingCompletedSteps: withoutValue(organization.onboardingCompletedSteps, step),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'onboarding.step_skipped',
        'organization',
        access.organizationId,
        { step },
      );
      return this.onboardingStateFromRecord(access.organizationId, organization.name, updated);
    });
  }

  async finishOnboarding(access: OrganizationAccess, auth: AuthContext) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const organization = await tx.organization.findUnique({
        where: { id: access.organizationId },
      });
      if (!organization) {
        throw errors.organizationNotFound();
      }
      if (!hasOrganizationIdentity(organization)) {
        throw new AppException(
          'ONBOARDING_ORGANIZATION_INCOMPLETE',
          'Complete the organization details before finishing onboarding.',
          400,
          { step: 'organization' },
        );
      }
      this.assertCanCompleteProfile(organization);
      const updated = await tx.organization.update({
        where: { id: access.organizationId },
        data: {
          onboardingCompletedSteps: withSet(
            withSet(organization.onboardingCompletedSteps, 'organization'),
            'profile',
          ),
          onboardingCompletedAt: organization.onboardingCompletedAt ?? new Date(),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'onboarding.completed',
        'organization',
        access.organizationId,
        {},
      );
      return this.onboardingStateFromRecord(access.organizationId, organization.name, updated);
    });
  }

  private onboardingStateFromRecord(
    organizationId: string,
    name: string,
    organization: {
      organizationType: string;
      companySize: string;
      country: string;
      timezone: string;
      industry: string;
      description: string;
      supportEmail: string;
      onboardingStartedAt: Date | null;
      onboardingCompletedAt: Date | null;
      onboardingCompletedSteps: string[];
      onboardingSkippedSteps: string[];
    },
  ) {
    return {
      organizationId,
      name,
      ...this.buildOnboardingState(organization),
    };
  }

  async update(
    access: OrganizationAccess,
    auth: AuthContext,
    input: UpdateOrganizationInput,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      if (input.slug) {
        const conflict = await tx.organization.findFirst({
          where: { slug: input.slug, id: { not: access.organizationId } },
          select: { id: true },
        });
        if (conflict) {
          throw new AppException('SLUG_ALREADY_TAKEN', 'Organization slug is already taken', 409);
        }
      }
      const organization = await tx.organization.update({
        where: { id: access.organizationId },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.slug === undefined ? {} : { slug: input.slug }),
          ...(input.organizationType === undefined
            ? {}
            : { organizationType: input.organizationType }),
          ...(input.companySize === undefined ? {} : { companySize: input.companySize }),
          ...(input.country === undefined ? {} : { country: input.country }),
          ...(input.timezone === undefined ? {} : { timezone: input.timezone }),
          ...(input.industry === undefined ? {} : { industry: input.industry }),
          ...(input.website === undefined ? {} : { website: input.website }),
          ...(input.supportEmail === undefined ? {} : { supportEmail: input.supportEmail }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.logoDataUrl === undefined ? {} : { logoDataUrl: input.logoDataUrl }),
          ...(input.securityAlerts === undefined ? {} : { securityAlerts: input.securityAlerts }),
          ...(input.productUpdates === undefined ? {} : { productUpdates: input.productUpdates }),
          ...(input.weeklyDigest === undefined ? {} : { weeklyDigest: input.weeklyDigest }),
          ...(input.marketingOptIn === undefined ? {} : { marketingOptIn: input.marketingOptIn }),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'organization.updated',
        'organization',
        access.organizationId,
        { fields: Object.keys(input) },
      );
      return organization;
    });
  }

  async remove(access: OrganizationAccess, auth: AuthContext) {
    await this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'organization.deleted',
        'organization',
        access.organizationId,
      );
      await tx.organization.delete({ where: { id: access.organizationId } });
    });
    this.logger.warn(
      { organizationId: access.organizationId, userId: auth.user.id },
      'Organization deleted',
    );
    return { deleted: true };
  }

  async listMembers(access: OrganizationAccess, auth: AuthContext, limit: number, offset: number) {
    const [members, total] = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      async (tx) =>
        Promise.all([
          tx.membership.findMany({
            where: { organizationId: access.organizationId },
            orderBy: [{ role: 'asc' }, { createdAt: 'asc' }],
            take: limit,
            skip: offset,
            include: {
              user: {
                select: {
                  id: true,
                  email: true,
                  displayName: true,
                  mfaEnabled: true,
                  emailVerifiedAt: true,
                  lastLoginAt: true,
                },
              },
            },
          }),
          tx.membership.count({ where: { organizationId: access.organizationId } }),
        ]),
    );
    return {
      total,
      limit,
      offset,
      members: members.map((membership) => ({
        id: membership.id,
        userId: membership.user.id,
        email: membership.user.email,
        displayName: membership.user.displayName,
        role: membership.role,
        status: membership.status,
        mfaEnabled: membership.user.mfaEnabled,
        emailVerified: membership.user.emailVerifiedAt !== null,
        lastLoginAt: membership.user.lastLoginAt,
        joinedAt: membership.createdAt,
      })),
    };
  }

  async updateMemberRole(
    access: OrganizationAccess,
    auth: AuthContext,
    membershipId: string,
    nextRole: MembershipRole,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const target = await tx.membership.findFirst({
        where: { id: membershipId, organizationId: access.organizationId },
      });
      if (!target) {
        throw errors.notFound('Membership not found');
      }
      if (
        !canAssignRole(access.role, target.role) ||
        !canAssignRole(access.role, nextRole)
      ) {
        throw errors.forbidden('You may not grant or modify this role');
      }
      if (target.role === MembershipRole.OWNER && nextRole !== MembershipRole.OWNER) {
        await this.assertNotLastOwner(tx, access.organizationId);
      }
      const updated = await tx.membership.update({
        where: { id: target.id },
        data: {
          role: nextRole,
          roleId: await systemRoleId(tx, nextRole),
        },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'member.role_updated',
        'membership',
        target.id,
        { previousRole: target.role, nextRole },
      );
      return {
        id: updated.id,
        userId: updated.userId,
        role: updated.role,
        status: updated.status,
      };
    });
  }

  async removeMember(access: OrganizationAccess, auth: AuthContext, membershipId: string) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const target = await tx.membership.findFirst({
        where: { id: membershipId, organizationId: access.organizationId },
      });
      if (!target) {
        throw errors.notFound('Membership not found');
      }
      if (!canAssignRole(access.role, target.role)) {
        throw errors.forbidden('You may not remove this member');
      }
      if (target.role === MembershipRole.OWNER) {
        await this.assertNotLastOwner(tx, access.organizationId);
      }
      await tx.membership.delete({ where: { id: target.id } });
      await tx.session.updateMany({
        where: {
          userId: target.userId,
          activeOrganizationId: access.organizationId,
          revokedAt: null,
        },
        data: { revokedAt: new Date(), revokedReason: 'membership_removed' },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'member.removed',
        'membership',
        target.id,
        { removedUserId: target.userId, role: target.role },
      );
      return { removed: true };
    });
  }

  async listInvitations(access: OrganizationAccess, auth: AuthContext) {
    const invitations = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      (tx) =>
        tx.invitation.findMany({
          where: { organizationId: access.organizationId },
          orderBy: { createdAt: 'desc' },
          take: 100,
          include: {
            invitedBy: { select: { id: true, email: true, displayName: true } },
          },
        }),
    );
    return invitations.map((invitation) => ({
      id: invitation.id,
      email: invitation.email,
      role: invitation.role,
      status: invitation.status,
      expiresAt: invitation.expiresAt,
      acceptedAt: invitation.acceptedAt,
      createdAt: invitation.createdAt,
      invitedBy: invitation.invitedBy,
    }));
  }

  async invite(
    access: OrganizationAccess,
    auth: AuthContext,
    input: InviteMemberInput,
  ) {
    if (!canAssignRole(access.role, input.role)) {
      throw errors.forbidden('You may not grant this role');
    }
    const rawToken = randomToken(32);
    const result = await this.database.withOrganization(
      access.organizationId,
      auth.user.id,
      async (tx) => {
        const existing = await tx.membership.findFirst({
          where: {
            organizationId: access.organizationId,
            user: { email: input.email },
          },
          select: { id: true },
        });
        if (existing) {
          throw errors.conflict('This user is already a member of the organization');
        }
        const pending = await tx.invitation.findFirst({
          where: {
            organizationId: access.organizationId,
            email: input.email,
            status: InvitationStatus.PENDING,
          },
          select: { id: true },
        });
        if (pending) {
          throw errors.conflict('A pending invitation already exists for this email');
        }
        const invitation = await tx.invitation.create({
          data: {
            organizationId: access.organizationId,
            email: input.email,
            role: input.role,
            tokenHash: this.hashToken(rawToken),
            invitedById: auth.user.id,
            expiresAt: new Date(Date.now() + this.invitationTtlMs),
          },
        });
        await this.audit(
          tx,
          access.organizationId,
          auth.user.id,
          'invitation.created',
          'invitation',
          invitation.id,
          { email: input.email, role: input.role },
        );
        return invitation;
      },
    );
    if (this.exposeDevTokens) {
      this.logger.warn(
        { invitationId: result.id, token: rawToken },
        'Development invitation token emitted',
      );
    }
    return {
      id: result.id,
      email: result.email,
      role: result.role,
      status: result.status,
      expiresAt: result.expiresAt,
      ...(this.exposeDevTokens ? { devToken: rawToken } : {}),
    };
  }

  async revokeInvitation(
    access: OrganizationAccess,
    auth: AuthContext,
    invitationId: string,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const updated = await tx.invitation.updateMany({
        where: {
          id: invitationId,
          organizationId: access.organizationId,
          status: InvitationStatus.PENDING,
        },
        data: { status: InvitationStatus.REVOKED },
      });
      if (updated.count === 0) {
        throw errors.notFound('Invitation not found');
      }
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'invitation.revoked',
        'invitation',
        invitationId,
      );
      return { revoked: true };
    });
  }

  async acceptInvitation(auth: AuthContext, sessionId: string, token: string) {
    const tokenHash = this.hashToken(token);
    const invitation = await this.database.withContext(
      { userId: auth.user.id, invitationTokenHash: tokenHash },
      (tx) => tx.invitation.findUnique({ where: { tokenHash } }),
    );
    if (!invitation) {
      throw errors.invitationInvalid();
    }
    if (invitation.status !== InvitationStatus.PENDING) {
      throw errors.invitationInvalid();
    }
    if (invitation.expiresAt.getTime() <= Date.now()) {
      await this.database.withOrganization(
        invitation.organizationId,
        auth.user.id,
        (tx) =>
          tx.invitation.update({
            where: { id: invitation.id },
            data: { status: InvitationStatus.EXPIRED },
          }),
      );
      throw errors.invitationInvalid();
    }
    if (invitation.email !== auth.user.email) {
      throw new AppException(
        'INVITATION_EMAIL_MISMATCH',
        'This invitation was issued to a different email address',
        403,
      );
    }

    const membership = await this.database.withOrganization(
      invitation.organizationId,
      auth.user.id,
      async (tx) => {
        const existing = await tx.membership.findUnique({
          where: {
            organizationId_userId: {
              organizationId: invitation.organizationId,
              userId: auth.user.id,
            },
          },
        });
        if (existing) {
          await tx.invitation.update({
            where: { id: invitation.id },
            data: { status: InvitationStatus.ACCEPTED, acceptedAt: new Date() },
          });
          return existing;
        }
        const created = await tx.membership.create({
          data: {
            organizationId: invitation.organizationId,
            userId: auth.user.id,
            role: invitation.role,
            roleId: await systemRoleId(tx, invitation.role),
            status: MembershipStatus.ACTIVE,
            invitedById: invitation.invitedById,
          },
        });
        await tx.invitation.update({
          where: { id: invitation.id },
          data: { status: InvitationStatus.ACCEPTED, acceptedAt: new Date() },
        });
        await this.audit(
          tx,
          invitation.organizationId,
          auth.user.id,
          'invitation.accepted',
          'membership',
          created.id,
          { invitationId: invitation.id, role: invitation.role },
        );
        return created;
      },
    );

    const organization = await this.database.client.organization.findUniqueOrThrow({
      where: { id: invitation.organizationId },
    });
    const issued = await this.sessions.rotate(sessionId, {
      activeOrganizationId: invitation.organizationId,
    });
    return {
      organization,
      role: membership.role,
      permissions: permissionsForRole(membership.role),
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
    };
  }

  async listAuditLogs(
    access: OrganizationAccess,
    auth: AuthContext,
    limit: number,
    offset: number,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const [logs, total] = await Promise.all([
        tx.auditLog.findMany({
          where: { organizationId: access.organizationId },
          orderBy: { createdAt: 'desc' },
          take: limit,
          skip: offset,
          include: {
            actor: { select: { id: true, email: true, displayName: true } },
          },
        }),
        tx.auditLog.count({ where: { organizationId: access.organizationId } }),
      ]);
      return {
        total,
        limit,
        offset,
        logs: logs.map((log) => ({
          id: log.id,
          action: log.action,
          resourceType: log.resourceType,
          resourceId: log.resourceId,
          metadata: log.metadata,
          createdAt: log.createdAt,
          actor: log.actor,
        })),
      };
    });
  }

  permissionsFor(role: MembershipRole): readonly Permission[] {
    return permissionsForRole(role);
  }

  async listSessions(access: OrganizationAccess, auth: AuthContext) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const sessions = await tx.session.findMany({
        where: {
          activeOrganizationId: access.organizationId,
          revokedAt: null,
          expiresAt: { gt: new Date() },
        },
        orderBy: { lastUsedAt: 'desc' },
        take: 100,
        include: {
          user: { select: { id: true, email: true, displayName: true } },
        },
      });
      return sessions.map((session) => ({
        id: session.id,
        user: session.user,
        current: session.id === auth.session.id,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        createdAt: session.createdAt,
        lastUsedAt: session.lastUsedAt,
        expiresAt: session.expiresAt,
      }));
    });
  }

  async revokeSession(
    access: OrganizationAccess,
    auth: AuthContext,
    sessionId: string,
  ) {
    return this.database.withOrganization(access.organizationId, auth.user.id, async (tx) => {
      const session = await tx.session.findUnique({ where: { id: sessionId } });
      if (!session) {
        throw errors.notFound('Session not found');
      }
      const membership = await tx.membership.findUnique({
        where: {
          organizationId_userId: {
            organizationId: access.organizationId,
            userId: session.userId,
          },
        },
        select: { id: true },
      });
      if (!membership) {
        throw errors.notFound('Session not found');
      }
      await tx.session.updateMany({
        where: { id: sessionId, revokedAt: null },
        data: { revokedAt: new Date(), revokedReason: 'admin_revoked' },
      });
      await this.audit(
        tx,
        access.organizationId,
        auth.user.id,
        'session.revoked',
        'session',
        sessionId,
        { userId: session.userId },
      );
      return { revoked: true };
    });
  }

  private async assertNotLastOwner(
    tx: DatabaseTransaction,
    organizationId: string,
  ): Promise<void> {
    const owners = await tx.membership.count({
      where: {
        organizationId,
        role: MembershipRole.OWNER,
        status: MembershipStatus.ACTIVE,
      },
    });
    if (owners <= 1) {
      throw errors.lastOwner();
    }
  }
}
