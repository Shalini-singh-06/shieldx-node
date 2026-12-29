import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { AuthTokenPurpose, User } from '@shieldx/database';
import {
  AuthTokenPurpose as TokenPurpose,
  MembershipRole,
  MembershipStatus,
  PlatformRole,
} from '@shieldx/database';
import { SECURITY_SIGNALS } from '@shieldx/observability';
import type { Logger } from 'pino';
import { AppException, errors } from '../common/errors/app-exception';
import { hashPassword, verifyPassword, verifyPasswordConstantTime } from '../common/crypto/password';
import { hmacToken, randomToken } from '../common/crypto/tokens';
import {
  buildOtpauthUrl,
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  verifyTotpCode,
} from '../common/crypto/totp';
import { SecretBox } from '../common/crypto/secret-box';
import { DatabaseService } from '../database/database.service';
import { APP_LOGGER } from '../logging/logger.provider';
import type {
  ForgotPasswordInput,
  LoginInput,
  RegisterInput,
} from './dto/auth.dto';
import { isMfaBypassEnabled } from './mfa-policy';
import { SessionService } from './session.service';

export interface RequestMeta {
  ipAddress: string | null;
  userAgent: string | null;
}

export interface PublicOrganization {
  id: string;
  slug: string;
  name: string;
  role: MembershipRole;
  onboardingCompleted: boolean;
}

export interface PublicUser {
  id: string;
  email: string;
  displayName: string;
  emailVerified: boolean;
  mfaEnabled: boolean;
  platformRole: string | null;
  createdAt: Date;
}

export interface AuthenticatedResult {
  status: 'authenticated';
  token: string;
  csrfToken: string;
  expiresAt: Date;
  user: PublicUser;
  activeOrganization: PublicOrganization | null;
  mfaSetupRequired: boolean;
}

export interface MfaChallengeResult {
  status: 'mfa_challenge';
  challengeToken: string;
  challengeExpiresAt: Date;
}

export type LoginResult = AuthenticatedResult | MfaChallengeResult;

function toPublicUser(user: User): PublicUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    emailVerified: user.emailVerifiedAt !== null,
    mfaEnabled: user.mfaEnabled,
    platformRole: user.platformRole,
    createdAt: user.createdAt,
  };
}

function isPrivileged(platformRole: string | null, role: MembershipRole | null): boolean {
  return (
    platformRole === PlatformRole.SUPER_ADMIN ||
    role === MembershipRole.OWNER ||
    role === MembershipRole.ADMIN
  );
}

@Injectable()
export class AuthService {
  private readonly pepper: string;
  private readonly secretBox: SecretBox;
  private readonly exposeDevTokens: boolean;
  private readonly mfaIssuer: string;
  private readonly challengeTtlMs: number;
  private readonly emailTokenTtlMs: number;
  private readonly passwordResetTtlMs: number;
  private readonly loginMaxFailures: number;
  private readonly loginMaxIpFailures: number;
  private readonly loginWindowMs: number;

  constructor(
    private readonly database: DatabaseService,
    private readonly sessions: SessionService,
    config: ConfigService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    this.pepper = config.getOrThrow<string>('AUTH_TOKEN_PEPPER');
    this.secretBox = new SecretBox(config.getOrThrow<string>('AUTH_MFA_ENCRYPTION_KEY'));
    this.exposeDevTokens =
      config.get<boolean>('AUTH_EXPOSE_DEV_TOKENS') === true &&
      config.get<string>('APP_ENV') !== 'production';
    this.mfaIssuer = config.getOrThrow<string>('AUTH_MFA_ISSUER');
    this.challengeTtlMs =
      config.getOrThrow<number>('AUTH_MFA_CHALLENGE_TTL_SECONDS') * 1000;
    this.emailTokenTtlMs =
      config.getOrThrow<number>('AUTH_EMAIL_VERIFICATION_TTL_MINUTES') * 60_000;
    this.passwordResetTtlMs =
      config.getOrThrow<number>('AUTH_PASSWORD_RESET_TTL_MINUTES') * 60_000;
    this.loginMaxFailures = config.getOrThrow<number>('AUTH_LOGIN_MAX_FAILURES');
    this.loginMaxIpFailures = config.getOrThrow<number>('AUTH_LOGIN_MAX_IP_FAILURES');
    this.loginWindowMs = config.getOrThrow<number>('AUTH_LOGIN_WINDOW_MINUTES') * 60_000;
  }

  private hash(value: string): string {
    return hmacToken(value, this.pepper);
  }

  private devToken(kind: string, token: string): { devToken?: string } {
    if (!this.exposeDevTokens) {
      return {};
    }
    this.logger.warn({ kind, token }, 'Development auth token emitted');
    return { devToken: token };
  }

  async register(
    input: RegisterInput,
    meta: RequestMeta,
  ): Promise<{ user: { email: string }; verificationRequired: true; devToken?: string }> {
    const existing = await this.database.client.user.findUnique({
      where: { email: input.email },
      select: { id: true },
    });
    if (existing) {
      // Anti-enumeration: a duplicate registration must be indistinguishable
      // from a fresh one. The caller always receives the same shape, status and
      // "verify your email" instruction; only the real owner's inbox is told
      // that the address is already registered. No second verification token is
      // issued for an existing account.
      // Hash the submitted password anyway so the duplicate path costs roughly
      // the same as a fresh registration and cannot be told apart by timing.
      await hashPassword(input.password);
      this.logger.info(
        { ip: meta.ipAddress },
        'Registration attempted for an already registered email',
      );
      return {
        user: { email: input.email },
        verificationRequired: true,
      };
    }

    const passwordHash = await hashPassword(input.password);
    const user = await this.database.client.user.create({
      data: {
        email: input.email,
        displayName: input.displayName,
        passwordHash,
      },
    });
    const { token } = await this.issueAuthToken(
      user.id,
      TokenPurpose.EMAIL_VERIFICATION,
      this.emailTokenTtlMs,
    );
    this.logger.info(
      { userId: user.id, ip: meta.ipAddress },
      'Account registered; email verification required',
    );
    return {
      user: { email: user.email },
      verificationRequired: true,
      ...this.devToken('email_verification', token),
    };
  }

  async verifyEmail(token: string): Promise<{ verified: true }> {
    const record = await this.consumeAuthToken(token, TokenPurpose.EMAIL_VERIFICATION);
    await this.database.client.user.update({
      where: { id: record.userId },
      data: { emailVerifiedAt: new Date() },
    });
    await this.database.client.authToken.updateMany({
      where: { userId: record.userId, purpose: TokenPurpose.EMAIL_VERIFICATION, consumedAt: null },
      data: { consumedAt: new Date() },
    });
    return { verified: true };
  }

  async resendVerification(email: string): Promise<{ requested: true; devToken?: string }> {
    const user = await this.database.client.user.findUnique({ where: { email } });
    if (!user || user.emailVerifiedAt) {
      return { requested: true };
    }
    const { token } = await this.issueAuthToken(
      user.id,
      TokenPurpose.EMAIL_VERIFICATION,
      this.emailTokenTtlMs,
    );
    return { requested: true, ...this.devToken('email_verification', token) };
  }

  async login(input: LoginInput, meta: RequestMeta): Promise<LoginResult> {
    await this.assertNotThrottled(input.email, meta.ipAddress);

    const user = await this.database.client.user.findUnique({
      where: { email: input.email },
    });
    const passwordValid = await verifyPasswordConstantTime(
      user?.passwordHash ?? null,
      input.password,
    );

    if (!user || !passwordValid) {
      await this.recordLogin(user?.id ?? null, input.email, 'FAILED_PASSWORD', meta);
      this.logger.warn(
        {
          security_signal: SECURITY_SIGNALS.authFailure,
          reason: 'invalid_credentials',
          ipAddress: meta.ipAddress,
        },
        'Authentication failed',
      );
      throw errors.invalidCredentials();
    }
    if (user.disabledAt) {
      await this.recordLogin(user.id, input.email, 'FAILED_PASSWORD', meta);
      this.logger.warn(
        {
          security_signal: SECURITY_SIGNALS.authFailure,
          reason: 'account_disabled',
          userId: user.id,
          ipAddress: meta.ipAddress,
        },
        'Authentication failed',
      );
      throw errors.accountDisabled();
    }
    if (!user.emailVerifiedAt) {
      await this.recordLogin(user.id, input.email, 'FAILED_PASSWORD', meta);
      this.logger.warn(
        {
          security_signal: SECURITY_SIGNALS.authFailure,
          reason: 'email_not_verified',
          userId: user.id,
          ipAddress: meta.ipAddress,
        },
        'Authentication failed',
      );
      throw errors.emailNotVerified();
    }

    const activeOrganization = await this.resolveActiveOrganization(
      user.id,
      input.organizationSlug,
    );

    if (user.mfaEnabled && user.mfaSecretEncrypted && !isMfaBypassEnabled()) {
      const challengeToken = randomToken(32);
      const challengeExpiresAt = new Date(Date.now() + this.challengeTtlMs);
      await this.database.client.mfaChallenge.create({
        data: {
          userId: user.id,
          tokenHash: this.hash(challengeToken),
          expiresAt: challengeExpiresAt,
        },
      });
      await this.database.client.user.update({
        where: { id: user.id },
        data: { lastLoginAt: new Date() },
      });
      this.logger.info({ userId: user.id }, 'Password accepted; MFA challenge issued');
      return { status: 'mfa_challenge', challengeToken, challengeExpiresAt };
    }

    const mfaSetupRequired =
      !isMfaBypassEnabled() &&
      isPrivileged(user.platformRole, activeOrganization?.role ?? null);
    if (mfaSetupRequired) {
      this.logger.warn(
        { userId: user.id, role: activeOrganization?.role ?? null },
        'Privileged login without MFA; setup required before organization access',
      );
    }
    const issued = await this.sessions.issue({
      userId: user.id,
      mfaVerified: !mfaSetupRequired,
      activeOrganizationId: activeOrganization?.id ?? null,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });
    await this.recordLogin(
      user.id,
      input.email,
      'SUCCESS',
      meta,
      activeOrganization?.id ?? null,
    );
    await this.database.client.user.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date() },
    });

    return {
      status: 'authenticated',
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
      user: toPublicUser(user),
      activeOrganization,
      mfaSetupRequired,
    };
  }

  async verifyMfaChallenge(
    challengeToken: string | null,
    code: string,
    meta: RequestMeta,
  ): Promise<AuthenticatedResult> {
    if (!challengeToken) {
      throw errors.mfaInvalid();
    }
    const challenge = await this.database.client.mfaChallenge.findUnique({
      where: { tokenHash: this.hash(challengeToken) },
      include: { user: true },
    });
    if (
      !challenge ||
      challenge.consumedAt ||
      challenge.expiresAt.getTime() <= Date.now() ||
      challenge.attempts >= 5
    ) {
      throw errors.mfaInvalid();
    }

    const user = challenge.user;
    if (user.disabledAt || !user.mfaSecretEncrypted) {
      throw errors.mfaInvalid();
    }
    const secret = this.secretBox.decrypt(user.mfaSecretEncrypted);
    const valid = verifyTotpCode(secret, code) || (await this.consumeRecoveryCode(user.id, code));
    if (!valid) {
      await this.database.client.mfaChallenge.update({
        where: { id: challenge.id },
        data: { attempts: { increment: 1 } },
      });
      await this.recordLogin(user.id, user.email, 'FAILED_MFA', meta);
      throw errors.mfaInvalid();
    }

    await this.database.client.mfaChallenge.update({
      where: { id: challenge.id },
      data: { consumedAt: new Date() },
    });
    const activeOrganization = await this.resolveActiveOrganization(user.id);
    const issued = await this.sessions.issue({
      userId: user.id,
      mfaVerified: true,
      activeOrganizationId: activeOrganization?.id ?? null,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });
    await this.recordLogin(
      user.id,
      user.email,
      'SUCCESS',
      meta,
      activeOrganization?.id ?? null,
    );
    return {
      status: 'authenticated',
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
      user: toPublicUser(user),
      activeOrganization,
      mfaSetupRequired: false,
    };
  }

  async setupMfa(userId: string): Promise<{
    secret: string;
    otpauthUrl: string;
    issuer: string;
    accountName: string;
  }> {
    const user = await this.database.client.user.findUnique({ where: { id: userId } });
    if (!user) {
      throw errors.authenticationRequired();
    }
    if (user.mfaEnabled) {
      throw new AppException('MFA_ALREADY_ENABLED', 'MFA is already enabled', 409);
    }
    const secret = generateTotpSecret();
    await this.database.client.user.update({
      where: { id: userId },
      data: { mfaPendingSecretEncrypted: this.secretBox.encrypt(secret) },
    });
    return {
      secret,
      otpauthUrl: buildOtpauthUrl({
        issuer: this.mfaIssuer,
        accountName: user.email,
        secret,
      }),
      issuer: this.mfaIssuer,
      accountName: user.email,
    };
  }

  async enableMfa(
    userId: string,
    sessionId: string,
    code: string,
  ): Promise<{
    recoveryCodes: string[];
    token: string;
    csrfToken: string;
    expiresAt: Date;
  }> {
    const user = await this.database.client.user.findUnique({ where: { id: userId } });
    if (!user) {
      throw errors.authenticationRequired();
    }
    if (user.mfaEnabled) {
      throw new AppException('MFA_ALREADY_ENABLED', 'MFA is already enabled', 409);
    }
    if (!user.mfaPendingSecretEncrypted) {
      throw new AppException('MFA_SETUP_REQUIRED', 'Start MFA setup first', 409);
    }
    const secret = this.secretBox.decrypt(user.mfaPendingSecretEncrypted);
    if (!verifyTotpCode(secret, code)) {
      throw errors.mfaInvalid();
    }

    const recoveryCodes = generateRecoveryCodes();
    await this.database.client.$transaction([
      this.database.client.user.update({
        where: { id: userId },
        data: {
          mfaEnabled: true,
          mfaSecretEncrypted: this.secretBox.encrypt(secret),
          mfaPendingSecretEncrypted: null,
        },
      }),
      this.database.client.recoveryCode.deleteMany({ where: { userId } }),
      this.database.client.recoveryCode.createMany({
        data: recoveryCodes.map((recoveryCode) => ({
          userId,
          codeHash: hashRecoveryCode(recoveryCode),
        })),
      }),
    ]);

    const issued = await this.sessions.rotate(sessionId, { mfaVerified: true });
    this.logger.info({ userId }, 'MFA enabled');
    return {
      recoveryCodes,
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
    };
  }

  async disableMfa(
    userId: string,
    sessionId: string,
    password: string,
    code: string,
  ): Promise<{ token: string; csrfToken: string; expiresAt: Date }> {
    const user = await this.database.client.user.findUnique({ where: { id: userId } });
    if (!user) {
      throw errors.authenticationRequired();
    }
    if (!user.mfaEnabled || !user.mfaSecretEncrypted) {
      throw new AppException('MFA_NOT_ENABLED', 'MFA is not enabled', 409);
    }
    if (!(await verifyPassword(user.passwordHash, password))) {
      throw errors.invalidCredentials();
    }
    const secret = this.secretBox.decrypt(user.mfaSecretEncrypted);
    if (!verifyTotpCode(secret, code)) {
      throw errors.mfaInvalid();
    }
    await this.database.client.$transaction([
      this.database.client.user.update({
        where: { id: userId },
        data: {
          mfaEnabled: false,
          mfaSecretEncrypted: null,
          mfaPendingSecretEncrypted: null,
        },
      }),
      this.database.client.recoveryCode.deleteMany({ where: { userId } }),
    ]);
    const issued = await this.sessions.rotate(sessionId, { mfaVerified: false });
    await this.sessions.revokeAllForUser(userId, 'mfa_disabled', sessionId);
    this.logger.warn({ userId }, 'MFA disabled');
    return {
      token: issued.token,
      csrfToken: issued.csrfToken,
      expiresAt: issued.session.expiresAt,
    };
  }

  async forgotPassword(
    input: ForgotPasswordInput,
  ): Promise<{ requested: true; devToken?: string }> {
    const user = await this.database.client.user.findUnique({
      where: { email: input.email },
      select: { id: true, disabledAt: true },
    });
    if (!user || user.disabledAt) {
      return { requested: true };
    }
    const { token } = await this.issueAuthToken(
      user.id,
      TokenPurpose.PASSWORD_RESET,
      this.passwordResetTtlMs,
    );
    this.logger.info({ userId: user.id }, 'Password reset requested');
    return { requested: true, ...this.devToken('password_reset', token) };
  }

  async resetPassword(token: string, password: string): Promise<{ reset: true }> {
    const record = await this.consumeAuthToken(token, TokenPurpose.PASSWORD_RESET);
    const passwordHash = await hashPassword(password);
    await this.database.client.user.update({
      where: { id: record.userId },
      data: { passwordHash },
    });
    await this.sessions.revokeAllForUser(record.userId, 'password_reset');
    this.logger.info({ userId: record.userId }, 'Password reset completed');
    return { reset: true };
  }

  async logout(sessionId: string): Promise<{ loggedOut: true }> {
    await this.sessions.revoke(sessionId, 'logout');
    return { loggedOut: true };
  }

  async me(userId: string, sessionId: string): Promise<{
    user: PublicUser;
    activeOrganization: PublicOrganization | null;
    organizations: PublicOrganization[];
    mfaSetupRequired: boolean;
    session: { id: string; expiresAt: Date; mfaVerified: boolean };
  }> {
    const user = await this.database.client.user.findUnique({ where: { id: userId } });
    const session = await this.database.client.session.findUnique({ where: { id: sessionId } });
    if (!user || !session) {
      throw errors.authenticationRequired();
    }
    const organizations = await this.listOrganizations(userId);
    const activeOrganization =
      organizations.find((organization) => organization.id === session.activeOrganizationId) ??
      null;
    return {
      user: toPublicUser(user),
      activeOrganization,
      organizations,
      mfaSetupRequired:
        !isMfaBypassEnabled() &&
        isPrivileged(user.platformRole, activeOrganization?.role ?? null) &&
        (!user.mfaEnabled || !session.mfaVerified),
      session: {
        id: session.id,
        expiresAt: session.expiresAt,
        mfaVerified: session.mfaVerified,
      },
    };
  }

  async listOrganizations(userId: string): Promise<PublicOrganization[]> {
    return this.database.withUser(userId, async (tx) => {
      const memberships = await tx.membership.findMany({
        where: { userId, status: MembershipStatus.ACTIVE },
        orderBy: { createdAt: 'asc' },
        include: {
          organization: {
            select: {
              id: true,
              slug: true,
              name: true,
              onboardingCompletedAt: true,
            },
          },
        },
      });
      return memberships.map((membership) => ({
        id: membership.organization.id,
        slug: membership.organization.slug,
        name: membership.organization.name,
        role: membership.role,
        onboardingCompleted: membership.organization.onboardingCompletedAt !== null,
      }));
    });
  }

  async loginHistory(userId: string): Promise<
    Array<{
      id: string;
      outcome: string;
      ipAddress: string | null;
      userAgent: string | null;
      organizationId: string | null;
      createdAt: Date;
    }>
  > {
    return this.database.client.loginAudit.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: 50,
      select: {
        id: true,
        outcome: true,
        ipAddress: true,
        userAgent: true,
        organizationId: true,
        createdAt: true,
      },
    });
  }

  private async resolveActiveOrganization(
    userId: string,
    organizationSlug?: string,
  ): Promise<PublicOrganization | null> {
    const organizations = await this.listOrganizations(userId);
    if (organizationSlug) {
      const match = organizations.find((organization) => organization.slug === organizationSlug);
      if (!match) {
        throw errors.forbidden('You are not a member of the requested organization');
      }
      return match;
    }
    return organizations[0] ?? null;
  }

  private async assertNotThrottled(email: string, ipAddress: string | null): Promise<void> {
    const since = new Date(Date.now() - this.loginWindowMs);
    // Lock out the (email, IP) pair rather than the email alone. Keying the
    // counter on the email only let an attacker from any address lock a known
    // user out of their own account by submitting five wrong passwords. The
    // per-address budget still limits a single source, and the pair budget
    // limits brute force against one account from that source.
    const [byEmailAndIp, byIp] = await Promise.all([
      ipAddress
        ? this.database.client.loginAudit.count({
            where: {
              email,
              ipAddress,
              outcome: 'FAILED_PASSWORD',
              createdAt: { gte: since },
            },
          })
        : this.database.client.loginAudit.count({
            where: { email, outcome: 'FAILED_PASSWORD', createdAt: { gte: since } },
          }),
      ipAddress
        ? this.database.client.loginAudit.count({
            where: {
              ipAddress,
              outcome: 'FAILED_PASSWORD',
              createdAt: { gte: since },
            },
          })
        : Promise.resolve(0),
    ]);
    if (byEmailAndIp >= this.loginMaxFailures || byIp >= this.loginMaxIpFailures) {
      await this.database.client.loginAudit.create({
        data: {
          email,
          outcome: 'THROTTLED',
          ipAddress,
        },
      });
      this.logger.warn(
        {
          security_signal: SECURITY_SIGNALS.authLockout,
          failedForAccountFromIpInWindow: byEmailAndIp,
          failedFromIpInWindow: byIp,
          ipAddress,
        },
        'Login throttled after repeated failures',
      );
      throw new AppException(
        'LOGIN_THROTTLED',
        'Too many failed login attempts. Try again later',
        429,
      );
    }
  }

  private async recordLogin(
    userId: string | null,
    email: string,
    outcome: 'SUCCESS' | 'FAILED_PASSWORD' | 'FAILED_MFA',
    meta: RequestMeta,
    organizationId: string | null = null,
  ): Promise<void> {
    await this.database.client.loginAudit.create({
      data: {
        userId,
        email,
        outcome,
        organizationId,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent?.slice(0, 512) ?? null,
      },
    });
  }

  private async issueAuthToken(
    userId: string,
    purpose: AuthTokenPurpose,
    ttlMs: number,
  ): Promise<{ token: string }> {
    const token = randomToken(32);
    await this.database.client.authToken.create({
      data: {
        userId,
        purpose,
        tokenHash: this.hash(token),
        expiresAt: new Date(Date.now() + ttlMs),
      },
    });
    return { token };
  }

  private async consumeAuthToken(token: string, purpose: AuthTokenPurpose) {
    const tokenHash = this.hash(token);
    const now = new Date();
    // Single-statement consume: the WHERE clause carries every security
    // condition, so two concurrent requests can never both observe the token as
    // unused. A find-then-update pair raced here and let one reset token be
    // redeemed several times.
    const consumed = await this.database.client.authToken.updateMany({
      where: {
        tokenHash,
        purpose,
        consumedAt: null,
        expiresAt: { gt: now },
      },
      data: { consumedAt: now },
    });
    if (consumed.count !== 1) {
      const record = await this.database.client.authToken.findUnique({
        where: { tokenHash },
      });
      if (!record || record.purpose !== purpose || record.consumedAt) {
        throw errors.tokenInvalid();
      }
      if (record.expiresAt.getTime() <= Date.now()) {
        throw new AppException('TOKEN_EXPIRED', 'Token has expired', 400);
      }
      throw errors.tokenInvalid();
    }
    const record = await this.database.client.authToken.findUnique({
      where: { tokenHash },
    });
    if (!record || record.consumedAt === null) {
      throw errors.tokenInvalid();
    }
    return record;
  }

  private async consumeRecoveryCode(userId: string, code: string): Promise<boolean> {
    const codeHash = hashRecoveryCode(code);
    const record = await this.database.client.recoveryCode.findFirst({
      where: { userId, codeHash, usedAt: null },
    });
    if (!record) {
      return false;
    }
    await this.database.client.recoveryCode.update({
      where: { id: record.id },
      data: { usedAt: new Date() },
    });
    return true;
  }
}
