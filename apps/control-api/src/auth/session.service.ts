import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Session, User } from '@shieldx/database';
import { hmacToken, randomToken, timingSafeStringEqual } from '../common/crypto/tokens';
import { DatabaseService } from '../database/database.service';
import { AuthCookieService } from './auth-cookie.service';
import type { AuthSession } from './auth.types';

export interface SessionValidation {
  session: AuthSession;
  user: User;
}

export interface IssuedSession {
  token: string;
  csrfToken: string;
  session: Session;
}

@Injectable()
export class SessionService {
  private readonly pepper: string;
  private readonly idleMs: number;
  private readonly ttlMs: number;
  readonly cookies: AuthCookieService;

  constructor(
    private readonly database: DatabaseService,
    config: ConfigService,
  ) {
    this.pepper = config.getOrThrow<string>('AUTH_TOKEN_PEPPER');
    this.ttlMs = config.getOrThrow<number>('AUTH_SESSION_TTL_MINUTES') * 60_000;
    this.idleMs = config.getOrThrow<number>('AUTH_SESSION_IDLE_MINUTES') * 60_000;
    this.cookies = new AuthCookieService({
      sessionCookieName: config.getOrThrow<string>('AUTH_SESSION_COOKIE_NAME'),
      csrfCookieName: config.getOrThrow<string>('AUTH_CSRF_COOKIE_NAME'),
      secure: config.get<string>('APP_ENV') === 'production',
      sessionTtlMs: this.ttlMs,
    });
  }

  hash(value: string): string {
    return hmacToken(value, this.pepper);
  }

  async issue(params: {
    userId: string;
    mfaVerified: boolean;
    activeOrganizationId?: string | null;
    ipAddress?: string | null;
    userAgent?: string | null;
  }): Promise<IssuedSession> {
    const token = randomToken(32);
    const csrfToken = randomToken(24);
    const session = await this.database.client.session.create({
      data: {
        userId: params.userId,
        tokenHash: this.hash(token),
        csrfHash: this.hash(csrfToken),
        mfaVerified: params.mfaVerified,
        activeOrganizationId: params.activeOrganizationId ?? null,
        ipAddress: params.ipAddress ?? null,
        userAgent: params.userAgent?.slice(0, 512) ?? null,
        expiresAt: new Date(Date.now() + this.ttlMs),
      },
    });
    return { token, csrfToken, session };
  }

  async validate(rawToken: string): Promise<SessionValidation | null> {
    const session = await this.database.client.session.findUnique({
      where: { tokenHash: this.hash(rawToken) },
      include: { user: true },
    });
    if (!session) {
      return null;
    }
    const now = Date.now();
    if (
      session.revokedAt ||
      session.expiresAt.getTime() <= now ||
      now - session.lastUsedAt.getTime() > this.idleMs ||
      session.user.disabledAt
    ) {
      if (!session.revokedAt) {
        await this.database.client.session.update({
          where: { id: session.id },
          data: { revokedAt: new Date(), revokedReason: 'expired_or_idle' },
        });
      }
      return null;
    }

    if (now - session.lastUsedAt.getTime() > 60_000) {
      await this.database.client.session.update({
        where: { id: session.id },
        data: { lastUsedAt: new Date() },
      });
    }

    return {
      session: {
        id: session.id,
        userId: session.userId,
        activeOrganizationId: session.activeOrganizationId,
        mfaVerified: session.mfaVerified,
        csrfHash: session.csrfHash,
        expiresAt: session.expiresAt,
        lastUsedAt: session.lastUsedAt,
      },
      user: session.user,
    };
  }

  validateCsrf(session: AuthSession, headerToken: string | undefined, cookieToken: string | null): boolean {
    if (!headerToken || !cookieToken) {
      return false;
    }
    if (!timingSafeStringEqual(headerToken, cookieToken)) {
      return false;
    }
    return timingSafeStringEqual(this.hash(headerToken), session.csrfHash);
  }

  async rotate(
    sessionId: string,
    changes: { activeOrganizationId?: string | null; mfaVerified?: boolean } = {},
  ): Promise<IssuedSession> {
    const token = randomToken(32);
    const csrfToken = randomToken(24);
    const session = await this.database.client.session.update({
      where: { id: sessionId },
      data: {
        tokenHash: this.hash(token),
        csrfHash: this.hash(csrfToken),
        expiresAt: new Date(Date.now() + this.ttlMs),
        lastUsedAt: new Date(),
        ...(changes.activeOrganizationId === undefined
          ? {}
          : { activeOrganizationId: changes.activeOrganizationId }),
        ...(changes.mfaVerified === undefined ? {} : { mfaVerified: changes.mfaVerified }),
      },
    });
    return { token, csrfToken, session };
  }

  async revoke(sessionId: string, reason: string): Promise<void> {
    await this.database.client.session.updateMany({
      where: { id: sessionId, revokedAt: null },
      data: { revokedAt: new Date(), revokedReason: reason.slice(0, 128) },
    });
  }

  async revokeAllForUser(userId: string, reason: string, exceptSessionId?: string): Promise<number> {
    const result = await this.database.client.session.updateMany({
      where: {
        userId,
        revokedAt: null,
        ...(exceptSessionId ? { id: { not: exceptSessionId } } : {}),
      },
      data: { revokedAt: new Date(), revokedReason: reason.slice(0, 128) },
    });
    return result.count;
  }

  async listForUser(userId: string): Promise<Session[]> {
    return this.database.client.session.findMany({
      where: { userId, revokedAt: null, expiresAt: { gt: new Date() } },
      orderBy: { lastUsedAt: 'desc' },
      take: 50,
    });
  }

  async findOwned(userId: string, sessionId: string): Promise<Session | null> {
    return this.database.client.session.findFirst({
      where: { id: sessionId, userId },
    });
  }
}
