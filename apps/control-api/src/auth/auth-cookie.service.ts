import type { Request, Response } from 'express';

export interface CookieConfig {
  sessionCookieName: string;
  csrfCookieName: string;
  secure: boolean;
  sessionTtlMs: number;
}

const MFA_CHALLENGE_COOKIE = 'shieldx_mfa_challenge';

export class AuthCookieService {
  constructor(private readonly config: CookieConfig) {}

  get sessionCookieName(): string {
    return this.config.sessionCookieName;
  }

  get csrfCookieName(): string {
    return this.config.csrfCookieName;
  }

  get secure(): boolean {
    return this.config.secure;
  }

  readSessionToken(request: Request): string | null {
    const value = (request.cookies as Record<string, string | undefined> | undefined)?.[
      this.config.sessionCookieName
    ];
    return value ?? null;
  }

  readCsrfCookie(request: Request): string | null {
    const value = (request.cookies as Record<string, string | undefined> | undefined)?.[
      this.config.csrfCookieName
    ];
    return value ?? null;
  }

  setSession(response: Response, token: string, csrfToken: string, expiresAt: Date): void {
    const maxAge = Math.max(0, expiresAt.getTime() - Date.now());
    response.cookie(this.config.sessionCookieName, token, {
      httpOnly: true,
      secure: this.config.secure,
      sameSite: 'lax',
      path: '/',
      maxAge,
    });
    // The CSRF cookie is intentionally readable by the SPA. It is never the
    // sole check: the server compares it to a per-session stored hash.
    response.cookie(this.config.csrfCookieName, csrfToken, {
      httpOnly: false,
      secure: this.config.secure,
      sameSite: 'lax',
      path: '/',
      maxAge,
    });
  }

  clearSession(response: Response): void {
    response.clearCookie(this.config.sessionCookieName, {
      httpOnly: true,
      secure: this.config.secure,
      sameSite: 'lax',
      path: '/',
    });
    response.clearCookie(this.config.csrfCookieName, {
      httpOnly: false,
      secure: this.config.secure,
      sameSite: 'lax',
      path: '/',
    });
  }

  readMfaChallenge(request: Request): string | null {
    return (
      (request.cookies as Record<string, string | undefined> | undefined)?.[
        MFA_CHALLENGE_COOKIE
      ] ?? null
    );
  }

  setMfaChallenge(response: Response, token: string, ttlMs: number): void {
    response.cookie(MFA_CHALLENGE_COOKIE, token, {
      httpOnly: true,
      secure: this.config.secure,
      sameSite: 'lax',
      path: '/',
      maxAge: ttlMs,
    });
  }

  clearMfaChallenge(response: Response): void {
    response.clearCookie(MFA_CHALLENGE_COOKIE, {
      httpOnly: true,
      secure: this.config.secure,
      sameSite: 'lax',
      path: '/',
    });
  }

  get sessionTtlMs(): number {
    return this.config.sessionTtlMs;
  }
}
