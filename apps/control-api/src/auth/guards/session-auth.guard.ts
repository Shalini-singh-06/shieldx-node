import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Response } from 'express';
import { IS_PUBLIC_KEY } from '../../common/decorators/auth.decorators';
import { errors } from '../../common/errors/app-exception';
import type { RequestWithAuth } from '../../common/http/request.types';
import { SessionService } from '../session.service';

@Injectable()
export class SessionAuthGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly sessions: SessionService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) {
      return true;
    }

    const http = context.switchToHttp();
    const request = http.getRequest<RequestWithAuth>();
    const response = http.getResponse<Response>();
    const token = this.sessions.cookies.readSessionToken(request);
    if (!token) {
      throw errors.authenticationRequired();
    }

    const validated = await this.sessions.validate(token);
    if (!validated) {
      this.sessions.cookies.clearSession(response);
      throw errors.authenticationRequired();
    }

    if (validated.user.disabledAt) {
      await this.sessions.revoke(validated.session.id, 'account_disabled');
      this.sessions.cookies.clearSession(response);
      throw errors.accountDisabled();
    }

    request.auth = {
      user: {
        id: validated.user.id,
        email: validated.user.email,
        displayName: validated.user.displayName,
        platformRole: validated.user.platformRole,
        mfaEnabled: validated.user.mfaEnabled,
        emailVerifiedAt: validated.user.emailVerifiedAt,
      },
      session: validated.session,
      ipAddress: validated.user.id ? (request.ip ?? null) : null,
      userAgent: request.headers['user-agent']?.slice(0, 512) ?? null,
    };
    return true;
  }
}
