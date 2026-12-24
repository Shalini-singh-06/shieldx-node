import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../../common/decorators/auth.decorators';
import { errors } from '../../common/errors/app-exception';
import type { RequestWithAuth } from '../../common/http/request.types';
import { SessionService } from '../session.service';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly sessions: SessionService,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) {
      return true;
    }

    const request = context.switchToHttp().getRequest<RequestWithAuth>();
    if (SAFE_METHODS.has(request.method.toUpperCase())) {
      return true;
    }
    const auth = request.auth;
    if (!auth) {
      throw errors.authenticationRequired();
    }
    const header = request.headers['x-csrf-token'];
    const headerToken = Array.isArray(header) ? header[0] : header;
    if (
      !this.sessions.validateCsrf(
        auth.session,
        headerToken,
        this.sessions.cookies.readCsrfCookie(request),
      )
    ) {
      throw errors.csrfInvalid();
    }
    return true;
  }
}
