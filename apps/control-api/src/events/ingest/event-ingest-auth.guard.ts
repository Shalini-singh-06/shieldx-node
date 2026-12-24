import { timingSafeEqual } from 'node:crypto';
import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request } from 'express';
import { errors } from '../../common/errors/app-exception';

/**
 * Authenticates the gateway-to-collector hop with a shared bearer token.
 *
 * This is deliberately independent of browser sessions and CSRF: the caller is
 * a server-side gateway, not a dashboard user. Per-gateway credentials are the
 * production hardening step; local development uses one configured token.
 */
@Injectable()
export class EventIngestAuthGuard implements CanActivate {
  private readonly token: string;

  constructor(config: ConfigService) {
    this.token = config.getOrThrow<string>('EVENT_INGEST_TOKEN');
  }

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();
    const header = request.headers.authorization;
    const value = Array.isArray(header) ? header[0] : header;
    if (!value || !value.startsWith('Bearer ')) {
      throw errors.authenticationRequired();
    }
    const supplied = Buffer.from(value.slice('Bearer '.length), 'utf8');
    const expected = Buffer.from(this.token, 'utf8');
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      throw errors.authenticationRequired();
    }
    return true;
  }
}
