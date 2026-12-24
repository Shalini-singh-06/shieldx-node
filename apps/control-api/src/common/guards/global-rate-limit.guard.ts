import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request, Response } from 'express';
import type { Logger } from 'pino';
import { RedisService } from '../../database/redis.service';
import { APP_LOGGER } from '../../logging/logger.provider';
import { AppException, errors } from '../errors/app-exception';

/**
 * Phase 15 S-03: a global fixed-window request limit for the control API.
 *
 * The counter lives in Redis so every API instance sees the same budget. Two
 * classes of traffic are exempt:
 *
 * - `/health*` probes, which must never be throttled or orchestrators will
 *   kill a healthy task during a burst.
 * - `/api/internal/*` ingestion, which already has its own gateway-facing
 *   rate limits in the event collector; counting it twice would throttle
 *   legitimate event shipping.
 *
 * If Redis is unavailable the guard fails open and logs, so an outage degrades
 * abuse protection instead of taking the whole control plane down.
 */
@Injectable()
export class GlobalRateLimitGuard implements CanActivate {
  private readonly limit: number;
  private readonly windowSeconds: number;

  constructor(
    config: ConfigService,
    private readonly redis: RedisService,
    @Inject(APP_LOGGER) private readonly logger: Logger,
  ) {
    this.limit = config.get<number>('API_RATE_LIMIT_PER_MINUTE') ?? 600;
    this.windowSeconds = config.get<number>('API_RATE_LIMIT_WINDOW_SECONDS') ?? 60;
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const http = context.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();

    if (request.method === 'OPTIONS' || isExemptPath(request.originalUrl ?? request.url ?? '')) {
      return true;
    }

    const client = this.redis.client;
    // No live connection yet (startup, outage or tests): degrade to fail-open.
    if (client.status !== 'ready') {
      return true;
    }

    const identity = request.ip || request.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const windowMs = this.windowSeconds * 1_000;
    const bucket = Math.floor(now / windowMs);
    const key = `shieldx:api:rate-limit:${identity}:${bucket}`;

    try {
      const pipeline = client.pipeline();
      pipeline.incr(key);
      pipeline.expire(key, this.windowSeconds * 2);
      const results = await pipeline.exec();
      const count = Number(results?.[0]?.[1] ?? 0);

      response.setHeader('x-ratelimit-limit', String(this.limit));
      response.setHeader('x-ratelimit-remaining', String(Math.max(this.limit - count, 0)));

      if (count > this.limit) {
        const retryAfter = Math.max(
          1,
          this.windowSeconds - Math.floor((now % windowMs) / 1_000),
        );
        response.setHeader('retry-after', String(retryAfter));
        throw errors.rateLimited(retryAfter, 'API rate limit exceeded');
      }
      return true;
    } catch (error) {
      if (error instanceof AppException) {
        throw error;
      }
      this.logger.warn(
        { err: error, clientIp: identity },
        'Global rate limit skipped because the counter store is unavailable',
      );
      return true;
    }
  }
}

function isExemptPath(path: string): boolean {
  const normalized = path.split('?')[0] ?? '';
  return (
    normalized === '/health' ||
    normalized.startsWith('/health/') ||
    normalized === '/api/internal' ||
    normalized.startsWith('/api/internal/')
  );
}
