import type { ArgumentsHost, ExceptionFilter } from '@nestjs/common';
import { Catch, HttpException, HttpStatus } from '@nestjs/common';
import { SECURITY_SIGNALS } from '@shieldx/observability';
import type { Request, Response } from 'express';
import { AppException } from './app-exception';

interface ErrorBody {
  code: string;
  message: string;
  details?: unknown;
}

function fromHttpException(exception: HttpException): ErrorBody {
  const status = exception.getStatus();
  const response = exception.getResponse();
  if (typeof response === 'object' && response !== null) {
    const candidate = response as Record<string, unknown>;
    if (typeof candidate.code === 'string' && typeof candidate.message === 'string') {
      return {
        code: candidate.code,
        message: candidate.message,
        ...(candidate.details === undefined ? {} : { details: candidate.details }),
      };
    }
    if (Array.isArray(candidate.message)) {
      return {
        code: 'VALIDATION_ERROR',
        message: 'Request validation failed',
        details: candidate.message,
      };
    }
    if (typeof candidate.message === 'string') {
      return { code: statusToCode(status), message: candidate.message };
    }
  }
  if (typeof response === 'string') {
    return { code: statusToCode(status), message: response };
  }
  return { code: statusToCode(status), message: exception.message };
}

function statusToCode(status: number): string {  switch (status) {
    case HttpStatus.UNAUTHORIZED:
      return 'AUTHENTICATION_REQUIRED';
    case HttpStatus.FORBIDDEN:
      return 'FORBIDDEN';
    case HttpStatus.NOT_FOUND:
      return 'NOT_FOUND';
    case HttpStatus.CONFLICT:
      return 'CONFLICT';
    case HttpStatus.TOO_MANY_REQUESTS:
      return 'LOGIN_THROTTLED';
    case HttpStatus.UNPROCESSABLE_ENTITY:
    case HttpStatus.BAD_REQUEST:
      return 'VALIDATION_ERROR';
    default:
      return 'INTERNAL_ERROR';
  }
}

function readRetryAfterSeconds(details: unknown): number | null {
  if (typeof details !== 'object' || details === null) {
    return null;
  }
  const value = (details as Record<string, unknown>).retryAfterSeconds;
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}

@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost): void {
    const context = host.switchToHttp();
    const response = context.getResponse<Response>();
    const request = context.getRequest<Request>();

    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let body: ErrorBody = {
      code: 'INTERNAL_ERROR',
      message: 'An unexpected error occurred',
    };

    if (exception instanceof AppException) {
      status = exception.getStatus();
      body = {
        code: exception.code,
        message: exception.message,
        ...(exception.details === undefined ? {} : { details: exception.details }),
      };
    } else if (exception instanceof HttpException) {
      status = exception.getStatus();
      body = fromHttpException(exception);
    }

    if (status >= 500) {
      request.log?.error({ err: exception }, 'Unhandled request failure');
    }

    // Phase 15 S-12: ingest 5xx responses are a paging signal. The gateway
    // retries them, so a sustained burst means the write path is unhealthy.
    if (status >= 500 && (request.originalUrl ?? '').includes('/internal/events/ingest')) {
      request.log?.error(
        {
          security_signal: SECURITY_SIGNALS.ingest5xx,
          statusCode: status,
          path: request.path,
        },
        'Event ingest returned 5xx',
      );
    }

    // Phase 15 S-05: clients (the gateway event shipper) need an explicit
    // Retry-After for throttling and dependency outages.
    const retryAfter = readRetryAfterSeconds(body.details);
    if (retryAfter !== null && (status === HttpStatus.TOO_MANY_REQUESTS || status === 503)) {
      response.setHeader('Retry-After', String(retryAfter));
    }

    response.status(status).json({
      error: {
        ...body,
        requestId: request.id ?? request.headers['x-request-id'] ?? null,
      },
    });
  }
}
