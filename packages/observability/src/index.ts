import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import pino, { type DestinationStream, type Logger, type LoggerOptions } from 'pino';
import pinoHttp from 'pino-http';

export * from './telemetry';
export * from './security-signals';

export const REDACT_PATHS = [
  'password',
  'token',
  'accessToken',
  'refreshToken',
  'apiKey',
  'secret',
  'authorization',
  'req.headers.authorization',
  'req.headers.cookie',
  'res.headers["set-cookie"]',
  '*.password',
  '*.token',
  '*.apiKey',
  '*.secret',
  '*.authorization',
];

const REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]{8,128}$/;

export interface CreateLoggerOptions {
  service: string;
  environment: string;
  version: string;
  level?: string;
  destination?: DestinationStream;
}

export function createLogger(options: CreateLoggerOptions): Logger {
  const config: LoggerOptions = {
    level: options.level ?? 'info',
    base: {
      service: options.service,
      environment: options.environment,
      version: options.version,
    },
    timestamp: pino.stdTimeFunctions.isoTime,
    messageKey: 'message',
    redact: {
      paths: REDACT_PATHS,
      censor: '[REDACTED]',
    },
    formatters: {
      level(label) {
        return { level: label };
      },
    },
  };

  return options.destination ? pino(config, options.destination) : pino(config);
}

export function isValidRequestId(value: unknown): value is string {
  return typeof value === 'string' && REQUEST_ID_PATTERN.test(value);
}

export function resolveRequestId(request: IncomingMessage): string {
  const raw = request.headers['x-request-id'];
  const candidate = Array.isArray(raw) ? raw[0] : raw;
  if (isValidRequestId(candidate)) {
    return candidate;
  }
  return randomUUID();
}

export function createHttpLogger(logger: Logger) {
  return pinoHttp({
    logger,
    genReqId: (request: IncomingMessage) => {
      const requestId = resolveRequestId(request);
      request.headers['x-request-id'] = requestId;
      return requestId;
    },
    customLogLevel: (_request: IncomingMessage, response: ServerResponse, error?: Error) => {
      if (error || response.statusCode >= 500) {
        return 'error';
      }
      if (response.statusCode >= 400) {
        return 'warn';
      }
      return 'info';
    },
    customSuccessMessage: (request: IncomingMessage, response: ServerResponse) =>
      `${request.method ?? 'UNKNOWN'} ${request.url ?? '/'} completed with ${response.statusCode}`,
    customErrorMessage: (request: IncomingMessage, response: ServerResponse) =>
      `${request.method ?? 'UNKNOWN'} ${request.url ?? '/'} failed with ${response.statusCode}`,
    serializers: {
      req(request: IncomingMessage & { id?: string }) {
        return {
          id: request.id,
          method: request.method,
          url: request.url,
          remoteAddress: request.socket?.remoteAddress,
        };
      },
      res(response: ServerResponse) {
        return { statusCode: response.statusCode };
      },
      err(error: Error) {
        return {
          type: error.name,
          message: error.message,
          stack: error.stack,
        };
      },
    },
  });
}
